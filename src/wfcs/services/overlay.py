"""Three-second activity card and temporary Windows pointer for WFCS."""

from __future__ import annotations

import ctypes
import logging
import math
import threading
import time
from collections import deque
from ctypes import wintypes
from typing import Any, Callable

import win32event

from wfcs.services.cursor_trail import CursorTrail, Movement, Point
from wfcs.services.system_cursor import SystemCursor
from wfcs.win32.dpi import get_monitor_info_for_window

TITLE = "Antigravity is debugging your computer"
CANCEL_HINT = "Esc to cancel"
WDA_EXCLUDEFROMCAPTURE = 0x11


class StatusOverlay:
    """Own the capture-excluded card thread and restore the cursor on exit."""

    def __init__(
        self,
        *,
        set_affinity_fn: Callable[[int, int], bool] | None = None,
        headless: bool = False,
    ) -> None:
        self._headless = headless
        self._set_affinity = set_affinity_fn
        self._cursor = None if headless else SystemCursor(logging.getLogger(__name__))
        self._lock = threading.Lock()
        self._wake = win32event.CreateEvent(None, False, False, None)
        self._ready = threading.Event()
        self._thread: threading.Thread | None = None
        self._started: float | None = None
        self._closed = False
        self._visible = False
        self._trail_pending: deque[Movement] = deque(maxlen=80)
        self._trail_reset = False
        self._trail_available = not headless
        self.disabled_reason: str | None = None

    @property
    def is_enabled(self) -> bool:
        return self.disabled_reason is None

    @property
    def is_visible(self) -> bool:
        return self._visible

    def show(self) -> bool:
        with self._lock:
            if self._closed:
                return False
            if self._started is not None:
                return self.is_visible
            if self._cursor is not None:
                self._cursor.set_mode(b"P")
            self._started = time.monotonic()
            if self._headless and self._set_affinity and not self._set_affinity(1, WDA_EXCLUDEFROMCAPTURE):
                self.disabled_reason = "Windows did not exclude the activity card from capture."
            if not self.is_enabled:
                return False
            if self._headless:
                self._visible = True
                return True
            self._ready.clear()
            if self._thread is None:
                self._thread = threading.Thread(target=self._run_card, name="wfcs-card", daemon=True)
                self._thread.start()
            win32event.SetEvent(self._wake)
        self._ready.wait(timeout=0.35)
        return self.is_visible

    def hide(self) -> None:
        with self._lock:
            self._started = None
            self._visible = False
            if self._cursor is not None:
                self._cursor.set_mode(b"S")
            win32event.SetEvent(self._wake)

    def close(self) -> None:
        with self._lock:
            self._closed = True
            self._started = None
            self._visible = False
            if self._cursor is not None:
                self._cursor.close()
            win32event.SetEvent(self._wake)
            thread = self._thread
        if thread is not None:
            thread.join(timeout=1)

    def cursor_moved(self, start: Point, end: Point) -> None:
        if start == end:
            return
        with self._lock:
            if self._started is not None and self._trail_available:
                self._trail_pending.append((start, end, time.monotonic()))
                win32event.SetEvent(self._wake)

    def clear_cursor_trail(self) -> None:
        with self._lock:
            self._trail_pending.clear()
            self._trail_reset = True
            win32event.SetEvent(self._wake)

    def _run_card(self) -> None:
        card = None
        trail = None
        try:
            card = _ActivityCard(ctypes.windll.user32, self._set_affinity)
            rendered_start = None
            while True:
                with self._lock:
                    if self._closed:
                        return
                    started = self._started
                    if started != rendered_start:
                        card.hide()
                        rendered_start = started
                    now = time.monotonic()
                    visible = started is not None and now - started < card.DISPLAY_SECONDS
                    if visible:
                        if card.bounds is None:
                            monitor = get_monitor_info_for_window(card.gui.GetForegroundWindow())
                            work, scale = monitor.work_rect, monitor.scale
                            width, height = round(350 * scale), round(64 * scale)
                            left = work.center_x - width // 2
                            bottom = work.bottom - round(16 * scale)
                            bounds = (left, bottom - height, left + width, bottom)
                        else:
                            bounds, scale = card.bounds, card.scale
                        card.render(bounds, scale, now)
                    elif card.bounds is not None:
                        card.hide()
                    self._visible = card.bounds is not None
                    self._ready.set()
                    movements = tuple(self._trail_pending)
                    self._trail_pending.clear()
                    clear_trail = self._trail_reset
                    self._trail_reset = False
                animating_trail = False
                try:
                    if movements and trail is None:
                        trail = CursorTrail()
                    if trail is not None:
                        if clear_trail:
                            trail.clear()
                        for movement in movements:
                            trail.add(*movement)
                        animating_trail = trail.render(time.monotonic())
                except Exception:
                    with self._lock:
                        self._trail_available = False
                        self._trail_pending.clear()
                    if trail is not None:
                        trail.close()
                        trail = None
                    logging.getLogger(__name__).warning("WFCS cursor trail could not render.", exc_info=True)
                if card.gui.PumpWaitingMessages():
                    return
                # Keep servicing the window queue while hidden as well as while animating.
                now = time.monotonic()
                deadlines = []
                if animating_trail and trail is not None:
                    deadlines.append(trail.time_until_frame(now))
                if visible:
                    deadlines.append(max(0.0, card.next_frame - now))
                timeout_ms = math.ceil(min(deadlines) * 1000) if deadlines else win32event.INFINITE
                win32event.MsgWaitForMultipleObjects(
                    (self._wake,), False, timeout_ms, win32event.QS_ALLINPUT,
                )
        except Exception as exc:
            self.disabled_reason = str(exc)
            self._visible = False
            self._ready.set()
            logging.getLogger(__name__).warning("WFCS activity card could not render: %s", exc)
        finally:
            try:
                if trail is not None:
                    trail.close()
            finally:
                if card is not None:
                    card.close()


class _ActivityCard:
    """Draw the four-color rotating border from the user's HTML animation."""

    PERIOD_SECONDS = 3.0
    DISPLAY_SECONDS = 3.0
    FRAME_INTERVAL = 1 / 24
    STOPS = (
        (0, (217, 48, 37)),
        (75, (24, 128, 56)),
        (165, (26, 115, 232)),
        (255, (249, 171, 0)),
    )

    def __init__(self, user32: Any, set_affinity: Callable[[int, int], bool] | None) -> None:
        import win32api
        import win32con
        import win32gui

        self.api, self.con, self.gui = win32api, win32con, win32gui
        self.instance = win32api.GetModuleHandle(None)
        self.scale = 1.0
        self.thickness = 3
        self.class_name = f"AntigravityActivityBorder_{id(self):x}"
        self.hwnd = None
        self.bounds: tuple[int, int, int, int] | None = None
        self.started: float | None = None
        self.next_frame = 0.0
        self.angle = 0.0

        wc = win32gui.WNDCLASS()
        wc.hInstance = self.instance
        wc.lpszClassName = self.class_name
        wc.lpfnWndProc = self._window_proc
        win32gui.RegisterClass(wc)
        try:
            self.hwnd = win32gui.CreateWindowEx(
                win32con.WS_EX_LAYERED | win32con.WS_EX_TRANSPARENT
                | win32con.WS_EX_NOACTIVATE | win32con.WS_EX_TOOLWINDOW,
                self.class_name, "Antigravity Activity Animation", win32con.WS_POPUP,
                0, 0, 0, 0, 0, 0, self.instance, None,
            )
            win32gui.SetLayeredWindowAttributes(self.hwnd, 0, 255, win32con.LWA_ALPHA)
            user32.SetWindowDisplayAffinity.argtypes = [wintypes.HWND, wintypes.DWORD]
            user32.SetWindowDisplayAffinity.restype = wintypes.BOOL
            apply_affinity = set_affinity or user32.SetWindowDisplayAffinity
            if not apply_affinity(self.hwnd, WDA_EXCLUDEFROMCAPTURE):
                raise RuntimeError("Windows did not exclude the animation from capture.")
        except Exception:
            self.close()
            raise

    def render(
        self, bounds: tuple[int, int, int, int], scale: float, now: float
    ) -> None:
        if self.hwnd is None:
            return
        if self.started is None:
            self.started = now
        if bounds != self.bounds:
            left, top, right, bottom = bounds
            width, height = right - left, bottom - top
            self.thickness = max(1, round(8 * scale / 3))
            self.scale = scale
            diameter = max(2, round(26 * scale))
            if min(width, height) <= 2 * self.thickness:
                self.hide()
                return

            gui, con = self.gui, self.con
            region = gui.CreateRoundRectRgn(0, 0, width + 1, height + 1, diameter, diameter)
            try:
                gui.SetWindowRgn(self.hwnd, region, True)
                region = None  # Windows owns the region after SetWindowRgn succeeds.
            finally:
                if region is not None:
                    gui.DeleteObject(region)
            gui.SetWindowPos(
                self.hwnd, con.HWND_TOPMOST, left, top, width, height,
                con.SWP_NOACTIVATE | con.SWP_SHOWWINDOW,
            )
            self.bounds = bounds

        if now >= self.next_frame:
            self.angle = ((now - self.started) % self.PERIOD_SECONDS) * 360 / self.PERIOD_SECONDS
            self.gui.InvalidateRect(self.hwnd, None, False)
            self.gui.UpdateWindow(self.hwnd)
            self.next_frame = now + self.FRAME_INTERVAL

    def hide(self) -> None:
        if self.hwnd is not None and self.started is not None:
            self.gui.ShowWindow(self.hwnd, self.con.SW_HIDE)
        self.started = None
        self.bounds = None
        self.next_frame = 0.0

    def close(self) -> None:
        if self.hwnd is not None:
            self.gui.DestroyWindow(self.hwnd)
            self.hwnd = None
        self.gui.UnregisterClass(self.class_name, self.instance)

    def _window_proc(self, hwnd: int, message: int, wparam: int, lparam: int) -> int:
        gui, con = self.gui, self.con
        if message == con.WM_NCHITTEST:
            return con.HTTRANSPARENT
        if message != con.WM_PAINT:
            return gui.DefWindowProc(hwnd, message, wparam, lparam)

        dc, paint = gui.BeginPaint(hwnd)
        try:
            _, _, width, height = gui.GetClientRect(hwnd)
            center = width // 2, height // 2
            radius = math.hypot(width, height) * 2
            original_pen = gui.SelectObject(dc, gui.GetStockObject(con.NULL_PEN))
            try:
                for index, (start, color) in enumerate(self.STOPS):
                    end = self.STOPS[index + 1][0] if index + 1 < len(self.STOPS) else 360
                    points = [center]
                    for degrees in (start, (start + end) / 2, end):
                        angle = math.radians(degrees + self.angle)
                        points.append((
                            center[0] + round(math.sin(angle) * radius),
                            center[1] - round(math.cos(angle) * radius),
                        ))
                    brush = gui.CreateSolidBrush(self.api.RGB(*color))
                    old_brush = gui.SelectObject(dc, brush)
                    try:
                        gui.Polygon(dc, points)
                    finally:
                        gui.SelectObject(dc, old_brush)
                        gui.DeleteObject(brush)
                self._paint_text_panel(dc, width, height)
            finally:
                gui.SelectObject(dc, original_pen)
        finally:
            gui.EndPaint(hwnd, paint)
        return 0

    def _paint_text_panel(self, dc: int, width: int, height: int) -> None:
        gui, api, con = self.gui, self.api, self.con
        inset = self.thickness
        radius = max(2, round(20 * self.scale))
        background = gui.CreateSolidBrush(api.RGB(31, 25, 51))
        old_brush = gui.SelectObject(dc, background)
        try:
            gui.RoundRect(dc, inset, inset, width - inset, height - inset, radius, radius)
        finally:
            gui.SelectObject(dc, old_brush)
            gui.DeleteObject(background)

        gui.SetBkMode(dc, con.TRANSPARENT)
        phase = (1 - math.cos(math.radians(self.angle))) / 2
        title_color = api.RGB(round(255 - 29 * phase), round(255 - 40 * phase), 255)
        for label, top, bottom, size, color in (
            (TITLE, 7, 34, 16, title_color),
            (CANCEL_HINT, 34, 60, 16, api.RGB(225, 212, 255)),
        ):
            spec = gui.LOGFONT()
            spec.lfFaceName = "Segoe UI"
            spec.lfHeight = -round(size * self.scale)
            spec.lfWeight = 600
            font = gui.CreateFontIndirect(spec)
            old_font = gui.SelectObject(dc, font)
            try:
                gui.SetTextColor(dc, color)
                gui.DrawText(dc, label, -1, (
                    inset, round(top * self.scale), width - inset, round(bottom * self.scale),
                ), con.DT_SINGLELINE | con.DT_CENTER | con.DT_VCENTER)
            finally:
                gui.SelectObject(dc, old_font)
                gui.DeleteObject(font)
