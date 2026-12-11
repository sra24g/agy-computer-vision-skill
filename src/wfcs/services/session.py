"""Desktop session coordinator with MsgWaitForMultipleObjects WH_KEYBOARD_LL Esc hook."""

from __future__ import annotations

import ctypes
import threading
import time
from contextlib import contextmanager
from ctypes import wintypes
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Iterator

from wfcs.security import SecurityPolicy
from wfcs.services.overlay import StatusOverlay

WH_KEYBOARD_LL = 13
WM_KEYDOWN = 0x0100
WM_SYSKEYDOWN = 0x0104
VK_ESCAPE = 0x1B
PM_REMOVE = 0x0001
QS_ALLINPUT = 0x04FF
WAIT_OBJECT_0 = 0

LRESULT = ctypes.c_ssize_t
ULONG_PTR = ctypes.c_uint64 if ctypes.sizeof(ctypes.c_void_p) == 8 else ctypes.c_uint32


class KBDLLHOOKSTRUCT(ctypes.Structure):
    _fields_ = [
        ("vkCode", wintypes.DWORD),
        ("scanCode", wintypes.DWORD),
        ("flags", wintypes.DWORD),
        ("time", wintypes.DWORD),
        ("dwExtraInfo", ULONG_PTR),
    ]


class SessionAbortedError(RuntimeError):
    """Raised when an active action is aborted due to Esc / emergency stop."""


@dataclass(slots=True)
class SessionSnapshot:
    """Thread-safe snapshot of current desktop session state."""

    active: bool = False
    goal: str = ""
    current_action: str = ""
    started_at: str | None = None
    last_updated: str | None = None
    action_count: int = 0
    last_status: str = "idle"
    esc_hook_active: bool = False
    esc_triggered: bool = False
    overlay_enabled: bool = True
    overlay_disabled_reason: str | None = None
    history: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "active": self.active,
            "goal": self.goal,
            "current_action": self.current_action,
            "started_at": self.started_at,
            "last_updated": self.last_updated,
            "action_count": self.action_count,
            "last_status": self.last_status,
            "esc_hook_active": self.esc_hook_active,
            "esc_triggered": self.esc_triggered,
            "overlay_enabled": self.overlay_enabled,
            "overlay_disabled_reason": self.overlay_disabled_reason,
            "recent_actions": self.history[-10:],
        }


class DesktopSession:
    """Coordinates desktop operations, exclusive action lock, overlay, and Esc abort hook."""

    def __init__(
        self,
        policy: SecurityPolicy,
        *,
        overlay: StatusOverlay | None = None,
        enable_keyboard_hook: bool = True,
        headless: bool = False,
    ) -> None:
        self._policy = policy
        self._overlay = overlay or StatusOverlay(headless=headless)
        self._enable_keyboard_hook = enable_keyboard_hook and not headless

        self._state_lock = threading.Lock()
        self._op_lock = threading.Lock()
        self._abort_event = threading.Event()
        self._snapshot = SessionSnapshot(
            overlay_enabled=self._overlay.is_enabled,
            overlay_disabled_reason=self._overlay.disabled_reason,
        )

        # Configure explicit 64-bit safe ctypes signatures.
        user32 = ctypes.windll.user32
        kernel32 = ctypes.windll.kernel32
        kernel32.CreateEventW.argtypes = [
            ctypes.c_void_p,
            wintypes.BOOL,
            wintypes.BOOL,
            wintypes.LPCWSTR,
        ]
        kernel32.CreateEventW.restype = wintypes.HANDLE
        kernel32.SetEvent.argtypes = [wintypes.HANDLE]
        kernel32.SetEvent.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
        kernel32.GetModuleHandleW.restype = wintypes.HMODULE

        user32.SetWindowsHookExW.argtypes = [
            ctypes.c_int,
            ctypes.c_void_p,
            wintypes.HINSTANCE,
            wintypes.DWORD,
        ]
        user32.SetWindowsHookExW.restype = wintypes.HHOOK
        user32.UnhookWindowsHookEx.argtypes = [wintypes.HHOOK]
        user32.UnhookWindowsHookEx.restype = wintypes.BOOL
        user32.CallNextHookEx.argtypes = [
            wintypes.HHOOK,
            ctypes.c_int,
            wintypes.WPARAM,
            wintypes.LPARAM,
        ]
        user32.CallNextHookEx.restype = LRESULT
        user32.MsgWaitForMultipleObjects.argtypes = [
            wintypes.DWORD,
            ctypes.POINTER(wintypes.HANDLE),
            wintypes.BOOL,
            wintypes.DWORD,
            wintypes.DWORD,
        ]
        user32.MsgWaitForMultipleObjects.restype = wintypes.DWORD
        user32.PeekMessageW.argtypes = [
            ctypes.POINTER(wintypes.MSG),
            wintypes.HWND,
            wintypes.UINT,
            wintypes.UINT,
            wintypes.UINT,
        ]
        user32.PeekMessageW.restype = wintypes.BOOL
        user32.TranslateMessage.argtypes = [ctypes.POINTER(wintypes.MSG)]
        user32.TranslateMessage.restype = wintypes.BOOL
        user32.DispatchMessageW.argtypes = [ctypes.POINTER(wintypes.MSG)]
        user32.DispatchMessageW.restype = LRESULT

        self._hook_thread: threading.Thread | None = None
        self._hook_ready = threading.Event()
        self._hook_stop_handle: int | None = None
        self._hook_handle: int | None = None
        self._on_esc_callbacks: list[Callable[[], None]] = []

    @property
    def overlay(self) -> StatusOverlay:
        return self._overlay

    def register_esc_callback(self, callback: Callable[[], None]) -> None:
        with self._state_lock:
            self._on_esc_callbacks.append(callback)

    def start(self, goal: str = "Desktop task") -> dict[str, Any]:
        """Start an active desktop session, Esc keyboard hook, and capture-excluded activity card."""
        now = datetime.now(timezone.utc).isoformat()
        with self._state_lock:
            self._abort_event.clear()
            self._snapshot.active = True
            self._snapshot.goal = goal.strip() or "Desktop task"
            self._snapshot.current_action = "session_started"
            self._snapshot.started_at = now
            self._snapshot.last_updated = now
            self._snapshot.last_status = "active"
            self._snapshot.esc_triggered = False

        if self._enable_keyboard_hook:
            self._ensure_hook_thread()

        if not self.is_aborted():
            self._overlay.show()
            if self.is_aborted():
                self._overlay.hide()
        with self._state_lock:
            self._snapshot.overlay_enabled = self._overlay.is_enabled
            self._snapshot.overlay_disabled_reason = self._overlay.disabled_reason
            return self._snapshot.to_dict()

    def finish(self, summary: str = "Session finished") -> dict[str, Any]:
        """Finish the active session, hide overlay immediately, and stop Esc hook."""
        self._overlay.hide()
        self._stop_hook_thread()
        now = datetime.now(timezone.utc).isoformat()
        with self._state_lock:
            self._snapshot.active = False
            self._snapshot.current_action = summary
            self._snapshot.last_updated = now
            self._snapshot.last_status = "finished"
            self._snapshot.esc_hook_active = False
            return self._snapshot.to_dict()

    def shutdown(self) -> None:
        """Cleanly release hook thread and overlay window on server shutdown."""
        self._stop_hook_thread()
        self._overlay.close()

    def is_aborted(self) -> bool:
        return self._abort_event.is_set() or self._policy.is_emergency_stopped()

    def check_not_aborted(self) -> None:
        """Raise SessionAbortedError if Esc or emergency stop was triggered."""
        if self.is_aborted():
            raise SessionAbortedError(
                "Operation aborted because emergency stop / Esc was triggered."
            )

    def trigger_esc_abort(self, reason: str = "Physical Esc key pressed") -> None:
        """Handle Esc keypress: latch emergency stop, set abort event, hide overlay."""
        self._policy.trigger_emergency_stop(reason)
        self._abort_event.set()
        self._overlay.hide()
        now = datetime.now(timezone.utc).isoformat()
        callbacks: list[Callable[[], None]] = []
        with self._state_lock:
            self._snapshot.esc_triggered = True
            self._snapshot.last_status = "emergency_stopped"
            self._snapshot.last_updated = now
            self._snapshot.current_action = "emergency_stop"
            callbacks = list(self._on_esc_callbacks)
        for cb in callbacks:
            try:
                cb()
            except Exception:
                pass

    def clear_abort_state(self) -> None:
        """Reset in-memory abort event after emergency stop is explicitly cleared."""
        self._abort_event.clear()
        with self._state_lock:
            self._snapshot.esc_triggered = False
            if not self._snapshot.active:
                self._snapshot.last_status = "idle"

    def record_action(
        self,
        action: str,
        *,
        status: str,
        verified: bool,
        elapsed_ms: int,
        message: str,
    ) -> None:
        """Update live session state for MCP App activity panel."""
        now = datetime.now(timezone.utc).isoformat()
        with self._state_lock:
            self._snapshot.action_count += 1
            self._snapshot.current_action = action
            self._snapshot.last_status = status
            self._snapshot.last_updated = now
            self._snapshot.history.append(
                {
                    "action": action,
                    "status": status,
                    "verified": verified,
                    "elapsed_ms": elapsed_ms,
                    "message": message[:160],
                    "at": now,
                }
            )
            if len(self._snapshot.history) > 50:
                self._snapshot.history = self._snapshot.history[-50:]

    def get_snapshot(self) -> dict[str, Any]:
        with self._state_lock:
            self._snapshot.overlay_enabled = self._overlay.is_enabled
            self._snapshot.overlay_disabled_reason = self._overlay.disabled_reason
            data = self._snapshot.to_dict()
            data["emergency_stop"] = self._policy.is_emergency_stopped()
            return data

    @contextmanager
    def operation_scope(
        self,
        action: str,
        *,
        acquire_lock: bool = True,
        timeout_seconds: float = 5.0,
    ) -> Iterator[None]:
        """Serialize interactive operations and show overlay briefly while active."""
        acquired = False
        if acquire_lock:
            acquired = self._op_lock.acquire(timeout=max(0.1, timeout_seconds))
            if not acquired:
                raise TimeoutError(
                    f"Timed out waiting for active desktop operation lock ({action})."
                )
        standalone = acquired and not self._snapshot.active
        try:
            self.check_not_aborted()
            if standalone:
                if self._enable_keyboard_hook:
                    self._ensure_hook_thread()
                self._overlay.show()
                self.check_not_aborted()
            yield
        finally:
            if standalone and not self._snapshot.active:
                self._overlay.hide()
                self._stop_hook_thread()
            if acquired:
                self._op_lock.release()

    def handle_ll_key_event(self, wparam: int, vk_code: int) -> None:
        """Process a low-level keyboard hook event without blocking the hook chain."""
        if wparam in (WM_KEYDOWN, WM_SYSKEYDOWN) and vk_code == VK_ESCAPE:
            threading.Thread(
                target=self.trigger_esc_abort,
                args=("Physical Esc key pressed",),
                name="wfcs-esc-trigger",
                daemon=True,
            ).start()

    def _ensure_hook_thread(self) -> None:
        with self._state_lock:
            if self._hook_thread is not None and self._hook_thread.is_alive():
                return
            self._hook_ready.clear()
            kernel32 = ctypes.windll.kernel32
            self._hook_stop_handle = kernel32.CreateEventW(None, True, False, None)
            self._hook_thread = threading.Thread(
                target=self._run_hook_message_loop,
                name="wfcs-esc-hook",
                daemon=True,
            )
            self._hook_thread.start()
        self._hook_ready.wait(timeout=1.5)

    def _stop_hook_thread(self) -> None:
        with self._state_lock:
            stop_handle = self._hook_stop_handle
            thread = self._hook_thread
        if stop_handle:
            try:
                ctypes.windll.kernel32.SetEvent(stop_handle)
            except Exception:
                pass
        if thread and thread.is_alive():
            thread.join(timeout=1.5)
        with self._state_lock:
            if self._hook_stop_handle:
                try:
                    ctypes.windll.kernel32.CloseHandle(self._hook_stop_handle)
                except Exception:
                    pass
                self._hook_stop_handle = None
            self._hook_thread = None
            self._snapshot.esc_hook_active = False

    def _run_hook_message_loop(self) -> None:
        """Install WH_KEYBOARD_LL and pump messages via MsgWaitForMultipleObjects."""
        user32 = ctypes.windll.user32
        kernel32 = ctypes.windll.kernel32
        hook_proc_type = ctypes.WINFUNCTYPE(
            LRESULT,
            ctypes.c_int,
            wintypes.WPARAM,
            wintypes.LPARAM,
        )

        def _low_level_keyboard_proc(n_code: int, wparam: int, lparam: int) -> int:
            if n_code >= 0 and lparam:
                kb = ctypes.cast(lparam, ctypes.POINTER(KBDLLHOOKSTRUCT)).contents
                if not kb.flags & 0x10:  # LLKHF_INJECTED
                    self.handle_ll_key_event(int(wparam), int(kb.vkCode))
            return int(user32.CallNextHookEx(self._hook_handle, n_code, wparam, lparam))

        cb = hook_proc_type(_low_level_keyboard_proc)
        hmod = kernel32.GetModuleHandleW(None)
        hook = user32.SetWindowsHookExW(
            WH_KEYBOARD_LL,
            ctypes.cast(cb, ctypes.c_void_p),
            hmod,
            0,
        )
        self._hook_handle = hook

        with self._state_lock:
            self._snapshot.esc_hook_active = bool(hook)
        self._hook_ready.set()

        if not hook:
            return

        stop_handle = self._hook_stop_handle
        handles = (wintypes.HANDLE * 1)(stop_handle) if stop_handle else None
        msg = wintypes.MSG()
        try:
            while True:
                if handles is not None:
                    res = user32.MsgWaitForMultipleObjects(
                        1, handles, False, 5000, QS_ALLINPUT
                    )
                else:
                    res = user32.MsgWaitForMultipleObjects(
                        0, None, False, 5000, QS_ALLINPUT
                    )
                if res == WAIT_OBJECT_0 and handles is not None:
                    break
                if res == 0xFFFFFFFF:
                    break
                while user32.PeekMessageW(ctypes.byref(msg), None, 0, 0, PM_REMOVE):
                    if msg.message == 0x0012:  # WM_QUIT
                        return
                    user32.TranslateMessage(ctypes.byref(msg))
                    user32.DispatchMessageW(ctypes.byref(msg))
        finally:
            if self._hook_handle:
                try:
                    user32.UnhookWindowsHookEx(self._hook_handle)
                except Exception:
                    pass
                self._hook_handle = None
            with self._state_lock:
                self._snapshot.esc_hook_active = False
