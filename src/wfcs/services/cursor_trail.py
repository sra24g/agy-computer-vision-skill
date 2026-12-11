"""Render WFCS mouse movements as a temporary, click-through neon trail."""

from __future__ import annotations

import ctypes
import math
import random
import struct
from collections import deque
from ctypes import wintypes
from dataclasses import dataclass
from functools import lru_cache

import win32api
import win32con
import win32gui
from PIL import Image, ImageDraw, ImageFilter

from wfcs.win32.dpi import get_virtual_screen_rect

Point = tuple[int, int]
Movement = tuple[Point, Point, float]
PALETTE = ("#ff4fa3", "#ff1493", "#c026d3", "#9333ea", "#6366f1", "#38bdf8")
FRAME_INTERVAL = 1 / 60
TRAIL_RADIUS = 192
LINE_LIFETIME = 2 / 3
GLOW_OPACITY = 0.5
GLOW_WIDTH = 0.7
PARTICLE_RADII = tuple(round(radius * GLOW_WIDTH * .7) for radius in (6, 10, 13, 17, 20))


@dataclass
class Particle:
    x: float
    y: float
    vx: float
    vy: float
    radius: int
    color: str
    born: float
    lifetime: float


@lru_cache(maxsize=5)
def _radial_mask(radius: int) -> Image.Image:
    size = radius * 2 + 1
    mask = Image.new("L", (size, size))
    mask.putdata([
        round(255 * max(0.0, min(1.0, (1 - math.hypot(x - radius, y - radius) / radius) / .75)))
        for y in range(size) for x in range(size)
    ])
    return mask


@lru_cache(maxsize=360)
def _particle_sprite(color: str, radius: int, opacity: int) -> Image.Image:
    mask = _radial_mask(radius)
    sprite = Image.new("RGBA", mask.size, color)
    sprite.putalpha(mask.point(lambda alpha: round(alpha * opacity / 18)))
    return sprite


class CursorTrail:
    def __init__(self) -> None:
        self._lines: deque[Movement] = deque(maxlen=80)
        self._particles: deque[Particle] = deque(maxlen=240)
        self._hwnd: int | None = None
        self._next_frame = 0.0
        self._visible = False
        self._anchor: Point = (0, 0)
        self._gdi = ctypes.WinDLL("gdi32", use_last_error=True)
        self._gdi.CreateDIBSection.argtypes = (
            wintypes.HDC, ctypes.c_void_p, wintypes.UINT, ctypes.POINTER(ctypes.c_void_p),
            wintypes.HANDLE, wintypes.DWORD,
        )
        self._gdi.CreateDIBSection.restype = wintypes.HBITMAP

    def add(self, start: Point, end: Point, now: float) -> None:
        self._anchor = end
        self._lines.append((start, end, now))
        dx, dy = end[0] - start[0], end[1] - start[1]
        steps = min(32, max(1, math.ceil(math.hypot(dx, dy) / 4)))
        for step in range(steps + 1):
            progress = step / steps
            self._particles.append(Particle(
                start[0] + dx * progress, start[1] + dy * progress,
                random.uniform(-1.25, 1.25), random.uniform(-1.25, 1.25),
                random.choice(PARTICLE_RADII), random.choice(PALETTE),
                now, 1 / (60 * random.uniform(.012, .027)),
            ))

    def render(self, now: float) -> bool:
        if not self._lines and not self._particles:
            self.clear()
            return False
        if now >= self._next_frame:
            self._next_frame = now + FRAME_INTERVAL
            frame = self._frame(now)
            if frame is not None:
                self._present(*frame)
            else:
                self._hide()
        return bool(self._lines or self._particles)

    def time_until_frame(self, now: float) -> float:
        return max(0.0, self._next_frame - now)

    def _frame(self, now: float) -> tuple[tuple[int, int], Image.Image] | None:
        while self._lines and now - self._lines[0][2] >= LINE_LIFETIME:
            self._lines.popleft()
        self._particles = deque(
            (p for p in self._particles if now - p.born < p.lifetime), maxlen=240,
        )
        points = [point for start, end, _ in self._lines for point in (start, end)]
        particles = []
        for p in self._particles:
            age = max(0, now - p.born)
            displacement = (1 - .97 ** (age * 60)) / .03
            x, y = round(p.x + p.vx * displacement), round(p.y + p.vy * displacement)
            particles.append((p, x, y, round(15 * (1 - age / p.lifetime))))
            points.append((x, y))
        if not points:
            return None

        screen = get_virtual_screen_rect()
        anchor_x, anchor_y = self._anchor
        # Bound the layered bitmap even after a long diagonal or cross-monitor jump.
        left = max(screen.left, anchor_x - TRAIL_RADIUS, min(x for x, _ in points) - 28)
        top = max(screen.top, anchor_y - TRAIL_RADIUS, min(y for _, y in points) - 28)
        right = min(screen.right, anchor_x + TRAIL_RADIUS + 1, max(x for x, _ in points) + 29)
        bottom = min(screen.bottom, anchor_y + TRAIL_RADIUS + 1, max(y for _, y in points) + 29)
        if right <= left or bottom <= top:
            return None

        size = (right - left, bottom - top)
        halo_mask = Image.new("L", size)
        halo_draw = ImageDraw.Draw(halo_mask)
        for start, end, born in self._lines:
            opacity = round(255 * min(1, 1 - (now - born) / LINE_LIFETIME))
            halo_draw.line(
                ((start[0] - left, start[1] - top), (end[0] - left, end[1] - top)),
                fill=opacity, width=round(11 * GLOW_WIDTH),
            )

        frame = Image.new("RGBA", size, "#d946ef")
        frame.putalpha(halo_mask.filter(ImageFilter.GaussianBlur(7 * GLOW_WIDTH)))
        for p, x, y, opacity in particles:
            if opacity > 0 and left - p.radius <= x < right + p.radius and top - p.radius <= y < bottom + p.radius:
                sprite = _particle_sprite(p.color, p.radius, opacity)
                frame.alpha_composite(sprite, (x - left - p.radius, y - top - p.radius))
        frame.putalpha(frame.getchannel("A").point(lambda value: round(value * GLOW_OPACITY)))
        return (left, top), frame

    def _present(self, position: Point, frame: Image.Image) -> None:
        if self._hwnd is None:
            self._hwnd = win32gui.CreateWindowEx(
                win32con.WS_EX_LAYERED | win32con.WS_EX_TRANSPARENT | win32con.WS_EX_NOACTIVATE
                | win32con.WS_EX_TOOLWINDOW | win32con.WS_EX_TOPMOST,
                "Static", "Antigravity Cursor Trail", win32con.WS_POPUP,
                0, 0, 0, 0, 0, 0, win32api.GetModuleHandle(None), None,
            )
        width, height = frame.size
        pixels = ctypes.c_void_p()
        info = struct.pack("<IiiHHIIiiII", 40, width, -height, 1, 32, 0, width * height * 4, 0, 0, 0, 0)
        bitmap = self._gdi.CreateDIBSection(None, info, 0, ctypes.byref(pixels), None, 0)
        if not bitmap:
            raise ctypes.WinError(ctypes.get_last_error())
        dc = None
        original = None
        try:
            red, green, blue, alpha = frame.convert("RGBa").split()
            bgra = Image.merge("RGBA", (blue, green, red, alpha)).tobytes()
            ctypes.memmove(pixels, bgra, len(bgra))
            dc = win32gui.CreateCompatibleDC(None)
            original = win32gui.SelectObject(dc, bitmap)
            win32gui.UpdateLayeredWindow(
                self._hwnd, None, position, frame.size, dc, (0, 0), 0, (0, 0, 255, 1), 2,
            )
            if not self._visible:
                win32gui.ShowWindow(self._hwnd, win32con.SW_SHOWNOACTIVATE)
                self._visible = True
        finally:
            if dc is not None:
                if original is not None:
                    win32gui.SelectObject(dc, original)
                win32gui.DeleteDC(dc)
            win32gui.DeleteObject(bitmap)

    def _hide(self) -> None:
        if self._visible:
            win32gui.ShowWindow(self._hwnd, win32con.SW_HIDE)
            self._visible = False

    def clear(self) -> None:
        self._lines.clear()
        self._particles.clear()
        self._next_frame = 0.0
        self._hide()

    def close(self) -> None:
        if self._hwnd is not None:
            win32gui.DestroyWindow(self._hwnd)
            self._hwnd = None
            self._visible = False

