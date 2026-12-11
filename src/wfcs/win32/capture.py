"""In-memory desktop (MSS) and targeted window (32-bit DIBSection PrintWindow) capture."""

from __future__ import annotations

import ctypes
import io
import threading
from ctypes import wintypes
from typing import Any, Callable, Literal

import mss
from PIL import Image

from wfcs.win32.windows import get_capture_rect

PW_RENDERFULLCONTENT = 0x00000002
BI_RGB = 0
DIB_RGB_COLORS = 0


class _BITMAPINFOHEADER(ctypes.Structure):
    _fields_ = [
        ("biSize", wintypes.DWORD),
        ("biWidth", wintypes.LONG),
        ("biHeight", wintypes.LONG),
        ("biPlanes", wintypes.WORD),
        ("biBitCount", wintypes.WORD),
        ("biCompression", wintypes.DWORD),
        ("biSizeImage", wintypes.DWORD),
        ("biXPelsPerMeter", wintypes.LONG),
        ("biYPelsPerMeter", wintypes.LONG),
        ("biClrUsed", wintypes.DWORD),
        ("biClrImportant", wintypes.DWORD),
    ]


class _BITMAPINFO(ctypes.Structure):
    _fields_ = [
        ("bmiHeader", _BITMAPINFOHEADER),
        ("bmiColors", wintypes.DWORD * 3),
    ]


def encode_image_in_memory(
    image: Image.Image,
    *,
    fmt: Literal["png", "jpeg"] = "png",
    max_width: int = 1280,
    max_height: int = 800,
    jpeg_quality: int = 85,
) -> tuple[bytes, str, int, int]:
    """Aspect-ratio-preserving downscale and in-memory encode (PNG or JPEG)."""
    work = image
    if work.width > max_width or work.height > max_height:
        scale = min(max_width / max(1, work.width), max_height / max(1, work.height))
        new_w = max(1, int(round(work.width * scale)))
        new_h = max(1, int(round(work.height * scale)))
        work = work.resize((new_w, new_h), Image.Resampling.LANCZOS)

    buf = io.BytesIO()
    if fmt == "jpeg":
        if work.mode != "RGB":
            work = work.convert("RGB")
        work.save(buf, format="JPEG", quality=jpeg_quality, optimize=True)
        mime_type = "image/jpeg"
    else:
        if work.mode not in ("RGB", "RGBA"):
            work = work.convert("RGB")
        work.save(buf, format="PNG", optimize=True)
        mime_type = "image/png"

    return (buf.getvalue(), mime_type, work.width, work.height)


def capture_desktop_image(
    monitor_index: int = 0,
    *,
    mss_factory: Callable[[], Any] | None = None,
) -> Image.Image:
    """Capture a monitor or virtual desktop in memory using MSS."""
    factory = mss_factory or mss.mss
    with factory() as sct:
        monitors = sct.monitors
        if monitor_index < 0 or monitor_index >= len(monitors):
            raise ValueError(
                f"Invalid monitor_index={monitor_index}; available range is 0..{len(monitors) - 1}."
            )
        grabbed = sct.grab(monitors[monitor_index])
        return Image.frombytes("RGB", grabbed.size, grabbed.bgra, "raw", "BGRX")


def _print_window_dib(hwnd: int) -> Image.Image:
    """Capture a window using a 32-bit top-down CreateDIBSection and PrintWindow."""
    rect = get_capture_rect(hwnd)
    width = rect.width
    height = rect.height
    if width <= 0 or height <= 0:
        raise ValueError(f"Window {hwnd} has non-positive dimensions ({width}x{height}).")

    user32 = ctypes.windll.user32
    gdi32 = ctypes.windll.gdi32

    user32.GetWindowDC.argtypes = [wintypes.HWND]
    user32.GetWindowDC.restype = wintypes.HDC
    user32.ReleaseDC.argtypes = [wintypes.HWND, wintypes.HDC]
    user32.ReleaseDC.restype = ctypes.c_int
    user32.PrintWindow.argtypes = [wintypes.HWND, wintypes.HDC, wintypes.UINT]
    user32.PrintWindow.restype = wintypes.BOOL

    gdi32.CreateCompatibleDC.argtypes = [wintypes.HDC]
    gdi32.CreateCompatibleDC.restype = wintypes.HDC
    gdi32.DeleteDC.argtypes = [wintypes.HDC]
    gdi32.DeleteDC.restype = wintypes.BOOL
    gdi32.CreateDIBSection.argtypes = [
        wintypes.HDC,
        ctypes.c_void_p,
        wintypes.UINT,
        ctypes.POINTER(ctypes.c_void_p),
        wintypes.HANDLE,
        wintypes.DWORD,
    ]
    gdi32.CreateDIBSection.restype = wintypes.HBITMAP
    gdi32.SelectObject.argtypes = [wintypes.HDC, wintypes.HGDIOBJ]
    gdi32.SelectObject.restype = wintypes.HGDIOBJ
    gdi32.DeleteObject.argtypes = [wintypes.HGDIOBJ]
    gdi32.DeleteObject.restype = wintypes.BOOL
    gdi32.GdiFlush.argtypes = []
    gdi32.GdiFlush.restype = wintypes.BOOL

    wnd_dc = user32.GetWindowDC(hwnd)
    if not wnd_dc:
        raise OSError(f"GetWindowDC failed for hwnd={hwnd}.")

    mem_dc = None
    hbmp = None
    old_obj = None
    try:
        mem_dc = gdi32.CreateCompatibleDC(wnd_dc)
        if not mem_dc:
            raise OSError("CreateCompatibleDC failed.")

        bmi = _BITMAPINFO()
        bmi.bmiHeader.biSize = ctypes.sizeof(_BITMAPINFOHEADER)
        bmi.bmiHeader.biWidth = width
        bmi.bmiHeader.biHeight = -height  # top-down DIB
        bmi.bmiHeader.biPlanes = 1
        bmi.bmiHeader.biBitCount = 32
        bmi.bmiHeader.biCompression = BI_RGB
        bmi.bmiHeader.biSizeImage = width * height * 4

        bits_ptr = ctypes.c_void_p()
        hbmp = gdi32.CreateDIBSection(
            mem_dc,
            ctypes.byref(bmi),
            DIB_RGB_COLORS,
            ctypes.byref(bits_ptr),
            None,
            0,
        )
        if not hbmp or not bits_ptr.value:
            raise OSError("CreateDIBSection failed.")

        old_obj = gdi32.SelectObject(mem_dc, hbmp)

        ok = user32.PrintWindow(hwnd, mem_dc, PW_RENDERFULLCONTENT)
        if not ok:
            ok = user32.PrintWindow(hwnd, mem_dc, 0)
        if not ok:
            raise RuntimeError(f"PrintWindow failed for hwnd={hwnd}.")

        gdi32.GdiFlush()
        raw = ctypes.string_at(bits_ptr.value, width * height * 4)
        return Image.frombytes("RGB", (width, height), raw, "raw", "BGRX")
    finally:
        if old_obj and mem_dc:
            try:
                gdi32.SelectObject(mem_dc, old_obj)
            except Exception:
                pass
        if hbmp:
            try:
                gdi32.DeleteObject(hbmp)
            except Exception:
                pass
        if mem_dc:
            try:
                gdi32.DeleteDC(mem_dc)
            except Exception:
                pass
        try:
            user32.ReleaseDC(hwnd, wnd_dc)
        except Exception:
            pass


def capture_window_printwindow(
    hwnd: int,
    *,
    timeout_seconds: float = 5.0,
    worker_fn: Callable[[int], Image.Image] | None = None,
) -> Image.Image:
    """Capture a window via PrintWindow inside a per-call cancellable worker thread.

    Never acquires a global lock across the timeout so a stalled GDI call cannot
    permanently deadlock subsequent captures. Never falls back to desktop capture.
    """
    fn = worker_fn or _print_window_dib
    done = threading.Event()
    result_box: dict[str, Any] = {}

    def _run() -> None:
        try:
            result_box["image"] = fn(hwnd)
        except BaseException as exc:
            result_box["error"] = exc
        finally:
            done.set()

    thread = threading.Thread(
        target=_run,
        name=f"wfcs-printwindow-{hwnd}",
        daemon=True,
    )
    thread.start()

    if not done.wait(timeout=max(0.05, float(timeout_seconds))):
        raise TimeoutError(
            f"PrintWindow timed out after {timeout_seconds:.2f}s for hwnd={hwnd}."
        )
    if "error" in result_box:
        raise result_box["error"]
    return result_box["image"]
