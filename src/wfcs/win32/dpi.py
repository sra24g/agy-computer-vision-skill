"""Per-Monitor DPI Awareness V2 and monitor/work-area geometry helpers."""

from __future__ import annotations

import ctypes
from ctypes import wintypes
from dataclasses import dataclass

from wfcs.models import RectModel

DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = ctypes.c_void_p(-4)
SM_XVIRTUALSCREEN = 76
SM_YVIRTUALSCREEN = 77
SM_CXVIRTUALSCREEN = 78
SM_CYVIRTUALSCREEN = 79
MONITOR_DEFAULTTONEAREST = 2
MDT_EFFECTIVE_DPI = 0


class _RECT(ctypes.Structure):
    _fields_ = [
        ("left", ctypes.c_long),
        ("top", ctypes.c_long),
        ("right", ctypes.c_long),
        ("bottom", ctypes.c_long),
    ]


class _MONITORINFO(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD),
        ("rcMonitor", _RECT),
        ("rcWork", _RECT),
        ("dwFlags", wintypes.DWORD),
    ]


@dataclass(frozen=True, slots=True)
class MonitorGeometry:
    """Monitor bounds, work area, and DPI scale factor."""

    monitor_rect: RectModel
    work_rect: RectModel
    dpi_x: int
    dpi_y: int
    scale: float


def enable_per_monitor_dpi_awareness() -> str:
    """Enable Per-Monitor DPI Awareness V2 on the current Windows process."""
    try:
        user32 = ctypes.windll.user32
        if hasattr(user32, "SetProcessDpiAwarenessContext"):
            ok = user32.SetProcessDpiAwarenessContext(
                DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2
            )
            if ok:
                return "per_monitor_v2"
    except Exception:
        pass

    try:
        shcore = ctypes.windll.shcore
        # PROCESS_PER_MONITOR_DPI_AWARE = 2
        hr = shcore.SetProcessDpiAwareness(2)
        if hr == 0:
            return "per_monitor_v1"
    except Exception:
        pass

    try:
        user32 = ctypes.windll.user32
        if user32.SetProcessDPIAware():
            return "system_aware"
    except Exception:
        pass

    return "unchanged"


def get_virtual_screen_rect() -> RectModel:
    """Return virtual desktop bounding rectangle across all monitors."""
    user32 = ctypes.windll.user32
    left = int(user32.GetSystemMetrics(SM_XVIRTUALSCREEN))
    top = int(user32.GetSystemMetrics(SM_YVIRTUALSCREEN))
    width = max(1, int(user32.GetSystemMetrics(SM_CXVIRTUALSCREEN)))
    height = max(1, int(user32.GetSystemMetrics(SM_CYVIRTUALSCREEN)))
    return RectModel.from_ltrb(left, top, left + width, top + height)


def _query_monitor_geometry(hmonitor: int) -> MonitorGeometry:
    user32 = ctypes.windll.user32
    user32.GetMonitorInfoW.argtypes = [wintypes.HMONITOR, ctypes.POINTER(_MONITORINFO)]
    user32.GetMonitorInfoW.restype = wintypes.BOOL
    info = _MONITORINFO()
    info.cbSize = ctypes.sizeof(_MONITORINFO)
    if not user32.GetMonitorInfoW(hmonitor, ctypes.byref(info)):
        vrect = get_virtual_screen_rect()
        return MonitorGeometry(
            monitor_rect=vrect,
            work_rect=vrect,
            dpi_x=96,
            dpi_y=96,
            scale=1.0,
        )

    dpi_x = ctypes.c_uint(96)
    dpi_y = ctypes.c_uint(96)
    try:
        shcore = ctypes.windll.shcore
        hr = shcore.GetDpiForMonitor(
            hmonitor,
            MDT_EFFECTIVE_DPI,
            ctypes.byref(dpi_x),
            ctypes.byref(dpi_y),
        )
        if hr != 0:
            dpi_x.value = 96
            dpi_y.value = 96
    except Exception:
        dpi_x.value = 96
        dpi_y.value = 96

    m_rect = RectModel.from_ltrb(
        info.rcMonitor.left,
        info.rcMonitor.top,
        info.rcMonitor.right,
        info.rcMonitor.bottom,
    )
    w_rect = RectModel.from_ltrb(
        info.rcWork.left,
        info.rcWork.top,
        info.rcWork.right,
        info.rcWork.bottom,
    )
    return MonitorGeometry(
        monitor_rect=m_rect,
        work_rect=w_rect,
        dpi_x=int(dpi_x.value),
        dpi_y=int(dpi_y.value),
        scale=round(float(dpi_x.value) / 96.0, 4),
    )


def get_monitor_info_for_point(x: int, y: int) -> MonitorGeometry:
    """Return monitor geometry and scale for screen coordinates (x, y)."""
    user32 = ctypes.windll.user32
    user32.MonitorFromPoint.argtypes = [wintypes.POINT, wintypes.DWORD]
    user32.MonitorFromPoint.restype = wintypes.HMONITOR
    pt = wintypes.POINT(int(x), int(y))
    hmonitor = user32.MonitorFromPoint(pt, MONITOR_DEFAULTTONEAREST)
    return _query_monitor_geometry(hmonitor)


def get_monitor_info_for_window(hwnd: int | None = None) -> MonitorGeometry:
    """Return monitor geometry and scale for a window (or primary monitor)."""
    user32 = ctypes.windll.user32
    user32.MonitorFromWindow.argtypes = [wintypes.HWND, wintypes.DWORD]
    user32.MonitorFromWindow.restype = wintypes.HMONITOR
    user32.MonitorFromPoint.argtypes = [wintypes.POINT, wintypes.DWORD]
    user32.MonitorFromPoint.restype = wintypes.HMONITOR
    if hwnd:
        hmonitor = user32.MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST)
    else:
        hmonitor = user32.MonitorFromPoint(wintypes.POINT(0, 0), MONITOR_DEFAULTTONEAREST)
    return _query_monitor_geometry(hmonitor)
