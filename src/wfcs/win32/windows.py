"""Top-level window enumeration, DWM cloaking, PID lookup, and focus/hit-test helpers."""

from __future__ import annotations

import ctypes
import os
from ctypes import wintypes
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

import win32con
import win32gui
import win32process

from wfcs.models import RectModel, WindowInfo

if TYPE_CHECKING:
    from wfcs.security import SecurityPolicy

DWMWA_EXTENDED_FRAME_BOUNDS = 9
DWMWA_CLOAKED = 14
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
GA_ROOT = 2


class _RECT(ctypes.Structure):
    _fields_ = [
        ("left", ctypes.c_long),
        ("top", ctypes.c_long),
        ("right", ctypes.c_long),
        ("bottom", ctypes.c_long),
    ]


@dataclass(frozen=True, slots=True)
class WindowInspectResult:
    """WindowInfo bundled with resolved UWP hosted process metadata."""

    window: WindowInfo
    executable_path: str | None = None
    hosted_pid: int | None = None
    hosted_process_name: str | None = None


def is_window_cloaked(hwnd: int) -> bool:
    """Return True if DWM reports the window as cloaked (e.g., hidden UWP or other desktop)."""
    try:
        dwmapi = ctypes.windll.dwmapi
        cloaked = ctypes.c_int(0)
        hr = dwmapi.DwmGetWindowAttribute(
            wintypes.HWND(hwnd),
            DWMWA_CLOAKED,
            ctypes.byref(cloaked),
            ctypes.sizeof(cloaked),
        )
        return hr == 0 and cloaked.value != 0
    except Exception:
        return False


def get_capture_rect(hwnd: int) -> RectModel:
    """Return the Win32 bounds used by PrintWindow."""
    left, top, right, bottom = win32gui.GetWindowRect(hwnd)
    return RectModel.from_ltrb(left, top, right, bottom)


def get_window_rect(hwnd: int) -> RectModel:
    """Return extended DWM frame bounds when available, else GetWindowRect."""
    try:
        dwmapi = ctypes.windll.dwmapi
        rect = _RECT()
        hr = dwmapi.DwmGetWindowAttribute(
            wintypes.HWND(hwnd),
            DWMWA_EXTENDED_FRAME_BOUNDS,
            ctypes.byref(rect),
            ctypes.sizeof(rect),
        )
        if hr == 0 and rect.right > rect.left and rect.bottom > rect.top:
            return RectModel.from_ltrb(rect.left, rect.top, rect.right, rect.bottom)
    except Exception:
        pass

    try:
        return get_capture_rect(hwnd)
    except Exception:
        return RectModel.from_ltrb(0, 0, 0, 0)


def get_process_info(pid: int) -> tuple[str, str | None]:
    """Resolve (process_basename, executable_path) for a PID safely."""
    if pid <= 0:
        return ("", None)

    kernel32 = ctypes.windll.kernel32
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.QueryFullProcessImageNameW.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.LPWSTR,
        ctypes.POINTER(wintypes.DWORD),
    ]
    kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL

    handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if handle:
        try:
            buf_len = wintypes.DWORD(1024)
            buf = ctypes.create_unicode_buffer(1024)
            if kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(buf_len)):
                full_path = buf.value
                if full_path:
                    return (Path(full_path).name.lower(), full_path)
        except Exception:
            pass
        finally:
            kernel32.CloseHandle(handle)

    try:
        import win32api

        proc_handle = win32api.OpenProcess(
            win32con.PROCESS_QUERY_INFORMATION | win32con.PROCESS_VM_READ, False, pid
        )
        try:
            full_path = win32process.GetModuleFileNameEx(proc_handle, 0)
            if full_path:
                return (Path(full_path).name.lower(), full_path)
        finally:
            win32api.CloseHandle(proc_handle)
    except Exception:
        pass

    return ("", None)


def get_hosted_uwp_process(hwnd: int, parent_pid: int) -> tuple[int | None, str | None]:
    """Find the hosted CoreWindow child PID and executable name for an ApplicationFrameHost window."""
    candidates: list[tuple[int, str, str]] = []

    def _cb(child_hwnd: int, _param: object) -> bool:
        try:
            _, child_pid = win32process.GetWindowThreadProcessId(child_hwnd)
            if child_pid and child_pid != parent_pid:
                cls_name = win32gui.GetClassName(child_hwnd) or ""
                proc_name, _ = get_process_info(child_pid)
                if proc_name:
                    candidates.append((child_pid, proc_name, cls_name))
        except Exception:
            pass
        return True

    try:
        win32gui.EnumChildWindows(hwnd, _cb, None)
    except Exception:
        return (None, None)

    for child_pid, proc_name, cls_name in candidates:
        if cls_name == "Windows.UI.Core.CoreWindow":
            return (child_pid, proc_name)
    if candidates:
        return (candidates[0][0], candidates[0][1])
    return (None, None)


def inspect_window(
    hwnd: int,
    *,
    policy: SecurityPolicy | None = None,
    foreground_hwnd: int | None = None,
) -> WindowInspectResult | None:
    """Build WindowInfo and UWP hosted metadata for a single HWND."""
    if not hwnd or not win32gui.IsWindow(hwnd):
        return None
    try:
        _, pid = win32process.GetWindowThreadProcessId(hwnd)
        # GetWindowText sends WM_GETTEXT synchronously for in-process windows.
        # The WFCS activity card is an internal window, never a desktop target.
        if pid == os.getpid():
            return None
        title = win32gui.GetWindowText(hwnd) or ""
        process_name, exe_path = get_process_info(pid)
        rect = get_window_rect(hwnd)
        is_minimized = bool(win32gui.IsIconic(hwnd))
        placement = win32gui.GetWindowPlacement(hwnd)
        is_maximized = placement[1] == win32con.SW_SHOWMAXIMIZED
        is_visible = bool(win32gui.IsWindowVisible(hwnd)) and not is_window_cloaked(hwnd)
        if foreground_hwnd is None:
            foreground_hwnd = win32gui.GetForegroundWindow()
        is_foreground = hwnd == foreground_hwnd

        hosted_pid: int | None = None
        hosted_process_name: str | None = None
        if process_name == "applicationframehost.exe":
            hosted_pid, hosted_process_name = get_hosted_uwp_process(hwnd, pid)

        win = WindowInfo(
            hwnd=int(hwnd),
            title=title,
            process_name=process_name,
            pid=int(pid),
            rect=rect,
            is_foreground=is_foreground,
            is_minimized=is_minimized,
            is_maximized=is_maximized,
            is_visible=is_visible,
            is_allowed=False,
            is_blocked=False,
        )
        if policy is not None:
            win.is_blocked = policy.is_blocked_window(
                win, hosted_process_name=hosted_process_name
            )
            win.is_allowed = (not win.is_blocked) and policy.is_allowed_app(
                win.process_name, hosted_process_name=hosted_process_name
            )
        return WindowInspectResult(
            window=win,
            executable_path=exe_path,
            hosted_pid=hosted_pid,
            hosted_process_name=hosted_process_name,
        )
    except Exception:
        return None


def list_top_level_windows(
    *,
    policy: SecurityPolicy | None = None,
    include_invisible: bool = False,
) -> list[WindowInspectResult]:
    """Enumerate top-level windows with optional invisible filtering."""
    fg_hwnd = win32gui.GetForegroundWindow()
    results: list[WindowInspectResult] = []

    def _enum_cb(hwnd: int, _param: object) -> bool:
        if not include_invisible and not win32gui.IsWindowVisible(hwnd):
            return True
        inspected = inspect_window(hwnd, policy=policy, foreground_hwnd=fg_hwnd)
        if inspected is None:
            return True
        if not include_invisible:
            win = inspected.window
            if not win.is_visible:
                return True
            if not win.title and (win.rect.width <= 0 or win.rect.height <= 0):
                return True
        results.append(inspected)
        return True

    win32gui.EnumWindows(_enum_cb, None)
    return results


def get_foreground_window_info(
    *, policy: SecurityPolicy | None = None
) -> WindowInspectResult | None:
    """Return WindowInspectResult for the current foreground window."""
    hwnd = win32gui.GetForegroundWindow()
    if not hwnd:
        return None
    return inspect_window(hwnd, policy=policy, foreground_hwnd=hwnd)


def window_from_point(x: int, y: int) -> int | None:
    """Return the root top-level HWND directly beneath screen coordinates (x, y)."""
    user32 = ctypes.windll.user32
    user32.WindowFromPoint.argtypes = [wintypes.POINT]
    user32.WindowFromPoint.restype = wintypes.HWND
    user32.GetAncestor.argtypes = [wintypes.HWND, wintypes.UINT]
    user32.GetAncestor.restype = wintypes.HWND
    pt = wintypes.POINT(int(x), int(y))
    hwnd = user32.WindowFromPoint(pt)
    if not hwnd:
        return None
    root = user32.GetAncestor(hwnd, GA_ROOT)
    return int(root or hwnd)


def focus_window(hwnd: int) -> bool:
    """Bring a window to the foreground and verify it became foreground."""
    if not hwnd or not win32gui.IsWindow(hwnd):
        return False
    try:
        if win32gui.IsIconic(hwnd):
            win32gui.ShowWindow(hwnd, win32con.SW_RESTORE)
        fg_hwnd = win32gui.GetForegroundWindow()
        if fg_hwnd == hwnd:
            return True

        try:
            win32gui.SetForegroundWindow(hwnd)
        except Exception:
            pass

        if win32gui.GetForegroundWindow() == hwnd:
            return True

        # Attach thread input momentarily to transfer foreground activation cleanly.
        kernel32 = ctypes.windll.kernel32
        user32 = ctypes.windll.user32
        cur_tid = kernel32.GetCurrentThreadId()
        fg_tid = user32.GetWindowThreadProcessId(fg_hwnd, None) if fg_hwnd else 0
        attached = False
        try:
            if fg_tid and fg_tid != cur_tid:
                attached = bool(user32.AttachThreadInput(fg_tid, cur_tid, True))
            win32gui.BringWindowToTop(hwnd)
            win32gui.SetForegroundWindow(hwnd)
        finally:
            if attached:
                user32.AttachThreadInput(fg_tid, cur_tid, False)

        return win32gui.GetForegroundWindow() == hwnd
    except Exception:
        return False


def close_window(hwnd: int) -> bool:
    """Post WM_CLOSE to a window."""
    if not hwnd or not win32gui.IsWindow(hwnd):
        return False
    try:
        win32gui.PostMessage(hwnd, win32con.WM_CLOSE, 0, 0)
        return True
    except Exception:
        return False


def get_window_class_name(hwnd: int) -> str:
    """Return Win32 class name for an HWND."""
    try:
        return win32gui.GetClassName(hwnd) or ""
    except Exception:
        return ""
