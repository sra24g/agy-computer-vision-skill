"""Temporarily switch the Windows system cursor and restore it on pipe closure."""

from __future__ import annotations

import ctypes
import logging
import msvcrt
import subprocess
import sys
import time
from ctypes import wintypes
from pathlib import Path

import pywintypes
import win32pipe


class SystemCursor:
    def __init__(self, logger: logging.Logger) -> None:
        self.logger = logger
        self.process: subprocess.Popen[bytes] | None = None
        self.mode = b'S'
        self.available = True

    def set_mode(self, mode: bytes) -> None:
        if self.mode == mode or not self.available:
            return
        try:
            if self.process is None:
                self.process = subprocess.Popen(
                    [sys.executable, str(Path(__file__).resolve())],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    creationflags=subprocess.CREATE_NO_WINDOW,
                )
            assert self.process.stdin is not None and self.process.stdout is not None
            self.process.stdin.write(mode)
            self.process.stdin.flush()
            pipe = msvcrt.get_osfhandle(self.process.stdout.fileno())
            deadline = time.monotonic() + 0.8
            while not win32pipe.PeekNamedPipe(pipe, 0)[1]:
                if self.process.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError("The cursor worker did not reply.")
                time.sleep(0.01)
            if self.process.stdout.read(1) != b"1":
                raise RuntimeError("Windows did not change the system cursor.")
            self.mode = mode
        except (OSError, RuntimeError, pywintypes.error):
            self.available = False
            self.logger.warning("Could not change the system cursor.", exc_info=True)
            self.close()

    def close(self) -> None:
        process = self.process
        self.process = None
        self.mode = b'S'
        if process is None:
            return
        if process.stdin is not None:
            process.stdin.close()
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            self.logger.warning("The system pointer recovery process is still exiting.")
        finally:
            if process.stdout is not None:
                process.stdout.close()


# Standard Windows cursor roles including links, text, and resize handles.
_CURSOR_ROLES = (32512, 32513, 32514, 32515, 32516, 32642, 32643, 32644,
                 32645, 32646, 32648, 32649, 32650, 32651)
_SPI_SETCURSORS = 0x0057
_IMAGE_CURSOR = 2
_LR_LOADFROMFILE = 0x0010


def _run() -> int:
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    user32.LoadImageW.argtypes = [wintypes.HINSTANCE, wintypes.LPCWSTR, wintypes.UINT,
                                 ctypes.c_int, ctypes.c_int, wintypes.UINT]
    user32.LoadImageW.restype = wintypes.HANDLE
    user32.SetSystemCursor.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    user32.SetSystemCursor.restype = wintypes.BOOL
    user32.SystemParametersInfoW.argtypes = [wintypes.UINT, wintypes.UINT, ctypes.c_void_p, wintypes.UINT]
    user32.SystemParametersInfoW.restype = wintypes.BOOL

    mode = b"S"

    def restore() -> bool:
        if mode == b"P":
            return bool(user32.SystemParametersInfoW(_SPI_SETCURSORS, 0, None, 0))
        return True

    try:
        for requested in iter(lambda: sys.stdin.buffer.read(1), b""):
            if requested not in (b"P", b"S"):
                return 1
            success = restore()
            if success:
                mode = b"S"
                if requested == b"P":
                    mode = b"P"  # Restore even if only part of the cursor theme is replaced.
                    asset = str(Path(__file__).with_name("antigravity-pink.cur"))
                    for role in _CURSOR_ROLES:
                        cursor = user32.LoadImageW(None, asset, _IMAGE_CURSOR, 0, 0, _LR_LOADFROMFILE)
                        if not cursor or not user32.SetSystemCursor(cursor, role):
                            success = False
                            break
            sys.stdout.buffer.write(b"1" if success else b"0")
            sys.stdout.buffer.flush()
    finally:
        restore()
    return 0


if __name__ == "__main__":
    raise SystemExit(_run())
