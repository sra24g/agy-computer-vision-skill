"""Direct Win32 SendInput keyboard/mouse automation with corner failsafe and TOCTOU guards."""

from __future__ import annotations

import ctypes
import struct
import time
from ctypes import wintypes
from typing import Callable

from wfcs.security import normalize_key_name

INPUT_MOUSE = 0
INPUT_KEYBOARD = 1

MOUSEEVENTF_MOVE = 0x0001
MOUSEEVENTF_LEFTDOWN = 0x0002
MOUSEEVENTF_LEFTUP = 0x0004
MOUSEEVENTF_RIGHTDOWN = 0x0008
MOUSEEVENTF_RIGHTUP = 0x0010
MOUSEEVENTF_MIDDLEDOWN = 0x0020
MOUSEEVENTF_MIDDLEUP = 0x0040
MOUSEEVENTF_WHEEL = 0x0800
MOUSEEVENTF_HWHEEL = 0x1000
MOUSEEVENTF_VIRTUALDESK = 0x4000
MOUSEEVENTF_ABSOLUTE = 0x8000

KEYEVENTF_EXTENDEDKEY = 0x0001
KEYEVENTF_KEYUP = 0x0002
KEYEVENTF_UNICODE = 0x0004

WHEEL_DELTA = 120

SM_XVIRTUALSCREEN = 76
SM_YVIRTUALSCREEN = 77
SM_CXVIRTUALSCREEN = 78
SM_CYVIRTUALSCREEN = 79

ULONG_PTR = ctypes.c_uint64 if ctypes.sizeof(ctypes.c_void_p) == 8 else ctypes.c_uint32


class MOUSEINPUT(ctypes.Structure):
    _fields_ = [
        ("dx", wintypes.LONG),
        ("dy", wintypes.LONG),
        ("mouseData", wintypes.DWORD),
        ("dwFlags", wintypes.DWORD),
        ("time", wintypes.DWORD),
        ("dwExtraInfo", ULONG_PTR),
    ]


class KEYBDINPUT(ctypes.Structure):
    _fields_ = [
        ("wVk", wintypes.WORD),
        ("wScan", wintypes.WORD),
        ("dwFlags", wintypes.DWORD),
        ("time", wintypes.DWORD),
        ("dwExtraInfo", ULONG_PTR),
    ]


class HARDWAREINPUT(ctypes.Structure):
    _fields_ = [
        ("uMsg", wintypes.DWORD),
        ("wParamL", wintypes.WORD),
        ("wParamH", wintypes.WORD),
    ]


class _INPUT_UNION(ctypes.Union):
    _fields_ = [
        ("mi", MOUSEINPUT),
        ("ki", KEYBDINPUT),
        ("hi", HARDWAREINPUT),
    ]


class INPUT(ctypes.Structure):
    _anonymous_ = ("union",)
    _fields_ = [
        ("type", wintypes.DWORD),
        ("union", _INPUT_UNION),
    ]


class CornerFailsafeError(RuntimeError):
    """Raised when cursor enters the top-left (0, 0) failsafe corner."""


class InputAbortedError(RuntimeError):
    """Raised when an input sequence is aborted (e.g. Esc stop or TOCTOU failure)."""


VK_MAP: dict[str, int] = {
    "backspace": 0x08,
    "tab": 0x09,
    "clear": 0x0C,
    "enter": 0x0D,
    "shift": 0x10,
    "lshift": 0xA0,
    "rshift": 0xA1,
    "ctrl": 0x11,
    "lctrl": 0xA2,
    "rctrl": 0xA3,
    "alt": 0x12,
    "lalt": 0xA4,
    "ralt": 0xA5,
    "pause": 0x13,
    "capslock": 0x14,
    "esc": 0x1B,
    "space": 0x20,
    "pageup": 0x21,
    "pgup": 0x21,
    "pagedown": 0x22,
    "pgdn": 0x22,
    "end": 0x23,
    "home": 0x24,
    "left": 0x25,
    "up": 0x26,
    "right": 0x27,
    "down": 0x28,
    "printscreen": 0x2C,
    "prtsc": 0x2C,
    "insert": 0x2D,
    "ins": 0x2D,
    "delete": 0x2E,
    "win": 0x5B,
    "lwin": 0x5B,
    "rwin": 0x5C,
    "apps": 0x5D,
    "num0": 0x60,
    "num1": 0x61,
    "num2": 0x62,
    "num3": 0x63,
    "num4": 0x64,
    "num5": 0x65,
    "num6": 0x66,
    "num7": 0x67,
    "num8": 0x68,
    "num9": 0x69,
    "multiply": 0x6A,
    "add": 0x6B,
    "subtract": 0x6D,
    "decimal": 0x6E,
    "divide": 0x6F,
    "numlock": 0x90,
    "scrolllock": 0x91,
    ";": 0xBA,
    "semicolon": 0xBA,
    "=": 0xBB,
    "equal": 0xBB,
    ",": 0xBC,
    "comma": 0xBC,
    "-": 0xBD,
    "minus": 0xBD,
    ".": 0xBE,
    "period": 0xBE,
    "/": 0xBF,
    "slash": 0xBF,
    "`": 0xC0,
    "grave": 0xC0,
    "[": 0xDB,
    "\\ ": 0xDC,
    "\\": 0xDC,
    "]": 0xDD,
    "'": 0xDE,
}

for _i in range(1, 25):
    VK_MAP[f"f{_i}"] = 0x6F + _i
for _ch in "abcdefghijklmnopqrstuvwxyz":
    VK_MAP[_ch] = ord(_ch.upper())
for _d in "0123456789":
    VK_MAP[_d] = ord(_d)

EXTENDED_VKS: frozenset[int] = frozenset(
    {
        0x21,  # PageUp
        0x22,  # PageDown
        0x23,  # End
        0x24,  # Home
        0x25,  # Left
        0x26,  # Up
        0x27,  # Right
        0x28,  # Down
        0x2C,  # PrintScreen
        0x2D,  # Insert
        0x2E,  # Delete
        0x5B,  # LWin
        0x5C,  # RWin
        0x5D,  # Apps
        0x6F,  # Divide
        0x90,  # NumLock
        0xA3,  # RControl
        0xA5,  # RMenu
    }
)


def resolve_vk(key: str) -> int:
    """Resolve a key name to a Windows virtual-key code."""
    raw = key.strip()
    if not raw:
        raise ValueError("Key name must not be empty.")
    lowered = raw.lower()
    if lowered in VK_MAP:
        return VK_MAP[lowered]
    canonical = normalize_key_name(raw)
    if canonical in VK_MAP:
        return VK_MAP[canonical]
    raise ValueError(f"Unsupported key name: {key!r}")


def get_cursor_pos() -> tuple[int, int]:
    """Return current screen cursor position (x, y) in physical pixels."""
    pt = wintypes.POINT()
    if not ctypes.windll.user32.GetCursorPos(ctypes.byref(pt)):
        raise OSError("GetCursorPos failed.")
    return (int(pt.x), int(pt.y))


def get_virtual_screen_bounds() -> tuple[int, int, int, int]:
    """Return (left, top, width, height) of the virtual screen."""
    user32 = ctypes.windll.user32
    left = int(user32.GetSystemMetrics(SM_XVIRTUALSCREEN))
    top = int(user32.GetSystemMetrics(SM_YVIRTUALSCREEN))
    width = max(1, int(user32.GetSystemMetrics(SM_CXVIRTUALSCREEN)))
    height = max(1, int(user32.GetSystemMetrics(SM_CYVIRTUALSCREEN)))
    return (left, top, width, height)


def to_absolute_virtual_coords(
    x: int, y: int, bounds: tuple[int, int, int, int] | None = None
) -> tuple[int, int]:
    """Convert pixel (x, y) to SendInput 0..65535 virtual-desktop absolute units."""
    vleft, vtop, vwidth, vheight = bounds or get_virtual_screen_bounds()
    norm_x = ((2 * (x - vleft) + 1) * 32768) // vwidth
    norm_y = ((2 * (y - vtop) + 1) * 32768) // vheight
    norm_x = max(0, min(65535, norm_x))
    norm_y = max(0, min(65535, norm_y))
    return (norm_x, norm_y)


def send_inputs(inputs: list[INPUT]) -> int:
    """Dispatch a batch of INPUT structs via Win32 SendInput."""
    if not inputs:
        return 0
    arr = (INPUT * len(inputs))(*inputs)
    sent = int(ctypes.windll.user32.SendInput(len(inputs), arr, ctypes.sizeof(INPUT)))
    if sent != len(inputs):
        err = ctypes.GetLastError()
        raise OSError(f"SendInput sent {sent}/{len(inputs)} events (winerr={err}).")
    return sent


def check_corner_failsafe(
    enabled: bool = True,
    *,
    on_trigger: Callable[[], None] | None = None,
    cursor_fn: Callable[[], tuple[int, int]] | None = None,
) -> None:
    """Check whether cursor is at top-left (0, 0) failsafe corner and latch stop."""
    if not enabled:
        return
    get_pos = cursor_fn or get_cursor_pos
    cx, cy = get_pos()
    if 0 <= cx <= 1 and 0 <= cy <= 1:
        if on_trigger is not None:
            on_trigger()
        raise CornerFailsafeError(
            f"Corner failsafe triggered at cursor ({cx}, {cy})."
        )


def _mouse_event_input(
    flags: int, *, dx: int = 0, dy: int = 0, mouse_data: int = 0
) -> INPUT:
    return INPUT(
        type=INPUT_MOUSE,
        mi=MOUSEINPUT(
            dx=dx,
            dy=dy,
            mouseData=mouse_data & 0xFFFFFFFF,
            dwFlags=flags,
            time=0,
            dwExtraInfo=0,
        ),
    )


def _vk_input(vk: int, *, key_up: bool = False) -> INPUT:
    flags = KEYEVENTF_KEYUP if key_up else 0
    if vk in EXTENDED_VKS:
        flags |= KEYEVENTF_EXTENDEDKEY
    return INPUT(
        type=INPUT_KEYBOARD,
        ki=KEYBDINPUT(
            wVk=vk,
            wScan=0,
            dwFlags=flags,
            time=0,
            dwExtraInfo=0,
        ),
    )


def _unicode_unit_inputs(code_unit: int) -> tuple[INPUT, INPUT]:
    down = INPUT(
        type=INPUT_KEYBOARD,
        ki=KEYBDINPUT(
            wVk=0,
            wScan=code_unit,
            dwFlags=KEYEVENTF_UNICODE,
            time=0,
            dwExtraInfo=0,
        ),
    )
    up = INPUT(
        type=INPUT_KEYBOARD,
        ki=KEYBDINPUT(
            wVk=0,
            wScan=code_unit,
            dwFlags=KEYEVENTF_UNICODE | KEYEVENTF_KEYUP,
            time=0,
            dwExtraInfo=0,
        ),
    )
    return (down, up)


class Win32InputDriver:
    """Testable Win32 SendInput driver with corner failsafe and guaranteed release."""

    def __init__(
        self,
        *,
        send_fn: Callable[[list[INPUT]], int] | None = None,
        cursor_fn: Callable[[], tuple[int, int]] | None = None,
        bounds_fn: Callable[[], tuple[int, int, int, int]] | None = None,
        sleep_fn: Callable[[float], None] | None = None,
        on_mouse_move: Callable[[tuple[int, int], tuple[int, int]], None] | None = None,
    ) -> None:
        self._send = send_fn or send_inputs
        self._cursor = cursor_fn or get_cursor_pos
        self._bounds = bounds_fn or get_virtual_screen_bounds
        self._sleep = sleep_fn or time.sleep
        self._on_mouse_move = on_mouse_move

    def _guard(
        self,
        *,
        corner_failsafe: bool,
        on_failsafe: Callable[[], None] | None,
        abort_check: Callable[[], None] | None,
    ) -> None:
        if abort_check is not None:
            abort_check()
        check_corner_failsafe(
            corner_failsafe, on_trigger=on_failsafe, cursor_fn=self._cursor
        )

    def move_mouse(
        self,
        x: int,
        y: int,
        *,
        steps: int = 1,
        duration_seconds: float = 0.0,
        corner_failsafe: bool = True,
        on_failsafe: Callable[[], None] | None = None,
        abort_check: Callable[[], None] | None = None,
    ) -> None:
        """Move mouse cursor to (x, y), optionally interpolating across steps."""
        self._guard(
            corner_failsafe=corner_failsafe,
            on_failsafe=on_failsafe,
            abort_check=abort_check,
        )
        bounds = self._bounds()
        steps = max(1, int(steps))
        if steps == 1 or duration_seconds <= 0.0:
            previous = self._cursor() if self._on_mouse_move is not None else (x, y)
            self._send_mouse_move(previous, (x, y), bounds)
            return

        start_x, start_y = previous = self._cursor()
        step_delay = duration_seconds / steps
        for idx in range(1, steps + 1):
            self._guard(
                corner_failsafe=corner_failsafe,
                on_failsafe=on_failsafe,
                abort_check=abort_check,
            )
            t = idx / steps
            t = t * t * (3 - 2 * t)
            ix = int(round(start_x + (x - start_x) * t))
            iy = int(round(start_y + (y - start_y) * t))
            destination = (ix, iy)
            self._send_mouse_move(previous, destination, bounds)
            previous = destination
            if idx < steps and step_delay > 0:
                self._sleep(step_delay)

    def _send_mouse_move(
        self, previous: tuple[int, int], destination: tuple[int, int],
        bounds: tuple[int, int, int, int],
    ) -> None:
        ax, ay = to_absolute_virtual_coords(*destination, bounds)
        self._send([
            _mouse_event_input(
                MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
                dx=ax,
                dy=ay,
            )
        ])
        if self._on_mouse_move is not None:
            self._on_mouse_move(previous, destination)

    def click(
        self,
        x: int,
        y: int,
        *,
        button: str = "left",
        clicks: int = 1,
        corner_failsafe: bool = True,
        on_failsafe: Callable[[], None] | None = None,
        abort_check: Callable[[], None] | None = None,
        pre_input_verify: Callable[[], None] | None = None,
    ) -> None:
        """Verify target/foreground, move to (x, y), re-verify, and click."""
        if pre_input_verify is not None:
            pre_input_verify()
        start_x, start_y = self._cursor()
        distance = max(abs(x - start_x), abs(y - start_y))
        duration = min(0.18, max(0.06, distance / 2200)) if distance >= 12 else 0.0
        self.move_mouse(
            x,
            y,
            steps=max(1, round(duration * 60)),
            duration_seconds=duration,
            corner_failsafe=corner_failsafe,
            on_failsafe=on_failsafe,
            abort_check=abort_check,
        )
        self._guard(
            corner_failsafe=corner_failsafe,
            on_failsafe=on_failsafe,
            abort_check=abort_check,
        )
        if pre_input_verify is not None:
            pre_input_verify()
        if self._cursor() != (x, y):
            raise InputAbortedError("Cursor moved away from the target before clicking.")

        btn = button.lower()
        if btn == "right":
            down_flag, up_flag = MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP
        elif btn == "middle":
            down_flag, up_flag = MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP
        else:
            down_flag, up_flag = MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP

        events: list[INPUT] = []
        for _ in range(max(1, int(clicks))):
            events.append(_mouse_event_input(down_flag))
            events.append(_mouse_event_input(up_flag))
        self._send(events)

    def drag(
        self,
        start_x: int,
        start_y: int,
        end_x: int,
        end_y: int,
        *,
        button: str = "left",
        duration_seconds: float = 0.15,
        steps: int = 10,
        corner_failsafe: bool = True,
        on_failsafe: Callable[[], None] | None = None,
        abort_check: Callable[[], None] | None = None,
        pre_input_verify: Callable[[], None] | None = None,
    ) -> None:
        """Drag from (start_x, start_y) to (end_x, end_y), always releasing button in finally."""
        btn = button.lower()
        if btn == "right":
            down_flag, up_flag = MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP
        elif btn == "middle":
            down_flag, up_flag = MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP
        else:
            down_flag, up_flag = MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP

        if pre_input_verify is not None:
            pre_input_verify()
        self.move_mouse(
            start_x,
            start_y,
            corner_failsafe=corner_failsafe,
            on_failsafe=on_failsafe,
            abort_check=abort_check,
        )
        self._guard(
            corner_failsafe=corner_failsafe,
            on_failsafe=on_failsafe,
            abort_check=abort_check,
        )
        if pre_input_verify is not None:
            pre_input_verify()

        button_held = False
        try:
            self._send([_mouse_event_input(down_flag)])
            button_held = True
            self.move_mouse(
                end_x,
                end_y,
                steps=max(2, steps),
                duration_seconds=max(0.01, duration_seconds),
                corner_failsafe=corner_failsafe,
                on_failsafe=on_failsafe,
                abort_check=abort_check,
            )
        finally:
            if button_held:
                try:
                    self._send([_mouse_event_input(up_flag)])
                except Exception:
                    pass

    def scroll(
        self,
        clicks: int,
        *,
        horizontal: bool = False,
        x: int | None = None,
        y: int | None = None,
        corner_failsafe: bool = True,
        on_failsafe: Callable[[], None] | None = None,
        abort_check: Callable[[], None] | None = None,
        pre_input_verify: Callable[[], None] | None = None,
    ) -> None:
        """Scroll vertically or horizontally via MOUSEEVENTF_WHEEL / HWHEEL."""
        if x is not None and y is not None:
            self.move_mouse(
                x,
                y,
                corner_failsafe=corner_failsafe,
                on_failsafe=on_failsafe,
                abort_check=abort_check,
            )
        self._guard(
            corner_failsafe=corner_failsafe,
            on_failsafe=on_failsafe,
            abort_check=abort_check,
        )
        if pre_input_verify is not None:
            pre_input_verify()
        flag = MOUSEEVENTF_HWHEEL if horizontal else MOUSEEVENTF_WHEEL
        delta = int(clicks) * WHEEL_DELTA
        self._send([_mouse_event_input(flag, mouse_data=delta)])

    def type_text(
        self,
        text: str,
        *,
        corner_failsafe: bool = True,
        on_failsafe: Callable[[], None] | None = None,
        abort_check: Callable[[], None] | None = None,
        pre_input_verify: Callable[[], None] | None = None,
    ) -> int:
        """Type arbitrary Unicode text (including surrogate pairs) without touching clipboard."""
        self._guard(
            corner_failsafe=corner_failsafe,
            on_failsafe=on_failsafe,
            abort_check=abort_check,
        )
        normalized = text.replace("\r\n", "\n").replace("\r", "\n")
        events: list[INPUT] = []
        for ch in normalized:
            if ch == "\n":
                vk = VK_MAP["enter"]
                events.append(_vk_input(vk, key_up=False))
                events.append(_vk_input(vk, key_up=True))
            elif ch == "\t":
                vk = VK_MAP["tab"]
                events.append(_vk_input(vk, key_up=False))
                events.append(_vk_input(vk, key_up=True))
            else:
                encoded = ch.encode("utf-16-le")
                units = struct.unpack(f"<{len(encoded) // 2}H", encoded)
                for unit in units:
                    down, up = _unicode_unit_inputs(unit)
                    events.append(down)
                    events.append(up)

        # Dispatch in bounded chunks so abort checks remain responsive on long strings.
        chunk_size = 64
        for offset in range(0, len(events), chunk_size):
            self._guard(
                corner_failsafe=corner_failsafe,
                on_failsafe=on_failsafe,
                abort_check=abort_check,
            )
            if pre_input_verify is not None:
                pre_input_verify()
            self._send(events[offset : offset + chunk_size])
        return len(events)

    def press_key(
        self,
        key: str,
        *,
        presses: int = 1,
        corner_failsafe: bool = True,
        on_failsafe: Callable[[], None] | None = None,
        abort_check: Callable[[], None] | None = None,
        pre_input_verify: Callable[[], None] | None = None,
    ) -> None:
        """Press and release a single virtual key."""
        vk = resolve_vk(key)
        self._guard(
            corner_failsafe=corner_failsafe,
            on_failsafe=on_failsafe,
            abort_check=abort_check,
        )
        if pre_input_verify is not None:
            pre_input_verify()

        events: list[INPUT] = []
        for _ in range(max(1, int(presses))):
            events.append(_vk_input(vk, key_up=False))
            events.append(_vk_input(vk, key_up=True))
        self._send(events)

    def hotkey(
        self,
        keys: list[str],
        *,
        corner_failsafe: bool = True,
        on_failsafe: Callable[[], None] | None = None,
        abort_check: Callable[[], None] | None = None,
        pre_input_verify: Callable[[], None] | None = None,
    ) -> None:
        """Press a chord of keys in order and always release in reverse order."""
        vks = [resolve_vk(k) for k in keys]
        if not vks:
            raise ValueError("hotkey requires at least one key.")
        self._guard(
            corner_failsafe=corner_failsafe,
            on_failsafe=on_failsafe,
            abort_check=abort_check,
        )
        if pre_input_verify is not None:
            pre_input_verify()

        pressed: list[int] = []
        try:
            for vk in vks:
                self._send([_vk_input(vk, key_up=False)])
                pressed.append(vk)
        finally:
            if pressed:
                release_events = [_vk_input(vk, key_up=True) for vk in reversed(pressed)]
                try:
                    self._send(release_events)
                except Exception:
                    pass
