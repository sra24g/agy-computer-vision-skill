"""Tool registration, shared Win32/UIA adapter facade, and TOCTOU verification helpers."""

from __future__ import annotations

import re
import subprocess
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable

from PIL import Image

from wfcs.models import ToolResponse
from wfcs.security import SecurityDecision, SecurityPolicy
from wfcs.uia.tree import (
    UIAElementAdapter,
    com_initialized,
    get_focused_element,
    get_root_element_for_hwnd,
)
from wfcs.win32.capture import capture_desktop_image, capture_window_printwindow
from wfcs.win32.input import InputAbortedError
from wfcs.win32.windows import (
    WindowInspectResult,
    close_window,
    focus_window,
    get_foreground_window_info,
    get_capture_rect,
    get_window_class_name,
    inspect_window,
    list_top_level_windows,
    window_from_point,
)

if TYPE_CHECKING:
    from mcp.server.fastmcp import FastMCP
    from wfcs.server import WFCSRuntime

_CONSEQUENTIAL_CLICK_TOKENS: frozenset[str] = frozenset(
    {
        "delete",
        "remove",
        "uninstall",
        "erase",
        "wipe",
        "format",
        "purchase",
        "pay",
        "checkout",
        "submit",
        "send",
        "terminate",
        "upload",
        "post",
        "overwrite",
        "install",
        "publish",
        "save",
        "security",
        "account",
        "buy",
    }
)
_WORD_RE = re.compile(r"[a-z0-9]+")


class DefaultWin32Ops:
    """Default live Windows 11 / UIA / MSS / subprocess backend."""

    def list_windows(
        self, policy: SecurityPolicy, include_invisible: bool = False
    ) -> list[WindowInspectResult]:
        return list_top_level_windows(
            policy=policy, include_invisible=include_invisible
        )

    def get_foreground_window(
        self, policy: SecurityPolicy
    ) -> WindowInspectResult | None:
        return get_foreground_window_info(policy=policy)

    def inspect_window(
        self, hwnd: int, policy: SecurityPolicy
    ) -> WindowInspectResult | None:
        return inspect_window(hwnd, policy=policy)

    def window_from_point(self, x: int, y: int) -> int | None:
        return window_from_point(x, y)

    def focus_window(self, hwnd: int) -> bool:
        return focus_window(hwnd)

    def close_window(self, hwnd: int) -> bool:
        return close_window(hwnd)

    def get_window_class_name(self, hwnd: int) -> str:
        return get_window_class_name(hwnd)

    def capture_desktop(self, monitor_index: int) -> Image.Image:
        return capture_desktop_image(monitor_index=monitor_index)

    def capture_window(self, hwnd: int, timeout_seconds: float) -> Image.Image:
        return capture_window_printwindow(hwnd, timeout_seconds=timeout_seconds)

    def get_capture_rect(self, hwnd: int) -> Any:
        return get_capture_rect(hwnd)

    def get_uia_at_point(self, x: int, y: int) -> UIAElementAdapter:
        from pywinauto.uia_element_info import UIAElementInfo

        from wfcs.uia.tree import PywinautoElementAdapter

        return PywinautoElementAdapter(UIAElementInfo.from_point(x, y))

    def read_screen_pixels(self, points: list[tuple[int, int]]) -> list[int]:
        import win32gui

        dc = win32gui.GetDC(0)
        try:
            return [win32gui.GetPixel(dc, x, y) for x, y in points]
        finally:
            win32gui.ReleaseDC(0, dc)

    def get_uia_root(self, hwnd: int) -> UIAElementAdapter:
        return get_root_element_for_hwnd(hwnd)

    def find_visible_named_controls(self, hwnd: int, name: str) -> list[UIAElementAdapter]:
        return self.find_exact_uia_controls(hwnd, element_name=name)

    def find_exact_uia_controls(
        self,
        hwnd: int,
        *,
        element_name: str | None = None,
        automation_id: str | None = None,
        control_type: str | None = None,
        include_offscreen: bool = False,
    ) -> list[UIAElementAdapter]:
        from pywinauto.uia_defines import IUIA

        from wfcs.uia.tree import PywinautoElementAdapter

        if not element_name and not automation_id:
            raise ValueError("An exact name or automation ID is required.")
        root = get_root_element_for_hwnd(hwnd)
        uia = IUIA()
        options = uia.ui_automation_client
        conditions = [
            uia.iuia.CreatePropertyCondition(prop, value)
            for prop, value in (
                (options.UIA_NamePropertyId, element_name),
                (options.UIA_AutomationIdPropertyId, automation_id),
            )
            if value
        ]
        condition = conditions[0]
        if len(conditions) == 2:
            condition = uia.iuia.CreateAndCondition(*conditions)
        matches = root.raw.FindAll(options.TreeScope_Subtree, condition)
        return [
            control for index in range(matches.Length)
            for control in (PywinautoElementAdapter(matches.GetElement(index)),)
            if (include_offscreen or control.is_visible)
            and control.is_enabled
            and (not control_type or control.control_type.casefold() == control_type.casefold())
        ]

    def get_window_owner(self, hwnd: int) -> int:
        import win32con
        import win32gui

        return win32gui.GetWindow(hwnd, win32con.GW_OWNER)

    def is_owned_window(self, hwnd: int, owner: int) -> bool:
        import win32con
        import win32gui

        while hwnd:
            hwnd = win32gui.GetWindow(hwnd, win32con.GW_OWNER)
            if hwnd == owner:
                return True
        return False

    def get_focused_uia_element(self) -> UIAElementAdapter | None:
        return get_focused_element()

    def find_upload_dialog(
        self, allowed_owner_hwnds: set[int] | None = None
    ) -> tuple[int, int] | None:
        from wfcs.services.browser import find_win32_upload_dialog

        return find_win32_upload_dialog(allowed_owner_hwnds=allowed_owner_hwnds)

    def populate_upload_dialog(
        self, dialog_hwnd: int, files_text: str, submit: bool = False
    ) -> tuple[bool, str]:
        from wfcs.services.browser import populate_win32_file_dialog

        return populate_win32_file_dialog(dialog_hwnd, files_text, submit=submit)

    def launch_process(self, exe_path: Path, args: list[str]) -> Any:
        return subprocess.Popen(
            [str(exe_path), *args],
            shell=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    def sleep(self, seconds: float) -> None:
        time.sleep(seconds)


def get_ops(rt: WFCSRuntime) -> Any:
    """Return configured Win32Ops backend (defaulting to live DefaultWin32Ops)."""
    if rt.win32_ops is None:
        rt.win32_ops = DefaultWin32Ops()
    return rt.win32_ops


def find_chrome_profile_window(rt: WFCSRuntime) -> tuple[WindowInspectResult | None, int]:
    """Prefer an eligible foreground Chrome window, otherwise require a unique candidate."""
    ops = get_ops(rt)
    foreground = ops.get_foreground_window(rt.policy)
    if (
        foreground is not None and foreground.window.is_allowed
        and foreground.window.is_visible
        and foreground.window.process_name.casefold() == "chrome.exe"
    ):
        return foreground, 1

    candidates = [
        entry for entry in ops.list_windows(rt.policy)
        if entry.window.is_allowed and entry.window.is_visible
        and entry.window.process_name.casefold() == "chrome.exe"
        and not ops.get_window_owner(entry.window.hwnd)
    ]
    return (candidates[0] if len(candidates) == 1 else None), len(candidates)


def is_consequential_click_label(name: str, automation_id: str) -> bool:
    """Return True if a UIA control label/ID indicates a destructive or consequential action."""
    combined = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", f"{name} {automation_id}")
    tokens = set(_WORD_RE.findall(combined.lower()))
    return bool(tokens & _CONSEQUENTIAL_CLICK_TOKENS)


def resolve_target_window(
    rt: WFCSRuntime,
    *,
    hwnd: int | None = None,
    title_contains: str | None = None,
    process_name: str | None = None,
) -> WindowInspectResult | None:
    """Resolve a target window by explicit HWND, title/process filter, or foreground."""
    ops = get_ops(rt)
    if hwnd is not None:
        return ops.inspect_window(hwnd, rt.policy)

    if title_contains or process_name:
        needle_title = title_contains.strip().lower() if title_contains else None
        needle_proc = process_name.strip().lower() if process_name else None
        for entry in ops.list_windows(rt.policy, include_invisible=False):
            win = entry.window
            if needle_proc and win.process_name.lower() != needle_proc:
                continue
            if needle_title and needle_title not in win.title.lower():
                continue
            return entry
        return None

    return ops.get_foreground_window(rt.policy)


def build_pre_input_verify(
    rt: WFCSRuntime,
    target: WindowInspectResult,
    *,
    point: tuple[int, int] | None = None,
    consequential: bool = False,
    user_approved: bool = False,
) -> tuple[SecurityDecision, Callable[[], None]]:
    """Authorize interaction and return a TOCTOU-safe pre-input verification closure."""
    ops = get_ops(rt)
    decision = rt.policy.check_interaction(
        target.window,
        hosted_process_name=target.hosted_process_name,
        consequential=consequential,
        user_approved=user_approved,
    )
    if not decision.allowed:
        return (decision, lambda: None)

    if rt.policy.config.safety.require_foreground_match:
        fg = ops.get_foreground_window(rt.policy)
        if fg is None or fg.window.hwnd != target.window.hwnd:
            return (
                SecurityDecision(
                    allowed=False,
                    status="verification_failed",
                    reason=(
                        f"Target window hwnd={target.window.hwnd} is not foreground; "
                        "focus the target window before sending input."
                    ),
                ),
                lambda: None,
            )

    expected_hwnd = target.window.hwnd
    expected_pid = target.window.pid

    def _pre_input_verify() -> None:
        rt.session.check_not_aborted()
        fg_now = ops.get_foreground_window(rt.policy)
        if fg_now is None:
            raise InputAbortedError("No foreground window present before input.")
        if fg_now.window.hwnd != expected_hwnd or fg_now.window.pid != expected_pid:
            raise InputAbortedError(
                f"Foreground window changed unexpectedly (expected hwnd={expected_hwnd}/pid={expected_pid}, "
                f"got hwnd={fg_now.window.hwnd}/pid={fg_now.window.pid})."
            )
        recheck = rt.policy.check_interaction(
            fg_now.window,
            hosted_process_name=fg_now.hosted_process_name,
            consequential=consequential,
            user_approved=user_approved,
        )
        if not recheck.allowed:
            raise InputAbortedError(f"Policy check failed pre-input: {recheck.reason}")

        if point is not None:
            px, py = point
            hit_hwnd = ops.window_from_point(px, py)
            if not hit_hwnd:
                raise InputAbortedError(
                    f"WindowFromPoint returned no window at ({px}, {py})."
                )
            if hit_hwnd != expected_hwnd:
                hit_info = ops.inspect_window(hit_hwnd, rt.policy)
                if (
                    hit_info is None
                    or hit_info.window.is_blocked
                    or not hit_info.window.is_allowed
                    or hit_info.window.pid != expected_pid
                ):
                    actual_proc = hit_info.window.process_name if hit_info else "unknown"
                    raise InputAbortedError(
                        f"Coordinate ({px}, {py}) hits unexpected window hwnd={hit_hwnd} "
                        f"({actual_proc}) instead of target hwnd={expected_hwnd}."
                    )

    return (decision, _pre_input_verify)


def blocked_response(action: str, decision: SecurityDecision) -> ToolResponse:
    """Convert a denied SecurityDecision into a ToolResponse."""
    return ToolResponse(
        success=False,
        status=decision.status,
        action=action,
        message=decision.reason,
        verified=False,
        error=decision.reason,
    )


def register_all_tools(mcp: FastMCP, rt: WFCSRuntime) -> None:
    """Register WFCS observation, input, window, browser, and workflow tools."""
    from wfcs.tools.browser_tools import register_browser_tools
    from wfcs.tools.input_tools import register_input_tools
    from wfcs.tools.observation import register_observation_tools
    from wfcs.tools.window_tools import register_window_tools

    register_observation_tools(mcp, rt)
    register_input_tools(mcp, rt)
    register_window_tools(mcp, rt)
    register_browser_tools(mcp, rt)

    from wfcs.tools.workflow_tools import register_workflow_tools

    register_workflow_tools(mcp, rt)

    from wfcs.tools.word_tools import register_word_tools

    register_word_tools(mcp, rt)


__all__ = [
    "DefaultWin32Ops",
    "blocked_response",
    "build_pre_input_verify",
    "com_initialized",
    "get_ops",
    "is_consequential_click_label",
    "register_all_tools",
    "resolve_target_window",
]
