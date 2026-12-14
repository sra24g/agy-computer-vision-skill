"""Browser HTTPS navigation, file upload chooser, and Downloads automation MCP tools."""

from __future__ import annotations

import time
from typing import TYPE_CHECKING, Any

from wfcs.models import BatchCapture, DownloadClickTarget, ToolResponse
from wfcs.security import is_sensitive_field
from wfcs.services.browser import (
    SUPPORTED_BROWSER_PROCESSES,
    chrome_profile_menu_row,
    chrome_profile_name,
    chromium_document_url,
    find_address_bar,
    format_upload_files_text,
    validate_https_url,
    verify_host_for_upload,
    verify_observed_browser_url,
)
from wfcs.services.downloads import capture_download_baseline, wait_for_downloads
from wfcs.tools import (
    blocked_response,
    build_pre_input_verify,
    com_initialized,
    find_chrome_profile_window,
    get_ops,
    is_consequential_click_label,
    resolve_target_window,
)
from wfcs.tools.input_tools import _captured_click, _execute_click
from wfcs.uia.controls import AmbiguousControlError, ControlNotFoundError, resolve_single_control
from wfcs.win32.input import InputAbortedError

if TYPE_CHECKING:
    from mcp.server.fastmcp import FastMCP
    from wfcs.server import WFCSRuntime
    from wfcs.uia.tree import UIAElementAdapter
    from wfcs.win32.windows import WindowInspectResult


def _read_browser_address_bar(rt: WFCSRuntime, hwnd: int) -> str | None:
    ops = get_ops(rt)
    with com_initialized():
        root = ops.get_uia_root(hwnd)
        addr = find_address_bar(
            root, max_depth=rt.config_state.config.uia.max_allowed_depth, native_only=True,
        )
        if addr is None:
            return None
        displayed = addr.get_value() or ""
        if addr.class_name == "OmniboxViewViews" and displayed and "://" not in displayed:
            try:
                return chromium_document_url(hwnd, displayed) or displayed
            except Exception:
                return displayed
        return displayed


def _download_from_menus(
    rt: WFCSRuntime,
    target: WindowInspectResult,
    rows: list[DownloadClickTarget],
    menu_name: str,
    capture: BatchCapture | None,
) -> tuple[list[dict[str, Any]], str | None]:
    """Click each row menu, wait for its exact Download item, and click it."""
    ops = get_ops(rt)
    cfg = rt.config_state.config
    original = target.window
    hwnd = original.hwnd
    action = "wfcs_download_batch"
    results: list[dict[str, Any]] = []

    def menu_control() -> UIAElementAdapter | None:
        rt.session.check_not_aborted()
        current = ops.get_foreground_window(rt.policy)
        if current is None or (current.window.hwnd, current.window.pid, current.window.title) != (
            hwnd, original.pid, original.title
        ):
            raise InputAbortedError("The download window changed. Inspect before continuing.")
        matches = [
            control for control in ops.find_visible_named_controls(hwnd, menu_name)
            if control.control_type in {"MenuItem", "Button", "Hyperlink", "ListItem"}
        ]
        if len(matches) > 1:
            raise InputAbortedError("More than one matching download menu item is visible.")
        return matches[0] if matches else None

    def wait_for_menu(opened: bool) -> UIAElementAdapter | None:
        end = time.monotonic() + min(2.0, cfg.safety.max_wait_seconds)
        while True:
            control = menu_control()
            if (control is not None) == opened:
                return control
            remaining = end - time.monotonic()
            if remaining <= 0:
                state = "appear" if opened else "close"
                raise InputAbortedError(f"The expected menu item did not {state}.")
            ops.sleep(min(0.05, remaining))

    with com_initialized():
        try:
            if menu_control() is not None:
                raise InputAbortedError("The download menu item is already visible. Close its menu before batching.")
            for index, row in enumerate(rows):
                rt.session.check_not_aborted()
                if capture is not None:
                    _captured_click(rt, capture, (row.x, row.y))
                else:
                    click = _execute_click(
                        rt, action=action, button="left", clicks=1, x=None, y=None,
                        hwnd=hwnd, automation_id=row.automation_id, element_name=row.element_name,
                        control_type=row.control_type, match_index=row.match_index, user_approved=False,
                        already_locked=True,
                    )
                    if not click.success:
                        raise InputAbortedError(click.error or click.message)

                control = wait_for_menu(True)
                assert control is not None
                name, control_id = control.name, control.automation_id
                if (
                    is_sensitive_field(
                        is_password=control.is_password, name=name, automation_id=control_id,
                        class_name=control.class_name,
                    )
                    or is_consequential_click_label(name, control_id)
                ):
                    raise InputAbortedError("The menu control requires separate handling.")
                rect = control.rect
                point = (rect.center_x, rect.center_y) if rect is not None else None
                decision, verify_input = build_pre_input_verify(rt, target, point=point)
                if not decision.allowed:
                    raise InputAbortedError(decision.reason)

                def verify_menu_recipient() -> None:
                    verify_input()
                    live = menu_control()
                    if live is None or live.automation_id != control_id or live.rect != rect:
                        raise InputAbortedError("The download menu item moved before input.")

                if point is not None:
                    rt.input_driver.click(
                        *point, corner_failsafe=cfg.safety.corner_failsafe,
                        on_failsafe=lambda: rt.session.trigger_esc_abort("Corner (0,0) failsafe"),
                        abort_check=rt.session.check_not_aborted, pre_input_verify=verify_menu_recipient,
                    )
                else:
                    verify_menu_recipient()
                    if not control.invoke():
                        raise InputAbortedError("Could not activate the download menu item.")
                results.append({"index": index, "success": True})
                wait_for_menu(False)
        except InputAbortedError as exc:
            return results, str(exc)
    return results, None


def register_browser_tools(mcp: FastMCP, rt: WFCSRuntime) -> None:
    """Register browser navigation, upload chooser, and download helper tools."""

    @mcp.tool(
        name="wfcs_open_web_page",
        title="Open Verified HTTPS Web Page",
        description=(
            "Navigate an allowlisted Chromium browser window to a strict https:// URL "
            "and return the verified final URL. A same-origin trailing slash or child path of a "
            "specific requested page is accepted by default. For another expected same-origin "
            "destination use redirect_path_prefix. Set allow_canonical_redirect=false for exact paths."
        ),
    )
    def wfcs_open_web_page(
        url: str,
        hwnd: int | None = None,
        expected_title: str | None = None,
        timeout_seconds: float = 10.0,
        redirect_path_prefix: str | None = None,
        allow_canonical_redirect: bool = True,
    ) -> dict[str, Any]:
        def _run() -> ToolResponse:
            parsed = validate_https_url(url)
            prefix = redirect_path_prefix.rstrip("/") if redirect_path_prefix else None
            if redirect_path_prefix is not None and (
                not prefix or not prefix.startswith("/") or
                any(char.isspace() or char in "?#\\%" for char in prefix) or
                any(part in {"", ".", ".."} for part in prefix[1:].split("/"))
            ):
                raise ValueError("Provide a specific same-origin redirect path prefix, such as /channel.")
            target = resolve_target_window(rt, hwnd=hwnd)
            if target is None:
                return ToolResponse(
                    success=False,
                    status="blocked_allowlist",
                    action="wfcs_open_web_page",
                    message="No target browser window available.",
                )
            if target.window.process_name.lower() not in SUPPORTED_BROWSER_PROCESSES:
                return ToolResponse(
                    success=False,
                    status="validation_error",
                    action="wfcs_open_web_page",
                    message=(
                        f"Target window process {target.window.process_name!r} is not a supported browser."
                    ),
                )

            dec, pre_verify = build_pre_input_verify(rt, target, point=None)
            if not dec.allowed:
                return blocked_response("wfcs_open_web_page", dec)

            cfg = rt.config_state.config
            ops = get_ops(rt)
            bounded_timeout = min(max(0.5, float(timeout_seconds)), cfg.safety.max_wait_seconds)

            with rt.session.operation_scope(
                "wfcs_open_web_page", timeout_seconds=cfg.safety.action_timeout_seconds
            ):
                # A Chrome profile picker is a window without a native address bar.
                def address_bar():
                    return find_address_bar(
                        ops.get_uia_root(target.window.hwnd),
                        max_depth=cfg.uia.max_allowed_depth, native_only=True,
                    )

                with com_initialized():
                    pre_verify()
                    bar = address_bar()
                    if bar is None:
                        return ToolResponse(
                            success=False, status="verification_failed", action="wfcs_open_web_page",
                            message="No native address bar. Inspect the window and finish any Chrome profile picker.",
                            details={"hwnd": target.window.hwnd, "next_tool": "wfcs_get_ui_tree"},
                        )
                    previous = (bar.get_value() or "").split("://", 1)[-1].rstrip("/")
                    del bar

                def verify_omnibox() -> None:
                    pre_verify()
                    with com_initialized():
                        bar = address_bar()
                        if bar is None or not bar.has_keyboard_focus:
                            raise InputAbortedError("The native address bar lacks keyboard focus.")

                rt.input_driver.hotkey(
                    ["ctrl", "l"],
                    corner_failsafe=cfg.safety.corner_failsafe,
                    on_failsafe=lambda: rt.session.trigger_esc_abort("Corner (0,0) failsafe"),
                    abort_check=rt.session.check_not_aborted,
                    pre_input_verify=pre_verify,
                )
                rt.input_driver.type_text(
                    parsed.raw,
                    corner_failsafe=cfg.safety.corner_failsafe,
                    on_failsafe=lambda: rt.session.trigger_esc_abort("Corner (0,0) failsafe"),
                    abort_check=rt.session.check_not_aborted,
                    pre_input_verify=verify_omnibox,
                )
                rt.input_driver.press_key(
                    "enter",
                    corner_failsafe=cfg.safety.corner_failsafe,
                    on_failsafe=lambda: rt.session.trigger_esc_abort("Corner (0,0) failsafe"),
                    abort_check=rt.session.check_not_aborted,
                    pre_input_verify=verify_omnibox,
                )

                deadline = time.monotonic() + bounded_timeout
                last_reason = "Address bar URL verification pending."
                last_details: dict[str, Any] = {}
                reveal_after = time.monotonic() + 0.5
                tried_reveal = False
                candidate_url = ""
                candidate_since = 0.0
                while True:
                    rt.session.check_not_aborted()
                    observed = _read_browser_address_bar(rt, target.window.hwnd) or ""
                    if observed and "://" not in observed and not tried_reveal and time.monotonic() >= reveal_after:
                        tried_reveal = True
                        # Select the native omnibox so Chromium can expose the full URL.
                        guard = dict(
                            corner_failsafe=cfg.safety.corner_failsafe,
                            on_failsafe=lambda: rt.session.trigger_esc_abort("Corner (0,0) failsafe"),
                            abort_check=rt.session.check_not_aborted,
                            pre_input_verify=pre_verify,
                        )
                        rt.input_driver.hotkey(["ctrl", "l"], **guard)
                        try:
                            revealed = _read_browser_address_bar(rt, target.window.hwnd) or ""
                            _, separator, rest = revealed.partition("://")
                            if separator and rest.rstrip("/") == observed.rstrip("/"):
                                observed = revealed
                        finally:
                            rt.input_driver.press_key("esc", **guard)
                    win_now = ops.inspect_window(target.window.hwnd, rt.policy)
                    actual_title = win_now.window.title if win_now else target.window.title
                    ok, msg, details = verify_observed_browser_url(
                        observed,
                        parsed.raw,
                        actual_title=actual_title,
                        expected_title=expected_title,
                        redirect_path_prefix=prefix,
                        allow_canonical_redirect=allow_canonical_redirect,
                    )
                    last_reason = msg
                    last_details = details
                    if ok and details["redirected"]:
                        current = observed.split("://", 1)[-1].rstrip("/")
                        now = time.monotonic()
                        if current == previous:
                            ok = False
                            last_reason = "The candidate redirect was already in the address bar before navigation."
                        elif observed != candidate_url:
                            candidate_url, candidate_since = observed, now
                            ok = False
                            last_reason = "Waiting for the redirect to settle."
                        elif now - candidate_since < 0.2:
                            ok = False
                    else:
                        candidate_url = ""
                    if ok:
                        pre_verify()
                        return ToolResponse(
                            success=True,
                            status="ok",
                            action="wfcs_open_web_page",
                            message=msg,
                            verified=True,
                            details={"hwnd": target.window.hwnd, **details},
                        )
                    if time.monotonic() >= deadline:
                        return ToolResponse(
                            success=False,
                            status="verification_failed",
                            action="wfcs_open_web_page",
                            message=f"Navigation verification failed: {last_reason}",
                            verified=False,
                            details={"hwnd": target.window.hwnd, **last_details},
                            error=last_reason,
                        )
                    ops.sleep(0.05)

        return rt.run_sync("wfcs_open_web_page", _run)

    @mcp.tool(
        name="wfcs_switch_chrome_profile",
        title="Switch to an Existing Chrome Profile",
        description=(
            "Switch to an existing Chrome profile by exact name in one call. Opens Chrome's native "
            "profile menu, selects the match and verifies the active profile. No screenshots."
        ),
    )
    def wfcs_switch_chrome_profile(
        profile_name: str, hwnd: int | None = None, timeout_seconds: float = 7.0,
    ) -> dict[str, Any]:
        def _run() -> ToolResponse:
            action = "wfcs_switch_chrome_profile"
            name = profile_name.strip()
            if not name or len(name) > 160:
                raise ValueError("Provide the exact existing Chrome profile name.")

            ops = get_ops(rt)
            if hwnd is None:
                target, count = find_chrome_profile_window(rt)
                if target is None:
                    return ToolResponse(
                        success=False, status="verification_failed", action=action,
                        message=(
                            "Several allowlisted Chrome windows are available. Select one by HWND."
                            if count else "No allowlisted Chrome window is open. Open Chrome before switching profiles."
                        ),
                        details={"chrome_window_state": "ambiguous" if count else "missing"},
                    )
            else:
                target = resolve_target_window(rt, hwnd=hwnd)
                if target is None or target.window.process_name.casefold() != "chrome.exe":
                    return ToolResponse(
                        success=False, status="verification_failed", action=action,
                        message="The supplied HWND does not identify an open Google Chrome window.",
                        details={"chrome_window_state": "invalid_hwnd"},
                    )
            owner = ops.get_window_owner(target.window.hwnd)
            if owner:
                owner_window = ops.inspect_window(owner, rt.policy)
                if (
                    owner_window is None or owner_window.window.process_name.casefold() != "chrome.exe"
                    or owner_window.window.pid != target.window.pid
                ):
                    raise InputAbortedError("The focused Chrome popup has no verified browser owner.")
                target = owner_window
            policy = rt.policy.check_interaction(
                target.window, hosted_process_name=target.hosted_process_name
            )
            if not policy.allowed:
                return blocked_response(action, policy)

            source, pid = target.window.hwnd, target.window.pid
            cfg = rt.config_state.config
            duration = min(max(0.5, timeout_seconds), cfg.safety.max_wait_seconds, 12.0)
            deadline = time.monotonic() + duration

            def checked_foreground() -> WindowInspectResult | None:
                rt.session.check_not_aborted()
                window = ops.get_foreground_window(rt.policy)
                if (
                    window is None or window.window.pid != pid
                    or window.window.process_name.casefold() != "chrome.exe"
                ):
                    return None
                decision = rt.policy.check_interaction(
                    window.window, hosted_process_name=window.hosted_process_name
                )
                if not decision.allowed:
                    raise InputAbortedError(decision.reason)
                return window

            def pause_until(end: float) -> bool:
                remaining = end - time.monotonic()
                if remaining <= 0:
                    return False
                ops.sleep(min(0.05, remaining))
                return True

            with rt.session.operation_scope(action, timeout_seconds=cfg.safety.action_timeout_seconds):
                with com_initialized():
                    foreground = checked_foreground()
                    current = foreground.window.hwnd if foreground else None
                    popup_already_open = current is not None and ops.get_window_owner(current) == source
                    if not popup_already_open:
                        if current != source and not ops.focus_window(source):
                            raise InputAbortedError("Unable to focus the selected Chrome window.")
                        decision, before_input = build_pre_input_verify(rt, target)
                        if not decision.allowed:
                            return blocked_response(action, decision)
                        before_input()
                        if chrome_profile_name(source) == name:
                            return ToolResponse(
                                success=True, status="ok", action=action, verified=True,
                                message="The requested Chrome profile is already active.", details={"hwnd": source},
                            )
                        rt.input_driver.hotkey(
                            ["ctrl", "shift", "m"], corner_failsafe=cfg.safety.corner_failsafe,
                            on_failsafe=lambda: rt.session.trigger_esc_abort("Corner (0,0) failsafe"),
                            abort_check=rt.session.check_not_aborted, pre_input_verify=before_input,
                        )

                    popup_deadline = min(deadline, time.monotonic() + 2.0)
                    while True:
                        foreground = checked_foreground()
                        if foreground and ops.get_window_owner(foreground.window.hwnd) == source:
                            popup = foreground
                            control = chrome_profile_menu_row(popup.window.hwnd, name)
                            if control is not None and control.rect is not None:
                                break
                        if not pause_until(popup_deadline):
                            raise InputAbortedError(
                                "The requested profile did not appear in Chrome's native profile menu. "
                                "Check the exact profile name."
                            )

                    bounds = control.rect
                    point = (bounds.center_x, bounds.center_y)
                    decision, verify_popup = build_pre_input_verify(rt, popup, point=point)
                    if not decision.allowed:
                        return blocked_response(action, decision)

                    def verify_menu_row() -> None:
                        verify_popup()
                        current_row = chrome_profile_menu_row(popup.window.hwnd, name)
                        if current_row is None or current_row.rect != bounds:
                            raise InputAbortedError("The selected Chrome profile moved before input.")

                    rt.input_driver.click(
                        *point, corner_failsafe=cfg.safety.corner_failsafe,
                        on_failsafe=lambda: rt.session.trigger_esc_abort("Corner (0,0) failsafe"),
                        abort_check=rt.session.check_not_aborted, pre_input_verify=verify_menu_row,
                    )

                    while True:
                        foreground = checked_foreground()
                        if foreground and chrome_profile_name(foreground.window.hwnd) == name:
                            return ToolResponse(
                                success=True, status="ok", action=action, verified=True,
                                message="Switched to the requested Chrome profile.",
                                details={"hwnd": foreground.window.hwnd},
                            )
                        if not pause_until(deadline):
                            raise InputAbortedError("Chrome did not confirm the requested active profile.")

        return rt.run_sync("wfcs_switch_chrome_profile", _run)

    @mcp.tool(
        name="wfcs_choose_upload_files",
        title="Choose Browser Upload Files",
        description=(
            "Populate an open Chrome/Edge #32770 file picker owned by an allowlisted browser "
            "after verifying HTTPS and exact expected_host. submit=True requires user_approved=True."
        ),
    )
    def wfcs_choose_upload_files(
        file_paths: list[str],
        expected_host: str,
        submit: bool = False,
        user_approved: bool = False,
        timeout_seconds: float = 5.0,
    ) -> dict[str, Any]:
        def _run() -> ToolResponse:
            resolved_paths, files_text = format_upload_files_text(file_paths)
            cfg = rt.config_state.config
            if rt.policy.is_emergency_stopped():
                return ToolResponse(
                    success=False,
                    status="blocked_emergency_stop",
                    action="wfcs_choose_upload_files",
                    message="Emergency stop is active.",
                )
            if cfg.mode != "interactive":
                return ToolResponse(
                    success=False,
                    status="blocked_read_only",
                    action="wfcs_choose_upload_files",
                    message="WFCS is in read_only mode.",
                )
            if submit and cfg.require_approval_for_consequential and not user_approved:
                return ToolResponse(
                    success=False,
                    status="approval_required",
                    action="wfcs_choose_upload_files",
                    message="Submitting file upload dialog (submit=True) requires user_approved=True.",
                )

            ops = get_ops(rt)
            windows = ops.list_windows(rt.policy, include_invisible=False)
            allowed_browser_hwnds = {
                item.window.hwnd
                for item in windows
                if item.window.is_allowed
                and not item.window.is_blocked
                and item.window.process_name.lower() in SUPPORTED_BROWSER_PROCESSES
            }
            if not allowed_browser_hwnds:
                return ToolResponse(
                    success=False,
                    status="blocked_allowlist",
                    action="wfcs_choose_upload_files",
                    message="No allowlisted supported browser window is currently open.",
                )

            bounded_timeout = min(max(0.2, float(timeout_seconds)), cfg.safety.max_wait_seconds)
            deadline = time.monotonic() + bounded_timeout
            dialog_match: tuple[int, int] | None = None
            while True:
                rt.session.check_not_aborted()
                dialog_match = ops.find_upload_dialog(allowed_browser_hwnds)
                if dialog_match is not None or time.monotonic() >= deadline:
                    break
                ops.sleep(0.05)

            if dialog_match is None:
                return ToolResponse(
                    success=False,
                    status="verification_failed",
                    action="wfcs_choose_upload_files",
                    message="No open #32770 file picker owned by an allowlisted browser window was found.",
                    error="Upload dialog not found.",
                )

            dialog_hwnd, owner_hwnd = dialog_match
            owner_info = ops.inspect_window(owner_hwnd, rt.policy)
            if owner_info is None:
                return ToolResponse(
                    success=False,
                    status="blocked_allowlist",
                    action="wfcs_choose_upload_files",
                    message="Could not inspect owner browser window of file picker.",
                )
            owner_dec = rt.policy.check_interaction(
                owner_info.window,
                hosted_process_name=owner_info.hosted_process_name,
                consequential=submit,
                user_approved=user_approved,
            )
            if not owner_dec.allowed:
                return blocked_response("wfcs_choose_upload_files", owner_dec)

            observed_url = _read_browser_address_bar(rt, owner_hwnd) or ""
            host_ok, host_msg = verify_host_for_upload(observed_url, expected_host)
            if not host_ok:
                return ToolResponse(
                    success=False,
                    status="verification_failed",
                    action="wfcs_choose_upload_files",
                    message=host_msg,
                    error=host_msg,
                )

            with rt.session.operation_scope(
                "wfcs_choose_upload_files",
                timeout_seconds=cfg.safety.action_timeout_seconds,
            ):
                foreground = ops.get_foreground_window(rt.policy)
                if (
                    foreground is None
                    or foreground.window.hwnd != dialog_hwnd
                    or ops.find_upload_dialog({owner_hwnd}) != (dialog_hwnd, owner_hwnd)
                ):
                    return ToolResponse(
                        success=False,
                        status="verification_failed",
                        action="wfcs_choose_upload_files",
                        message="The expected file picker is no longer in the foreground.",
                    )
                pop_ok, pop_msg = ops.populate_upload_dialog(
                    dialog_hwnd, files_text, submit=submit
                )
                picker_closed = False
                if pop_ok and submit:
                    verify_deadline = time.monotonic() + min(2.0, bounded_timeout)
                    while True:
                        rt.session.check_not_aborted()
                        if ops.find_upload_dialog({owner_hwnd}) != (dialog_hwnd, owner_hwnd):
                            picker_closed = True
                            break
                        if time.monotonic() >= verify_deadline:
                            break
                        ops.sleep(0.05)
                    pop_msg = (
                        "File picker closed after Open. Verify upload progress in the browser."
                        if picker_closed else
                        "Open was sent, but the file picker is still open. Inspect it before retrying."
                    )
            return ToolResponse(
                success=pop_ok,
                status="ok" if pop_ok else "execution_error",
                action="wfcs_choose_upload_files",
                message=pop_msg,
                verified=pop_ok and (not submit or picker_closed),
                details={
                    "dialog_hwnd": dialog_hwnd,
                    "owner_hwnd": owner_hwnd,
                    "expected_host": expected_host,
                    "file_count": len(resolved_paths),
                    "submitted": submit and pop_ok,
                    "picker_closed": picker_closed,
                },
                error=None if pop_ok else pop_msg,
            )

        return rt.run_sync("wfcs_choose_upload_files", _run)

    @mcp.tool(
        name="wfcs_download_baseline",
        title="Snapshot Downloads Baseline",
        description="Snapshot existing files in Windows Downloads before triggering browser downloads.",
    )
    def wfcs_download_baseline() -> dict[str, Any]:
        def _run() -> ToolResponse:
            baseline = capture_download_baseline(rt.downloads_dir_override)
            rt.download_baseline = baseline
            return ToolResponse(
                success=True,
                status="ok",
                action="wfcs_download_baseline",
                message=f"Captured Downloads baseline ({len(baseline.files)} existing file(s)).",
                verified=True,
                details={
                    "directory": str(baseline.directory),
                    "existing_count": len(baseline.files),
                },
            )

        return rt.run_sync("wfcs_download_baseline", _run)

    @mcp.tool(
        name="wfcs_wait_downloads",
        title="Wait for New Downloads",
        description=(
            "Poll Windows Downloads condition-based until expected_count non-empty new files "
            "complete and stabilize without partial extensions."
        ),
    )
    def wfcs_wait_downloads(
        expected_count: int = 1,
        timeout_seconds: float = 30.0,
    ) -> dict[str, Any]:
        def _run() -> ToolResponse:
            if expected_count < 1:
                raise ValueError("expected_count must be >= 1.")
            cfg = rt.config_state.config
            bounded_timeout = min(max(0.2, float(timeout_seconds)), cfg.safety.max_wait_seconds)
            res = wait_for_downloads(
                rt.download_baseline,
                directory=rt.downloads_dir_override,
                expected_count=expected_count,
                timeout_seconds=bounded_timeout,
                abort_check=rt.session.check_not_aborted,
            )
            return ToolResponse(
                success=res.verified,
                status="ok" if res.verified else "verification_failed",
                action="wfcs_wait_downloads",
                message=(
                    f"Completed {len(res.completed_files)} download(s)."
                    if res.verified
                    else f"Timed out waiting for {expected_count} download(s); "
                    f"completed={len(res.completed_files)}, partials={len(res.pending_partials)}."
                ),
                verified=res.verified,
                details={
                    "directory": res.directory,
                    "completed_files": [f.to_dict() for f in res.completed_files],
                    "pending_partials": res.pending_partials,
                },
                error=None if res.verified else "Download wait timed out.",
            )

        return rt.run_sync("wfcs_wait_downloads", _run)

    @mcp.tool(
        name="wfcs_download_batch",
        title="Batch Trigger and Wait Downloads",
        description=(
            "Trigger multiple downloads in one call and verify completed files. For row menus, pass "
            "menu_item_name (the exact visible Download command) and use targets for the menu openers. "
            "For screenshot points, also pass capture_id from wfcs_capture_screen(for_batch=true). " 
            "WFCS waits for each menu to appear and close before moving to the next row."
        ),
    )
    def wfcs_download_batch(
        targets: list[DownloadClickTarget],
        hwnd: int | None = None,
        expected_count: int | None = None,
        timeout_seconds: float = 30.0,
        stop_on_error: bool = True,
        menu_item_name: str | None = None,
        capture_id: str | None = None,
    ) -> dict[str, Any]:
        def _run() -> ToolResponse:
            if not targets:
                raise ValueError("targets list must not be empty.")
            menu_name = menu_item_name.strip() if menu_item_name else None
            capture = rt.batch_capture if capture_id is not None else None
            if capture_id is not None and (
                not menu_name or capture is None or capture.capture_id != capture_id
                or time.monotonic() >= capture.expires_at
                or (hwnd is not None and capture.hwnd != hwnd)
            ):
                raise ValueError("Provide a fresh batch capture for this window and an exact menu item name.")
            if capture is not None:
                points = {(row.x, row.y) for row in targets}
                if len(points) != len(targets) or any(
                    x is None or y is None or not (0 <= x < capture.output_width and 0 <= y < capture.output_height)
                    for x, y in points
                ):
                    raise ValueError("Provide distinct menu opener points in captured-image pixels.")
            elif menu_name and any(row.x is not None for row in targets):
                raise ValueError("Menu opener coordinates require capture_id; use UIA selectors otherwise.")
            target_win = resolve_target_window(rt, hwnd=capture.hwnd if capture is not None else hwnd)
            if target_win is None:
                return ToolResponse(
                    success=False,
                    status="blocked_allowlist",
                    action="wfcs_download_batch",
                    message="No target window available.",
                )
            dec = rt.policy.check_interaction(
                target_win.window, hosted_process_name=target_win.hosted_process_name
            )
            if not dec.allowed:
                return blocked_response("wfcs_download_batch", dec)

            baseline = capture_download_baseline(rt.downloads_dir_override)
            rt.download_baseline = baseline
            cfg = rt.config_state.config
            ops = get_ops(rt)

            triggered = 0
            click_results: list[dict[str, Any]] = []
            with rt.session.operation_scope(
                "wfcs_download_batch", timeout_seconds=cfg.safety.action_timeout_seconds
            ):
                if menu_name:
                    if capture is not None:
                        if rt.batch_capture is not capture or time.monotonic() >= capture.expires_at:
                            raise InputAbortedError("The captured view expired or was replaced.")
                        rt.batch_capture = None
                    click_results, menu_error = _download_from_menus(rt, target_win, targets, menu_name, capture)
                    triggered = len(click_results)
                    if menu_error is not None:
                        return ToolResponse(
                            success=False, status="verification_failed", action="wfcs_download_batch",
                            message=f"Stopped after dispatching {triggered}/{len(targets)} downloads: {menu_error}",
                            details={"triggered": triggered, "clicks": click_results},
                            error=menu_error,
                        )
                else:
                    for idx, item in enumerate(targets):
                        rt.session.check_not_aborted()
                        if item.x is not None and item.y is not None:
                            c_dec, pre_verify = build_pre_input_verify(
                                rt, target_win, point=(item.x, item.y)
                            )
                            if not c_dec.allowed:
                                click_results.append(
                                    {"index": idx, "success": False, "error": c_dec.reason}
                                )
                                if stop_on_error:
                                    return blocked_response("wfcs_download_batch", c_dec)
                                continue
                            rt.input_driver.click(
                                item.x,
                                item.y,
                                corner_failsafe=cfg.safety.corner_failsafe,
                                on_failsafe=lambda: rt.session.trigger_esc_abort("Corner (0,0) failsafe"),
                                abort_check=rt.session.check_not_aborted,
                                pre_input_verify=pre_verify,
                            )
                            triggered += 1
                            click_results.append({"index": idx, "success": True})
                        else:
                            with com_initialized():
                                root = ops.get_uia_root(target_win.window.hwnd)
                                try:
                                    matched = resolve_single_control(
                                        root,
                                        automation_id=item.automation_id,
                                        element_name=item.element_name,
                                        control_type=item.control_type,
                                        match_index=item.match_index,
                                        max_depth=cfg.uia.max_allowed_depth,
                                    )
                                except (ControlNotFoundError, AmbiguousControlError) as exc:
                                    click_results.append(
                                        {"index": idx, "success": False, "error": str(exc)}
                                    )
                                    if stop_on_error:
                                        return ToolResponse(
                                            success=False,
                                            status="verification_failed",
                                            action="wfcs_download_batch",
                                            message=f"Target {idx} failed: {exc}",
                                            details={"clicks": click_results},
                                            error=str(exc),
                                        )
                                    continue

                                if matched.rect is not None:
                                    px, py = matched.rect.center_x, matched.rect.center_y
                                    c_dec, pre_verify = build_pre_input_verify(
                                        rt, target_win, point=(px, py)
                                    )
                                    if not c_dec.allowed:
                                        return blocked_response("wfcs_download_batch", c_dec)
                                    rt.input_driver.click(
                                        px,
                                        py,
                                        corner_failsafe=cfg.safety.corner_failsafe,
                                        on_failsafe=lambda: rt.session.trigger_esc_abort("Corner (0,0) failsafe"),
                                        abort_check=rt.session.check_not_aborted,
                                        pre_input_verify=pre_verify,
                                    )
                                elif not matched.adapter.invoke():
                                    click_results.append(
                                        {"index": idx, "success": False, "error": "Invoke failed"}
                                    )
                                    if stop_on_error:
                                        return ToolResponse(
                                            success=False,
                                            status="execution_error",
                                            action="wfcs_download_batch",
                                            message=f"Target {idx} could not be activated.",
                                            details={"clicks": click_results},
                                        )
                                    continue
                                triggered += 1
                                click_results.append({"index": idx, "success": True})

            needed = expected_count if expected_count is not None else max(1, triggered)
            bounded_timeout = min(max(0.2, float(timeout_seconds)), cfg.safety.max_wait_seconds)
            dl_res = wait_for_downloads(
                baseline,
                directory=rt.downloads_dir_override,
                expected_count=needed,
                timeout_seconds=bounded_timeout,
                abort_check=rt.session.check_not_aborted,
            )
            return ToolResponse(
                success=dl_res.verified,
                status="ok" if dl_res.verified else "verification_failed",
                action="wfcs_download_batch",
                message=(
                    f"Triggered {triggered}/{len(targets)} download(s); "
                    f"completed {len(dl_res.completed_files)}/{needed}."
                ),
                verified=dl_res.verified,
                details={
                    "triggered": triggered,
                    "clicks": click_results,
                    "completed_files": [f.to_dict() for f in dl_res.completed_files],
                    "pending_partials": dl_res.pending_partials,
                },
                error=None if dl_res.verified else "Batch download completion timed out.",
            )

        return rt.run_sync("wfcs_download_batch", _run)
