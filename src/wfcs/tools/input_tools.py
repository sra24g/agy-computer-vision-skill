"""Mouse, keyboard, scroll, drag, batch-click, and wait MCP tools."""

from __future__ import annotations

import time
from contextlib import nullcontext
from typing import TYPE_CHECKING, Any, Literal

from wfcs.models import BatchCapture, BatchClickTarget, ToolResponse
from wfcs.security import is_consequential_hotkey, is_consequential_key, is_sensitive_field
from wfcs.services.browser import SUPPORTED_BROWSER_PROCESSES, find_studio_editor
from wfcs.tools import (
    blocked_response,
    build_pre_input_verify,
    com_initialized,
    get_ops,
    is_consequential_click_label,
    resolve_target_window,
)
from wfcs.win32.input import InputAbortedError
from wfcs.uia.controls import (
    _to_matched,
    AmbiguousControlError,
    ControlNotFoundError,
    MatchedControl,
    is_element_editable_text,
    resolve_single_control,
)

if TYPE_CHECKING:
    from mcp.server.fastmcp import FastMCP
    from wfcs.server import WFCSRuntime
    from wfcs.uia.tree import UIAElementAdapter


def _resolve_input_control(
    rt: WFCSRuntime,
    hwnd: int,
    *,
    automation_id: str | None,
    element_name: str | None,
    control_type: str | None,
    match_index: int | None = None,
    exact_matches: list[UIAElementAdapter] | None = None,
) -> MatchedControl:
    ops = get_ops(rt)
    selector = {
        "automation_id": (automation_id or "").strip() or None,
        "element_name": (element_name or "").strip() or None,
        "control_type": (control_type or "").strip() or None,
    }
    if exact_matches is None:
        native_lookup = getattr(ops, "find_exact_uia_controls", None)
        if native_lookup and (selector["element_name"] or selector["automation_id"]) and match_index is None:
            exact_matches = native_lookup(hwnd, **selector)
    if exact_matches:
        if len(exact_matches) > 1:
            raise AmbiguousControlError(
                "Multiple exact controls match; specify a more precise selector.", []
            )
        return _to_matched(exact_matches[0])
    return resolve_single_control(
        ops.get_uia_root(hwnd),
        **selector,
        match_index=match_index,
        max_depth=rt.config_state.config.uia.max_allowed_depth,
    )


def _execute_click(
    rt: WFCSRuntime,
    *,
    action: str,
    button: Literal["left", "right", "middle"],
    clicks: int,
    x: int | None,
    y: int | None,
    hwnd: int | None,
    automation_id: str | None,
    element_name: str | None,
    control_type: str | None,
    match_index: int | None,
    user_approved: bool,
    already_locked: bool = False,
    replay_only: bool = False,
) -> ToolResponse:
    has_x = x is not None
    has_y = y is not None
    if has_x != has_y:
        raise ValueError("Both x and y must be provided together.")
    has_uia = any(
        isinstance(v, str) and v.strip()
        for v in (automation_id, element_name, control_type)
    )
    if not (has_x and has_y) and not has_uia:
        raise ValueError(
            "Provide either (x, y) coordinates or a UIA selector (automation_id, element_name, control_type)."
        )

    target = resolve_target_window(rt, hwnd=hwnd)
    if target is None:
        return ToolResponse(
            success=False,
            status="blocked_allowlist",
            action=action,
            message="No target window available for click.",
        )

    cfg = rt.config_state.config
    ops = get_ops(rt)

    scope = nullcontext() if already_locked else rt.session.operation_scope(
        action, timeout_seconds=cfg.safety.action_timeout_seconds
    )
    with scope:
        click_x = x
        click_y = y
        matched_meta: dict[str, Any] = {}
        consequential = False

        if has_uia:
            # First authorize basic interaction with window before reading/acting on controls
            base_dec = rt.policy.check_interaction(
                target.window, hosted_process_name=target.hosted_process_name
            )
            if not base_dec.allowed:
                return blocked_response(action, base_dec)

            with com_initialized():
                try:
                    candidates = None
                    native_lookup = getattr(ops, "find_exact_uia_controls", None)
                    selector = dict(
                        element_name=(element_name or "").strip() or None,
                        automation_id=(automation_id or "").strip() or None,
                        control_type=(control_type or "").strip() or None,
                    )
                    if replay_only:
                        candidates = ops.find_exact_uia_controls(target.window.hwnd, **selector)
                        if not candidates:
                            raise ControlNotFoundError("The exact workflow control is unavailable.")
                    elif (
                        native_lookup and (selector["element_name"] or selector["automation_id"])
                        and match_index is None and selector["control_type"] in {"ListItem", "MenuItem"}
                    ):
                        candidates = native_lookup(target.window.hwnd, **selector)
                        if not candidates:
                            options = native_lookup(target.window.hwnd, **selector, include_offscreen=True)
                            if len(options) > 1:
                                raise AmbiguousControlError("Multiple offscreen options match.", [])
                            if options:
                                option = _to_matched(options[0])
                                if option.is_sensitive:
                                    raise InputAbortedError("Sensitive option cannot be scrolled into view.")
                                decision, check = build_pre_input_verify(rt, target, point=None)
                                if not decision.allowed:
                                    return blocked_response(action, decision)
                                check()
                                if options[0].scroll_into_view():
                                    candidates = native_lookup(target.window.hwnd, **selector)
                                if not candidates:
                                    raise ControlNotFoundError("The exact option could not be revealed.")
                    matched = _resolve_input_control(
                        rt, target.window.hwnd, **selector,
                        match_index=match_index, exact_matches=candidates,
                    )
                except AmbiguousControlError as exc:
                    return ToolResponse(
                        success=False,
                        status="validation_error",
                        action=action,
                        message=str(exc),
                        error=str(exc),
                    )
                except ControlNotFoundError as exc:
                    return ToolResponse(
                        success=False,
                        status="verification_failed",
                        action=action,
                        message=str(exc),
                        error=str(exc),
                    )

                if matched.is_sensitive and not user_approved:
                    return ToolResponse(
                        success=False,
                        status="blocked_sensitive_field",
                        action=action,
                        message=(
                            f"Refusing to click sensitive/credential control {matched.name!r} "
                            "without explicit user_approved=True."
                        ),
                        error="Sensitive credential field.",
                    )

                consequential = is_consequential_click_label(
                    matched.name, matched.automation_id
                )
                if replay_only and (consequential or is_consequential_click_label(
                    matched.name, matched.automation_id + " " + matched.class_name
                ) or any(word in matched.name.casefold().split()
                         for word in ("schedule", "confirm", "share", "reply", "comment"))):
                    return ToolResponse(
                        success=False, status="approval_required", action=action,
                        message="Use a separate live action for this control.",
                    )
                matched_meta = {
                    "control_name": matched.name,
                    "control_type": matched.control_type,
                    "automation_id": matched.automation_id,
                }
                if click_x is None or click_y is None:
                    if matched.rect is None:
                        dec, pre_verify = build_pre_input_verify(
                            rt,
                            target,
                            point=None,
                            consequential=consequential,
                            user_approved=user_approved,
                        )
                        if not dec.allowed:
                            return blocked_response(action, dec)
                        pre_verify()
                        if button == "left" and clicks == 1 and matched.adapter.invoke():
                            return ToolResponse(
                                success=True,
                                status="ok",
                                action=action,
                                message=f"Dispatched UIA invocation for {matched.name!r}.",
                                details={"hwnd": target.window.hwnd, "pid": target.window.pid, **matched_meta},
                            )
                        return ToolResponse(
                            success=False,
                            status="verification_failed",
                            action=action,
                            message="Matched control has no bounding rectangle and InvokePattern failed.",
                        )
                    click_x = matched.rect.center_x
                    click_y = matched.rect.center_y

        assert click_x is not None and click_y is not None
        dec, pre_verify = build_pre_input_verify(
            rt,
            target,
            point=(click_x, click_y),
            consequential=consequential,
            user_approved=user_approved,
        )
        if not dec.allowed:
            return blocked_response(action, dec)

        rt.input_driver.click(
            click_x,
            click_y,
            button=button,
            clicks=clicks,
            corner_failsafe=cfg.safety.corner_failsafe,
            on_failsafe=lambda: rt.session.trigger_esc_abort("Corner (0,0) failsafe"),
            abort_check=rt.session.check_not_aborted,
            pre_input_verify=pre_verify,
        )

        return ToolResponse(
            success=True,
            status="ok",
            action=action,
            message=f"Clicked ({click_x}, {click_y}) [{button} x{clicks}] on hwnd={target.window.hwnd}.",
            verified=False,
            details={
                "hwnd": target.window.hwnd,
                "pid": target.window.pid,
                "x": click_x,
                "y": click_y,
                "button": button,
                "clicks": clicks,
                **matched_meta,
            },
        )


def _captured_click(
    rt: WFCSRuntime,
    capture: BatchCapture,
    point: tuple[int, int],
    *,
    single: bool = False,
    user_approved: bool = False,
) -> tuple[int, int]:
    """Check a screenshot target against its live window before moving the mouse."""
    rt.session.check_not_aborted()
    ops = get_ops(rt)
    cfg = rt.config_state.config
    target = ops.get_foreground_window(rt.policy)
    if (
        target is None
        or (target.window.hwnd, target.window.pid, target.window.title)
        != (capture.hwnd, capture.pid, capture.title)
        or ops.get_capture_rect(capture.hwnd) != capture.bounds
    ):
        raise InputAbortedError("Window changed. Inspect the current layout before continuing.")
    x, y = point
    local_x = int((x + 0.5) * capture.bounds.width / capture.output_width)
    local_y = int((y + 0.5) * capture.bounds.height / capture.output_height)
    left, top = capture.bounds.left, capture.bounds.top
    screen = (left + local_x, top + local_y)
    decision, verify_input = build_pre_input_verify(rt, target, point=screen)
    if not decision.allowed:
        raise InputAbortedError(decision.reason)
    verify_input()
    with com_initialized():
        control = ops.get_uia_at_point(*screen)
        label, automation_id = control.name, control.automation_id
        types = {"Button", "CheckBox", "ListItem"}
        if single:
            types.update({"Hyperlink", "MenuItem", "RadioButton", "TabItem"})
        consequential = is_consequential_click_label(label, automation_id)
        sensitive = is_sensitive_field(
            is_password=control.is_password,
            name=label,
            automation_id=automation_id,
            class_name=control.class_name,
        )
        if (
            not label.strip()
            or not control.is_enabled
            or control.control_type not in types
            or (sensitive and not user_approved)
            or (consequential and not single)
        ):
            raise InputAbortedError("Capture point does not identify an eligible enabled control.")
        if consequential:
            decision, verify_input = build_pre_input_verify(
                rt, target, point=screen, consequential=True, user_approved=user_approved,
            )
            if not decision.allowed:
                raise InputAbortedError(decision.reason)

        offsets = [
            (px, py)
            for py in (local_y - 4, local_y, local_y + 4)
            for px in (local_x - 4, local_x, local_x + 4)
            if 0 <= px < capture.bounds.width and 0 <= py < capture.bounds.height
        ]
        live = ops.read_screen_pixels([(left + px, top + py) for px, py in offsets])
        mismatches = 0
        for offset, rgb in zip(offsets, live, strict=True):
            original = capture.image.getpixel(offset)
            current = (rgb & 255, (rgb >> 8) & 255, (rgb >> 16) & 255)
            if rgb < 0 or max(abs(a - b) for a, b in zip(original, current, strict=True)) > 35:
                mismatches += 1
        if mismatches > len(offsets) // 3:
            raise InputAbortedError("The target looks different from the capture. Inspect the current layout.")

        def verify_recipient() -> None:
            verify_input()
            current_control = ops.get_uia_at_point(*screen)
            if (
                current_control.name != label
                or current_control.automation_id != automation_id
                or current_control.control_type != control.control_type
                or not current_control.is_enabled
                or (current_control.is_password and not user_approved)
            ):
                raise InputAbortedError("The control changed before the click.")

        rt.input_driver.click(
            *screen,
            corner_failsafe=cfg.safety.corner_failsafe,
            on_failsafe=lambda: rt.session.trigger_esc_abort("Corner (0,0) failsafe"),
            abort_check=rt.session.check_not_aborted,
            pre_input_verify=verify_recipient,
        )
    return screen


def _click_image_point(
    rt: WFCSRuntime, *, action: str, capture_id: str, hwnd: int | None,
    x: int | None, y: int | None, user_approved: bool,
) -> ToolResponse:
    capture = rt.batch_capture
    if capture is None or capture.capture_id != capture_id:
        raise ValueError("Use a fresh capture_id from wfcs_capture_screen(for_batch=true).")
    if hwnd is not None and hwnd != capture.hwnd:
        raise ValueError("The HWND does not match the capture.")
    if x is None or y is None or not (0 <= x < capture.output_width and 0 <= y < capture.output_height):
        raise ValueError("Provide x and y within the captured image.")
    with rt.session.operation_scope(
        action, timeout_seconds=rt.config_state.config.safety.action_timeout_seconds,
    ):
        if rt.batch_capture is not capture or time.monotonic() >= capture.expires_at:
            raise InputAbortedError("The capture expired or was replaced.")
        rt.batch_capture = None
        sx, sy = _captured_click(rt, capture, (x, y), single=True, user_approved=user_approved)
    return ToolResponse(
        success=True, status="ok", action=action,
        message="Clicked the captured control.",
        details={"hwnd": capture.hwnd, "pid": capture.pid, "x": sx, "y": sy},
    )


def register_input_tools(mcp: FastMCP, rt: WFCSRuntime) -> None:
    """Register all 12 input interaction tools."""

    @mcp.tool(
        name="wfcs_click",
        title="Click Control or Coordinates",
        description=(
            "Click a known label directly with element_name and control_type; exact lookup spans the entire window. For an open language menu try the named ListItem or MenuItem. Coordinates are absolute screen pixels."
        ),
    )
    def wfcs_click(
        x: int | None = None,
        y: int | None = None,
        hwnd: int | None = None,
        automation_id: str | None = None,
        element_name: str | None = None,
        control_type: str | None = None,
        match_index: int | None = None,
        user_approved: bool = False,
    ) -> dict[str, Any]:
        return rt.run_sync(
            "wfcs_click",
            lambda: _execute_click(
                rt,
                action="wfcs_click",
                button="left",
                clicks=1,
                x=x,
                y=y,
                hwnd=hwnd,
                automation_id=automation_id,
                element_name=element_name,
                control_type=control_type,
                match_index=match_index,
                user_approved=user_approved,
            ),
        )

    @mcp.tool(
        name="wfcs_double_click",
        title="Double Click",
        description="Double-click a UIA control or screen coordinates after verification.",
    )
    def wfcs_double_click(
        x: int | None = None,
        y: int | None = None,
        hwnd: int | None = None,
        automation_id: str | None = None,
        element_name: str | None = None,
        control_type: str | None = None,
        match_index: int | None = None,
        user_approved: bool = False,
    ) -> dict[str, Any]:
        return rt.run_sync(
            "wfcs_double_click",
            lambda: _execute_click(
                rt,
                action="wfcs_double_click",
                button="left",
                clicks=2,
                x=x,
                y=y,
                hwnd=hwnd,
                automation_id=automation_id,
                element_name=element_name,
                control_type=control_type,
                match_index=match_index,
                user_approved=user_approved,
            ),
        )

    @mcp.tool(
        name="wfcs_right_click",
        title="Right Click",
        description="Right-click a UIA control or screen coordinates after verification.",
    )
    def wfcs_right_click(
        x: int | None = None,
        y: int | None = None,
        hwnd: int | None = None,
        automation_id: str | None = None,
        element_name: str | None = None,
        control_type: str | None = None,
        match_index: int | None = None,
        user_approved: bool = False,
    ) -> dict[str, Any]:
        return rt.run_sync(
            "wfcs_right_click",
            lambda: _execute_click(
                rt,
                action="wfcs_right_click",
                button="right",
                clicks=1,
                x=x,
                y=y,
                hwnd=hwnd,
                automation_id=automation_id,
                element_name=element_name,
                control_type=control_type,
                match_index=match_index,
                user_approved=user_approved,
            ),
        )

    @mcp.tool(
        name="wfcs_click_and_verify",
        title="Click and Verify Outcome",
        description=(
            "Click a UIA control or coordinates, then poll condition-based until an expected "
            "title or UIA control appears. Use verify_control_exact=true for a known exact name or "
            "automation ID. For screenshot pixels, pass capture_id from capture_screen(for_batch=true) "
            "and x,y in the returned image. The tool moves, clicks, and verifies in one call."
        ),
    )
    def wfcs_click_and_verify(
        x: int | None = None,
        y: int | None = None,
        hwnd: int | None = None,
        automation_id: str | None = None,
        element_name: str | None = None,
        control_type: str | None = None,
        match_index: int | None = None,
        verify_expected_title: str | None = None,
        verify_control_name: str | None = None,
        verify_control_automation_id: str | None = None,
        verify_timeout_seconds: float = 3.0,
        user_approved: bool = False,
        verify_control_exact: bool = False,
        capture_id: str | None = None,
        verify_control_type: str | None = None,
    ) -> dict[str, Any]:
        def _run() -> ToolResponse:
            name = (verify_control_name or "").strip()
            identifier = (verify_control_automation_id or "").strip()
            expected_title = (verify_expected_title or "").strip().casefold()
            if verify_control_exact and not (name or identifier):
                raise ValueError("Direct exact verification needs a control name or automation ID.")
            if capture_id is not None:
                if not (expected_title or name or identifier):
                    raise ValueError("Provide an expected title or control for a captured click.")
                if any(value is not None for value in (automation_id, element_name, control_type, match_index)):
                    raise ValueError("Choose screenshot pixels or a UIA selector.")
                click_res = _click_image_point(
                    rt, action="wfcs_click_and_verify", capture_id=capture_id,
                    hwnd=hwnd, x=x, y=y, user_approved=user_approved,
                )
            else:
                click_res = _execute_click(
                    rt,
                    action="wfcs_click_and_verify",
                    button="left",
                    clicks=1,
                    x=x,
                    y=y,
                    hwnd=hwnd,
                    automation_id=automation_id,
                    element_name=element_name,
                    control_type=control_type,
                    match_index=match_index,
                    user_approved=user_approved,
                )
            if not click_res.success:
                return click_res

            if not (expected_title or name or identifier):
                return click_res

            cfg = rt.config_state.config
            ops = get_ops(rt)
            target_hwnd = int(click_res.details["hwnd"])
            target_pid = int(click_res.details["pid"])
            timeout = min(max(0.1, float(verify_timeout_seconds)), cfg.safety.max_wait_seconds)
            deadline = time.monotonic() + timeout

            while True:
                rt.session.check_not_aborted()
                foreground = ops.get_foreground_window(rt.policy)
                candidate = None
                if foreground is not None and foreground.window.pid == target_pid and foreground.window.is_allowed:
                    if foreground.window.hwnd == target_hwnd:
                        candidate = foreground
                    elif ops.is_owned_window(foreground.window.hwnd, target_hwnd):
                        candidate = foreground

                if candidate is not None:
                    observation = rt.policy.check_observation(
                        candidate.window, hosted_process_name=candidate.hosted_process_name
                    )
                    if not observation.allowed:
                        return blocked_response("wfcs_click_and_verify", observation)
                title_ok = candidate is not None and expected_title in candidate.window.title.casefold()
                ctrl_ok = not (name or identifier)
                if title_ok and not ctrl_ok:
                    with com_initialized():
                        check_hwnd = candidate.window.hwnd
                        if verify_control_exact:
                            ctrl_ok = len(ops.find_exact_uia_controls(
                                check_hwnd, element_name=name or None, automation_id=identifier or None,
                                control_type=verify_control_type,
                            )) == 1
                        else:
                            try:
                                resolve_single_control(
                                    ops.get_uia_root(check_hwnd), automation_id=identifier or None,
                                    element_name=name or None, control_type=verify_control_type,
                                    max_depth=cfg.uia.max_allowed_depth,
                                )
                                ctrl_ok = True
                            except (ControlNotFoundError, AmbiguousControlError):
                                pass

                if title_ok and ctrl_ok:
                    click_res.details["verified_hwnd"] = candidate.window.hwnd
                    click_res.details["post_verified"] = True
                    click_res.verified = True
                    return click_res

                if time.monotonic() >= deadline:
                    return ToolResponse(
                        success=False,
                        status="verification_failed",
                        action="wfcs_click_and_verify",
                        message="Click dispatched, but post-click verification condition was not observed before timeout.",
                        verified=False,
                        details=click_res.details,
                        error="Post-click verification timed out.",
                    )
                ops.sleep(0.05)

        return rt.run_sync("wfcs_click_and_verify", _run)

    @mcp.tool(
        name="wfcs_click_batch",
        title="Batch Click a Stable View",
        description=(
            "Dispatch independent, non-consequential clicks sequentially. Provide UIA targets, "
            "or pass capture_id from wfcs_capture_screen(for_batch=true) and all [x,y] points "
            "in the returned image. Stops on a changed target. Observe final outcomes separately."
        ),
    )
    def wfcs_click_batch(
        targets: list[BatchClickTarget] | None = None,
        hwnd: int | None = None,
        stop_on_error: bool = True,
        capture_id: str | None = None,
        points: list[tuple[int, int]] | None = None,
        delay_seconds: float = 1.0,
    ) -> dict[str, Any]:
        def _run() -> ToolResponse:
            if not 0 <= delay_seconds <= 1:
                raise ValueError("delay_seconds must be between 0 and 1.")
            if bool(targets) == bool(points):
                raise ValueError("Provide either UIA targets or captured image points.")
            ops = get_ops(rt)
            cfg = rt.config_state.config
            capture = rt.batch_capture
            if points:
                if not capture or capture.capture_id != capture_id or time.monotonic() >= capture.expires_at:
                    raise ValueError("Use a fresh capture_id returned by wfcs_capture_screen(for_batch=true).")
                if hwnd is not None and hwnd != capture.hwnd:
                    raise ValueError("The batch HWND does not match the capture.")
                if len(set(points)) != len(points) or any(
                    not (0 <= x < capture.output_width and 0 <= y < capture.output_height)
                    for x, y in points
                ):
                    raise ValueError("Provide distinct points within the captured image.")
            elif capture_id:
                raise ValueError("capture_id is only used with image points.")

            target_hwnd = capture.hwnd if points else hwnd
            initial = resolve_target_window(rt, hwnd=target_hwnd)
            if initial is None:
                raise InputAbortedError("No target window available for the batch.")
            action = "wfcs_click_batch"
            results: list[dict[str, Any]] = []
            dispatched = 0
            items = points or targets or []
            with rt.session.operation_scope(action, timeout_seconds=cfg.safety.action_timeout_seconds):
                if points:
                    if rt.batch_capture is not capture or time.monotonic() >= capture.expires_at:
                        raise InputAbortedError("The batch capture expired or was replaced.")
                    rt.batch_capture = None
                for idx, item in enumerate(items):
                    if idx and delay_seconds:
                        pause_until = time.monotonic() + delay_seconds
                        remaining = pause_until - time.monotonic()
                        while remaining > 0:
                            rt.session.check_not_aborted()
                            ops.sleep(min(0.05, remaining))
                            remaining = pause_until - time.monotonic()
                    try:
                        rt.session.check_not_aborted()
                        current = ops.get_foreground_window(rt.policy)
                        if current is None or (
                            current.window.hwnd, current.window.pid, current.window.title, current.window.rect
                        ) != (
                            initial.window.hwnd, initial.window.pid, initial.window.title, initial.window.rect
                        ):
                            raise InputAbortedError("Window changed. Inspect before continuing the batch.")
                        if points:
                            _captured_click(rt, capture, item)
                            success, status, error = True, "ok", None
                        else:
                            res = _execute_click(
                                rt, action=action, button="left", clicks=1, x=None, y=None,
                                hwnd=initial.window.hwnd, automation_id=item.automation_id,
                                element_name=item.element_name, control_type=item.control_type,
                                match_index=None, user_approved=False, already_locked=True,
                            )
                            success, status, error = res.success, res.status, res.error or res.message
                    except InputAbortedError as exc:
                        success, status, error = False, "verification_failed", str(exc)
                    results.append({"index": idx, "success": success, "status": status})
                    if success:
                        dispatched += 1
                    elif points or stop_on_error:
                        return ToolResponse(
                            success=False, status=status, action=action,
                            message=f"Batch stopped at item {idx + 1}: {error}",
                            details={"completed": dispatched, "total": len(items), "results": results},
                            error=error,
                        )

            return ToolResponse(
                success=dispatched == len(items),
                status="ok" if dispatched == len(items) else "verification_failed",
                action=action,
                message=f"Dispatched {dispatched}/{len(items)} clicks. Verify the result in the app.",
                details={"completed": dispatched, "total": len(items), "results": results},
            )

        return rt.run_sync("wfcs_click_batch", _run)

    @mcp.tool(
        name="wfcs_move_mouse",
        title="Move Mouse Cursor",
        description="Move mouse cursor to screen coordinates (x, y) within an allowlisted window.",
    )
    def wfcs_move_mouse(
        x: int,
        y: int,
        hwnd: int | None = None,
        duration_seconds: float = 0.12,
    ) -> dict[str, Any]:
        def _run() -> ToolResponse:
            target = resolve_target_window(rt, hwnd=hwnd)
            if target is None:
                return ToolResponse(
                    success=False,
                    status="blocked_allowlist",
                    action="wfcs_move_mouse",
                    message="No target window available.",
                )
            dec, pre_verify = build_pre_input_verify(rt, target, point=(x, y))
            if not dec.allowed:
                return blocked_response("wfcs_move_mouse", dec)

            cfg = rt.config_state.config
            with rt.session.operation_scope(
                "wfcs_move_mouse", timeout_seconds=cfg.safety.action_timeout_seconds
            ):
                pre_verify()
                duration = max(0.0, min(2.0, float(duration_seconds)))
                steps = max(1, round(duration * 60))
                rt.input_driver.move_mouse(
                    x,
                    y,
                    steps=steps,
                    duration_seconds=duration,
                    corner_failsafe=cfg.safety.corner_failsafe,
                    on_failsafe=lambda: rt.session.trigger_esc_abort("Corner (0,0) failsafe"),
                    abort_check=rt.session.check_not_aborted,
                )
            return ToolResponse(
                success=True,
                status="ok",
                action="wfcs_move_mouse",
                message=f"Moved cursor to ({x}, {y}).",
                verified=True,
                details={"x": x, "y": y, "hwnd": target.window.hwnd},
            )

        return rt.run_sync("wfcs_move_mouse", _run)

    @mcp.tool(
        name="wfcs_type_text",
        title="Type Unicode Text",
        description=(
            "Type text only while UIA confirms an enabled, writable text field "
            "has keyboard focus. Sensitive/credential fields require user_approved=True. "
            "For a specific field such as Title or Description, pass its "
            "observed UIA name or automation ID. In YouTube Studio, use element_name=Title or Description "
            "to target the edit box by its field label. A visible Studio dialog blocks that edit. "
            "Pass expected_value to verify the entire UIA field value "
            "in the same call. Inspect before retrying a failed verification."
        ),
    )
    def wfcs_type_text(
        text: str,
        hwnd: int | None = None,
        clear_first: bool = False,
        automation_id: str | None = None,
        element_name: str | None = None,
        control_type: str | None = None,
        expected_value: str | None = None,
        user_approved: bool = False,
    ) -> dict[str, Any]:
        def _run() -> ToolResponse:
            cfg = rt.config_state.config
            if len(text) > cfg.safety.max_type_length:
                raise ValueError(
                    f"text length ({len(text)}) exceeds max_type_length ({cfg.safety.max_type_length})."
                )
            target = resolve_target_window(rt, hwnd=hwnd)
            if target is None:
                return ToolResponse(
                    success=False,
                    status="blocked_allowlist",
                    action="wfcs_type_text",
                    message="No target window available.",
                )

            dec, pre_verify = build_pre_input_verify(rt, target, point=None)
            if not dec.allowed:
                return blocked_response("wfcs_type_text", dec)

            ops = get_ops(rt)
            with rt.session.operation_scope(
                "wfcs_type_text", timeout_seconds=cfg.safety.action_timeout_seconds
            ):
                has_uia = any(
                    isinstance(v, str) and v.strip()
                    for v in (automation_id, element_name, control_type)
                )
                if expected_value is not None and not has_uia:
                    raise ValueError("expected_value requires a UIA selector.")
                with com_initialized():
                    studio_editor = None
                    if element_name and target.window.process_name.lower() in SUPPORTED_BROWSER_PROCESSES:
                        try:
                            studio_editor = find_studio_editor(target.window.hwnd, element_name)
                        except LookupError as exc:
                            raise InputAbortedError(str(exc)) from exc
                    active_elem = studio_editor
                    if has_uia and studio_editor is None:
                        try:
                            matched = _resolve_input_control(
                                rt,
                                target.window.hwnd,
                                automation_id=automation_id,
                                element_name=element_name,
                                control_type=control_type,
                            )
                        except AmbiguousControlError as exc:
                            return ToolResponse(
                                success=False,
                                status="validation_error",
                                action="wfcs_type_text",
                                message=str(exc),
                                error=str(exc),
                            )
                        except ControlNotFoundError as exc:
                            return ToolResponse(
                                success=False,
                                status="verification_failed",
                                action="wfcs_type_text",
                                message=str(exc),
                                error=str(exc),
                            )
                        active_elem = matched.adapter
                    elif not has_uia:
                        active_elem = ops.get_focused_uia_element()

                    if (
                        not user_approved
                        and active_elem is not None
                        and is_sensitive_field(
                            is_password=active_elem.is_password,
                            name=active_elem.name,
                            automation_id=active_elem.automation_id,
                            control_type=active_elem.control_type,
                            class_name=active_elem.class_name,
                        )
                    ):
                        return ToolResponse(
                            success=False,
                            status="blocked_sensitive_field",
                            action="wfcs_type_text",
                            message=(
                                "Refusing to type into a password or credential input field "
                                "without explicit user_approved=True."
                            ),
                            error="Sensitive credential field blocked.",
                        )

                    if expected_value is not None and active_elem.get_value() is None:
                        return ToolResponse(
                            success=False,
                            status="verification_failed",
                            action="wfcs_type_text",
                            message="The selected control has no readable UIA value. No text was sent.",
                        )

                    if has_uia:
                        pre_verify()
                        if studio_editor is not None and not studio_editor.is_visible:
                            studio_editor.scroll_into_view()
                        if not active_elem.has_keyboard_focus:
                            active_elem.set_focus()
                            deadline = time.monotonic() + 0.5
                            while not active_elem.has_keyboard_focus and time.monotonic() < deadline:
                                pre_verify()
                                ops.sleep(0.05)

                    def verify_typing_target() -> None:
                        pre_verify()
                        if active_elem is None or not active_elem.has_keyboard_focus:
                            raise InputAbortedError(
                                "Could not verify keyboard focus on the intended text field. "
                                "Inspect the field before retrying."
                            )
                        if studio_editor is not None and not studio_editor.is_visible:
                            raise InputAbortedError("The YouTube Studio text box is not visible.")
                        if not is_element_editable_text(active_elem):
                            raise InputAbortedError(
                                "The focused control is not verified as a writable text field. "
                                "Inspect the field before retrying."
                            )

                    if clear_first and studio_editor is not None:
                        verify_typing_target()
                        if studio_editor.get_value() != "":
                            if not studio_editor.select_text():
                                raise InputAbortedError(
                                    "Could not verify selection of the YouTube Studio field. No text was sent."
                                )
                            if not text:
                                rt.input_driver.press_key(
                                    "backspace",
                                    corner_failsafe=cfg.safety.corner_failsafe,
                                    on_failsafe=lambda: rt.session.trigger_esc_abort("Corner (0,0) failsafe"),
                                    abort_check=rt.session.check_not_aborted,
                                    pre_input_verify=verify_typing_target,
                                )
                    elif clear_first:
                        verify_typing_target()
                        if not active_elem.set_value(""):
                            rt.input_driver.hotkey(
                                ["ctrl", "a"],
                                corner_failsafe=cfg.safety.corner_failsafe,
                                on_failsafe=lambda: rt.session.trigger_esc_abort("Corner (0,0) failsafe"),
                                abort_check=rt.session.check_not_aborted,
                                pre_input_verify=verify_typing_target,
                            )
                            rt.input_driver.press_key(
                                "backspace",
                                corner_failsafe=cfg.safety.corner_failsafe,
                                on_failsafe=lambda: rt.session.trigger_esc_abort("Corner (0,0) failsafe"),
                                abort_check=rt.session.check_not_aborted,
                                pre_input_verify=verify_typing_target,
                            )

                    if text:
                        rt.input_driver.type_text(
                            text,
                            corner_failsafe=cfg.safety.corner_failsafe,
                            on_failsafe=lambda: rt.session.trigger_esc_abort("Corner (0,0) failsafe"),
                            abort_check=rt.session.check_not_aborted,
                            pre_input_verify=verify_typing_target,
                        )

                    if expected_value is not None:
                        # UIA text providers can expose the same line break as CR, CRLF, or LF.
                        expected = expected_value.replace("\r\n", "\n").replace("\r", "\n")
                        deadline = time.monotonic() + 0.5
                        while True:
                            ops.sleep(0.05)
                            rt.session.check_not_aborted()
                            observed = active_elem.get_value()
                            if observed is not None and observed.replace("\r\n", "\n").replace("\r", "\n") == expected:
                                break
                            if time.monotonic() >= deadline:
                                return ToolResponse(
                                    success=False,
                                    status="verification_failed",
                                    action="wfcs_type_text",
                                    message="Input was attempted, but the UIA value did not match. Inspect before retrying.",
                                )

            return ToolResponse(
                success=True,
                status="ok",
                action="wfcs_type_text",
                message=f"Typed {len(text)} character(s) into hwnd={target.window.hwnd}.",
                verified=True,
                details={
                    "hwnd": target.window.hwnd,
                    "length": len(text),
                    "clear_first": clear_first,
                    **({"value_verified": True} if expected_value is not None else {}),
                },
            )

        return rt.run_sync("wfcs_type_text", _run)

    @mcp.tool(
        name="wfcs_press_key",
        title="Press Keyboard Key",
        description="Press a single virtual key (consequential keys like delete require user_approved=True).",
    )
    def wfcs_press_key(
        key: str,
        presses: int = 1,
        hwnd: int | None = None,
        user_approved: bool = False,
    ) -> dict[str, Any]:
        def _run() -> ToolResponse:
            if presses < 1 or presses > 50:
                raise ValueError("presses must be between 1 and 50.")
            target = resolve_target_window(rt, hwnd=hwnd)
            if target is None:
                return ToolResponse(
                    success=False,
                    status="blocked_allowlist",
                    action="wfcs_press_key",
                    message="No target window available.",
                )
            consequential = is_consequential_key(key)
            dec, pre_verify = build_pre_input_verify(
                rt,
                target,
                consequential=consequential,
                user_approved=user_approved,
            )
            if not dec.allowed:
                return blocked_response("wfcs_press_key", dec)

            cfg = rt.config_state.config
            with rt.session.operation_scope(
                "wfcs_press_key", timeout_seconds=cfg.safety.action_timeout_seconds
            ):
                rt.input_driver.press_key(
                    key,
                    presses=presses,
                    corner_failsafe=cfg.safety.corner_failsafe,
                    on_failsafe=lambda: rt.session.trigger_esc_abort("Corner (0,0) failsafe"),
                    abort_check=rt.session.check_not_aborted,
                    pre_input_verify=pre_verify,
                )
            return ToolResponse(
                success=True,
                status="ok",
                action="wfcs_press_key",
                message=f"Pressed key {key!r} x{presses}.",
                verified=True,
                details={"key": key, "presses": presses, "hwnd": target.window.hwnd},
            )

        return rt.run_sync("wfcs_press_key", _run)

    @mcp.tool(
        name="wfcs_hotkey",
        title="Press Keyboard Hotkey",
        description=(
            "Press a key combination (consequential combos and their supersets require user_approved=True)."
        ),
    )
    def wfcs_hotkey(
        keys: list[str],
        hwnd: int | None = None,
        user_approved: bool = False,
    ) -> dict[str, Any]:
        def _run() -> ToolResponse:
            if not keys:
                raise ValueError("keys list must not be empty.")
            target = resolve_target_window(rt, hwnd=hwnd)
            if target is None:
                return ToolResponse(
                    success=False,
                    status="blocked_allowlist",
                    action="wfcs_hotkey",
                    message="No target window available.",
                )
            consequential = is_consequential_hotkey(keys)
            dec, pre_verify = build_pre_input_verify(
                rt,
                target,
                consequential=consequential,
                user_approved=user_approved,
            )
            if not dec.allowed:
                return blocked_response("wfcs_hotkey", dec)

            cfg = rt.config_state.config
            with rt.session.operation_scope(
                "wfcs_hotkey", timeout_seconds=cfg.safety.action_timeout_seconds
            ):
                rt.input_driver.hotkey(
                    keys,
                    corner_failsafe=cfg.safety.corner_failsafe,
                    on_failsafe=lambda: rt.session.trigger_esc_abort("Corner (0,0) failsafe"),
                    abort_check=rt.session.check_not_aborted,
                    pre_input_verify=pre_verify,
                )
            return ToolResponse(
                success=True,
                status="ok",
                action="wfcs_hotkey",
                message=f"Dispatched hotkey {'+'.join(keys)}.",
                verified=True,
                details={"keys": keys, "hwnd": target.window.hwnd},
            )

        return rt.run_sync("wfcs_hotkey", _run)

    @mcp.tool(
        name="wfcs_scroll",
        title="Scroll Mouse Wheel",
        description="Scroll vertically or horizontally inside an allowlisted foreground window.",
    )
    def wfcs_scroll(
        clicks: int,
        horizontal: bool = False,
        x: int | None = None,
        y: int | None = None,
        hwnd: int | None = None,
    ) -> dict[str, Any]:
        def _run() -> ToolResponse:
            if (x is None) != (y is None):
                raise ValueError("Both x and y must be provided together.")
            cfg = rt.config_state.config
            if clicks == 0 or abs(clicks) > cfg.safety.max_scroll_clicks:
                raise ValueError(
                    f"clicks must be non-zero and within +/-{cfg.safety.max_scroll_clicks}."
                )
            target = resolve_target_window(rt, hwnd=hwnd)
            if target is None:
                return ToolResponse(
                    success=False,
                    status="blocked_allowlist",
                    action="wfcs_scroll",
                    message="No target window available.",
                )
            pt = (x, y) if x is not None and y is not None else None
            dec, pre_verify = build_pre_input_verify(rt, target, point=pt)
            if not dec.allowed:
                return blocked_response("wfcs_scroll", dec)

            with rt.session.operation_scope(
                "wfcs_scroll", timeout_seconds=cfg.safety.action_timeout_seconds
            ):
                rt.input_driver.scroll(
                    clicks,
                    horizontal=horizontal,
                    x=x,
                    y=y,
                    corner_failsafe=cfg.safety.corner_failsafe,
                    on_failsafe=lambda: rt.session.trigger_esc_abort("Corner (0,0) failsafe"),
                    abort_check=rt.session.check_not_aborted,
                    pre_input_verify=pre_verify,
                )
            return ToolResponse(
                success=True,
                status="ok",
                action="wfcs_scroll",
                message=f"Scrolled {'horizontally' if horizontal else 'vertically'} by {clicks} click(s).",
                verified=True,
                details={
                    "clicks": clicks,
                    "horizontal": horizontal,
                    "hwnd": target.window.hwnd,
                },
            )

        return rt.run_sync("wfcs_scroll", _run)

    @mcp.tool(
        name="wfcs_drag",
        title="Mouse Drag",
        description="Drag from (start_x, start_y) to (end_x, end_y), always releasing held mouse button on abort.",
    )
    def wfcs_drag(
        start_x: int,
        start_y: int,
        end_x: int,
        end_y: int,
        button: Literal["left", "right", "middle"] = "left",
        duration_seconds: float = 0.15,
        hwnd: int | None = None,
    ) -> dict[str, Any]:
        def _run() -> ToolResponse:
            target = resolve_target_window(rt, hwnd=hwnd)
            if target is None:
                return ToolResponse(
                    success=False,
                    status="blocked_allowlist",
                    action="wfcs_drag",
                    message="No target window available.",
                )
            dec, pre_verify = build_pre_input_verify(
                rt, target, point=(start_x, start_y)
            )
            if not dec.allowed:
                return blocked_response("wfcs_drag", dec)

            cfg = rt.config_state.config
            with rt.session.operation_scope(
                "wfcs_drag", timeout_seconds=cfg.safety.action_timeout_seconds
            ):
                rt.input_driver.drag(
                    start_x,
                    start_y,
                    end_x,
                    end_y,
                    button=button,
                    duration_seconds=max(0.01, min(3.0, float(duration_seconds))),
                    corner_failsafe=cfg.safety.corner_failsafe,
                    on_failsafe=lambda: rt.session.trigger_esc_abort("Corner (0,0) failsafe"),
                    abort_check=rt.session.check_not_aborted,
                    pre_input_verify=pre_verify,
                )
            return ToolResponse(
                success=True,
                status="ok",
                action="wfcs_drag",
                message=f"Dragged from ({start_x}, {start_y}) to ({end_x}, {end_y}).",
                verified=True,
                details={
                    "start_x": start_x,
                    "start_y": start_y,
                    "end_x": end_x,
                    "end_y": end_y,
                    "hwnd": target.window.hwnd,
                },
            )

        return rt.run_sync("wfcs_drag", _run)

    @mcp.tool(
        name="wfcs_wait",
        title="Wait Bounded Duration",
        description="Wait for a bounded number of seconds while remaining interruptible by Esc.",
    )
    def wfcs_wait(seconds: float) -> dict[str, Any]:
        def _run() -> ToolResponse:
            cfg = rt.config_state.config
            if seconds <= 0 or seconds > cfg.safety.max_wait_seconds:
                raise ValueError(
                    f"seconds must be > 0 and <= {cfg.safety.max_wait_seconds}."
                )
            ops = get_ops(rt)
            deadline = time.monotonic() + float(seconds)
            while True:
                rt.session.check_not_aborted()
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                ops.sleep(min(0.05, remaining))
            return ToolResponse(
                success=True,
                status="ok",
                action="wfcs_wait",
                message=f"Waited {seconds:.2f}s.",
                verified=True,
                details={"seconds": seconds},
            )

        return rt.run_sync("wfcs_wait", _run)
