"""Observation, session, emergency stop, capture, and UIA inspection MCP tools."""

from __future__ import annotations

import base64
import json
import time
from pathlib import Path
from uuid import uuid4
from typing import TYPE_CHECKING, Any, Literal

from mcp.types import ImageContent, TextContent, ToolAnnotations

from wfcs import __version__
from wfcs.models import BatchCapture, ToolResponse
from wfcs.services.session import SessionAbortedError
from wfcs.tools import (
    blocked_response,
    com_initialized,
    find_chrome_profile_window,
    get_ops,
    resolve_target_window,
)
from wfcs.uia.controls import AmbiguousControlError, ControlNotFoundError, resolve_single_control
from wfcs.uia.tree import inspect_ui_tree
from wfcs.win32.capture import encode_image_in_memory
from wfcs.win32.input import InputAbortedError

if TYPE_CHECKING:
    from mcp.server.fastmcp import FastMCP
    from wfcs.server import WFCSRuntime

_READ_ONLY_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=True,
    destructiveHint=False,
    idempotentHint=True,
    openWorldHint=False,
)


def register_observation_tools(mcp: FastMCP, rt: WFCSRuntime) -> None:
    """Register status, session, emergency stop, window inspection, capture, and UIA tools."""
    from wfcs.server import ACTIVITY_APP_URI

    @mcp.tool(
        name="wfcs_get_status",
        title="Get WFCS Status",
        description=(
            "Use compact=true for task startup. Full status includes session activity, "
            "DPI awareness, and sanitized error summary."
        ),
        annotations=_READ_ONLY_ANNOTATIONS,
    )
    def wfcs_get_status(intent: Literal["chrome_profile"] | None = None, compact: bool = False) -> dict[str, Any]:
        def _run() -> ToolResponse:
            cfg = rt.config_state.config
            ops = get_ops(rt)
            if intent == "chrome_profile":
                stopped = rt.policy.is_emergency_stopped()
                allowed = rt.policy.is_allowed_app("chrome.exe")
                if stopped or cfg.mode != "interactive" or not allowed:
                    reason = "blocked_emergency_stop" if stopped else (
                        "blocked_read_only" if cfg.mode != "interactive" else "blocked_allowlist"
                    )
                    return ToolResponse(success=False, status=reason, action="wfcs_get_status",
                                        message=f"Chrome profile switch blocked: {reason}.")
                target, count = find_chrome_profile_window(rt)
                details: dict[str, Any] = {"mode": cfg.mode, "emergency_stop": False}
                if target is not None:
                    details.update(chrome_window_state="ready", hwnd=target.window.hwnd,
                                   next_tool="wfcs_switch_chrome_profile")
                    message = "Use the selected Chrome window to switch to the exact profile name."
                elif count:
                    details.update(chrome_window_state="ambiguous", next_tool="wfcs_list_windows")
                    message = "Several allowlisted Chrome windows are available. Select one by HWND."
                else:
                    details["chrome_window_state"] = "missing"
                    chrome = next(
                        (app for app in cfg.allowed_launch_apps
                         if Path(app.executable.strip().strip('"').strip("'")).name.casefold() == "chrome.exe"),
                        None,
                    )
                    if chrome is None:
                        message = "No allowlisted Chrome window is open. Open Chrome to continue."
                    else:
                        details.update(next_tool="wfcs_launch_app", app_name=chrome.name)
                        message = "No allowlisted Chrome window is open. Launch Chrome with user approval."
                return ToolResponse(
                    success=True, status="ok", action="wfcs_get_status", verified=True,
                    message=message, details=details,
                )
            fg = ops.get_foreground_window(rt.policy)
            if compact:
                stopped = rt.policy.is_emergency_stopped()
                window = None
                if fg is not None:
                    window = {"hwnd": fg.window.hwnd, "process_name": fg.window.process_name,
                              "is_allowed": fg.window.is_allowed, "is_blocked": fg.window.is_blocked}
                    if fg.window.is_allowed and not fg.window.is_blocked:
                        window["title"] = fg.window.title
                return ToolResponse(
                    success=True, status="ok", action="wfcs_get_status", verified=True,
                    message="Emergency stop active." if stopped else f"CS {__version__}: {cfg.mode}.",
                    details={"version": __version__, "mode": cfg.mode, "emergency_stop": stopped,
                             "config_status": rt.config_state.load_status,
                             "allowed_apps": list(cfg.allowed_apps), "foreground_window": window},
                )
            details = {
                "version": __version__,
                "mode": cfg.mode,
                "config_status": rt.config_state.load_status,
                "config_error": rt.config_state.load_error,
                "config_path": str(rt.config_state.config_path),
                "data_dir": str(rt.config_state.data_dir),
                "previous_tasks_directory": str(rt.history.directory),
                "dpi_mode": rt.dpi_mode,
                "emergency_stop": rt.policy.is_emergency_stopped(),
                "allowed_apps": list(cfg.allowed_apps),
                "allowed_launch_apps": [a.name for a in cfg.allowed_launch_apps],
                "require_approval_for_consequential": cfg.require_approval_for_consequential,
                "restrict_observation_to_allowlist": cfg.restrict_observation_to_allowlist,
                "session": rt.session.get_snapshot(),
                "telemetry": rt.telemetry.get_summary(),
                "foreground_window": fg.window.model_dump() if fg else None,
            }
            return ToolResponse(
                success=True,
                status="ok",
                action="wfcs_get_status",
                message=f"CS v{__version__} ready (mode={cfg.mode}).",
                verified=True,
                details=details,
            )

        return rt.run_sync("wfcs_get_status", _run)

    @mcp.tool(
        name="wfcs_start_session",
        title="Start WFCS Session",
        description=(
            "Start a desktop automation session, enabling the Esc emergency-stop keyboard hook "
            "and capture-excluded activity card. Pass workflow and the current HWND to save a named "
            "replay after success. Browser workflows also require the repeatable HTTPS workflow_url."
        ),
    )
    def wfcs_start_session(
        goal: str = "Desktop task", workflow: str | None = None,
        hwnd: int | None = None, workflow_url: str | None = None,
    ) -> dict[str, Any]:
        def _run() -> ToolResponse:
            if rt.policy.is_emergency_stopped():
                return ToolResponse(
                    success=False,
                    status="blocked_emergency_stop",
                    action="wfcs_start_session",
                    message="Emergency stop is active; clear it with user_approved=True first.",
                    error="Emergency stop active.",
                )
            was_active = rt.session.get_snapshot()["active"]
            recording = None
            if workflow is not None:
                from wfcs.tools.workflow_tools import start_recording

                if was_active:
                    raise ValueError("Finish the active session before recording another workflow.")
                recording = start_recording(rt, workflow, hwnd, workflow_url)
            elif workflow_url is not None:
                raise ValueError("Provide a workflow name with its URL.")
            snap = rt.session.start(goal=goal)
            if not was_active and not rt.policy.is_emergency_stopped():
                rt.history.begin(goal, recording)
            if rt.policy.is_emergency_stopped():
                rt.history.discard()
            return ToolResponse(
                success=True,
                status="ok",
                action="wfcs_start_session",
                message=f"Session started for goal: {snap['goal']}.",
                verified=True,
                details={"session": snap},
            )

        return rt.run_sync("wfcs_start_session", _run)

    @mcp.tool(
        name="wfcs_finish_session",
        title="Finish WFCS Session",
        description="Finish the active WFCS desktop session and restore the Windows cursor.",
    )
    def wfcs_finish_session(summary: str = "Session completed", completed: bool = True) -> dict[str, Any]:
        def _run() -> ToolResponse:
            snap = rt.session.finish(summary=summary)
            saved = None
            save_error = None
            try:
                saved = rt.history.finish(
                    summary, completed=completed and not rt.policy.is_emergency_stopped()
                )
            except OSError as exc:
                rt.logger.warning("Could not save WFCS task history: %s", exc)
                save_error = "Could not write the task history to disk."
            return ToolResponse(
                success=True,
                status="ok",
                action="wfcs_finish_session",
                message=save_error or "WFCS session finished.",
                verified=True,
                details={"session": snap, "previous_task": saved, "history_error": save_error},
            )

        return rt.run_sync("wfcs_finish_session", _run)

    @mcp.tool(
        name="wfcs_previous_tasks",
        title="Search Completed WFCS Tasks",
        description=(
            "Search local completed task history by goal or summary. Specify task_id to read "
            "the saved JSON audit. For repeatable desktop clicks use wfcs_replay_workflow."
        ),
        annotations=_READ_ONLY_ANNOTATIONS,
    )
    def wfcs_previous_tasks(
        query: str = "", task_id: str | None = None, limit: int = 5
    ) -> dict[str, Any]:
        def _run() -> ToolResponse:
            details = {"task": rt.history.load(task_id)} if task_id else {
                "tasks": rt.history.search(query, limit)
            }
            return ToolResponse(
                success=True, status="ok", action="wfcs_previous_tasks", verified=True,
                message="Loaded local task history.", details=details,
            )

        return rt.run_sync("wfcs_previous_tasks", _run)

    @mcp.tool(
        name="wfcs_activity_panel",
        title="WFCS Activity Panel",
        description="Open or refresh the interactive WFCS Activity Panel UI.",
        annotations=_READ_ONLY_ANNOTATIONS,
        meta={
            "ui": {"resourceUri": ACTIVITY_APP_URI},
            "com.google.antigravity/ui": {
                "entrypoints": [
                    {"type": "aux_pane", "title": "WFCS Activity"},
                    {"type": "global", "title": "WFCS Activity"},
                ]
            },
        },
    )
    def wfcs_activity_panel() -> dict[str, Any]:
        def _run() -> ToolResponse:
            cfg = rt.config_state.config
            return ToolResponse(
                success=True,
                status="ok",
                action="wfcs_activity_panel",
                message="WFCS Activity Panel status snapshot.",
                verified=True,
                details={
                    "mode": cfg.mode,
                    "emergency_stop": rt.policy.is_emergency_stopped(),
                    "session": rt.session.get_snapshot(),
                },
            )

        return rt.run_sync("wfcs_activity_panel", _run)

    @mcp.tool(
        name="wfcs_emergency_stop",
        title="WFCS Emergency Stop",
        description=(
            "Trigger emergency stop immediately, or clear an active stop when "
            "clear=True and user_approved=True."
        ),
    )
    def wfcs_emergency_stop(
        clear: bool = False,
        user_approved: bool = False,
        reason: str = "Emergency stop triggered",
    ) -> dict[str, Any]:
        def _run() -> ToolResponse:
            if clear:
                dec = rt.policy.clear_emergency_stop(user_approved=user_approved)
                if not dec.allowed:
                    return blocked_response("wfcs_emergency_stop", dec)
                rt.session.clear_abort_state()
                return ToolResponse(
                    success=True,
                    status="ok",
                    action="wfcs_emergency_stop",
                    message="Emergency stop cleared.",
                    verified=True,
                    details={"emergency_stop": False},
                )

            rt.session.trigger_esc_abort(reason=reason)
            return ToolResponse(
                success=True,
                status="ok",
                action="wfcs_emergency_stop",
                message=f"Emergency stop latched: {reason}",
                verified=True,
                details={
                    "emergency_stop": True,
                    "stop_file": str(rt.policy.stop_file_path),
                },
            )

        return rt.run_sync("wfcs_emergency_stop", _run)

    @mcp.tool(
        name="wfcs_quick_check",
        title="Quick Foreground Check",
        description=(
            "Inspect the foreground window title, process, and policy status in a single call."
        ),
        annotations=_READ_ONLY_ANNOTATIONS,
    )
    def wfcs_quick_check(expected_title: str | None = None) -> dict[str, Any]:
        def _run() -> ToolResponse:
            ops = get_ops(rt)
            fg = ops.get_foreground_window(rt.policy)
            if fg is None:
                return ToolResponse(
                    success=False,
                    status="verification_failed",
                    action="wfcs_quick_check",
                    message="No active foreground window detected.",
                    verified=False,
                )
            obs_dec = rt.policy.check_observation(
                fg.window, hosted_process_name=fg.hosted_process_name
            )
            if not obs_dec.allowed:
                return blocked_response("wfcs_quick_check", obs_dec)

            title_matched = True
            if expected_title is not None and expected_title.strip():
                title_matched = (
                    expected_title.strip().lower() in fg.window.title.lower()
                )
            return ToolResponse(
                success=title_matched,
                status="ok" if title_matched else "verification_failed",
                action="wfcs_quick_check",
                message=(
                    f"Foreground: '{fg.window.title}' ({fg.window.process_name})"
                    if title_matched
                    else f"Expected title containing {expected_title!r}, found {fg.window.title!r}."
                ),
                verified=title_matched,
                details={
                    "window": fg.window.model_dump(),
                    "hosted_process_name": fg.hosted_process_name,
                    "emergency_stop": rt.policy.is_emergency_stopped(),
                },
            )

        return rt.run_sync("wfcs_quick_check", _run)

    @mcp.tool(
        name="wfcs_list_windows",
        title="List Desktop Windows",
        description="List top-level Windows 11 windows with allowlist and blocked classification.",
        annotations=_READ_ONLY_ANNOTATIONS,
    )
    def wfcs_list_windows(include_invisible: bool = False) -> dict[str, Any]:
        def _run() -> ToolResponse:
            ops = get_ops(rt)
            items = ops.list_windows(rt.policy, include_invisible=include_invisible)
            windows = []
            for entry in items:
                if rt.policy.config.restrict_observation_to_allowlist and not entry.window.is_allowed:
                    continue
                if entry.window.is_blocked:
                    # Redact sensitive title details while still reporting blocked entry existence
                    dumped = entry.window.model_dump()
                    dumped["title"] = "[BLOCKED WINDOW]"
                    windows.append(dumped)
                else:
                    windows.append(entry.window.model_dump())

            return ToolResponse(
                success=True,
                status="ok",
                action="wfcs_list_windows",
                message=f"Listed {len(windows)} windows.",
                verified=True,
                details={"count": len(windows), "windows": windows},
            )

        return rt.run_sync("wfcs_list_windows", _run)

    @mcp.tool(
        name="wfcs_get_active_window",
        title="Get Active Window",
        description="Return metadata for the currently focused foreground window.",
        annotations=_READ_ONLY_ANNOTATIONS,
    )
    def wfcs_get_active_window() -> dict[str, Any]:
        def _run() -> ToolResponse:
            ops = get_ops(rt)
            fg = ops.get_foreground_window(rt.policy)
            if fg is None:
                return ToolResponse(
                    success=False,
                    status="execution_error",
                    action="wfcs_get_active_window",
                    message="No active foreground window found.",
                )
            obs_dec = rt.policy.check_observation(
                fg.window, hosted_process_name=fg.hosted_process_name
            )
            if not obs_dec.allowed:
                return blocked_response("wfcs_get_active_window", obs_dec)

            return ToolResponse(
                success=True,
                status="ok",
                action="wfcs_get_active_window",
                message=f"Active window: {fg.window.title!r} ({fg.window.process_name}).",
                verified=True,
                details={
                    "window": fg.window.model_dump(),
                    "hosted_process_name": fg.hosted_process_name,
                },
            )

        return rt.run_sync("wfcs_get_active_window", _run)

    @mcp.tool(
        name="wfcs_capture_screen",
        title="Capture Screen or Window",
        description=(
            "Capture a targeted window (PrintWindow) or full monitor (MSS) strictly in memory. "
            "Refuses full-desktop capture if any visible non-minimized window is blocked. "
            "Set for_batch=true with the foreground window HWND to obtain a short-lived capture_id."
        ),
        annotations=_READ_ONLY_ANNOTATIONS,
    )
    def wfcs_capture_screen(
        hwnd: int | None = None,
        monitor_index: int = 0,
        image_format: Literal["png", "jpeg"] | None = None,
        max_width: int | None = None,
        max_height: int | None = None,
        for_batch: bool = False,
    ) -> list[TextContent | ImageContent]:
        t0 = time.monotonic()
        ops = get_ops(rt)
        cfg = rt.config_state.config
        sc = cfg.screenshot

        def _err(
            status: Any, msg: str, details: dict[str, Any] | None = None,
        ) -> list[TextContent | ImageContent]:
            elapsed = int((time.monotonic() - t0) * 1000)
            payload = rt.make_response(
                success=False,
                status=status,
                action="wfcs_capture_screen",
                message=msg,
                verified=False,
                elapsed_ms=elapsed,
                details=details,
                error=msg,
            )
            resp = ToolResponse.model_validate(payload)
            return [TextContent(type="text", text=resp.model_dump_json())]

        rt.batch_capture = None
        try:
            if for_batch and hwnd is None:
                return _err("validation_error", "Batch captures require the foreground window HWND.")
            if for_batch:
                foreground = ops.get_foreground_window(rt.policy)
                if foreground is None or foreground.window.hwnd != hwnd:
                    details = {"hwnd": hwnd, "next_tool": "wfcs_focus_window"}
                    if foreground is not None and foreground.window.is_allowed:
                        details["foreground_hwnd"] = foreground.window.hwnd
                    return _err(
                        "verification_failed",
                        "Batch capture requires the foreground HWND. Focus the target for clicking or omit for_batch for inspection only.",
                        details,
                    )
                batch_bounds = ops.get_capture_rect(hwnd)
            fmt = image_format or sc.default_format
            if fmt not in ("png", "jpeg"):
                return _err("validation_error", f"Unsupported image_format={fmt!r}.")
            bound_w = min(max_width, sc.max_width) if max_width is not None else sc.max_width
            bound_h = min(max_height, sc.max_height) if max_height is not None else sc.max_height
            if bound_w < 160 or bound_h < 120:
                return _err("validation_error", "Capture bounds must be at least 160x120.")

            if hwnd is not None:
                target = ops.inspect_window(hwnd, rt.policy)
                if target is None:
                    return _err("execution_error", f"Window hwnd={hwnd} does not exist.")
                obs_dec = rt.policy.check_observation(
                    target.window, hosted_process_name=target.hosted_process_name
                )
                if not obs_dec.allowed:
                    return _err(obs_dec.status, obs_dec.reason)
                if target.window.is_minimized:
                    return _err(
                        "verification_failed",
                        f"Window hwnd={hwnd} is minimized and cannot be captured.",
                    )
                initial_bounds = batch_bounds if for_batch else ops.get_capture_rect(hwnd)
                img = ops.capture_window(hwnd, cfg.safety.action_timeout_seconds)
                source_desc = f"window:{hwnd}"
            else:
                visible_entries = ops.list_windows(rt.policy, include_invisible=False)
                windows = [e.window for e in visible_entries]
                desk_dec = rt.policy.check_visible_windows_for_desktop_capture(windows)
                if not desk_dec.allowed:
                    return _err(desk_dec.status, desk_dec.reason)
                if cfg.restrict_observation_to_allowlist:
                    disallowed = [
                        w.process_name
                        for w in windows
                        if not w.is_minimized and not w.is_allowed
                    ]
                    if disallowed:
                        return _err(
                            "blocked_allowlist",
                            "Full-desktop capture blocked while non-allowlisted windows are visible.",
                        )
                img = ops.capture_desktop(monitor_index)
                source_desc = f"monitor:{monitor_index}"

            raw_bytes, mime_type, out_w, out_h = encode_image_in_memory(
                img,
                fmt=fmt,
                max_width=bound_w,
                max_height=bound_h,
                jpeg_quality=sc.jpeg_quality,
            )
            extra = {}
            if hwnd is not None:
                bounds = ops.get_capture_rect(hwnd)
                if initial_bounds == bounds and img.size == (bounds.width, bounds.height):
                    extra["screen_mapping"] = {
                        "origin": [bounds.left, bounds.top],
                        "scale": [bounds.width / out_w, bounds.height / out_h],
                    }
            if for_batch:
                current = ops.get_foreground_window(rt.policy)
                if (
                    current is None
                    or (current.window.hwnd, current.window.pid, current.window.title)
                    != (hwnd, target.window.pid, target.window.title)
                    or ops.get_capture_rect(hwnd) != batch_bounds
                    or img.size != (batch_bounds.width, batch_bounds.height)
                ):
                    return _err("verification_failed", "Window changed during capture.")
                capture_id = uuid4().hex[:12]
                rt.batch_capture = BatchCapture(
                    capture_id, time.monotonic() + 90, hwnd, target.window.pid,
                    target.window.title, batch_bounds, out_w, out_h, img,
                )
                extra.update(capture_id=capture_id, expires_in_seconds=90)
            b64_data = base64.b64encode(raw_bytes).decode("ascii")
            elapsed = int((time.monotonic() - t0) * 1000)
            payload = rt.make_response(
                success=True,
                status="ok",
                action="wfcs_capture_screen",
                message=f"Captured {source_desc} ({out_w}x{out_h}, {mime_type}) in memory.",
                verified=True,
                elapsed_ms=elapsed,
                details={
                    "source": source_desc,
                    "width": out_w,
                    "height": out_h,
                    "mime_type": mime_type,
                    "bytes": len(raw_bytes),
                    **extra,
                },
            )
            resp = ToolResponse.model_validate(payload)
            return [
                TextContent(type="text", text=resp.model_dump_json()),
                ImageContent(type="image", data=b64_data, mimeType=mime_type),
            ]
        except Exception as exc:
            return _err("execution_error", str(exc))

    @mcp.tool(
        name="wfcs_get_ui_tree",
        title="Inspect UI Automation Tree",
        description=(
            "Query the UI Automation hierarchy or compact actionable controls (BFS, up to 24) "
            "with password/credential redaction. Use exact_match=true with name_filter "
            "for a targeted native UIA search, without walking the tree."
        ),
        annotations=_READ_ONLY_ANNOTATIONS,
    )
    def wfcs_get_ui_tree(
        hwnd: int | None = None,
        max_depth: int | None = None,
        max_elements: int | None = None,
        control_type_filter: str | None = None,
        name_filter: str | None = None,
        compact: bool = False,
        exact_match: bool = False,
    ) -> dict[str, Any]:
        def _run() -> ToolResponse:
            cfg = rt.config_state.config
            target = resolve_target_window(rt, hwnd=hwnd)
            if target is None:
                return ToolResponse(
                    success=False,
                    status="execution_error",
                    action="wfcs_get_ui_tree",
                    message="No target window available for UIA inspection.",
                )
            obs_dec = rt.policy.check_observation(
                target.window, hosted_process_name=target.hosted_process_name
            )
            if not obs_dec.allowed:
                return blocked_response("wfcs_get_ui_tree", obs_dec)

            depth = min(
                max_depth if max_depth is not None else (
                    cfg.uia.max_allowed_depth if compact else cfg.uia.default_max_depth
                ),
                cfg.uia.max_allowed_depth,
            )
            elements_cap = min(
                max_elements if max_elements is not None else cfg.uia.default_max_elements,
                cfg.uia.max_allowed_elements,
            )
            if depth < 1 or elements_cap < 1:
                raise ValueError("max_depth and max_elements must be >= 1.")

            ops = get_ops(rt)
            with com_initialized():
                details: dict[str, Any] = {"hwnd": target.window.hwnd, "title": target.window.title}
                if exact_match:
                    if not name_filter or not name_filter.strip():
                        raise ValueError("exact_match requires an exact name_filter.")
                    from wfcs.uia.tree import COMPACT_ACTIONABLE_LIMIT, _node_from_element

                    matches = ops.find_exact_uia_controls(
                        target.window.hwnd, element_name=name_filter, control_type=control_type_filter,
                    )
                    limit = min(elements_cap, COMPACT_ACTIONABLE_LIMIT)
                    controls = [_node_from_element(c, redact_passwords=cfg.uia.redact_password_values)
                                for c in matches[:limit]]
                    details.update(compact=True, included_count=len(controls), visited_count=len(matches),
                                   truncated=len(matches) > limit, controls=[c.model_dump() for c in controls])
                else:
                    result = inspect_ui_tree(
                        ops.get_uia_root(target.window.hwnd),
                        max_depth=depth,
                        max_elements=elements_cap,
                        control_type_filter=control_type_filter,
                        name_filter=name_filter,
                        compact=compact,
                        redact_passwords=cfg.uia.redact_password_values,
                    )
                    details.update(compact=compact, included_count=result.included_count,
                                   visited_count=result.visited_count, truncated=result.truncated)
                    if compact:
                        details["controls"] = [c.model_dump() for c in result.compact_controls]
                    else:
                        details["tree"] = result.tree.model_dump() if result.tree else None

            return ToolResponse(
                success=True,
                status="ok",
                action="wfcs_get_ui_tree",
                message=f"Inspected {details['included_count']} UIA element(s) for hwnd={target.window.hwnd}.",
                verified=True,
                details=details,
            )

        return rt.run_sync("wfcs_get_ui_tree", _run)

    @mcp.tool(
        name="wfcs_click_and_observe",
        title="Click and Observe the Next View",
        description=(
            "Move and click a known UIA control or point, then return the resulting view in one call. "
            "Default uses compact UIA with a screenshot fallback if no controls match. "
            "Use exact_match=true with a known name_filter to query UIA directly. "
            "Set view=image for visually driven work. For image pixels pass the capture_id from a "
            "previous screenshot and its x,y. Inspect the returned view before making another input."
        ),
    )
    def wfcs_click_and_observe(
        hwnd: int,
        x: int | None = None,
        y: int | None = None,
        capture_id: str | None = None,
        element_name: str | None = None,
        automation_id: str | None = None,
        control_type: str | None = None,
        view: Literal["auto", "image"] = "auto",
        name_filter: str | None = None,
        user_approved: bool = False,
        exact_match: bool = False,
    ) -> list[TextContent | ImageContent]:
        from wfcs.tools.input_tools import _click_image_point, _execute_click

        started = time.monotonic()
        action = "wfcs_click_and_observe"
        target = None

        def click() -> ToolResponse:
            nonlocal target
            if capture_id is not None:
                if any(value is not None for value in (element_name, automation_id, control_type)):
                    raise ValueError("Choose screenshot pixels or a UIA selector.")
                result = _click_image_point(
                    rt, action=action, capture_id=capture_id, hwnd=hwnd, x=x, y=y,
                    user_approved=user_approved,
                )
            else:
                result = _execute_click(
                    rt, action=action, button="left", clicks=1, x=x, y=y, hwnd=hwnd,
                    element_name=element_name, automation_id=automation_id, control_type=control_type,
                    match_index=None, user_approved=user_approved,
                )
            if result.success:
                ops = get_ops(rt)
                ops.sleep(0.15)
                rt.session.check_not_aborted()
                foreground = ops.get_foreground_window(rt.policy)
                if (
                    foreground and foreground.window.pid == result.details["pid"]
                    and (foreground.window.hwnd == hwnd or ops.is_owned_window(foreground.window.hwnd, hwnd))
                ):
                    target = foreground.window.hwnd
                elif foreground and rt.policy.check_observation(
                    foreground.window, hosted_process_name=foreground.hosted_process_name,
                ).allowed and foreground.window.is_allowed:
                    result.details["foreground_hwnd"] = foreground.window.hwnd
                    result.details["next_tool"] = "wfcs_get_ui_tree"
            return result

        result = rt.run_sync(action, click)

        def respond(images: tuple[ImageContent, ...] = ()) -> list[TextContent | ImageContent]:
            result["details"]["click_elapsed_ms"] = result["elapsed_ms"]
            result["elapsed_ms"] = round((time.monotonic() - started) * 1000)
            return [TextContent(type="text", text=json.dumps(result)), *images]

        if not result["success"] or target is None:
            if result["success"]:
                result["message"] += " Foreground changed; inspect it before any further input."
            return respond()

        if view == "auto":
            tree = wfcs_get_ui_tree(
                hwnd=target, compact=True, name_filter=name_filter, exact_match=exact_match,
            )
            if not tree["success"] and tree["status"] not in {"execution_error", "verification_failed"}:
                result["details"]["observation"] = tree
                return respond()
            details = tree["details"]
            if details.get("included_count"):
                controls = details["controls"]
                result["details"]["observation"] = {
                    "hwnd": target,
                    "title": details["title"],
                    "truncated": details["truncated"] or len(controls) > 12,
                    "controls": [
                        {"name": node["name"][:120], "control_type": node["control_type"],
                         "automation_id": node["automation_id"]}
                        for node in controls[:12]
                    ],
                }
                return respond()
        capture = wfcs_capture_screen(hwnd=target, for_batch=True)
        result["details"]["observation"] = json.loads(capture[0].text)
        return respond(tuple(item for item in capture[1:] if isinstance(item, ImageContent)))

    @mcp.tool(
        name="wfcs_wait_for_control",
        title="Wait for UIA Control",
        description=(
            "Wait for a visible, enabled UIA control. Use exact_match=true with its known exact name "
            "or automation ID for direct Windows lookup without traversing the full UI tree."
        ),
        annotations=_READ_ONLY_ANNOTATIONS,
    )
    def wfcs_wait_for_control(
        hwnd: int | None = None,
        automation_id: str | None = None,
        element_name: str | None = None,
        control_type: str | None = None,
        timeout_seconds: float = 10.0,
        match_index: int | None = None,
        exact_match: bool = False,
    ) -> dict[str, Any]:
        def _run() -> ToolResponse:
            name = (element_name or "").strip()
            identifier = (automation_id or "").strip()
            if exact_match and (not (name or identifier) or match_index is not None):
                raise ValueError("Direct exact lookup needs a name or automation ID and no match_index.")
            cfg = rt.config_state.config
            bounded_timeout = min(
                max(0.1, float(timeout_seconds)),
                cfg.safety.max_wait_seconds,
            )
            target = resolve_target_window(rt, hwnd=hwnd)
            if target is None:
                return ToolResponse(
                    success=False,
                    status="execution_error",
                    action="wfcs_wait_for_control",
                    message="No target window available.",
                )
            obs_dec = rt.policy.check_observation(
                target.window, hosted_process_name=target.hosted_process_name
            )
            if not obs_dec.allowed:
                return blocked_response("wfcs_wait_for_control", obs_dec)

            ops = get_ops(rt)
            deadline = time.monotonic() + bounded_timeout
            last_error = "Control not found."
            with com_initialized():
                while True:
                    rt.session.check_not_aborted()
                    current = ops.inspect_window(target.window.hwnd, rt.policy)
                    if current is None or current.window.pid != target.window.pid:
                        raise InputAbortedError("The observed window closed or changed.")
                    decision = rt.policy.check_observation(
                        current.window, hosted_process_name=current.hosted_process_name
                    )
                    if not decision.allowed:
                        return blocked_response("wfcs_wait_for_control", decision)
                    try:
                        if exact_match:
                            matches = ops.find_exact_uia_controls(
                                target.window.hwnd, automation_id=identifier or None,
                                element_name=name or None, control_type=(control_type or "").strip() or None,
                            )
                            if not matches:
                                raise ControlNotFoundError("The exact control is not visible yet.")
                            if len(matches) != 1:
                                raise AmbiguousControlError("More than one exact control matched.", [])
                            matched = matches[0]
                        else:
                            matched = resolve_single_control(
                                ops.get_uia_root(target.window.hwnd),
                                automation_id=automation_id,
                                element_name=element_name,
                                control_type=control_type,
                                match_index=match_index,
                                max_depth=cfg.uia.max_allowed_depth,
                            )
                        return ToolResponse(
                            success=True,
                            status="ok",
                            action="wfcs_wait_for_control",
                            message=f"Found control {matched.control_type}:{matched.name!r}.",
                            verified=True,
                            details={
                                "hwnd": target.window.hwnd,
                                "name": matched.name,
                                "control_type": matched.control_type,
                                "automation_id": matched.automation_id,
                                "rect": matched.rect.model_dump() if matched.rect else None,
                            },
                        )
                    except AmbiguousControlError as exc:
                        return ToolResponse(
                            success=False,
                            status="validation_error",
                            action="wfcs_wait_for_control",
                            message=str(exc),
                            error=str(exc),
                        )
                    except ControlNotFoundError as exc:
                        last_error = str(exc)

                    if time.monotonic() >= deadline:
                        return ToolResponse(
                            success=False,
                            status="verification_failed",
                            action="wfcs_wait_for_control",
                            message=f"Timed out after {bounded_timeout:.1f}s: {last_error}",
                            verified=False,
                            error=last_error,
                        )
                    ops.sleep(0.05)

        return rt.run_sync("wfcs_wait_for_control", _run)
