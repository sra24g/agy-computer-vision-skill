"""Window lifecycle MCP tools: focus, launch_app, and close_window."""

from __future__ import annotations

import time
from threading import Event
from typing import TYPE_CHECKING, Any

from anyio import fail_after, to_thread

from wfcs.models import ToolResponse
from wfcs.tools import blocked_response, get_ops, resolve_target_window

if TYPE_CHECKING:
    from mcp.server.fastmcp import FastMCP
    from wfcs.server import WFCSRuntime


def register_window_tools(mcp: FastMCP, rt: WFCSRuntime) -> None:
    """Register window focus, allowlisted app launch, and window close tools."""

    @mcp.tool(
        name="wfcs_focus_window",
        title="Focus Allowlisted Window",
        description="Bring an allowlisted window to the foreground and verify foreground activation.",
    )
    def wfcs_focus_window(
        hwnd: int | None = None,
        title_contains: str | None = None,
        process_name: str | None = None,
    ) -> dict[str, Any]:
        def _run() -> ToolResponse:
            if hwnd is None and not title_contains and not process_name:
                raise ValueError(
                    "Provide hwnd, title_contains, or process_name to identify the window."
                )
            target = resolve_target_window(
                rt,
                hwnd=hwnd,
                title_contains=title_contains,
                process_name=process_name,
            )
            if target is None:
                return ToolResponse(
                    success=False,
                    status="verification_failed",
                    action="wfcs_focus_window",
                    message="No matching window found to focus.",
                )
            dec = rt.policy.check_interaction(
                target.window, hosted_process_name=target.hosted_process_name
            )
            if not dec.allowed:
                return blocked_response("wfcs_focus_window", dec)

            ops = get_ops(rt)
            with rt.session.operation_scope(
                "wfcs_focus_window",
                timeout_seconds=rt.config_state.config.safety.action_timeout_seconds,
            ):
                ok = ops.focus_window(target.window.hwnd)
                fg = ops.get_foreground_window(rt.policy)
                verified = bool(ok and fg is not None and fg.window.hwnd == target.window.hwnd)

            return ToolResponse(
                success=verified,
                status="ok" if verified else "verification_failed",
                action="wfcs_focus_window",
                message=(
                    f"Focused window hwnd={target.window.hwnd} ({target.window.title!r})."
                    if verified
                    else f"Attempted to focus hwnd={target.window.hwnd}, but foreground verification failed."
                ),
                verified=verified,
                details={"window": target.window.model_dump()},
                error=None if verified else "SetForegroundWindow verification failed.",
            )

        return rt.run_sync("wfcs_focus_window", _run)

    @mcp.tool(
        name="wfcs_launch_app",
        title="Launch Allowlisted Application",
        description=(
            "Launch an application from allowed_launch_apps (requires user_approved=True, "
            "strictly validates allowed_args, uses shell=False, and waits for a real PID window)."
        ),
    )
    async def wfcs_launch_app(
        app_name: str,
        args: list[str] | None = None,
        wait_timeout_seconds: float = 5.0,
        user_approved: bool = False,
    ) -> dict[str, Any]:
        action = "wfcs_launch_app"
        cfg = rt.config_state.config
        bounded_wait = min(max(0.2, wait_timeout_seconds), cfg.safety.max_wait_seconds)
        cancelled = Event()

        def check_launch_active() -> None:
            rt.session.check_not_aborted()
            if cancelled.is_set():
                raise TimeoutError("The launch request was cancelled or exceeded its deadline.")

        def _run() -> ToolResponse:
            dec, entry, resolved_exe = rt.policy.check_launch_app(
                app_name,
                args,
                user_approved=user_approved,
            )
            if not dec.allowed or entry is None or resolved_exe is None:
                return blocked_response("wfcs_launch_app", dec)

            ops = get_ops(rt)
            with rt.session.operation_scope(action, timeout_seconds=cfg.safety.action_timeout_seconds):
                check_launch_active()
                proc = ops.launch_process(resolved_exe, list(args or []))
                pid = int(proc.pid)
                deadline = time.monotonic() + bounded_wait
                launched_window = None
                handoff_detected = False

                while True:
                    check_launch_active()
                    windows = ops.list_windows(rt.policy, include_invisible=False)
                    check_launch_active()
                    for item in windows:
                        if item.window.pid == pid and not item.window.is_blocked:
                            launched_window = item.window
                            break
                    if launched_window is not None:
                        break

                    rc = proc.poll()
                    if rc is not None:
                        if rc != 0:
                            return ToolResponse(
                                success=False, status="execution_error", action=action,
                                message=f"'{entry.name}' exited before opening a window (code {rc}).",
                                details={"app_name": entry.name, "pid": pid, "exit_code": rc},
                            )
                        handoff_detected = True
                        break

                    if time.monotonic() >= deadline:
                        break
                    ops.sleep(0.05)

                if launched_window is not None:
                    return ToolResponse(
                        success=True,
                        status="ok",
                        action="wfcs_launch_app",
                        message=f"Launched '{entry.name}' (pid={pid}) and observed window hwnd={launched_window.hwnd}.",
                        verified=True,
                        details={
                            "app_name": entry.name,
                            "pid": pid,
                            "executable": str(resolved_exe),
                            "window": launched_window.model_dump(),
                        },
                    )

                if handoff_detected:
                    return ToolResponse(
                        success=True,
                        status="ok",
                        action="wfcs_launch_app",
                        message=(
                            f"Launched '{entry.name}' (pid={pid}); process exited 0 "
                            "(likely single-instance handoff; new PID window not directly observed)."
                        ),
                        verified=False,
                        details={
                            "app_name": entry.name,
                            "pid": pid,
                            "executable": str(resolved_exe),
                            "single_instance_handoff": True,
                        },
                    )

                return ToolResponse(
                    success=False,
                    status="verification_failed",
                    action="wfcs_launch_app",
                    message=(
                        f"Started '{entry.name}' (pid={pid}), but no visible window appeared "
                        f"within {bounded_wait:.1f}s."
                    ),
                    verified=False,
                    details={
                        "app_name": entry.name,
                        "pid": pid,
                        "executable": str(resolved_exe),
                    },
                    error="Timed out waiting for launched process window.",
                )

        # A launch may wait on native Windows calls. Keep MCP dispatch responsive
        # and leave the operation lock with the worker until its cleanup finishes.
        started = time.monotonic()
        try:
            with fail_after(cfg.safety.action_timeout_seconds + bounded_wait + 10):
                return await to_thread.run_sync(rt.run_sync, action, _run, abandon_on_cancel=True)
        except TimeoutError:
            return rt.make_response(
                success=False, status="execution_error", action=action,
                message="Launch verification exceeded its deadline. Check open windows before retrying.",
                elapsed_ms=round((time.monotonic() - started) * 1000),
                details={"launch_state": "unknown"},
            )
        finally:
            cancelled.set()

    @mcp.tool(
        name="wfcs_close_window",
        title="Close Allowlisted Window",
        description=(
            "Send WM_CLOSE to an allowlisted window (requires user_approved=True) and verify it closes."
        ),
    )
    def wfcs_close_window(
        hwnd: int | None = None,
        title_contains: str | None = None,
        process_name: str | None = None,
        user_approved: bool = False,
    ) -> dict[str, Any]:
        def _run() -> ToolResponse:
            if hwnd is None and not title_contains and not process_name:
                raise ValueError(
                    "Provide hwnd, title_contains, or process_name to identify the window."
                )
            target = resolve_target_window(
                rt,
                hwnd=hwnd,
                title_contains=title_contains,
                process_name=process_name,
            )
            if target is None:
                return ToolResponse(
                    success=False,
                    status="verification_failed",
                    action="wfcs_close_window",
                    message="No matching window found to close.",
                )

            dec = rt.policy.check_interaction(
                target.window,
                hosted_process_name=target.hosted_process_name,
                consequential=True,
                user_approved=user_approved,
            )
            if not dec.allowed:
                return blocked_response("wfcs_close_window", dec)

            ops = get_ops(rt)
            target_hwnd = target.window.hwnd
            with rt.session.operation_scope(
                "wfcs_close_window",
                timeout_seconds=rt.config_state.config.safety.action_timeout_seconds,
            ):
                sent = ops.close_window(target_hwnd)
                if not sent:
                    return ToolResponse(
                        success=False,
                        status="execution_error",
                        action="wfcs_close_window",
                        message=f"Failed to send WM_CLOSE to hwnd={target_hwnd}.",
                        error="PostMessage WM_CLOSE failed.",
                    )

                deadline = time.monotonic() + 2.5
                closed = False
                while time.monotonic() < deadline:
                    rt.session.check_not_aborted()
                    if ops.inspect_window(target_hwnd, rt.policy) is None:
                        closed = True
                        break
                    ops.sleep(0.05)

            return ToolResponse(
                success=closed,
                status="ok" if closed else "verification_failed",
                action="wfcs_close_window",
                message=(
                    f"Closed window hwnd={target_hwnd}."
                    if closed
                    else f"Sent WM_CLOSE to hwnd={target_hwnd}, but window remained open (e.g. save prompt)."
                ),
                verified=closed,
                details={"hwnd": target_hwnd, "title": target.window.title},
            )

        return rt.run_sync("wfcs_close_window", _run)
