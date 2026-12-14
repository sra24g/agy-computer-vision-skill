"""Replay verified UI Automation actions with a fresh window and page guard."""
from __future__ import annotations

import time
from typing import TYPE_CHECKING

from wfcs.models import ToolResponse
from wfcs.services.browser import (
    SUPPORTED_BROWSER_PROCESSES, find_address_bar, validate_https_url,
    verify_observed_browser_url,
)
from wfcs.services.workflow_store import WorkflowRecording, workflow_key
from wfcs.tools import build_pre_input_verify, com_initialized, get_ops
from wfcs.tools.browser_tools import _read_browser_address_bar
from wfcs.tools.input_tools import _execute_click
from wfcs.win32.input import InputAbortedError

if TYPE_CHECKING:
    from mcp.server.fastmcp import FastMCP
    from wfcs.server import WFCSRuntime


def _guard(rt: WFCSRuntime, hwnd: int, start_url: str | None):
    ops = get_ops(rt)
    target = ops.get_foreground_window(rt.policy)
    if target is None or target.window.hwnd != hwnd:
        raise InputAbortedError("Focus the specified workflow window.")
    decision, verify = build_pre_input_verify(rt, target)
    if not decision.allowed:
        raise InputAbortedError(decision.reason)
    verify()
    if target.window.process_name.casefold() not in SUPPORTED_BROWSER_PROCESSES:
        if start_url is not None:
            raise ValueError("A workflow URL requires a supported browser.")
        return target.window
    if not start_url or any(char in start_url for char in ("?", "#")):
        raise ValueError("Browser workflows require the exact HTTPS starting route without query or fragment.")
    validate_https_url(start_url)
    observed = _read_browser_address_bar(rt, hwnd) or ""
    if observed and "://" not in observed:
        # Confirm the elided URL shows the expected authority/path before exposing the native bar.
        # Final verification below still requires an explicitly observed HTTPS scheme.
        tentative, _, _ = verify_observed_browser_url("https://" + observed, start_url)
        if tentative:
            cfg = rt.config_state.config
            with com_initialized():
                bar = find_address_bar(
                    ops.get_uia_root(hwnd), native_only=True, max_depth=cfg.uia.max_allowed_depth,
                )
                if bar is not None:
                    if not bar.has_keyboard_focus:
                        rt.input_driver.hotkey(
                            ["ctrl", "l"], corner_failsafe=cfg.safety.corner_failsafe,
                            on_failsafe=lambda: rt.session.trigger_esc_abort("Corner (0,0) failsafe"),
                            abort_check=rt.session.check_not_aborted, pre_input_verify=verify,
                        )
                    verify()
                    if bar.has_keyboard_focus:
                        observed = bar.get_value() or observed
    ok, reason, _ = verify_observed_browser_url(observed, start_url)
    if not ok:
        raise InputAbortedError("Workflow browser page does not match: " + reason)
    return target.window


def start_recording(rt: WFCSRuntime, workflow: str, hwnd: int | None, url: str | None) -> WorkflowRecording:
    name = workflow_key(workflow)
    ops = get_ops(rt)
    if hwnd is None:
        foreground = ops.get_foreground_window(rt.policy)
        if foreground is None:
            raise InputAbortedError("There is no foreground window to record.")
        hwnd = foreground.window.hwnd
    with rt.session.operation_scope("wfcs_start_session", timeout_seconds=rt.config_state.config.safety.action_timeout_seconds):
        target = _guard(rt, hwnd, url)
    return WorkflowRecording(name, target.process_name.casefold(), url, hwnd)


def register_workflow_tools(mcp: FastMCP, rt: WFCSRuntime) -> None:
    @mcp.tool(
        name="wfcs_replay_workflow",
        title="Replay Verified Desktop Workflow",
        description=(
            "Run a saved exact-UIA click prefix from its original screen in one call. "
            "A cache miss returns found=false. Supply current content and any final commit in live calls."
        ),
    )
    def wfcs_replay_workflow(workflow: str, hwnd: int) -> dict:
        def run() -> ToolResponse:
            action = "wfcs_replay_workflow"
            plan = rt.history.workflows.load(workflow)
            if plan is None:
                return ToolResponse(
                    success=True, status="ok", action=action,
                    message="No saved workflow for this key.", details={"found": False, "workflow": workflow},
                )

            ops = get_ops(rt)
            safety = rt.config_state.config.safety
            total = len(plan["steps"])
            details = {"found": True, "workflow": workflow, "hwnd": hwnd, "total": total, "completed": 0}
            with rt.session.operation_scope(action, timeout_seconds=safety.action_timeout_seconds):
                pid = None
                deadline = time.monotonic() + safety.action_timeout_seconds
                for index, step in enumerate(plan["steps"]):
                    expected = {
                        "element_name": step.get("verify_control_name"),
                        "automation_id": step.get("verify_control_automation_id"),
                        "control_type": step.get("verify_control_type"),
                    }
                    try:
                        current = _guard(rt, hwnd, plan.get("start_url"))
                        if current.process_name.casefold() != plan["process"] or (pid is not None and current.pid != pid):
                            raise InputAbortedError("Workflow application or window identity changed.")
                        pid = current.pid
                        with com_initialized():
                            if ops.find_exact_uia_controls(hwnd, **expected):
                                raise InputAbortedError("The expected next control is already visible.")
                        if time.monotonic() >= deadline:
                            raise InputAbortedError("Workflow replay reached its time budget.")
                        click = _execute_click(
                            rt, action=action, button="left", clicks=1, x=None, y=None, hwnd=hwnd,
                            element_name=step.get("element_name"), automation_id=step.get("automation_id"),
                            control_type=step.get("control_type"), match_index=None, user_approved=False,
                            already_locked=True, replay_only=True,
                        )
                        if not click.success:
                            click.details = details
                            click.message = f"Step {index + 1}/{total}: {click.message}"
                            return click
                        until = min(deadline, time.monotonic() + 2)
                        while True:
                            rt.session.check_not_aborted()
                            focus = ops.get_foreground_window(rt.policy)
                            if focus is None or (focus.window.hwnd, focus.window.pid) != (hwnd, pid):
                                raise InputAbortedError("The workflow window lost focus.")
                            policy = rt.policy.check_observation(
                                focus.window, hosted_process_name=focus.hosted_process_name,
                            )
                            if not policy.allowed:
                                raise InputAbortedError(policy.reason)
                            with com_initialized():
                                if len(ops.find_exact_uia_controls(hwnd, **expected)) == 1:
                                    break
                            remaining = until - time.monotonic()
                            if remaining <= 0:
                                raise InputAbortedError("Postcondition not verified. Click may already have been sent.")
                            ops.sleep(min(0.05, remaining))
                    except InputAbortedError as exc:
                        return ToolResponse(
                            success=False, status="verification_failed", action=action,
                            message=f"Stopped at step {index + 1}/{total}: {exc} Inspect the current screen.",
                            details=details,
                        )
                    details["completed"] += 1

            return ToolResponse(
                success=True, status="ok", action=action, verified=True,
                message=f"Replayed {total} verified workflow steps.", details=details,
            )
        return rt.run_sync("wfcs_replay_workflow", run)
