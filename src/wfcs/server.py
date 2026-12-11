"""FastMCP server factory, WFCSRuntime container, and uniform ToolResponse execution wrapper."""

from __future__ import annotations

import json
import logging
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Awaitable, Callable

from mcp.server.fastmcp import FastMCP
from mcp.types import TextContent

from wfcs import __version__
from wfcs.config import RuntimeConfigState, load_config
from wfcs.models import ActionStatus, BatchCapture, ToolResponse
from wfcs.security import SecurityPolicy
from wfcs.services.downloads import DownloadBaseline
from wfcs.services.overlay import StatusOverlay
from wfcs.services.session import DesktopSession, SessionAbortedError
from wfcs.services.task_history import TaskHistory
from wfcs.services.telemetry import TelemetryTracker, sanitize_error_message
from wfcs.win32.dpi import enable_per_monitor_dpi_awareness
from wfcs.win32.input import CornerFailsafeError, InputAbortedError, Win32InputDriver

ACTIVITY_APP_URI = "ui://wfcs/activity.html"


@dataclass
class WFCSRuntime:
    """Dependency container shared across all WFCS MCP tools and resources."""

    config_state: RuntimeConfigState
    policy: SecurityPolicy
    telemetry: TelemetryTracker
    session: DesktopSession
    input_driver: Win32InputDriver
    logger: logging.Logger
    history: TaskHistory | None = None
    download_baseline: DownloadBaseline | None = None
    downloads_dir_override: Path | None = None
    batch_capture: BatchCapture | None = None
    dpi_mode: str = "unchanged"
    # Optional injectable platform adapters for unit/integration testing
    win32_ops: Any = field(default=None)

    def make_response(
        self,
        *,
        success: bool,
        status: ActionStatus,
        action: str,
        message: str,
        verified: bool = False,
        elapsed_ms: int = 0,
        details: dict[str, Any] | None = None,
        error: str | None = None,
    ) -> dict[str, Any]:
        """Build, record, and serialize a uniform ToolResponse."""
        if not success and status not in ("ok",):
            self.telemetry.record_error(action, status, error or message)
        self.session.record_action(
            action,
            status=status,
            verified=verified,
            elapsed_ms=elapsed_ms,
            message=message,
        )
        resp = ToolResponse(
            success=success,
            status=status,
            action=action,
            message=message,
            verified=verified,
            elapsed_ms=elapsed_ms,
            details=details or {},
            error=error,
        )
        return resp.model_dump()

    def run_sync(
        self,
        action: str,
        fn: Callable[[], ToolResponse],
    ) -> dict[str, Any]:
        """Execute a synchronous tool body under timing, abort, and telemetry guards."""
        t0 = time.monotonic()
        try:
            resp = fn()
            resp.elapsed_ms = int((time.monotonic() - t0) * 1000)
            if not resp.success:
                self.telemetry.record_error(
                    action, resp.status, resp.error or resp.message
                )
            self.session.record_action(
                action,
                status=resp.status,
                verified=resp.verified,
                elapsed_ms=resp.elapsed_ms,
                message=resp.message,
            )
            return resp.model_dump()
        except (SessionAbortedError, CornerFailsafeError) as exc:
            elapsed = int((time.monotonic() - t0) * 1000)
            msg = sanitize_error_message(str(exc)) or "Aborted by emergency stop / failsafe."
            return self.make_response(
                success=False,
                status="blocked_emergency_stop",
                action=action,
                message=msg,
                verified=False,
                elapsed_ms=elapsed,
                error=msg,
            )
        except InputAbortedError as exc:
            elapsed = int((time.monotonic() - t0) * 1000)
            msg = sanitize_error_message(str(exc)) or "Pre-input target verification failed."
            return self.make_response(
                success=False,
                status="verification_failed",
                action=action,
                message=msg,
                verified=False,
                elapsed_ms=elapsed,
                error=msg,
            )
        except ValueError as exc:
            elapsed = int((time.monotonic() - t0) * 1000)
            msg = sanitize_error_message(str(exc))
            return self.make_response(
                success=False,
                status="validation_error",
                action=action,
                message=msg,
                verified=False,
                elapsed_ms=elapsed,
                error=msg,
            )
        except TimeoutError as exc:
            elapsed = int((time.monotonic() - t0) * 1000)
            msg = sanitize_error_message(str(exc))
            return self.make_response(
                success=False,
                status="execution_error",
                action=action,
                message=msg,
                verified=False,
                elapsed_ms=elapsed,
                error=msg,
            )
        except Exception as exc:
            elapsed = int((time.monotonic() - t0) * 1000)
            msg = sanitize_error_message(str(exc))
            self.logger.exception("Tool %s failed unexpectedly", action)
            return self.make_response(
                success=False,
                status="execution_error",
                action=action,
                message=f"{action} failed: {msg}",
                verified=False,
                elapsed_ms=elapsed,
                error=msg,
            )


class HistoryMCP(FastMCP):
    def __init__(self, *, history: TaskHistory, **kwargs: Any) -> None:
        self.history = history
        super().__init__(**kwargs)

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> Any:
        task_id = self.history.active_id()
        result = await super().call_tool(name, arguments)
        if task_id is None:
            return result
        content, payload = result if isinstance(result, tuple) else (result, result)
        if not isinstance(payload, dict) or "success" not in payload:
            if isinstance(content, list) and content and isinstance(content[0], TextContent):
                try:
                    payload = json.loads(content[0].text)
                except ValueError:
                    return result
        if isinstance(payload, dict) and isinstance(payload.get("success"), bool):
            self.history.record(
                task_id, name, arguments, success=payload["success"],
                verified=payload.get("verified") is True,
            )
        return result


def load_activity_html() -> str:
    """Load the self-contained WFCS Activity Panel HTML asset."""
    html_path = Path(__file__).resolve().parent / "services" / "activity.html"
    return html_path.read_text(encoding="utf-8")


def create_runtime(
    *,
    cli_data_dir: str | Path | None = None,
    cli_config_path: str | Path | None = None,
    headless: bool = False,
    enable_dpi_awareness: bool = True,
    win32_ops: Any = None,
) -> WFCSRuntime:
    """Initialize WFCS configuration, policy, telemetry, overlay, and session."""
    dpi_mode = enable_per_monitor_dpi_awareness() if enable_dpi_awareness else "skipped"
    config_state = load_config(
        cli_data_dir=cli_data_dir,
        cli_config_path=cli_config_path,
    )
    logger = logging.getLogger("wfcs")
    policy = SecurityPolicy(config_state.config, config_state.data_dir)
    telemetry = TelemetryTracker(config_state.data_dir)
    overlay = StatusOverlay(headless=headless)
    session = DesktopSession(
        policy,
        overlay=overlay,
        enable_keyboard_hook=not headless,
        headless=headless,
    )
    history = TaskHistory(config_state.data_dir)
    session.register_esc_callback(history.discard)
    if not headless:
        session.register_esc_callback(overlay.clear_cursor_trail)
    driver = Win32InputDriver(on_mouse_move=None if headless else overlay.cursor_moved)
    return WFCSRuntime(
        config_state=config_state,
        policy=policy,
        telemetry=telemetry,
        session=session,
        input_driver=driver,
        logger=logger,
        history=history,
        dpi_mode=dpi_mode,
        win32_ops=win32_ops,
    )


def create_server(
    runtime: WFCSRuntime | None = None,
    *,
    cli_data_dir: str | Path | None = None,
    cli_config_path: str | Path | None = None,
    headless: bool = False,
) -> tuple[FastMCP, WFCSRuntime]:
    """Create the WFCS MCP server with its tools and Activity Panel."""
    rt = runtime or create_runtime(
        cli_data_dir=cli_data_dir,
        cli_config_path=cli_config_path,
        headless=headless,
    )
    if rt.history is None:
        rt.history = TaskHistory(rt.config_state.data_dir)
        rt.session.register_esc_callback(rt.history.discard)
    mcp = HistoryMCP(
        history=rt.history,
        name="wfcs",
        instructions=(
            "WFCS (Windows Focused Computer-Use Server) v"
            + __version__
            + ". Start with wfcs_get_status. Verify the foreground before input. "
            "Prefer an observed UI Automation name or ID. Use compact UIA discovery or exact name search "
            "before taking a screenshot. Reuse a current HWND and a known exact selector. "
            "Use wfcs_click_and_observe to click and return the next view in one call. Use click-and-verify or pass expected_value to wfcs_type_text to verify "
            "a readable field in the same call. "
            "After an exact miss, inspect the current view before trying another selector. "
            "Use a filter or scroll for offscreen controls. Capture only when UIA cannot locate "
            "or verify the target. Execute the next known step after verification and report the "
            "verified result and any blocker. Include individual tool timings only when requested. "
            "Use Chrome profile status for window selection and approved launch. "
            "Await dependent results and stop on policy blocks."
        ),
    )

    @mcp.resource(
        ACTIVITY_APP_URI,
        name="WFCS Activity Panel",
        description="Interactive status and emergency-stop panel for WFCS desktop automation.",
        mime_type="text/html;profile=mcp-app",
        meta={"ui": {"prefersBorder": True}},
    )
    def activity_panel_resource() -> str:
        return load_activity_html()

    from wfcs.tools import register_all_tools

    register_all_tools(mcp, rt)
    return (mcp, rt)
