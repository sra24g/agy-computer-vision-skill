"""Local JSON history of completed WFCS sessions."""

from __future__ import annotations

import json
import os
import re
import shutil
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

from wfcs.security import is_sensitive_field
from wfcs.services.workflow_store import WorkflowRecording, WorkflowStore
from wfcs.services.telemetry import sanitize_error_message

HISTORY_LIMIT = 60
JSON_LIMIT = 256_000

_HISTORY_ID = re.compile(r"[0-9]{8}T[0-9]{12}Z-[0-9a-f]{8}")
_PRIVATE_TEXT = re.compile(r"[@\\/:]|(?:\d[ -]?){8,}|\b[a-zA-Z0-9_-]{24,}\b")
_STABLE_TEXT = frozenset({
    "automation_id", "control_type", "element_name", "key", "keys",
    "menu_item_name", "name_filter", "control_type_filter", "expected_title",
    "verify_control_name", "verify_control_automation_id", "verify_expected_title",
})
_STABLE_VALUES = frozenset({
    "compact", "for_batch", "exact_match", "verify_control_exact", "expected_count", "image_format", "match_index",
    "max_width", "max_height", "max_depth", "max_elements", "monitor_index",
    "submit", "clear_first", "stop_on_error", "timeout_seconds", "delay_seconds",
    "verify_timeout_seconds", "duration_seconds", "confirm", "direction",
    "clicks", "scroll_clicks",
})
_DYNAMIC_VALUES = frozenset({
    "hwnd", "x", "y", "start_x", "start_y", "end_x", "end_y", "capture_id", "points",
    "text", "expected_value", "url", "file_paths", "expected_host", "app_name", "args", "executable",
    "user_approved", "expected_url", "title_contains", "process_name", "profile_name",
})
_HISTORY_TOOLS = frozenset({
    "wfcs_capture_screen", "wfcs_get_ui_tree", "wfcs_wait_for_control", "wfcs_focus_window",
    "wfcs_launch_app", "wfcs_close_window", "wfcs_open_web_page", "wfcs_click",
    "wfcs_double_click", "wfcs_right_click", "wfcs_click_and_verify", "wfcs_click_and_observe", "wfcs_click_batch",
    "wfcs_move_mouse", "wfcs_type_text", "wfcs_press_key", "wfcs_hotkey", "wfcs_scroll",
    "wfcs_drag", "wfcs_choose_upload_files", "wfcs_download_baseline", "wfcs_wait_downloads",
    "wfcs_download_batch", "wfcs_switch_chrome_profile",
})


def _history_text(value: str, fallback: str) -> str:
    text = " ".join(value.split())[:160]
    if not text or _PRIVATE_TEXT.search(text) or is_sensitive_field(name=text):
        return fallback
    sanitized = sanitize_error_message(text, max_len=160)
    return fallback if "[REDACTED]" in sanitized else sanitized


def _arguments(arguments: dict[str, Any]) -> dict[str, Any]:
    safe: dict[str, Any] = {}
    for key, value in list(arguments.items())[:24]:
        if value is None:
            continue
        if key == "targets" and isinstance(value, list):
            safe[key] = [_arguments(row) for row in value[:32] if isinstance(row, dict)]
            if len(value) > 32:
                safe[key].append({"parameter": "remaining targets from current view"})
        elif key in _STABLE_VALUES and type(value) in (bool, int, float):
            safe[key] = value
        elif key in _STABLE_TEXT and isinstance(value, str):
            label = _history_text(value, "")
            safe[key] = label or {"parameter": key}
        elif key == "keys" and isinstance(value, list) and all(
            isinstance(item, str) and re.fullmatch(r"[a-zA-Z0-9_+-]{1,20}", item) for item in value[:12]
        ):
            safe[key] = value[:12]
        elif key in _DYNAMIC_VALUES or key in _STABLE_TEXT or key in _STABLE_VALUES:
            safe[key] = {"parameter": key}
    return safe


@dataclass
class TaskRecord:
    task_id: str
    goal: str
    workflow: WorkflowRecording | None = None
    commands: list[dict[str, Any]] = field(default_factory=list)
    dropped_commands: int = 0
    command_bytes: int = 0


class TaskHistory:
    def __init__(self, data_dir: Path) -> None:
        self.directory = data_dir / "prevvious task"
        self.workflows = WorkflowStore(data_dir / "workflows")
        self._lock = threading.Lock()
        self._active: TaskRecord | None = None

    def begin(self, goal: str, workflow: WorkflowRecording | None = None) -> None:
        task_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ") + "-" + uuid4().hex[:8]
        with self._lock:
            self._active = TaskRecord(task_id, _history_text(goal, "Desktop task"), workflow)

    def active_id(self) -> str | None:
        with self._lock:
            return self._active.task_id if self._active else None

    def discard(self) -> None:
        with self._lock:
            self._active = None

    def record(
        self, task_id: str, name: str, arguments: dict[str, Any], *,
        success: bool, verified: bool,
    ) -> None:
        if name not in _HISTORY_TOOLS:
            return
        with self._lock:
            active = self._active
            if active is None or active.task_id != task_id:
                return
            if active.workflow is not None:
                active.workflow.record(name, arguments, success, verified, _history_text)
            entry = {
                "tool": name, "arguments": _arguments(arguments),
                "success": success, "verified": verified,
            }
            size = len(json.dumps(entry, ensure_ascii=False, separators=(",", ":")).encode("utf-8")) + 1
            if len(active.commands) >= HISTORY_LIMIT or active.command_bytes + size > JSON_LIMIT - 4096:
                active.dropped_commands += 1
                return
            active.commands.append(entry)
            active.command_bytes += size

    def finish(self, summary: str, *, completed: bool) -> dict[str, Any] | None:
        with self._lock:
            active, self._active = self._active, None
        if not completed or active is None or not any(entry["success"] for entry in active.commands):
            return None

        self.directory.mkdir(parents=True, exist_ok=True)
        draft = self.directory / ("." + active.task_id + ".tmp")
        draft.mkdir()
        try:
            payload = {
                "schema_version": 1,
                "task_id": active.task_id,
                "goal": active.goal,
                "summary": _history_text(summary, "Session completed"),
                "finished_at": datetime.now(timezone.utc).isoformat(),
                "commands": active.commands,
                "dropped_commands": active.dropped_commands,
            }
            encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            if len(encoded) > JSON_LIMIT:
                raise OSError("WFCS task history exceeded the record size limit.")
            (draft / "commands.json").write_bytes(encoded)
            os.rename(draft, self.directory / active.task_id)
        finally:
            if draft.is_dir():
                shutil.rmtree(draft)
        result = {"task_id": active.task_id, "commands": len(active.commands)}
        if active.workflow is not None:
            result["workflow_steps"] = len(active.workflow.steps)
            if active.workflow.steps:
                self.workflows.save(active.workflow, active.task_id, payload["summary"])
                result["workflow"] = active.workflow.name
        return result

    def _read(self, task_id: str) -> dict[str, Any]:
        if not _HISTORY_ID.fullmatch(task_id):
            raise ValueError("Invalid previous task ID.")
        file = self.directory / task_id / "commands.json"
        if file.resolve().parent.parent != self.directory.resolve():
            raise ValueError("Invalid task history location.")
        try:
            with file.open("rb") as source:
                data = source.read(JSON_LIMIT + 1)
            if len(data) > JSON_LIMIT:
                raise ValueError("Saved task history is too large.")
            record = json.loads(data)
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise ValueError("Could not read the saved task.") from exc
        if (
            not isinstance(record, dict) or record.get("task_id") != task_id
            or not isinstance(record.get("commands"), list)
        ):
            raise ValueError("Invalid saved task record.")
        record.pop("screenshots", None)  # Older JSON records may still list images.
        return record

    def search(self, query: str, limit: int) -> list[dict[str, Any]]:
        if not self.directory.exists():
            return []
        limit = min(max(limit, 1), 10)
        query_words = set(re.findall(r"\w+", query.casefold()[:160]))
        results = []
        # Newest first, with exact matching words ranked ahead of partial matches.
        candidates = sorted((p.name for p in self.directory.iterdir() if _HISTORY_ID.fullmatch(p.name)), reverse=True)
        for task_id in candidates[:100]:
            try:
                record = self._read(task_id)
            except ValueError:
                continue
            words = set(re.findall(r"\w+", f"{record.get('goal', '')} {record.get('summary', '')}".casefold()))
            score = len(query_words & words)
            if not query_words or score:
                results.append((score, {
                    "task_id": task_id, "goal": record.get("goal"), "summary": record.get("summary"),
                    "finished_at": record.get("finished_at"),
                }))
        return [item for _, item in sorted(results, key=lambda pair: -pair[0])[:limit]]

    def load(self, task_id: str) -> dict[str, Any]:
        return self._read(task_id)
