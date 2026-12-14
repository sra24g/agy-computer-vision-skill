"""Persist data-free templates for verified desktop workflow prefixes."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

MAX_STEPS = 12
CLICK = ("element_name", "automation_id", "control_type")
CHECK = ("verify_control_name", "verify_control_automation_id", "verify_control_type")
READS = {"wfcs_get_ui_tree", "wfcs_capture_screen", "wfcs_download_baseline"}


def workflow_key(value: str) -> str:
    if len(value) > 64 or not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", value):
        raise ValueError("Use a short lowercase workflow key, such as facebook-open-composer.")
    return value


def _selector(values, fields, sanitize):
    return {
        field: value for field in fields
        if isinstance(value := values.get(field), str) and value and sanitize(value, "") == value
    }


@dataclass
class WorkflowRecording:
    name: str
    process: str
    start_url: str | None
    hwnd: int
    steps: list[dict[str, str]] = field(default_factory=list)
    pending: dict[str, str] | None = None
    sealed: bool = False

    def record(self, action, args, success, verified, sanitize):
        if self.sealed or action in READS or len(self.steps) >= MAX_STEPS:
            return
        same_window = args.get("hwnd") == self.hwnd
        if action == "wfcs_wait_for_control":
            if self.pending is not None and success and verified and same_window and args.get("exact_match"):
                result = _selector(dict(zip(CHECK, (args.get(field) for field in CLICK))), CHECK, sanitize)
                if result.get(CHECK[0]) or result.get(CHECK[1]):
                    self.steps.append({**self.pending, **result})
                    self.pending = None
            return

        target = _selector(args, CLICK, sanitize)
        if (
            self.pending or not success or not same_window
            or action not in {"wfcs_click", "wfcs_click_and_observe", "wfcs_click_and_verify"}
            or args.get("user_approved")
            or any(args.get(field) is not None for field in ("x", "y", "capture_id", "match_index"))
            or not (target.get(CLICK[0]) or target.get(CLICK[1]))
        ):
            self.sealed = True
            return
        if action == "wfcs_click_and_verify":
            result = _selector(args, CHECK, sanitize)
            if verified and args.get("verify_control_exact") and (result.get(CHECK[0]) or result.get(CHECK[1])):
                self.steps.append({**target, **result})
            else:
                self.sealed = True
        else:
            self.pending = target


class WorkflowStore:
    def __init__(self, directory: Path):
        self.directory = directory

    def save(self, record: WorkflowRecording, task_id: str, summary: str) -> None:
        path = self.directory / (workflow_key(record.name) + ".json")
        self.directory.mkdir(parents=True, exist_ok=True)
        temporary = self.directory / ("." + uuid4().hex + ".tmp")
        try:
            temporary.write_text(json.dumps({
                "schema_version": 1,
                "process": record.process,
                "start_url": record.start_url,
                "summary": summary,
                "task_id": task_id,
                "saved_at": datetime.now(timezone.utc).isoformat(),
                "steps": record.steps,
            }, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)

    def load(self, name: str) -> dict | None:
        path = self.directory / (workflow_key(name) + ".json")
        if path.resolve().parent != self.directory.resolve():
            raise ValueError("Invalid workflow location.")
        try:
            with path.open("rb") as source:
                blob = source.read(30001)
        except FileNotFoundError:
            return None
        try:
            plan = json.loads(blob) if len(blob) <= 30000 else None
        except (UnicodeError, json.JSONDecodeError) as exc:
            raise ValueError("Invalid workflow JSON.") from exc
        if not isinstance(plan, dict) or plan.get("schema_version") != 1:
            raise ValueError("Unsupported workflow format.")
        steps = plan.get("steps")
        if (
            not isinstance(steps, list) or not 1 <= len(steps) <= MAX_STEPS
            or not isinstance(plan.get("process"), str)
            or (plan.get("start_url") is not None and not isinstance(plan["start_url"], str))
        ):
            raise ValueError("Invalid workflow metadata.")
        for step in steps:
            if (
                not isinstance(step, dict)
                or not (step.get(CLICK[0]) or step.get(CLICK[1]))
                or not (step.get(CHECK[0]) or step.get(CHECK[1]))
                or any(key not in CLICK + CHECK or not isinstance(value, str) or not value
                       or len(value) > 160 for key, value in step.items())
            ):
                raise ValueError("A replay step requires an exact target and exact postcondition.")
        return plan
