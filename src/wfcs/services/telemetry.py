"""Sanitized error telemetry counter with lazy file creation and corrupt-JSON recovery."""

from __future__ import annotations

import json
import logging
import re
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

_SENSITIVE_PATTERN = re.compile(
    r"(?i)(password|passcode|passphrase|secret|token|api[_-]?key|cvv|cvc|ssn|authorization)\s*[:=]\s*\S+"
)


def sanitize_error_message(message: str | None, max_len: int = 240) -> str:
    """Redact potential credential substrings and truncate error text."""
    if not message:
        return ""
    cleaned = _SENSITIVE_PATTERN.sub(r"\1=[REDACTED]", str(message))
    cleaned = " ".join(cleaned.splitlines()).strip()
    if len(cleaned) > max_len:
        return cleaned[: max_len - 3] + "..."
    return cleaned


class ErrorSummary(BaseModel):
    """Persisted sanitized error counters."""

    total_errors: int = 0
    by_status: dict[str, int] = Field(default_factory=dict)
    by_action: dict[str, int] = Field(default_factory=dict)
    last_error_at: str | None = None
    last_action: str | None = None
    last_status: str | None = None
    last_message: str | None = None


class TelemetryTracker:
    """Thread-safe sanitized error counter backed by `<data_dir>/error.json`."""

    def __init__(self, data_dir: Path) -> None:
        self._path = data_dir / "error.json"
        self._lock = threading.Lock()
        self._summary: ErrorSummary | None = None
        self._save_timer: threading.Timer | None = None
        self._dirty = False

    @property
    def path(self) -> Path:
        return self._path

    def _load_unlocked(self) -> ErrorSummary:
        if self._summary is not None:
            return self._summary
        if not self._path.exists():
            self._summary = ErrorSummary()
            return self._summary
        try:
            raw = json.loads(self._path.read_text(encoding="utf-8"))
            self._summary = ErrorSummary.model_validate(raw)
        except Exception:
            # Corrupt error.json recovers cleanly without failing tool execution.
            self._summary = ErrorSummary()
        return self._summary

    def _save_unlocked(self, summary: ErrorSummary) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = self._path.with_suffix(".json.tmp")
        tmp_path.write_text(
            summary.model_dump_json(),
            encoding="utf-8",
        )
        tmp_path.replace(self._path)

    def record_error(self, action: str, status: str, message: str | None) -> ErrorSummary:
        """Increment sanitized counters and schedule one deferred write."""
        with self._lock:
            summary = self._load_unlocked()
            summary.total_errors += 1
            summary.by_status[status] = summary.by_status.get(status, 0) + 1
            summary.by_action[action] = summary.by_action.get(action, 0) + 1
            summary.last_error_at = datetime.now(timezone.utc).isoformat()
            summary.last_action = action
            summary.last_status = status
            summary.last_message = sanitize_error_message(message)
            self._dirty = True
            if self._save_timer is None:
                self._save_timer = threading.Timer(2.0, self.flush)
                self._save_timer.daemon = True
                self._save_timer.start()
            return summary.model_copy(deep=True)

    def flush(self) -> None:
        with self._lock:
            if self._save_timer is not None:
                self._save_timer.cancel()
                self._save_timer = None
            if self._dirty and self._summary is not None:
                try:
                    self._save_unlocked(self._summary)
                except OSError as exc:
                    logging.getLogger(__name__).warning("Could not save WFCS error counters: %s", exc)
                else:
                    self._dirty = False

    def get_summary(self) -> dict[str, Any]:
        """Return a snapshot of the current error summary without creating error.json."""
        with self._lock:
            summary = self._load_unlocked()
            return summary.model_dump()
