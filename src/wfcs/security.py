"""Security policy engine: allowlists, immutable blocks, credential guard, and emergency stop."""

from __future__ import annotations

import os
import re
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from wfcs.config import (
    FORBIDDEN_SHELL_EXECUTABLES,
    IMMUTABLE_BLOCKED_PROCESSES,
    LaunchAppEntry,
    WFCSConfig,
    _normalize_exe_name,
)
from wfcs.models import ActionStatus, WindowInfo

# Consequential hotkey sets (normalized lowercase tokens)
CONSEQUENTIAL_HOTKEYS: tuple[frozenset[str], ...] = (
    frozenset({"alt", "f4"}),
    frozenset({"ctrl", "w"}),
    frozenset({"ctrl", "q"}),
    frozenset({"win", "r"}),
    frozenset({"shift", "delete"}),
    frozenset({"ctrl", "shift", "delete"}),
    frozenset({"alt", "tab"}),
    frozenset({"win", "tab"}),
    frozenset({"ctrl", "shift", "esc"}),
)

CONSEQUENTIAL_SINGLE_KEYS: frozenset[str] = frozenset({"delete"})

_KEY_ALIASES: dict[str, str] = {
    "control": "ctrl",
    "lcontrol": "ctrl",
    "rcontrol": "ctrl",
    "lctrl": "ctrl",
    "rctrl": "ctrl",
    "ctrl": "ctrl",
    "menu": "alt",
    "lmenu": "alt",
    "rmenu": "alt",
    "lalt": "alt",
    "ralt": "alt",
    "alt": "alt",
    "lshift": "shift",
    "rshift": "shift",
    "shift": "shift",
    "lwin": "win",
    "rwin": "win",
    "win": "win",
    "windows": "win",
    "super": "win",
    "meta": "win",
    "del": "delete",
    "delete": "delete",
    "escape": "esc",
    "esc": "esc",
    "return": "enter",
    "enter": "enter",
}

SENSITIVE_FIELD_SUBSTRINGS: tuple[str, ...] = (
    "password",
    "passcode",
    "passphrase",
    "secret",
    "api key",
    "apikey",
    "card number",
    "cardnumber",
    "private key",
    "access key",
    "auth code",
    "verification code",
    "security code",
    "social security",
)

SENSITIVE_FIELD_TOKENS: frozenset[str] = frozenset(
    {
        "pin",
        "cvv",
        "cvc",
        "otp",
        "token",
        "secret",
        "ssn",
        "password",
        "passcode",
        "passphrase",
    }
)

_CAMEL_BOUNDARY_RE = re.compile(r"([a-z0-9])([A-Z])")
_TOKEN_SPLIT_RE = re.compile(r"[^a-z0-9]+")


def normalize_key_name(key: str) -> str:
    """Normalize a key name to canonical lowercase form."""
    cleaned = key.strip().lower()
    return _KEY_ALIASES.get(cleaned, cleaned)


def normalize_hotkey_set(keys: list[str] | tuple[str, ...]) -> frozenset[str]:
    """Normalize a sequence of key names into a canonical frozenset."""
    return frozenset(normalize_key_name(k) for k in keys if k and k.strip())


def is_consequential_hotkey(keys: list[str] | tuple[str, ...]) -> bool:
    """Return True if normalized keys are a superset of any consequential combo."""
    normalized = normalize_hotkey_set(keys)
    if not normalized:
        return False
    if any(combo.issubset(normalized) for combo in CONSEQUENTIAL_HOTKEYS):
        return True
    if "delete" in normalized:
        return True
    return False


def is_consequential_key(key: str) -> bool:
    """Return True if a single key press is consequential."""
    return normalize_key_name(key) in CONSEQUENTIAL_SINGLE_KEYS


def _tokenize_identifier(text: str) -> list[str]:
    spaced = _CAMEL_BOUNDARY_RE.sub(r"\1 \2", text)
    return [tok for tok in _TOKEN_SPLIT_RE.split(spaced.lower()) if tok]


def is_sensitive_field(
    *,
    is_password: bool = False,
    name: str | None = None,
    automation_id: str | None = None,
    control_type: str | None = None,
    class_name: str | None = None,
) -> bool:
    """Detect whether a UIA element represents a password or credential input."""
    if is_password:
        return True
    for raw in (name, automation_id, class_name):
        if not raw:
            continue
        lowered = raw.lower()
        if any(sub in lowered for sub in SENSITIVE_FIELD_SUBSTRINGS):
            return True
        tokens = _tokenize_identifier(raw)
        if any(tok in SENSITIVE_FIELD_TOKENS for tok in tokens):
            return True
        joined = " ".join(tokens)
        if any(sub in joined for sub in SENSITIVE_FIELD_SUBSTRINGS):
            return True
    return False


def redact_sensitive_value(
    value: str | None,
    *,
    is_password: bool = False,
    name: str | None = None,
    automation_id: str | None = None,
    class_name: str | None = None,
    redact_enabled: bool = True,
) -> str | None:
    """Redact element value when field is sensitive and redaction is enabled."""
    if value is None:
        return None
    if redact_enabled and is_sensitive_field(
        is_password=is_password,
        name=name,
        automation_id=automation_id,
        class_name=class_name,
    ):
        return "[REDACTED]"
    return value


@dataclass(frozen=True, slots=True)
class SecurityDecision:
    """Result of a policy authorization check."""

    allowed: bool
    status: ActionStatus
    reason: str


class SecurityPolicy:
    """Enforces WFCS allowlists, immutable blocks, approval gates, and emergency stop."""

    def __init__(self, config: WFCSConfig, data_dir: Path) -> None:
        self._config = config
        self._data_dir = data_dir
        self._stop_file_path = data_dir / config.safety.emergency_stop_file
        self._emergency_stopped: bool = self._stop_file_path.exists()
        self._allowed_apps_set: frozenset[str] = frozenset(
            _normalize_exe_name(app) for app in config.allowed_apps
        )
        self._allow_all_apps: bool = "*" in self._allowed_apps_set
        self._blocked_processes_set: frozenset[str] = config.effective_blocked_processes()
        self._blocked_keywords: tuple[str, ...] = tuple(
            config.effective_blocked_title_keywords()
        )

    @property
    def config(self) -> WFCSConfig:
        return self._config

    @property
    def stop_file_path(self) -> Path:
        return self._stop_file_path

    def is_emergency_stopped(self) -> bool:
        """Return True if emergency stop is active in memory or on disk."""
        if self._emergency_stopped:
            return True
        if self._stop_file_path.exists():
            self._emergency_stopped = True
            return True
        return False

    def trigger_emergency_stop(self, reason: str = "Emergency stop triggered") -> Path:
        """Latch emergency stop in memory and persist the stop sentinel file."""
        self._data_dir.mkdir(parents=True, exist_ok=True)
        self._stop_file_path.write_text(f"{reason}\n", encoding="utf-8")
        self._emergency_stopped = True
        return self._stop_file_path

    def clear_emergency_stop(self, user_approved: bool = False) -> SecurityDecision:
        """Clear emergency stop only when explicitly approved by the user."""
        if not user_approved:
            return SecurityDecision(
                allowed=False,
                status="approval_required",
                reason="Clearing emergency stop requires explicit user_approved=True.",
            )
        self._emergency_stopped = False
        if self._stop_file_path.exists():
            self._stop_file_path.unlink()
        return SecurityDecision(
            allowed=True,
            status="ok",
            reason="Emergency stop cleared.",
        )

    def is_blocked_process(self, process_name: str | None) -> bool:
        """Return True if process matches configured or immutable blocked processes."""
        if not process_name:
            return False
        return _normalize_exe_name(process_name) in self._blocked_processes_set

    def is_blocked_title(self, title: str | None) -> bool:
        """Return True if window title contains any blocked keyword."""
        if not title:
            return False
        lowered = title.lower()
        return any(kw in lowered for kw in self._blocked_keywords)

    def is_blocked_window(
        self,
        window: WindowInfo,
        hosted_process_name: str | None = None,
    ) -> bool:
        """Return True if window or its hosted UWP process is blocked."""
        if self.is_blocked_process(window.process_name) or self.is_blocked_title(
            window.title
        ):
            return True
        if (
            _normalize_exe_name(window.process_name) == "applicationframehost.exe"
            and hosted_process_name
            and self.is_blocked_process(hosted_process_name)
        ):
            return True
        return False

    def is_allowed_app(
        self,
        process_name: str | None,
        hosted_process_name: str | None = None,
    ) -> bool:
        """Check strict process allowlist (with UWP hosted process enforcement)."""
        if not process_name:
            return False
        exe = _normalize_exe_name(process_name)
        if exe in self._blocked_processes_set:
            return False
        if exe == "applicationframehost.exe":
            if not hosted_process_name:
                return False
            hosted_exe = _normalize_exe_name(hosted_process_name)
            if hosted_exe in self._blocked_processes_set:
                return False
            return self._allow_all_apps or (hosted_exe in self._allowed_apps_set)
        return self._allow_all_apps or (exe in self._allowed_apps_set)

    def check_observation(
        self,
        window: WindowInfo | None = None,
        hosted_process_name: str | None = None,
    ) -> SecurityDecision:
        """Validate whether observing a target window is permitted."""
        if window is None:
            return SecurityDecision(allowed=True, status="ok", reason="No target window.")
        if self.is_blocked_window(window, hosted_process_name=hosted_process_name):
            return SecurityDecision(
                allowed=False,
                status="blocked_sensitive_window",
                reason=f"Window '{window.title}' ({window.process_name}) is blocked.",
            )
        if self._config.restrict_observation_to_allowlist and not self.is_allowed_app(
            window.process_name, hosted_process_name=hosted_process_name
        ):
            return SecurityDecision(
                allowed=False,
                status="blocked_allowlist",
                reason=(
                    f"Observation restricted to allowlist; '{window.process_name}' is not allowed."
                ),
            )
        return SecurityDecision(allowed=True, status="ok", reason="Observation permitted.")

    def check_visible_windows_for_desktop_capture(
        self,
        windows: list[WindowInfo],
    ) -> SecurityDecision:
        """Refuse full-desktop capture if any visible non-minimized window is blocked."""
        for win in windows:
            if not win.is_visible or win.is_minimized:
                continue
            if self.is_blocked_window(win):
                return SecurityDecision(
                    allowed=False,
                    status="blocked_sensitive_window",
                    reason=(
                        f"Full-desktop capture refused because visible window '{win.title}' "
                        f"({win.process_name}) is sensitive/blocked."
                    ),
                )
        return SecurityDecision(
            allowed=True, status="ok", reason="No blocked visible windows."
        )

    def check_interaction(
        self,
        window: WindowInfo | None,
        *,
        hosted_process_name: str | None = None,
        consequential: bool = False,
        user_approved: bool = False,
    ) -> SecurityDecision:
        """Authorize an interactive action against a target window."""
        if self.is_emergency_stopped():
            return SecurityDecision(
                allowed=False,
                status="blocked_emergency_stop",
                reason="Emergency stop is active; clear with user_approved=True before interacting.",
            )
        if self._config.mode != "interactive":
            return SecurityDecision(
                allowed=False,
                status="blocked_read_only",
                reason="WFCS is in read_only mode.",
            )
        if window is None:
            return SecurityDecision(
                allowed=False,
                status="blocked_allowlist",
                reason="No target window could be verified against the allowlist.",
            )
        if self.is_blocked_window(window, hosted_process_name=hosted_process_name):
            return SecurityDecision(
                allowed=False,
                status="blocked_sensitive_window",
                reason=f"Target window '{window.title}' ({window.process_name}) is blocked.",
            )
        if not self.is_allowed_app(
            window.process_name, hosted_process_name=hosted_process_name
        ):
            target_desc = (
                f"{window.process_name} (hosted={hosted_process_name})"
                if _normalize_exe_name(window.process_name) == "applicationframehost.exe"
                else window.process_name
            )
            return SecurityDecision(
                allowed=False,
                status="blocked_allowlist",
                reason=f"Process '{target_desc}' is not in allowed_apps.",
            )
        if (
            consequential
            and self._config.require_approval_for_consequential
            and not user_approved
        ):
            return SecurityDecision(
                allowed=False,
                status="approval_required",
                reason="Consequential action requires explicit user_approved=True.",
            )
        return SecurityDecision(allowed=True, status="ok", reason="Interaction permitted.")

    def check_launch_app(
        self,
        app_name: str,
        args: list[str] | None = None,
        *,
        user_approved: bool = False,
        path_resolver: Callable[[str], Path | None] | None = None,
    ) -> tuple[SecurityDecision, LaunchAppEntry | None, Path | None]:
        """Validate an allowlisted app launch request and resolve its executable safely."""
        if self.is_emergency_stopped():
            return (
                SecurityDecision(
                    allowed=False,
                    status="blocked_emergency_stop",
                    reason="Emergency stop is active.",
                ),
                None,
                None,
            )
        if self._config.mode != "interactive":
            return (
                SecurityDecision(
                    allowed=False,
                    status="blocked_read_only",
                    reason="WFCS is in read_only mode.",
                ),
                None,
                None,
            )
        if self._config.require_approval_for_consequential and not user_approved:
            return (
                SecurityDecision(
                    allowed=False,
                    status="approval_required",
                    reason="Launching applications requires explicit user_approved=True.",
                ),
                None,
                None,
            )

        requested = app_name.strip().lower()
        matched_entry: LaunchAppEntry | None = None
        for entry in self._config.allowed_launch_apps:
            if (
                entry.name.lower() == requested
                or _normalize_exe_name(entry.executable) == requested
            ):
                matched_entry = entry
                break

        if matched_entry is None:
            return (
                SecurityDecision(
                    allowed=False,
                    status="blocked_allowlist",
                    reason=f"Application '{app_name}' is not in allowed_launch_apps.",
                ),
                None,
                None,
            )

        requested_args = list(args or [])
        if not matched_entry.allowed_args:
            if requested_args:
                return (
                    SecurityDecision(
                        allowed=False,
                        status="blocked_allowlist",
                        reason=(
                            f"Application '{matched_entry.name}' allows zero arguments; "
                            f"received {requested_args!r}."
                        ),
                    ),
                    matched_entry,
                    None,
                )
        else:
            allowed_set = set(matched_entry.allowed_args)
            disallowed = [a for a in requested_args if a not in allowed_set]
            if disallowed:
                return (
                    SecurityDecision(
                        allowed=False,
                        status="blocked_allowlist",
                        reason=(
                            f"Disallowed launch argument(s) for '{matched_entry.name}': "
                            f"{disallowed!r}."
                        ),
                    ),
                    matched_entry,
                    None,
                )

        resolver = path_resolver or resolve_executable_safely
        resolved_exe = resolver(matched_entry.executable)
        if resolved_exe is None:
            return (
                SecurityDecision(
                    allowed=False,
                    status="execution_error",
                    reason=(
                        f"Could not resolve a safe concrete executable path for "
                        f"'{matched_entry.executable}'."
                    ),
                ),
                matched_entry,
                None,
            )

        resolved_name = resolved_exe.name.lower()
        if (
            resolved_name in FORBIDDEN_SHELL_EXECUTABLES
            or resolved_name in IMMUTABLE_BLOCKED_PROCESSES
            or resolved_name in self._blocked_processes_set
        ):
            return (
                SecurityDecision(
                    allowed=False,
                    status="blocked_allowlist",
                    reason=f"Resolved executable '{resolved_name}' is forbidden.",
                ),
                matched_entry,
                None,
            )

        return (
            SecurityDecision(
                allowed=True,
                status="ok",
                reason=f"Launch of '{matched_entry.name}' authorized.",
            ),
            matched_entry,
            resolved_exe,
        )


def resolve_executable_safely(executable: str) -> Path | None:
    """Resolve an executable path without searching the current working directory."""
    raw = executable.strip().strip('"').strip("'")
    if not raw:
        return None
    if "\\" in raw or "/" in raw:
        candidate = Path(raw)
        if not candidate.is_absolute():
            # Reject relative paths to prevent CWD hijack.
            return None
        resolved = candidate.resolve()
        if resolved.is_file():
            return resolved
        return None

    # Search PATH entries explicitly, skipping empty / "." / CWD entries.
    cwd_norm = os.path.normcase(os.path.abspath(os.getcwd()))
    raw_path_env = os.environ.get("PATH", "")
    safe_dirs: list[str] = []
    for part in raw_path_env.split(os.pathsep):
        cleaned = part.strip().strip('"')
        if not cleaned or cleaned in {".", "./", ".\\"}:
            continue
        p = Path(cleaned)
        if not p.is_absolute():
            continue
        if os.path.normcase(os.path.abspath(str(p))) == cwd_norm:
            continue
        safe_dirs.append(str(p))

    if not safe_dirs:
        return None
    found = shutil.which(raw, path=os.pathsep.join(safe_dirs))
    if not found:
        return None
    resolved = Path(found).resolve()
    return resolved if resolved.is_file() else None
