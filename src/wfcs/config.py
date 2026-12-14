"""Configuration schema, path/env resolution, fail-closed loader, and stderr logging."""

from __future__ import annotations

import json
import logging
import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

FORBIDDEN_SHELL_EXECUTABLES: frozenset[str] = frozenset(
    {
        "cmd.exe",
        "powershell.exe",
        "pwsh.exe",
        "wt.exe",
        "conhost.exe",
        "openconsole.exe",
        "wscript.exe",
        "cscript.exe",
        "mshta.exe",
        "rundll32.exe",
        "regsvr32.exe",
        "bash.exe",
        "wsl.exe",
        "python.exe",
        "pythonw.exe",
        "py.exe",
        "pyw.exe",
    }
)

IMMUTABLE_SECURITY_PROCESSES: frozenset[str] = frozenset(
    {
        "consent.exe",
        "logonui.exe",
        "lockapp.exe",
        "winlogon.exe",
        "credwiz.exe",
        "credentialuibroker.exe",
        "lsass.exe",
        "taskmgr.exe",
        "1password.exe",
        "bitwarden.exe",
        "keepass.exe",
        "keepassxc.exe",
        "lastpass.exe",
        "dashlane.exe",
        "roboform.exe",
        "enpass.exe",
        "nordpass.exe",
        "protonpass.exe",
    }
)

IMMUTABLE_BLOCKED_PROCESSES: frozenset[str] = (
    IMMUTABLE_SECURITY_PROCESSES | FORBIDDEN_SHELL_EXECUTABLES
)

DEFAULT_BLOCKED_TITLE_KEYWORDS: tuple[str, ...] = (
    "user account control",
    "windows security",
    "windows hello",
    "lock screen",
    "credential",
    "enter your password",
    "password prompt",
    "passcode",
    "1password",
    "bitwarden",
    "keepass",
    "lastpass",
    "dashlane",
    "roboform",
    "enpass",
    "nordpass",
    "proton pass",
)


def _normalize_exe_name(value: str) -> str:
    """Extract normalized lowercase executable filename from a name or path."""
    cleaned = value.strip().strip('"').strip("'")
    # Normalize both slash styles before taking basename.
    cleaned = cleaned.replace("\\", "/")
    return cleaned.rsplit("/", 1)[-1].lower()


def _validate_app_entry_common(value: str, field_name: str) -> str:
    cleaned = value.strip()
    if not cleaned:
        raise ValueError(f"{field_name} entries must not be empty.")
    if "*" in cleaned or "?" in cleaned:
        raise ValueError(f"{field_name} must not contain wildcard characters ('*' or '?'): {value!r}")
    exe_name = _normalize_exe_name(cleaned)
    if exe_name in FORBIDDEN_SHELL_EXECUTABLES:
        raise ValueError(
            f"{field_name} cannot include forbidden shell or interpreter executable: {exe_name}"
        )
    return cleaned


class LaunchAppEntry(BaseModel):
    """Allowlisted application launch specification."""

    model_config = ConfigDict(extra="forbid")

    name: str
    executable: str
    allowed_args: list[str] = Field(default_factory=list)

    @field_validator("name")
    @classmethod
    def _validate_name(cls, v: str) -> str:
        cleaned = v.strip()
        if not cleaned:
            raise ValueError("LaunchAppEntry.name must not be empty.")
        return cleaned

    @field_validator("executable")
    @classmethod
    def _validate_executable(cls, v: str) -> str:
        return _validate_app_entry_common(v, "LaunchAppEntry.executable")


class ScreenshotConfig(BaseModel):
    """In-memory screenshot capture bounds and format settings."""

    model_config = ConfigDict(extra="forbid")

    default_format: Literal["png", "jpeg"] = "png"
    max_width: int = Field(default=1280, ge=160, le=3840)
    max_height: int = Field(default=800, ge=120, le=2160)
    jpeg_quality: int = Field(default=85, ge=20, le=95)
    save_to_disk: bool = False

    @field_validator("save_to_disk")
    @classmethod
    def _reject_save_to_disk(cls, v: bool) -> bool:
        if v:
            raise ValueError("save_to_disk=True is unsupported; WFCS keeps screenshots in memory.")
        return False


class SafetyConfig(BaseModel):
    """Operational safety limits and emergency stop settings."""

    model_config = ConfigDict(extra="forbid")

    corner_failsafe: bool = True
    action_timeout_seconds: float = Field(default=10.0, ge=1.0, le=30.0)
    max_wait_seconds: float = Field(default=30.0, ge=0.5, le=60.0)
    max_type_length: int = Field(default=2000, ge=1, le=10000)
    max_scroll_clicks: int = Field(default=20, ge=1, le=100)
    require_foreground_match: bool = True
    emergency_stop_file: str = "EMERGENCY_STOP"

    @field_validator("emergency_stop_file")
    @classmethod
    def _validate_stop_file(cls, v: str) -> str:
        cleaned = v.strip()
        if not cleaned or "/" in cleaned or "\\" in cleaned or ".." in cleaned:
            raise ValueError("emergency_stop_file must be a non-empty single filename.")
        return cleaned


class UIAConfig(BaseModel):
    """UI Automation inspection limits and redaction policy."""

    model_config = ConfigDict(extra="forbid")

    default_max_depth: int = Field(default=4, ge=1, le=8)
    max_allowed_depth: int = Field(default=8, ge=1, le=12)
    default_max_elements: int = Field(default=150, ge=10, le=500)
    max_allowed_elements: int = Field(default=500, ge=10, le=1000)
    redact_password_values: bool = True

    @model_validator(mode="after")
    def _validate_bounds(self) -> UIAConfig:
        if self.default_max_depth > self.max_allowed_depth:
            raise ValueError("default_max_depth cannot exceed max_allowed_depth.")
        if self.default_max_elements > self.max_allowed_elements:
            raise ValueError("default_max_elements cannot exceed max_allowed_elements.")
        return self


class LoggingConfig(BaseModel):
    """Logging configuration (always writes to stderr, never stdout)."""

    model_config = ConfigDict(extra="forbid")

    level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    log_to_file: bool = False


class WFCSConfig(BaseModel):
    """Top-level WFCS security and runtime policy configuration."""

    model_config = ConfigDict(extra="forbid")

    mode: Literal["read_only", "interactive"] = "interactive"
    allowed_apps: list[str] = Field(default_factory=lambda: ["*"])
    allowed_launch_apps: list[LaunchAppEntry] = Field(default_factory=list)
    blocked_processes: list[str] = Field(default_factory=list)
    blocked_title_keywords: list[str] = Field(
        default_factory=lambda: list(DEFAULT_BLOCKED_TITLE_KEYWORDS)
    )
    require_approval_for_consequential: bool = True
    restrict_observation_to_allowlist: bool = False
    screenshot: ScreenshotConfig = Field(default_factory=ScreenshotConfig)
    safety: SafetyConfig = Field(default_factory=SafetyConfig)
    uia: UIAConfig = Field(default_factory=UIAConfig)
    logging: LoggingConfig = Field(default_factory=LoggingConfig)

    @field_validator("allowed_apps")
    @classmethod
    def _validate_allowed_apps(cls, values: list[str]) -> list[str]:
        normalized: list[str] = []
        for item in values:
            if item.strip() == "*":
                if "*" not in normalized:
                    normalized.append("*")
                continue
            _validate_app_entry_common(item, "allowed_apps")
            exe_name = _normalize_exe_name(item)
            if exe_name not in normalized:
                normalized.append(exe_name)
        return normalized

    @field_validator("blocked_processes")
    @classmethod
    def _normalize_blocked_processes(cls, values: list[str]) -> list[str]:
        result: list[str] = []
        for item in values:
            cleaned = _normalize_exe_name(item)
            if cleaned and cleaned not in result:
                result.append(cleaned)
        return result

    @field_validator("blocked_title_keywords")
    @classmethod
    def _normalize_blocked_keywords(cls, values: list[str]) -> list[str]:
        result: list[str] = []
        for item in values:
            cleaned = item.strip().lower()
            if cleaned and cleaned not in result:
                result.append(cleaned)
        return result

    def effective_blocked_processes(self) -> frozenset[str]:
        """Return union of configured and immutable blocked processes."""
        return IMMUTABLE_BLOCKED_PROCESSES | frozenset(self.blocked_processes)

    def effective_blocked_title_keywords(self) -> frozenset[str]:
        """Return union of configured and immutable default blocked title keywords."""
        return frozenset(DEFAULT_BLOCKED_TITLE_KEYWORDS) | frozenset(
            self.blocked_title_keywords
        )


@dataclass(slots=True)
class RuntimeConfigState:
    """Resolved paths, loaded WFCSConfig, and fail-closed diagnostics."""

    config: WFCSConfig
    data_dir: Path
    config_path: Path
    load_status: Literal["loaded", "missing_defaulted", "invalid_fail_closed"]
    load_error: str | None = None


def resolve_data_dir(
    cli_data_dir: str | Path | None = None,
    environ: dict[str, str] | None = None,
) -> Path:
    """Resolve WFCS persistent data directory by strict precedence."""
    env = environ if environ is not None else os.environ
    if cli_data_dir is not None and str(cli_data_dir).strip():
        return Path(cli_data_dir).expanduser().resolve()
    wfcs_env = env.get("WFCS_DATA_DIR", "").strip()
    if wfcs_env:
        return Path(wfcs_env).expanduser().resolve()
    plugin_data = env.get("PLUGIN_DATA", "").strip()
    if plugin_data:
        return Path(plugin_data).expanduser().resolve()
    local_app_data = env.get("LOCALAPPDATA", "").strip()
    if local_app_data:
        return (Path(local_app_data).expanduser() / "wfcs").resolve()
    return (Path.home() / ".wfcs").resolve()


def resolve_config_path(
    data_dir: Path,
    cli_config_path: str | Path | None = None,
    environ: dict[str, str] | None = None,
) -> Path:
    """Resolve WFCS JSON config path by strict precedence."""
    env = environ if environ is not None else os.environ
    if cli_config_path is not None and str(cli_config_path).strip():
        return Path(cli_config_path).expanduser().resolve()
    wfcs_cfg = env.get("WFCS_CONFIG_PATH", "").strip()
    if wfcs_cfg:
        return Path(wfcs_cfg).expanduser().resolve()
    return (data_dir / "config.json").resolve()


def configure_logging(
    config: WFCSConfig,
    data_dir: Path | None = None,
    environ: dict[str, str] | None = None,
) -> logging.Logger:
    """Configure WFCS logger on stderr (never stdout)."""
    env = environ if environ is not None else os.environ
    env_level = env.get("WFCS_LOG_LEVEL", "").strip().upper()
    level_name = env_level if env_level in {"DEBUG", "INFO", "WARNING", "ERROR"} else config.logging.level
    level = getattr(logging, level_name, logging.INFO)

    logger = logging.getLogger("wfcs")
    logger.setLevel(level)
    logger.propagate = False

    # Replace existing handlers to avoid duplicates across reloads/tests.
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        try:
            handler.close()
        except Exception:
            pass

    formatter = logging.Formatter(
        "%(asctime)s [%(levelname)s] %(name)s: %(message)s"
    )
    stderr_handler = logging.StreamHandler(sys.stderr)
    stderr_handler.setLevel(level)
    stderr_handler.setFormatter(formatter)
    logger.addHandler(stderr_handler)

    if config.logging.log_to_file and data_dir is not None:
        data_dir.mkdir(parents=True, exist_ok=True)
        file_handler = logging.FileHandler(data_dir / "wfcs.log", encoding="utf-8")
        file_handler.setLevel(level)
        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)

    return logger


def load_config(
    cli_data_dir: str | Path | None = None,
    cli_config_path: str | Path | None = None,
    environ: dict[str, str] | None = None,
) -> RuntimeConfigState:
    """Load WFCSConfig from disk, failing closed to read_only on missing or invalid files."""
    data_dir = resolve_data_dir(cli_data_dir=cli_data_dir, environ=environ)
    config_path = resolve_config_path(
        data_dir=data_dir, cli_config_path=cli_config_path, environ=environ
    )

    if not config_path.exists():
        cfg = WFCSConfig(mode="read_only")
        configure_logging(cfg, data_dir=data_dir, environ=environ)
        return RuntimeConfigState(
            config=cfg,
            data_dir=data_dir,
            config_path=config_path,
            load_status="missing_defaulted",
            load_error=None,
        )

    try:
        raw_text = config_path.read_text(encoding="utf-8")
        raw_data = json.loads(raw_text)
        if not isinstance(raw_data, dict):
            raise ValueError("Configuration root must be a JSON object.")
        cfg = WFCSConfig.model_validate(raw_data)
        configure_logging(cfg, data_dir=data_dir, environ=environ)
        return RuntimeConfigState(
            config=cfg,
            data_dir=data_dir,
            config_path=config_path,
            load_status="loaded",
            load_error=None,
        )
    except Exception as exc:
        cfg = WFCSConfig(mode="read_only")
        logger = configure_logging(cfg, data_dir=data_dir, environ=environ)
        logger.error(
            "Invalid WFCS configuration at %s; failing closed to read_only mode: %s",
            config_path,
            exc,
        )
        return RuntimeConfigState(
            config=cfg,
            data_dir=data_dir,
            config_path=config_path,
            load_status="invalid_fail_closed",
            load_error=str(exc),
        )
