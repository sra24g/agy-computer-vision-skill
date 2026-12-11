"""Pydantic data models and uniform tool response contract for WFCS."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal

from PIL import Image

from pydantic import BaseModel, ConfigDict, Field, model_validator

ActionStatus = Literal[
    "ok",
    "blocked_read_only",
    "blocked_allowlist",
    "blocked_sensitive_window",
    "blocked_sensitive_field",
    "blocked_emergency_stop",
    "approval_required",
    "validation_error",
    "verification_failed",
    "execution_error",
]


class ToolResponse(BaseModel):
    """Uniform response contract for every WFCS MCP tool."""

    success: bool
    status: ActionStatus
    action: str
    message: str
    verified: bool = False
    elapsed_ms: int = 0
    details: dict[str, Any] = Field(default_factory=dict)
    error: str | None = None


class RectModel(BaseModel):
    """Screen-space rectangle in physical pixels."""

    left: int
    top: int
    right: int
    bottom: int
    width: int
    height: int
    center_x: int
    center_y: int

    @model_validator(mode="before")
    @classmethod
    def _populate_derived(cls, data: Any) -> Any:
        if isinstance(data, dict) and all(
            k in data for k in ("left", "top", "right", "bottom")
        ):
            left = int(data["left"])
            top = int(data["top"])
            right = int(data["right"])
            bottom = int(data["bottom"])
            width = max(0, right - left)
            height = max(0, bottom - top)
            updated = dict(data)
            updated.setdefault("width", width)
            updated.setdefault("height", height)
            updated.setdefault("center_x", left + width // 2)
            updated.setdefault("center_y", top + height // 2)
            return updated
        return data

    @classmethod
    def from_ltrb(cls, left: int, top: int, right: int, bottom: int) -> RectModel:
        """Construct a RectModel from left, top, right, bottom coordinates."""
        width = max(0, right - left)
        height = max(0, bottom - top)
        return cls(
            left=left,
            top=top,
            right=right,
            bottom=bottom,
            width=width,
            height=height,
            center_x=left + width // 2,
            center_y=top + height // 2,
        )

    def contains(self, x: int, y: int) -> bool:
        """Return True if (x, y) lies inside the rectangle."""
        if self.width <= 0 or self.height <= 0:
            return False
        return self.left <= x < self.right and self.top <= y < self.bottom


class WindowInfo(BaseModel):
    """Serialized metadata for a top-level Windows window."""

    hwnd: int
    title: str
    process_name: str
    pid: int
    rect: RectModel
    is_foreground: bool = False
    is_minimized: bool = False
    is_maximized: bool = False
    is_visible: bool = True
    is_allowed: bool = False
    is_blocked: bool = False


class UIElementNode(BaseModel):
    """Serialized UI Automation element node."""

    name: str = ""
    control_type: str = ""
    automation_id: str = ""
    class_name: str = ""
    rect: RectModel | None = None
    is_enabled: bool = True
    is_visible: bool = True
    is_password: bool = False
    value: str | None = None
    children: list[UIElementNode] = Field(default_factory=list)


UIElementNode.model_rebuild()


@dataclass(frozen=True, slots=True)
class BatchCapture:
    capture_id: str
    expires_at: float
    hwnd: int
    pid: int
    title: str
    bounds: RectModel
    output_width: int
    output_height: int
    image: Image.Image


class BatchClickTarget(BaseModel):
    """UIA selector target for batch click operations."""

    model_config = ConfigDict(extra="forbid")

    automation_id: str | None = None
    element_name: str | None = None
    control_type: str | None = None

    @model_validator(mode="after")
    def _validate_has_selector(self) -> BatchClickTarget:
        if type(self) is BatchClickTarget:
            if not any(
                isinstance(v, str) and v.strip()
                for v in (self.automation_id, self.element_name, self.control_type)
            ):
                raise ValueError(
                    "At least one of automation_id, element_name, or control_type must be provided."
                )
        return self


class DownloadClickTarget(BatchClickTarget):
    """Selector or coordinate target for download batch activation."""

    model_config = ConfigDict(extra="forbid")

    x: int | None = None
    y: int | None = None

    match_index: int | None = Field(default=None, ge=0)

    @model_validator(mode="after")
    def _validate_target(self) -> DownloadClickTarget:
        has_x = self.x is not None
        has_y = self.y is not None
        if has_x != has_y:
            raise ValueError("Both x and y must be provided together.")
        has_uia = any(
            isinstance(v, str) and v.strip()
            for v in (self.automation_id, self.element_name, self.control_type)
        )
        if not (has_x and has_y) and not has_uia:
            raise ValueError(
                "Provide either (x, y) coordinates or a UIA selector field."
            )
        return self
