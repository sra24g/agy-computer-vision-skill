"""UIA selector matching with ambiguity detection, visibility/enabled checks, and element actions."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass

from wfcs.models import RectModel
from wfcs.security import is_sensitive_field
from wfcs.uia.tree import UIAElementAdapter


class ControlNotFoundError(LookupError):
    """Raised when no matching UIA control is found."""


class AmbiguousControlError(LookupError):
    """Raised when multiple controls match a selector without disambiguation."""

    def __init__(self, message: str, matches: list[MatchedControl]) -> None:
        super().__init__(message)
        self.matches = matches


@dataclass(slots=True)
class MatchedControl:
    """Resolved UIA control with cached metadata for verification and interaction."""

    adapter: UIAElementAdapter
    name: str
    control_type: str
    automation_id: str
    class_name: str
    rect: RectModel | None
    is_enabled: bool
    is_visible: bool
    is_password: bool

    @property
    def is_sensitive(self) -> bool:
        return is_sensitive_field(
            is_password=self.is_password,
            name=self.name,
            automation_id=self.automation_id,
            control_type=self.control_type,
            class_name=self.class_name,
        )

    @property
    def is_editable_text(self) -> bool:
        return self.control_type.lower() in {"edit", "document"}


def _to_matched(elem: UIAElementAdapter) -> MatchedControl:
    return MatchedControl(
        adapter=elem,
        name=elem.name,
        control_type=elem.control_type,
        automation_id=elem.automation_id,
        class_name=elem.class_name,
        rect=elem.rect,
        is_enabled=elem.is_enabled,
        is_visible=elem.is_visible,
        is_password=elem.is_password,
    )


def find_matching_controls(
    root: UIAElementAdapter,
    *,
    automation_id: str | None = None,
    element_name: str | None = None,
    control_type: str | None = None,
    exact_name: bool = True,
    max_depth: int = 8,
    max_visited: int = 1500,
    only_visible_enabled: bool = True,
) -> list[MatchedControl]:
    """Find controls matching the selector using level-order (BFS) traversal."""
    has_auto = bool(automation_id and automation_id.strip())
    has_name = bool(element_name and element_name.strip())
    has_ctype = bool(control_type and control_type.strip())
    if not (has_auto or has_name or has_ctype):
        raise ValueError(
            "Selector must provide at least one of automation_id, element_name, or control_type."
        )

    auto_target = automation_id.strip() if has_auto and automation_id else None
    name_target = element_name.strip() if has_name and element_name else None
    ctype_target = control_type.strip().lower() if has_ctype and control_type else None

    matches: list[MatchedControl] = []
    queue: deque[tuple[UIAElementAdapter, int]] = deque([(root, 0)])
    visited = 0

    while queue and visited < max_visited:
        elem, depth = queue.popleft()
        visited += 1

        matched = True
        if auto_target is not None and elem.automation_id != auto_target:
            matched = False
        if matched and ctype_target is not None:
            if elem.control_type.lower() != ctype_target:
                matched = False
        if matched and name_target is not None:
            ename = elem.name
            if exact_name:
                if ename != name_target:
                    matched = False
            else:
                if name_target.lower() not in ename.lower():
                    matched = False

        if matched:
            mc = _to_matched(elem)
            if not only_visible_enabled or (mc.is_visible and mc.is_enabled):
                matches.append(mc)

        if depth < max_depth:
            for child in elem.children():
                queue.append((child, depth + 1))

    return matches


def resolve_single_control(
    root: UIAElementAdapter,
    *,
    automation_id: str | None = None,
    element_name: str | None = None,
    control_type: str | None = None,
    match_index: int | None = None,
    max_depth: int = 8,
    only_visible_enabled: bool = True,
) -> MatchedControl:
    """Resolve a single unambiguous control, raising AmbiguousControlError if multiple match."""
    matches = find_matching_controls(
        root,
        automation_id=automation_id,
        element_name=element_name,
        control_type=control_type,
        exact_name=True,
        max_depth=max_depth,
        only_visible_enabled=only_visible_enabled,
    )
    if not matches and element_name:
        matches = find_matching_controls(
            root,
            automation_id=automation_id,
            element_name=element_name,
            control_type=control_type,
            exact_name=False,
            max_depth=max_depth,
            only_visible_enabled=only_visible_enabled,
        )

    if not matches:
        raise ControlNotFoundError(
            f"No matching control found (automation_id={automation_id!r}, "
            f"element_name={element_name!r}, control_type={control_type!r})."
        )

    if match_index is not None:
        if match_index < 0 or match_index >= len(matches):
            raise ControlNotFoundError(
                f"match_index={match_index} out of range for {len(matches)} matches."
            )
        return matches[match_index]

    if len(matches) > 1:
        summary = ", ".join(
            f"[{i}] {m.control_type}:{m.name!r} (id={m.automation_id!r})"
            for i, m in enumerate(matches[:5])
        )
        raise AmbiguousControlError(
            f"Ambiguous UIA selector matched {len(matches)} controls ({summary}). "
            "Specify a more specific selector or match_index.",
            matches=matches,
        )

    return matches[0]


def is_element_editable_text(elem: UIAElementAdapter | None) -> bool:
    """Require positive evidence that the enabled text control accepts edits."""
    return (
        elem is not None and elem.is_enabled
        and elem.control_type.lower() in {"edit", "document"}
        and elem.is_writable_text()
    )
