"""Fast UIA tree traversal, inline filtering, BFS compact controls, and credential redaction."""

from __future__ import annotations

from collections import deque
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, Iterator, Protocol, Sequence

from wfcs.models import RectModel, UIElementNode
from wfcs.security import is_sensitive_field, redact_sensitive_value

ACTIONABLE_CONTROL_TYPES: frozenset[str] = frozenset(
    {
        "Button",
        "CheckBox",
        "ComboBox",
        "Document",
        "Edit",
        "Hyperlink",
        "ListItem",
        "MenuItem",
        "RadioButton",
        "Slider",
        "SplitButton",
        "TabItem",
        "TreeItem",
    }
)

COMPACT_ACTIONABLE_LIMIT = 24


class UIAElementAdapter(Protocol):
    """Lightweight protocol abstracting UIA element reads for live COM or test mocks."""

    @property
    def name(self) -> str: ...
    @property
    def control_type(self) -> str: ...
    @property
    def automation_id(self) -> str: ...
    @property
    def class_name(self) -> str: ...
    @property
    def rect(self) -> RectModel | None: ...
    @property
    def is_enabled(self) -> bool: ...
    @property
    def is_visible(self) -> bool: ...
    @property
    def is_password(self) -> bool: ...
    @property
    def has_keyboard_focus(self) -> bool: ...
    def is_writable_text(self) -> bool: ...
    def get_value(self) -> str | None: ...
    def set_value(self, value: str) -> bool: ...
    def select_text(self) -> bool: ...
    def invoke(self) -> bool: ...
    def set_focus(self) -> bool: ...
    def children(self) -> Sequence[UIAElementAdapter]: ...


@contextmanager
def com_initialized() -> Iterator[None]:
    """Initialize COM apartment for the current thread safely."""
    initialized = False
    try:
        import comtypes

        comtypes.CoInitialize()
        initialized = True
    except Exception:
        pass
    try:
        yield
    finally:
        if initialized:
            try:
                import comtypes

                comtypes.CoUninitialize()
            except Exception:
                pass


class PywinautoElementAdapter:
    """Adapter wrapping pywinauto UIAElementInfo / raw UIA COM element."""

    def __init__(self, element_info: Any) -> None:
        self._info = element_info
        self._raw = getattr(element_info, "element", element_info)

    @property
    def raw(self) -> Any:
        return self._raw

    @property
    def name(self) -> str:
        try:
            return str(self._raw.CurrentName or "")
        except Exception:
            try:
                return str(self._info.name or "")
            except Exception:
                return ""

    @property
    def control_type(self) -> str:
        try:
            ct = getattr(self._info, "control_type", None)
            if ct:
                return str(ct)
        except Exception:
            pass
        try:
            from pywinauto.uia_defines import IUIA

            ct_id = int(self._raw.CurrentControlType)
            known = IUIA().known_control_types
            for key, val in known.items():
                if val == ct_id:
                    return str(key)
        except Exception:
            pass
        return ""

    @property
    def automation_id(self) -> str:
        try:
            return str(self._raw.CurrentAutomationId or "")
        except Exception:
            try:
                return str(getattr(self._info, "automation_id", "") or "")
            except Exception:
                return ""

    @property
    def class_name(self) -> str:
        try:
            return str(self._raw.CurrentClassName or "")
        except Exception:
            try:
                return str(getattr(self._info, "class_name", "") or "")
            except Exception:
                return ""

    @property
    def rect(self) -> RectModel | None:
        try:
            r = self._raw.CurrentBoundingRectangle
            if r.right > r.left and r.bottom > r.top:
                return RectModel.from_ltrb(
                    int(r.left), int(r.top), int(r.right), int(r.bottom)
                )
            return None
        except Exception:
            try:
                r = self._info.rectangle
                if r.right > r.left and r.bottom > r.top:
                    return RectModel.from_ltrb(
                        int(r.left), int(r.top), int(r.right), int(r.bottom)
                    )
            except Exception:
                pass
            return None

    @property
    def is_enabled(self) -> bool:
        try:
            return bool(self._raw.CurrentIsEnabled)
        except Exception:
            return True

    @property
    def is_visible(self) -> bool:
        try:
            return not bool(self._raw.CurrentIsOffscreen)
        except Exception:
            return True

    @property
    def is_password(self) -> bool:
        try:
            return bool(self._raw.CurrentIsPassword)
        except Exception:
            return False

    @property
    def has_keyboard_focus(self) -> bool:
        try:
            return bool(self._raw.CurrentHasKeyboardFocus)
        except Exception:
            return False

    def is_writable_text(self) -> bool:
        from pywinauto.uia_defines import IUIA, get_elem_interface

        try:
            value = get_elem_interface(self._raw, "Value")
            return not bool(value.CurrentIsReadOnly)
        except Exception:
            pass
        try:
            uia = IUIA().UIA_dll
            if self.control_type.lower() == "document":
                # A browser document can have keyboard focus with no editable caret.
                pattern = self._raw.GetCurrentPattern(uia.UIA_TextPattern2Id)
                text = pattern.QueryInterface(uia.IUIAutomationTextPattern2)
                active, text_range = text.GetCaretRange()
                if not active or not text_range:
                    return False
            else:
                text_range = get_elem_interface(self._raw, "Text").DocumentRange
            return text_range.GetAttributeValue(uia.UIA_IsReadOnlyAttributeId) is False
        except Exception:
            return False

    def get_value(self) -> str | None:
        try:
            from pywinauto.uia_defines import get_elem_interface

            vp = get_elem_interface(self._raw, "Value")
            val = vp.CurrentValue
            return str(val) if val is not None else None
        except Exception:
            return None

    def set_value(self, value: str) -> bool:
        try:
            from pywinauto.uia_defines import get_elem_interface

            vp = get_elem_interface(self._raw, "Value")
            if bool(vp.CurrentIsReadOnly):
                return False
            vp.SetValue(value)
            return True
        except Exception:
            return False

    def select_text(self) -> bool:
        """Select and verify the exact text range provided by this editor."""
        try:
            from pywinauto.uia_defines import get_elem_interface

            pattern = get_elem_interface(self._raw, "Text")
            field_range = pattern.DocumentRange
            field_range.Select()
            selection = pattern.GetSelection()
            return selection.Length == 1 and bool(field_range.Compare(selection.GetElement(0)))
        except Exception:
            return False

    def scroll_into_view(self) -> bool:
        try:
            from pywinauto.uia_defines import get_elem_interface

            get_elem_interface(self._raw, "ScrollItem").ScrollIntoView()
            return True
        except Exception:
            return False

    def invoke(self) -> bool:
        try:
            from pywinauto.uia_defines import get_elem_interface

            inv = get_elem_interface(self._raw, "Invoke")
            inv.Invoke()
            return True
        except Exception:
            pass
        try:
            from pywinauto.uia_defines import get_elem_interface

            tog = get_elem_interface(self._raw, "Toggle")
            tog.Toggle()
            return True
        except Exception:
            pass
        try:
            from pywinauto.uia_defines import get_elem_interface

            sel = get_elem_interface(self._raw, "SelectionItem")
            sel.Select()
            return True
        except Exception:
            return False

    def set_focus(self) -> bool:
        try:
            self._raw.SetFocus()
            return True
        except Exception:
            return False

    def children(self) -> list[PywinautoElementAdapter]:
        try:
            from pywinauto.uia_element_info import UIAElementInfo

            if isinstance(self._info, UIAElementInfo):
                return [PywinautoElementAdapter(c) for c in self._info.children()]
            return [
                PywinautoElementAdapter(c)
                for c in UIAElementInfo(self._raw).children()
            ]
        except Exception:
            return []


def get_root_element_for_hwnd(hwnd: int) -> PywinautoElementAdapter:
    """Create a UIA adapter for a Win32 window handle."""
    from pywinauto.uia_element_info import UIAElementInfo

    return PywinautoElementAdapter(UIAElementInfo(hwnd))


def get_focused_element() -> PywinautoElementAdapter | None:
    """Return the currently keyboard-focused UIA element, if available."""
    try:
        from pywinauto.uia_defines import IUIA
        from pywinauto.uia_element_info import UIAElementInfo

        raw_focused = IUIA().iuia.GetFocusedElement()
        if raw_focused is None:
            return None
        return PywinautoElementAdapter(UIAElementInfo(raw_focused))
    except Exception:
        return None


def _matches_filters(
    elem: UIAElementAdapter,
    *,
    control_type_filter: str | None,
    name_filter: str | None,
) -> bool:
    if control_type_filter:
        if elem.control_type.lower() != control_type_filter.strip().lower():
            return False
    if name_filter:
        needle = name_filter.strip().lower()
        if needle not in elem.name.lower() and needle not in elem.automation_id.lower():
            return False
    return True


def _node_from_element(
    elem: UIAElementAdapter,
    *,
    redact_passwords: bool,
    include_value: bool = True,
) -> UIElementNode:
    name = elem.name
    control_type = elem.control_type
    automation_id = elem.automation_id
    class_name = elem.class_name
    is_pwd = elem.is_password
    sensitive = is_sensitive_field(
        is_password=is_pwd,
        name=name,
        automation_id=automation_id,
        control_type=control_type,
        class_name=class_name,
    )

    raw_val: str | None = None
    if include_value:
        if sensitive and redact_passwords:
            # Avoid reading plain value if we can't verify, or read & redact safely.
            fetched = elem.get_value()
            raw_val = redact_sensitive_value(
                fetched,
                is_password=is_pwd,
                name=name,
                automation_id=automation_id,
                class_name=class_name,
                redact_enabled=True,
            )
        else:
            raw_val = elem.get_value()
            if sensitive and redact_passwords and raw_val is not None:
                raw_val = "[REDACTED]"

    return UIElementNode(
        name=name,
        control_type=control_type,
        automation_id=automation_id,
        class_name=class_name,
        rect=elem.rect,
        is_enabled=elem.is_enabled,
        is_visible=elem.is_visible,
        is_password=is_pwd or sensitive,
        value=raw_val,
        children=[],
    )


@dataclass(slots=True)
class UITreeResult:
    """Result of UIA tree inspection or compact BFS control extraction."""

    tree: UIElementNode | None
    compact_controls: list[UIElementNode]
    included_count: int
    visited_count: int
    truncated: bool


def inspect_ui_tree(
    root: UIAElementAdapter,
    *,
    max_depth: int = 4,
    max_elements: int = 150,
    control_type_filter: str | None = None,
    name_filter: str | None = None,
    compact: bool = False,
    redact_passwords: bool = True,
    max_visited_multiplier: int = 15,
) -> UITreeResult:
    """Inspect UIA hierarchy with inline filter pruning and BFS compact mode."""
    visited = 0
    max_visited = max(max_elements * max_visited_multiplier, 500)
    truncated = False

    if compact:
        compact_limit = min(COMPACT_ACTIONABLE_LIMIT, max_elements)
        controls: list[UIElementNode] = []
        queue: deque[tuple[UIAElementAdapter, int]] = deque([(root, 0)])

        while queue:
            elem, depth = queue.popleft()
            if len(controls) >= compact_limit:
                truncated = True
                break
            if visited >= max_visited:
                truncated = True
                break
            visited += 1

            ctype = elem.control_type
            is_actionable = ctype in ACTIONABLE_CONTROL_TYPES
            matches = _matches_filters(
                elem,
                control_type_filter=control_type_filter,
                name_filter=name_filter,
            )
            has_explicit_filter = bool(control_type_filter or name_filter)

            if matches and (is_actionable or has_explicit_filter):
                if elem.is_visible and elem.is_enabled:
                    controls.append(
                        _node_from_element(elem, redact_passwords=redact_passwords)
                    )
                    if len(controls) >= compact_limit:
                        truncated = bool(queue)
                        break

            if depth < max_depth:
                for child in elem.children():
                    queue.append((child, depth + 1))

        return UITreeResult(
            tree=None,
            compact_controls=controls,
            included_count=len(controls),
            visited_count=visited,
            truncated=truncated,
        )

    # Hierarchical tree mode: filtered-out nodes do NOT consume max_elements budget.
    included = 0
    has_filters = bool(control_type_filter or name_filter)

    def _walk(elem: UIAElementAdapter, depth: int) -> list[UIElementNode]:
        nonlocal visited, included, truncated
        if included >= max_elements or visited >= max_visited:
            truncated = True
            return []
        visited += 1

        matches = _matches_filters(
            elem,
            control_type_filter=control_type_filter,
            name_filter=name_filter,
        )

        child_nodes: list[UIElementNode] = []
        if depth < max_depth and included < max_elements and visited < max_visited:
            for child in elem.children():
                if included >= max_elements or visited >= max_visited:
                    truncated = True
                    break
                child_nodes.extend(_walk(child, depth + 1))

        if not has_filters or matches:
            if included >= max_elements:
                truncated = True
                return child_nodes
            node = _node_from_element(elem, redact_passwords=redact_passwords)
            node.children = child_nodes
            included += 1
            return [node]

        # Filtered out: lift matching descendants without consuming included budget!
        return child_nodes

    nodes = _walk(root, 0)
    if len(nodes) == 1:
        tree_root: UIElementNode | None = nodes[0]
    elif nodes:
        tree_root = UIElementNode(
            name=root.name,
            control_type=root.control_type,
            automation_id=root.automation_id,
            class_name=root.class_name,
            rect=root.rect,
            is_enabled=root.is_enabled,
            is_visible=root.is_visible,
            is_password=False,
            value=None,
            children=nodes,
        )
    else:
        tree_root = None

    return UITreeResult(
        tree=tree_root,
        compact_controls=[],
        included_count=included,
        visited_count=visited,
        truncated=truncated,
    )
