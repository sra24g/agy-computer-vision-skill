"""Strict HTTPS browser navigation verification and Chrome/Edge #32770 upload chooser."""

from __future__ import annotations

import ctypes
from ctypes import wintypes
from dataclasses import dataclass
from pathlib import Path
import re
from typing import Any
from urllib.parse import urlparse

from wfcs.uia.tree import PywinautoElementAdapter, UIAElementAdapter, get_root_element_for_hwnd


def _chrome_controls(root: PywinautoElementAdapter, class_name: str) -> list[PywinautoElementAdapter]:
    from pywinauto.uia_defines import IUIA

    uia = IUIA()
    options = uia.ui_automation_client
    filter_class = uia.iuia.CreatePropertyCondition(options.UIA_ClassNamePropertyId, class_name)
    matches = root.raw.FindAll(options.TreeScope_Subtree, filter_class)
    return [PywinautoElementAdapter(matches.GetElement(i)) for i in range(matches.Length)]


def chromium_document_url(hwnd: int, displayed: str) -> str | None:
    """Recover an elided scheme only from the visible renderer's direct document."""
    from pywinauto.uia_defines import IUIA, get_elem_interface

    if not displayed or "://" in displayed:
        return None
    uia = IUIA()
    options = uia.ui_automation_client
    condition = uia.iuia.CreatePropertyCondition(
        options.UIA_ControlTypePropertyId, options.UIA_DocumentControlTypeId
    )
    urls = []
    root = get_root_element_for_hwnd(hwnd)
    docs = root.raw.FindAll(options.TreeScope_Subtree, condition)
    for index in range(docs.Length):
        doc = PywinautoElementAdapter(docs.GetElement(index))
        if not doc.is_visible:
            continue
        walker = uia.iuia.RawViewWalker
        parent = walker.GetParentElement(doc.raw)
        while parent is not None:
            # A document nested inside a page is not the top-level renderer document.
            if parent.CurrentControlType == options.UIA_DocumentControlTypeId:
                break
            if parent.CurrentClassName == "Chrome_RenderWidgetHostHWND":
                url = doc.get_value()
                if not url:
                    try:
                        url = get_elem_interface(doc.raw, "LegacyIAccessible").CurrentValue
                    except Exception:
                        url = None
                urls.append(url or "")
                break
            if parent.CurrentNativeWindowHandle == hwnd:
                break
            parent = walker.GetParentElement(parent)
    if len(urls) == 1:
        scheme, sep, rest = urls[0].partition("://")
        if sep and scheme in {"http", "https"} and rest.rstrip("/") == displayed.rstrip("/"):
            return urls[0]
    return None


_STUDIO_TEXTAREAS = {
    "title": "title-textarea",
    "title (required)": "title-textarea",
    "description": "description-textarea",
}
_STUDIO_EDITOR_PATH = re.compile(r"/video/[A-Za-z0-9_-]{11}/edit/?")


def find_studio_editor(hwnd: int, field_name: str) -> PywinautoElementAdapter | None:
    """Resolve a Studio field label to its actual text box, never to the label node."""
    container_id = _STUDIO_TEXTAREAS.get(field_name.casefold().strip())
    if container_id is None:
        return None
    root = get_root_element_for_hwnd(hwnd)
    address = find_address_bar(root)
    if address is None:
        return None
    displayed = address.get_value() or ""
    url = urlparse(displayed if "://" in displayed else "//" + displayed)
    if (url.hostname != "studio.youtube.com" or url.scheme not in {"", "https"}
            or url.username is not None or not _STUDIO_EDITOR_PATH.fullmatch(url.path)):
        return None

    from pywinauto.uia_defines import IUIA, get_elem_interface

    uia = IUIA()
    ids = uia.UIA_dll
    descendants = ids.TreeScope_Descendants

    # Studio's thumbnail chooser can report IsModal=False despite blocking the editor.
    dialog_roles = uia.iuia.CreateOrCondition(
        uia.iuia.CreatePropertyCondition(ids.UIA_AriaRolePropertyId, "dialog"),
        uia.iuia.CreatePropertyCondition(ids.UIA_AriaRolePropertyId, "alertdialog"),
    )
    dialogs = root.raw.FindAll(descendants, dialog_roles)
    for i in range(dialogs.Length):
        dialog = PywinautoElementAdapter(dialogs.GetElement(i))
        if not dialog.is_visible:
            continue
        # Chrome can show a non-modal Suggestions window when the editor gains focus.
        if dialog.name == "Suggestions" and not dialog.has_keyboard_focus:
            try:
                if not get_elem_interface(dialog.raw, "Window").CurrentIsModal:
                    continue
            except Exception:
                pass
        raise LookupError("A YouTube Studio dialog is open. Finish or dismiss it before editing Title or Description.")

    container_selector = uia.iuia.CreatePropertyCondition(ids.UIA_AutomationIdPropertyId, container_id)
    containers = root.raw.FindAll(descendants, container_selector)
    if containers.Length != 1:
        raise LookupError(f"Could not identify one YouTube Studio {field_name} editor container.")
    editor_selector = uia.iuia.CreateAndCondition(
        uia.iuia.CreatePropertyCondition(ids.UIA_AriaRolePropertyId, "textbox"),
        uia.iuia.CreatePropertyCondition(ids.UIA_ControlTypePropertyId, ids.UIA_EditControlTypeId),
    )
    editors = containers.GetElement(0).FindAll(descendants, editor_selector)
    if editors.Length != 1:
        raise LookupError(f"Could not identify one editable YouTube Studio {field_name} text box.")
    return PywinautoElementAdapter(editors.GetElement(0))


def chrome_profile_name(hwnd: int) -> str | None:
    controls = _chrome_controls(get_root_element_for_hwnd(hwnd), "AvatarToolbarButton")
    visible = [control.name.strip() for control in controls if control.is_visible and control.name.strip()]
    return visible[0] if len(visible) == 1 else None


def chrome_profile_menu_row(hwnd: int, name: str) -> UIAElementAdapter | None:
    from pywinauto.uia_defines import IUIA

    menus = _chrome_controls(get_root_element_for_hwnd(hwnd), "ProfileMenuViewBase")
    if len(menus) != 1 or not menus[0].is_visible:
        return None

    # Profile rows are in an accessibility Group inside the native profile menu.
    # Settings, guest, sign-in and profile-management commands are outside it.
    walker = IUIA().iuia.ControlViewWalker
    rows = []
    for control in _chrome_controls(menus[0], "MenuButtonRowView"):
        if control.name != name or not control.is_visible or not control.is_enabled:
            continue
        parent = control.raw
        while (parent := walker.GetParentElement(parent)):
            node = PywinautoElementAdapter(parent)
            if node.class_name == "ProfileMenuViewBase":
                break
            if node.control_type == "Group":
                rows.append(control)
                break
    if len(rows) > 1:
        raise ValueError("More than one Chrome profile has that exact name.")
    return rows[0] if rows else None


SUPPORTED_BROWSER_PROCESSES: frozenset[str] = frozenset(
    {"chrome.exe", "msedge.exe", "brave.exe", "vivaldi.exe", "opera.exe"}
)

ADDRESS_BAR_AUTOMATION_IDS: frozenset[str] = frozenset(
    {"addressEditBox", "OmniboxViewViews", "view_1012"}
)
ADDRESS_BAR_CLASS_NAMES: frozenset[str] = frozenset(
    {"OmniboxViewViews"}
)

FILE_DIALOG_EDIT_CONTROL_ID = 1148
FILE_DIALOG_OPEN_BUTTON_ID = 1


@dataclass(frozen=True, slots=True)
class ParsedHTTPSUrl:
    """Normalized strict HTTPS URL."""

    raw: str
    scheme: str
    host: str
    port: int
    path: str


def validate_https_url(url: str) -> ParsedHTTPSUrl:
    """Strictly validate an HTTPS URL, rejecting userinfo, backslashes, and control chars."""
    if not isinstance(url, str):
        raise ValueError("URL must be a string.")
    if not url or url != url.strip():
        raise ValueError("URL must be non-empty without leading or trailing whitespace.")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in url):
        raise ValueError("URL must not contain control characters.")
    if "\\" in url:
        raise ValueError("URL must not contain backslashes.")

    parsed = urlparse(url)
    scheme = parsed.scheme.lower()
    if scheme != "https":
        raise ValueError(f"Only strict https:// URLs are permitted (got scheme {scheme!r}).")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError("URL must not contain username/password userinfo.")
    if not parsed.hostname:
        raise ValueError("URL must include a valid hostname.")

    host = parsed.hostname.lower().rstrip(".")
    if not host:
        raise ValueError("URL hostname is empty.")
    try:
        port = parsed.port or 443
    except ValueError as exc:
        raise ValueError(f"Invalid URL port: {exc}") from exc

    path = parsed.path if parsed.path else "/"
    return ParsedHTTPSUrl(
        raw=url,
        scheme=scheme,
        host=host,
        port=port,
        path=path,
    )


def verify_observed_browser_url(
    observed_url: str,
    expected_url: str,
    *,
    actual_title: str | None = None,
    expected_title: str | None = None,
    redirect_path_prefix: str | None = None,
    allow_canonical_redirect: bool = False,
) -> tuple[bool, str, dict[str, Any]]:
    """Verify HTTPS origin and path, with optional bounded path redirects."""
    try:
        exp = validate_https_url(expected_url)
    except ValueError as exc:
        return (False, f"Invalid expected URL: {exc}", {})

    try:
        obs = validate_https_url(observed_url)
    except ValueError as exc:
        return (
            False,
            f"Observed browser URL failed strict HTTPS validation: {exc}",
            {"observed_url": observed_url},
        )

    if obs.host != exp.host or obs.port != exp.port:
        return (
            False,
            f"Host/port mismatch: expected {exp.host}:{exp.port}, observed {obs.host}:{obs.port}.",
            {"expected": f"{exp.host}:{exp.port}", "observed": f"{obs.host}:{obs.port}"},
        )

    within_redirect = bool(
        redirect_path_prefix and
        (obs.path == redirect_path_prefix or obs.path.startswith(redirect_path_prefix + "/"))
    )
    base_path = exp.path.rstrip("/")
    canonical = (
        allow_canonical_redirect and bool(base_path)
        and not any(char in base_path + obs.path for char in "%;")
        and all(segment not in {".", ".."} for segment in obs.path.split("/"))
        and (obs.path == base_path or obs.path.startswith(base_path + "/"))
    )
    if obs.path != exp.path and not (within_redirect or canonical):
        return (
            False,
            f"Path mismatch: expected {exp.path!r}, observed {obs.path!r}.",
            {"expected_path": exp.path, "observed_path": obs.path},
        )

    if expected_title is not None and expected_title.strip():
        title_text = actual_title or ""
        if expected_title.strip().lower() not in title_text.lower():
            return (
                False,
                f"Title mismatch: expected substring {expected_title!r}, observed {title_text!r}.",
                {"expected_title": expected_title, "actual_title": title_text},
            )

    redirected = obs.path != exp.path
    return (
        True,
        f"Verified HTTPS navigation to {obs.host}:{obs.port}{obs.path}.",
        {"host": obs.host, "port": obs.port, "path": obs.path, "title": actual_title or "",
         "final_url": obs.raw, "redirected": redirected},
    )


def verify_host_for_upload(
    observed_url: str,
    expected_host: str,
) -> tuple[bool, str]:
    """Verify the active browser tab is on strict HTTPS and exact expected_host."""
    cleaned_host = expected_host.strip().lower().rstrip(".")
    if not cleaned_host or "@" in cleaned_host or "/" in cleaned_host or "\\" in cleaned_host:
        return (False, f"Invalid expected_host {expected_host!r}.")
    try:
        obs = validate_https_url(observed_url)
    except ValueError as exc:
        return (False, f"Active browser URL is not strict HTTPS: {exc}")

    if ":" in cleaned_host:
        host_part, _, port_part = cleaned_host.partition(":")
        try:
            expected_port = int(port_part)
        except ValueError:
            return (False, f"Invalid expected_host port in {expected_host!r}.")
        if obs.host != host_part or obs.port != expected_port:
            return (
                False,
                f"Upload host mismatch: expected {host_part}:{expected_port}, got {obs.host}:{obs.port}.",
            )
    elif obs.host != cleaned_host:
        return (
            False,
            f"Upload host mismatch: expected {cleaned_host}, got {obs.host}.",
        )
    return (True, f"Verified upload origin https://{obs.host}:{obs.port}.")


def find_address_bar(
    root: UIAElementAdapter,
    *,
    max_depth: int = 8,
    max_visited: int = 800,
    native_only: bool = False,
) -> UIAElementAdapter | None:
    """Locate browser address bar using locale-resilient UIA heuristics."""
    from collections import deque

    queue: deque[tuple[UIAElementAdapter, int]] = deque([(root, 0)])
    visited = 0
    fallback_candidates: list[UIAElementAdapter] = []

    while queue and visited < max_visited:
        elem, depth = queue.popleft()
        visited += 1

        ctype = elem.control_type.lower()
        auto_id = elem.automation_id
        cls_name = elem.class_name

        if ctype == "document":
            continue  # Page content cannot identify the browser address bar.

        if ctype == "edit" and (
            auto_id in ADDRESS_BAR_AUTOMATION_IDS or cls_name in ADDRESS_BAR_CLASS_NAMES
        ) and elem.is_visible and elem.is_enabled:
            return elem

        if ctype == "edit" and not native_only:
            val = elem.get_value() or ""
            if val.startswith("https://") or val.startswith("http://"):
                return elem
            if elem.has_keyboard_focus:
                fallback_candidates.insert(0, elem)
            else:
                name_lower = elem.name.lower()
                if any(k in name_lower for k in ("address", "url", "omnibox")):
                    fallback_candidates.append(elem)

        if depth < max_depth:
            for child in elem.children():
                queue.append((child, depth + 1))

    return fallback_candidates[0] if fallback_candidates else None


def format_upload_files_text(file_paths: list[str]) -> tuple[list[Path], str]:
    """Validate local files exist and format them for the Win32 #32770 File Name edit box."""
    if not file_paths:
        raise ValueError("At least one file path must be provided.")
    resolved: list[Path] = []
    for raw in file_paths:
        p = Path(raw).expanduser().resolve()
        if not p.is_file():
            raise FileNotFoundError(f"Upload file does not exist or is not a file: {raw}")
        resolved.append(p)

    if len(resolved) == 1:
        return (resolved, str(resolved[0]))
    formatted = " ".join(f'"{p}"' for p in resolved)
    if len(formatted) > 32000:
        raise ValueError("Combined multi-file selection string exceeds Win32 dialog buffer.")
    return (resolved, formatted)


def find_win32_upload_dialog(
    allowed_owner_hwnds: set[int] | None = None,
) -> tuple[int, int] | None:
    """Find a visible #32770 file picker dialog, returning (dialog_hwnd, owner_hwnd)."""
    import win32gui

    user32 = ctypes.windll.user32
    user32.GetWindow.argtypes = [wintypes.HWND, wintypes.UINT]
    user32.GetWindow.restype = wintypes.HWND
    GW_OWNER = 4

    matches: list[tuple[int, int]] = []

    def _cb(hwnd: int, _param: object) -> bool:
        try:
            if not win32gui.IsWindowVisible(hwnd):
                return True
            if win32gui.GetClassName(hwnd) != "#32770":
                return True
            # Verify standard File Name edit (1148) or Open button (1) exists
            has_edit = bool(user32.GetDlgItem(wintypes.HWND(hwnd), FILE_DIALOG_EDIT_CONTROL_ID))
            has_btn = bool(user32.GetDlgItem(wintypes.HWND(hwnd), FILE_DIALOG_OPEN_BUTTON_ID))
            if not (has_edit and has_btn):
                return True
            owner = int(user32.GetWindow(wintypes.HWND(hwnd), GW_OWNER) or 0)
            if allowed_owner_hwnds is not None and owner not in allowed_owner_hwnds:
                return True
            matches.append((int(hwnd), owner))
        except Exception:
            pass
        return True

    user32.GetDlgItem.argtypes = [wintypes.HWND, ctypes.c_int]
    user32.GetDlgItem.restype = wintypes.HWND
    win32gui.EnumWindows(_cb, None)
    return matches[0] if matches else None


def populate_win32_file_dialog(
    dialog_hwnd: int,
    files_text: str,
    *,
    submit: bool = False,
) -> tuple[bool, str]:
    """Set the File Name box (ID 1148) and optionally click Open (ID 1) on #32770 dialog."""
    user32 = ctypes.windll.user32
    user32.GetDlgItem.argtypes = [wintypes.HWND, ctypes.c_int]
    user32.GetDlgItem.restype = wintypes.HWND
    user32.SendMessageW.argtypes = [
        wintypes.HWND,
        wintypes.UINT,
        wintypes.WPARAM,
        wintypes.LPCWSTR,
    ]
    user32.SendMessageW.restype = ctypes.c_ssize_t
    user32.PostMessageW.argtypes = [
        wintypes.HWND,
        wintypes.UINT,
        wintypes.WPARAM,
        wintypes.LPARAM,
    ]
    user32.PostMessageW.restype = wintypes.BOOL

    WM_SETTEXT = 0x000C
    BM_CLICK = 0x00F5

    edit_ctrl = user32.GetDlgItem(wintypes.HWND(dialog_hwnd), FILE_DIALOG_EDIT_CONTROL_ID)
    if not edit_ctrl:
        return (False, "Could not locate control ID 1148 in #32770 dialog.")

    res = user32.SendMessageW(edit_ctrl, WM_SETTEXT, 0, files_text)
    if not res:
        return (False, "Failed to set File Name text on dialog control 1148.")

    if submit:
        open_btn = user32.GetDlgItem(wintypes.HWND(dialog_hwnd), FILE_DIALOG_OPEN_BUTTON_ID)
        if not open_btn:
            return (False, "Could not locate Open button control ID 1 in #32770 dialog.")
        if not user32.PostMessageW(open_btn, BM_CLICK, 0, 0):
            return (False, "Could not send Open to the file picker.")
        return (True, "Sent Open to the populated file picker.")

    return (True, "Populated file picker without submitting.")
