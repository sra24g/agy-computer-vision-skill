"""Create and verify a local DOCX in an allowlisted Word instance."""

from __future__ import annotations

import ctypes
from ctypes import wintypes
from pathlib import Path
import re
from tempfile import TemporaryDirectory
import time
from typing import TYPE_CHECKING, Any
from xml.etree import ElementTree
from zipfile import ZipFile

import win32file
import win32gui

from wfcs.models import ToolResponse
from wfcs.tools import blocked_response, build_pre_input_verify, com_initialized, get_ops, resolve_target_window
from wfcs.win32.input import InputAbortedError

if TYPE_CHECKING:
    from mcp.server.fastmcp import FastMCP
    from wfcs.server import WFCSRuntime

WD_FORMAT_XML_DOCUMENT = 12
WD_STATISTIC_PAGES = 2
WD_STYLE_TITLE = -63
OBJID_NATIVEOM = 0xFFFFFFF0
WORD_XML = {"w": "http://schemas.openxmlformats.org/wordprocessingml/2006/main"}
WORD_PROCESS = "winword.exe"
WORD_LAUNCH_ARGS = ("/q", "/w")


def _editor_handles(hwnd: int) -> list[int]:
    editors: list[int] = []

    def collect(child: int, _unused: object) -> bool:
        if win32gui.IsWindowVisible(child) and win32gui.GetClassName(child) == "_WwG":
            editors.append(child)
        return True

    win32gui.EnumChildWindows(hwnd, collect, None)
    return editors


def _word_window(hwnd: int):
    """Bind Word's native object model to this HWND, even with several Word instances."""
    import comtypes
    from comtypes.automation import IDispatch
    from comtypes.client.dynamic import Dispatch

    editors = _editor_handles(hwnd)
    if len(editors) != 1:
        raise InputAbortedError("Select one visible Word document pane in the foreground window.")
    native_object = ctypes.OleDLL("oleacc").AccessibleObjectFromWindow
    native_object.argtypes = [
        wintypes.HWND, wintypes.DWORD, ctypes.POINTER(comtypes.GUID),
        ctypes.POINTER(ctypes.POINTER(IDispatch)),
    ]
    native_object.restype = ctypes.HRESULT
    pointer = ctypes.POINTER(IDispatch)()
    native_object(editors[0], OBJID_NATIVEOM, ctypes.byref(IDispatch._iid_), ctypes.byref(pointer))
    return Dispatch(pointer)


def _wait_for_word(rt: WFCSRuntime, process: Any, timeout: float):
    ops = get_ops(rt)
    deadline = time.monotonic() + timeout
    while True:
        rt.session.check_not_aborted()
        for target in ops.list_windows(rt.policy, include_invisible=False):
            window = target.window
            if window.pid != process.pid or window.process_name.casefold() != WORD_PROCESS:
                continue
            if not window.is_allowed or window.is_blocked or len(_editor_handles(window.hwnd)) != 1:
                continue
            foreground = ops.get_foreground_window(rt.policy)
            if foreground is None or foreground.window.hwnd != window.hwnd:
                if not ops.focus_window(window.hwnd):
                    raise InputAbortedError("Could not focus the newly started Word window.")
            return target
        if process.poll() is not None:
            raise InputAbortedError("Microsoft Word exited before an editor was ready.")
        if time.monotonic() >= deadline:
            raise InputAbortedError("Timed out waiting for an editor in the launched Word process.")
        ops.sleep(0.1)


def _destination(output_path: str) -> Path:
    path = Path(output_path)
    if (
        not path.is_absolute() or not re.fullmatch(r"[A-Za-z]:", path.drive)
        or path.suffix.casefold() != ".docx" or any(":" in part for part in path.parts[1:])
        or ".." in path.parts
    ):
        raise ValueError("Provide an absolute local .docx path.")
    folder = path.parent.resolve(strict=True)
    if not folder.is_dir() or win32file.GetDriveType(folder.anchor) != 3:
        raise ValueError("The output folder must exist on a fixed local drive.")
    final = folder / path.name
    if final.exists() or final.is_symlink():
        raise ValueError("The output already exists. Choose a new DOCX filename.")
    return final


def _verify_docx(path: Path, lines: list[str], margin_inches: float) -> None:
    with ZipFile(path) as package:
        root = ElementTree.fromstring(package.read("word/document.xml"))
    body = root.find("w:body", WORD_XML)
    if body is None:
        raise ValueError("The saved DOCX contains no document body.")
    actual = [
        "".join(node.text or "" for node in paragraph.findall(".//w:t", WORD_XML))
        for paragraph in body.findall("w:p", WORD_XML)
    ]
    margins = body.find("w:sectPr/w:pgMar", WORD_XML)
    expected_margin = str(round(margin_inches * 1440))
    if actual != lines or margins is None or any(
        margins.get(f"{{{WORD_XML['w']}}}{side}") != expected_margin
        for side in ("top", "right", "bottom", "left")
    ):
        raise InputAbortedError("The saved DOCX did not match the requested text or margins.")


def register_word_tools(mcp: FastMCP, rt: WFCSRuntime) -> None:
    @mcp.tool(
        name="wfcs_create_word_report",
        title="Create and Verify Word Report",
        description=(
            "Create, save and verify a new local DOCX in one call. Omit hwnd to start Word "
            "automatically when no blank Word document is foreground. The first line is the title. "
            "Set user_approved=true when the user requested this exact new output path."
        ),
    )
    def wfcs_create_word_report(
        output_path: str,
        text: str,
        hwnd: int | None = None,
        margin_inches: float = 0.5,
        user_approved: bool = False,
    ) -> dict[str, Any]:
        action = "wfcs_create_word_report"

        def run() -> ToolResponse:
            safety = rt.config_state.config.safety
            if not user_approved:
                return ToolResponse(
                    success=False, status="approval_required", action=action,
                    message="Explicit approval for the requested new local DOCX is required.",
                )
            if not 0.5 <= margin_inches <= 1.5:
                raise ValueError("Set margins between 0.5 and 1.5 inches.")
            text_normalized = text.replace("\r\n", "\n").replace("\r", "\n").rstrip("\n")
            lines = text_normalized.split("\n")
            if not lines[0].strip() or len(text_normalized) > safety.max_type_length:
                raise ValueError("Supply a nonempty title and text within the configured input limit.")
            if any(ord(ch) < 32 and ch != "\n" for ch in text_normalized):
                raise ValueError("Use plain text with line breaks and no control characters.")
            margin_inches_word = round(margin_inches * 1440) / 1440
            final = _destination(output_path)
            started_word = False
            with rt.session.operation_scope(action, timeout_seconds=safety.action_timeout_seconds):
                with com_initialized(), TemporaryDirectory(prefix=".wfcs-word-", dir=final.parent) as directory:
                    target = resolve_target_window(rt, hwnd=hwnd)
                    source = None
                    if target is not None and target.window.process_name.casefold() == WORD_PROCESS:
                        decision, verify = build_pre_input_verify(
                            rt, target, consequential=True, user_approved=user_approved,
                        )
                        if not decision.allowed:
                            return blocked_response(action, decision)
                        verify()
                        if len(_editor_handles(target.window.hwnd)) == 1:
                            candidate = _word_window(target.window.hwnd).Document
                            if not candidate.Path and candidate.Saved and candidate.Content.Text == "\r":
                                source = candidate
                    if source is None:
                        if hwnd is not None:
                            raise InputAbortedError("The supplied HWND must be a foreground, untouched blank Word document.")
                        decision, _, executable = rt.policy.check_launch_app(
                            WORD_PROCESS, list(WORD_LAUNCH_ARGS), user_approved=user_approved,
                        )
                        if not decision.allowed or executable is None:
                            return blocked_response(action, decision)
                        if executable.name.casefold() != WORD_PROCESS:
                            raise InputAbortedError("The allowlisted executable is not WINWORD.EXE.")
                        rt.session.check_not_aborted()
                        process = get_ops(rt).launch_process(executable, list(WORD_LAUNCH_ARGS))
                        started_word = True
                        target = _wait_for_word(rt, process, min(8.0, safety.max_wait_seconds))
                        decision, verify = build_pre_input_verify(
                            rt, target, consequential=True, user_approved=user_approved,
                        )
                        if not decision.allowed:
                            return blocked_response(action, decision)
                        verify()
                        source = _word_window(target.window.hwnd).Document
                        if source.Path or not source.Saved or source.Content.Text != "\r":
                            raise InputAbortedError("The launched Word editor is not an untouched blank document.")
                    staged = Path(directory) / final.name
                    verify()
                    from comtypes.automation import VARIANT

                    document = source.Application.Documents.Add(VARIANT.missing, False, 0, False)
                    try:
                        rt.session.check_not_aborted()
                        document.Content.Text = "\r".join(lines)
                        heading = document.Paragraphs(1).Range
                        heading.Style = WD_STYLE_TITLE
                        heading.Font.Color = 0
                        heading.Borders.Enable = False
                        margins = document.PageSetup
                        for side in ("TopMargin", "RightMargin", "BottomMargin", "LeftMargin"):
                            setattr(margins, side, margin_inches_word * 72)
                        pages = int(document.ComputeStatistics(WD_STATISTIC_PAGES))
                        rt.session.check_not_aborted()
                        document.SaveAs2(str(staged), WD_FORMAT_XML_DOCUMENT, False, "", False)
                    finally:
                        document.Close(0)
                    _verify_docx(staged, lines, margin_inches_word)
                    verify()
                    try:
                        staged.rename(final)
                    except FileExistsError as exc:
                        raise ValueError("The output was created concurrently. Choose a new filename.") from exc
            return ToolResponse(
                success=True, status="ok", action=action, verified=True,
                message=f"Created and verified {final.name} in Microsoft Word.",
                details={"path": str(final), "pages": pages, "paragraphs": len(lines),
                         "hwnd": target.window.hwnd, "started_word": started_word},
            )

        return rt.run_sync(action, run)
