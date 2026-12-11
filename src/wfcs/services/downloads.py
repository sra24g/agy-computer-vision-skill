"""Windows Downloads folder baseline snapshot and condition-based file stability watcher."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

PARTIAL_DOWNLOAD_SUFFIXES: frozenset[str] = frozenset(
    {".crdownload", ".part", ".tmp", ".opdownload", ".download", ".partial"}
)
IGNORED_FILENAMES: frozenset[str] = frozenset({"desktop.ini", "thumbs.db", ".ds_store"})


def get_windows_downloads_dir() -> Path:
    """Resolve the user's Windows Downloads folder via FOLDERID_Downloads."""
    try:
        from win32com.shell import shell, shellcon

        raw = shell.SHGetKnownFolderPath(shellcon.FOLDERID_Downloads, 0, None)
        if raw:
            p = Path(raw)
            if p.exists():
                return p
    except Exception:
        pass
    return Path.home() / "Downloads"


def is_partial_download_file(path: Path) -> bool:
    """Return True if path has an active/partial download extension."""
    return path.suffix.lower() in PARTIAL_DOWNLOAD_SUFFIXES


def is_ignored_system_file(path: Path) -> bool:
    """Return True if path is a Windows metadata or Office lock file."""
    name = path.name.lower()
    return name in IGNORED_FILENAMES or name.startswith("~$")


@dataclass(frozen=True, slots=True)
class FileStatEntry:
    size_bytes: int
    mtime_ns: int


@dataclass(slots=True)
class DownloadBaseline:
    """Snapshot of completed files in Downloads before triggering downloads."""

    directory: Path
    captured_at_ns: int
    files: dict[str, FileStatEntry] = field(default_factory=dict)


@dataclass(slots=True)
class CompletedDownload:
    """Metadata for a newly completed, non-empty, stabilized download."""

    path: str
    name: str
    size_bytes: int
    mtime_ns: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "name": self.name,
            "size_bytes": self.size_bytes,
            "mtime_ns": self.mtime_ns,
        }


@dataclass(slots=True)
class DownloadWaitResult:
    """Outcome of waiting for new downloads to complete and stabilize."""

    verified: bool
    timed_out: bool
    directory: str
    completed_files: list[CompletedDownload]
    pending_partials: list[str]
    elapsed_ms: int


def scan_downloads_directory(
    directory: Path,
) -> tuple[dict[str, FileStatEntry], list[str]]:
    """Scan a directory returning (completed_stats_by_path, partial_filenames)."""
    completed: dict[str, FileStatEntry] = {}
    partials: list[str] = []
    if not directory.exists() or not directory.is_dir():
        return (completed, partials)

    for entry in directory.iterdir():
        try:
            if not entry.is_file() or is_ignored_system_file(entry):
                continue
            if is_partial_download_file(entry):
                partials.append(entry.name)
                continue
            st = entry.stat()
            completed[str(entry.resolve())] = FileStatEntry(
                size_bytes=int(st.st_size),
                mtime_ns=int(st.st_mtime_ns),
            )
        except OSError:
            continue
    return (completed, sorted(partials))


def capture_download_baseline(directory: Path | None = None) -> DownloadBaseline:
    """Capture a baseline snapshot of the Windows Downloads folder."""
    target_dir = (directory or get_windows_downloads_dir()).resolve()
    files, _ = scan_downloads_directory(target_dir)
    return DownloadBaseline(
        directory=target_dir,
        captured_at_ns=time.time_ns(),
        files=files,
    )


def wait_for_downloads(
    baseline: DownloadBaseline | None = None,
    *,
    directory: Path | None = None,
    expected_count: int = 1,
    timeout_seconds: float = 30.0,
    settle_seconds: float = 0.25,
    poll_interval: float = 0.05,
    abort_check: Callable[[], None] | None = None,
) -> DownloadWaitResult:
    """Poll Downloads until expected_count non-empty new/updated files stabilize."""
    t_start = time.monotonic()
    target_dir = (
        baseline.directory
        if baseline is not None
        else (directory or get_windows_downloads_dir()).resolve()
    )
    base_files = baseline.files if baseline is not None else {}
    needed = max(1, int(expected_count))
    deadline = t_start + max(0.1, float(timeout_seconds))
    settle = max(0.02, float(settle_seconds))
    interval = max(0.01, float(poll_interval))

    # Map path -> (last_stat, first_observed_unchanged_monotonic)
    observed_candidates: dict[str, tuple[FileStatEntry, float]] = {}
    last_partials: list[str] = []

    while True:
        if abort_check is not None:
            abort_check()

        now = time.monotonic()
        current_files, partials = scan_downloads_directory(target_dir)
        last_partials = partials

        changed_paths: dict[str, FileStatEntry] = {}
        for fpath, stat_entry in current_files.items():
            if stat_entry.size_bytes <= 0:
                continue
            prev = base_files.get(fpath)
            if prev is None or prev != stat_entry:
                changed_paths[fpath] = stat_entry

        # Prune disappeared candidates
        for existing in list(observed_candidates.keys()):
            if existing not in changed_paths:
                del observed_candidates[existing]

        stable: list[CompletedDownload] = []
        for fpath, stat_entry in sorted(changed_paths.items()):
            prev_obs = observed_candidates.get(fpath)
            if prev_obs is None or prev_obs[0] != stat_entry:
                observed_candidates[fpath] = (stat_entry, now)
                continue
            stable_since = prev_obs[1]
            # Also ensure no matching partial file like "<name>.crdownload" exists
            fname = Path(fpath).name
            has_matching_partial = any(
                p.startswith(fname + ".") for p in partials
            )
            if not has_matching_partial and (now - stable_since) >= settle:
                stable.append(
                    CompletedDownload(
                        path=fpath,
                        name=fname,
                        size_bytes=stat_entry.size_bytes,
                        mtime_ns=stat_entry.mtime_ns,
                    )
                )

        if len(stable) >= needed and not partials:
            return DownloadWaitResult(
                verified=True,
                timed_out=False,
                directory=str(target_dir),
                completed_files=stable,
                pending_partials=partials,
                elapsed_ms=int((time.monotonic() - t_start) * 1000),
            )

        if now >= deadline:
            return DownloadWaitResult(
                verified=False,
                timed_out=True,
                directory=str(target_dir),
                completed_files=stable,
                pending_partials=partials,
                elapsed_ms=int((time.monotonic() - t_start) * 1000),
            )

        time.sleep(min(interval, max(0.005, deadline - now)))
