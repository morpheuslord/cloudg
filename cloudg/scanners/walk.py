"""Bounded, symlink-free discovery of scanner report files in a directory.

Every place that looks for report files inside a directory (MCP kind
detection, ``parse_report`` for each scanner, ``cloudg ingest`` and
``cloudg report -i``) goes through :class:`ReportWalk`, so they all share
the same rules:

- symlinks are never followed, whether they point at a file or a directory
  (they are skipped and counted), and only regular files are returned;
- the walk stops at a maximum depth, a maximum number of directory entries
  and a maximum number of matching files;
- an optional ``is_allowed`` check runs on every resolved file, so a caller
  with allowed roots (the MCP server) can skip anything outside them.

Two presets cover the callers::

    from cloudg.scanners.walk import ReportWalk

    files = ReportWalk.for_cli().collect(Path("prowler-out"), "*.json", scanner="prowler")

``for_mcp`` has tight limits and raises
:class:`~cloudg.exceptions.ReportLimitError` when one is hit. ``for_cli``
has generous limits, keeps what it found and logs a warning instead.
"""

from __future__ import annotations

import fnmatch
import logging
import os
from pathlib import Path
from typing import Callable, Iterator

from cloudg.exceptions import ReportLimitError

logger = logging.getLogger(__name__)

#: Limits for anything an MCP client asks for. A scanner output directory
#: is a few levels deep with tens of files, so these leave lots of room
#: while keeping one tool call from walking a whole disk.
MCP_MAX_DEPTH = 6
MCP_MAX_ENTRIES = 10_000
MCP_MAX_FILES = 1_000

#: Limits for the command line, where the operator picked the directory.
#: Big enough that no real report directory gets near them.
CLI_MAX_DEPTH = 32
CLI_MAX_ENTRIES = 1_000_000
CLI_MAX_FILES = 50_000


class ReportWalk:
    """One bounded walk of a report directory.

    Create a fresh instance for each walk: it keeps counters for what it
    skipped (``skipped``) and why it stopped early (``truncated``), which
    the caller can read once the walk is done.

    Args:
        max_depth: How many folder levels below the root are entered.
            Files at that depth are still read; deeper folders are not.
        max_entries: How many directory entries (files, folders, links)
            are looked at in total before the walk stops.
        max_files: How many matching files are returned at most.
        is_allowed: Called with each matching file's resolved path; a file
            it rejects is skipped and counted under ``outside_roots``.
        raise_on_limit: Raise :class:`ReportLimitError` from :meth:`collect`
            when a limit is hit, instead of logging a warning.
    """

    def __init__(
        self,
        *,
        max_depth: int = MCP_MAX_DEPTH,
        max_entries: int = MCP_MAX_ENTRIES,
        max_files: int = MCP_MAX_FILES,
        is_allowed: Callable[[Path], bool] | None = None,
        raise_on_limit: bool = False,
    ) -> None:
        self.max_depth = max_depth
        self.max_entries = max_entries
        self.max_files = max_files
        self.is_allowed = is_allowed
        self.raise_on_limit = raise_on_limit
        self.entries = 0
        self.found = 0
        self.truncated: str | None = None
        self.skipped = {"symlinks": 0, "outside_roots": 0}

    @classmethod
    def for_mcp(cls, is_allowed: Callable[[Path], bool] | None = None) -> ReportWalk:
        """The walk the MCP server uses: depth 6, 10,000 entries, 1,000
        matching files, every file checked with ``is_allowed`` (the
        workspace's allowed roots), and an error when a limit is hit."""
        return cls(
            max_depth=MCP_MAX_DEPTH,
            max_entries=MCP_MAX_ENTRIES,
            max_files=MCP_MAX_FILES,
            is_allowed=is_allowed,
            raise_on_limit=True,
        )

    @classmethod
    def for_cli(cls) -> ReportWalk:
        """The walk the command line and the Python API use: depth 32,
        1,000,000 entries, 50,000 matching files, and a warning (keeping
        what was found) when a limit is hit."""
        return cls(max_depth=CLI_MAX_DEPTH, max_entries=CLI_MAX_ENTRIES, max_files=CLI_MAX_FILES)

    # -- walking ----------------------------------------------------------

    def iter_files(self, root: Path, *patterns: str) -> Iterator[Path]:
        """Regular files under ``root`` whose name matches any of the glob
        ``patterns``, folders in name order. Never raises for a limit: it
        just stops and records the reason in ``truncated``."""
        pending = [(Path(root), 0)]
        while pending:
            here, depth = pending.pop()
            files, folders = self._list_dir(here)
            for path in files:
                if not self._admit(path, patterns):
                    continue
                if self.found >= self.max_files:
                    self._stop(f"more than {self.max_files:,} report files")
                    return
                self.found += 1
                yield path
            if self.entries > self.max_entries:
                self._stop(f"more than {self.max_entries:,} directory entries")
                return
            if folders and depth >= self.max_depth:
                self._stop(f"folders nested deeper than {self.max_depth} levels")
                continue
            pending.extend((folder, depth + 1) for folder in reversed(folders))

    def collect(self, root: Path, *patterns: str, scanner: str = "report") -> list[Path]:
        """The files to parse under ``root``: the matches of the first
        pattern in ``patterns`` that has any, sorted by path.

        When a limit is hit this raises :class:`ReportLimitError` (for a
        walk made with ``raise_on_limit``) or logs a warning and returns
        what it found so far."""
        found = list(self.iter_files(root, *patterns))
        if self.truncated:
            if self.raise_on_limit:
                raise ReportLimitError(
                    scanner,
                    f"stopped reading the directory: it has {self.truncated}; "
                    "point cloudg at a narrower directory",
                    path=str(root),
                )
            logger.warning("%s: %s under %s, the rest was not read", scanner, self.truncated, root)
        if any(self.skipped.values()):
            logger.warning(
                "%s: skipped %d symlink(s) and %d file(s) outside the allowed roots under %s",
                scanner,
                self.skipped["symlinks"],
                self.skipped["outside_roots"],
                root,
            )
        for pattern in patterns:
            matched = sorted(p for p in found if fnmatch.fnmatch(p.name, pattern))
            if matched:
                return matched
        return []

    # -- internals --------------------------------------------------------

    def _list_dir(self, here: Path) -> tuple[list[Path], list[Path]]:
        """Regular files and real folders directly inside ``here``, by name.
        Symlinks are counted and left out; an unreadable folder is skipped.
        Reading stops once the entry limit is passed, so one huge folder
        cannot be listed in full."""
        files: list[Path] = []
        folders: list[Path] = []
        try:
            with os.scandir(here) as entries:
                for entry in entries:
                    self.entries += 1
                    if entry.is_symlink():
                        self.skipped["symlinks"] += 1
                    elif entry.is_dir(follow_symlinks=False):
                        folders.append(Path(entry.path))
                    elif entry.is_file(follow_symlinks=False):
                        files.append(Path(entry.path))
                    if self.entries > self.max_entries:
                        break
        except OSError as exc:
            logger.debug("Skipping unreadable folder %s: %s", here, exc.strerror)
        return sorted(files), sorted(folders)

    def _admit(self, path: Path, patterns: tuple[str, ...]) -> bool:
        """Whether ``path`` matches a pattern and passes ``is_allowed``."""
        if not any(fnmatch.fnmatch(path.name, pattern) for pattern in patterns):
            return False
        if self.is_allowed is None or self.is_allowed(path.resolve()):
            return True
        self.skipped["outside_roots"] += 1
        return False

    def _stop(self, reason: str) -> None:
        """Remember the first limit the walk hit."""
        self.truncated = self.truncated or reason
