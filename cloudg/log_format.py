"""Logging setup for the CLI, in one of two formats: ``text`` (Rich) and
``json`` (one object per line).

JSON lines suit log shippers and CI systems that parse stderr. Each line
holds ``timestamp`` (ISO 8601, UTC), ``level``, ``logger`` and
``message``, then ``exc_info`` and ``stack_info`` when the record has
them, and any fields passed with ``extra=``.
"""

from __future__ import annotations

import json
import logging
import sys
from datetime import datetime, timezone
from typing import Any

from rich.logging import RichHandler

from cloudg.ui import console

LOG_FORMATS: tuple[str, ...] = ("text", "json")

# Attributes every LogRecord has; anything else on a record came from extra=
_RECORD_ATTRS = frozenset(vars(logging.makeLogRecord({}))) | {"message", "asctime", "taskName"}
# Set by Rich's logging integration, never useful in a JSON line
_RICH_EXTRAS = frozenset({"markup", "highlighter"})


class JSONLogFormatter(logging.Formatter):
    """Formats a log record as a single line of JSON.

    Values that JSON cannot hold are written as their ``str()``. Non-ASCII
    text is escaped, so a line stays valid whatever the stream's encoding.
    """

    def format(self, record: logging.LogRecord) -> str:
        entry: dict[str, Any] = {
            "timestamp": self.formatTime(record),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        if record.exc_info:
            entry["exc_info"] = self.formatException(record.exc_info)
        elif record.exc_text:
            entry["exc_info"] = record.exc_text
        if record.stack_info:
            entry["stack_info"] = self.formatStack(record.stack_info)
        for key, value in vars(record).items():
            if key not in _RECORD_ATTRS and key not in _RICH_EXTRAS:
                entry.setdefault(key, value)
        return json.dumps(entry, default=str)

    def formatTime(self, record: logging.LogRecord, datefmt: str | None = None) -> str:
        """The record's time in UTC, as ``2026-12-03T10:15:02.123Z``."""
        when = datetime.fromtimestamp(record.created, tz=timezone.utc)
        return when.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def setup_logging(
    verbose: bool = False, log_file: str | None = None, log_format: str = "text"
) -> None:
    """Configure logging: Rich lines on the console, or JSON lines on stderr
    with ``log_format="json"``, plus an optional log file in the same format.

    Calling it again replaces the handlers it installed before. Like
    ``logging.basicConfig``, it leaves logging alone when someone else (an
    application embedding cloudg, a test runner) has already set it up.
    """
    root = logging.getLogger()
    for handler in list(root.handlers):
        if getattr(handler, "cloudg_handler", False):
            root.removeHandler(handler)
            handler.close()
    if root.handlers:
        return

    if log_format == "json":
        screen: logging.Handler = logging.StreamHandler(sys.stderr)
        file_format: logging.Formatter = JSONLogFormatter()
        screen.setFormatter(file_format)
    else:
        screen = RichHandler(rich_tracebacks=True, console=console, show_path=verbose)
        file_format = logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s")
    handlers = [screen]
    if log_file:
        file_handler = logging.FileHandler(log_file, encoding="utf-8")
        file_handler.setFormatter(file_format)
        handlers.append(file_handler)
    for handler in handlers:
        handler.cloudg_handler = True  # type: ignore[attr-defined]
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(level=level, format="%(message)s", datefmt="[%X]", handlers=handlers)
