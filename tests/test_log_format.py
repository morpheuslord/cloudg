"""Tests for --log-format json: the JSON log formatter, setup_logging, the
CLI option, config and env var, and what reaches stderr."""

from __future__ import annotations

import json
import logging
import subprocess
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner
from rich.logging import RichHandler

from cloudg import ui
from cloudg.cli import cli
from cloudg.config import CloudGConfig, load_config
from cloudg.log_format import LOG_FORMATS, JSONLogFormatter, setup_logging

REPO = Path(__file__).resolve().parent.parent
FIXTURE = REPO / "tests" / "fixtures" / "ci" / "findings.json"


def _record(msg: str = "hello %s", args: Any = ("world",), **kwargs: Any) -> logging.LogRecord:
    fields = {"name": "cloudg.test", "levelname": "INFO", "levelno": logging.INFO}
    fields.update(msg=msg, args=args, **kwargs)
    return logging.makeLogRecord(fields)


def _format(record: logging.LogRecord) -> dict[str, Any]:
    line = JSONLogFormatter().format(record)
    assert "\n" not in line  # one object per line, always
    return json.loads(line)


@contextmanager
def bare_root() -> Iterator[logging.Logger]:
    """The root logger with no handlers, as in a fresh `cloudg` process.

    pytest attaches its capture handlers to the root logger for each test
    phase, and setup_logging (like logging.basicConfig) leaves a configured
    root alone, so tests clear it inside their own body.
    """
    root = logging.getLogger()
    saved_handlers, saved_level = root.handlers[:], root.level
    root.handlers = []
    try:
        yield root
    finally:
        for handler in root.handlers:
            handler.close()
        root.handlers = saved_handlers
        root.setLevel(saved_level)


def _probe() -> logging.Logger:
    """A logger that only the root handlers see.

    Not under ``cloudg``: other tests in the suite may change the level of
    the ``cloudg`` loggers, which would hide INFO records here.
    """
    probe = logging.getLogger("logformat_probe")
    probe.setLevel(logging.NOTSET)
    probe.propagate = True
    probe.disabled = False
    return probe


def _run_cli(*args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    """Run cloudg in a child process, so logging starts unconfigured."""
    import os

    full_env = {k: v for k, v in os.environ.items() if k != "CLOUDG_LOG_FORMAT"}
    full_env.update({"COLUMNS": "200", **(env or {})})
    return subprocess.run(
        [sys.executable, "-m", "cloudg.cli", *args],
        capture_output=True,
        text=True,
        cwd=REPO,
        env=full_env,
        timeout=120,
        check=False,
    )


def _json_lines(text: str) -> list[dict[str, Any]]:
    """Every non-empty line parsed as JSON; fails on the first line that is not."""
    return [json.loads(line) for line in text.splitlines() if line.strip()]


# ── JSONLogFormatter ─────────────────────────────────────────────────


class TestJSONLogFormatter:
    def test_core_fields(self) -> None:
        entry = _format(_record())
        assert entry["message"] == "hello world"
        assert entry["level"] == "INFO"
        assert entry["logger"] == "cloudg.test"
        assert list(entry)[:4] == ["timestamp", "level", "logger", "message"]

    def test_timestamp_is_iso_8601_utc(self) -> None:
        from datetime import datetime

        entry = _format(_record(created=0.25))
        assert entry["timestamp"] == "1970-01-01T00:00:00.250Z"
        assert datetime.fromisoformat(entry["timestamp"].replace("Z", "+00:00")).tzinfo

    def test_exception_is_a_string(self) -> None:
        try:
            raise ValueError("boom")
        except ValueError:
            record = _record(exc_info=sys.exc_info())
        entry = _format(record)
        assert isinstance(entry["exc_info"], str)
        assert "ValueError: boom" in entry["exc_info"]
        assert "Traceback" in entry["exc_info"]

    def test_cached_exception_text_is_used(self) -> None:
        entry = _format(_record(exc_text="Traceback: cached"))
        assert entry["exc_info"] == "Traceback: cached"

    def test_no_exception_no_key(self) -> None:
        assert "exc_info" not in _format(_record())
        assert "stack_info" not in _format(_record())

    def test_stack_info(self) -> None:
        entry = _format(_record(stack_info="Stack (most recent call last):\n  here"))
        assert "here" in entry["stack_info"]

    def test_extra_fields_are_kept(self, caplog: pytest.LogCaptureFixture) -> None:
        logger = logging.getLogger("cloudg.test.extra")
        with caplog.at_level(logging.INFO, logger="cloudg.test.extra"):
            logger.info("scan done", extra={"scan_id": "s-1", "findings": 3, "tags": ["a"]})
        entry = _format(caplog.records[-1])
        assert entry["scan_id"] == "s-1"
        assert entry["findings"] == 3
        assert entry["tags"] == ["a"]

    def test_extras_cannot_replace_core_fields(self) -> None:
        entry = _format(_record(level="spoofed", logger="spoofed", timestamp="spoofed"))
        assert entry["level"] == "INFO"
        assert entry["logger"] == "cloudg.test"
        assert entry["timestamp"] != "spoofed"

    def test_rich_markup_extras_are_dropped(self) -> None:
        entry = _format(_record(markup=True, highlighter=object()))
        assert "markup" not in entry and "highlighter" not in entry

    def test_unserialisable_extra_becomes_text(self) -> None:
        entry = _format(_record(path=Path("/tmp/x"), kind=set))
        assert entry["path"] == "/tmp/x"
        assert entry["kind"] == "<class 'set'>"

    def test_unicode_and_newlines_stay_on_one_ascii_line(self) -> None:
        line = JSONLogFormatter().format(_record("Café ✓ ☁️\nsecond line\r\tend", ()))
        assert line.isascii()
        assert json.loads(line)["message"] == "Café ✓ ☁️\nsecond line\r\tend"

    def test_quotes_and_braces_in_message(self) -> None:
        msg = 'he said "hi" {not: json} \\ backslash'
        assert _format(_record(msg, ()))["message"] == msg

    def test_message_with_bad_format_args_still_raises_like_logging(self) -> None:
        # logging.Handler.handleError deals with this; the formatter must not hide it
        with pytest.raises(TypeError):
            JSONLogFormatter().format(_record("%d", ("not a number",)))

    def test_empty_message(self) -> None:
        assert _format(_record("", ()))["message"] == ""


# ── setup_logging ────────────────────────────────────────────────────


class TestSetupLogging:
    def test_text_mode_uses_rich(self) -> None:
        with bare_root() as root:
            setup_logging()
            assert len(root.handlers) == 1
            assert isinstance(root.handlers[0], RichHandler)
            assert root.level == logging.INFO

    def test_json_mode_writes_json_lines_to_stderr(self, capsys: pytest.CaptureFixture) -> None:
        with bare_root():
            setup_logging(log_format="json")
            _probe().warning("disk %s", "full", extra={"free": 0})
        captured = capsys.readouterr()
        assert captured.out == ""
        (entry,) = _json_lines(captured.err)
        assert entry["message"] == "disk full"
        assert entry["level"] == "WARNING"
        assert entry["free"] == 0

    def test_verbose_sets_debug(self) -> None:
        with bare_root() as root:
            setup_logging(verbose=True, log_format="json")
            assert root.level == logging.DEBUG

    def test_json_log_file_uses_the_same_format(self, tmp_path: Path) -> None:
        log = tmp_path / "cloudg.log"
        with bare_root():
            setup_logging(log_file=str(log), log_format="json")
            try:
                raise RuntimeError("ünïcode failure")
            except RuntimeError:
                _probe().exception("it broke")
        (entry,) = _json_lines(log.read_text(encoding="utf-8"))
        assert entry["level"] == "ERROR"
        assert "ünïcode failure" in entry["exc_info"]

    def test_text_log_file_keeps_its_old_format(self, tmp_path: Path) -> None:
        log = tmp_path / "cloudg.log"
        with bare_root():
            setup_logging(log_file=str(log))
            _probe().info("plain line")
        assert "[INFO] logformat_probe: plain line" in log.read_text(encoding="utf-8")

    def test_calling_again_replaces_its_own_handlers(self) -> None:
        with bare_root() as root:
            setup_logging(log_format="json")
            setup_logging(log_format="text")
            assert len(root.handlers) == 1
            assert isinstance(root.handlers[0], RichHandler)

    def test_leaves_someone_elses_logging_alone(self) -> None:
        theirs = logging.NullHandler()
        with bare_root() as root:
            root.addHandler(theirs)
            setup_logging(log_format="json")
            assert root.handlers == [theirs]

    def test_unwritable_log_file_raises(self, tmp_path: Path) -> None:
        with bare_root(), pytest.raises(OSError):
            setup_logging(log_file=str(tmp_path / "missing-dir" / "x.log"), log_format="json")


# ── Config and CLI option ────────────────────────────────────────────


class TestLogFormatOption:
    def test_choices(self) -> None:
        assert LOG_FORMATS == ("text", "json")

    def test_config_default_is_text(self) -> None:
        assert CloudGConfig().log_format == "text"

    @pytest.mark.parametrize("value", ["json", "JSON", " Json "])
    def test_config_accepts_json_in_any_case(self, value: str) -> None:
        assert CloudGConfig.model_validate({"log_format": value}).log_format == "json"

    @pytest.mark.parametrize("value", ["xml", "", 1, None, ["json"]])
    def test_config_rejects_other_values(self, value: Any) -> None:
        from pydantic import ValidationError

        with pytest.raises(ValidationError):
            CloudGConfig.model_validate({"log_format": value})

    def test_config_file(self, tmp_path: Path) -> None:
        cfg = tmp_path / "config.yaml"
        cfg.write_text("log_format: json\n")
        assert load_config(cfg).log_format == "json"

    def test_invalid_value_is_a_usage_error(self) -> None:
        result = CliRunner().invoke(cli, ["--log-format", "xml", "report", "-i", "x"])
        assert result.exit_code == 2
        assert "--log-format" in result.output

    def test_invalid_env_var_is_a_usage_error(self) -> None:
        result = CliRunner().invoke(cli, ["report", "-i", "x"], env={"CLOUDG_LOG_FORMAT": "yaml"})
        assert result.exit_code == 2

    def test_help_lists_the_option_and_env_var(self) -> None:
        result = CliRunner().invoke(cli, ["--help"])
        assert "--log-format" in result.output
        assert "CLOUDG_LOG_FORMAT" in result.output

    def test_machine_readable_json_logs_mute_the_console(self, tmp_path: Path) -> None:
        from cloudg.inventory.mapper_result import InventoryResult

        InventoryResult(providers=["aws"]).export(tmp_path)
        result = CliRunner().invoke(
            cli, ["--log-format", "JSON", "deps", "--json", "-m", str(tmp_path)]
        )
        assert result.exit_code == 0, result.output
        assert json.loads(result.stdout)["schema_version"] == "1.0"
        assert "cloud graphing" not in result.stderr  # no banner in the log stream
        assert ui.console.quiet is False  # restored afterwards
        assert ui.console.stderr is False

    def test_text_logs_keep_the_banner_on_stderr(self, tmp_path: Path) -> None:
        from cloudg.inventory.mapper_result import InventoryResult

        InventoryResult(providers=["aws"]).export(tmp_path)
        result = CliRunner().invoke(cli, ["deps", "--json", "-m", str(tmp_path)])
        assert "cloud graphing" in result.stderr


class TestErrorPanelWhenMuted:
    def test_logs_the_error(self, monkeypatch, caplog: pytest.LogCaptureFixture) -> None:
        monkeypatch.setattr(ui.console, "quiet", True)
        with caplog.at_level(logging.ERROR, logger="cloudg"):
            ui.error_panel("Could not read", ValueError("bad input"))
        assert caplog.records[-1].getMessage() == "Could not read: bad input"

    def test_prints_when_not_muted(self, caplog: pytest.LogCaptureFixture) -> None:
        with ui.console.capture() as cap, caplog.at_level(logging.ERROR, logger="cloudg"):
            ui.error_panel("Could not read", "bad input")
        assert "bad input" in cap.get()
        assert not caplog.records


# ── End to end, in a fresh process ───────────────────────────────────


class TestEndToEnd:
    def test_report_stderr_is_pure_json_lines(self, tmp_path: Path) -> None:
        proc = _run_cli(
            "--log-format",
            "json",
            "report",
            "-i",
            str(FIXTURE),
            "-o",
            str(tmp_path),
            "--format",
            "json",
        )
        assert proc.returncode == 0, proc.stderr
        entries = _json_lines(proc.stderr)
        assert any(e["message"].startswith("Exported findings to") for e in entries)
        assert all({"timestamp", "level", "logger", "message"} <= set(e) for e in entries)
        assert "Report Generation" in proc.stdout  # the Rich output stays on stdout

    def test_env_var_and_log_file(self, tmp_path: Path) -> None:
        log = tmp_path / "run.log"
        proc = _run_cli(
            "--log-file",
            str(log),
            "report",
            "-i",
            str(FIXTURE),
            "-o",
            str(tmp_path / "o"),
            env={"CLOUDG_LOG_FORMAT": "json"},
        )
        assert proc.returncode == 0, proc.stderr
        assert _json_lines(proc.stderr)
        assert _json_lines(log.read_text(encoding="utf-8"))

    def test_config_warning_is_json_too(self, tmp_path: Path) -> None:
        cfg = tmp_path / "config.yaml"
        cfg.write_text("no_such_key: 1\n")
        proc = _run_cli(
            "--log-format",
            "json",
            "-c",
            str(cfg),
            "report",
            "-i",
            str(FIXTURE),
            "-o",
            str(tmp_path / "o"),
            "--format",
            "json",
        )
        assert proc.returncode == 0, proc.stderr
        warnings = [e for e in _json_lines(proc.stderr) if e["level"] == "WARNING"]
        assert any("no_such_key" in e["message"] for e in warnings)

    def test_fatal_error_with_json_output_is_a_json_line(self, tmp_path: Path) -> None:
        proc = _run_cli("--log-format", "json", "deps", "--json", "-m", str(tmp_path / "nope"))
        assert proc.returncode == 1
        entries = _json_lines(proc.stderr)
        assert any(e["level"] == "ERROR" for e in entries)
        assert proc.stdout == ""

    def test_text_is_still_the_default(self, tmp_path: Path) -> None:
        proc = _run_cli("report", "-i", str(FIXTURE), "-o", str(tmp_path), "--format", "json")
        assert proc.returncode == 0, proc.stderr
        assert "{" not in proc.stderr
