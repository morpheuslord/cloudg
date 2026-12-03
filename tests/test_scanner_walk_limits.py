"""The bounded report walk (cloudg.scanners.walk) and the scanner parsers on top of it.

Limits are monkeypatched down to tiny numbers, so no test builds a big tree
or waits on a clock.
"""

from __future__ import annotations

import builtins
import io
import json
import logging
import os
from pathlib import Path

import pytest

from cloudg import exceptions as exc
from cloudg.ingest import ingest_reports, parse_report
from cloudg.scanners import walk as walk_mod
from cloudg.scanners.checkov import CheckovScanner
from cloudg.scanners.prowler import ProwlerScanner
from cloudg.scanners.scoutsuite import ScoutSuiteScanner
from cloudg.scanners.trivy import TrivyScanner
from cloudg.scanners.walk import ReportWalk
from tests.test_ingest import CHECKOV_JSON, PROWLER_ASFF, SCOUTSUITE_JS, TRIVY_IMAGE_JSON

needs_symlinks = pytest.mark.skipif(not hasattr(os, "symlink"), reason="no symlinks here")

#: tool -> (scanner class, report file name, report text)
REPORTS = {
    "prowler": (ProwlerScanner, "prowler-output.json", json.dumps(PROWLER_ASFF)),
    "checkov": (CheckovScanner, "results_json.json", json.dumps(CHECKOV_JSON)),
    "trivy": (TrivyScanner, "trivy-image.json", json.dumps(TRIVY_IMAGE_JSON)),
    "scoutsuite": (ScoutSuiteScanner, "scoutsuite_results_aws.js", SCOUTSUITE_JS),
}


def write_report(folder: Path, tool: str, name: str | None = None) -> Path:
    """Write the sample report for ``tool`` into ``folder`` and return its path."""
    folder.mkdir(parents=True, exist_ok=True)
    _, default_name, text = REPORTS[tool]
    path = folder / (name or default_name)
    path.write_text(text)
    return path


def symlink(link: Path, target: Path) -> None:
    try:
        link.symlink_to(target, target_is_directory=target.is_dir())
    except (OSError, NotImplementedError) as err:
        pytest.skip(f"cannot create symlinks here: {err}")


@pytest.fixture
def opened(monkeypatch) -> list[str]:
    """Every path opened for reading while the test runs."""
    seen: list[str] = []
    real_open = builtins.open

    def spy(file, *args, **kwargs):
        seen.append(os.fsdecode(file) if isinstance(file, (str, bytes, os.PathLike)) else "")
        return real_open(file, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", spy)
    monkeypatch.setattr(io, "open", spy)
    return seen


@pytest.fixture
def tiny_limits(monkeypatch):
    """Depth 2, 30 entries, 5 files for both presets."""
    for prefix in ("MCP", "CLI"):
        monkeypatch.setattr(walk_mod, f"{prefix}_MAX_DEPTH", 2)
        monkeypatch.setattr(walk_mod, f"{prefix}_MAX_ENTRIES", 30)
        monkeypatch.setattr(walk_mod, f"{prefix}_MAX_FILES", 5)


# ---------------------------------------------------------------------------
# Normal directories: unchanged results
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("tool", sorted(REPORTS))
def test_directory_parses_like_the_file(tmp_path, tool):
    scanner = REPORTS[tool][0]
    report = write_report(tmp_path / "out" / "nested", tool)
    from_file = scanner.parse_report(str(report))
    from_dir = scanner.parse_report(str(tmp_path / "out"))
    assert from_file and len(from_dir) == len(from_file)
    assert [f.source_finding_id for f in from_dir] == [f.source_finding_id for f in from_file]


@pytest.mark.parametrize("tool", sorted(REPORTS))
def test_mcp_walk_reads_a_normal_directory(tmp_path, tool):
    write_report(tmp_path, tool)
    assert parse_report(tool, tmp_path, walk=ReportWalk.for_mcp())


def test_files_come_back_sorted_and_only_matching(tmp_path):
    for name in ("b.json", "a.json", "notes.txt", "c.JSON"):
        (tmp_path / name).write_text("{}")
    write_report(tmp_path / "sub", "trivy", "0.json")
    found = ReportWalk.for_cli().collect(tmp_path, "*.json")
    assert found == sorted([tmp_path / "a.json", tmp_path / "b.json", tmp_path / "sub" / "0.json"])


def test_checkov_prefers_results_json_over_other_json(tmp_path):
    write_report(tmp_path / "deep", "checkov")
    (tmp_path / "other.json").write_text("[]")
    assert ReportWalk.for_cli().collect(tmp_path, "results_json.json", "*.json") == [
        tmp_path / "deep" / "results_json.json"
    ]


def test_single_file_path_skips_the_walk(tmp_path):
    report = write_report(tmp_path, "trivy")
    walker = ReportWalk.for_mcp()
    assert TrivyScanner.parse_report(str(report), walk=walker)
    assert walker.entries == 0


def test_cli_ingest_command_unchanged_for_normal_directories(tmp_path):
    from click.testing import CliRunner

    from cloudg.cli import cli

    files = {tool: write_report(tmp_path / tool / "run-1", tool) for tool in REPORTS}

    def ingest(out: str, paths: dict[str, Path]) -> list[dict]:
        args = ["ingest", "-o", str(tmp_path / out), "--format", "json"]
        for tool, path in paths.items():
            args += [f"--{tool}", str(path)]
        res = CliRunner().invoke(cli, args)
        assert res.exit_code == 0, res.output
        return json.loads((tmp_path / out / "findings.json").read_text())["findings"]

    by_dir = ingest("out-dirs", {tool: tmp_path / tool for tool in REPORTS})
    by_file = ingest("out-files", files)
    assert by_dir and len(by_dir) == len(by_file)

    # ids are fresh UUIDs per run, so compare what each finding is about
    def about(found: list[dict]) -> list[tuple]:
        return sorted((f["source_tool"], f["source_finding_id"]) for f in found)

    assert about(by_dir) == about(by_file)


# ---------------------------------------------------------------------------
# Limits
# ---------------------------------------------------------------------------


def test_deep_tree_raises_for_mcp(tmp_path, tiny_limits):
    write_report(tmp_path / "a" / "b" / "c", "trivy")
    with pytest.raises(exc.ReportLimitError, match="deeper than 2 levels") as err:
        TrivyScanner.parse_report(str(tmp_path), walk=ReportWalk.for_mcp())
    assert isinstance(err.value, ValueError) and "trivy-image" not in str(err.value)


def test_deep_tree_warns_and_keeps_shallow_files_for_cli(tmp_path, tiny_limits, caplog):
    write_report(tmp_path / "a", "trivy", "shallow.json")
    write_report(tmp_path / "a" / "b", "trivy", "at-limit.json")
    write_report(tmp_path / "a" / "b" / "c", "trivy", "too-deep.json")
    with caplog.at_level(logging.WARNING):
        files = ReportWalk.for_cli().collect(tmp_path, "*.json", scanner="trivy")
    assert {f.name for f in files} == {"shallow.json", "at-limit.json"}
    assert "deeper than 2 levels" in caplog.text


def test_file_cap_raises_for_mcp(tmp_path, tiny_limits):
    for i in range(6):
        write_report(tmp_path, "trivy", f"r{i}.json")
    with pytest.raises(exc.ReportLimitError, match="more than 5 report files"):
        parse_report("trivy", tmp_path, walk=ReportWalk.for_mcp())


def test_file_cap_exactly_reached_is_fine(tmp_path, tiny_limits):
    for i in range(5):
        write_report(tmp_path, "trivy", f"r{i}.json")
    assert len(parse_report("trivy", tmp_path, walk=ReportWalk.for_mcp())) == 5


def test_file_cap_truncates_with_warning_for_cli(tmp_path, tiny_limits, caplog):
    for i in range(7):
        write_report(tmp_path, "trivy", f"r{i}.json")
    with caplog.at_level(logging.WARNING):
        assert len(TrivyScanner.parse_report(str(tmp_path))) == 5
    assert "more than 5 report files" in caplog.text


def test_entry_cap_stops_one_huge_folder(tmp_path, tiny_limits):
    for i in range(40):
        (tmp_path / f"noise{i}.txt").write_text("")
    walker = ReportWalk.for_mcp()
    with pytest.raises(exc.ReportLimitError, match="more than 30 directory entries"):
        walker.collect(tmp_path, "*.json")
    assert walker.entries == 31


def test_ingest_reports_skips_a_report_over_the_limit(tmp_path, tiny_limits, monkeypatch):
    # ReportLimitError is a ValueError, so the batch ingest skips it like
    # any other unreadable report instead of crashing
    for i in range(6):
        write_report(tmp_path / "big", "trivy", f"r{i}.json")
    good = write_report(tmp_path, "checkov")
    monkeypatch.setattr(walk_mod.ReportWalk, "for_cli", walk_mod.ReportWalk.for_mcp)
    assert len(ingest_reports({"trivy": [tmp_path / "big"], "checkov": [good]})) == 1


# ---------------------------------------------------------------------------
# Symlinks
# ---------------------------------------------------------------------------


@needs_symlinks
def test_symlinked_folder_outside_is_never_opened(tmp_path, opened):
    root, outside = tmp_path / "root", tmp_path / "outside"
    write_report(root, "prowler")
    secret = write_report(outside, "prowler", "secret.json")
    symlink(root / "escape", outside)
    opened.clear()  # forget the writes above
    walker = ReportWalk.for_mcp()
    findings = ProwlerScanner.parse_report(str(root), walk=walker)
    assert len(findings) == 1
    assert walker.skipped == {"symlinks": 1, "outside_roots": 0}
    assert not any(str(outside) in p or "secret" in p for p in opened)
    assert secret.exists()


@needs_symlinks
def test_symlinked_folder_is_skipped_by_cli_too(tmp_path, caplog):
    write_report(tmp_path / "elsewhere", "trivy")
    (tmp_path / "reports").mkdir()
    symlink(tmp_path / "reports" / "linked", tmp_path / "elsewhere")
    with caplog.at_level(logging.WARNING):
        assert TrivyScanner.parse_report(str(tmp_path / "reports")) == []
    assert "skipped 1 symlink" in caplog.text


@needs_symlinks
def test_symlink_loop_ends(tmp_path):
    write_report(tmp_path, "checkov")
    symlink(tmp_path / "loop", tmp_path)
    symlink(tmp_path / "self", tmp_path / "self")  # dangling link to itself
    walker = ReportWalk.for_mcp()
    assert len(CheckovScanner.parse_report(str(tmp_path), walk=walker)) == 1
    assert walker.skipped["symlinks"] == 2


@needs_symlinks
def test_symlinked_file_is_skipped(tmp_path):
    real = write_report(tmp_path / "store", "scoutsuite")
    (tmp_path / "reports").mkdir()
    symlink(tmp_path / "reports" / "scoutsuite_results_link.js", real)
    walker = ReportWalk.for_mcp()
    assert walker.collect(tmp_path / "reports", "scoutsuite_results*.js") == []
    assert walker.skipped["symlinks"] == 1


@needs_symlinks
def test_root_given_as_symlink_is_still_read(tmp_path):
    # The operator named that path on purpose; only links inside it are skipped
    write_report(tmp_path / "real", "trivy")
    symlink(tmp_path / "alias", tmp_path / "real")
    assert len(TrivyScanner.parse_report(str(tmp_path / "alias"))) == 1


def test_is_allowed_rejects_and_counts(tmp_path):
    write_report(tmp_path, "trivy", "a.json")
    write_report(tmp_path, "trivy", "b.json")
    walker = ReportWalk.for_mcp(lambda p: p.name == "a.json")
    assert walker.collect(tmp_path, "*.json") == [tmp_path / "a.json"]
    assert walker.skipped["outside_roots"] == 1


# ---------------------------------------------------------------------------
# Odd and broken inputs
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("tool", sorted(REPORTS))
def test_empty_directory(tmp_path, tool, caplog):
    scanner = REPORTS[tool][0]
    with caplog.at_level(logging.WARNING):
        assert scanner.parse_report(str(tmp_path)) == []
    assert "No " in caplog.text and str(tmp_path) in caplog.text
    with pytest.raises(exc.ReportParseError, match="no report files found"):
        scanner.parse_report(str(tmp_path), strict=True)


@pytest.mark.skipif(os.name == "nt" or os.geteuid() == 0, reason="needs POSIX non-root perms")
def test_unreadable_file_is_skipped_then_strict_raises(tmp_path):
    write_report(tmp_path, "trivy", "good.json")
    locked = write_report(tmp_path, "trivy", "locked.json")
    locked.chmod(0)
    try:
        assert len(TrivyScanner.parse_report(str(tmp_path), walk=ReportWalk.for_mcp())) == 1
        with pytest.raises(exc.ReportParseError):
            TrivyScanner.parse_report(str(tmp_path), strict=True)
    finally:
        locked.chmod(0o600)


@pytest.mark.skipif(os.name == "nt" or os.geteuid() == 0, reason="needs POSIX non-root perms")
def test_unreadable_folder_is_skipped(tmp_path):
    write_report(tmp_path, "trivy")
    locked = tmp_path / "locked"
    write_report(locked, "trivy", "hidden.json")
    locked.chmod(0)
    try:
        assert ReportWalk.for_mcp().collect(tmp_path, "*.json") == [tmp_path / "trivy-image.json"]
    finally:
        locked.chmod(0o700)


def test_non_utf8_file_name(tmp_path):
    raw = os.path.join(os.fsencode(tmp_path), b"r\xff\xfe.json")
    try:
        with open(raw, "w") as fh:
            fh.write(REPORTS["trivy"][2])
    except (OSError, UnicodeError) as err:
        pytest.skip(f"file system refuses non-UTF-8 names: {err}")
    findings = TrivyScanner.parse_report(str(tmp_path), walk=ReportWalk.for_mcp())
    assert len(findings) == 1


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no FIFOs here")
def test_fifo_named_like_a_report_is_not_opened(tmp_path):
    # Opening a FIFO for reading would block forever; only regular files count
    os.mkfifo(tmp_path / "pipe.json")
    write_report(tmp_path, "trivy")
    assert ReportWalk.for_mcp().collect(tmp_path, "*.json") == [tmp_path / "trivy-image.json"]


@pytest.mark.parametrize("tool", sorted(REPORTS))
def test_garbage_and_empty_report_files_are_skipped(tmp_path, tool):
    scanner, name, _ = REPORTS[tool]
    write_report(tmp_path / "good", tool)
    (tmp_path / "bad").mkdir()
    (tmp_path / "bad" / name).write_text("")
    (tmp_path / "bad" / f"x{name}").write_bytes(b"\x00\xff not valid utf-8")
    if tool == "checkov":  # it prefers results_json.json, so make the garbage one of them
        (tmp_path / "bad2").mkdir()
        (tmp_path / "bad2" / name).write_bytes(b"\x00\xff not valid utf-8")
    walk = ReportWalk.for_mcp()
    assert len(scanner.parse_report(str(tmp_path), walk=walk)) == 1
    with pytest.raises(exc.ReportParseError):
        scanner.parse_report(str(tmp_path), strict=True)
