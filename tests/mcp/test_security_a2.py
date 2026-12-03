"""MCP loads of scanner directories stay bounded and inside the allowed roots
(triage A2), and parser errors never echo report contents (triage A1, the
``loading.py`` part).

Limits are monkeypatched down to tiny numbers; no big trees, no waiting.
"""

from __future__ import annotations

import logging
import os
from pathlib import Path

import pytest
from pydantic import BaseModel

from cloudg.config import CloudGConfig
from cloudg.mcp.core import InvalidArgumentsError
from cloudg.mcp.state import Workspace
from cloudg.mcp.state.loading import load_dataset_file
from cloudg.scanners import walk as walk_mod
from cloudg.scanners.trivy import TrivyScanner
from cloudg.scanners.walk import ReportWalk
from tests.test_scanner_walk_limits import REPORTS, opened, symlink, write_report  # noqa: F401

SECRET = "AKIAZZZSECRETVALUE99"


@pytest.fixture
def root(tmp_path) -> Path:
    path = tmp_path / "root"
    path.mkdir()
    return path


@pytest.fixture
def ws(root, tmp_path) -> Workspace:
    return Workspace(CloudGConfig(), allowed_roots=[root], output_dir=tmp_path / "out")


@pytest.fixture
def tiny_mcp_limits(monkeypatch):
    monkeypatch.setattr(walk_mod, "MCP_MAX_DEPTH", 2)
    monkeypatch.setattr(walk_mod, "MCP_MAX_ENTRIES", 30)
    monkeypatch.setattr(walk_mod, "MCP_MAX_FILES", 5)


# ---------------------------------------------------------------------------
# Good paths
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("tool", sorted(REPORTS))
def test_scanner_directory_loads(ws, root, tool):
    write_report(root / tool / "run-1", tool)
    ds = ws.load(root / tool, kind=tool)
    assert ds.kind == tool and ds.findings
    assert "skipped_files" not in ds.metadata


@pytest.mark.parametrize("tool", ["scoutsuite", "checkov"])
def test_scanner_directory_is_detected_and_loads(ws, root, tool):
    write_report(root / tool / "a" / "b", tool)
    assert ws.load(root / tool).kind == tool


async def test_load_dataset_tool_reads_a_scanner_directory(call, sample_paths):
    write_report(sample_paths["root"] / "trivy-out", "trivy")
    out = await call("load_dataset", path="trivy-out", kind="trivy", name="tv")
    assert out


def test_files_at_the_depth_limit_still_load(ws, root, tiny_mcp_limits):
    write_report(root / "t" / "a" / "b", "trivy")
    assert len(ws.load(root / "t", kind="trivy").findings) == 1


# ---------------------------------------------------------------------------
# Limits
# ---------------------------------------------------------------------------


def test_deep_tree_is_refused(ws, root, tiny_mcp_limits):
    write_report(root / "t" / "a" / "b" / "c", "trivy", f"{SECRET}.json")
    with pytest.raises(InvalidArgumentsError) as err:
        ws.load(root / "t", kind="trivy")
    assert "deeper than 2 levels" in err.value.message
    assert SECRET not in err.value.message and "narrower directory" in err.value.message


def test_too_many_files_is_refused(ws, root, tiny_mcp_limits):
    for i in range(6):
        write_report(root / "t", "trivy", f"r{i}.json")
    with pytest.raises(InvalidArgumentsError, match="more than 5 report files"):
        ws.load(root / "t", kind="trivy")


def test_too_many_entries_is_refused(ws, root, tiny_mcp_limits):
    write_report(root / "c", "checkov")
    for i in range(40):
        (root / "c" / f"noise{i}.txt").write_text("")
    with pytest.raises(InvalidArgumentsError, match="more than 30 directory entries"):
        ws.load(root / "c", kind="checkov")


def test_detection_over_the_limit_does_not_hang(ws, root, tiny_mcp_limits):
    # Past the entry cap, detection gives up quietly and asks for kind=
    for i in range(40):
        (root / "d" / f"sub{i}").mkdir(parents=True)
    with pytest.raises(InvalidArgumentsError, match="Cannot tell what"):
        ws.load(root / "d")


async def test_limit_error_reaches_the_client_as_a_short_message(call, sample_paths, monkeypatch):
    monkeypatch.setattr(walk_mod, "MCP_MAX_FILES", 1)
    for i in range(2):
        write_report(sample_paths["root"] / "many", "trivy", f"r{i}.json")
    text = await call.error("load_dataset", path="many", kind="trivy")
    assert "more than 1 report files" in text and "r0.json" not in text


# ---------------------------------------------------------------------------
# Symlinks and the allowed roots
# ---------------------------------------------------------------------------


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="no symlinks here")
def test_symlink_to_outside_root_is_skipped_and_never_opened(ws, root, tmp_path, opened):  # noqa: F811
    write_report(root / "p", "prowler")
    outside = tmp_path / "outside"
    write_report(outside, "prowler", "secret.json")
    symlink(root / "p" / "escape", outside)
    opened.clear()
    ds = ws.load(root / "p", kind="prowler", normalise=False)
    assert len(ds.findings) == 1
    assert ds.metadata["skipped_files"] == {"symlinks": 1, "outside_roots": 0}
    assert not any(str(outside) in p for p in opened)


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="no symlinks here")
def test_symlink_loop_inside_root_loads(ws, root):
    write_report(root / "c", "checkov")
    symlink(root / "c" / "loop", root / "c")
    assert len(ws.load(root / "c", kind="checkov").findings) == 1


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="no symlinks here")
def test_symlinked_report_file_inside_directory_is_skipped(ws, root):
    # Even a link to a file inside the roots is not followed
    real = write_report(root / "store", "trivy")
    write_report(root / "t", "trivy", "real.json")
    symlink(root / "t" / "linked.json", real)
    ds = ws.load(root / "t", kind="trivy")
    assert len(ds.findings) == 1
    assert ds.metadata["skipped_files"] == {"symlinks": 1, "outside_roots": 0}


def test_files_outside_the_roots_are_skipped_and_counted(ws, tmp_path):
    # A directory that got past the top-level check (a race, a mount):
    # every file is checked again and nothing outside the roots is read
    stray = tmp_path / "stray"
    write_report(stray, "trivy", "a.json")
    write_report(stray, "trivy", "b.json")
    ds = load_dataset_file(stray, "x", kind="trivy", walk=ReportWalk.for_mcp(ws._inside_roots))
    assert ds.findings == []
    assert ds.metadata["skipped_files"] == {"symlinks": 0, "outside_roots": 2}


def test_path_outside_roots_is_still_refused_up_front(ws, tmp_path):
    from cloudg.mcp.core import AccessDeniedError

    write_report(tmp_path / "elsewhere", "trivy")
    with pytest.raises(AccessDeniedError):
        ws.load(tmp_path / "elsewhere", kind="trivy")


# ---------------------------------------------------------------------------
# Odd inputs
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("tool", sorted(REPORTS))
def test_empty_directory_gives_an_empty_dataset(ws, root, tool):
    (root / "empty").mkdir()
    assert ws.load(root / "empty", kind=tool, name=f"e{tool}").findings == []


@pytest.mark.skipif(os.name == "nt" or os.geteuid() == 0, reason="needs POSIX non-root perms")
def test_unreadable_report_is_skipped(ws, root):
    write_report(root / "t", "trivy", "good.json")
    locked = write_report(root / "t", "trivy", "locked.json")
    locked.chmod(0)
    try:
        assert len(ws.load(root / "t", kind="trivy").findings) == 1
    finally:
        locked.chmod(0o600)


def test_non_utf8_file_name_loads(ws, root):
    (root / "t").mkdir()
    raw = os.path.join(os.fsencode(root / "t"), b"r\xff.json")
    try:
        with open(raw, "w") as fh:
            fh.write(REPORTS["trivy"][2])
    except (OSError, UnicodeError) as err:
        pytest.skip(f"file system refuses non-UTF-8 names: {err}")
    assert len(ws.load(root / "t", kind="trivy").findings) == 1


# ---------------------------------------------------------------------------
# A1: parser errors never echo file contents
# ---------------------------------------------------------------------------


class _Model(BaseModel):
    count: int


def _validation_error() -> Exception:
    try:
        _Model.model_validate({"count": SECRET})
    except Exception as err:  # pydantic.ValidationError
        return err
    raise AssertionError("expected a validation error")


@pytest.mark.parametrize(
    "error",
    [
        ValueError(f"bad value {SECRET}"),
        TypeError(f"cannot use {SECRET}"),
        KeyError(SECRET),
        AttributeError(f"no field {SECRET}"),
        UnicodeDecodeError("utf-8", b"\xff", 0, 1, f"invalid start byte near {SECRET}"),
        _validation_error(),
    ],
    ids=["value", "type", "key", "attribute", "unicode", "validation"],
)
def test_parser_error_text_stays_in_the_server_log(ws, root, monkeypatch, caplog, error):
    write_report(root, "trivy")

    def explode(cls, path, **kwargs):
        raise error

    monkeypatch.setattr(TrivyScanner, "parse_report", classmethod(explode))
    with caplog.at_level(logging.WARNING, logger="cloudg.mcp"):
        with pytest.raises(InvalidArgumentsError) as err:
            ws.load(root / "trivy-image.json", kind="trivy")
    message = err.value.message
    assert SECRET not in message
    assert "trivy" in message
    assert SECRET in caplog.text


async def test_parser_error_through_the_tool_never_echoes_contents(call, sample_paths, monkeypatch):
    write_report(sample_paths["root"], "trivy")

    def explode(cls, path, **kwargs):
        raise ValueError(f"line 1: {SECRET}")

    monkeypatch.setattr(TrivyScanner, "parse_report", classmethod(explode))
    text = await call.error("load_dataset", path="trivy-image.json", kind="trivy")
    assert SECRET not in text
    assert "Could not parse trivy report: the file is not valid trivy output." in text
