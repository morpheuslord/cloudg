"""Tests for the standalone `cloudg diff` command (cloudg.cli_diff)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from cloudg.cli_diff import EXIT_BAD_INPUT, EXIT_REGRESSIONS, diff
from cloudg.graph.builder import GraphBuilder
from cloudg.ui import console
from cloudg.schema.models import AssetType
from tests.test_w7_diff import DB_ARN, DB_SG_ARN, WEB_SG_ARN, _asset, _attach, _estate


@pytest.fixture()
def snapshots(tmp_path: Path) -> tuple[Path, Path, Path]:
    paths = []
    for name, after in (("old", False), ("new", True), ("same", False)):
        builder = GraphBuilder()
        builder.build(*_estate(after))
        paths.append(builder.save_graphml(tmp_path / f"{name}.graphml"))
    return paths[0], paths[1], paths[2]


def _run(*args: str) -> object:
    return CliRunner().invoke(diff, [str(a) for a in args])


def test_summary_and_exit_zero(snapshots: tuple[Path, Path, Path]) -> None:
    old, new, _ = snapshots
    result = _run(old, new)
    assert result.exit_code == 0, result.output
    assert "Snapshot Diff" in result.output
    assert "Newly exposed" in result.output
    assert "regressions" in result.output


def test_json_on_stdout(snapshots: tuple[Path, Path, Path]) -> None:
    old, new, _ = snapshots
    result = _run(old, new, "--json")
    assert result.exit_code == 0
    doc = json.loads(result.stdout)
    assert list(doc)[0] == "schema_version"
    assert {e["key"] for e in doc["newly_exposed"]} == {DB_ARN, DB_SG_ARN}
    assert console.stderr is False  # restored after the command


def test_fail_on_new_exposure(snapshots: tuple[Path, Path, Path]) -> None:
    old, new, same = snapshots
    assert _run(old, new, "--fail-on-new-exposure").exit_code == EXIT_REGRESSIONS
    assert _run(old, same, "--fail-on-new-exposure").exit_code == 0
    assert _run(new, old, "--fail-on-new-exposure").exit_code == 0  # exposure closed


def test_min_severity(tmp_path: Path, snapshots: tuple[Path, Path, Path]) -> None:
    old, new, _ = snapshots
    args = (old, new, "--fail-on-new-exposure", "--min-severity")
    assert _run(*args, "critical").exit_code == EXIT_REGRESSIONS
    assert _run(*args, "LOW").exit_code == EXIT_REGRESSIONS


def test_min_severity_filters_lower_regressions(tmp_path: Path) -> None:
    assets, edges = _estate()
    extra = _asset("arn:aws:ec2:us-east-1:111111111111:instance/i-new", "new", AssetType.EC2)
    web_sg = next(a for a in assets if a.arn == WEB_SG_ARN)
    old = GraphBuilder()
    old.build(*_estate())
    new = GraphBuilder()
    new.build(assets + [extra], edges + [_attach(extra.id, web_sg.id)])
    old_path = old.save_graphml(tmp_path / "old.graphml")
    new_path = new.save_graphml(tmp_path / "new.graphml")
    args = (old_path, new_path, "--fail-on-new-exposure", "--min-severity")
    assert _run(*args, "critical").exit_code == 0  # the new instance is HIGH
    assert _run(*args, "high").exit_code == EXIT_REGRESSIONS


def test_output_files(tmp_path: Path, snapshots: tuple[Path, Path, Path]) -> None:
    old, new, _ = snapshots
    as_json = tmp_path / "out" / "diff.json"
    as_md = tmp_path / "diff.md"
    assert _run(old, new, "--output", as_json).exit_code == 0
    assert _run(old, new, "-o", as_md).exit_code == 0
    assert json.loads(as_json.read_text())["schema_version"] == "1.0"
    assert as_md.read_text().startswith("## cloudg snapshot diff")


def test_unreadable_input(tmp_path: Path, snapshots: tuple[Path, Path, Path]) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    result = _run(bad, snapshots[0])
    assert result.exit_code == EXIT_BAD_INPUT
    assert "Could not read a snapshot" in result.output


def test_missing_input_is_a_usage_error(tmp_path: Path) -> None:
    assert _run(tmp_path / "nope", tmp_path / "nope2").exit_code == 2


def test_help_documents_the_options() -> None:
    result = _run("--help")
    assert result.exit_code == 0
    for option in ("--json", "--output", "--fail-on-new-exposure", "--min-severity"):
        assert option in result.output
