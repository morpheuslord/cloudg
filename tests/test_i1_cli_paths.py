"""`cloudg paths` and `cloudg diff` on the root group, run with click's CliRunner."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from cloudg.cli import cli
from cloudg.cli_paths import (
    ATTACK_PATHS_FILE,
    EXIT_ANALYSIS_FAILED,
    EXIT_BAD_INPUT,
    EXIT_PATH_FINDINGS,
    IDENTITY_GRAPH_FILE,
    PATHS_FINDINGS_FILE,
    load_inventory,
)
from cloudg.identity import engine
from cloudg.schema.models import AssetType, CloudAsset, CloudProvider
from cloudg.schema.versioning import OUTPUT_SCHEMA
from tests.test_i1_estates import (
    ACCT,
    COLLECTED_AT,
    aws_estate,
    azure_estate,
    gcp_estate,
    write_inventory,
)

ANALYSIS_FILES = {IDENTITY_GRAPH_FILE, ATTACK_PATHS_FILE, PATHS_FINDINGS_FILE}
ESTATES = {"aws": aws_estate, "azure": azure_estate, "gcp": gcp_estate}


def invoke(*args: str) -> Any:
    return CliRunner().invoke(cli, list(args), catch_exceptions=False)


def _estate_dir(tmp_path: Path, name: str, file: str = "inventory-map.json") -> Path:
    assets, edges = ESTATES[name]()
    write_inventory(tmp_path / name, assets, edges, file)
    return tmp_path / name


def _load(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text())


def _rules(directory: Path) -> list[str]:
    return [f["source_finding_id"] for f in _load(directory / PATHS_FINDINGS_FILE)["findings"]]


def _digest(directory: Path) -> dict[str, str]:
    return {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in directory.iterdir()}


def _without_timestamps(doc: dict[str, Any]) -> dict[str, Any]:
    out = dict(doc)
    out["findings"] = [{k: v for k, v in f.items() if k != "detected_at"} for f in doc["findings"]]
    return out


# ── registration ──


def test_paths_and_diff_are_registered() -> None:
    result = invoke("--help")
    assert result.exit_code == 0
    assert "paths" in result.output and "diff" in result.output
    assert invoke("paths", "--help").exit_code == 0
    assert invoke("diff", "--help").exit_code == 0


def test_diff_runs_from_the_root_group(tmp_path) -> None:
    old = _estate_dir(tmp_path / "old", "aws")
    new = _estate_dir(tmp_path / "new", "aws")
    result = invoke("diff", str(old), str(new), "--fail-on-new-exposure")
    assert result.exit_code == 0, result.output


# ── one estate per provider ──


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("aws", {"CLOUDG-IAM-001", "CLOUDG-IAM-102", "CLOUDG-PATH-001", "CLOUDG-PATH-002"}),
        ("azure", {"CLOUDG-IAM-301", "CLOUDG-IAM-302", "CLOUDG-PATH-002"}),
        ("gcp", {"CLOUDG-IAM-201", "CLOUDG-IAM-206"}),
    ],
)
def test_paths_writes_three_new_files(tmp_path, name, expected) -> None:
    directory = _estate_dir(tmp_path, name)
    before = _digest(directory)
    result = invoke("paths", "-i", str(directory))
    assert result.exit_code == 0, result.output
    assert {p.name for p in directory.iterdir()} == {"inventory-map.json"} | ANALYSIS_FILES
    assert _digest(directory)["inventory-map.json"] == before["inventory-map.json"]
    for file in ANALYSIS_FILES:
        assert next(iter(_load(directory / file))) == "schema_version"
    assert set(_rules(directory)) == expected
    graph = _load(directory / IDENTITY_GRAPH_FILE)
    assert graph["providers"] == [name]
    assert graph["edges"] and graph["tier_zero"]
    paths = _load(directory / ATTACK_PATHS_FILE)
    assert "port_reachability" not in paths
    assert paths["parameters"]["k"] == engine.DEFAULT_TOP_K
    assert "Analysis Summary" in result.output


def test_identity_graph_file_matches_the_engine(tmp_path) -> None:
    directory = _estate_dir(tmp_path, "aws")
    assert invoke("paths", "-i", str(directory)).exit_code == 0
    assets, edges = aws_estate()
    graph = engine.build_identity_graph(assets, edges)
    expected = OUTPUT_SCHEMA.stamp(engine.sorted_json({"providers": ["aws"], **graph.to_json()}))
    assert _load(directory / IDENTITY_GRAPH_FILE) == json.loads(json.dumps(expected, default=str))


def test_findings_are_sorted_and_counted(tmp_path) -> None:
    directory = _estate_dir(tmp_path, "aws")
    invoke("paths", "-i", str(directory), "--ports")
    doc = _load(directory / PATHS_FINDINGS_FILE)
    keys = [
        (f["source_finding_id"], f["resource_arn"] or f["resource_id"], f["id"])
        for f in doc["findings"]
    ]
    assert keys == sorted(keys)
    assert list(doc["counts"]) == ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    assert sum(doc["counts"].values()) == len(doc["findings"])


# ── inputs ──


def test_reads_a_single_file_and_writes_beside_it(tmp_path) -> None:
    directory = _estate_dir(tmp_path, "azure", "findings.json")
    result = invoke("paths", "-i", str(directory / "findings.json"))
    assert result.exit_code == 0, result.output
    assert ANALYSIS_FILES <= {p.name for p in directory.iterdir()}


def test_merges_collect_files(tmp_path) -> None:
    aws = aws_estate()
    gcp = gcp_estate()
    write_inventory(tmp_path, aws[0], aws[1], "inventory-aws.json")
    write_inventory(tmp_path, gcp[0], gcp[1], "inventory-gcp.json")
    loaded = load_inventory(tmp_path)
    assert len(loaded.assets) == len(aws[0]) + len(gcp[0])
    assert "inventory-aws.json" in loaded.source and "inventory-gcp.json" in loaded.source
    assert set(loaded.graph.nodes) >= {a.id for a in loaded.assets}
    assert invoke("paths", "-i", str(tmp_path)).exit_code == 0
    assert _load(tmp_path / IDENTITY_GRAPH_FILE)["providers"] == ["aws", "gcp"]


def test_findings_json_wins_over_the_inventory_map(tmp_path) -> None:
    write_inventory(tmp_path, *azure_estate(), "findings.json")
    write_inventory(tmp_path, *aws_estate(), "inventory-map.json")
    loaded = load_inventory(tmp_path)
    assert {a.provider for a in loaded.assets} == {CloudProvider.AZURE}
    assert loaded.source.endswith("findings.json")


def test_output_dir_option(tmp_path) -> None:
    directory = _estate_dir(tmp_path, "gcp")
    out = tmp_path / "analysis"
    assert invoke("paths", "-i", str(directory), "-o", str(out)).exit_code == 0
    assert {p.name for p in out.iterdir()} == ANALYSIS_FILES
    assert {p.name for p in directory.iterdir()} == {"inventory-map.json"}


def test_unreadable_input_exits_2(tmp_path) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    result = invoke("paths", "-i", str(empty))
    assert result.exit_code == EXIT_BAD_INPUT
    assert "Could not read the inventory" in result.output
    broken = tmp_path / "broken.json"
    broken.write_text("{not json")
    assert invoke("paths", "-i", str(broken)).exit_code == EXIT_BAD_INPUT
    assert not (tmp_path / PATHS_FINDINGS_FILE).exists()


def test_unknown_target_type_is_a_usage_error(tmp_path) -> None:
    directory = _estate_dir(tmp_path, "aws")
    result = invoke("paths", "-i", str(directory), "--target-type", "NOT_A_TYPE")
    assert result.exit_code == 2
    assert "unknown asset type" in result.output


def test_failing_provider_exits_3_and_names_it(tmp_path, monkeypatch) -> None:
    def boom(assets, edges, opts):
        raise RuntimeError("bad metadata")

    monkeypatch.setitem(engine._DERIVERS, "aws", boom)
    directory = _estate_dir(tmp_path, "aws")
    result = invoke("paths", "-i", str(directory))
    assert result.exit_code == EXIT_ANALYSIS_FAILED
    assert "AWS analysis failed" in result.output
    assert not (directory / PATHS_FINDINGS_FILE).exists()


# ── options ──


def test_provider_option_limits_the_identity_layer(tmp_path) -> None:
    for name in ("aws", "gcp"):
        assets, edges = ESTATES[name]()
        write_inventory(tmp_path, assets, edges, f"inventory-{name}.json")
    result = invoke("paths", "-i", str(tmp_path), "-p", "gcp")
    assert result.exit_code == 0, result.output
    assert _load(tmp_path / IDENTITY_GRAPH_FILE)["providers"] == ["gcp"]
    assert not any(r.startswith("CLOUDG-IAM-0") for r in _rules(tmp_path))
    assert _load(tmp_path / ATTACK_PATHS_FILE)["parameters"]["providers"] == ["gcp"]


def test_ports_adds_the_port_section(tmp_path) -> None:
    directory = _estate_dir(tmp_path, "aws")
    assert invoke("paths", "-i", str(directory), "--ports").exit_code == 0
    doc = _load(directory / ATTACK_PATHS_FILE)
    assert doc["parameters"]["ports"] is True
    exposed = {n["id"] for n in doc["port_reachability"]["nodes"]}
    assert "bastion" in exposed
    assert "CLOUDG-NET-001" in _rules(directory)


def test_top_and_max_hops_are_recorded(tmp_path) -> None:
    directory = _estate_dir(tmp_path, "aws")
    result = invoke("paths", "-i", str(directory), "-k", "0", "--max-hops", "2")
    assert result.exit_code == 0, result.output
    doc = _load(directory / ATTACK_PATHS_FILE)
    assert (doc["parameters"]["k"], doc["parameters"]["max_hops"]) == (0, 2)
    assert all(p["hops"] <= 2 for p in doc["paths"])
    assert "CLOUDG-PATH-001" not in _rules(directory)  # the internet path needs 5 moves


def test_crown_jewel_and_target_type(tmp_path) -> None:
    directory = _estate_dir(tmp_path, "gcp")
    owner = (
        "//iam.googleapis.com/projects/proj-a/serviceAccounts/owner@proj-a.iam.gserviceaccount.com"
    )
    assert invoke("paths", "-i", str(directory), "--crown-jewel", owner).exit_code == 0
    doc = _load(directory / ATTACK_PATHS_FILE)
    assert "crown_jewel" in doc["targets"].values()
    assert doc["parameters"]["crown_jewels"] == [owner]
    assert doc["paths"]
    invoke("paths", "-i", str(directory), "--target-type", "service_principal")
    doc = _load(directory / ATTACK_PATHS_FILE)
    assert doc["parameters"]["target_types"] == ["SERVICE_PRINCIPAL"]
    assert "selected_type" in doc["targets"].values()


def _org_estate(tmp_path: Path) -> Path:
    """A role trusted by an account outside the collected organisation."""
    assets, edges = aws_estate()
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": "arn:aws:iam::999999999999:root"},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"sts:ExternalId": "secret-value"}},
            }
        ],
    }
    assets.append(
        CloudAsset(
            id="vendor-role",
            arn=f"arn:aws:iam::{ACCT}:role/vendor-role",
            name="vendor-role",
            asset_type=AssetType.IAM_ROLE,
            provider=CloudProvider.AWS,
            account_id=ACCT,
            metadata={"assume_role_policy": trust},
            collected_at=COLLECTED_AT,
        )
    )
    assets.append(
        CloudAsset(
            id="org-account",
            arn=f"arn:aws:organizations::{ACCT}:account/o-1/{ACCT}",
            name="prod",
            asset_type=AssetType.CLOUD_ACCOUNT,
            provider=CloudProvider.AWS,
            account_id=ACCT,
            metadata={"account_id": ACCT, "ou_path": "Root/Prod"},
            collected_at=COLLECTED_AT,
        )
    )
    write_inventory(tmp_path / "org", assets, edges, "inventory-map.json")
    return tmp_path / "org"


def test_known_accounts_keep_vendors_out(tmp_path) -> None:
    directory = _org_estate(tmp_path)
    assert invoke("paths", "-i", str(directory)).exit_code == 0
    assert "CLOUDG-IAM-005" in _rules(directory)
    vendors = tmp_path / "known.yaml"
    vendors.write_text("- name: Vendor\n  accounts: ['999999999999']\n")
    result = invoke("paths", "-i", str(directory), "--known-accounts", str(vendors))
    assert result.exit_code == 0, result.output
    assert "CLOUDG-IAM-005" not in _rules(directory)
    assert "secret-value" not in (directory / PATHS_FINDINGS_FILE).read_text()


def test_unreadable_known_accounts_exits_2(tmp_path) -> None:
    directory = _estate_dir(tmp_path, "aws")
    bad = tmp_path / "known.yaml"
    bad.write_text("- [unclosed\n")
    result = invoke("paths", "-i", str(directory), "--known-accounts", str(bad))
    assert result.exit_code == EXIT_BAD_INPUT
    assert "Could not read --known-accounts" in result.output


# ── --fail-on ──


@pytest.mark.parametrize(
    ("name", "fail_on", "code"),
    [
        ("aws", None, 0),
        ("aws", "never", 0),
        ("aws", "critical", EXIT_PATH_FINDINGS),
        ("aws", "info", EXIT_PATH_FINDINGS),
        ("azure", "high", EXIT_PATH_FINDINGS),
        ("gcp", "info", 0),  # identity findings only: --fail-on counts path findings
    ],
)
def test_fail_on_exit_codes(tmp_path, name, fail_on, code) -> None:
    directory = _estate_dir(tmp_path, name)
    args = ["paths", "-i", str(directory)] + (["--fail-on", fail_on] if fail_on else [])
    result = invoke(*args)
    assert result.exit_code == code, result.output
    assert (directory / PATHS_FINDINGS_FILE).exists()  # written before the verdict


def test_fail_on_ignores_lower_path_findings(tmp_path) -> None:
    directory = _estate_dir(tmp_path, "aws")
    invoke("paths", "-i", str(directory), "-p", "azure")  # no identity layer: one LOW path
    severities = {
        f["severity"]
        for f in _load(directory / PATHS_FINDINGS_FILE)["findings"]
        if f["source_finding_id"].startswith("CLOUDG-PATH-")
    }
    assert severities and "CRITICAL" not in severities and "HIGH" not in severities
    assert invoke("paths", "-i", str(directory), "-p", "azure", "--fail-on", "high").exit_code == 0


# ── --json and determinism ──


def test_json_goes_to_stdout_alone(tmp_path) -> None:
    directory = _estate_dir(tmp_path, "aws")
    result = CliRunner().invoke(cli, ["paths", "-i", str(directory), "--json"])
    assert result.exit_code == 0, result.stderr
    doc = json.loads(result.stdout)
    assert list(doc)[0] == "schema_version"
    assert doc["summary"]["providers"] == ["aws"]
    assert set(doc["files"]) == ANALYSIS_FILES
    assert doc["paths"] and doc["findings"]


def test_two_runs_write_the_same_files(tmp_path) -> None:
    directory = _estate_dir(tmp_path, "aws")
    first, second = tmp_path / "one", tmp_path / "two"
    invoke("paths", "-i", str(directory), "-o", str(first), "--ports")
    invoke("paths", "-i", str(directory), "-o", str(second), "--ports")
    for name in (IDENTITY_GRAPH_FILE, ATTACK_PATHS_FILE):
        assert (first / name).read_bytes() == (second / name).read_bytes()
    assert _without_timestamps(_load(first / PATHS_FINDINGS_FILE)) == _without_timestamps(
        _load(second / PATHS_FINDINGS_FILE)
    )
