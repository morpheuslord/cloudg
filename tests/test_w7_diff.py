"""Tests for the keyed snapshot diff (cloudg.graph.diff)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import networkx as nx
import pytest

from cloudg.graph.builder import GraphBuilder
from cloudg.graph.diff import (
    DIFF_SCHEMA,
    Snapshot,
    SnapshotDiff,
    _subtract_ranges,
    by_severity,
    diff_snapshots,
    load_snapshot,
    snapshot_key,
)
from cloudg.graph.reachability import RULE_SENSITIVE_EXPOSURE, finding_id
from cloudg.schema.models import (
    AssetType,
    CloudAsset,
    CloudProvider,
    EdgeType,
    Finding,
    NetworkEdge,
    ScanResult,
    Severity,
)

WEB_ARN = "arn:aws:ec2:us-east-1:111111111111:instance/i-web"
WEB_SG_ARN = "arn:aws:ec2:us-east-1:111111111111:security-group/sg-web"
DB_ARN = "arn:aws:rds:us-east-1:111111111111:db:orders"
DB_SG_ARN = "arn:aws:ec2:us-east-1:111111111111:security-group/sg-db"
BUCKET_ARN = "arn:aws:s3:::old-logs"
FN_ARN = "arn:aws:lambda:us-east-1:111111111111:function:new-fn"


def _asset(arn: str | None, name: str, kind: AssetType, **extra: Any) -> CloudAsset:
    return CloudAsset(
        arn=arn,
        name=name,
        asset_type=kind,
        provider=CloudProvider.AWS,
        region="us-east-1",
        account_id="111111111111",
        **extra,
    )


def _rule(source: str, target: str, ports: str, cidr: str = "0.0.0.0/0") -> NetworkEdge:
    return NetworkEdge(
        source_id=source,
        target_id=target,
        edge_type=EdgeType.SECURITY_GROUP_RULE,
        port_range=ports,
        protocol="TCP",
        cidr=cidr,
    )


def _attach(source: str, target: str) -> NetworkEdge:
    return NetworkEdge(source_id=source, target_id=target, edge_type=EdgeType.ATTACHED_TO)


def _estate(after: bool = False) -> tuple[list[CloudAsset], list[NetworkEdge]]:
    """A small AWS estate. Every call makes fresh random asset ids.

    Before: the web server is open on 443; the database only from 10.0.0.0/8;
    an S3 bucket exists. After: the web rule also opens 22, the database
    group is opened to the internet on 5432, the bucket is gone, a Lambda
    function is new and the web server has a new tag.
    """
    web = _asset(WEB_ARN, "web", AssetType.EC2, tags={"env": "prod" if after else "dev"})
    web_sg = _asset(WEB_SG_ARN, "web-sg", AssetType.SECURITY_GROUP)
    db = _asset(DB_ARN, "orders", AssetType.RDS_INSTANCE)
    db_sg = _asset(DB_SG_ARN, "db-sg", AssetType.SECURITY_GROUP)
    extra = (
        _asset(FN_ARN, "new-fn", AssetType.LAMBDA_FUNCTION)
        if after
        else _asset(BUCKET_ARN, "old-logs", AssetType.S3_BUCKET)
    )
    edges = [
        _rule("0.0.0.0/0", web_sg.id, "443"),
        _attach(web.id, web_sg.id),
        _rule("10.0.0.0/8", db_sg.id, "5432", cidr="10.0.0.0/8"),
        _attach(db.id, db_sg.id),
    ]
    if after:
        edges.append(_rule("0.0.0.0/0", web_sg.id, "22"))
        edges.append(_rule("0.0.0.0/0", db_sg.id, "5432"))
    return [web, web_sg, db, db_sg, extra], edges


def _graph(after: bool = False) -> nx.DiGraph:
    assets, edges = _estate(after)
    return GraphBuilder().build(assets, edges)


@pytest.fixture()
def result() -> SnapshotDiff:
    return diff_snapshots(_graph(), _graph(after=True))


# ─────────────────────────────────────────────────────────────────────
# Keys
# ─────────────────────────────────────────────────────────────────────


def test_same_estate_with_new_ids_has_no_changes() -> None:
    first, second = _graph(), _graph()
    assert set(first.nodes) != set(second.nodes)  # ids differ between collections
    diff = diff_snapshots(first, second)
    assert diff.summary == dict.fromkeys(diff.summary, 0)
    assert not diff.has_regressions()


def test_snapshot_key_prefers_arn_then_stable_parts() -> None:
    graph = nx.DiGraph()
    graph.add_node("abc", arn="arn:x", name="n")
    graph.add_node(
        "random-id",
        arn="",
        name="vm",
        provider="AZURE",
        account_id="sub",
        region="westeurope",
        asset_type="VM",
    )
    graph.add_node("0.0.0.0/0", name="0.0.0.0/0", asset_type="EXTERNAL", is_external=True)
    graph.add_node("bare")
    assert snapshot_key(graph, "abc") == "arn:x"
    assert snapshot_key(graph, "random-id") == "cloudg-asset:AZURE/sub/westeurope/VM/vm"
    assert snapshot_key(graph, "0.0.0.0/0") == "0.0.0.0/0"
    assert snapshot_key(graph, "bare") == "bare"


def test_assets_without_arn_line_up_across_ids() -> None:
    def build() -> nx.DiGraph:
        return GraphBuilder().build([_asset(None, "vm-1", AssetType.EC2)], [])

    diff = diff_snapshots(build(), build())
    assert diff.added_assets == [] and diff.removed_assets == []


# ─────────────────────────────────────────────────────────────────────
# Assets and edges
# ─────────────────────────────────────────────────────────────────────


def test_added_removed_and_changed_assets(result: SnapshotDiff) -> None:
    assert [a["key"] for a in result.added_assets] == [FN_ARN]
    assert [a["key"] for a in result.removed_assets] == [BUCKET_ARN]
    changed = {a["key"]: a["changes"] for a in result.changed_assets}
    assert changed == {WEB_ARN: {"tags": {"old": {"env": "dev"}, "new": {"env": "prod"}}}}


def test_external_placeholders_are_not_assets(result: SnapshotDiff) -> None:
    keys = {a["key"] for a in result.added_assets + result.removed_assets}
    assert "0.0.0.0/0" not in keys


def test_added_and_changed_edges(result: SnapshotDiff) -> None:
    added = [(e["source"], e["target"], e["edge_type"]) for e in result.added_edges]
    assert added == [("0.0.0.0/0", DB_SG_ARN, "SECURITY_GROUP_RULE")]
    changed = {(e["source"], e["target"]): e["changes"] for e in result.changed_edges}
    assert changed == {("0.0.0.0/0", WEB_SG_ARN): {"port_range": {"old": "443", "new": "443,22"}}}


def test_widened_ports_on_filter_rule(result: SnapshotDiff) -> None:
    [widened] = result.widened_ports
    assert widened["target"] == WEB_SG_ARN
    assert widened["old_ports"] == ["443"]
    assert widened["new_ports"] == ["22", "443"]
    assert widened["added_ports"] == ["22"]
    assert widened["severity"] == "CRITICAL"  # SSH from the internet


def test_narrowed_rule_is_not_widened() -> None:
    diff = diff_snapshots(_graph(after=True), _graph())
    assert diff.widened_ports == []
    assert len(diff.changed_edges) == 1


@pytest.mark.parametrize(
    ("ranges", "minus", "expected"),
    [
        ([(0, 65535)], [(22, 22)], [(0, 21), (23, 65535)]),
        ([(20, 30)], [(0, 100)], []),
        ([(22, 22), (23, 25)], [], [(22, 25)]),
        ([(10, 20)], [(15, 30)], [(10, 14)]),
        ([(0, 65535)], [(0, 65534)], [(65535, 65535)]),
    ],
)
def test_subtract_ranges(ranges: list, minus: list, expected: list) -> None:
    assert _subtract_ranges(ranges, minus) == expected


# ─────────────────────────────────────────────────────────────────────
# Exposure
# ─────────────────────────────────────────────────────────────────────


def test_newly_exposed_with_cause_edges(result: SnapshotDiff) -> None:
    exposed = {e["key"]: e for e in result.newly_exposed}
    assert set(exposed) == {DB_ARN, DB_SG_ARN}
    db = exposed[DB_ARN]
    assert db["severity"] == "CRITICAL" and db["new_asset"] is False
    assert [(c["source"], c["target"], c["change"]) for c in db["cause_edges"]] == [
        ("0.0.0.0/0", DB_SG_ARN, "added")
    ]
    assert exposed[DB_SG_ARN]["severity"] == "LOW"
    assert result.no_longer_exposed == []


def test_cause_edges_include_changed_rules() -> None:
    old_assets, old_edges = _estate()
    new_assets, new_edges = _estate()
    db_sg = next(a for a in new_assets if a.arn == DB_SG_ARN)
    # The same rule (same endpoints), its CIDR widened to the internet
    new_edges[2] = _rule("10.0.0.0/8", db_sg.id, "5432", cidr="0.0.0.0/0")
    diff = diff_snapshots(
        GraphBuilder().build(old_assets, old_edges), GraphBuilder().build(new_assets, new_edges)
    )
    db = next(e for e in diff.newly_exposed if e["key"] == DB_ARN)
    assert [c["change"] for c in db["cause_edges"]] == ["changed"]
    assert db["cause_edges"][0]["cidr"] == "0.0.0.0/0"


def test_no_longer_exposed_is_the_reverse(result: SnapshotDiff) -> None:
    reverse = diff_snapshots(_graph(after=True), _graph())
    assert [e["key"] for e in reverse.no_longer_exposed] == sorted([DB_ARN, DB_SG_ARN])
    assert reverse.newly_exposed == []


def test_new_exposed_asset_is_flagged_new() -> None:
    assets, edges = _estate()
    extra = _asset("arn:aws:ec2:us-east-1:111111111111:instance/i-new", "new", AssetType.EC2)
    web_sg = next(a for a in assets if a.arn == WEB_SG_ARN)
    diff = diff_snapshots(
        GraphBuilder().build(*_estate()),
        GraphBuilder().build(assets + [extra], edges + [_attach(extra.id, web_sg.id)]),
    )
    [entry] = diff.newly_exposed
    assert entry["new_asset"] is True and entry["severity"] == "HIGH"
    assert [c["edge_type"] for c in entry["cause_edges"]] == ["ATTACHED_TO"]


def test_inputs_are_not_modified() -> None:
    old, new = _graph(), _graph(after=True)
    before = {n: dict(d) for n, d in new.nodes(data=True)}
    diff_snapshots(old, new)
    assert {n: dict(d) for n, d in new.nodes(data=True)} == before


# ─────────────────────────────────────────────────────────────────────
# Findings
# ─────────────────────────────────────────────────────────────────────


def _finding(arn: str, tool: str = "prowler", rule: str | None = "rule-1", **kw: Any) -> Finding:
    return Finding(
        resource_id=kw.pop("resource_id", "random-id"),
        resource_arn=arn,
        severity=kw.pop("severity", Severity.HIGH),
        title=kw.pop("title", "Finding"),
        description="d",
        source_tool=tool,
        source_finding_id=rule,
        **kw,
    )


def _scan(after: bool, findings: list[Finding]) -> ScanResult:
    assets, edges = _estate(after)
    return ScanResult(assets=assets, edges=edges, findings=findings)


def test_findings_new_and_resolved() -> None:
    reach_id = finding_id(RULE_SENSITIVE_EXPOSURE, DB_ARN)
    old = _scan(False, [_finding(BUCKET_ARN, rule="s3-1"), _finding(WEB_ARN, resource_id="a")])
    new = _scan(
        True,
        [
            _finding(WEB_ARN, resource_id="b"),  # same finding, new resource id
            _finding(
                DB_ARN,
                tool="cloudg-reachability",
                rule=None,
                id=reach_id,
                severity=Severity.CRITICAL,
            ),
            _finding(FN_ARN, rule="lambda-1", severity=Severity.LOW, is_suppressed=True),
        ],
    )
    diff = diff_snapshots(old, new)
    assert diff.findings_compared is True
    assert [f["key"] for f in diff.new_findings] == [
        f"id:{reach_id}",
        f"prowler|lambda-1|{FN_ARN}",
    ]
    assert [f["key"] for f in diff.resolved_findings] == [f"prowler|s3-1|{BUCKET_ARN}"]


def test_scanner_finding_without_arn_uses_the_resource_key() -> None:
    old_assets, old_edges = _estate()
    new_assets, new_edges = _estate()
    old_web = next(a for a in old_assets if a.arn == WEB_ARN)
    new_web = next(a for a in new_assets if a.arn == WEB_ARN)
    old = ScanResult(
        assets=old_assets,
        edges=old_edges,
        findings=[_finding(None, rule=None, title="T", resource_id=old_web.id)],
    )
    new = ScanResult(
        assets=new_assets,
        edges=new_edges,
        findings=[_finding(None, rule=None, title="T", resource_id=new_web.id)],
    )
    diff = diff_snapshots(old, new)
    assert diff.new_findings == [] and diff.resolved_findings == []


def test_findings_not_compared_without_findings_on_one_side() -> None:
    diff = diff_snapshots(_scan(False, [_finding(WEB_ARN)]), _graph(after=True))
    assert diff.findings_compared is False
    assert diff.new_findings == []


# ─────────────────────────────────────────────────────────────────────
# Regressions and output
# ─────────────────────────────────────────────────────────────────────


def test_regressions_by_threshold(result: SnapshotDiff) -> None:
    assert result.has_regressions()
    assert result.has_regressions("critical")
    assert result.has_regressions(Severity.CRITICAL)
    assert len(result.regressions("info")) == 3  # db, db-sg, widened web rule
    assert len(result.regressions("critical")) == 2
    assert not result.has_regressions("never")
    with pytest.raises(ValueError):
        result.has_regressions("severe")


def test_suppressed_new_findings_are_not_regressions() -> None:
    diff = SnapshotDiff(new_findings=[{"severity": "CRITICAL", "suppressed": True}])
    assert not diff.has_regressions()


def test_to_json_is_versioned_and_sorted(result: SnapshotDiff) -> None:
    doc = json.loads(result.to_json())
    keys = list(doc)
    assert keys[0] == "schema_version" and doc["schema_version"] == "1.0"
    assert keys[1:] == sorted(keys[1:])
    assert list(doc["newly_exposed"][0]) == sorted(doc["newly_exposed"][0])
    assert doc["summary"]["newly_exposed"] == 2
    assert DIFF_SCHEMA.version == "1.0"
    assert result.to_json() == result.to_json()  # deterministic


def test_to_markdown_summary(result: SnapshotDiff) -> None:
    text = result.to_markdown()
    assert text.startswith("## cloudg snapshot diff")
    assert "| newly exposed | 2 |" in text
    assert "### Newly exposed" in text and DB_ARN in text
    assert "### Widened ports" in text and "+22" in text
    assert "Findings were not compared" in text


# ─────────────────────────────────────────────────────────────────────
# Loading
# ─────────────────────────────────────────────────────────────────────


def _write_run(directory: Path, scan: ScanResult, graphml: bool = True) -> Path:
    from cloudg.renderers.json_export import JSONExporter

    builder = GraphBuilder()
    builder.build(scan.assets, scan.edges)
    JSONExporter(output_dir=str(directory)).export(scan, graph_json=builder.to_d3_json())
    if graphml:
        builder.save_graphml(directory / "topology.graphml")
    return directory


def test_run_directories(tmp_path: Path) -> None:
    old = _write_run(tmp_path / "old", _scan(False, [_finding(BUCKET_ARN)]))
    new = _write_run(tmp_path / "new", _scan(True, []))
    diff = diff_snapshots(old, new)
    assert diff.findings_compared
    assert [f["resource"] for f in diff.resolved_findings] == [BUCKET_ARN]
    assert {e["key"] for e in diff.newly_exposed} == {DB_ARN, DB_SG_ARN}
    assert diff.old_source.endswith("findings.json")


def test_graphml_against_findings_json_has_no_noise(tmp_path: Path) -> None:
    run = _write_run(tmp_path / "run", _scan(False, []))
    diff = diff_snapshots(run / "topology.graphml", run / "findings.json")
    assert diff.summary == dict.fromkeys(diff.summary, 0)


def test_graphml_files(tmp_path: Path) -> None:
    old = _write_run(tmp_path / "old", _scan(False, []))
    new = _write_run(tmp_path / "new", _scan(True, []))
    diff = diff_snapshots(old / "topology.graphml", new / "topology.graphml")
    assert {e["key"] for e in diff.newly_exposed} == {DB_ARN, DB_SG_ARN}
    assert diff.findings_compared is False


def test_inventory_map_directories_and_result(tmp_path: Path) -> None:
    from cloudg.inventory.mapper_result import InventoryResult

    old_assets, old_edges = _estate()
    new_assets, new_edges = _estate(after=True)
    InventoryResult(assets=old_assets, edges=old_edges).export(tmp_path / "old")
    InventoryResult(assets=new_assets, edges=new_edges).export(tmp_path / "new")
    from_dirs = diff_snapshots(tmp_path / "old", tmp_path / "new")
    assert from_dirs.old_source.endswith("inventory-map.json")
    loaded = InventoryResult.load(tmp_path / "new")
    from_result = diff_snapshots(tmp_path / "old", loaded)
    assert from_dirs.summary == from_result.summary
    assert from_result.new_source == "<InventoryResult>"


def test_inventory_graph_json_alone(tmp_path: Path) -> None:
    for name, after in (("old", False), ("new", True)):
        builder = GraphBuilder()
        builder.build(*_estate(after))
        (tmp_path / name).mkdir()
        (tmp_path / name / "inventory-graph.json").write_text(builder.to_json_str())
    diff = diff_snapshots(tmp_path / "old", tmp_path / "new")
    assert {e["key"] for e in diff.newly_exposed} == {DB_ARN, DB_SG_ARN}
    assert diff.changed_assets == []  # D3 nodes carry no tags


def test_collect_files_merged_without_schema_version(tmp_path: Path) -> None:
    for name, after in (("old", False), ("new", True)):
        assets, edges = _estate(after)
        directory = tmp_path / name
        directory.mkdir()
        half = len(assets) // 2
        for provider, part in (("aws", assets[:half]), ("gcp", assets[half:])):
            doc = {
                "assets": [a.model_dump(mode="json") for a in part],
                "edges": [e.model_dump(mode="json") for e in edges] if provider == "aws" else [],
            }
            (directory / f"inventory-{provider}.json").write_text(json.dumps(doc))
    diff = diff_snapshots(tmp_path / "old", tmp_path / "new")
    assert {e["key"] for e in diff.newly_exposed} == {DB_ARN, DB_SG_ARN}


def test_findings_json_without_assets_takes_graph_elsewhere(tmp_path: Path) -> None:
    from cloudg.inventory.mapper_result import InventoryResult

    InventoryResult(assets=_estate()[0], edges=_estate()[1]).export(tmp_path)
    raw = [_finding(WEB_ARN).model_dump(mode="json")]
    (tmp_path / "raw-findings.json").write_text(json.dumps(raw))
    snap = load_snapshot(tmp_path)
    assert snap.graph.number_of_nodes() > 0
    assert snap.findings is not None and len(snap.findings) == 1
    assert "raw-findings.json" in snap.source


def test_empty_directory_and_old_findings_json(tmp_path: Path) -> None:
    assert load_snapshot(tmp_path).graph.number_of_nodes() == 0
    builder = GraphBuilder()
    builder.build(*_estate())
    doc = {"assets": [], "findings": [], "graph": builder.to_d3_json()}  # no "edges" key
    path = tmp_path / "findings.json"
    path.write_text(json.dumps(doc))
    snap = load_snapshot(path)
    assert snap.graph.number_of_edges() == 4 and snap.findings == []


def test_unknown_entries_are_skipped(tmp_path: Path) -> None:
    assets, edges = _estate()
    doc = {
        "schema_version": "1.3",
        "assets": [a.model_dump(mode="json") for a in assets] + [{"name": "x", "asset_type": "?"}],
        "edges": [e.model_dump(mode="json") for e in edges],
    }
    path = tmp_path / "inventory-map.json"
    path.write_text(json.dumps(doc))
    assert load_snapshot(path).graph.number_of_nodes() == len(assets) + 2  # + CIDR placeholders


def test_load_errors(tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text('"just a string"')
    with pytest.raises(ValueError):
        load_snapshot(bad)
    other = tmp_path / "other.json"
    other.write_text('{"hello": 1}')
    with pytest.raises(ValueError):
        load_snapshot(other)
    with pytest.raises(TypeError):
        load_snapshot(42)


def test_snapshot_passthrough() -> None:
    snap = Snapshot(_graph(), [], "mine")
    assert load_snapshot(snap) is snap


def test_by_severity_orders_most_severe_first() -> None:
    items = [
        {"key": "b", "severity": "LOW"},
        {"key": "c", "severity": "CRITICAL"},
        {"key": "a", "severity": "LOW"},
    ]
    assert [i["key"] for i in by_severity(items)] == ["c", "a", "b"]
