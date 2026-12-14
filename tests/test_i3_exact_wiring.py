"""i3: `cloudg paths --exact`, the exact_reachability switch and the interface fix.

Covers the wiring of the provider-exact reachability (Tier B) into the
engine, `cloudg paths`, `cloudg run` / `cloudg map` and config.yaml, the
default-off guarantee (no new file, no new key, no new finding unless asked
for), and the interface rule shared by CLOUDG-NET-001 and CLOUDG-NET-002:
an ATTACHED_TO edge to a traffic filter does not hand traffic on.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import networkx as nx
import pytest
from click.testing import CliRunner

from cloudg.cli import cli
from cloudg.cli_paths import (
    ATTACK_PATHS_FILE,
    PATHS_FINDINGS_FILE,
    REACHABILITY_EXACT_FILE,
    AnalysisPlan,
    analyse,
    apply_analysis_flags,
    plan_from_config,
    write_configured_analysis,
)
from cloudg.collectors.aws import _sg_ingress_edges
from cloudg.config import AnalysisConfig, CloudGConfig, load_config
from cloudg.graph import port_reachability as tier_a_module
from cloudg.graph.builder import GraphBuilder
from cloudg.graph.exact_reachability import ExactReachability
from cloudg.graph.port_reachability import (
    FILTER_ATTACHMENT_TYPES,
    PortAwareReachability,
    hands_traffic_on,
)
from cloudg.identity import engine
from cloudg.schema.models import AssetType, CloudAsset, CloudProvider, EdgeType, NetworkEdge
from cloudg.schema.versioning import OUTPUT_SCHEMA
from tests.test_i1_estates import COLLECTED_AT, write_inventory
from tests.test_w10_exact_aws import INTERNET, WEB, entry, nacl_asset, open_nacl, sg_asset, vm_asset

NET_001 = "CLOUDG-NET-001"
NET_002 = "CLOUDG-NET-002"


def invoke(*args: str) -> Any:
    return CliRunner().invoke(cli, list(args), catch_exceptions=False)


def _load(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text())


def _rules(directory: Path) -> list[str]:
    return [f["source_finding_id"] for f in _load(directory / PATHS_FINDINGS_FILE)["findings"]]


def _fixed(assets: list[CloudAsset]) -> list[CloudAsset]:
    return [a.model_copy(update={"collected_at": COLLECTED_AT}) for a in assets]


def web_estate(entries: list[dict] | None = None) -> tuple[list[CloudAsset], list[NetworkEdge]]:
    """One EC2 behind sg-1 (SSH and HTTPS from anywhere) in subnet-1 behind acl-1."""
    entries = open_nacl() if entries is None else entries
    assets = _fixed([sg_asset("sg-1", WEB), vm_asset(["sg-1"]), nacl_asset(entries)])
    edges = _sg_ingress_edges("sg-1", WEB) + [
        NetworkEdge(
            source_id="vm",
            target_id="sg-1",
            edge_type=EdgeType.ATTACHED_TO,
            relationship="PROTECTED_BY_SG",
        )
    ]
    return assets, edges


def _graph(assets: list[CloudAsset], edges: list[NetworkEdge]) -> nx.DiGraph:
    return GraphBuilder(max_nodes_warn=0).build(list(assets), list(edges))


def _estate_dir(tmp_path: Path, entries: list[dict] | None = None) -> Path:
    assets, edges = web_estate(entries)
    write_inventory(tmp_path / "estate", assets, edges, "inventory-map.json")
    return tmp_path / "estate"


# ── the interface rule (item 2) ──


def _bare(aid: str, asset_type: AssetType, provider: CloudProvider = CloudProvider.AWS):
    return CloudAsset(id=aid, name=aid, asset_type=asset_type, provider=provider)


def _attached(source: str, target: str) -> NetworkEdge:
    return NetworkEdge(source_id=source, target_id=target, edge_type=EdgeType.ATTACHED_TO)


class TestHandsTrafficOn:
    @pytest.mark.parametrize("filter_type", sorted(FILTER_ATTACHMENT_TYPES, key=str))
    def test_attachment_to_a_filter_hands_nothing_on(self, filter_type):
        graph = _graph(
            [_bare("eni", AssetType.NETWORK_INTERFACE), _bare("f", filter_type)],
            [_attached("eni", "f")],
        )
        assert hands_traffic_on(graph, "eni") is False

    @pytest.mark.parametrize("target_type", [AssetType.EC2, AssetType.LOAD_BALANCER])
    def test_attachment_to_a_resource_hands_traffic_on(self, target_type):
        graph = _graph(
            [
                _bare("eni", AssetType.NETWORK_INTERFACE),
                _bare("sg", AssetType.SECURITY_GROUP),
                _bare("res", target_type),
            ],
            [_attached("eni", "sg"), _attached("eni", "res")],
        )
        assert hands_traffic_on(graph, "eni") is True

    def test_uncollected_target_and_other_edges_do_not_count(self):
        graph = _graph(
            [_bare("eni", AssetType.NETWORK_INTERFACE), _bare("vm", AssetType.EC2)],
            [
                _attached("eni", "i-not-collected"),
                NetworkEdge(source_id="eni", target_id="vm", edge_type=EdgeType.REFERENCES),
            ],
        )
        assert hands_traffic_on(graph, "eni") is False

    def test_filter_types_are_the_rule_containers_and_firewalls(self):
        assert FILTER_ATTACHMENT_TYPES == {
            AssetType.SECURITY_GROUP,
            AssetType.NSG,
            AssetType.NACL,
            AssetType.NETWORK_FIREWALL,
        }


def _eni_estate(*, with_instance: bool) -> tuple[nx.DiGraph, list[CloudAsset]]:
    """An AWS ENI behind its own security group, optionally attached to an EC2."""
    eni = vm_asset(["sg-1"], aid="eni").model_copy(
        update={"asset_type": AssetType.NETWORK_INTERFACE}
    )
    assets = [sg_asset("sg-1", WEB), eni, nacl_asset(open_nacl())]
    edges = _sg_ingress_edges("sg-1", WEB) + [_attached("eni", "sg-1")]
    if with_instance:
        assets.append(vm_asset(["sg-1"]))
        edges.append(_attached("eni", "vm"))
    return _graph(assets, edges), assets


class TestInterfaceFindings:
    def test_eni_on_its_own_gets_both_findings(self):
        graph, assets = _eni_estate(with_instance=False)
        tier_a = PortAwareReachability(graph)
        exact = ExactReachability(graph, assets=assets, tier_a=tier_a)
        assert [(f.resource_id, f.source_finding_id) for f in tier_a.findings()] == [
            ("eni", NET_001)
        ]
        assert [(f.resource_id, f.source_finding_id) for f in exact.findings()] == [
            ("eni", NET_002)
        ]

    def test_eni_attached_to_an_instance_is_reported_on_the_instance(self):
        graph, assets = _eni_estate(with_instance=True)
        tier_a = PortAwareReachability(graph)
        exact = ExactReachability(graph, assets=assets, tier_a=tier_a)
        assert [f.resource_id for f in tier_a.findings()] == ["vm"]
        assert [f.resource_id for f in exact.findings()] == ["vm"]

    def test_azure_nic_hands_on_to_its_vm_not_to_its_nsg(self):
        assets = [
            _bare("nic", AssetType.NETWORK_INTERFACE, CloudProvider.AZURE),
            _bare("nsg", AssetType.NSG, CloudProvider.AZURE),
            _bare("vm", AssetType.VIRTUAL_MACHINE, CloudProvider.AZURE),
        ]
        rule = NetworkEdge(
            source_id=INTERNET,
            target_id="nsg",
            edge_type=EdgeType.SECURITY_GROUP_RULE,
            port_range="3389",
            protocol="TCP",
            cidr=INTERNET,
        )
        lone = PortAwareReachability(_graph(assets[:2], [rule, _attached("nic", "nsg")]))
        assert [f.resource_id for f in lone.findings()] == ["nic"]
        both = _graph(assets, [rule, _attached("nic", "nsg"), _attached("nic", "vm")])
        assert [f.resource_id for f in PortAwareReachability(both).findings()] == ["vm"]

    def test_exact_findings_stay_within_tier_a_findings(self):
        for with_instance in (False, True):
            graph, assets = _eni_estate(with_instance=with_instance)
            exact_ids = {f.resource_id for f in ExactReachability(graph, assets=assets).findings()}
            tier_a_ids = {f.resource_id for f in PortAwareReachability(graph).findings()}
            assert exact_ids and exact_ids <= tier_a_ids


# ── ExactReachability reusing Tier A ──


class TestTierAReuse:
    def test_reused_walk_gives_the_same_answer(self):
        assets, edges = web_estate()
        graph = _graph(assets, edges)
        tier_a = PortAwareReachability(graph)
        reused = ExactReachability(graph, assets=assets, tier_a=tier_a)
        assert reused.tier_a() is tier_a
        assert reused.to_json() == ExactReachability(graph, assets=assets).to_json()

    def test_walk_over_another_graph_is_refused(self):
        assets, edges = web_estate()
        with pytest.raises(ValueError, match="same graph"):
            ExactReachability(
                _graph(assets, edges),
                assets=assets,
                tier_a=PortAwareReachability(_graph(assets, edges)),
            )

    def test_tier_a_exposes_its_graph(self):
        graph = nx.DiGraph()
        assert PortAwareReachability(graph).graph is graph

    def test_analyse_runs_the_walk_once(self, monkeypatch):
        built: list[Any] = []
        original = tier_a_module.PortAwareReachability.__init__

        def counting(self, graph):
            built.append(graph)
            original(self, graph)

        monkeypatch.setattr(tier_a_module.PortAwareReachability, "__init__", counting)
        assets, edges = web_estate()
        plan = AnalysisPlan(identity=False, attack_paths=False, exact=True)
        out = analyse(assets, edges, _graph(assets, edges), plan)
        assert len(built) == 1
        assert out.ports is not None and out.exact is not None


# ── engine ──


class TestEngine:
    def test_run_exact_reachability_counts_and_findings(self):
        assets, edges = web_estate()
        graph = _graph(assets, edges)
        ports = engine.run_port_reachability(graph)
        assert isinstance(ports.tier, PortAwareReachability)
        result = engine.run_exact_reachability(graph, assets, tier_a=ports.tier)
        counts = result.counts()
        assert counts["definite_nodes"] == 1
        assert counts["nodes"] == counts["exact"] + counts["approximate"] + counts["unmodelled"]
        assert [(f.resource_id, f.source_finding_id) for f in result.findings] == [("vm", NET_002)]
        doc = result.to_json()
        assert doc["counts"] == counts
        assert list(doc) == sorted(doc)

    def test_port_result_tier_is_left_out_of_comparison(self):
        graph = _graph(*web_estate())
        first = engine.run_port_reachability(graph)
        second = engine.run_port_reachability(graph)
        twin = engine.PortReachabilityResult(first.exposure, first.findings, tier=second.tier)
        assert twin == first and twin.tier is not first.tier
        assert "tier=" not in repr(first)

    def test_deny_rule_removes_the_finding(self):
        entries = [entry(90, "deny", protocol="6", ports=(22, 22))] + open_nacl()
        assets, edges = web_estate(entries)
        result = engine.run_exact_reachability(_graph(assets, edges), assets)
        assert result.findings == []
        vm = next(n for n in result.exposure["nodes"] if n["id"] == "vm")
        assert vm["blocked"] == {"tcp": ["22"]}


# ── the plan ──


class TestPlan:
    def test_parameters_without_exact_are_unchanged(self):
        params = AnalysisPlan(ports=True).parameters()
        assert "exact" not in params
        assert params["ports"] is True
        assert AnalysisPlan().parameters()["ports"] is False

    def test_exact_implies_the_port_walk(self):
        plan = AnalysisPlan(exact=True)
        assert plan.port_walk
        params = plan.parameters()
        assert params["exact"] is True and params["ports"] is True

    def test_documents_without_exact_have_no_new_file(self):
        assets, edges = web_estate()
        out = analyse(assets, edges, _graph(assets, edges), AnalysisPlan(ports=True))
        assert out.exact is None
        assert REACHABILITY_EXACT_FILE not in out.documents()
        assert NET_002 not in {f.source_finding_id for f in out.findings}

    def test_documents_with_exact(self):
        assets, edges = web_estate()
        plan = AnalysisPlan(identity=False, attack_paths=False, exact=True)
        docs = analyse(assets, edges, _graph(assets, edges), plan).documents()
        assert set(docs) == {ATTACK_PATHS_FILE, PATHS_FINDINGS_FILE, REACHABILITY_EXACT_FILE}
        exact = docs[REACHABILITY_EXACT_FILE]
        assert next(iter(exact)) == OUTPUT_SCHEMA.key
        assert {"counts", "nodes", "source_tool", "tier"} <= set(exact)
        rules = {f["source_finding_id"] for f in docs[PATHS_FINDINGS_FILE]["findings"]}
        assert {NET_001, NET_002} <= rules


# ── cloudg paths --exact ──


class TestPathsCommand:
    def test_exact_writes_the_file_and_findings(self, tmp_path):
        directory = _estate_dir(tmp_path)
        result = invoke("paths", "-i", str(directory), "--exact")
        assert result.exit_code == 0, result.output
        doc = _load(directory / REACHABILITY_EXACT_FILE)
        assert next(iter(doc)) == "schema_version"
        assert list(doc)[1:] == sorted(list(doc)[1:])
        ids = [n["id"] for n in doc["nodes"]]
        assert ids == sorted(ids)
        vm = next(n for n in doc["nodes"] if n["id"] == "vm")
        assert vm["status"] == "exact"
        assert vm["definite"] == {"tcp": ["22", "443"]}
        assert {NET_001, NET_002} <= set(_rules(directory))
        paths_doc = _load(directory / ATTACK_PATHS_FILE)
        assert paths_doc["parameters"]["exact"] is True
        assert paths_doc["parameters"]["ports"] is True
        assert "port_reachability" in paths_doc

    def test_without_exact_nothing_new_is_written(self, tmp_path):
        directory = _estate_dir(tmp_path)
        assert invoke("paths", "-i", str(directory), "--ports").exit_code == 0
        assert not (directory / REACHABILITY_EXACT_FILE).exists()
        assert "exact" not in _load(directory / ATTACK_PATHS_FILE)["parameters"]
        assert NET_002 not in _rules(directory)

    def test_two_runs_write_the_same_exact_file(self, tmp_path):
        directory = _estate_dir(tmp_path)
        first, second = tmp_path / "one", tmp_path / "two"
        for out in (first, second):
            assert invoke("paths", "-i", str(directory), "-o", str(out), "--exact").exit_code == 0
        for name in (REACHABILITY_EXACT_FILE, ATTACK_PATHS_FILE):
            assert (first / name).read_bytes() == (second / name).read_bytes()

    def test_denied_port_gives_no_exact_finding(self, tmp_path):
        entries = [entry(90, "deny", protocol="6", ports=(22, 22))] + open_nacl()
        directory = _estate_dir(tmp_path, entries)
        assert invoke("paths", "-i", str(directory), "--exact").exit_code == 0
        findings = _load(directory / PATHS_FINDINGS_FILE)["findings"]
        exact = [f for f in findings if f["source_finding_id"] == NET_002]
        assert exact == []  # 443 is open but not sensitive; 22 is denied
        assert NET_001 in _rules(directory)  # Tier A still sees the allow rule

    def test_json_summary_counts_exact(self, tmp_path):
        directory = _estate_dir(tmp_path)
        result = CliRunner().invoke(cli, ["paths", "-i", str(directory), "--exact", "--json"])
        assert result.exit_code == 0, result.output
        start = result.stdout.index("{")
        summary = json.loads(result.stdout[start:])["summary"]
        assert summary["exact_findings"] == 1
        assert summary["exact_definite_nodes"] == 1

    def test_exact_is_in_the_help(self):
        assert "--exact" in invoke("paths", "--help").output


# ── config and run / map ──


class TestConfig:
    def test_default_is_off(self):
        assert AnalysisConfig().exact_reachability is False
        assert not AnalysisConfig().enabled
        shipped = load_config(Path(__file__).resolve().parents[1] / "config.yaml")
        assert shipped.analysis.exact_reachability is False

    def test_switch_alone_enables_the_hook_and_the_port_walk(self):
        analysis = AnalysisConfig(exact_reachability=True)
        assert analysis.enabled
        plan = plan_from_config(analysis)
        assert plan.exact and plan.port_walk and not plan.ports

    def test_flag_overrides_config(self):
        cfg = CloudGConfig()
        apply_analysis_flags(cfg, {"exact_reachability": True})
        assert cfg.analysis.exact_reachability is True
        apply_analysis_flags(cfg, {"exact_reachability": None})
        assert cfg.analysis.exact_reachability is True
        apply_analysis_flags(cfg, {"exact_reachability": False})
        assert cfg.analysis.exact_reachability is False

    def test_hook_writes_the_exact_file(self, tmp_path):
        assets, edges = web_estate()
        cfg = CloudGConfig(analysis=AnalysisConfig(exact_reachability=True))
        written = write_configured_analysis(cfg, assets, edges, tmp_path)
        assert written is not None
        assert set(written) == {ATTACK_PATHS_FILE, PATHS_FINDINGS_FILE, REACHABILITY_EXACT_FILE}
        assert NET_002 in _rules(tmp_path)

    @pytest.mark.parametrize("command", ["run", "map"])
    def test_run_and_map_have_the_flag(self, command):
        output = invoke(command, "--help").output
        assert "--exact-reachability" in output and "--no-exact-reachability" in output


class _FakeMapper:
    def __init__(self, cfg, tagging_sweep=None):
        self.cfg = cfg

    def map_inventory_sync(self):
        from cloudg.inventory import InventoryResult

        assets, edges = web_estate()
        return InventoryResult(
            assets=assets, edges=edges, providers=["aws"], regions={"aws": ["us-east-1"]}
        )


@pytest.fixture
def fake_mapper(monkeypatch):
    import cloudg.inventory

    monkeypatch.setattr(cloudg.inventory, "InventoryMapper", _FakeMapper)


def test_map_flag_writes_the_same_file_as_paths(tmp_path, fake_mapper):
    off, on = tmp_path / "off", tmp_path / "on"
    assert invoke("map", "-o", str(off)).exit_code == 0
    assert not (off / REACHABILITY_EXACT_FILE).exists()
    result = invoke("map", "-o", str(on), "--exact-reachability")
    assert result.exit_code == 0, result.output
    added = {p.name for p in on.iterdir()} - {p.name for p in off.iterdir()}
    assert added == {ATTACK_PATHS_FILE, PATHS_FINDINGS_FILE, REACHABILITY_EXACT_FILE}
    again = tmp_path / "again"
    exit_code = invoke("paths", "-i", str(on), "-o", str(again), "--exact", "-k", "0").exit_code
    assert exit_code == 0
    assert (again / REACHABILITY_EXACT_FILE).read_bytes() == (
        on / REACHABILITY_EXACT_FILE
    ).read_bytes()
