"""ExactReachability as a whole: refinement of Tier A, output and CLOUDG-NET-002."""

from __future__ import annotations

import copy
import json

import pytest

from cloudg.graph.builder import GraphBuilder
from cloudg.graph.exact_reachability import (
    EXACT_REACHABILITY_SOURCE_TOOL,
    RULE_EXACT_SENSITIVE_PORT_REACHABLE,
    STATUS_EXACT,
    STATUS_UNMODELLED,
    ExactReachability,
)
from cloudg.graph.port_reachability import PortAwareReachability
from cloudg.graph.portset import PortSet
from cloudg.identity.model import analysis_finding_id
from cloudg.schema.models import AssetType, EdgeType, NetworkEdge, Severity
from tests import test_ontology, test_rag_export, test_reachability, test_terraform_export
from tests.mcp.fixtures import sample_estate
from tests.test_w10_exact_aws import (
    INTERNET,
    WEB,
    entry,
    estate,
    exact,
    open_nacl,
    perm,
    vm_asset,
)


def _tcp(*ports: int) -> PortSet:
    return PortSet.of("tcp", [(p, p) for p in ports])


class TestRefinement:
    def test_without_assets_every_node_is_unmodelled(self):
        graph, _assets = estate(WEB, open_nacl())
        tier = ExactReachability(graph)
        results = tier.compute()
        assert set(results) == set(PortAwareReachability(graph).compute())
        for result in results.values():
            assert result.status == STATUS_UNMODELLED
            assert result.definite.is_empty()
            assert result.possible == result.tier_a
        assert tier.exposed_nodes() == set()
        assert tier.findings() == []

    def test_rule_containers_keep_tier_a_as_possible(self):
        tier = exact(WEB, open_nacl())
        assert tier.node("sg-1").status == STATUS_UNMODELLED
        assert tier.possible("sg-1") == _tcp(22, 443)

    def test_unreached_nodes_have_no_answer(self):
        tier = exact(WEB, open_nacl())
        assert tier.node("acl-1") is None
        assert tier.definite("acl-1").is_empty()
        assert tier.decision("vm", "tcp", 8080) is None
        assert tier.rule_chain("vm", "udp", 53) == []

    def test_graph_and_assets_are_not_modified(self):
        graph, assets = estate(WEB, open_nacl())
        before_graph = copy.deepcopy(dict(graph.nodes(data=True))), list(graph.edges(data=True))
        before_assets = [a.model_dump() for a in assets]
        tier = ExactReachability(graph, assets=assets)
        tier.to_json()
        tier.findings()
        assert (dict(graph.nodes(data=True)), list(graph.edges(data=True))) == before_graph
        assert [a.model_dump() for a in assets] == before_assets

    def test_nodes_found_by_arn_when_ids_differ(self):
        graph, assets = estate(WEB, open_nacl())
        renamed = [a.model_copy(update={"id": f"other-{a.id}"}) for a in assets]
        tier = ExactReachability(graph, assets=renamed)
        assert tier.definite("vm") == _tcp(22, 443)


def _fixture_graphs():
    inventory = sample_estate.build_inventory()
    sets = {
        "reachability-estate": (
            test_reachability._estate_assets(),
            test_reachability._estate_edges(),
        ),
        "ontology": (test_ontology._make_assets(), test_ontology._make_edges()),
        "rag-export": (test_rag_export._make_assets(), test_rag_export._make_edges()),
        "terraform-export": (
            test_terraform_export._make_assets(),
            test_terraform_export._make_edges(),
        ),
        "mcp-sample-estate": (inventory.assets, inventory.edges),
    }
    return sets


@pytest.mark.parametrize("name", sorted(_fixture_graphs()))
def test_fixture_estates_refine_tier_a(name):
    assets, edges = _fixture_graphs()[name]
    builder = GraphBuilder()
    builder.build(list(assets), list(edges))
    tier = ExactReachability(builder.graph, assets=assets)
    tier_a = PortAwareReachability(builder.graph)
    for node, result in tier.compute().items():
        assert result.definite <= tier_a.ports_of(node)
        assert (result.definite | result.possible | result.blocked) == tier_a.ports_of(node)
    assert {f.resource_id for f in tier.findings()} <= tier.exposed_nodes()
    json.dumps(tier.to_json())


class TestOutput:
    def test_json_is_sorted_stable_and_serialisable(self):
        first = exact(WEB, [entry(90, "deny", protocol="6", ports=(22, 22))] + open_nacl())
        second = exact(WEB, [entry(90, "deny", protocol="6", ports=(22, 22))] + open_nacl())
        data = first.to_json()
        assert json.dumps(data, sort_keys=True) == json.dumps(second.to_json(), sort_keys=True)
        assert data["tier"] == "B"
        assert data["source_tool"] == EXACT_REACHABILITY_SOURCE_TOOL
        ids = [n["id"] for n in data["nodes"]]
        assert ids == sorted(ids)
        vm = next(n for n in data["nodes"] if n["id"] == "vm")
        assert vm["status"] == STATUS_EXACT
        assert vm["definite"] == {"tcp": ["443"]}
        assert vm["blocked"] == {"tcp": ["22"]}
        assert vm["summary"] == {"definite": "tcp:443", "possible": "", "blocked": "tcp:22"}
        blocked = vm["decisions"]["blocked"][0]
        assert blocked["chain"][0]["filter"] == "nacl-inbound"
        assert blocked["chain"][0]["rule"] == "90"
        assert vm["asset_key"].endswith("instance/vm")


class TestFindings:
    def test_definite_sensitive_port_gives_one_high_finding(self):
        tier = exact(WEB, open_nacl())
        findings = tier.findings()
        assert len(findings) == 1
        finding = findings[0]
        assert finding.resource_id == "vm"
        assert finding.severity == Severity.HIGH
        assert finding.source_tool == EXACT_REACHABILITY_SOURCE_TOOL
        assert finding.source_finding_id == RULE_EXACT_SENSITIVE_PORT_REACHABLE
        assert finding.id == analysis_finding_id(
            RULE_EXACT_SENSITIVE_PORT_REACHABLE, "arn:aws:ec2:us-east-1:111111111111:instance/vm"
        )
        assert "SSH (22)" in finding.title
        assert "after rule order and deny rules" in finding.title
        assert finding.evidence.startswith("tcp/22 (SSH): nacl-inbound acl-1 rule 100 allow")
        assert "security-group sg-1 rule inbound allow" in finding.evidence

    def test_denied_port_gives_no_finding(self):
        entries = [entry(90, "deny", protocol="6", ports=(22, 22))] + open_nacl()
        assert exact(WEB, entries).findings() == []

    def test_possible_port_gives_no_finding(self):
        assert exact(WEB, None).findings() == []

    def test_sensitive_data_store_is_critical(self):
        db = vm_asset(["sg-1"], aid="db").model_copy(update={"asset_type": AssetType.RDS_INSTANCE})
        tier = exact([perm("tcp", 5432, 5432, INTERNET)], open_nacl(), vm=db)
        (finding,) = tier.findings()
        assert finding.severity == Severity.CRITICAL
        assert "PostgreSQL (5432)" in finding.title

    def test_interface_attached_only_to_its_group_is_reported(self):
        """An ENI's ATTACHED_TO edge to its own security group hands nothing on."""
        eni = vm_asset(["sg-1"], aid="eni").model_copy(
            update={"asset_type": AssetType.NETWORK_INTERFACE}
        )
        graph, assets = estate(WEB, open_nacl(), vm=eni)
        tier = ExactReachability(graph, assets=assets)
        assert tier.definite("eni") == _tcp(22, 443)
        assert [f.resource_id for f in tier.findings()] == ["eni"]
        assert [f.resource_id for f in PortAwareReachability(graph).findings()] == ["eni"]

    def test_findings_are_a_subset_of_tier_a_findings(self):
        graph, assets = estate(WEB, [entry(90, "deny", protocol="6", ports=(22, 22))] + open_nacl())
        exact_ids = {f.resource_id for f in ExactReachability(graph, assets=assets).findings()}
        tier_a_ids = {f.resource_id for f in PortAwareReachability(graph).findings()}
        assert exact_ids <= tier_a_ids


def test_unknown_edges_do_not_break_the_walk():
    graph, assets = estate(WEB, open_nacl())
    graph.add_edge(
        "vm",
        "elsewhere",
        **NetworkEdge(
            source_id="vm", target_id="elsewhere", edge_type=EdgeType.REFERENCES
        ).model_dump(mode="json"),
    )
    assert ExactReachability(graph, assets=assets).definite("vm") == _tcp(22, 443)
