"""Tests for the opt-in port-aware exposure walk (cloudg.graph.port_reachability)."""

from __future__ import annotations

import copy
import json
import random
import uuid
from collections import deque

import networkx as nx
import pytest

from cloudg.graph.builder import GraphBuilder
from cloudg.graph.port_reachability import (
    NON_WORKLOAD_TYPES,
    PORT_REACHABILITY_SOURCE_TOOL,
    RULE_SENSITIVE_PORT_REACHABLE,
    PortAwareReachability,
)
from cloudg.graph.ports import FILTER_RULE_EDGES
from cloudg.graph.portset import PORTED_PROTOCOL_NAMES, PortSet
from cloudg.graph.reachability import ReachabilityAnalyzer
from cloudg.identity.model import analysis_finding_id
from cloudg.schema.models import AssetType, CloudAsset, CloudProvider, EdgeType, NetworkEdge
from cloudg.schema.models import Severity
from tests import test_ontology, test_rag_export, test_reachability, test_terraform_export
from tests.mcp.fixtures import sample_estate

INTERNET = "0.0.0.0/0"
T = AssetType
E = EdgeType


def _arn(aid: str) -> str:
    return f"arn:aws:test:us-east-1:111111111111:{aid}"


def _asset(aid: str, asset_type: AssetType) -> CloudAsset:
    return CloudAsset(
        id=aid, name=aid, asset_type=asset_type, provider=CloudProvider.AWS, arn=_arn(aid)
    )


def _edge(source: str, target: str, edge_type: EdgeType, **kw) -> NetworkEdge:
    return NetworkEdge(source_id=source, target_id=target, edge_type=edge_type, **kw)


def _rule(source: str, target: str, ports: str, protocol: str = "TCP", **kw) -> NetworkEdge:
    kw.setdefault("cidr", INTERNET if source == INTERNET else None)
    return _edge(source, target, E.SECURITY_GROUP_RULE, port_range=ports, protocol=protocol, **kw)


def _graph(assets: list[CloudAsset], edges: list[NetworkEdge]) -> nx.DiGraph:
    builder = GraphBuilder()
    builder.build(assets, edges)
    return builder.graph


def _tier_a(assets: list[CloudAsset], edges: list[NetworkEdge]) -> PortAwareReachability:
    return PortAwareReachability(_graph(assets, edges))


def _tcp(*ports: int) -> PortSet:
    return PortSet.of("tcp", [(p, p) for p in ports])


# --- the walk ----------------------------------------------------------------


class TestPortPropagation:
    def test_rule_ports_reach_the_attached_resource(self):
        tier = _tier_a(
            [_asset("sg", T.SECURITY_GROUP), _asset("vm", T.EC2)],
            [_rule(INTERNET, "sg", "22,443"), _edge("vm", "sg", E.ATTACHED_TO)],
        )
        assert tier.compute() == {"sg": _tcp(22, 443), "vm": _tcp(22, 443)}
        assert tier.ports_of("vm") == _tcp(22, 443)
        assert tier.ports_of("nowhere").is_empty()

    def test_filters_in_a_chain_intersect(self):
        """Internet -> sg-web (0-1000) -> east-west rule sg-web -> sg-db (22, 5432)."""
        tier = _tier_a(
            [
                _asset("sg-web", T.SECURITY_GROUP),
                _asset("sg-db", T.SECURITY_GROUP),
                _asset("db", T.RDS_INSTANCE),
            ],
            [
                _rule(INTERNET, "sg-web", "0-1000"),
                _rule("sg-web", "sg-db", "22,5432"),
                _edge("db", "sg-db", E.ATTACHED_TO),
            ],
        )
        assert tier.ports_of("sg-web") == PortSet.of("tcp", [(0, 1000)])
        assert tier.ports_of("db") == _tcp(22)

    def test_merge_point_takes_the_union(self):
        tier = _tier_a(
            [
                _asset("sg-a", T.SECURITY_GROUP),
                _asset("sg-b", T.SECURITY_GROUP),
                _asset("vm", T.EC2),
            ],
            [
                _rule(INTERNET, "sg-a", "22"),
                _rule(INTERNET, "sg-b", "53", protocol="UDP"),
                _edge("vm", "sg-a", E.ATTACHED_TO),
                _edge("vm", "sg-b", E.ATTACHED_TO),
            ],
        )
        assert tier.ports_of("vm") == PortSet({"tcp": [(22, 22)], "udp": [(53, 53)]})

    def test_nacl_rules_narrow_too(self):
        tier = _tier_a(
            [_asset("nacl", T.NACL), _asset("subnet", T.SUBNET), _asset("vm", T.EC2)],
            [
                _edge(INTERNET, "nacl", E.NACL_RULE, cidr=INTERNET, port_range="80", protocol="6"),
                _edge("subnet", "nacl", E.ATTACHED_TO),
                _edge("subnet", "vm", E.CONTAINS),
            ],
        )
        assert tier.ports_of("vm") == _tcp(80)

    def test_hops_without_ports_pass_everything(self):
        tier = _tier_a(
            [_asset("pip", T.ELASTIC_IP), _asset("nic", T.NETWORK_INTERFACE), _asset("vm", T.EC2)],
            [
                _edge(INTERNET, "pip", E.INTERNET_EXPOSED, cidr=INTERNET),
                _edge("pip", "nic", E.ATTACHED_TO),
                _edge("nic", "vm", E.ATTACHED_TO),
            ],
        )
        assert tier.compute() == {n: PortSet.all() for n in ("pip", "nic", "vm")}

    def test_icmp_only_rule(self):
        tier = _tier_a(
            [_asset("sg", T.SECURITY_GROUP), _asset("vm", T.EC2)],
            [_rule(INTERNET, "sg", "8--1", protocol="ICMP"), _edge("vm", "sg", E.ATTACHED_TO)],
        )
        assert tier.ports_of("vm").to_json() == {"icmp": []}
        assert tier.findings() == []

    def test_all_traffic_rule(self):
        tier = _tier_a(
            [_asset("sg", T.SECURITY_GROUP), _asset("vm", T.EC2)],
            [_rule(INTERNET, "sg", "0-65535", protocol="ALL"), _edge("vm", "sg", E.ATTACHED_TO)],
        )
        assert tier.ports_of("vm") == PortSet.all()

    def test_unreadable_rule_narrows_nothing(self):
        tier = _tier_a(
            [_asset("sg", T.SECURITY_GROUP), _asset("vm", T.EC2)],
            [_rule(INTERNET, "sg", "-1"), _edge("vm", "sg", E.ATTACHED_TO)],
        )
        assert tier.ports_of("vm") == PortSet.all()

    def test_egress_rules_carry_nothing(self):
        tier = _tier_a(
            [_asset("sg", T.SECURITY_GROUP), _asset("vm", T.EC2)],
            [_rule("sg", INTERNET, "0-65535", cidr=INTERNET, direction="egress")],
        )
        assert tier.compute() == {}

    def test_disjoint_filters_stop_the_traffic(self):
        """Today's walk reports db; Tier A knows no port gets through both rules."""
        assets = [
            _asset("sg-web", T.SECURITY_GROUP),
            _asset("sg-db", T.SECURITY_GROUP),
            _asset("db", T.RDS_INSTANCE),
        ]
        edges = [
            _rule(INTERNET, "sg-web", "443"),
            _rule("sg-web", "sg-db", "5432"),
            _edge("db", "sg-db", E.ATTACHED_TO),
        ]
        assert "db" in ReachabilityAnalyzer(_graph(assets, edges)).find_internet_exposed()
        tier = _tier_a(assets, edges)
        assert tier.exposed_nodes() == {"sg-web"}
        assert tier.findings() == []

    def test_cycles_reach_a_fixpoint(self):
        tier = _tier_a(
            [_asset("vpc-a", T.VPC), _asset("vpc-b", T.VPC), _asset("subnet", T.SUBNET)],
            [
                _edge(INTERNET, "vpc-a", E.INTERNET_EXPOSED, cidr=INTERNET),
                _edge("vpc-a", "vpc-b", E.PEERING),
                _edge("vpc-b", "vpc-a", E.PEERING),
                _edge("vpc-b", "subnet", E.CONTAINS),
            ],
        )
        assert tier.exposed_nodes() == {"vpc-a", "vpc-b", "subnet"}

    @pytest.mark.parametrize("source", ["Internet", "*", "Any", "::/0"])
    def test_internet_service_tags_seed_the_walk(self, source):
        tier = _tier_a(
            [_asset("nsg", T.NSG), _asset("vm", T.VIRTUAL_MACHINE)],
            [
                _edge(source, "nsg", E.SECURITY_GROUP_RULE, cidr=source, port_range="3389"),
                _edge("vm", "nsg", E.ATTACHED_TO),
            ],
        )
        assert tier.ports_of("vm").ranges("tcp") == ((3389, 3389),)

    def test_private_sources_are_not_entry_points(self):
        tier = _tier_a(
            [_asset("sg", T.SECURITY_GROUP), _asset("vm", T.EC2)],
            [_rule("10.0.0.0/8", "sg", "22", cidr="10.0.0.0/8"), _edge("vm", "sg", E.ATTACHED_TO)],
        )
        assert tier.compute() == {}

    def test_graph_is_not_modified(self):
        graph = _graph(test_reachability._estate_assets(), test_reachability._estate_edges())
        nodes, edges = (
            copy.deepcopy(dict(graph.nodes(data=True))),
            copy.deepcopy(list(graph.edges(data=True))),
        )
        tier = PortAwareReachability(graph)
        tier.compute(), tier.rule_backed(), tier.findings(), tier.to_json()
        assert dict(graph.nodes(data=True)) == nodes
        assert list(graph.edges(data=True)) == edges

    def test_results_are_cached_copies(self):
        tier = _tier_a([_asset("sg", T.SECURITY_GROUP)], [_rule(INTERNET, "sg", "22")])
        first = tier.compute()
        first.clear()
        assert tier.compute() == {"sg": _tcp(22)}


class TestEstate:
    """The web / bastion / database estate of the existing reachability tests."""

    def setup_method(self):
        self.graph = _graph(test_reachability._estate_assets(), test_reachability._estate_edges())
        self.tier = PortAwareReachability(self.graph)

    def test_exposed_set_matches_todays_walk_here(self):
        assert self.tier.exposed_nodes() == ReachabilityAnalyzer(self.graph).find_internet_exposed()

    def test_rule_backed_ports(self):
        backed = self.tier.rule_backed()
        web = PortSet.of(None, [(443, 443)]) & PortSet.of("TCP,UDP,SCTP")
        assert backed["web-1"] == web
        assert backed["bastion"] == PortSet.of("TCP,UDP,SCTP", [(22, 22)])

    def test_only_the_bastion_has_a_sensitive_port(self):
        findings = self.tier.findings()
        assert [f.resource_id for f in findings] == ["bastion"]
        finding = findings[0]
        assert finding.severity == Severity.HIGH
        assert finding.source_tool == PORT_REACHABILITY_SOURCE_TOOL
        assert finding.source_finding_id == RULE_SENSITIVE_PORT_REACHABLE
        assert finding.id == analysis_finding_id(RULE_SENSITIVE_PORT_REACHABLE, _arn("bastion"))
        assert finding.resource_arn == _arn("bastion")
        assert "SSH (22)" in finding.title
        assert "sg-admin" in finding.evidence
        assert "SECURITY_GROUP_RULE 0.0.0.0/0 -> sg-admin" in finding.evidence

    def test_existing_findings_are_unchanged(self):
        def ids(graph):
            return [
                (f.id, f.title, f.severity, f.evidence)
                for f in ReachabilityAnalyzer(graph).generate_findings()
            ]

        fresh = _graph(test_reachability._estate_assets(), test_reachability._estate_edges())
        before = ids(fresh)
        self.tier.findings()
        assert ids(self.graph) == before
        assert not {f.id for f in self.tier.findings()} & {i for i, *_ in before}

    def test_paths(self):
        path = self.tier.path_to("web-1", "tcp", 443)
        assert [step[1] for step in path] == ["alb-web", "tg-web", "web-1"]
        ruled = self.tier.path_to("web-1", "TCP", 443, through_rule=True)
        assert [step[1] for step in ruled] == ["sg-web", "alb-web", "tg-web", "web-1"]
        assert ruled[1][3] is True  # ATTACHED_TO walked back from the group
        assert self.tier.path_to("bastion", "tcp", 443) is None
        assert self.tier.path_to("orders-db", "tcp", 5432) is None

    def test_to_json(self):
        out = self.tier.to_json()
        assert out["tier"] == "A"
        assert out["source_tool"] == PORT_REACHABILITY_SOURCE_TOOL
        ids = [n["id"] for n in out["nodes"]]
        assert ids == sorted(ids) == sorted(self.tier.exposed_nodes())
        bastion = next(n for n in out["nodes"] if n["id"] == "bastion")
        assert bastion == {
            "id": "bastion",
            "asset_key": _arn("bastion"),
            "name": "bastion",
            "asset_type": "EC2",
            "ports": {"tcp": ["22"], "udp": ["22"], "sctp": ["22"]},
            "summary": "tcp:22;udp:22;sctp:22",
        }
        assert json.loads(json.dumps(out)) == out


class TestFindings:
    def test_sensitive_data_store_is_critical(self):
        tier = _tier_a(
            [_asset("sg", T.SECURITY_GROUP), _asset("db", T.RDS_INSTANCE)],
            [_rule(INTERNET, "sg", "5432,3306"), _edge("db", "sg", E.ATTACHED_TO)],
        )
        (finding,) = tier.findings()
        assert finding.severity == Severity.CRITICAL
        assert "MySQL (3306), PostgreSQL (5432)" in finding.title
        assert "tcp/3306 (MySQL)" in finding.evidence
        assert "tcp/5432 (PostgreSQL)" in finding.evidence

    def test_no_finding_for_non_sensitive_ports(self):
        tier = _tier_a(
            [_asset("sg", T.SECURITY_GROUP), _asset("db", T.RDS_INSTANCE)],
            [_rule(INTERNET, "sg", "443"), _edge("db", "sg", E.ATTACHED_TO)],
        )
        assert tier.ports_of("db") == _tcp(443)
        assert tier.findings() == []

    def test_no_finding_without_a_rule_opening_the_port(self):
        """An exposure edge without ports says nothing about which ports are open."""
        tier = _tier_a(
            [_asset("vm", T.EC2)], [_edge(INTERNET, "vm", E.INTERNET_EXPOSED, cidr=INTERNET)]
        )
        assert tier.ports_of("vm") == PortSet.all()
        assert tier.rule_backed() == {}
        assert tier.findings() == []

    def test_gcp_style_firewall_edge_to_an_instance(self):
        tier = _tier_a(
            [_asset("vm", T.GCE_INSTANCE)],
            [_edge(INTERNET, "vm", E.SECURITY_GROUP_RULE, cidr=INTERNET, protocol="tcp")],
        )
        (finding,) = tier.findings()
        assert finding.resource_id == "vm"
        assert "SSH (22)" in finding.title and "MongoDB (27017)" in finding.title

    @pytest.mark.parametrize(
        "container",
        [T.SECURITY_GROUP, T.NSG, T.NACL, T.TARGET_GROUP, T.SUBNET, T.VPC, T.INTERNET_GATEWAY],
    )
    def test_non_workloads_get_no_finding(self, container):
        assert container in NON_WORKLOAD_TYPES
        tier = _tier_a([_asset("x", container)], [_rule(INTERNET, "x", "22")])
        assert tier.exposed_nodes() == {"x"}
        assert tier.findings() == []

    def test_interface_that_hands_on_is_reported_on_its_resource(self):
        tier = _tier_a(
            [_asset("nic", T.NETWORK_INTERFACE), _asset("vm", T.VIRTUAL_MACHINE)],
            [_rule(INTERNET, "nic", "22"), _edge("nic", "vm", E.ATTACHED_TO)],
        )
        assert [f.resource_id for f in tier.findings()] == ["vm"]

    def test_lone_interface_is_reported(self):
        tier = _tier_a([_asset("nic", T.NETWORK_INTERFACE)], [_rule(INTERNET, "nic", "22")])
        assert [f.resource_id for f in tier.findings()] == ["nic"]

    def test_external_and_unknown_nodes_get_no_finding(self):
        graph = nx.DiGraph()
        graph.add_node(INTERNET, name=INTERNET, is_external=True)
        graph.add_node("ext", name="ext", asset_type="EC2", is_external=True)
        graph.add_node("odd", name="odd", asset_type="NOT_A_TYPE")
        for target in ("ext", "odd"):
            graph.add_edge(
                INTERNET, target, edge_type="SECURITY_GROUP_RULE", cidr=INTERNET, port_range="22"
            )
        tier = PortAwareReachability(graph)
        assert tier.exposed_nodes() == {"ext", "odd"}
        assert tier.findings() == []

    def test_ids_survive_fresh_collector_ids(self):
        def scan() -> list[str]:
            sg, vm = uuid.uuid4().hex, uuid.uuid4().hex
            assets = [
                CloudAsset(id=sg, name="sg", asset_type=T.SECURITY_GROUP,
                           provider=CloudProvider.AWS, arn=_arn("sg")),
                CloudAsset(id=vm, name="vm", asset_type=T.EC2,
                           provider=CloudProvider.AWS, arn=_arn("vm")),
            ]  # fmt: skip
            edges = [_rule(INTERNET, sg, "22"), _edge(vm, sg, E.ATTACHED_TO)]
            return [f.id for f in _tier_a(assets, edges).findings()]

        first, second = scan(), scan()
        assert first == second == [analysis_finding_id(RULE_SENSITIVE_PORT_REACHABLE, _arn("vm"))]

    def test_findings_are_sorted_and_deterministic(self):
        assets = [_asset("sg", T.SECURITY_GROUP)] + [_asset(f"vm-{i}", T.EC2) for i in (3, 1, 2)]
        edges = [_rule(INTERNET, "sg", "22,3389")] + [
            _edge(f"vm-{i}", "sg", E.ATTACHED_TO) for i in (3, 1, 2)
        ]
        first = _tier_a(assets, edges).findings()
        second = _tier_a(assets, edges).findings()
        assert [f.resource_id for f in first] == ["vm-1", "vm-2", "vm-3"]
        assert [(f.id, f.evidence) for f in first] == [(f.id, f.evidence) for f in second]


# --- refinement: the exposed set is a subset of today's, on every fixture -----


def _fixture_graphs() -> dict[str, nx.DiGraph]:
    inventory = sample_estate.build_inventory()
    small_assets = [
        _asset("vpc-1", T.VPC),
        _asset("subnet-1", T.SUBNET),
        _asset("ec2-1", T.EC2),
    ]
    small_edges = [_edge("vpc-1", "subnet-1", E.CONTAINS), _edge("subnet-1", "ec2-1", E.CONTAINS)]
    return {
        "reachability-estate": _graph(
            test_reachability._estate_assets(), test_reachability._estate_edges()
        ),
        "ontology": _graph(test_ontology._make_assets(), test_ontology._make_edges()),
        "rag-export": _graph(test_rag_export._make_assets(), test_rag_export._make_edges()),
        "terraform-export": _graph(
            test_terraform_export._make_assets(), test_terraform_export._make_edges()
        ),
        "mcp-sample-estate": _graph(inventory.assets, inventory.edges),
        "small-estate": _graph(small_assets, small_edges),
    }


@pytest.mark.parametrize("name", sorted(_fixture_graphs()))
def test_fixture_exposure_is_a_subset_of_todays(name):
    graph = _fixture_graphs()[name]
    tier = PortAwareReachability(graph)
    exposed = tier.exposed_nodes()
    assert exposed <= ReachabilityAnalyzer(graph).find_internet_exposed()
    backed = tier.rule_backed()
    assert all(ports <= tier.ports_of(node) for node, ports in backed.items())
    assert {f.resource_id for f in tier.findings()} <= exposed


# --- randomized graphs against a brute-force single-port walk ------------------

_TYPES = [
    T.SECURITY_GROUP, T.NSG, T.NACL, T.TARGET_GROUP, T.SUBNET, T.VPC, T.EC2,
    T.RDS_INSTANCE, T.NETWORK_INTERFACE, T.ELASTIC_IP, T.LOAD_BALANCER, T.IAM_ROLE,
]  # fmt: skip
_EDGE_TYPES = [
    E.SECURITY_GROUP_RULE, E.NACL_RULE, E.SECURITY_GROUP_RULE, E.ATTACHED_TO, E.ATTACHED_TO,
    E.CONTAINS, E.ROUTE, E.PEERING, E.LOAD_BALANCER_TARGET, E.INTERNET_EXPOSED,
    E.GRANTS_ACCESS, E.INVOKES,
]  # fmt: skip
_PROTOCOLS = [None, "TCP", "tcp", "UDP", "ICMP", "ALL", "-1", "*", "6", "TCP,UDP", "41"]
_PORT_RANGES = [None, "", "22", "443", "0-65535", "20-30", "22,3389", "*", "8--1", "-1", "5432"]
_SOURCES = [INTERNET, "::/0", "Internet", "10.0.0.0/8"]
_PROBES = [
    ("tcp", 22), ("tcp", 25), ("tcp", 443), ("tcp", 5432), ("udp", 22), ("udp", 53),
    ("sctp", 3389), ("tcp", 60000),
]  # fmt: skip


def _random_edges(rng: random.Random, ids: list[str]) -> list[NetworkEdge]:
    edges = []
    for _ in range(rng.randint(len(ids), 3 * len(ids))):
        source = rng.choice(ids + _SOURCES)
        target = rng.choice(ids)
        cidr = source if source in _SOURCES else rng.choice([None, None, INTERNET, "Any"])
        edges.append(
            _edge(
                source,
                target,
                rng.choice(_EDGE_TYPES),
                protocol=rng.choice(_PROTOCOLS),
                port_range=rng.choice(_PORT_RANGES),
                cidr=cidr,
                direction=rng.choice(["ingress", "ingress", "egress"]),
                ports=rng.choice([[], [], [22], [8080, 443]]),
            )
        )
    return edges


def _random_graph(rng: random.Random, through_builder: bool) -> nx.DiGraph:
    ids = [f"n{i}" for i in range(rng.randint(2, 14))]
    assets = [_asset(i, rng.choice(_TYPES)) for i in ids]
    edges = _random_edges(rng, ids)
    if through_builder:
        return _graph(assets, edges)
    graph = nx.DiGraph()
    for asset in assets:
        graph.add_node(asset.id, name=asset.name, asset_type=asset.asset_type.value, arn=asset.arn)
    for e in edges:  # raw DiGraph: last edge on a pair wins, no merging
        graph.add_edge(
            e.source_id, e.target_id, edge_type=e.edge_type.value, protocol=e.protocol,
            port_range=e.port_range, cidr=e.cidr, direction=e.direction, ports=e.ports,
        )  # fmt: skip
    return graph


def _passes(data: dict, walked_back: bool, protocol: str, port: int) -> bool:
    """Brute-force hop test for one (protocol, port), written without the algebra."""
    if walked_back or data.get("edge_type") not in FILTER_RULE_EDGES:
        return True
    opened = PortSet.from_edge(data)
    return opened.is_empty() or opened.contains(protocol, port)


def _brute_force(graph: nx.DiGraph, protocol: str, port: int) -> tuple[set[str], set[str]]:
    """Nodes reached by one (protocol, port), and those reached across a rule."""
    analyzer = ReachabilityAnalyzer(graph)
    seen = {(n, False) for n in analyzer.internet_entry_points()}
    queue, reached = deque(seen), set()
    while queue:
        node, ruled = queue.popleft()
        for nxt, data, back in analyzer.flow_hops(node):
            if not _passes(data, back, protocol, port):
                continue
            is_rule = not back and data.get("edge_type") in FILTER_RULE_EDGES
            state = (nxt, ruled or is_rule)
            reached.add(state)
            if state not in seen:
                seen.add(state)
                queue.append(state)
    return {n for n, _ in reached}, {n for n, ruled in reached if ruled}


@pytest.mark.parametrize("through_builder", [True, False])
def test_randomized_graphs(through_builder):
    rng = random.Random(1213 + through_builder)
    for _ in range(150):
        graph = _random_graph(rng, through_builder)
        tier = PortAwareReachability(graph)
        exposure, backed = tier.compute(), tier.rule_backed()
        today = ReachabilityAnalyzer(graph).find_internet_exposed()
        assert tier.exposed_nodes() <= today
        assert all(not ports.is_empty() for ports in exposure.values())
        for protocol, port in _PROBES:
            reached, ruled = _brute_force(graph, protocol, port)
            assert {n for n, p in exposure.items() if p.contains(protocol, port)} == reached
            assert {n for n, p in backed.items() if p.contains(protocol, port)} == ruled
        for finding in tier.findings():
            assert finding.resource_id in today
            assert finding.source_tool == PORT_REACHABILITY_SOURCE_TOOL


def test_randomized_paths_are_valid():
    rng = random.Random(99)
    checked = 0
    for _ in range(80):
        graph = _random_graph(rng, True)
        tier = PortAwareReachability(graph)
        entries = ReachabilityAnalyzer(graph).internet_entry_points()
        for node, ports in sorted(tier.compute().items()):
            for protocol in PORTED_PROTOCOL_NAMES:
                for low, _high in ports.ranges(protocol)[:1]:
                    path = tier.path_to(node, protocol, low)
                    assert path is not None
                    if path:
                        assert path[0][0] in entries and path[-1][1] == node
                        assert all(a[1] == b[0] for a, b in zip(path, path[1:]))
                        assert all(_passes(s[2], s[3], protocol, low) for s in path)
                    checked += 1
    assert checked > 50
