"""Tests for the opt-in ranked attack-path engine (cloudg.graph.attack_paths)."""

from __future__ import annotations

import copy
import json
import math
import random
import time

import networkx as nx
import pytest

from cloudg.graph import attack_paths as ap
from cloudg.graph.builder import GraphBuilder
from cloudg.graph.reachability import network_flow_graph
from cloudg.identity.model import (
    CONFIDENCE_CONDITIONAL,
    PATHS_SOURCE_TOOL,
    IdentityEdge,
    IdentityEdgeKind,
    IdentityGraph,
)
from cloudg.schema.models import AssetType, CloudAsset, CloudProvider, EdgeType, NetworkEdge

INTERNET = "0.0.0.0/0"
T = AssetType
E = EdgeType
K = IdentityEdgeKind


def _arn(aid: str) -> str:
    return f"arn:aws:test:us-east-1:111111111111:{aid}"


def _asset(aid: str, asset_type: AssetType, **kw) -> CloudAsset:
    return CloudAsset(
        id=aid, name=aid, asset_type=asset_type, provider=CloudProvider.AWS, arn=_arn(aid), **kw
    )


def _edge(source: str, target: str, edge_type: EdgeType, **kw) -> NetworkEdge:
    return NetworkEdge(source_id=source, target_id=target, edge_type=edge_type, **kw)


def _estate_assets() -> list[CloudAsset]:
    return [
        _asset("acct", T.CLOUD_ACCOUNT),
        _asset("vpc", T.VPC),
        _asset("subnet", T.SUBNET),
        _asset("sg-web", T.SECURITY_GROUP),
        _asset("sg-admin", T.SECURITY_GROUP),
        _asset("alb", T.LOAD_BALANCER),
        _asset("tg", T.TARGET_GROUP),
        _asset("web-1", T.EC2),
        _asset("bastion", T.EC2),
        _asset("orders-db", T.RDS_INSTANCE),
        _asset("app-role", T.IAM_ROLE),
        _asset("ops-role", T.IAM_ROLE),
        _asset("secrets", T.SECRET),
        _asset("repo", T.CONTAINER_REGISTRY),
        _asset("task", T.TASK_DEFINITION),
        _asset("dev-user", T.IAM_USER),
        _asset("dev-key", T.ACCESS_KEY),
        _asset("logs", T.LOG_GROUP),
        _asset("reports", T.S3_BUCKET, tags={ap.CROWN_JEWEL_TAG: "true"}),
    ]


def _estate_edges() -> list[NetworkEdge]:
    return [
        _edge("acct", "vpc", E.CONTAINS),
        _edge("vpc", "subnet", E.CONTAINS),
        _edge("subnet", "web-1", E.CONTAINS),
        _edge(INTERNET, "sg-web", E.SECURITY_GROUP_RULE, cidr=INTERNET, port_range="443"),
        _edge(INTERNET, "sg-admin", E.SECURITY_GROUP_RULE, cidr=INTERNET, port_range="22"),
        _edge(INTERNET, "alb", E.INTERNET_EXPOSED, cidr=INTERNET),
        _edge("alb", "sg-web", E.ATTACHED_TO),
        _edge("bastion", "sg-admin", E.ATTACHED_TO),
        _edge("alb", "tg", E.LOAD_BALANCER_TARGET),
        _edge("tg", "web-1", E.LOAD_BALANCER_TARGET),
        _edge("web-1", "app-role", E.ASSUMES_ROLE),
        _edge("app-role", "orders-db", E.GRANTS_ACCESS),
        _edge("bastion", "ops-role", E.ASSUMES_ROLE, relationship="RUNS_ON"),
        _edge("ops-role", "secrets", E.GRANTS_ACCESS),
        _edge("ops-role", "reports", E.GRANTS_ACCESS),
        _edge("task", "repo", E.USES_IMAGE),
        _edge("dev-user", "dev-key", E.CONTAINS),
        _edge("dev-user", "repo", E.GRANTS_ACCESS),
        _edge("web-1", "logs", E.LOGS_TO),
    ]


def _inventory() -> nx.DiGraph:
    builder = GraphBuilder()
    builder.build(_estate_assets(), _estate_edges())
    return builder.graph


def _identity() -> IdentityGraph:
    ident = IdentityGraph()
    ident.add_node("external:acct", name="partner account", asset_type="EXTERNAL")
    ident.add_edge(IdentityEdge("app-role", "external:acct", K.TRUSTS, CloudProvider.AWS))
    ident.add_edge(
        IdentityEdge(
            "dev-user", "ops-role", K.CAN_ASSUME, CloudProvider.AWS, primitive_id="sts-001"
        )
    )
    ident.mark_tier_zero("ops-role", "admin role")
    return ident


def _combined() -> nx.MultiDiGraph:
    return ap.combine_graphs(_inventory(), _identity())


def _edge_keys(graph: nx.MultiDiGraph, u: str, v: str) -> set[str]:
    return set(graph.get_edge_data(u, v, default={}))


# ----------------------------------------------------------------------
# combine_graphs
# ----------------------------------------------------------------------


def test_combine_does_not_mutate_inputs() -> None:
    inventory, identity = _inventory(), _identity()
    inv_before = (
        copy.deepcopy(dict(inventory.nodes(data=True))),
        copy.deepcopy(list(inventory.edges(data=True))),
    )
    id_before = copy.deepcopy(identity.to_json())
    combined = ap.combine_graphs(inventory, identity)
    combined.nodes["web-1"]["tier_zero"] = True
    combined.nodes["ops-role"]["tier_zero_reasons"].append("changed")
    assert dict(inventory.nodes(data=True)) == inv_before[0]
    assert list(inventory.edges(data=True)) == inv_before[1]
    assert identity.to_json() == id_before


def test_network_layer_matches_network_flow_graph() -> None:
    inventory = _inventory()
    combined = ap.combine_graphs(inventory)
    network = {(u, v) for u, v, d in combined.edges(data=True) if d["layer"] == ap.LAYER_NETWORK}
    assert network == set(network_flow_graph(inventory).edges)
    assert combined.nodes[INTERNET][ap._ENTRY_ATTR] is True


def test_network_layer_can_be_left_out() -> None:
    combined = ap.combine_graphs(_inventory(), include_network=False)
    assert all(d["layer"] != ap.LAYER_NETWORK for _u, _v, d in combined.edges(data=True))
    assert ap.internet_sources(combined) == [INTERNET]  # falls back to the inventory rules


def test_inventory_moves_and_directions() -> None:
    combined = _combined()
    assert _edge_keys(combined, "web-1", "app-role") == {"inventory:ASSUMES_ROLE"}
    assert _edge_keys(combined, "repo", "task") == {"inventory:USES_IMAGE:rev"}
    assert _edge_keys(combined, "dev-key", "dev-user") == {"inventory:CONTAINS:rev"}
    assert not combined.has_edge("task", "repo")
    assert not combined.has_edge("web-1", "logs")  # LOGS_TO is not a move
    assert not combined.has_edge("acct", "vpc")  # hierarchy containment is not a move
    data = combined.edges["repo", "task", "inventory:USES_IMAGE:rev"]
    assert data["edge_type"] == "USES_IMAGE" and data["reversed"] is True


def test_identity_edges_keep_kind_and_trusts_is_reversed() -> None:
    combined = _combined()
    assert combined.has_edge("external:acct", "app-role")
    assert not combined.has_edge("app-role", "external:acct")
    (data,) = combined.get_edge_data("dev-user", "ops-role").values()
    assert data["kind"] == "CAN_ASSUME" and data["layer"] == ap.LAYER_IDENTITY
    assert combined.nodes["ops-role"]["tier_zero"] is True
    assert combined.nodes["ops-role"]["asset_type"] == "IAM_ROLE"  # inventory attrs kept


# ----------------------------------------------------------------------
# Likelihoods
# ----------------------------------------------------------------------


def _first_edge(graph: nx.MultiDiGraph, u: str, v: str) -> dict:
    return next(iter(graph.get_edge_data(u, v).values()))


def test_entry_likelihood_follows_ports() -> None:
    combined = _combined()
    ssh = _first_edge(combined, INTERNET, "sg-admin")
    web = _first_edge(combined, INTERNET, "sg-web")
    exposed = _first_edge(combined, INTERNET, "alb")
    assert ap.edge_likelihood(combined, INTERNET, "sg-admin", ssh) == 1.0
    assert ap.edge_likelihood(combined, INTERNET, "sg-web", web) == 0.6
    assert ap.edge_likelihood(combined, INTERNET, "alb", exposed) == 0.8


def test_network_arrival_at_a_workload_costs_the_exploit_step() -> None:
    combined = _combined()
    hop = _first_edge(combined, "tg", "web-1")
    assert ap.edge_likelihood(combined, "tg", "web-1", hop) == pytest.approx(0.6)
    combined.nodes["web-1"]["exploitability"] = 0.9
    assert ap.edge_likelihood(combined, "tg", "web-1", hop) == pytest.approx(0.9)
    into_alb = _first_edge(combined, "sg-web", "alb")
    assert ap.edge_likelihood(combined, "sg-web", "alb", into_alb) == 1.0


def test_relationship_specific_and_modifier_likelihoods() -> None:
    graph = nx.MultiDiGraph()
    graph.add_nodes_from(["a", "b"])
    base = {"layer": ap.LAYER_INVENTORY, "edge_type": "ASSUMES_ROLE"}
    assert ap.edge_likelihood(graph, "a", "b", base) == 0.9
    assert ap.edge_likelihood(graph, "a", "b", {**base, "relationship": "RUNS_ON"}) == 0.95
    ident = {"layer": ap.LAYER_IDENTITY, "kind": "CAN_IMPERSONATE"}
    assert ap.edge_likelihood(graph, "a", "b", ident) == 0.95
    cond = {**ident, "confidence": CONFIDENCE_CONDITIONAL}
    assert ap.edge_likelihood(graph, "a", "b", cond) == pytest.approx(0.475)
    pim = {**ident, "pim_eligible": True, "possibly_denied": True}
    assert ap.edge_likelihood(graph, "a", "b", pim) == pytest.approx(0.95 * 0.7 * 0.5)
    assert ap.edge_likelihood(graph, "a", "b", {"kind": "NOT_A_MOVE"}) == 0.0


def test_likelihood_overrides() -> None:
    graph = nx.MultiDiGraph()
    graph.add_nodes_from(["a", "b"])
    data = {"layer": ap.LAYER_IDENTITY, "kind": "CAN_PASS_ROLE"}
    assert ap.edge_likelihood(graph, "a", "b", data, {"CAN_PASS_ROLE": 0.25}) == 0.25
    assert ap.edge_likelihood(graph, "a", "b", data, {"CAN_PASS_ROLE": 0}) == 0.0
    with pytest.raises(ValueError):
        ap.edge_likelihood(graph, "a", "b", data, {"CAN_PASS_ROLE": 1.5})


def test_every_identity_kind_has_a_likelihood() -> None:
    for kind in IdentityEdgeKind:
        assert 0 < ap.DEFAULT_LIKELIHOODS[kind.value] <= 1


# ----------------------------------------------------------------------
# Sources and targets
# ----------------------------------------------------------------------


def test_select_crown_jewels_defaults_and_overrides() -> None:
    combined = _combined()
    combined.nodes["bastion"]["metadata"] = {"is_admin": True}
    jewels = ap.select_crown_jewels(combined)
    assert jewels["ops-role"] == "tier_zero"
    assert jewels["bastion"] == "admin"
    assert jewels["reports"] == "crown_jewel"  # cloudg:crown-jewel tag (JSON string attr)
    assert jewels["secrets"] == "secret_store"
    assert jewels["orders-db"] == "data_store"
    assert "web-1" not in jewels and list(jewels) == sorted(jewels)

    picked = ap.select_crown_jewels(
        combined,
        types=[T.LAMBDA_FUNCTION, "TASK_DEFINITION"],
        ids=["web-1"],
        include_defaults=False,
    )
    assert picked == {
        "ops-role": "tier_zero",
        "reports": "crown_jewel",
        "task": "selected_type",
        "web-1": "crown_jewel",
    }


def test_tag_value_false_is_not_a_crown_jewel() -> None:
    graph = nx.DiGraph()
    graph.add_node("b", tags={ap.CROWN_JEWEL_TAG: "false"})
    graph.add_node("c", tags="not json")
    assert ap.select_crown_jewels(graph) == {}


def test_principal_sources() -> None:
    combined = _combined()
    assert ap.principal_sources(combined) == ["app-role", "dev-user"]
    assert "ops-role" in ap.principal_sources(combined, exclude_tier_zero=False)
    assert ap.principal_sources(combined, ids=["web-1", "missing"]) == ["web-1"]
    assert ap.principal_sources(combined, types=[T.IAM_USER]) == ["dev-user"]


# ----------------------------------------------------------------------
# Ranked search
# ----------------------------------------------------------------------


def _rank(graph=None, **kw) -> ap.AttackPathReport:
    graph = graph if graph is not None else _combined()
    return ap.rank_attack_paths(
        graph, ap.internet_sources(graph), ap.select_crown_jewels(graph), **kw
    )


def test_best_path_to_each_target() -> None:
    report = _rank(k=0)
    by_target = {p.target: p for p in report.paths}
    db = by_target["orders-db"]
    assert db.nodes == (INTERNET, "alb", "tg", "web-1", "app-role", "orders-db")
    assert db.likelihood == pytest.approx(0.8 * 0.6 * 0.9 * 0.8)
    assert db.impact == 8.0 and db.score == round(db.likelihood * 8.0, 2)
    assert [e.label for e in db.edges] == [
        "INTERNET_EXPOSED",
        "LOAD_BALANCER_TARGET",
        "LOAD_BALANCER_TARGET",
        "ASSUMES_ROLE",
        "GRANTS_ACCESS",
    ]
    ops = by_target["ops-role"]
    assert ops.nodes == (INTERNET, "sg-admin", "bastion", "ops-role")
    assert ops.likelihood == pytest.approx(1.0 * 0.6 * 0.95)
    assert ops.target_class == "tier_zero" and ops.impact == 10.0
    assert report.paths[0].score >= report.paths[-1].score
    assert "score" in db.explanation[-1]


def test_path_json_is_sorted_and_serialisable() -> None:
    report = _rank()
    data = report.to_json()
    assert list(data) == sorted(data)
    path = data["paths"][0]
    assert list(path) == sorted(path) and list(path["edges"][0]) == sorted(path["edges"][0])
    assert json.loads(json.dumps(data)) == data


def test_path_ids_are_stable_and_ignore_security_groups() -> None:
    first = {p.id for p in _rank().paths}
    second = {p.id for p in _rank().paths}
    assert first == second
    graph = _combined()
    path = next(p for p in _rank(graph).paths if p.target == "ops-role")
    assert path.nodes[1] == "sg-admin"
    graph.add_node("sg-other", asset_type="SECURITY_GROUP")
    graph.add_node("bastion-2", asset_type="EC2", arn=_arn("bastion-2"))
    edges = list(path.edges)
    via_other_sg = [path.nodes[0], "sg-other", *path.nodes[2:]]
    assert ap._path_id(graph, via_other_sg, edges) == path.id  # the rule container is dropped
    via_other_host = [*path.nodes[:2], "bastion-2", path.nodes[-1]]
    assert ap._path_id(graph, via_other_host, edges) != path.id  # a resource hop is not
    relabelled = [*edges[:-1], ap.PathEdge("bastion", "ops-role", "IAM_TRUST", "inventory", 0.9)]
    assert ap._path_id(graph, list(path.nodes), relabelled) != path.id  # nor the move kind


def _chain_graph() -> nx.MultiDiGraph:
    """s -> t over three routes with likelihoods 0.9, 0.9*0.8 and 0.5."""
    graph = nx.MultiDiGraph()
    graph.add_node("s", principal=True, asset_type="IAM_USER")
    graph.add_node("t", tier_zero=True, asset_type="IAM_ROLE")
    for node in ("a", "b", "c", "d"):
        graph.add_node(node, asset_type="IAM_ROLE")

    def move(u: str, v: str, kind: str) -> None:
        graph.add_edge(u, v, key=kind, kind=kind, layer=ap.LAYER_IDENTITY)

    move("s", "a", "CAN_ASSUME")  # 0.9
    move("a", "t", "ADMIN_TO")  # 1.0  -> 0.9
    move("s", "b", "CAN_ASSUME")  # 0.9
    move("b", "c", "CAN_RESET_PASSWORD")  # 0.8
    move("c", "t", "ADMIN_TO")  # 1.0  -> 0.72
    move("s", "d", "CAN_PASS_ROLE")  # 0.5
    move("d", "t", "MEMBER_OF")  # 1.0  -> 0.5
    return graph


def test_yen_top_k_in_likelihood_order() -> None:
    graph = _chain_graph()
    report = ap.rank_attack_paths(graph, ["s"], ["t"], k=3, per_target=False)
    assert [p.nodes for p in report.paths] == [
        ("s", "a", "t"),
        ("s", "b", "c", "t"),
        ("s", "d", "t"),
    ]
    assert [round(p.likelihood, 3) for p in report.paths] == [0.9, 0.72, 0.5]
    two = ap.find_ranked_attack_paths(graph, ["s"], ["t"], k=2, per_target=False)
    assert [p.nodes for p in two] == [("s", "a", "t"), ("s", "b", "c", "t")]


def test_max_hops_picks_best_path_within_limit() -> None:
    graph = _chain_graph()
    graph.remove_edge("a", "t", key="ADMIN_TO")  # the 0.9 route is gone
    graph.add_edge("s", "t", key="CAN_FEDERATE", kind="CAN_FEDERATE", layer=ap.LAYER_IDENTITY)
    graph.edges["s", "t", "CAN_FEDERATE"]["confidence"] = CONFIDENCE_CONDITIONAL  # 0.4
    best = ap.find_ranked_attack_paths(graph, ["s"], ["t"], k=0)
    assert best[0].nodes == ("s", "b", "c", "t")
    limited = ap.find_ranked_attack_paths(graph, ["s"], ["t"], k=0, max_hops=2)
    assert [p.nodes for p in limited] == [("s", "d", "t")]
    one = ap.find_ranked_attack_paths(graph, ["s"], ["t"], k=0, max_hops=1)
    assert [p.nodes for p in one] == [("s", "t")]


def test_unreachable_and_empty_inputs() -> None:
    graph = _chain_graph()
    graph.add_node("island", tier_zero=True)
    report = ap.rank_attack_paths(graph, ["s"], ["island"])
    assert report.paths == [] and report.pruned_nodes == 0
    assert ap.rank_attack_paths(graph, [], ["t"]).paths == []
    assert ap.rank_attack_paths(graph, ["s"], ["missing"]).targets == 0
    assert ap.rank_attack_paths(graph, ["t"], ["t"]).paths == []  # no zero-hop paths


def test_caps_and_budget() -> None:
    graph = _chain_graph()
    with pytest.raises(ValueError):
        ap.rank_attack_paths(graph, ["s"], ["t"], k=-1)
    with pytest.raises(ValueError):
        ap.rank_attack_paths(graph, ["s"], ["t"], max_hops=0)
    big = ap.rank_attack_paths(graph, ["s"], ["t"], k=10_000, max_hops=10_000)
    assert len(big.paths) == 3 and not big.truncated
    capped = ap.rank_attack_paths(graph, ["s"], ["t"], k=3, per_target=False, max_results=1)
    assert len(capped.paths) == 1 and capped.truncated
    timed = ap.rank_attack_paths(graph, ["s"], ["t"], k=3, time_budget_s=0)
    assert timed.truncated and len(timed.paths) <= 1


def _shuffled_copy(graph: nx.MultiDiGraph, seed: int) -> nx.MultiDiGraph:
    rng = random.Random(seed)
    nodes = list(graph.nodes(data=True))
    edges = list(graph.edges(keys=True, data=True))
    rng.shuffle(nodes)
    rng.shuffle(edges)
    out = nx.MultiDiGraph(**graph.graph)
    out.add_nodes_from(nodes)
    out.add_edges_from(edges)
    return out


def _stable_json(report: ap.AttackPathReport) -> dict:
    data = report.to_json()
    data.pop("elapsed_s")
    return data


def test_results_are_deterministic() -> None:
    graph = _combined()
    graph.add_edge("dev-user", "app-role", key="x", kind="CAN_ASSUME", layer="identity")
    sources = ap.internet_sources(graph) + ap.principal_sources(graph)
    targets = ap.select_crown_jewels(graph)
    expected = _stable_json(ap.rank_attack_paths(graph, sources, targets, k=5))
    for seed in range(5):
        shuffled = _shuffled_copy(graph, seed)
        got = ap.rank_attack_paths(shuffled, list(reversed(sources)), targets, k=5)
        assert _stable_json(got) == expected


def test_parallel_edges_use_the_most_likely_one() -> None:
    graph = _chain_graph()
    graph.add_edge("s", "d", key="CAN_IMPERSONATE", kind="CAN_IMPERSONATE", layer="identity")
    paths = ap.find_ranked_attack_paths(graph, ["s"], ["t"], k=3, per_target=False)
    via_d = next(p for p in paths if p.nodes == ("s", "d", "t"))
    assert via_d.edges[0].label == "CAN_IMPERSONATE"
    assert via_d.likelihood == pytest.approx(0.95)


# ----------------------------------------------------------------------
# Choke points and exposure
# ----------------------------------------------------------------------


def test_choke_points_count_paths() -> None:
    graph = _chain_graph()
    graph.add_node("t2", tier_zero=True)
    graph.add_edge("a", "t2", key="ADMIN_TO", kind="ADMIN_TO", layer="identity")
    paths = ap.find_ranked_attack_paths(graph, ["s"], ["t", "t2"], k=4)
    points = ap.choke_points(graph, paths)
    top = points[0]
    assert top.path_count == max(p.path_count for p in points)
    node_a = next(p for p in points if p.kind == "node" and p.id == "a")
    on_a = sum("a" in p.nodes for p in paths)
    assert node_a.path_count == on_a and node_a.share == round(100 * on_a / len(paths), 2)
    assert all(p.id not in {"s", "t", "t2"} for p in points if p.kind == "node")
    edge = next(p for p in points if p.kind == "edge" and p.source == "s" and p.target == "a")
    assert edge.label == "CAN_ASSUME" and edge.to_json()["id"] == "s -> a [CAN_ASSUME]"
    assert ap.choke_points(graph, paths, limit=2) == points[:2]
    assert any(p.id == "s" for p in ap.choke_points(graph, paths, include_endpoints=True))


def test_dominator_choke_points() -> None:
    graph = nx.MultiDiGraph()
    for u, v in [
        ("s", "gate"),
        ("gate", "x"),
        ("gate", "y"),
        ("x", "t1"),
        ("y", "t1"),
        ("y", "t2"),
    ]:
        graph.add_edge(u, v, key="k", kind="CAN_ASSUME", layer="identity")
    points = ap.dominator_choke_points(graph, ["s"], ["t1", "t2", "nowhere"])
    by_id = {p.id: p for p in points}
    assert by_id["gate"].path_count == 2 and by_id["gate"].share == 100.0
    assert by_id["y"].path_count == 1 and by_id["y"].share == 50.0
    assert "x" not in by_id and "s" not in by_id


def test_tier_zero_exposure() -> None:
    graph = _chain_graph()
    graph.add_node("loner", asset_type="IAM_USER")
    graph.add_node("svc", asset_type="SERVICE_PRINCIPAL")
    graph.add_edge("svc", "c", key="k", kind="CAN_ADD_CREDENTIAL", layer="identity")
    exposure = ap.tier_zero_exposure(graph)
    # principals: s, a, b, c, d (roles), svc, loner -> all but loner reach t
    assert exposure.targets == ("t",)
    assert exposure.principals == 7
    assert "loner" not in exposure.exposed and "svc" in exposure.exposed
    assert exposure.share == round(100 * 6 / 7, 2)
    limited = ap.tier_zero_exposure(graph, max_hops=1)
    assert set(limited.exposed) == {"a", "c", "d"}
    hidden = ap.tier_zero_exposure(graph, likelihoods={"ADMIN_TO": 0, "MEMBER_OF": 0})
    assert hidden.exposed == ()
    assert ap.ExposureReport(0, (), ()).share == 0.0
    assert exposure.to_json()["exposed_count"] == 6


# ----------------------------------------------------------------------
# Findings
# ----------------------------------------------------------------------


def test_path_findings_rules_dedup_and_severity() -> None:
    graph = _combined()
    sources = ap.internet_sources(graph) + ap.principal_sources(graph)
    paths = ap.find_ranked_attack_paths(graph, sources, ap.select_crown_jewels(graph), k=10)
    findings = ap.path_findings(paths, graph)
    keys = [(f.source_finding_id, f.resource_id) for f in findings]
    assert len(keys) == len(set(keys))  # one per (rule, target)
    rules = {f.source_finding_id for f in findings}
    assert rules == {ap.RULE_INTERNET_TO_CROWN_JEWEL, ap.RULE_PRINCIPAL_TO_TIER_ZERO}
    assert all(f.source_tool == PATHS_SOURCE_TOOL for f in findings)
    internet_ops = next(
        f
        for f in findings
        if f.source_finding_id == ap.RULE_INTERNET_TO_CROWN_JEWEL and f.resource_id == "ops-role"
    )
    assert internet_ops.severity.value == "MEDIUM"  # 0.57 x 10 = 5.7
    assert internet_ops.resource_arn == _arn("ops-role")
    assert "the internet" in internet_ops.title
    dev = next(f for f in findings if f.source_finding_id == ap.RULE_PRINCIPAL_TO_TIER_ZERO)
    assert dev.resource_id == "ops-role" and dev.severity.value == "CRITICAL"  # 0.9 x 10
    again = ap.path_findings(paths, _combined())
    assert [f.id for f in again] == [f.id for f in findings]


def test_principal_to_data_store_is_not_a_tier_zero_finding() -> None:
    graph = _combined()
    paths = ap.find_ranked_attack_paths(graph, ["app-role"], {"orders-db": "data_store"})
    assert paths and ap.path_findings(paths, graph) == []


@pytest.mark.parametrize(
    ("score", "severity"),
    [(10, "CRITICAL"), (9, "CRITICAL"), (7.5, "HIGH"), (4, "MEDIUM"), (1, "LOW"), (0.4, "INFO")],
)
def test_severity_for_score(score: float, severity: str) -> None:
    assert ap.severity_for_score(score).value == severity


def test_weights_are_negative_log_likelihood() -> None:
    view = ap._weighted_view(_chain_graph(), ap.DEFAULT_LIKELIHOODS)
    assert view.edges["s", "a"]["w"] == pytest.approx(-math.log(0.9), abs=1e-5)
    assert view.edges["a", "t"]["w"] > 0  # p = 1 still costs a hop


# ----------------------------------------------------------------------
# Scale and agreement with brute force
# ----------------------------------------------------------------------

_KINDS = ("CAN_ASSUME", "MEMBER_OF", "CAN_IMPERSONATE", "CAN_PASS_ROLE", "CAN_RESET_PASSWORD")


def _random_graph(nodes: int, edges: int, seed: int) -> nx.MultiDiGraph:
    rng = random.Random(seed)
    graph = nx.MultiDiGraph()
    graph.add_nodes_from((f"n{i}", {"asset_type": "IAM_ROLE"}) for i in range(nodes))
    added = 0
    while added < edges:
        u, v = rng.randrange(nodes), rng.randrange(nodes)
        if u != v:
            kind = rng.choice(_KINDS)
            graph.add_edge(f"n{u}", f"n{v}", key=f"{kind}:{added}", kind=kind, layer="identity")
            added += 1
    return graph


def _brute_force(graph: nx.MultiDiGraph, sources, targets, max_hops: int) -> list[tuple]:
    """Every simple path within the hop limit with its best likelihood (test oracle only)."""
    view = ap._weighted_view(graph, ap.DEFAULT_LIKELIHOODS)
    found = []
    for s in sources:
        for t in targets:
            if s == t:
                continue
            for nodes in nx.all_simple_paths(view, s, t, cutoff=max_hops):
                p = math.prod(view.edges[u, v]["p"] for u, v in zip(nodes, nodes[1:]))
                found.append((p, tuple(nodes)))
    return sorted(found, key=lambda item: -item[0])


def test_large_random_graph_meets_time_budget() -> None:
    graph = _random_graph(10_000, 50_000, seed=7)
    rng = random.Random(1)
    targets = [f"n{i}" for i in rng.sample(range(10_000), 20)]
    sources = [f"n{i}" for i in rng.sample(range(10_000), 20)]
    started = time.monotonic()
    best = ap.rank_attack_paths(graph, sources, targets, k=0)
    assert {p.target for p in best.paths} == set(targets) - set(sources)
    assert all(p.hops <= 8 for p in best.paths)
    ranked = ap.rank_attack_paths(graph, sources, targets, k=10, time_budget_s=5)
    assert len(ranked.paths) >= len(best.paths)
    tight = ap.rank_attack_paths(graph, sources, targets, k=50, time_budget_s=0.5)
    assert tight.elapsed_s < 0.5 + 5  # stops at the first check after the budget
    assert time.monotonic() - started < 60


@pytest.mark.parametrize("seed", range(6))
def test_best_path_per_target_matches_brute_force(seed: int) -> None:
    graph = _random_graph(25, 70, seed)
    sources, targets = ["n0", "n1"], ["n20", "n21", "n22", "n23", "n24"]
    for max_hops in (2, 3, 4):
        oracle = _brute_force(graph, sources, targets, max_hops)
        expected = {}
        for p, nodes in oracle:
            expected.setdefault(nodes[-1], p)
        got = ap.find_ranked_attack_paths(graph, sources, targets, k=0, max_hops=max_hops)
        assert expected or max_hops == 2
        assert {p.target: p.likelihood for p in got} == pytest.approx(expected)


@pytest.mark.parametrize("seed", range(4))
def test_yen_top_k_matches_brute_force_order(seed: int) -> None:
    graph = _random_graph(16, 70, seed + 100)
    sources, targets = ["n0"], ["n14", "n15"]
    oracle = _brute_force(graph, sources, targets, 4)
    assert len(oracle) >= 5
    got = ap.find_ranked_attack_paths(graph, sources, targets, k=5, max_hops=4, per_target=False)
    want = [p for p, _nodes in oracle[:5]]
    assert [p.likelihood for p in got] == pytest.approx(want)


def test_engine_never_enumerates_all_simple_paths() -> None:
    import inspect

    assert "all_simple_paths(" not in inspect.getsource(ap).replace("``nx.all_simple_paths``", "")
