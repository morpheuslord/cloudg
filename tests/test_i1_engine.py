"""cloudg.identity.engine: the providers run together, kept apart, never mutated."""

from __future__ import annotations

import copy
import inspect

import networkx as nx
import pytest

from cloudg.config import AnalysisConfig
from cloudg.graph.attack_paths import rank_attack_paths
from cloudg.graph.builder import GraphBuilder
from cloudg.identity import engine
from cloudg.identity.model import (
    IdentityEdge,
    IdentityEdgeKind,
    IdentityGraph,
)
from cloudg.schema.models import CloudProvider
from tests.compat._fixtures import estate_assets, estate_edges
from tests.test_i1_estates import (
    ACCT,
    aws_estate,
    azure_estate,
    gcp_estate,
)


def _graph(assets, edges) -> nx.DiGraph:
    return GraphBuilder(max_nodes_warn=0).build(assets, edges)


def _rules(findings) -> list[str]:
    return [f.source_finding_id for f in findings]


def _all_estates():
    parts = [aws_estate(), azure_estate(), gcp_estate()]
    return [a for p in parts for a in p[0]], [e for p in parts for e in p[1]]


# ── defaults ──


def test_defaults_match_rank_attack_paths_and_config() -> None:
    params = inspect.signature(rank_attack_paths).parameters
    assert engine.DEFAULT_TOP_K == params["k"].default
    assert engine.DEFAULT_MAX_HOPS == params["max_hops"].default
    assert engine.DEFAULT_TIME_BUDGET_S == params["time_budget_s"].default
    cfg = AnalysisConfig()
    assert (cfg.top_k, cfg.max_hops) == (engine.DEFAULT_TOP_K, engine.DEFAULT_MAX_HOPS)
    assert not cfg.enabled


# ── identity graph ──


@pytest.mark.parametrize(
    ("build", "provider"),
    [(aws_estate, "aws"), (azure_estate, "azure"), (gcp_estate, "gcp")],
)
def test_each_provider_gets_its_own_graph(build, provider) -> None:
    assets, edges = build()
    graph = engine.build_identity_graph(assets, edges)
    assert graph.providers == [provider]
    assert list(graph.by_provider) == [provider]
    assert graph.graph.number_of_edges() > 0
    assert graph.tier_zero


def test_merged_graph_is_the_union_of_the_providers() -> None:
    assets, edges = _all_estates()
    graph = engine.build_identity_graph(assets, edges)
    assert graph.providers == ["aws", "azure", "gcp"]
    parts = graph.by_provider.values()
    assert graph.graph.number_of_edges() == sum(p.graph.number_of_edges() for p in parts)
    assert graph.tier_zero == set().union(*(p.tier_zero for p in parts))


def test_provider_filter_and_unknown_provider() -> None:
    assets, edges = _all_estates()
    only = engine.build_identity_graph(assets, edges, providers=["GCP"])
    assert only.providers == ["gcp"]
    assert engine.build_identity_graph(*aws_estate(), providers=["azure"]).providers == []
    with pytest.raises(ValueError, match="oracle"):
        engine.build_identity_graph(assets, edges, providers=["oracle"])


def test_no_identity_data_gives_an_empty_graph() -> None:
    graph = engine.build_identity_graph(estate_assets(), estate_edges())
    assert graph.graph.number_of_edges() <= 1  # the compat estate has no policies
    assert engine.identity_findings(graph, estate_assets()) == []
    assert engine.build_identity_graph([], []).providers == []


def test_inputs_are_not_modified() -> None:
    assets, edges = _all_estates()
    before = (
        [a.model_dump(mode="json") for a in assets],
        [e.model_dump(mode="json") for e in edges],
    )
    graph = engine.build_identity_graph(assets, edges)
    engine.identity_findings(graph, assets)
    inventory = _graph(assets, edges)
    snapshot = (copy.deepcopy(dict(inventory.nodes(data=True))), list(inventory.edges(data=True)))
    engine.run_attack_paths(inventory, graph)
    engine.run_port_reachability(inventory)
    after = (
        [a.model_dump(mode="json") for a in assets],
        [e.model_dump(mode="json") for e in edges],
    )
    assert before == after
    assert (dict(inventory.nodes(data=True)), list(inventory.edges(data=True))) == snapshot


def test_identity_graph_is_deterministic() -> None:
    assets, edges = _all_estates()
    first = engine.build_identity_graph(assets, edges).to_json()
    second = engine.build_identity_graph(list(reversed(assets)), edges).to_json()
    assert engine.sorted_json(first) == engine.sorted_json(second)


def test_options_reach_the_derivers(monkeypatch) -> None:
    from cloudg.identity import aws_privesc, aws_trust
    from cloudg.identity.aws_policy import Mode

    seen: dict[str, object] = {}
    real_privesc, real_trust = aws_privesc.derive, aws_trust.derive
    real_findings = aws_trust.findings

    def privesc(assets, edges, **kw):
        seen["privesc"] = kw
        return real_privesc(assets, edges, **kw)

    def trust(assets, edges, **kw):
        seen["trust"] = kw
        return real_trust(assets, edges, **kw)

    def trust_findings(graph, assets, **kw):
        seen["findings"] = kw
        return real_findings(graph, assets, **kw)

    monkeypatch.setattr(aws_privesc, "derive", privesc)
    monkeypatch.setattr(aws_trust, "derive", trust)
    monkeypatch.setattr(aws_trust, "findings", trust_findings)
    vendors = {"999999999999": "Vendor"}
    scps = {ACCT: [[{"Version": "2012-10-17", "Statement": []}]]}
    options = {"known_accounts": vendors, "scp_levels": scps, "mode": Mode.CAUTIOUS}
    graph = engine.build_identity_graph(*aws_estate(), options=options)
    engine.identity_findings(graph, aws_estate()[0], options=options)
    assert seen["privesc"] == {"scp_levels": scps, "mode": Mode.CAUTIOUS}
    assert seen["trust"] == {"known_accounts": vendors}
    assert seen["findings"] == {"known_accounts": vendors}


def test_a_failing_provider_is_named(monkeypatch) -> None:
    def boom(assets, edges, opts):
        raise KeyError("metadata")

    monkeypatch.setitem(engine._DERIVERS, "azure", boom)
    assets, edges = _all_estates()
    with pytest.raises(engine.IdentityAnalysisError) as err:
        engine.build_identity_graph(assets, edges)
    assert err.value.provider == "azure"
    assert "azure identity analysis failed" in str(err.value)
    # A provider without assets is never run, so it cannot fail
    assert engine.build_identity_graph(*aws_estate()).providers == ["aws"]


def test_failing_findings_are_named(monkeypatch) -> None:
    def boom(graph, assets, opts):
        raise RuntimeError("rule bug")

    monkeypatch.setitem(engine._FINDERS, "gcp", boom)
    graph = engine.build_identity_graph(*gcp_estate())
    with pytest.raises(engine.IdentityAnalysisError, match="gcp") as err:
        engine.identity_findings(graph, gcp_estate()[0])
    assert err.value.step == "evaluating identity findings"


# ── identity findings ──


@pytest.mark.parametrize(
    ("build", "expected"),
    [
        (aws_estate, ["CLOUDG-IAM-001", "CLOUDG-IAM-102"]),
        (azure_estate, ["CLOUDG-IAM-301", "CLOUDG-IAM-302"]),
        (gcp_estate, ["CLOUDG-IAM-201", "CLOUDG-IAM-206"]),
    ],
)
def test_identity_findings_per_provider(build, expected) -> None:
    assets, edges = build()
    findings = engine.identity_findings(engine.build_identity_graph(assets, edges), assets)
    assert _rules(findings) == expected
    assert all(f.source_tool == "cloudg-identity" for f in findings)


def test_providers_never_see_each_others_edges() -> None:
    assets, edges = _all_estates()
    merged = engine.identity_findings(engine.build_identity_graph(assets, edges), assets)
    alone = []
    for build in (aws_estate, azure_estate, gcp_estate):
        a, e = build()
        alone += engine.identity_findings(engine.build_identity_graph(a, e), a)
    assert sorted(f.id for f in merged) == sorted(f.id for f in alone)
    assert merged == engine.sort_findings(merged)


def test_plain_graph_is_split_by_provider() -> None:
    assets, edges = _all_estates()
    combined = engine.build_identity_graph(assets, edges)
    plain = IdentityGraph(graph=combined.graph, tier_zero=set(combined.tier_zero))
    parts = engine.split_by_provider(plain)
    assert list(parts) == ["aws", "azure", "gcp"]
    expected = engine.identity_findings(combined, assets)
    assert [f.id for f in engine.identity_findings(plain, assets)] == [f.id for f in expected]
    only_aws = engine.identity_findings(plain, assets, providers=["aws"])
    assert {f.source_finding_id[:12] for f in only_aws} == {"CLOUDG-IAM-0", "CLOUDG-IAM-1"}


def test_split_keeps_edge_keys_and_tier_zero() -> None:
    graph = IdentityGraph()
    graph.add_edge(
        IdentityEdge("a", "b", IdentityEdgeKind.CAN_ASSUME, CloudProvider.AWS, primitive_id="x")
    )
    graph.add_edge(IdentityEdge("c", "d", IdentityEdgeKind.MEMBER_OF, CloudProvider.GCP))
    graph.mark_tier_zero("b", "test")
    graph.mark_tier_zero("lonely", "test")
    parts = engine.split_by_provider(graph)
    assert list(parts) == ["aws", "gcp"]
    assert parts["aws"].tier_zero == {"b"} and parts["gcp"].tier_zero == set()
    assert list(parts["aws"].graph.edges(keys=True)) == [("a", "b", "CAN_ASSUME:x")]


# ── attack paths ──


def test_attack_paths_on_the_aws_estate() -> None:
    assets, edges = aws_estate()
    identity = engine.build_identity_graph(assets, edges)
    result = engine.run_attack_paths(_graph(assets, edges), identity)
    rules = _rules(result.findings)
    assert "CLOUDG-PATH-001" in rules  # internet to the orders database
    assert "CLOUDG-PATH-002" in rules  # developer to the admin role
    assert "0.0.0.0/0" in result.sources and "developer" in result.sources
    assert result.targets["orders-db"] == "data_store"
    assert result.exposure.principals > 0
    doc = result.to_json()
    assert list(doc) == sorted(doc)
    assert "elapsed_s" not in doc["search"]
    assert doc["paths"] and doc["choke_points"]


def test_attack_paths_without_identity_or_principals() -> None:
    assets, edges = aws_estate()
    inventory = _graph(assets, edges)
    without_identity = engine.run_attack_paths(inventory)
    assert "CLOUDG-PATH-001" in _rules(without_identity.findings)
    assert "admin-role" not in without_identity.targets  # tier zero comes from identity
    no_principals = engine.run_attack_paths(
        inventory, options=engine.AttackPathOptions(include_principals=False)
    )
    assert no_principals.sources == ["0.0.0.0/0"]


def test_no_entry_points_and_no_principals_gives_no_paths() -> None:
    assets, edges = azure_estate()
    result = engine.run_attack_paths(
        _graph(assets, edges), None, options=engine.AttackPathOptions(include_principals=False)
    )
    assert result.report.paths == [] and result.findings == []


def test_crown_jewels_by_arn_and_by_type() -> None:
    assets, edges = gcp_estate()
    identity = engine.build_identity_graph(assets, edges)
    inventory = _graph(assets, edges)
    plain = engine.run_attack_paths(inventory, identity)
    owner = next(
        a for a in assets if a.arn and a.arn.endswith("owner@proj-a.iam.gserviceaccount.com")
    )
    by_arn = engine.run_attack_paths(
        inventory, identity, options=engine.AttackPathOptions(crown_jewels=(owner.arn, "nope"))
    )
    assert owner.id not in plain.targets
    assert by_arn.targets[owner.id] == "crown_jewel"
    assert any(p.target == owner.id for p in by_arn.report.paths)
    by_type = engine.run_attack_paths(
        inventory, identity, options=engine.AttackPathOptions(target_types=("SERVICE_PRINCIPAL",))
    )
    assert owner.id in by_type.targets


def test_attack_paths_are_deterministic() -> None:
    assets, edges = aws_estate()
    identity = engine.build_identity_graph(assets, edges)
    first = engine.run_attack_paths(_graph(assets, edges), identity).to_json()
    second = engine.run_attack_paths(_graph(assets, edges), identity).to_json()
    assert first == second


# ── ports ──


def test_port_reachability_finds_the_open_bastion() -> None:
    assets, edges = aws_estate()
    result = engine.run_port_reachability(_graph(assets, edges))
    assert _rules(result.findings) == ["CLOUDG-NET-001"]
    assert result.findings[0].resource_id == "bastion"
    assert result.to_json() == engine.sorted_json(result.exposure)


def test_port_reachability_without_exposure() -> None:
    assets, edges = azure_estate()
    assert engine.run_port_reachability(_graph(assets, edges)).findings == []


# ── JSON ──


def test_sorted_json_sorts_keys_and_sets() -> None:
    value = {"b": {3, 1, 2}, "a": ("x", {"d": 1, "c": frozenset({"z", "y"})})}
    out = engine.sorted_json(value)
    assert list(out) == ["a", "b"]
    assert out["b"] == [1, 2, 3]
    assert out["a"] == ["x", {"c": ["y", "z"], "d": 1}]
    assert engine.sorted_json(IdentityEdgeKind.RUNS_AS) == "RUNS_AS"
