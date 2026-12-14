"""Ranked attack paths over the inventory graph and the identity layer (opt-in).

This module answers "how would an attacker get from an entry point to a
crown jewel, and which route is most likely?" without enumerating every
simple path. It is new and additive: nothing here runs unless called, and
:meth:`~cloudg.graph.builder.GraphBuilder.find_attack_paths` and
:meth:`~cloudg.graph.builder.GraphBuilder.find_lateral_movement_paths` are
unchanged.

The steps:

1. :func:`combine_graphs` builds one analysis graph (a
   ``networkx.MultiDiGraph``) whose edges are attacker moves: "an attacker
   who holds the source gains the target". It never modifies its inputs.
2. Every move gets a likelihood ``p`` in ``(0, 1]`` from a table keyed by
   edge type or identity kind (:data:`DEFAULT_LIKELIHOODS`, overridable per
   call), lowered for conditional, PIM-eligible and possibly denied edges.
   The search weight is ``-ln p``, so the shortest weighted path is the most
   likely one.
3. Sources are internet entry points (:func:`internet_sources`) and, when
   asked, principals (:func:`principal_sources`). Targets are crown jewels
   (:func:`select_crown_jewels`).
4. :func:`rank_attack_paths` prunes the graph to the moves that lie on some
   source-to-target route within the hop limit, takes the best path per
   target with one multi-source Dijkstra run (falling back to a
   hop-bounded relaxation for targets whose best route is too long), then
   the top-k paths overall with Yen's algorithm
   (``networkx.shortest_simple_paths``), under a cap on k, hops and
   wall-clock time. It never calls ``nx.all_simple_paths``, whose cost
   grows combinatorially with graph density.
5. :func:`choke_points`, :func:`dominator_choke_points`,
   :func:`tier_zero_exposure` and :func:`path_findings` turn the paths into
   remediation priorities, a BloodHound-style exposure share and
   ``CLOUDG-PATH-*`` findings.

The likelihoods are a ranking heuristic. Multiplying them assumes the
steps are independent, which real attack steps rarely are, so a path's
``likelihood`` orders paths; it is not a calibrated probability.

Attacker moves taken from the graphs (all "attacker at source gains target"):

Network layer (from :meth:`ReachabilityAnalyzer.flow_hops`, the same hops
:func:`~cloudg.graph.reachability.network_flow_graph` holds, so the
direction matches the internet-exposure walk): traffic that reaches the
source reaches the target. A hop into a workload or data store counts as
compromising it only with the ``network:arrive`` likelihood (or the node's
own ``exploitability`` attribute); hops into rule containers, networks,
interfaces and forwarding constructs (load balancers, gateways, CDNs) pass
traffic on at no cost. The first hop out of an internet entry point is
scored by the ports it opens.

Inventory layer (edge types of :class:`~cloudg.schema.models.EdgeType`):

- ``ASSUMES_ROLE`` workload or principal -> role, as it points: whoever
  runs code on the workload gets the role's credentials.
- ``IAM_TRUST`` trusted principal -> role, as it points (the collectors
  write the trusted principal as the source).
- ``GRANTS_ACCESS`` principal -> resource, as it points.
- ``IAM_POLICY_ATTACHMENT`` principal -> policy or directory role, as it
  points: the principal holds what the policy grants. It matters when the
  policy or role is itself a crown jewel.
- ``INVOKES`` trigger -> consumer, as it points: input the attacker
  controls at the trigger reaches the consumer's code.
- ``USES_IMAGE`` reversed, repository -> workload: whoever can push to the
  repository runs code in the workloads that pull from it.
- ``ATTACHED_TO`` from an ``ACCESS_KEY``, as it points (key -> identity it
  belongs to), and reversed from an ``EBS_VOLUME`` (workload -> volume).
- ``CONTAINS`` into an ``ACCESS_KEY``, reversed (key -> user that owns it).

``CONTAINS`` hierarchy, ``REFERENCES``, ``LOGS_TO``, ``MONITORS``,
``PROTECTS``, ``MANAGES`` and ``GOVERNS`` are not attacker moves and are
left out.

Identity layer (:class:`~cloudg.identity.model.IdentityEdgeKind`): every
kind as it points ("source can <verb> target"), except ``TRUSTS``, which
points from a role to the external principal its trust policy admits and
is reversed (external principal -> role).

Sources the design follows:

- Pruning by reachability under monotonicity (MulVAL, Ou et al., USENIX
  Security 2005):
  https://www.usenix.org/legacy/event/sec05/tech/full_papers/ou/ou_html/index.html
- Per-step likelihoods, and the warning that attack steps are rarely
  independent (Homer et al., J. Computer Security 2013):
  https://cse.usf.edu/~xou/publications/jcs13.pdf
- Yen's k shortest loopless paths as a generator cut at k:
  https://networkx.org/documentation/stable/reference/algorithms/generated/networkx.algorithms.simple_paths.shortest_simple_paths.html
- Crown jewels, high-value resource sets and choke points (Orca, Google
  Security Command Center):
  https://orca.security/resources/press-releases/attack-path-analysis-and-business-impact-score/
  https://docs.cloud.google.com/security-command-center/docs/toxic-combinations-overview
- Entry point -> lateral movement -> critical target (Defender for Cloud):
  https://learn.microsoft.com/azure/defender-for-cloud/concept-attack-path
- "Share of paths removed by a mitigation" and bounded traversal (KubeHound):
  https://securitylabs.datadoghq.com/articles/kubehound-identify-kubernetes-attack-paths/
- Tier zero, exposure share and choke points from one reverse traversal
  (BloodHound, SpecterOps):
  https://bloodhound.specterops.io/get-started/security-boundaries/tier-zero-members.md
  https://specterops.io/blog/2022/01/27/3-foundational-pillars-for-attack-path-management-pillar-2-empirical-impact-assessment/
"""

from __future__ import annotations

import logging
from collections import Counter
from collections.abc import Iterable, Iterator, Mapping

import networkx as nx

from cloudg.graph._attack_paths_graph import (
    _is_principal,
    _is_tier_zero,
    _likelihood_table,
    _weighted_view,
    classify_target,
    combine_graphs,
    edge_likelihood,
    internet_sources,
    principal_sources,
    select_crown_jewels,
)
from cloudg.graph._attack_paths_model import (
    _ENTRY_ATTR,
    _HEURISTIC_NOTE,
    _SEVERITY_FLOORS,
    _SUPER_SOURCE,
    _TIER_ZERO_CLASSES,
    CROWN_JEWEL_TAG,
    DEFAULT_LIKELIHOODS,
    IMPACT_BY_CLASS,
    LAYER_IDENTITY,
    LAYER_INVENTORY,
    LAYER_NETWORK,
    MAX_HOPS,
    MAX_K,
    PRINCIPAL_TYPES,
    RULE_INTERNET_TO_CROWN_JEWEL,
    RULE_PRINCIPAL_TO_TIER_ZERO,
    AttackPathReport,
    ChokePoint,
    ExposureReport,
    PathEdge,
    PathSearchOptions,
    PathSearchSettings,
    RankedPath,
)
from cloudg.graph._attack_paths_search import (
    _hop_depths,
    _name,
    _sort_key,
    find_ranked_attack_paths,
    rank_attack_paths,
)
from cloudg.graph._attack_paths_search import _path_id as _path_id
from cloudg.graph.ports import INTERNET_CIDRS
from cloudg.graph.reachability import asset_key
from cloudg.identity.model import PATHS_SOURCE_TOOL, analysis_finding
from cloudg.schema.models import Finding, Severity

# The analysis is split into private modules along its steps
# (_attack_paths_model, _attack_paths_graph, _attack_paths_search); every
# public name, and the private helpers the tests reach for, is re-exported
# here, so `from cloudg.graph.attack_paths import X` keeps working.
__all__ = [
    "CROWN_JEWEL_TAG",
    "DEFAULT_LIKELIHOODS",
    "IMPACT_BY_CLASS",
    "LAYER_IDENTITY",
    "LAYER_INVENTORY",
    "LAYER_NETWORK",
    "MAX_HOPS",
    "MAX_K",
    "PRINCIPAL_TYPES",
    "RULE_INTERNET_TO_CROWN_JEWEL",
    "RULE_PRINCIPAL_TO_TIER_ZERO",
    "AttackPathReport",
    "ChokePoint",
    "ExposureReport",
    "PathEdge",
    "PathSearchOptions",
    "PathSearchSettings",
    "RankedPath",
    "choke_points",
    "classify_target",
    "combine_graphs",
    "dominator_choke_points",
    "edge_likelihood",
    "find_ranked_attack_paths",
    "internet_sources",
    "path_findings",
    "principal_sources",
    "rank_attack_paths",
    "select_crown_jewels",
    "severity_for_score",
    "tier_zero_exposure",
]

logger = logging.getLogger(__name__)


# ----------------------------------------------------------------------
# Choke points and exposure
# ----------------------------------------------------------------------


def choke_points(
    graph: nx.Graph,
    paths: Iterable[RankedPath],
    *,
    include_endpoints: bool = False,
    limit: int | None = None,
) -> list[ChokePoint]:
    """Nodes and edges shared by the most ranked paths.

    ``share`` is the percent of ``paths`` that fixing the node or edge
    would remove. Path sources and targets are left out unless
    ``include_endpoints``. Sorted by path count, then kind and id.
    """
    path_list = list(paths)
    node_hits: dict[str, set[str]] = {}
    edge_hits: dict[tuple[str, str, str], set[str]] = {}
    for path in path_list:
        inner = path.nodes if include_endpoints else path.nodes[1:-1]
        for node in inner:
            node_hits.setdefault(node, set()).add(path.id)
        for edge in path.edges:
            edge_hits.setdefault((edge.source, edge.target, edge.label), set()).add(path.id)
    total = len(path_list)
    points = [_node_choke(graph, n, ids, total) for n, ids in node_hits.items()]
    points += [_edge_choke(e, ids, total) for e, ids in edge_hits.items()]
    points.sort(key=lambda c: (-c.path_count, c.kind, c.id))
    return points[:limit] if limit is not None else points


def _share(count: int, total: int) -> float:
    return round(100.0 * count / total, 2) if total else 0.0


def _node_choke(graph: nx.Graph, node: str, ids: set[str], total: int) -> ChokePoint:
    label = str(graph.nodes[node].get("asset_type", "")) if node in graph else ""
    return ChokePoint(
        kind="node",
        id=node,
        label=label,
        path_count=len(ids),
        share=_share(len(ids), total),
        path_ids=tuple(sorted(ids)),
    )


def _edge_choke(edge: tuple[str, str, str], ids: set[str], total: int) -> ChokePoint:
    source, target, label = edge
    return ChokePoint(
        kind="edge",
        id=f"{source} -> {target} [{label}]",
        label=label,
        path_count=len(ids),
        share=_share(len(ids), total),
        source=source,
        target=target,
        path_ids=tuple(sorted(ids)),
    )


def dominator_choke_points(
    graph: nx.Graph,
    sources: Iterable[str],
    targets: Iterable[str],
    *,
    likelihoods: Mapping[str, float] | None = None,
) -> list[ChokePoint]:
    """Nodes that every route from the sources to a target must pass.

    Uses the dominator tree of the attacker-move graph rooted at a
    super-source joined to ``sources``. ``path_count`` is the number of
    reachable targets a node dominates and ``share`` the percent of the
    reachable targets that fixing it cuts off. Sources and targets
    themselves are left out.
    """
    view = _weighted_view(graph, _likelihood_table(likelihoods))
    srcs = sorted({s for s in sources if s in view}, key=str)
    view.add_node(_SUPER_SOURCE)
    view.add_edges_from((_SUPER_SOURCE, s) for s in srcs)
    idom = nx.immediate_dominators(view, _SUPER_SOURCE)
    reachable = sorted({t for t in targets if t in idom and t != _SUPER_SOURCE}, key=str)
    excluded = set(srcs) | set(reachable) | {_SUPER_SOURCE}
    counts: Counter[str] = Counter()
    for target in reachable:
        counts.update(n for n in _dominators(idom, target) if n not in excluded)
    return _dominator_points(graph, counts, len(reachable))


def _dominator_points(graph: nx.Graph, counts: Counter[str], total: int) -> list[ChokePoint]:
    """One node choke point per dominating node, most targets cut off first."""
    points = [
        ChokePoint(
            kind="node",
            id=node,
            label=str(graph.nodes[node].get("asset_type", "")),
            path_count=count,
            share=_share(count, total),
        )
        for node, count in counts.items()
    ]
    points.sort(key=lambda c: (-c.path_count, c.id))
    return points


def _dominators(idom: Mapping[str, str], node: str) -> Iterator[str]:
    while node != _SUPER_SOURCE:
        parent = idom[node]
        if parent == node:
            return
        yield parent
        node = parent


def tier_zero_exposure(
    graph: nx.Graph,
    *,
    principals: Iterable[str] | None = None,
    targets: Iterable[str] | None = None,
    likelihoods: Mapping[str, float] | None = None,
    max_hops: int | None = None,
) -> ExposureReport:
    """Share of principals with any path to tier zero, from one reverse traversal.

    ``targets`` defaults to every tier zero or admin node, ``principals``
    to :func:`principal_sources` (tier zero excluded). Only edges with a
    likelihood above 0 count. ``max_hops`` limits the traversal depth
    (unlimited by default, as in BloodHound).
    """
    view = _weighted_view(graph, _likelihood_table(likelihoods))
    tgts = _exposure_targets(graph, view, targets)
    candidates = _exposure_candidates(graph, view, principals, set(tgts))
    cutoff = max_hops if max_hops is not None else view.number_of_nodes()
    reach = _hop_depths(view.predecessors, tgts, cutoff)
    exposed = tuple(p for p in candidates if p in reach)
    return ExposureReport(principals=len(candidates), exposed=exposed, targets=tuple(tgts))


def _exposure_targets(
    graph: nx.Graph, view: nx.DiGraph, targets: Iterable[str] | None
) -> list[str]:
    """The given targets, or every tier zero or admin node, that are in ``view``, sorted."""
    picked = targets if targets is not None else (n for n in graph if _is_tier_zero(graph, n))
    return [t for t in sorted(picked, key=str) if t in view]


def _exposure_candidates(
    graph: nx.Graph, view: nx.DiGraph, principals: Iterable[str] | None, target_set: set[str]
) -> list[str]:
    """The given principals (or :func:`principal_sources`) in ``view`` that are not targets."""
    pool = principals if principals is not None else principal_sources(graph)
    return sorted({p for p in pool if p in view and p not in target_set}, key=str)


# ----------------------------------------------------------------------
# Findings
# ----------------------------------------------------------------------


def severity_for_score(score: float) -> Severity:
    """Finding severity of a 0-10 path score."""
    return next((sev for floor, sev in _SEVERITY_FLOORS if score >= floor), Severity.INFO)


def _source_class(graph: nx.Graph, node: str) -> str | None:
    attrs = graph.nodes[node] if node in graph else {}
    if attrs.get(_ENTRY_ATTR) or str(attrs.get("name", node)) in INTERNET_CIDRS:
        return "internet"
    if node in graph and _is_principal(graph, node):
        return "principal"
    return None


def _finding_rule(graph: nx.Graph, path: RankedPath) -> tuple[str, str] | None:
    source_class = _source_class(graph, path.source)
    if source_class == "internet" and path.target_class != "other":
        return RULE_INTERNET_TO_CROWN_JEWEL, source_class
    if source_class == "principal" and path.target_class in _TIER_ZERO_CLASSES:
        return RULE_PRINCIPAL_TO_TIER_ZERO, source_class
    return None


def path_findings(paths: Iterable[RankedPath], graph: nx.Graph) -> list[Finding]:
    """``CLOUDG-PATH-*`` findings, one per (source class, target), from the best path.

    - ``CLOUDG-PATH-001``: a path from an internet entry point to a crown jewel.
    - ``CLOUDG-PATH-002``: a path from a principal to a tier zero or admin node.

    Severity follows the path score (:func:`severity_for_score`); ids are
    stable across runs (rule plus the target's ARN or id).
    """
    best: dict[tuple[str, str, str], RankedPath] = {}
    alternatives: Counter[tuple[str, str, str]] = Counter()
    for path in paths:
        rule = _finding_rule(graph, path)
        if rule is None:
            continue
        key = (rule[0], rule[1], path.target)
        alternatives[key] += 1
        if key not in best or _sort_key(path) < _sort_key(best[key]):
            best[key] = path
    findings = [
        _finding(graph, rule, source_class, path, alternatives[(rule, source_class, target)])
        for (rule, source_class, target), path in best.items()
    ]
    findings.sort(key=lambda f: (f.source_finding_id or "", f.id))
    return findings


def _finding(
    graph: nx.Graph, rule: str, source_class: str, path: RankedPath, count: int
) -> Finding:
    target_name = _name(graph, path.target)
    origin = "the internet" if source_class == "internet" else _name(graph, path.source)
    route = " -> ".join(_name(graph, n) for n in path.nodes)
    description = (
        f"{origin} can reach {target_name} ({path.target_class}) in {path.hops} hops, "
        f"likelihood {path.likelihood:.3f}, score {path.score:.2f} of 10. "
        f"{count} ranked path(s) lead here; the most likely one is shown. {_HEURISTIC_NOTE}"
    )
    return analysis_finding(
        rule=rule,
        key=f"{source_class}|{asset_key(graph, path.target)}",
        resource_id=path.target,
        resource_arn=str(graph.nodes[path.target].get("arn") or "") or None,
        severity=severity_for_score(path.score),
        title=f"Attack path from {origin} to {target_name}",
        description=description,
        source_tool=PATHS_SOURCE_TOOL,
        evidence="\n".join([route, *path.explanation, f"path id {path.id}"]),
        remediation=(
            "Break the path at its most shared link: remove the network exposure of the "
            "entry hop, or narrow the role, trust or permission on the identity hops. "
            "choke_points() lists the nodes and edges most paths share."
        ),
    )


# Names kept importable from this module after it was split into helper
# modules. Nothing here calls them; listing them marks them as deliberate
# re-exports rather than leftover imports.
_SPLIT_REEXPORTS = (_path_id,)
