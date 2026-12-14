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

import json
import logging
import math
import time
import uuid
from collections import Counter, deque
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from itertools import pairwise
from typing import Any

import networkx as nx

from cloudg.graph.ports import INTERNET_CIDRS, covers_all_ports, edge_port_ranges
from cloudg.graph.reachability import (
    NON_RESOURCE_TYPES,
    SENSITIVE_ASSET_TYPES,
    SENSITIVE_PORTS,
    ReachabilityAnalyzer,
    asset_key,
)
from cloudg.identity.model import (
    CONFIDENCE_CONDITIONAL,
    PATHS_SOURCE_TOOL,
    IdentityEdgeKind,
    IdentityGraph,
    analysis_finding,
)
from cloudg.schema.models import AssetType, EdgeType, Finding, Severity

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

LAYER_NETWORK = "network"
LAYER_INVENTORY = "inventory"
LAYER_IDENTITY = "identity"

# Node attribute that marks an internet entry point in a combined graph
_ENTRY_ATTR = "internet_entry"

CROWN_JEWEL_TAG = "cloudg:crown-jewel"

RULE_INTERNET_TO_CROWN_JEWEL = "CLOUDG-PATH-001"
RULE_PRINCIPAL_TO_TIER_ZERO = "CLOUDG-PATH-002"

# Hard caps: Yen's algorithm costs O(K N^3) for the first K paths
MAX_K = 50
MAX_HOPS = 16
_YEN_SKIP_FACTOR = 20  # over-long paths Yen may yield per requested path

# Added to every edge weight so that, of two equally likely routes, the
# shorter one wins (and p = 1 edges still cost a hop)
_HOP_EPSILON = 1e-6

_PATH_ID_NAMESPACE = uuid.uuid5(
    uuid.NAMESPACE_URL, "https://github.com/morpheuslord/cloudg#attack-path"
)
_SUPER_SOURCE = "\x00cloudg:attack-source"
_SUPER_SINK = "\x00cloudg:attack-sink"

# Edge likelihoods: provisional defaults (research notes, Homer et al. style
# mapping). Keys are an inventory edge type, "<edge type>:<relationship>",
# an identity kind, "network:*" for the network layer, or "modifier:*".
# A value of 0 hides that move. Labels missing from the table are hidden.
DEFAULT_LIKELIHOODS: dict[str, float] = {
    # network layer
    "network:entry:all_or_sensitive": 1.0,  # every port, or a sensitive one, open to the internet
    "network:entry:web": 0.6,  # only 80 / 443 open
    "network:entry:other": 0.8,  # other ports, or none recorded
    "network:hop": 1.0,  # traffic passes on to the next hop
    "network:arrive": 0.6,  # traffic reaching a workload / store compromises it
    # inventory layer
    EdgeType.ASSUMES_ROLE.value: 0.9,
    f"{EdgeType.ASSUMES_ROLE.value}:RUNS_ON": 0.95,  # credentials are on the host
    EdgeType.IAM_TRUST.value: 0.9,
    EdgeType.GRANTS_ACCESS.value: 0.8,
    EdgeType.IAM_POLICY_ATTACHMENT.value: 0.9,
    EdgeType.INVOKES.value: 0.5,
    EdgeType.USES_IMAGE.value: 0.5,
    EdgeType.ATTACHED_TO.value: 0.95,
    EdgeType.CONTAINS.value: 0.95,
    # identity layer
    IdentityEdgeKind.MEMBER_OF.value: 1.0,
    IdentityEdgeKind.CAN_ASSUME.value: 0.9,
    IdentityEdgeKind.CAN_IMPERSONATE.value: 0.95,
    IdentityEdgeKind.CAN_CREATE_KEY.value: 0.95,
    IdentityEdgeKind.CAN_PASS_ROLE.value: 0.5,
    IdentityEdgeKind.CAN_DEPLOY_AS.value: 0.9,
    IdentityEdgeKind.CAN_CONTROL_WORKLOAD.value: 0.7,
    IdentityEdgeKind.RUNS_AS.value: 0.95,
    IdentityEdgeKind.CAN_ADD_CREDENTIAL.value: 0.95,
    IdentityEdgeKind.CAN_ADD_MEMBER.value: 0.95,
    IdentityEdgeKind.CAN_GRANT_ROLE.value: 0.95,
    IdentityEdgeKind.CAN_MODIFY_POLICY.value: 0.95,
    IdentityEdgeKind.CAN_RESET_PASSWORD.value: 0.8,
    IdentityEdgeKind.CAN_READ_SECRETS.value: 0.9,
    IdentityEdgeKind.CAN_ELEVATE.value: 0.9,
    IdentityEdgeKind.CAN_FEDERATE.value: 0.8,
    IdentityEdgeKind.ADMIN_TO.value: 1.0,
    IdentityEdgeKind.TRUSTS.value: 0.9,
    # multipliers
    "modifier:conditional": 0.5,
    "modifier:pim_eligible": 0.7,
    "modifier:possibly_denied": 0.5,
}

# Target classes and their impact (0-10)
IMPACT_BY_CLASS: dict[str, float] = {
    "tier_zero": 10.0,
    "admin": 10.0,
    "crown_jewel": 9.0,
    "secret_store": 8.0,
    "data_store": 8.0,
    "selected_type": 7.0,
    "other": 5.0,
}
_TIER_ZERO_CLASSES = frozenset({"tier_zero", "admin"})

PRINCIPAL_TYPES = frozenset(
    t.value
    for t in (
        AssetType.IAM_USER,
        AssetType.IAM_ROLE,
        AssetType.IAM_GROUP,
        AssetType.SERVICE_PRINCIPAL,
        AssetType.IDENTITY_USER,
        AssetType.IDENTITY_GROUP,
        AssetType.K8S_SERVICE_ACCOUNT,
    )
)
_SECRET_TYPES = frozenset(
    t.value for t in (AssetType.KMS_KEY, AssetType.SECRET, AssetType.KEY_VAULT)
)
_DATA_TYPES = frozenset(t.value for t in SENSITIVE_ASSET_TYPES)

# Network hops into these pass traffic on; they are not compromised by it
_PASS_THROUGH_TYPES = (
    frozenset(t.value for t in NON_RESOURCE_TYPES)
    | frozenset(
        t.value
        for t in (
            AssetType.VPC,
            AssetType.VNET,
            AssetType.SUBNET,
            AssetType.ROUTE_TABLE,
            AssetType.INTERNET_GATEWAY,
            AssetType.NAT_GATEWAY,
            AssetType.TRANSIT_GATEWAY,
            AssetType.PEERING_CONNECTION,
            AssetType.ELASTIC_IP,
            AssetType.NETWORK_INTERFACE,
            AssetType.LOAD_BALANCER,
            AssetType.CLOUDFRONT,
            AssetType.CDN,
            AssetType.API_GATEWAY,
            AssetType.VPC_ENDPOINT,
            AssetType.NETWORK_FIREWALL,
            AssetType.WAF_WEB_ACL,
        )
    )
    | {"EXTERNAL"}
)

# Dropped from path ids, as the exposure findings skip them
_PASS_THROUGH_FILTERS = frozenset(t.value for t in NON_RESOURCE_TYPES)

_WEB_PORTS = frozenset({80, 443})
_ADMIN_ATTRS = ("is_admin", "admin", "is_admin_equivalent", "admin_equivalent")
_TRUTHY_TAG_VALUES = frozenset({"", "true", "1", "yes", "y", "on"})

_SEVERITY_FLOORS: tuple[tuple[float, Severity], ...] = (
    (9.0, Severity.CRITICAL),
    (7.0, Severity.HIGH),
    (4.0, Severity.MEDIUM),
    (1.0, Severity.LOW),
)

_HEURISTIC_NOTE = (
    "Likelihoods multiply per-step defaults that assume independent steps; "
    "they rank paths and are not calibrated probabilities."
)


# ----------------------------------------------------------------------
# Result types
# ----------------------------------------------------------------------


@dataclass(frozen=True)
class PathEdge:
    """One attacker move on a ranked path."""

    source: str
    target: str
    label: str  # inventory edge type, identity kind, or network edge type
    layer: str  # network / inventory / identity
    likelihood: float
    reversed: bool = False
    primitive_id: str = ""
    confidence: str = ""

    def to_json(self) -> dict[str, Any]:
        return {
            "confidence": self.confidence,
            "label": self.label,
            "layer": self.layer,
            "likelihood": round(self.likelihood, 6),
            "primitive_id": self.primitive_id,
            "reversed": self.reversed,
            "source": self.source,
            "target": self.target,
        }


@dataclass(frozen=True)
class RankedPath:
    """An entry-to-target attack path with its likelihood, impact and score."""

    id: str
    source: str
    target: str
    target_class: str
    nodes: tuple[str, ...]
    edges: tuple[PathEdge, ...]
    likelihood: float
    impact: float
    score: float  # likelihood x impact, 0-10
    explanation: tuple[str, ...] = ()

    @property
    def hops(self) -> int:
        return len(self.edges)

    def to_json(self) -> dict[str, Any]:
        return {
            "edges": [e.to_json() for e in self.edges],
            "explanation": list(self.explanation),
            "hops": self.hops,
            "id": self.id,
            "impact": self.impact,
            "likelihood": round(self.likelihood, 6),
            "nodes": list(self.nodes),
            "score": self.score,
            "source": self.source,
            "target": self.target,
            "target_class": self.target_class,
        }


@dataclass
class AttackPathReport:
    """Ranked paths plus what the search did to find them."""

    paths: list[RankedPath] = field(default_factory=list)
    truncated: bool = False  # a cap or the time budget cut the search short
    sources: int = 0
    targets: int = 0
    pruned_nodes: int = 0
    pruned_edges: int = 0
    elapsed_s: float = 0.0

    def to_json(self) -> dict[str, Any]:
        return {
            "elapsed_s": round(self.elapsed_s, 3),
            "note": _HEURISTIC_NOTE,
            "paths": [p.to_json() for p in self.paths],
            "pruned_edges": self.pruned_edges,
            "pruned_nodes": self.pruned_nodes,
            "sources": self.sources,
            "targets": self.targets,
            "truncated": self.truncated,
        }


@dataclass(frozen=True)
class ChokePoint:
    """A node or edge many attack paths go through."""

    kind: str  # "node" or "edge"
    id: str  # node id, or "source -> target [label]"
    label: str
    path_count: int
    share: float  # percent of the paths (or targets) cut off by fixing it
    source: str = ""
    target: str = ""
    path_ids: tuple[str, ...] = ()

    def to_json(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "kind": self.kind,
            "label": self.label,
            "path_count": self.path_count,
            "path_ids": list(self.path_ids),
            "share": self.share,
            "source": self.source,
            "target": self.target,
        }


@dataclass(frozen=True)
class ExposureReport:
    """Share of principals with any path to tier zero (BloodHound-style exposure)."""

    principals: int
    exposed: tuple[str, ...]
    targets: tuple[str, ...]

    @property
    def share(self) -> float:
        """Percent of principals that can reach tier zero."""
        return round(100.0 * len(self.exposed) / self.principals, 2) if self.principals else 0.0

    def to_json(self) -> dict[str, Any]:
        return {
            "exposed": list(self.exposed),
            "exposed_count": len(self.exposed),
            "principals": self.principals,
            "share": self.share,
            "targets": list(self.targets),
        }


# ----------------------------------------------------------------------
# Combined analysis graph
# ----------------------------------------------------------------------


def combine_graphs(
    inventory: nx.DiGraph,
    identity: IdentityGraph | None = None,
    *,
    include_network: bool = True,
) -> nx.MultiDiGraph:
    """One analysis graph of attacker moves from the inventory and identity graphs.

    Nodes keep every attribute of both inputs (identity attributes win on a
    clash, tier zero marks are kept). Edges are the moves listed in the
    module docstring; each carries ``layer``, ``reversed`` and either
    ``edge_type`` (network and inventory) or ``kind`` (identity), plus the
    original edge's attributes. Internet entry points get
    ``internet_entry=True``. Neither input is modified.
    """
    combined = nx.MultiDiGraph(cloudg_attack_graph=True)
    _merge_nodes(combined, inventory.nodes(data=True))
    if identity is not None:
        _merge_nodes(combined, identity.graph.nodes(data=True))
        for node in sorted(identity.tier_zero):
            combined.nodes[node]["tier_zero"] = True
    if include_network:
        _add_network_edges(combined, inventory)
    _add_inventory_edges(combined, inventory)
    if identity is not None:
        _add_identity_edges(combined, identity)
    return combined


def _copy_value(value: Any) -> Any:
    if isinstance(value, list):
        return list(value)
    if isinstance(value, dict):
        return dict(value)
    if isinstance(value, set):
        return set(value)
    return value


def _merge_nodes(combined: nx.MultiDiGraph, nodes: Iterable[tuple[Any, dict]]) -> None:
    for node, data in sorted(nodes, key=lambda item: str(item[0])):
        attrs = {k: _copy_value(v) for k, v in data.items() if v is not None}
        if node in combined:
            combined.nodes[node].update(attrs)
        else:
            combined.add_node(node, **attrs)


def _add_network_edges(combined: nx.MultiDiGraph, inventory: nx.DiGraph) -> None:
    """Network-flow hops, the same set :func:`network_flow_graph` builds."""
    analyzer = ReachabilityAnalyzer(inventory)
    for entry in analyzer.internet_entry_points():
        combined.nodes[entry][_ENTRY_ATTR] = True
    for node in sorted(inventory.nodes, key=str):
        for nxt, data, walked_back in analyzer.flow_hops(node):
            _add_network_edge(combined, node, nxt, data, walked_back)


def _add_network_edge(
    combined: nx.MultiDiGraph, node: str, nxt: str, data: dict, walked_back: bool
) -> None:
    key = LAYER_NETWORK
    if combined.has_edge(node, nxt, key=key):
        existing = combined.edges[node, nxt, key]
        ports = [p for p in (existing.get("port_range"), data.get("port_range")) if p]
        existing["port_range"] = ",".join(dict.fromkeys(ports))
        return
    attrs = {k: _copy_value(v) for k, v in data.items()}
    attrs.update(layer=LAYER_NETWORK, reversed=walked_back)
    combined.add_edge(node, nxt, key=key, **attrs)


def _node_type(graph: nx.Graph, node: str) -> str:
    return str(graph.nodes[node].get("asset_type", "")) if node in graph else ""


def _forward(_graph: nx.DiGraph, _u: str, _v: str) -> bool | None:
    return False


def _reverse(_graph: nx.DiGraph, _u: str, _v: str) -> bool | None:
    return True


def _attached_move(graph: nx.DiGraph, u: str, _v: str) -> bool | None:
    source_type = _node_type(graph, u)
    if source_type == AssetType.ACCESS_KEY.value:
        return False
    if source_type == AssetType.EBS_VOLUME.value:
        return True
    return None


def _contains_move(graph: nx.DiGraph, _u: str, v: str) -> bool | None:
    return True if _node_type(graph, v) == AssetType.ACCESS_KEY.value else None


# edge type -> rule returning the walk direction (False forward, True
# reversed) or None when that edge is not an attacker move
_INVENTORY_MOVES: dict[str, Callable[[nx.DiGraph, str, str], bool | None]] = {
    EdgeType.ASSUMES_ROLE.value: _forward,
    EdgeType.IAM_TRUST.value: _forward,
    EdgeType.GRANTS_ACCESS.value: _forward,
    EdgeType.IAM_POLICY_ATTACHMENT.value: _forward,
    EdgeType.INVOKES.value: _forward,
    EdgeType.USES_IMAGE.value: _reverse,
    EdgeType.ATTACHED_TO.value: _attached_move,
    EdgeType.CONTAINS.value: _contains_move,
}


def _add_inventory_edges(combined: nx.MultiDiGraph, inventory: nx.DiGraph) -> None:
    for u, v, data in _iter_plain_edges(inventory):
        edge_type = str(data.get("edge_type", ""))
        rule = _INVENTORY_MOVES.get(edge_type)
        walked_back = rule(inventory, u, v) if rule else None
        if walked_back is None:
            continue
        src, dst = (v, u) if walked_back else (u, v)
        key = f"{LAYER_INVENTORY}:{edge_type}" + (":rev" if walked_back else "")
        if combined.has_edge(src, dst, key=key):
            continue
        attrs = {k: _copy_value(v2) for k, v2 in data.items()}
        attrs.update(layer=LAYER_INVENTORY, reversed=walked_back)
        combined.add_edge(src, dst, key=key, **attrs)


def _iter_plain_edges(graph: nx.DiGraph) -> Iterator[tuple[str, str, dict]]:
    for u in sorted(graph.nodes, key=str):
        for _u, v, data in graph.out_edges(u, data=True):
            yield u, v, data


def _add_identity_edges(combined: nx.MultiDiGraph, identity: IdentityGraph) -> None:
    edges = sorted(identity.graph.edges(keys=True, data=True), key=lambda e: (e[0], e[1], e[2]))
    for u, v, key, data in edges:
        walked_back = data.get("kind") == IdentityEdgeKind.TRUSTS.value
        src, dst = (v, u) if walked_back else (u, v)
        edge_key = f"{LAYER_IDENTITY}:{key}" + (":rev" if walked_back else "")
        if combined.has_edge(src, dst, key=edge_key):
            continue
        attrs = {k: _copy_value(val) for k, val in data.items()}
        attrs.update(layer=LAYER_IDENTITY, reversed=walked_back)
        combined.add_edge(src, dst, key=edge_key, **attrs)


# ----------------------------------------------------------------------
# Likelihoods
# ----------------------------------------------------------------------


def _likelihood_table(overrides: Mapping[str, float] | None) -> dict[str, float]:
    table = dict(DEFAULT_LIKELIHOODS)
    for key, value in (overrides or {}).items():
        number = float(value)
        if not 0.0 <= number <= 1.0:
            raise ValueError(f"likelihood for {key!r} must be between 0 and 1, got {value!r}")
        table[str(key)] = number
    return table


def _edge_label(data: Mapping[str, Any]) -> str:
    return str(data.get("kind") or data.get("edge_type") or "")


def edge_likelihood(
    graph: nx.Graph,
    u: str,
    v: str,
    data: Mapping[str, Any],
    likelihoods: Mapping[str, float] | None = None,
) -> float:
    """Likelihood ``p`` in ``[0, 1]`` that an attacker holding ``u`` gains ``v``.

    ``data`` is the attribute dict of one edge of a graph built by
    :func:`combine_graphs`. 0 means the edge is not an attacker move.
    ``likelihoods`` overrides entries of :data:`DEFAULT_LIKELIHOODS`.
    """
    table = _likelihood_table(likelihoods)
    return _likelihood(graph, u, v, data, table)


def _likelihood(
    graph: nx.Graph, u: str, v: str, data: Mapping[str, Any], table: Mapping[str, float]
) -> float:
    if data.get("layer") == LAYER_NETWORK:
        base = _network_likelihood(graph, u, v, data, table)
    else:
        base = _label_likelihood(data, table)
    return base * _modifier(data, table) if base > 0 else 0.0


def _label_likelihood(data: Mapping[str, Any], table: Mapping[str, float]) -> float:
    label = _edge_label(data)
    relationship = data.get("relationship")
    if relationship and f"{label}:{relationship}" in table:
        return table[f"{label}:{relationship}"]
    return table.get(label, 0.0)


def _network_likelihood(
    graph: nx.Graph, u: str, v: str, data: Mapping[str, Any], table: Mapping[str, float]
) -> float:
    if graph.nodes[u].get(_ENTRY_ATTR):
        hop = table[f"network:entry:{_entry_class(data)}"]
    else:
        hop = table["network:hop"]
    return hop * _arrive_likelihood(graph, v, table)


def _entry_class(data: Mapping[str, Any]) -> str:
    ranges = edge_port_ranges(data)
    if not ranges:
        return "other"
    if covers_all_ports(ranges) or any(
        lo <= port <= hi for port in SENSITIVE_PORTS for lo, hi in ranges
    ):
        return "all_or_sensitive"
    if all(lo == hi and lo in _WEB_PORTS for lo, hi in ranges):
        return "web"
    return "other"


def _arrive_likelihood(graph: nx.Graph, v: str, table: Mapping[str, float]) -> float:
    attrs = graph.nodes[v]
    if str(attrs.get("asset_type", "")) in _PASS_THROUGH_TYPES:
        return 1.0
    exploitability = attrs.get("exploitability")
    if isinstance(exploitability, (int, float)) and 0.0 < exploitability <= 1.0:
        return float(exploitability)
    return table["network:arrive"]


def _is_conditional(data: Mapping[str, Any]) -> bool:
    return bool(
        data.get("confidence") == CONFIDENCE_CONDITIONAL
        or data.get("conditions")
        or data.get("condition")
        or data.get("external_id_required")
    )


def _modifier(data: Mapping[str, Any], table: Mapping[str, float]) -> float:
    factor = 1.0
    if _is_conditional(data):
        factor *= table["modifier:conditional"]
    if data.get("pim_eligible") or data.get("eligible"):
        factor *= table["modifier:pim_eligible"]
    if data.get("possibly_denied"):
        factor *= table["modifier:possibly_denied"]
    return factor


def _iter_edges(graph: nx.Graph) -> Iterator[tuple[str, str, str, dict]]:
    if graph.is_multigraph():
        for u, v, key, data in graph.edges(keys=True, data=True):
            yield u, v, str(key), data
    else:
        for u, v, data in graph.edges(data=True):
            yield u, v, _edge_label(data), data


def _weighted_view(graph: nx.Graph, table: Mapping[str, float]) -> nx.DiGraph:
    """Simple digraph of the most likely move per node pair, built in sorted order."""
    best: dict[tuple[str, str], tuple[float, str, dict]] = {}
    for u, v, key, data in _iter_edges(graph):
        if u == v:
            continue
        p = _likelihood(graph, u, v, data, table)
        if p > 0 and _better(p, key, best.get((u, v))):
            best[(u, v)] = (p, key, data)
    view = nx.DiGraph()
    view.add_nodes_from(sorted(graph.nodes, key=str))
    for (u, v), (p, key, data) in sorted(best.items()):
        view.add_edge(u, v, p=p, w=-math.log(p) + _HOP_EPSILON, key=key, data=data)
    return view


def _better(p: float, key: str, current: tuple[float, str, dict] | None) -> bool:
    """Whether a parallel edge beats the current one: more likely, then smaller key."""
    if current is None:
        return True
    return p > current[0] or (p == current[0] and key < current[1])


# ----------------------------------------------------------------------
# Sources and targets
# ----------------------------------------------------------------------


def internet_sources(graph: nx.Graph) -> list[str]:
    """Internet entry points of ``graph``, sorted.

    On a :func:`combine_graphs` graph these are the nodes marked
    ``internet_entry``; on an inventory graph they come from
    :meth:`ReachabilityAnalyzer.internet_entry_points`.
    """
    marked = [n for n, d in graph.nodes(data=True) if d.get(_ENTRY_ATTR)]
    if marked:
        return sorted(marked, key=str)
    return sorted(ReachabilityAnalyzer(graph).internet_entry_points(), key=str)


def _is_principal(graph: nx.Graph, node: str) -> bool:
    attrs = graph.nodes[node]
    return bool(attrs.get("principal")) or str(attrs.get("asset_type", "")) in PRINCIPAL_TYPES


def _is_admin(attrs: Mapping[str, Any]) -> bool:
    if any(attrs.get(name) for name in _ADMIN_ATTRS):
        return True
    metadata = attrs.get("metadata")
    return isinstance(metadata, Mapping) and any(metadata.get(name) for name in _ADMIN_ATTRS)


def _is_tier_zero(graph: nx.Graph, node: str) -> bool:
    attrs = graph.nodes[node]
    return bool(attrs.get("tier_zero")) or _is_admin(attrs)


def principal_sources(
    graph: nx.Graph,
    *,
    ids: Iterable[str] | None = None,
    types: Iterable[AssetType | str] | None = None,
    exclude_tier_zero: bool = True,
) -> list[str]:
    """Principals to start paths from, sorted.

    ``ids`` picks nodes explicitly. Otherwise every node whose
    ``asset_type`` is in ``types`` (default :data:`PRINCIPAL_TYPES`) or that
    carries ``principal=True``; tier zero and admin nodes are left out
    unless ``exclude_tier_zero`` is False.
    """
    if ids is not None:
        return sorted({n for n in ids if n in graph}, key=str)
    wanted = _type_values(types) if types is not None else None
    picked = []
    for node, attrs in graph.nodes(data=True):
        match = (
            str(attrs.get("asset_type", "")) in wanted
            if wanted is not None
            else _is_principal(graph, node)
        )
        if match and not (exclude_tier_zero and _is_tier_zero(graph, node)):
            picked.append(node)
    return sorted(picked, key=str)


def _type_values(types: Iterable[AssetType | str]) -> frozenset[str]:
    return frozenset(t.value if isinstance(t, AssetType) else str(t) for t in types)


def _tags(attrs: Mapping[str, Any]) -> Mapping[str, Any]:
    tags = attrs.get("tags")
    if isinstance(tags, Mapping):
        return tags
    if isinstance(tags, str) and tags.startswith("{"):
        try:
            parsed = json.loads(tags)
        except ValueError:
            return {}
        return parsed if isinstance(parsed, Mapping) else {}
    return {}


def _has_tag(attrs: Mapping[str, Any], tag_key: str) -> bool:
    tags = _tags(attrs)
    if tag_key not in tags:
        return False
    return str(tags[tag_key]).strip().lower() in _TRUTHY_TAG_VALUES


def classify_target(
    graph: nx.Graph,
    node: str,
    *,
    types: Iterable[AssetType | str] = (),
    ids: Iterable[str] = (),
    tag_key: str = CROWN_JEWEL_TAG,
    include_defaults: bool = True,
) -> str | None:
    """Crown-jewel class of ``node`` (a key of :data:`IMPACT_BY_CLASS`), or None."""
    attrs = graph.nodes[node]
    asset_type = str(attrs.get("asset_type", ""))
    checks = (
        ("tier_zero", bool(attrs.get("tier_zero"))),
        ("admin", include_defaults and _is_admin(attrs)),
        ("crown_jewel", bool(attrs.get("crown_jewel")) or node in set(ids)),
        ("crown_jewel", _has_tag(attrs, tag_key)),
        ("secret_store", include_defaults and asset_type in _SECRET_TYPES),
        ("data_store", include_defaults and asset_type in _DATA_TYPES),
        ("selected_type", asset_type in _type_values(types)),
    )
    return next((name for name, hit in checks if hit), None)


def select_crown_jewels(
    graph: nx.Graph,
    *,
    types: Iterable[AssetType | str] | None = None,
    ids: Iterable[str] | None = None,
    tag_key: str = CROWN_JEWEL_TAG,
    include_defaults: bool = True,
) -> dict[str, str]:
    """Crown-jewel targets of ``graph``: node id -> class, sorted by id.

    Always included: nodes marked ``tier_zero`` or ``crown_jewel``, nodes
    tagged ``tag_key`` (value empty, ``true``, ``1`` or ``yes``), the given
    ``ids`` and nodes of the given ``types``. With ``include_defaults``
    also admin-flagged nodes (``is_admin`` and similar attributes),
    secret stores (KMS keys, secrets, key vaults) and the data stores of
    :data:`~cloudg.graph.reachability.SENSITIVE_ASSET_TYPES`.
    """
    id_set = set(ids or ())
    type_set = _type_values(types or ())
    picked: dict[str, str] = {}
    for node in sorted(graph.nodes, key=str):
        cls = classify_target(
            graph,
            node,
            types=type_set,
            ids=id_set,
            tag_key=tag_key,
            include_defaults=include_defaults,
        )
        if cls is not None:
            picked[node] = cls
    return picked


# ----------------------------------------------------------------------
# Ranked search
# ----------------------------------------------------------------------


def _check_limits(k: int, max_hops: int, time_budget_s: float) -> tuple[int, int]:
    if k < 0 or max_hops < 1 or time_budget_s < 0:
        raise ValueError("k must be >= 0, max_hops >= 1 and time_budget_s >= 0")
    return min(k, MAX_K), min(max_hops, MAX_HOPS)


def _hop_depths(
    neighbours: Callable[[str], Iterable[str]], starts: Iterable[str], cutoff: int
) -> dict[str, int]:
    depth = {node: 0 for node in starts}
    queue = deque(depth)
    while queue:
        node = queue.popleft()
        if depth[node] >= cutoff:
            continue
        for nxt in neighbours(node):
            if nxt not in depth:
                depth[nxt] = depth[node] + 1
                queue.append(nxt)
    return depth


def _prune(view: nx.DiGraph, sources: list[str], targets: list[str], max_hops: int) -> nx.DiGraph:
    """The moves that lie on some source -> target route of at most ``max_hops`` hops.

    One forward BFS from the sources and one backward BFS from the targets
    give every node's hop distance from either end; an edge ``u -> v`` is
    kept only when ``hops(source, u) + 1 + hops(v, target) <= max_hops``.
    That is the MulVAL-style "descendants of the entries intersected with
    ancestors of the targets", tightened to the hop limit per edge rather
    than per node, so Yen's algorithm later sees fewer dead ends.
    """
    forward = _hop_depths(view.successors, sources, max_hops)
    backward = _hop_depths(view.predecessors, targets, max_hops)
    kept = [
        (u, v)
        for u, v in view.edges
        if u in forward and v in backward and forward[u] + 1 + backward[v] <= max_hops
    ]
    return view.edge_subgraph(kept).copy()


@dataclass
class _Search:
    graph: nx.Graph
    view: nx.DiGraph
    classes: dict[str, str]
    max_hops: int
    deadline: float
    truncated: bool = False
    found: dict[str, RankedPath] = field(default_factory=dict)

    def out_of_time(self) -> bool:
        if time.monotonic() > self.deadline:
            self.truncated = True
        return self.truncated

    def add(self, nodes: list[str]) -> bool:
        if len(nodes) < 2 or len(nodes) - 1 > self.max_hops:
            return False
        path = _build_path(self.graph, self.view, nodes, self.classes[nodes[-1]])
        current = self.found.get(path.id)
        if current is None or _sort_key(path) < _sort_key(current):
            self.found[path.id] = path
        return True


def _sort_key(path: RankedPath) -> tuple:
    return (-path.score, -path.likelihood, path.hops, path.nodes)


def rank_attack_paths(
    graph: nx.Graph,
    sources: Iterable[str],
    targets: Iterable[str] | Mapping[str, str],
    *,
    k: int = 10,
    max_hops: int = 8,
    time_budget_s: float = 30.0,
    likelihoods: Mapping[str, float] | None = None,
    per_target: bool = True,
    max_results: int = 500,
) -> AttackPathReport:
    """Ranked attack paths from ``sources`` to ``targets``, with search statistics.

    ``graph`` is normally a :func:`combine_graphs` graph. ``targets`` is an
    iterable of node ids or a mapping node -> class (as
    :func:`select_crown_jewels` returns); unmapped targets are classified
    with :func:`classify_target`, or ``other``.

    The search never enumerates all simple paths:

    1. prune to nodes ``n`` with ``hops(source, n) + hops(n, target) <=
       max_hops`` (one forward and one backward BFS);
    2. with ``per_target``, the most likely path to every target from one
       multi-source Dijkstra run (weight ``-ln p``); a target whose best
       path is longer than ``max_hops`` gets the best path within the limit
       from one hop-bounded relaxation over the pruned graph;
    3. with ``k > 0``, the ``k`` most likely paths overall from Yen's
       algorithm between a super-source and a super-sink.

    ``k`` is capped at :data:`MAX_K` and ``max_hops`` at :data:`MAX_HOPS`.
    When ``time_budget_s`` runs out the search stops and the report is
    marked ``truncated``. Paths are deduplicated by id (keeping the best)
    and sorted by score, likelihood, hops and nodes; at most
    ``max_results`` are returned.
    """
    started = time.monotonic()
    k, max_hops = _check_limits(k, max_hops, time_budget_s)
    table = _likelihood_table(likelihoods)
    srcs = sorted({n for n in sources if n in graph}, key=str)
    classes = _target_classes(graph, targets)
    tgts = sorted(classes, key=str)
    report = AttackPathReport(sources=len(srcs), targets=len(tgts))
    if srcs and tgts:
        view = _prune(_weighted_view(graph, table), srcs, tgts, max_hops)
        report.pruned_nodes, report.pruned_edges = view.number_of_nodes(), view.number_of_edges()
        search = _Search(graph, view, classes, max_hops, started + time_budget_s)
        _run_search(search, srcs, [t for t in tgts if t in view], k, per_target)
        ranked = sorted(search.found.values(), key=_sort_key)
        report.truncated = search.truncated or len(ranked) > max_results
        report.paths = ranked[:max_results]
    report.elapsed_s = time.monotonic() - started
    return report


def find_ranked_attack_paths(
    graph: nx.Graph,
    sources: Iterable[str],
    targets: Iterable[str] | Mapping[str, str],
    *,
    k: int = 10,
    max_hops: int = 8,
    time_budget_s: float = 30.0,
    likelihoods: Mapping[str, float] | None = None,
    per_target: bool = True,
    max_results: int = 500,
) -> list[RankedPath]:
    """The paths of :func:`rank_attack_paths`, best first."""
    return rank_attack_paths(
        graph,
        sources,
        targets,
        k=k,
        max_hops=max_hops,
        time_budget_s=time_budget_s,
        likelihoods=likelihoods,
        per_target=per_target,
        max_results=max_results,
    ).paths


def _target_classes(graph: nx.Graph, targets: Iterable[str] | Mapping[str, str]) -> dict[str, str]:
    given = dict(targets) if isinstance(targets, Mapping) else dict.fromkeys(targets, "")
    classes: dict[str, str] = {}
    for node, cls in given.items():
        if node in graph:
            classes[node] = cls or classify_target(graph, node) or "other"
    return classes


def _run_search(
    search: _Search, sources: list[str], targets: list[str], k: int, per_target: bool
) -> None:
    if not targets:
        return
    if per_target:
        _best_per_target(search, sources, targets)
    if k and not search.out_of_time():
        view = search.view
        view.add_node(_SUPER_SOURCE)
        view.add_edges_from((_SUPER_SOURCE, s, {"w": 0.0}) for s in sources if s in view)
        _top_k(search, targets, k)


def _best_per_target(search: _Search, sources: list[str], targets: list[str]) -> None:
    """The most likely path to every target within the hop limit.

    One multi-source Dijkstra run gives the most likely path to every
    target. Most of those fit the hop limit; for the ones that do not, a
    hop-bounded relaxation (:func:`_bounded_best_paths`) finds the most
    likely path that does, in ``O(max_hops x edges)``.
    """
    starts = [s for s in sources if s in search.view]
    if not starts:
        return
    _dist, paths = nx.multi_source_dijkstra(search.view, starts, weight="w")
    too_long = []
    for target in targets:
        nodes = paths.get(target)
        if nodes is not None and len(nodes) > 1 and not search.add(nodes):
            too_long.append(target)
    if too_long and not search.out_of_time():
        bounded = _bounded_best_paths(search, starts)
        for target in too_long:
            if target in bounded:
                search.add(bounded[target])


def _bounded_best_paths(search: _Search, sources: list[str]) -> dict[str, list[str]]:
    """Most likely path of at most ``max_hops`` hops to every node (hop-layered relaxation).

    Layer ``h`` holds the best weight of an ``h``-hop route to each node.
    A node is carried to the next layer only when this layer beats every
    shorter route to it: a longer, no more likely prefix can never lead to
    a better route. Weights are positive, so the best route is a simple
    path. Ties keep the first route found in sorted order.
    """
    frontier = {s: 0.0 for s in sources}
    best = dict(frontier)
    layer_of = dict.fromkeys(sources, 0)
    preds: list[dict[str, str]] = []
    for hop in range(1, search.max_hops + 1):
        if not frontier or search.out_of_time():
            break
        reached, pred = _relax_layer(search.view, frontier)
        preds.append(pred)
        frontier = {v: d for v, d in reached.items() if d < best.get(v, math.inf)}
        best.update(frontier)
        layer_of.update(dict.fromkeys(frontier, hop))
    return {node: _walk_back(node, hop, preds) for node, hop in layer_of.items() if hop}


def _relax_layer(
    view: nx.DiGraph, frontier: Mapping[str, float]
) -> tuple[dict[str, float], dict[str, str]]:
    reached: dict[str, float] = {}
    pred: dict[str, str] = {}
    for u in sorted(frontier, key=str):
        for v, attrs in view.adj[u].items():
            weight = frontier[u] + attrs["w"]
            if weight < reached.get(v, math.inf):
                reached[v] = weight
                pred[v] = u
    return reached, pred


def _walk_back(node: str, hop: int, preds: list[dict[str, str]]) -> list[str]:
    nodes = [node]
    for layer in range(hop - 1, -1, -1):
        nodes.append(preds[layer][nodes[-1]])
    return nodes[::-1]


def _top_k(search: _Search, targets: list[str], k: int) -> None:
    view = search.view
    view.add_node(_SUPER_SINK)
    view.add_edges_from((t, _SUPER_SINK, {"w": 0.0}) for t in targets)
    accepted = skipped = 0
    candidates = nx.shortest_simple_paths(view, _SUPER_SOURCE, _SUPER_SINK, weight="w")
    for nodes in _no_path_is_empty(candidates):
        if search.out_of_time():
            return
        if search.add(nodes[1:-1]):
            accepted += 1
        else:
            skipped += 1
        if accepted >= k:
            return
        if skipped > k * _YEN_SKIP_FACTOR:
            search.truncated = True
            return


def _no_path_is_empty(paths: Iterator[list[str]]) -> Iterator[list[str]]:
    """Yen's generator raises when the sink is unreachable; treat that as no paths."""
    try:
        yield from paths
    except nx.NetworkXNoPath:
        return


# ----------------------------------------------------------------------
# Path construction
# ----------------------------------------------------------------------


def _name(graph: nx.Graph, node: str) -> str:
    return str(graph.nodes[node].get("name") or node) if node in graph else str(node)


def _path_edge(view: nx.DiGraph, u: str, v: str) -> PathEdge:
    attrs = view.edges[u, v]
    data = attrs["data"]
    return PathEdge(
        source=u,
        target=v,
        label=_edge_label(data),
        layer=str(data.get("layer", "")),
        likelihood=attrs["p"],
        reversed=bool(data.get("reversed")),
        primitive_id=str(data.get("primitive_id") or ""),
        confidence=str(data.get("confidence") or ""),
    )


def _path_id(graph: nx.Graph, nodes: list[str], edges: list[PathEdge]) -> str:
    """uuid5 over the stable keys of the path's resource hops and the moves into them.

    Rule containers and target groups are dropped (as the exposure findings
    treat them), so paths that differ only in which security group admitted
    the traffic share an id.
    """
    signature = [asset_key(graph, nodes[0])]
    for node, edge in zip(nodes[1:], edges):
        is_last = node == nodes[-1]
        if is_last or _node_type(graph, node) not in _PASS_THROUGH_FILTERS:
            signature.append(f"{edge.label}>{asset_key(graph, node)}")
    return str(uuid.uuid5(_PATH_ID_NAMESPACE, "|".join(signature)))


def _build_path(
    graph: nx.Graph, view: nx.DiGraph, nodes: list[str], target_class: str
) -> RankedPath:
    edges = [_path_edge(view, u, v) for u, v in pairwise(nodes)]
    likelihood = math.prod(e.likelihood for e in edges)
    impact = IMPACT_BY_CLASS.get(target_class, IMPACT_BY_CLASS["other"])
    score = round(min(10.0, likelihood * impact), 2)
    explanation = [
        f"{_name(graph, e.source)} -> {_name(graph, e.target)}: {e.label}"
        f"{' (reversed)' if e.reversed else ''} [{e.layer}] p={e.likelihood:.2f}"
        for e in edges
    ]
    explanation.append(
        f"likelihood {likelihood:.3f} x impact {impact:g} ({target_class}) = score {score:.2f}"
    )
    return RankedPath(
        id=_path_id(graph, nodes, edges),
        source=nodes[0],
        target=nodes[-1],
        target_class=target_class,
        nodes=tuple(nodes),
        edges=tuple(edges),
        likelihood=likelihood,
        impact=impact,
        score=score,
        explanation=tuple(explanation),
    )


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
    total = len(reachable)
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
    tgts = sorted(
        targets if targets is not None else (n for n in graph if _is_tier_zero(graph, n)),
        key=str,
    )
    tgts = [t for t in tgts if t in view]
    pool = principals if principals is not None else principal_sources(graph)
    target_set = set(tgts)
    candidates = sorted({p for p in pool if p in view and p not in target_set}, key=str)
    cutoff = max_hops if max_hops is not None else view.number_of_nodes()
    reach = _hop_depths(view.predecessors, tgts, cutoff)
    exposed = tuple(p for p in candidates if p in reach)
    return ExposureReport(principals=len(candidates), exposed=exposed, targets=tuple(tgts))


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
