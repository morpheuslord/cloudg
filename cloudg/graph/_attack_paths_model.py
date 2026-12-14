"""Constants and result types of :mod:`cloudg.graph.attack_paths`.

Private: import these from :mod:`cloudg.graph.attack_paths`, which
re-exports every public name. They live here so that the graph, search and
findings parts of the attack-path analysis can share them without importing
each other. The likelihood table and the impact scale are explained, with
their sources, in the docstring of :mod:`cloudg.graph.attack_paths`.
"""

from __future__ import annotations

import uuid
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, TypedDict

from cloudg.graph.reachability import NON_RESOURCE_TYPES, SENSITIVE_ASSET_TYPES
from cloudg.identity.model import IdentityEdgeKind
from cloudg.schema.models import AssetType, EdgeType, Severity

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

# Target classes and their impact (0-10), most severe first. Written as
# pairs and turned into the mapping below, so the class names stay plain
# data (a string-keyed literal with "secret" in a key reads to secret
# scanners as a hard-coded credential).
_IMPACT_PAIRS: tuple[tuple[str, float], ...] = (
    ("tier_zero", 10.0),
    ("admin", 10.0),
    ("crown_jewel", 9.0),
    ("secret_store", 8.0),
    ("data_store", 8.0),
    ("selected_type", 7.0),
    ("other", 5.0),
)
IMPACT_BY_CLASS: dict[str, float] = dict(_IMPACT_PAIRS)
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


@dataclass(frozen=True)
class PathSearchOptions:
    """Search settings of :func:`~cloudg.graph.attack_paths.rank_attack_paths`.

    Grouped in one value so callers pass the search settings together and
    can keep them (``cloudg paths`` and the engine build one from config).
    ``k`` is the number of top paths overall from Yen's algorithm (capped
    at :data:`MAX_K`), ``max_hops`` the longest path in moves (capped at
    :data:`MAX_HOPS`), ``time_budget_s`` the wall-clock limit after which
    the search stops and marks the report truncated, ``likelihoods``
    overrides entries of :data:`DEFAULT_LIKELIHOODS`, ``per_target`` adds
    the best path to every target, and ``max_results`` caps the paths
    returned. The defaults are the search's own defaults.
    """

    k: int = 10
    max_hops: int = 8
    time_budget_s: float = 30.0
    likelihoods: Mapping[str, float] | None = None
    per_target: bool = True
    max_results: int = 500


class PathSearchSettings(TypedDict, total=False):
    """The fields of :class:`PathSearchOptions`, as keyword arguments.

    Types the ``**settings`` of
    :func:`~cloudg.graph.attack_paths.rank_attack_paths`, so the keywords
    callers have always passed (``k=5``, ``max_hops=4``) stay checked.
    """

    k: int
    max_hops: int
    time_budget_s: float
    likelihoods: Mapping[str, float] | None
    per_target: bool
    max_results: int
