"""Shared types of the identity attack-path layer.

The identity layer derives "who can become whom" and "who can control what"
edges from the identities and permissions the collectors already gather:
AWS IAM policies and trust policies, Azure RBAC and Entra, GCP IAM bindings.

It is opt-in and kept apart from the main graph on purpose:

- Its edge kinds live in :class:`IdentityEdgeKind`, not in
  :class:`~cloudg.schema.models.EdgeType`. The MCP catalog and the ontology
  enumerate ``EdgeType``, so a new member there would change their output
  even with this layer switched off.
- Its edges live in an :class:`IdentityGraph` (a ``networkx.MultiDiGraph``,
  since one principal can reach another in several ways). Nothing here
  writes into the inventory graph, the assets or their metadata.
- Its findings use rule ids of their own (``CLOUDG-IAM-*``,
  ``CLOUDG-PATH-*``) and the ``cloudg-identity`` / ``cloudg-paths`` source
  tools, so they never collide with or change existing findings.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Iterable, Iterator

import networkx as nx

from cloudg.schema.models import CloudProvider, Finding, Severity

__all__ = [
    "CONFIDENCE_CONDITIONAL",
    "CONFIDENCE_DEFINITE",
    "IDENTITY_SOURCE_TOOL",
    "PATHS_SOURCE_TOOL",
    "IdentityEdge",
    "IdentityEdgeKind",
    "IdentityGraph",
    "analysis_finding",
    "analysis_finding_id",
]

IDENTITY_SOURCE_TOOL = "cloudg-identity"
PATHS_SOURCE_TOOL = "cloudg-paths"

# An edge holds when the permission is granted without conditions that could
# block it ("definite"), or only under conditions cloudg cannot evaluate
# offline, such as source IP, MFA or tags ("conditional").
CONFIDENCE_DEFINITE = "definite"
CONFIDENCE_CONDITIONAL = "conditional"

# Own namespace, so ids never collide with the reachability finding ids
_ANALYSIS_ID_NAMESPACE = uuid.uuid5(
    uuid.NAMESPACE_URL, "https://github.com/morpheuslord/cloudg#analysis"
)


class IdentityEdgeKind(str, Enum):
    """Derived identity relationships. Direction is always "source can <verb> target"."""

    MEMBER_OF = "MEMBER_OF"  # user / group -> group it belongs to
    CAN_ASSUME = "CAN_ASSUME"  # principal -> role it may assume (trust + permission)
    CAN_IMPERSONATE = "CAN_IMPERSONATE"  # principal -> identity it can mint tokens for
    CAN_CREATE_KEY = "CAN_CREATE_KEY"  # principal -> identity it can create long-lived keys for
    CAN_PASS_ROLE = "CAN_PASS_ROLE"  # principal -> role it can hand to a new workload
    CAN_DEPLOY_AS = "CAN_DEPLOY_AS"  # principal -> role/SA a new workload it creates runs as
    CAN_CONTROL_WORKLOAD = "CAN_CONTROL_WORKLOAD"  # principal -> workload it can run code on
    RUNS_AS = "RUNS_AS"  # workload -> identity it runs with
    CAN_ADD_CREDENTIAL = "CAN_ADD_CREDENTIAL"  # principal -> app/SP/user it can add a secret to
    CAN_ADD_MEMBER = "CAN_ADD_MEMBER"  # principal -> group it can add members to
    CAN_GRANT_ROLE = "CAN_GRANT_ROLE"  # principal -> scope where it can grant itself roles
    CAN_MODIFY_POLICY = "CAN_MODIFY_POLICY"  # principal -> identity whose policies it can edit
    CAN_RESET_PASSWORD = "CAN_RESET_PASSWORD"  # principal -> user whose password it can reset
    CAN_READ_SECRETS = "CAN_READ_SECRETS"  # principal -> vault / secret store it can read
    CAN_ELEVATE = "CAN_ELEVATE"  # principal -> scope it can elevate itself to
    CAN_FEDERATE = "CAN_FEDERATE"  # external issuer / account -> identity it can sign in as
    ADMIN_TO = "ADMIN_TO"  # principal -> scope it effectively administers
    TRUSTS = "TRUSTS"  # role / identity -> external principal its trust policy admits


@dataclass(frozen=True)
class IdentityEdge:
    """One derived identity relationship with the evidence behind it."""

    source: str
    target: str
    kind: IdentityEdgeKind
    provider: CloudProvider
    primitive_id: str = ""  # catalogue id of the escalation primitive, if any
    confidence: str = CONFIDENCE_DEFINITE
    pim_eligible: bool = False  # Azure / Entra: eligible, not active
    possibly_denied: bool = False  # a deny policy / assignment may block it
    description: str = ""
    evidence: tuple[tuple[str, Any], ...] = ()  # (key, value) pairs, hashable
    source_url: str = ""  # where the primitive is documented

    def attrs(self) -> dict[str, Any]:
        """Edge attributes for the networkx graph."""
        return {
            "kind": self.kind.value,
            "provider": self.provider.value,
            "primitive_id": self.primitive_id,
            "confidence": self.confidence,
            "pim_eligible": self.pim_eligible,
            "possibly_denied": self.possibly_denied,
            "description": self.description,
            "evidence": dict(self.evidence),
            "source_url": self.source_url,
        }


@dataclass
class IdentityGraph:
    """Derived identity edges plus the node attributes they need."""

    graph: nx.MultiDiGraph = field(default_factory=nx.MultiDiGraph)
    tier_zero: set[str] = field(default_factory=set)

    def add_node(self, node_id: str, **attrs: Any) -> None:
        """Add or update a node (principal, role, workload or scope)."""
        if node_id in self.graph:
            self.graph.nodes[node_id].update({k: v for k, v in attrs.items() if v is not None})
        else:
            self.graph.add_node(node_id, **attrs)

    def add_edge(self, edge: IdentityEdge) -> None:
        """Add one derived edge; the same (source, target, kind, primitive) is kept once."""
        for node in (edge.source, edge.target):
            if node not in self.graph:
                self.graph.add_node(node)
        key = f"{edge.kind.value}:{edge.primitive_id}"
        if not self.graph.has_edge(edge.source, edge.target, key=key):
            self.graph.add_edge(edge.source, edge.target, key=key, **edge.attrs())

    def add_edges(self, edges: Iterable[IdentityEdge]) -> None:
        for edge in edges:
            self.add_edge(edge)

    def mark_tier_zero(self, node_id: str, reason: str) -> None:
        """Mark a node as tier zero: control of it is control of the environment."""
        self.add_node(node_id)
        self.tier_zero.add(node_id)
        self.graph.nodes[node_id]["tier_zero"] = True
        self.graph.nodes[node_id].setdefault("tier_zero_reasons", []).append(reason)

    def edges(self, kind: IdentityEdgeKind | None = None) -> Iterator[tuple[str, str, dict]]:
        for u, v, data in self.graph.edges(data=True):
            if kind is None or data.get("kind") == kind.value:
                yield u, v, data

    def merge(self, other: "IdentityGraph") -> None:
        """Fold another identity graph into this one."""
        for node, data in other.graph.nodes(data=True):
            self.add_node(node, **data)
        for u, v, key, data in other.graph.edges(keys=True, data=True):
            if not self.graph.has_edge(u, v, key=key):
                self.graph.add_edge(u, v, key=key, **data)
        for node in other.tier_zero:
            self.tier_zero.add(node)
            self.graph.nodes[node]["tier_zero"] = True

    def to_json(self) -> dict[str, Any]:
        """JSON-serialisable form, edges in a stable order."""
        nodes = [{"id": n, **_jsonable(d)} for n, d in sorted(self.graph.nodes(data=True))]
        edges = sorted(
            ({"source": u, "target": v, **_jsonable(d)} for u, v, d in self.graph.edges(data=True)),
            key=lambda e: (e["source"], e["target"], e.get("kind", ""), e.get("primitive_id", "")),
        )
        return {"nodes": nodes, "edges": edges, "tier_zero": sorted(self.tier_zero)}


def _jsonable(data: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in data.items():
        if isinstance(value, (set, frozenset, tuple)):
            value = sorted(value) if isinstance(value, (set, frozenset)) else list(value)
        elif isinstance(value, Enum):
            value = value.value
        out[key] = value
    return out


def analysis_finding_id(rule: str, key: str) -> str:
    """Deterministic id for an analysis finding: UUID5 of the rule and a stable key."""
    return str(uuid.uuid5(_ANALYSIS_ID_NAMESPACE, f"{rule}|{key}"))


def analysis_finding(
    *,
    rule: str,
    key: str,
    resource_id: str,
    severity: Severity,
    title: str,
    description: str,
    source_tool: str = IDENTITY_SOURCE_TOOL,
    resource_arn: str | None = None,
    evidence: str | None = None,
    remediation: str | None = None,
) -> Finding:
    """Build a finding of the opt-in analysis layer.

    ``rule`` doubles as ``source_finding_id`` so reports and gates can filter
    on it. ``key`` must be stable across collections (an ARN or resource
    path, never a random collector id), so the finding id is too.
    """
    return Finding(
        id=analysis_finding_id(rule, key),
        resource_id=resource_id,
        resource_arn=resource_arn,
        severity=severity,
        title=title,
        description=description,
        evidence=evidence,
        remediation=remediation,
        source_tool=source_tool,
        source_finding_id=rule,
    )
