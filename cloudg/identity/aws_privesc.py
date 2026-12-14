"""AWS IAM privilege-escalation edges, derived from collected inventory.

:func:`derive` turns the IAM users, groups and roles that cloudg already
collects into an :class:`~cloudg.identity.model.IdentityGraph` of "who can
become whom" edges, and :func:`findings` reports the principals that are one
step from account administrator. Nothing here runs unless called; the
inventory graph, assets and existing findings are left untouched.

How it works:

1. Every user, group and role gets a policy set (inline, attached managed,
   group policies for users, the permissions boundary, optional SCP levels)
   that :mod:`cloudg.identity.aws_policy` evaluates.
2. Principals whose policies allow every action are administrators: they
   get an ``ADMIN_TO`` edge to a per-account sink node
   ``aws-account-admin:<account>``, and both are tier zero.
3. The escalation primitives in ``data/aws_privesc.yaml`` are matched
   against every other principal. A cheap pre-filter first drops the
   primitives whose actions the principal holds on no resource at all, so
   the pairwise phase only sees likely candidates (research §4.4).
4. ``ASSUMES_ROLE`` edges of the inventory (Lambda execution role, ECS task
   role, EC2 instance profile, ...) become ``RUNS_AS`` edges, so a takeover
   of a workload leads on to the role it runs as.

Edges are monotone facts in the MulVAL sense (privileges once gained are not
lost); path search over them is left to the attack-path layer.

The inventory view (step 1) lives in ``_aws_privesc_inventory.py`` and the
primitive matchers (step 3) in ``_aws_privesc_matchers.py``; this module keeps
the catalogue, the derivation and the findings, and re-exports the public
names of both helpers.

The approach follows the research notes in aws-iam-attack-paths.md §1, §2,
§4 and §5, in turn based on:

- pathfinding.cloud (Apache-2.0), the catalogue most primitives come from:
  https://github.com/DataDog/pathfinding.cloud
- Rhino Security Labs, IAM privilege escalation methods:
  https://rhinosecuritylabs.com/aws/aws-privilege-escalation-methods-mitigation/
- Hacking the Cloud, IAM privilege escalation techniques:
  https://hackingthe.cloud/aws/exploitation/iam_privilege_escalation/
- NCC Group PMapper (admin as a node property, no edges out of admins):
  https://github.com/nccgroup/PMapper
- MulVAL, monotone attack-graph derivation:
  https://www.usenix.org/legacy/event/sec05/tech/full_papers/ou/ou_html/index.html
- AWS policy evaluation logic:
  https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html
"""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterable, Iterator, Mapping, Sequence

import yaml

from cloudg.identity._aws_privesc_inventory import (
    AWS_MANAGED_POLICIES,
    _build_inventory,
    _Inventory,
    _Principal,
)
from cloudg.identity._aws_privesc_matchers import (
    _MATCHERS,
    ADMIN_SINK_PREFIX,
    _confidence,
    _Evaluator,
    _match_principal_modify,
    _Run,
    _sink,
    admin_sink,
)
from cloudg.identity.aws_policy import Decision, Mode, is_admin
from cloudg.identity.model import (
    CONFIDENCE_DEFINITE,
    IdentityEdge,
    IdentityEdgeKind,
    IdentityGraph,
    analysis_finding,
)
from cloudg.schema.models import (
    CloudAsset,
    CloudProvider,
    Finding,
    NetworkEdge,
    Severity,
)

__all__ = [
    "ADMIN_SINK_PREFIX",
    "AWS_MANAGED_POLICIES",
    "CATALOGUE_PATH",
    "Primitive",
    "Requirement",
    "admin_sink",
    "derive",
    "findings",
    "load_catalogue",
]

CATALOGUE_PATH = Path(__file__).parent / "data" / "aws_privesc.yaml"

RULE_ESCALATE = "CLOUDG-IAM-101"
# Rule 102: an administrator role handed to a new workload (iam:PassRole).
RULE_ADMIN_ROLE_HANDOFF = "CLOUDG-IAM-102"
RULE_TAKEOVER_ADMIN_WORKLOAD = "CLOUDG-IAM-103"
# Edge kinds that, pointed at a tier-zero principal or the admin sink, make
# the source one step from administrator (finding CLOUDG-IAM-101).
_ESCALATION_KINDS = {
    IdentityEdgeKind.CAN_ASSUME.value,
    IdentityEdgeKind.CAN_CREATE_KEY.value,
    IdentityEdgeKind.CAN_RESET_PASSWORD.value,
    IdentityEdgeKind.CAN_MODIFY_POLICY.value,
    IdentityEdgeKind.CAN_ADD_MEMBER.value,
}


# ---------------------------------------------------------------------------
# Catalogue
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Requirement:
    """One permission a primitive needs.

    ``resource`` says what the action must be allowed on: ``any`` (some
    resource), ``self``, ``own_group``, ``attached_policy``, ``target``,
    ``target_policy`` or ``passed_role``. ``context`` holds condition keys
    whose value is known for the request (``iam:PassedToService``, ...).
    """

    action: str
    resource: str = "any"
    context: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class Primitive:
    """One privilege-escalation primitive of the catalogue."""

    id: str
    name: str
    category: str
    edge_kind: IdentityEdgeKind
    requires: tuple[Requirement, ...]
    source: str = ""
    source_url: str = ""
    principal_types: tuple[str, ...] = ("user", "role")
    target_type: str = ""
    via: tuple[str, ...] = ()
    trusts: tuple[str, ...] = ()
    targets: tuple[str, ...] = ()
    needs: tuple[str, ...] = ()
    confidence: str = CONFIDENCE_DEFINITE
    preconditions: tuple[str, ...] = ()
    yields: str = ""

    @property
    def actions(self) -> tuple[str, ...]:
        return tuple(r.action for r in self.requires)


def _requirement(raw: Mapping[str, Any]) -> Requirement:
    context = raw.get("context") or {}
    return Requirement(
        action=str(raw["action"]),
        resource=str(raw.get("resource") or "any"),
        context=tuple(sorted((str(k), str(v)) for k, v in context.items())),
    )


def _primitive(raw: Mapping[str, Any]) -> Primitive:
    def strings(key: str) -> tuple[str, ...]:
        return tuple(str(v) for v in raw.get(key) or ())

    return Primitive(
        id=str(raw["id"]),
        name=str(raw.get("name") or raw["id"]),
        category=str(raw["category"]),
        edge_kind=IdentityEdgeKind(raw["edge_kind"]),
        requires=tuple(_requirement(r) for r in raw.get("requires") or ()),
        source=str(raw.get("source") or ""),
        source_url=str(raw.get("source_url") or ""),
        principal_types=strings("principal_types") or ("user", "role"),
        target_type=str(raw.get("target_type") or ""),
        via=strings("via"),
        trusts=strings("trusts"),
        targets=strings("targets"),
        needs=strings("needs"),
        confidence=str(raw.get("confidence") or CONFIDENCE_DEFINITE),
        preconditions=strings("preconditions"),
        yields=str(raw.get("yields") or ""),
    )


@lru_cache(maxsize=4)
def _load(path: str) -> tuple[Primitive, ...]:
    with open(path, encoding="utf-8") as handle:
        data = yaml.safe_load(handle) or {}
    prims = tuple(_primitive(p) for p in data.get("primitives") or ())
    return tuple(sorted(prims, key=lambda p: p.id))


def load_catalogue(path: str | Path | None = None) -> tuple[Primitive, ...]:
    """The escalation primitives, sorted by id (the bundled file by default)."""
    return _load(str(path or CATALOGUE_PATH))


# ---------------------------------------------------------------------------
# Derivation
# ---------------------------------------------------------------------------


def _node_attrs(asset: CloudAsset) -> dict[str, Any]:
    return {
        "arn": asset.arn,
        "name": asset.name,
        "asset_type": asset.asset_type.value,
        "provider": CloudProvider.AWS.value,
        "account_id": asset.account_id,
    }


def _add_nodes(inv: _Inventory, graph: IdentityGraph) -> None:
    for p in inv.sorted_principals():
        graph.add_node(p.id, **_node_attrs(p.asset))
        if p.unresolved:
            graph.graph.nodes[p.id]["unresolved_policies"] = list(p.unresolved)
    for w in inv.workloads:
        graph.add_node(w.asset.id, **_node_attrs(w.asset))


def _add_admins(inv: _Inventory, graph: IdentityGraph, mode: Mode) -> None:
    """Admin principals: ADMIN_TO the account sink, both tier zero."""
    for p in inv.sorted_principals():
        p.admin = is_admin(p.policies, mode)
        if not p.admin.allows:
            continue
        sink = _sink(graph, p.account)
        graph.mark_tier_zero(p.id, "allows every action on every resource")
        graph.add_edge(
            IdentityEdge(
                source=p.id,
                target=sink,
                kind=IdentityEdgeKind.ADMIN_TO,
                provider=CloudProvider.AWS,
                primitive_id="admin-policy",
                confidence=_confidence(p.admin),
                possibly_denied=p.admin.possibly_denied,
                description="Policies allow every action on every resource",
                evidence=(("condition_keys", list(p.admin.condition_keys)),),
                source_url=_EVALUATION_URL,
            )
        )


_EVALUATION_URL = (
    "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html"
)


def _structural_edges(inv: _Inventory, graph: IdentityGraph) -> None:
    for p in inv.sorted_principals("user"):
        for gid in p.group_ids:
            graph.add_edge(
                IdentityEdge(
                    source=p.id,
                    target=gid,
                    kind=IdentityEdgeKind.MEMBER_OF,
                    provider=CloudProvider.AWS,
                    description="Member of the group, so holds its policies",
                )
            )
    for w in inv.workloads:
        for rid in w.role_ids:
            graph.add_edge(
                IdentityEdge(
                    source=w.asset.id,
                    target=rid,
                    kind=IdentityEdgeKind.RUNS_AS,
                    provider=CloudProvider.AWS,
                    description="Runs with the role's credentials",
                )
            )


def _candidates(
    run: _Run, catalogue: Sequence[Primitive]
) -> Iterator[tuple[_Principal, Primitive]]:
    """(principal, primitive) pairs that pass the pre-filter, admins skipped."""
    for p in run.inv.sorted_principals():
        if p.kind == "group" or p.admin.decision is Decision.ALLOWED:
            continue
        for prim in catalogue:
            if prim.category == "assume" or run.ev.holds(p, prim):
                yield p, prim


def derive(
    assets: Iterable[CloudAsset],
    edges: Iterable[NetworkEdge] = (),
    *,
    mode: Mode = Mode.ATTACKER,
    catalogue: Sequence[Primitive] | None = None,
    scp_levels: Mapping[str, Sequence[Sequence[Any]]] | None = None,
) -> IdentityGraph:
    """Derive AWS identity escalation edges from collected assets and edges.

    Args:
        assets: inventory assets; only AWS ones are read.
        edges: inventory edges (``ASSUMES_ROLE``, ``CONTAINS``, ...).
        mode: how unknown conditions are read (see :class:`Mode`).
        catalogue: primitives to use (the bundled catalogue by default).
        scp_levels: optional SCPs per account id, one list of policy
            documents per level of the organization (account, OUs, root).

    Returns:
        The identity graph; node ids are asset ids, plus one
        ``aws-account-admin:<account>`` sink per account with an admin.
    """
    edge_list = list(edges)
    inv = _build_inventory(assets, edge_list, scp_levels or {})
    graph = IdentityGraph()
    _add_nodes(inv, graph)
    _add_admins(inv, graph, mode)
    _structural_edges(inv, graph)
    prims = list(load_catalogue() if catalogue is None else catalogue)
    run = _Run(inv, _Evaluator(mode), graph)
    deferred = []
    for p, prim in _candidates(run, prims):
        if prim.category == "principal-modify":
            deferred.append((p, prim))
        elif prim.category in _MATCHERS:
            _MATCHERS[prim.category](run, p, prim)
    for p, prim in deferred:  # needs the edges of the "via" primitives
        _match_principal_modify(run, p, prim)
    return graph


# ---------------------------------------------------------------------------
# Findings
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _Rule:
    rule: str
    title: str
    remediation: str


_RULES = {
    RULE_ESCALATE: _Rule(
        RULE_ESCALATE,
        "IAM principal can escalate to account administrator",
        "Remove the IAM write permissions listed in the evidence, or scope them to resources "
        "the principal cannot use against itself or an administrator; a permissions boundary "
        "or SCP denying them also blocks the path.",
    ),
    RULE_ADMIN_ROLE_HANDOFF: _Rule(
        RULE_ADMIN_ROLE_HANDOFF,
        "IAM principal can pass an administrator role to a new workload",
        "Scope iam:PassRole to the specific non-administrative roles the principal deploys "
        "with, and add an iam:PassedToService condition.",
    ),
    RULE_TAKEOVER_ADMIN_WORKLOAD: _Rule(
        RULE_TAKEOVER_ADMIN_WORKLOAD,
        "IAM principal can take over a workload that runs as an administrator role",
        "Give the workload a least-privilege role, or remove the principal's permission to "
        "change or run code on it.",
    ),
}


def _is_tier_zero(graph: IdentityGraph, node: str) -> bool:
    return node in graph.tier_zero


def _rule_of(graph: IdentityGraph, target: str, data: Mapping[str, Any]) -> str | None:
    kind = data.get("kind")
    if kind in _ESCALATION_KINDS and _is_tier_zero(graph, target):
        return RULE_ESCALATE
    if kind == IdentityEdgeKind.CAN_DEPLOY_AS.value and _is_tier_zero(graph, target):
        return RULE_ADMIN_ROLE_HANDOFF
    if kind == IdentityEdgeKind.CAN_CONTROL_WORKLOAD.value:
        runs_as = graph.graph.successors(target)
        if any(_is_tier_zero(graph, r) for r in runs_as):
            return RULE_TAKEOVER_ADMIN_WORKLOAD
    return None


def _hits(graph: IdentityGraph) -> dict[tuple[str, str], list[tuple[str, dict]]]:
    """(rule, principal node) -> [(target, edge data)] for non-admin sources."""
    hits: dict[tuple[str, str], list[tuple[str, dict]]] = {}
    for source, target, data in graph.edges():
        if _is_tier_zero(graph, source) or source.startswith(ADMIN_SINK_PREFIX):
            continue
        rule = _rule_of(graph, target, data)
        if rule:
            hits.setdefault((rule, source), []).append((target, data))
    return hits


def _label(graph: IdentityGraph, node: str) -> str:
    attrs = graph.graph.nodes.get(node, {})
    return str(attrs.get("arn") or attrs.get("name") or node)


def _finding(
    graph: IdentityGraph,
    rule: str,
    node: str,
    hits: list[tuple[str, dict]],
    asset: CloudAsset | None,
) -> Finding:
    spec = _RULES[rule]
    lines = sorted(
        {
            f"{data.get('primitive_id') or data.get('kind')} -> {_label(graph, target)}"
            f" ({data.get('confidence')})"
            for target, data in hits
        }
    )
    definite = any(d.get("confidence") == CONFIDENCE_DEFINITE for _, d in hits)
    arn = (asset.arn if asset else None) or _label(graph, node)
    name = asset.name if asset else arn
    return analysis_finding(
        rule=rule,
        key=arn,
        resource_id=node,
        resource_arn=asset.arn if asset else None,
        severity=Severity.CRITICAL if definite else Severity.HIGH,
        title=spec.title,
        description=f"{name}: {spec.title.lower()} ({len(lines)} way(s)).",
        evidence="\n".join(lines),
        remediation=spec.remediation,
    )


def findings(graph: IdentityGraph, assets: Iterable[CloudAsset]) -> list[Finding]:
    """CLOUDG-IAM-101/102/103 findings for non-admin AWS principals.

    - 101: one step from administrator (edits its own or an admin's policies,
      keys, password, group membership or trust, or assumes an admin role);
    - 102: can pass an administrator role to a workload it creates;
    - 103: can run code on an existing workload that runs as an admin role.

    Severity is CRITICAL when at least one way is definite, HIGH otherwise.
    Findings are sorted by rule and resource.
    """
    by_id = {a.id: a for a in assets}
    out = [
        _finding(graph, rule, node, hits, by_id.get(node))
        for (rule, node), hits in _hits(graph).items()
    ]
    return sorted(out, key=lambda f: (f.source_finding_id or "", f.resource_arn or "", f.id))
