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

from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterable, Iterator, Mapping, Sequence

import yaml

from cloudg.identity.aws_policy import (
    Decision,
    Evaluation,
    Mode,
    PolicySet,
    Statement,
    account_of,
    arn_matches,
    combine,
    evaluate,
    is_admin,
    load_document,
    parse_policies,
    parse_policy,
    trust_match,
    trusted_services,
)
from cloudg.identity.model import (
    CONFIDENCE_CONDITIONAL,
    CONFIDENCE_DEFINITE,
    IdentityEdge,
    IdentityEdgeKind,
    IdentityGraph,
    analysis_finding,
)
from cloudg.schema.models import (
    AssetType,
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
ADMIN_SINK_PREFIX = "aws-account-admin:"

RULE_ESCALATE = "CLOUDG-IAM-101"
RULE_PASS_ADMIN_ROLE = "CLOUDG-IAM-102"
RULE_TAKEOVER_ADMIN_WORKLOAD = "CLOUDG-IAM-103"

# Metadata keys of the opt-in collector option (see
# cloudg.inventory.aws_services.identity); read here, never written.
_DOCS_KEY = "iam_policy_documents"
_VERSIONS_KEY = "iam_policy_versions"

_ADMIN_POLICY_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"

# The few AWS-managed policies the analysis must know by content, since
# GetAccountAuthorizationDetails only returns customer-managed documents.
# Content as published in the AWS Managed Policy Reference:
# https://docs.aws.amazon.com/aws-managed-policy/latest/reference/AdministratorAccess.html
# https://docs.aws.amazon.com/aws-managed-policy/latest/reference/PowerUserAccess.html
# https://docs.aws.amazon.com/aws-managed-policy/latest/reference/IAMFullAccess.html
AWS_MANAGED_POLICIES: dict[str, dict[str, Any]] = {
    _ADMIN_POLICY_ARN: {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
    },
    "arn:aws:iam::aws:policy/PowerUserAccess": {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "NotAction": ["iam:*", "organizations:*", "account:*"],
                "Resource": "*",
            },
            {
                "Effect": "Allow",
                "Action": [
                    "account:GetAccountInformation",
                    "account:GetPrimaryEmail",
                    "account:ListRegions",
                    "iam:CreateServiceLinkedRole",
                    "iam:DeleteServiceLinkedRole",
                    "iam:ListRoles",
                    "organizations:DescribeOrganization",
                ],
                "Resource": "*",
            },
        ],
    },
    "arn:aws:iam::aws:policy/IAMFullAccess": {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [
                    "iam:*",
                    "organizations:DescribeAccount",
                    "organizations:DescribeOrganization",
                    "organizations:DescribeOrganizationalUnit",
                    "organizations:DescribePolicy",
                    "organizations:ListChildren",
                    "organizations:ListParents",
                    "organizations:ListPoliciesForTarget",
                    "organizations:ListRoots",
                    "organizations:ListPolicies",
                    "organizations:ListTargetsForPolicy",
                ],
                "Resource": "*",
            }
        ],
    },
}

_ALLOW_ALL = parse_policy(AWS_MANAGED_POLICIES[_ADMIN_POLICY_ARN])

_PRINCIPAL_KINDS = {
    AssetType.IAM_USER: "user",
    AssetType.IAM_GROUP: "group",
    AssetType.IAM_ROLE: "role",
}
_IDENTITY_TYPES = {*_PRINCIPAL_KINDS, AssetType.INSTANCE_PROFILE, AssetType.IAM_POLICY}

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
# Inventory view
# ---------------------------------------------------------------------------


@dataclass
class _Principal:
    """A user, group or role with everything the evaluator needs."""

    asset: CloudAsset
    kind: str  # user | group | role
    arn: str
    account: str
    inline: tuple[Statement, ...] = ()
    attached: tuple[str, ...] = ()  # managed policy ARNs
    boundary_arn: str = ""
    group_ids: tuple[str, ...] = ()  # users only
    trust: tuple[Statement, ...] = ()  # roles only
    policies: PolicySet = field(default_factory=PolicySet)
    admin: Evaluation = field(default_factory=lambda: Evaluation(Decision.DENIED))
    context: dict[str, Any] = field(default_factory=dict)
    unresolved: tuple[str, ...] = ()  # attached policies whose content is unknown

    @property
    def id(self) -> str:
        return self.asset.id


@dataclass
class _ManagedPolicy:
    arn: str
    default: tuple[Statement, ...] | None  # None when the content is unknown
    versions: tuple[tuple[str, bool, tuple[Statement, ...]], ...] | None = None


@dataclass
class _Workload:
    asset: CloudAsset
    role_ids: tuple[str, ...]


@dataclass
class _Inventory:
    """Indexes over the AWS assets the derivation reads."""

    by_id: dict[str, CloudAsset]
    by_arn: dict[str, CloudAsset]
    principals: dict[str, _Principal] = field(default_factory=dict)
    policies: dict[str, _ManagedPolicy] = field(default_factory=dict)
    workloads: list[_Workload] = field(default_factory=list)
    assumes: dict[str, list[str]] = field(default_factory=dict)  # ASSUMES_ROLE edges
    profile_roles: set[str] = field(default_factory=set)
    has_profiles: bool = False

    def resolve(self, ref: Any) -> CloudAsset | None:
        if not isinstance(ref, str) or not ref:
            return None
        return self.by_id.get(ref) or self.by_arn.get(ref)

    def sorted_principals(self, kind: str | None = None) -> list[_Principal]:
        found = (p for p in self.principals.values() if kind is None or p.kind == kind)
        return sorted(found, key=lambda p: (p.arn, p.id))


def _relations(asset: CloudAsset) -> list[dict[str, Any]]:
    rels = asset.metadata.get("relations") or []
    return [r for r in rels if isinstance(r, dict)]


def _managed_policy(asset: CloudAsset) -> _ManagedPolicy:
    """Content of a customer-managed policy asset (opt-in versions, raw
    ``PolicyVersionList``, or only the collector's ``grants_admin`` flag)."""
    arn = asset.arn or ""
    raw_versions = asset.metadata.get(_VERSIONS_KEY)
    if raw_versions is None:
        raw_versions = [
            {
                "version_id": v.get("VersionId"),
                "is_default": bool(v.get("IsDefaultVersion")),
                "document": v.get("Document"),
            }
            for v in (asset.raw_data or {}).get("PolicyVersionList", [])
        ] or None
    if raw_versions:
        versions = tuple(
            (
                str(v.get("version_id") or ""),
                bool(v.get("is_default")),
                parse_policy(v.get("document")),
            )
            for v in raw_versions
            if isinstance(v, dict)
        )
        default = next((st for _, d, st in versions if d), None)
        return _ManagedPolicy(arn, default, versions)
    if asset.metadata.get("grants_admin"):
        return _ManagedPolicy(arn, _ALLOW_ALL)
    return _ManagedPolicy(arn, None)


def _policy_content(inv: _Inventory, arn: str) -> tuple[Statement, ...] | None:
    if arn in AWS_MANAGED_POLICIES:
        return parse_policy(AWS_MANAGED_POLICIES[arn])
    pol = inv.policies.get(arn)
    return pol.default if pol else None


def _attachments(asset: CloudAsset) -> tuple[list[Any], list[str], str]:
    """(inline documents, attached ARNs, boundary ARN) from the opt-in key,
    raw GetAccountAuthorizationDetails data, or the collector's relations."""
    bundle = asset.metadata.get(_DOCS_KEY)
    if isinstance(bundle, dict):
        inline = [p.get("document") for p in bundle.get("inline") or [] if isinstance(p, dict)]
        attached = [a.get("arn") for a in bundle.get("attached") or [] if isinstance(a, dict)]
        return inline, [a for a in attached if a], str(bundle.get("boundary") or "")
    raw = asset.raw_data or {}
    inline = [
        p.get("PolicyDocument")
        for key in ("UserPolicyList", "GroupPolicyList", "RolePolicyList")
        for p in raw.get(key, [])
    ]
    attached = [a.get("PolicyArn") for a in raw.get("AttachedManagedPolicies", [])]
    boundary = (raw.get("PermissionsBoundary") or {}).get("PermissionsBoundaryArn") or ""
    for r in _relations(asset):
        if r.get("edge") == "IAM_POLICY_ATTACHMENT":
            attached.append(r.get("target"))
        elif r.get("relationship") == "PERMISSION_BOUNDARY_LIMITS" and not boundary:
            boundary = str(r.get("target") or "")
    return inline, sorted({a for a in attached if a}), boundary


def _inline_known(asset: CloudAsset) -> bool:
    raw = asset.raw_data or {}
    return isinstance(asset.metadata.get(_DOCS_KEY), dict) or any(
        k in raw for k in ("UserPolicyList", "GroupPolicyList", "RolePolicyList")
    )


def _principal(inv: _Inventory, asset: CloudAsset) -> _Principal:
    kind = _PRINCIPAL_KINDS[asset.asset_type]
    arn = asset.arn or asset.id
    inline_docs, attached, boundary = _attachments(asset)
    trust_doc = asset.metadata.get("assume_role_policy") or (asset.raw_data or {}).get(
        "AssumeRolePolicyDocument"
    )
    p = _Principal(
        asset=asset,
        kind=kind,
        arn=arn,
        account=asset.account_id or account_of(arn),
        inline=parse_policies(inline_docs),
        attached=tuple(attached),
        boundary_arn=boundary,
        trust=parse_policy(load_document(trust_doc)) if kind == "role" else (),
    )
    if not _inline_known(asset) and _unexplained_admin(inv, p):
        # The collector saw an admin statement in a document we do not hold
        p.inline = p.inline + _ALLOW_ALL
    return p


def _unexplained_admin(inv: _Inventory, p: _Principal) -> bool:
    """The collector flagged the principal admin, and no attached policy we
    know explains it, so an inline policy must."""
    if not p.asset.metadata.get("is_admin") or not p.asset.metadata.get("inline_policies"):
        return False
    known = (_policy_content(inv, a) for a in p.attached)
    return not any(st and is_admin(PolicySet(identity=st)).allows for st in known)


def _context(p: _Principal) -> dict[str, Any]:
    """Condition keys whose value is known statically for this principal."""
    ctx: dict[str, Any] = {
        "aws:PrincipalArn": p.arn,
        "aws:PrincipalAccount": p.account,
        "aws:PrincipalType": "User" if p.kind == "user" else "AssumedRole",
    }
    if p.kind == "user":
        ctx["aws:username"] = p.asset.name
    for key, value in sorted((p.asset.tags or {}).items()):
        ctx[f"aws:PrincipalTag/{key}"] = value
    return ctx


def _group_ids(inv: _Inventory, user: _Principal, edges: Sequence[NetworkEdge]) -> tuple[str, ...]:
    """Groups of a user: CONTAINS edges, relations, metadata or raw group names."""
    found: set[str] = set()
    for e in edges:
        if e.target_id == user.id and e.edge_type.value == "CONTAINS":
            src = inv.principals.get(e.source_id)
            if src and src.kind == "group":
                found.add(src.id)
    names = set(user.asset.metadata.get("groups") or ()) | set(
        (user.asset.raw_data or {}).get("GroupList") or ()
    )
    refs = [r.get("target") for r in _relations(user.asset) if r.get("edge") == "CONTAINS"]
    for g in inv.principals.values():
        if g.kind != "group" or g.account != user.account:
            continue
        if g.asset.name in names or g.arn in refs or g.id in refs:
            found.add(g.id)
    return tuple(sorted(found))


def _finish_policies(inv: _Inventory, p: _Principal, scps: Mapping[str, Any]) -> None:
    """Build the evaluator's policy set from the principal (and its groups)."""
    owners = [p, *(inv.principals[g] for g in p.group_ids)]
    statements: list[Statement] = []
    unresolved: set[str] = set()
    for owner in owners:
        statements.extend(owner.inline)
        for arn in owner.attached:
            content = _policy_content(inv, arn)
            if content is None:
                unresolved.add(arn)
            else:
                statements.extend(content)
    boundary = None
    if p.boundary_arn:
        boundary = _policy_content(inv, p.boundary_arn)
        if boundary is None:
            unresolved.add(p.boundary_arn)
            boundary = _ALLOW_ALL  # unknown boundary: does not limit (attacker view)
    levels = tuple(tuple(parse_policies(level)) for level in scps.get(p.account, ()))
    p.policies = PolicySet(identity=tuple(statements), boundary=boundary, scp_levels=levels)
    p.unresolved = tuple(sorted(unresolved))
    p.context = _context(p)


def _workload_roles(inv: _Inventory, asset: CloudAsset) -> set[str]:
    """Roles a workload runs as, following instance profiles to their role."""
    roles: set[str] = set()
    refs: list[Any] = list(inv.assumes.get(asset.id, []))
    refs += [r.get("target") for r in _relations(asset) if r.get("edge") == "ASSUMES_ROLE"]
    raw = asset.raw_data or {}
    refs += [raw.get("Role"), asset.metadata.get("role_arn")]
    refs.append((raw.get("IamInstanceProfile") or {}).get("Arn"))
    for ref in refs:
        target = inv.resolve(ref)
        if target is None:
            continue
        if target.asset_type == AssetType.IAM_ROLE:
            roles.add(target.id)
        elif target.asset_type == AssetType.INSTANCE_PROFILE:
            roles.update(_profile_roles(inv, target))
    return roles


def _profile_roles(inv: _Inventory, profile: CloudAsset) -> set[str]:
    """Roles of an instance profile, from its relations or ASSUMES_ROLE edges."""
    refs = [r.get("target") for r in _relations(profile) if r.get("edge") == "ASSUMES_ROLE"]
    refs += inv.assumes.get(profile.id, [])
    roles = (inv.resolve(ref) for ref in refs)
    return {r.id for r in roles if r is not None and r.asset_type == AssetType.IAM_ROLE}


def _build_inventory(
    assets: Iterable[CloudAsset], edges: Iterable[NetworkEdge], scps: Mapping[str, Any]
) -> _Inventory:
    aws = [a for a in assets if a.provider == CloudProvider.AWS]
    inv = _Inventory(
        by_id={a.id: a for a in aws},
        by_arn={a.arn: a for a in sorted(aws, key=lambda a: a.id) if a.arn},
    )
    edge_list = [e for e in edges if e.source_id in inv.by_id]
    for a in aws:
        if a.asset_type == AssetType.IAM_POLICY and a.arn:
            inv.policies[a.arn] = _managed_policy(a)
    for a in aws:
        if a.asset_type in _PRINCIPAL_KINDS:
            inv.principals[a.id] = _principal(inv, a)
    for p in inv.principals.values():
        if p.kind == "user":
            p.group_ids = _group_ids(inv, p, edge_list)
    for p in inv.principals.values():
        _finish_policies(inv, p, scps)
    _index_workloads(inv, aws, edge_list)
    return inv


def _index_workloads(inv: _Inventory, aws: list[CloudAsset], edges: list[NetworkEdge]) -> None:
    for e in edges:
        if e.edge_type.value == "ASSUMES_ROLE":
            inv.assumes.setdefault(e.source_id, []).append(e.target_id)
    for a in aws:
        if a.asset_type == AssetType.INSTANCE_PROFILE:
            inv.has_profiles = True
            inv.profile_roles.update(_profile_roles(inv, a))
        elif a.asset_type not in _IDENTITY_TYPES:
            roles = _workload_roles(inv, a)
            if roles:
                inv.workloads.append(_Workload(a, tuple(sorted(roles))))
    for p in inv.principals.values():
        if (p.asset.raw_data or {}).get("InstanceProfileList"):
            inv.has_profiles = True
            inv.profile_roles.add(p.id)
    inv.workloads.sort(key=lambda w: (w.asset.arn or "", w.asset.id))


# ---------------------------------------------------------------------------
# Evaluation helpers
# ---------------------------------------------------------------------------


@dataclass
class _Evaluator:
    """Memoised evaluations for one derivation run."""

    mode: Mode
    cache: dict[tuple[Any, ...], Evaluation] = field(default_factory=dict)

    def check(self, p: _Principal, req: Requirement, resource: str | None) -> Evaluation:
        key = (p.id, req.action.lower(), resource, req.context)
        if key not in self.cache:
            ctx = {**p.context, **dict(req.context)}
            self.cache[key] = evaluate(
                p.policies, req.action, resource, context=ctx, mode=self.mode
            )
        return self.cache[key]

    def best(self, p: _Principal, req: Requirement, resources: Iterable[str | None]) -> Evaluation:
        """Best decision over candidate resources (one allowed is enough)."""
        best = Evaluation(Decision.DENIED)
        for resource in resources:
            result = self.check(p, req, resource)
            if result.decision is Decision.ALLOWED:
                return result
            if result.decision is Decision.CONDITIONAL and best.decision is Decision.DENIED:
                best = result
        return best

    def holds(self, p: _Principal, prim: Primitive) -> bool:
        """Pre-filter: every action of the primitive is allowed on some resource."""
        return all(self.check(p, r, None).allows for r in prim.requires)


def _confidence(result: Evaluation, prim: Primitive | None = None, extra: bool = False) -> str:
    conditional = result.decision is Decision.CONDITIONAL or extra
    if prim is not None and prim.confidence == CONFIDENCE_CONDITIONAL:
        conditional = True
    return CONFIDENCE_CONDITIONAL if conditional else CONFIDENCE_DEFINITE


def _edge(
    source: str,
    target: str,
    prim: Primitive,
    result: Evaluation,
    *,
    extra_conditional: bool = False,
    evidence: Iterable[tuple[str, Any]] = (),
) -> IdentityEdge:
    items = [("actions", list(prim.actions))]
    if result.condition_keys:
        items.append(("condition_keys", list(result.condition_keys)))
    if prim.preconditions:
        items.append(("preconditions", list(prim.preconditions)))
    items.extend(evidence)
    return IdentityEdge(
        source=source,
        target=target,
        kind=prim.edge_kind,
        provider=CloudProvider.AWS,
        primitive_id=prim.id,
        confidence=_confidence(result, prim, extra_conditional),
        possibly_denied=result.possibly_denied,
        description=f"{prim.name}: {prim.yields}" if prim.yields else prim.name,
        evidence=tuple(items),
        source_url=prim.source_url,
    )


def admin_sink(account: str) -> str:
    """Node id of the "administrator of this account" sink."""
    return f"{ADMIN_SINK_PREFIX}{account or 'unknown'}"


def _sink(graph: IdentityGraph, account: str) -> str:
    """Add (once) the tier-zero admin sink of an account and return its id."""
    sink = admin_sink(account)
    if sink not in graph.tier_zero:
        graph.add_node(
            sink, name=f"Administrator of AWS account {account}", provider=CloudProvider.AWS.value
        )
        graph.mark_tier_zero(sink, "account administrator")
    return sink


# ---------------------------------------------------------------------------
# Primitive matchers, one per catalogue category
# ---------------------------------------------------------------------------


@dataclass
class _Run:
    inv: _Inventory
    ev: _Evaluator
    graph: IdentityGraph
    assumable: list[_Principal] | None = None  # roles an IAM principal may assume


def _customer_policies(inv: _Inventory, owners: Iterable[_Principal]) -> list[str]:
    """Customer-managed policies attached to the owners (AWS-managed ones
    cannot be edited, so they never qualify)."""
    arns = {a for o in owners for a in o.attached if account_of(a) not in ("", "aws")}
    return sorted(arns)


def _self_resources(run: _Run, p: _Principal, req: Requirement) -> list[str | None]:
    if req.resource == "self":
        return [p.arn]
    if req.resource == "own_group":
        return sorted(run.inv.principals[g].arn for g in p.group_ids)
    if req.resource == "attached_policy":
        owners = [p, *(run.inv.principals[g] for g in p.group_ids)]
        return list(_customer_policies(run.inv, owners))
    return [None]


def _self_needs(run: _Run, p: _Principal, prim: Primitive) -> tuple[bool, bool]:
    """(applies, only conditionally) for the ``needs`` of a self primitive."""
    if "boundary" in prim.needs:
        if not p.boundary_arn:
            return False, False
        return is_admin(p.policies.without_boundary(), run.ev.mode).allows, False
    if "policy_versions" in prim.needs:
        return _older_admin_version(run, p)
    return True, False


def _older_admin_version(run: _Run, p: _Principal) -> tuple[bool, bool]:
    owners = [p, *(run.inv.principals[g] for g in p.group_ids)]
    unknown = False
    for arn in _customer_policies(run.inv, owners):
        pol = run.inv.policies.get(arn)
        if pol is None or pol.versions is None:
            unknown = True
            continue
        if any(not d and is_admin(PolicySet(identity=st)).allows for _, d, st in pol.versions):
            return True, False
    return unknown, unknown


def _match_self(run: _Run, p: _Principal, prim: Primitive) -> None:
    if p.kind not in prim.principal_types:
        return
    applies, unsure = _self_needs(run, p, prim)
    if not applies:
        return
    result = combine(*(run.ev.best(p, r, _self_resources(run, p, r)) for r in prim.requires))
    if result.allows:
        sink = _sink(run.graph, p.account)
        run.graph.add_edge(_edge(p.id, sink, prim, result, extra_conditional=unsure))


def _targets_of(run: _Run, p: _Principal, kind: str) -> list[_Principal]:
    out = []
    for t in run.inv.sorted_principals(kind):
        if t.id == p.id or t.account != p.account:
            continue
        if kind == "group" and t.id in p.group_ids:
            continue
        out.append(t)
    return out


def _target_resources(run: _Run, target: _Principal, req: Requirement) -> list[str | None]:
    if req.resource == "target":
        return [target.arn]
    if req.resource == "target_policy":
        return list(_customer_policies(run.inv, [target]))
    return [None]


def _match_principal(run: _Run, p: _Principal, prim: Primitive) -> None:
    if p.kind not in prim.principal_types:
        return
    for t in _targets_of(run, p, prim.target_type):
        result = combine(*(run.ev.best(p, r, _target_resources(run, t, r)) for r in prim.requires))
        if result.allows:
            run.graph.add_edge(_edge(p.id, t.id, prim, result))


def _acts_as(run: _Run, p: _Principal, prim: Primitive) -> list[str]:
    """Targets the principal can already act as through a ``via`` primitive."""
    found = set()
    for _, target, data in run.graph.graph.out_edges(p.id, data=True):
        if data.get("primitive_id") in prim.via and target in run.inv.principals:
            found.add(target)
    return sorted(found, key=lambda t: run.inv.principals[t].arn)


def _match_principal_modify(run: _Run, p: _Principal, prim: Primitive) -> None:
    hits: list[tuple[str, Evaluation]] = []
    for tid in _acts_as(run, p, prim):
        t = run.inv.principals[tid]
        if t.kind != prim.target_type or t.admin.decision is Decision.ALLOWED:
            continue
        result = combine(*(run.ev.best(p, r, _target_resources(run, t, r)) for r in prim.requires))
        if result.allows:
            hits.append((t.arn, result))
    if hits:
        best = _best_of([r for _, r in hits])
        evidence = [("via_targets", [arn for arn, _ in hits])]
        sink = _sink(run.graph, p.account)
        run.graph.add_edge(_edge(p.id, sink, prim, best, evidence=evidence))


def _best_of(results: Sequence[Evaluation]) -> Evaluation:
    return next((r for r in results if r.decision is Decision.ALLOWED), results[0])


def _assume_result(run: _Run, p: _Principal, role: _Principal, req: Requirement) -> Evaluation:
    """Trust side AND identity side of ``sts:AssumeRole`` (research §1.3)."""
    trust = trust_match(role.trust, p.arn, context=p.context, mode=run.ev.mode)
    if not trust.match.allows:
        return Evaluation(Decision.DENIED)
    same = p.account == role.account
    explicit = same and trust.kind == "explicit"
    identity = evaluate(
        p.policies,
        req.action,
        role.arn,
        context=p.context,
        mode=run.ev.mode,
        identity_required=not explicit,
        boundary_required=not explicit or p.kind == "role",
    )
    return combine(Evaluation(trust.match, trust.condition_keys), identity)


def _admits_iam_principals(role: _Principal) -> bool:
    """Whether the trust policy can admit an IAM user or role at all (an AWS
    principal or a NotPrincipal); service-only trusts are skipped early."""
    return any(
        st.is_allow and (st.not_principals or any(kind == "AWS" for kind, _ in st.principals))
        for st in role.trust
    )


def _match_assume(run: _Run, p: _Principal, prim: Primitive) -> None:
    req = prim.requires[0]
    if run.assumable is None:
        roles = run.inv.sorted_principals("role")
        run.assumable = [r for r in roles if _admits_iam_principals(r)]
    for role in run.assumable:
        if role.id == p.id:
            continue
        result = _assume_result(run, p, role, req)
        if result.allows:
            run.graph.add_edge(_edge(p.id, role.id, prim, result))


def _roles_trusting(run: _Run, services: Iterable[str]) -> list[_Principal]:
    wanted = set(services)
    return [r for r in run.inv.sorted_principals("role") if wanted & trusted_services(r.trust)]


def _passrole_requirement(req: Requirement, role: _Principal, prim: Primitive) -> Requirement:
    """Fill in ``iam:PassedToService`` when the catalogue did not."""
    if req.resource != "passed_role" or any(k == "iam:PassedToService" for k, _ in req.context):
        return req
    service = sorted(set(prim.trusts) & trusted_services(role.trust))
    if not service:
        return req
    return Requirement(
        req.action, req.resource, (*req.context, ("iam:PassedToService", service[0]))
    )


def _match_passrole(run: _Run, p: _Principal, prim: Primitive) -> None:
    for role in _roles_trusting(run, prim.trusts):
        if role.id == p.id or role.account != p.account:
            continue
        unsure = False
        if "instance_profile" in prim.needs:
            if run.inv.has_profiles and role.id not in run.inv.profile_roles:
                continue
            unsure = not run.inv.has_profiles
        parts = []
        for req in prim.requires:
            req = _passrole_requirement(req, role, prim)
            resource = role.arn if req.resource == "passed_role" else None
            parts.append(run.ev.check(p, req, resource))
        result = combine(*parts)
        if result.allows:
            run.graph.add_edge(_edge(p.id, role.id, prim, result, extra_conditional=unsure))


def _match_existing(run: _Run, p: _Principal, prim: Primitive) -> None:
    for w in run.inv.workloads:
        arn = w.asset.arn or ""
        if not any(arn_matches(t, arn) for t in prim.targets):
            continue
        if p.id in w.role_ids:
            continue
        parts = [run.ev.check(p, r, arn if r.resource == "target" else None) for r in prim.requires]
        result = combine(*parts)
        if result.allows:
            run.graph.add_edge(_edge(p.id, w.asset.id, prim, result))


_MATCHERS = {
    "self": _match_self,
    "principal": _match_principal,
    "assume": _match_assume,
    "new-passrole": _match_passrole,
    "existing": _match_existing,
}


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
    RULE_PASS_ADMIN_ROLE: _Rule(
        RULE_PASS_ADMIN_ROLE,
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
        return RULE_PASS_ADMIN_ROLE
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
