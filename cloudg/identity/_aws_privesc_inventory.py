"""Inventory view for :mod:`cloudg.identity.aws_privesc` (private helper).

Turns the AWS assets and edges cloudg collects into the per-principal policy
sets the evaluator reads: inline, attached managed and group policies, the
permissions boundary and optional SCP levels, plus the workloads that run as
a role. Split out of ``aws_privesc.py`` to keep each file small; the public
names (``AWS_MANAGED_POLICIES``) are re-exported there.

Sources for the AWS-managed policy content and the evaluation inputs:

- AWS Managed Policy Reference:
  https://docs.aws.amazon.com/aws-managed-policy/latest/reference/AdministratorAccess.html
- GetAccountAuthorizationDetails (raw inline / attached / boundary layout):
  https://docs.aws.amazon.com/IAM/latest/APIReference/API_GetAccountAuthorizationDetails.html
- Permissions boundaries:
  https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Sequence

from cloudg.identity.aws_policy import (
    Decision,
    Evaluation,
    PolicySet,
    Statement,
    account_of,
    is_admin,
    load_document,
    parse_policies,
    parse_policy,
)
from cloudg.schema.models import AssetType, CloudAsset, CloudProvider, NetworkEdge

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
    raw_versions = _raw_versions(asset)
    if raw_versions:
        versions = _parsed_versions(raw_versions)
        default = next((st for _, d, st in versions if d), None)
        return _ManagedPolicy(arn, default, versions)
    if asset.metadata.get("grants_admin"):
        return _ManagedPolicy(arn, _ALLOW_ALL)
    return _ManagedPolicy(arn, None)


def _raw_versions(asset: CloudAsset) -> Any:
    """Policy versions from the opt-in key, else from raw ``PolicyVersionList``
    in the opt-in key's shape; None (or empty) when neither has any."""
    raw_versions = asset.metadata.get(_VERSIONS_KEY)
    if raw_versions is not None:
        return raw_versions
    return [
        {
            "version_id": v.get("VersionId"),
            "is_default": bool(v.get("IsDefaultVersion")),
            "document": v.get("Document"),
        }
        for v in (asset.raw_data or {}).get("PolicyVersionList", [])
    ] or None


def _parsed_versions(
    raw_versions: Iterable[Any],
) -> tuple[tuple[str, bool, tuple[Statement, ...]], ...]:
    """(version id, is default, statements) for each well-formed version."""
    return tuple(
        (
            str(v.get("version_id") or ""),
            bool(v.get("is_default")),
            parse_policy(v.get("document")),
        )
        for v in raw_versions
        if isinstance(v, dict)
    )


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
        return _bundle_attachments(bundle)
    return _raw_attachments(asset)


def _bundle_attachments(bundle: Mapping[str, Any]) -> tuple[list[Any], list[str], str]:
    """Attachments from the opt-in ``iam_policy_documents`` metadata key."""
    inline = [p.get("document") for p in bundle.get("inline") or [] if isinstance(p, dict)]
    attached = [a.get("arn") for a in bundle.get("attached") or [] if isinstance(a, dict)]
    return inline, [a for a in attached if a], str(bundle.get("boundary") or "")


def _raw_attachments(asset: CloudAsset) -> tuple[list[Any], list[str], str]:
    """Attachments from raw GetAccountAuthorizationDetails data, completed by
    the collector's relations (attachments, and the boundary if raw has none)."""
    raw = asset.raw_data or {}
    attached = [a.get("PolicyArn") for a in raw.get("AttachedManagedPolicies", [])]
    boundary = (raw.get("PermissionsBoundary") or {}).get("PermissionsBoundaryArn") or ""
    related, boundary = _relation_attachments(asset, boundary)
    attached += related
    return _raw_inline(raw), sorted({a for a in attached if a}), boundary


def _relation_attachments(asset: CloudAsset, boundary: str) -> tuple[list[Any], str]:
    """Policies the collector's relations attach, and the boundary they name
    when ``boundary`` (from raw data) is still empty."""
    attached: list[Any] = []
    for r in _relations(asset):
        if r.get("edge") == "IAM_POLICY_ATTACHMENT":
            attached.append(r.get("target"))
        elif r.get("relationship") == "PERMISSION_BOUNDARY_LIMITS" and not boundary:
            boundary = str(r.get("target") or "")
    return attached, boundary


def _raw_inline(raw: Mapping[str, Any]) -> list[Any]:
    """Inline policy documents of a raw user, group or role entry."""
    return [
        p.get("PolicyDocument")
        for key in ("UserPolicyList", "GroupPolicyList", "RolePolicyList")
        for p in raw.get(key, [])
    ]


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
    found = _contained_by(inv, user, edges) | _named_groups(inv, user)
    return tuple(sorted(found))


def _contained_by(inv: _Inventory, user: _Principal, edges: Sequence[NetworkEdge]) -> set[str]:
    """Groups with an inventory CONTAINS edge to the user."""
    found: set[str] = set()
    for e in edges:
        if e.target_id != user.id or e.edge_type.value != "CONTAINS":
            continue
        src = inv.principals.get(e.source_id)
        if src and src.kind == "group":
            found.add(src.id)
    return found


def _named_groups(inv: _Inventory, user: _Principal) -> set[str]:
    """Groups of the user's account named by its metadata, raw GroupList or
    CONTAINS relations (by name, ARN or asset id)."""
    names = _group_names(user)
    refs = [r.get("target") for r in _relations(user.asset) if r.get("edge") == "CONTAINS"]
    return {
        g.id
        for g in inv.principals.values()
        if g.kind == "group"
        and g.account == user.account
        and (g.asset.name in names or g.arn in refs or g.id in refs)
    }


def _group_names(user: _Principal) -> set[str]:
    """Group names the collector recorded on the user (metadata or raw GroupList)."""
    return set(user.asset.metadata.get("groups") or ()) | set(
        (user.asset.raw_data or {}).get("GroupList") or ()
    )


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
    """Index the AWS assets: managed policies first (principals read them),
    then principals, group membership, policy sets and workloads."""
    aws = [a for a in assets if a.provider == CloudProvider.AWS]
    inv = _Inventory(
        by_id={a.id: a for a in aws},
        by_arn={a.arn: a for a in sorted(aws, key=lambda a: a.id) if a.arn},
    )
    edge_list = [e for e in edges if e.source_id in inv.by_id]
    _index_principals(inv, aws)
    _resolve_policies(inv, edge_list, scps)
    _index_workloads(inv, aws, edge_list)
    return inv


def _index_principals(inv: _Inventory, aws: list[CloudAsset]) -> None:
    """Managed policies, then users, groups and roles (in asset order)."""
    for a in aws:
        if a.asset_type == AssetType.IAM_POLICY and a.arn:
            inv.policies[a.arn] = _managed_policy(a)
    for a in aws:
        if a.asset_type in _PRINCIPAL_KINDS:
            inv.principals[a.id] = _principal(inv, a)


def _resolve_policies(
    inv: _Inventory, edges: Sequence[NetworkEdge], scps: Mapping[str, Any]
) -> None:
    """Group membership of every user first, since a user's policy set
    includes its groups' policies; then every principal's policy set."""
    for p in inv.principals.values():
        if p.kind == "user":
            p.group_ids = _group_ids(inv, p, edges)
    for p in inv.principals.values():
        _finish_policies(inv, p, scps)


def _index_workloads(inv: _Inventory, aws: list[CloudAsset], edges: list[NetworkEdge]) -> None:
    """ASSUMES_ROLE edges first (profiles and workloads follow them), then
    instance profiles and workloads, then roles listing instance profiles."""
    for e in edges:
        if e.edge_type.value == "ASSUMES_ROLE":
            inv.assumes.setdefault(e.source_id, []).append(e.target_id)
    for a in aws:
        _index_workload(inv, a)
    for p in inv.principals.values():
        if (p.asset.raw_data or {}).get("InstanceProfileList"):
            inv.has_profiles = True
            inv.profile_roles.add(p.id)
    inv.workloads.sort(key=lambda w: (w.asset.arn or "", w.asset.id))


def _index_workload(inv: _Inventory, asset: CloudAsset) -> None:
    """Record an instance profile's roles, or a workload and the roles it runs as."""
    if asset.asset_type == AssetType.INSTANCE_PROFILE:
        inv.has_profiles = True
        inv.profile_roles.update(_profile_roles(inv, asset))
    elif asset.asset_type not in _IDENTITY_TYPES:
        roles = _workload_roles(inv, asset)
        if roles:
            inv.workloads.append(_Workload(asset, tuple(sorted(roles))))
