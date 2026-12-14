"""Inventory view of the GCP identity layer: hierarchy, effective grants and deny rules.

"The effective allow policy for a resource is the union of the allow policy
set at that resource and the allow policy inherited from its parent"
(https://docs.cloud.google.com/iam/docs/resource-hierarchy-access-control),
so every grant is keyed by the scope it was made at and looked up through
the chain resource -> project -> folders -> organization.

Deny policies are checked before allow policies and cover everything below
their attachment point; their permissions are spelled
``iam.googleapis.com/serviceAccounts.getAccessToken`` and need translating
to the allow-side spelling
(https://docs.cloud.google.com/iam/docs/deny-overview). cloudg cannot
evaluate deny conditions offline, so a match only marks an edge
``possibly_denied``; it never removes it.

Nothing here mutates the assets or edges it is given.
"""

from __future__ import annotations

import fnmatch
import re
from collections import defaultdict
from dataclasses import dataclass, replace
from typing import Any, Iterable, Iterator

from cloudg.identity._gcp_catalogue import Catalogue, Primitive
from cloudg.identity.model import CONFIDENCE_CONDITIONAL, IdentityEdgeKind
from cloudg.inventory.gcp_relations.names import (
    K8S_GKE_PREFIX,
    PRINCIPAL_PREFIX,
    PUBLIC_MEMBERS,
    relative_name,
)
from cloudg.schema.models import AssetType, CloudAsset, CloudProvider, EdgeType, NetworkEdge

CRM = "//cloudresourcemanager.googleapis.com/"
SCOPE_PREFIX = "gcp-scope:"
PUBLIC_PREFIX = "gcp-public:"
BASIC_ROLES = frozenset({"roles/owner", "roles/editor"})
SCOPE_RE = re.compile(r"^(organizations|folders|projects)/[^/]+$")
_DENY_PERM_RE = re.compile(r"^([a-z0-9-]+)\.googleapis\.com/(.+)$")
_DENY_SERVICE_ALIASES = {"cloudresourcemanager": "resourcemanager"}
_ENTITLEMENT_TYPE = "privilegedaccessmanager.googleapis.com/Entitlement"

# Match strength of a primitive: active unconditional > active conditional > PAM eligible
DEFINITE, CONDITIONAL, ELIGIBLE = 3, 2, 1


# ---------------------------------------------------------------------------
# Inventory view
# ---------------------------------------------------------------------------


def asset_md(asset: CloudAsset) -> dict[str, Any]:
    """An asset's metadata, never None."""
    return asset.metadata or {}


def relations_of(asset: CloudAsset) -> Iterator[dict[str, Any]]:
    """Forward relations of an asset (reverse ones point at it, not from it)."""
    for r in asset_md(asset).get("relations") or []:
        if isinstance(r, dict) and isinstance(r.get("target"), str) and not r.get("reverse"):
            yield r


def is_scope_asset(asset: CloudAsset) -> bool:
    """Organization, folder or project asset with a resource-manager name."""
    return asset.asset_type in (
        AssetType.ORGANIZATION,
        AssetType.ORG_UNIT,
        AssetType.CLOUD_ACCOUNT,
    ) and bool(SCOPE_RE.match(relative_name(asset.arn or "")))


def is_principal(asset: CloudAsset) -> bool:
    """An identity a binding can name: anything with a principal type, or a KSA."""
    md = asset_md(asset)
    return bool(md.get("principal_type")) or asset.asset_type == AssetType.K8S_SERVICE_ACCOUNT


def is_service_account(asset: CloudAsset) -> bool:
    """A customer service account; Google-managed agents are left out."""
    md = asset_md(asset)
    return md.get("principal_type") == "serviceAccount" and not md.get("google_managed")


def ksa_key(asset: CloudAsset) -> str | None:
    """``k8s-gke://<pool project>/<ns>/<ksa>`` identity of a Kubernetes SA asset."""
    if asset.asset_type != AssetType.K8S_SERVICE_ACCOUNT:
        return None
    for ident in [asset.arn, *(asset_md(asset).get("aliases") or [])]:
        if isinstance(ident, str) and ident.startswith(K8S_GKE_PREFIX):
            return ident.lower()
    return None


def member_of(asset: CloudAsset) -> str:
    """The IAM member string an asset is granted as."""
    md = asset_md(asset)
    if md.get("member"):
        return str(md["member"])
    email = md.get("email")
    ptype = md.get("principal_type")
    if email and ptype in ("serviceAccount", "group"):
        return f"{ptype}:{email}"
    return ksa_key(asset) or asset.arn or asset.id


@dataclass
class ProjectScopes:
    """Scope keys (by number and by id) and ancestors of one project."""

    keys: tuple[str, ...]
    ancestors: tuple[str, ...]
    node: str | None = None


class Inventory:
    """Lookup tables over the GCP assets; never mutates them."""

    def __init__(self, assets: list[CloudAsset], edges: list[NetworkEdge]) -> None:
        self.assets = [a for a in assets if a.provider == CloudProvider.GCP]
        self.edges = list(edges)
        self.by_id = {a.id: a for a in self.assets}
        self.index: dict[str, CloudAsset] = {}
        for a in self.assets:
            for ident in [a.arn, *(asset_md(a).get("aliases") or [])]:
                if isinstance(ident, str) and ident:
                    self.index.setdefault(ident, a)
                    self.index.setdefault(ident.lower(), a)
        self.projects: dict[str, ProjectScopes] = {}
        self.folders: dict[str, tuple[str, ...]] = {}
        self._learn_hierarchy()

    def _learn_hierarchy(self) -> None:
        """Ancestors of every project and folder, from the scope assets."""
        for a in self.assets:
            if not is_scope_asset(a):
                continue
            md, rel = asset_md(a), relative_name(a.arn or "")
            ancestors = tuple(f for f in md.get("folders") or [] if f != rel)
            ancestors += (md["organization"],) if md.get("organization") else ()
            if rel.startswith("projects/"):
                self._learn_project(a, rel, ancestors)
            elif rel.startswith("folders/"):
                self.folders[rel] = ancestors

    def _learn_project(self, asset: CloudAsset, rel: str, ancestors: tuple[str, ...]) -> None:
        """Register a project under its number and id, so either key resolves."""
        md = asset_md(asset)
        ids = [md.get("project_number"), md.get("project_id"), rel.split("/", 1)[1]]
        keys = tuple(dict.fromkeys(f"projects/{i}" for i in ids if i))
        project = ProjectScopes(keys=keys, ancestors=ancestors, node=asset.id)
        for k in keys:
            self.projects[k] = project

    def resolve(self, ref: str) -> CloudAsset | None:
        """The asset an identifier (arn, alias, member string) names, if collected."""
        found = self.index.get(ref) or self.index.get(ref.lower())
        if found is None and ref.startswith("serviceAccount:"):
            found = self.index.get(f"{PRINCIPAL_PREFIX}{ref.lower()}")
        return found

    def canonical_scope(self, rel: str) -> str:
        """One key per project (``projects/<number>`` when known)."""
        project = self.projects.get(rel) if rel.startswith("projects/") else None
        return project.keys[0] if project else rel

    def scope_of_ref(self, ref: str) -> str | None:
        """Scope key of a relation target that could not be resolved to an asset."""
        rel = relative_name(ref) if ref.startswith(CRM) else ref
        return self.canonical_scope(rel) if SCOPE_RE.match(rel) else None

    def scope_of_asset(self, asset: CloudAsset) -> str:
        """Scope key whose grants an asset carries: its own, or ``res:<id>``."""
        if is_scope_asset(asset):
            return self.canonical_scope(relative_name(asset.arn or ""))
        return f"res:{asset.id}"

    def scope_chain(self, scope: str) -> list[str]:
        """The scope and every scope it inherits from (project, folders, organization)."""
        if scope.startswith("projects/"):
            project = self.projects.get(scope)
            if project:
                return [*project.keys, *project.ancestors]
        if scope.startswith("folders/"):
            return [scope, *self.folders.get(scope, ())]
        return [scope]

    def chain(self, asset: CloudAsset) -> list[str]:
        """Scopes whose grants apply to ``asset``: itself, its project, folders and org."""
        md = asset_md(asset)
        ids = [
            md.get("project_number"),
            md.get("project_id"),
            md.get("home_project"),
            md.get("workload_pool_project"),
        ]
        out = [f"res:{asset.id}"]
        for pid in dict.fromkeys(i for i in ids if i):
            out += self.scope_chain(f"projects/{pid}")
        out += [f for f in md.get("folders") or []]
        out += [md["organization"]] if md.get("organization") else []
        return list(dict.fromkeys(out))

    def scope_node(self, scope: str) -> str:
        """Graph node of a scope: its asset, or a ``gcp-scope:`` placeholder."""
        project = self.projects.get(scope)
        if project and project.node:
            return project.node
        asset = self.resolve(f"{CRM}{scope}") or self.resolve(scope)
        return asset.id if asset is not None else f"{SCOPE_PREFIX}{scope}"

    def asset_types(self, gcp_type: str) -> Iterator[CloudAsset]:
        """Assets of one CAI asset type."""
        for a in self.assets:
            if asset_md(a).get("gcp_asset_type") == gcp_type:
                yield a


def issuer_host(issuer: Any) -> str:
    """``https://Token.Actions.GitHubUserContent.com/`` -> ``token.actions.githubusercontent.com``."""
    s = str(issuer or "").strip().lower()
    s = s.split("://", 1)[1] if "://" in s else s
    return s.rstrip("/")


def level_of(scope: str) -> str:
    """organization, folder, project or resource, from a scope key."""
    for prefix, level in (
        ("organizations/", "organization"),
        ("folders/", "folder"),
        ("projects/", "project"),
    ):
        if scope.startswith(prefix):
            return level
    return "resource"


# ---------------------------------------------------------------------------
# Grants
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Grant:
    """One (principal, role, scope) binding with the permissions that matter here."""

    principal: str
    member: str
    role: str
    scope: str
    scope_label: str
    conditional: bool = False
    eligible: bool = False
    perms: frozenset[str] = frozenset()
    via: str = ""

    @property
    def level(self) -> str:
        """Level the grant was made at."""
        return level_of(self.scope)

    def label(self) -> str:
        """``<role> on <scope>``, as shown in edge evidence."""
        return f"{self.role} on {self.scope_label}"

    def as_dict(self) -> dict[str, Any]:
        """JSON form for the ``gcp_grants`` node attribute."""
        out: dict[str, Any] = {
            "role": self.role,
            "scope": self.scope_label,
            "level": self.level,
            "conditional": self.conditional,
            "eligible": self.eligible,
            "permissions": sorted(self.perms),
        }
        if self.via:
            out["via"] = self.via
        return out


class _RolePerms:
    """Role -> relevant permissions: curated table first, then collected roles."""

    def __init__(self, cat: Catalogue, inv: Inventory) -> None:
        self.cat = cat
        self.collected: dict[str, frozenset[str]] = {}
        for a in inv.asset_types("iam.googleapis.com/Role"):
            perms = frozenset(asset_md(a).get("included_permissions") or ()) & cat.interesting
            for ident in [relative_name(a.arn or ""), *(asset_md(a).get("aliases") or [])]:
                if isinstance(ident, str):
                    self.collected.setdefault(relative_name(ident), perms)

    def __call__(self, role: str) -> frozenset[str]:
        if role in self.cat.roles:
            return self.cat.roles[role]
        return self.collected.get(relative_name(role), frozenset())


class _GrantCollector:
    """Grants from binding relations, edges, PAM entitlements and public members."""

    def __init__(self, inv: Inventory, role_perms: _RolePerms) -> None:
        self.inv = inv
        self.role_perms = role_perms
        self.grants: dict[tuple[str, str, str, bool], Grant] = {}

    def add(self, principal: str, member: str, role: str, scope: str, **kw: Any) -> None:
        """Record a grant; an unconditional one replaces a conditional duplicate."""
        if not role or not scope:
            return
        label = kw.pop("scope_label", None) or scope
        grant = Grant(principal, member, role, scope, label, perms=self.role_perms(role), **kw)
        key = (principal, role, scope, grant.eligible)
        old = self.grants.get(key)
        if old is None or (old.conditional and not grant.conditional):
            self.grants[key] = grant

    def target_scope(self, ref: str) -> tuple[str, str] | None:
        """(scope key, label) of a relation target, None if not a scope or asset."""
        asset = self.inv.resolve(ref)
        if asset is not None:
            return self.inv.scope_of_asset(asset), asset.arn or asset.name
        scope = self.inv.scope_of_ref(ref)
        return (scope, scope) if scope else None

    def from_relations(self, asset: CloudAsset) -> None:
        """Grants from a principal's binding relations (``apply_iam_policies``)."""
        for r in relations_of(asset):
            if r.get("edge") not in (EdgeType.GRANTS_ACCESS.value, EdgeType.ASSUMES_ROLE.value):
                continue
            props = r.get("properties") or {}
            roles = props.get("roles") or ([props["role"]] if props.get("role") else [])
            target = self.target_scope(r["target"]) if roles else None
            if target is None:
                continue
            for role in roles:
                self.add(
                    asset.id,
                    member_of(asset),
                    role,
                    target[0],
                    scope_label=target[1],
                    conditional=bool(props.get("condition")),
                    eligible=bool(props.get("just_in_time")),
                )

    def from_edge(self, edge: NetworkEdge) -> None:
        """Grants from already-linked GRANTS_ACCESS / ASSUMES_ROLE edges."""
        if edge.edge_type not in (EdgeType.GRANTS_ACCESS, EdgeType.ASSUMES_ROLE):
            return
        source, target = self.inv.by_id.get(edge.source_id), self.inv.by_id.get(edge.target_id)
        props = edge.properties or {}
        roles = props.get("roles") or ([props["role"]] if props.get("role") else [])
        if source is None or target is None or not is_principal(source):
            return
        for role in roles:
            self.add(
                source.id,
                member_of(source),
                role,
                self.inv.scope_of_asset(target),
                scope_label=target.arn or target.name,
                conditional=bool(props.get("condition")),
            )

    def from_entitlement(self, asset: CloudAsset) -> None:
        """PAM entitlements: eligible principals get the roles, marked eligible."""
        md = asset_md(asset)
        resource = md.get("resource")
        target = self.target_scope(resource) if isinstance(resource, str) else None
        if target is None:
            return
        for member in md.get("eligible_principals") or []:
            principal = self.inv.resolve(member) if isinstance(member, str) else None
            if principal is None:
                principal = self.inv.resolve(f"{PRINCIPAL_PREFIX}{member}")
            for role in md.get("roles") or [] if principal is not None else []:
                self.add(
                    principal.id,
                    member_of(principal),
                    role,
                    target[0],
                    scope_label=target[1],
                    eligible=True,
                )

    def from_public(self, asset: CloudAsset) -> None:
        """``allUsers`` / ``allAuthenticatedUsers`` bindings recorded on the resource."""
        for entry in asset_md(asset).get("public_access") or []:
            member = entry.get("member") if isinstance(entry, dict) else None
            if member in PUBLIC_MEMBERS:
                self.add(
                    f"{PUBLIC_PREFIX}{member}",
                    member,
                    str(entry.get("role") or ""),
                    self.inv.scope_of_asset(asset),
                    scope_label=asset.arn or asset.name,
                )

    def collect(self) -> list[Grant]:
        """Every grant, de-duplicated by (principal, role, scope, eligible)."""
        for a in self.inv.assets:
            if is_principal(a):
                self.from_relations(a)
            if (
                asset_md(a).get("gcp_asset_type")
                == "privilegedaccessmanager.googleapis.com/Entitlement"
            ):
                self.from_entitlement(a)
            self.from_public(a)
        for e in self.inv.edges:
            self.from_edge(e)
        return list(self.grants.values())


def ksa_groups(inv: Inventory) -> dict[str, list[str]]:
    """Kubernetes SA assets that share one workload identity (same pool, namespace, name)."""
    groups: dict[str, list[str]] = defaultdict(list)
    for a in inv.assets:
        key = ksa_key(a)
        if key:
            groups[key].append(a.id)
    return {k: v for k, v in groups.items() if len(v) > 1}


def _with_identity_sameness(grants: list[Grant], groups: dict[str, list[str]]) -> list[Grant]:
    """Give every Kubernetes SA of a shared identity the grants of the identity."""
    member_group = {aid: ids for ids in groups.values() for aid in ids}
    out = list(grants)
    for g in grants:
        for other in member_group.get(g.principal, ()):
            if other != g.principal:
                out.append(replace(g, principal=other, via=f"same workload identity {g.member}"))
    return out


def collect_grants(inv: Inventory, cat: Catalogue) -> list[Grant]:
    """Every grant in the inventory, KSAs of one workload identity included."""
    grants = _GrantCollector(inv, _RolePerms(cat, inv)).collect()
    return _with_identity_sameness(grants, ksa_groups(inv))


class GrantIndex:
    """Grants with relevant permissions, by scope key."""

    def __init__(self, grants: Iterable[Grant]) -> None:
        self.by_scope: dict[str, list[Grant]] = defaultdict(list)
        for g in grants:
            if g.perms:
                self.by_scope[g.scope].append(g)

    def by_principal(self, chain: Iterable[str]) -> dict[str, list[Grant]]:
        """Grants over a scope chain, grouped by principal."""
        out: dict[str, list[Grant]] = defaultdict(list)
        for scope in chain:
            for g in self.by_scope.get(scope, ()):
                out[g.principal].append(g)
        return out


@dataclass(frozen=True)
class Perms:
    """Effective permissions of one principal on one target, by strength."""

    definite: frozenset[str]
    active: frozenset[str]
    eligible: frozenset[str]

    @classmethod
    def of(cls, grants: Iterable[Grant]) -> "Perms":
        """Fold grants into definite / active / eligible permission sets."""
        definite: set[str] = set()
        active: set[str] = set()
        eligible: set[str] = set()
        for g in grants:
            eligible |= g.perms
            if not g.eligible:
                active |= g.perms
                if not g.conditional:
                    definite |= g.perms
        return cls(frozenset(definite), frozenset(active), frozenset(eligible))

    def strength(self, prim: Primitive) -> int:
        """How strongly ``prim`` matches: 3 definite, 2 conditional, 1 eligible, 0 none."""
        level = 0
        for value, perms in (
            (DEFINITE, self.definite),
            (CONDITIONAL, self.active),
            (ELIGIBLE, self.eligible),
        ):
            if prim.matches(perms):
                level = value
                break
        if prim.confidence == CONFIDENCE_CONDITIONAL:
            level = min(level, CONDITIONAL)
        return level


def best_per_kind(perms: Perms, prims: Iterable[Primitive]) -> list[tuple[Primitive, int]]:
    """Strongest matching primitive of each edge kind; table order breaks ties."""
    best: dict[IdentityEdgeKind, tuple[Primitive, int]] = {}
    for prim in prims:
        level = perms.strength(prim)
        if level and (prim.kind not in best or level > best[prim.kind][1]):
            best[prim.kind] = (prim, level)
    return list(best.values())


# ---------------------------------------------------------------------------
# Deny policies
# ---------------------------------------------------------------------------


def deny_permission(perm: str) -> str:
    """Deny-side ``iam.googleapis.com/serviceAccounts.getAccessToken`` -> allow-side spelling."""
    m = _DENY_PERM_RE.match(perm)
    if not m:
        return perm
    service = _DENY_SERVICE_ALIASES.get(m.group(1), m.group(1))
    return f"{service}.{m.group(2)}"


def _perm_hit(perms: Iterable[str], patterns: Iterable[str]) -> set[str]:
    """Permissions of ``perms`` that match a deny-side pattern (wildcards allowed)."""
    pats = [deny_permission(p) for p in patterns if isinstance(p, str)]
    return {p for p in perms if any(fnmatch.fnmatchcase(p, pat) for pat in pats)}


def member_aliases(member: str, groups: Iterable[str] = ()) -> frozenset[str]:
    """Every principal string a deny rule could name ``member`` by.

    A deny rule may name the member itself, a group it belongs to, its
    Workspace domain or everyone (``allUsers``, which the collector writes
    for ``principalSet://goog/public:all``).
    """
    out = {member, *groups}
    _, _, email = member.partition(":")
    if "@" in email:
        out.add(f"domain:{email.rsplit('@', 1)[1]}")
    return frozenset(out)


@dataclass(frozen=True)
class DenyRule:
    """One rule of a deny policy, with the scope it is attached at."""

    scope: str
    rule: dict[str, Any]

    def names(self, aliases: frozenset[str]) -> bool:
        """The rule applies to a principal known by ``aliases`` (exceptions win)."""
        if aliases & set(self.rule.get("exception_principals") or ()):
            return False
        denied = set(self.rule.get("denied_principals") or ())
        return bool(aliases & denied) or "allUsers" in denied

    def blocks(self, aliases: frozenset[str], perms: frozenset[str]) -> bool:
        """The rule may deny one of ``perms`` to the principal."""
        if not self.names(aliases):
            return False
        hit = _perm_hit(perms, self.rule.get("denied_permissions") or ())
        hit -= _perm_hit(hit, self.rule.get("exception_permissions") or ())
        return bool(hit)


class Denies:
    """Deny rules by the scope key they are attached at."""

    def __init__(self, inv: Inventory) -> None:
        self.by_scope: dict[str, list[DenyRule]] = defaultdict(list)
        for a in inv.assets:
            md = asset_md(a)
            point = md.get("attachment_point")
            if md.get("policy_kind") != "deny" or not isinstance(point, str):
                continue
            scope = self._scope(inv, point)
            for rule in md.get("rules") or [] if scope else []:
                if isinstance(rule, dict):
                    self.by_scope[scope].append(DenyRule(scope, rule))

    @staticmethod
    def _scope(inv: Inventory, point: str) -> str | None:
        """Scope key of a deny policy's attachment point."""
        scope = inv.scope_of_ref(point)
        if scope:
            return scope
        target = inv.resolve(point)
        return inv.scope_of_asset(target) if target is not None else None

    def possibly_denied(
        self, aliases: frozenset[str], chain: Iterable[str], perms: frozenset[str]
    ) -> bool:
        """A deny rule on the target or any ancestor may block one of ``perms``."""
        return any(r.blocks(aliases, perms) for s in chain for r in self.by_scope.get(s, ()))
