"""GCP IAM: derived identity edges and tier zero for the opt-in identity layer.

Reads the assets and edges the GCP collectors already produce (IAM binding
relations, workload service accounts, keys, identity pools, deny policies,
custom roles, PAM entitlements, Cloud Identity groups) and derives, in an
:class:`~cloudg.identity.model.IdentityGraph`, who can become or control
which service account. Nothing is written back into the assets or edges.

Grants are inherited down the resource hierarchy (organization, folder,
project, resource), but only expanded to identity-bearing resources:
service accounts and workloads that run as one. A Token Creator grant on a
project therefore yields an edge to *every* service account in that
project, which the inventory graph (resource-level grants only) misses;
Google warns that such a grant lets a principal "impersonate any service
account in the Google Cloud project"
(https://docs.cloud.google.com/iam/docs/best-practices-service-accounts).

The primitive table, permission subsets of predefined roles and the list of
shared OIDC issuers live in ``data/gcp_primitives.yaml``; the rows follow
https://rhinosecuritylabs.com/gcp/privilege-escalation-google-cloud-platform-part-1 ,
https://rhinosecuritylabs.com/gcp/privilege-escalation-google-cloud-platform-part-2/ and
https://docs.cloud.google.com/iam/docs/service-account-permissions .
GKE workload identity sameness (one Kubernetes SA name and namespace is the
same identity in every cluster of the pool) follows
https://docs.cloud.google.com/kubernetes-engine/docs/concepts/workload-identity .

Public API: :func:`derive`, :func:`findings`, :func:`load_catalogue`.
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any, Iterator

from cloudg.identity._gcp_catalogue import OWNER_MARK, Catalogue, Primitive, load_catalogue
from cloudg.identity._gcp_inventory import (
    issuer_host,
    BASIC_ROLES,
    CRM,
    DEFINITE,
    ELIGIBLE,
    PUBLIC_PREFIX,
    SCOPE_PREFIX,
    SCOPE_RE,
    Denies,
    Grant,
    GrantIndex,
    Inventory,
    Perms,
    asset_md,
    best_per_kind,
    collect_grants,
    is_principal,
    is_service_account,
    level_of,
    member_aliases,
    member_of,
    relations_of,
)
from cloudg.identity.model import (
    CONFIDENCE_CONDITIONAL,
    CONFIDENCE_DEFINITE,
    IdentityEdge,
    IdentityEdgeKind,
    IdentityGraph,
)
from cloudg.inventory.gcp_relations.names import relative_name
from cloudg.schema.models import AssetType, CloudAsset, CloudProvider, Finding, NetworkEdge

__all__ = [
    "RULES",
    "Catalogue",
    "Grant",
    "Primitive",
    "derive",
    "findings",
    "load_catalogue",
]

_GROUP_TYPE = "cloudidentity.googleapis.com/Group"
_GKE_WI_DOC = "https://docs.cloud.google.com/kubernetes-engine/docs/concepts/workload-identity"

RULES = {
    "CLOUDG-IAM-201": "Service account impersonation granted at project, folder or organization",
    "CLOUDG-IAM-202": "Workload identity provider on a shared issuer without attribute condition",
    "CLOUDG-IAM-203": "Default service account with Editor attached to workloads",
    "CLOUDG-IAM-204": "User-managed key on a privileged service account",
    "CLOUDG-IAM-205": "Public members can impersonate or act as service accounts",
    "CLOUDG-IAM-206": "Principal one hop from an owner-level service account",
    "CLOUDG-IAM-207": "GKE workload identity shared across clusters",
}


# ---------------------------------------------------------------------------
# Derivation
# ---------------------------------------------------------------------------


def _node_attrs(asset: CloudAsset) -> dict[str, Any]:
    """Node attributes of a collected asset."""
    return {
        "asset_type": asset.asset_type.value,
        "arn": asset.arn,
        "name": asset.name,
        "provider": CloudProvider.GCP.value,
        "member": member_of(asset) if is_principal(asset) else None,
        "is_internet_exposed": asset.is_internet_exposed,
    }


def _scope_attrs(scope: str) -> dict[str, Any]:
    """Node attributes of a scope that was not collected as an asset."""
    asset_type = {
        "organization": AssetType.ORGANIZATION,
        "folder": AssetType.ORG_UNIT,
        "project": AssetType.CLOUD_ACCOUNT,
    }.get(level_of(scope), AssetType.OTHER)
    return {
        "asset_type": asset_type.value,
        "arn": f"{CRM}{scope}",
        "name": scope,
        "provider": CloudProvider.GCP.value,
        "placeholder": True,
    }


class _Deriver:
    """One :func:`derive` run: the inventory, its grants and the graph being built."""

    def __init__(self, inv: Inventory, cat: Catalogue, grants: list[Grant]) -> None:
        self.inv = inv
        self.cat = cat
        self.grants = grants
        self.index = GrantIndex(grants)
        self.denies = Denies(inv)
        self.graph = IdentityGraph()
        self.members = {g.principal: g.member for g in grants}
        self.groups = _group_ids(inv)

    # -- nodes ---------------------------------------------------------------

    def node(self, node_id: str) -> str:
        """Make sure a node exists, with attributes from its asset or id prefix."""
        if node_id not in self.graph.graph:
            asset = self.inv.by_id.get(node_id)
            if asset is not None:
                self.graph.add_node(node_id, **_node_attrs(asset))
            elif node_id.startswith(PUBLIC_PREFIX):
                self.graph.add_node(node_id, **_public_attrs(node_id))
            elif node_id.startswith(SCOPE_PREFIX):
                self.graph.add_node(node_id, **_scope_attrs(node_id[len(SCOPE_PREFIX) :]))
        return node_id

    def principal_nodes(self) -> None:
        """Principal nodes with the grants that matter here (``gcp_grants``)."""
        held: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for g in self.grants:
            if g.perms or g.role in BASIC_ROLES:
                held[g.principal].append(g.as_dict())
        for principal in sorted(held):
            self.node(principal)
            grants = sorted(held[principal], key=lambda d: (d["role"], d["scope"], d["level"]))
            self.graph.add_node(principal, gcp_grants=grants)

    # -- edges ---------------------------------------------------------------

    def emit(self, src: str, dst: str, prim: Primitive, level: int, grants: list[Grant]) -> None:
        """Add one primitive edge with its evidence, confidence and deny flag."""
        if src == dst:
            return
        used = [g for g in grants if g.perms & prim.permissions]
        perms = frozenset(p for g in used for p in g.perms & prim.permissions)
        chain = self.inv.chain(self.inv.by_id[dst]) if dst in self.inv.by_id else []
        member = self.members.get(src, src)
        # Deny rules often name a group rather than its members
        groups = (member_of(self.inv.by_id[g]) for g in self.groups.get(src, ()))
        aliases = member_aliases(member, groups)
        evidence: list[tuple[str, Any]] = [
            ("grants", tuple(sorted({g.label() for g in used}))),
            ("permissions", tuple(sorted(perms))),
            ("inherited", any(g.level != "resource" for g in used)),
        ]
        if prim.token_kind:
            evidence.append(("token_kind", prim.token_kind))
        vias = sorted({g.via for g in used if g.via})
        if vias:
            evidence.append(("via", tuple(vias)))
        self.add(
            IdentityEdge(
                source=src,
                target=dst,
                kind=prim.kind,
                provider=CloudProvider.GCP,
                primitive_id=prim.id,
                confidence=CONFIDENCE_DEFINITE if level == DEFINITE else CONFIDENCE_CONDITIONAL,
                pim_eligible=level == ELIGIBLE,
                possibly_denied=self.denies.possibly_denied(aliases, chain, perms),
                description=f"{member} {prim.description} {self.display(dst)}",
                evidence=tuple(evidence),
                source_url=prim.source,
            )
        )

    def add(self, edge: IdentityEdge) -> None:
        """Add an edge and both its nodes."""
        self.node(edge.source)
        self.node(edge.target)
        self.graph.add_edge(edge)

    def display(self, node_id: str) -> str:
        """Human name of a node for edge descriptions."""
        asset = self.inv.by_id.get(node_id)
        if asset is None:
            return node_id.split(":", 1)[-1]
        return str(asset_md(asset).get("email") or asset.name or asset.arn)

    def apply(self, target: CloudAsset, prims: tuple[Primitive, ...]) -> None:
        """Every principal with grants over ``target`` (inherited included) x matching rows."""
        if not prims:
            return
        for principal, grants in sorted(self.index.by_principal(self.inv.chain(target)).items()):
            for prim, level in best_per_kind(Perms.of(grants), prims):
                self.emit(principal, target.id, prim, level, grants)

    def service_accounts(self) -> None:
        """Service-account primitives (tokens, keys, actAs, setIamPolicy)."""
        prims = self.cat.for_target("service_account")
        for a in self.inv.assets:
            if is_service_account(a):
                self.apply(a, prims)

    def workloads(self) -> None:
        """RUNS_AS for workloads, then workload-control primitives on each."""
        prims = self.cat.for_target("workload")
        for workload, sa in self.runs_as():
            self.add(_structural(workload.id, sa.id, IdentityEdgeKind.RUNS_AS, "", "runs as"))
            gcp_type = asset_md(workload).get("gcp_asset_type")
            self.apply(workload, tuple(p for p in prims if gcp_type in p.target_types))
        for workload, ksa in self.k8s_runs_as():
            self.add(_structural(workload.id, ksa.id, IdentityEdgeKind.RUNS_AS, "G26", "runs as"))

    def runs_as(self) -> list[tuple[CloudAsset, CloudAsset]]:
        """(workload, service account) pairs from RUNS_ON relations and edges."""
        pairs: dict[tuple[str, str], tuple[CloudAsset, CloudAsset]] = {}
        for a in self.inv.assets:
            for r in relations_of(a):
                if r.get("relationship") != "RUNS_ON":
                    continue
                sa = self.inv.resolve(r["target"])
                if sa is not None and is_service_account(sa) and sa.id != a.id:
                    pairs.setdefault((a.id, sa.id), (a, sa))
        for e in self.inv.edges:
            src, dst = self.inv.by_id.get(e.source_id), self.inv.by_id.get(e.target_id)
            if e.relationship == "RUNS_ON" and src and dst and is_service_account(dst):
                pairs.setdefault((src.id, dst.id), (src, dst))
        return [pairs[k] for k in sorted(pairs)]

    def k8s_runs_as(self) -> Iterator[tuple[CloudAsset, CloudAsset]]:
        """Kubernetes workload -> the Kubernetes SA of its pod spec, in the same cluster."""
        ksas: dict[tuple[str, str, str], CloudAsset] = {}
        for a in self.inv.assets:
            arn = a.arn or ""
            if a.asset_type == AssetType.K8S_SERVICE_ACCOUNT and "/k8s/" in arn:
                ns = asset_md(a).get("namespace")
                ksas[(arn.split("/k8s/", 1)[0], str(ns), arn.rsplit("/", 1)[-1])] = a
        for a in self.inv.assets:
            md, arn = asset_md(a), a.arn or ""
            if "/k8s/" not in arn or "kubernetes_service_account" not in md:
                continue
            ksa_name = md.get("kubernetes_service_account") or "default"
            ksa = ksas.get((arn.split("/k8s/", 1)[0], str(md.get("namespace")), ksa_name))
            if ksa is not None and ksa.id != a.id:
                yield a, ksa

    def scopes(self) -> None:
        """CAN_GRANT_ROLE / ADMIN_TO from grants held at an organization, folder or project."""
        prims = self.cat.for_target("scope")
        held: dict[tuple[str, str], list[Grant]] = defaultdict(list)
        for g in self.grants:
            if g.perms and g.level != "resource":
                held[(g.principal, g.scope)].append(g)
        for (principal, scope), grants in sorted(held.items()):
            for prim, level in best_per_kind(Perms.of(grants), prims):
                self.emit(principal, self.inv.scope_node(scope), prim, level, grants)

    def custom_roles(self) -> None:
        """G13: a principal that can update a custom role it holds can grow that grant."""
        prims = self.cat.for_target("custom_role")
        for g in self.grants:
            parent = _custom_role_parent(g.role)
            if parent is None or g.principal.startswith(PUBLIC_PREFIX):
                continue
            chain = self.inv.scope_chain(self.inv.canonical_scope(parent))
            grants = self.index.by_principal(chain).get(g.principal, [])
            for prim, level in best_per_kind(Perms.of(grants), prims):
                dst = self.inv.scope_node(g.scope) if g.level != "resource" else g.scope[4:]
                self.emit(g.principal, dst, prim, level, grants)

    def memberships(self) -> None:
        """MEMBER_OF from Cloud Identity group memberships, so group grants compose."""
        for member in sorted(self.groups):
            for group in sorted(self.groups[member]):
                self.add(_structural(member, group, IdentityEdgeKind.MEMBER_OF, "", "member of"))

    def federation(self) -> None:
        """CAN_FEDERATE from external issuers to workload identity pool principals."""
        providers = _providers_by_pool(self.inv)
        for a in self.inv.assets:
            pool = asset_md(a).get("identity_pool")
            for provider in providers.get(str(pool).lower(), []) if pool else []:
                self.add(_federation_edge(provider, a, self.cat))
                self.graph.add_node(_issuer_node(provider), **_issuer_attrs(provider, self.cat))

    def tier_zero(self) -> None:
        """Mark tier-zero nodes."""
        _mark_tier_zero(self)


def _group_ids(inv: Inventory) -> dict[str, set[str]]:
    """Asset id of a principal -> asset ids of the Cloud Identity groups it is in."""
    out: dict[str, set[str]] = defaultdict(set)
    for group in inv.asset_types(_GROUP_TYPE):
        for r in relations_of(group):
            member = inv.resolve(r["target"]) if r.get("edge") == "CONTAINS" else None
            if member is not None and member.id != group.id:
                out[member.id].add(group.id)
    return out


def _structural(src: str, dst: str, kind: IdentityEdgeKind, prim: str, verb: str) -> IdentityEdge:
    """An edge that needs no permission check (membership, runs-as)."""
    return IdentityEdge(
        source=src,
        target=dst,
        kind=kind,
        provider=CloudProvider.GCP,
        primitive_id=prim,
        description=verb,
        source_url=_GKE_WI_DOC if prim == "G26" else "",
    )


def _public_attrs(node_id: str) -> dict[str, Any]:
    """Node attributes of ``allUsers`` / ``allAuthenticatedUsers``."""
    member = node_id[len(PUBLIC_PREFIX) :]
    return {
        "asset_type": AssetType.IDENTITY_GROUP.value,
        "name": member,
        "member": member,
        "provider": CloudProvider.GCP.value,
        "public": True,
        "is_internet_exposed": True,
    }


def _custom_role_parent(role: str) -> str | None:
    """``projects/p`` / ``organizations/o`` of a custom role, None for predefined roles."""
    rel = relative_name(role)
    if "/roles/" not in rel or rel.startswith("roles/"):
        return None
    parent = rel.split("/roles/", 1)[0]
    return parent if SCOPE_RE.match(parent) else None


# ---------------------------------------------------------------------------
# Workload identity federation
# ---------------------------------------------------------------------------


def _issuer_node(provider: CloudAsset) -> str:
    """Node id of the external party a provider trusts."""
    md = asset_md(provider)
    if md.get("aws_account_id"):
        return f"aws-account:{md['aws_account_id']}"
    if md.get("issuer_uri"):
        return f"oidc:{issuer_host(md['issuer_uri'])}"
    return f"saml:{provider.arn}"


def _is_shared_unconditioned(provider: CloudAsset, cat: Catalogue) -> bool:
    """Enabled provider on a shared issuer with no attribute condition."""
    md = asset_md(provider)
    shared = issuer_host(md.get("issuer_uri")) in cat.shared_issuers
    return shared and not md.get("attribute_condition") and not md.get("disabled")


def _issuer_attrs(provider: CloudAsset, cat: Catalogue) -> dict[str, Any]:
    """Node attributes of an external issuer."""
    md = asset_md(provider)
    return {
        "asset_type": AssetType.IDENTITY_PROVIDER.value,
        "name": _issuer_node(provider).split(":", 1)[1],
        "provider": CloudProvider.GCP.value,
        "external": True,
        "shared_issuer": issuer_host(md.get("issuer_uri")) in cat.shared_issuers,
    }


def _providers_by_pool(inv: Inventory) -> dict[str, list[CloudAsset]]:
    """Workload identity providers by lower-cased pool name."""
    out: dict[str, list[CloudAsset]] = defaultdict(list)
    for a in sorted(inv.assets, key=lambda a: a.arn or a.id):
        if "WorkloadIdentityPoolProvider" not in str(asset_md(a).get("gcp_asset_type") or ""):
            continue
        for ident in [a.arn, *(asset_md(a).get("aliases") or [])]:
            if isinstance(ident, str) and "/providers/" in ident:
                pool = ident.split("/providers/", 1)[0].lower()
                if a not in out[pool]:
                    out[pool].append(a)
    return out


def _federation_edge(provider: CloudAsset, principal: CloudAsset, cat: Catalogue) -> IdentityEdge:
    """CAN_FEDERATE from a provider's issuer to a pool principal."""
    md = asset_md(provider)
    condition = md.get("attribute_condition")
    shared = _is_shared_unconditioned(provider, cat)
    note = (
        "any tenant of this shared issuer"
        if shared
        else ("tokens matching the attribute condition" if condition else "tokens of this issuer")
    )
    return IdentityEdge(
        source=_issuer_node(provider),
        target=principal.id,
        kind=IdentityEdgeKind.CAN_FEDERATE,
        provider=CloudProvider.GCP,
        primitive_id="G25" if shared else "WIF",
        confidence=CONFIDENCE_CONDITIONAL if condition else CONFIDENCE_DEFINITE,
        description=f"{note} can sign in as {member_of(principal)} through {provider.arn}",
        evidence=(
            ("provider", provider.arn),
            ("attribute_condition", condition or ""),
            ("shared_issuer", shared),
        ),
        source_url=cat.shared_issuers_source,
    )


# ---------------------------------------------------------------------------
# Tier zero
# ---------------------------------------------------------------------------


def _mark_tier_zero(d: _Deriver) -> None:
    """Seed tier zero: organization nodes and identities that control an organization.

    Seeds follow section 6.3 of the research notes: the organization, holders
    of Owner or ``resourcemanager.organizations.setIamPolicy`` there, and
    service accounts with Owner or Editor on the organization.
    """
    orgs = {g.scope for g in d.grants if g.level == "organization"}
    orgs |= {
        relative_name(a.arn or "") for a in d.inv.assets if a.asset_type == AssetType.ORGANIZATION
    }
    for org in sorted(orgs):
        d.graph.mark_tier_zero(d.node(d.inv.scope_node(org)), "GCP organization")
    for g in sorted(d.grants, key=lambda g: (g.principal, g.role, g.scope)):
        reason = _tier_zero_reason(g, d.inv)
        if reason:
            d.graph.mark_tier_zero(d.node(g.principal), reason)


def _is_sa_node(inv: Inventory, node: str) -> bool:
    """The node is a customer service account asset."""
    asset = inv.by_id.get(node)
    return asset is not None and is_service_account(asset)


def _tier_zero_reason(g: Grant, inv: Inventory) -> str | None:
    """Why a grant makes its holder tier zero, None when it does not."""
    if g.eligible or g.conditional:
        return None
    if g.level == "organization" and (
        OWNER_MARK in g.perms or "resourcemanager.organizations.setIamPolicy" in g.perms
    ):
        return f"{g.role} on {g.scope}"
    if g.level == "organization" and g.role in BASIC_ROLES:
        return f"{g.role} on {g.scope}" if _is_sa_node(inv, g.principal) else None
    return None


# ---------------------------------------------------------------------------
# Public entry points
# ---------------------------------------------------------------------------


def derive(assets: list[CloudAsset], edges: list[NetworkEdge]) -> IdentityGraph:
    """Derived GCP identity edges over the collected assets and edges.

    Args:
        assets: Collected assets (non-GCP ones are ignored).
        edges: Collected and linked edges.

    Returns:
        An :class:`IdentityGraph` whose node ids are asset ids; principals,
        scopes, the public and external issuers that are not assets get
        ``gcp-principal:`` / ``gcp-scope:`` / ``gcp-public:`` / ``oidc:`` /
        ``aws-account:`` / ``saml:`` ids.
    """
    cat = load_catalogue()
    inv = Inventory(assets, edges)
    d = _Deriver(inv, cat, collect_grants(inv, cat))
    d.principal_nodes()
    d.service_accounts()
    d.workloads()
    d.scopes()
    d.custom_roles()
    d.memberships()
    d.federation()
    d.tier_zero()
    return d.graph


def findings(graph: IdentityGraph, assets: list[CloudAsset]) -> list[Finding]:
    """CLOUDG-IAM-2xx findings over a graph from :func:`derive` (or a merged one)."""
    from cloudg.identity import _gcp_rules

    return _gcp_rules.run(graph, assets, load_catalogue())
