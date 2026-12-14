"""CLOUDG-IAM-2xx findings over the GCP identity graph.

Each rule reads the :class:`~cloudg.identity.model.IdentityGraph` built by
:func:`cloudg.identity.gcp.derive` (or a merged one) plus the collected
assets; none of them changes the graph or the assets. The rules follow the
ranked list in section 6.4 of the research notes:

- 201 broad impersonation: Google warns a project-level Service Account
  User or Token Creator grant lets a principal "impersonate any service
  account in the Google Cloud project"
  (https://docs.cloud.google.com/iam/docs/best-practices-service-accounts).
- 202 shared OIDC issuers: checking only the issuer is "insufficient" for
  multi-tenant IdPs such as GitHub Actions
  (https://docs.cloud.google.com/iam/docs/best-practices-for-using-workload-identity-federation).
- 203 default service accounts are "automatically granted the Editor role"
  unless the organization policy blocks it
  (https://docs.cloud.google.com/iam/docs/service-account-types).
- 204 user-managed keys are long-lived credentials
  (https://docs.cloud.google.com/iam/docs/best-practices-for-managing-service-account-keys).
- 205 and 206 are one-hop paths from the derived edges.
- 207 GKE workload identity sameness
  (https://docs.cloud.google.com/kubernetes-engine/docs/concepts/workload-identity).
"""

from __future__ import annotations

import re
from collections import defaultdict
from typing import Any, Iterable, Iterator

from cloudg.identity._gcp_catalogue import Catalogue
from cloudg.identity._gcp_inventory import (
    issuer_host,
    BASIC_ROLES,
    Inventory,
    asset_md,
    ksa_groups,
    ksa_key,
)
from cloudg.identity.model import (
    CONFIDENCE_DEFINITE,
    IdentityEdgeKind,
    IdentityGraph,
    analysis_finding,
)
from cloudg.schema.models import CloudAsset, CloudProvider, Finding, Severity

__all__ = ["run"]

_DEFAULT_SA_RE = re.compile(
    r"^(\d+-compute@developer\.gserviceaccount\.com|[^@]+@appspot\.gserviceaccount\.com)$"
)
_KEY_TYPE = "iam.googleapis.com/ServiceAccountKey"
_PROVIDER_TYPE = "iam.googleapis.com/WorkloadIdentityPoolProvider"
_SCOPE_LEVELS = ("project", "folder", "organization")

# Kinds that hand over a service account's identity
_SA_TAKEOVER = frozenset(
    k.value
    for k in (
        IdentityEdgeKind.CAN_IMPERSONATE,
        IdentityEdgeKind.CAN_CREATE_KEY,
        IdentityEdgeKind.CAN_DEPLOY_AS,
        IdentityEdgeKind.CAN_GRANT_ROLE,
    )
)
_ADMIN_KINDS = frozenset({IdentityEdgeKind.ADMIN_TO.value, IdentityEdgeKind.CAN_GRANT_ROLE.value})

# Permissions that let a principal become a service account (with a workload, for actAs)
_TAKEOVER_PERMS = frozenset(
    {
        "iam.serviceAccounts.getAccessToken",
        "iam.serviceAccounts.signBlob",
        "iam.serviceAccounts.signJwt",
        "iam.serviceAccounts.implicitDelegation",
        "iam.serviceAccounts.getOpenIdToken",
        "iam.serviceAccountKeys.create",
        "iam.serviceAccounts.actAs",
    }
)

_LOWER = {
    Severity.CRITICAL: Severity.HIGH,
    Severity.HIGH: Severity.MEDIUM,
    Severity.MEDIUM: Severity.LOW,
    Severity.LOW: Severity.LOW,
}


class _View:
    """Read-only helpers over the graph and the assets."""

    def __init__(self, graph: IdentityGraph, assets: list[CloudAsset], cat: Catalogue) -> None:
        self.graph = graph
        self.g = graph.graph
        self.cat = cat
        self.assets = [a for a in assets if a.provider == CloudProvider.GCP]
        self.by_id = {a.id: a for a in self.assets}
        self.index: dict[str, CloudAsset] = {}
        for a in self.assets:
            for ident in [a.arn, *(asset_md(a).get("aliases") or [])]:
                if isinstance(ident, str) and ident:
                    self.index.setdefault(ident.lower(), a)

    def label(self, node: str) -> str:
        """Member string or name of a node."""
        data = self.g.nodes[node] if node in self.g else {}
        return str(data.get("member") or data.get("name") or node)

    def arn(self, node: str) -> str | None:
        """Full resource name of a node, if it has one."""
        asset = self.by_id.get(node)
        if asset is not None:
            return asset.arn
        data = self.g.nodes[node] if node in self.g else {}
        return data.get("arn")

    def out_edges(self, node: str, kinds: frozenset[str]) -> Iterator[tuple[str, dict[str, Any]]]:
        """Outgoing edges of the given kinds."""
        if node not in self.g:
            return
        for _, dst, data in self.g.out_edges(node, data=True):
            if data.get("kind") in kinds:
                yield dst, data

    def in_edges(self, node: str, kinds: frozenset[str]) -> Iterator[tuple[str, dict[str, Any]]]:
        """Incoming edges of the given kinds."""
        if node not in self.g:
            return
        for src, _, data in self.g.in_edges(node, data=True):
            if data.get("kind") in kinds:
                yield src, data

    def grants(self, node: str) -> list[dict[str, Any]]:
        """The ``gcp_grants`` attribute of a node."""
        return list(self.g.nodes[node].get("gcp_grants") or []) if node in self.g else []

    def is_sa(self, node: str) -> bool:
        """The node is a customer service account asset."""
        asset = self.by_id.get(node)
        md = asset_md(asset) if asset is not None else {}
        return md.get("principal_type") == "serviceAccount" and not md.get("google_managed")

    def tier_zero(self, node: str) -> bool:
        """The node is tier zero."""
        return node in self.graph.tier_zero

    def reached(self, node: str, grant: dict[str, Any]) -> list[str]:
        """Service accounts ``node`` can take over through one grant."""
        label = f"{grant['role']} on {grant['scope']}"
        return sorted(
            {
                dst
                for dst, data in self.out_edges(node, _SA_TAKEOVER)
                if label in (data.get("evidence") or {}).get("grants", ()) and self.is_sa(dst)
            }
        )

    def resolve(self, ref: Any) -> CloudAsset | None:
        """Asset by arn or alias (case-insensitive)."""
        return self.index.get(ref.lower()) if isinstance(ref, str) and ref else None


def _weaken(severity: Severity, grant_or_edge: dict[str, Any]) -> Severity:
    """One step lower when the grant is conditional or only PAM-eligible."""
    weak = (
        grant_or_edge.get("conditional")
        or grant_or_edge.get("eligible")
        or grant_or_edge.get("pim_eligible")
        or grant_or_edge.get("possibly_denied")
        or grant_or_edge.get("confidence", CONFIDENCE_DEFINITE) != CONFIDENCE_DEFINITE
    )
    return _LOWER[severity] if weak else severity


def _names(view: _View, nodes: Iterable[str], limit: int = 10) -> str:
    """Comma-separated labels of the first ``limit`` nodes."""
    items = [view.label(n) for n in nodes]
    more = f" (+{len(items) - limit} more)" if len(items) > limit else ""
    return ", ".join(items[:limit]) + more


# ---------------------------------------------------------------------------
# 201 scope-level impersonation
# ---------------------------------------------------------------------------


def _broad_grant(grant: dict[str, Any]) -> bool:
    """Grant above the service account that hands over service accounts."""
    return (
        grant.get("level") in _SCOPE_LEVELS
        and grant.get("role") not in BASIC_ROLES
        and not grant.get("via")
        and bool(set(grant.get("permissions") or ()) & _TAKEOVER_PERMS)
    )


def _rule_201(view: _View) -> Iterator[Finding]:
    """Impersonation, key or actAs permissions granted at project, folder or org."""
    for node in sorted(view.g.nodes):
        if view.tier_zero(node) or view.g.nodes[node].get("public"):
            continue
        for grant in view.grants(node):
            if _broad_grant(grant):
                yield _finding_201(view, node, grant)


def _finding_201(view: _View, node: str, grant: dict[str, Any]) -> Finding:
    """Finding for one broad grant."""
    member, role, scope = view.label(node), grant["role"], grant["scope"]
    reached = view.reached(node, grant)
    base = Severity.HIGH if grant["level"] in ("folder", "organization") else Severity.MEDIUM
    return analysis_finding(
        rule="CLOUDG-IAM-201",
        key=f"{member}|{role}|{scope}",
        resource_id=node,
        resource_arn=view.arn(node),
        severity=_weaken(base, grant),
        title=f"{member} holds {role} at {grant['level']} level",
        description=(
            f"{member} holds {role} on {scope}. Granted above the service account, it "
            f"applies to every service account under that {grant['level']}: "
            f"{len(reached)} collected service account(s) can be taken over."
        ),
        evidence=f"service accounts: {_names(view, reached) or 'none collected'}",
        remediation=(
            "Grant the role on the individual service accounts that need it instead of on "
            "the project, folder or organization."
        ),
    )


# ---------------------------------------------------------------------------
# 202 shared issuer without attribute condition
# ---------------------------------------------------------------------------


def _federated(view: _View, provider_arn: str) -> list[str]:
    """Principals the graph says tokens of this provider can sign in as."""
    out = set()
    for _, dst, data in view.g.edges(data=True):
        if data.get("kind") == IdentityEdgeKind.CAN_FEDERATE.value:
            if (data.get("evidence") or {}).get("provider") == provider_arn:
                out.add(dst)
    return sorted(out)


def _rule_202(view: _View) -> Iterator[Finding]:
    """Shared-issuer workload identity providers with no attribute condition."""
    for a in sorted(view.assets, key=lambda a: a.arn or a.id):
        md = asset_md(a)
        if md.get("gcp_asset_type") != _PROVIDER_TYPE or md.get("disabled"):
            continue
        host = issuer_host(md.get("issuer_uri"))
        if host in view.cat.shared_issuers and not md.get("attribute_condition"):
            yield _finding_202(view, a, host)


def _finding_202(view: _View, provider: CloudAsset, host: str) -> Finding:
    """Finding for one provider."""
    principals = _federated(view, provider.arn or "")
    return analysis_finding(
        rule="CLOUDG-IAM-202",
        key=provider.arn or provider.id,
        resource_id=provider.id,
        resource_arn=provider.arn,
        severity=Severity.HIGH if principals else Severity.MEDIUM,
        title=f"Workload identity provider trusts {host} without an attribute condition",
        description=(
            f"{provider.arn} accepts tokens from {host}, an issuer shared by every tenant of "
            "the identity provider, and has no attribute condition. Any repository, project "
            f"or workspace there can get tokens; {len(principals)} pool principal(s) hold grants."
        ),
        evidence=f"principals: {_names(view, principals) or 'none collected'}",
        remediation=(
            "Add an attribute condition that pins the owner (for example "
            "assertion.repository_owner_id for GitHub) and grant roles to narrow principalSets."
        ),
    )


# ---------------------------------------------------------------------------
# 203 default service account with Editor attached to workloads
# ---------------------------------------------------------------------------


def _has_active_editor(view: _View, node: str) -> bool:
    """The node holds roles/editor outside a PAM entitlement."""
    return any(g.get("role") == "roles/editor" and not g.get("eligible") for g in view.grants(node))


def _rule_203(view: _View) -> Iterator[Finding]:
    """Default service accounts with Editor that workloads run as."""
    runs_as = frozenset({IdentityEdgeKind.RUNS_AS.value})
    for node in sorted(view.g.nodes):
        asset = view.by_id.get(node)
        email = str(asset_md(asset).get("email") or "") if asset is not None else ""
        if not _DEFAULT_SA_RE.match(email) or not _has_active_editor(view, node):
            continue
        workloads = sorted({src for src, _ in view.in_edges(node, runs_as)})
        if workloads:
            yield _finding_203(view, node, email, workloads)


def _finding_203(view: _View, node: str, email: str, workloads: list[str]) -> Finding:
    """Finding for one default service account."""
    exposed = any(view.g.nodes[w].get("is_internet_exposed") for w in workloads)
    return analysis_finding(
        rule="CLOUDG-IAM-203",
        key=view.arn(node) or node,
        resource_id=node,
        resource_arn=view.arn(node),
        severity=Severity.HIGH if exposed else Severity.MEDIUM,
        title=f"Default service account {email} has Editor and runs workloads",
        description=(
            f"{email} is a default service account with roles/editor, attached to "
            f"{len(workloads)} workload(s). Code running there gets Editor on the project"
            + (", and at least one workload is internet exposed." if exposed else ".")
        ),
        evidence=f"workloads: {_names(view, workloads)}",
        remediation=(
            "Run workloads as dedicated least-privilege service accounts, remove Editor from "
            "the default account and enforce iam.automaticIamGrantsForDefaultServiceAccounts."
        ),
    )


# ---------------------------------------------------------------------------
# 204 user-managed keys on privileged service accounts
# ---------------------------------------------------------------------------


def _key_owner(view: _View, key: CloudAsset) -> CloudAsset | None:
    """Service account a key belongs to."""
    for r in asset_md(key).get("relations") or []:
        if isinstance(r, dict) and r.get("edge") == "ATTACHED_TO":
            return view.resolve(r.get("target"))
    return view.resolve((key.arn or "").split("/keys/", 1)[0])


def _user_keys(view: _View) -> dict[str, list[CloudAsset]]:
    """Enabled user-managed keys by service account id."""
    out: dict[str, list[CloudAsset]] = defaultdict(list)
    for a in view.assets:
        md = asset_md(a)
        if md.get("gcp_asset_type") != _KEY_TYPE or md.get("disabled"):
            continue
        if str(md.get("key_type") or "").upper() != "USER_MANAGED":
            continue
        owner = _key_owner(view, a)
        if owner is not None:
            out[owner.id].append(a)
    return out


def _privilege(view: _View, node: str) -> str | None:
    """Why a service account counts as privileged, None when it does not."""
    if view.tier_zero(node):
        return "tier zero"
    roles = sorted({g["role"] for g in view.grants(node) if g.get("role") in BASIC_ROLES})
    if roles:
        return f"holds {', '.join(roles)}"
    admin = sorted({dst for dst, _ in view.out_edges(node, _ADMIN_KINDS)})
    return f"can grant roles on {_names(view, admin, 3)}" if admin else None


def _rule_204(view: _View) -> Iterator[Finding]:
    """User-managed keys on privileged service accounts."""
    for sa_id, keys in sorted(_user_keys(view).items()):
        reason = _privilege(view, sa_id)
        if reason:
            yield _finding_204(view, sa_id, keys, reason)


def _finding_204(view: _View, sa_id: str, keys: list[CloudAsset], reason: str) -> Finding:
    """Finding for one service account and its keys."""
    sa = view.by_id[sa_id]
    email = asset_md(sa).get("email") or sa.name
    key_ids = sorted((k.arn or k.id).rsplit("/", 1)[-1] for k in keys)
    return analysis_finding(
        rule="CLOUDG-IAM-204",
        key=sa.arn or sa_id,
        resource_id=sa_id,
        resource_arn=sa.arn,
        severity=Severity.CRITICAL if view.tier_zero(sa_id) else Severity.HIGH,
        title=f"Privileged service account {email} has {len(keys)} user-managed key(s)",
        description=(
            f"{email} ({reason}) has user-managed keys. A key is a long-lived credential: "
            "whoever holds the file is this service account until the key is deleted."
        ),
        evidence=f"keys: {', '.join(key_ids)}",
        remediation=(
            "Delete the keys and use workload identity federation or attached service "
            "accounts; enforce iam.disableServiceAccountKeyCreation."
        ),
    )


# ---------------------------------------------------------------------------
# 205 public members
# ---------------------------------------------------------------------------


def _rule_205(view: _View) -> Iterator[Finding]:
    """Public members holding takeover permissions."""
    for node in sorted(n for n, d in view.g.nodes(data=True) if d.get("public")):
        for grant in view.grants(node):
            perms = set(grant.get("permissions") or ()) & _TAKEOVER_PERMS
            if perms:
                yield _finding_205(view, node, grant, sorted(perms))


def _finding_205(view: _View, node: str, grant: dict[str, Any], perms: list[str]) -> Finding:
    """Finding for one public grant."""
    member, role, scope = view.label(node), grant["role"], grant["scope"]
    target = view.resolve(scope)
    reached = view.reached(node, grant)
    return analysis_finding(
        rule="CLOUDG-IAM-205",
        key=f"{member}|{role}|{scope}",
        resource_id=target.id if target is not None else node,
        resource_arn=target.arn if target is not None else None,
        severity=Severity.CRITICAL,
        title=f"{member} holds {role} on {scope}",
        description=(
            f"{member} can use {', '.join(perms)} on {scope}: anyone"
            + (" with a Google account" if member == "allAuthenticatedUsers" else "")
            + f" can act as or impersonate {len(reached) or 'the'} service account(s) there."
        ),
        evidence=f"service accounts: {_names(view, reached) or scope}",
        remediation=f"Remove {member} from the {role} binding.",
    )


# ---------------------------------------------------------------------------
# 206 one hop from an owner-level service account
# ---------------------------------------------------------------------------


def _owner_sas(view: _View) -> list[str]:
    """Service accounts that hold Owner (definite) or are tier zero."""
    admin = frozenset({IdentityEdgeKind.ADMIN_TO.value})
    out = []
    for node in sorted(view.g.nodes):
        if not view.is_sa(node):
            continue
        strong = any(not _weak(d) for _, d in view.out_edges(node, admin))
        if strong or view.tier_zero(node):
            out.append(node)
    return out


def _weak(data: dict[str, Any]) -> bool:
    """The edge is PAM-eligible or conditional."""
    return bool(data.get("pim_eligible")) or data.get("confidence") != CONFIDENCE_DEFINITE


def _rule_206(view: _View) -> Iterator[Finding]:
    """Principals one takeover edge away from an owner-level service account."""
    for sa in _owner_sas(view):
        for src, data in sorted(view.in_edges(sa, _SA_TAKEOVER), key=lambda e: e[0]):
            skip = src == sa or view.tier_zero(src) or view.g.nodes[src].get("public")
            if not skip:
                yield _finding_206(view, src, sa, data)


def _finding_206(view: _View, src: str, sa: str, data: dict[str, Any]) -> Finding:
    """Finding for one edge into an owner-level service account."""
    member, target = view.label(src), view.label(sa)
    return analysis_finding(
        rule="CLOUDG-IAM-206",
        key=f"{member}|{view.arn(sa) or sa}|{data.get('kind')}|{data.get('primitive_id')}",
        resource_id=sa,
        resource_arn=view.arn(sa),
        severity=_weaken(Severity.HIGH, data),
        title=f"{member} is one step from owner-level service account {target}",
        description=(
            f"{data.get('description') or member}. {target} holds Owner (or is tier zero), "
            f"so {member} is one step from administering its scope."
        ),
        evidence=(
            f"{data.get('kind')} {data.get('primitive_id')}; "
            f"grants: {', '.join((data.get('evidence') or {}).get('grants', ())) or 'n/a'}"
        ),
        remediation=(
            f"Remove the grant that gives {member} {data.get('kind')} on {target}, or "
            "reduce the service account's own roles."
        ),
    )


# ---------------------------------------------------------------------------
# 207 GKE workload identity sameness
# ---------------------------------------------------------------------------


def _clusters(view: _View, ids: Iterable[str]) -> list[str]:
    """Distinct GKE clusters of Kubernetes SA assets."""
    arns = (view.by_id[i].arn or "" for i in ids if i in view.by_id)
    return sorted({arn.split("/k8s/", 1)[0] for arn in arns if "/k8s/" in arn})


def _rule_207(view: _View) -> Iterator[Finding]:
    """One Kubernetes SA identity used in several clusters with a GSA binding."""
    groups = ksa_groups(Inventory(view.assets, []))
    imp = frozenset({IdentityEdgeKind.CAN_IMPERSONATE.value})
    for key, ids in sorted(groups.items()):
        clusters = _clusters(view, ids)
        gsas = sorted({dst for i in ids for dst, _ in view.out_edges(i, imp)})
        if len(clusters) > 1 and gsas:
            yield _finding_207(view, key, sorted(ids), clusters, gsas)


def _finding_207(
    view: _View, key: str, ids: list[str], clusters: list[str], gsas: list[str]
) -> Finding:
    """Finding for one shared workload identity."""
    ident = key.split("://", 1)[-1]
    first = next((i for i in ids if i in view.by_id and ksa_key(view.by_id[i])), ids[0])
    return analysis_finding(
        rule="CLOUDG-IAM-207",
        key=key,
        resource_id=first,
        resource_arn=view.arn(first),
        severity=Severity.MEDIUM,
        title=f"Kubernetes service account {ident} is one identity in {len(clusters)} clusters",
        description=(
            f"Workload identity treats {ident} as the same principal in every cluster of the "
            f"pool, so pods using it in any of {len(clusters)} clusters can impersonate "
            f"{_names(view, gsas)}."
        ),
        evidence=f"clusters: {', '.join(clusters)}",
        remediation=(
            "Use a distinct namespace or service account name per cluster, or separate "
            "projects for clusters of different trust."
        ),
    )


_RULES = (_rule_201, _rule_202, _rule_203, _rule_204, _rule_205, _rule_206, _rule_207)


def run(graph: IdentityGraph, assets: list[CloudAsset], cat: Catalogue) -> list[Finding]:
    """All CLOUDG-IAM-2xx findings, one per id, in a stable order."""
    view = _View(graph, assets, cat)
    out: dict[str, Finding] = {}
    for rule in _RULES:
        for f in rule(view):
            out.setdefault(f.id, f)
    return sorted(out.values(), key=lambda f: (f.source_finding_id or "", f.title, f.id))
