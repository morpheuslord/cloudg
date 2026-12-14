"""Azure RBAC and Microsoft Entra ID identity edges, tier zero and one-hop findings.

Opt-in and read-only: :func:`derive` reads the assets and edges a ``cloudg
map`` already produced (Entra objects from :mod:`cloudg.inventory.azure_entra`,
RBAC role assignments, role definitions, managed identities, Key Vaults,
deny assignments and the management group tree) and returns an
:class:`~cloudg.identity.model.IdentityGraph`. Nothing is written back into
the assets, their metadata or the edges.

Grants are read from the assets' declared relations first, because the
relationship linker keeps one edge per (source, target, type): two app roles
on Microsoft Graph, or Owner and Contributor on the same scope, collapse into
one ``NetworkEdge`` but stay two relations. Edges fill in what the relations
do not carry (for example an inventory loaded without relations).

The escalation primitives (which Entra role resets whose password, which
Azure role controls which workload, ...) are data, kept in
``cloudg/identity/data/azure_primitives.yaml`` with their sources. Row ids
(``A1`` ... ``A33``) follow the research notes the table was built from.

:func:`findings` turns the graph into ``CLOUDG-IAM-3xx`` findings (source
tool ``cloudg-identity``); see :data:`RULES`.

Modelling notes:

- A resource with a system-assigned identity *is* that identity in the
  graph (the Azure builder aliases the principal to the resource), so it
  gets no ``RUNS_AS`` edge; a user-assigned identity gets
  ``workload RUNS_AS identity``.
- PIM eligible grants keep their edges with ``pim_eligible=True``; a grant
  a deny assignment may block keeps its edge with ``possibly_denied=True``;
  an ABAC-conditioned grant is ``conditional``.
- Credential edges skip Microsoft first-party service principals: adding
  credentials to them is blocked on almost all of them since July 2024.
- "Admin" in the findings means tier zero, a tenant-wide privileged
  directory role or Graph app role, or Owner / User Access Administrator /
  Contributor at a subscription, management group or the root.

Sources (also per row in the data file):
https://learn.microsoft.com/azure/active-directory/roles/permissions-reference,
https://learn.microsoft.com/en-us/azure/active-directory/roles/privileged-roles-permissions,
https://learn.microsoft.com/en-us/azure/role-based-access-control/elevate-access-global-admin,
https://bloodhound.specterops.io/get-started/security-boundaries/tier-zero-members.md,
https://dirkjanm.io/azure-ad-privilege-escalation-application-admin/,
https://dirkjanm.io/persisting-with-federated-credentials-entra-apps-managed-identities/,
https://securitylabs.datadoghq.com/articles/escalating-privileges-to-read-secrets-with-azure-key-vault-access-policies.md,
https://microsoft.github.io/Azure-Threat-Research-Matrix/CredentialAccess/AZT601/AZT601.
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterable, Iterator

import yaml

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
    "GRAPH_APP_ID",
    "ROOT_SCOPE_NODE",
    "RULES",
    "derive",
    "findings",
    "load_primitives",
]

_DATA_FILE = Path(__file__).parent / "data" / "azure_primitives.yaml"
GRAPH_APP_ID = "00000003-0000-0000-c000-000000000000"  # Microsoft Graph
ROOT_SCOPE_NODE = "azure-scope:/"
_AZ = CloudProvider.AZURE
_K = IdentityEdgeKind

RULES: dict[str, str] = {
    "CLOUDG-IAM-301": "Privileged service principal has owners",
    "CLOUDG-IAM-302": "Non-admin can add credentials to a privileged service principal",
    "CLOUDG-IAM-303": "External application holds privileged Entra or Graph permissions",
    "CLOUDG-IAM-304": "Privileged identity trusts a broad federated credential",
    "CLOUDG-IAM-305": "Admin managed identity on a workload a non-admin can control",
    "CLOUDG-IAM-306": "Access-policy Key Vault writable by non-admins",
    "CLOUDG-IAM-307": "PIM-eligible tier-zero role holders",
}

_GUID_RE = re.compile(r"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/?$", re.I)
_SUB_RE = re.compile(r"^(/subscriptions/[^/]+)")
_MG_PREFIX = "/providers/microsoft.management/managementgroups/"
_ENTRA_PRINCIPAL = "entra:principal/"
_UAMI = "microsoft.managedidentity/userassignedidentities"
_UAMI_FIC = "microsoft.managedidentity/userassignedidentities/federatedidentitycredentials"
_KEY_VAULT = "microsoft.keyvault/vaults"


# ── primitive table ──


@lru_cache(maxsize=1)
def load_primitives() -> dict[str, Any]:
    """The Azure / Entra primitive table (``data/azure_primitives.yaml``). Read-only."""
    with open(_DATA_FILE, encoding="utf-8") as f:
        return yaml.safe_load(f) or {}


@dataclass(frozen=True)
class _ArmRule:
    """One Azure RBAC rule of the primitive table."""

    id: str
    kind: IdentityEdgeKind
    target: str
    roles: frozenset[str]
    role_ids: frozenset[str]
    actions: tuple[str, ...]
    data_actions: tuple[str, ...]
    literal: bool
    expand_admin: bool
    needs_identity: bool
    resource_types: frozenset[str]
    vault_mode: str
    source: str

    @classmethod
    def parse(cls, row: dict[str, Any]) -> "_ArmRule":
        def low(key: str) -> list[str]:
            return [str(v).lower() for v in row.get(key) or []]

        return cls(
            id=str(row["id"]),
            kind=IdentityEdgeKind(row["kind"]),
            target=str(row.get("target") or "scope"),
            roles=frozenset(low("roles")),
            role_ids=frozenset(low("role_ids")),
            actions=tuple(low("actions")),
            data_actions=tuple(low("data_actions")),
            literal=bool(row.get("literal")),
            expand_admin=bool(row.get("expand_admin")),
            needs_identity=bool(row.get("needs_identity")),
            resource_types=frozenset(low("resource_types")),
            vault_mode=str(row.get("vault_mode") or ""),
            source=str(row.get("source") or ""),
        )


class _Tables:
    """Lookups over the primitive table."""

    def __init__(self, data: dict[str, Any]) -> None:
        self.sources: dict[str, str] = data.get("sources") or {}
        self.dir_roles: dict[str, dict[str, Any]] = data.get("directory_roles") or {}
        self.by_template = {str(v["template_id"]).lower(): k for k, v in self.dir_roles.items()}
        self.by_name = {str(v["name"]).lower(): k for k, v in self.dir_roles.items()}
        self.graph_roles: dict[str, dict[str, Any]] = data.get("graph_app_roles") or {}
        self.reset: dict[str, Any] = data.get("password_reset") or {}
        self.arm_rules = [_ArmRule.parse(r) for r in data.get("arm_rules") or []]
        self.identity_types = {str(t).lower() for t in data.get("identity_bearing_types") or []}
        self.shared_issuers = {str(h).lower() for h in data.get("shared_issuers") or []}
        self.broad_markers = [str(m).lower() for m in data.get("broad_subject_markers") or []]

    def role_key(self, template: Any, name: Any, built_in: Any) -> str | None:
        """Table key of a directory role: by template id, else by built-in display name."""
        key = self.by_template.get(str(template or "").lower())
        if key is None and built_in is not False:
            key = self.by_name.get(str(name or "").lower())
        return key

    def url(self, ref: str) -> str:
        return self.sources.get(ref, ref)


# ── inventory index and relation facts ──


def _norm(ref: str) -> str:
    """Case-folded identifier without a trailing slash (``/`` stays ``/``)."""
    low = ref.strip().lower()
    return low.rstrip("/") or low


@dataclass
class _Fact:
    """One declared relation (or edge) between two inventory nodes."""

    source: str
    target: str | None  # None: an identifier no asset carries (e.g. an RBAC scope)
    ref: str  # the target identifier as declared
    edge: str
    relationship: str
    props: dict[str, Any] = field(default_factory=dict)


class _Inventory:
    """Azure assets indexed by ARN and alias, plus their relations as facts.

    Real objects win over placeholders, so a managed identity's Entra
    placeholder (``entra:principal/<oid>``) resolves to the resource that
    owns the identity through the alias the Azure builder registers.
    """

    def __init__(self, assets: Iterable[CloudAsset], edges: Iterable[NetworkEdge]) -> None:
        self.assets = [a for a in assets if a.provider == _AZ]
        self.by_id = {a.id: a for a in self.assets}
        self._keys: dict[str, str] = {}
        self._index()
        self.facts: list[_Fact] = []
        for asset in self.assets:
            self._relation_facts(asset)
        self._edge_facts(edges)

    def _claim(self, key: Any, asset_id: str) -> None:
        if isinstance(key, str) and key.strip():
            self._keys.setdefault(_norm(key), asset_id)

    def _index(self) -> None:
        real = [a for a in self.assets if not a.metadata.get("placeholder")]
        for a in real:
            self._claim(a.arn, a.id)
        for a in real:
            for alias in a.metadata.get("aliases") or []:
                self._claim(alias, a.id)
        for a in self.assets:
            if a.metadata.get("placeholder"):
                self._claim(a.arn, a.id)

    def resolve(self, ref: Any) -> str | None:
        return self._keys.get(_norm(ref)) if isinstance(ref, str) and ref.strip() else None

    def node_of(self, asset: CloudAsset) -> str:
        return self.resolve(asset.arn) or asset.id

    def asset(self, node: str | None) -> CloudAsset | None:
        return self.by_id.get(node) if node else None

    def _relation_facts(self, asset: CloudAsset) -> None:
        owner = self.node_of(asset)
        for r in asset.metadata.get("relations") or []:
            if not isinstance(r, dict) or not isinstance(r.get("target"), str):
                continue
            other = self.resolve(r["target"])
            source, target = (other, owner) if r.get("reverse") else (owner, other)
            if source is None:
                continue
            ref = asset.arn or owner if r.get("reverse") else r["target"]
            self.facts.append(
                _Fact(
                    source,
                    target,
                    ref,
                    str(r.get("edge") or ""),
                    str(r.get("relationship") or ""),
                    dict(r.get("properties") or {}),
                )
            )

    def _edge_facts(self, edges: Iterable[NetworkEdge]) -> None:
        seen = {(f.source, f.target, f.edge) for f in self.facts}
        for e in edges:
            src, dst = self.by_id.get(e.source_id), self.by_id.get(e.target_id)
            if src is None or dst is None:
                continue
            key = (self.node_of(src), self.node_of(dst), e.edge_type.value)
            if key in seen:
                continue
            seen.add(key)
            self.facts.append(
                _Fact(
                    key[0],
                    key[1],
                    dst.arn or key[1],
                    key[2],
                    e.relationship or "",
                    dict(e.properties or {}),
                )
            )

    def facts_of(self, edge: str) -> Iterator[_Fact]:
        return (f for f in self.facts if f.edge == edge)


# ── small helpers ──


@lru_cache(maxsize=4096)
def _pattern(action: str) -> re.Pattern[str]:
    return re.compile("^" + ".*".join(re.escape(p) for p in action.lower().split("*")) + "$")


def _permits(allowed: Any, denied: Any, action: str) -> bool:
    """Whether Azure action patterns allow ``action`` (wildcards, ``notActions`` subtracted)."""
    if not any(_pattern(str(a)).match(action) for a in allowed or []):
        return False
    return not any(_pattern(str(a)).match(action) for a in denied or [])


def _subscription(key: str) -> str | None:
    m = _SUB_RE.match(key)
    return m.group(1) if m else None


def _high_scope(key: str) -> bool:
    """Root, a management group or a subscription."""
    return key == "/" or key.startswith(_MG_PREFIX) or _subscription(key) == key


def _mg_scope(key: str) -> bool:
    return key == "/" or key.startswith(_MG_PREFIX)


def _rtype(asset: CloudAsset | None) -> str:
    return str((asset.metadata.get("resource_type") if asset else "") or "").lower()


def _identity_kind(asset: CloudAsset) -> str | None:
    """``system`` / ``user`` / ``both`` when the resource runs with a managed identity."""
    ident = asset.metadata.get("identity")
    if not isinstance(ident, dict):
        return None
    system = bool(ident.get("principal_id"))
    user = bool(ident.get("user_assigned"))
    if system and user:
        return "both"
    return "system" if system else "user" if user else None


def _ev(**values: Any) -> tuple[tuple[str, Any], ...]:
    """Hashable evidence pairs, empty values dropped, lists as tuples."""
    out = []
    for key, value in sorted(values.items()):
        if value in (None, "", [], ()):
            continue
        out.append((key, tuple(value) if isinstance(value, (list, set)) else value))
    return tuple(out)


@dataclass(frozen=True)
class _Grant:
    """One Azure RBAC role assignment."""

    principal: str
    scope: str  # normalised scope key
    scope_ref: str
    role_name: str
    role_id: str
    eligible: bool
    conditional: bool
    definition: dict[str, Any] | None = field(default=None, compare=False, hash=False)


@dataclass(frozen=True)
class _DirRole:
    """One Entra directory role assignment (active or PIM eligible)."""

    principal: str
    role_node: str
    key: str | None
    name: str
    eligible: bool
    scope: str  # directoryScopeId, "/" for the tenant
    tenant: str


@dataclass
class _Deny:
    scope: str
    children: bool
    everyone: bool
    principals: set[str]
    excluded: set[str]
    actions: list[str]
    not_actions: list[str]


# ── derivation ──


class _AzureDeriver:
    """Builds the Azure identity graph from one inventory."""

    def __init__(self, inv: _Inventory, tables: _Tables) -> None:
        self.inv = inv
        self.t = tables
        self.g = IdentityGraph()
        self.privileged: dict[str, set[str]] = defaultdict(set)
        self.entra_privileges: dict[str, set[str]] = defaultdict(set)
        self.members: dict[str, set[str]] = defaultdict(set)  # group -> members
        self.dir_roles: list[_DirRole] = []
        self.graph_roles: list[tuple[str, str]] = []  # (principal, role value)
        self.grants: list[_Grant] = []
        self.denies: list[_Deny] = []
        self.mg_subs: dict[str, set[str]] = {}
        self.root_mgs: set[str] = set()
        self.resources: list[CloudAsset] = []

    # nodes

    def node(self, node_id: str) -> str:
        """Ensure a node exists with its asset attributes."""
        if node_id not in self.g.graph:
            self.g.add_node(node_id, **self._attrs(node_id))
        return node_id

    def _attrs(self, node_id: str) -> dict[str, Any]:
        asset = self.inv.asset(node_id)
        if asset is None:
            return {"provider": _AZ.value, "name": node_id}
        md = asset.metadata
        attrs = {
            "arn": asset.arn,
            "name": asset.name,
            "asset_type": asset.asset_type.value,
            "provider": _AZ.value,
            "resource_type": md.get("resource_type"),
            "external_application": md.get("external_application"),
            "microsoft_first_party": md.get("microsoft_first_party"),
            "role_assignable": md.get("role_assignable"),
            "managed_identity": _identity_kind(asset)
            or ("user" if _rtype(asset) == _UAMI else None),
            "placeholder": md.get("placeholder"),
        }
        return {k: v for k, v in attrs.items() if v not in (None, "", False)}

    def edge(
        self,
        src: str,
        dst: str,
        kind: IdentityEdgeKind,
        primitive: str,
        description: str,
        **opts: Any,
    ) -> None:
        if src == dst:
            return
        self.node(src)
        self.node(dst)
        self.g.add_edge(
            IdentityEdge(
                source=src,
                target=dst,
                kind=kind,
                provider=_AZ,
                primitive_id=primitive,
                confidence=opts.get("confidence", CONFIDENCE_DEFINITE),
                pim_eligible=bool(opts.get("eligible")),
                possibly_denied=bool(opts.get("denied")),
                description=description,
                evidence=opts.get("evidence", ()),
                source_url=opts.get("url", ""),
            )
        )

    def name(self, node_id: str) -> str:
        asset = self.inv.asset(node_id)
        return asset.name if asset else node_id

    # entry point

    def run(self) -> IdentityGraph:
        self._seed_nodes()
        self._collect()
        self._membership_edges()
        self._ownership_edges()
        self._directory_role_edges()
        self._graph_role_edges()
        self._password_reset_edges()
        self._arm_edges()
        self._key_vault_policy_edges()
        self._runs_as_edges()
        self._federation_edges()
        self._tier_zero()
        self._propagate_privilege()
        self._annotate()
        return self.g

    def _seed_nodes(self) -> None:
        entra_types = {
            AssetType.IDENTITY_USER,
            AssetType.IDENTITY_GROUP,
            AssetType.APP_REGISTRATION,
            AssetType.SERVICE_PRINCIPAL,
            AssetType.ORGANIZATION,
        }
        for asset in self.inv.assets:
            if asset.metadata.get("directory_role") or (
                asset.asset_type in entra_types and str(asset.arn or "").startswith("entra:")
            ):
                self.node(self.inv.node_of(asset))
            elif _identity_kind(asset) or _rtype(asset) == _UAMI:
                self.node(self.inv.node_of(asset))

    # collection of raw grants

    def _collect(self) -> None:
        self._collect_hierarchy()
        self._collect_resources()
        for fact in self.inv.facts:
            self._collect_fact(fact)
        self._collect_denies()
        # One edge is kept per (source, target, kind, primitive) and the first one wins,
        # so active, unconditional grants go first: an eligible copy never hides them.
        self.grants.sort(key=lambda g: (g.eligible, g.conditional))
        self.dir_roles.sort(key=lambda d: d.eligible)

    def _collect_fact(self, fact: _Fact) -> None:
        target = self.inv.asset(fact.target)
        if fact.edge == "CONTAINS" and target is not None:
            source = self.inv.asset(fact.source)
            if source is not None and source.asset_type == AssetType.IDENTITY_GROUP:
                self.members[fact.source].add(fact.target or "")
        elif fact.edge == "IAM_POLICY_ATTACHMENT" and target is not None:
            if target.metadata.get("directory_role"):
                self._collect_dir_role(fact, target)
        elif fact.edge == "GRANTS_ACCESS":
            self._collect_grant(fact, target)

    def _collect_dir_role(self, fact: _Fact, role: CloudAsset) -> None:
        md = role.metadata
        key = self.t.role_key(md.get("role_template_id"), role.name, md.get("built_in"))
        self.dir_roles.append(
            _DirRole(
                principal=fact.source,
                role_node=self.inv.node_of(role),
                key=key,
                name=role.name,
                eligible=bool(fact.props.get("eligible")),
                scope=str(fact.props.get("directory_scope") or "/"),
                tenant=str(md.get("tenant_id") or ""),
            )
        )

    def _collect_grant(self, fact: _Fact, target: CloudAsset | None) -> None:
        props = fact.props
        if props.get("delegated") or props.get("data_plane"):
            return  # delegated scopes and data-plane roles (Cosmos DB) are not ARM grants
        if "role_definition_id" in props or "assignment_id" in props:
            self._collect_rbac(fact)
        elif target is not None and str(target.metadata.get("app_id") or "") == GRAPH_APP_ID:
            role = str(props.get("role") or "").lower()
            if role:
                self.graph_roles.append((fact.source, role))

    def _collect_rbac(self, fact: _Fact) -> None:
        props = fact.props
        rd = str(props.get("role_definition_id") or "")
        m = _GUID_RE.search(rd)
        guid = m.group(1).lower() if m else ""
        definition = self.inv.asset(self.inv.resolve(f"azure-role:{guid}")) if guid else None
        self.grants.append(
            _Grant(
                principal=fact.source,
                scope=_norm(fact.ref),
                scope_ref=fact.ref,
                role_name=str(props.get("role") or "").lower(),
                role_id=guid,
                eligible=bool(props.get("eligible")),
                conditional=bool(props.get("condition")),
                definition=definition.metadata if definition is not None else None,
            )
        )

    def _collect_hierarchy(self) -> None:
        children: dict[str, set[str]] = defaultdict(set)
        tenants = {str(a.metadata.get("tenant_id") or "").lower() for a in self.inv.assets}
        for fact in self.inv.facts_of("CONTAINS"):
            parent, child = self.inv.asset(fact.source), self.inv.asset(fact.target)
            if parent is None or child is None or parent.asset_type != AssetType.ORG_UNIT:
                continue
            children[_norm(parent.arn or "")].add(_norm(child.arn or ""))
        for asset in self.inv.assets:
            if asset.asset_type != AssetType.ORG_UNIT or not asset.arn:
                continue
            key = _norm(asset.arn)
            self.mg_subs[key] = _descendant_subscriptions(key, children)
            if asset.metadata.get("is_tenant_root") or key.rsplit("/", 1)[-1] in tenants:
                self.root_mgs.add(key)

    def _collect_resources(self) -> None:
        wanted = set(self.t.identity_types)
        for rule in self.t.arm_rules:
            wanted |= rule.resource_types
        self.resources = [
            a
            for a in self.inv.assets
            if str(a.arn or "").lower().startswith("/subscriptions/")
            and (_rtype(a) in wanted or _identity_kind(a))
        ]

    def _collect_denies(self) -> None:
        holders: dict[str, set[str]] = defaultdict(set)
        for fact in self.inv.facts_of("REFERENCES"):
            if fact.relationship == "PERMISSION_BOUNDARY_LIMITS" and fact.target:
                holders[fact.target].add(fact.source)
        for asset in self.inv.assets:
            md = asset.metadata
            if md.get("guardrail_kind") != "azure-deny-assignment" or not md.get("scope"):
                continue
            excluded = {
                self.inv.resolve(f"{_ENTRA_PRINCIPAL}{p}")
                for p in md.get("excluded_principals") or []
            }
            self.denies.append(
                _Deny(
                    scope=_norm(str(md["scope"])),
                    children=md.get("applies_to_children") is not False,
                    everyone=bool(md.get("applies_to_everyone")),
                    principals=holders.get(self.inv.node_of(asset), set()),
                    excluded={e for e in excluded if e},
                    actions=[str(a) for a in md.get("denied_actions") or []],
                    not_actions=[str(a) for a in md.get("not_actions") or []],
                )
            )

    # scopes

    def covers(self, scope: str, resource: str) -> bool:
        """Whether an RBAC assignment at ``scope`` applies to ``resource`` (both normalised)."""
        if scope == "/" or resource == scope or resource.startswith(scope + "/"):
            return True
        if not scope.startswith(_MG_PREFIX):
            return False
        return scope in self.root_mgs or _subscription(resource) in self.mg_subs.get(scope, set())

    def scope_node(self, scope: str, ref: str) -> str:
        found = self.inv.resolve(ref) if scope != "/" else None
        if found:
            return self.node(found)
        node = f"azure-scope:{scope}"
        if node not in self.g.graph:
            self.g.add_node(node, provider=_AZ.value, name=ref or scope, scope=scope, kind="scope")
        return node

    def root_node(self) -> str:
        node = self.scope_node("/", "/")
        self.g.graph.nodes[node]["name"] = "Azure root scope (/)"
        return node

    def tenant_node(self, tenant: str) -> str:
        ref = f"entra:tenant/{tenant}" if tenant else "entra:tenant"
        found = self.inv.resolve(ref)
        if found:
            return self.node(found)
        if ref not in self.g.graph:
            self.g.add_node(ref, provider=_AZ.value, name=f"Entra tenant {tenant}".strip())
        return ref

    # Entra: membership, ownership, directory roles, Graph app roles

    def _membership_edges(self) -> None:
        for group, members in sorted(self.members.items()):
            for member in sorted(members):
                self.edge(
                    member,
                    group,
                    _K.MEMBER_OF,
                    "AZ-MEMBER-OF",
                    f"member of group {self.name(group)}",
                )

    def _ownership_edges(self) -> None:
        for fact in self.inv.facts_of("MANAGES"):
            source, target = self.inv.asset(fact.source), self.inv.asset(fact.target)
            if target is None or not str(target.arn or "").startswith("entra:"):
                continue
            if source is not None and source.asset_type == AssetType.APP_REGISTRATION:
                if target.asset_type == AssetType.SERVICE_PRINCIPAL:
                    self._app_runs_as(fact.source, fact.target or "")
                continue
            self._owner_edge(fact.source, target)

    def _app_runs_as(self, app: str, sp: str) -> None:
        self.edge(
            app,
            sp,
            _K.RUNS_AS,
            "A7",
            "an application authenticates as its service principal",
            url="https://bloodhound.specterops.io/resources/edges/az-runs-as.md",
        )

    def _owner_edge(self, owner: str, target: CloudAsset) -> None:
        node = self.inv.node_of(target)
        if target.asset_type == AssetType.IDENTITY_GROUP:
            self.edge(
                owner,
                node,
                _K.CAN_ADD_MEMBER,
                "A14",
                f"owner of group {target.name}",
                url="https://bloodhound.specterops.io/resources/edges/az-add-members.md",
            )
            return
        self.edge(
            owner,
            node,
            _K.CAN_ADD_CREDENTIAL,
            "A6",
            f"owner of {target.name}: can add secrets, certificates or federated credentials",
            url="https://bloodhound.specterops.io/resources/edges/az-owns.md",
        )

    def _directory_role_edges(self) -> None:
        for dr in self.dir_roles:
            row = self.t.dir_roles.get(dr.key or "", {})
            self.edge(
                dr.principal,
                dr.role_node,
                _K.MEMBER_OF,
                "AZ-HAS-ROLE",
                f"holds directory role {dr.name}" + (" (PIM eligible)" if dr.eligible else ""),
                eligible=dr.eligible,
                evidence=_ev(directory_scope=dr.scope),
            )
            # An object-scoped role (App Admin over one app) is the very grant the
            # "non-admin" rules look for, so only tenant-wide roles make an admin.
            if row.get("privileged") and dr.scope == "/":
                label = f"directory role {dr.name}" + (" (eligible)" if dr.eligible else "")
                self.privileged[dr.principal].add(label)
                self.entra_privileges[dr.principal].add(label)
            for cap in row.get("capabilities") or []:
                self._directory_capability(dr, cap, row)

    def _directory_capability(self, dr: _DirRole, cap: str, row: dict[str, Any]) -> None:
        primitive = str(row.get("primitive") or "")
        opts = {"eligible": dr.eligible, "url": self.t.url("entra_roles")}
        if dr.scope != "/":
            if cap == "add_credential_all":
                self._scoped_credential(dr, primitive, opts)
            return  # other capabilities are only expanded at tenant scope
        tenant = self.tenant_node(dr.tenant)
        if cap == "admin_tenant":
            self.edge(dr.principal, tenant, _K.ADMIN_TO, primitive, f"{dr.name}", **opts)
        elif cap == "grant_role":
            text = f"{dr.name}: can assign any directory role"
            self.edge(dr.principal, tenant, _K.CAN_GRANT_ROLE, primitive, text, **opts)
        elif cap == "elevate":
            text = "Global Administrator can elevate to User Access Administrator at /"
            opts["url"] = self.t.url("elevate_access")
            self.edge(dr.principal, self.root_node(), _K.CAN_ELEVATE, "A2", text, **opts)
        else:
            self._expand_capability(dr.principal, cap, primitive, dr.name, opts)

    def _scoped_credential(self, dr: _DirRole, primitive: str, opts: dict[str, Any]) -> None:
        oid = dr.scope.strip("/").lower()
        if "/" in oid:
            return  # administrative unit scope: members are not collected
        target = self.inv.resolve(f"{_ENTRA_PRINCIPAL}{oid}") or self.inv.resolve(
            f"entra:application/{oid}"
        )
        asset = self.inv.asset(target)
        if asset is not None and self._credential_target(asset):
            text = f"{dr.name} scoped to {asset.name}"
            self.edge(dr.principal, target or "", _K.CAN_ADD_CREDENTIAL, primitive, text, **opts)

    def _graph_role_edges(self) -> None:
        for principal, value in self.graph_roles:
            row = self.t.graph_roles.get(value)
            if not row:
                continue
            if row.get("privileged"):
                self.privileged[principal].add(f"Graph app role {value}")
                self.entra_privileges[principal].add(f"Graph app role {value}")
            opts = {"url": self.t.url(str(row.get("source") or ""))}
            for cap in row.get("capabilities") or []:
                primitive = str(row.get("primitive") or "")
                if cap == "grant_role":
                    tenant = self.tenant_node(self._tenant_of(principal))
                    text = f"Graph {value}: can grant directory or app roles"
                    self.edge(principal, tenant, _K.CAN_GRANT_ROLE, primitive, text, **opts)
                else:
                    self._expand_capability(principal, cap, primitive, f"Graph {value}", opts)

    def _tenant_of(self, node: str) -> str:
        asset = self.inv.asset(node)
        return str(asset.metadata.get("tenant_id") or "") if asset else ""

    def _expand_capability(
        self, principal: str, cap: str, primitive: str, label: str, opts: dict[str, Any]
    ) -> None:
        """Tenant-wide credential or membership control, expanded to the objects."""
        for asset in self.inv.assets:
            if cap in ("add_credential_all", "add_credential_sps") and self._credential_target(
                asset, sps_only=cap == "add_credential_sps"
            ):
                text = f"{label}: can add credentials to {asset.name}"
                kind = _K.CAN_ADD_CREDENTIAL
            elif cap == "add_member_regular" and self._regular_group(asset):
                text = f"{label}: can add members to {asset.name}"
                kind = _K.CAN_ADD_MEMBER
            else:
                continue
            self.edge(principal, self.inv.node_of(asset), kind, primitive, text, **opts)

    @staticmethod
    def _credential_target(asset: CloudAsset, sps_only: bool = False) -> bool:
        """An app or a non-managed-identity service principal that is not first party."""
        md = asset.metadata
        if md.get("placeholder") or md.get("microsoft_first_party"):
            return False
        if not str(asset.arn or "").startswith("entra:"):
            return False
        if asset.asset_type == AssetType.SERVICE_PRINCIPAL:
            return True
        return not sps_only and asset.asset_type == AssetType.APP_REGISTRATION

    @staticmethod
    def _regular_group(asset: CloudAsset) -> bool:
        return (
            asset.asset_type == AssetType.IDENTITY_GROUP
            and str(asset.arn or "").startswith("entra:")
            and not asset.metadata.get("role_assignable")
            and not asset.metadata.get("dynamic")
        )

    # Entra: password resets

    def _password_reset_edges(self) -> None:
        resetters = self._resetters()
        if not resetters:
            return
        admins, columns = self._reset_targets()
        tier_zero_cols = set(self.t.reset.get("tier_zero_columns") or [])
        for user, allowed in sorted(columns.items()):
            for principal, column, dr in resetters:
                if column not in allowed or principal == user:
                    continue
                if column in tier_zero_cols and user not in admins:
                    continue
                self.edge(
                    principal,
                    user,
                    _K.CAN_RESET_PASSWORD,
                    "A16",
                    f"{dr.name} can reset the password of {self.name(user)}",
                    eligible=dr.eligible,
                    url=self.t.url("password_reset"),
                )

    def _resetters(self) -> list[tuple[str, str, _DirRole]]:
        out = []
        for dr in self.dir_roles:
            column = self.t.dir_roles.get(dr.key or "", {}).get("reset_column")
            if column and dr.scope == "/":
                out.append((dr.principal, str(column), dr))
        return sorted(out, key=lambda r: (r[0], r[1], r[2].eligible))

    def _reset_targets(self) -> tuple[set[str], dict[str, set[str]]]:
        """Admin users, and the resetter columns allowed for every Entra user."""
        roles: dict[str, set[str]] = defaultdict(set)
        for dr in self.dir_roles:
            roles[dr.principal].add(dr.key or "")
        protected: set[str] = set()
        for group, members in self.members.items():
            asset = self.inv.asset(group)
            if asset is not None and asset.metadata.get("role_assignable"):
                protected |= members
                for member in members:
                    roles[member] |= roles.get(group, set())
        columns: dict[str, set[str]] = {}
        admins: set[str] = set()
        for asset in self.inv.assets:
            if asset.asset_type != AssetType.IDENTITY_USER:
                continue
            user = self.inv.node_of(asset)
            if roles.get(user) or user in protected:
                admins.add(user)
            columns[user] = self._allowed_columns(roles.get(user, set()), user in protected)
        return admins, columns

    def _allowed_columns(self, keys: set[str], protected: bool) -> set[str]:
        reset = self.t.reset
        if not keys and not protected:
            return set(reset.get("no_role") or [])
        allowed = set(reset.get("all_columns") or []) | {"partner_tier2"}
        if protected:
            allowed &= set(reset.get("role_assignable_group_member") or [])
        targets = reset.get("targets") or {}
        for key in keys:
            allowed &= set(targets.get(key) or reset.get("other_role") or [])
        return allowed

    # Azure RBAC

    def _arm_edges(self) -> None:
        for grant in self.grants:
            for rule in self.t.arm_rules:
                if self._matches(rule, grant):
                    self._apply_rule(rule, grant)
                    self._note_arm_privilege(rule, grant)

    @staticmethod
    def _matches(rule: _ArmRule, grant: _Grant) -> bool:
        md = grant.definition
        if md and (md.get("actions") or md.get("data_actions")):
            if rule.literal:
                held = {str(a).lower() for a in md.get("actions") or []}
                return any(a in held for a in rule.actions)
            return any(
                _permits(md.get("actions"), md.get("not_actions"), a) for a in rule.actions
            ) or any(
                _permits(md.get("data_actions"), md.get("not_data_actions"), a)
                for a in rule.data_actions
            )
        return grant.role_name in rule.roles or grant.role_id in rule.role_ids

    def _grant_opts(self, rule: _ArmRule, grant: _Grant, target: str) -> dict[str, Any]:
        return {
            "eligible": grant.eligible,
            "confidence": CONFIDENCE_CONDITIONAL if grant.conditional else CONFIDENCE_DEFINITE,
            "denied": self._denied(grant.principal, target, rule.actions + rule.data_actions),
            "evidence": _ev(role=grant.role_name, scope=grant.scope_ref),
            "url": rule.source,
        }

    def _apply_rule(self, rule: _ArmRule, grant: _Grant) -> None:
        role = grant.role_name or grant.role_id
        if rule.target == "scope":
            node = self.scope_node(grant.scope, grant.scope_ref)
            text = f"{role} at {grant.scope_ref}"
            opts = self._grant_opts(rule, grant, grant.scope)
            self.edge(grant.principal, node, rule.kind, rule.id, text, **opts)
        else:
            for asset in self._rule_resources(rule, grant.scope):
                self._resource_edge(rule, grant, asset, rule.kind)
        if rule.expand_admin:
            for asset in self.resources:
                if self._identity_bearing(asset) and self.covers(
                    grant.scope, _norm(asset.arn or "")
                ):
                    self._resource_edge(rule, grant, asset, _K.ADMIN_TO)

    def _resource_edge(
        self, rule: _ArmRule, grant: _Grant, asset: CloudAsset, kind: IdentityEdgeKind
    ) -> None:
        role = grant.role_name or grant.role_id
        opts = self._grant_opts(rule, grant, _norm(asset.arn or ""))
        text = f"{role} at {grant.scope_ref} over {asset.name}"
        self.edge(grant.principal, self.inv.node_of(asset), kind, rule.id, text, **opts)

    def _identity_bearing(self, asset: CloudAsset) -> bool:
        return bool(_identity_kind(asset)) or _rtype(asset) in self.t.identity_types

    def _rule_resources(self, rule: _ArmRule, scope: str) -> Iterator[CloudAsset]:
        for asset in self.resources:
            if _rtype(asset) not in rule.resource_types:
                continue
            if rule.needs_identity and not _identity_kind(asset):
                continue
            if rule.vault_mode and _vault_mode(asset) != rule.vault_mode:
                continue
            if self.covers(scope, _norm(asset.arn or "")):
                yield asset

    def _note_arm_privilege(self, rule: _ArmRule, grant: _Grant) -> None:
        if rule.id not in ("A21", "AZ-OWNER") or not _high_scope(grant.scope):
            return
        suffix = " (eligible)" if grant.eligible else ""
        self.privileged[grant.principal].add(f"{grant.role_name} at {grant.scope_ref}{suffix}")

    def _denied(self, principal: str, target: str, actions: tuple[str, ...]) -> bool:
        for deny in self.denies:
            applies = target == deny.scope or (deny.children and self.covers(deny.scope, target))
            if not applies or principal in deny.excluded:
                continue
            if not (deny.everyone or principal in deny.principals):
                continue
            if any(_permits(deny.actions, deny.not_actions, a) for a in actions):
                return True
        return False

    # Key Vault access policies, workload identities, federation

    def _key_vault_policy_edges(self) -> None:
        for fact in self.inv.facts_of("GRANTS_ACCESS"):
            vault = self.inv.asset(fact.target)
            if (
                vault is None
                or _rtype(vault) != _KEY_VAULT
                or _vault_mode(vault) != "access_policy"
            ):
                continue
            secrets = {str(s).lower() for s in fact.props.get("secrets") or []}
            if secrets & {"get", "list", "all"}:
                self.edge(
                    fact.source,
                    fact.target or "",
                    _K.CAN_READ_SECRETS,
                    "AZ-KV-POLICY",
                    f"Key Vault access policy on {vault.name} allows secret reads",
                    evidence=_ev(secrets=sorted(secrets)),
                    url=self.t.url("key_vault_access_policies"),
                )

    def _runs_as_edges(self) -> None:
        for asset in self.resources:
            ident = asset.metadata.get("identity")
            if not isinstance(ident, dict):
                continue
            for uami in ident.get("user_assigned") or []:
                target = self.inv.resolve(uami)
                if target:
                    self.edge(
                        self.inv.node_of(asset),
                        target,
                        _K.RUNS_AS,
                        "AZ-MI-USER",
                        f"{asset.name} runs with user-assigned identity {self.name(target)}",
                        url=self.t.url("managed_identity_tokens"),
                    )

    def _federation_edges(self) -> None:
        for asset in self.inv.assets:
            if asset.asset_type == AssetType.APP_REGISTRATION:
                for fic in asset.metadata.get("federated_credentials") or []:
                    self._federation_edge(fic.get("issuer"), fic.get("subject"), asset)
            elif _rtype(asset) == _UAMI_FIC:
                parent = (asset.arn or "").rsplit("/", 2)[0]
                identity = self.inv.asset(self.inv.resolve(parent))
                if identity is not None:
                    md = asset.metadata
                    self._federation_edge(md.get("issuer"), md.get("subject"), identity)

    def _federation_edge(self, issuer: Any, subject: Any, identity: CloudAsset) -> None:
        issuer_s = str(issuer or "").strip().rstrip("/")
        if not issuer_s:
            return
        subject_s = str(subject or "")
        node = f"oidc:{issuer_s.split('://', 1)[-1]}|sub:{subject_s}"
        if node not in self.g.graph:
            host = issuer_s.split("://", 1)[-1].split("/", 1)[0].lower()
            self.g.add_node(
                node,
                provider=_AZ.value,
                name=f"{issuer_s} ({subject_s or 'any subject'})",
                kind="federated_subject",
                issuer=issuer_s,
                subject=subject_s,
                external=True,
                shared_issuer=host in self.t.shared_issuers,
                broad_subject=self._broad(subject_s),
            )
        self.edge(
            node,
            self.inv.node_of(identity),
            _K.CAN_FEDERATE,
            "A31",
            f"federated credential: tokens from {issuer_s} for {subject_s} sign in as "
            f"{identity.name}",
            url=self.t.url("federated_credentials"),
        )

    def _broad(self, subject: str) -> bool:
        low = subject.lower()
        return not low or any(
            low.endswith(m) if m.startswith(":") else m in low for m in self.t.broad_markers
        )

    # tier zero and privilege

    def _tier_zero(self) -> None:
        for asset in self.inv.assets:
            if asset.asset_type == AssetType.ORGANIZATION and str(asset.arn or "").startswith(
                "entra:tenant/"
            ):
                self.g.mark_tier_zero(self.inv.node_of(asset), "Entra tenant")
        for node in list(self.g.graph.nodes):
            if node.startswith("entra:tenant"):
                self.g.mark_tier_zero(node, "Entra tenant")
        if ROOT_SCOPE_NODE in self.g.graph:
            self.g.mark_tier_zero(ROOT_SCOPE_NODE, "Azure root scope")
        for key in sorted(self.root_mgs):
            self.g.mark_tier_zero(self.scope_node(key, key), "tenant root management group")
        self._tier_zero_directory()
        self._tier_zero_graph_and_arm()

    def _tier_zero_directory(self) -> None:
        holders: list[tuple[str, str]] = []
        for dr in self.dir_roles:
            if not self.t.dir_roles.get(dr.key or "", {}).get("tier_zero"):
                continue
            self.g.mark_tier_zero(dr.role_node, f"tier-zero directory role {dr.name}")
            if not dr.eligible and dr.scope == "/":
                holders.append((dr.principal, dr.name))
        for principal, role in sorted(set(holders)):
            self.g.mark_tier_zero(principal, f"holds {role}")
            for member in sorted(self.members.get(principal, ())):
                self.g.mark_tier_zero(member, f"member of a group holding {role}")

    def _tier_zero_graph_and_arm(self) -> None:
        for principal, value in sorted(set(self.graph_roles)):
            if self.t.graph_roles.get(value, {}).get("tier_zero"):
                self.g.mark_tier_zero(principal, f"holds Graph app role {value}")
        for grant in self.grants:
            if grant.eligible or not _mg_scope(grant.scope):
                continue
            rule = next(r for r in self.t.arm_rules if r.id == "A21")
            if self._matches(rule, grant) and grant.role_name != "contributor":
                self.g.mark_tier_zero(
                    grant.principal, f"{grant.role_name or grant.role_id} at {grant.scope_ref}"
                )

    def _propagate_privilege(self) -> None:
        for node in self.g.tier_zero:
            self.privileged[node].add("tier zero")
        changed = True
        while changed:
            changed = False
            for group, members in self.members.items():
                if group not in self.privileged:
                    continue
                for member in members:
                    reason = f"member of privileged group {self.name(group)}"
                    if reason not in self.privileged[member]:
                        self.privileged[member].add(reason)
                        changed = True

    def _annotate(self) -> None:
        for node, reasons in self.privileged.items():
            self.node(node)
            self.g.graph.nodes[node]["privileged"] = True
            self.g.graph.nodes[node]["privileged_reasons"] = sorted(reasons)
        for node, reasons in self.entra_privileges.items():
            self.g.graph.nodes[node]["privileged_entra"] = sorted(reasons)


def _descendant_subscriptions(mg: str, children: dict[str, set[str]]) -> set[str]:
    out: set[str] = set()
    stack, seen = [mg], {mg}
    while stack:
        for child in children.get(stack.pop(), ()):
            if child in seen:
                continue
            seen.add(child)
            if child.startswith("/subscriptions/"):
                out.add(child)
            else:
                stack.append(child)
    return out


def _vault_mode(asset: CloudAsset) -> str:
    return "rbac" if asset.metadata.get("rbac_authorization") is True else "access_policy"


def derive(assets: list[CloudAsset], edges: list[NetworkEdge]) -> IdentityGraph:
    """Derive the Azure / Entra identity graph of an inventory (Azure assets only).

    Args:
        assets: The collected assets (any providers; non-Azure ones are ignored).
        edges: The inventory edges (``RelationshipLinker`` output).

    Returns:
        An :class:`IdentityGraph`; node ids are asset ids, plus
        ``azure-scope:<scope>`` for RBAC scopes no asset represents,
        ``entra:tenant/<id>`` for an uncollected tenant and
        ``oidc:<issuer>|sub:<subject>`` for federated credential subjects.
    """
    return _AzureDeriver(_Inventory(assets, edges), _Tables(load_primitives())).run()


# ── findings ──


def _attr(graph: IdentityGraph, node: str, key: str) -> Any:
    return graph.graph.nodes[node].get(key) if node in graph.graph else None


def _label(graph: IdentityGraph, node: str) -> str:
    return str(_attr(graph, node, "name") or node)


def _key(graph: IdentityGraph, node: str) -> str:
    return str(_attr(graph, node, "arn") or node)


def _admin(graph: IdentityGraph, node: str) -> bool:
    return bool(_attr(graph, node, "privileged")) or node in graph.tier_zero


def _azure_edges(graph: IdentityGraph, kind: IdentityEdgeKind) -> Iterator[tuple[str, str, dict]]:
    for u, v, data in graph.edges(kind):
        if data.get("provider") == _AZ.value:
            yield u, v, data


def _app_sps(graph: IdentityGraph) -> dict[str, list[str]]:
    out: dict[str, list[str]] = defaultdict(list)
    for u, v, _ in _azure_edges(graph, _K.RUNS_AS):
        if _attr(graph, u, "asset_type") == AssetType.APP_REGISTRATION.value:
            out[u].append(v)
    return out


def _behind(graph: IdentityGraph, apps: dict[str, list[str]], node: str) -> list[str]:
    return sorted(apps[node]) if node in apps else [node]


def _severity(graph: IdentityGraph, node: str, default: Severity) -> Severity:
    return Severity.CRITICAL if node in graph.tier_zero else default


def _finding(graph: IdentityGraph, rule: str, node: str, key: str, **kw: Any) -> Finding:
    return analysis_finding(
        rule=rule,
        key=key,
        resource_id=node,
        resource_arn=_attr(graph, node, "arn"),
        title=kw.pop("title", RULES[rule]),
        **kw,
    )


def _owned_privileged_sps(graph: IdentityGraph) -> list[Finding]:
    """CLOUDG-IAM-301: a privileged service principal (or its app) has owners."""
    apps = _app_sps(graph)
    owners: dict[str, set[str]] = defaultdict(set)
    for u, v, data in _azure_edges(graph, _K.CAN_ADD_CREDENTIAL):
        if data.get("primitive_id") != "A6":
            continue
        for sp in _behind(graph, apps, v):
            if _admin(graph, sp):
                owners[sp].add(u)
    out = []
    for sp, who in sorted(owners.items()):
        names = ", ".join(sorted(_label(graph, o) for o in who))
        out.append(
            _finding(
                graph,
                "CLOUDG-IAM-301",
                sp,
                _key(graph, sp),
                severity=_severity(graph, sp, Severity.HIGH),
                description=f"{_label(graph, sp)} is privileged "
                f"({'; '.join(_attr(graph, sp, 'privileged_reasons') or [])}) and has owners "
                f"who can add credentials to it or its application: {names}.",
                evidence=f"owners: {names}",
                remediation="Remove owners from privileged applications and service principals; "
                "manage their credentials through a tier-zero process.",
            )
        )
    return out


def _credential_adders(graph: IdentityGraph) -> list[Finding]:
    """CLOUDG-IAM-302: a non-admin can add credentials to a privileged identity."""
    apps = _app_sps(graph)
    pairs: dict[tuple[str, str], set[str]] = defaultdict(set)
    for u, v, data in _azure_edges(graph, _K.CAN_ADD_CREDENTIAL):
        if _admin(graph, u):
            continue
        for target in _behind(graph, apps, v):
            if target != u and _admin(graph, target):
                pairs[(u, target)].add(str(data.get("primitive_id")))
    out = []
    for (source, target), primitives in sorted(pairs.items()):
        out.append(
            _finding(
                graph,
                "CLOUDG-IAM-302",
                target,
                f"{_key(graph, source)}|{_key(graph, target)}",
                severity=_severity(graph, target, Severity.HIGH),
                description=f"{_label(graph, source)} holds no admin role but can add a secret, "
                f"certificate or federated credential to {_label(graph, target)}, which is "
                "privileged, and then sign in as it.",
                evidence=f"from: {_key(graph, source)}; primitives: {', '.join(sorted(primitives))}",
                remediation="Remove the ownership or scoped application role, or move the "
                "permissions off the privileged identity.",
            )
        )
    return out


def _external_apps(graph: IdentityGraph) -> list[Finding]:
    """CLOUDG-IAM-303: an app from another tenant holds privileged roles here."""
    out = []
    for node, data in sorted(graph.graph.nodes(data=True)):
        reasons = data.get("privileged_entra")
        if not (data.get("external_application") and reasons) or data.get("microsoft_first_party"):
            continue
        out.append(
            _finding(
                graph,
                "CLOUDG-IAM-303",
                node,
                _key(graph, node),
                severity=_severity(graph, node, Severity.HIGH),
                description=f"{_label(graph, node)} belongs to an application registered in "
                f"another tenant and holds: {'; '.join(reasons)}. Whoever controls that "
                "application's credentials in its home tenant holds these permissions here.",
                evidence="; ".join(reasons),
                remediation="Review the consent; grant the vendor application only the "
                "permissions it needs, or remove it.",
            )
        )
    return out


def _broad_federation(graph: IdentityGraph) -> list[Finding]:
    """CLOUDG-IAM-304: federated credential with a broad subject on a privileged identity."""
    apps = _app_sps(graph)
    out = []
    for fed, target, _ in sorted(_azure_edges(graph, _K.CAN_FEDERATE)):
        if not _attr(graph, fed, "broad_subject"):
            continue  # pinned to one subject: the issuer alone admits no one else
        if not any(_admin(graph, n) for n in _behind(graph, apps, target) + [target]):
            continue
        issuer, subject = _attr(graph, fed, "issuer"), _attr(graph, fed, "subject")
        shared = bool(_attr(graph, fed, "shared_issuer"))
        why = "any repository or tenant on that shared issuer" if shared else "many workloads"
        out.append(
            _finding(
                graph,
                "CLOUDG-IAM-304",
                target,
                f"{_key(graph, target)}|{issuer}|{subject}",
                severity=Severity.HIGH if shared else Severity.MEDIUM,
                description=f"{_label(graph, target)} is privileged and trusts tokens from "
                f"{issuer} for subject '{subject}', which admits {why}.",
                evidence=f"issuer: {issuer}; subject: {subject}",
                remediation="Pin the federated credential to one repository, branch or "
                "environment, or move privileged roles to a dedicated identity.",
            )
        )
    return out


def _controllable_identities(graph: IdentityGraph) -> list[Finding]:
    """CLOUDG-IAM-305: admin managed identity on a workload a non-admin can control."""
    controllers: dict[str, set[str]] = defaultdict(set)
    for u, v, _ in _azure_edges(graph, _K.CAN_CONTROL_WORKLOAD):
        if not _admin(graph, u):
            controllers[v].add(u)
    runs_as: dict[str, list[str]] = defaultdict(list)
    for u, v, _ in _azure_edges(graph, _K.RUNS_AS):
        runs_as[u].append(v)
    out = []
    for workload, who in sorted(controllers.items()):
        own = [workload] if _admin(graph, workload) else []
        ids = own + sorted(i for i in runs_as.get(workload, []) if _admin(graph, i))
        if not ids:
            continue
        top = Severity.CRITICAL if any(i in graph.tier_zero for i in ids) else Severity.HIGH
        names = ", ".join(sorted(_label(graph, c) for c in who))
        out.append(
            _finding(
                graph,
                "CLOUDG-IAM-305",
                workload,
                _key(graph, workload),
                severity=top,
                description=f"{_label(graph, workload)} runs with privileged managed identity "
                f"{', '.join(_label(graph, i) for i in ids)}; {names} can run code on it "
                "without holding an admin role and take the identity's token.",
                evidence=f"controllers: {names}",
                remediation="Give the workload a least-privilege identity, or restrict who "
                "can run commands on or deploy to it.",
            )
        )
    return out


def _key_vault_writers(graph: IdentityGraph) -> list[Finding]:
    """CLOUDG-IAM-306: access-policy Key Vault where non-admins hold vaults/write."""
    writers: dict[str, set[str]] = defaultdict(set)
    for u, v, data in _azure_edges(graph, _K.CAN_READ_SECRETS):
        if data.get("primitive_id") == "A29" and not _admin(graph, u):
            writers[v].add(u)
    out = []
    for vault, who in sorted(writers.items()):
        names = ", ".join(sorted(_label(graph, w) for w in who))
        out.append(
            _finding(
                graph,
                "CLOUDG-IAM-306",
                vault,
                _key(graph, vault),
                severity=Severity.MEDIUM,
                description=f"Key Vault {_label(graph, vault)} uses access policies; {names} "
                "can write the vault (Microsoft.KeyVault/vaults/write), add themselves to the "
                "access policy and read its secrets, keys and certificates.",
                evidence=f"vaults/write holders: {names}",
                remediation="Switch the vault to the Azure RBAC permission model, or remove "
                "vaults/write from these principals.",
            )
        )
    return out


def _eligible_tier_zero(graph: IdentityGraph) -> list[Finding]:
    """CLOUDG-IAM-307: PIM-eligible holders of tier-zero directory roles (INFO)."""
    eligible: dict[str, set[str]] = defaultdict(set)
    for u, v, data in _azure_edges(graph, _K.MEMBER_OF):
        if data.get("pim_eligible") and v in graph.tier_zero:
            eligible[v].add(u)
    out = []
    for role, who in sorted(eligible.items()):
        names = ", ".join(sorted(_label(graph, w) for w in who))
        out.append(
            _finding(
                graph,
                "CLOUDG-IAM-307",
                role,
                _key(graph, role),
                severity=Severity.INFO,
                title=f"{len(who)} PIM-eligible holder(s) of {_label(graph, role)}",
                description=f"{len(who)} principal(s) can activate the tier-zero role "
                f"{_label(graph, role)} through PIM: {names}. Counted apart from active "
                "holders; activation depends on the role's PIM settings.",
                evidence=f"eligible: {names}",
                remediation="Keep tier-zero eligibility to a small, reviewed set and require "
                "approval and MFA on activation.",
            )
        )
    return out


_FINDING_RULES = (
    _owned_privileged_sps,
    _credential_adders,
    _external_apps,
    _broad_federation,
    _controllable_identities,
    _key_vault_writers,
    _eligible_tier_zero,
)


def findings(graph: IdentityGraph, assets: list[CloudAsset]) -> list[Finding]:
    """One-hop ``CLOUDG-IAM-3xx`` findings over an Azure identity graph.

    Args:
        graph: The graph :func:`derive` returned (other providers' edges are ignored).
        assets: The inventory; accepted for interface symmetry with the other
            providers, the graph carries what the rules need.

    Returns:
        Findings sorted by rule id and finding id.
    """
    del assets  # the graph nodes carry the asset attributes the rules read
    out: list[Finding] = []
    for rule in _FINDING_RULES:
        out.extend(rule(graph))
    return sorted(out, key=lambda f: (f.source_finding_id or "", f.id))
