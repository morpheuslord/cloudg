"""Shared state, nodes, raw-grant collection and scopes of the Azure deriver.

Private helper of :mod:`cloudg.identity.azure`. :class:`_DeriverBase` holds
what both edge families need: the graph, the node and edge writers, the raw
grants collected from the inventory, and RBAC scope inheritance (root,
management group, subscription, resource group, resource, as in
https://learn.microsoft.com/azure/role-based-access-control/scope-overview ).
The Entra and Azure RBAC edges are mixins on top of it
(:mod:`cloudg.identity._azure_entra`, :mod:`cloudg.identity._azure_arm`).
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from cloudg.identity._azure_inventory import (
    _AZ,
    _ENTRA_PRINCIPAL,
    _GUID_RE,
    _MG_PREFIX,
    _UAMI,
    GRAPH_APP_ID,
    _Deny,
    _descendant_subscriptions,
    _DirRole,
    _Fact,
    _Grant,
    _identity_kind,
    _Inventory,
    _norm,
    _rtype,
    _subscription,
)
from cloudg.identity._azure_tables import _Tables
from cloudg.identity.model import (
    CONFIDENCE_DEFINITE,
    IdentityEdge,
    IdentityEdgeKind,
    IdentityGraph,
)
from cloudg.schema.models import AssetType, CloudAsset


class _DeriverBase:
    """Graph, raw grants and scope lookups shared by the Azure edge mixins."""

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
        children = self._mg_children()
        tenants = {str(a.metadata.get("tenant_id") or "").lower() for a in self.inv.assets}
        for asset in self.inv.assets:
            if asset.asset_type != AssetType.ORG_UNIT or not asset.arn:
                continue
            key = _norm(asset.arn)
            self.mg_subs[key] = _descendant_subscriptions(key, children)
            if asset.metadata.get("is_tenant_root") or key.rsplit("/", 1)[-1] in tenants:
                self.root_mgs.add(key)

    def _mg_children(self) -> dict[str, set[str]]:
        """Management group (normalised ARN) to the scopes it directly contains."""
        children: dict[str, set[str]] = defaultdict(set)
        for fact in self.inv.facts_of("CONTAINS"):
            parent, child = self.inv.asset(fact.source), self.inv.asset(fact.target)
            if parent is None or child is None or parent.asset_type != AssetType.ORG_UNIT:
                continue
            children[_norm(parent.arn or "")].add(_norm(child.arn or ""))
        return children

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
        holders = self._deny_holders()
        for asset in self.inv.assets:
            md = asset.metadata
            if md.get("guardrail_kind") != "azure-deny-assignment" or not md.get("scope"):
                continue
            self.denies.append(self._deny(asset, holders.get(self.inv.node_of(asset), set())))

    def _deny_holders(self) -> dict[str, set[str]]:
        """Deny assignment node to the principals it names (the builder's boundary relations)."""
        holders: dict[str, set[str]] = defaultdict(set)
        for fact in self.inv.facts_of("REFERENCES"):
            if fact.relationship == "PERMISSION_BOUNDARY_LIMITS" and fact.target:
                holders[fact.target].add(fact.source)
        return holders

    def _deny(self, asset: CloudAsset, principals: set[str]) -> _Deny:
        md = asset.metadata
        excluded = {
            self.inv.resolve(f"{_ENTRA_PRINCIPAL}{p}") for p in md.get("excluded_principals") or []
        }
        return _Deny(
            scope=_norm(str(md["scope"])),
            children=md.get("applies_to_children") is not False,
            everyone=bool(md.get("applies_to_everyone")),
            principals=principals,
            excluded={e for e in excluded if e},
            actions=[str(a) for a in md.get("denied_actions") or []],
            not_actions=[str(a) for a in md.get("not_actions") or []],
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
