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

The work is split into private helper modules next to this one so each
file stays readable: ``_azure_tables`` (the primitive table),
``_azure_inventory`` (inventory index and helpers), ``_azure_base`` (shared
deriver state and scopes), ``_azure_entra`` and ``_azure_arm`` (the two edge
families) and ``_azure_findings`` (the rules). Every name this module had
is still importable from here.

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

from cloudg.identity._azure_arm import _ArmEdges
from cloudg.identity._azure_entra import _EntraEdges

# Everything this module defined or imported before the split is re-exported
# under the same name, so code that imports it from here keeps working.
from cloudg.identity._azure_findings import (
    _admin as _admin,
    _app_sps as _app_sps,
    _attr as _attr,
    _azure_edges as _azure_edges,
    _behind as _behind,
    _broad_federation as _broad_federation,
    _controllable_identities as _controllable_identities,
    _credential_adders as _credential_adders,
    _eligible_tier_zero as _eligible_tier_zero,
    _external_apps as _external_apps,
    _finding as _finding,
    _FINDING_RULES as _FINDING_RULES,
    _key as _key,
    _key_vault_writers as _key_vault_writers,
    _label as _label,
    _owned_privileged_sps as _owned_privileged_sps,
    RULES as RULES,
    _severity as _severity,
)
from cloudg.identity._azure_inventory import (
    _AZ as _AZ,
    _Deny as _Deny,
    _descendant_subscriptions as _descendant_subscriptions,
    _DirRole as _DirRole,
    _ENTRA_PRINCIPAL as _ENTRA_PRINCIPAL,
    _ev as _ev,
    _Fact as _Fact,
    _Grant as _Grant,
    GRAPH_APP_ID as GRAPH_APP_ID,
    _GUID_RE as _GUID_RE,
    _high_scope as _high_scope,
    _identity_kind as _identity_kind,
    _Inventory as _Inventory,
    _KEY_VAULT as _KEY_VAULT,
    _MG_PREFIX as _MG_PREFIX,
    _mg_scope as _mg_scope,
    _norm as _norm,
    _pattern as _pattern,
    _permits as _permits,
    ROOT_SCOPE_NODE as ROOT_SCOPE_NODE,
    _rtype as _rtype,
    _SUB_RE as _SUB_RE,
    _subscription as _subscription,
    _UAMI as _UAMI,
    _UAMI_FIC as _UAMI_FIC,
    _vault_mode as _vault_mode,
)
from cloudg.identity._azure_tables import (
    _ArmRule as _ArmRule,
    _DATA_FILE as _DATA_FILE,
    load_primitives as load_primitives,
    _Tables as _Tables,
)
from cloudg.identity.model import (
    analysis_finding as analysis_finding,
    CONFIDENCE_CONDITIONAL as CONFIDENCE_CONDITIONAL,
    CONFIDENCE_DEFINITE as CONFIDENCE_DEFINITE,
    IdentityEdge as IdentityEdge,
    IdentityEdgeKind as IdentityEdgeKind,
    IdentityGraph as IdentityGraph,
)
from cloudg.schema.models import (
    AssetType as AssetType,
    CloudAsset as CloudAsset,
    CloudProvider as CloudProvider,
    Finding as Finding,
    NetworkEdge as NetworkEdge,
    Severity as Severity,
)

__all__ = [
    "GRAPH_APP_ID",
    "ROOT_SCOPE_NODE",
    "RULES",
    "derive",
    "findings",
    "load_primitives",
]

_K = IdentityEdgeKind


# ── derivation ──


class _AzureDeriver(_EntraEdges, _ArmEdges):
    """Builds the Azure identity graph from one inventory.

    The Entra and Azure RBAC edges come from the two mixins; this class runs
    them in order and then works out tier zero and who counts as privileged,
    which needs every edge family first.
    """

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
        self._tier_zero_graph()
        self._tier_zero_arm()

    def _tier_zero_graph(self) -> None:
        for principal, value in sorted(set(self.graph_roles)):
            if self.t.graph_roles.get(value, {}).get("tier_zero"):
                self.g.mark_tier_zero(principal, f"holds Graph app role {value}")

    def _tier_zero_arm(self) -> None:
        """Active holders of role-assignment rights (rule A21) at a management group or the root.

        Control of the root management group is control of every subscription
        below it; a grant named Contributor is never counted.
        """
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


# Names kept importable from this module after it was split into helper
# modules. Nothing here calls them; listing them marks them as deliberate
# re-exports rather than leftover imports.
_SPLIT_REEXPORTS = (
    _admin,
    _app_sps,
    _attr,
    _azure_edges,
    _behind,
    _broad_federation,
    _controllable_identities,
    _credential_adders,
    _eligible_tier_zero,
    _external_apps,
    _finding,
    _key,
    _key_vault_writers,
    _label,
    _owned_privileged_sps,
    _severity,
    _AZ,
    _Deny,
    _descendant_subscriptions,
    _DirRole,
    _ENTRA_PRINCIPAL,
    _ev,
    _Fact,
    _Grant,
    _GUID_RE,
    _high_scope,
    _KEY_VAULT,
    _MG_PREFIX,
    _norm,
    _pattern,
    _permits,
    _SUB_RE,
    _subscription,
    _UAMI_FIC,
    _vault_mode,
    _ArmRule,
    _DATA_FILE,
    analysis_finding,
    CONFIDENCE_CONDITIONAL,
    CONFIDENCE_DEFINITE,
    IdentityEdge,
    CloudProvider,
    Severity,
)
