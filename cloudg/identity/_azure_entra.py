"""Microsoft Entra ID edges of the Azure deriver.

Private helper of :mod:`cloudg.identity.azure`: group membership, ownership,
directory roles, Microsoft Graph app roles and password resets. Rows and
their sources live in ``data/azure_primitives.yaml``; the reset matrix
follows
https://learn.microsoft.com/en-us/azure/active-directory/roles/privileged-roles-permissions
and the ownership edges
https://bloodhound.specterops.io/resources/edges/az-owns.md .
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from cloudg.identity._azure_base import _DeriverBase
from cloudg.identity._azure_inventory import _ENTRA_PRINCIPAL, _DirRole, _ev
from cloudg.identity.model import IdentityEdgeKind
from cloudg.schema.models import AssetType, CloudAsset

_K = IdentityEdgeKind


class _EntraEdges(_DeriverBase):
    """Entra directory edges: membership, ownership, roles, Graph app roles, resets."""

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
                    url=self.t.url("reset_matrix"),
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
        protected = self._role_assignable_members(roles)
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

    def _role_assignable_members(self, roles: dict[str, set[str]]) -> set[str]:
        """Members of role-assignable groups; each inherits the roles of its group.

        Microsoft protects these members like admins (only the tier-zero
        resetters may reset them), so they come back as their own set.
        ``roles`` is updated in place, in group order, as before the split.
        """
        protected: set[str] = set()
        for group, members in self.members.items():
            asset = self.inv.asset(group)
            if asset is not None and asset.metadata.get("role_assignable"):
                protected |= members
                for member in members:
                    roles[member] |= roles.get(group, set())
        return protected

    def _allowed_columns(self, keys: set[str], protected: bool) -> set[str]:
        reset = self.t.reset
        if not keys and not protected:
            return _columns(reset, "no_role")
        allowed = _columns(reset, "all_columns") | {"partner_tier2"}
        if protected:
            allowed &= _columns(reset, "role_assignable_group_member")
        targets = reset.get("targets") or {}
        for key in keys:
            allowed &= set(targets.get(key) or reset.get("other_role") or [])
        return allowed


def _columns(reset: dict[str, Any], key: str) -> set[str]:
    """One list of resetter columns from the reset matrix, as a set."""
    return set(reset.get(key) or [])
