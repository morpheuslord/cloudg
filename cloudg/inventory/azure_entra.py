"""Microsoft Entra ID through Microsoft Graph: the identity layer of an Azure map.

Read once per tenant (not per subscription) with the azure-identity
credential cloudg already holds (``get_token("https://graph.microsoft.com/.default")``),
using only ``GET`` on Microsoft Graph v1.0. Every listing is best-effort:
a listing the credential may not read (missing Graph application
permissions such as ``Directory.Read.All``, ``Application.Read.All``,
``RoleManagement.Read.Directory``, ``RoleEligibilitySchedule.Read.Directory``)
becomes a FAILED coverage record and the rest is still mapped.

Mapped objects and relations:

- tenant (``ORGANIZATION``, ``entra:tenant/<id>``),
- users (``IDENTITY_USER``) and groups (``IDENTITY_GROUP``) with direct
  members (group ``CONTAINS`` member),
- app registrations (``APP_REGISTRATION``): credential counts and expiry
  (never values), owners (``MANAGES / OWNED_BY``), federated identity
  credentials (``IAM_TRUST`` from the issuer: ``CROSS_ACCOUNT_TRUST`` for
  external issuers), the API permissions they request; the app ``MANAGES /
  OWNED_BY`` its service principal,
- service principals (``SERVICE_PRINCIPAL``; managed identities are left
  to the resources that own them), owners, app-role assignments
  (principal ``GRANTS_ACCESS`` the resource service principal, with the
  role value, e.g. Microsoft Graph ``RoleManagement.ReadWrite.Directory``,
  and ``privileged``), delegated OAuth2 permission grants,
- directory roles (``IAM_POLICY``): active assignments and PIM eligible
  assignments (``IAM_POLICY_ATTACHMENT`` with ``USER_HAS_POLICY`` /
  ``GROUP_HAS_POLICY`` / ``ROLE_HAS_POLICY``, plus ``GRANTS_ACCESS`` the
  tenant with ``eligible`` set for PIM).

Principals use the identifier the subscription collectors use for role
assignment placeholders (``entra:principal/<objectId>``), so the two merge
and every Azure RBAC grant lands on the real Entra object.
"""

from __future__ import annotations

import logging
from typing import Any, Callable

from cloudg.coverage import CollectionCoverage
from cloudg.exceptions import CredentialError
from cloudg.inventory.aws_services._base import rel
from cloudg.inventory.azure_entra_base import (
    MICROSOFT_GRAPH_APP_ID,
    MICROSOFT_TENANT_ID,
    PRIVILEGED_DIRECTORY_ROLES,
    PRIVILEGED_GRAPH_ROLES,
    PRIVILEGED_SCOPES,
    EntraCollectorBase,
    entra_asset,
)
from cloudg.inventory.azure_graph.families import TaskRecorder
from cloudg.inventory.azure_graph.helpers import issuer_kind, principal_ref
from cloudg.inventory.azure_graph.rest import default_msgraph_client_factory
from cloudg.schema.models import AssetType, CloudAsset, EdgeType

logger = logging.getLogger(__name__)


def _credential_summary(creds: list[dict[str, Any]]) -> dict[str, Any]:
    ends = sorted(str(c.get("endDateTime") or "") for c in creds if c.get("endDateTime"))
    return {"count": len(creds), "latest_expiry": ends[-1] if ends else None}


class EntraCollector(EntraCollectorBase):
    """Maps one Entra tenant through Microsoft Graph.

    Takes the arguments of :class:`EntraCollectorBase`.
    """

    # ── listings ──

    def organization(self) -> int:
        orgs = self._list(
            "/organization", **{"$select": "id,displayName,tenantType,verifiedDomains"}
        )
        for org in orgs:
            self.tenant = org.get("id")
            domains = [d.get("name") for d in org.get("verifiedDomains") or [] if d.get("name")]
            self._add(
                entra_asset(
                    f"entra:tenant/{self.tenant}",
                    org.get("displayName") or f"tenant {self.tenant}",
                    AssetType.ORGANIZATION,
                    self.tenant,
                    {"tenant_type": org.get("tenantType"), "verified_domains": domains[:50]},
                )
            )
        return len(orgs)

    def users(self) -> int:
        users = self._list(
            "/users",
            **{
                "$select": "id,displayName,userPrincipalName,userType,accountEnabled,"
                "createdDateTime,externalUserState,onPremisesSyncEnabled",
                "$top": "999",
            },
        )
        for u in users:
            oid = str(u.get("id") or "").lower()
            if not oid:
                continue
            self._add(
                entra_asset(
                    principal_ref(oid) or oid,
                    u.get("displayName") or u.get("userPrincipalName") or oid,
                    AssetType.IDENTITY_USER,
                    self.tenant,
                    {
                        "principal_id": oid,
                        "principal_type": "User",
                        "user_principal_name": u.get("userPrincipalName"),
                        "user_type": u.get("userType"),
                        "guest": str(u.get("userType") or "").lower() == "guest",
                        "account_enabled": u.get("accountEnabled"),
                        "synced_from_on_premises": u.get("onPremisesSyncEnabled"),
                        "external_state": u.get("externalUserState"),
                    },
                    aliases=[
                        f"entra:upn/{str(u.get('userPrincipalName') or '').lower()}"
                        if u.get("userPrincipalName")
                        else None
                    ],
                )
            )
        return len(users)

    def groups(self) -> int:
        groups = self._list(
            "/groups",
            **{
                "$select": "id,displayName,securityEnabled,mailEnabled,groupTypes,"
                "isAssignableToRole,membershipRule,onPremisesSyncEnabled",
                "$top": "999",
            },
        )
        for g in groups:
            oid = str(g.get("id") or "").lower()
            if not oid:
                continue
            self._add(
                entra_asset(
                    principal_ref(oid) or oid,
                    g.get("displayName") or oid,
                    AssetType.IDENTITY_GROUP,
                    self.tenant,
                    {
                        "principal_id": oid,
                        "principal_type": "Group",
                        "security_enabled": g.get("securityEnabled"),
                        "role_assignable": g.get("isAssignableToRole"),
                        "dynamic": "DynamicMembership" in (g.get("groupTypes") or []),
                        "membership_rule": g.get("membershipRule"),
                        "synced_from_on_premises": g.get("onPremisesSyncEnabled"),
                    },
                )
            )
        return len(groups)

    def group_members(self, gid: str) -> None:
        members = self._list(f"/groups/{gid}/members", **{"$select": "id", "$top": "999"})
        self._relate(
            principal_ref(gid) or gid,
            *[
                rel(principal_ref(m.get("id")), EdgeType.CONTAINS, description="group member")
                for m in members
            ],
        )

    def applications(self) -> int:
        apps = self._list(
            "/applications",
            **{
                "$select": "id,appId,displayName,signInAudience,requiredResourceAccess,"
                "passwordCredentials,keyCredentials,publisherDomain,createdDateTime,web",
                "$top": "999",
            },
        )
        for app in apps:
            oid = str(app.get("id") or "").lower()
            app_id = str(app.get("appId") or "").lower()
            if not oid:
                continue
            requested = [
                {
                    "resource_app_id": r.get("resourceAppId"),
                    "count": len(r.get("resourceAccess") or []),
                }
                for r in app.get("requiredResourceAccess") or []
            ]
            redirect = ((app.get("web") or {}).get("redirectUris") or [])[:20]
            self._add(
                entra_asset(
                    f"entra:application/{oid}",
                    app.get("displayName") or app_id,
                    AssetType.APP_REGISTRATION,
                    self.tenant,
                    {
                        "object_id": oid,
                        "app_id": app_id,
                        "sign_in_audience": app.get("signInAudience"),
                        "multi_tenant": "multiple" in str(app.get("signInAudience") or "").lower()
                        or "personal" in str(app.get("signInAudience") or "").lower(),
                        "secrets": _credential_summary(app.get("passwordCredentials") or []),
                        "certificates": _credential_summary(app.get("keyCredentials") or []),
                        "requested_permissions": requested,
                        "redirect_uris": redirect,
                        "publisher_domain": app.get("publisherDomain"),
                    },
                    aliases=[f"entra:app/{app_id}" if app_id else None],
                )
            )
        return len(apps)

    def application_owners(self, oid: str) -> None:
        owners = self._list(f"/applications/{oid}/owners", **{"$select": "id"})
        self._relate(
            f"entra:application/{oid}",
            *[
                rel(
                    principal_ref(o.get("id")),
                    EdgeType.MANAGES,
                    "OWNED_BY",
                    reverse=True,
                    description="application owner",
                )
                for o in owners
            ],
        )

    def federated_credentials(self, oid: str) -> None:
        creds = self._list(f"/applications/{oid}/federatedIdentityCredentials")
        relations = []
        for c in creds:
            issuer = str(c.get("issuer") or "").rstrip("/")
            aks = issuer_kind(issuer) == "aks"
            relations.append(
                rel(
                    issuer,
                    EdgeType.IAM_TRUST,
                    "ROLE_ASSUMES_ROLE" if aks else "CROSS_ACCOUNT_TRUST",
                    reverse=True,
                    description=f"federated credential {c.get('name')}",
                    subject=c.get("subject"),
                    audiences=c.get("audiences"),
                )
            )
        asset = self.assets.get(f"entra:application/{oid}")
        if asset is not None and creds:
            asset.metadata["federated_credentials"] = [
                {"name": c.get("name"), "issuer": c.get("issuer"), "subject": c.get("subject")}
                for c in creds
            ]
        self._relate(f"entra:application/{oid}", *relations)

    def service_principals(self) -> int:
        sps = self._list(
            "/servicePrincipals",
            **{
                "$select": "id,appId,displayName,servicePrincipalType,appOwnerOrganizationId,"
                "accountEnabled,appRoleAssignmentRequired,appRoles,alternativeNames,publisherName",
                "$top": "999",
            },
        )
        count = 0
        for sp in sps:
            oid = str(sp.get("id") or "").lower()
            app_id = str(sp.get("appId") or "").lower()
            if not oid:
                continue
            self._sp_by_app[app_id] = oid
            self._sp_names[oid] = sp.get("displayName") or app_id
            self._app_roles[oid] = {
                str(r.get("id")).lower(): str(r.get("value") or r.get("displayName") or "")
                for r in sp.get("appRoles") or []
            }
            if str(sp.get("servicePrincipalType") or "").lower() == "managedidentity":
                continue  # represented by the resource / user-assigned identity that owns it
            count += 1
            self._add(self._service_principal_asset(sp, oid, app_id))
        self._link_apps_to_service_principals()
        return count

    def _service_principal_asset(self, sp: dict[str, Any], oid: str, app_id: str) -> CloudAsset:
        """One non managed identity service principal as a SERVICE_PRINCIPAL asset."""
        owner_org = str(sp.get("appOwnerOrganizationId") or "").lower()
        external = bool(owner_org and self.tenant and owner_org != str(self.tenant).lower())
        return entra_asset(
            principal_ref(oid) or oid,
            sp.get("displayName") or app_id,
            AssetType.SERVICE_PRINCIPAL,
            self.tenant,
            {
                "principal_id": oid,
                "principal_type": "ServicePrincipal",
                "app_id": app_id,
                "service_principal_type": sp.get("servicePrincipalType"),
                "app_owner_tenant_id": owner_org or None,
                "external_application": external,
                "microsoft_first_party": owner_org == MICROSOFT_TENANT_ID,
                "enabled": sp.get("accountEnabled"),
                "assignment_required": sp.get("appRoleAssignmentRequired"),
                "publisher": sp.get("publisherName"),
            },
            aliases=[f"azure-client-id:{app_id}" if app_id else None],
        )

    def _link_apps_to_service_principals(self) -> None:
        """Each app registration ``MANAGES / OWNED_BY`` its own service principal."""
        for asset in list(self.assets.values()):
            if asset.asset_type != AssetType.APP_REGISTRATION:
                continue
            sp = self._sp_by_app.get(str(asset.metadata.get("app_id") or ""))
            if sp:
                asset.metadata.setdefault("relations", []).append(
                    rel(
                        principal_ref(sp),
                        EdgeType.MANAGES,
                        "OWNED_BY",
                        description="service principal of this app",
                    )
                )

    def sp_owners(self, oid: str) -> None:
        owners = self._list(f"/servicePrincipals/{oid}/owners", **{"$select": "id"})
        self._relate(
            principal_ref(oid) or oid,
            *[
                rel(
                    principal_ref(o.get("id")),
                    EdgeType.MANAGES,
                    "OWNED_BY",
                    reverse=True,
                    description="service principal owner",
                )
                for o in owners
            ],
        )

    def app_role_assignments(self, resource_oid: str) -> None:
        assignments = self._list(
            f"/servicePrincipals/{resource_oid}/appRoleAssignedTo", **{"$top": "999"}
        )
        roles = self._app_roles.get(resource_oid, {})
        resource_name = self._sp_names.get(resource_oid, resource_oid)
        relations = []
        for a in assignments:
            value = roles.get(str(a.get("appRoleId") or "").lower()) or "default access"
            relations.append(
                rel(
                    principal_ref(a.get("principalId")),
                    EdgeType.GRANTS_ACCESS,
                    "POLICY_ALLOWS_ACTION",
                    reverse=True,
                    description=f"app role {value} on {resource_name}",
                    role=value,
                    principal_type=a.get("principalType"),
                    privileged=value.lower() in PRIVILEGED_GRAPH_ROLES or None,
                    application_permission=str(a.get("principalType") or "") == "ServicePrincipal"
                    or None,
                )
            )
        self._relate(principal_ref(resource_oid) or resource_oid, *relations)

    def oauth2_grants(self) -> int:
        grants = self._list("/oauth2PermissionGrants")
        for g in grants:
            client = str(g.get("clientId") or "").lower()
            scopes = [s for s in str(g.get("scope") or "").split() if s]
            all_users = str(g.get("consentType") or "") == "AllPrincipals"
            self._relate(
                principal_ref(client) or client,
                rel(
                    principal_ref(g.get("resourceId")),
                    EdgeType.GRANTS_ACCESS,
                    "POLICY_ALLOWS_ACTION",
                    description=f"delegated {', '.join(scopes[:5])}",
                    delegated=True,
                    scopes=scopes[:50],
                    consent_type=g.get("consentType"),
                    on_behalf_of=None if all_users else g.get("principalId"),
                    privileged=any(s.lower() in PRIVILEGED_SCOPES for s in scopes)
                    and all_users
                    or None,
                ),
            )
        return len(grants)

    def directory_roles(self) -> int:
        definitions = self._list(
            "/roleManagement/directory/roleDefinitions",
            **{"$select": "id,displayName,isBuiltIn,templateId,description,rolePermissions"},
        )
        by_id = {str(d.get("id")).lower(): d for d in definitions}
        assignments = self._list(
            "/roleManagement/directory/roleAssignments",
            **{"$select": "id,principalId,roleDefinitionId,directoryScopeId"},
        )
        self._role_assignments(by_id, assignments, eligible=False)
        self._role_defs = by_id
        return len(assignments)

    def pim_eligibility(self) -> int:
        by_id = getattr(self, "_role_defs", {})
        schedules = self._list(
            "/roleManagement/directory/roleEligibilitySchedules",
            **{"$select": "id,principalId,roleDefinitionId,directoryScopeId,memberType"},
        )
        self._role_assignments(by_id, schedules, eligible=True)
        return len(schedules)

    def _role_asset(self, rid: str, definition: dict[str, Any]) -> str:
        arn = f"entra:directoryRole/{rid}"
        template = str(definition.get("templateId") or rid).lower()
        actions = [
            a
            for p in definition.get("rolePermissions") or []
            for a in p.get("allowedResourceActions") or []
        ]
        self._add(
            entra_asset(
                arn,
                definition.get("displayName") or rid,
                AssetType.IAM_POLICY,
                self.tenant,
                {
                    "directory_role": True,
                    "role_template_id": template,
                    "built_in": definition.get("isBuiltIn"),
                    "privileged": template in PRIVILEGED_DIRECTORY_ROLES,
                    "description": definition.get("description"),
                    "actions": actions[:200],
                },
            )
        )
        return arn

    def _role_relations(
        self,
        row: dict[str, Any],
        rid: str,
        definition: dict[str, Any],
        kind: AssetType | None,
        eligible: bool,
    ) -> list[dict[str, Any] | None]:
        """The role attachment and tenant grant one directory role assignment gives."""
        role_arn = self._role_asset(rid, definition)
        relationship = {
            AssetType.IDENTITY_USER: "USER_HAS_POLICY",
            AssetType.IDENTITY_GROUP: "GROUP_HAS_POLICY",
        }.get(kind, "ROLE_HAS_POLICY")
        privileged = str(definition.get("templateId") or rid).lower() in PRIVILEGED_DIRECTORY_ROLES
        return [
            rel(
                role_arn,
                EdgeType.IAM_POLICY_ATTACHMENT,
                relationship,
                description=f"directory role {definition.get('displayName')}",
                eligible=eligible or None,
                directory_scope=row.get("directoryScopeId"),
            ),
            rel(
                self._tenant_ref(),
                EdgeType.GRANTS_ACCESS,
                "POLICY_ALLOWS_ACTION",
                description=f"{definition.get('displayName')} (directory role)",
                role=definition.get("displayName"),
                privileged=privileged or None,
                eligible=eligible or None,
                directory_scope=row.get("directoryScopeId"),
            ),
        ]

    def _role_assignments(
        self, by_id: dict[str, Any], rows: list[dict[str, Any]], *, eligible: bool
    ) -> None:
        for row in rows:
            rid = str(row.get("roleDefinitionId") or "").lower()
            pid = str(row.get("principalId") or "").lower()
            if not rid or not pid:
                continue
            definition = by_id.get(rid) or {"displayName": rid}
            principal = self.assets.get(principal_ref(pid) or "")
            kind = principal.asset_type if principal is not None else None
            relations = self._role_relations(row, rid, definition, kind, eligible)
            if principal is not None:
                principal.metadata.setdefault("relations", []).extend(r for r in relations if r)
                continue
            # principal not listed (managed identity, or listing not permitted)
            self._add(
                entra_asset(
                    principal_ref(pid) or pid,
                    f"Entra principal {pid}",
                    AssetType.SERVICE_PRINCIPAL,
                    self.tenant,
                    {
                        "principal_id": pid,
                        "placeholder": True,
                        "discovered_via": "entra-principal-reference",
                    },
                    relations,
                )
            )

    # ── run ──

    def collect(self) -> list[CloudAsset]:
        self._task("entra_tenant", self.organization)
        self._task("entra_users", self.users)
        self._task("entra_groups", self.groups)
        self._task("entra_applications", self.applications)
        self._task("entra_service_principals", self.service_principals)
        groups = [
            a.metadata["principal_id"]
            for a in self.assets.values()
            if a.asset_type == AssetType.IDENTITY_GROUP
        ]
        apps = [
            a.metadata["object_id"]
            for a in self.assets.values()
            if a.asset_type == AssetType.APP_REGISTRATION
        ]
        sps = [
            a.metadata["principal_id"]
            for a in self.assets.values()
            if a.asset_type == AssetType.SERVICE_PRINCIPAL
        ]
        self._expand("entra_group_members", groups, self.group_members)
        self._expand("entra_application_owners", apps, self.application_owners)
        self._expand("entra_federated_credentials", apps, self.federated_credentials)
        self._expand(
            "entra_service_principal_owners",
            [s for s in sps if not self._is_first_party(s)],
            self.sp_owners,
        )
        resources = [oid for oid, roles in self._app_roles.items() if roles]
        resources.sort(key=lambda oid: oid != self._sp_by_app.get(MICROSOFT_GRAPH_APP_ID))
        self._expand("entra_app_role_assignments", resources, self.app_role_assignments)
        self._task("entra_oauth2_grants", self.oauth2_grants)
        self._task("entra_directory_roles", self.directory_roles)
        self._task("entra_pim_eligibility", self.pim_eligibility)
        return list(self.assets.values())

    def _is_first_party(self, oid: str) -> bool:
        asset = self.assets.get(principal_ref(oid) or "")
        return bool(asset and asset.metadata.get("microsoft_first_party"))


def discover_entra(
    credential: Any,
    client_factory: Callable[[Any], Any] | None = None,
    *,
    coverage: CollectionCoverage | None = None,
    max_objects: int = 10000,
    max_expansions: int = 1000,
) -> list[CloudAsset]:
    """Map the Entra tenant of ``credential`` (blocking; call via ``asyncio.to_thread``).

    Raises:
        CredentialError: No Microsoft Graph token could be obtained at all.
    """
    client = (client_factory or default_msgraph_client_factory)(credential)
    collector = EntraCollector(
        client,
        TaskRecorder(coverage),
        max_objects=max_objects,
        max_expansions=max_expansions,
    )
    assets = collector.collect()
    if collector.credential_error and not assets:
        raise CredentialError("azure", f"Microsoft Graph: {collector.credential_error}")
    logger.info("Entra ID: %d objects mapped", len(assets))
    return assets


__all__ = ["EntraCollector", "discover_entra"]
