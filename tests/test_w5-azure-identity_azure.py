"""Azure RBAC and Entra identity edges, tier zero and CLOUDG-IAM-3xx findings.

The inventories are built in the shape the collectors emit (Entra objects as
in ``azure_entra``, RBAC grants as ``GRANTS_ACCESS`` relations with
``role_definition_id``, hierarchy as reverse ``CONTAINS``), so the tests
exercise the same lookups a real ``cloudg map`` feeds the module.
"""

from __future__ import annotations

import copy
from typing import Any

import pytest

from cloudg.identity import azure as az
from cloudg.identity.model import CONFIDENCE_CONDITIONAL, IDENTITY_SOURCE_TOOL, IdentityEdgeKind
from cloudg.inventory.aws_services._base import rel
from cloudg.inventory.azure_entra_base import MICROSOFT_TENANT_ID, entra_asset
from cloudg.schema.models import AssetType, CloudAsset, CloudProvider, EdgeType, Severity

K = IdentityEdgeKind
TENANT = "dddd0000-0000-0000-0000-000000000000"
SUB = "11111111-1111-1111-1111-111111111111"
SUB2 = "22222222-2222-2222-2222-222222222222"
S = f"/subscriptions/{SUB}"
RG = f"{S}/resourceGroups/rg1"
ROLE_IDS = {
    "Owner": "8e3af657-a8ff-443c-a75c-2fe8c4bcb635",
    "Contributor": "b24988ac-6180-42a0-ab88-20f7382dd24c",
    "User Access Administrator": "18d7d88d-d35e-4fb5-a5c3-7773c20a72d9",
    "Virtual Machine Contributor": "9980e02c-c2be-4d73-94e8-173b1dc7cf3c",
    "Key Vault Contributor": "f25e0fa2-a7c8-4377-a976-54943a77a395",
    "Key Vault Secrets Officer": "b86a8fe4-44ce-4948-aee5-eccb2c155cd7",
    "Reader": "acdd72a7-3385-48ef-bd42-f606fba81ae7",
}
GA = "62e90394-69f5-4237-9190-012177145e10"
PRA = "e8611ab8-c189-46e8-94e1-60213ab1f814"
PAA = "7be44c8a-adaf-4e2a-84d6-ab2649e08a13"
APP_ADMIN = "9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3"
GROUPS_ADMIN = "fdd7a751-b60b-444a-984c-02652fe8fa1c"
HELPDESK = "729827e3-9c14-49f7-bb1b-9608f156bbb8"
PASSWORD_ADMIN = "966707d0-3269-4727-9be2-8c3a10f19b9d"
AUTH_ADMIN = "c4e39bd9-1100-46d3-8c65-fb160da0071f"
ROLE_NAMES = {
    GA: "Global Administrator",
    PRA: "Privileged Role Administrator",
    PAA: "Privileged Authentication Administrator",
    APP_ADMIN: "Application Administrator",
    GROUPS_ADMIN: "Groups Administrator",
    HELPDESK: "Helpdesk Administrator",
    PASSWORD_ADMIN: "Password Administrator",
    AUTH_ADMIN: "Authentication Administrator",
}


def pid(n: int) -> str:
    return f"a0000000-0000-0000-0000-{n:012d}"


def pref(n: int) -> str:
    return f"entra:principal/{pid(n)}"


# ── inventory builders (collector-shaped) ──


def dir_role(template: str) -> CloudAsset:
    md = {"directory_role": True, "role_template_id": template, "built_in": True}
    return entra_asset(
        f"entra:directoryRole/{template}", ROLE_NAMES[template], AssetType.IAM_POLICY, TENANT, md
    )


def role_rel(template: str, scope: str = "/", eligible: bool = False) -> dict[str, Any] | None:
    return rel(
        f"entra:directoryRole/{template}",
        EdgeType.IAM_POLICY_ATTACHMENT,
        "USER_HAS_POLICY",
        eligible=eligible or None,
        directory_scope=scope,
    )


def rbac_rel(
    scope: str, role: str, eligible: bool = False, condition: str | None = None, **extra: Any
) -> dict[str, Any] | None:
    guid = ROLE_IDS.get(role, role)
    return rel(
        scope,
        EdgeType.GRANTS_ACCESS,
        "POLICY_ALLOWS_ACTION",
        role=role,
        role_definition_id=f"/providers/Microsoft.Authorization/roleDefinitions/{guid}",
        assignment_id=f"{scope}/providers/Microsoft.Authorization/roleAssignments/{guid}",
        eligible=eligible or None,
        condition=condition,
        **extra,
    )


def user(n: int, name: str, *rels: dict[str, Any] | None) -> CloudAsset:
    md = {"principal_id": pid(n), "principal_type": "User"}
    return entra_asset(pref(n), name, AssetType.IDENTITY_USER, TENANT, md, rels)


def group(n: int, name: str, members: tuple[int, ...] = (), **md: Any) -> CloudAsset:
    rels = [rel(pref(m), EdgeType.CONTAINS, description="group member") for m in members]
    return entra_asset(
        pref(n), name, AssetType.IDENTITY_GROUP, TENANT, {"principal_id": pid(n), **md}, rels
    )


def owner_rel(n: int) -> dict[str, Any] | None:
    return rel(pref(n), EdgeType.MANAGES, "OWNED_BY", reverse=True, description="owner")


def app(n: int, name: str, sp: int | None, owners: tuple[int, ...] = (), **md: Any) -> CloudAsset:
    rels = [owner_rel(o) for o in owners]
    if sp is not None:
        rels.append(rel(pref(sp), EdgeType.MANAGES, "OWNED_BY"))
    return entra_asset(
        f"entra:application/{pid(n)}",
        name,
        AssetType.APP_REGISTRATION,
        TENANT,
        {"object_id": pid(n), "app_id": f"app-{n}", **md},
        rels,
    )


def sp(n: int, name: str, *rels: dict[str, Any] | None, **md: Any) -> CloudAsset:
    base = {"principal_id": pid(n), "app_id": md.pop("app_id", f"app-{n}"), **md}
    return entra_asset(pref(n), name, AssetType.SERVICE_PRINCIPAL, TENANT, base, rels)


def graph_sp(*assignments: tuple[int, str]) -> CloudAsset:
    """The Microsoft Graph service principal with app role assignments to principals."""
    rels = [
        rel(pref(p), EdgeType.GRANTS_ACCESS, "POLICY_ALLOWS_ACTION", reverse=True, role=value)
        for p, value in assignments
    ]
    return sp(
        999,
        "Microsoft Graph",
        *rels,
        app_id=az.GRAPH_APP_ID,
        microsoft_first_party=True,
        app_owner_tenant_id=MICROSOFT_TENANT_ID,
    )


def tenant() -> CloudAsset:
    return entra_asset(f"entra:tenant/{TENANT}", "Contoso", AssetType.ORGANIZATION, TENANT, {})


def resource(
    arn: str,
    rtype: str,
    asset_type: AssetType,
    *rels: dict[str, Any] | None,
    principal: int | None = None,
    uamis: tuple[str, ...] = (),
    **md: Any,
) -> CloudAsset:
    """An ARM resource; a system identity is aliased to the resource as the builder does."""
    meta: dict[str, Any] = {"resource_type": rtype, "tenant_id": TENANT, **md}
    aliases = []
    if principal is not None or uamis:
        meta["identity"] = {
            "principal_id": pid(principal) if principal is not None else None,
            "user_assigned": list(uamis),
        }
        rels = rels + tuple(rel(u, EdgeType.ASSUMES_ROLE, "RUNS_ON") for u in uamis)
    if principal is not None:
        aliases.append(pref(principal))
    if rtype == "microsoft.managedidentity/userassignedidentities":
        aliases.append(pref(md["principal_id_n"]))
        meta.pop("principal_id_n")
    meta["relations"] = [r for r in rels if r]
    if aliases:
        meta["aliases"] = aliases
    return CloudAsset(
        arn=arn,
        name=arn.rsplit("/", 1)[-1],
        asset_type=asset_type,
        provider=CloudProvider.AZURE,
        region="westeurope",
        account_id=SUB,
        metadata=meta,
    )


def vm(name: str, *rels: dict[str, Any] | None, **kw: Any) -> CloudAsset:
    arn = f"{RG}/providers/Microsoft.Compute/virtualMachines/{name}"
    return resource(
        arn, "microsoft.compute/virtualmachines", AssetType.VIRTUAL_MACHINE, *rels, **kw
    )


def uami(name: str, n: int, *rels: dict[str, Any] | None) -> CloudAsset:
    arn = f"{RG}/providers/Microsoft.ManagedIdentity/userAssignedIdentities/{name}"
    return resource(
        arn,
        "microsoft.managedidentity/userassignedidentities",
        AssetType.SERVICE_PRINCIPAL,
        *rels,
        principal_id_n=n,
    )


def vault(name: str, rbac: bool, *rels: dict[str, Any] | None) -> CloudAsset:
    arn = f"{RG}/providers/Microsoft.KeyVault/vaults/{name}"
    return resource(
        arn, "microsoft.keyvault/vaults", AssetType.KEY_VAULT, *rels, rbac_authorization=rbac
    )


def subscription(sub: str, parent_mg: str | None = None) -> CloudAsset:
    rels = []
    if parent_mg:
        mg_ref = f"/providers/Microsoft.Management/managementGroups/{parent_mg}"
        rels.append(rel(mg_ref, EdgeType.CONTAINS, "ORG_CONTAINS_ACCOUNT", reverse=True))
    return CloudAsset(
        arn=f"/subscriptions/{sub}",
        name=f"sub {sub[:4]}",
        asset_type=AssetType.CLOUD_ACCOUNT,
        provider=CloudProvider.AZURE,
        region="global",
        account_id=sub,
        metadata={"subscription_id": sub, "tenant_id": TENANT, "relations": rels},
    )


def mg(name: str, parent: str | None = None, root: bool = False) -> CloudAsset:
    rels = []
    if parent:
        mg_ref = f"/providers/Microsoft.Management/managementGroups/{parent}"
        rels.append(rel(mg_ref, EdgeType.CONTAINS, "ORG_CONTAINS_ACCOUNT", reverse=True))
    return CloudAsset(
        arn=f"/providers/Microsoft.Management/managementGroups/{name}",
        name=name,
        asset_type=AssetType.ORG_UNIT,
        provider=CloudProvider.AZURE,
        region="global",
        metadata={"tenant_id": TENANT, "is_tenant_root": root, "relations": rels},
    )


def role_definition(guid: str, name: str, actions: list[str], **perms: Any) -> CloudAsset:
    return CloudAsset(
        arn=f"/providers/Microsoft.Authorization/roleDefinitions/{guid}",
        name=name,
        asset_type=AssetType.IAM_POLICY,
        provider=CloudProvider.AZURE,
        region="global",
        metadata={
            "resource_type": "microsoft.authorization/roledefinitions",
            "role_definition_id": guid,
            "actions": actions,
            "aliases": [f"azure-role:{guid}"],
            **perms,
        },
    )


def derive(*assets: CloudAsset) -> az.IdentityGraph:
    return az.derive(list(assets), [])


def node_id(g: Any, ref: str) -> str:
    """Graph node of an ARN (nodes are asset ids), or ``ref`` itself for synthetic nodes."""
    if ref in g.graph:
        return ref
    return next((n for n, d in g.graph.nodes(data=True) if d.get("arn") == ref), ref)


def has(g: Any, src: str, dst: str, kind: IdentityEdgeKind, primitive: str | None = None) -> bool:
    data = g.graph.get_edge_data(node_id(g, src), node_id(g, dst), default={})
    return any(
        d["kind"] == kind.value and (primitive is None or d["primitive_id"] == primitive)
        for d in data.values()
    )


def edge(g: Any, src: str, dst: str, kind: IdentityEdgeKind) -> dict[str, Any]:
    data = g.graph.get_edge_data(node_id(g, src), node_id(g, dst))
    return next(d for d in data.values() if d["kind"] == kind.value)


def attrs(g: Any, ref: str) -> dict[str, Any]:
    return g.graph.nodes[node_id(g, ref)]


def tier_zero(g: Any) -> set[str]:
    """Tier-zero nodes by ARN where they have one."""
    return {g.graph.nodes[n].get("arn") or n for n in g.tier_zero}


def rules(findings: list[Any]) -> list[str]:
    return [f.source_finding_id for f in findings]


# ── primitive table ──


class TestPrimitiveTable:
    def test_template_ids_unique_and_reset_targets_known(self):
        data = az.load_primitives()
        roles = data["directory_roles"]
        ids = [r["template_id"] for r in roles.values()]
        assert len(ids) == len(set(ids))
        for target in data["password_reset"]["targets"]:
            assert target in roles

    def test_arm_rules_parse_and_cite_sources(self):
        data = az.load_primitives()
        for row in data["arm_rules"]:
            rule = az._ArmRule.parse(row)
            assert rule.source.startswith("https://")
            assert rule.actions or rule.data_actions

    def test_privileged_tables_of_collector_untouched(self):
        """The module adds its own role table; the collector's privileged set stays as it was."""
        from cloudg.inventory.azure_entra_base import PRIVILEGED_DIRECTORY_ROLES

        assert GROUPS_ADMIN not in PRIVILEGED_DIRECTORY_ROLES
        assert len(PRIVILEGED_DIRECTORY_ROLES) == 14


# ── Entra edges ──


class TestEntraEdges:
    def test_membership(self):
        g = derive(user(1, "alice"), group(2, "devs", (1,)))
        assert has(g, pref(1), pref(2), K.MEMBER_OF, "AZ-MEMBER-OF")
        assert not has(g, pref(2), pref(1), K.MEMBER_OF)

    def test_owner_can_add_credential_and_app_runs_as_sp(self):
        a = app(10, "deployer", sp=11, owners=(1,))
        g = derive(user(1, "alice"), a, sp(11, "deployer"))
        assert has(g, pref(1), a.arn, K.CAN_ADD_CREDENTIAL, "A6")
        assert has(g, a.arn, pref(11), K.RUNS_AS, "A7")
        assert not has(g, pref(1), pref(11), K.CAN_ADD_CREDENTIAL)

    def test_group_owner_can_add_member(self):
        grp = group(3, "ops")
        grp.metadata.setdefault("relations", []).append(owner_rel(1))
        g = derive(user(1, "alice"), grp)
        assert has(g, pref(1), pref(3), K.CAN_ADD_MEMBER, "A14")

    def test_app_admin_reaches_tenant_apps_not_first_party(self):
        g = derive(
            user(1, "alice", role_rel(APP_ADMIN)),
            dir_role(APP_ADMIN),
            sp(11, "deployer"),
            sp(12, "Office", microsoft_first_party=True),
            app(10, "deployer", sp=11),
        )
        assert has(g, pref(1), pref(11), K.CAN_ADD_CREDENTIAL, "A5")
        assert has(g, pref(1), f"entra:application/{pid(10)}", K.CAN_ADD_CREDENTIAL, "A5")
        assert not has(g, pref(1), pref(12), K.CAN_ADD_CREDENTIAL)

    def test_object_scoped_app_admin_reaches_that_object_only(self):
        g = derive(
            user(1, "alice", role_rel(APP_ADMIN, scope=f"/{pid(11)}")),
            dir_role(APP_ADMIN),
            sp(11, "deployer"),
            sp(13, "other"),
        )
        assert has(g, pref(1), pref(11), K.CAN_ADD_CREDENTIAL, "A5")
        assert not has(g, pref(1), pref(13), K.CAN_ADD_CREDENTIAL)
        assert not attrs(g, pref(1)).get("privileged")  # scoped role: not an admin

    def test_groups_admin_skips_role_assignable_and_dynamic_groups(self):
        g = derive(
            user(1, "alice", role_rel(GROUPS_ADMIN)),
            dir_role(GROUPS_ADMIN),
            group(2, "devs"),
            group(3, "tier0", role_assignable=True),
            group(4, "dyn", dynamic=True),
        )
        assert has(g, pref(1), pref(2), K.CAN_ADD_MEMBER, "A15")
        assert not has(g, pref(1), pref(3), K.CAN_ADD_MEMBER)
        assert not has(g, pref(1), pref(4), K.CAN_ADD_MEMBER)

    def test_global_admin_edges_and_tier_zero(self):
        g = derive(tenant(), user(1, "ga", role_rel(GA)), dir_role(GA))
        t = f"entra:tenant/{TENANT}"
        assert has(g, pref(1), t, K.ADMIN_TO, "A1")
        assert has(g, pref(1), t, K.CAN_GRANT_ROLE, "A1")
        assert has(g, pref(1), az.ROOT_SCOPE_NODE, K.CAN_ELEVATE, "A2")
        assert {pref(1), t, az.ROOT_SCOPE_NODE, f"entra:directoryRole/{GA}"} <= tier_zero(g)

    def test_privileged_role_admin_grants_roles(self):
        g = derive(tenant(), user(1, "pra", role_rel(PRA)), dir_role(PRA))
        assert has(g, pref(1), f"entra:tenant/{TENANT}", K.CAN_GRANT_ROLE, "A3")
        assert not has(g, pref(1), az.ROOT_SCOPE_NODE, K.CAN_ELEVATE)
        assert pref(1) in tier_zero(g)

    def test_eligible_role_is_marked_and_not_tier_zero_holder(self):
        g = derive(tenant(), user(1, "pra", role_rel(PRA, eligible=True)), dir_role(PRA))
        e = edge(g, pref(1), f"entra:tenant/{TENANT}", K.CAN_GRANT_ROLE)
        assert e["pim_eligible"] is True
        assert pref(1) not in tier_zero(g)
        assert f"entra:directoryRole/{PRA}" in tier_zero(g)

    def test_members_of_tier_zero_group_are_tier_zero(self):
        grp = group(2, "admins", (1,), role_assignable=True)
        grp.metadata["relations"].append(role_rel(GA))
        g = derive(tenant(), user(1, "alice"), grp, dir_role(GA))
        assert {pref(1), pref(2)} <= tier_zero(g)

    def test_graph_app_roles(self):
        g = derive(
            tenant(),
            sp(20, "automation"),
            sp(21, "writer"),
            sp(22, "target"),
            graph_sp((20, "RoleManagement.ReadWrite.Directory"), (21, "Application.ReadWrite.All")),
        )
        assert has(g, pref(20), f"entra:tenant/{TENANT}", K.CAN_GRANT_ROLE, "A9")
        assert pref(20) in tier_zero(g)
        assert has(g, pref(21), pref(22), K.CAN_ADD_CREDENTIAL, "A11")
        assert pref(21) not in tier_zero(g) and attrs(g, pref(21))["privileged"]
        assert not has(g, pref(21), pref(999), K.CAN_ADD_CREDENTIAL)  # first party

    def test_delegated_grants_are_not_app_roles(self):
        client = sp(20, "client")
        client.metadata["relations"] = [
            rel(
                pref(999),
                EdgeType.GRANTS_ACCESS,
                delegated=True,
                role="RoleManagement.ReadWrite.Directory",
            )
        ]
        g = derive(tenant(), client, graph_sp())
        assert pref(20) not in tier_zero(g)


class TestPasswordReset:
    def _graph(self) -> Any:
        role_group = group(40, "ra", (34,), role_assignable=True)
        return derive(
            user(30, "helpdesk", role_rel(HELPDESK)),
            user(31, "plain"),
            user(32, "pwadmin", role_rel(PASSWORD_ADMIN)),
            user(33, "ga", role_rel(GA)),
            user(34, "ra-member"),
            user(35, "authadmin", role_rel(AUTH_ADMIN)),
            user(36, "paa", role_rel(PAA)),
            role_group,
            *(dir_role(r) for r in (HELPDESK, PASSWORD_ADMIN, GA, AUTH_ADMIN, PAA)),
        )

    def test_helpdesk_follows_the_matrix(self):
        g = self._graph()
        assert has(g, pref(30), pref(31), K.CAN_RESET_PASSWORD, "A16")
        assert has(g, pref(30), pref(32), K.CAN_RESET_PASSWORD)
        assert not has(g, pref(30), pref(33), K.CAN_RESET_PASSWORD)  # Global Administrator
        assert not has(g, pref(30), pref(35), K.CAN_RESET_PASSWORD)  # Authentication Admin
        assert not has(g, pref(30), pref(34), K.CAN_RESET_PASSWORD)  # role-assignable member

    def test_paa_resets_admins_only(self):
        g = self._graph()
        assert has(g, pref(36), pref(33), K.CAN_RESET_PASSWORD)
        assert has(g, pref(36), pref(34), K.CAN_RESET_PASSWORD)
        assert not has(g, pref(36), pref(31), K.CAN_RESET_PASSWORD)  # tenant control covers it
        assert not has(g, pref(36), pref(36), K.CAN_RESET_PASSWORD)


# ── Azure RBAC ──


class TestRbac:
    def test_owner_at_subscription(self):
        ident = uami("id-deploy", 50)
        storage = resource(
            f"{RG}/providers/Microsoft.Storage/storageAccounts/st1",
            "microsoft.storage/storageaccounts",
            AssetType.BLOB_STORAGE,
        )
        g = derive(subscription(SUB), user(1, "alice", rbac_rel(S, "Owner")), ident, storage)
        assert has(g, pref(1), S, K.CAN_GRANT_ROLE, "A21")
        assert has(g, pref(1), S, K.ADMIN_TO, "AZ-OWNER")
        assert has(g, pref(1), ident.arn, K.ADMIN_TO, "A21")
        assert not has(g, pref(1), storage.arn, K.ADMIN_TO)  # bears no identity
        assert attrs(g, pref(1))["privileged"]
        assert pref(1) not in tier_zero(g)  # subscription, not a management group

    def test_reader_gives_nothing(self):
        g = derive(subscription(SUB), user(1, "alice", rbac_rel(S, "Reader")), uami("id", 50))
        assert g.graph.out_degree(node_id(g, pref(1))) == 0
        assert not attrs(g, pref(1)).get("privileged")

    def test_owner_at_management_group_is_tier_zero_and_inherits(self):
        mg_ref = "/providers/Microsoft.Management/managementGroups/platform"
        ident = uami("id-deploy", 50)
        other = CloudAsset(
            arn=f"/subscriptions/{SUB2}/resourceGroups/x/providers/"
            "Microsoft.ManagedIdentity/userAssignedIdentities/elsewhere",
            name="elsewhere",
            asset_type=AssetType.SERVICE_PRINCIPAL,
            provider=CloudProvider.AZURE,
            region="westeurope",
            metadata={"resource_type": "microsoft.managedidentity/userassignedidentities"},
        )
        g = derive(
            mg(TENANT, root=True),
            mg("platform", parent=TENANT),
            subscription(SUB, "platform"),
            subscription(SUB2, TENANT),
            user(1, "alice", rbac_rel(mg_ref, "User Access Administrator")),
            ident,
            other,
        )
        assert pref(1) in tier_zero(g)
        assert has(g, pref(1), ident.arn, K.ADMIN_TO)
        assert not has(g, pref(1), other.arn, K.ADMIN_TO)  # SUB2 is not below "platform"
        root_mg = node_id(g, f"/providers/Microsoft.Management/managementGroups/{TENANT}")
        assert root_mg in g.tier_zero

    def test_root_management_group_covers_every_subscription(self):
        root_ref = f"/providers/Microsoft.Management/managementGroups/{TENANT}"
        ident = uami("id", 50)
        g = derive(mg(TENANT, root=True), user(1, "alice", rbac_rel(root_ref, "Owner")), ident)
        assert has(g, pref(1), ident.arn, K.ADMIN_TO)

    def test_contributor_at_management_group_is_not_tier_zero(self):
        mg_ref = "/providers/Microsoft.Management/managementGroups/platform"
        g = derive(mg("platform"), user(1, "alice", rbac_rel(mg_ref, "Contributor")))
        assert pref(1) not in tier_zero(g)
        assert not has(g, pref(1), node_id(g, mg_ref), K.CAN_GRANT_ROLE)

    def test_vm_contributor_controls_vms_with_identity_only(self):
        with_id = vm("web", principal=60)
        without = vm("batch")
        g = derive(
            user(1, "op", rbac_rel(RG, "Virtual Machine Contributor")),
            with_id,
            without,
        )
        assert has(g, pref(1), with_id.arn, K.CAN_CONTROL_WORKLOAD, "A22")
        assert not has(g, pref(1), without.arn, K.CAN_CONTROL_WORKLOAD)
        assert not attrs(g, pref(1)).get("privileged")

    def test_workload_runs_as_user_assigned_identity(self):
        ident = uami("id-app", 50)
        w = vm("web", uamis=(ident.arn,))
        g = derive(ident, w)
        assert has(g, w.arn, ident.arn, K.RUNS_AS, "AZ-MI-USER")

    def test_custom_role_matched_on_actions(self):
        guid = "c0000000-0000-0000-0000-000000000001"
        writer = role_definition(guid, "rbac-writer", ["Microsoft.Authorization/roleAssignments/*"])
        contributor = role_definition(
            ROLE_IDS["Contributor"],
            "Contributor",
            ["*"],
            not_actions=["Microsoft.Authorization/*/Write", "Microsoft.Authorization/*/Delete"],
        )
        g = derive(
            subscription(SUB),
            writer,
            contributor,
            user(1, "alice", rbac_rel(S, guid)),
            user(2, "bob", rbac_rel(S, "Contributor")),
        )
        assert has(g, pref(1), S, K.CAN_GRANT_ROLE, "A21")
        assert not has(g, pref(2), S, K.CAN_GRANT_ROLE)
        assert has(g, pref(2), S, K.ADMIN_TO, "AZ-OWNER")

    def test_condition_and_eligibility(self):
        g = derive(
            subscription(SUB),
            user(1, "a", rbac_rel(S, "Owner", condition="@Resource[x] == 'y'")),
            user(2, "b", rbac_rel(S, "Owner", eligible=True)),
        )
        assert edge(g, pref(1), S, K.CAN_GRANT_ROLE)["confidence"] == CONFIDENCE_CONDITIONAL
        assert edge(g, pref(2), S, K.CAN_GRANT_ROLE)["pim_eligible"] is True

    def test_active_grant_wins_over_eligible_copy(self):
        g = derive(
            subscription(SUB),
            user(
                1,
                "a",
                rbac_rel(S, "User Access Administrator", eligible=True),
                rbac_rel(S, "Owner"),
            ),
        )
        assert edge(g, pref(1), S, K.CAN_GRANT_ROLE)["pim_eligible"] is False

    def test_data_plane_grants_are_skipped(self):
        cosmos = resource(
            f"{RG}/providers/Microsoft.DocumentDB/databaseAccounts/db",
            "microsoft.documentdb/databaseaccounts",
            AssetType.BLOB_STORAGE,
            rel(
                pref(1),
                EdgeType.GRANTS_ACCESS,
                reverse=True,
                role_definition_id=ROLE_IDS["Owner"],
                data_plane=True,
            ),
        )
        g = derive(user(1, "alice"), cosmos)
        assert g.graph.out_degree(node_id(g, pref(1))) == 0

    def test_deny_assignment_marks_possibly_denied(self):
        deny = CloudAsset(
            arn=f"{S}/providers/Microsoft.Authorization/denyAssignments/d1",
            name="d1",
            asset_type=AssetType.IAM_POLICY,
            provider=CloudProvider.AZURE,
            region="global",
            metadata={
                "guardrail_kind": "azure-deny-assignment",
                "scope": S,
                "denied_actions": ["*"],
                "applies_to_everyone": True,
                "excluded_principals": [pid(2)],
            },
        )
        g = derive(
            subscription(SUB),
            deny,
            user(1, "a", rbac_rel(S, "Owner")),
            user(2, "b", rbac_rel(S, "Owner")),
        )
        assert edge(g, pref(1), S, K.CAN_GRANT_ROLE)["possibly_denied"] is True
        assert edge(g, pref(2), S, K.CAN_GRANT_ROLE)["possibly_denied"] is False


class TestKeyVault:
    def test_vault_contributor_on_access_policy_vault(self):
        legacy, modern = vault("kv-old", False), vault("kv-new", True)
        g = derive(user(1, "op", rbac_rel(RG, "Key Vault Contributor")), legacy, modern)
        assert has(g, pref(1), legacy.arn, K.CAN_READ_SECRETS, "A29")
        assert not has(g, pref(1), modern.arn, K.CAN_READ_SECRETS)

    def test_secrets_officer_on_rbac_vault(self):
        legacy, modern = vault("kv-old", False), vault("kv-new", True)
        g = derive(user(1, "app", rbac_rel(RG, "Key Vault Secrets Officer")), legacy, modern)
        assert has(g, pref(1), modern.arn, K.CAN_READ_SECRETS, "AZ-KV-DATA")
        assert not has(g, pref(1), legacy.arn, K.CAN_READ_SECRETS)

    def test_access_policy_entry(self):
        reader = rel(pref(1), EdgeType.GRANTS_ACCESS, reverse=True, secrets=["Get", "List"])
        keys_only = rel(pref(2), EdgeType.GRANTS_ACCESS, reverse=True, keys=["Get"])
        kv = vault("kv", False, reader, keys_only)
        g = derive(user(1, "a"), user(2, "b"), kv)
        assert has(g, pref(1), kv.arn, K.CAN_READ_SECRETS, "AZ-KV-POLICY")
        assert not has(g, pref(2), kv.arn, K.CAN_READ_SECRETS)


class TestFederation:
    def test_app_and_uami_federated_credentials(self):
        a = app(10, "deployer", sp=11)
        a.metadata["federated_credentials"] = [
            {
                "name": "gha",
                "issuer": "https://token.actions.githubusercontent.com",
                "subject": "repo:contoso/infra:pull_request",
            }
        ]
        ident = uami("id", 50)
        fic = resource(
            f"{ident.arn}/federatedIdentityCredentials/aks",
            "microsoft.managedidentity/userassignedidentities/federatedidentitycredentials",
            AssetType.IDENTITY_PROVIDER,
            issuer="https://issuer.example/x",
            subject="system:serviceaccount:ns:sa",
        )
        g = derive(a, sp(11, "deployer"), ident, fic)
        gh = "oidc:token.actions.githubusercontent.com|sub:repo:contoso/infra:pull_request"
        assert has(g, gh, a.arn, K.CAN_FEDERATE, "A31")
        assert attrs(g, gh)["broad_subject"] and attrs(g, gh)["shared_issuer"]
        other = "oidc:issuer.example/x|sub:system:serviceaccount:ns:sa"
        assert has(g, other, ident.arn, K.CAN_FEDERATE)
        assert not attrs(g, other)["broad_subject"]

    def test_fic_write_on_uami(self):
        ident = uami("id", 50)
        g = derive(ident, user(1, "op", rbac_rel(RG, "Managed Identity Contributor")))
        assert has(g, pref(1), ident.arn, K.CAN_ADD_CREDENTIAL, "A30")


# ── findings ──


def _privileged_app_world(owner_is_admin: bool = False) -> list[CloudAsset]:
    owner = user(1, "alice", role_rel(GA)) if owner_is_admin else user(1, "alice")
    return [
        tenant(),
        owner,
        dir_role(GA),
        app(10, "automation", sp=11, owners=(1,)),
        sp(11, "automation"),
        graph_sp((11, "RoleManagement.ReadWrite.Directory")),
    ]


class TestFindings:
    def test_301_and_302_owned_privileged_sp(self):
        g = derive(*_privileged_app_world())
        out = az.findings(g, [])
        f301 = [f for f in out if f.source_finding_id == "CLOUDG-IAM-301"]
        f302 = [f for f in out if f.source_finding_id == "CLOUDG-IAM-302"]
        assert len(f301) == 1 and f301[0].resource_arn == pref(11)
        assert f301[0].severity == Severity.CRITICAL  # tier zero SP
        assert len(f302) == 1 and "alice" in f302[0].description
        assert all(f.source_tool == IDENTITY_SOURCE_TOOL for f in out)

    def test_302_not_raised_for_admin_owner(self):
        out = az.findings(derive(*_privileged_app_world(owner_is_admin=True)), [])
        assert "CLOUDG-IAM-301" in rules(out)
        assert "CLOUDG-IAM-302" not in rules(out)

    def test_302_object_scoped_app_admin(self):
        world = _privileged_app_world()
        world.append(user(5, "helper", role_rel(APP_ADMIN, scope=f"/{pid(11)}")))
        world.append(dir_role(APP_ADMIN))
        out = [f for f in az.findings(derive(*world), []) if f.source_finding_id.endswith("302")]
        assert any("helper" in f.description for f in out)

    def test_no_findings_for_unprivileged_app(self):
        g = derive(user(1, "alice"), app(10, "tool", sp=11, owners=(1,)), sp(11, "tool"))
        assert az.findings(g, []) == []

    def test_303_external_app(self):
        vendor = sp(20, "Vendor", external_application=True)
        g = derive(tenant(), vendor, graph_sp((20, "Application.ReadWrite.All")))
        out = [f for f in az.findings(g, []) if f.source_finding_id == "CLOUDG-IAM-303"]
        assert len(out) == 1 and out[0].severity == Severity.HIGH
        home = sp(21, "Internal")
        g2 = derive(tenant(), home, graph_sp((21, "Application.ReadWrite.All")))
        assert "CLOUDG-IAM-303" not in rules(az.findings(g2, []))

    def test_304_broad_federated_credential(self):
        world = _privileged_app_world()
        world[3].metadata["federated_credentials"] = [
            {"issuer": "https://token.actions.githubusercontent.com", "subject": "repo:c/i:*"}
        ]
        out = [f for f in az.findings(derive(*world), []) if f.source_finding_id.endswith("304")]
        assert len(out) == 1 and out[0].severity == Severity.HIGH

    def test_304_pinned_subject_is_fine(self):
        world = _privileged_app_world()
        world[3].metadata["federated_credentials"] = [
            {
                "issuer": "https://token.actions.githubusercontent.com",
                "subject": "repo:c/i:environment:prod",
            }
        ]
        assert "CLOUDG-IAM-304" not in rules(az.findings(derive(*world), []))

    def test_305_admin_identity_on_controllable_vm(self):
        ident = uami("id-admin", 50, rbac_rel(S, "Owner"))
        w = vm("web", uamis=(ident.arn,))
        g = derive(
            subscription(SUB),
            ident,
            w,
            user(1, "op", rbac_rel(RG, "Virtual Machine Contributor")),
        )
        out = [f for f in az.findings(g, []) if f.source_finding_id == "CLOUDG-IAM-305"]
        assert len(out) == 1 and out[0].resource_arn == w.arn and "op" in out[0].description

    def test_305_system_identity_counts_too(self):
        w = vm("web", rbac_rel(S, "Owner"), principal=60)
        g = derive(subscription(SUB), w, user(1, "op", rbac_rel(RG, "Virtual Machine Contributor")))
        assert "CLOUDG-IAM-305" in rules(az.findings(g, []))

    def test_305_not_raised_for_plain_identity(self):
        ident = uami("id-reader", 50, rbac_rel(S, "Reader"))
        w = vm("web", uamis=(ident.arn,))
        g = derive(ident, w, user(1, "op", rbac_rel(RG, "Virtual Machine Contributor")))
        assert "CLOUDG-IAM-305" not in rules(az.findings(g, []))

    def test_306_access_policy_vault(self):
        kv = vault("kv", False)
        g = derive(kv, user(1, "op", rbac_rel(RG, "Key Vault Contributor")))
        out = [f for f in az.findings(g, []) if f.source_finding_id == "CLOUDG-IAM-306"]
        assert len(out) == 1 and out[0].severity == Severity.MEDIUM
        g2 = derive(kv, subscription(SUB), user(1, "boss", rbac_rel(S, "Owner")))
        assert "CLOUDG-IAM-306" not in rules(az.findings(g2, []))

    def test_307_eligible_tier_zero(self):
        g = derive(tenant(), user(1, "a", role_rel(GA, eligible=True)), dir_role(GA))
        out = az.findings(g, [])
        assert rules(out) == ["CLOUDG-IAM-307"] and out[0].severity == Severity.INFO
        g2 = derive(tenant(), user(1, "a", role_rel(GA)), dir_role(GA))
        assert "CLOUDG-IAM-307" not in rules(az.findings(g2, []))


# ── contract ──


def _big_world() -> list[CloudAsset]:
    ident = uami("id-admin", 50, rbac_rel(S, "Owner"))
    return [
        *_privileged_app_world(),
        subscription(SUB),
        ident,
        vm("web", uamis=(ident.arn,)),
        vault("kv", False),
        user(
            2,
            "op",
            rbac_rel(RG, "Virtual Machine Contributor"),
            rbac_rel(RG, "Key Vault Contributor"),
        ),
        user(3, "pra", role_rel(PRA, eligible=True)),
        dir_role(PRA),
    ]


class TestContract:
    def test_deterministic(self):
        world = _big_world()
        a, b = derive(*world), derive(*reversed(world))
        assert a.to_json() == b.to_json()
        fa, fb = az.findings(a, []), az.findings(b, [])
        assert [f.id for f in fa] == [f.id for f in fb]
        assert [(f.source_finding_id, f.id) for f in fa] == sorted(
            (f.source_finding_id, f.id) for f in fa
        )
        assert {"CLOUDG-IAM-301", "CLOUDG-IAM-305", "CLOUDG-IAM-306", "CLOUDG-IAM-307"} <= set(
            rules(fa)
        )

    def test_inputs_not_mutated(self):
        world = _big_world()
        before = [copy.deepcopy(a.model_dump()) for a in world]
        az.findings(az.derive(world, []), world)
        assert [a.model_dump() for a in world] == before

    def test_other_providers_ignored(self):
        aws = CloudAsset(
            arn="arn:aws:iam::1:role/x",
            name="x",
            asset_type=AssetType.IAM_ROLE,
            provider=CloudProvider.AWS,
            region="global",
        )
        g = az.derive([aws], [])
        assert g.graph.number_of_nodes() == 0 and az.findings(g, []) == []

    def test_reads_edges_when_relations_absent(self):
        """An inventory loaded without relations still yields edges from NetworkEdges."""
        from cloudg.schema.models import NetworkEdge

        alice, devs = user(1, "alice"), group(2, "devs")
        devs.metadata.pop("relations", None)
        e = NetworkEdge(source_id=devs.id, target_id=alice.id, edge_type=EdgeType.CONTAINS)
        g = az.derive([alice, devs], [e])
        assert has(g, pref(1), pref(2), K.MEMBER_OF)


# ── real collector output ──


def test_on_collected_entra_and_rbac():
    """Entra (Graph fakes) plus an RBAC Owner grant through the real collectors."""
    import asyncio

    from cloudg.inventory.azure_deep import AzureDeepInventoryCollector
    from cloudg.inventory.azure_entra import discover_entra
    from cloudg.inventory.linker import RelationshipLinker
    from cloudg.inventory.mapper import deduplicate
    from tests import test_azure_entra as te
    from tests.azure_fakes import FakeArm, TypedFakeGraph

    rows = {
        "authorizationresources": [
            {
                "id": f"/subscriptions/{te.SUB}/providers/Microsoft.Authorization/"
                "roleAssignments/r1",
                "type": "microsoft.authorization/roleassignments",
                "subscriptionId": te.SUB,
                "roleDefinitionId": "/providers/Microsoft.Authorization/roleDefinitions/"
                + ROLE_IDS["Owner"],
                "roleName": "Owner",
                "principalId": te.ALICE,
                "principalType": "User",
                "scope": f"/subscriptions/{te.SUB}",
                "properties": {},
            }
        ],
    }
    collector = AzureDeepInventoryCollector(
        object(), te.SUB, graph_client_factory=lambda c: TypedFakeGraph(rows)
    )
    sub_assets = asyncio.run(collector.collect())
    entra_assets = discover_entra(object(), lambda cred: FakeArm(te._routes()))
    merged, _ = deduplicate(entra_assets + sub_assets, [])
    edges = RelationshipLinker(merged).link()
    snapshot = [copy.deepcopy(a.metadata) for a in merged]

    g = az.derive(merged, edges)
    alice, app_sp = f"entra:principal/{te.ALICE}", f"entra:principal/{te.APP_SP}"
    app_obj = f"entra:application/{te.APP_OBJ}"
    alice_n = node_id(g, alice)
    assert has(g, alice_n, node_id(g, f"/subscriptions/{te.SUB}"), K.CAN_GRANT_ROLE, "A21")
    assert has(g, alice_n, node_id(g, app_obj), K.CAN_ADD_CREDENTIAL, "A6")
    assert has(g, node_id(g, app_obj), node_id(g, app_sp), K.RUNS_AS)
    assert app_sp in tier_zero(g)  # RoleManagement.ReadWrite.Directory
    ga_edge = edge(g, alice_n, node_id(g, f"entra:directoryRole/{te.GA_ROLE}"), K.MEMBER_OF)
    assert ga_edge["pim_eligible"] is True
    out = rules(az.findings(g, merged))
    assert "CLOUDG-IAM-301" in out and "CLOUDG-IAM-307" in out
    assert [a.metadata for a in merged] == snapshot


@pytest.mark.parametrize("rule", sorted(az.RULES))
def test_rule_ids_in_namespace(rule):
    assert rule.startswith("CLOUDG-IAM-3")
