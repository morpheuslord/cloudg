"""Characterization tests for Entra service principals and directory role assignments.

They pin what ``EntraCollector.service_principals`` and the directory role
mapping produce, both through ``discover_entra`` and by driving one listing
at a time against a fake Microsoft Graph.
"""

from __future__ import annotations

import pytest

import cloudg.inventory.azure_entra as entra_mod
from cloudg.coverage import CollectionCoverage, ServiceStatus
from cloudg.inventory.azure_entra import (
    MICROSOFT_GRAPH_APP_ID,
    PRIVILEGED_DIRECTORY_ROLES,
    PRIVILEGED_GRAPH_ROLES,
    EntraCollector,
    discover_entra,
)
from cloudg.inventory.azure_graph.families import TaskRecorder
from cloudg.schema.models import AssetType, CloudAsset, EdgeType
from tests.azure_fakes import FakeArm
from tests.test_azure_entra import (
    ADMINS,
    ALICE,
    APP_ID,
    APP_OBJ,
    APP_SP,
    EXT_SP,
    GA_ROLE,
    GRAPH_SP,
    MI_SP,
    READER_ROLE,
    TENANT,
    _routes,
)

V1 = "/v1.0"
MS_TENANT = "f8cdef31-a31e-4b4a-93e4-5f571e91255a"
UNKNOWN = "b2220000-0000-0000-0000-00000000dead"


def _collector(routes: dict, *, tenant: str | None = TENANT, forbidden=None) -> EntraCollector:
    collector = EntraCollector(FakeArm(routes, forbidden=forbidden), TaskRecorder())
    collector.tenant = tenant
    return collector


def _principal(assets: dict[str, CloudAsset], oid: str) -> CloudAsset:
    return assets[f"entra:principal/{oid}"]


def _rels(asset: CloudAsset, edge: EdgeType) -> list[dict]:
    return [r for r in asset.metadata.get("relations", []) if r["edge"] == edge.value]


def test_re_exported_names_stay_importable():
    """Names other modules import from ``azure_entra`` still resolve there."""
    assert MICROSOFT_GRAPH_APP_ID == "00000003-0000-0000-c000-000000000000"
    assert GA_ROLE in PRIVILEGED_DIRECTORY_ROLES
    assert "rolemanagement.readwrite.directory" in PRIVILEGED_GRAPH_ROLES
    assert callable(entra_mod.default_msgraph_client_factory)
    assert entra_mod.__all__ == ["EntraCollector", "discover_entra"]


class TestServicePrincipals:
    def test_metadata_of_each_kind(self):
        collector = _collector(_routes())
        assert collector.service_principals() == 3  # the managed identity is not counted
        assets = collector.assets
        own = _principal(assets, APP_SP)
        assert own.asset_type == AssetType.SERVICE_PRINCIPAL
        assert own.name == "deployer"
        assert own.metadata["principal_type"] == "ServicePrincipal"
        assert own.metadata["app_id"] == APP_ID
        assert own.metadata["app_owner_tenant_id"] == TENANT
        assert own.metadata["external_application"] is False
        assert own.metadata["microsoft_first_party"] is False
        assert own.metadata["aliases"] == [f"azure-client-id:{APP_ID}"]
        assert own.metadata["collected_via"] == "microsoft-graph"
        assert own.metadata["tenant_id"] == TENANT
        graph = _principal(assets, GRAPH_SP)
        assert graph.metadata["microsoft_first_party"] is True
        assert graph.metadata["external_application"] is True
        assert _principal(assets, EXT_SP).metadata["external_application"] is True
        assert f"entra:principal/{MI_SP}" not in assets

    def test_lookup_tables_include_managed_identities(self):
        collector = _collector(_routes())
        collector.service_principals()
        assert collector._sp_by_app == {
            APP_ID: APP_SP,
            MICROSOFT_GRAPH_APP_ID: GRAPH_SP,
            "mi-app": MI_SP,
            "ext-app": EXT_SP,
        }
        assert collector._sp_names[MI_SP] == "id-web"
        assert collector._app_roles[GRAPH_SP] == {
            "9e3f62cf-ca93-4989-b6ce-bf83c28f9fe8": "RoleManagement.ReadWrite.Directory"
        }
        assert collector._app_roles[MI_SP] == {}

    def test_app_registration_links_to_its_own_service_principal(self):
        collector = _collector(_routes())
        collector.applications()
        collector.service_principals()
        app = collector.assets[f"entra:application/{APP_OBJ}"]
        assert _rels(app, EdgeType.MANAGES) == [
            {
                "target": f"entra:principal/{APP_SP}",
                "edge": EdgeType.MANAGES.value,
                "relationship": "OWNED_BY",
                "description": "service principal of this app",
            }
        ]

    def test_app_without_service_principal_gets_no_link(self):
        routes = _routes()
        routes[f"{V1}/servicePrincipals"] = [
            sp for sp in routes[f"{V1}/servicePrincipals"] if sp["id"] != APP_SP
        ]
        collector = _collector(routes)
        collector.applications()
        collector.service_principals()
        assert _rels(collector.assets[f"entra:application/{APP_OBJ}"], EdgeType.MANAGES) == []

    def test_unknown_tenant_never_flags_external(self):
        collector = _collector(_routes(), tenant=None)
        collector.service_principals()
        assert _principal(collector.assets, EXT_SP).metadata["external_application"] is False
        assert "tenant_id" in _principal(collector.assets, EXT_SP).metadata

    def test_odd_rows(self):
        routes = {
            f"{V1}/servicePrincipals": [
                {"displayName": "no id at all", "appId": "x"},
                {"id": "", "appId": "y"},
                {
                    "id": "C3330000-0000-0000-0000-0000000000AA",
                    "appOwnerOrganizationId": MS_TENANT.upper(),
                    "appRoles": None,
                    "servicePrincipalType": None,
                },
                {"id": "c3330000-0000-0000-0000-0000000000bb", "appId": "Only-App"},
            ]
        }
        collector = _collector(routes)
        assert collector.service_principals() == 2
        bare = _principal(collector.assets, "c3330000-0000-0000-0000-0000000000aa")
        assert bare.name == bare.arn  # no display name and no app id
        assert bare.metadata["microsoft_first_party"] is True
        assert "aliases" not in bare.metadata
        assert "app_id" not in bare.metadata  # empty values are dropped
        named = _principal(collector.assets, "c3330000-0000-0000-0000-0000000000bb")
        assert named.name == "only-app"
        assert named.metadata["aliases"] == ["azure-client-id:only-app"]

    def test_empty_listing(self):
        collector = _collector({f"{V1}/servicePrincipals": []})
        assert collector.service_principals() == 0
        assert collector.assets == {}

    def test_listing_failure_is_reported_by_task(self):
        collector = _collector(_routes(), forbidden={"/serviceprincipals"})
        collector._task("entra_service_principals", collector.service_principals)
        status, count, error = collector.rec.records["entra_service_principals"]
        assert status == "FAILED" and count == 0
        assert error.startswith("Graph permission missing")

    def test_coverage_count_through_discover(self):
        cov = CollectionCoverage(provider="azure")
        discover_entra(object(), lambda cred: FakeArm(_routes()), coverage=cov)
        record = {s.service: s for s in cov.services}["entra_service_principals"]
        assert record.status == ServiceStatus.SUCCESS and record.asset_count == 3


def _role_routes(assignments: list[dict], definitions: list[dict] | None = None) -> dict:
    routes = _routes()
    if definitions is not None:
        routes[f"{V1}/roleManagement/directory/roleDefinitions"] = definitions
    routes[f"{V1}/roleManagement/directory/roleAssignments"] = assignments
    return routes


class TestDirectoryRoleAssignments:
    def _mapped(self, routes: dict, *, tenant: str | None = TENANT) -> EntraCollector:
        collector = _collector(routes, tenant=tenant)
        collector.users()
        collector.groups()
        collector.service_principals()
        collector.directory_roles()
        return collector

    def test_group_and_user_and_service_principal_relationships(self):
        rows = [
            {"principalId": ADMINS, "roleDefinitionId": READER_ROLE, "directoryScopeId": "/"},
            {"principalId": ALICE, "roleDefinitionId": GA_ROLE, "directoryScopeId": "/"},
            {"principalId": APP_SP, "roleDefinitionId": READER_ROLE},
        ]
        collector = self._mapped(_role_routes(rows))
        kinds = {
            oid: _rels(_principal(collector.assets, oid), EdgeType.IAM_POLICY_ATTACHMENT)[0]
            for oid in (ADMINS, ALICE, APP_SP)
        }
        assert kinds[ADMINS]["relationship"] == "GROUP_HAS_POLICY"
        assert kinds[ALICE]["relationship"] == "USER_HAS_POLICY"
        assert kinds[APP_SP]["relationship"] == "ROLE_HAS_POLICY"
        assert kinds[ALICE] == {
            "target": f"entra:directoryRole/{GA_ROLE}",
            "edge": EdgeType.IAM_POLICY_ATTACHMENT.value,
            "relationship": "USER_HAS_POLICY",
            "description": "directory role Global Administrator",
            "properties": {"directory_scope": "/"},
        }
        grant = _rels(_principal(collector.assets, ALICE), EdgeType.GRANTS_ACCESS)[0]
        assert grant == {
            "target": f"entra:tenant/{TENANT}",
            "edge": EdgeType.GRANTS_ACCESS.value,
            "relationship": "POLICY_ALLOWS_ACTION",
            "description": "Global Administrator (directory role)",
            "properties": {
                "role": "Global Administrator",
                "privileged": True,
                "directory_scope": "/",
            },
        }
        reader = _rels(_principal(collector.assets, ADMINS), EdgeType.GRANTS_ACCESS)[0]
        assert "privileged" not in reader["properties"]

    def test_role_assets(self):
        collector = self._mapped(_role_routes([], None))
        collector._role_assignments(
            collector._role_defs,
            [{"principalId": ALICE, "roleDefinitionId": GA_ROLE}],
            eligible=False,
        )
        role = collector.assets[f"entra:directoryRole/{GA_ROLE}"]
        assert role.asset_type == AssetType.IAM_POLICY
        assert role.name == "Global Administrator"
        assert role.metadata["directory_role"] is True
        assert role.metadata["privileged"] is True
        assert role.metadata["built_in"] is True
        assert role.metadata["actions"] == ["microsoft.directory/*/allTasks"]

    def test_unlisted_principal_becomes_a_placeholder(self):
        rows = [{"principalId": UNKNOWN.upper(), "roleDefinitionId": GA_ROLE.upper()}]
        collector = self._mapped(_role_routes(rows))
        placeholder = _principal(collector.assets, UNKNOWN)
        assert placeholder.asset_type == AssetType.SERVICE_PRINCIPAL
        assert placeholder.name == f"Entra principal {UNKNOWN}"
        assert placeholder.metadata["placeholder"] is True
        assert placeholder.metadata["discovered_via"] == "entra-principal-reference"
        assert placeholder.metadata["principal_id"] == UNKNOWN
        attach = _rels(placeholder, EdgeType.IAM_POLICY_ATTACHMENT)
        assert attach[0]["relationship"] == "ROLE_HAS_POLICY"
        assert len(_rels(placeholder, EdgeType.GRANTS_ACCESS)) == 1

    def test_repeated_placeholder_rows_merge_their_relations(self):
        rows = [
            {"principalId": UNKNOWN, "roleDefinitionId": GA_ROLE},
            {"principalId": UNKNOWN, "roleDefinitionId": READER_ROLE},
        ]
        collector = self._mapped(_role_routes(rows))
        placeholder = _principal(collector.assets, UNKNOWN)
        targets = [r["target"] for r in _rels(placeholder, EdgeType.IAM_POLICY_ATTACHMENT)]
        assert targets == [
            f"entra:directoryRole/{GA_ROLE}",
            f"entra:directoryRole/{READER_ROLE}",
        ]

    def test_rows_without_role_or_principal_are_skipped(self):
        rows = [
            {"principalId": ALICE},
            {"roleDefinitionId": GA_ROLE},
            {"principalId": "", "roleDefinitionId": ""},
            {"principalId": None, "roleDefinitionId": None},
        ]
        collector = self._mapped(_role_routes(rows))
        assert not any(a.startswith("entra:directoryRole/") for a in collector.assets)
        assert collector.directory_roles() == 4

    def test_unknown_definition_falls_back_to_its_id(self):
        rows = [{"principalId": ALICE, "roleDefinitionId": GA_ROLE}]
        collector = self._mapped(_role_routes(rows, definitions=[]))
        role = collector.assets[f"entra:directoryRole/{GA_ROLE}"]
        assert role.name == GA_ROLE
        assert role.metadata["privileged"] is True  # the id is the template id
        grant = _rels(_principal(collector.assets, ALICE), EdgeType.GRANTS_ACCESS)[0]
        assert grant["description"] == f"{GA_ROLE} (directory role)"
        assert grant["properties"]["privileged"] is True

    def test_unknown_tenant_drops_only_the_tenant_grant(self):
        rows = [{"principalId": UNKNOWN, "roleDefinitionId": GA_ROLE}]
        collector = self._mapped(_role_routes(rows), tenant=None)
        placeholder = _principal(collector.assets, UNKNOWN)
        assert _rels(placeholder, EdgeType.GRANTS_ACCESS) == []
        assert len(_rels(placeholder, EdgeType.IAM_POLICY_ATTACHMENT)) == 1

    def test_pim_without_role_definitions_still_maps(self):
        collector = _collector(_routes(), forbidden={"/roledefinitions"})
        collector.users()
        collector._task("entra_directory_roles", collector.directory_roles)
        assert collector.pim_eligibility() == 1
        attach = _rels(_principal(collector.assets, ALICE), EdgeType.IAM_POLICY_ATTACHMENT)[0]
        assert attach["properties"]["eligible"] is True
        assert attach["description"] == f"directory role {GA_ROLE}"

    @pytest.mark.parametrize("eligible, expected", [(True, True), (False, None)])
    def test_eligible_flag(self, eligible, expected):
        collector = _collector(_routes())
        collector.users()
        collector._role_assignments(
            {}, [{"principalId": ALICE, "roleDefinitionId": READER_ROLE}], eligible=eligible
        )
        for rel_ in _principal(collector.assets, ALICE).metadata["relations"]:
            assert rel_.get("properties", {}).get("eligible") is expected
