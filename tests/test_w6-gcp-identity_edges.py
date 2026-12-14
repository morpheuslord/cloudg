"""GCP identity layer: derived edges (cloudg.identity.gcp.derive).

The fixture runs the real GCP extractors and ``apply_iam_policies`` over
small CAI-shaped records, so the tests exercise the asset shapes the
collectors produce rather than hand-made metadata.
"""

from __future__ import annotations

import copy
from typing import Any

import pytest

from cloudg.identity import gcp
from cloudg.identity._gcp_catalogue import load_catalogue
from cloudg.identity._gcp_inventory import deny_permission, member_aliases
from cloudg.identity.model import CONFIDENCE_CONDITIONAL, CONFIDENCE_DEFINITE, IdentityEdgeKind
from cloudg.inventory.aws_services._base import rel
from cloudg.inventory.gcp_relations import GCPContext, extract
from cloudg.inventory.gcp_relations.iam import apply_iam_policies
from cloudg.inventory.gcp_relations.names import sa_ref
from cloudg.schema.models import AssetType, CloudAsset, CloudProvider, EdgeType, NetworkEdge

ORG = "organizations/1"
FOLDER = "folders/10"
CRM = "//cloudresourcemanager.googleapis.com/"
A, A_NUM = "proj-a", "111"
B, B_NUM = "proj-b", "222"
APP = "app@proj-a.iam.gserviceaccount.com"
ADMIN = "admin@proj-a.iam.gserviceaccount.com"
DEFAULT = "111-compute@developer.gserviceaccount.com"
OTHER = "other@proj-b.iam.gserviceaccount.com"
POOL = "projects/222/locations/global/workloadIdentityPools/gh"
PROVIDER = f"//iam.googleapis.com/{POOL}/providers/github"
CLUSTER = "//container.googleapis.com/projects/proj-a/locations/us-central1/clusters/"


def asset(
    gcp_type: str,
    name: str,
    data: dict[str, Any],
    atype: AssetType,
    *,
    project: tuple[str, str] | None = (A, A_NUM),
    folders: tuple[str, ...] = (FOLDER,),
    org: str | None = ORG,
    relations: list[dict[str, Any]] | None = None,
    exposed: bool = False,
) -> CloudAsset:
    """A CloudAsset shaped like the GCP collector's output for one CAI record."""
    pid, num = project or (None, None)
    out = extract(
        GCPContext(name=name, asset_type=gcp_type, data=data, project_id=pid, project_number=num)
    )
    md: dict[str, Any] = {
        "gcp_asset_type": gcp_type,
        "project_id": pid,
        "project_number": num,
        "folders": list(folders),
        "organization": org,
    }
    md.update({k: v for k, v in out.metadata.items() if v is not None})
    rels = list(out.relations) + list(relations or [])
    if rels:
        md["relations"] = rels
    if out.aliases:
        md["aliases"] = list(out.aliases)
    return CloudAsset(
        arn=name,
        name=name.rsplit("/", 1)[-1],
        asset_type=atype,
        provider=CloudProvider.GCP,
        region="global",
        account_id=pid,
        metadata=md,
        is_internet_exposed=exposed,
    )


def sa(email: str, project: tuple[str, str] = (A, A_NUM), **kw: Any) -> CloudAsset:
    name = f"//iam.googleapis.com/projects/{project[0]}/serviceAccounts/{email}"
    data = {"email": email, "projectId": project[0]}
    return asset(
        "iam.googleapis.com/ServiceAccount",
        name,
        data,
        AssetType.SERVICE_PRINCIPAL,
        project=project,
        **kw,
    )


def runs_as(email: str) -> list[dict[str, Any]]:
    return [rel(sa_ref(email), EdgeType.ASSUMES_ROLE, "RUNS_ON")]


def binding(resource: str, role: str, *members: str, condition: str | None = None) -> dict:
    b: dict[str, Any] = {"role": role, "members": list(members)}
    if condition:
        b["condition"] = {"title": condition}
    return {"resource": resource, "policy": {"bindings": [b]}}


def hierarchy() -> list[CloudAsset]:
    return [
        asset(
            "cloudresourcemanager.googleapis.com/Organization",
            f"{CRM}{ORG}",
            {},
            AssetType.ORGANIZATION,
            project=None,
            folders=(),
            org=None,
        ),
        asset(
            "cloudresourcemanager.googleapis.com/Folder",
            f"{CRM}{FOLDER}",
            {"name": FOLDER, "parent": ORG},
            AssetType.ORG_UNIT,
            project=None,
            folders=(),
        ),
        asset(
            "cloudresourcemanager.googleapis.com/Project",
            f"{CRM}projects/{A_NUM}",
            {"projectNumber": A_NUM, "projectId": A, "parent": FOLDER},
            AssetType.CLOUD_ACCOUNT,
        ),
        asset(
            "cloudresourcemanager.googleapis.com/Project",
            f"{CRM}projects/{B_NUM}",
            {"projectNumber": B_NUM, "projectId": B, "parent": ORG},
            AssetType.CLOUD_ACCOUNT,
            project=(B, B_NUM),
            folders=(),
        ),
    ]


def workloads() -> list[CloudAsset]:
    vm = "//compute.googleapis.com/projects/proj-a/zones/us-central1-a/instances/vm1"
    run = "//run.googleapis.com/projects/proj-a/locations/us-central1/services/web"
    return [
        asset(
            "compute.googleapis.com/Instance",
            vm,
            {},
            AssetType.GCE_INSTANCE,
            relations=runs_as(DEFAULT),
            exposed=True,
        ),
        asset(
            "run.googleapis.com/Service",
            run,
            {"template": {"serviceAccount": APP}},
            AssetType.CONTAINER_SERVICE,
        ),
    ]


def gke() -> list[CloudAsset]:
    out = []
    for cluster in ("c1", "c2"):
        base = f"{CLUSTER}{cluster}/k8s/namespaces/web"
        meta = {"metadata": {"namespace": "web", "name": "app"}}
        out.append(
            asset(
                "k8s.io/ServiceAccount",
                f"{base}/serviceaccounts/app",
                meta,
                AssetType.K8S_SERVICE_ACCOUNT,
            )
        )
        pod = {"metadata": {"namespace": "web"}, "spec": {"serviceAccountName": "app"}}
        out.append(asset("k8s.io/Pod", f"{base}/pods/p-{cluster}", pod, AssetType.K8S_WORKLOAD))
    return out


def extras() -> list[CloudAsset]:
    key = f"//iam.googleapis.com/projects/proj-a/serviceAccounts/{ADMIN}/keys/k1"
    deny = "//iam.googleapis.com/policies/cloudresourcemanager.googleapis.com%2Fprojects%2F111/denypolicies/d1"
    deny_rule = {
        "denyRule": {
            "deniedPrincipals": ["principal://goog/subject/blocked@example.com"],
            "deniedPermissions": ["iam.googleapis.com/serviceAccounts.getAccessToken"],
        }
    }
    oidc = {"issuerUri": "https://token.actions.githubusercontent.com"}
    return [
        asset(
            "iam.googleapis.com/ServiceAccountKey",
            key,
            {"keyType": "USER_MANAGED"},
            AssetType.ACCESS_KEY,
        ),
        asset("iam.googleapis.com/PolicyV2", deny, {"rules": [deny_rule]}, AssetType.IAM_POLICY),
        asset(
            "iam.googleapis.com/WorkloadIdentityPoolProvider",
            PROVIDER,
            {"oidc": oidc},
            AssetType.IDENTITY_PROVIDER,
            project=(B, B_NUM),
            folders=(),
        ),
    ]


PROJECT_A = f"{CRM}projects/{A}"


def policies() -> list[dict[str, Any]]:
    app_sa = f"//iam.googleapis.com/projects/{A}/serviceAccounts/{APP}"
    other_sa = f"//iam.googleapis.com/projects/{B}/serviceAccounts/{OTHER}"
    return [
        binding(PROJECT_A, "roles/iam.serviceAccountTokenCreator", "user:dev@example.com"),
        binding(PROJECT_A, "roles/iam.serviceAccountTokenCreator", "user:blocked@example.com"),
        binding(
            PROJECT_A,
            "roles/iam.serviceAccountTokenCreator",
            "user:cond@example.com",
            condition="business hours",
        ),
        binding(PROJECT_A, "roles/iam.serviceAccountOpenIdTokenCreator", "user:ci@example.com"),
        binding(PROJECT_A, "roles/iam.serviceAccountUser", "user:deployer@example.com"),
        binding(PROJECT_A, "roles/run.developer", "user:deployer@example.com"),
        binding(PROJECT_A, "roles/resourcemanager.projectIamAdmin", "user:sec@example.com"),
        binding(PROJECT_A, "roles/editor", f"serviceAccount:{DEFAULT}"),
        binding(PROJECT_A, "roles/owner", f"serviceAccount:{ADMIN}"),
        binding(PROJECT_A, "roles/compute.instanceAdmin.v1", "user:ops@example.com"),
        binding(f"{CRM}{FOLDER}", "roles/iam.serviceAccountKeyAdmin", "group:keys@example.com"),
        binding(f"{CRM}{ORG}", "roles/owner", "user:root@example.com"),
        binding(app_sa, "roles/iam.serviceAccountUser", "allUsers"),
        binding(
            app_sa, "roles/iam.workloadIdentityUser", "serviceAccount:proj-a.svc.id.goog[web/app]"
        ),
        binding(
            other_sa,
            "roles/iam.workloadIdentityUser",
            f"principalSet://iam.googleapis.com/{POOL}/attribute.repository/acme/app",
        ),
    ]


def world() -> tuple[list[CloudAsset], list[NetworkEdge]]:
    assets = [
        *hierarchy(),
        sa(APP),
        sa(ADMIN),
        sa(DEFAULT),
        sa(OTHER, project=(B, B_NUM), folders=()),
        *workloads(),
        *gke(),
        *extras(),
    ]
    assets += apply_iam_policies(assets, policies())
    return assets, []


@pytest.fixture(scope="module")
def derived():
    assets, edges = world()
    return assets, gcp.derive(assets, edges)


def ids(assets: list[CloudAsset]) -> dict[str, str]:
    """name / member / email -> asset id."""
    out: dict[str, str] = {}
    for a in assets:
        md = a.metadata
        for key in (md.get("member"), md.get("email"), a.arn):
            if key:
                out.setdefault(key, a.id)
    return out


def edges_of(graph, kind: IdentityEdgeKind, src: str | None = None, dst: str | None = None):
    return [
        (u, v, d)
        for u, v, d in graph.edges(kind)
        if (src is None or u == src) and (dst is None or v == dst)
    ]


# ---------------------------------------------------------------------------
# Catalogue
# ---------------------------------------------------------------------------


def test_catalogue_loads_roles_and_groups():
    cat = load_catalogue()
    assert "iam.serviceAccounts.getAccessToken" in cat.roles["roles/iam.serviceAccountTokenCreator"]
    assert "cloudg:owner" in cat.roles["roles/owner"]
    assert "iam.serviceAccounts.actAs" in cat.roles["roles/owner"]
    assert "cloudg:owner" not in cat.roles["roles/editor"]
    assert {"token.actions.githubusercontent.com"} <= cat.shared_issuers
    assert {p.id for p in cat.for_target("scope")} == {"G14", "G23"}


def test_every_primitive_has_a_source_and_known_kind():
    for prim in load_catalogue().primitives:
        assert prim.source.startswith("https://"), prim.id
        assert prim.kind in IdentityEdgeKind
        assert prim.permissions


def test_primitive_needs_all_of_and_one_of_any_of():
    g6 = next(p for p in load_catalogue().primitives if p.id == "G6")
    assert g6.matches(frozenset({"iam.serviceAccounts.actAs", "compute.instances.create"}))
    assert not g6.matches(frozenset({"compute.instances.create"}))
    assert not g6.matches(frozenset({"iam.serviceAccounts.actAs"}))


# ---------------------------------------------------------------------------
# Impersonation, inherited from the project to every service account
# ---------------------------------------------------------------------------


def test_project_token_creator_reaches_every_sa_in_project(derived):
    assets, graph = derived
    n = ids(assets)
    dev = n["user:dev@example.com"]
    targets = {v for _, v, _ in edges_of(graph, IdentityEdgeKind.CAN_IMPERSONATE, src=dev)}
    assert targets == {n[APP], n[ADMIN], n[DEFAULT]}
    _, _, data = edges_of(graph, IdentityEdgeKind.CAN_IMPERSONATE, dev, n[APP])[0]
    assert data["primitive_id"] == "G1"
    assert data["confidence"] == CONFIDENCE_DEFINITE
    assert data["evidence"]["inherited"] is True
    assert data["evidence"]["token_kind"] == "access"


def test_project_grant_does_not_reach_other_projects(derived):
    assets, graph = derived
    n = ids(assets)
    assert not edges_of(
        graph, IdentityEdgeKind.CAN_IMPERSONATE, n["user:dev@example.com"], n[OTHER]
    )


def test_open_id_token_creator_is_conditional_id_token_only(derived):
    assets, graph = derived
    n = ids(assets)
    edges = edges_of(graph, IdentityEdgeKind.CAN_IMPERSONATE, n["user:ci@example.com"], n[APP])
    assert len(edges) == 1
    data = edges[0][2]
    assert data["primitive_id"] == "G4"
    assert data["confidence"] == CONFIDENCE_CONDITIONAL
    assert data["evidence"]["token_kind"] == "id_token"
    assert "ID tokens only" in data["description"]


def test_conditional_binding_gives_conditional_edge(derived):
    assets, graph = derived
    n = ids(assets)
    data = edges_of(graph, IdentityEdgeKind.CAN_IMPERSONATE, n["user:cond@example.com"], n[APP])
    assert data and data[0][2]["confidence"] == CONFIDENCE_CONDITIONAL


def test_deny_policy_marks_possibly_denied(derived):
    assets, graph = derived
    n = ids(assets)
    blocked = edges_of(graph, IdentityEdgeKind.CAN_IMPERSONATE, n["user:blocked@example.com"])
    free = edges_of(graph, IdentityEdgeKind.CAN_IMPERSONATE, n["user:dev@example.com"])
    assert blocked and all(d["possibly_denied"] for _, _, d in blocked)
    assert free and not any(d["possibly_denied"] for _, _, d in free)


def test_folder_key_admin_reaches_sas_below_folder_only(derived):
    assets, graph = derived
    n = ids(assets)
    keys = n["group:keys@example.com"]
    targets = {v for _, v, _ in edges_of(graph, IdentityEdgeKind.CAN_CREATE_KEY, src=keys)}
    assert targets == {n[APP], n[ADMIN], n[DEFAULT]}
    assert not edges_of(graph, IdentityEdgeKind.CAN_IMPERSONATE, src=keys)


# ---------------------------------------------------------------------------
# Deploy-as and workload control
# ---------------------------------------------------------------------------


def test_act_as_plus_run_developer_can_deploy_as_and_control(derived):
    assets, graph = derived
    n = ids(assets)
    dep = n["user:deployer@example.com"]
    deploy = {v for _, v, _ in edges_of(graph, IdentityEdgeKind.CAN_DEPLOY_AS, src=dep)}
    assert deploy == {n[APP], n[ADMIN], n[DEFAULT]}
    run = n["//run.googleapis.com/projects/proj-a/locations/us-central1/services/web"]
    control = edges_of(graph, IdentityEdgeKind.CAN_CONTROL_WORKLOAD, dep, run)
    assert control and control[0][2]["primitive_id"] == "G9U"


def test_instance_admin_without_act_as_controls_vm_but_cannot_deploy(derived):
    assets, graph = derived
    n = ids(assets)
    ops = n["user:ops@example.com"]
    vm = n["//compute.googleapis.com/projects/proj-a/zones/us-central1-a/instances/vm1"]
    assert edges_of(graph, IdentityEdgeKind.CAN_CONTROL_WORKLOAD, ops, vm)
    assert not edges_of(graph, IdentityEdgeKind.CAN_DEPLOY_AS, src=ops)


def test_runs_as_edges_for_workloads(derived):
    assets, graph = derived
    n = ids(assets)
    vm = n["//compute.googleapis.com/projects/proj-a/zones/us-central1-a/instances/vm1"]
    assert edges_of(graph, IdentityEdgeKind.RUNS_AS, vm, n[DEFAULT])
    run = n["//run.googleapis.com/projects/proj-a/locations/us-central1/services/web"]
    assert [v for _, v, _ in edges_of(graph, IdentityEdgeKind.RUNS_AS, src=run)] == [n[APP]]
    pods = [a.id for a in assets if "/pods/" in (a.arn or "")]
    ksas = {a.id for a in assets if a.asset_type == AssetType.K8S_SERVICE_ACCOUNT}
    for pod in pods:
        (edge,) = edges_of(graph, IdentityEdgeKind.RUNS_AS, src=pod)
        assert edge[1] in ksas and edge[2]["primitive_id"] == "G26"


# ---------------------------------------------------------------------------
# Scopes, tier zero
# ---------------------------------------------------------------------------


def test_project_iam_admin_can_grant_role_on_project(derived):
    assets, graph = derived
    n = ids(assets)
    edges = edges_of(graph, IdentityEdgeKind.CAN_GRANT_ROLE, src=n["user:sec@example.com"])
    assert [(v, d["primitive_id"]) for _, v, d in edges] == [(n[f"{CRM}projects/{A_NUM}"], "G14")]


def test_owner_is_admin_to_scope(derived):
    assets, graph = derived
    n = ids(assets)
    edges = edges_of(graph, IdentityEdgeKind.ADMIN_TO, src=n[ADMIN])
    assert [v for _, v, _ in edges] == [n[f"{CRM}projects/{A_NUM}"]]


def test_tier_zero_org_and_org_owner_only(derived):
    assets, graph = derived
    n = ids(assets)
    assert n[f"{CRM}{ORG}"] in graph.tier_zero
    assert n["user:root@example.com"] in graph.tier_zero
    assert n[ADMIN] not in graph.tier_zero  # project owner, not organization


def test_org_editor_service_account_is_tier_zero():
    assets, _ = world()
    assets += apply_iam_policies(
        assets, [binding(f"{CRM}{ORG}", "roles/editor", f"serviceAccount:{OTHER}")]
    )
    graph = gcp.derive(assets, [])
    assert ids(assets)[OTHER] in graph.tier_zero


def test_org_editor_user_is_not_tier_zero():
    assets, _ = world()
    assets += apply_iam_policies(
        assets, [binding(f"{CRM}{ORG}", "roles/editor", "user:ed@example.com")]
    )
    graph = gcp.derive(assets, [])
    assert ids(assets)["user:ed@example.com"] not in graph.tier_zero


# ---------------------------------------------------------------------------
# Public members, federation, GKE
# ---------------------------------------------------------------------------


def test_public_member_grant_is_a_public_node(derived):
    _, graph = derived
    node = graph.graph.nodes["gcp-public:allUsers"]
    assert node["public"] is True
    assert node["gcp_grants"][0]["role"] == "roles/iam.serviceAccountUser"


def test_wif_shared_issuer_without_condition_federates(derived):
    assets, graph = derived
    edges = edges_of(graph, IdentityEdgeKind.CAN_FEDERATE)
    assert len(edges) == 1
    src, dst, data = edges[0]
    assert src == "oidc:token.actions.githubusercontent.com"
    assert data["primitive_id"] == "G25"
    assert data["evidence"]["shared_issuer"] is True
    assert graph.graph.nodes[src]["shared_issuer"] is True
    principal = graph.graph.nodes[dst]
    assert principal["member"].startswith("principalSet://")
    assert edges_of(graph, IdentityEdgeKind.CAN_IMPERSONATE, dst, ids(assets)[OTHER])


def test_wif_with_attribute_condition_is_conditional():
    assets, _ = world()
    for a in assets:
        if a.arn == PROVIDER:
            a.metadata["attribute_condition"] = "assertion.repository_owner_id == '42'"
    ((_, _, data),) = edges_of(gcp.derive(assets, []), IdentityEdgeKind.CAN_FEDERATE)
    assert data["primitive_id"] == "WIF"
    assert data["confidence"] == CONFIDENCE_CONDITIONAL


def test_gke_identity_sameness_shares_grant_across_clusters(derived):
    assets, graph = derived
    n = ids(assets)
    ksas = sorted(a.id for a in assets if a.asset_type == AssetType.K8S_SERVICE_ACCOUNT)
    assert len(ksas) == 2
    for ksa in ksas:
        assert edges_of(graph, IdentityEdgeKind.CAN_IMPERSONATE, ksa, n[APP])
    vias = [
        d["evidence"].get("via")
        for k in ksas
        for _, _, d in edges_of(graph, IdentityEdgeKind.CAN_IMPERSONATE, k, n[APP])
    ]
    assert sum(1 for v in vias if v) == 1


# ---------------------------------------------------------------------------
# Custom roles, groups, PAM
# ---------------------------------------------------------------------------


def test_collected_custom_role_permissions_are_used():
    assets, _ = world()
    role = "//iam.googleapis.com/projects/proj-a/roles/minter"
    assets.append(
        asset(
            "iam.googleapis.com/Role",
            role,
            {"includedPermissions": ["iam.serviceAccounts.signJwt", "x.y.z"]},
            AssetType.IAM_ROLE,
        )
    )
    assets += apply_iam_policies(
        assets, [binding(PROJECT_A, "projects/proj-a/roles/minter", "user:minter@example.com")]
    )
    graph = gcp.derive(assets, [])
    n = ids(assets)
    edges = edges_of(graph, IdentityEdgeKind.CAN_IMPERSONATE, n["user:minter@example.com"])
    assert {d["primitive_id"] for _, _, d in edges} == {"G2"}


def test_uncollected_custom_role_yields_nothing():
    assets, _ = world()
    assets += apply_iam_policies(
        assets, [binding(PROJECT_A, "projects/proj-a/roles/unknown", "user:minter@example.com")]
    )
    graph = gcp.derive(assets, [])
    n = ids(assets)
    assert not list(graph.graph.out_edges(n["user:minter@example.com"]))


def test_role_updater_can_grow_custom_role():
    assets, _ = world()
    role = "//iam.googleapis.com/projects/proj-a/roles/minter"
    assets.append(
        asset(
            "iam.googleapis.com/Role",
            role,
            {"includedPermissions": ["iam.roles.update"]},
            AssetType.IAM_ROLE,
        )
    )
    assets += apply_iam_policies(
        assets, [binding(PROJECT_A, "projects/proj-a/roles/minter", "user:grow@example.com")]
    )
    graph = gcp.derive(assets, [])
    n = ids(assets)
    edges = edges_of(graph, IdentityEdgeKind.CAN_GRANT_ROLE, n["user:grow@example.com"])
    assert {d["primitive_id"] for _, _, d in edges} == {"G13"}


def _group_world(deny_group: bool) -> tuple[list[CloudAsset], Any]:
    assets, _ = world()
    assets.append(
        asset(
            "cloudidentity.googleapis.com/Group",
            "//cloudidentity.googleapis.com/groups/g1",
            {
                "groupKey": {"id": "eng@example.com"},
                "memberships": [{"preferredMemberKey": {"id": "dev@example.com"}, "type": "USER"}],
            },
            AssetType.IDENTITY_GROUP,
        )
    )
    if deny_group:
        rule = {
            "denyRule": {
                "deniedPrincipals": ["principalSet://goog/group/eng@example.com"],
                "deniedPermissions": ["iam.googleapis.com/serviceAccounts.*"],
            }
        }
        assets.append(
            asset(
                "iam.googleapis.com/PolicyV2",
                "//iam.googleapis.com/policies/cloudresourcemanager.googleapis.com%2Ffolders"
                "%2F10/denypolicies/d2",
                {"rules": [rule]},
                AssetType.IAM_POLICY,
            )
        )
    return assets, gcp.derive(assets, [])


def test_group_membership_edge():
    assets, graph = _group_world(deny_group=False)
    n = ids(assets)
    dev = n["user:dev@example.com"]
    assert edges_of(graph, IdentityEdgeKind.MEMBER_OF, dev, n["eng@example.com"])
    assert not any(
        d["possibly_denied"] for _, _, d in edges_of(graph, IdentityEdgeKind.CAN_IMPERSONATE, dev)
    )


def test_deny_rule_naming_a_group_applies_to_members_below_folder():
    assets, graph = _group_world(deny_group=True)
    dev = ids(assets)["user:dev@example.com"]
    edges = edges_of(graph, IdentityEdgeKind.CAN_IMPERSONATE, dev)
    assert edges and all(d["possibly_denied"] for _, _, d in edges)


def test_pam_eligible_owner_is_flagged_eligible():
    assets, _ = world()
    assets.append(
        asset(
            "privilegedaccessmanager.googleapis.com/Entitlement",
            "//privilegedaccessmanager.googleapis.com/projects/proj-a/locations/global/entitlements/e",
            {
                "eligibleUsers": [{"principals": ["user:dev@example.com"]}],
                "privilegedAccess": {
                    "gcpIamAccess": {
                        "resource": PROJECT_A,
                        "roleBindings": [{"role": "roles/owner"}],
                    }
                },
            },
            AssetType.PERMISSION_SET,
        )
    )
    graph = gcp.derive(assets, [])
    n = ids(assets)
    ((_, _, data),) = edges_of(graph, IdentityEdgeKind.ADMIN_TO, n["user:dev@example.com"])
    assert data["pim_eligible"] is True
    assert data["confidence"] == CONFIDENCE_CONDITIONAL


# ---------------------------------------------------------------------------
# Contract: no mutation, deterministic, non-GCP ignored
# ---------------------------------------------------------------------------


def test_derive_does_not_mutate_assets():
    assets, edges = world()
    before = [copy.deepcopy(a.model_dump()) for a in assets]
    gcp.derive(assets, edges)
    assert [a.model_dump() for a in assets] == before


def test_derive_is_deterministic_and_order_independent():
    assets, edges = world()
    one = gcp.derive(assets, edges).to_json()
    assert gcp.derive(assets, edges).to_json() == one
    assert gcp.derive(list(reversed(assets)), edges).to_json() == one


def test_non_gcp_and_empty_inputs():
    aws = CloudAsset(
        arn="arn:aws:iam::1:role/r",
        name="r",
        asset_type=AssetType.IAM_ROLE,
        provider=CloudProvider.AWS,
    )
    graph = gcp.derive([aws], [])
    assert graph.graph.number_of_edges() == 0
    assert gcp.derive([], []).to_json() == {"nodes": [], "edges": [], "tier_zero": []}


def test_grant_from_network_edge():
    assets, _ = world()
    n = ids(assets)
    edge = NetworkEdge(
        source_id=n["user:dev@example.com"],
        target_id=n[OTHER],
        edge_type=EdgeType.GRANTS_ACCESS,
        properties={"role": "roles/iam.serviceAccountTokenCreator"},
    )
    graph = gcp.derive(assets, [edge])
    assert edges_of(graph, IdentityEdgeKind.CAN_IMPERSONATE, n["user:dev@example.com"], n[OTHER])


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("deny", "allow"),
    [
        ("iam.googleapis.com/serviceAccounts.getAccessToken", "iam.serviceAccounts.getAccessToken"),
        (
            "cloudresourcemanager.googleapis.com/projects.setIamPolicy",
            "resourcemanager.projects.setIamPolicy",
        ),
        ("iam.serviceAccounts.actAs", "iam.serviceAccounts.actAs"),
    ],
)
def test_deny_permission_spelling(deny, allow):
    assert deny_permission(deny) == allow


def test_member_aliases_include_domain_and_groups():
    aliases = member_aliases("user:a@example.com", ["group:g@example.com"])
    assert aliases == {"user:a@example.com", "group:g@example.com", "domain:example.com"}
    assert member_aliases("allUsers") == {"allUsers"}
