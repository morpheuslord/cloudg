"""Small AWS, Azure and GCP inventories for the integration tests.

Each estate is shaped like collector output, so the provider derivers see
what a real ``cloudg map`` or ``cloudg run`` gives them. Asset ids are
fixed, so files written from them are byte-for-byte reproducible (apart
from the ``detected_at`` stamp findings carry).

The AWS estate is the compat estate (a web tier behind an ALB, a bastion,
a database reachable from the app tier, an IAM graph) plus IAM principals
with policy documents: a developer who can pass an administrator role to a
new Lambda function, an administrator role, and a role any AWS principal
can assume. The Azure estate has a user who owns an application whose
service principal holds Global Administrator. The GCP estate has a user
with Token Creator on a project holding an Owner service account.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from cloudg.inventory.aws_services._base import rel
from cloudg.inventory.azure_entra_base import entra_asset
from cloudg.inventory.gcp_relations import GCPContext, extract
from cloudg.inventory.gcp_relations.iam import apply_iam_policies
from cloudg.schema.models import AssetType, CloudAsset, CloudProvider, EdgeType, NetworkEdge
from cloudg.schema.versioning import OUTPUT_SCHEMA
from tests.compat._fixtures import COLLECTED_AT, estate_assets, estate_edges

ACCT = "111111111111"
ADMIN_POLICY = "arn:aws:iam::aws:policy/AdministratorAccess"


# ── AWS ──


def _doc(*statements: dict[str, Any]) -> dict[str, Any]:
    return {"Version": "2012-10-17", "Statement": list(statements)}


def _bundle(statements: tuple[dict[str, Any], ...] = (), attached: tuple[str, ...] = ()) -> dict:
    inline = [{"name": "inline", "document": _doc(*statements)}] if statements else []
    return {
        "inline": inline,
        "attached": [{"arn": a, "name": a.rsplit("/", 1)[-1]} for a in attached],
        "boundary": None,
    }


def _iam(aid: str, kind: str, asset_type: AssetType, **metadata: Any) -> CloudAsset:
    return CloudAsset(
        id=aid,
        arn=f"arn:aws:iam::{ACCT}:{kind}/{aid}",
        name=aid,
        asset_type=asset_type,
        provider=CloudProvider.AWS,
        region="global",
        account_id=ACCT,
        metadata=metadata,
        collected_at=COLLECTED_AT,
    )


def aws_identity_assets() -> list[CloudAsset]:
    """A developer who can escalate, an admin role and an open role."""
    developer = _iam(
        "developer",
        "user",
        AssetType.IAM_USER,
        groups=[],
        iam_policy_documents=_bundle(
            (
                {"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"},
                {"Effect": "Allow", "Action": "lambda:CreateFunction", "Resource": "*"},
                {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": "*"},
            )
        ),
    )
    lambda_trust = _doc(
        {
            "Effect": "Allow",
            "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    )
    admin = _iam(
        "admin-role",
        "role",
        AssetType.IAM_ROLE,
        assume_role_policy=lambda_trust,
        iam_policy_documents=_bundle(attached=(ADMIN_POLICY,)),
    )
    open_trust = _doc({"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"})
    open_role = _iam(
        "open-role",
        "role",
        AssetType.IAM_ROLE,
        assume_role_policy=open_trust,
        iam_policy_documents=_bundle(),
    )
    return [developer, admin, open_role]


def aws_estate() -> tuple[list[CloudAsset], list[NetworkEdge]]:
    return estate_assets() + aws_identity_assets(), estate_edges()


# ── Azure ──

TENANT = "dddd0000-0000-0000-0000-000000000000"
GLOBAL_ADMIN = "62e90394-69f5-4237-9190-012177145e10"


def _pid(n: int) -> str:
    return f"a0000000-0000-0000-0000-{n:012d}"


def _pref(n: int) -> str:
    return f"entra:principal/{_pid(n)}"


def _fixed(asset: CloudAsset, aid: str) -> CloudAsset:
    return asset.model_copy(update={"id": aid, "collected_at": COLLECTED_AT})


def azure_estate() -> tuple[list[CloudAsset], list[NetworkEdge]]:
    """A user who owns an app whose service principal is Global Administrator."""
    role_md = {"directory_role": True, "role_template_id": GLOBAL_ADMIN, "built_in": True}
    role = entra_asset(
        f"entra:directoryRole/{GLOBAL_ADMIN}",
        "Global Administrator",
        AssetType.IAM_POLICY,
        TENANT,
        role_md,
    )
    holds = rel(
        f"entra:directoryRole/{GLOBAL_ADMIN}",
        EdgeType.IAM_POLICY_ATTACHMENT,
        "USER_HAS_POLICY",
        directory_scope="/",
    )
    user = entra_asset(
        _pref(1),
        "alice",
        AssetType.IDENTITY_USER,
        TENANT,
        {"principal_id": _pid(1), "principal_type": "User"},
    )
    sp = entra_asset(
        _pref(2),
        "deploy-sp",
        AssetType.SERVICE_PRINCIPAL,
        TENANT,
        {"principal_id": _pid(2), "app_id": "app-2"},
        [holds],
    )
    owner = rel(_pref(1), EdgeType.MANAGES, "OWNED_BY", reverse=True, description="owner")
    app = entra_asset(
        f"entra:application/{_pid(3)}",
        "deploy-app",
        AssetType.APP_REGISTRATION,
        TENANT,
        {"object_id": _pid(3), "app_id": "app-2"},
        [owner, rel(_pref(2), EdgeType.MANAGES, "OWNED_BY")],
    )
    tenant = entra_asset(f"entra:tenant/{TENANT}", "Contoso", AssetType.ORGANIZATION, TENANT, {})
    assets = [_fixed(a, f"az-{i}") for i, a in enumerate((tenant, role, user, sp, app), start=1)]
    return assets, []


# ── GCP ──

CRM = "//cloudresourcemanager.googleapis.com/"
ORG = "organizations/1"
PROJECT, PROJECT_NUM = "proj-a", "111"
OWNER_SA = "owner@proj-a.iam.gserviceaccount.com"
APP_SA = "app@proj-a.iam.gserviceaccount.com"


def _gcp(gcp_type: str, name: str, data: dict[str, Any], atype: AssetType, **kw: Any) -> CloudAsset:
    project = kw.get("project", (PROJECT, PROJECT_NUM))
    pid, num = project or (None, None)
    out = extract(
        GCPContext(name=name, asset_type=gcp_type, data=data, project_id=pid, project_number=num)
    )
    md: dict[str, Any] = {
        "gcp_asset_type": gcp_type,
        "project_id": pid,
        "project_number": num,
        "folders": [],
        "organization": kw.get("org", ORG),
    }
    md.update({k: v for k, v in out.metadata.items() if v is not None})
    if out.relations:
        md["relations"] = list(out.relations)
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
    )


def _service_account(email: str) -> CloudAsset:
    name = f"//iam.googleapis.com/projects/{PROJECT}/serviceAccounts/{email}"
    data = {"email": email, "projectId": PROJECT}
    return _gcp("iam.googleapis.com/ServiceAccount", name, data, AssetType.SERVICE_PRINCIPAL)


def _binding(resource: str, role: str, *members: str) -> dict[str, Any]:
    return {"resource": resource, "policy": {"bindings": [{"role": role, "members": [*members]}]}}


def gcp_estate() -> tuple[list[CloudAsset], list[NetworkEdge]]:
    """A user with Token Creator on a project whose service account is Owner."""
    assets = [
        _gcp(
            "cloudresourcemanager.googleapis.com/Organization",
            f"{CRM}{ORG}",
            {},
            AssetType.ORGANIZATION,
            project=None,
            org=None,
        ),
        _gcp(
            "cloudresourcemanager.googleapis.com/Project",
            f"{CRM}projects/{PROJECT_NUM}",
            {"projectNumber": PROJECT_NUM, "projectId": PROJECT, "parent": ORG},
            AssetType.CLOUD_ACCOUNT,
        ),
        _service_account(OWNER_SA),
        _service_account(APP_SA),
    ]
    project = f"{CRM}projects/{PROJECT}"
    policies = [
        _binding(project, "roles/owner", f"serviceAccount:{OWNER_SA}"),
        _binding(project, "roles/iam.serviceAccountTokenCreator", "user:dev@example.com"),
    ]
    assets += apply_iam_policies(assets, policies)
    return [_fixed(a, f"gcp-{i}") for i, a in enumerate(assets, start=1)], []


# ── Files ──


def write_inventory(
    directory: Path, assets: list[CloudAsset], edges: list[NetworkEdge], name: str
) -> Path:
    """Write assets and edges the way ``cloudg map`` writes inventory-map.json."""
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / name
    data = {
        "assets": [a.model_dump(mode="json") for a in assets],
        "edges": [e.model_dump(mode="json") for e in edges],
    }
    path.write_text(json.dumps(OUTPUT_SCHEMA.stamp(data), indent=2, default=str))
    return path


def test_estates_have_their_provider() -> None:
    for build, provider in (
        (aws_estate, CloudProvider.AWS),
        (azure_estate, CloudProvider.AZURE),
        (gcp_estate, CloudProvider.GCP),
    ):
        assets, _edges = build()
        assert assets and {a.provider for a in assets} == {provider}
        assert len({a.id for a in assets}) == len(assets)


def test_estates_are_reproducible() -> None:
    for build in (aws_estate, azure_estate, gcp_estate):
        first, second = build(), build()
        assert [a.model_dump(mode="json") for a in first[0]] == [
            a.model_dump(mode="json") for a in second[0]
        ]
