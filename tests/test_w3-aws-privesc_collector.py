"""The opt-in policy-document option of the AWS IAM collector.

Off (the default) the IAM assets must be exactly what they were; on, two new
metadata keys appear and nothing else changes. The kept documents then feed
:func:`cloudg.identity.aws_privesc.derive` end to end.
"""

from __future__ import annotations

import asyncio
import json

import boto3
import pytest

from cloudg.identity.aws_privesc import admin_sink, derive, findings
from cloudg.inventory.aws_deep import AWSDeepInventoryCollector
from cloudg.inventory.aws_services.identity import (
    POLICY_DOCUMENTS_KEY,
    POLICY_VERSIONS_KEY,
    IdentityCollectorsMixin,
    policy_document_bundle,
    policy_version_list,
)
from cloudg.inventory.linker import RelationshipLinker
from cloudg.schema.models import AssetType

ACCOUNT = "123456789012"
POLICY_ARN = f"arn:aws:iam::{ACCOUNT}:policy/dev-tools"
ADMIN_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"


def _doc(*statements):
    return {"Version": "2012-10-17", "Statement": list(statements)}


GAAD_PAGE = {
    "UserDetailList": [
        {
            "UserName": "dev",
            "UserId": "AIDADEV",
            "Arn": f"arn:aws:iam::{ACCOUNT}:user/dev",
            "GroupList": ["devs"],
            "UserPolicyList": [
                {
                    "PolicyName": "self-edit",
                    # URL-encoded JSON, as the raw API returns it
                    "PolicyDocument": json.dumps(
                        _doc(
                            {
                                "Effect": "Allow",
                                "Action": ["iam:PutUserPolicy", "iam:SetDefaultPolicyVersion"],
                                "Resource": [f"arn:aws:iam::{ACCOUNT}:user/dev", POLICY_ARN],
                            }
                        )
                    ),
                }
            ],
            "AttachedManagedPolicies": [{"PolicyName": "dev-tools", "PolicyArn": POLICY_ARN}],
        },
        {
            "UserName": "boss",
            "UserId": "AIDABOSS",
            "Arn": f"arn:aws:iam::{ACCOUNT}:user/boss",
            "GroupList": [],
            "UserPolicyList": [],
            "AttachedManagedPolicies": [
                {"PolicyName": "AdministratorAccess", "PolicyArn": ADMIN_ARN}
            ],
        },
    ],
    "GroupDetailList": [
        {
            "GroupName": "devs",
            "GroupId": "AGPADEVS",
            "Arn": f"arn:aws:iam::{ACCOUNT}:group/devs",
            "GroupPolicyList": [],
            "AttachedManagedPolicies": [],
        }
    ],
    "RoleDetailList": [
        {
            "RoleName": "app",
            "RoleId": "AROAAPP",
            "Arn": f"arn:aws:iam::{ACCOUNT}:role/app",
            "Path": "/",
            "AssumeRolePolicyDocument": _doc(
                {
                    "Effect": "Allow",
                    "Principal": {"Service": "lambda.amazonaws.com"},
                    "Action": "sts:AssumeRole",
                }
            ),
            "RolePolicyList": [],
            "AttachedManagedPolicies": [],
            "PermissionsBoundary": {
                "PermissionsBoundaryType": "Policy",
                "PermissionsBoundaryArn": POLICY_ARN,
            },
            "InstanceProfileList": [],
        }
    ],
    "Policies": [
        {
            "PolicyName": "dev-tools",
            "PolicyId": "ANPADEV",
            "Arn": POLICY_ARN,
            "Path": "/",
            "DefaultVersionId": "v2",
            "AttachmentCount": 2,
            "PolicyVersionList": [
                {
                    "VersionId": "v2",
                    "IsDefaultVersion": True,
                    "Document": _doc({"Effect": "Allow", "Action": "s3:*", "Resource": "*"}),
                },
                {
                    "VersionId": "v1",
                    "IsDefaultVersion": False,
                    "Document": _doc({"Effect": "Allow", "Action": "*", "Resource": "*"}),
                },
            ],
        }
    ],
}


class FakeIAM:
    """Async stand-in for an aiobotocore IAM client."""

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    def get_paginator(self, op):
        assert op == "get_account_authorization_details"

        class _Paginator:
            def paginate(self, **kwargs):
                async def gen():
                    yield GAAD_PAGE

                return gen()

        return _Paginator()

    async def list_open_id_connect_providers(self):
        return {"OpenIDConnectProviderList": []}


def _collect(keep: bool | None):
    collector = AWSDeepInventoryCollector(
        session=boto3.Session(region_name="us-east-1"),
        region="us-east-1",
        account_id=ACCOUNT,
        kubernetes=False,
        tagging_sweep=False,
        services=["identity"],
    )
    collector._client = lambda service, region=None: FakeIAM()
    if keep is not None:
        collector._iam_policy_documents = keep
    return asyncio.run(collector._collect_iam())


def _comparable(assets):
    return {a.arn: a.model_dump(exclude={"id", "collected_at"}) for a in assets}


def test_option_is_off_by_default():
    assert IdentityCollectorsMixin._iam_policy_documents is False
    default = _collect(None)
    assert all(
        POLICY_DOCUMENTS_KEY not in a.metadata and POLICY_VERSIONS_KEY not in a.metadata
        for a in default
    )
    assert _comparable(default) == _comparable(_collect(False))


def test_default_metadata_keys_are_unchanged():
    by_type = {a.asset_type: a for a in _collect(None)}
    assert set(by_type[AssetType.IAM_POLICY].metadata) == {
        "policy_id",
        "attachment_count",
        "default_version",
        "grants_admin",
        "path",
    }
    assert "PolicyVersionList" not in by_type[AssetType.IAM_POLICY].raw_data


def test_option_on_adds_only_the_new_keys():
    off = _comparable(_collect(False))
    on_assets = _collect(True)
    on = _comparable(on_assets)
    assert set(on) == set(off)
    for arn, dumped in on.items():
        extra = set(dumped["metadata"]) - set(off[arn]["metadata"])
        assert extra <= {POLICY_DOCUMENTS_KEY, POLICY_VERSIONS_KEY}
        trimmed = {k: v for k, v in dumped["metadata"].items() if k not in extra}
        assert trimmed == off[arn]["metadata"]
        assert {k: v for k, v in dumped.items() if k != "metadata"} == {
            k: v for k, v in off[arn].items() if k != "metadata"
        }
    policy = next(a for a in on_assets if a.asset_type == AssetType.IAM_POLICY)
    versions = policy.metadata[POLICY_VERSIONS_KEY]
    assert [(v["version_id"], v["is_default"]) for v in versions] == [("v2", True), ("v1", False)]
    dev = next(a for a in on_assets if a.name == "dev")
    bundle = dev.metadata[POLICY_DOCUMENTS_KEY]
    assert "iam:PutUserPolicy" in bundle["inline"][0]["document"]["Statement"][0]["Action"]
    assert bundle["attached"] == [{"arn": POLICY_ARN, "name": "dev-tools"}]
    app = next(a for a in on_assets if a.name == "app")
    assert app.metadata[POLICY_DOCUMENTS_KEY]["boundary"] == POLICY_ARN


def test_helpers_handle_missing_parts():
    assert policy_document_bundle({}, "UserPolicyList") == {
        "inline": [],
        "attached": [],
        "boundary": None,
    }
    assert policy_version_list({}) == []


@pytest.mark.parametrize("keep", [True, False])
def test_end_to_end_with_linker(keep):
    assets = _collect(keep)
    edges = RelationshipLinker(assets).link()
    graph = derive(assets, edges)
    dev = next(a for a in assets if a.name == "dev")
    boss = next(a for a in assets if a.name == "boss")
    sink = admin_sink(ACCOUNT)
    assert boss.id in graph.tier_zero  # AdministratorAccess via its relation
    to_sink = {d["primitive_id"] for u, v, d in graph.edges() if u == dev.id and v == sink}
    if keep:
        # Inline self-edit and the older admin version of its own policy
        assert {"iam-007", "cloudg-iam-001"} <= to_sink
        assert any(f.resource_id == dev.id for f in findings(graph, assets))
    else:
        assert not to_sink  # inline documents are not kept by default
