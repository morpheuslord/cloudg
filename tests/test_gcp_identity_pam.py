"""Privileged Access Manager entitlements: who may elevate, who approves,
and which roles they get on which resource."""

from __future__ import annotations

from cloudg.inventory.gcp_relations import GCPContext, extract, principal_identifier
from cloudg.inventory.gcp_relations.iam import role_ref
from cloudg.schema.models import EdgeType

NAME = "//privilegedaccessmanager.googleapis.com/projects/proj-a/locations/global/entitlements/bg"
PROJECT = "//cloudresourcemanager.googleapis.com/projects/proj-a"
SA = "deployer@proj-a.iam.gserviceaccount.com"


def _run(data):
    return extract(
        GCPContext(
            name=NAME,
            asset_type="privilegedaccessmanager.googleapis.com/Entitlement",
            data=data,
            project_id="proj-a",
        )
    )


def _full():
    return {
        "eligibleUsers": [
            {"principals": ["user:alice@example.com", f"serviceAccount:{SA}"]},
            "not-a-dict",
            {"principals": "group:ops@example.com"},
        ],
        "privilegedAccess": {
            "gcpIamAccess": {
                "resourceType": "cloudresourcemanager.googleapis.com/Project",
                "resource": PROJECT,
                "roleBindings": [
                    {"role": "roles/owner"},
                    {"role": ""},
                    "x",
                    {"role": "roles/viewer"},
                ],
            }
        },
        "approvalWorkflow": {
            "manualApprovals": {
                "steps": [
                    {"approvers": [{"principals": ["group:sec@example.com"]}, "junk"]},
                    "junk",
                    {"approvers": {"principals": ["user:bob@example.com", "allUsers"]}},
                ]
            }
        },
        "maxRequestDuration": "3600s",
        "state": "AVAILABLE",
    }


def _edges(out):
    return [(r["target"], r["edge"], r.get("relationship")) for r in out.relations]


def test_full_entitlement_relations_in_order():
    out = _run(_full())
    grant = out.relations[0]
    assert grant["target"] == PROJECT
    assert grant["properties"]["roles"] == ["roles/owner", "roles/viewer"]
    assert grant["properties"]["role"] == "roles/owner"
    assert grant["properties"]["just_in_time"] is True
    sa_target = out.relations[4]["target"]
    assert _edges(out)[1:] == [
        (role_ref("roles/owner"), EdgeType.IAM_POLICY_ATTACHMENT.value, "ROLE_HAS_POLICY"),
        (role_ref("roles/viewer"), EdgeType.IAM_POLICY_ATTACHMENT.value, "ROLE_HAS_POLICY"),
        (
            principal_identifier("user:alice@example.com"),
            EdgeType.ASSUMES_ROLE.value,
            "ROLE_ASSUMES_ROLE",
        ),
        (sa_target, EdgeType.ASSUMES_ROLE.value, "ROLE_ASSUMES_ROLE"),
        (
            principal_identifier("group:ops@example.com"),
            EdgeType.ASSUMES_ROLE.value,
            "ROLE_ASSUMES_ROLE",
        ),
        (principal_identifier("group:sec@example.com"), EdgeType.REFERENCES.value, "DEPENDS_ON"),
        (principal_identifier("user:bob@example.com"), EdgeType.REFERENCES.value, "DEPENDS_ON"),
    ]
    assert SA in sa_target
    assert all(r.get("reverse") for r in out.relations[3:6])
    assert not any(r.get("reverse") for r in out.relations[6:])


def test_full_entitlement_metadata():
    md = _run(_full()).metadata
    assert md["roles"] == ["roles/owner", "roles/viewer"]
    assert md["resource"] == PROJECT
    assert md["resource_type"] == "cloudresourcemanager.googleapis.com/Project"
    assert md["eligible_principals"] == [
        "user:alice@example.com",
        f"serviceAccount:{SA}",
        "group:ops@example.com",
    ]
    assert md["approvers"] == ["group:sec@example.com", "user:bob@example.com", "allUsers"]
    assert md["approval_required"] is True
    assert md["max_request_duration"] == "3600s"
    assert md["entitlement_state"] == "AVAILABLE"
    assert "extraction_error" not in md


def test_empty_entitlement():
    out = _run({})
    assert out.relations == []
    assert out.metadata == {
        "roles": [],
        "resource": None,
        "resource_type": None,
        "eligible_principals": [],
        "approvers": [],
        "approval_required": False,
        "max_request_duration": None,
        "entitlement_state": None,
    }


def test_no_approval_workflow_means_no_approval():
    data = _full()
    del data["approvalWorkflow"]
    md = _run(data).metadata
    assert md["approvers"] == []
    assert md["approval_required"] is False


def test_roles_without_a_resource_still_link_the_roles():
    out = _run({"privilegedAccess": {"gcpIamAccess": {"roleBindings": [{"role": "roles/editor"}]}}})
    assert _edges(out) == [
        (role_ref("roles/editor"), EdgeType.IAM_POLICY_ATTACHMENT.value, "ROLE_HAS_POLICY")
    ]


def test_null_access_block_is_treated_as_empty():
    out = _run({"privilegedAccess": {"gcpIamAccess": None}, "eligibleUsers": None})
    assert out.relations == []
    assert out.metadata["roles"] == []


def test_malformed_access_block_records_an_error():
    out = _run({"privilegedAccess": {"gcpIamAccess": ["not", "a", "dict"]}})
    assert out.metadata["extraction_error"].startswith("AttributeError:")
