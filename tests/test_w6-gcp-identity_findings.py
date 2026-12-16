"""GCP identity layer: CLOUDG-IAM-2xx findings (cloudg.identity.gcp.findings).

Uses the same small organization as the edge tests: one folder, two
projects, service accounts, workloads, two GKE clusters and a GitHub
workload identity provider.
"""

from __future__ import annotations

import importlib

import pytest

from cloudg.identity import gcp
from cloudg.identity.model import IDENTITY_SOURCE_TOOL, IdentityGraph
from cloudg.inventory.gcp_relations.iam import apply_iam_policies
from cloudg.schema.models import Severity

W = importlib.import_module("tests.test_w6-gcp-identity_edges")


def run(assets=None):
    assets = assets if assets is not None else W.world()[0]
    return gcp.findings(gcp.derive(assets, []), assets)


def by_rule(findings, rule):
    return [f for f in findings if f.source_finding_id == rule]


@pytest.fixture(scope="module")
def found():
    return run()


def titles(findings, rule):
    return {f.title: f.severity for f in by_rule(findings, rule)}


# ---------------------------------------------------------------------------
# General contract
# ---------------------------------------------------------------------------


def test_every_finding_uses_identity_tool_and_known_rule(found):
    assert found
    for f in found:
        assert f.source_tool == IDENTITY_SOURCE_TOOL
        assert f.source_finding_id in gcp.RULES
        assert f.remediation


def test_ids_stable_across_collections_and_order(found):
    again = run()
    assert [f.id for f in found] == [f.id for f in again]
    assert len({f.id for f in found}) == len(found)


def test_empty_graph_no_findings():
    assert gcp.findings(IdentityGraph(), []) == []


# ---------------------------------------------------------------------------
# 201
# ---------------------------------------------------------------------------


def test_201_scope_level_grants(found):
    got = titles(found, "CLOUDG-IAM-201")
    expected = {
        "user:dev@example.com holds roles/iam.serviceAccountTokenCreator at project level": (
            Severity.MEDIUM
        ),
        "user:cond@example.com holds roles/iam.serviceAccountTokenCreator at project level": (
            Severity.LOW
        ),
        "group:keys@example.com holds roles/iam.serviceAccountKeyAdmin at folder level": (
            Severity.HIGH
        ),
        "user:deployer@example.com holds roles/iam.serviceAccountUser at project level": (
            Severity.MEDIUM
        ),
    }
    for title, severity in expected.items():
        assert got[title] == severity
    dev = next(f for f in by_rule(found, "CLOUDG-IAM-201") if "dev@" in f.title)
    assert "3 collected service account(s)" in dev.description


def test_201_skips_basic_roles_admin_roles_tier_zero_and_public(found):
    text = " ".join(by_rule_text(found, "CLOUDG-IAM-201"))
    for who in ("root@", "sec@", "ops@", "allUsers", "admin@proj-a", "111-compute"):
        assert who not in text


def by_rule_text(found, rule):
    return [f.title for f in by_rule(found, rule)]


def test_201_resource_level_grant_not_reported():
    assets, _ = W.world()
    assets += apply_iam_policies(
        assets,
        [
            W.binding(
                f"//iam.googleapis.com/projects/proj-a/serviceAccounts/{W.APP}",
                "roles/iam.serviceAccountTokenCreator",
                "user:narrow@example.com",
            )
        ],
    )
    assert not [t for t in by_rule_text(run(assets), "CLOUDG-IAM-201") if "narrow@" in t]


# ---------------------------------------------------------------------------
# 202
# ---------------------------------------------------------------------------


def test_202_shared_issuer_without_condition(found):
    (f,) = by_rule(found, "CLOUDG-IAM-202")
    assert f.severity == Severity.HIGH
    assert f.resource_arn == W.PROVIDER
    assert f.title == (
        "Workload identity provider trusts token.actions.githubusercontent.com "
        "without an attribute condition"
    )


def test_202_not_raised_with_condition_or_private_issuer():
    for change in (
        {"attribute_condition": "assertion.repository_owner_id == '42'"},
        {"issuer_uri": "https://idp.internal.example.com"},
        {"disabled": True},
    ):
        assets, _ = W.world()
        for a in assets:
            if a.arn == W.PROVIDER:
                a.metadata.update(change)
        assert not by_rule(run(assets), "CLOUDG-IAM-202"), change


# ---------------------------------------------------------------------------
# 203
# ---------------------------------------------------------------------------


def test_203_default_sa_with_editor_on_exposed_vm(found):
    (f,) = by_rule(found, "CLOUDG-IAM-203")
    assert f.severity == Severity.HIGH
    assert W.DEFAULT in f.title


def test_203_not_raised_without_workloads():
    assets = [a for a in W.world()[0] if "/instances/" not in (a.arn or "")]
    assert not by_rule(run(assets), "CLOUDG-IAM-203")


def test_203_medium_when_workload_not_exposed():
    assets, _ = W.world()
    for a in assets:
        a.is_internet_exposed = False
    (f,) = by_rule(run(assets), "CLOUDG-IAM-203")
    assert f.severity == Severity.MEDIUM


# ---------------------------------------------------------------------------
# 204
# ---------------------------------------------------------------------------


def test_204_user_managed_key_on_owner_sa(found):
    (f,) = by_rule(found, "CLOUDG-IAM-204")
    assert f.severity == Severity.HIGH
    assert W.ADMIN in f.title and "k1" in (f.evidence or "")


def test_204_not_raised_for_system_managed_or_unprivileged():
    assets, _ = W.world()
    for a in assets:
        if "/keys/" in (a.arn or ""):
            a.metadata["key_type"] = "SYSTEM_MANAGED"
    assert not by_rule(run(assets), "CLOUDG-IAM-204")

    assets, _ = W.world()
    key = f"//iam.googleapis.com/projects/proj-a/serviceAccounts/{W.APP}/keys/k2"
    assets = [a for a in assets if "/keys/" not in (a.arn or "")]
    assets.append(
        W.asset(
            "iam.googleapis.com/ServiceAccountKey",
            key,
            {"keyType": "USER_MANAGED"},
            W.AssetType.ACCESS_KEY,
        )
    )
    assert not by_rule(run(assets), "CLOUDG-IAM-204")


# ---------------------------------------------------------------------------
# 205
# ---------------------------------------------------------------------------


def test_205_public_act_as(found):
    (f,) = by_rule(found, "CLOUDG-IAM-205")
    assert f.severity == Severity.CRITICAL
    assert "allUsers" in f.title
    assert f.resource_arn and f.resource_arn.endswith(W.APP)


def test_205_not_raised_for_public_viewer():
    assets, _ = W.world()
    for a in assets:
        for entry in a.metadata.get("public_access") or []:
            entry["role"] = "roles/iam.serviceAccountViewer"
    assert not by_rule(run(assets), "CLOUDG-IAM-205")


# ---------------------------------------------------------------------------
# 206
# ---------------------------------------------------------------------------


def test_206_one_hop_from_owner_sa(found):
    got = by_rule(found, "CLOUDG-IAM-206")
    assert got and all(W.ADMIN in f.title for f in got)
    who = {f.title.split(" ", 1)[0] for f in got}
    assert {"user:dev@example.com", "group:keys@example.com", "user:deployer@example.com"} <= who
    assert "user:root@example.com" not in who  # tier zero already
    blocked = [f for f in got if f.title.startswith("user:blocked@")]
    assert blocked and all(f.severity == Severity.MEDIUM for f in blocked)


def test_206_not_raised_without_owner_sa():
    assets, _ = W.world()
    for a in assets:
        for r in a.metadata.get("relations") or []:
            props = r.get("properties") or {}
            if props.get("roles") == ["roles/owner"] and a.metadata.get("email") == W.ADMIN:
                props["roles"] = ["roles/viewer"]
                props["role"] = "roles/viewer"
    assert not by_rule(run(assets), "CLOUDG-IAM-206")


# ---------------------------------------------------------------------------
# 207
# ---------------------------------------------------------------------------


def test_207_ksa_shared_across_clusters(found):
    (f,) = by_rule(found, "CLOUDG-IAM-207")
    assert f.severity == Severity.MEDIUM
    assert "2 clusters" in f.title and W.APP in f.description


def test_207_not_raised_for_single_cluster():
    assets = [a for a in W.world()[0] if "/clusters/c2/" not in (a.arn or "")]
    assert not by_rule(run(assets), "CLOUDG-IAM-207")
