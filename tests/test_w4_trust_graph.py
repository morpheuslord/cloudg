"""W4: TRUSTS / CAN_FEDERATE edges and CLOUDG-IAM-0xx findings built from assets."""

from __future__ import annotations

import copy
import json

from cloudg.identity.aws_trust import (
    ANY_PRINCIPAL_NODE,
    RESOURCE_POLICY_TYPES,
    RULES,
    account_node_id,
    derive,
    findings,
    load_known_accounts,
    oidc_node_id,
    principal_node_id,
    saml_node_id,
    service_node_id,
)
from cloudg.identity.model import (
    CONFIDENCE_CONDITIONAL,
    CONFIDENCE_DEFINITE,
    IDENTITY_SOURCE_TOOL,
    IdentityEdgeKind,
    IdentityGraph,
)
from cloudg.schema.models import AssetType, CloudAsset, CloudProvider, Severity

OWN = "111122223333"
OTHER = "444455556666"
GH = "token.actions.githubusercontent.com"
GH_ARN = f"arn:aws:iam::{OWN}:oidc-provider/{GH}"
SAML_ARN = f"arn:aws:iam::{OWN}:saml-provider/Okta"


def role(name, *statements, account=OWN, as_json=False, **extra_md):
    policy = {"Version": "2012-10-17", "Statement": list(statements)}
    return CloudAsset(
        id=f"id-{name}",
        arn=f"arn:aws:iam::{account}:role/{name}",
        name=name,
        asset_type=AssetType.IAM_ROLE,
        provider=CloudProvider.AWS,
        account_id=account,
        metadata={"assume_role_policy": json.dumps(policy) if as_json else policy, **extra_md},
    )


def allow(principal, condition=None, action="sts:AssumeRole"):
    st = {"Effect": "Allow", "Principal": principal, "Action": action}
    if condition:
        st["Condition"] = condition
    return st


def org_account(account, **md):
    return CloudAsset(
        id=f"acct-{account}",
        arn=f"arn:aws:organizations::{OWN}:account/o-abc/{account}",
        name=f"acct {account}",
        asset_type=AssetType.CLOUD_ACCOUNT,
        provider=CloudProvider.AWS,
        account_id=account,
        metadata={"account_id": account, "ou_path": "/r-ab12", "management_account": False, **md},
    )


def rules_of(found):
    return [f.source_finding_id for f in found]


def edges_of(graph, kind):
    return sorted((u, v, d["confidence"]) for u, v, d in graph.edges(kind))


# ----------------------------------------------------------------------
# Node ids
# ----------------------------------------------------------------------


def test_node_ids_are_stable_strings():
    assert account_node_id(OTHER) == f"aws-account:{OTHER}"
    assert oidc_node_id(GH) == f"oidc:{GH}"
    assert saml_node_id(SAML_ARN) == f"saml:{SAML_ARN}"
    assert service_node_id("ec2.amazonaws.com") == "aws-service:ec2.amazonaws.com"
    assert principal_node_id("arn:aws:iam::1:role/x") == "aws-principal:arn:aws:iam::1:role/x"
    assert ANY_PRINCIPAL_NODE == "aws-any-principal"


# ----------------------------------------------------------------------
# derive()
# ----------------------------------------------------------------------


def test_derive_trusts_edges_to_each_kind_of_principal():
    r = role(
        "multi",
        allow("*"),
        allow({"AWS": f"arn:aws:iam::{OTHER}:root"}),
        allow({"Service": "ec2.amazonaws.com"}),
        allow({"AWS": f"arn:aws:iam::{OTHER}:role/vendor"}),
    )
    graph = derive([r], [])
    targets = {v for _, v, _ in graph.edges(IdentityEdgeKind.TRUSTS)}
    assert targets == {
        ANY_PRINCIPAL_NODE,
        account_node_id(OTHER),
        service_node_id("ec2.amazonaws.com"),
        principal_node_id(f"arn:aws:iam::{OTHER}:role/vendor"),
    }
    assert all(u == r.id for u, _, _ in graph.edges(IdentityEdgeKind.TRUSTS))
    assert not list(graph.edges(IdentityEdgeKind.CAN_FEDERATE))
    node = graph.graph.nodes[account_node_id(OTHER)]
    assert node["node_type"] == "aws-account" and node["external"] is True
    assert graph.graph.nodes[r.id]["trust_risks"] == [
        "CLOUDG-IAM-001",
        "CLOUDG-IAM-003",
        "CLOUDG-IAM-004",
    ]


def test_derive_federated_issuers_get_can_federate_edges():
    sub = {"StringEquals": {f"{GH}:sub": "repo:org/app:ref:refs/heads/main"}}
    gh = role("gh", allow({"Federated": GH_ARN}, sub, "sts:AssumeRoleWithWebIdentity"))
    saml = role("sso", allow({"Federated": SAML_ARN}, action="sts:AssumeRoleWithSAML"))
    graph = derive([gh, saml], [])
    assert edges_of(graph, IdentityEdgeKind.CAN_FEDERATE) == [
        (oidc_node_id(GH), gh.id, CONFIDENCE_CONDITIONAL),
        (saml_node_id(SAML_ARN), saml.id, CONFIDENCE_DEFINITE),
    ]
    assert edges_of(graph, IdentityEdgeKind.TRUSTS) == [
        (gh.id, oidc_node_id(GH), CONFIDENCE_CONDITIONAL),
        (saml.id, saml_node_id(SAML_ARN), CONFIDENCE_DEFINITE),
    ]
    issuer = graph.graph.nodes[oidc_node_id(GH)]
    assert issuer["issuer_kind"] == "GitHub Actions" and issuer["node_type"] == "oidc-issuer"
    data = next(d for _, _, d in graph.edges(IdentityEdgeKind.CAN_FEDERATE) if d["evidence"])
    assert data["provider"] == "AWS"
    assert graph.graph.nodes[oidc_node_id(GH)]["provider"] == "AWS"


def test_derive_edge_evidence_has_subjects_and_redacts_external_id():
    gh = role(
        "gh",
        allow(
            {"Federated": GH_ARN},
            {"StringLike": {f"{GH}:sub": ["repo:org/b:*", "repo:org/a:*"]}},
            "sts:AssumeRoleWithWebIdentity",
        ),
    )
    vendor = role(
        "vendor",
        allow({"AWS": f"arn:aws:iam::{OTHER}:root"}, {"StringEquals": {"sts:ExternalId": "zz9"}}),
    )
    graph = derive([gh, vendor], [])
    gh_edge = next(d for u, _, d in graph.edges(IdentityEdgeKind.TRUSTS) if u == gh.id)
    assert gh_edge["evidence"]["subjects"] == ("repo:org/a:*", "repo:org/b:*")
    vendor_edge = next(d for u, _, d in graph.edges(IdentityEdgeKind.TRUSTS) if u == vendor.id)
    assert "zz9" not in json.dumps(vendor_edge["evidence"])
    assert vendor_edge["confidence"] == CONFIDENCE_CONDITIONAL


def test_derive_definite_statement_beats_conditional_one():
    r = role(
        "dup",
        allow("*", {"StringEquals": {"aws:PrincipalOrgID": "o-abc123"}}),
        allow("*"),
    )
    graph = derive([r], [])
    assert edges_of(graph, IdentityEdgeKind.TRUSTS) == [
        (r.id, ANY_PRINCIPAL_NODE, CONFIDENCE_DEFINITE)
    ]


def test_derive_inventory_principal_keeps_its_asset_id():
    caller = role("caller", allow({"Service": "ec2.amazonaws.com"}))
    target = role("target", allow({"AWS": caller.arn}))
    graph = derive([caller, target], [])
    assert (target.id, caller.id, CONFIDENCE_DEFINITE) in edges_of(graph, IdentityEdgeKind.TRUSTS)
    assert graph.graph.nodes[caller.id]["external"] is False


def test_derive_skips_non_trust_assets_and_other_providers():
    bucket = CloudAsset(
        name="b",
        asset_type=AssetType.S3_BUCKET,
        provider=CloudProvider.AWS,
        metadata={"assume_role_policy": {"Statement": [allow("*")]}},
    )
    azure = role("az", allow("*"))
    azure.provider = CloudProvider.AZURE
    no_policy = CloudAsset(name="r", asset_type=AssetType.IAM_ROLE, provider=CloudProvider.AWS)
    graph = derive([bucket, azure, no_policy], None)
    assert isinstance(graph, IdentityGraph)
    assert graph.graph.number_of_nodes() == 0


def test_derive_skips_deny_and_non_assume_statements():
    r = role(
        "r",
        {"Effect": "Deny", "Principal": "*", "Action": "sts:AssumeRole"},
        allow("*", action="sts:TagSession"),
    )
    graph = derive([r], [])
    assert not list(graph.edges())
    assert r.id in graph.graph  # the role node is still there


def test_derive_does_not_touch_assets():
    r = role("open", allow("*"), publicly_assumable=False)
    before = copy.deepcopy(r.model_dump())
    derive([r], [])
    findings(None, [r])
    assert r.model_dump() == before
    assert r.metadata["publicly_assumable"] is False


def test_derive_is_deterministic():
    assets = [
        role("b", allow({"AWS": [f"arn:aws:iam::{OTHER}:root", "*"]})),
        role("a", allow({"Federated": [GH_ARN, SAML_ARN]}, action="sts:AssumeRole*")),
    ]
    first = derive(assets, []).to_json()
    assert derive(list(reversed(assets)), []).to_json() == first
    json.dumps(first)  # serialisable


def test_derive_org_and_vendor_attributes_on_account_nodes():
    r = role("x", allow({"AWS": [OTHER, "999988887777"]}))
    graph = derive([r, org_account(OWN)], [], known_accounts={OTHER: "Vendor Inc"})
    node = graph.graph.nodes[account_node_id(OTHER)]
    assert node["in_organization"] is False and node["known_vendor"] == "Vendor Inc"
    assert "known_vendor" not in graph.graph.nodes[account_node_id("999988887777")]


# ----------------------------------------------------------------------
# findings()
# ----------------------------------------------------------------------


def test_findings_shape():
    r = role("open", allow("*"), as_json=True)
    found = findings(None, [r])
    assert len(found) == 1
    f = found[0]
    assert f.source_finding_id == "CLOUDG-IAM-001"
    assert f.source_tool == IDENTITY_SOURCE_TOOL
    assert f.severity == Severity.CRITICAL
    assert f.resource_id == r.id and f.resource_arn == r.arn
    assert f.title.endswith(": open")
    assert RULES["CLOUDG-IAM-001"].reference in f.description
    assert f.remediation == RULES["CLOUDG-IAM-001"].remediation
    assert json.loads(f.evidence)["Principal"] == "*"


def test_findings_ids_are_stable_across_collections():
    first = findings(None, [role("open", allow("*"))])
    again = role("open", allow("*"))
    again.id = "a-different-collector-id"
    assert [f.id for f in findings(None, [again])] == [f.id for f in first]


def test_findings_accept_the_derived_graph():
    assets = [role("open", allow("*")), role("ok", allow({"Service": "ec2.amazonaws.com"}))]
    with_graph = [
        f.model_dump(exclude={"detected_at"}) for f in findings(derive(assets, []), assets)
    ]
    without = [f.model_dump(exclude={"detected_at"}) for f in findings(None, assets)]
    assert with_graph == without and len(without) == 1


def test_findings_clean_roles_give_nothing():
    assets = [
        role("ec2", allow({"Service": "ec2.amazonaws.com"})),
        role("same", allow({"AWS": f"arn:aws:iam::{OWN}:role/admin"})),
        role(
            "vendor",
            allow(
                {"AWS": f"arn:aws:iam::{OTHER}:role/v"},
                {"StringEquals": {"sts:ExternalId": "x"}},
            ),
        ),
    ]
    assert findings(None, assets) == []


def test_findings_sorted_and_unique():
    assets = [
        role("z", allow("*")),
        role("a", allow({"AWS": f"arn:aws:iam::{OTHER}:root"})),
        role("m", allow("*"), allow("*")),
    ]
    found = findings(None, assets)
    keys = [(f.source_finding_id, f.resource_arn, f.id) for f in found]
    assert keys == sorted(keys)
    assert len({f.id for f in found}) == len(found)
    assert rules_of(found) == [
        "CLOUDG-IAM-001",
        "CLOUDG-IAM-001",
        "CLOUDG-IAM-001",
        "CLOUDG-IAM-003",
        "CLOUDG-IAM-004",
    ]


def test_findings_005_needs_the_organisation_topology():
    vendor = role(
        "vendor",
        allow({"AWS": f"arn:aws:iam::{OTHER}:role/v"}, {"StringEquals": {"sts:ExternalId": "x"}}),
    )
    assert findings(None, [vendor]) == []
    assert rules_of(findings(None, [vendor, org_account(OWN)])) == ["CLOUDG-IAM-005"]
    assert findings(None, [vendor, org_account(OWN)], known_accounts={OTHER: "V"}) == []
    assert findings(None, [vendor, org_account(OWN), org_account(OTHER)]) == []


def test_findings_account_placeholders_are_not_organisation_members():
    vendor = role("vendor", allow({"AWS": f"arn:aws:iam::{OTHER}:role/v"}))
    # the linker's placeholder for the trusted account, and the mapper's own-account node
    placeholder = CloudAsset(
        arn=f"arn:aws:iam::{OTHER}:root",
        name=f"external account {OTHER}",
        asset_type=AssetType.CLOUD_ACCOUNT,
        provider=CloudProvider.AWS,
        account_id=OTHER,
        metadata={"account_id": OTHER, "external": True, "ou_path": "/"},
    )
    own_node = CloudAsset(
        name=f"account {OWN}",
        asset_type=AssetType.CLOUD_ACCOUNT,
        provider=CloudProvider.AWS,
        account_id=OWN,
        metadata={"account_id": OWN, "external": False},
    )
    assert rules_of(findings(None, [vendor, placeholder, own_node])) == ["CLOUDG-IAM-004"]


def test_findings_account_from_arn_when_account_id_missing():
    r = role("x", allow({"AWS": OTHER}))
    r.account_id = None
    assert rules_of(findings(None, [r])) == ["CLOUDG-IAM-003", "CLOUDG-IAM-004"]


def _resource(asset_type, *, metadata=None, raw=None, name="res"):
    return CloudAsset(
        id=f"id-{name}",
        arn=f"arn:aws:sqs:eu-west-1:{OWN}:{name}",
        name=name,
        asset_type=asset_type,
        provider=CloudProvider.AWS,
        account_id=OWN,
        metadata=metadata or {},
        raw_data=raw or {},
    )


def test_findings_resource_policies_from_metadata_or_raw_data():
    public = {"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "sqs:*"}]}
    service = {
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"}, "Action": "sqs:*"}
        ]
    }
    assets = [
        _resource(AssetType.MESSAGE_QUEUE, metadata={"resource_policy": public}, name="q1"),
        _resource(AssetType.MESSAGE_QUEUE, raw={"Policy": json.dumps(service)}, name="q2"),
        # same document twice is read once
        _resource(
            AssetType.S3_BUCKET,
            metadata={"bucket_policy": public},
            raw={"Policy": json.dumps(public)},
            name="b",
        ),
    ]
    found = findings(None, assets)
    assert sorted((f.source_finding_id, f.resource_id) for f in found) == [
        ("CLOUDG-IAM-020", "id-b"),
        ("CLOUDG-IAM-020", "id-q1"),
        ("CLOUDG-IAM-022", "id-q2"),
    ]


def test_findings_resource_policy_ignored_on_other_types():
    public = {"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "*"}]}
    vm = _resource(AssetType.VIRTUAL_MACHINE, metadata={"resource_policy": public})
    assert AssetType.VIRTUAL_MACHINE not in RESOURCE_POLICY_TYPES
    assert findings(None, [vm]) == []


# ----------------------------------------------------------------------
# load_known_accounts()
# ----------------------------------------------------------------------


def test_load_known_accounts(tmp_path):
    path = tmp_path / "accounts.yaml"
    path.write_text(
        "- name: Vendor A\n"
        "  source: https://example.invalid\n"
        f"  accounts: ['{OTHER}', 'not-an-id']\n"
        "- name: Gone\n"
        "  enabled: false\n"
        "  accounts: ['999988887777']\n"
        "- just a string\n",
        encoding="utf-8",
    )
    assert load_known_accounts(path) == {OTHER: "Vendor A"}
    empty = tmp_path / "empty.yaml"
    empty.write_text("", encoding="utf-8")
    assert load_known_accounts(empty) == {}
    mapping = tmp_path / "map.yaml"
    mapping.write_text("a: b\n", encoding="utf-8")
    assert load_known_accounts(mapping) == {}
