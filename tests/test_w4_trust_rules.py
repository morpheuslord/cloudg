"""W4: AWS trust-policy and resource-policy risk classifier, one rule at a time."""

from __future__ import annotations

import json
from urllib.parse import quote

import pytest

from cloudg.identity.aws_trust import (
    RULES,
    classify_resource_policy,
    classify_trust_policy,
)
from cloudg.schema.models import Severity

OWN = "111122223333"
OTHER = "444455556666"
GH = "token.actions.githubusercontent.com"
GH_ARN = f"arn:aws:iam::{OWN}:oidc-provider/{GH}"
EKS = "oidc.eks.eu-west-1.amazonaws.com/id/ABCDEF0123456789"
EKS_ARN = f"arn:aws:iam::{OWN}:oidc-provider/{EKS}"
SAML_ARN = f"arn:aws:iam::{OWN}:saml-provider/Okta"


def stmt(principal, condition=None, action="sts:AssumeRole", effect="Allow", **extra):
    st = {"Effect": effect, "Principal": principal, "Action": action, **extra}
    if condition is not None:
        st["Condition"] = condition
    return st


def doc(*statements):
    return {"Version": "2012-10-17", "Statement": list(statements)}


def rules(policy, **kwargs):
    kwargs.setdefault("account_id", OWN)
    return [r.rule for r in classify_trust_policy(policy, **kwargs)]


def res_rules(policy):
    return [r.rule for r in classify_resource_policy(policy, account_id=OWN)]


def oidc(issuer_arn, condition=None):
    return doc(stmt({"Federated": issuer_arn}, condition, "sts:AssumeRoleWithWebIdentity"))


def risk(policy, rule, **kwargs):
    kwargs.setdefault("account_id", OWN)
    return next(r for r in classify_trust_policy(policy, **kwargs) if r.rule == rule)


# ----------------------------------------------------------------------
# Rule table
# ----------------------------------------------------------------------


def test_rule_ids_are_in_own_namespace_and_documented():
    assert RULES
    for rule, info in RULES.items():
        assert rule.startswith("CLOUDG-IAM-0")
        assert info.title and info.description and info.remediation
        assert info.reference.startswith("https://")
        assert isinstance(info.severity, Severity)


# ----------------------------------------------------------------------
# 001 / 002: wildcard principal on a role
# ----------------------------------------------------------------------


@pytest.mark.parametrize("principal", ["*", {"AWS": "*"}, {"AWS": ["*"]}, ["*"]])
def test_001_wildcard_without_condition(principal):
    assert rules(doc(stmt(principal))) == ["CLOUDG-IAM-001"]
    assert risk(doc(stmt(principal)), "CLOUDG-IAM-001").severity == Severity.CRITICAL


@pytest.mark.parametrize(
    "condition",
    [
        {"StringEquals": {"aws:PrincipalOrgID": "o-abc123"}},
        {"StringEquals": {"aws:PrincipalAccount": OTHER}},
        {"ArnLike": {"aws:PrincipalArn": f"arn:aws:iam::{OTHER}:role/ci-*"}},
        {"StringEquals": {"aws:SourceVpce": "vpce-0123"}},
        {"IpAddress": {"aws:SourceIp": "203.0.113.0/24"}},
        {"ForAnyValue:StringLike": {"aws:PrincipalOrgPaths": "o-abc123/r-ab12/ou-*"}},
        {"StringLike": {"aws:userid": "AROAEXAMPLE:*"}},
    ],
)
def test_001_002_trusted_key_restricts(condition):
    assert rules(doc(stmt("*", condition))) == []


@pytest.mark.parametrize(
    "condition",
    [
        {"StringEquals": {"aws:username": "alice"}},  # forgeable key
        {"Bool": {"aws:MultiFactorAuthPresent": "true"}},
        {"StringNotEquals": {"aws:PrincipalOrgID": "o-abc123"}},  # negated
        {"StringEqualsIfExists": {"aws:PrincipalOrgID": "o-abc123"}},  # absent key passes
        {"ForAllValues:StringEquals": {"aws:PrincipalOrgID": "o-abc123"}},  # vacuous
        {"Null": {"aws:PrincipalOrgID": "false"}},  # existence only
        {"StringLike": {"aws:PrincipalOrgID": "*"}},
        {"StringLike": {"aws:PrincipalOrgID": "o-*"}},
        {"ArnLike": {"aws:PrincipalArn": "arn:aws:iam::*:role/admin"}},  # any account
        {"ArnEquals": {"aws:PrincipalArn": "arn:aws:iam::*:role/admin"}},  # Arn* wildcards too
        {"IpAddress": {"aws:SourceIp": "0.0.0.0/0"}},
        {"IpAddress": {"aws:SourceIp": "::/0"}},
        {"StringEquals": {"aws:PrincipalAccount": [OTHER, "*"]}},  # wrong shape, ORed
        {"StringLike": {"aws:PrincipalAccount": [OTHER, "*"]}},  # one wildcard opens it
    ],
)
def test_002_conditions_that_do_not_restrict(condition):
    found = classify_trust_policy(doc(stmt("*", condition)), account_id=OWN)
    assert [r.rule for r in found] == ["CLOUDG-IAM-002"]
    assert found[0].severity == Severity.HIGH


def test_002_string_equals_star_is_literal_and_restricts():
    # StringEquals compares literally: only an account literally named "*" matches
    assert rules(doc(stmt("*", {"StringEquals": {"aws:PrincipalAccount": OTHER}}))) == []
    cond = {"StringEquals": {"aws:userid": "AROA*"}}
    assert rules(doc(stmt("*", cond))) == []
    assert rules(doc(stmt("*", {"StringLike": {"aws:userid": "*"}}))) == ["CLOUDG-IAM-002"]


def test_002_and_across_operators_any_trusted_key_is_enough():
    cond = {
        "StringEquals": {"aws:username": "x"},
        "StringEqualsIgnoreCase": {"aws:PrincipalOrgID": "O-ABC123".lower()},
    }
    assert rules(doc(stmt("*", cond))) == []


def test_001_deny_guard_with_org_condition_suppresses():
    guarded = doc(
        stmt("*"),
        stmt(
            "*",
            {
                "StringNotEquals": {"aws:PrincipalOrgID": "o-abc123"},
                "BoolIfExists": {"aws:PrincipalIsAWSService": "false"},
            },
            action="sts:*",
            effect="Deny",
        ),
    )
    assert rules(guarded) == []


@pytest.mark.parametrize(
    "deny",
    [
        stmt("*", {"StringNotEqualsIfExists": {"aws:PrincipalOrgID": "o-abc"}}, effect="Deny"),
        stmt("*", {"StringNotEquals": {"aws:username": "x"}}, effect="Deny"),
        stmt("*", {"StringNotEquals": {"aws:PrincipalOrgID": "o-abc"}}, "s3:*", "Deny"),
        stmt(
            "*",
            {"StringNotEquals": {"aws:PrincipalOrgID": "o-abc", "aws:RequestedRegion": "x"}},
            effect="Deny",
        ),
        {"Effect": "Deny", "NotPrincipal": {"AWS": OTHER}, "Action": "*"},
    ],
)
def test_001_weak_deny_does_not_guard(deny):
    assert rules(doc(stmt("*"), deny)) == ["CLOUDG-IAM-001"]


def test_trust_statements_that_do_not_admit_assume_are_skipped():
    assert rules(doc(stmt("*", action="sts:TagSession"))) == []
    assert rules(doc(stmt("*", action="sts:AssumeRole*"))) == ["CLOUDG-IAM-001"]
    assert rules(doc(stmt("*", action="STS:ASSUMEROLE"))) == ["CLOUDG-IAM-001"]
    assert rules(doc({"Effect": "Allow", "Principal": "*", "NotAction": "s3:*"})) == [
        "CLOUDG-IAM-001"
    ]
    assert rules(doc(stmt("*", effect="Deny"))) == []


# ----------------------------------------------------------------------
# 003 / 004 / 005: other accounts
# ----------------------------------------------------------------------


@pytest.mark.parametrize("principal", [OTHER, f"arn:aws:iam::{OTHER}:root"])
def test_003_004_whole_external_account(principal):
    assert rules(doc(stmt({"AWS": principal}))) == ["CLOUDG-IAM-003", "CLOUDG-IAM-004"]


def test_003_not_for_own_account_or_specific_role():
    assert rules(doc(stmt({"AWS": f"arn:aws:iam::{OWN}:root"}))) == []
    role = f"arn:aws:iam::{OTHER}:role/vendor"
    assert rules(doc(stmt({"AWS": role}))) == ["CLOUDG-IAM-004"]


@pytest.mark.parametrize(
    "condition",
    [
        {"StringEquals": {"sts:ExternalId": "a1b2c3"}},
        {"StringEquals": {"sts:externalid": ["a1b2c3", "d4e5"]}},
        {"StringEquals": {"aws:PrincipalOrgID": "o-abc123"}},
    ],
)
def test_004_external_id_or_org_guard(condition):
    role = f"arn:aws:iam::{OTHER}:role/vendor"
    assert rules(doc(stmt({"AWS": role}, condition))) == []


@pytest.mark.parametrize(
    "condition",
    [
        {"StringEqualsIfExists": {"sts:ExternalId": "a1b2c3"}},
        {"StringLike": {"sts:ExternalId": "*"}},
        {"StringNotEquals": {"sts:ExternalId": "a1b2c3"}},
        {"Null": {"sts:ExternalId": "false"}},
    ],
)
def test_004_weak_external_id(condition):
    role = f"arn:aws:iam::{OTHER}:role/vendor"
    assert rules(doc(stmt({"AWS": role}, condition))) == ["CLOUDG-IAM-004"]


def test_004_external_id_value_is_redacted_in_evidence():
    role = f"arn:aws:iam::{OTHER}:root"
    policy = doc(stmt({"AWS": role}, {"StringEquals": {"sts:ExternalId": "s3cr3t-value"}}))
    found = classify_trust_policy(policy, account_id=OWN)
    assert [r.rule for r in found] == ["CLOUDG-IAM-003"]
    assert "s3cr3t-value" not in found[0].evidence
    assert "<redacted>" in found[0].evidence


def test_004_unknown_own_account_disables_cross_account_rules():
    assert rules(doc(stmt({"AWS": OTHER})), account_id=None) == []


def test_005_only_with_organisation_and_not_known_vendor():
    policy = doc(
        stmt({"AWS": f"arn:aws:iam::{OTHER}:role/x"}, {"StringEquals": {"sts:ExternalId": "e"}})
    )
    assert rules(policy) == []
    assert rules(policy, org_accounts={OWN}) == ["CLOUDG-IAM-005"]
    assert rules(policy, org_accounts={OWN}, known_accounts={OTHER: "Vendor"}) == []
    assert rules(policy, org_accounts={OWN, OTHER}) == []


def test_004_member_of_organisation_needs_no_external_id():
    policy = doc(stmt({"AWS": f"arn:aws:iam::{OTHER}:role/x"}))
    assert rules(policy, org_accounts={OWN, OTHER}) == []


# ----------------------------------------------------------------------
# 006 / 007 / 008: OIDC
# ----------------------------------------------------------------------


def test_006_github_without_sub_is_critical():
    found = classify_trust_policy(
        oidc(GH_ARN, {"StringEquals": {f"{GH}:aud": "sts.amazonaws.com"}}), account_id=OWN
    )
    assert [r.rule for r in found] == ["CLOUDG-IAM-006"]
    assert found[0].severity == Severity.CRITICAL


def test_006_github_no_condition_at_all():
    assert rules(oidc(GH_ARN)) == ["CLOUDG-IAM-006"]  # GitHub aud is shared: no 008


def test_006_eks_irsa_without_sub_is_high():
    policy = oidc(EKS_ARN, {"StringEquals": {f"{EKS}:aud": "sts.amazonaws.com"}})
    found = classify_trust_policy(policy, account_id=OWN)
    assert [(r.rule, r.severity) for r in found] == [("CLOUDG-IAM-006", Severity.HIGH)]


@pytest.mark.parametrize(
    "sub",
    [
        "repo:my-org/my-repo:ref:refs/heads/main",
        "repo:my-org/my-repo:environment:prod",
        "repo:my-org/my-repo:*",  # any branch of one repository
    ],
)
def test_007_github_narrow_subjects(sub):
    op = "StringLike" if "*" in sub else "StringEquals"
    assert rules(oidc(GH_ARN, {op: {f"{GH}:sub": sub}})) == []


@pytest.mark.parametrize(
    ("sub", "severity"),
    [
        ("*", Severity.CRITICAL),
        ("repo:*", Severity.CRITICAL),
        ("repo:my-org*", Severity.CRITICAL),  # also matches my-org-evil
        ("repo:my-org/*", Severity.MEDIUM),
        ("repo:my-org/repo-?:*", Severity.MEDIUM),
    ],
)
def test_007_github_wildcard_subjects(sub, severity):
    found = classify_trust_policy(oidc(GH_ARN, {"StringLike": {f"{GH}:sub": sub}}), account_id=OWN)
    assert [(r.rule, r.severity) for r in found] == [("CLOUDG-IAM-007", severity)]


def test_007_string_equals_star_is_literal():
    assert rules(oidc(GH_ARN, {"StringEquals": {f"{GH}:sub": "repo:*"}})) == []


def test_007_values_are_ored_operators_anded():
    ored = {"StringLike": {f"{GH}:sub": ["repo:org/app:*", "repo:*"]}}
    assert rules(oidc(GH_ARN, ored)) == ["CLOUDG-IAM-007"]
    anded = {
        "StringLike": {f"{GH}:sub": "repo:*"},
        "StringEquals": {f"{GH}:sub": "repo:org/app:ref:refs/heads/main"},
    }
    assert rules(oidc(GH_ARN, anded)) == []


def test_007_github_owner_claim_pins_the_tenant():
    cond = {
        "StringLike": {f"{GH}:sub": "*"},
        "StringEquals": {f"{GH}:repository_owner": "my-org"},
    }
    found = classify_trust_policy(oidc(GH_ARN, cond), account_id=OWN)
    assert [(r.rule, r.severity) for r in found] == [("CLOUDG-IAM-007", Severity.MEDIUM)]
    only_owner = {"StringEquals": {f"{GH}:repository_owner": "my-org"}}
    assert rules(oidc(GH_ARN, only_owner)) == []


def test_007_if_exists_still_counts_for_token_claims():
    cond = {"StringEqualsIfExists": {f"{GH}:sub": "repo:org/app:ref:refs/heads/main"}}
    assert rules(oidc(GH_ARN, cond)) == []


def test_007_negated_or_for_all_values_sub_does_not_count():
    neg = {"StringNotLike": {f"{GH}:sub": "repo:evil/*"}}
    assert rules(oidc(GH_ARN, neg)) == ["CLOUDG-IAM-006"]
    vacuous = {"ForAllValues:StringEquals": {f"{GH}:sub": "repo:org/app:ref:refs/heads/main"}}
    assert rules(oidc(GH_ARN, vacuous)) == ["CLOUDG-IAM-006"]


def test_007_condition_key_of_another_issuer_does_not_count():
    other = {"StringEquals": {f"{EKS}:sub": "system:serviceaccount:ns:sa"}}
    assert rules(oidc(GH_ARN, other)) == ["CLOUDG-IAM-006"]


def test_github_enterprise_issuer_path():
    issuer = f"{GH}/my-enterprise"
    arn = f"arn:aws:iam::{OWN}:oidc-provider/{issuer}"
    assert rules(oidc(arn)) == ["CLOUDG-IAM-006"]
    assert rules(oidc(arn, {"StringLike": {f"{issuer}:sub": "repo:org/app:*"}})) == []


@pytest.mark.parametrize(
    ("sub", "expected"),
    [
        ("system:serviceaccount:payments:api", []),
        ("system:serviceaccount:payments:api-*", []),
        ("system:serviceaccount:payments:*", [("CLOUDG-IAM-007", Severity.MEDIUM)]),
        ("system:serviceaccount:*", [("CLOUDG-IAM-007", Severity.HIGH)]),
        ("*", [("CLOUDG-IAM-007", Severity.HIGH)]),
    ],
)
def test_007_eks_irsa_subjects(sub, expected):
    cond = {"StringLike": {f"{EKS}:sub": sub, f"{EKS}:aud": "sts.amazonaws.com"}}
    found = classify_trust_policy(oidc(EKS_ARN, cond), account_id=OWN)
    assert [(r.rule, r.severity) for r in found] == expected


def test_008_eks_without_aud():
    cond = {"StringEquals": {f"{EKS}:sub": "system:serviceaccount:ns:sa"}}
    assert rules(oidc(EKS_ARN, cond)) == ["CLOUDG-IAM-008"]


def test_terraform_cloud():
    tfc = "app.terraform.io"
    arn = f"arn:aws:iam::{OWN}:oidc-provider/{tfc}"
    good = {
        "StringEquals": {f"{tfc}:aud": "aws.workload.identity"},
        "StringLike": {f"{tfc}:sub": "organization:acme:project:infra:workspace:prod:run_phase:*"},
    }
    assert rules(oidc(arn, good)) == []
    org_wide = {
        "StringEquals": {f"{tfc}:aud": "aws.workload.identity"},
        "StringLike": {f"{tfc}:sub": "organization:acme:*"},
    }
    assert [
        (r.rule, r.severity) for r in classify_trust_policy(oidc(arn, org_wide), account_id=OWN)
    ] == [("CLOUDG-IAM-007", Severity.MEDIUM)]
    assert rules(oidc(arn)) == ["CLOUDG-IAM-006", "CLOUDG-IAM-008"]
    assert risk(oidc(arn), "CLOUDG-IAM-006").severity == Severity.CRITICAL


def test_gitlab():
    arn = f"arn:aws:iam::{OWN}:oidc-provider/gitlab.com"
    narrow = {"StringLike": {"gitlab.com:sub": "project_path:grp/app:ref_type:branch:ref:*"}}
    assert rules(oidc(arn, narrow)) == []
    group = {"StringLike": {"gitlab.com:sub": "project_path:grp/*"}}
    assert risk(oidc(arn, group), "CLOUDG-IAM-007").severity == Severity.MEDIUM
    anyone = {"StringLike": {"gitlab.com:sub": "project_path:*"}}
    assert risk(oidc(arn, anyone), "CLOUDG-IAM-007").severity == Severity.CRITICAL


def test_bitbucket_and_circleci_issuers_are_per_tenant():
    bb = "api.bitbucket.org/2.0/workspaces/acme/pipelines-config/identity/oidc"
    bb_arn = f"arn:aws:iam::{OWN}:oidc-provider/{bb}"
    assert risk(oidc(bb_arn), "CLOUDG-IAM-006").severity == Severity.HIGH
    assert risk(oidc(bb_arn, {"StringLike": {f"{bb}:sub": "*"}}), "CLOUDG-IAM-007").severity == (
        Severity.MEDIUM
    )
    assert rules(oidc(bb_arn, {"StringLike": {f"{bb}:sub": "{repo-uuid}:*"}})) == []
    cc = "oidc.circleci.com/org/0f1e2d3c"
    cc_arn = f"arn:aws:iam::{OWN}:oidc-provider/{cc}"
    proj = {"StringLike": {f"{cc}:sub": "org/0f1e2d3c/project/abc123/user/*"}}
    assert rules(oidc(cc_arn, proj)) == []
    any_proj = {"StringLike": {f"{cc}:sub": "org/0f1e2d3c/project/*"}}
    assert risk(oidc(cc_arn, any_proj), "CLOUDG-IAM-007").severity == Severity.MEDIUM


def test_cognito_and_google_need_aud():
    cognito = "cognito-identity.amazonaws.com"
    assert rules(oidc(cognito)) == ["CLOUDG-IAM-006"]
    good = {
        "StringEquals": {f"{cognito}:aud": "us-east-1:pool-id"},
        "ForAnyValue:StringLike": {f"{cognito}:amr": "authenticated"},
    }
    assert rules(oidc(cognito, good)) == []
    assert (
        rules(oidc("accounts.google.com", {"StringEquals": {"accounts.google.com:aud": "1"}})) == []
    )
    assert risk(oidc("accounts.google.com"), "CLOUDG-IAM-006").severity == Severity.CRITICAL


def test_generic_issuer():
    issuer = "idp.example.com/oauth2"
    arn = f"arn:aws:iam::{OWN}:oidc-provider/{issuer}"
    assert rules(oidc(arn)) == ["CLOUDG-IAM-006", "CLOUDG-IAM-008"]
    cond = {"StringEquals": {f"{issuer}:sub": "svc-a", f"{issuer}:aud": "aws"}}
    assert rules(oidc(arn, cond)) == []
    star = {"StringLike": {f"{issuer}:sub": "*"}, "StringEquals": {f"{issuer}:aud": "aws"}}
    assert risk(oidc(arn, star), "CLOUDG-IAM-007").severity == Severity.HIGH


# ----------------------------------------------------------------------
# 009 SAML, 010 Pod Identity, 011 stale ids, 012 NotPrincipal
# ----------------------------------------------------------------------


def test_009_saml():
    policy = doc(stmt({"Federated": SAML_ARN}, action="sts:AssumeRoleWithSAML"))
    assert rules(policy) == ["CLOUDG-IAM-009"]
    aud = {"StringEquals": {"SAML:aud": "https://signin.aws.amazon.com/saml"}}
    assert rules(doc(stmt({"Federated": SAML_ARN}, aud, "sts:AssumeRoleWithSAML"))) == []
    weak = {"StringNotEquals": {"SAML:aud": "x"}}
    assert rules(doc(stmt({"Federated": SAML_ARN}, weak, "sts:AssumeRoleWithSAML"))) == [
        "CLOUDG-IAM-009"
    ]


def test_010_pod_identity():
    principal = {"Service": "pods.eks.amazonaws.com"}
    actions = ["sts:AssumeRole", "sts:TagSession"]
    assert rules(doc(stmt(principal, action=actions))) == ["CLOUDG-IAM-010"]
    scoped = {
        "StringEquals": {
            "aws:RequestTag/kubernetes-namespace": "payments",
            "aws:RequestTag/kubernetes-service-account": "api",
        }
    }
    assert rules(doc(stmt(principal, scoped, actions))) == []
    star = {"StringLike": {"aws:RequestTag/kubernetes-namespace": "*"}}
    assert rules(doc(stmt(principal, star, actions))) == ["CLOUDG-IAM-010"]


def test_ordinary_service_trust_is_not_flagged():
    assert rules(doc(stmt({"Service": ["ec2.amazonaws.com", "lambda.amazonaws.com"]}))) == []


def test_011_stale_unique_ids():
    policy = doc(stmt({"AWS": ["AROAJ2EXAMPLE7ABCDEFG", "AIDAJ2EXAMPLE7ABCDEFG"]}))
    assert rules(policy) == ["CLOUDG-IAM-011", "CLOUDG-IAM-011"]
    # an access key id (AKIA) or a short string is not a principal unique id
    assert rules(doc(stmt({"AWS": "AKIAJ2EXAMPLE7ABCDEFG"}))) == []


def test_012_not_principal():
    policy = doc({"Effect": "Allow", "NotPrincipal": {"AWS": OTHER}, "Action": "sts:AssumeRole"})
    assert rules(policy) == ["CLOUDG-IAM-012"]


# ----------------------------------------------------------------------
# Resource policies: 020 / 021 / 022 (and 011 / 012)
# ----------------------------------------------------------------------


def test_020_public_bucket_policy():
    policy = doc(stmt("*", action="s3:GetObject", Resource="arn:aws:s3:::b/*"))
    found = classify_resource_policy(policy, account_id=OWN)
    assert [(r.rule, r.severity, r.policy_kind) for r in found] == [
        ("CLOUDG-IAM-020", Severity.HIGH, "resource")
    ]


def test_021_resource_policy_with_weak_condition():
    cond = {"Bool": {"aws:SecureTransport": "true"}}
    assert res_rules(doc(stmt({"AWS": "*"}, cond, "sqs:SendMessage"))) == ["CLOUDG-IAM-021"]


def test_020_resource_policy_restricted():
    cond = {"StringEquals": {"aws:SourceVpce": "vpce-1a2b"}}
    assert res_rules(doc(stmt({"AWS": "*"}, cond, "s3:GetObject"))) == []
    deny_guard = doc(
        stmt("*", action="s3:GetObject"),
        stmt("*", {"StringNotEquals": {"aws:PrincipalOrgID": "o-abc"}}, "s3:*", "Deny"),
    )
    assert res_rules(deny_guard) == []


def test_022_service_principal_without_source():
    policy = doc(stmt({"Service": "sns.amazonaws.com"}, action="sqs:SendMessage"))
    assert res_rules(policy) == ["CLOUDG-IAM-022"]
    for cond in (
        {"ArnEquals": {"aws:SourceArn": f"arn:aws:sns:eu-west-1:{OWN}:topic"}},
        {"StringEquals": {"aws:SourceAccount": OWN}},
        {"StringEquals": {"aws:SourceOrgID": "o-abc123"}},
        {"ArnLike": {"aws:SourceArn": "arn:aws:s3:::my-bucket"}},  # S3 ARNs have no account
    ):
        assert res_rules(doc(stmt({"Service": "sns.amazonaws.com"}, cond, "sqs:SendMessage"))) == []
    for weak in (
        {"ArnLike": {"aws:SourceArn": "arn:aws:sns:*:*:topic"}},
        {"ArnLike": {"aws:SourceArn": "arn:aws:s3:::*"}},
        {"StringEqualsIfExists": {"aws:SourceAccount": OWN}},
        {"StringLike": {"aws:SourceAccount": "*"}},
    ):
        assert res_rules(doc(stmt({"Service": "s3.amazonaws.com"}, weak, "sqs:SendMessage"))) == [
            "CLOUDG-IAM-022"
        ]


def test_resource_policy_trust_only_rules_do_not_fire():
    policy = doc(
        stmt({"AWS": f"arn:aws:iam::{OTHER}:root"}, action="s3:GetObject"),
        stmt({"Federated": GH_ARN}, action="s3:GetObject"),
        stmt({"Service": "pods.eks.amazonaws.com"}, {"StringEquals": {"aws:SourceAccount": OWN}}),
    )
    assert res_rules(policy) == []


def test_resource_policy_stale_and_not_principal():
    policy = doc(
        stmt({"AWS": "AROAJ2EXAMPLE7ABCDEFG"}, action="kms:Decrypt"),
        {"Effect": "Allow", "NotPrincipal": {"AWS": OTHER}, "Action": "kms:*"},
    )
    assert res_rules(policy) == ["CLOUDG-IAM-011", "CLOUDG-IAM-012"]


# ----------------------------------------------------------------------
# Document shapes and determinism
# ----------------------------------------------------------------------


def test_document_shapes():
    policy = doc(stmt("*"))
    as_json = json.dumps(policy)
    assert rules(as_json) == ["CLOUDG-IAM-001"]
    assert rules(quote(as_json)) == ["CLOUDG-IAM-001"]  # URL-encoded, as IAM returns it
    single = {"Statement": stmt("*")}  # a single statement object
    assert rules(single) == ["CLOUDG-IAM-001"]
    for empty in (None, "", "not json", {}, {"Statement": "x"}, {"Statement": [1, "a"]}, []):
        assert rules(empty) == []


def test_principal_keys_are_case_insensitive_and_malformed_conditions_ignored():
    assert rules(doc(stmt({"aws": "*"}))) == ["CLOUDG-IAM-001"]
    assert rules(doc(stmt("*", {"StringEquals": "oops"}))) == ["CLOUDG-IAM-002"]
    assert rules(doc(stmt("*", ["not", "a", "mapping"]))) == ["CLOUDG-IAM-001"]


def test_risk_fields_and_key():
    policy = doc(stmt("*", Sid="Open"))
    found = classify_trust_policy(policy, account_id=OWN)
    assert found[0].sid == "Open"
    assert found[0].statement_index == 0
    assert found[0].key == "Open|CLOUDG-IAM-001|*"
    assert json.loads(found[0].evidence)["Sid"] == "Open"


def test_evidence_is_truncated():
    many = [f"arn:aws:iam::{OTHER}:role/r{i:04d}" for i in range(300)]
    found = classify_trust_policy(doc(stmt({"AWS": many})), account_id=OWN)
    assert found and all(len(r.evidence) <= 1500 for r in found)


def test_classification_is_deterministic():
    policy = doc(
        stmt({"AWS": [f"arn:aws:iam::{OTHER}:root", "*", "AROAJ2EXAMPLE7ABCDEFG"]}),
        stmt(
            {"Federated": [GH_ARN, SAML_ARN]},
            action=["sts:AssumeRoleWithWebIdentity", "sts:AssumeRoleWithSAML"],
        ),
    )
    first = classify_trust_policy(policy, account_id=OWN, org_accounts={OWN})
    for _ in range(3):
        assert classify_trust_policy(policy, account_id=OWN, org_accounts={OWN}) == first
    assert [r.rule for r in first] == [
        "CLOUDG-IAM-001",
        "CLOUDG-IAM-003",
        "CLOUDG-IAM-004",
        "CLOUDG-IAM-005",
        "CLOUDG-IAM-011",
        "CLOUDG-IAM-006",
        "CLOUDG-IAM-009",
    ]
