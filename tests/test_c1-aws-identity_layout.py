"""The AWS identity modules after their split into private helpers.

``aws_privesc`` and ``aws_trust`` were split into ``_aws_privesc_*`` and
``_aws_trust_*`` helper modules, and :func:`aws_policy.evaluate` gained an
:class:`EvaluationRequest`. These tests pin what callers rely on: every public
name is still importable from the module it lived in, the evaluator still
takes the old keyword arguments, rule CLOUDG-IAM-102 keeps its id under its
new constant name, and the helpers pulled out of long functions behave as the
code they replaced.
"""

from __future__ import annotations

import dataclasses
import importlib

import pytest

from cloudg.identity import aws_policy, aws_privesc, aws_trust
from cloudg.identity._aws_privesc_inventory import (
    _attachments,
    _build_inventory,
    _group_ids,
    _managed_policy,
)
from cloudg.identity._aws_trust_conditions import _deny_guard, _guard_key
from cloudg.identity.aws_policy import (
    Decision,
    EvaluationRequest,
    Mode,
    PolicySet,
    evaluate,
    parse_policy,
)
from cloudg.schema.models import AssetType, CloudAsset, CloudProvider

ACCT = "111122223333"
OTHER = "444455556666"
USER = f"arn:aws:iam::{ACCT}:user/alice"
ADMIN_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"

# Public names of each module before the split (their __all__ plus the public
# module constants callers may have used).
PUBLIC_NAMES = {
    "cloudg.identity.aws_policy": [
        "Decision",
        "Evaluation",
        "Mode",
        "PolicySet",
        "Statement",
        "TrustMatch",
        "account_of",
        "arn_matches",
        "combine",
        "evaluate",
        "is_admin",
        "load_document",
        "parse_policy",
        "parse_policies",
        "trust_match",
        "trusted_services",
        "AWS_EVALUATION_LOGIC_URL",
    ],
    "cloudg.identity.aws_privesc": [
        "ADMIN_SINK_PREFIX",
        "AWS_MANAGED_POLICIES",
        "CATALOGUE_PATH",
        "Primitive",
        "Requirement",
        "admin_sink",
        "derive",
        "findings",
        "load_catalogue",
        "RULE_ESCALATE",
        "RULE_TAKEOVER_ADMIN_WORKLOAD",
    ],
    "cloudg.identity.aws_trust": [
        "ANY_PRINCIPAL_NODE",
        "RESOURCE_POLICY_TYPES",
        "RULES",
        "RuleInfo",
        "TrustRisk",
        "account_node_id",
        "classify_resource_policy",
        "classify_trust_policy",
        "derive",
        "findings",
        "load_known_accounts",
        "oidc_node_id",
        "principal_node_id",
        "saml_node_id",
        "service_node_id",
    ],
}
# Public module constants that were never in __all__.
NOT_IN_ALL = {"AWS_EVALUATION_LOGIC_URL", "RULE_ESCALATE", "RULE_TAKEOVER_ADMIN_WORKLOAD"}


def doc(*statements: dict) -> dict:
    return {"Version": "2012-10-17", "Statement": list(statements)}


def allow(action, resource="*", **extra) -> dict:
    return {"Effect": "Allow", "Action": action, "Resource": resource, **extra}


def pset(*statements: dict) -> PolicySet:
    return PolicySet(identity=parse_policy(doc(*statements)))


def asset(asset_id, asset_type, *, arn=None, name=None, account=ACCT, **kw) -> CloudAsset:
    return CloudAsset(
        id=asset_id,
        arn=arn,
        name=name or asset_id,
        asset_type=asset_type,
        provider=CloudProvider.AWS,
        account_id=account,
        **kw,
    )


# ── Public names stay where they were ──


@pytest.mark.parametrize("module_name", sorted(PUBLIC_NAMES))
def test_every_public_name_is_still_importable(module_name):
    module = importlib.import_module(module_name)
    missing = [n for n in PUBLIC_NAMES[module_name] if not hasattr(module, n)]
    assert missing == []


@pytest.mark.parametrize("module_name", sorted(PUBLIC_NAMES))
def test_all_still_lists_every_name_it_listed(module_name):
    module = importlib.import_module(module_name)
    listed = set(PUBLIC_NAMES[module_name]) - NOT_IN_ALL
    assert listed <= set(module.__all__)
    assert all(hasattr(module, n) for n in module.__all__)


def test_helper_modules_hold_the_same_objects_the_public_modules_export():
    from cloudg.identity import _aws_privesc_matchers, _aws_trust_edges

    assert aws_privesc.admin_sink is _aws_privesc_matchers.admin_sink
    assert aws_privesc.ADMIN_SINK_PREFIX == "aws-account-admin:"
    assert aws_trust.account_node_id is _aws_trust_edges.account_node_id
    assert aws_trust.ANY_PRINCIPAL_NODE == "aws-any-principal"


def test_node_ids_keep_their_spelling():
    assert aws_trust.account_node_id(ACCT) == f"aws-account:{ACCT}"
    assert aws_trust.oidc_node_id("gitlab.com") == "oidc:gitlab.com"
    assert aws_trust.saml_node_id("arn:x") == "saml:arn:x"
    assert aws_trust.service_node_id("lambda.amazonaws.com") == "aws-service:lambda.amazonaws.com"
    assert aws_trust.principal_node_id("arn:y") == "aws-principal:arn:y"
    assert aws_privesc.admin_sink("") == "aws-account-admin:unknown"


# ── Rule 102 under its new constant name ──


def test_admin_role_handoff_keeps_rule_id_102():
    assert aws_privesc.RULE_ADMIN_ROLE_HANDOFF == "CLOUDG-IAM-102"
    assert aws_privesc.RULE_ESCALATE == "CLOUDG-IAM-101"
    assert aws_privesc.RULE_TAKEOVER_ADMIN_WORKLOAD == "CLOUDG-IAM-103"
    assert not hasattr(aws_privesc, "RULE_PASS_ADMIN_ROLE")


# ── EvaluationRequest ──


def test_request_gives_the_same_result_as_keyword_arguments():
    p = pset(allow("iam:CreateAccessKey", "arn:aws:iam::*:user/${aws:username}"))
    context = {"aws:username": "alice"}
    by_kw = evaluate(p, "iam:CreateAccessKey", USER, context=context, mode=Mode.CAUTIOUS)
    request = EvaluationRequest(context=context, mode=Mode.CAUTIOUS)
    by_request = evaluate(p, "iam:CreateAccessKey", USER, request=request)
    assert by_request == by_kw
    assert by_request.decision is Decision.ALLOWED


def test_no_request_and_default_request_are_the_same():
    p = pset(allow("s3:GetObject"))
    assert evaluate(p, "s3:GetObject", "*") == evaluate(
        p, "s3:GetObject", "*", request=EvaluationRequest()
    )


def test_keyword_arguments_override_the_request():
    cond = {"Bool": {"aws:MultiFactorAuthPresent": "true"}}
    p = pset(allow("s3:GetObject", Condition=cond))
    request = EvaluationRequest(mode=Mode.CAUTIOUS)
    assert evaluate(p, "s3:GetObject", "*", request=request).decision is Decision.DENIED
    overridden = evaluate(p, "s3:GetObject", "*", request=request, mode=Mode.ATTACKER)
    assert overridden.decision is Decision.CONDITIONAL
    assert request.mode is Mode.CAUTIOUS  # the request itself is not changed


def test_request_carries_cross_account_resource_policy():
    other_user = f"arn:aws:iam::{OTHER}:user/eve"
    rp = parse_policy(doc(allow("s3:GetObject", Principal={"AWS": other_user})))
    request = EvaluationRequest(resource_policy=rp, principal_arn=other_user, same_account=False)
    assert evaluate(pset(), "s3:GetObject", "x", request=request).decision is Decision.DENIED
    both = evaluate(pset(allow("s3:GetObject")), "s3:GetObject", "x", request=request)
    assert both.decision is Decision.ALLOWED


def test_request_without_identity_requirement():
    request = EvaluationRequest(identity_required=False)
    assert evaluate(pset(), "sts:AssumeRole", "x", request=request).decision is Decision.ALLOWED
    assert evaluate(pset(), "sts:AssumeRole", "x").decision is Decision.DENIED


def test_unknown_keyword_is_a_type_error():
    with pytest.raises(TypeError):
        evaluate(pset(), "s3:GetObject", "*", contxt={})  # type: ignore[call-arg]


def test_request_is_positional_only_up_to_resource():
    with pytest.raises(TypeError):
        evaluate(pset(), "s3:GetObject", "*", EvaluationRequest())  # type: ignore[misc]


def test_request_is_frozen_and_defaults_match_the_evaluator():
    request = EvaluationRequest()
    with pytest.raises(dataclasses.FrozenInstanceError):
        request.mode = Mode.CAUTIOUS  # type: ignore[misc]
    assert request == EvaluationRequest(
        context=None,
        mode=Mode.ATTACKER,
        identity_required=True,
        boundary_required=True,
        resource_policy=(),
        principal_arn=None,
        same_account=True,
    )
    assert set(aws_policy.EvaluationOptions.__annotations__) == {
        f.name for f in dataclasses.fields(EvaluationRequest)
    }


# ── Helpers pulled out of long functions ──


def test_attachments_relations_complete_raw_data():
    role = asset(
        "r1",
        AssetType.IAM_ROLE,
        arn=f"arn:aws:iam::{ACCT}:role/r1",
        raw_data={"AttachedManagedPolicies": [{"PolicyArn": "arn:p2"}]},
        metadata={
            "relations": [
                {"edge": "IAM_POLICY_ATTACHMENT", "target": "arn:p1"},
                {"relationship": "PERMISSION_BOUNDARY_LIMITS", "target": "arn:b1"},
                {"relationship": "PERMISSION_BOUNDARY_LIMITS", "target": "arn:b2"},
            ]
        },
    )
    inline, attached, boundary = _attachments(role)
    assert (inline, attached, boundary) == ([], ["arn:p1", "arn:p2"], "arn:b1")


def test_attachments_raw_boundary_wins_over_relations():
    role = asset(
        "r1",
        AssetType.IAM_ROLE,
        raw_data={"PermissionsBoundary": {"PermissionsBoundaryArn": "arn:raw"}},
        metadata={
            "relations": [{"relationship": "PERMISSION_BOUNDARY_LIMITS", "target": "arn:rel"}]
        },
    )
    assert _attachments(role)[2] == "arn:raw"


def test_attachments_opt_in_bundle_ignores_raw_data():
    bundle = {"inline": [{"document": doc(allow("s3:*"))}, "junk"], "attached": [{"arn": ""}]}
    role = asset(
        "r1",
        AssetType.IAM_ROLE,
        raw_data={"AttachedManagedPolicies": [{"PolicyArn": "arn:p2"}]},
        metadata={"iam_policy_documents": bundle},
    )
    assert _attachments(role) == ([doc(allow("s3:*"))], [], "")


def test_managed_policy_versions_from_raw_data_and_admin_flag():
    raw = {
        "PolicyVersionList": [
            {"VersionId": "v1", "IsDefaultVersion": False, "Document": doc(allow("*"))},
            {"VersionId": "v2", "IsDefaultVersion": True, "Document": doc(allow("s3:*"))},
        ]
    }
    pol = _managed_policy(asset("p", AssetType.IAM_POLICY, arn="arn:p", raw_data=raw))
    assert [v[:2] for v in pol.versions] == [("v1", False), ("v2", True)]
    assert pol.default == parse_policy(doc(allow("s3:*")))
    flagged = asset("q", AssetType.IAM_POLICY, arn="arn:q", metadata={"grants_admin": True})
    assert _managed_policy(flagged).default == parse_policy(doc(allow("*")))
    unknown = _managed_policy(asset("u", AssetType.IAM_POLICY, arn="arn:u"))
    assert unknown.default is None and unknown.versions is None


def test_group_ids_match_by_name_only_in_the_users_account():
    alice = asset(
        "u1", AssetType.IAM_USER, arn=USER, name="alice", metadata={"groups": ["devs", "ops"]}
    )
    devs = asset("g1", AssetType.IAM_GROUP, arn=f"arn:aws:iam::{ACCT}:group/devs", name="devs")
    ops = asset(
        "g2", AssetType.IAM_GROUP, arn=f"arn:aws:iam::{OTHER}:group/ops", name="ops", account=OTHER
    )
    inv = _build_inventory([alice, devs, ops], [], {})
    assert inv.principals["u1"].group_ids == ("g1",)
    assert _group_ids(inv, inv.principals["u1"], []) == ("g1",)


def test_workloads_follow_instance_profiles_to_their_role():
    role = asset("r1", AssetType.IAM_ROLE, arn=f"arn:aws:iam::{ACCT}:role/r1")
    profile = asset(
        "ip1",
        AssetType.INSTANCE_PROFILE,
        arn=f"arn:aws:iam::{ACCT}:instance-profile/ip1",
        metadata={"relations": [{"edge": "ASSUMES_ROLE", "target": "r1"}]},
    )
    vm = asset(
        "i-1",
        AssetType.EC2,
        arn="arn:aws:ec2:eu-west-1:111122223333:instance/i-1",
        raw_data={"IamInstanceProfile": {"Arn": profile.arn}},
    )
    lonely = asset("i-2", AssetType.EC2, arn="arn:aws:ec2:eu-west-1:111122223333:instance/i-2")
    inv = _build_inventory([role, profile, vm, lonely], [], {})
    assert inv.has_profiles and inv.profile_roles == {"r1"}
    assert [(w.asset.id, w.role_ids) for w in inv.workloads] == [("i-1", ("r1",))]


def _deny(condition: dict) -> dict:
    return {
        "Effect": "Deny",
        "Principal": {"AWS": "*"},
        "Action": "sts:AssumeRole",
        "Condition": condition,
    }


def test_deny_guard_with_a_negated_trusted_key():
    guard = _deny_guard(_deny({"StringNotEquals": {"aws:PrincipalOrgID": "o-abc123"}}))
    assert guard is not None and guard.keys == frozenset({"aws:principalorgid"})


@pytest.mark.parametrize(
    "condition",
    [
        {"StringNotEqualsIfExists": {"aws:PrincipalOrgID": "o-abc123"}},
        {"ForAnyValue:StringNotEquals": {"aws:PrincipalOrgID": "o-abc123"}},
        {"StringEquals": {"aws:PrincipalOrgID": "o-abc123"}},
        {"StringNotEquals": {"aws:username": "bob"}},
        {"StringNotLike": {"aws:PrincipalOrgID": "*"}},
    ],
)
def test_deny_guard_rejects_conditions_that_do_not_guard(condition):
    assert _deny_guard(_deny(condition)) is None


def test_deny_guard_allows_service_exemptions_beside_the_guard():
    cond = {
        "StringNotEquals": {"aws:PrincipalOrgID": "o-abc123"},
        "BoolIfExists": {"aws:PrincipalIsAWSService": "false"},
    }
    assert _deny_guard(_deny(cond)) is not None


def test_guard_key_needs_a_plain_negated_trusted_key():
    from cloudg.identity._aws_trust_conditions import _conditions

    good = _conditions(_deny({"StringNotEquals": {"aws:SourceAccount": ACCT}}))[0]
    bad = _conditions(_deny({"StringNotEquals": {"aws:SourceAccount": "12"}}))[0]
    assert _guard_key(good) is True
    assert _guard_key(bad) is False


def test_trust_role_edges_add_can_federate_for_an_issuer():
    role = asset(
        "r1",
        AssetType.IAM_ROLE,
        arn=f"arn:aws:iam::{ACCT}:role/ci",
        name="ci",
        metadata={
            "assume_role_policy": doc(
                {
                    "Effect": "Allow",
                    "Principal": {
                        "Federated": f"arn:aws:iam::{ACCT}:oidc-provider/gitlab.com",
                        "AWS": f"arn:aws:iam::{OTHER}:root",
                    },
                    "Action": ["sts:AssumeRoleWithWebIdentity", "sts:AssumeRole"],
                }
            )
        },
    )
    graph = aws_trust.derive([role])
    kinds = sorted((s, t, d["kind"]) for s, t, d in graph.edges())
    assert kinds == [
        ("oidc:gitlab.com", "r1", "CAN_FEDERATE"),
        ("r1", f"aws-account:{OTHER}", "TRUSTS"),
        ("r1", "oidc:gitlab.com", "TRUSTS"),
    ]
