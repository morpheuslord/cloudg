"""Tests for the AWS privilege-escalation edges (cloudg.identity.aws_privesc)."""

from __future__ import annotations

import random

import pytest

from cloudg.identity.aws_policy import Mode
from cloudg.identity.aws_privesc import (
    AWS_MANAGED_POLICIES,
    CATALOGUE_PATH,
    admin_sink,
    derive,
    findings,
    load_catalogue,
)
from cloudg.identity.model import CONFIDENCE_CONDITIONAL, CONFIDENCE_DEFINITE, IdentityEdgeKind
from cloudg.schema.models import (
    AssetType,
    CloudAsset,
    CloudProvider,
    EdgeType,
    NetworkEdge,
    Severity,
)

ACCT = "111122223333"
OTHER = "444455556666"
SINK = admin_sink(ACCT)
ADMIN_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"


# ── Fixture builders (inventory-mapper shapes, opt-in policy documents) ──


def doc(*statements: dict) -> dict:
    return {"Version": "2012-10-17", "Statement": list(statements)}


def allow(action, resource="*", **extra) -> dict:
    return {"Effect": "Allow", "Action": action, "Resource": resource, **extra}


def deny(action, resource="*", **extra) -> dict:
    return {"Effect": "Deny", "Action": action, "Resource": resource, **extra}


def _bundle(statements, attached=(), boundary=None) -> dict:
    inline = [{"name": "inline", "document": doc(*statements)}] if statements else []
    return {
        "inline": inline,
        "attached": [{"arn": a, "name": a.rsplit("/", 1)[-1]} for a in attached],
        "boundary": boundary,
    }


def user(name, *statements, attached=(), boundary=None, groups=(), account=ACCT) -> CloudAsset:
    return CloudAsset(
        id=f"user-{name}",
        arn=f"arn:aws:iam::{account}:user/{name}",
        name=name,
        asset_type=AssetType.IAM_USER,
        provider=CloudProvider.AWS,
        account_id=account,
        metadata={
            "groups": list(groups),
            "iam_policy_documents": _bundle(statements, attached, boundary),
        },
    )


def group(name, *statements, attached=()) -> CloudAsset:
    return CloudAsset(
        id=f"group-{name}",
        arn=f"arn:aws:iam::{ACCT}:group/{name}",
        name=name,
        asset_type=AssetType.IAM_GROUP,
        provider=CloudProvider.AWS,
        account_id=ACCT,
        metadata={"iam_policy_documents": _bundle(statements, attached)},
    )


def trust(*principals: dict, condition=None) -> dict:
    statements = []
    for p in principals:
        st = {"Effect": "Allow", "Principal": p, "Action": "sts:AssumeRole"}
        if condition:
            st["Condition"] = condition
        statements.append(st)
    return doc(*statements)


def role(name, *statements, trust_doc=None, attached=(), boundary=None, account=ACCT) -> CloudAsset:
    return CloudAsset(
        id=f"role-{name}",
        arn=f"arn:aws:iam::{account}:role/{name}",
        name=name,
        asset_type=AssetType.IAM_ROLE,
        provider=CloudProvider.AWS,
        account_id=account,
        metadata={
            "assume_role_policy": trust_doc or doc(),
            "iam_policy_documents": _bundle(statements, attached, boundary),
        },
    )


def service_role(name, service, *statements, attached=()) -> CloudAsset:
    return role(name, *statements, trust_doc=trust({"Service": service}), attached=attached)


def policy_asset(name, versions) -> CloudAsset:
    """Customer-managed policy with (version_id, is_default, document) versions."""
    return CloudAsset(
        id=f"policy-{name}",
        arn=f"arn:aws:iam::{ACCT}:policy/{name}",
        name=name,
        asset_type=AssetType.IAM_POLICY,
        provider=CloudProvider.AWS,
        account_id=ACCT,
        metadata={
            "iam_policy_versions": [
                {"version_id": v, "is_default": d, "document": body} for v, d, body in versions
            ]
        },
    )


def workload(asset_id, arn, asset_type=AssetType.LAMBDA_FUNCTION) -> CloudAsset:
    return CloudAsset(
        id=asset_id,
        arn=arn,
        name=asset_id,
        asset_type=asset_type,
        provider=CloudProvider.AWS,
        account_id=ACCT,
    )


def runs_on(src: CloudAsset, dst: CloudAsset) -> NetworkEdge:
    return NetworkEdge(
        source_id=src.id, target_id=dst.id, edge_type=EdgeType.ASSUMES_ROLE, relationship="RUNS_ON"
    )


def admin_role(name="admin", trust_doc=None) -> CloudAsset:
    return role(name, trust_doc=trust_doc or doc(), attached=[ADMIN_ARN])


def edges_of(graph, source=None, target=None, kind=None, primitive=None):
    return [
        (u, v, d)
        for u, v, d in graph.edges()
        if (source is None or u == source)
        and (target is None or v == target)
        and (kind is None or d["kind"] == kind.value)
        and (primitive is None or d["primitive_id"] == primitive)
    ]


def one_edge(graph, **kw) -> dict:
    found = edges_of(graph, **kw)
    assert len(found) == 1, found
    return found[0][2]


def rules(graph, assets) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for f in findings(graph, assets):
        out.setdefault(f.source_finding_id, []).append(f.resource_id)
    return out


# ── Catalogue ──


def test_catalogue_loads_with_unique_ids_and_valid_kinds():
    catalogue = load_catalogue()
    ids = [p.id for p in catalogue]
    assert len(ids) == len(set(ids)) > 90
    assert ids == sorted(ids)
    assert all(isinstance(p.edge_kind, IdentityEdgeKind) for p in catalogue)
    assert all(p.source_url.startswith("https://") for p in catalogue)
    assert all(p.requires for p in catalogue)


def test_catalogue_credits_pathfinding_cloud():
    header = CATALOGUE_PATH.read_text(encoding="utf-8").split("version:", 1)[0]
    assert (
        "NOTICE" in header
        and "Datadog's pathfinding.cloud catalogue" in header
        and "Apache License 2.0" in header
    )
    from_pf = [p for p in load_catalogue() if p.source == "pathfinding.cloud"]
    assert from_pf and all(p.source_url.startswith("https://pathfinding.cloud/") for p in from_pf)


@pytest.mark.parametrize(
    "action",
    [
        "iam:CreatePolicyVersion",
        "iam:SetDefaultPolicyVersion",
        "iam:AttachUserPolicy",
        "iam:AttachRolePolicy",
        "iam:AttachGroupPolicy",
        "iam:PutUserPolicy",
        "iam:PutRolePolicy",
        "iam:PutGroupPolicy",
        "iam:AddUserToGroup",
        "iam:CreateAccessKey",
        "iam:CreateLoginProfile",
        "iam:UpdateLoginProfile",
        "iam:UpdateAssumeRolePolicy",
        "iam:DeleteUserPermissionsBoundary",
        "iam:PutRolePermissionsBoundary",
        "sts:AssumeRole",
        "lambda:CreateFunction",
        "ec2:RunInstances",
        "ecs:RunTask",
        "glue:CreateDevEndpoint",
        "cloudformation:CreateStack",
        "codebuild:CreateProject",
        "sagemaker:CreateNotebookInstance",
        "datapipeline:CreatePipeline",
        "autoscaling:CreateAutoScalingGroup",
        "lambda:UpdateFunctionCode",
        "ssm:SendCommand",
        "ssm:StartSession",
        "ec2-instance-connect:SendSSHPublicKey",
        "codebuild:StartBuild",
        "glue:UpdateDevEndpoint",
        "sagemaker:CreatePresignedNotebookInstanceUrl",
        "ecs:ExecuteCommand",
        "cloudformation:UpdateStack",
    ],
)
def test_catalogue_covers_required_families(action):
    assert any(action in p.actions for p in load_catalogue())


# ── Nodes, admins, structure ──


def test_admin_principal_is_tier_zero_with_admin_edge_and_no_escalation_edges():
    boss = user("boss", attached=[ADMIN_ARN])
    target = user("victim")
    graph = derive([boss, target])
    assert {boss.id, SINK} <= graph.tier_zero
    edge = one_edge(graph, source=boss.id, kind=IdentityEdgeKind.ADMIN_TO)
    assert edge["confidence"] == CONFIDENCE_DEFINITE
    assert not edges_of(graph, source=boss.id, kind=IdentityEdgeKind.CAN_CREATE_KEY)
    node = graph.graph.nodes[boss.id]
    assert (
        node["arn"] == boss.arn and node["asset_type"] == "IAM_USER" and node["provider"] == "AWS"
    )


def test_group_membership_and_inherited_group_policies():
    admins = group("admins", attached=[ADMIN_ARN])
    member = user("m", groups=["admins"])
    graph = derive([admins, member])
    assert edges_of(graph, source=member.id, target=admins.id, kind=IdentityEdgeKind.MEMBER_OF)
    assert member.id in graph.tier_zero and admins.id in graph.tier_zero


def test_membership_from_contains_edges():
    devs = group("devs")
    u = user("u")
    contains = NetworkEdge(source_id=devs.id, target_id=u.id, edge_type=EdgeType.CONTAINS)
    graph = derive([devs, u], [contains])
    assert edges_of(graph, source=u.id, target=devs.id, kind=IdentityEdgeKind.MEMBER_OF)


def test_power_user_is_not_admin_and_unknown_managed_policy_is_recorded():
    pu = user("pu", attached=["arn:aws:iam::aws:policy/PowerUserAccess"])
    odd = user("odd", attached=["arn:aws:iam::aws:policy/SomethingElse"])
    graph = derive([pu, odd])
    assert pu.id not in graph.tier_zero
    assert graph.graph.nodes[odd.id]["unresolved_policies"] == [
        "arn:aws:iam::aws:policy/SomethingElse"
    ]
    assert set(AWS_MANAGED_POLICIES) >= {ADMIN_ARN}


# ── Self escalation ──


def test_put_user_policy_on_self_escalates_to_admin():
    u = user("u", allow("iam:PutUserPolicy", f"arn:aws:iam::{ACCT}:user/u"))
    graph = derive([u])
    edge = one_edge(graph, source=u.id, target=SINK, primitive="iam-007")
    assert edge["kind"] == IdentityEdgeKind.CAN_MODIFY_POLICY.value
    assert edge["confidence"] == CONFIDENCE_DEFINITE
    assert edge["source_url"] == "https://pathfinding.cloud/paths/iam-007"
    assert SINK in graph.tier_zero


def test_put_user_policy_on_someone_else_is_not_self_escalation():
    u = user("u", allow("iam:PutUserPolicy", f"arn:aws:iam::{ACCT}:user/other"))
    assert not edges_of(derive([u]), source=u.id, primitive="iam-007")


def test_explicit_deny_blocks_self_escalation():
    u = user("u", allow("iam:PutUserPolicy"), deny("iam:PutUserPolicy"))
    assert not edges_of(derive([u]), source=u.id, target=SINK)


def test_boundary_blocks_self_escalation():
    boundary = policy_asset("bound", [("v1", True, doc(allow("s3:*")))])
    u = user("u", allow("iam:PutUserPolicy"), boundary=boundary.arn)
    assert not edges_of(derive([u, boundary]), source=u.id, target=SINK)


def test_scp_blocks_self_escalation():
    u = user("u", allow("iam:PutUserPolicy"))
    scps = {ACCT: [[doc(allow("*"), deny("iam:*"))]]}
    assert edges_of(derive([u]), source=u.id, primitive="iam-007")
    assert not edges_of(derive([u], scp_levels=scps), source=u.id, primitive="iam-007")


def test_put_role_policy_on_self():
    r = role("r", allow("iam:PutRolePolicy", f"arn:aws:iam::{ACCT}:role/r"))
    assert edges_of(derive([r]), source=r.id, target=SINK, primitive="iam-005")


def test_attach_user_policy_respects_policy_arn_condition():
    cond = {"ArnEquals": {"iam:PolicyARN": "arn:aws:iam::aws:policy/ReadOnlyAccess"}}
    limited = user("limited", allow("iam:AttachUserPolicy", Condition=cond))
    free = user("free", allow("iam:AttachUserPolicy"))
    graph = derive([limited, free])
    assert edges_of(graph, source=free.id, primitive="iam-008")
    assert not edges_of(graph, source=limited.id, primitive="iam-008")


def test_attach_and_put_group_policy_on_own_group():
    g = group("team")
    attach = user("a", allow("iam:AttachGroupPolicy", g.arn), groups=["team"])
    put = user("p", allow("iam:PutGroupPolicy", g.arn), groups=["team"])
    lone = user("l", allow("iam:PutGroupPolicy"))
    graph = derive([g, attach, put, lone])
    assert edges_of(graph, source=attach.id, target=SINK, primitive="iam-010")
    assert edges_of(graph, source=put.id, target=SINK, primitive="iam-011")
    assert not edges_of(graph, source=lone.id, primitive="iam-011")


def test_create_policy_version_on_attached_customer_policy():
    pol = policy_asset("mine", [("v1", True, doc(allow("s3:*")))])
    u = user("u", allow("iam:CreatePolicyVersion", pol.arn), attached=[pol.arn])
    other = user("o", allow("iam:CreatePolicyVersion", f"arn:aws:iam::{ACCT}:policy/else"))
    other.metadata["iam_policy_documents"]["attached"] = [{"arn": pol.arn}]
    graph = derive([pol, u, other])
    assert edges_of(graph, source=u.id, target=SINK, primitive="iam-001")
    assert not edges_of(graph, source=other.id, primitive="iam-001")


def test_set_default_policy_version_needs_an_older_admin_version():
    broad = policy_asset(
        "broad", [("v1", False, doc(allow("*"))), ("v2", True, doc(allow("s3:*")))]
    )
    narrow = policy_asset("narrow", [("v1", False, doc(allow("ec2:*"))), ("v2", True, doc())])
    yes = user("yes", allow("iam:SetDefaultPolicyVersion"), attached=[broad.arn])
    no = user("no", allow("iam:SetDefaultPolicyVersion"), attached=[narrow.arn])
    graph = derive([broad, narrow, yes, no])
    edge = one_edge(graph, source=yes.id, primitive="cloudg-iam-001")
    assert edge["confidence"] == CONFIDENCE_DEFINITE
    assert not edges_of(graph, source=no.id, primitive="cloudg-iam-001")


def test_set_default_policy_version_with_unknown_versions_is_conditional():
    unknown = f"arn:aws:iam::{ACCT}:policy/unknown"
    u = user("u", allow("iam:SetDefaultPolicyVersion"), attached=[unknown])
    edge = one_edge(derive([u]), source=u.id, primitive="cloudg-iam-001")
    assert edge["confidence"] == CONFIDENCE_CONDITIONAL


def test_delete_own_boundary_when_identity_is_admin():
    boundary = policy_asset("bound", [("v1", True, doc(allow("s3:*"), allow("iam:Delete*")))])
    capped = user("capped", allow("*"), boundary=boundary.arn)
    weak = user("weak", allow("s3:*"), allow("iam:Delete*"), boundary=boundary.arn)
    graph = derive([boundary, capped, weak])
    assert capped.id not in graph.tier_zero
    assert edges_of(graph, source=capped.id, target=SINK, primitive="cloudg-iam-003")
    assert not edges_of(graph, source=weak.id, primitive="cloudg-iam-003")


# ── Principal access ──


def test_create_access_key_for_admin_user_is_a_finding():
    boss = user("boss", attached=[ADMIN_ARN])
    nobody = user("nobody")
    attacker = user("att", allow("iam:CreateAccessKey"))
    assets = [boss, nobody, attacker]
    graph = derive(assets)
    edge = one_edge(graph, source=attacker.id, target=boss.id, primitive="iam-002")
    assert edge["kind"] == IdentityEdgeKind.CAN_CREATE_KEY.value
    assert edges_of(graph, source=attacker.id, target=nobody.id, primitive="iam-002")
    assert not edges_of(graph, source=attacker.id, target=attacker.id)
    assert rules(graph, assets) == {"CLOUDG-IAM-101": [attacker.id]}


def test_create_access_key_denied_on_admin():
    boss = user("boss", attached=[ADMIN_ARN])
    attacker = user("att", allow("iam:CreateAccessKey"), deny("iam:CreateAccessKey", boss.arn))
    graph = derive([boss, attacker])
    assert not edges_of(graph, source=attacker.id, target=boss.id)
    assert not findings(graph, [boss, attacker])


def test_login_profile_edges_are_conditional_and_high():
    boss = user("boss", attached=[ADMIN_ARN])
    attacker = user("att", allow("iam:UpdateLoginProfile", boss.arn))
    graph = derive([boss, attacker])
    edge = one_edge(graph, source=attacker.id, target=boss.id, primitive="iam-006")
    assert edge["kind"] == IdentityEdgeKind.CAN_RESET_PASSWORD.value
    assert edge["confidence"] == CONFIDENCE_CONDITIONAL
    (finding,) = findings(graph, [boss, attacker])
    assert finding.severity == Severity.HIGH


def test_add_user_to_admin_group():
    admins = group("admins", attached=[ADMIN_ARN])
    plain = group("plain")
    attacker = user("att", allow("iam:AddUserToGroup"))
    assets = [admins, plain, attacker]
    graph = derive(assets)
    assert edges_of(
        graph, source=attacker.id, target=admins.id, kind=IdentityEdgeKind.CAN_ADD_MEMBER
    )
    assert edges_of(
        graph, source=attacker.id, target=plain.id, kind=IdentityEdgeKind.CAN_ADD_MEMBER
    )
    assert rules(graph, assets) == {"CLOUDG-IAM-101": [attacker.id]}


def test_role_cannot_add_itself_to_group():
    admins = group("admins", attached=[ADMIN_ARN])
    r = role("r", allow("iam:AddUserToGroup"))
    assert not edges_of(derive([admins, r]), source=r.id, primitive="iam-013")


def test_update_assume_role_policy_of_admin_role():
    admin = admin_role()
    attacker = user("att", allow("iam:UpdateAssumeRolePolicy", admin.arn))
    graph = derive([admin, attacker])
    assert edges_of(graph, source=attacker.id, target=admin.id, primitive="iam-012")
    assert rules(graph, [admin, attacker]) == {"CLOUDG-IAM-101": [attacker.id]}


# ── AssumeRole ──


def test_explicit_trust_needs_no_identity_permission():
    u = user("u")
    admin = admin_role(trust_doc=trust({"AWS": f"arn:aws:iam::{ACCT}:user/u"}))
    graph = derive([u, admin])
    edge = one_edge(graph, source=u.id, target=admin.id, kind=IdentityEdgeKind.CAN_ASSUME)
    assert edge["confidence"] == CONFIDENCE_DEFINITE and edge["primitive_id"] == "sts-001"
    assert rules(graph, [u, admin]) == {"CLOUDG-IAM-101": [u.id]}


def test_account_trust_needs_identity_permission():
    trusting = role("target", trust_doc=trust({"AWS": f"arn:aws:iam::{ACCT}:root"}))
    holder = user("holder", allow("sts:AssumeRole", trusting.arn))
    bare = user("bare")
    graph = derive([trusting, holder, bare])
    assert edges_of(graph, source=holder.id, target=trusting.id, kind=IdentityEdgeKind.CAN_ASSUME)
    assert not edges_of(graph, source=bare.id, target=trusting.id)


def test_identity_deny_blocks_explicit_trust():
    u = user("u", deny("sts:AssumeRole"))
    target = role("t", trust_doc=trust({"AWS": u.arn}))
    assert not edges_of(derive([u, target]), source=u.id, target=target.id)


def test_conditional_trust_gives_conditional_edge_and_cautious_mode_drops_it():
    u = user("u", allow("sts:AssumeRole"))
    cond = {"Bool": {"aws:MultiFactorAuthPresent": "true"}}
    target = role("t", trust_doc=trust("*", condition=cond))
    edge = one_edge(derive([u, target]), source=u.id, target=target.id)
    assert edge["confidence"] == CONFIDENCE_CONDITIONAL
    assert edge["evidence"]["condition_keys"] == ["aws:MultiFactorAuthPresent"]
    assert not edges_of(derive([u, target], mode=Mode.CAUTIOUS), source=u.id, target=target.id)


def test_cross_account_assume_needs_both_sides():
    u = user("u", allow("sts:AssumeRole"))
    bare = user("bare")
    remote = role("remote", trust_doc=trust({"AWS": ACCT}), account=OTHER)
    graph = derive([u, bare, remote])
    assert edges_of(graph, source=u.id, target=remote.id, kind=IdentityEdgeKind.CAN_ASSUME)
    assert not edges_of(graph, source=bare.id, target=remote.id)


def test_role_boundary_limits_explicit_trust():
    boundary = policy_asset("bound", [("v1", True, doc(allow("s3:*")))])
    r = role("caller", boundary=boundary.arn)
    target = role("t", trust_doc=trust({"AWS": r.arn}))
    assert not edges_of(derive([boundary, r, target]), source=r.id, target=target.id)


def test_attach_role_policy_on_assumable_role_escalates():
    u = user("u", allow("iam:AttachRolePolicy"))
    mid = role("mid", trust_doc=trust({"AWS": u.arn}))
    graph = derive([u, mid])
    edge = one_edge(graph, source=u.id, target=SINK, primitive="iam-014")
    assert edge["evidence"]["via_targets"] == [mid.arn]


def test_attach_role_policy_without_a_way_in_does_not_escalate():
    u = user("u", allow("iam:AttachRolePolicy"))
    mid = role("mid", trust_doc=trust({"Service": "ec2.amazonaws.com"}))
    assert not edges_of(derive([u, mid]), source=u.id, primitive="iam-014")


# ── PassRole + create ──


def test_pass_admin_role_to_new_lambda():
    admin = service_role("fnadmin", "lambda.amazonaws.com", attached=[ADMIN_ARN])
    attacker = user(
        "dev",
        allow("iam:PassRole", admin.arn),
        allow(["lambda:CreateFunction", "lambda:InvokeFunction"]),
    )
    assets = [admin, attacker]
    graph = derive(assets)
    edge = one_edge(graph, source=attacker.id, target=admin.id, primitive="lambda-001")
    assert edge["kind"] == IdentityEdgeKind.CAN_DEPLOY_AS.value
    assert rules(graph, assets) == {"CLOUDG-IAM-102": [attacker.id]}


def test_passed_to_service_condition_limits_passrole():
    admin = service_role("fnadmin", "lambda.amazonaws.com", attached=[ADMIN_ARN])
    cond = {"StringEquals": {"iam:PassedToService": "ec2.amazonaws.com"}}
    attacker = user(
        "dev",
        allow("iam:PassRole", Condition=cond),
        allow(["lambda:CreateFunction", "lambda:InvokeFunction"]),
    )
    assert not edges_of(derive([admin, attacker]), source=attacker.id, target=admin.id)


def test_passrole_needs_role_trusting_the_service():
    ec2_only = service_role("ec2admin", "ec2.amazonaws.com", attached=[ADMIN_ARN])
    attacker = user("dev", allow("iam:PassRole"), allow("lambda:*"))
    assert not edges_of(derive([ec2_only, attacker]), source=attacker.id, primitive="lambda-001")


def test_passrole_blocked_by_boundary():
    boundary = policy_asset("bound", [("v1", True, doc(allow("lambda:*")))])
    admin = service_role("fnadmin", "lambda.amazonaws.com", attached=[ADMIN_ARN])
    attacker = user("dev", allow("iam:PassRole"), allow("lambda:*"), boundary=boundary.arn)
    assert not edges_of(derive([boundary, admin, attacker]), source=attacker.id, target=admin.id)


def _profile(role_asset: CloudAsset) -> CloudAsset:
    return CloudAsset(
        id=f"profile-{role_asset.name}",
        arn=f"arn:aws:iam::{ACCT}:instance-profile/{role_asset.name}",
        name=role_asset.name,
        asset_type=AssetType.INSTANCE_PROFILE,
        provider=CloudProvider.AWS,
        account_id=ACCT,
        metadata={"relations": [{"target": role_asset.arn, "edge": "ASSUMES_ROLE"}]},
    )


def test_ec2_passrole_needs_an_instance_profile():
    in_profile = service_role("withprof", "ec2.amazonaws.com", attached=[ADMIN_ARN])
    no_profile = service_role("noprof", "ec2.amazonaws.com", attached=[ADMIN_ARN])
    attacker = user("dev", allow("iam:PassRole"), allow("ec2:RunInstances"))
    graph = derive([in_profile, no_profile, attacker, _profile(in_profile)])
    edge = one_edge(graph, source=attacker.id, target=in_profile.id, primitive="ec2-001")
    assert edge["confidence"] == CONFIDENCE_DEFINITE
    assert not edges_of(graph, source=attacker.id, target=no_profile.id, primitive="ec2-001")
    # No instance-profile data at all: kept, but only conditionally
    unknown = derive([no_profile, attacker])
    edge = one_edge(unknown, source=attacker.id, target=no_profile.id, primitive="ec2-001")
    assert edge["confidence"] == CONFIDENCE_CONDITIONAL


# ── Existing workload takeover ──


def _lambda_setup(*attacker_statements):
    admin = service_role("fnadmin", "lambda.amazonaws.com", attached=[ADMIN_ARN])
    fn_arn = f"arn:aws:lambda:us-east-1:{ACCT}:function:prod"
    fn = workload("fn-prod", fn_arn)
    attacker = user("dev", *attacker_statements)
    return [admin, fn, attacker], [runs_on(fn, admin)], admin, fn, attacker


def test_update_function_code_on_admin_lambda():
    fn_arn = f"arn:aws:lambda:us-east-1:{ACCT}:function:prod"
    assets, edges, admin, fn, attacker = _lambda_setup(allow("lambda:UpdateFunctionCode", fn_arn))
    graph = derive(assets, edges)
    assert one_edge(graph, source=fn.id, target=admin.id)["kind"] == "RUNS_AS"
    edge = one_edge(graph, source=attacker.id, target=fn.id, primitive="lambda-003")
    assert edge["kind"] == IdentityEdgeKind.CAN_CONTROL_WORKLOAD.value
    assert rules(graph, assets) == {"CLOUDG-IAM-103": [attacker.id]}


def test_update_function_code_scoped_elsewhere():
    other = f"arn:aws:lambda:us-east-1:{ACCT}:function:other"
    assets, edges, _, fn, attacker = _lambda_setup(allow("lambda:UpdateFunctionCode", other))
    assert not edges_of(derive(assets, edges), source=attacker.id, target=fn.id)


def test_update_function_code_denied():
    assets, edges, _, fn, attacker = _lambda_setup(
        allow("lambda:UpdateFunctionCode"), deny("lambda:*")
    )
    assert not edges_of(derive(assets, edges), source=attacker.id, target=fn.id)


def test_ssm_send_command_reaches_role_through_instance_profile():
    admin = service_role("ec2admin", "ec2.amazonaws.com", attached=[ADMIN_ARN])
    profile = _profile(admin)
    inst = workload("i-1", f"arn:aws:ec2:us-east-1:{ACCT}:instance/i-1", asset_type=AssetType.EC2)
    attacker = user("ops", allow("ssm:SendCommand"))
    assets = [admin, profile, inst, attacker]
    graph = derive(assets, [runs_on(inst, profile)])
    assert edges_of(graph, source=inst.id, target=admin.id, kind=IdentityEdgeKind.RUNS_AS)
    edge = one_edge(graph, source=attacker.id, target=inst.id, primitive="ssm-002")
    assert edge["confidence"] == CONFIDENCE_CONDITIONAL  # SSM agent must be running
    assert rules(graph, assets) == {"CLOUDG-IAM-103": [attacker.id]}


def test_takeover_of_non_admin_workload_is_an_edge_but_no_finding():
    plain = service_role("plain", "lambda.amazonaws.com", allow("s3:GetObject"))
    fn = workload("fn", f"arn:aws:lambda:us-east-1:{ACCT}:function:f")
    attacker = user("dev", allow("lambda:UpdateFunctionCode"))
    assets = [plain, fn, attacker]
    graph = derive(assets, [runs_on(fn, plain)])
    assert edges_of(graph, source=attacker.id, target=fn.id)
    assert not findings(graph, assets)


# ── Input shapes ──


def test_gaad_raw_shapes_are_read():
    raw_user = CloudAsset(
        id="raw-u",
        arn=f"arn:aws:iam::{ACCT}:user/raw",
        name="raw",
        asset_type=AssetType.IAM_USER,
        provider=CloudProvider.AWS,
        account_id=ACCT,
        raw_data={
            "UserPolicyList": [
                {"PolicyName": "p", "PolicyDocument": doc(allow("iam:PutUserPolicy"))}
            ],
            "AttachedManagedPolicies": [],
        },
    )
    assert edges_of(derive([raw_user]), source="raw-u", primitive="iam-007")


def test_default_inventory_shapes_use_relations_and_admin_flags():
    """Without the opt-in documents: relations name attached policies, and the
    collector's is_admin flag marks an admin inline policy."""
    attached = CloudAsset(
        id="u-attached",
        arn=f"arn:aws:iam::{ACCT}:user/attached",
        name="attached",
        asset_type=AssetType.IAM_USER,
        provider=CloudProvider.AWS,
        account_id=ACCT,
        metadata={
            "attached_policies": ["AdministratorAccess"],
            "inline_policies": [],
            "is_admin": True,
            "relations": [{"target": ADMIN_ARN, "edge": "IAM_POLICY_ATTACHMENT"}],
        },
    )
    inline = CloudAsset(
        id="r-inline",
        arn=f"arn:aws:iam::{ACCT}:role/inline",
        name="inline",
        asset_type=AssetType.IAM_ROLE,
        provider=CloudProvider.AWS,
        account_id=ACCT,
        metadata={"inline_policies": ["all"], "is_admin": True, "assume_role_policy": doc()},
    )
    flagged = CloudAsset(
        id="p-flag",
        arn=f"arn:aws:iam::{ACCT}:policy/flag",
        name="flag",
        asset_type=AssetType.IAM_POLICY,
        provider=CloudProvider.AWS,
        account_id=ACCT,
        metadata={"grants_admin": True},
    )
    via_flag = CloudAsset(
        id="u-flag",
        arn=f"arn:aws:iam::{ACCT}:user/flag",
        name="flag",
        asset_type=AssetType.IAM_USER,
        provider=CloudProvider.AWS,
        account_id=ACCT,
        metadata={"relations": [{"target": flagged.arn, "edge": "IAM_POLICY_ATTACHMENT"}]},
    )
    graph = derive([attached, inline, flagged, via_flag])
    assert {"u-attached", "r-inline", "u-flag"} <= graph.tier_zero


def test_cloudg_run_collector_shapes():
    """`cloudg run` keeps list_users / list_roles output: no policies, but the
    trust policy is there, so explicit trust still yields CAN_ASSUME."""
    run_user = CloudAsset(
        arn=f"arn:aws:iam::{ACCT}:user/runner",
        name="runner",
        asset_type=AssetType.IAM_USER,
        provider=CloudProvider.AWS,
        region="global",
        account_id=ACCT,
        metadata={"user_id": "AID", "create_date": "", "password_last_used": ""},
        raw_data={"UserName": "runner", "Arn": f"arn:aws:iam::{ACCT}:user/runner"},
    )
    run_role = CloudAsset(
        arn=f"arn:aws:iam::{ACCT}:role/deploy",
        name="deploy",
        asset_type=AssetType.IAM_ROLE,
        provider=CloudProvider.AWS,
        region="global",
        account_id=ACCT,
        metadata={
            "role_id": "AROA",
            "assume_role_policy": trust({"AWS": run_user.arn}),
            "max_session_duration": 3600,
        },
        raw_data={"RoleName": "deploy"},
    )
    graph = derive([run_user, run_role])
    assert edges_of(graph, source=run_user.id, target=run_role.id, kind=IdentityEdgeKind.CAN_ASSUME)
    assert not graph.tier_zero


def test_non_aws_assets_are_ignored():
    az = CloudAsset(
        name="x", asset_type=AssetType.IAM_USER, provider=CloudProvider.AZURE, account_id="sub"
    )
    graph = derive([az])
    assert az.id not in graph.graph


def test_empty_inventory():
    graph = derive([])
    assert graph.to_json() == {"nodes": [], "edges": [], "tier_zero": []}
    assert findings(graph, []) == []


# ── Findings and determinism ──


def _scenario():
    boss = user("boss", attached=[ADMIN_ARN])
    admin = service_role("fnadmin", "lambda.amazonaws.com", attached=[ADMIN_ARN])
    fn = workload("fn-prod", f"arn:aws:lambda:us-east-1:{ACCT}:function:prod")
    dev = user(
        "dev",
        allow("iam:PassRole"),
        allow(["lambda:CreateFunction", "lambda:InvokeFunction", "lambda:UpdateFunctionCode"]),
    )
    keys = user("keys", allow("iam:CreateAccessKey", boss.arn))
    selfish = role("selfish", allow("iam:PutRolePolicy", f"arn:aws:iam::{ACCT}:role/selfish"))
    return [boss, admin, fn, dev, keys, selfish], [runs_on(fn, admin)]


def test_findings_rules_fields_and_order():
    assets, edges = _scenario()
    graph = derive(assets, edges)
    result = findings(graph, assets)
    assert [(f.source_finding_id, f.resource_id) for f in result] == [
        ("CLOUDG-IAM-101", "role-selfish"),
        ("CLOUDG-IAM-101", "user-keys"),
        ("CLOUDG-IAM-102", "user-dev"),
        ("CLOUDG-IAM-103", "user-dev"),
    ]
    for f in result:
        assert f.source_tool == "cloudg-identity"
        assert f.severity == Severity.CRITICAL
        assert f.resource_arn and f.evidence and f.remediation
    assert "lambda-003" in result[3].evidence


def test_derivation_and_findings_are_deterministic():
    assets, edges = _scenario()
    first = derive(assets, edges)
    shuffled = list(assets)
    random.Random(7).shuffle(shuffled)
    second = derive(shuffled, list(reversed(edges)))
    assert first.to_json() == second.to_json()
    ids = [f.id for f in findings(first, assets)]
    assert ids == [f.id for f in findings(second, shuffled)]


def test_finding_ids_are_stable_across_collections():
    assets, edges = _scenario()
    again = [a.model_copy(update={"id": a.id}) for a in assets]
    assert [f.id for f in findings(derive(assets, edges), assets)] == [
        f.id for f in findings(derive(again, edges), again)
    ]


def test_inputs_are_not_modified():
    assets, edges = _scenario()
    before = [a.model_dump() for a in assets]
    derive(assets, edges)
    assert [a.model_dump() for a in assets] == before


def test_custom_catalogue_limits_primitives():
    assets, edges = _scenario()
    only = [p for p in load_catalogue() if p.id == "iam-005"]
    graph = derive(assets, edges, catalogue=only)
    kinds = {d["primitive_id"] for _, _, d in graph.edges()} - {"", "admin-policy"}
    assert kinds == {"iam-005"}
