"""Unit tests for the offline AWS IAM policy evaluator (cloudg.identity.aws_policy)."""

from __future__ import annotations

import json
from urllib.parse import quote

import pytest

from cloudg.identity.aws_policy import (
    Decision,
    Evaluation,
    Mode,
    PolicySet,
    account_of,
    arn_matches,
    combine,
    evaluate,
    is_admin,
    load_document,
    parse_policy,
    trust_match,
    trusted_services,
)

ACCT = "111122223333"
OTHER = "444455556666"
USER = f"arn:aws:iam::{ACCT}:user/alice"
ROLE = f"arn:aws:iam::{ACCT}:role/app"


def doc(*statements: dict) -> dict:
    return {"Version": "2012-10-17", "Statement": list(statements)}


def allow(action, resource="*", **extra) -> dict:
    return {"Effect": "Allow", "Action": action, "Resource": resource, **extra}


def deny(action, resource="*", **extra) -> dict:
    return {"Effect": "Deny", "Action": action, "Resource": resource, **extra}


def pset(*statements: dict, boundary=None, scps=()) -> PolicySet:
    return PolicySet(
        identity=parse_policy(doc(*statements)),
        boundary=None if boundary is None else parse_policy(doc(*boundary)),
        scp_levels=tuple(parse_policy(doc(*level)) for level in scps),
    )


def decide(policies, action, resource="*", **kw) -> Decision:
    return evaluate(policies, action, resource, **kw).decision


# ── Parsing ──


def test_load_document_accepts_dict_json_and_url_encoded():
    body = doc(allow("s3:GetObject"))
    assert load_document(body) is body
    assert load_document(json.dumps(body)) == body
    assert load_document(quote(json.dumps(body))) == body
    assert load_document("not json") == {}
    assert load_document(None) == {}


def test_parse_policy_single_statement_and_defaults():
    statements = parse_policy({"Statement": {"Effect": "Allow", "Action": "s3:*"}})
    assert len(statements) == 1
    assert statements[0].resources == ("*",)
    assert parse_policy({"Statement": [{"Action": "s3:*"}]}) == ()


# ── Action matching ──


def test_action_wildcards_are_case_insensitive():
    p = pset(allow("IAM:Create*"))
    assert decide(p, "iam:CreateUser") is Decision.ALLOWED
    assert decide(p, "iam:createrole") is Decision.ALLOWED
    assert decide(p, "iam:DeleteUser") is Decision.DENIED


def test_question_mark_matches_one_character():
    p = pset(allow("s3:Get?bject"))
    assert decide(p, "s3:GetObject") is Decision.ALLOWED
    assert decide(p, "s3:GetXXbject") is Decision.DENIED


def test_not_action_allow_excludes_listed_actions():
    p = pset({"Effect": "Allow", "NotAction": ["iam:*"], "Resource": "*"})
    assert decide(p, "s3:GetObject") is Decision.ALLOWED
    assert decide(p, "iam:CreateUser") is Decision.DENIED


def test_not_action_deny_denies_everything_else():
    p = pset(allow("*"), {"Effect": "Deny", "NotAction": ["s3:*"], "Resource": "*"})
    assert decide(p, "s3:GetObject") is Decision.ALLOWED
    assert decide(p, "ec2:RunInstances") is Decision.DENIED


# ── Resource matching ──


def test_resource_matching_is_case_sensitive():
    p = pset(allow("s3:GetObject", "arn:aws:s3:::Bucket/*"))
    assert decide(p, "s3:GetObject", "arn:aws:s3:::Bucket/key") is Decision.ALLOWED
    assert decide(p, "s3:GetObject", "arn:aws:s3:::bucket/key") is Decision.DENIED


def test_regex_metacharacters_in_resources_stay_literal():
    p = pset(allow("s3:GetObject", "arn:aws:s3:::a.b+c"))
    assert decide(p, "s3:GetObject", "arn:aws:s3:::a.b+c") is Decision.ALLOWED
    assert decide(p, "s3:GetObject", "arn:aws:s3:::axbbc") is Decision.DENIED


def test_not_resource_allows_everything_but_the_listed():
    p = pset(
        {"Effect": "Allow", "Action": "s3:*", "NotResource": "arn:aws:s3:::secret/*"},
    )
    assert decide(p, "s3:GetObject", "arn:aws:s3:::public/x") is Decision.ALLOWED
    assert decide(p, "s3:GetObject", "arn:aws:s3:::secret/x") is Decision.DENIED


def test_some_resource_query_counts_any_allow_but_only_global_denies():
    scoped = pset(allow("iam:PassRole", ROLE))
    assert decide(scoped, "iam:PassRole", None) is Decision.ALLOWED
    partial_deny = pset(allow("iam:PassRole"), deny("iam:PassRole", ROLE))
    assert decide(partial_deny, "iam:PassRole", None) is Decision.ALLOWED
    full_deny = pset(allow("iam:PassRole"), deny("iam:PassRole"))
    assert decide(full_deny, "iam:PassRole", None) is Decision.DENIED


def test_policy_variables_are_substituted_from_context():
    p = pset(allow("iam:CreateAccessKey", f"arn:aws:iam::{ACCT}:user/${{aws:username}}"))
    own = evaluate(p, "iam:CreateAccessKey", USER, context={"aws:username": "alice"})
    other = evaluate(
        p, "iam:CreateAccessKey", f"arn:aws:iam::{ACCT}:user/bob", context={"aws:username": "alice"}
    )
    unknown = evaluate(p, "iam:CreateAccessKey", USER)
    assert own.decision is Decision.ALLOWED
    assert other.decision is Decision.DENIED
    assert unknown.decision is Decision.CONDITIONAL


# ── Deny, conditions, modes ──


def test_explicit_deny_wins_over_allow():
    p = pset(allow("*"), deny("iam:*"))
    assert decide(p, "iam:CreateUser") is Decision.DENIED
    assert decide(p, "s3:GetObject") is Decision.ALLOWED


def test_nothing_allowed_is_an_implicit_deny():
    assert decide(pset(), "s3:GetObject") is Decision.DENIED


def test_unknown_condition_on_allow_is_conditional_or_denied_by_mode():
    p = pset(allow("s3:*", Condition={"Bool": {"aws:MultiFactorAuthPresent": "true"}}))
    may = evaluate(p, "s3:GetObject", "*", mode=Mode.ATTACKER)
    must = evaluate(p, "s3:GetObject", "*", mode=Mode.CAUTIOUS)
    assert may.decision is Decision.CONDITIONAL
    assert may.condition_keys == ("aws:MultiFactorAuthPresent",)
    assert not may.possibly_denied
    assert must.decision is Decision.DENIED


def test_unknown_condition_on_deny_is_possibly_denied():
    p = pset(allow("s3:*"), deny("s3:*", Condition={"IpAddress": {"aws:SourceIp": "10.0.0.0/8"}}))
    may = evaluate(p, "s3:GetObject", "*")
    assert may.decision is Decision.CONDITIONAL
    assert may.possibly_denied
    assert decide(p, "s3:GetObject", mode=Mode.CAUTIOUS) is Decision.DENIED


def test_known_condition_keys_are_evaluated_exactly():
    p = pset(
        allow(
            "iam:PassRole",
            Condition={"StringEquals": {"iam:PassedToService": "lambda.amazonaws.com"}},
        )
    )
    ok = evaluate(p, "iam:PassRole", ROLE, context={"iam:PassedToService": "lambda.amazonaws.com"})
    bad = evaluate(p, "iam:PassRole", ROLE, context={"iam:PassedToService": "ec2.amazonaws.com"})
    assert ok.decision is Decision.ALLOWED
    assert bad.decision is Decision.DENIED


def test_negated_and_like_condition_operators():
    p = pset(
        allow(
            "iam:AttachUserPolicy",
            Condition={"ArnNotLike": {"iam:PolicyARN": "arn:aws:iam::aws:policy/Admin*"}},
        )
    )
    admin = {"iam:PolicyARN": "arn:aws:iam::aws:policy/AdministratorAccess"}
    read = {"iam:PolicyARN": "arn:aws:iam::aws:policy/ReadOnlyAccess"}
    assert decide(p, "iam:AttachUserPolicy", USER, context=admin) is Decision.DENIED
    assert decide(p, "iam:AttachUserPolicy", USER, context=read) is Decision.ALLOWED


def test_for_all_values_and_null_operators():
    tags = pset(
        allow("ec2:CreateTags", Condition={"ForAllValues:StringEquals": {"aws:TagKeys": ["a"]}})
    )
    assert decide(tags, "ec2:CreateTags", context={"aws:TagKeys": ["a"]}) is Decision.ALLOWED
    assert decide(tags, "ec2:CreateTags", context={"aws:TagKeys": ["a", "b"]}) is Decision.DENIED
    null = pset(allow("s3:*", Condition={"Null": {"aws:username": "false"}}))
    assert decide(null, "s3:GetObject", context={"aws:username": "x"}) is Decision.ALLOWED


# ── Boundaries and SCPs ──


def test_permissions_boundary_intersects_identity_policies():
    p = pset(allow("*"), boundary=[allow("s3:*")])
    assert decide(p, "s3:GetObject") is Decision.ALLOWED
    assert decide(p, "iam:CreateUser") is Decision.DENIED
    assert decide(p.without_boundary(), "iam:CreateUser") is Decision.ALLOWED


def test_boundary_deny_applies():
    p = pset(allow("*"), boundary=[allow("*"), deny("iam:*")])
    assert decide(p, "iam:CreateUser") is Decision.DENIED


def test_every_scp_level_must_allow():
    p = pset(allow("*"), scps=[[allow("*")], [allow("s3:*"), allow("ec2:*")]])
    assert decide(p, "s3:GetObject") is Decision.ALLOWED
    assert decide(p, "iam:CreateUser") is Decision.DENIED


def test_scp_deny_wins():
    p = pset(allow("*"), scps=[[allow("*"), deny("iam:CreateUser")]])
    assert decide(p, "iam:CreateUser") is Decision.DENIED


# ── Admin check ──


def test_is_admin_needs_star_on_star():
    assert is_admin(pset(allow("*"))).decision is Decision.ALLOWED
    assert is_admin(pset(allow("iam:*"))).decision is Decision.DENIED
    assert is_admin(pset(allow("*", "arn:aws:s3:::x"))).decision is Decision.DENIED
    not_action = pset({"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"})
    assert is_admin(not_action).decision is Decision.DENIED


def test_any_deny_removes_admin():
    assert is_admin(pset(allow("*"), deny("iam:*"))).decision is Decision.DENIED
    assert is_admin(pset(allow("*"), boundary=[allow("s3:*")])).decision is Decision.DENIED


# ── Resource policies and trust ──


def test_same_account_resource_policy_alone_is_enough():
    rp = parse_policy(doc(allow("s3:GetObject", Principal={"AWS": USER})))
    result = evaluate(
        pset(), "s3:GetObject", "arn:aws:s3:::b/k", resource_policy=rp, principal_arn=USER
    )
    assert result.decision is Decision.ALLOWED


def test_cross_account_needs_both_sides():
    other_user = f"arn:aws:iam::{OTHER}:user/eve"
    rp = parse_policy(doc(allow("s3:GetObject", Principal={"AWS": other_user})))
    one_side = evaluate(
        pset(),
        "s3:GetObject",
        "x",
        resource_policy=rp,
        principal_arn=other_user,
        same_account=False,
    )
    both = evaluate(
        pset(allow("s3:GetObject")),
        "s3:GetObject",
        "x",
        resource_policy=rp,
        principal_arn=other_user,
        same_account=False,
    )
    assert one_side.decision is Decision.DENIED
    assert both.decision is Decision.ALLOWED


@pytest.mark.parametrize(
    ("principal", "kind"),
    [
        ({"AWS": USER}, "explicit"),
        ({"AWS": f"arn:aws:iam::{ACCT}:root"}, "account"),
        ({"AWS": ACCT}, "account"),
        ("*", "wildcard"),
    ],
)
def test_trust_match_kinds(principal, kind):
    trust = parse_policy(
        doc({"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"})
    )
    match = trust_match(trust, USER)
    assert match.match is Decision.ALLOWED
    assert match.kind == kind


def test_trust_match_negative_cases():
    other = parse_policy(
        doc({"Effect": "Allow", "Principal": {"AWS": OTHER}, "Action": "sts:AssumeRole"})
    )
    service = parse_policy(
        doc(
            {
                "Effect": "Allow",
                "Principal": {"Service": "lambda.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        )
    )
    denied = parse_policy(
        doc(
            {"Effect": "Allow", "Principal": "*", "Action": "sts:AssumeRole"},
            {"Effect": "Deny", "Principal": {"AWS": USER}, "Action": "sts:AssumeRole"},
        )
    )
    assert trust_match(other, USER).match is Decision.DENIED
    assert trust_match(service, USER).match is Decision.DENIED
    assert trust_match(denied, USER).match is Decision.DENIED
    assert trusted_services(service) == {"lambda.amazonaws.com"}


def test_trust_with_unknown_condition_is_conditional():
    trust = parse_policy(
        doc(
            {
                "Effect": "Allow",
                "Principal": "*",
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-123"}},
            }
        )
    )
    assert trust_match(trust, USER).match is Decision.CONDITIONAL
    assert trust_match(trust, USER, mode=Mode.CAUTIOUS).match is Decision.DENIED


def test_not_principal_admits_everyone_else():
    trust = parse_policy(
        doc({"Effect": "Allow", "NotPrincipal": {"AWS": USER}, "Action": "sts:AssumeRole"})
    )
    assert trust_match(trust, USER).match is Decision.DENIED
    assert trust_match(trust, ROLE).match is Decision.ALLOWED


# ── Helpers ──


def test_combine_is_an_and():
    allowed = Evaluation(Decision.ALLOWED)
    cond = Evaluation(Decision.CONDITIONAL, ("k",), possibly_denied=True)
    assert combine().decision is Decision.ALLOWED
    assert combine(allowed, allowed).decision is Decision.ALLOWED
    both = combine(allowed, cond)
    assert both.decision is Decision.CONDITIONAL
    assert both.condition_keys == ("k",)
    assert both.possibly_denied
    assert combine(cond, Evaluation(Decision.DENIED)).decision is Decision.DENIED


def test_account_of_and_arn_matches():
    assert account_of(USER) == ACCT
    assert account_of("*") == ""
    assert arn_matches(
        "arn:aws*:lambda:*:*:function:*", f"arn:aws:lambda:us-east-1:{ACCT}:function:f"
    )
    assert not arn_matches("arn:aws*:lambda:*:*:function:*", f"arn:aws:s3:::{ACCT}")


def test_evaluation_is_deterministic():
    p = pset(allow("s3:*", Condition={"Bool": {"b": "true"}, "StringLike": {"a": "x"}}))
    first = evaluate(p, "s3:GetObject", "*")
    assert first == evaluate(p, "s3:GetObject", "*")
    assert first.condition_keys == ("a", "b")
