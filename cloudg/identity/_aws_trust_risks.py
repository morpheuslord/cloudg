"""Per-principal risk rules for :mod:`cloudg.identity.aws_trust` (private helper).

One function per kind of principal a statement admits (``*``, an AWS
account or principal, an OIDC or SAML issuer, a service), each returning the
:class:`~cloudg.identity.aws_trust.TrustRisk` list of one statement, plus
the OIDC issuer profiles that say which token claims pin a tenant. Split out
of ``aws_trust.py`` to keep each file small; :data:`aws_trust.RULES` still
lists every rule and its source.

Sources:

- GitHub OIDC without sub:
  https://securitylabs.datadoghq.com/articles/exploring-github-to-aws-keyless-authentication-flaws/
- Per-issuer sub / aud requirements:
  https://www.wiz.io/ja-jp/blog/avoiding-mistakes-with-aws-oidc-integration-conditions
- EKS IRSA: https://docs.aws.amazon.com/eks/latest/userguide/associate-service-account-role.html
- EKS Pod Identity: https://docs.aws.amazon.com/eks/latest/userguide/pod-id-role.html
- Confused deputy and service-principal source scoping:
  https://docs.aws.amazon.com/IAM/latest/UserGuide/confused-deputy.html
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import TYPE_CHECKING, Collection, Iterable

from cloudg.identity._aws_trust_conditions import (
    _ORG_KEYS,
    _POD_IDENTITY_KEYS,
    _POD_IDENTITY_SERVICE,
    _SOURCE_KEYS,
    _STALE_ID_RE,
    _Cond,
    _guarded,
    _has_condition,
    _has_wildcard,
    _is_account_root,
    _literal_prefix,
    _literal_value,
    _nonempty_prefix,
    _principal_account,
    _principal_map,
    _restricting_keys,
)
from cloudg.schema.models import Severity

if TYPE_CHECKING:  # only for annotations; aws_trust imports this module
    from cloudg.identity.aws_trust import TrustRisk, _Ctx


# ----------------------------------------------------------------------
# OIDC issuer profiles
# ----------------------------------------------------------------------


@dataclass(frozen=True)
class _Issuer:
    name: str
    pattern: str  # fullmatch on the lower-cased issuer
    multi_tenant: bool
    primary: tuple[str, ...] = ("sub",)  # claim that identifies the caller
    alternates: tuple[str, ...] = ()  # other claims that pin the tenant
    needs_aud: bool = False
    tenant_re: str | None = None  # literal sub prefix that pins the tenant
    tenant_in_issuer: bool = False  # the issuer URL is per tenant already
    scope_re: str | None = None  # literal sub prefix that pins one repo / SA


_ISSUERS = (
    _Issuer(
        "GitHub Actions",
        r"token\.actions\.githubusercontent\.com(/[^/]+)?",
        multi_tenant=True,
        alternates=("repository", "repository_id", "repository_owner", "repository_owner_id"),
        tenant_re=r"repo:[^/*?]+/|repository_owner(_id)?:[^:*?]+:",
        scope_re=r"repo:[^/]+/[^:*?]+:",
    ),
    _Issuer(
        "GitLab",
        r"gitlab\.com",
        multi_tenant=True,
        alternates=("namespace_path", "namespace_id", "project_path", "project_id"),
        tenant_re=r"project_path:[^/*?]+/",
        scope_re=r"project_path:[^:*?]+:",
    ),
    _Issuer(
        "Terraform Cloud",
        r"app\.terraform\.io",
        multi_tenant=True,
        needs_aud=True,
        alternates=("terraform_organization_name", "terraform_organization_id"),
        tenant_re=r"organization:[^:*?]+:",
        scope_re=r"organization:[^:]+:project:[^:*?]+:workspace:[^:*?]+",
    ),
    _Issuer(
        "EKS IRSA",
        r"oidc\.eks\.[a-z0-9-]+\.amazonaws\.com(\.cn)?/id/[a-z0-9]+",
        multi_tenant=False,
        needs_aud=True,
        tenant_re=r"system:serviceaccount:[^:*?]+:",
        scope_re=r"system:serviceaccount:[^:]+:[^:*?]+",
    ),
    _Issuer(
        "Bitbucket Pipelines",
        r"api\.bitbucket\.org/2\.0/workspaces/[^/]+/pipelines-config/identity/oidc",
        multi_tenant=False,
        tenant_in_issuer=True,
        scope_re=r"\{[^}*?]+\}",
    ),
    _Issuer(
        "CircleCI",
        r"oidc\.circleci\.com/org/[^/]+",
        multi_tenant=False,
        tenant_in_issuer=True,
        scope_re=r"org/[^/]+/project/[^/*?]+/",
    ),
    _Issuer("Amazon Cognito", r"cognito-identity\.amazonaws\.com", True, primary=("aud",)),
    _Issuer("Google", r"accounts\.google\.com", True, primary=("aud",)),
)
_GENERIC_ISSUER = _Issuer("OIDC", r".*", multi_tenant=False, needs_aud=True)


def _issuer_profile(issuer: str) -> _Issuer:
    lowered = issuer.lower().rstrip("/")
    return next((p for p in _ISSUERS if re.fullmatch(p.pattern, lowered)), _GENERIC_ISSUER)


def _federated_issuer(principal: str) -> tuple[str, str]:
    """("oidc" | "saml", issuer) of a Federated principal."""
    for marker, kind in ((":oidc-provider/", "oidc"), (":saml-provider/", "saml")):
        if marker in principal:
            return kind, principal.split(marker, 1)[1] if kind == "oidc" else principal
    return "oidc", principal


def _claim_conds(conds: Iterable[_Cond], issuer: str, claims: Collection[str]) -> list[_Cond]:
    prefix = issuer.lower().rstrip("/")
    out = []
    for cond in conds:
        head, _, claim = cond.key.rpartition(":")
        if head == prefix and claim in claims and cond.counts(allow_if_exists=True):
            out.append(cond)
    return out


def _sub_breadth(value: str, wildcards: bool, profile: _Issuer) -> int:
    """0 = any tenant, 1 = any repository / service account of one tenant, 2 = narrow."""
    if not _has_wildcard(value, wildcards):
        return 2
    prefix = _literal_prefix(value, wildcards)
    if profile.tenant_re:
        tenant = bool(re.match(profile.tenant_re, prefix))
    else:
        tenant = profile.tenant_in_issuer or bool(prefix.strip())
    if not tenant:
        return 0
    if profile.scope_re and not re.match(profile.scope_re, prefix):
        return 1
    return 2


def _cond_breadth(cond: _Cond, profile: _Issuer) -> int:
    # values are ORed: the broadest one decides
    return min(_sub_breadth(v, cond.wildcards, profile) for v in cond.values) if cond.values else 0


# ----------------------------------------------------------------------
# Risk rules, one function per kind of principal
# ----------------------------------------------------------------------


def _wildcard_risks(ctx: _Ctx) -> list[TrustRisk]:
    if _guarded(ctx.statement, ctx.guards) or _restricting_keys(ctx.conds):
        return []
    trust = ctx.policy_kind == "trust"
    if not _has_condition(ctx.statement):
        rule = "CLOUDG-IAM-001" if trust else "CLOUDG-IAM-020"
        return [ctx.risk(rule, "*", "Principal * with no condition.")]
    keys = ", ".join(sorted({c.key for c in ctx.conds})) or "none"
    rule = "CLOUDG-IAM-002" if trust else "CLOUDG-IAM-021"
    return [ctx.risk(rule, "*", f"Principal * whose condition keys ({keys}) do not restrict.")]


def _has_external_id(ctx: _Ctx) -> bool:
    return any(
        c.key == "sts:externalid" and c.counts() and c.all_values(_nonempty_prefix)
        for c in ctx.conds
    )


def _external_account_risks(ctx: _Ctx, principal: str, account: str) -> list[TrustRisk]:
    risks: list[TrustRisk] = []
    if _is_account_root(principal):
        risks.append(ctx.risk("CLOUDG-IAM-003", principal, f"Trusts every principal of {account}."))
    in_org = ctx.org_accounts is not None and account in ctx.org_accounts
    org_guard = bool(_restricting_keys(ctx.conds, _ORG_KEYS))
    if not in_org and not org_guard and not _has_external_id(ctx):
        risks.append(
            ctx.risk("CLOUDG-IAM-004", principal, f"Account {account} needs no sts:ExternalId.")
        )
    if ctx.org_accounts and not in_org and account not in ctx.known_accounts:
        risks.append(
            ctx.risk("CLOUDG-IAM-005", principal, f"Account {account} is not in the organisation.")
        )
    return risks


def _aws_principal_risks(ctx: _Ctx, principal: str) -> list[TrustRisk]:
    if principal == "*":
        return _wildcard_risks(ctx)
    if _STALE_ID_RE.fullmatch(principal):
        return [ctx.risk("CLOUDG-IAM-011", principal, f"{principal} is a deleted principal's id.")]
    if ctx.policy_kind != "trust":
        return []
    account = _principal_account(principal)
    if account and ctx.account_id and account != ctx.account_id:
        return _external_account_risks(ctx, principal, account)
    return []


def _oidc_subject_risks(
    ctx: _Ctx, principal: str, issuer: str, profile: _Issuer
) -> list[TrustRisk]:
    subs = _claim_conds(ctx.conds, issuer, ("sub",))
    if not subs:
        return []
    # operators are ANDed: the narrowest one decides; values within one are ORed
    breadth = max(_cond_breadth(c, profile) for c in subs)
    if breadth == 0 and _claim_conds(ctx.conds, issuer, profile.alternates):
        breadth = 1
    if breadth == 2:
        return []
    values = ", ".join(v for c in subs for v in c.values)
    if breadth == 0:
        severity = Severity.CRITICAL if profile.multi_tenant else Severity.HIGH
        detail = f"{profile.name} sub pattern {values} matches any tenant."
    else:
        severity = Severity.MEDIUM
        detail = f"{profile.name} sub pattern {values} matches any repository or account."
    return [ctx.risk("CLOUDG-IAM-007", principal, detail, severity)]


def _oidc_risks(ctx: _Ctx, principal: str, issuer: str) -> list[TrustRisk]:
    profile = _issuer_profile(issuer)
    claims = profile.primary + profile.alternates
    risks: list[TrustRisk] = []
    if not _claim_conds(ctx.conds, issuer, claims):
        severity = Severity.CRITICAL if profile.multi_tenant else Severity.HIGH
        detail = f"{profile.name} issuer {issuer} with no {'/'.join(profile.primary)} condition."
        risks.append(ctx.risk("CLOUDG-IAM-006", principal, detail, severity))
    elif "sub" in profile.primary:
        risks += _oidc_subject_risks(ctx, principal, issuer, profile)
    if profile.needs_aud and not _claim_conds(ctx.conds, issuer, ("aud",)):
        detail = f"{profile.name} issuer {issuer} with no aud condition."
        risks.append(ctx.risk("CLOUDG-IAM-008", principal, detail))
    return risks


def _federated_risks(ctx: _Ctx, principal: str) -> list[TrustRisk]:
    kind, issuer = _federated_issuer(principal)
    if kind == "oidc":
        return _oidc_risks(ctx, principal, issuer)
    if any(c.key == "saml:aud" and c.counts(allow_if_exists=True) for c in ctx.conds):
        return []
    return [ctx.risk("CLOUDG-IAM-009", principal, f"SAML provider {principal} without SAML:aud.")]


def _service_risks(ctx: _Ctx, service: str) -> list[TrustRisk]:
    if ctx.policy_kind == "resource":
        if _restricting_keys(ctx.conds, _SOURCE_KEYS):
            return []
        return [ctx.risk("CLOUDG-IAM-022", service, f"{service} is not scoped to a source.")]
    if service.lower() != _POD_IDENTITY_SERVICE:
        return []
    scoped = any(
        c.key in _POD_IDENTITY_KEYS and c.counts() and c.all_values(_literal_value)
        for c in ctx.conds
    )
    if scoped:
        return []
    return [ctx.risk("CLOUDG-IAM-010", service, "Any pod identity association can use the role.")]


def _statement_risks(ctx: _Ctx) -> list[TrustRisk]:
    st = ctx.statement
    risks: list[TrustRisk] = []
    if "NotPrincipal" in st:
        risks.append(ctx.risk("CLOUDG-IAM-012", "NotPrincipal", "Allow with NotPrincipal."))
    principals = _principal_map(st.get("Principal"))
    for principal in principals.get("AWS", []):
        risks += _aws_principal_risks(ctx, principal)
    if ctx.policy_kind == "trust":
        for principal in principals.get("Federated", []):
            risks += _federated_risks(ctx, principal)
    for service in principals.get("Service", []):
        risks += _service_risks(ctx, service)
    return risks
