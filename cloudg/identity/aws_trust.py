"""AWS trust-policy and resource-policy risk classifier (opt-in identity layer).

Reads the role trust policies cloudg already collects (``assume_role_policy``
in role metadata, from ``cloudg map`` and ``cloudg run`` alike) and any
resource policy document an asset carries, and reports who outside the
account can get in and how loosely that is guarded:

- :func:`classify_trust_policy` / :func:`classify_resource_policy` turn one
  policy document into a list of :class:`TrustRisk`.
- :func:`derive` builds an :class:`~cloudg.identity.model.IdentityGraph` with
  ``TRUSTS`` edges from each role to the external principals its trust policy
  admits, and ``CAN_FEDERATE`` edges from OIDC and SAML issuers to the role.
- :func:`findings` turns the risks into ``CLOUDG-IAM-0xx`` findings (source
  tool ``cloudg-identity``). :data:`RULES` lists every rule and its severity.

Whether a condition really narrows a wildcard principal follows the
"trusted key" idea of Bouchet et al., *Block Public Access: Trust Safety
Verification of Access Control Policies* (FSE 2020): a request only counts as
restricted by a key the caller cannot forge (``aws:PrincipalOrgID``,
``aws:SourceVpc(e)``, ``aws:SourceIp``, ``aws:PrincipalAccount``,
``aws:SourceArn`` with a fixed account, ...), set to a value that is not a
wildcard. ``aws:username`` and similar keys do not count.

Conservative operator rules (a condition only counts when it surely narrows):

- negated operators (``StringNotEquals``, ``ArnNotLike``, ``NotIpAddress`` ...)
  and ``Null`` never restrict in an Allow statement;
- ``...IfExists`` passes when the key is missing, so it never restricts a
  wildcard principal (an OIDC token always carries ``sub`` and ``aud``, so it
  does count there);
- ``ForAllValues:`` is true for a request without the key, so it never counts;
  ``ForAnyValue:`` does;
- ``StringEquals`` compares literally (``*`` is a plain character), while
  ``StringLike``, ``ArnLike`` and ``ArnEquals`` treat ``*`` and ``?`` as
  wildcards;
- several values of one key are ORed (one wildcard value opens it); several
  operators are ANDed.

Nothing here touches the assets, their metadata (``publicly_assumable`` and
the other trust fields stay as the collectors set them) or the inventory
graph.

Sources (each rule in :data:`RULES` names the one it follows):

- Principal element and stale unique ids:
  https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html
- Confused deputy, sts:ExternalId and service-principal source scoping:
  https://docs.aws.amazon.com/IAM/latest/UserGuide/confused-deputy.html
- Trust-policy guidance (account-root trust, SAML:aud, org-guard Deny):
  https://aws.amazon.com/blogs/security/how-to-use-trust-policies-with-iam-roles
- Trusted keys: https://discovery.ucl.ac.uk/id/eprint/10167547/1/3368089.3409728.pdf
- GitHub OIDC without sub:
  https://securitylabs.datadoghq.com/articles/exploring-github-to-aws-keyless-authentication-flaws/
- Per-issuer sub / aud requirements:
  https://www.wiz.io/ja-jp/blog/avoiding-mistakes-with-aws-oidc-integration-conditions
- EKS IRSA: https://docs.aws.amazon.com/eks/latest/userguide/associate-service-account-role.html
- EKS Pod Identity: https://docs.aws.amazon.com/eks/latest/userguide/pod-id-role.html
- Known vendor accounts (format of :func:`load_known_accounts`):
  https://github.com/fwdcloudsec/known_aws_accounts
"""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any, Callable, Collection, Iterable, Mapping

from cloudg.identity.model import (
    CONFIDENCE_CONDITIONAL,
    CONFIDENCE_DEFINITE,
    IdentityEdge,
    IdentityEdgeKind,
    IdentityGraph,
    analysis_finding,
)
from cloudg.inventory.aws_services._base import as_list, policy_document
from cloudg.schema.models import AssetType, CloudAsset, CloudProvider, Finding, Severity

__all__ = [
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
]

ANY_PRINCIPAL_NODE = "aws-any-principal"

# Sources (numbers are those of research/aws-iam-attack-paths.md)
_IAM_TRUST_DOC = (  # [21]
    "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html"
)
_CONFUSED_DEPUTY = "https://docs.aws.amazon.com/IAM/latest/UserGuide/confused-deputy.html"  # [27]
_TRUST_BLOG = (
    "https://aws.amazon.com/blogs/security/how-to-use-trust-policies-with-iam-roles"  # [28]
)
_FSE2020 = "https://discovery.ucl.ac.uk/id/eprint/10167547/1/3368089.3409728.pdf"  # [36]
_GITHUB_ANY_ACTION = (  # [48]
    "https://securitylabs.datadoghq.com/cloud-security-atlas/vulnerabilities/"
    "iam-role-can-be-assumed-by-any-github-action"
)
_OIDC_CONDITIONS = (  # [49]
    "https://www.wiz.io/ja-jp/blog/avoiding-mistakes-with-aws-oidc-integration-conditions"
)
_POD_IDENTITY_DOC = "https://docs.aws.amazon.com/eks/latest/userguide/pod-id-role.html"  # [51]
_KNOWN_ACCOUNTS = "https://github.com/fwdcloudsec/known_aws_accounts"  # [52]


@dataclass(frozen=True)
class RuleInfo:
    """One finding rule of the classifier."""

    severity: Severity  # default severity; the rule text says when it varies
    title: str
    description: str
    remediation: str
    reference: str


RULES: dict[str, RuleInfo] = {
    "CLOUDG-IAM-001": RuleInfo(
        Severity.CRITICAL,
        "Role assumable by any AWS principal",
        "The trust policy allows Principal * with no condition, so a principal in any "
        "AWS account can assume the role if its own policy lets it.",
        "Name the trusted accounts or roles instead of *, or add a trusted-key condition "
        "such as aws:PrincipalOrgID.",
        _IAM_TRUST_DOC,
    ),
    "CLOUDG-IAM-002": RuleInfo(
        Severity.HIGH,
        "Role assumable by any AWS principal (conditions do not restrict the caller)",
        "The trust policy allows Principal * and has conditions, but none of them is a key "
        "the caller cannot forge set to a fixed value (FSE 2020 trusted keys: "
        "aws:PrincipalOrgID, aws:PrincipalAccount, aws:PrincipalArn, aws:SourceVpc(e), "
        "aws:SourceIp, aws:SourceArn with a fixed account ...).",
        "Restrict the caller with aws:PrincipalOrgID, aws:PrincipalAccount or a fixed "
        "aws:PrincipalArn, using a positive operator without IfExists.",
        _FSE2020,
    ),
    "CLOUDG-IAM-003": RuleInfo(
        Severity.LOW,
        "Role trusts a whole external account",
        "The trust policy names another account (its root or bare id), which delegates to "
        "every principal in that account that is allowed sts:AssumeRole.",
        "Name the specific role or user in the other account (aws:PrincipalArn).",
        _TRUST_BLOG,
    ),
    "CLOUDG-IAM-004": RuleInfo(
        Severity.MEDIUM,
        "Cross-account trust without sts:ExternalId",
        "A principal in another account may assume the role without an sts:ExternalId "
        "condition or an organisation guard: the confused-deputy risk of third-party access.",
        "Require an sts:ExternalId the vendor generates (StringEquals, no IfExists), or "
        "aws:PrincipalOrgID for accounts of your own organisation.",
        _CONFUSED_DEPUTY,
    ),
    "CLOUDG-IAM-005": RuleInfo(
        Severity.MEDIUM,
        "Role trusts an account outside the organisation",
        "The trusted account is not a member of the scanned AWS Organization and is not in "
        "the known-vendor list. Only reported when the organisation topology was collected.",
        "Confirm who owns the account; remove the trust if it is not needed.",
        _KNOWN_ACCOUNTS,
    ),
    "CLOUDG-IAM-006": RuleInfo(
        Severity.CRITICAL,
        "OIDC trust without a condition on the identifying claim",
        "The role trusts an OIDC issuer but does not condition the claim that identifies the "
        "caller (sub, or aud for Cognito and Google). CRITICAL for multi-tenant issuers "
        "(GitHub Actions, gitlab.com, Terraform Cloud, Cognito, Google), HIGH for "
        "single-tenant ones (EKS IRSA, Bitbucket and CircleCI per-workspace issuers, others).",
        "Add a StringEquals (or narrow StringLike) condition on <issuer>:sub naming the "
        "repository, workspace or service account.",
        _GITHUB_ANY_ACTION,
    ),
    "CLOUDG-IAM-007": RuleInfo(
        Severity.HIGH,
        "OIDC trust with a wildcard subject",
        "The sub condition uses a pattern that matches any tenant (repo:*, *): CRITICAL for "
        "multi-tenant issuers, HIGH otherwise; or any repository / service account of one "
        "tenant (repo:org/*, system:serviceaccount:ns:*): MEDIUM.",
        "Pin the subject to one repository and branch or environment, or one service account.",
        _OIDC_CONDITIONS,
    ),
    "CLOUDG-IAM-008": RuleInfo(
        Severity.MEDIUM,
        "OIDC trust without an aud condition",
        "The issuer needs an audience check (EKS IRSA: sts.amazonaws.com; Terraform Cloud; "
        "unknown issuers) and the trust policy has none.",
        "Add StringEquals <issuer>:aud with the audience the issuer sets for AWS.",
        _OIDC_CONDITIONS,
    ),
    "CLOUDG-IAM-009": RuleInfo(
        Severity.MEDIUM,
        "SAML trust without SAML:aud",
        "The role trusts a SAML provider but does not check SAML:aud, so assertions meant for "
        "another service provider may be usable.",
        "Add StringEquals SAML:aud https://signin.aws.amazon.com/saml (or the regional "
        "sign-in endpoint).",
        _TRUST_BLOG,
    ),
    "CLOUDG-IAM-010": RuleInfo(
        Severity.MEDIUM,
        "EKS Pod Identity trust without namespace or service-account conditions",
        "The role trusts pods.eks.amazonaws.com without aws:RequestTag/kubernetes-namespace or "
        "aws:RequestTag/kubernetes-service-account conditions, so any pod identity "
        "association can use it.",
        "Add StringEquals conditions on aws:RequestTag/kubernetes-namespace and "
        "aws:RequestTag/kubernetes-service-account.",
        _POD_IDENTITY_DOC,
    ),
    "CLOUDG-IAM-011": RuleInfo(
        Severity.LOW,
        "Policy names a deleted principal",
        "The policy holds a raw unique id (AROA... or AIDA...) where AWS shows an ARN only "
        "while the principal exists: the principal was deleted, and recreating it does not "
        "restore the access.",
        "Remove the stale entry or replace it with the ARN of the intended principal.",
        _IAM_TRUST_DOC,
    ),
    "CLOUDG-IAM-012": RuleInfo(
        Severity.HIGH,
        "Allow statement with NotPrincipal",
        "NotPrincipal in an Allow statement grants access to every principal except the ones "
        "listed.",
        "Use Principal with the principals that need access instead.",
        _IAM_TRUST_DOC,
    ),
    "CLOUDG-IAM-020": RuleInfo(
        Severity.HIGH,
        "Public resource policy",
        "The resource policy allows Principal * with no condition.",
        "Name the principals that need access, or add a trusted-key condition "
        "(aws:PrincipalOrgID, aws:SourceVpce ...).",
        _FSE2020,
    ),
    "CLOUDG-IAM-021": RuleInfo(
        Severity.MEDIUM,
        "Resource policy open to any principal (conditions do not restrict the caller)",
        "The resource policy allows Principal * and has conditions, but none is a trusted "
        "key set to a fixed value.",
        "Restrict with aws:PrincipalOrgID, aws:PrincipalAccount, aws:SourceVpce or a fixed "
        "aws:SourceArn, using a positive operator without IfExists.",
        _FSE2020,
    ),
    "CLOUDG-IAM-022": RuleInfo(
        Severity.MEDIUM,
        "Service principal grant without source scoping",
        "The resource policy grants an AWS service principal access without aws:SourceArn, "
        "aws:SourceAccount, aws:SourceOrgID or aws:SourceOrgPaths: the cross-service "
        "confused-deputy risk.",
        "Add aws:SourceArn and/or aws:SourceAccount naming the resource or account that "
        "uses the service.",
        _CONFUSED_DEPUTY,
    ),
}

# Resource types whose resource policy the classifier reads, when present
RESOURCE_POLICY_TYPES = frozenset(
    {
        AssetType.S3_BUCKET,
        AssetType.MESSAGE_QUEUE,
        AssetType.NOTIFICATION_TOPIC,
        AssetType.KMS_KEY,
        AssetType.LAMBDA_FUNCTION,
        AssetType.CONTAINER_REGISTRY,
        AssetType.SECRET,
    }
)
# Where a resource policy document may be kept (metadata first, then raw_data)
_POLICY_METADATA_KEYS = (
    "resource_policy",
    "bucket_policy",
    "key_policy",
    "access_policy",
    "policy_document",
    "policy",
)
_POLICY_RAW_KEYS = ("Policy", "ResourcePolicy", "policy")

_ASSUME_ACTIONS = ("sts:assumerole", "sts:assumerolewithwebidentity", "sts:assumerolewithsaml")
_STALE_ID_RE = re.compile(r"A(?:ROA|IDA)[A-Z0-9]{12,}")
_ACCOUNT_RE = re.compile(r"\d{12}")
_POD_IDENTITY_SERVICE = "pods.eks.amazonaws.com"
_POD_IDENTITY_KEYS = frozenset(
    {
        "aws:requesttag/kubernetes-namespace",
        "aws:requesttag/kubernetes-service-account",
        "aws:principaltag/kubernetes-namespace",
        "aws:principaltag/kubernetes-service-account",
    }
)
_GUARD_EXTRA_KEYS = frozenset({"aws:principalisawsservice", "aws:viaawsservice"})
_POSITIVE_OPS = frozenset(
    {"StringEquals", "StringEqualsIgnoreCase", "StringLike", "ArnEquals", "ArnLike", "IpAddress"}
)
_NEGATED_OPS = frozenset(
    {
        "StringNotEquals",
        "StringNotEqualsIgnoreCase",
        "StringNotLike",
        "ArnNotEquals",
        "ArnNotLike",
        "NotIpAddress",
    }
)
_WILDCARD_OPS = frozenset(
    {"StringLike", "StringNotLike", "ArnEquals", "ArnLike", "ArnNotEquals", "ArnNotLike"}
)
_EVIDENCE_LIMIT = 1500


# ----------------------------------------------------------------------
# Public node ids
# ----------------------------------------------------------------------


def account_node_id(account_id: str) -> str:
    return f"aws-account:{account_id}"


def oidc_node_id(issuer: str) -> str:
    return f"oidc:{issuer}"


def saml_node_id(provider_arn: str) -> str:
    return f"saml:{provider_arn}"


def service_node_id(service: str) -> str:
    return f"aws-service:{service}"


def principal_node_id(arn: str) -> str:
    """An AWS principal (role, user, session) that is not in the scanned inventory."""
    return f"aws-principal:{arn}"


# ----------------------------------------------------------------------
# Condition parsing
# ----------------------------------------------------------------------


@dataclass(frozen=True)
class _Cond:
    """One (operator, key) pair of a Condition block."""

    base: str  # operator without qualifier and IfExists, e.g. StringLike
    qualifier: str  # "", "forallvalues" or "foranyvalue"
    if_exists: bool
    key: str  # lower-cased condition key
    values: tuple[str, ...]

    @property
    def wildcards(self) -> bool:
        """Whether ``*`` / ``?`` in a value are wildcards for this operator."""
        return self.base in _WILDCARD_OPS

    def counts(self, *, allow_if_exists: bool = False) -> bool:
        """Whether this condition surely narrows an Allow statement."""
        if self.base not in _POSITIVE_OPS or self.qualifier == "forallvalues":
            return False
        return allow_if_exists or not self.if_exists

    def all_values(self, check: Callable[[str, bool], bool]) -> bool:
        return bool(self.values) and all(check(v, self.wildcards) for v in self.values)


def _parse_operator(op: str) -> tuple[str, str, bool]:
    qualifier, _, base = op.rpartition(":")
    if_exists = base.endswith("IfExists")
    if if_exists:
        base = base[: -len("IfExists")]
    return base, qualifier.lower(), if_exists


def _has_condition(statement: Mapping[str, Any]) -> bool:
    """Whether the statement carries a Condition block at all.

    A block that is not a mapping is not valid IAM JSON and AWS would reject
    it, so it is read as no condition (the statement then counts as
    unconditional, the safer reading for a wildcard principal).
    """
    block = statement.get("Condition")
    return isinstance(block, Mapping) and bool(block)


def _conditions(statement: Mapping[str, Any]) -> list[_Cond]:
    block = statement.get("Condition")
    if not isinstance(block, Mapping):
        return []
    out: list[_Cond] = []
    for op, keys in block.items():
        if not isinstance(keys, Mapping):
            continue
        base, qualifier, if_exists = _parse_operator(str(op))
        for key, values in keys.items():
            vals = tuple(str(v) for v in as_list(values))
            out.append(_Cond(base, qualifier, if_exists, str(key).lower(), vals))
    return out


def _literal_prefix(value: str, wildcards: bool) -> str:
    if not wildcards:
        return value
    cut = [i for i in (value.find("*"), value.find("?")) if i >= 0]
    return value[: min(cut)] if cut else value


def _has_wildcard(value: str, wildcards: bool) -> bool:
    return wildcards and ("*" in value or "?" in value)


def _literal_value(value: str, wildcards: bool) -> bool:
    return bool(value.strip()) and not _has_wildcard(value, wildcards)


def _nonempty_prefix(value: str, wildcards: bool) -> bool:
    return bool(_literal_prefix(value, wildcards).strip())


def _account_value(value: str, wildcards: bool) -> bool:
    return not _has_wildcard(value, wildcards) and bool(_ACCOUNT_RE.fullmatch(value))


def _arn_value(value: str, wildcards: bool) -> bool:
    """An ARN pattern restricts when its account is fixed (or, for ARNs without
    an account such as S3, when the resource has a literal prefix)."""
    parts = value.split(":", 5)
    if len(parts) < 6:
        return False
    if parts[4]:
        return _account_value(parts[4], wildcards)
    return _nonempty_prefix(parts[5], wildcards)


def _org_value(value: str, wildcards: bool) -> bool:
    prefix = _literal_prefix(value, wildcards)
    return prefix.startswith("o-") and len(prefix) > 2


def _org_path_value(value: str, wildcards: bool) -> bool:
    prefix = _literal_prefix(value, wildcards)
    return prefix.startswith("o-") and "/" in prefix


def _cidr_value(value: str, wildcards: bool) -> bool:
    try:
        return ipaddress.ip_network(value.strip(), strict=False).prefixlen > 0
    except ValueError:
        return False


# FSE 2020 trusted keys and what a restricting value looks like
_TRUSTED_KEYS: dict[str, Callable[[str, bool], bool]] = {
    "aws:principalorgid": _org_value,
    "aws:principalorgpaths": _org_path_value,
    "aws:principalaccount": _account_value,
    "aws:principalarn": _arn_value,
    "aws:sourceorgid": _org_value,
    "aws:sourceorgpaths": _org_path_value,
    "aws:sourceaccount": _account_value,
    "aws:sourceowner": _account_value,
    "aws:sourcearn": _arn_value,
    "aws:sourcevpc": _literal_value,
    "aws:sourcevpce": _literal_value,
    "aws:sourceip": _cidr_value,
    "aws:vpcsourceip": _cidr_value,
    "aws:userid": _nonempty_prefix,
}
_SOURCE_KEYS = frozenset(
    {
        "aws:sourcearn",
        "aws:sourceaccount",
        "aws:sourceorgid",
        "aws:sourceorgpaths",
        "aws:sourceowner",
    }
)
_ORG_KEYS = frozenset({"aws:principalorgid", "aws:principalorgpaths"})


def _restricting_keys(conds: Iterable[_Cond], keys: Collection[str] | None = None) -> set[str]:
    """Trusted keys that surely narrow the statement (optionally only ``keys``)."""
    found: set[str] = set()
    for cond in conds:
        check = _TRUSTED_KEYS.get(cond.key)
        if check is None or (keys is not None and cond.key not in keys):
            continue
        if cond.counts() and cond.all_values(check):
            found.add(cond.key)
    return found


# ----------------------------------------------------------------------
# Statements and principals
# ----------------------------------------------------------------------

_PRINCIPAL_KINDS = {"aws": "AWS", "service": "Service", "federated": "Federated"}


def _principal_map(value: Any) -> dict[str, list[str]]:
    """Principal as {"AWS": [...], "Service": [...], "Federated": [...]}.

    A bare string or a list (not valid IAM JSON, but seen in hand-written
    documents) is read as AWS principals.
    """
    if value is None:
        return {}
    if isinstance(value, (str, list, tuple)):
        return {"AWS": [str(v) for v in as_list(value)]}
    if not isinstance(value, Mapping):
        return {}
    out: dict[str, list[str]] = {}
    for kind, entries in value.items():
        name = _PRINCIPAL_KINDS.get(str(kind).lower(), str(kind))
        out.setdefault(name, []).extend(str(v) for v in as_list(entries))
    return out


def _statements(doc: Any) -> list[Mapping[str, Any]]:
    return [s for s in as_list(policy_document(doc).get("Statement")) if isinstance(s, Mapping)]


def _actions(statement: Mapping[str, Any]) -> list[str]:
    if "NotAction" in statement:
        return ["*"]
    actions = [str(a).lower() for a in as_list(statement.get("Action"))]
    return actions or ["*"]


def _admits_assume(statement: Mapping[str, Any]) -> bool:
    return any(fnmatchcase(t, a) for a in _actions(statement) for t in _ASSUME_ACTIONS)


def _is_any_principal(statement: Mapping[str, Any]) -> bool:
    return "*" in _principal_map(statement.get("Principal")).get("AWS", [])


@dataclass(frozen=True)
class _Guard:
    """A Deny for any principal unless a trusted key matches."""

    actions: tuple[str, ...]
    keys: frozenset[str]


def _deny_guard(statement: Mapping[str, Any]) -> _Guard | None:
    if statement.get("Effect") != "Deny" or "NotAction" in statement:
        return None
    if "NotPrincipal" in statement or not _is_any_principal(statement):
        return None
    keys: set[str] = set()
    for cond in _conditions(statement):
        check = _TRUSTED_KEYS.get(cond.key)
        if cond.base in _NEGATED_OPS and not cond.if_exists and not cond.qualifier and check:
            if cond.all_values(check):
                keys.add(cond.key)
                continue
        if cond.key not in _GUARD_EXTRA_KEYS:
            return None
    return _Guard(tuple(_actions(statement)), frozenset(keys)) if keys else None


def _guarded(statement: Mapping[str, Any], guards: Iterable[_Guard]) -> bool:
    allowed = _actions(statement)
    return any(
        all(any(fnmatchcase(a, d) for d in guard.actions) for a in allowed) for guard in guards
    )


def _redacted(statement: Mapping[str, Any]) -> dict[str, Any]:
    """The statement with sts:ExternalId values masked."""
    out = dict(statement)
    block = statement.get("Condition")
    if isinstance(block, Mapping):
        out["Condition"] = {
            op: (
                {
                    k: ("<redacted>" if str(k).lower() == "sts:externalid" else v)
                    for k, v in keys.items()
                }
                if isinstance(keys, Mapping)
                else keys
            )
            for op, keys in block.items()
        }
    return out


def _evidence(statement: Mapping[str, Any]) -> str:
    text = json.dumps(_redacted(statement), sort_keys=True, default=str, separators=(",", ":"))
    return text if len(text) <= _EVIDENCE_LIMIT else text[: _EVIDENCE_LIMIT - 3] + "..."


def _principal_account(principal: str) -> str | None:
    if _ACCOUNT_RE.fullmatch(principal):
        return principal
    parts = principal.split(":")
    if principal.startswith("arn:") and len(parts) > 4 and _ACCOUNT_RE.fullmatch(parts[4]):
        return parts[4]
    return None


def _is_account_root(principal: str) -> bool:
    return bool(_ACCOUNT_RE.fullmatch(principal)) or bool(
        re.fullmatch(r"arn:aws[a-zA-Z-]*:iam::\d{12}:root", principal)
    )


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
# Risks
# ----------------------------------------------------------------------


@dataclass(frozen=True)
class TrustRisk:
    """One risky statement (or principal of a statement) of a policy."""

    rule: str
    severity: Severity
    title: str
    principal: str
    statement_index: int
    sid: str
    detail: str
    evidence: str  # the statement as compact JSON, sts:ExternalId masked
    policy_kind: str = "trust"  # "trust" or "resource"

    @property
    def key(self) -> str:
        """Stable within the policy: statement id (or index), rule and principal."""
        return f"{self.sid or self.statement_index}|{self.rule}|{self.principal}"


@dataclass
class _Ctx:
    """What the rules of one policy statement need."""

    account_id: str | None
    org_accounts: frozenset[str] | None
    known_accounts: Mapping[str, str]
    policy_kind: str
    guards: list[_Guard] = field(default_factory=list)
    index: int = 0
    statement: Mapping[str, Any] = field(default_factory=dict)
    conds: list[_Cond] = field(default_factory=list)

    def at(self, index: int, statement: Mapping[str, Any]) -> "_Ctx":
        self.index, self.statement, self.conds = index, statement, _conditions(statement)
        return self

    def risk(
        self, rule: str, principal: str, detail: str, severity: Severity | None = None
    ) -> TrustRisk:
        info = RULES[rule]
        return TrustRisk(
            rule=rule,
            severity=severity or info.severity,
            title=info.title,
            principal=principal,
            statement_index=self.index,
            sid=str(self.statement.get("Sid") or ""),
            detail=detail,
            evidence=_evidence(self.statement),
            policy_kind=self.policy_kind,
        )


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


def _classify(doc: Any, ctx: _Ctx) -> list[TrustRisk]:
    statements = _statements(doc)
    ctx.guards = [g for g in (_deny_guard(s) for s in statements) if g]
    risks: list[TrustRisk] = []
    for index, st in enumerate(statements):
        if st.get("Effect") != "Allow":
            continue
        if ctx.policy_kind == "trust" and not _admits_assume(st):
            continue
        risks += _statement_risks(ctx.at(index, st))
    unique = {(r.rule, r.statement_index, r.principal): r for r in risks}
    return sorted(unique.values(), key=lambda r: (r.statement_index, r.rule, r.principal))


def classify_trust_policy(
    doc: Any,
    *,
    account_id: str | None,
    org_accounts: Collection[str] | None = None,
    known_accounts: Mapping[str, str] | None = None,
) -> list[TrustRisk]:
    """Risks of one role trust policy.

    Args:
        doc: The trust policy (dict, JSON or URL-encoded JSON).
        account_id: The role's own account; cross-account rules need it.
        org_accounts: Member accounts of the organisation, when known. Enables
            CLOUDG-IAM-005 and exempts member accounts from CLOUDG-IAM-004.
        known_accounts: Known vendor accounts (account id -> vendor name),
            exempt from CLOUDG-IAM-005.
    """
    ctx = _Ctx(
        account_id=account_id,
        org_accounts=frozenset(org_accounts) if org_accounts else None,
        known_accounts=known_accounts or {},
        policy_kind="trust",
    )
    return _classify(doc, ctx)


def classify_resource_policy(doc: Any, *, account_id: str | None = None) -> list[TrustRisk]:
    """Risks of one resource policy (S3, SQS, SNS, KMS, Lambda, ECR, Secrets Manager ...).

    Rules: public grant (CLOUDG-IAM-020 / 021), service principal without source
    scoping (022), stale principal id (011) and NotPrincipal (012).
    """
    ctx = _Ctx(account_id=account_id, org_accounts=None, known_accounts={}, policy_kind="resource")
    return _classify(doc, ctx)


def load_known_accounts(path: str | Path) -> dict[str, str]:
    """Read a known-vendor list in the fwdcloudsec ``known_aws_accounts`` YAML
    format (a list of ``{name, accounts: [...], enabled?}`` entries) into
    ``{account_id: vendor name}``. cloudg ships no such list; pass your own."""
    import yaml

    entries = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or []
    out: dict[str, str] = {}
    for entry in entries if isinstance(entries, list) else []:
        if not isinstance(entry, Mapping) or entry.get("enabled") is False:
            continue
        for account in as_list(entry.get("accounts")):
            if _ACCOUNT_RE.fullmatch(str(account)):
                out[str(account)] = str(entry.get("name", ""))
    return out


# ----------------------------------------------------------------------
# Assets
# ----------------------------------------------------------------------


@dataclass(frozen=True)
class _Scan:
    """What the classifier needs to know about the whole collection."""

    org_accounts: frozenset[str]
    known_accounts: Mapping[str, str]
    by_arn: Mapping[str, CloudAsset]

    @classmethod
    def of(cls, assets: list[CloudAsset], known: Mapping[str, str] | None) -> "_Scan":
        org = {str(a.metadata.get("account_id") or a.account_id) for a in assets if _org_member(a)}
        by_arn = {a.arn: a for a in assets if a.arn}
        return cls(frozenset(o for o in org if _ACCOUNT_RE.fullmatch(o)), known or {}, by_arn)


# Metadata keys only the AWS Organizations topology sets on its account assets
_ORG_TOPOLOGY_KEYS = ("ou_path", "management_account")


def _org_member(asset: CloudAsset) -> bool:
    """Whether the asset is a member account from the collected organisation topology.

    Other account assets do not count: the linker adds one per account a
    policy merely mentions (``external: True``, so the trusted account
    itself), and the mapper adds one per scanned account even when the
    organisation was not read. Counting those would hide CLOUDG-IAM-004 and
    report CLOUDG-IAM-005 without an organisation to compare with.
    """
    if asset.asset_type != AssetType.CLOUD_ACCOUNT or asset.provider != CloudProvider.AWS:
        return False
    if asset.metadata.get("external"):
        return False
    return any(key in asset.metadata for key in _ORG_TOPOLOGY_KEYS)


def _aws_assets(assets: Iterable[CloudAsset]) -> list[CloudAsset]:
    aws = [a for a in assets if a.provider == CloudProvider.AWS]
    return sorted(aws, key=lambda a: (a.arn or "", a.name, a.id))


def _asset_account(asset: CloudAsset) -> str | None:
    if asset.account_id:
        return asset.account_id
    return _principal_account(asset.arn or "")


def _trust_doc(asset: CloudAsset) -> dict[str, Any]:
    if asset.asset_type != AssetType.IAM_ROLE:
        return {}
    return policy_document(asset.metadata.get("assume_role_policy"))


def _resource_docs(asset: CloudAsset) -> list[dict[str, Any]]:
    if asset.asset_type not in RESOURCE_POLICY_TYPES:
        return []
    candidates = [asset.metadata.get(k) for k in _POLICY_METADATA_KEYS]
    candidates += [asset.raw_data.get(k) for k in _POLICY_RAW_KEYS]
    docs = [policy_document(c) for c in candidates if c]
    seen: list[dict[str, Any]] = []
    for doc in docs:
        if doc.get("Statement") and doc not in seen:
            seen.append(doc)
    return seen


def _asset_risks(asset: CloudAsset, scan: _Scan) -> list[TrustRisk]:
    account = _asset_account(asset)
    risks: list[TrustRisk] = []
    trust = _trust_doc(asset)
    if trust:
        risks += classify_trust_policy(
            trust,
            account_id=account,
            org_accounts=scan.org_accounts,
            known_accounts=scan.known_accounts,
        )
    for doc in _resource_docs(asset):
        risks += classify_resource_policy(doc, account_id=account)
    return risks


def _to_finding(asset: CloudAsset, risk: TrustRisk) -> Finding:
    info = RULES[risk.rule]
    ref = asset.arn or asset.name
    return analysis_finding(
        rule=risk.rule,
        key=f"{ref}|{risk.policy_kind}|{risk.key}",
        resource_id=asset.id,
        resource_arn=asset.arn,
        severity=risk.severity,
        title=f"{risk.title}: {asset.name}",
        description=f"{info.description} {risk.detail} See {info.reference}",
        evidence=risk.evidence,
        remediation=info.remediation,
    )


def findings(
    graph: IdentityGraph | None,
    assets: Iterable[CloudAsset],
    *,
    known_accounts: Mapping[str, str] | None = None,
) -> list[Finding]:
    """``CLOUDG-IAM-0xx`` findings for every AWS role trust policy and every
    collected resource policy, in a stable order.

    The findings are computed from the assets, so ``graph`` (the output of
    :func:`derive`) may be None; it is accepted for the shared deriver
    interface.
    """
    del graph  # the assets hold everything the rules need
    asset_list = list(assets)
    scan = _Scan.of(asset_list, known_accounts)
    out: dict[str, Finding] = {}
    for asset in _aws_assets(asset_list):
        for risk in _asset_risks(asset, scan):
            finding = _to_finding(asset, risk)
            out.setdefault(finding.id, finding)
    return sorted(
        out.values(), key=lambda f: (f.source_finding_id or "", f.resource_arn or "", f.id)
    )


# ----------------------------------------------------------------------
# Derived edges
# ----------------------------------------------------------------------


@dataclass(frozen=True)
class _Target:
    node: str
    attrs: tuple[tuple[str, Any], ...]
    federated: bool = False
    external: bool = True  # False: a principal of the scanned inventory


def _aws_target(principal: str, scan: _Scan) -> _Target:
    if principal == "*":
        return _Target(ANY_PRINCIPAL_NODE, (("node_type", "aws-any-principal"),))
    if _is_account_root(principal):
        account = _principal_account(principal) or principal
        attrs: tuple[tuple[str, Any], ...] = (("node_type", "aws-account"), ("account_id", account))
        if scan.org_accounts:
            attrs += (("in_organization", account in scan.org_accounts),)
        if account in scan.known_accounts:
            attrs += (("known_vendor", scan.known_accounts[account]),)
        return _Target(account_node_id(account), attrs)
    known = scan.by_arn.get(principal)
    if known is not None:
        attrs = (("arn", known.arn), ("name", known.name), ("asset_type", known.asset_type.value))
        return _Target(known.id, attrs, external=False)
    return _Target(
        principal_node_id(principal), (("node_type", "aws-principal"), ("arn", principal))
    )


def _federated_target(principal: str) -> _Target:
    kind, issuer = _federated_issuer(principal)
    if kind == "saml":
        attrs = (("node_type", "saml-provider"), ("arn", principal))
        return _Target(saml_node_id(principal), attrs, federated=True)
    attrs = (
        ("node_type", "oidc-issuer"),
        ("issuer", issuer),
        ("issuer_kind", _issuer_profile(issuer).name),
    )
    return _Target(oidc_node_id(issuer), attrs, federated=True)


def _statement_targets(statement: Mapping[str, Any], scan: _Scan) -> list[tuple[str, _Target]]:
    principals = _principal_map(statement.get("Principal"))
    out = [(p, _aws_target(p, scan)) for p in principals.get("AWS", [])]
    out += [(p, _federated_target(p)) for p in principals.get("Federated", [])]
    out += [
        (s, _Target(service_node_id(s), (("node_type", "aws-service"), ("service", s))))
        for s in principals.get("Service", [])
    ]
    return out


def _subjects(statement: Mapping[str, Any]) -> tuple[str, ...]:
    return tuple(
        sorted({v for c in _conditions(statement) if c.key.endswith(":sub") for v in c.values})
    )


def _edge_evidence(principal: str, index: int, statement: Mapping[str, Any]) -> tuple:
    conditions = _redacted(statement).get("Condition")
    evidence: tuple[tuple[str, Any], ...] = (
        ("principal", principal),
        ("statement", str(statement.get("Sid") or index)),
        ("conditions", json.dumps(conditions, sort_keys=True, default=str) if conditions else ""),
    )
    subjects = _subjects(statement)
    return evidence + ((("subjects", subjects),) if subjects else ())


def _role_edges(
    role: CloudAsset, doc: Mapping[str, Any], scan: _Scan
) -> list[tuple[IdentityEdge, _Target]]:
    statements = _statements(doc)
    guards = [g for g in (_deny_guard(s) for s in statements) if g]
    out: list[tuple[IdentityEdge, _Target]] = []
    for index, st in enumerate(statements):
        if st.get("Effect") != "Allow" or not _admits_assume(st):
            continue
        conditional = _has_condition(st) or _guarded(st, guards)
        confidence = CONFIDENCE_CONDITIONAL if conditional else CONFIDENCE_DEFINITE
        for principal, target in _statement_targets(st, scan):
            evidence = _edge_evidence(principal, index, st)
            common = dict(provider=CloudProvider.AWS, confidence=confidence, evidence=evidence)
            desc = f"trust policy of {role.name} admits {principal}"
            out.append(
                (
                    IdentityEdge(
                        role.id, target.node, IdentityEdgeKind.TRUSTS, description=desc, **common
                    ),
                    target,
                )
            )
            if target.federated:
                desc = f"{principal} can federate into {role.name}"
                edge = IdentityEdge(
                    target.node, role.id, IdentityEdgeKind.CAN_FEDERATE, description=desc, **common
                )
                out.append((edge, target))
    return out


def _best_edges(
    edges: Iterable[tuple[IdentityEdge, _Target]],
) -> list[tuple[IdentityEdge, _Target]]:
    """One edge per (source, target, kind); a definite statement beats a conditional one."""
    best: dict[tuple[str, str, str], tuple[IdentityEdge, _Target]] = {}
    for edge, target in edges:
        key = (edge.source, edge.target, edge.kind.value)
        held = best.get(key)
        if held is None or (
            held[0].confidence == CONFIDENCE_CONDITIONAL and edge.confidence == CONFIDENCE_DEFINITE
        ):
            best[key] = (edge, target)
    return list(best.values())


def _add_role(graph: IdentityGraph, role: CloudAsset, risks: list[TrustRisk]) -> None:
    graph.add_node(
        role.id,
        arn=role.arn,
        name=role.name,
        asset_type=role.asset_type.value,
        provider=role.provider.value,
        account_id=_asset_account(role),
    )
    if risks:
        graph.graph.nodes[role.id]["trust_risks"] = sorted({r.rule for r in risks})


def derive(
    assets: Iterable[CloudAsset],
    edges: Iterable[Any] | None = None,
    *,
    known_accounts: Mapping[str, str] | None = None,
) -> IdentityGraph:
    """TRUSTS edges (role -> external principal) and CAN_FEDERATE edges
    (OIDC / SAML issuer -> role) from every AWS role trust policy.

    External principals get stable ids: ``aws-account:<id>``,
    ``aws-any-principal``, ``oidc:<issuer>``, ``saml:<provider arn>``,
    ``aws-service:<name>`` and ``aws-principal:<arn>``; a principal that is in
    the inventory keeps its asset id. Edges are ``conditional`` when the
    statement has conditions cloudg does not evaluate. ``edges`` (the
    inventory edges) is accepted for the shared deriver interface.
    """
    del edges
    asset_list = list(assets)
    scan = _Scan.of(asset_list, known_accounts)
    graph = IdentityGraph()
    for role in _aws_assets(asset_list):
        doc = _trust_doc(role)
        if not doc:
            continue
        _add_role(graph, role, _asset_risks(role, scan))
        for edge, target in _best_edges(_role_edges(role, doc, scan)):
            graph.add_node(
                target.node,
                external=target.external,
                provider=CloudProvider.AWS.value,
                **dict(target.attrs),
            )
            graph.add_edge(edge)
    return graph
