"""Condition and statement parsing for :mod:`cloudg.identity.aws_trust` (private helper).

Reads the Condition block of a policy statement into (operator, key, values)
triples, decides which "trusted keys" surely narrow a statement, normalises
the Principal element, and finds the org-guard Deny statements. Split out of
``aws_trust.py`` to keep each file small; the rules that use these helpers,
and the public API, stay there.

Sources (the operator rules are listed in ``aws_trust``'s docstring):

- Trusted keys: Bouchet et al., FSE 2020,
  https://discovery.ucl.ac.uk/id/eprint/10167547/1/3368089.3409728.pdf
- Principal element and stale unique ids:
  https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html
- Org-guard Deny statements:
  https://aws.amazon.com/blogs/security/how-to-use-trust-policies-with-iam-roles
"""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass
from fnmatch import fnmatchcase
from typing import Any, Callable, Collection, Iterable, Mapping

from cloudg.inventory.aws_services._base import as_list, policy_document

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
    """The org guard of a Deny for any principal, or None when the statement
    is not one (a NotAction or NotPrincipal Deny, a named principal, or a
    condition other than a negated trusted key and the service exemptions)."""
    if statement.get("Effect") != "Deny" or "NotAction" in statement:
        return None
    if "NotPrincipal" in statement or not _is_any_principal(statement):
        return None
    keys: set[str] = set()
    for cond in _conditions(statement):
        if _guard_key(cond):
            keys.add(cond.key)
            continue
        if cond.key not in _GUARD_EXTRA_KEYS:
            return None
    return _Guard(tuple(_actions(statement)), frozenset(keys)) if keys else None


def _guard_key(cond: _Cond) -> bool:
    """Whether a Deny condition denies everyone outside a trusted-key value
    (a plain negated operator on a trusted key, every value restricting)."""
    check = _TRUSTED_KEYS.get(cond.key)
    if cond.base not in _NEGATED_OPS or cond.if_exists or cond.qualifier or not check:
        return False
    return cond.all_values(check)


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
