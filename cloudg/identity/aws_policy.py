"""A small, offline AWS IAM policy evaluator.

It answers "may this principal call ``action`` on ``resource``?" from the
policy documents cloudg collects, with a three-valued result:

- :attr:`Decision.ALLOWED`: an Allow applies and nothing can deny it;
- :attr:`Decision.CONDITIONAL`: allowed only if conditions cloudg cannot
  check offline hold (source IP, MFA, tags, ...), or a conditional Deny may
  apply;
- :attr:`Decision.DENIED`: an explicit Deny applies or nothing allows it.

Two modes decide how conditions are read. :attr:`Mode.ATTACKER` is
attacker-favourable (an over-approximation, "may"): an unknown condition on
an Allow is assumed satisfiable and one on a Deny is assumed not to apply,
and the result says CONDITIONAL. :attr:`Mode.CAUTIOUS` is the
under-approximation ("must"): conditional Allows are ignored and
conditional Denies are applied, so the result is ALLOWED or DENIED.

The decision order follows the AWS documentation:

- policy evaluation logic:
  https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html
- deny/allow order:
  https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-denyallow.html
- cross-account requests:
  https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic-cross-account.html
- permissions boundaries (effective = identity AND boundary):
  https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html
- SCPs (every level of the OU hierarchy must allow):
  https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps.html
- NotAction: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_notaction.html
- Principal: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html
- multivalued condition keys:
  https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-single-vs-multi-valued-context-keys.html

Known simplifications (all documented on purpose, none silently widen a
DENIED into ALLOWED in cautious mode):

- Wildcards in Action are case-insensitive; wildcards in Resource are
  case-sensitive and match the whole ARN (``*`` may cross ``:`` and ``/``).
- Only string, ARN, Bool and Null condition operators are evaluated, and
  only for keys given in the context; every other condition is unknown.
- Policy variables (``${aws:username}``) are substituted from the context;
  an unresolved variable makes the match unknown.
- Session policies and RCPs are not modelled (not visible statically).
- ``resource=None`` asks about *some* resource: an Allow on any resource
  counts, and a Deny only counts when it covers every resource (``*``).
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field, replace
from enum import Enum, IntEnum
from functools import lru_cache
from typing import Any, Iterable, Mapping, Sequence, TypedDict, Unpack
from urllib.parse import unquote

__all__ = [
    "Decision",
    "Evaluation",
    "EvaluationOptions",
    "EvaluationRequest",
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
]

AWS_EVALUATION_LOGIC_URL = (
    "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html"
)


class Decision(str, Enum):
    """Result of one evaluation."""

    ALLOWED = "ALLOWED"
    CONDITIONAL = "CONDITIONAL"
    DENIED = "DENIED"

    @property
    def allows(self) -> bool:
        """True for ALLOWED and CONDITIONAL."""
        return self is not Decision.DENIED


class Mode(str, Enum):
    """How unknown conditions are read."""

    ATTACKER = "attacker"  # conditions are satisfiable (may / over-approximation)
    CAUTIOUS = "cautious"  # conditions are not satisfied (must / under-approximation)


class _M(IntEnum):
    """Three-valued match: does a statement (part) apply?"""

    NO = 0
    MAYBE = 1
    YES = 2


@dataclass(frozen=True)
class Statement:
    """One parsed policy statement."""

    effect: str
    actions: tuple[str, ...] = ()
    not_actions: tuple[str, ...] = ()
    resources: tuple[str, ...] = ("*",)
    not_resources: tuple[str, ...] = ()
    conditions: tuple[tuple[str, str, tuple[str, ...]], ...] = ()  # (operator, key, values)
    principals: tuple[tuple[str, str], ...] = ()  # (type, value), e.g. ("AWS", "arn:...")
    not_principals: tuple[tuple[str, str], ...] = ()
    sid: str = ""

    @property
    def is_allow(self) -> bool:
        return self.effect == "Allow"

    @property
    def condition_keys(self) -> tuple[str, ...]:
        return tuple(sorted({key for _, key, _ in self.conditions}))


@dataclass(frozen=True)
class PolicySet:
    """The policies that bound what one principal may do.

    ``identity`` holds inline and managed policies of the principal (and, for
    a user, of its groups). ``boundary`` is the permissions boundary, or None
    when there is none. ``scp_levels`` holds one tuple of statements per level
    of the organization hierarchy (account, OUs, root); each level must allow.
    """

    identity: tuple[Statement, ...] = ()
    boundary: tuple[Statement, ...] | None = None
    scp_levels: tuple[tuple[Statement, ...], ...] = ()

    def without_boundary(self) -> "PolicySet":
        return PolicySet(identity=self.identity, scp_levels=self.scp_levels)


@dataclass(frozen=True)
class Evaluation:
    """Decision plus the condition keys that made it conditional.

    ``possibly_denied`` is True when a Deny with an unknown condition may
    apply: the request is allowed only if that condition turns out false.
    """

    decision: Decision
    condition_keys: tuple[str, ...] = ()
    possibly_denied: bool = False

    @property
    def allows(self) -> bool:
        return self.decision.allows


@dataclass(frozen=True)
class TrustMatch:
    """How a trust (resource) policy admits a principal."""

    match: Decision
    kind: str = ""  # "explicit" (ARN named), "account" (account root / id), "wildcard"
    condition_keys: tuple[str, ...] = ()


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------


def load_document(doc: Any) -> dict[str, Any]:
    """Decode a policy document given as dict, JSON or URL-encoded JSON."""
    if isinstance(doc, dict):
        return doc
    if not isinstance(doc, str) or not doc:
        return {}
    for candidate in (doc, unquote(doc)):
        try:
            parsed = json.loads(candidate)
        except ValueError:
            continue
        return parsed if isinstance(parsed, dict) else {}
    return {}


def _strings(value: Any) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, (list, tuple, set)):
        return tuple(str(v) for v in value)
    return (str(value),)


def _principal_pairs(value: Any) -> tuple[tuple[str, str], ...]:
    if value is None:
        return ()
    if value == "*":
        return (("AWS", "*"),)
    if not isinstance(value, dict):
        return ()
    return tuple((str(kind), p) for kind, vals in value.items() for p in _strings(vals))


def _conditions(value: Any) -> tuple[tuple[str, str, tuple[str, ...]], ...]:
    if not isinstance(value, dict):
        return ()
    out = []
    for operator, block in value.items():
        if isinstance(block, dict):
            out.extend((str(operator), str(key), _strings(vals)) for key, vals in block.items())
    return tuple(out)


def _statement(raw: dict[str, Any]) -> Statement:
    has_resource = "Resource" in raw or "NotResource" in raw
    return Statement(
        effect="Deny" if raw.get("Effect") == "Deny" else "Allow",
        actions=_strings(raw.get("Action")),
        not_actions=_strings(raw.get("NotAction")),
        resources=_strings(raw.get("Resource")) if has_resource else ("*",),
        not_resources=_strings(raw.get("NotResource")),
        conditions=_conditions(raw.get("Condition")),
        principals=_principal_pairs(raw.get("Principal")),
        not_principals=_principal_pairs(raw.get("NotPrincipal")),
        sid=str(raw.get("Sid") or ""),
    )


def parse_policy(doc: Any) -> tuple[Statement, ...]:
    """Parse one policy document into statements (invalid parts are skipped)."""
    raw = load_document(doc).get("Statement")
    items = raw if isinstance(raw, list) else [raw]
    return tuple(_statement(s) for s in items if isinstance(s, dict) and s.get("Effect"))


def parse_policies(docs: Iterable[Any]) -> tuple[Statement, ...]:
    """Parse and concatenate several policy documents."""
    return tuple(st for doc in docs for st in parse_policy(doc))


# ---------------------------------------------------------------------------
# Matching
# ---------------------------------------------------------------------------


def _glob_chunk(chunk: str) -> str:
    """Regex for a run of a wildcard with no ``*``: ``?`` is one character,
    everything else is escaped, so regex metacharacters in a policy stay literal."""
    return "".join("." if ch == "?" else re.escape(ch) for ch in chunk)


@lru_cache(maxsize=16384)
def _glob(pattern: str, ignore_case: bool) -> re.Pattern[str]:
    """Compile an IAM wildcard (``*`` any run, ``?`` one character) for ``fullmatch``.

    Each ``*`` used to become its own ``.*``, so a policy with many of them
    (``arn:aws:s3:::b/**********x``, or ``*a*a*a*a*a*z`` against a resource
    named ``aaaa...``) made the regex engine try every way of splitting the
    ARN between them: seconds to hours for one match, on a policy or
    resource name anyone allowed to write one can choose. The pattern now
    matches the same strings with backtracking bounded the way
    :func:`fnmatch.translate` bounds it: runs of ``*`` are one gap, and each
    text between two gaps is taken at its first occurrence in an atomic
    group. Taking the first occurrence never loses a match, because every
    piece has a fixed length and a gap may hold any character.
    """
    chunks = [_glob_chunk(c) for c in re.split(r"\*+", pattern)]
    if len(chunks) == 1:
        text = chunks[0]
    else:
        middle = "".join(f"(?>.*?{c})" for c in chunks[1:-1])
        text = f"{chunks[0]}{middle}.*{chunks[-1]}"
    return re.compile(text, re.DOTALL | (re.IGNORECASE if ignore_case else 0))


def arn_matches(pattern: str, arn: str) -> bool:
    """Whether an ARN matches an IAM-style glob, case-sensitively (as Resource does)."""
    return bool(_glob(pattern, False).fullmatch(arn))


def _action_pattern_matches(pattern: str, action: str) -> bool:
    if action == "*":  # "is everything allowed": only a literal * counts
        return pattern == "*"
    return bool(_glob(pattern, True).fullmatch(action))


def _action_part(st: Statement, action: str) -> _M:
    if action == "*" and not st.is_allow and st.actions:
        # Any Deny takes something away from "every action is allowed"
        return _M.YES
    if st.actions:
        return _M.YES if any(_action_pattern_matches(p, action) for p in st.actions) else _M.NO
    if not st.not_actions:
        return _M.NO
    if action == "*":  # NotAction never allows everything; a NotAction deny limits it
        return _M.NO if st.is_allow else _M.YES
    return _M.NO if any(_action_pattern_matches(p, action) for p in st.not_actions) else _M.YES


_VAR_RE = re.compile(r"\$\{([^}]*)\}")
_ESCAPES = {"*": "*", "?": "?", "$": "$"}


def _substitute(pattern: str, context: Mapping[str, Any]) -> tuple[str, bool]:
    """Replace policy variables; returns (pattern, every variable resolved)."""
    resolved = True

    def repl(match: re.Match[str]) -> str:
        nonlocal resolved
        name = match.group(1)
        if name in _ESCAPES:
            return _ESCAPES[name]
        value = _context_value(context, name.split(",", 1)[0].strip())
        if value:
            return value[0]
        resolved = False
        return "*"

    return _VAR_RE.sub(repl, pattern), resolved


def _resource_pattern(pattern: str, resource: str, context: Mapping[str, Any]) -> _M:
    if "${" not in pattern:
        return _M.YES if _glob(pattern, False).fullmatch(resource) else _M.NO
    text, resolved = _substitute(pattern, context)
    if not _glob(text, False).fullmatch(resource):
        return _M.NO
    return _M.YES if resolved else _M.MAYBE


def _resource_part(st: Statement, resource: str | None, context: Mapping[str, Any]) -> _M:
    if resource is None:  # "some resource": see the module docstring
        if st.is_allow:
            return _M.YES
        return _M.YES if not st.not_resources and "*" in st.resources else _M.NO
    if st.not_resources:
        listed = _best_pattern(st.not_resources, resource, context)
        return _M.MAYBE if listed is _M.MAYBE else _M.NO if listed is _M.YES else _M.YES
    return _best_pattern(st.resources, resource, context)


def _best_pattern(patterns: tuple[str, ...], resource: str, context: Mapping[str, Any]) -> _M:
    best = _M.NO
    for pattern in patterns:
        best = max(best, _resource_pattern(pattern, resource, context))
        if best is _M.YES:
            break
    return best


# ---------------------------------------------------------------------------
# Conditions
# ---------------------------------------------------------------------------


def _context_value(context: Mapping[str, Any], key: str) -> tuple[str, ...]:
    lowered = key.lower()
    for name, value in context.items():
        if name.lower() == lowered:
            return _strings(value)
    return ()


def _has_key(context: Mapping[str, Any], key: str) -> bool:
    lowered = key.lower()
    return any(name.lower() == lowered for name in context)


def _string_like(pattern: str, value: str) -> bool:
    return bool(_glob(pattern, False).fullmatch(value))


_POSITIVE_OPS: dict[str, Any] = {
    "stringequals": lambda p, v: p == v,
    "stringequalsignorecase": lambda p, v: p.lower() == v.lower(),
    "stringlike": _string_like,
    "arnequals": _string_like,
    "arnlike": _string_like,
    "bool": lambda p, v: p.lower() == v.lower(),
}
_NEGATED_OPS = {
    "stringnotequals": "stringequals",
    "stringnotequalsignorecase": "stringequalsignorecase",
    "stringnotlike": "stringlike",
    "arnnotequals": "arnequals",
    "arnnotlike": "arnlike",
}


def _split_operator(operator: str) -> tuple[str, str, bool]:
    """(set qualifier, base operator, IfExists) of a condition operator."""
    qualifier, _, base = operator.rpartition(":")
    base = base.lower()
    if_exists = base.endswith("ifexists")
    if if_exists:
        base = base[: -len("ifexists")]
    return qualifier.lower(), base, if_exists


def _value_matches(base: str, patterns: tuple[str, ...], value: str) -> bool | None:
    positive = _NEGATED_OPS.get(base, base)
    test = _POSITIVE_OPS.get(positive)
    if test is None:
        return None
    hit = any(test(p, value) for p in patterns)
    return not hit if base in _NEGATED_OPS else hit


def _one_condition(operator: str, key: str, values: tuple[str, ...], ctx: Mapping[str, Any]) -> _M:
    qualifier, base, _ = _split_operator(operator)
    if not _has_key(ctx, key):
        return _M.MAYBE
    if base == "null":  # key known to be present
        return _M.YES if any(v.lower() == "false" for v in values) else _M.NO
    known = _context_value(ctx, key)
    results = [_value_matches(base, values, v) for v in known]
    if not results or any(r is None for r in results):
        return _M.MAYBE
    hit = all(results) if qualifier == "forallvalues" else any(results)
    return _M.YES if hit else _M.NO


def _condition_part(st: Statement, ctx: Mapping[str, Any]) -> _M:
    """Conditions are ANDed; any unknown key makes the statement conditional."""
    result = _M.YES
    for operator, key, values in st.conditions:
        result = min(result, _one_condition(operator, key, values, ctx))
        if result is _M.NO:
            break
    return result


# ---------------------------------------------------------------------------
# Principals (resource and trust policies)
# ---------------------------------------------------------------------------

_ACCOUNT_RE = re.compile(r"(?:arn:aws[a-zA-Z-]*:iam::)?(\d{12})(?::root)?")


def account_of(arn: str) -> str:
    """Account id of an ARN (empty when the ARN carries none)."""
    parts = arn.split(":")
    return parts[4] if len(parts) > 5 and parts[0] == "arn" else ""


def _aws_principal_kind(value: str, principal_arn: str) -> str:
    if value == "*":
        return "wildcard"
    if value == principal_arn:
        return "explicit"
    account = _ACCOUNT_RE.fullmatch(value)
    if account and account.group(1) == account_of(principal_arn):
        return "account"
    return ""


def _principal_kind(pairs: Sequence[tuple[str, str]], principal_arn: str) -> str:
    kinds = {_aws_principal_kind(v, principal_arn) for t, v in pairs if t == "AWS"}
    for kind in ("explicit", "account", "wildcard"):
        if kind in kinds:
            return kind
    return ""


def _statement_principal(st: Statement, principal_arn: str | None) -> tuple[_M, str]:
    if principal_arn is None or not (st.principals or st.not_principals):
        return _M.YES, ""
    if st.not_principals:
        listed = _principal_kind(st.not_principals, principal_arn)
        return (_M.NO, "") if listed else (_M.YES, "wildcard")
    kind = _principal_kind(st.principals, principal_arn)
    return (_M.YES, kind) if kind else (_M.NO, "")


# ---------------------------------------------------------------------------
# Evaluation
# ---------------------------------------------------------------------------


def _match(
    st: Statement,
    action: str,
    resource: str | None,
    ctx: Mapping[str, Any],
    principal_arn: str | None = None,
) -> _M:
    result = _action_part(st, action)
    if result is _M.NO:
        return result
    result = min(result, _statement_principal(st, principal_arn)[0])
    if result is _M.NO:
        return result
    result = min(result, _resource_part(st, resource, ctx))
    if result is _M.NO:
        return result
    return min(result, _condition_part(st, ctx))


@dataclass
class _Tally:
    """Running state of one evaluation."""

    ctx: Mapping[str, Any]
    action: str
    resource: str | None
    deny: _M = _M.NO
    keys: set[str] = field(default_factory=set)

    def best_allow(self, statements: Iterable[Statement], principal: str | None = None) -> _M:
        best = _M.NO
        for st in statements:
            if not st.is_allow:
                continue
            m = _match(st, self.action, self.resource, self.ctx, principal)
            if m is _M.MAYBE:
                self.keys.update(st.condition_keys)
            best = max(best, m)
            if best is _M.YES:
                break
        return best

    def note_denies(self, statements: Iterable[Statement], principal: str | None = None) -> None:
        for st in statements:
            if st.is_allow:
                continue
            m = _match(st, self.action, self.resource, self.ctx, principal)
            if m is _M.MAYBE:
                self.keys.update(st.condition_keys)
            self.deny = max(self.deny, m)


def _decide(grant: _M, tally: _Tally, mode: Mode) -> Evaluation:
    keys = tuple(sorted(tally.keys))
    if tally.deny is _M.YES or grant is _M.NO:
        return Evaluation(Decision.DENIED)
    if grant is _M.YES and tally.deny is _M.NO:
        return Evaluation(Decision.ALLOWED)
    if mode is Mode.CAUTIOUS:
        return Evaluation(Decision.DENIED, keys)
    return Evaluation(Decision.CONDITIONAL, keys, possibly_denied=tally.deny is _M.MAYBE)


class EvaluationOptions(TypedDict, total=False):
    """The optional inputs of :func:`evaluate`, as keyword arguments.

    Same names and meaning as the fields of :class:`EvaluationRequest`;
    callers that pass them one by one keep working unchanged.
    """

    context: Mapping[str, Any] | None
    mode: Mode
    identity_required: bool
    boundary_required: bool
    resource_policy: Sequence[Statement]
    principal_arn: str | None
    same_account: bool


@dataclass(frozen=True)
class EvaluationRequest:
    """The optional inputs of one :func:`evaluate` call, kept together.

    Grouping them keeps the evaluator's signature short and lets a caller
    build the request once and reuse it. Every field defaults to what
    :func:`evaluate` assumes when it is not given.

    Attributes:
        context: statically known condition keys (``aws:username``,
            ``iam:PassedToService``, ...). Every other key is unknown.
        mode: how unknown conditions are read (see :class:`Mode`).
        identity_required: False when the resource side alone grants the
            request (a same-account trust or resource policy that names the
            principal); explicit denies still apply.
        boundary_required: False when a boundary does not limit the request
            (a resource policy naming an IAM user ARN).
        resource_policy: statements of the resource's own policy. Same
            account: an Allow from it or the identity side is enough. Cross
            account: both must allow.
        principal_arn: the caller, needed to match ``resource_policy``.
        same_account: whether caller and resource are in one account.
    """

    context: Mapping[str, Any] | None = None
    mode: Mode = Mode.ATTACKER
    identity_required: bool = True
    boundary_required: bool = True
    resource_policy: Sequence[Statement] = ()
    principal_arn: str | None = None
    same_account: bool = True


_DEFAULT_REQUEST = EvaluationRequest()


def evaluate(
    policies: PolicySet,
    action: str,
    resource: str | None,
    *,
    request: EvaluationRequest | None = None,
    **options: Unpack[EvaluationOptions],
) -> Evaluation:
    """Evaluate one request against a principal's policies.

    Args:
        policies: the principal's identity policies, boundary and SCP levels.
        action: ``service:Action``; ``"*"`` asks whether *every* action is
            allowed (used for the admin check).
        resource: resource ARN, ``"*"``, or None for "some resource".
        request: the optional inputs (context, mode, resource policy, ...)
            as one :class:`EvaluationRequest`; None means all defaults.
        **options: the same inputs as keyword arguments (``context=``,
            ``mode=``, ...), as earlier releases took them. They override
            the matching fields of ``request``; an unknown name is a
            TypeError.
    """
    req = request or _DEFAULT_REQUEST
    if options:
        req = replace(req, **options)
    tally = _Tally(req.context or {}, action, resource)
    for layer in _layers(policies):
        tally.note_denies(layer)
    tally.note_denies(req.resource_policy, req.principal_arn)
    grant = _grant(policies, tally, req.identity_required, req.boundary_required)
    if req.resource_policy:
        rp = tally.best_allow(req.resource_policy, req.principal_arn)
        grant = max(grant, rp) if req.same_account else min(grant, rp)
    return _decide(grant, tally, req.mode)


def _layers(policies: PolicySet) -> list[tuple[Statement, ...]]:
    layers = [policies.identity, *policies.scp_levels]
    if policies.boundary is not None:
        layers.append(policies.boundary)
    return layers


def _grant(policies: PolicySet, tally: _Tally, identity: bool, boundary: bool) -> _M:
    """Every required layer must allow: identity AND boundary AND each SCP level."""
    grant = tally.best_allow(policies.identity) if identity else _M.YES
    if boundary and policies.boundary is not None and grant is not _M.NO:
        grant = min(grant, tally.best_allow(policies.boundary))
    for level in policies.scp_levels:
        if grant is _M.NO:
            break
        grant = min(grant, tally.best_allow(level))
    return grant


def combine(*evaluations: Evaluation) -> Evaluation:
    """AND of several evaluations: DENIED wins, then CONDITIONAL, then ALLOWED.

    Used when an escalation needs several permissions at once; the condition
    keys of every conditional part are kept.
    """
    if not evaluations:
        return Evaluation(Decision.ALLOWED)
    if any(e.decision is Decision.DENIED for e in evaluations):
        return Evaluation(Decision.DENIED)
    keys = tuple(sorted({k for e in evaluations for k in e.condition_keys}))
    denied = any(e.possibly_denied for e in evaluations)
    if any(e.decision is Decision.CONDITIONAL for e in evaluations):
        return Evaluation(Decision.CONDITIONAL, keys, possibly_denied=denied)
    return Evaluation(Decision.ALLOWED, keys)


def is_admin(policies: PolicySet, mode: Mode = Mode.ATTACKER) -> Evaluation:
    """Whether the policies allow every action on every resource (``*`` on ``*``)."""
    return evaluate(policies, "*", "*", mode=mode)


def trust_match(
    statements: Sequence[Statement],
    principal_arn: str,
    *,
    action: str = "sts:AssumeRole",
    context: Mapping[str, Any] | None = None,
    mode: Mode = Mode.ATTACKER,
) -> TrustMatch:
    """Whether a role trust policy admits an IAM principal, and how it is named.

    ``explicit`` (the principal's ARN) admits a same-account principal on
    its own; ``account`` (the account root or id) and ``wildcard`` delegate to
    the principal's identity policies, which must also allow the action.
    """
    tally = _Tally(context or {}, action, None)
    tally.note_denies(statements, principal_arn)
    best, kind = _M.NO, ""
    for st in statements:
        if not st.is_allow:
            continue
        m = _match(st, action, None, tally.ctx, principal_arn)
        if m is _M.NO:
            continue
        if m is _M.MAYBE:
            tally.keys.update(st.condition_keys)
        st_kind = _statement_principal(st, principal_arn)[1]
        if (m, _KIND_RANK.get(st_kind, 0)) > (best, _KIND_RANK.get(kind, 0)):
            best, kind = m, st_kind
    result = _decide(best, tally, mode)
    return TrustMatch(result.decision, kind if result.allows else "", result.condition_keys)


_KIND_RANK = {"explicit": 3, "account": 2, "wildcard": 1}


def trusted_services(statements: Sequence[Statement]) -> set[str]:
    """Service and federated principals an Allow statement of a trust policy names."""
    return {
        value
        for st in statements
        if st.is_allow
        for kind, value in st.principals
        if kind in ("Service", "Federated")
    }
