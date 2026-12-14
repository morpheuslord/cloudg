"""Trust edges for :mod:`cloudg.identity.aws_trust` (private helper).

Builds the ``TRUSTS`` (role -> external principal) and ``CAN_FEDERATE``
(OIDC / SAML issuer -> role) edges of one role trust policy, and owns the
stable node ids of the external principals they point at. Split out of
``aws_trust.py`` to keep each file small; the public names
(``ANY_PRINCIPAL_NODE`` and the ``*_node_id`` functions) are re-exported
there.

Sources:

- Principal element (account root, ARNs, ``*``):
  https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html
- Known vendor accounts: https://github.com/fwdcloudsec/known_aws_accounts
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Iterable, Mapping

from cloudg.identity._aws_trust_conditions import (
    _admits_assume,
    _conditions,
    _deny_guard,
    _guarded,
    _has_condition,
    _is_account_root,
    _principal_account,
    _principal_map,
    _redacted,
    _statements,
)
from cloudg.identity._aws_trust_risks import _federated_issuer, _issuer_profile
from cloudg.identity.model import (
    CONFIDENCE_CONDITIONAL,
    CONFIDENCE_DEFINITE,
    IdentityEdge,
    IdentityEdgeKind,
)
from cloudg.schema.models import CloudAsset, CloudProvider

if TYPE_CHECKING:  # only for annotations; aws_trust imports this module
    from cloudg.identity.aws_trust import _Scan

ANY_PRINCIPAL_NODE = "aws-any-principal"


# ----------------------------------------------------------------------
# Public node ids
# ----------------------------------------------------------------------


def account_node_id(account_id: str) -> str:
    """An AWS account named by a trust policy (account id or account root)."""
    return f"aws-account:{account_id}"


def oidc_node_id(issuer: str) -> str:
    """An OIDC identity provider, by issuer host and path."""
    return f"oidc:{issuer}"


def saml_node_id(provider_arn: str) -> str:
    """A SAML identity provider, by its provider ARN."""
    return f"saml:{provider_arn}"


def service_node_id(service: str) -> str:
    """An AWS service principal such as ``lambda.amazonaws.com``."""
    return f"aws-service:{service}"


def principal_node_id(arn: str) -> str:
    """An AWS principal (role, user, session) that is not in the scanned inventory."""
    return f"aws-principal:{arn}"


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
    """Every edge of every Allow statement that admits an assume action."""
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
            out += _principal_edges(role, principal, target, confidence, evidence)
    return out


def _principal_edges(
    role: CloudAsset, principal: str, target: _Target, confidence: str, evidence: tuple
) -> list[tuple[IdentityEdge, _Target]]:
    """TRUSTS from the role to one principal, plus CAN_FEDERATE back from a
    federated issuer (the token holder comes in through the issuer)."""
    common = dict(provider=CloudProvider.AWS, confidence=confidence, evidence=evidence)
    desc = f"trust policy of {role.name} admits {principal}"
    out = [
        (
            IdentityEdge(role.id, target.node, IdentityEdgeKind.TRUSTS, description=desc, **common),
            target,
        )
    ]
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
