"""Fuzz the AWS IAM policy helpers of the deep inventory mapper.

``cloudg map`` reads every identity, trust and resource policy document of
an account (``cloudg.inventory.aws_services``): as a dict, as JSON text or
as URL-encoded JSON, the way the IAM API returns it. The input is decoded
the same way and run through the statement, principal and condition
helpers, the GRANTS_ACCESS target resolver, and the role trust and grant
relation builders.

AWS only stores documents that pass its policy grammar, so a decoded
document outside that grammar (a ``Condition`` that is not a map of maps,
an ``Action`` that is a number, ...) is skipped, the same way the IAM API
would never return it.
"""

from __future__ import annotations

import sys
from typing import Any

from _harness import check, instrumented, main, text

with instrumented():
    from cloudg.inventory.aws_services._base import (
        as_list,
        condition_values,
        policy_document,
        policy_principals,
        policy_statements,
        principal_ref,
    )
    from cloudg.inventory.aws_services.identity import (
        IdentityCollectorsMixin,
        _federated_subjects,
        _grant_target,
        _is_admin_statement,
    )

_ACCOUNT_ID = "123456789012"


def _strings(value: Any) -> bool:
    """A policy element that IAM accepts: one string or a list of strings."""
    if isinstance(value, str):
        return True
    return isinstance(value, list) and all(isinstance(v, str) for v in value)


def _principal_ok(principal: str) -> bool:
    """An AWS principal IAM accepts: ``*``, an account id, a unique id or a full ARN."""
    return not principal.startswith("arn:") or principal.count(":") >= 5


def _iam_shaped(statement: dict[str, Any]) -> bool:
    """Whether a statement follows the IAM policy grammar closely enough to be stored."""
    for key in ("Effect", "Sid"):
        if key in statement and not isinstance(statement[key], str):
            return False
    for key in ("Action", "NotAction", "Resource", "NotResource"):
        if key in statement and not _strings(statement[key]):
            return False
    principal = statement.get("Principal")
    if principal is not None and principal != "*":
        if not isinstance(principal, dict) or not all(_strings(v) for v in principal.values()):
            return False
        # IAM rejects a principal ARN without its partition, service, region
        # and account fields ("Invalid principal in policy"), so the API
        # never returns one like "arn:aws:iam" or "arn:x"
        if not all(_principal_ok(p) for p in as_list(principal.get("AWS"))):
            return False
    condition = statement.get("Condition")
    if condition is not None:
        if not isinstance(condition, dict):
            return False
        for block in condition.values():
            if not isinstance(block, dict) or not all(
                isinstance(v, str | int | float | bool) or _strings(v) for v in block.values()
            ):
                return False
    return True


def _mapper() -> IdentityCollectorsMixin:
    """The IAM collector with just the state its relation builders read."""
    mapper = IdentityCollectorsMixin.__new__(IdentityCollectorsMixin)
    mapper._account_id = _ACCOUNT_ID
    return mapper


_MAPPER = _mapper()


def TestOneInput(data: bytes) -> None:  # noqa: N802 - the name atheris expects
    """Decode the input as a policy document and run every IAM helper over it."""
    raw = text(data)
    try:
        doc = policy_document(raw)
    except RecursionError:
        return
    check(isinstance(doc, dict))

    statements = policy_statements(raw)
    if not all(_iam_shaped(st) for st in statements):
        return

    for st in statements:
        check(isinstance(_is_admin_statement(st), bool))
        for kind, principals in policy_principals(st).items():
            check(isinstance(kind, str))
            for principal in principals:
                check(isinstance(principal_ref(principal), str))
        check(all(isinstance(v, str) for v in _federated_subjects(st)))
        check(all(isinstance(v, str) for v in condition_values(st, "sts:ExternalId")))
        for resource in as_list(st.get("Resource")):
            # A wildcard tail is trimmed; any other wildcard names no single
            # resource (``arn:*`` trims to ``arn``, which matches nothing)
            target = _grant_target(str(resource))
            check(target is None or (str(resource).startswith(target) and "*" not in target))

    grants, _admin = _MAPPER._grant_relations([raw])
    check(all(isinstance(r, dict) for r in grants))
    trusts, info = _MAPPER._trust_relations(raw)
    check(all(isinstance(r, dict) for r in trusts))
    check(isinstance(info["publicly_assumable"], bool))


if __name__ == "__main__":
    main(TestOneInput, sys.argv)
