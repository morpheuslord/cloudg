"""Primitive matchers for :mod:`cloudg.identity.aws_privesc` (private helper).

Holds the memoised evaluator of one derivation run, the edge builder, the
per-account administrator sink, and one matcher per catalogue category
(``self``, ``principal``, ``principal-modify``, ``assume``, ``new-passrole``,
``existing``). Split out of ``aws_privesc.py`` to keep each file small; the
public names (``ADMIN_SINK_PREFIX``, ``admin_sink``) are re-exported there.

The matchers follow the research notes in aws-iam-attack-paths.md §1 and §4:

- pathfinding.cloud, the primitive catalogue: https://github.com/DataDog/pathfinding.cloud
- sts:AssumeRole needs the trust side and the identity side (cross account:
  both must allow):
  https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic-cross-account.html
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING, Any, Iterable, Sequence

from cloudg.identity._aws_privesc_inventory import _Inventory, _Principal
from cloudg.identity.aws_policy import (
    Decision,
    Evaluation,
    EvaluationRequest,
    Mode,
    PolicySet,
    account_of,
    arn_matches,
    combine,
    evaluate,
    is_admin,
    trust_match,
    trusted_services,
)
from cloudg.identity.model import (
    CONFIDENCE_CONDITIONAL,
    CONFIDENCE_DEFINITE,
    IdentityEdge,
    IdentityGraph,
)
from cloudg.schema.models import CloudProvider

if TYPE_CHECKING:  # only for annotations; aws_privesc imports this module
    from cloudg.identity.aws_privesc import Primitive, Requirement

ADMIN_SINK_PREFIX = "aws-account-admin:"


# ---------------------------------------------------------------------------
# Evaluation helpers
# ---------------------------------------------------------------------------


@dataclass
class _Evaluator:
    """Memoised evaluations for one derivation run."""

    mode: Mode
    cache: dict[tuple[Any, ...], Evaluation] = field(default_factory=dict)

    def check(self, p: _Principal, req: Requirement, resource: str | None) -> Evaluation:
        key = (p.id, req.action.lower(), resource, req.context)
        if key not in self.cache:
            ctx = {**p.context, **dict(req.context)}
            request = EvaluationRequest(context=ctx, mode=self.mode)
            self.cache[key] = evaluate(p.policies, req.action, resource, request=request)
        return self.cache[key]

    def best(self, p: _Principal, req: Requirement, resources: Iterable[str | None]) -> Evaluation:
        """Best decision over candidate resources (one allowed is enough)."""
        best = Evaluation(Decision.DENIED)
        for resource in resources:
            result = self.check(p, req, resource)
            if result.decision is Decision.ALLOWED:
                return result
            if result.decision is Decision.CONDITIONAL and best.decision is Decision.DENIED:
                best = result
        return best

    def holds(self, p: _Principal, prim: Primitive) -> bool:
        """Pre-filter: every action of the primitive is allowed on some resource."""
        return all(self.check(p, r, None).allows for r in prim.requires)


def _confidence(result: Evaluation, prim: Primitive | None = None, extra: bool = False) -> str:
    conditional = result.decision is Decision.CONDITIONAL or extra
    if prim is not None and prim.confidence == CONFIDENCE_CONDITIONAL:
        conditional = True
    return CONFIDENCE_CONDITIONAL if conditional else CONFIDENCE_DEFINITE


def _edge(
    source: str,
    target: str,
    prim: Primitive,
    result: Evaluation,
    *,
    extra_conditional: bool = False,
    evidence: Iterable[tuple[str, Any]] = (),
) -> IdentityEdge:
    items = [("actions", list(prim.actions))]
    if result.condition_keys:
        items.append(("condition_keys", list(result.condition_keys)))
    if prim.preconditions:
        items.append(("preconditions", list(prim.preconditions)))
    items.extend(evidence)
    return IdentityEdge(
        source=source,
        target=target,
        kind=prim.edge_kind,
        provider=CloudProvider.AWS,
        primitive_id=prim.id,
        confidence=_confidence(result, prim, extra_conditional),
        possibly_denied=result.possibly_denied,
        description=f"{prim.name}: {prim.yields}" if prim.yields else prim.name,
        evidence=tuple(items),
        source_url=prim.source_url,
    )


def admin_sink(account: str) -> str:
    """Node id of the "administrator of this account" sink."""
    return f"{ADMIN_SINK_PREFIX}{account or 'unknown'}"


def _sink(graph: IdentityGraph, account: str) -> str:
    """Add (once) the tier-zero admin sink of an account and return its id."""
    sink = admin_sink(account)
    if sink not in graph.tier_zero:
        graph.add_node(
            sink, name=f"Administrator of AWS account {account}", provider=CloudProvider.AWS.value
        )
        graph.mark_tier_zero(sink, "account administrator")
    return sink


# ---------------------------------------------------------------------------
# Primitive matchers, one per catalogue category
# ---------------------------------------------------------------------------


@dataclass
class _Run:
    inv: _Inventory
    ev: _Evaluator
    graph: IdentityGraph
    assumable: list[_Principal] | None = None  # roles an IAM principal may assume


def _customer_policies(inv: _Inventory, owners: Iterable[_Principal]) -> list[str]:
    """Customer-managed policies attached to the owners (AWS-managed ones
    cannot be edited, so they never qualify)."""
    arns = {a for o in owners for a in o.attached if account_of(a) not in ("", "aws")}
    return sorted(arns)


def _self_resources(run: _Run, p: _Principal, req: Requirement) -> list[str | None]:
    if req.resource == "self":
        return [p.arn]
    if req.resource == "own_group":
        return sorted(run.inv.principals[g].arn for g in p.group_ids)
    if req.resource == "attached_policy":
        owners = [p, *(run.inv.principals[g] for g in p.group_ids)]
        return list(_customer_policies(run.inv, owners))
    return [None]


def _self_needs(run: _Run, p: _Principal, prim: Primitive) -> tuple[bool, bool]:
    """(applies, only conditionally) for the ``needs`` of a self primitive."""
    if "boundary" in prim.needs:
        if not p.boundary_arn:
            return False, False
        return is_admin(p.policies.without_boundary(), run.ev.mode).allows, False
    if "policy_versions" in prim.needs:
        return _older_admin_version(run, p)
    return True, False


def _older_admin_version(run: _Run, p: _Principal) -> tuple[bool, bool]:
    owners = [p, *(run.inv.principals[g] for g in p.group_ids)]
    unknown = False
    for arn in _customer_policies(run.inv, owners):
        pol = run.inv.policies.get(arn)
        if pol is None or pol.versions is None:
            unknown = True
            continue
        if any(not d and is_admin(PolicySet(identity=st)).allows for _, d, st in pol.versions):
            return True, False
    return unknown, unknown


def _match_self(run: _Run, p: _Principal, prim: Primitive) -> None:
    if p.kind not in prim.principal_types:
        return
    applies, unsure = _self_needs(run, p, prim)
    if not applies:
        return
    result = combine(*(run.ev.best(p, r, _self_resources(run, p, r)) for r in prim.requires))
    if result.allows:
        sink = _sink(run.graph, p.account)
        run.graph.add_edge(_edge(p.id, sink, prim, result, extra_conditional=unsure))


def _targets_of(run: _Run, p: _Principal, kind: str) -> list[_Principal]:
    out = []
    for t in run.inv.sorted_principals(kind):
        if t.id == p.id or t.account != p.account:
            continue
        if kind == "group" and t.id in p.group_ids:
            continue
        out.append(t)
    return out


def _target_resources(run: _Run, target: _Principal, req: Requirement) -> list[str | None]:
    if req.resource == "target":
        return [target.arn]
    if req.resource == "target_policy":
        return list(_customer_policies(run.inv, [target]))
    return [None]


def _match_principal(run: _Run, p: _Principal, prim: Primitive) -> None:
    if p.kind not in prim.principal_types:
        return
    for t in _targets_of(run, p, prim.target_type):
        result = combine(*(run.ev.best(p, r, _target_resources(run, t, r)) for r in prim.requires))
        if result.allows:
            run.graph.add_edge(_edge(p.id, t.id, prim, result))


def _acts_as(run: _Run, p: _Principal, prim: Primitive) -> list[str]:
    """Targets the principal can already act as through a ``via`` primitive."""
    found = set()
    for _, target, data in run.graph.graph.out_edges(p.id, data=True):
        if data.get("primitive_id") in prim.via and target in run.inv.principals:
            found.add(target)
    return sorted(found, key=lambda t: run.inv.principals[t].arn)


def _match_principal_modify(run: _Run, p: _Principal, prim: Primitive) -> None:
    hits: list[tuple[str, Evaluation]] = []
    for tid in _acts_as(run, p, prim):
        t = run.inv.principals[tid]
        if t.kind != prim.target_type or t.admin.decision is Decision.ALLOWED:
            continue
        result = combine(*(run.ev.best(p, r, _target_resources(run, t, r)) for r in prim.requires))
        if result.allows:
            hits.append((t.arn, result))
    if hits:
        best = _best_of([r for _, r in hits])
        evidence = [("via_targets", [arn for arn, _ in hits])]
        sink = _sink(run.graph, p.account)
        run.graph.add_edge(_edge(p.id, sink, prim, best, evidence=evidence))


def _best_of(results: Sequence[Evaluation]) -> Evaluation:
    return next((r for r in results if r.decision is Decision.ALLOWED), results[0])


def _assume_result(run: _Run, p: _Principal, role: _Principal, req: Requirement) -> Evaluation:
    """Trust side AND identity side of ``sts:AssumeRole`` (research §1.3)."""
    trust = trust_match(role.trust, p.arn, context=p.context, mode=run.ev.mode)
    if not trust.match.allows:
        return Evaluation(Decision.DENIED)
    same = p.account == role.account
    explicit = same and trust.kind == "explicit"
    request = EvaluationRequest(
        context=p.context,
        mode=run.ev.mode,
        identity_required=not explicit,
        boundary_required=not explicit or p.kind == "role",
    )
    identity = evaluate(p.policies, req.action, role.arn, request=request)
    return combine(Evaluation(trust.match, trust.condition_keys), identity)


def _admits_iam_principals(role: _Principal) -> bool:
    """Whether the trust policy can admit an IAM user or role at all (an AWS
    principal or a NotPrincipal); service-only trusts are skipped early."""
    return any(
        st.is_allow and (st.not_principals or any(kind == "AWS" for kind, _ in st.principals))
        for st in role.trust
    )


def _match_assume(run: _Run, p: _Principal, prim: Primitive) -> None:
    req = prim.requires[0]
    if run.assumable is None:
        roles = run.inv.sorted_principals("role")
        run.assumable = [r for r in roles if _admits_iam_principals(r)]
    for role in run.assumable:
        if role.id == p.id:
            continue
        result = _assume_result(run, p, role, req)
        if result.allows:
            run.graph.add_edge(_edge(p.id, role.id, prim, result))


def _roles_trusting(run: _Run, services: Iterable[str]) -> list[_Principal]:
    wanted = set(services)
    return [r for r in run.inv.sorted_principals("role") if wanted & trusted_services(r.trust)]


def _passrole_requirement(req: Requirement, role: _Principal, prim: Primitive) -> Requirement:
    """Fill in ``iam:PassedToService`` when the catalogue did not."""
    if req.resource != "passed_role" or any(k == "iam:PassedToService" for k, _ in req.context):
        return req
    service = sorted(set(prim.trusts) & trusted_services(role.trust))
    if not service:
        return req
    return replace(req, context=(*req.context, ("iam:PassedToService", service[0])))


def _match_passrole(run: _Run, p: _Principal, prim: Primitive) -> None:
    for role in _roles_trusting(run, prim.trusts):
        if role.id == p.id or role.account != p.account:
            continue
        unsure = False
        if "instance_profile" in prim.needs:
            if run.inv.has_profiles and role.id not in run.inv.profile_roles:
                continue
            unsure = not run.inv.has_profiles
        parts = []
        for req in prim.requires:
            req = _passrole_requirement(req, role, prim)
            resource = role.arn if req.resource == "passed_role" else None
            parts.append(run.ev.check(p, req, resource))
        result = combine(*parts)
        if result.allows:
            run.graph.add_edge(_edge(p.id, role.id, prim, result, extra_conditional=unsure))


def _match_existing(run: _Run, p: _Principal, prim: Primitive) -> None:
    for w in run.inv.workloads:
        arn = w.asset.arn or ""
        if not any(arn_matches(t, arn) for t in prim.targets):
            continue
        if p.id in w.role_ids:
            continue
        parts = [run.ev.check(p, r, arn if r.resource == "target" else None) for r in prim.requires]
        result = combine(*parts)
        if result.allows:
            run.graph.add_edge(_edge(p.id, w.asset.id, prim, result))


_MATCHERS = {
    "self": _match_self,
    "principal": _match_principal,
    "assume": _match_assume,
    "new-passrole": _match_passrole,
    "existing": _match_existing,
}
