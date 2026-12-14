"""One entry point to the opt-in identity, attack-path and port analyses.

The identity layer is split by provider (:mod:`cloudg.identity.aws_privesc`
and :mod:`cloudg.identity.aws_trust` for AWS, :mod:`cloudg.identity.azure`,
:mod:`cloudg.identity.gcp`), and the path search
(:mod:`cloudg.graph.attack_paths`) and the port-aware exposure walk
(:mod:`cloudg.graph.port_reachability`) live in the graph package. Each is
usable alone. This module runs them together, the way ``cloudg paths`` and
the ``analysis`` section of ``config.yaml`` need them:

- :func:`build_identity_graph` derives the identity edges of every provider
  present in an inventory and merges them into one graph.
- :func:`identity_findings` runs each provider's ``CLOUDG-IAM-*`` rules on
  that provider's own edges. The rules are written for one provider's
  graph: the AWS escalation rule, for one, reads any ``CAN_RESET_PASSWORD``
  edge to a tier zero node as an AWS escalation, so it must never see the
  Azure edges of the same kind.
- :func:`run_attack_paths` ranks attack paths over the inventory graph and
  the identity layer and turns them into choke points, a tier zero exposure
  share and ``CLOUDG-PATH-*`` findings.
- :func:`run_port_reachability` adds the port-aware exposure walk and its
  ``CLOUDG-NET-001`` findings.
- :func:`run_exact_reachability` refines that walk with each provider's
  own rule order and deny rules (:mod:`cloudg.graph.exact_reachability`)
  and adds the ``CLOUDG-NET-002`` findings, reusing the walk when it was
  already run.

Nothing here runs unless called, nothing writes into the assets, the edges
or the inventory graph, and every result is sorted so two runs over the
same inventory give the same output. When one provider's analysis fails,
the error names the provider instead of being swallowed: a missing
provider would otherwise read as "no findings".

The rules themselves, and the sources behind them, are in the provider
modules. The combination follows BloodHound's attack paths over tier zero
(https://bloodhound.specterops.io/analyze-data/findings/attack-paths.md,
https://bloodhound.specterops.io/get-started/security-boundaries/tier-zero-members.md)
and the MulVAL attack graph, which joins network reachability and
privilege facts in one graph
(https://www.usenix.org/legacy/event/sec05/tech/full_papers/ou/ou_html/index.html).
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

import networkx as nx

from cloudg.identity.model import IdentityGraph
from cloudg.schema.models import CloudAsset, Finding, NetworkEdge

__all__ = [
    "DEFAULT_MAX_HOPS",
    "DEFAULT_TIME_BUDGET_S",
    "DEFAULT_TOP_K",
    "SUPPORTED_PROVIDERS",
    "AttackPathOptions",
    "AttackPathResult",
    "CombinedIdentityGraph",
    "ExactReachabilityResult",
    "IdentityAnalysisError",
    "IdentityOptions",
    "PortReachabilityResult",
    "build_identity_graph",
    "derive_identity_graphs",
    "identity_findings",
    "providers_in",
    "run_attack_paths",
    "run_exact_reachability",
    "run_port_reachability",
    "sort_findings",
    "sorted_json",
    "split_by_provider",
]

#: Providers the identity layer understands, in the order they are run
SUPPORTED_PROVIDERS: tuple[str, ...] = ("aws", "azure", "gcp")

# The defaults of cloudg.graph.attack_paths.PathSearchOptions, the search
# settings of rank_attack_paths (a test keeps them in step); config.py repeats them so loading the config stays light.
DEFAULT_TOP_K = 10
DEFAULT_MAX_HOPS = 8
DEFAULT_TIME_BUDGET_S = 30.0


class IdentityAnalysisError(RuntimeError):
    """One provider's identity analysis failed; ``provider`` says which."""

    def __init__(self, provider: str, step: str, cause: BaseException) -> None:
        super().__init__(
            f"{provider} identity analysis failed while {step}: {type(cause).__name__}: {cause}"
        )
        self.provider = provider
        self.step = step


@dataclass(frozen=True)
class IdentityOptions:
    """What the provider derivers take beyond the inventory.

    ``known_accounts`` (account id to vendor name, as
    :func:`cloudg.identity.aws_trust.load_known_accounts` reads it) keeps
    known vendors out of ``CLOUDG-IAM-005``. ``scp_levels`` (account id to
    the SCP documents at each level above it) lets the AWS evaluator apply
    service control policies. ``mode`` is the AWS evaluator mode, a
    :class:`cloudg.identity.aws_policy.Mode`; None keeps its default
    (``attacker``: unknown conditions can be met).
    """

    known_accounts: Mapping[str, str] | None = None
    scp_levels: Mapping[str, Sequence[Sequence[Any]]] | None = None
    mode: Any = None


@dataclass
class CombinedIdentityGraph(IdentityGraph):
    """The merged identity graph, with each provider's own graph kept beside it.

    ``by_provider`` holds the graph each deriver returned, so
    :func:`identity_findings` can run every provider's rules on that
    provider's edges only.
    """

    by_provider: dict[str, IdentityGraph] = field(default_factory=dict)

    @property
    def providers(self) -> list[str]:
        """Providers whose identity edges are in the graph, in run order."""
        return [p for p in SUPPORTED_PROVIDERS if p in self.by_provider]


# ----------------------------------------------------------------------
# Providers
# ----------------------------------------------------------------------


def providers_in(assets: Iterable[CloudAsset]) -> list[str]:
    """Supported providers that have at least one asset, in run order."""
    present = {_provider_name(a.provider) for a in assets}
    return [p for p in SUPPORTED_PROVIDERS if p in present]


def _provider_name(value: Any) -> str:
    raw = value.value if isinstance(value, Enum) else value
    return str(raw or "").lower()


def _select_providers(assets: list[CloudAsset], providers: Iterable[str] | None) -> list[str]:
    """The providers to analyse: those asked for (all by default) that have assets."""
    present = providers_in(assets)
    if providers is None:
        return present
    wanted = {str(p).lower() for p in providers}
    unknown = sorted(wanted - set(SUPPORTED_PROVIDERS))
    if unknown:
        raise ValueError(
            f"unknown provider(s) {', '.join(unknown)}; expected {', '.join(SUPPORTED_PROVIDERS)}"
        )
    return [p for p in present if p in wanted]


def _options(options: IdentityOptions | Mapping[str, Any] | None) -> IdentityOptions:
    if options is None:
        return IdentityOptions()
    if isinstance(options, IdentityOptions):
        return options
    return IdentityOptions(**dict(options))


# ----------------------------------------------------------------------
# Derivation
# ----------------------------------------------------------------------


def _derive_aws(
    assets: list[CloudAsset], edges: list[NetworkEdge], opts: IdentityOptions
) -> IdentityGraph:
    from cloudg.identity import aws_privesc, aws_trust

    kwargs: dict[str, Any] = {"scp_levels": opts.scp_levels}
    if opts.mode is not None:
        kwargs["mode"] = opts.mode
    graph = aws_privesc.derive(assets, edges, **kwargs)
    graph.merge(aws_trust.derive(assets, edges, known_accounts=opts.known_accounts))
    return graph


def _derive_azure(
    assets: list[CloudAsset], edges: list[NetworkEdge], opts: IdentityOptions
) -> IdentityGraph:
    from cloudg.identity import azure

    del opts  # nothing provider-specific to pass yet
    return azure.derive(assets, edges)


def _derive_gcp(
    assets: list[CloudAsset], edges: list[NetworkEdge], opts: IdentityOptions
) -> IdentityGraph:
    from cloudg.identity import gcp

    del opts
    return gcp.derive(assets, edges)


_Deriver = Callable[[list[CloudAsset], list[NetworkEdge], IdentityOptions], IdentityGraph]

_DERIVERS: dict[str, _Deriver] = {
    "aws": _derive_aws,
    "azure": _derive_azure,
    "gcp": _derive_gcp,
}


def derive_identity_graphs(
    assets: Iterable[CloudAsset],
    edges: Iterable[NetworkEdge],
    *,
    providers: Iterable[str] | None = None,
    options: IdentityOptions | Mapping[str, Any] | None = None,
) -> dict[str, IdentityGraph]:
    """Each provider's identity graph, keyed by provider name in run order.

    Only providers with assets are run. Raises :class:`IdentityAnalysisError`
    naming the provider when one deriver fails, and ``ValueError`` for an
    unknown provider name.
    """
    asset_list, edge_list = list(assets), list(edges)
    opts = _options(options)
    graphs: dict[str, IdentityGraph] = {}
    for provider in _select_providers(asset_list, providers):
        try:
            graphs[provider] = _DERIVERS[provider](list(asset_list), list(edge_list), opts)
        except Exception as exc:
            raise IdentityAnalysisError(provider, "deriving identity edges", exc) from exc
    return graphs


def build_identity_graph(
    assets: Iterable[CloudAsset],
    edges: Iterable[NetworkEdge],
    *,
    providers: Iterable[str] | None = None,
    options: IdentityOptions | Mapping[str, Any] | None = None,
) -> CombinedIdentityGraph:
    """The identity graph of every provider present in ``assets``, merged.

    ``providers`` limits the run (``["aws"]``); by default every supported
    provider with assets is analysed. ``options`` is an
    :class:`IdentityOptions` or a mapping of its fields. The inputs are not
    modified.
    """
    by_provider = derive_identity_graphs(assets, edges, providers=providers, options=options)
    combined = CombinedIdentityGraph(by_provider=by_provider)
    for graph in by_provider.values():
        combined.merge(graph)
    return combined


# ----------------------------------------------------------------------
# Findings
# ----------------------------------------------------------------------


def _aws_findings(
    graph: IdentityGraph, assets: list[CloudAsset], opts: IdentityOptions
) -> list[Finding]:
    from cloudg.identity import aws_privesc, aws_trust

    out = aws_privesc.findings(graph, assets)
    return out + aws_trust.findings(graph, assets, known_accounts=opts.known_accounts)


def _azure_findings(
    graph: IdentityGraph, assets: list[CloudAsset], opts: IdentityOptions
) -> list[Finding]:
    from cloudg.identity import azure

    del opts
    return azure.findings(graph, assets)


def _gcp_findings(
    graph: IdentityGraph, assets: list[CloudAsset], opts: IdentityOptions
) -> list[Finding]:
    from cloudg.identity import gcp

    del opts
    return gcp.findings(graph, assets)


_Finder = Callable[[IdentityGraph, list[CloudAsset], IdentityOptions], list[Finding]]

_FINDERS: dict[str, _Finder] = {
    "aws": _aws_findings,
    "azure": _azure_findings,
    "gcp": _gcp_findings,
}


def split_by_provider(graph: IdentityGraph) -> dict[str, IdentityGraph]:
    """Cut a merged identity graph back into one graph per provider.

    An edge goes to the provider in its ``provider`` attribute, with its two
    endpoints and their attributes; a tier zero node goes with every
    provider graph it appears in. Used when :func:`identity_findings` is
    given a plain :class:`IdentityGraph` rather than the
    :class:`CombinedIdentityGraph` :func:`build_identity_graph` returns.
    """
    out: dict[str, IdentityGraph] = {}
    for u, v, key, data in graph.graph.edges(keys=True, data=True):
        provider = _provider_name(data.get("provider"))
        part = out.setdefault(provider, IdentityGraph())
        for node in (u, v):
            part.add_node(node, **graph.graph.nodes[node])
        part.graph.add_edge(u, v, key=key, **data)
    for part in out.values():
        part.tier_zero = {n for n in graph.tier_zero if n in part.graph}
    return {p: out[p] for p in SUPPORTED_PROVIDERS if p in out}


def identity_findings(
    graph: IdentityGraph,
    assets: Iterable[CloudAsset],
    *,
    providers: Iterable[str] | None = None,
    options: IdentityOptions | Mapping[str, Any] | None = None,
) -> list[Finding]:
    """``CLOUDG-IAM-*`` findings of every provider in ``graph``, sorted.

    Each provider's rules see only that provider's edges (see the module
    docstring). A finding two rules produce with the same id is kept once.
    Raises :class:`IdentityAnalysisError` naming the provider when one
    provider's rules fail.
    """
    asset_list = list(assets)
    opts = _options(options)
    by_provider = getattr(graph, "by_provider", None) or split_by_provider(graph)
    wanted = None if providers is None else {str(p).lower() for p in providers}
    found: dict[str, Finding] = {}
    for provider, part in by_provider.items():
        if wanted is not None and provider not in wanted:
            continue
        try:
            items = _FINDERS[provider](part, list(asset_list), opts)
        except Exception as exc:
            raise IdentityAnalysisError(provider, "evaluating identity findings", exc) from exc
        for finding in items:
            found.setdefault(finding.id, finding)
    return sort_findings(found.values())


def sort_findings(findings: Iterable[Finding]) -> list[Finding]:
    """Findings in a stable order: rule id, resource, finding id."""
    return sorted(
        findings,
        key=lambda f: (f.source_finding_id or "", f.resource_arn or f.resource_id, f.id),
    )


# ----------------------------------------------------------------------
# Attack paths
# ----------------------------------------------------------------------


@dataclass(frozen=True)
class AttackPathOptions:
    """Search settings of :func:`run_attack_paths`.

    ``k`` and ``max_hops`` are those of
    :func:`cloudg.graph.attack_paths.rank_attack_paths` (capped there at
    ``MAX_K`` and ``MAX_HOPS``). ``crown_jewels`` adds targets by node id or
    ARN, ``target_types`` by asset type, next to the default crown jewels
    (tier zero, admin, secret and data stores, the ``cloudg:crown-jewel``
    tag). ``include_principals`` also starts paths at every non-tier-zero
    principal, which is what ``CLOUDG-PATH-002`` needs. ``choke_limit``
    caps the choke point list.
    """

    k: int = DEFAULT_TOP_K
    max_hops: int = DEFAULT_MAX_HOPS
    time_budget_s: float = DEFAULT_TIME_BUDGET_S
    crown_jewels: tuple[str, ...] = ()
    target_types: tuple[str, ...] = ()
    include_principals: bool = True
    likelihoods: Mapping[str, float] | None = None
    choke_limit: int = 20


@dataclass
class AttackPathResult:
    """Ranked paths, choke points, tier zero exposure and path findings.

    ``graph`` is the combined analysis graph the paths were ranked on
    (:func:`cloudg.graph.attack_paths.combine_graphs`), kept for labels.
    """

    report: Any  # cloudg.graph.attack_paths.AttackPathReport
    choke_points: list[Any]  # list[ChokePoint]
    exposure: Any  # ExposureReport
    findings: list[Finding]
    targets: dict[str, str]
    sources: list[str]
    graph: Any = None

    def to_json(self) -> dict[str, Any]:
        """Sorted JSON form.

        The search time is left out, so two runs over the same inventory
        give the same document.
        """
        report = self.report.to_json()
        search = {
            key: report[key]
            for key in ("pruned_edges", "pruned_nodes", "sources", "targets", "truncated")
        }
        return sorted_json(
            {
                "choke_points": [c.to_json() for c in self.choke_points],
                "note": report["note"],
                "paths": report["paths"],
                "search": search,
                "sources": list(self.sources),
                "targets": dict(self.targets),
                "tier_zero_exposure": self.exposure.to_json(),
            }
        )


def _resolve_ids(graph: nx.Graph, wanted: Iterable[str]) -> list[str]:
    """Node ids for the given ids or ARNs; unknown values are dropped."""
    by_arn = {str(d.get("arn")): n for n, d in graph.nodes(data=True) if d.get("arn")}
    out = {w if w in graph else by_arn.get(w) for w in wanted}
    return sorted((n for n in out if n is not None), key=str)


def _sources(ap: Any, graph: nx.Graph, opts: AttackPathOptions) -> list[str]:
    sources = set(ap.internet_sources(graph))
    if opts.include_principals:
        sources.update(ap.principal_sources(graph))
    return sorted(sources, key=str)


def run_attack_paths(
    inventory_graph: nx.DiGraph,
    identity_graph: IdentityGraph | None = None,
    *,
    options: AttackPathOptions | None = None,
) -> AttackPathResult:
    """Rank attack paths over the inventory graph and the identity layer.

    A thin wrapper over :mod:`cloudg.graph.attack_paths`: it combines the
    two graphs, picks the internet entry points (and principals) as sources
    and the crown jewels as targets, ranks the paths, and adds choke points,
    the tier zero exposure share and the ``CLOUDG-PATH-*`` findings. The
    input graphs are not modified.
    """
    from cloudg.graph import attack_paths as ap

    opts = options or AttackPathOptions()
    graph = ap.combine_graphs(inventory_graph, identity_graph)
    targets = ap.select_crown_jewels(
        graph,
        types=list(opts.target_types),
        ids=_resolve_ids(graph, opts.crown_jewels),
    )
    sources = _sources(ap, graph, opts)
    search = ap.PathSearchOptions(
        k=opts.k,
        max_hops=opts.max_hops,
        time_budget_s=opts.time_budget_s,
        likelihoods=opts.likelihoods,
    )
    report = ap.rank_attack_paths(graph, sources, targets, options=search)
    return AttackPathResult(
        report=report,
        choke_points=ap.choke_points(graph, report.paths, limit=opts.choke_limit),
        exposure=ap.tier_zero_exposure(graph, likelihoods=opts.likelihoods),
        findings=sort_findings(ap.path_findings(report.paths, graph)),
        targets=dict(sorted(targets.items())),
        sources=sources,
        graph=graph,
    )


# ----------------------------------------------------------------------
# Port-aware exposure
# ----------------------------------------------------------------------


@dataclass
class PortReachabilityResult:
    """The port-aware exposure walk's per-node result and its findings.

    ``tier`` is the :class:`~cloudg.graph.port_reachability.PortAwareReachability`
    that produced them, kept so :func:`run_exact_reachability` can refine
    the same walk instead of running it again. It takes no part in
    comparisons or the JSON form.
    """

    exposure: Any  # PortAwareReachability.to_json()
    findings: list[Finding]
    tier: Any = field(default=None, compare=False, repr=False)

    def to_json(self) -> Any:
        return sorted_json(self.exposure)


def run_port_reachability(inventory_graph: nx.DiGraph) -> PortReachabilityResult:
    """Which protocols and ports the internet can carry to each node.

    Runs :class:`cloudg.graph.port_reachability.PortAwareReachability`,
    which reads the graph without changing it, and returns its JSON form
    and its ``CLOUDG-NET-001`` findings.
    """
    from cloudg.graph.port_reachability import PortAwareReachability

    tier = PortAwareReachability(inventory_graph)
    return PortReachabilityResult(
        exposure=tier.to_json(), findings=sort_findings(tier.findings()), tier=tier
    )


# ----------------------------------------------------------------------
# Provider-exact exposure
# ----------------------------------------------------------------------

# Node statuses counted in reachability-exact.json, in the order shown
_EXACT_STATUSES = ("exact", "approximate", "unmodelled")


@dataclass
class ExactReachabilityResult:
    """The provider-exact refinement of the port walk and its findings."""

    exposure: Any  # ExactReachability.to_json()
    findings: list[Finding]

    def counts(self) -> dict[str, int]:
        """How many nodes were evaluated, how many have definite traffic, by status.

        Kept in the JSON so a reader sees at a glance how much of the
        answer is exact and how much fell back to the port walk.
        """
        nodes = self.exposure.get("nodes", [])
        out = {"nodes": len(nodes), "definite_nodes": 0}
        out.update({status: 0 for status in _EXACT_STATUSES})
        for node in nodes:
            if node.get("definite"):
                out["definite_nodes"] += 1
            if node.get("status") in out:
                out[node["status"]] += 1
        return out

    def to_json(self) -> Any:
        return sorted_json({**self.exposure, "counts": self.counts()})


def run_exact_reachability(
    inventory_graph: nx.DiGraph,
    assets: Sequence[CloudAsset],
    *,
    tier_a: Any = None,
) -> ExactReachabilityResult:
    """Which traffic the providers' own rules certainly let in, per node.

    Runs :class:`cloudg.graph.exact_reachability.ExactReachability` over
    the inventory graph and the assets it was built from (the graph alone
    holds no rule order or deny rules). ``tier_a`` is the
    :class:`~cloudg.graph.port_reachability.PortAwareReachability` of
    :func:`run_port_reachability` over the same graph (its result's
    ``tier``), so the walk is not repeated; without it one is built. Reads
    both inputs without changing them and returns the JSON form and the
    ``CLOUDG-NET-002`` findings.
    """
    from cloudg.graph.exact_reachability import ExactReachability

    tier = ExactReachability(inventory_graph, assets=assets, tier_a=tier_a)
    return ExactReachabilityResult(exposure=tier.to_json(), findings=sort_findings(tier.findings()))


# ----------------------------------------------------------------------
# JSON
# ----------------------------------------------------------------------


def sorted_json(value: Any) -> Any:
    """``value`` with every dict's keys sorted and every set or tuple a list.

    Sets become sorted lists, so evidence that holds a set serialises the
    same way on every run.
    """
    if isinstance(value, Mapping):
        return {str(k): sorted_json(value[k]) for k in sorted(value, key=str)}
    if isinstance(value, (set, frozenset)):
        return sorted((sorted_json(v) for v in value), key=_set_key)
    if isinstance(value, (list, tuple)):
        return [sorted_json(v) for v in value]
    if isinstance(value, Enum):
        return value.value
    return value


def _set_key(value: Any) -> str:
    return repr(value)
