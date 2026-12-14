"""Ranked attack-path search and path construction.

Private part of :mod:`cloudg.graph.attack_paths`, which re-exports every
public name: step 4 of the analysis described there. The graph is pruned
to the moves on some source-to-target route within the hop limit, the best
path per target comes from one multi-source Dijkstra run (with a
hop-bounded relaxation for targets whose best route is too long), and the
top-k paths overall from Yen's algorithm, all under caps on k, hops and
wall-clock time. The sources are listed in that module's docstring.
"""

from __future__ import annotations

import math
import time
import uuid
from collections import deque
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field, replace
from itertools import pairwise
from typing import Unpack

import networkx as nx

from cloudg.graph._attack_paths_graph import (
    _edge_label,
    _likelihood_table,
    _node_type,
    _weighted_view,
    classify_target,
)
from cloudg.graph._attack_paths_model import (
    _PASS_THROUGH_FILTERS,
    _PATH_ID_NAMESPACE,
    _SUPER_SINK,
    _SUPER_SOURCE,
    _YEN_SKIP_FACTOR,
    IMPACT_BY_CLASS,
    MAX_HOPS,
    MAX_K,
    AttackPathReport,
    PathEdge,
    PathSearchOptions,
    PathSearchSettings,
    RankedPath,
)
from cloudg.graph.reachability import asset_key

# ----------------------------------------------------------------------
# Ranked search
# ----------------------------------------------------------------------


def _check_limits(k: int, max_hops: int, time_budget_s: float) -> tuple[int, int]:
    if k < 0 or max_hops < 1 or time_budget_s < 0:
        raise ValueError("k must be >= 0, max_hops >= 1 and time_budget_s >= 0")
    return min(k, MAX_K), min(max_hops, MAX_HOPS)


def _hop_depths(
    neighbours: Callable[[str], Iterable[str]], starts: Iterable[str], cutoff: int
) -> dict[str, int]:
    depth = {node: 0 for node in starts}
    queue = deque(depth)
    while queue:
        node = queue.popleft()
        if depth[node] >= cutoff:
            continue
        for nxt in neighbours(node):
            if nxt not in depth:
                depth[nxt] = depth[node] + 1
                queue.append(nxt)
    return depth


def _prune(view: nx.DiGraph, sources: list[str], targets: list[str], max_hops: int) -> nx.DiGraph:
    """The moves that lie on some source -> target route of at most ``max_hops`` hops.

    One forward BFS from the sources and one backward BFS from the targets
    give every node's hop distance from either end; an edge ``u -> v`` is
    kept only when ``hops(source, u) + 1 + hops(v, target) <= max_hops``.
    That is the MulVAL-style "descendants of the entries intersected with
    ancestors of the targets", tightened to the hop limit per edge rather
    than per node, so Yen's algorithm later sees fewer dead ends.
    """
    forward = _hop_depths(view.successors, sources, max_hops)
    backward = _hop_depths(view.predecessors, targets, max_hops)
    kept = [
        (u, v)
        for u, v in view.edges
        if u in forward and v in backward and forward[u] + 1 + backward[v] <= max_hops
    ]
    return view.edge_subgraph(kept).copy()


@dataclass
class _Search:
    graph: nx.Graph
    view: nx.DiGraph
    classes: dict[str, str]
    max_hops: int
    deadline: float
    truncated: bool = False
    found: dict[str, RankedPath] = field(default_factory=dict)

    def out_of_time(self) -> bool:
        if time.monotonic() > self.deadline:
            self.truncated = True
        return self.truncated

    def add(self, nodes: list[str]) -> bool:
        if len(nodes) < 2 or len(nodes) - 1 > self.max_hops:
            return False
        path = _build_path(self.graph, self.view, nodes, self.classes[nodes[-1]])
        current = self.found.get(path.id)
        if current is None or _sort_key(path) < _sort_key(current):
            self.found[path.id] = path
        return True


def _sort_key(path: RankedPath) -> tuple:
    return (-path.score, -path.likelihood, path.hops, path.nodes)


def rank_attack_paths(
    graph: nx.Graph,
    sources: Iterable[str],
    targets: Iterable[str] | Mapping[str, str],
    *,
    options: PathSearchOptions | None = None,
    **settings: Unpack[PathSearchSettings],
) -> AttackPathReport:
    """Ranked attack paths from ``sources`` to ``targets``, with search statistics.

    ``graph`` is normally a :func:`combine_graphs` graph. ``targets`` is an
    iterable of node ids or a mapping node -> class (as
    :func:`select_crown_jewels` returns); unmapped targets are classified
    with :func:`classify_target`, or ``other``.

    The search settings come from ``options`` (a :class:`PathSearchOptions`,
    its defaults when None). Any of its fields may also be given as a
    keyword (``k=5``, ``max_hops=4``, ``time_budget_s``, ``likelihoods``,
    ``per_target``, ``max_results``); a keyword overrides the same field of
    ``options``, and an unknown keyword raises ``TypeError``.

    The search never enumerates all simple paths:

    1. prune to nodes ``n`` with ``hops(source, n) + hops(n, target) <=
       max_hops`` (one forward and one backward BFS);
    2. with ``per_target``, the most likely path to every target from one
       multi-source Dijkstra run (weight ``-ln p``); a target whose best
       path is longer than ``max_hops`` gets the best path within the limit
       from one hop-bounded relaxation over the pruned graph;
    3. with ``k > 0``, the ``k`` most likely paths overall from Yen's
       algorithm between a super-source and a super-sink.

    ``k`` is capped at :data:`MAX_K` and ``max_hops`` at :data:`MAX_HOPS`.
    When ``time_budget_s`` runs out the search stops and the report is
    marked ``truncated``. Paths are deduplicated by id (keeping the best)
    and sorted by score, likelihood, hops and nodes; at most
    ``max_results`` are returned.
    """
    started = time.monotonic()
    opts = _search_options(options, **settings)
    k, max_hops = _check_limits(opts.k, opts.max_hops, opts.time_budget_s)
    table = _likelihood_table(opts.likelihoods)
    srcs = sorted({n for n in sources if n in graph}, key=str)
    classes = _target_classes(graph, targets)
    tgts = sorted(classes, key=str)
    report = AttackPathReport(sources=len(srcs), targets=len(tgts))
    if srcs and tgts:
        view = _prune(_weighted_view(graph, table), srcs, tgts, max_hops)
        report.pruned_nodes, report.pruned_edges = view.number_of_nodes(), view.number_of_edges()
        search = _Search(graph, view, classes, max_hops, started + opts.time_budget_s)
        _run_search(search, srcs, [t for t in tgts if t in view], k, opts.per_target)
        ranked = sorted(search.found.values(), key=_sort_key)
        report.truncated = search.truncated or len(ranked) > opts.max_results
        report.paths = ranked[: opts.max_results]
    report.elapsed_s = time.monotonic() - started
    return report


def find_ranked_attack_paths(
    graph: nx.Graph,
    sources: Iterable[str],
    targets: Iterable[str] | Mapping[str, str],
    *,
    options: PathSearchOptions | None = None,
    **settings: Unpack[PathSearchSettings],
) -> list[RankedPath]:
    """The paths of :func:`rank_attack_paths`, best first (same arguments)."""
    return rank_attack_paths(graph, sources, targets, options=options, **settings).paths


def _search_options(
    options: PathSearchOptions | None = None, **settings: Unpack[PathSearchSettings]
) -> PathSearchOptions:
    """``options`` (or the defaults) with the fields named in ``settings`` replaced.

    Raises ``TypeError`` for a keyword that is not a field of
    :class:`PathSearchOptions`, as a misspelt keyword argument always did.
    """
    base = options if options is not None else PathSearchOptions()
    return replace(base, **settings) if settings else base


def _target_classes(graph: nx.Graph, targets: Iterable[str] | Mapping[str, str]) -> dict[str, str]:
    given = dict(targets) if isinstance(targets, Mapping) else dict.fromkeys(targets, "")
    classes: dict[str, str] = {}
    for node, cls in given.items():
        if node in graph:
            classes[node] = cls or classify_target(graph, node) or "other"
    return classes


def _run_search(
    search: _Search, sources: list[str], targets: list[str], k: int, per_target: bool
) -> None:
    if not targets:
        return
    if per_target:
        _best_per_target(search, sources, targets)
    if k and not search.out_of_time():
        view = search.view
        view.add_node(_SUPER_SOURCE)
        view.add_edges_from((_SUPER_SOURCE, s, {"w": 0.0}) for s in sources if s in view)
        _top_k(search, targets, k)


def _best_per_target(search: _Search, sources: list[str], targets: list[str]) -> None:
    """The most likely path to every target within the hop limit.

    One multi-source Dijkstra run gives the most likely path to every
    target. Most of those fit the hop limit; for the ones that do not, a
    hop-bounded relaxation (:func:`_bounded_best_paths`) finds the most
    likely path that does, in ``O(max_hops x edges)``.
    """
    starts = [s for s in sources if s in search.view]
    if not starts:
        return
    _dist, paths = nx.multi_source_dijkstra(search.view, starts, weight="w")
    too_long = _add_shortest(search, paths, targets)
    if too_long and not search.out_of_time():
        bounded = _bounded_best_paths(search, starts)
        for target in too_long:
            if target in bounded:
                search.add(bounded[target])


def _add_shortest(search: _Search, paths: Mapping[str, list[str]], targets: list[str]) -> list[str]:
    """Add each target's Dijkstra path; return the targets whose path is over the hop limit."""
    too_long = []
    for target in targets:
        nodes = paths.get(target)
        if nodes is not None and len(nodes) > 1 and not search.add(nodes):
            too_long.append(target)
    return too_long


def _bounded_best_paths(search: _Search, sources: list[str]) -> dict[str, list[str]]:
    """Most likely path of at most ``max_hops`` hops to every node (hop-layered relaxation).

    Layer ``h`` holds the best weight of an ``h``-hop route to each node.
    A node is carried to the next layer only when this layer beats every
    shorter route to it: a longer, no more likely prefix can never lead to
    a better route. Weights are positive, so the best route is a simple
    path. Ties keep the first route found in sorted order.
    """
    frontier = {s: 0.0 for s in sources}
    best = dict(frontier)
    layer_of = dict.fromkeys(sources, 0)
    preds: list[dict[str, str]] = []
    for hop in range(1, search.max_hops + 1):
        if not frontier or search.out_of_time():
            break
        reached, pred = _relax_layer(search.view, frontier)
        preds.append(pred)
        frontier = {v: d for v, d in reached.items() if d < best.get(v, math.inf)}
        best.update(frontier)
        layer_of.update(dict.fromkeys(frontier, hop))
    return {node: _walk_back(node, hop, preds) for node, hop in layer_of.items() if hop}


def _relax_layer(
    view: nx.DiGraph, frontier: Mapping[str, float]
) -> tuple[dict[str, float], dict[str, str]]:
    reached: dict[str, float] = {}
    pred: dict[str, str] = {}
    for u in sorted(frontier, key=str):
        for v, attrs in view.adj[u].items():
            weight = frontier[u] + attrs["w"]
            if weight < reached.get(v, math.inf):
                reached[v] = weight
                pred[v] = u
    return reached, pred


def _walk_back(node: str, hop: int, preds: list[dict[str, str]]) -> list[str]:
    nodes = [node]
    for layer in range(hop - 1, -1, -1):
        nodes.append(preds[layer][nodes[-1]])
    return nodes[::-1]


def _top_k(search: _Search, targets: list[str], k: int) -> None:
    view = search.view
    view.add_node(_SUPER_SINK)
    view.add_edges_from((t, _SUPER_SINK, {"w": 0.0}) for t in targets)
    accepted = skipped = 0
    candidates = nx.shortest_simple_paths(view, _SUPER_SOURCE, _SUPER_SINK, weight="w")
    for nodes in _no_path_is_empty(candidates):
        if search.out_of_time():
            return
        if search.add(nodes[1:-1]):
            accepted += 1
        else:
            skipped += 1
        if accepted >= k:
            return
        if skipped > k * _YEN_SKIP_FACTOR:
            search.truncated = True
            return


def _no_path_is_empty(paths: Iterator[list[str]]) -> Iterator[list[str]]:
    """Yen's generator raises when the sink is unreachable; treat that as no paths."""
    try:
        yield from paths
    except nx.NetworkXNoPath:
        return


# ----------------------------------------------------------------------
# Path construction
# ----------------------------------------------------------------------


def _name(graph: nx.Graph, node: str) -> str:
    return str(graph.nodes[node].get("name") or node) if node in graph else str(node)


def _path_edge(view: nx.DiGraph, u: str, v: str) -> PathEdge:
    attrs = view.edges[u, v]
    data = attrs["data"]
    return PathEdge(
        source=u,
        target=v,
        label=_edge_label(data),
        layer=str(data.get("layer", "")),
        likelihood=attrs["p"],
        reversed=bool(data.get("reversed")),
        primitive_id=str(data.get("primitive_id") or ""),
        confidence=str(data.get("confidence") or ""),
    )


def _path_id(graph: nx.Graph, nodes: list[str], edges: list[PathEdge]) -> str:
    """uuid5 over the stable keys of the path's resource hops and the moves into them.

    Rule containers and target groups are dropped (as the exposure findings
    treat them), so paths that differ only in which security group admitted
    the traffic share an id.
    """
    signature = [asset_key(graph, nodes[0])]
    for node, edge in zip(nodes[1:], edges):
        is_last = node == nodes[-1]
        if is_last or _node_type(graph, node) not in _PASS_THROUGH_FILTERS:
            signature.append(f"{edge.label}>{asset_key(graph, node)}")
    return str(uuid.uuid5(_PATH_ID_NAMESPACE, "|".join(signature)))


def _build_path(
    graph: nx.Graph, view: nx.DiGraph, nodes: list[str], target_class: str
) -> RankedPath:
    edges = [_path_edge(view, u, v) for u, v in pairwise(nodes)]
    likelihood = math.prod(e.likelihood for e in edges)
    impact = IMPACT_BY_CLASS.get(target_class, IMPACT_BY_CLASS["other"])
    score = round(min(10.0, likelihood * impact), 2)
    explanation = [
        f"{_name(graph, e.source)} -> {_name(graph, e.target)}: {e.label}"
        f"{' (reversed)' if e.reversed else ''} [{e.layer}] p={e.likelihood:.2f}"
        for e in edges
    ]
    explanation.append(
        f"likelihood {likelihood:.3f} x impact {impact:g} ({target_class}) = score {score:.2f}"
    )
    return RankedPath(
        id=_path_id(graph, nodes, edges),
        source=nodes[0],
        target=nodes[-1],
        target_class=target_class,
        nodes=tuple(nodes),
        edges=tuple(edges),
        likelihood=likelihood,
        impact=impact,
        score=score,
        explanation=tuple(explanation),
    )
