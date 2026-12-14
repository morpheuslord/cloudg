"""The combined attacker-move graph, its likelihoods, and sources and targets.

Private part of :mod:`cloudg.graph.attack_paths`, which re-exports every
public name: steps 1 to 3 of the analysis described there (one graph of
attacker moves, a likelihood per move, entry points, principals and crown
jewels). The moves, the likelihood table and the sources behind them are
documented in that module's docstring.
"""

from __future__ import annotations

import json
import math
from collections.abc import Callable, Iterable, Iterator, Mapping
from typing import Any

import networkx as nx

from cloudg.graph._attack_paths_model import (
    _ADMIN_ATTRS,
    _DATA_TYPES,
    _ENTRY_ATTR,
    _HOP_EPSILON,
    _PASS_THROUGH_TYPES,
    _SECRET_TYPES,
    _TRUTHY_TAG_VALUES,
    _WEB_PORTS,
    CROWN_JEWEL_TAG,
    DEFAULT_LIKELIHOODS,
    LAYER_IDENTITY,
    LAYER_INVENTORY,
    LAYER_NETWORK,
    PRINCIPAL_TYPES,
)
from cloudg.graph.ports import covers_all_ports, edge_port_ranges
from cloudg.graph.reachability import SENSITIVE_PORTS, ReachabilityAnalyzer
from cloudg.identity.model import CONFIDENCE_CONDITIONAL, IdentityEdgeKind, IdentityGraph
from cloudg.schema.models import AssetType, EdgeType

# ----------------------------------------------------------------------
# Combined analysis graph
# ----------------------------------------------------------------------


def combine_graphs(
    inventory: nx.DiGraph,
    identity: IdentityGraph | None = None,
    *,
    include_network: bool = True,
) -> nx.MultiDiGraph:
    """One analysis graph of attacker moves from the inventory and identity graphs.

    Nodes keep every attribute of both inputs (identity attributes win on a
    clash, tier zero marks are kept). Edges are the moves listed in the
    module docstring; each carries ``layer``, ``reversed`` and either
    ``edge_type`` (network and inventory) or ``kind`` (identity), plus the
    original edge's attributes. Internet entry points get
    ``internet_entry=True``. Neither input is modified.
    """
    combined = nx.MultiDiGraph(cloudg_attack_graph=True)
    _merge_nodes(combined, inventory.nodes(data=True))
    if identity is not None:
        _merge_nodes(combined, identity.graph.nodes(data=True))
        for node in sorted(identity.tier_zero):
            combined.nodes[node]["tier_zero"] = True
    if include_network:
        _add_network_edges(combined, inventory)
    _add_inventory_edges(combined, inventory)
    if identity is not None:
        _add_identity_edges(combined, identity)
    return combined


def _copy_value(value: Any) -> Any:
    if isinstance(value, list):
        return list(value)
    if isinstance(value, dict):
        return dict(value)
    if isinstance(value, set):
        return set(value)
    return value


def _merge_nodes(combined: nx.MultiDiGraph, nodes: Iterable[tuple[Any, dict]]) -> None:
    for node, data in sorted(nodes, key=lambda item: str(item[0])):
        attrs = {k: _copy_value(v) for k, v in data.items() if v is not None}
        if node in combined:
            combined.nodes[node].update(attrs)
        else:
            combined.add_node(node, **attrs)


def _add_network_edges(combined: nx.MultiDiGraph, inventory: nx.DiGraph) -> None:
    """Network-flow hops, the same set :func:`network_flow_graph` builds."""
    analyzer = ReachabilityAnalyzer(inventory)
    for entry in analyzer.internet_entry_points():
        combined.nodes[entry][_ENTRY_ATTR] = True
    for node in sorted(inventory.nodes, key=str):
        for nxt, data, walked_back in analyzer.flow_hops(node):
            _add_network_edge(combined, node, nxt, data, walked_back)


def _add_network_edge(
    combined: nx.MultiDiGraph, node: str, nxt: str, data: dict, walked_back: bool
) -> None:
    key = LAYER_NETWORK
    if combined.has_edge(node, nxt, key=key):
        existing = combined.edges[node, nxt, key]
        ports = [p for p in (existing.get("port_range"), data.get("port_range")) if p]
        existing["port_range"] = ",".join(dict.fromkeys(ports))
        return
    attrs = {k: _copy_value(v) for k, v in data.items()}
    attrs.update(layer=LAYER_NETWORK, reversed=walked_back)
    combined.add_edge(node, nxt, key=key, **attrs)


def _node_type(graph: nx.Graph, node: str) -> str:
    return str(graph.nodes[node].get("asset_type", "")) if node in graph else ""


def _forward(_graph: nx.DiGraph, _u: str, _v: str) -> bool | None:
    return False


def _reverse(_graph: nx.DiGraph, _u: str, _v: str) -> bool | None:
    return True


def _attached_move(graph: nx.DiGraph, u: str, _v: str) -> bool | None:
    source_type = _node_type(graph, u)
    if source_type == AssetType.ACCESS_KEY.value:
        return False
    if source_type == AssetType.EBS_VOLUME.value:
        return True
    return None


def _contains_move(graph: nx.DiGraph, _u: str, v: str) -> bool | None:
    return True if _node_type(graph, v) == AssetType.ACCESS_KEY.value else None


# edge type -> rule returning the walk direction (False forward, True
# reversed) or None when that edge is not an attacker move
_INVENTORY_MOVES: dict[str, Callable[[nx.DiGraph, str, str], bool | None]] = {
    EdgeType.ASSUMES_ROLE.value: _forward,
    EdgeType.IAM_TRUST.value: _forward,
    EdgeType.GRANTS_ACCESS.value: _forward,
    EdgeType.IAM_POLICY_ATTACHMENT.value: _forward,
    EdgeType.INVOKES.value: _forward,
    EdgeType.USES_IMAGE.value: _reverse,
    EdgeType.ATTACHED_TO.value: _attached_move,
    EdgeType.CONTAINS.value: _contains_move,
}


def _add_inventory_edges(combined: nx.MultiDiGraph, inventory: nx.DiGraph) -> None:
    for u, v, data in _iter_plain_edges(inventory):
        edge_type = str(data.get("edge_type", ""))
        rule = _INVENTORY_MOVES.get(edge_type)
        walked_back = rule(inventory, u, v) if rule else None
        if walked_back is None:
            continue
        src, dst = (v, u) if walked_back else (u, v)
        key = f"{LAYER_INVENTORY}:{edge_type}" + (":rev" if walked_back else "")
        if combined.has_edge(src, dst, key=key):
            continue
        attrs = {k: _copy_value(v2) for k, v2 in data.items()}
        attrs.update(layer=LAYER_INVENTORY, reversed=walked_back)
        combined.add_edge(src, dst, key=key, **attrs)


def _iter_plain_edges(graph: nx.DiGraph) -> Iterator[tuple[str, str, dict]]:
    for u in sorted(graph.nodes, key=str):
        for _u, v, data in graph.out_edges(u, data=True):
            yield u, v, data


def _add_identity_edges(combined: nx.MultiDiGraph, identity: IdentityGraph) -> None:
    edges = sorted(identity.graph.edges(keys=True, data=True), key=lambda e: (e[0], e[1], e[2]))
    for u, v, key, data in edges:
        walked_back = data.get("kind") == IdentityEdgeKind.TRUSTS.value
        src, dst = (v, u) if walked_back else (u, v)
        edge_key = f"{LAYER_IDENTITY}:{key}" + (":rev" if walked_back else "")
        if combined.has_edge(src, dst, key=edge_key):
            continue
        attrs = {k: _copy_value(val) for k, val in data.items()}
        attrs.update(layer=LAYER_IDENTITY, reversed=walked_back)
        combined.add_edge(src, dst, key=edge_key, **attrs)


# ----------------------------------------------------------------------
# Likelihoods
# ----------------------------------------------------------------------


def _likelihood_table(overrides: Mapping[str, float] | None) -> dict[str, float]:
    table = dict(DEFAULT_LIKELIHOODS)
    for key, value in (overrides or {}).items():
        number = float(value)
        if not 0.0 <= number <= 1.0:
            raise ValueError(f"likelihood for {key!r} must be between 0 and 1, got {value!r}")
        table[str(key)] = number
    return table


def _edge_label(data: Mapping[str, Any]) -> str:
    return str(data.get("kind") or data.get("edge_type") or "")


def edge_likelihood(
    graph: nx.Graph,
    u: str,
    v: str,
    data: Mapping[str, Any],
    likelihoods: Mapping[str, float] | None = None,
) -> float:
    """Likelihood ``p`` in ``[0, 1]`` that an attacker holding ``u`` gains ``v``.

    ``data`` is the attribute dict of one edge of a graph built by
    :func:`combine_graphs`. 0 means the edge is not an attacker move.
    ``likelihoods`` overrides entries of :data:`DEFAULT_LIKELIHOODS`.
    """
    table = _likelihood_table(likelihoods)
    return _likelihood(graph, u, v, data, table)


def _likelihood(
    graph: nx.Graph, u: str, v: str, data: Mapping[str, Any], table: Mapping[str, float]
) -> float:
    if data.get("layer") == LAYER_NETWORK:
        base = _network_likelihood(graph, u, v, data, table)
    else:
        base = _label_likelihood(data, table)
    return base * _modifier(data, table) if base > 0 else 0.0


def _label_likelihood(data: Mapping[str, Any], table: Mapping[str, float]) -> float:
    label = _edge_label(data)
    relationship = data.get("relationship")
    if relationship and f"{label}:{relationship}" in table:
        return table[f"{label}:{relationship}"]
    return table.get(label, 0.0)


def _network_likelihood(
    graph: nx.Graph, u: str, v: str, data: Mapping[str, Any], table: Mapping[str, float]
) -> float:
    if graph.nodes[u].get(_ENTRY_ATTR):
        hop = table[f"network:entry:{_entry_class(data)}"]
    else:
        hop = table["network:hop"]
    return hop * _arrive_likelihood(graph, v, table)


def _entry_class(data: Mapping[str, Any]) -> str:
    ranges = edge_port_ranges(data)
    if not ranges:
        return "other"
    if covers_all_ports(ranges) or any(
        lo <= port <= hi for port in SENSITIVE_PORTS for lo, hi in ranges
    ):
        return "all_or_sensitive"
    if all(lo == hi and lo in _WEB_PORTS for lo, hi in ranges):
        return "web"
    return "other"


def _arrive_likelihood(graph: nx.Graph, v: str, table: Mapping[str, float]) -> float:
    attrs = graph.nodes[v]
    if str(attrs.get("asset_type", "")) in _PASS_THROUGH_TYPES:
        return 1.0
    exploitability = attrs.get("exploitability")
    if isinstance(exploitability, (int, float)) and 0.0 < exploitability <= 1.0:
        return float(exploitability)
    return table["network:arrive"]


def _is_conditional(data: Mapping[str, Any]) -> bool:
    return bool(
        data.get("confidence") == CONFIDENCE_CONDITIONAL
        or data.get("conditions")
        or data.get("condition")
        or data.get("external_id_required")
    )


def _modifier(data: Mapping[str, Any], table: Mapping[str, float]) -> float:
    factor = 1.0
    if _is_conditional(data):
        factor *= table["modifier:conditional"]
    if data.get("pim_eligible") or data.get("eligible"):
        factor *= table["modifier:pim_eligible"]
    if data.get("possibly_denied"):
        factor *= table["modifier:possibly_denied"]
    return factor


def _iter_edges(graph: nx.Graph) -> Iterator[tuple[str, str, str, dict]]:
    if graph.is_multigraph():
        for u, v, key, data in graph.edges(keys=True, data=True):
            yield u, v, str(key), data
    else:
        for u, v, data in graph.edges(data=True):
            yield u, v, _edge_label(data), data


def _weighted_view(graph: nx.Graph, table: Mapping[str, float]) -> nx.DiGraph:
    """Simple digraph of the most likely move per node pair, built in sorted order."""
    best: dict[tuple[str, str], tuple[float, str, dict]] = {}
    for u, v, key, data in _iter_edges(graph):
        if u == v:
            continue
        p = _likelihood(graph, u, v, data, table)
        if p > 0 and _better(p, key, best.get((u, v))):
            best[(u, v)] = (p, key, data)
    view = nx.DiGraph()
    view.add_nodes_from(sorted(graph.nodes, key=str))
    for (u, v), (p, key, data) in sorted(best.items()):
        view.add_edge(u, v, p=p, w=-math.log(p) + _HOP_EPSILON, key=key, data=data)
    return view


def _better(p: float, key: str, current: tuple[float, str, dict] | None) -> bool:
    """Whether a parallel edge beats the current one: more likely, then smaller key."""
    if current is None:
        return True
    return p > current[0] or (p == current[0] and key < current[1])


# ----------------------------------------------------------------------
# Sources and targets
# ----------------------------------------------------------------------


def internet_sources(graph: nx.Graph) -> list[str]:
    """Internet entry points of ``graph``, sorted.

    On a :func:`combine_graphs` graph these are the nodes marked
    ``internet_entry``; on an inventory graph they come from
    :meth:`ReachabilityAnalyzer.internet_entry_points`.
    """
    marked = [n for n, d in graph.nodes(data=True) if d.get(_ENTRY_ATTR)]
    if marked:
        return sorted(marked, key=str)
    return sorted(ReachabilityAnalyzer(graph).internet_entry_points(), key=str)


def _is_principal(graph: nx.Graph, node: str) -> bool:
    attrs = graph.nodes[node]
    return bool(attrs.get("principal")) or str(attrs.get("asset_type", "")) in PRINCIPAL_TYPES


def _is_admin(attrs: Mapping[str, Any]) -> bool:
    if any(attrs.get(name) for name in _ADMIN_ATTRS):
        return True
    metadata = attrs.get("metadata")
    return isinstance(metadata, Mapping) and any(metadata.get(name) for name in _ADMIN_ATTRS)


def _is_tier_zero(graph: nx.Graph, node: str) -> bool:
    attrs = graph.nodes[node]
    return bool(attrs.get("tier_zero")) or _is_admin(attrs)


def principal_sources(
    graph: nx.Graph,
    *,
    ids: Iterable[str] | None = None,
    types: Iterable[AssetType | str] | None = None,
    exclude_tier_zero: bool = True,
) -> list[str]:
    """Principals to start paths from, sorted.

    ``ids`` picks nodes explicitly. Otherwise every node whose
    ``asset_type`` is in ``types`` (default :data:`PRINCIPAL_TYPES`) or that
    carries ``principal=True``; tier zero and admin nodes are left out
    unless ``exclude_tier_zero`` is False.
    """
    if ids is not None:
        return sorted({n for n in ids if n in graph}, key=str)
    wanted = _type_values(types) if types is not None else None
    picked = []
    for node, attrs in graph.nodes(data=True):
        match = (
            str(attrs.get("asset_type", "")) in wanted
            if wanted is not None
            else _is_principal(graph, node)
        )
        if match and not (exclude_tier_zero and _is_tier_zero(graph, node)):
            picked.append(node)
    return sorted(picked, key=str)


def _type_values(types: Iterable[AssetType | str]) -> frozenset[str]:
    return frozenset(t.value if isinstance(t, AssetType) else str(t) for t in types)


def _tags(attrs: Mapping[str, Any]) -> Mapping[str, Any]:
    tags = attrs.get("tags")
    if isinstance(tags, Mapping):
        return tags
    if isinstance(tags, str) and tags.startswith("{"):
        try:
            parsed = json.loads(tags)
        except ValueError:
            return {}
        return parsed if isinstance(parsed, Mapping) else {}
    return {}


def _has_tag(attrs: Mapping[str, Any], tag_key: str) -> bool:
    tags = _tags(attrs)
    if tag_key not in tags:
        return False
    return str(tags[tag_key]).strip().lower() in _TRUTHY_TAG_VALUES


def classify_target(
    graph: nx.Graph,
    node: str,
    *,
    types: Iterable[AssetType | str] = (),
    ids: Iterable[str] = (),
    tag_key: str = CROWN_JEWEL_TAG,
    include_defaults: bool = True,
) -> str | None:
    """Crown-jewel class of ``node`` (a key of :data:`IMPACT_BY_CLASS`), or None."""
    attrs = graph.nodes[node]
    asset_type = str(attrs.get("asset_type", ""))
    checks = (
        ("tier_zero", bool(attrs.get("tier_zero"))),
        ("admin", include_defaults and _is_admin(attrs)),
        ("crown_jewel", bool(attrs.get("crown_jewel")) or node in set(ids)),
        ("crown_jewel", _has_tag(attrs, tag_key)),
        ("secret_store", include_defaults and asset_type in _SECRET_TYPES),
        ("data_store", include_defaults and asset_type in _DATA_TYPES),
        ("selected_type", asset_type in _type_values(types)),
    )
    return next((name for name, hit in checks if hit), None)


def select_crown_jewels(
    graph: nx.Graph,
    *,
    types: Iterable[AssetType | str] | None = None,
    ids: Iterable[str] | None = None,
    tag_key: str = CROWN_JEWEL_TAG,
    include_defaults: bool = True,
) -> dict[str, str]:
    """Crown-jewel targets of ``graph``: node id -> class, sorted by id.

    Always included: nodes marked ``tier_zero`` or ``crown_jewel``, nodes
    tagged ``tag_key`` (value empty, ``true``, ``1`` or ``yes``), the given
    ``ids`` and nodes of the given ``types``. With ``include_defaults``
    also admin-flagged nodes (``is_admin`` and similar attributes),
    secret stores (KMS keys, secrets, key vaults) and the data stores of
    :data:`~cloudg.graph.reachability.SENSITIVE_ASSET_TYPES`.
    """
    id_set = set(ids or ())
    type_set = _type_values(types or ())
    picked: dict[str, str] = {}
    for node in sorted(graph.nodes, key=str):
        cls = classify_target(
            graph,
            node,
            types=type_set,
            ids=id_set,
            tag_key=tag_key,
            include_defaults=include_defaults,
        )
        if cls is not None:
            picked[node] = cls
    return picked
