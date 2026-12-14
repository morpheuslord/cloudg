"""Loading cloudg snapshots for :mod:`cloudg.graph.diff`.

Private: import :class:`Snapshot` and :func:`load_snapshot` from
:mod:`cloudg.graph.diff`, which re-exports them. This module turns every
input the diff accepts (a graph, an ``InventoryResult`` or ``ScanResult``,
a GraphML or JSON file, an output directory) into one :class:`Snapshot`, so
the comparison in :mod:`cloudg.graph.diff` only ever sees graphs and
findings. JSON files are read with or without ``schema_version``.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Union

import networkx as nx
from pydantic import BaseModel, ValidationError

from cloudg.graph.builder import GraphBuilder
from cloudg.schema.models import CloudAsset, Finding, NetworkEdge, ScanResult
from cloudg.schema.versioning import OUTPUT_SCHEMA

# Logged under the public module's name, where these warnings came from
# before the loader moved here
logger = logging.getLogger("cloudg.graph.diff")

#: Edge attributes compared for ``changed_edges`` (and read from the links
#: of a D3 export, so a loaded graph carries every compared field)
EDGE_FIELDS = ("port_range", "protocol", "cidr", "direction", "relationship")

# Files tried, in order, for the graph of an output directory once
# findings.json gave none
_DIR_GRAPH_FILES = (
    "inventory-map.json",
    "inventory-map.graphml",
    "topology.graphml",
    "inventory-graph.json",
)
# Files written by `cloudg collect`, merged when nothing else is there
_COLLECT_FILES = ("inventory-aws.json", "inventory-azure.json", "inventory-gcp.json")
_FINDINGS_FILES = ("findings.json", "raw-findings.json")


@dataclass
class Snapshot:
    """One side of a diff: a graph and, when known, its findings.

    ``findings`` is None when the source holds no findings (a GraphML file,
    an inventory map); findings are then not compared.
    """

    graph: nx.DiGraph
    findings: list[Finding] | None = None
    source: str = "<graph>"


SnapshotInput = Union[Snapshot, nx.Graph, ScanResult, str, Path, Any]


# ─────────────────────────────────────────────────────────────────────
# Loading
# ─────────────────────────────────────────────────────────────────────


def load_snapshot(source: SnapshotInput) -> Snapshot:
    """A :class:`Snapshot` from any supported input.

    Args:
        source: a :class:`Snapshot`; a networkx graph; an object with
            ``assets`` and ``edges`` lists (``InventoryResult``,
            ``ScanResult``, whose ``findings`` are kept); or a path to a file
            or an output directory. A directory gives its findings from
            ``findings.json`` (else ``raw-findings.json``) and its graph from
            ``findings.json`` when that holds assets, else from the first of
            ``inventory-map.json``, ``inventory-map.graphml``,
            ``topology.graphml``, ``inventory-graph.json``, else from the
            ``inventory-<provider>.json`` files merged.

    Raises:
        TypeError: ``source`` is none of these.
        ValueError: a JSON file holds neither a graph nor findings.
        OSError: a file cannot be read.
    """
    if isinstance(source, Snapshot):
        return source
    if isinstance(source, nx.Graph):
        return Snapshot(source)
    if isinstance(source, (str, Path)):
        return _load_path(Path(source))
    if hasattr(source, "assets") and hasattr(source, "edges"):
        return _from_models(source)
    raise TypeError(f"cannot load a snapshot from {type(source).__name__}")


def _from_models(source: Any) -> Snapshot:
    graph = GraphBuilder(max_nodes_warn=0).build(list(source.assets), list(source.edges))
    findings = getattr(source, "findings", None)
    label = f"<{type(source).__name__}>"
    return Snapshot(graph, list(findings) if findings is not None else None, label)


def _load_path(path: Path) -> Snapshot:
    if path.is_dir():
        return _load_dir(path)
    if path.suffix.lower() == ".graphml":
        return Snapshot(nx.read_graphml(str(path)), None, str(path))
    with open(path, encoding="utf-8") as fh:
        data = OUTPUT_SCHEMA.read(json.load(fh), path)
    return _snapshot_from_json(data, str(path))


def _load_dir(path: Path) -> Snapshot:
    base = _first_existing(path, _FINDINGS_FILES)
    if base is not None and base.graph.number_of_nodes():
        return base
    graph_snap = _first_existing(path, _DIR_GRAPH_FILES) or _merged_collect_files(path)
    if base is None:
        return graph_snap or Snapshot(nx.DiGraph(), None, str(path))
    if graph_snap is None:
        return base
    return Snapshot(graph_snap.graph, base.findings, f"{graph_snap.source} + {base.source}")


def _first_existing(path: Path, names: Iterable[str]) -> Snapshot | None:
    for name in names:
        candidate = path / name
        if candidate.is_file():
            return _load_path(candidate)
    return None


def _merged_collect_files(path: Path) -> Snapshot | None:
    files = [path / n for n in _COLLECT_FILES if (path / n).is_file()]
    if not files:
        return None
    assets: list[Any] = []
    edges: list[Any] = []
    for file in files:
        with open(file, encoding="utf-8") as fh:
            data = OUTPUT_SCHEMA.read(json.load(fh), file)
        if isinstance(data, dict):
            assets.extend(data.get("assets") or [])
            edges.extend(data.get("edges") or [])
    graph = _graph_from_models(assets, edges)
    return Snapshot(graph, None, " + ".join(str(f) for f in files))


def _snapshot_from_json(data: Any, source: str) -> Snapshot:
    if isinstance(data, list):
        return Snapshot(nx.DiGraph(), _validate(Finding, data), source)
    if not isinstance(data, dict):
        raise ValueError(f"{source}: expected a JSON object or list, got {type(data).__name__}")
    findings = _validate(Finding, data["findings"]) if "findings" in data else None
    graph = _graph_from_document(data)
    if findings is None and not any(k in data for k in ("assets", "edges", "nodes", "graph")):
        raise ValueError(f"{source}: holds neither a graph nor findings")
    return Snapshot(graph, findings, source)


def _graph_from_document(data: dict[str, Any]) -> nx.DiGraph:
    """The graph of a findings.json, inventory map, collect file or D3 export."""
    if "edges" in data:
        return _graph_from_models(data.get("assets") or [], data.get("edges") or [])
    d3 = data.get("graph") if isinstance(data.get("graph"), dict) else data
    if d3.get("nodes"):
        return _graph_from_d3(d3)
    return _graph_from_models(data.get("assets") or [], [])


def _validate(model: type[BaseModel], raw: Iterable[Any]) -> list[Any]:
    """``raw`` items validated as ``model``; invalid ones are skipped and counted."""
    items: list[Any] = []
    skipped = 0
    for item in raw:
        if isinstance(item, dict):
            item = {k: v for k, v in item.items() if k != "display_id"}
        try:
            items.append(model.model_validate(item))
        except ValidationError:
            skipped += 1
    if skipped:
        logger.warning("Skipped %d %s entries this cloudg cannot read", skipped, model.__name__)
    return items


def _graph_from_models(assets: list[Any], edges: list[Any]) -> nx.DiGraph:
    return GraphBuilder(max_nodes_warn=0).build(
        _validate(CloudAsset, assets), _validate(NetworkEdge, edges)
    )


def _graph_from_d3(doc: Mapping[str, Any]) -> nx.DiGraph:
    """A graph from ``GraphBuilder.to_d3_json()`` output (inventory-graph.json)."""
    graph = nx.DiGraph()
    for node in doc.get("nodes") or []:
        if isinstance(node, dict) and "id" in node:
            graph.add_node(str(node["id"]), **_d3_node_attrs(node))
    for link in doc.get("links") or []:
        if isinstance(link, dict) and "source" in link and "target" in link:
            graph.add_edge(str(link["source"]), str(link["target"]), **_d3_link_attrs(link))
    return graph


def _d3_node_attrs(node: Mapping[str, Any]) -> dict[str, Any]:
    attrs = {
        "name": node.get("name") or str(node["id"]),
        "asset_type": node.get("type") or "",
        "provider": node.get("provider") or "",
        "region": node.get("region") or "",
        "arn": node.get("arn") or "",
        "account_id": node.get("account_id") or "",
        "is_internet_exposed": bool(node.get("is_internet_exposed")),
    }
    if node.get("is_external"):
        attrs["is_external"] = True
    return attrs


def _d3_link_attrs(link: Mapping[str, Any]) -> dict[str, Any]:
    attrs = {key: link.get(key) or "" for key in (*EDGE_FIELDS, "description")}
    attrs["edge_type"] = link.get("type") or ""
    return attrs
