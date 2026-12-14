"""Reading the inventory that `cloudg paths` analyses.

Private: import :class:`LoadedInventory` and :func:`load_inventory` from
:mod:`cloudg.cli_paths`, which re-exports them. The analyses need the
assets and edges as models (the identity layer reads them) and the graph
whose node ids are those asset ids, so both are read from the same file of
an output directory, in the order :func:`cloudg.graph.diff.load_snapshot`
reads the graph.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import networkx as nx

from cloudg.schema.models import CloudAsset, NetworkEdge
from cloudg.schema.versioning import OUTPUT_SCHEMA

# Logged under the command module's name, where these warnings came from
# before the reader moved here
logger = logging.getLogger("cloudg.cli_paths")

# Files tried, in order, for the assets and edges of an output directory:
# the same order cloudg.graph.diff.load_snapshot reads the graph in
_MODEL_FILES = ("findings.json", "inventory-map.json")
_COLLECT_FILES = ("inventory-aws.json", "inventory-azure.json", "inventory-gcp.json")


@dataclass
class LoadedInventory:
    """Assets, edges and the inventory graph read from one input."""

    assets: list[CloudAsset]
    edges: list[NetworkEdge]
    graph: nx.DiGraph
    source: str


def _read_json(path: Path) -> Any:
    with open(path, encoding="utf-8") as fh:
        return OUTPUT_SCHEMA.read(json.load(fh), path)


def _models(raw: Iterable[Any], model: type, drop: tuple[str, ...] = ()) -> list[Any]:
    """``raw`` validated as ``model``; unreadable entries are skipped and counted."""
    from pydantic import ValidationError

    out: list[Any] = []
    skipped = 0
    for item in raw:
        if isinstance(item, dict):
            item = {k: v for k, v in item.items() if k not in drop}
        try:
            out.append(model.model_validate(item))
        except ValidationError:
            skipped += 1
    if skipped:
        logger.warning("Skipped %d %s entries this cloudg cannot read", skipped, model.__name__)
    return out


def _models_of(data: Any) -> tuple[list[CloudAsset], list[NetworkEdge]] | None:
    """Assets and edges of a findings.json, inventory map or collect file."""
    if not isinstance(data, dict) or not data.get("assets"):
        return None
    assets = _models(data.get("assets") or [], CloudAsset, ("display_id",))
    edges = _models(data.get("edges") or [], NetworkEdge)
    return assets, edges


def _models_in_dir(path: Path) -> tuple[list[CloudAsset], list[NetworkEdge], list[Path]] | None:
    for name in _MODEL_FILES:
        candidate = path / name
        if candidate.is_file():
            found = _models_of(_read_json(candidate))
            if found is not None:
                return found[0], found[1], [candidate]
    assets: list[CloudAsset] = []
    edges: list[NetworkEdge] = []
    files = [path / n for n in _COLLECT_FILES if (path / n).is_file()]
    for file in files:
        found = _models_of(_read_json(file))
        if found is not None:
            assets += found[0]
            edges += found[1]
    return (assets, edges, files) if assets else None


def load_inventory(source: str | Path) -> LoadedInventory:
    """Assets, edges and graph of an output directory or inventory file.

    A directory gives its models from ``findings.json`` when that holds
    assets, else ``inventory-map.json``, else the ``inventory-<provider>.json``
    files of `cloudg collect` merged. The graph is read with
    :func:`cloudg.graph.diff.load_snapshot` from the same file, so node ids
    are the asset ids the identity layer uses.

    Raises:
        ValueError: the input holds no assets.
        OSError: a file cannot be read.
    """
    from cloudg.graph.diff import load_snapshot

    path = Path(source)
    if path.is_dir():
        found = _models_in_dir(path)
    else:
        models = _models_of(_read_json(path))
        found = (models[0], models[1], [path]) if models else None
    if found is None:
        raise ValueError(f"{path}: no assets found (expected a cloudg run or map output)")
    assets, edges, files = found
    if len(files) == 1:
        graph = load_snapshot(files[0]).graph
    else:
        graph = load_snapshot(path).graph
    return LoadedInventory(assets, edges, graph, " + ".join(str(f) for f in files))
