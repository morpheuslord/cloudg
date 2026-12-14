"""Keyed diff of two cloudg snapshots: what changed, and what it exposes.

A snapshot is the graph of one collection plus, when available, its
findings. :func:`diff_snapshots` compares two of them by stable keys, never
by graph node id: collectors give every asset a fresh random ``id`` on each
run, so the same bucket has a different node id in every snapshot.

- Assets are keyed by :func:`snapshot_key`: the ARN (cloud resource id) when
  the node has one, the node id for external placeholders (CIDRs, service
  tags, ARNs of resources outside the collection), and otherwise
  ``cloudg-asset:<provider>/<account>/<region>/<type>/<name>``.
- Edges are keyed by ``(source key, target key, edge_type)``.
- Reachability findings (``source_tool == "cloudg-reachability"``) are keyed
  by their id, a deterministic UUID5 of the rule and the asset key. Other
  findings are keyed by ``source_tool``, ``source_finding_id`` (the title
  when there is none) and the resource's key.

Internet exposure is recomputed on both graphs with
:class:`~cloudg.graph.reachability.ReachabilityAnalyzer` (on copies, so the
inputs are not modified). For every newly exposed asset the diff lists the
added or changed edges that lie on some exposure walk to it, which answers
"which rule change exposed this".

Snapshots load from a networkx graph, an
:class:`~cloudg.inventory.mapper_result.InventoryResult`, a
:class:`~cloudg.schema.models.ScanResult`, a file (GraphML, ``findings.json``,
``inventory-map.json``, ``inventory-graph.json``, ``inventory-<provider>.json``,
``raw-findings.json``) or an output directory holding any of them. JSON files
are read with or without ``schema_version``.

Why a keyed diff and not graph edit distance: the general algorithm is
exponential and meant for unlabeled graphs, while cloudg nodes already carry
identities that survive a re-collection, so set algebra on keys is O(V+E).
The report's shape (new and closed exposure, the rule change behind each) is
the cloud analogue of differential reachability and of drift detection:

- NetworkX ``graph_edit_distance``:
  https://networkx.org/documentation/latest/reference/algorithms/generated/networkx.algorithms.similarity.graph_edit_distance.html
- Batfish differential questions:
  https://batfish.readthedocs.io/en/latest/notebooks/differentialQuestions.html
- Cartography drift detection: https://docs.cartography.dev/usage/drift-detect.html
- Security Command Center closing remediated combinations:
  https://docs.cloud.google.com/security-command-center/docs/toxic-combinations-overview

This module only reads; nothing existing in cloudg calls it or changes
because of it.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Union

import networkx as nx
from pydantic import BaseModel, ValidationError

from cloudg.gate import SEVERITY_ORDER, parse_threshold
from cloudg.graph.builder import GraphBuilder
from cloudg.graph.ports import (
    FILTER_RULE_EDGES,
    MAX_PORT,
    PortRange,
    edge_port_ranges,
    is_egress,
    is_internet_source,
    port_in_ranges,
)
from cloudg.graph.reachability import (
    EXPECTED_EXPOSED_TYPES,
    NON_RESOURCE_TYPES,
    SENSITIVE_ASSET_TYPES,
    SENSITIVE_PORTS,
    ReachabilityAnalyzer,
    network_flow_graph,
)
from cloudg.schema.models import AssetType, CloudAsset, Finding, NetworkEdge, ScanResult, Severity
from cloudg.schema.versioning import OUTPUT_SCHEMA, SchemaVersion

__all__ = [
    "ASSET_FIELDS",
    "DIFF_SCHEMA",
    "EDGE_FIELDS",
    "REACHABILITY_TOOL",
    "Snapshot",
    "SnapshotDiff",
    "by_severity",
    "diff_snapshots",
    "load_snapshot",
    "snapshot_key",
]

logger = logging.getLogger(__name__)

#: Version stamp of the diff document (``SnapshotDiff.to_dict``)
DIFF_SCHEMA = SchemaVersion("1.0")

#: Node attributes compared for ``changed_assets``
ASSET_FIELDS = ("asset_type", "is_internet_exposed", "tags", "region")

#: Edge attributes compared for ``changed_edges``
EDGE_FIELDS = ("port_range", "protocol", "cidr", "direction", "relationship")

#: ``source_tool`` of the findings that are matched by id
REACHABILITY_TOOL = "cloudg-reachability"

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

EdgeKey = tuple[str, str, str]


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
# Keys
# ─────────────────────────────────────────────────────────────────────


def snapshot_key(graph: nx.DiGraph, node_id: str) -> str:
    """Key of a graph node that stays the same across collections.

    The ARN when the node has one (the same key as
    :func:`cloudg.graph.reachability.asset_key`). External placeholders and
    nodes without a name keep their node id, which is already stable for
    them. Any other asset without an ARN is keyed by provider, account,
    region, type and name, because its node id is random per collection.
    """
    data = graph.nodes.get(node_id, {})
    arn = data.get("arn")
    if arn:
        return str(arn)
    if _is_external(data) or not data.get("name"):
        return str(node_id)
    parts = (data.get(k) or "" for k in ("provider", "account_id", "region", "asset_type", "name"))
    return "cloudg-asset:" + "/".join(str(p) for p in parts)


def _is_external(data: Mapping[str, Any]) -> bool:
    return bool(data.get("is_external")) or data.get("asset_type") == "EXTERNAL"


@dataclass
class _Index:
    """A graph with its nodes and edges looked up by stable key."""

    graph: nx.DiGraph
    key_of: dict[Any, str]
    node_of: dict[str, Any]
    edges: dict[EdgeKey, dict[str, Any]]

    @classmethod
    def build(cls, graph: nx.DiGraph) -> "_Index":
        key_of = {n: snapshot_key(graph, n) for n in graph.nodes}
        node_of: dict[str, Any] = {}
        for node_id in sorted(key_of, key=str):
            node_of.setdefault(key_of[node_id], node_id)
        edges = {
            (key_of[u], key_of[v], str(d.get("edge_type", ""))): d
            for u, v, d in graph.edges(data=True)
        }
        return cls(graph, key_of, node_of, edges)

    def node(self, key: str) -> dict[str, Any]:
        return self.graph.nodes[self.node_of[key]]

    def asset_keys(self) -> set[str]:
        """Keys of the nodes that are assets (external placeholders left out)."""
        return {k for k, n in self.node_of.items() if not _is_external(self.graph.nodes[n])}

    def resource_key(self, resource_id: str) -> str:
        return self.key_of.get(resource_id, str(resource_id))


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


# ─────────────────────────────────────────────────────────────────────
# Attribute comparison
# ─────────────────────────────────────────────────────────────────────


def _normalise(name: str, value: Any) -> Any:
    """An attribute value in a form that compares equal across loaders."""
    if name == "tags":
        if isinstance(value, str):
            try:
                value = json.loads(value or "{}")
            except ValueError:
                return value
        return {str(k): str(v) for k, v in (value or {}).items()}
    if name == "is_internet_exposed":
        return str(value).lower() == "true" if isinstance(value, str) else bool(value)
    return "" if value is None else str(value)


def _changes(old: Mapping[str, Any], new: Mapping[str, Any], names: Iterable[str]) -> dict:
    """``{attr: {"old": ..., "new": ...}}`` for attributes present on both that differ."""
    out: dict[str, dict[str, Any]] = {}
    for name in names:
        if name not in old or name not in new:
            continue
        before, after = _normalise(name, old[name]), _normalise(name, new[name])
        if before != after:
            out[name] = {"old": before, "new": after}
    return out


def _asset_entry(index: _Index, key: str) -> dict[str, Any]:
    data = index.node(key)
    return {
        "key": key,
        "name": str(data.get("name", "")),
        "asset_type": str(data.get("asset_type", "")),
        "provider": str(data.get("provider", "")),
        "region": str(data.get("region", "")),
    }


def _edge_entry(key: EdgeKey, data: Mapping[str, Any]) -> dict[str, Any]:
    entry = {"source": key[0], "target": key[1], "edge_type": key[2]}
    entry.update({name: _normalise(name, data.get(name)) for name in EDGE_FIELDS})
    return entry


# ─────────────────────────────────────────────────────────────────────
# Port ranges
# ─────────────────────────────────────────────────────────────────────


def _merge_ranges(ranges: Iterable[PortRange]) -> list[PortRange]:
    merged: list[PortRange] = []
    for low, high in sorted(ranges):
        if merged and low <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(merged[-1][1], high))
        else:
            merged.append((low, high))
    return merged


def _subtract_ranges(ranges: Iterable[PortRange], minus: Iterable[PortRange]) -> list[PortRange]:
    """The ports in ``ranges`` that are not in ``minus``, as merged ranges."""
    out: list[PortRange] = []
    cut = _merge_ranges(minus)
    for low, high in _merge_ranges(ranges):
        start = low
        for c_low, c_high in cut:
            if c_high < start or c_low > high:
                continue
            if c_low > start:
                out.append((start, c_low - 1))
            start = c_high + 1
        if start <= high and start <= MAX_PORT:
            out.append((start, high))
    return out


def _format_ranges(ranges: Iterable[PortRange]) -> list[str]:
    return [str(lo) if lo == hi else f"{lo}-{hi}" for lo, hi in ranges]


def _widening(key: EdgeKey, old: Mapping[str, Any], new: Mapping[str, Any]) -> dict | None:
    """The widened-ports entry of a filter rule edge, or None when no port was added."""
    before = _merge_ranges(edge_port_ranges(old))
    after = _merge_ranges(edge_port_ranges(new))
    added = _subtract_ranges(after, before)
    if not added:
        return None
    entry = _edge_entry(key, new)
    entry.update(
        {
            "old_ports": _format_ranges(before),
            "new_ports": _format_ranges(after),
            "added_ports": _format_ranges(added),
            "severity": _widening_severity(new, added).value,
        }
    )
    return entry


def _widening_severity(data: Mapping[str, Any], added: list[PortRange]) -> Severity:
    if is_egress(data):
        return Severity.LOW
    if not is_internet_source(data.get("cidr")):
        return Severity.MEDIUM
    if any(port_in_ranges(port, added) for port in SENSITIVE_PORTS):
        return Severity.CRITICAL
    return Severity.HIGH


# ─────────────────────────────────────────────────────────────────────
# Exposure
# ─────────────────────────────────────────────────────────────────────


@dataclass
class _Exposure:
    """Internet exposure of one graph, computed on a copy."""

    analyzer: ReachabilityAnalyzer
    flow: nx.DiGraph
    exposed: set[Any]
    reached: set[Any]

    @classmethod
    def of(cls, graph: nx.DiGraph) -> "_Exposure":
        analyzer = ReachabilityAnalyzer(graph.copy())
        exposed = analyzer.find_internet_exposed()
        reached = exposed | analyzer.internet_entry_points()
        return cls(analyzer, network_flow_graph(graph), exposed, reached)

    def exposed_keys(self, index: _Index) -> set[str]:
        return {
            index.key_of[n] for n in self.exposed if not _is_external(index.graph.nodes.get(n, {}))
        }

    def walk_edges(self, index: _Index, node_id: Any) -> set[EdgeKey]:
        """Keys of the graph edges on some exposure walk from the internet to ``node_id``."""
        on_walk = (nx.ancestors(self.flow, node_id) | {node_id}) & self.reached
        keys: set[EdgeKey] = set()
        for node in on_walk:
            for nxt, data, walked_back in self.analyzer.flow_hops(node):
                if nxt in on_walk:
                    src, dst = (nxt, node) if walked_back else (node, nxt)
                    keys.add((index.key_of[src], index.key_of[dst], str(data.get("edge_type", ""))))
        return keys


def _exposure_severity(asset_type: str) -> Severity:
    try:
        kind = AssetType(asset_type)
    except ValueError:
        return Severity.MEDIUM
    if kind in SENSITIVE_ASSET_TYPES:
        return Severity.CRITICAL
    if kind in EXPECTED_EXPOSED_TYPES | NON_RESOURCE_TYPES:
        return Severity.LOW
    return Severity.HIGH


# ─────────────────────────────────────────────────────────────────────
# Findings
# ─────────────────────────────────────────────────────────────────────


def _finding_key(finding: Finding, index: _Index) -> str:
    if finding.source_tool == REACHABILITY_TOOL:
        return f"id:{finding.id}"
    resource = finding.resource_arn or index.resource_key(finding.resource_id)
    rule = finding.source_finding_id or finding.title
    return f"{finding.source_tool}|{rule}|{resource}"


def _finding_index(findings: list[Finding], index: _Index) -> dict[str, Finding]:
    out: dict[str, Finding] = {}
    for finding in findings:
        out.setdefault(_finding_key(finding, index), finding)
    return out


def _finding_entry(key: str, finding: Finding, index: _Index) -> dict[str, Any]:
    return {
        "key": key,
        "id": finding.id,
        "title": finding.title,
        "severity": finding.severity.value,
        "source_tool": finding.source_tool,
        "source_finding_id": finding.source_finding_id or "",
        "resource": finding.resource_arn or index.resource_key(finding.resource_id),
        "suppressed": finding.is_suppressed,
    }


# ─────────────────────────────────────────────────────────────────────
# Result
# ─────────────────────────────────────────────────────────────────────


def _rank(severity: Severity | str) -> int:
    return SEVERITY_ORDER.index(Severity(str(getattr(severity, "value", severity)).upper()))


def by_severity(items: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Diff entries with a ``severity``, most severe first, then by key."""
    return sorted(items, key=lambda i: (-_rank(i["severity"]), str(i.get("key", ""))))


def _sorted_keys(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: _sorted_keys(value[k]) for k in sorted(value)}
    if isinstance(value, list):
        return [_sorted_keys(v) for v in value]
    return value


@dataclass
class SnapshotDiff:
    """What changed between two snapshots, keyed by stable keys.

    Every list is sorted by key. Entries are plain dicts so that
    :meth:`to_dict` is the JSON document as is.
    """

    old_source: str = ""
    new_source: str = ""
    added_assets: list[dict[str, Any]] = field(default_factory=list)
    removed_assets: list[dict[str, Any]] = field(default_factory=list)
    changed_assets: list[dict[str, Any]] = field(default_factory=list)
    added_edges: list[dict[str, Any]] = field(default_factory=list)
    removed_edges: list[dict[str, Any]] = field(default_factory=list)
    changed_edges: list[dict[str, Any]] = field(default_factory=list)
    widened_ports: list[dict[str, Any]] = field(default_factory=list)
    newly_exposed: list[dict[str, Any]] = field(default_factory=list)
    no_longer_exposed: list[dict[str, Any]] = field(default_factory=list)
    new_findings: list[dict[str, Any]] = field(default_factory=list)
    resolved_findings: list[dict[str, Any]] = field(default_factory=list)
    findings_compared: bool = False

    @property
    def summary(self) -> dict[str, int]:
        """Number of entries in each list, in display order."""
        names = (
            "added_assets",
            "removed_assets",
            "changed_assets",
            "added_edges",
            "removed_edges",
            "changed_edges",
            "widened_ports",
            "newly_exposed",
            "no_longer_exposed",
            "new_findings",
            "resolved_findings",
        )
        return {name: len(getattr(self, name)) for name in names}

    def regressions(self, threshold: Severity | str = Severity.INFO) -> list[dict[str, Any]]:
        """Newly exposed assets, widened ports and new unsuppressed findings
        at ``threshold`` or above (a severity name, or ``never`` for none)."""
        limit = parse_threshold(threshold.value if isinstance(threshold, Severity) else threshold)
        if limit is None:
            return []
        candidates = [
            *self.newly_exposed,
            *self.widened_ports,
            *(f for f in self.new_findings if not f.get("suppressed")),
        ]
        return [item for item in candidates if _rank(item["severity"]) >= _rank(limit)]

    def has_regressions(self, threshold: Severity | str = Severity.INFO) -> bool:
        """Whether :meth:`regressions` finds anything at ``threshold`` or above."""
        return bool(self.regressions(threshold))

    def to_dict(self) -> dict[str, Any]:
        """The diff document: ``schema_version`` first, then the keys sorted."""
        body = {
            "sources": {"old": self.old_source, "new": self.new_source},
            "summary": self.summary,
            "findings_compared": self.findings_compared,
            **{name: getattr(self, name) for name in self.summary},
        }
        return DIFF_SCHEMA.stamp(_sorted_keys(body))

    def to_json(self, indent: int | None = 2) -> str:
        """:meth:`to_dict` as JSON text."""
        return json.dumps(self.to_dict(), indent=indent, default=str)

    def to_markdown(self, top: int = 10) -> str:
        """A short Markdown summary: counts, then the first ``top`` regressions."""
        lines = ["## cloudg snapshot diff", ""]
        lines += [f"Old: `{self.old_source}`  ", f"New: `{self.new_source}`", ""]
        lines += ["| Change | Count |", "|---|---:|"]
        lines += [f"| {name.replace('_', ' ')} | {count} |" for name, count in self.summary.items()]
        sections = (
            ("Newly exposed", self.newly_exposed, _exposed_line),
            ("Widened ports", self.widened_ports, _widened_line),
            ("New findings", self.new_findings, _finding_line),
        )
        for title, items, render in sections:
            lines += _markdown_section(title, by_severity(items)[:top], render)
        if not self.findings_compared:
            lines += ["", "_Findings were not compared: one side has none._"]
        return "\n".join(lines) + "\n"


def _markdown_section(title: str, items: list[dict[str, Any]], render: Any) -> list[str]:
    if not items:
        return []
    return ["", f"### {title}", "", *(f"- {render(item)}" for item in items)]


def _md(text: Any) -> str:
    return str(text).replace("|", "\\|").replace("`", "'")


def _exposed_line(item: dict[str, Any]) -> str:
    causes = len(item.get("cause_edges", []))
    subject = f"{_md(item['asset_type'])} `{_md(item['key'])}`"
    return f"**{item['severity']}** {subject}, cause edges: {causes}"


def _widened_line(item: dict[str, Any]) -> str:
    ports = ", ".join(item["added_ports"])
    return f"**{item['severity']}** `{_md(item['source'])}` -> `{_md(item['target'])}`: +{ports}"


def _finding_line(item: dict[str, Any]) -> str:
    return f"**{item['severity']}** {_md(item['title'])} (`{_md(item['resource'])}`)"


# ─────────────────────────────────────────────────────────────────────
# Diff
# ─────────────────────────────────────────────────────────────────────


def diff_snapshots(old: SnapshotInput, new: SnapshotInput) -> SnapshotDiff:
    """Compare two snapshots (see :func:`load_snapshot` for what each may be)."""
    old_snap, new_snap = load_snapshot(old), load_snapshot(new)
    before, after = _Index.build(old_snap.graph), _Index.build(new_snap.graph)
    result = SnapshotDiff(old_source=old_snap.source, new_source=new_snap.source)
    _diff_assets(result, before, after)
    _diff_edges(result, before, after)
    _diff_exposure(result, before, after)
    _diff_findings(result, old_snap, new_snap, (before, after))
    return result


def _diff_assets(result: SnapshotDiff, before: _Index, after: _Index) -> None:
    old_keys, new_keys = before.asset_keys(), after.asset_keys()
    result.added_assets = [_asset_entry(after, k) for k in sorted(new_keys - old_keys)]
    result.removed_assets = [_asset_entry(before, k) for k in sorted(old_keys - new_keys)]
    for key in sorted(old_keys & new_keys):
        changes = _changes(before.node(key), after.node(key), ASSET_FIELDS)
        if changes:
            result.changed_assets.append({**_asset_entry(after, key), "changes": changes})


def _diff_edges(result: SnapshotDiff, before: _Index, after: _Index) -> None:
    old_keys, new_keys = set(before.edges), set(after.edges)
    result.added_edges = [_edge_entry(k, after.edges[k]) for k in sorted(new_keys - old_keys)]
    result.removed_edges = [_edge_entry(k, before.edges[k]) for k in sorted(old_keys - new_keys)]
    for key in sorted(old_keys & new_keys):
        old_data, new_data = before.edges[key], after.edges[key]
        changes = _changes(old_data, new_data, EDGE_FIELDS)
        if changes:
            result.changed_edges.append({**_edge_entry(key, new_data), "changes": changes})
        if key[2] in FILTER_RULE_EDGES:
            widened = _widening(key, old_data, new_data)
            if widened:
                result.widened_ports.append(widened)


def _diff_exposure(result: SnapshotDiff, before: _Index, after: _Index) -> None:
    old_exposure, new_exposure = _Exposure.of(before.graph), _Exposure.of(after.graph)
    old_keys, new_keys = old_exposure.exposed_keys(before), new_exposure.exposed_keys(after)
    changed = {_entry_key(e): "added" for e in result.added_edges}
    changed.update({_entry_key(e): "changed" for e in result.changed_edges})
    for key in sorted(new_keys - old_keys):
        entry = _asset_entry(after, key)
        causes = new_exposure.walk_edges(after, after.node_of[key]) & changed.keys()
        entry["severity"] = _exposure_severity(entry["asset_type"]).value
        entry["new_asset"] = key not in before.node_of
        entry["cause_edges"] = [
            {**_edge_entry(k, after.edges[k]), "change": changed[k]} for k in sorted(causes)
        ]
        result.newly_exposed.append(entry)
    result.no_longer_exposed = [
        _asset_entry(after if k in after.node_of else before, k)
        for k in sorted(old_keys - new_keys)
    ]


def _entry_key(entry: Mapping[str, Any]) -> EdgeKey:
    return (entry["source"], entry["target"], entry["edge_type"])


def _diff_findings(
    result: SnapshotDiff, old: Snapshot, new: Snapshot, indexes: tuple[_Index, _Index]
) -> None:
    if old.findings is None or new.findings is None:
        return
    result.findings_compared = True
    before, after = (
        _finding_index(old.findings, indexes[0]),
        _finding_index(new.findings, indexes[1]),
    )
    result.new_findings = [
        _finding_entry(k, after[k], indexes[1]) for k in sorted(after.keys() - before.keys())
    ]
    result.resolved_findings = [
        _finding_entry(k, before[k], indexes[0]) for k in sorted(before.keys() - after.keys())
    ]
