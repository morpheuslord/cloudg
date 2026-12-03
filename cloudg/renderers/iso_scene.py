"""The 3D scene behind the report's isometric map.

The report draws the estate as a bench of machined parts: one base plate per
provider, a raised platform per account and region, a slab per network, a
tile per subnet and a small solid per asset. Identity and governance assets
sit on a control deck held above the plate on posts, so height means
something: the network plane at the bottom, the control plane above it, and
finding beacons above the assets they affect.

Everything that needs care is decided here, in world units, so it can be
tested without a browser: the packing, the height of every part and the
route of every trace line. The page only projects the scene for the chosen
camera, paints it back to front and animates it.

Trace lines are routed orthogonally in 3D. Each one leaves its source from
its own port on the asset's top face, rises to its own lane, runs along x and
then y (or y and then x) and drops onto its own port on the target. Lanes are
assigned so that no two horizontal runs share a line in space, and no two
lines share a port, which is what keeps every trace followable from end to
end however dense the map gets.

The tables that say what each asset and edge looks like are in
:mod:`cloudg.renderers.iso_catalog`; packing and lane routing are in
:mod:`cloudg.renderers.iso_layout`. This module ties them together.
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any, Iterable

from cloudg.renderers.iso_catalog import FAMILY_LIFT, SHAPES, category_of, edge_family
from cloudg.renderers.iso_layout import (
    BASE_H,
    CELL,
    DECK_H,
    GAP,
    LANE_CLEAR,
    NETWORK_H,
    REGION_H,
    SUBNET_H,
    Box,
    Router,
)
from cloudg.schema.models import CloudAsset, NetworkEdge, ScanResult, Severity

__all__ = ["MAX_SCENE_ASSETS", "build_scene", "category_of", "edge_family"]

#: Above this many assets the page offers the 2D map instead of drawing 3D
MAX_SCENE_ASSETS = 2500

_SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
_NETWORK_TYPES = {"VPC", "VNET"}
_SUBNET_TYPES = {"SUBNET"}
_PLATFORM_HEIGHTS = {"provider": BASE_H, "region": REGION_H, "network": NETWORK_H, "deck": DECK_H}
_PROVIDER_ORDER = {"AWS": 0, "AZURE": 1, "GCP": 2}
_DECK_GAP = 22.0  # how far behind its base plate a provider's deck is drawn

# A trace waiting for its route: source node, target node, its record, whether it uses the deck
_Pending = tuple[dict[str, Any], dict[str, Any], dict[str, Any], bool]


# ---------------------------------------------------------------------------
# Reading the scan
# ---------------------------------------------------------------------------


def _severity_counts(findings: Iterable[Any]) -> dict[str, dict[str, int]]:
    counts: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    for finding in findings:
        sev = finding.severity.value if isinstance(finding.severity, Severity) else finding.severity
        for key in {finding.resource_id, finding.resource_arn}:
            if key:
                counts[key][str(sev)] += 1
    return counts


def _network_keys(assets: list[CloudAsset]) -> dict[str, str]:
    """Every name a network or subnet goes by (id, ARN, name, VPC or subnet id) -> its id."""
    by_name: dict[str, str] = {}
    for asset in assets:
        if asset.asset_type.value not in _NETWORK_TYPES | _SUBNET_TYPES:
            continue
        keys = (asset.id, asset.arn, asset.name, asset.metadata.get("vpc_id"))
        for key in (*keys, asset.metadata.get("subnet_id")):
            if key:
                by_name.setdefault(str(key), asset.id)
    return by_name


def _metadata_parent(asset: CloudAsset, by_name: dict[str, str]) -> str | None:
    """The network or subnet an asset names in its metadata, subnet first."""
    for key in ("subnet_id", "vpc_id"):
        ref = asset.metadata.get(key)
        holder = by_name.get(str(ref)) if ref else None
        if holder is not None and holder != asset.id:
            return holder
    return None


def _containment(
    assets: list[CloudAsset], edges: list[dict[str, Any]], by_id: dict[str, CloudAsset]
) -> dict[str, str]:
    """child asset id -> its network or subnet asset id.

    A CONTAINS edge from a network or subnet wins; failing that, the
    asset's own subnet_id or vpc_id metadata decides.
    """
    parent: dict[str, str] = {}
    for edge in edges:
        if edge["type"] != "CONTAINS":
            continue
        src, dst = by_id.get(edge["source"]), by_id.get(edge["target"])
        if src and dst and src.asset_type.value in _NETWORK_TYPES | _SUBNET_TYPES:
            parent.setdefault(dst.id, src.id)
    by_name = _network_keys(assets)
    for asset in assets:
        holder = None if asset.id in parent else _metadata_parent(asset, by_name)
        if holder is not None:
            parent[asset.id] = holder
    return parent


def _ancestors(asset_id: str, parent: dict[str, str]) -> list[str]:
    chain, seen = [], set()
    while asset_id in parent and asset_id not in seen:
        seen.add(asset_id)
        asset_id = parent[asset_id]
        chain.append(asset_id)
    return chain


def _link_edge(link: dict[str, Any]) -> dict[str, Any]:
    """One link of the graph export as a plain edge dict."""
    return {
        "source": str(link.get("source")),
        "target": str(link.get("target")),
        "type": str(link.get("type") or "REFERENCES"),
        "relationship": link.get("relationship") or None,
        "port_range": link.get("port_range"),
        "protocol": link.get("protocol"),
        "description": link.get("description") or "",
    }


def _normalise_edges(
    graph: dict[str, Any] | None, edges: list[NetworkEdge]
) -> list[dict[str, Any]]:
    """Edges as plain dicts, from the graph export when there is one."""
    links = (graph or {}).get("links")
    if links:
        # Finding and framework links (a relation but no type) are only for the 2D map
        return [_link_edge(link) for link in links if "type" in link or "relation" not in link]
    return [
        {
            "source": edge.source_id,
            "target": edge.target_id,
            "type": edge.edge_type.value,
            "relationship": edge.relationship,
            "port_range": edge.port_range,
            "protocol": edge.protocol,
            "description": edge.description or "",
        }
        for edge in edges
    ]


def _is_internet(node_id: str) -> bool:
    return node_id in ("0.0.0.0/0", "::/0", "internet", "INTERNET") or node_id.endswith("/0")


def _container_kind(asset: CloudAsset) -> str | None:
    """ "network" or "subnet" for assets drawn as platforms, None for the rest."""
    if asset.asset_type.value in _NETWORK_TYPES:
        return "network"
    if asset.asset_type.value in _SUBNET_TYPES:
        return "subnet"
    return None


def _r(value: float) -> float:
    return round(value, 2)


# ---------------------------------------------------------------------------
# Building the scene
# ---------------------------------------------------------------------------


class _SceneBuilder:
    """Builds one scene in four passes: the container tree, packing, parts, traces.

    Each pass reads what the one before it left on the instance, so
    :meth:`build` is the only method meant to be called from outside.
    """

    def __init__(self, scan: ScanResult, graph: dict[str, Any] | None) -> None:
        self.assets = list(scan.assets)
        self.by_id = {a.id: a for a in self.assets}
        self.alias: dict[str, str] = {}
        for asset in self.assets:
            self.alias[asset.id] = asset.id
            if asset.arn:
                self.alias.setdefault(asset.arn, asset.id)
        self.edges = _normalise_edges(graph, list(scan.edges))
        self.findings = _severity_counts(scan.findings)
        self.parent = _containment(self.assets, self.edges, self.by_id)
        # The container tree
        self.providers: dict[str, Box] = {}
        self.regions: dict[tuple[str, str, str], Box] = {}
        self.containers: dict[str, Box] = {}
        self.decks: dict[str, Box] = {}
        self.deck_nodes: set[str] = set()
        # What the page draws
        self.platforms: list[dict[str, Any]] = []
        self.nodes: list[dict[str, Any]] = []
        self.externals: list[dict[str, Any]] = []
        self.traces: list[dict[str, Any]] = []
        self.node_by_id: dict[str, dict[str, Any]] = {}
        self.router = Router()

    def build(self) -> dict[str, Any]:
        """The finished scene dict."""
        self._add_containers()
        self._add_assets()
        provider_order = self._size_and_place()
        for name in provider_order:
            self._emit_platform(self.providers[name], 0.0, name, 0, None)
            if self.decks[name].children:
                self._emit_platform(self.decks[name], 0.0, name, 1, None)
        ground_top = max(
            (n["z"] + n["h"] for n in self.nodes if n["id"] not in self.deck_nodes),
            default=BASE_H,
        )
        self._add_externals()
        deck_top = self._route_traces(self._pending_traces(), ground_top)
        return self._result(ground_top, deck_top)

    # ── The container tree ──

    def _provider_box(self, name: str) -> Box:
        if name not in self.providers:
            self.providers[name] = Box(f"p:{name}", "provider", name)
            self.decks[name] = Box(f"d:{name}", "deck", f"{name} control plane")
        return self.providers[name]

    def _region_box(self, asset: CloudAsset) -> Box:
        prov = asset.provider.value
        key = (prov, asset.account_id or "", asset.region or "global")
        if key not in self.regions:
            label = " · ".join(p for p in (asset.account_id, asset.region) if p) or prov
            self.regions[key] = Box(f"r:{'/'.join(key)}", "region", label)
            self._provider_box(prov).children.append(self.regions[key])
        return self.regions[key]

    def _add_containers(self) -> None:
        """Networks and subnets first, so assets can land in them."""
        ordered = sorted(
            self.assets, key=lambda a: (a.asset_type.value not in _NETWORK_TYPES, a.name)
        )
        for asset in ordered:
            kind = _container_kind(asset)
            if kind:
                self.containers[asset.id] = Box(f"c:{asset.id}", kind, asset.name, asset=asset)
        for cid, box in self.containers.items():
            holder = self.parent.get(cid)
            if holder in self.containers and holder != cid:
                self.containers[holder].children.append(box)
            else:
                self._region_box(box.asset).children.append(box)  # type: ignore[arg-type]

    def _add_assets(self) -> None:
        """Every other asset goes into its network, onto the deck or onto its region."""
        for asset in sorted(self.assets, key=lambda a: (a.asset_type.value, a.name, a.id)):
            if asset.id in self.containers:
                continue
            category = category_of(asset.asset_type.value)
            shape, w, d, h, plane = SHAPES[category]
            box = Box(f"a:{asset.id}", "asset", asset.name, asset=asset)
            box.meta.update(category=category, shape=shape, fw=w, fd=d, h=h)
            ancestors = _ancestors(asset.id, self.parent)
            holder = next((c for c in ancestors if c in self.containers), None)
            if holder:
                self.containers[holder].children.append(box)
            elif plane == "deck" or (asset.region or "global") == "global":
                self._provider_box(asset.provider.value)
                self.decks[asset.provider.value].children.append(box)
                self.deck_nodes.add(asset.id)
            else:
                self._region_box(asset).children.append(box)

    # ── Packing ──

    def _size_and_place(self) -> list[str]:
        """Pack each provider's plate and deck side by side; returns the provider order."""
        cursor_x = 0.0
        provider_order = sorted(self.providers, key=lambda p: _PROVIDER_ORDER.get(p, 3))
        for name in provider_order:
            base, deck = self.providers[name], self.decks[name]
            base.size()
            if deck.children:
                deck.size()
            base.w = max(base.w, deck.w if deck.children else 0.0)
            base.place(cursor_x, 0.0)
            if deck.children:
                deck.place(cursor_x, -(deck.d + _DECK_GAP))
            cursor_x += base.w + GAP * 5
        return provider_order

    # ── Parts ──

    def _emit_platform(
        self, box: Box, z: float, provider: str, depth: int, parent_key: str | None
    ) -> None:
        height = _PLATFORM_HEIGHTS.get(box.kind, SUBNET_H)
        self.platforms.append(
            {
                "id": box.key,
                "kind": box.kind,
                "label": box.label,
                "provider": provider,
                "asset_id": box.asset.id if box.asset else None,
                "parent": parent_key,
                "x": _r(box.x),
                "y": _r(box.y),
                "w": _r(box.w),
                "d": _r(box.d),
                "z": _r(z),
                "h": height,
                "level": depth,
            }
        )
        top = z + height
        for child in box.children:
            if child.kind == "asset":
                self._emit_asset(child, top, provider, box.key)
            else:
                self._emit_platform(child, top, provider, depth + 1, box.key)

    def _severity(self, asset: CloudAsset) -> tuple[dict[str, int], str | None]:
        """An asset's non-zero finding counts by severity, and its worst severity."""
        sev = self.findings.get(asset.id) or self.findings.get(asset.arn or "") or {}
        worst = next((s for s in _SEVERITY_ORDER if sev.get(s)), None)
        return {k: v for k, v in sev.items() if v}, worst

    def _emit_asset(self, box: Box, z: float, provider: str, parent_key: str) -> None:
        asset = box.asset
        if asset is None:
            raise ValueError(f"asset box {box.key!r} has no asset to draw")
        counts, worst = self._severity(asset)
        node = {
            "id": asset.id,
            "name": asset.name,
            "type": asset.asset_type.value,
            "category": box.meta["category"],
            "shape": box.meta["shape"],
            "provider": provider,
            "region": asset.region,
            "account": asset.account_id or "",
            "arn": asset.arn or "",
            "exposed": bool(asset.is_internet_exposed),
            "x": _r(box.x + CELL / 2),
            "y": _r(box.y + CELL / 2),
            "z": _r(z),
            "w": box.meta["fw"],
            "d": box.meta["fd"],
            "h": box.meta["h"],
            "findings": counts,
            "worst": worst,
            "parent": parent_key,
        }
        self.nodes.append(node)
        self.node_by_id[asset.id] = node

    @staticmethod
    def _external_node(ext: str, x: float, y: float, others: int) -> dict[str, Any]:
        """The internet mast, or the ``others``-th other external standing beside it."""
        if _is_internet(ext):
            node = {"id": ext, "x": _r(x), "y": _r(y), "z": 0.0, "w": 14, "d": 14, "h": 34}
            kind = "internet"
        else:
            node = {"id": ext, "x": _r(x + 40 + others * 22), "y": _r(y)}
            node.update(z=0.0, w=9, d=9, h=8)
            kind = "external"
        node.update(name=ext, kind=kind)
        return node

    def _add_externals(self) -> None:
        """Graph ends outside the estate (the internet, other accounts), in front of the bench."""
        external_ids: list[str] = []
        for edge in self.edges:
            for end in (edge["source"], edge["target"]):
                if end not in self.alias and end not in external_ids:
                    external_ids.append(end)
        ext_x = max((p["x"] + p["w"] for p in self.platforms), default=0.0) * 0.5
        ext_y = max((p["y"] + p["d"] for p in self.platforms), default=0.0) + 46.0
        others = 0
        for ext in external_ids:
            node = self._external_node(ext, ext_x, ext_y, others)
            others += node["kind"] == "external"
            self.externals.append(node)
            self.node_by_id[ext] = node

    # ── Traces ──

    def _pending_traces(self) -> list[_Pending]:
        """One entry per distinct (source, target, type, relationship); repeats are counted."""
        pending: list[_Pending] = []
        seen: dict[tuple[str, str, str, str], dict[str, Any]] = {}
        for edge in self.edges:
            if edge["type"] == "CONTAINS":
                continue  # shown by where things stand
            src = self.node_by_id.get(self.alias.get(edge["source"], edge["source"]))
            dst = self.node_by_id.get(self.alias.get(edge["target"], edge["target"]))
            if not src or not dst or src is dst:
                continue
            key = (src["id"], dst["id"], edge["type"], edge["relationship"] or "")
            if key in seen:
                seen[key]["count"] += 1
                continue
            uses_deck = src["id"] in self.deck_nodes or dst["id"] in self.deck_nodes
            seen[key] = {"edge": edge, "count": 1}
            pending.append((src, dst, seen[key], uses_deck))
        return pending

    def _emit_trace(
        self, src: dict[str, Any], dst: dict[str, Any], record: dict[str, Any], floor: float
    ) -> list[list[float]]:
        edge = record["edge"]
        family = edge_family(edge["type"], edge["relationship"])
        start, end = self.router.port(src), self.router.port(dst)
        points = self.router.route(start, end, floor + FAMILY_LIFT[family])
        self.traces.append(
            {
                "id": f"t{len(self.traces)}",
                "source": src["id"],
                "target": dst["id"],
                "type": edge["type"],
                "relationship": edge["relationship"],
                "family": family,
                "label": edge["relationship"] or edge["type"],
                "ports": edge["port_range"],
                "protocol": edge["protocol"],
                "description": edge["description"],
                "count": record["count"],
                "points": [[_r(v) for v in p] for p in points],
            }
        )
        return points

    def _route_pass(self, pending: list[_Pending], on_deck: bool, ceiling: float) -> float:
        """Route the ground-only or the deck traces; returns the highest point reached."""
        for src, dst, record, uses_deck in pending:
            if uses_deck != on_deck:
                continue
            floor = max(src["z"] + src["h"], dst["z"] + dst["h"])
            if on_deck:
                floor = max(floor, ceiling)
            points = self._emit_trace(src, dst, record, floor + LANE_CLEAR)
            if not on_deck:
                ceiling = max(ceiling, max(p[2] for p in points))
        return ceiling

    def _route_traces(self, pending: list[_Pending], ground_top: float) -> float:
        """Ground traces first; the deck then floats above the tallest lane. Returns deck top."""
        ground_ceiling = self._route_pass(pending, False, ground_top)
        deck_z = ground_ceiling + 10.0
        for platform in self.platforms:
            if platform["kind"] == "deck":
                platform["z"] = _r(platform["z"] + deck_z)
        for node in self.nodes:
            if node["id"] in self.deck_nodes:
                node["z"] = _r(node["z"] + deck_z)
        deck_top = max(
            (n["z"] + n["h"] for n in self.nodes if n["id"] in self.deck_nodes), default=deck_z
        )
        self._route_pass(pending, True, deck_top)
        return deck_top

    # ── Result ──

    def _span(self, axis: str, size: str) -> list[float]:
        """Smallest and largest coordinate along one axis.

        Platforms are measured from their corner, externals from their centre.
        """
        platforms, externals = self.platforms, self.externals
        values = [p[axis] for p in platforms] + [p[axis] + p[size] for p in platforms]
        values += [e[axis] - e[size] for e in externals] + [e[axis] + e[size] for e in externals]
        return [_r(min(values, default=0)), _r(max(values, default=0))]

    def _bounds(self, ground_top: float, deck_top: float) -> dict[str, list[float]]:
        lanes = [max(p[2] for p in t["points"]) for t in self.traces]
        top = max([deck_top] + lanes + [ground_top])
        return {
            "x": self._span("x", "w"),
            "y": self._span("y", "d"),
            "z": [0.0, _r(top)],
        }

    def _result(self, ground_top: float, deck_top: float) -> dict[str, Any]:
        return {
            "version": 1,
            "units": "world",
            "platforms": self.platforms,
            "decks": [
                {"provider": p["provider"], "id": p["id"], "z": p["z"]}
                for p in self.platforms
                if p["kind"] == "deck"
            ],
            "nodes": self.nodes,
            "externals": self.externals,
            "traces": self.traces,
            "bounds": self._bounds(ground_top, deck_top),
            "families": sorted({t["family"] for t in self.traces}),
        }


def build_scene(scan: ScanResult, graph: dict[str, Any] | None = None) -> dict[str, Any]:
    """The isometric scene for ``scan``: platforms, nodes, traces and bounds.

    ``graph`` is the ``to_d3_json()`` export of the scan's graph when there
    is one; its links (and its external nodes, such as ``0.0.0.0/0``) are
    used for the traces. Without it the scan's own edges are used.
    """
    if len(scan.assets) > MAX_SCENE_ASSETS:
        return {"too_large": True, "asset_count": len(scan.assets), "limit": MAX_SCENE_ASSETS}
    return _SceneBuilder(scan, graph).build()
