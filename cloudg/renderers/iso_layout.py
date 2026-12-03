"""Packing and trace routing for the report's isometric map.

Two jobs live here, both in world units and both free of any knowledge of
cloud assets. :class:`Box` packs containers and the assets inside them into
a flat plan: assets sit on a square-ish grid, containers are shelf-packed
tallest first. :class:`Router` gives every trace line a port at each end and
a lane of its own, so no two horizontal runs share a line in space.
"""

from __future__ import annotations

import math
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

from cloudg.schema.models import CloudAsset

__all__ = [
    "BASE_H",
    "CELL",
    "DECK_H",
    "GAP",
    "LANE_CLEAR",
    "NETWORK_H",
    "REGION_H",
    "SUBNET_H",
    "Box",
    "Router",
]

CELL = 18.0  # one asset's square on a tile
TILE_PAD = 5.0  # inset of a tile's contents from its edge
GAP = 8.0  # between sibling containers
BASE_H = 6.0  # provider base plate
REGION_H = 4.0
NETWORK_H = 3.0
SUBNET_H = 2.0
DECK_H = 3.0
LANE_STEP = 2.0  # vertical distance between two trace lanes
LANE_CLEAR = 8.0  # first lane above the taller end of a trace
PORT_STEP = 2.2


@dataclass
class Box:
    """A container or an asset being packed: its size, then its position."""

    key: str
    kind: str  # provider | region | network | subnet | zone | deck | asset
    label: str
    w: float = 0.0
    d: float = 0.0
    x: float = 0.0
    y: float = 0.0
    children: list[Box] = field(default_factory=list)
    asset: CloudAsset | None = None
    meta: dict[str, Any] = field(default_factory=dict)

    @staticmethod
    def _grid(items: list[Box]) -> tuple[float, float]:
        """Lay assets in a square-ish grid of cells; returns the inner size."""
        cols = max(1, math.ceil(math.sqrt(len(items))))
        for index, item in enumerate(items):
            item.x = (index % cols) * CELL
            item.y = (index // cols) * CELL
            item.w = item.d = CELL
        rows = math.ceil(len(items) / cols) if items else 0
        return cols * CELL, rows * CELL

    @staticmethod
    def _shelf(children: list[Box], *, aspect: float = 1.6) -> tuple[float, float]:
        """Shelf-pack sized children, tallest first; returns the inner size."""
        if not children:
            return 0.0, 0.0
        ordered = sorted(children, key=lambda c: (-c.d, -c.w, c.key))
        area = sum((c.w + GAP) * (c.d + GAP) for c in ordered)
        limit = max(max(c.w for c in ordered), math.sqrt(area * aspect))
        x = y = row_d = width = 0.0
        for child in ordered:
            if x > 0 and x + child.w > limit:
                y += row_d + GAP
                x = row_d = 0.0
            child.x, child.y = x, y
            x += child.w + GAP
            row_d = max(row_d, child.d)
            width = max(width, x - GAP)
        return width, y + row_d

    def size(self) -> None:
        """Size this container from its children (depth first), positions relative."""
        assets = [c for c in self.children if c.kind == "asset"]
        containers = [c for c in self.children if c.kind != "asset"]
        for child in containers:
            child.size()
        if assets and containers:
            # Loose assets of a container get a zone of their own beside the children
            zone = Box(f"{self.key}/zone", "zone", f"{self.label} services", children=assets)
            zone.size()
            containers.append(zone)
            self.children = containers
            assets = []
        if assets:
            inner_w, inner_d = self._grid(assets)
        else:
            inner_w, inner_d = self._shelf(containers)
        pad = TILE_PAD if self.kind in ("subnet", "zone", "deck") else GAP
        self.w = max(inner_w + pad * 2, CELL + pad * 2)
        self.d = max(inner_d + pad * 2, CELL + pad * 2)
        self.meta["pad"] = pad

    def place(self, ox: float, oy: float) -> None:
        """Turn relative positions into world positions."""
        self.x += ox
        self.y += oy
        pad = self.meta.get("pad", 0.0)
        for child in self.children:
            child.place(self.x + pad, self.y + pad)


class Router:
    """Assigns each trace a port at both ends and a lane that is its own."""

    def __init__(self) -> None:
        # (axis, lane index) -> [(fixed coordinate, lo, hi)]
        self._runs: dict[tuple[str, int], list[tuple[float, float, float]]] = defaultdict(list)
        self._ports: dict[str, int] = defaultdict(int)

    def port(self, node: dict[str, Any]) -> list[float]:
        """The next free port on a node's top face, spiralling out from its centre."""
        index = self._ports[node["id"]]
        self._ports[node["id"]] += 1
        if index == 0:
            ox = oy = 0.0
        else:
            angle = index * 2.399963  # golden angle
            radius = min(PORT_STEP * math.sqrt(index), max(node["w"], node["d"]) * 0.42)
            ox, oy = radius * math.cos(angle), radius * math.sin(angle)
        return [node["x"] + ox, node["y"] + oy, node["z"] + node["h"]]

    def _clear(self, axis: str, lane: int, fixed: float, lo: float, hi: float) -> bool:
        if hi - lo < 1e-6:
            return True
        for f, a, b in self._runs[(axis, lane)]:
            if abs(f - fixed) < 1.2 and a < hi - 0.5 and lo < b - 0.5:
                return False
        return True

    def _claim(self, axis: str, lane: int, fixed: float, lo: float, hi: float) -> None:
        if hi - lo >= 1e-6:
            self._runs[(axis, lane)].append((fixed, lo, hi))

    def route(self, start: list[float], end: list[float], floor: float) -> list[list[float]]:
        """An orthogonal route from start to end whose runs are on a free lane above floor."""
        (sx, sy, _), (tx, ty, _) = start, end
        base = math.ceil(floor / LANE_STEP)
        for lane in range(base, base + 4000):
            z = lane * LANE_STEP
            # x first: a run along x at y=sy, then along y at x=tx
            if self._clear("x", lane, sy, min(sx, tx), max(sx, tx)) and self._clear(
                "y", lane, tx, min(sy, ty), max(sy, ty)
            ):
                self._claim("x", lane, sy, min(sx, tx), max(sx, tx))
                self._claim("y", lane, tx, min(sy, ty), max(sy, ty))
                return [start, [sx, sy, z], [tx, sy, z], [tx, ty, z], end]
            # y first: along y at x=sx, then along x at y=ty
            if self._clear("y", lane, sx, min(sy, ty), max(sy, ty)) and self._clear(
                "x", lane, ty, min(sx, tx), max(sx, tx)
            ):
                self._claim("y", lane, sx, min(sy, ty), max(sy, ty))
                self._claim("x", lane, ty, min(sx, tx), max(sx, tx))
                return [start, [sx, sy, z], [sx, ty, z], [tx, ty, z], end]
        raise RuntimeError("no free trace lane")  # pragma: no cover (4000 lanes)
