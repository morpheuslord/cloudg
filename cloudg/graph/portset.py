"""Immutable sets of (protocol, port) traffic classes.

A :class:`PortSet` says which traffic a filter admits or which traffic can
reach a resource: for every protocol, a sorted tuple of disjoint, inclusive
port intervals. It is header space analysis restricted to the two header
fields cloud filters match on (protocol and destination port): sets of
headers, not single ports, are carried from hop to hop, and each filter
intersects or subtracts (Kazemian et al., "Header Space Analysis", NSDI
2012, https://people.cs.rutgers.edu/~sn624/552-S24/papers/hsa-nsdi12.pdf).

Protocols are normalised to a fixed universe, in this order:

- ``tcp``, ``udp`` and ``sctp`` carry ports 0 to 65535.
- ``icmp``, ``icmpv6``, ``esp``, ``ah``, ``gre`` and ``ipip`` carry no
  ports. A port-less protocol is either in the set or not; AWS writes the
  ICMP type and code in the port fields, and they are not ports.
- ``other`` stands for every other IP protocol (an IANA number cloudg has
  no name for). It is port-less too, so it lumps those protocols together
  and over-approximates them.

Every spelling the collectors write is accepted: AWS ``-1`` / ``ALL``,
Azure ``*`` / ``Any``, GCP ``all``, upper or lower case, IANA numbers
(``6``, ``17``, ``1``, ``58`` ...) and the comma-joined protocols of a
merged graph edge (``"TCP,UDP"``). An all-protocols spelling stands for
the whole universe. Port strings are parsed by
:func:`cloudg.graph.ports.parse_port_ranges` and graph edges by
:func:`cloudg.graph.ports.edge_port_ranges`, so the rules about empty port
lists are the same as everywhere else in cloudg.

The JSON form maps each protocol to its intervals as strings, port-less
protocols to an empty list, protocols in the fixed order above::

    {"tcp": ["22", "8000-8100"], "icmp": []}

and the string form is ``"tcp:22,8000-8100;icmp"`` (empty for the empty
set). Both are stable and round-trip through :meth:`PortSet.from_json` and
:meth:`PortSet.parse`.

This module is new and pure. Nothing existing calls it, and it changes
nothing in :mod:`cloudg.graph.ports`.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator, Mapping
from typing import Any

from cloudg.graph.ports import (
    ALL_PROTOCOLS,
    FILTER_RULE_EDGES,
    MAX_PORT,
    MIN_PORT,
    PortRange,
    edge_port_ranges,
    parse_port_ranges,
)

__all__ = [
    "ALL_PROTOCOL_NAMES",
    "PORTED_PROTOCOL_NAMES",
    "PORTLESS_PROTOCOL_NAMES",
    "PortSet",
    "canonical_protocol",
]

# Protocols that carry ports, in display order
PORTED_PROTOCOL_NAMES: tuple[str, ...] = ("tcp", "udp", "sctp")

# Protocols without ports, in display order; ``other`` is every IP protocol
# not named here
PORTLESS_PROTOCOL_NAMES: tuple[str, ...] = (
    "icmp",
    "icmpv6",
    "esp",
    "ah",
    "gre",
    "ipip",
    "other",
)

ALL_PROTOCOL_NAMES: tuple[str, ...] = PORTED_PROTOCOL_NAMES + PORTLESS_PROTOCOL_NAMES

_ORDER = {name: index for index, name in enumerate(ALL_PROTOCOL_NAMES)}
_PORTLESS = frozenset(PORTLESS_PROTOCOL_NAMES)

# The single interval a port-less protocol holds when it is in the set
_PRESENT: tuple[PortRange, ...] = ((0, 0),)
_FULL: tuple[PortRange, ...] = ((MIN_PORT, MAX_PORT),)

# Spellings (upper-cased) of each named protocol: names and IANA numbers
_ALIASES = {
    "TCP": "tcp",
    "6": "tcp",
    "UDP": "udp",
    "17": "udp",
    "SCTP": "sctp",
    "132": "sctp",
    "ICMP": "icmp",
    "1": "icmp",
    "ICMPV6": "icmpv6",
    "IPV6-ICMP": "icmpv6",
    "58": "icmpv6",
    "ESP": "esp",
    "50": "esp",
    "AH": "ah",
    "51": "ah",
    "GRE": "gre",
    "47": "gre",
    "IPIP": "ipip",
    "4": "ipip",
    "OTHER": "other",
}

Intervals = tuple[PortRange, ...]


def canonical_protocol(protocol: str | None) -> str | None:
    """The universe name of one protocol spelling.

    Returns ``None`` for an all-protocols spelling (``ALL``, ``-1``, ``*``,
    ``Any``) and for a missing one, ``"other"`` for a protocol cloudg has no
    name for, and the lower-case name otherwise.

    >>> canonical_protocol("Tcp"), canonical_protocol("58"), canonical_protocol("41")
    ('tcp', 'icmpv6', 'other')
    """
    token = str(protocol or "").strip().upper()
    if not token or token in ALL_PROTOCOLS:
        return None
    return _ALIASES.get(token, "other")


def _split_protocols(protocol: str | None) -> list[str]:
    return [part.strip() for part in str(protocol or "").split(",") if part.strip()]


# --- interval algebra on sorted, disjoint, inclusive interval tuples --------


def _normalise(intervals: Iterable[PortRange]) -> Intervals:
    """Sort, clip to 0..65535 and merge overlapping or adjacent intervals."""
    merged: list[list[int]] = []
    for low, high in sorted(_clipped(intervals)):
        if merged and low <= merged[-1][1] + 1:
            merged[-1][1] = max(merged[-1][1], high)
        else:
            merged.append([low, high])
    return tuple((low, high) for low, high in merged)


def _clipped(intervals: Iterable[PortRange]) -> Iterator[PortRange]:
    for low, high in intervals:
        low, high = max(int(low), MIN_PORT), min(int(high), MAX_PORT)
        if low <= high:
            yield (low, high)


def _intersect(a: Intervals, b: Intervals) -> Intervals:
    """``a & b`` in one linear sweep."""
    i = j = 0
    out: list[PortRange] = []
    while i < len(a) and j < len(b):
        low, high = max(a[i][0], b[j][0]), min(a[i][1], b[j][1])
        if low <= high:
            out.append((low, high))
        if a[i][1] < b[j][1]:
            i += 1
        else:
            j += 1
    return tuple(out)


def _subtract(a: Intervals, b: Intervals) -> Intervals:
    """``a - b``: the parts of ``a`` that no interval of ``b`` covers."""
    out: list[PortRange] = []
    for low, high in a:
        out.extend(_subtract_one(low, high, b))
    return tuple(out)


def _subtract_one(low: int, high: int, b: Intervals) -> Iterator[PortRange]:
    cursor = low
    for b_low, b_high in b:
        if b_high < cursor or b_low > high:
            continue
        if b_low > cursor:
            yield (cursor, b_low - 1)
        cursor = b_high + 1
        if cursor > high:
            return
    if cursor <= high:
        yield (cursor, high)


def _format_interval(interval: PortRange) -> str:
    low, high = interval
    return str(low) if low == high else f"{low}-{high}"


class PortSet:
    """An immutable set of (protocol, port) pairs; see the module docstring.

    Build one with :meth:`of`, :meth:`from_port_range`, :meth:`from_edge`,
    :meth:`from_json`, :meth:`parse`, :meth:`all` or :meth:`empty`, or
    directly from a mapping of protocol spelling to ``(low, high)`` ranges.
    In that mapping a port-less protocol is in the set whenever its key is
    present (its ranges are ignored), a ported protocol needs at least one
    range, and an all-protocols key (``"ALL"``, ``"*"``) applies its ranges
    to every ported protocol and adds every port-less one.

    Sets compare equal when they hold the same pairs, hash accordingly, and
    support ``|`` (union), ``&`` (intersection), ``-`` (difference), ``<=``
    (subset) and ``in`` with a ``(protocol, port)`` pair.
    """

    __slots__ = ("_items",)

    _items: tuple[tuple[str, Intervals], ...]

    def __init__(self, by_protocol: Mapping[str, Iterable[PortRange]] | None = None) -> None:
        collected: dict[str, list[PortRange]] = {}
        for protocol, ranges in (by_protocol or {}).items():
            for name, intervals in _expand(protocol, list(ranges)):
                collected.setdefault(name, []).extend(intervals)
        self._set_items(collected)

    def _set_items(self, collected: Mapping[str, Iterable[PortRange]]) -> None:
        items = []
        for name in sorted(collected, key=_ORDER.__getitem__):
            if name in _PORTLESS:
                intervals = _PRESENT if tuple(collected[name]) else ()
            else:
                intervals = _normalise(collected[name])
            if intervals:
                items.append((name, intervals))
        object.__setattr__(self, "_items", tuple(items))

    def __setattr__(self, name: str, value: Any) -> None:
        raise AttributeError("PortSet is immutable")

    @classmethod
    def _from_items(cls, collected: Mapping[str, Intervals]) -> PortSet:
        result = cls.__new__(cls)
        result._set_items(collected)
        return result

    # --- constructors -----------------------------------------------------

    @classmethod
    def empty(cls) -> PortSet:
        """The set that admits nothing."""
        return cls()

    @classmethod
    def all(cls) -> PortSet:
        """Every protocol of the universe, every port of the ported ones."""
        return cls({"ALL": _FULL})

    @classmethod
    def of(cls, protocol: str | None, ranges: Iterable[PortRange] | None = None) -> PortSet:
        """One protocol spelling (``"tcp"``, ``"TCP,UDP"``, ``"ALL"`` ...) with ranges.

        ``ranges`` of None means every port. A missing protocol means every
        protocol.
        """
        intervals = list(_FULL if ranges is None else ranges)
        tokens = _split_protocols(protocol) or ["ALL"]
        return cls({token: intervals for token in tokens})

    @classmethod
    def from_port_range(cls, port_range: str | None, protocol: str | None) -> PortSet:
        """A ``port_range`` string as the collectors write it, for ``protocol``.

        Each protocol listed (comma-joined, as on a merged edge) gets the
        ranges :func:`~cloudg.graph.ports.parse_port_ranges` reads for it.
        """
        collected: dict[str, list[PortRange]] = {}
        for token in _split_protocols(protocol):
            ranges = parse_port_ranges(port_range, token)
            _add_token(collected, token, ranges)
        return cls._from_items(_as_intervals(collected))

    @classmethod
    def from_edge(cls, edge_data: Mapping[str, Any]) -> PortSet:
        """The traffic a graph edge opens, from ``protocol``, ``port_range`` and ``ports``.

        Each protocol listed on the edge gets the ranges
        :func:`~cloudg.graph.ports.edge_port_ranges` reads for it (so an
        empty port list on a security group or NACL rule is every port, and
        on any other edge is no ports), plus any numbers in the edge's
        ``ports`` list. Port-less protocols are in the set whenever listed.

        An edge without a protocol is read conservatively: its ports go to
        every ported protocol, and a filter rule without ports either
        admits everything.
        """
        extra = [(int(p), int(p)) for p in edge_data.get("ports") or [] if _is_port(p)]
        tokens = _split_protocols(edge_data.get("protocol"))
        if not tokens:
            return cls._from_unknown_protocol(edge_data, extra)
        collected: dict[str, list[PortRange]] = {}
        for token in tokens:
            ranges = edge_port_ranges({**edge_data, "protocol": token})
            _add_token(collected, token, list(ranges) + extra)
        return cls._from_items(_as_intervals(collected))

    @classmethod
    def _from_unknown_protocol(
        cls, edge_data: Mapping[str, Any], extra: list[PortRange]
    ) -> PortSet:
        ranges = list(edge_port_ranges(edge_data)) + extra
        if ranges:
            return cls({name: ranges for name in PORTED_PROTOCOL_NAMES})
        if edge_data.get("edge_type") in FILTER_RULE_EDGES:
            return cls.all()
        return cls.empty()

    @classmethod
    def from_json(cls, data: Mapping[str, Iterable[str]]) -> PortSet:
        """Inverse of :meth:`to_json`; also accepts ``"*"`` as every port.

        A port-less protocol is in the set whenever its key is present; a
        ported one with an empty list is not.
        """
        collected: dict[str, list[PortRange]] = {}
        for protocol, tokens in data.items():
            ranges = parse_port_ranges(",".join(tokens), None)
            collected.setdefault(protocol, []).extend(ranges)
        return cls(collected)

    @classmethod
    def parse(cls, text: str) -> PortSet:
        """Inverse of ``str()``: ``"tcp:22,8000-8100;icmp"``."""
        data: dict[str, list[str]] = {}
        for part in str(text or "").split(";"):
            protocol, _sep, ports = part.strip().partition(":")
            if protocol:
                data.setdefault(protocol, []).extend(t for t in ports.split(",") if t.strip())
        return cls.from_json(data)

    # --- queries ----------------------------------------------------------

    def is_empty(self) -> bool:
        """Whether the set admits nothing."""
        return not self._items

    def is_all(self) -> bool:
        """Whether the set admits every protocol and every port."""
        return self == _ALL

    def protocols(self) -> tuple[str, ...]:
        """The protocols in the set, in the fixed universe order."""
        return tuple(name for name, _intervals in self._items)

    def ranges(self, protocol: str) -> Intervals:
        """The port intervals of one protocol; ``()`` for a port-less one or an absent one."""
        name = canonical_protocol(protocol)
        if name in _PORTLESS:
            return ()
        return dict(self._items).get(name or "", ())

    def contains(self, protocol: str, port: int | None = None) -> bool:
        """Whether ``protocol`` (any spelling) on ``port`` is in the set.

        For a port-less protocol the port is ignored. For a ported protocol
        ``port`` of None asks whether any port of it is in the set. An
        all-protocols spelling asks whether every protocol is.
        """
        name = canonical_protocol(protocol)
        if name is None:
            return all(self.contains(p, port) for p in ALL_PROTOCOL_NAMES)
        intervals = dict(self._items).get(name)
        if not intervals:
            return False
        if name in _PORTLESS or port is None:
            return True
        return any(low <= port <= high for low, high in intervals)

    def __contains__(self, item: object) -> bool:
        if isinstance(item, tuple) and len(item) == 2:
            return self.contains(str(item[0]), item[1])
        return self.contains(str(item))

    def __iter__(self) -> Iterator[tuple[str, PortRange | None]]:
        """``(protocol, (low, high))`` per interval, ``(protocol, None)`` for a port-less one."""
        for name, intervals in self._items:
            if name in _PORTLESS:
                yield name, None
            else:
                for interval in intervals:
                    yield name, interval

    def __bool__(self) -> bool:
        return not self.is_empty()

    # --- algebra ----------------------------------------------------------

    def union(self, other: PortSet) -> PortSet:
        """Pairs in either set."""
        collected: dict[str, list[PortRange]] = {}
        for name, intervals in self._items + other._items:
            collected.setdefault(name, []).extend(intervals)
        return PortSet._from_items(_as_intervals(collected))

    def intersection(self, other: PortSet) -> PortSet:
        """Pairs in both sets."""
        theirs = dict(other._items)
        return PortSet._from_items(
            {name: _intersect(mine, theirs[name]) for name, mine in self._items if name in theirs}
        )

    def difference(self, other: PortSet) -> PortSet:
        """Pairs in this set and not in ``other``."""
        theirs = dict(other._items)
        return PortSet._from_items(
            {name: _subtract(mine, theirs.get(name, ())) for name, mine in self._items}
        )

    def issubset(self, other: PortSet) -> bool:
        """Whether every pair of this set is in ``other``."""
        return self.difference(other).is_empty()

    __or__ = union
    __and__ = intersection
    __sub__ = difference
    __le__ = issubset

    # --- forms ------------------------------------------------------------

    def to_json(self) -> dict[str, list[str]]:
        """``{"tcp": ["22", "8000-8100"], "icmp": []}``, protocols in universe order."""
        return {
            name: [] if name in _PORTLESS else [_format_interval(iv) for iv in intervals]
            for name, intervals in self._items
        }

    def __str__(self) -> str:
        parts = []
        for name, ports in self.to_json().items():
            parts.append(f"{name}:{','.join(ports)}" if ports else name)
        return ";".join(parts)

    def __repr__(self) -> str:
        return f"PortSet({str(self)!r})"

    def __eq__(self, other: object) -> bool:
        return isinstance(other, PortSet) and self._items == other._items

    def __hash__(self) -> int:
        return hash(self._items)

    def __reduce__(self) -> tuple[Any, tuple[str]]:
        return (PortSet.parse, (str(self),))


def _is_port(value: Any) -> bool:
    try:
        return MIN_PORT <= int(value) <= MAX_PORT
    except (TypeError, ValueError):
        return False


def _expand(protocol: str, ranges: list[PortRange]) -> Iterator[tuple[str, list[PortRange]]]:
    """The universe protocols one mapping key stands for, with their ranges."""
    for token in _split_protocols(protocol) or ["ALL"]:
        name = canonical_protocol(token)
        if name is None:
            yield from ((ported, ranges) for ported in PORTED_PROTOCOL_NAMES)
            yield from ((portless, list(_PRESENT)) for portless in PORTLESS_PROTOCOL_NAMES)
        elif name in _PORTLESS:
            yield name, list(_PRESENT)
        else:
            yield name, ranges


def _add_token(collected: dict[str, list[PortRange]], token: str, ranges: list[PortRange]) -> None:
    """Add one protocol spelling and its parsed ranges to ``collected``.

    A port-less protocol is added whatever its ranges (``parse_port_ranges``
    returns none for it). A ported one is added only with ranges.
    """
    for name, intervals in _expand(token, ranges):
        if name in _PORTLESS:
            collected.setdefault(name, []).extend(_PRESENT)
        elif intervals:
            collected.setdefault(name, []).extend(intervals)


def _as_intervals(collected: Mapping[str, Iterable[PortRange]]) -> dict[str, Intervals]:
    return {name: tuple(intervals) for name, intervals in collected.items()}


# Every protocol and port; built once the helpers above exist
_ALL = PortSet.all()
