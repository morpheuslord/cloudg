"""Building blocks of the provider-exact ("Tier B") reachability evaluation.

Private helpers for :mod:`cloudg.graph.exact_reachability`. Everything here
is pure: it works on :class:`~cloudg.graph.portset.PortSet` values and small
frozen records, never on the graph or the assets.

The idea is header space analysis restricted to protocol and destination
port (Kazemian et al., NSDI 2012,
https://people.cs.rutgers.edu/~sn624/552-S24/papers/hsa-nsdi12.pdf): the
whole traffic space starts undecided, and each filter rule, taken in the
provider's order, decides the part of the remaining space it matches. The
result of one filter is a :class:`Verdict` that splits the traffic space
into three disjoint parts:

- ``allowed``: the rules certainly let it in;
- ``possible``: cloudg cannot tell, because data is missing or a rule may
  or may not apply to the target;
- ``blocked``: a deny rule, or the implicit deny at the end, stops it.

Each part is a list of :class:`Segment` values, and each segment carries
the chain of rules that decided it, one rule per filter it crossed, the
"provenance" Batfish reports for a flow (Fogel et al., NSDI 2015,
https://ratul.org/papers/nsdi2015-batfish.pdf).

Filters combine two ways. Filters in series (a subnet NACL then an
instance security group, a subnet NSG then a NIC NSG) let traffic through
only where both do: :func:`series`. Alternatives (several security groups
on one interface, several interfaces of one VM, IPv4 and IPv6 clients) let
traffic through where any does: :func:`parallel`.

The ordered rule walk in :func:`first_match` covers every provider. Rules
are taken lowest order first; within one order value deny rules go first,
which is the GCP rule that "a deny beats an allow only at equal priority"
(https://docs.cloud.google.com/vpc/docs/firewalls?hl=en). AWS NACL rule
numbers and Azure NSG priorities are unique within one direction, so for
them the walk is plain first-match-wins
(https://docs.aws.amazon.com/vpc/latest/userguide/nacl-rules.html,
https://learn.microsoft.com/azure/virtual-network/network-security-group-how-it-works).
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from itertools import groupby

from cloudg.graph.portset import ALL_PROTOCOL_NAMES, PORTED_PROTOCOL_NAMES, PortSet

__all__ = [
    "ALL",
    "EMPTY",
    "FAMILIES",
    "IPV4",
    "IPV6",
    "Rule",
    "RuleRef",
    "Segment",
    "Verdict",
    "describe",
    "first_match",
    "ip_in_prefixes",
    "parallel",
    "per_protocol",
    "ported",
    "series",
    "source_families",
    "unknown",
]

ALL = PortSet.all()
EMPTY = PortSet.empty()

IPV4 = "ipv4"
IPV6 = "ipv6"

# Internet clients come over IPv4 or IPv6; filters can treat them apart
FAMILIES: tuple[str, ...] = (IPV4, IPV6)

_BOTH = frozenset(FAMILIES)
_NONE: frozenset[str] = frozenset()

# Source spellings that stand for the whole internet, by address family.
# Azure's ``Internet``, ``Any`` and ``*`` tags cover both families.
_FAMILIES_OF_SOURCE = {
    "0.0.0.0/0": frozenset({IPV4}),
    "::/0": frozenset({IPV6}),
    "*": _BOTH,
    "any": _BOTH,
    "internet": _BOTH,
}


def source_families(source: str | None) -> frozenset[str]:
    """The address families whose whole internet a rule source stands for.

    Only whole-internet spellings count, the same ones
    :func:`cloudg.graph.ports.is_internet_source` accepts. A restricted
    public range such as ``203.0.113.0/24`` is not the internet: Tier A does
    not start a walk there either.
    """
    return _FAMILIES_OF_SOURCE.get(str(source or "").strip().lower(), _NONE)


def ip_in_prefixes(ips: Iterable[str], prefixes: Iterable[str]) -> bool | None:
    """Whether any of ``ips`` lies in any CIDR of ``prefixes``.

    True as soon as one address is inside one CIDR. Otherwise None when it
    cannot be told (no address is known, or some prefix is not a CIDR, a
    service tag say), else False.
    """
    addresses = [a for a in (_address(ip) for ip in ips) if a is not None]
    networks = [_network(p) for p in prefixes]
    known = [n for n in networks if n is not None]
    if any(a in n for a in addresses for n in known if a.version == n.version):
        return True
    if not addresses or len(known) < len(networks):
        return None
    return False


def _address(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(str(value).strip())
    except ValueError:
        return None


def _network(value: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    try:
        return ipaddress.ip_network(str(value).strip(), strict=False)
    except ValueError:
        return None


@dataclass(frozen=True, order=True)
class RuleRef:
    """One rule that decided some traffic, as the report names it.

    ``filter_kind`` says which filter it belongs to (``nacl-inbound``,
    ``nacl-outbound``, ``security-group``, ``nsg-subnet``, ``nsg-nic``,
    ``gcp-firewall``), ``filter_id`` which one, ``rule`` the rule number,
    name or priority, ``action`` ``allow`` or ``deny``, and ``detail`` a
    short reading of what it matches.
    """

    provider: str
    filter_kind: str
    filter_id: str
    rule: str
    action: str
    detail: str = ""

    def to_json(self) -> dict[str, str]:
        """The reference as plain strings."""
        return {
            "provider": self.provider,
            "filter": self.filter_kind,
            "filter_id": self.filter_id,
            "rule": self.rule,
            "action": self.action,
            "detail": self.detail,
        }

    def __str__(self) -> str:
        detail = f": {self.detail}" if self.detail else ""
        return f"{self.filter_kind} {self.filter_id} rule {self.rule} {self.action}{detail}"


@dataclass(frozen=True)
class Segment:
    """Traffic decided the same way: its ports, its rule chain and a note.

    ``note`` says why traffic is only possible (or why the chain ends where
    it does); it is empty for a plain allow or deny.
    """

    ports: PortSet
    chain: tuple[RuleRef, ...] = ()
    note: str = ""

    def restrict(self, ports: PortSet) -> Segment:
        """The same decision for the part of ``ports`` this segment holds."""
        return Segment(self.ports & ports, self.chain, self.note)

    def to_json(self) -> dict[str, object]:
        """Ports, rule chain and note in a JSON-ready form."""
        return {
            "ports": self.ports.to_json(),
            "summary": str(self.ports),
            "chain": [ref.to_json() for ref in self.chain],
            "note": self.note,
        }


def _join(a: Segment, b: Segment) -> Segment:
    """``a`` then ``b`` in series: shared ports, chains joined, first note kept."""
    return Segment(a.ports & b.ports, a.chain + b.chain, a.note or b.note)


def _non_empty(segments: Iterable[Segment]) -> tuple[Segment, ...]:
    return tuple(s for s in segments if not s.ports.is_empty())


def _union(segments: Iterable[Segment]) -> PortSet:
    result = EMPTY
    for segment in segments:
        result = result | segment.ports
    return result


@dataclass(frozen=True)
class Verdict:
    """What a filter, or a chain of filters, does with every kind of traffic.

    ``allowed``, ``possible`` and ``blocked`` are disjoint and together
    cover every protocol and port. ``approximate`` is set when some filter
    on the way had no data to evaluate (cloudg then falls back to Tier A
    for it).
    """

    allowed: tuple[Segment, ...] = ()
    possible: tuple[Segment, ...] = ()
    blocked: tuple[Segment, ...] = ()
    approximate: bool = False
    notes: tuple[str, ...] = field(default=())

    def allowed_ports(self) -> PortSet:
        """Traffic the rules certainly let in."""
        return _union(self.allowed)

    def possible_ports(self) -> PortSet:
        """Traffic cloudg cannot decide."""
        return _union(self.possible)

    def blocked_ports(self) -> PortSet:
        """Traffic a deny rule or the implicit deny stops."""
        return _union(self.blocked)

    def restrict(self, ports: PortSet) -> Verdict:
        """The verdict for ``ports`` only (each segment cut to it)."""
        return Verdict(
            _non_empty(s.restrict(ports) for s in self.allowed),
            _non_empty(s.restrict(ports) for s in self.possible),
            _non_empty(s.restrict(ports) for s in self.blocked),
            self.approximate,
            self.notes,
        )

    def decide(self, protocol: str, port: int | None = None) -> tuple[str, Segment] | None:
        """``("allowed" | "possible" | "blocked", segment)`` holding one port."""
        for status, segments in (
            ("allowed", self.allowed),
            ("possible", self.possible),
            ("blocked", self.blocked),
        ):
            for segment in segments:
                if segment.ports.contains(protocol, port):
                    return status, segment
        return None


def unknown(note: str) -> Verdict:
    """A filter cloudg has no data for: every kind of traffic is only possible."""
    return Verdict(possible=(Segment(ALL, (), note),), approximate=True, notes=(note,))


@dataclass(frozen=True)
class Rule:
    """One filter rule, read from provider data, ready for :func:`first_match`.

    ``order`` is the rule number or priority (lower goes first), ``ports``
    the traffic it matches, ``families`` the address families whose
    internet its source covers (empty: it never matches internet traffic),
    and ``certain`` False when the rule may or may not apply to this
    target (an unresolved destination, say).
    """

    order: int
    action: str
    ports: PortSet
    ref: RuleRef
    families: frozenset[str]
    certain: bool = True

    def matches(self, family: str) -> bool:
        """Whether the rule's source covers the internet of ``family``."""
        return family in self.families


_MAYBE_NOTE = "a rule that may or may not apply to this target decides it"


def _group_key(rule: Rule) -> tuple[int, int]:
    """Lower order first; deny before allow within one order (GCP ties)."""
    return (rule.order, 0 if rule.action == "deny" else 1)


def _decide_group(
    group: Sequence[Rule], family: str, remaining: PortSet, out: dict[str, list[Segment]]
) -> PortSet:
    """Apply the rules of one order value; return what they decided."""
    decided = EMPTY
    for rule in group:
        if not rule.matches(family):
            continue
        hit = (rule.ports & remaining) - decided
        if hit.is_empty():
            continue
        if not rule.certain:
            out["possible"].append(Segment(hit, (rule.ref,), _MAYBE_NOTE))
        elif rule.action == "deny":
            out["blocked"].append(Segment(hit, (rule.ref,)))
        else:
            out["allowed"].append(Segment(hit, (rule.ref,)))
        decided = decided | hit
    return decided


def first_match(rules: Iterable[Rule], family: str, implicit: RuleRef) -> Verdict:
    """Evaluate ordered rules for internet traffic of one address family.

    Each rule decides the traffic it matches that no earlier rule decided;
    whatever no rule matches meets ``implicit`` (the NACL ``*`` rule, the
    NSG ``DenyAllInBound``, the GCP implied ingress deny).
    """
    out: dict[str, list[Segment]] = {"allowed": [], "possible": [], "blocked": []}
    remaining = ALL
    ordered = sorted(rules, key=_group_key)
    for _order, group in groupby(ordered, key=lambda rule: rule.order):
        remaining = remaining - _decide_group(list(group), family, remaining, out)
        if remaining.is_empty():
            break
    if not remaining.is_empty():
        out["blocked"].append(Segment(remaining, (implicit,)))
    return Verdict(tuple(out["allowed"]), tuple(out["possible"]), tuple(out["blocked"]))


def series(first: Verdict, second: Verdict) -> Verdict:
    """``first`` then ``second``: traffic passes only where both let it.

    Allowed needs both allowed; blocked is anything either blocks; the
    rest is possible. Chains are joined in order.
    """
    first_open = first.allowed + first.possible
    second_open = second.allowed + second.possible
    allowed = [_join(a, b) for a in first.allowed for b in second.allowed]
    possible = [_join(a, b) for a in first.allowed for b in second.possible]
    possible += [_join(a, b) for a in first.possible for b in second_open]
    blocked = list(first.blocked) + [_join(a, b) for a in first_open for b in second.blocked]
    return Verdict(
        _non_empty(allowed),
        _non_empty(possible),
        _non_empty(blocked),
        first.approximate or second.approximate,
        _merge_notes(first.notes, second.notes),
    )


def _take(segments: Iterable[Segment], room: PortSet) -> tuple[list[Segment], PortSet]:
    """The parts of ``segments`` inside ``room``, each port once; and what is left."""
    taken: list[Segment] = []
    for segment in segments:
        part = segment.ports & room
        if not part.is_empty():
            taken.append(Segment(part, segment.chain, segment.note))
            room = room - part
    return taken, room


def parallel(verdicts: Sequence[Verdict]) -> Verdict:
    """Alternatives: traffic passes where any of ``verdicts`` lets it.

    Allowed by one is allowed; otherwise possible by one is possible;
    blocked only when all block. Each port keeps the chain of the first
    verdict that decided it that way. No verdicts at all blocks nothing
    and allows nothing: callers pass at least one.
    """
    allowed, room = _take((s for v in verdicts for s in v.allowed), ALL)
    possible, room = _take((s for v in verdicts for s in v.possible), room)
    blocked, _room = _take((s for v in verdicts for s in v.blocked), room)
    notes: tuple[str, ...] = ()
    for verdict in verdicts:
        notes = _merge_notes(notes, verdict.notes)
    return Verdict(
        tuple(allowed),
        tuple(possible),
        tuple(blocked),
        any(v.approximate for v in verdicts),
        notes,
    )


def _merge_notes(a: tuple[str, ...], b: tuple[str, ...]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(a + b))


def per_protocol(ports: PortSet) -> list[tuple[str, PortSet]]:
    """``ports`` split by protocol, in the fixed universe order."""
    parts = []
    for name in ALL_PROTOCOL_NAMES:
        part = ports & PortSet.of(name)
        if not part.is_empty():
            parts.append((name, part))
    return parts


def describe(ports: PortSet) -> str:
    """``ports`` for a rule detail: ``all traffic`` for everything, else its string form."""
    return "all traffic" if ports.is_all() else str(ports)


def ported(protocol: str) -> bool:
    """Whether ``protocol`` (a universe name) carries ports."""
    return protocol in PORTED_PROTOCOL_NAMES
