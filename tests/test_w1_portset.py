"""Tests for the PortSet interval algebra (cloudg.graph.portset)."""

from __future__ import annotations

import copy
import json
import pickle
import random

import pytest

from cloudg.graph.ports import parse_port_ranges
from cloudg.graph.portset import (
    ALL_PROTOCOL_NAMES,
    PORTED_PROTOCOL_NAMES,
    PORTLESS_PROTOCOL_NAMES,
    PortSet,
    canonical_protocol,
)

SG = "SECURITY_GROUP_RULE"
NACL = "NACL_RULE"
EXPOSED = "INTERNET_EXPOSED"


def _rule(protocol: str | None, port_range: str | None, edge_type: str = SG, **kw) -> dict:
    return {"edge_type": edge_type, "protocol": protocol, "port_range": port_range, **kw}


class TestCanonicalProtocol:
    @pytest.mark.parametrize(
        ("spelling", "name"),
        [
            ("TCP", "tcp"),
            ("Tcp", "tcp"),
            ("6", "tcp"),
            ("udp", "udp"),
            ("17", "udp"),
            ("132", "sctp"),
            ("ICMP", "icmp"),
            ("1", "icmp"),
            ("ICMPv6", "icmpv6"),
            ("58", "icmpv6"),
            ("ipv6-icmp", "icmpv6"),
            ("50", "esp"),
            ("51", "ah"),
            ("47", "gre"),
            ("4", "ipip"),
            ("41", "other"),
            ("vrrp", "other"),
        ],
    )
    def test_spellings(self, spelling, name):
        assert canonical_protocol(spelling) == name

    @pytest.mark.parametrize("spelling", ["ALL", "-1", "*", "Any", "all", "", None, "  "])
    def test_all_protocol_spellings_and_missing_are_none(self, spelling):
        assert canonical_protocol(spelling) is None

    def test_universe_order(self):
        assert ALL_PROTOCOL_NAMES == PORTED_PROTOCOL_NAMES + PORTLESS_PROTOCOL_NAMES
        assert PORTED_PROTOCOL_NAMES == ("tcp", "udp", "sctp")


class TestConstruction:
    def test_intervals_are_sorted_merged_and_clipped(self):
        ports = PortSet.of("tcp", [(8101, 8200), (22, 22), (8000, 8100), (23, 25), (70000, 80000)])
        assert ports.ranges("tcp") == ((22, 25), (8000, 8200))

    def test_overlapping_intervals_merge(self):
        assert PortSet.of("udp", [(10, 20), (15, 30), (5, 12)]).ranges("udp") == ((5, 30),)

    def test_inverted_interval_is_dropped(self):
        assert PortSet.of("tcp", [(30, 20)]).is_empty()

    def test_of_without_ranges_is_every_port(self):
        assert PortSet.of("tcp").ranges("tcp") == ((0, 65535),)

    def test_of_missing_protocol_is_every_protocol(self):
        assert PortSet.of(None) == PortSet.all()

    def test_mapping_with_all_key(self):
        assert PortSet({"ALL": [(0, 65535)]}) == PortSet.all()
        ports = PortSet({"*": [(22, 22)]})
        assert ports.ranges("tcp") == ports.ranges("udp") == ports.ranges("sctp") == ((22, 22),)
        assert all(ports.contains(p) for p in PORTLESS_PROTOCOL_NAMES)

    def test_portless_key_present_means_in_set(self):
        assert PortSet({"icmp": []}).protocols() == ("icmp",)
        assert PortSet({"icmp": [(8, 0)]}).to_json() == {"icmp": []}

    def test_ported_key_without_ranges_is_absent(self):
        assert PortSet({"tcp": []}).is_empty()

    def test_comma_joined_protocols(self):
        ports = PortSet.of("TCP,UDP", [(53, 53)])
        assert ports.to_json() == {"tcp": ["53"], "udp": ["53"]}

    def test_all_has_every_protocol(self):
        everything = PortSet.all()
        assert everything.protocols() == ALL_PROTOCOL_NAMES
        assert everything.is_all()
        assert not PortSet.of("tcp").is_all()

    def test_empty(self):
        assert PortSet.empty().is_empty()
        assert not PortSet.empty()
        assert PortSet() == PortSet.empty()
        assert str(PortSet.empty()) == ""


class TestFromPortRange:
    def test_azure_list(self):
        ports = PortSet.from_port_range("22,3389,8000-8100", "Tcp")
        assert ports.to_json() == {"tcp": ["22", "3389", "8000-8100"]}

    def test_star_is_every_port(self):
        assert PortSet.from_port_range("*", "TCP").ranges("tcp") == ((0, 65535),)

    def test_icmp_type_and_code_are_not_ports(self):
        assert PortSet.from_port_range("8--1", "ICMP").to_json() == {"icmp": []}

    def test_all_protocols(self):
        assert PortSet.from_port_range("0-65535", "ALL") == PortSet.all()

    def test_no_protocol_is_empty(self):
        assert PortSet.from_port_range("22", None).is_empty()


class TestFromEdge:
    def test_aws_all_traffic(self):
        assert PortSet.from_edge(_rule("ALL", "0-65535")) == PortSet.all()

    @pytest.mark.parametrize("spelling", ["-1", "*", "Any", "all"])
    def test_other_all_spellings(self, spelling):
        assert PortSet.from_edge(_rule(spelling, "")) == PortSet.all()

    def test_aws_icmp(self):
        assert PortSet.from_edge(_rule("ICMP", "8--1")).to_json() == {"icmp": []}

    def test_empty_port_list_on_filter_rule_is_every_port(self):
        assert PortSet.from_edge(_rule("tcp", "")).to_json() == {"tcp": ["0-65535"]}
        assert PortSet.from_edge(_rule("udp", None, NACL)).to_json() == {"udp": ["0-65535"]}

    def test_empty_port_list_on_other_edges_is_no_ports(self):
        assert PortSet.from_edge(_rule("TCP", "", EXPOSED)).is_empty()
        assert PortSet.from_edge(_rule(None, "", EXPOSED)).is_empty()

    def test_merged_mixed_protocol_edge_applies_ports_to_each(self):
        ports = PortSet.from_edge(_rule("TCP,UDP", "22,53"))
        assert ports.to_json() == {"tcp": ["22", "53"], "udp": ["22", "53"]}

    def test_merged_edge_with_portless_protocol(self):
        ports = PortSet.from_edge(_rule("TCP,ICMP", "22"))
        assert ports.to_json() == {"tcp": ["22"], "icmp": []}

    def test_missing_protocol_with_ports_goes_to_ported_protocols(self):
        ports = PortSet.from_edge(_rule(None, "443"))
        assert ports.to_json() == {"tcp": ["443"], "udp": ["443"], "sctp": ["443"]}

    def test_missing_protocol_without_ports_on_rule_is_everything(self):
        assert PortSet.from_edge(_rule(None, None)) == PortSet.all()

    def test_ports_list_is_added(self):
        ports = PortSet.from_edge(_rule("TCP", "80", ports=[22, "443", "junk", 70000]))
        assert ports.to_json() == {"tcp": ["22", "80", "443"]}

    def test_ports_list_without_protocol(self):
        ports = PortSet.from_edge(_rule(None, "", EXPOSED, ports=[22]))
        assert ports.ranges("tcp") == ((22, 22),)

    def test_unknown_protocol_is_other(self):
        assert PortSet.from_edge(_rule("41", "")).to_json() == {"other": []}

    def test_unparsable_ports_open_nothing(self):
        assert PortSet.from_edge(_rule("TCP", "-1")).is_empty()


class TestQueries:
    def setup_method(self):
        self.ports = PortSet({"tcp": [(22, 22), (8000, 8100)], "icmp": []})

    def test_contains(self):
        assert self.ports.contains("tcp", 22)
        assert self.ports.contains("6", 8050)
        assert not self.ports.contains("tcp", 23)
        assert not self.ports.contains("udp", 22)
        assert self.ports.contains("tcp")
        assert self.ports.contains("ICMP")
        assert self.ports.contains("icmp", 9999)  # port ignored for port-less
        assert not self.ports.contains("ALL")
        assert PortSet.all().contains("ALL", 5)

    def test_in_operator(self):
        assert ("tcp", 22) in self.ports
        assert ("tcp", 23) not in self.ports
        assert "icmp" in self.ports
        assert "udp" not in self.ports

    def test_iteration(self):
        assert list(self.ports) == [("tcp", (22, 22)), ("tcp", (8000, 8100)), ("icmp", None)]

    def test_ranges(self):
        assert self.ports.ranges("TCP") == ((22, 22), (8000, 8100))
        assert self.ports.ranges("icmp") == ()
        assert self.ports.ranges("udp") == ()
        assert self.ports.ranges("ALL") == ()


class TestForms:
    def test_json_form(self):
        ports = PortSet({"icmp": [], "udp": [(53, 53)], "tcp": [(8000, 8100), (22, 22)]})
        assert ports.to_json() == {"tcp": ["22", "8000-8100"], "udp": ["53"], "icmp": []}
        assert list(ports.to_json()) == ["tcp", "udp", "icmp"]
        assert json.loads(json.dumps(ports.to_json())) == ports.to_json()

    def test_string_form(self):
        ports = PortSet({"icmp": [], "tcp": [(22, 22), (8000, 8100)]})
        assert str(ports) == "tcp:22,8000-8100;icmp"
        assert repr(ports) == "PortSet('tcp:22,8000-8100;icmp')"

    def test_round_trips(self):
        ports = PortSet({"icmp": [], "tcp": [(22, 22), (8000, 8100)], "other": []})
        assert PortSet.from_json(ports.to_json()) == ports
        assert PortSet.parse(str(ports)) == ports
        assert PortSet.parse(str(PortSet.all())) == PortSet.all()
        assert PortSet.parse("") == PortSet.empty()

    def test_from_json_star(self):
        assert PortSet.from_json({"tcp": ["*"]}).ranges("tcp") == ((0, 65535),)

    def test_immutable_hashable_copyable(self):
        ports = PortSet.of("tcp", [(22, 22)])
        with pytest.raises(AttributeError):
            ports.anything = 1  # type: ignore[attr-defined]
        assert hash(ports) == hash(PortSet.from_json({"tcp": ["22"]}))
        assert len({ports, PortSet.of("TCP", [(22, 22)])}) == 1
        assert copy.copy(ports) == ports
        assert copy.deepcopy(ports) == ports
        assert pickle.loads(pickle.dumps(ports)) == ports
        assert ports != "tcp:22"


# --- randomized properties against a brute-force set model ----------------

_ZONES = ((0, 120), (1000, 1100), (65400, 65535))


def _random_intervals(rng: random.Random) -> list[tuple[int, int]]:
    out = []
    for _ in range(rng.randint(0, 4)):
        low_zone, high_zone = rng.choice(_ZONES)
        low = rng.randint(low_zone, high_zone)
        out.append((low, min(high_zone, low + rng.randint(0, 30))))
    return out


def _random_portset(rng: random.Random) -> PortSet:
    mapping = {}
    for name in rng.sample(ALL_PROTOCOL_NAMES, rng.randint(0, len(ALL_PROTOCOL_NAMES))):
        mapping[name] = [] if name in PORTLESS_PROTOCOL_NAMES else _random_intervals(rng)
    return PortSet(mapping)


def _model(ports: PortSet) -> set[tuple[str, int | None]]:
    out: set[tuple[str, int | None]] = set()
    for name, interval in ports:
        if interval is None:
            out.add((name, None))
        else:
            out.update((name, port) for port in range(interval[0], interval[1] + 1))
    return out


def _is_normalised(ports: PortSet) -> bool:
    for name in ports.protocols():
        if name in PORTLESS_PROTOCOL_NAMES:
            continue
        intervals = ports.ranges(name)
        if not intervals or any(low > high for low, high in intervals):
            return False
        if any(a[1] + 1 >= b[0] for a, b in zip(intervals, intervals[1:])):
            return False
    return True


_RANDOM_CASES = 400


@pytest.fixture(scope="module")
def triples() -> list[tuple[PortSet, PortSet, PortSet]]:
    rng = random.Random(20261213)
    return [
        (_random_portset(rng), _random_portset(rng), _random_portset(rng))
        for _ in range(_RANDOM_CASES)
    ]


class TestAlgebraProperties:
    def test_operations_match_the_set_model(self, triples):
        for a, b, _c in triples:
            assert _model(a | b) == _model(a) | _model(b)
            assert _model(a & b) == _model(a) & _model(b)
            assert _model(a - b) == _model(a) - _model(b)
            assert (a <= b) == (_model(a) <= _model(b))

    def test_results_are_normalised(self, triples):
        for a, b, _c in triples:
            for result in (a, a | b, a & b, a - b):
                assert _is_normalised(result)

    def test_lattice_laws(self, triples):
        for a, b, c in triples:
            assert a | b == b | a
            assert a & b == b & a
            assert (a | b) | c == a | (b | c)
            assert (a & b) & c == a & (b & c)
            assert a & (b | c) == (a & b) | (a & c)
            assert a | (b & c) == (a | b) & (a | c)
            assert a | a == a and a & a == a
            assert a | (a & b) == a and a & (a | b) == a

    def test_difference_laws(self, triples):
        everything = PortSet.all()
        for a, b, c in triples:
            assert a - b == a & (everything - b)
            assert (a - b) & b == PortSet.empty()
            assert (a - b) | (a & b) == a
            assert everything - (a | b) == (everything - a) & (everything - b)
            assert everything - (a & b) == (everything - a) | (everything - b)
            assert a - (b | c) == (a - b) - c

    def test_identities(self, triples):
        everything, empty = PortSet.all(), PortSet.empty()
        for a, _b, _c in triples:
            assert a | empty == a and a & everything == a
            assert a & empty == empty and a - a == empty
            assert a <= everything and empty <= a
            assert everything - (everything - a) == a

    def test_membership_matches_the_model(self, triples):
        rng = random.Random(7)
        for a, _b, _c in triples:
            model = _model(a)
            for _ in range(20):
                name = rng.choice(ALL_PROTOCOL_NAMES)
                port = rng.choice([rng.randint(0, 120), rng.randint(65400, 65535), 1050])
                key = (name, None) if name in PORTLESS_PROTOCOL_NAMES else (name, port)
                assert a.contains(name, port) == (key in model)

    def test_forms_round_trip(self, triples):
        for a, _b, _c in triples:
            assert PortSet.from_json(a.to_json()) == a
            assert PortSet.parse(str(a)) == a
            assert hash(PortSet.parse(str(a))) == hash(a)

    def test_round_trip_through_parse_port_ranges(self, triples):
        for a, _b, _c in triples:
            for name in PORTED_PROTOCOL_NAMES:
                text = ",".join(a.to_json().get(name, []))
                if text:
                    assert parse_port_ranges(text, name) == a.ranges(name)
                    assert PortSet.from_port_range(text, name) == PortSet.of(name, a.ranges(name))
