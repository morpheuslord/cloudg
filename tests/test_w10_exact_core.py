"""The ordered rule walk and the series / parallel composition of Tier B."""

from __future__ import annotations

import random

from cloudg.graph._exact_core import (
    ALL,
    EMPTY,
    IPV4,
    IPV6,
    Rule,
    RuleRef,
    Segment,
    Verdict,
    describe,
    first_match,
    ip_in_prefixes,
    parallel,
    per_protocol,
    series,
    source_families,
    unknown,
)
from cloudg.graph.portset import PortSet

BOTH = frozenset({IPV4, IPV6})
IMPLICIT = RuleRef("test", "filter", "f", "*", "deny")


def _tcp(*ports: int) -> PortSet:
    return PortSet.of("tcp", [(p, p) for p in ports])


def _rule(order: int, action: str, ports: PortSet, families=BOTH, certain=True) -> Rule:
    ref = RuleRef("test", "filter", "f", str(order), action)
    return Rule(order, action, ports, ref, frozenset(families), certain)


def _partition(verdict: Verdict) -> bool:
    parts = [verdict.allowed_ports(), verdict.possible_ports(), verdict.blocked_ports()]
    disjoint = all((a & b).is_empty() for i, a in enumerate(parts) for b in parts[i + 1 :])
    return disjoint and (parts[0] | parts[1] | parts[2]) == ALL


class TestSources:
    def test_whole_internet_spellings_by_family(self):
        assert source_families("0.0.0.0/0") == {IPV4}
        assert source_families(" ::/0 ") == {IPV6}
        assert source_families("Internet") == BOTH
        assert source_families("*") == BOTH

    def test_anything_else_is_not_the_internet(self):
        for value in ("10.0.0.0/8", "203.0.113.0/24", "VirtualNetwork", "", None, "sg-1"):
            assert source_families(value) == frozenset()

    def test_ip_in_prefixes(self):
        assert ip_in_prefixes(["10.0.1.4"], ["10.0.0.0/16"]) is True
        assert ip_in_prefixes(["10.0.1.4"], ["10.9.0.0/16"]) is False
        assert ip_in_prefixes([], ["10.0.0.0/16"]) is None
        assert ip_in_prefixes(["10.0.1.4"], ["Storage"]) is None
        assert ip_in_prefixes(["10.0.1.4"], ["Storage", "10.0.0.0/8"]) is True
        assert ip_in_prefixes(["10.0.1.4"], ["::/0"]) is False


class TestFirstMatch:
    def test_first_matching_rule_wins(self):
        verdict = first_match(
            [_rule(200, "allow", _tcp(22)), _rule(100, "deny", _tcp(22))], IPV4, IMPLICIT
        )
        assert verdict.allowed_ports().is_empty()
        assert verdict.blocked_ports() == ALL
        assert verdict.decide("tcp", 22)[1].chain[0].rule == "100"

    def test_unmatched_traffic_meets_the_implicit_rule(self):
        verdict = first_match([_rule(100, "allow", _tcp(443))], IPV4, IMPLICIT)
        assert verdict.allowed_ports() == _tcp(443)
        assert verdict.decide("udp", 53)[1].chain == (IMPLICIT,)
        assert _partition(verdict)

    def test_rules_of_another_family_are_skipped(self):
        rules = [_rule(100, "deny", _tcp(22), {IPV6}), _rule(200, "allow", _tcp(22), {IPV4})]
        assert first_match(rules, IPV4, IMPLICIT).allowed_ports() == _tcp(22)
        assert first_match(rules, IPV6, IMPLICIT).allowed_ports().is_empty()

    def test_deny_wins_a_tie(self):
        rules = [_rule(1000, "allow", _tcp(22, 80)), _rule(1000, "deny", _tcp(22))]
        verdict = first_match(rules, IPV4, IMPLICIT)
        assert verdict.allowed_ports() == _tcp(80)

    def test_uncertain_rule_makes_its_part_possible(self):
        rules = [_rule(100, "deny", _tcp(22), certain=False), _rule(200, "allow", _tcp(22, 80))]
        verdict = first_match(rules, IPV4, IMPLICIT)
        assert verdict.possible_ports() == _tcp(22)
        assert verdict.allowed_ports() == _tcp(80)
        assert _partition(verdict)

    def test_random_rule_lists_partition_the_traffic(self):
        rng = random.Random(7)
        for _ in range(200):
            rules = [
                _rule(
                    rng.randint(1, 20),
                    rng.choice(["allow", "deny"]),
                    PortSet.of(
                        rng.choice(["tcp", "udp", "icmp", "ALL"]),
                        [(rng.randint(0, 100), rng.randint(100, 70000))],
                    ),
                    rng.choice([BOTH, {IPV4}, {IPV6}, set()]),
                    rng.random() < 0.8,
                )
                for _ in range(rng.randint(0, 6))
            ]
            assert _partition(first_match(rules, rng.choice([IPV4, IPV6]), IMPLICIT))


class TestComposition:
    def _verdict(self, allowed: PortSet, possible: PortSet = EMPTY) -> Verdict:
        ref = RuleRef("test", "filter", "x", "1", "allow")
        blocked = ALL - allowed - possible
        return Verdict(
            (Segment(allowed, (ref,)),) if allowed else (),
            (Segment(possible, (ref,), "why"),) if possible else (),
            (Segment(blocked, (IMPLICIT,)),) if blocked else (),
        )

    def test_series_intersects(self):
        result = series(self._verdict(_tcp(22, 80)), self._verdict(_tcp(22, 443)))
        assert result.allowed_ports() == _tcp(22)
        assert result.decide("tcp", 22)[1].chain[0].filter_kind == "filter"
        assert len(result.decide("tcp", 22)[1].chain) == 2
        assert _partition(result)

    def test_series_possible_where_either_is_only_possible(self):
        result = series(self._verdict(_tcp(22), _tcp(80)), self._verdict(_tcp(22, 80)))
        assert result.allowed_ports() == _tcp(22)
        assert result.possible_ports() == _tcp(80)
        assert result.decide("tcp", 80)[1].note == "why"

    def test_parallel_unites(self):
        result = parallel([self._verdict(_tcp(22)), self._verdict(_tcp(443), _tcp(22, 80))])
        assert result.allowed_ports() == _tcp(22, 443)
        assert result.possible_ports() == _tcp(80)
        assert _partition(result)

    def test_unknown_is_all_possible_and_approximate(self):
        verdict = unknown("missing")
        assert verdict.possible_ports() == ALL
        assert verdict.approximate and verdict.notes == ("missing",)
        assert series(verdict, self._verdict(_tcp(22))).approximate

    def test_restrict(self):
        verdict = self._verdict(_tcp(22)).restrict(_tcp(22, 80))
        assert verdict.allowed_ports() == _tcp(22)
        assert verdict.blocked_ports() == _tcp(80)

    def test_helpers(self):
        assert describe(ALL) == "all traffic"
        assert describe(_tcp(22)) == "tcp:22"
        assert [name for name, _part in per_protocol(_tcp(22) | PortSet.of("icmp"))] == [
            "tcp",
            "icmp",
        ]
        assert str(RuleRef("aws", "nacl-inbound", "acl-1", "100", "deny", "tcp:22")) == (
            "nacl-inbound acl-1 rule 100 deny: tcp:22"
        )
