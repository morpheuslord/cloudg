"""Tier B on AWS: NACL order, deny entries, statelessness and SG union."""

from __future__ import annotations

import random

import networkx as nx

from cloudg.collectors.aws import _sg_ingress_edges
from cloudg.graph.builder import GraphBuilder
from cloudg.graph.exact_reachability import (
    STATUS_APPROXIMATE,
    STATUS_EXACT,
    ExactReachability,
)
from cloudg.graph.portset import PortSet
from cloudg.schema.models import AssetType, CloudAsset, CloudProvider, EdgeType, NetworkEdge

INTERNET = "0.0.0.0/0"
INTERNET6 = "::/0"


def _tcp(*ports: int) -> PortSet:
    return PortSet.of("tcp", [(p, p) for p in ports])


def entry(
    number: int,
    action: str,
    *,
    cidr: str = INTERNET,
    protocol: str = "-1",
    ports: tuple[int, int] | None = None,
    egress: bool = False,
) -> dict:
    """One DescribeNetworkAcls entry."""
    item = {
        "RuleNumber": number,
        "RuleAction": action,
        "Egress": egress,
        "Protocol": protocol,
        "CidrBlock" if ":" not in cidr else "Ipv6CidrBlock": cidr,
    }
    if ports is not None:
        item["PortRange"] = {"From": ports[0], "To": ports[1]}
    return item


def open_nacl() -> list[dict]:
    """The default NACL: allow everything both ways, then the * deny."""
    return [
        entry(100, "allow"),
        entry(32767, "deny"),
        entry(100, "allow", egress=True),
        entry(32767, "deny", egress=True),
    ]


def perm(protocol: str, low: int, high: int, *cidrs: str, prefix_lists=()) -> dict:
    """One IpPermission."""
    return {
        "IpProtocol": protocol,
        "FromPort": low,
        "ToPort": high,
        "IpRanges": [{"CidrIp": c} for c in cidrs if ":" not in c],
        "Ipv6Ranges": [{"CidrIpv6": c} for c in cidrs if ":" in c],
        "PrefixListIds": [{"PrefixListId": p} for p in prefix_lists],
        "UserIdGroupPairs": [],
    }


def _asset(aid: str, asset_type: AssetType, arn: str, **metadata) -> CloudAsset:
    return CloudAsset(
        id=aid,
        name=aid,
        asset_type=asset_type,
        provider=CloudProvider.AWS,
        arn=arn,
        metadata=metadata,
    )


def sg_asset(group_id: str, rules: list[dict]) -> CloudAsset:
    return _asset(
        group_id,
        AssetType.SECURITY_GROUP,
        f"arn:aws:ec2:us-east-1:111111111111:security-group/{group_id}",
        group_id=group_id,
        ingress_rules=rules,
        egress_rules=[],
    )


def nacl_asset(entries: list[dict] | None, subnet: str = "subnet-1") -> CloudAsset:
    metadata = {
        "network_acl_id": "acl-1",
        "associations": [{"SubnetId": subnet, "NetworkAclId": "acl-1"}],
    }
    if entries is not None:
        metadata["entries"] = entries
    return _asset(
        "acl-1", AssetType.NACL, "arn:aws:ec2:us-east-1:111111111111:network-acl/acl-1", **metadata
    )


def vm_asset(groups: list[str], subnet: str | None = "subnet-1", aid: str = "vm") -> CloudAsset:
    return _asset(
        aid,
        AssetType.EC2,
        f"arn:aws:ec2:us-east-1:111111111111:instance/{aid}",
        subnet_id=subnet,
        security_groups=groups,
    )


def estate(
    sg_rules: list[dict],
    entries: list[dict] | None,
    *,
    vm: CloudAsset | None = None,
    extra_assets: list[CloudAsset] | None = None,
    wide_edge: bool = False,
) -> tuple[nx.DiGraph, list[CloudAsset]]:
    """One VM in subnet-1 behind sg-1 and acl-1, with real SG rule edges.

    ``wide_edge`` adds an all-ports internet rule edge into sg-1 so that
    Tier A lets everything through and Tier B alone narrows it.
    """
    vm = vm or vm_asset(["sg-1"])
    assets = [sg_asset("sg-1", sg_rules), vm]
    if entries is not False:
        assets.append(nacl_asset(entries))
    assets += extra_assets or []
    edges = _sg_ingress_edges("sg-1", sg_rules)
    for group in vm.metadata.get("security_groups") or []:
        edges.append(
            NetworkEdge(
                source_id=vm.id,
                target_id=group,
                edge_type=EdgeType.ATTACHED_TO,
                relationship="PROTECTED_BY_SG",
            )
        )
    if wide_edge:
        for group in vm.metadata.get("security_groups") or []:
            edges.append(
                NetworkEdge(
                    source_id=INTERNET,
                    target_id=group,
                    edge_type=EdgeType.SECURITY_GROUP_RULE,
                    port_range="0-65535",
                    protocol="ALL",
                    cidr=INTERNET,
                )
            )
    builder = GraphBuilder()
    builder.build(assets, edges)
    return builder.graph, assets


def exact(*args, **kwargs) -> ExactReachability:
    graph, assets = estate(*args, **kwargs)
    return ExactReachability(graph, assets=assets)


WEB = [perm("tcp", 22, 22, INTERNET), perm("tcp", 443, 443, INTERNET)]


class TestNaclAndGroupInSeries:
    def test_open_nacl_keeps_the_group_ports(self):
        tier = exact(WEB, open_nacl())
        assert tier.definite("vm") == _tcp(22, 443)
        assert tier.possible("vm").is_empty()
        assert tier.node("vm").status == STATUS_EXACT

    def test_chain_names_each_filter_in_order(self):
        tier = exact(WEB, open_nacl())
        chain = tier.rule_chain("vm", "tcp", 22)
        assert [(r.filter_kind, r.rule, r.action) for r in chain] == [
            ("nacl-inbound", "100", "allow"),
            ("nacl-outbound", "100", "allow"),
            ("security-group", "inbound", "allow"),
        ]
        assert chain[2].filter_id == "sg-1"
        assert "tcp:22" in chain[2].detail

    def test_lower_numbered_deny_blocks(self):
        """https://docs.aws.amazon.com/vpc/latest/userguide/nacl-rules.html: lowest first."""
        entries = [entry(90, "deny", protocol="6", ports=(22, 22))] + open_nacl()
        tier = exact(WEB, entries)
        assert tier.definite("vm") == _tcp(443)
        assert tier.blocked("vm") == _tcp(22)
        status, segment = tier.decision("vm", "tcp", 22)
        assert status == "blocked"
        assert [(r.filter_kind, r.rule, r.action) for r in segment.chain] == [
            ("nacl-inbound", "90", "deny")
        ]

    def test_rule_order_decides_not_rule_kind(self):
        """The same deny numbered after the allow never matches."""
        entries = [entry(110, "deny", protocol="6", ports=(22, 22))] + open_nacl()
        tier = exact(WEB, entries)
        assert tier.definite("vm") == _tcp(22, 443)

    def test_star_rule_denies_the_rest(self):
        entries = [
            entry(100, "allow", protocol="6", ports=(443, 443)),
            entry(32767, "deny"),
            entry(100, "allow", egress=True),
        ]
        tier = exact(WEB, entries)
        assert tier.definite("vm") == _tcp(443)
        assert tier.rule_chain("vm", "tcp", 22)[0].rule == "*"

    def test_group_narrows_an_open_nacl(self):
        tier = exact([perm("tcp", 443, 443, INTERNET)], open_nacl(), wide_edge=True)
        assert tier.definite("vm") == _tcp(443)
        assert tier.blocked("vm") == PortSet.all() - _tcp(443)
        chain = tier.rule_chain("vm", "udp", 53)
        assert chain[-1].filter_kind == "security-group" and chain[-1].action == "deny"


class TestStatelessReply:
    """https://docs.aws.amazon.com/vpc/latest/userguide/custom-network-acl.html."""

    def _entries(self, outbound: list[dict]) -> list[dict]:
        return [entry(100, "allow"), entry(32767, "deny")] + outbound

    def test_reply_blocked_makes_it_only_possible(self):
        outbound = [entry(100, "allow", protocol="6", ports=(443, 443), egress=True)]
        tier = exact(WEB, self._entries(outbound))
        assert tier.definite("vm").is_empty()
        assert tier.possible("vm") == _tcp(22, 443)
        status, segment = tier.decision("vm", "tcp", 22)
        assert status == "possible"
        assert "ephemeral" in segment.note

    def test_ephemeral_range_makes_it_definite(self):
        outbound = [entry(100, "allow", protocol="6", ports=(1024, 65535), egress=True)]
        tier = exact(WEB, self._entries(outbound))
        assert tier.definite("vm") == _tcp(22, 443)
        assert tier.rule_chain("vm", "tcp", 443)[1].filter_kind == "nacl-outbound"

    def test_partial_ephemeral_range_is_only_possible(self):
        outbound = [entry(100, "allow", protocol="6", ports=(32768, 65535), egress=True)]
        tier = exact(WEB, self._entries(outbound))
        assert tier.definite("vm").is_empty()

    def test_reply_check_is_per_protocol(self):
        rules = [perm("tcp", 22, 22, INTERNET), perm("udp", 53, 53, INTERNET)]
        outbound = [entry(100, "allow", protocol="17", ports=(1024, 65535), egress=True)]
        tier = exact(rules, self._entries(outbound))
        assert tier.definite("vm") == PortSet.of("udp", [(53, 53)])
        assert tier.possible("vm") == _tcp(22)

    def test_outbound_deny_before_allow_counts(self):
        outbound = [
            entry(50, "deny", protocol="6", ports=(40000, 40000), egress=True),
            entry(100, "allow", egress=True),
        ]
        tier = exact(WEB, self._entries(outbound))
        assert tier.definite("vm").is_empty()


class TestMissingData:
    def test_entries_not_collected_falls_back_to_tier_a(self):
        tier = exact(WEB, None)
        result = tier.node("vm")
        assert result.status == STATUS_APPROXIMATE
        assert result.definite.is_empty()
        assert result.possible == _tcp(22, 443)
        assert any("entries" in note for note in result.notes)
        assert tier.findings() == []

    def test_no_nacl_for_the_subnet(self):
        graph, assets = estate(WEB, None)
        assets = [a for a in assets if a.asset_type != AssetType.NACL]
        tier = ExactReachability(graph, assets=assets)
        assert tier.definite("vm").is_empty()
        assert tier.possible("vm") == _tcp(22, 443)

    def test_no_subnet_recorded(self):
        tier = exact(WEB, open_nacl(), vm=vm_asset(["sg-1"], subnet=None))
        assert tier.node("vm").status == STATUS_APPROXIMATE
        assert tier.definite("vm").is_empty()

    def test_group_not_collected_still_lets_the_known_group_decide(self):
        vm = vm_asset(["sg-1", "sg-gone"])
        tier = exact(WEB, open_nacl(), vm=vm, wide_edge=True)
        assert tier.definite("vm") == _tcp(22, 443)
        assert tier.possible("vm") == PortSet.all() - _tcp(22, 443)
        assert tier.blocked("vm").is_empty()

    def test_without_assets_nothing_is_definite(self):
        graph, _assets = estate(WEB, open_nacl())
        tier = ExactReachability(graph)
        assert tier.definite("vm").is_empty()
        assert tier.possible("vm") == _tcp(22, 443)


class TestSources:
    def test_private_source_never_matches_the_internet(self):
        rules = [perm("tcp", 22, 22, "10.0.0.0/8"), perm("tcp", 443, 443, INTERNET)]
        tier = exact(rules, open_nacl(), wide_edge=True)
        assert tier.definite("vm") == _tcp(443)
        assert _tcp(22) <= tier.blocked("vm")

    def test_ipv6_clients_are_evaluated_apart(self):
        """A v4 deny does not stop v6 clients; a v6 deny does."""
        rules = [perm("tcp", 22, 22, INTERNET6)]
        entries = [
            entry(90, "deny", protocol="6", ports=(22, 22)),
            entry(100, "allow", cidr=INTERNET6),
            entry(100, "allow", cidr=INTERNET6, egress=True),
        ]
        tier = exact(rules, entries, wide_edge=True)
        assert tier.definite("vm") == _tcp(22)
        entries.insert(0, entry(80, "deny", cidr=INTERNET6, protocol="6", ports=(22, 22)))
        tier = exact(rules, entries, wide_edge=True)
        assert tier.definite("vm").is_empty()

    def test_ipv4_rule_does_not_admit_ipv6_only_traffic(self):
        rules = [perm("tcp", 22, 22, INTERNET)]
        entries = [
            entry(100, "allow", cidr=INTERNET6),
            entry(100, "allow", cidr=INTERNET6, egress=True),
        ]
        tier = exact(rules, entries)
        assert tier.definite("vm").is_empty()

    def test_prefix_list_sources(self):
        rules = [perm("tcp", 22, 22, prefix_lists=["pl-1"])]
        tier = exact(rules, open_nacl(), wide_edge=True)
        assert tier.definite("vm").is_empty()
        assert tier.possible("vm") == _tcp(22)

        def prefix_list(cidr: str) -> CloudAsset:
            return _asset(
                "pl-1",
                AssetType.PREFIX_LIST,
                "arn:aws:ec2:us-east-1:111111111111:prefix-list/pl-1",
                prefix_list_id="pl-1",
                entries=[{"cidr": cidr}],
            )

        tier = exact(rules, open_nacl(), wide_edge=True, extra_assets=[prefix_list(INTERNET)])
        assert tier.definite("vm") == _tcp(22)
        tier = exact(rules, open_nacl(), wide_edge=True, extra_assets=[prefix_list("10.0.0.0/8")])
        assert tier.definite("vm").is_empty() and tier.possible("vm").is_empty()

    def test_all_protocol_and_icmp_rules(self):
        rules = [perm("-1", -1, -1, INTERNET)]
        tier = exact(rules, open_nacl())
        assert tier.definite("vm") == PortSet.all()
        rules = [perm("icmp", 8, 0, INTERNET)]
        tier = exact(rules, open_nacl(), wide_edge=True)
        assert tier.definite("vm") == PortSet.of("icmp")


class TestGroupsUnion:
    def test_groups_on_one_interface_are_united(self):
        vm = vm_asset(["sg-1", "sg-2"])
        extra = [sg_asset("sg-2", [perm("tcp", 3389, 3389, INTERNET)])]
        tier = exact(WEB, open_nacl(), vm=vm, extra_assets=extra, wide_edge=True)
        assert tier.definite("vm") == _tcp(22, 443, 3389)
        assert tier.rule_chain("vm", "tcp", 3389)[-1].filter_id == "sg-2"


# --- invariants on random estates -----------------------------------------------

_PROTOCOLS = ["-1", "6", "17", "1"]


def _random_entry(rng: random.Random, egress: bool) -> dict:
    protocol = rng.choice(_PROTOCOLS)
    low = rng.choice([0, 22, 80, 443, 1024, 3389, 40000])
    ports = (low, min(65535, low + rng.choice([0, 0, 10, 1000, 65535])))
    cidr = rng.choice([INTERNET, INTERNET, INTERNET6, "10.0.0.0/8"])
    return entry(
        rng.randint(1, 200) * 10,
        rng.choice(["allow", "allow", "deny"]),
        cidr=cidr,
        protocol=protocol,
        ports=ports if protocol in ("6", "17") else None,
        egress=egress,
    )


def _random_entries(rng: random.Random) -> list[dict]:
    entries: dict[tuple[bool, int], dict] = {}
    for egress in (False, True):
        for _ in range(rng.randint(0, 6)):
            item = _random_entry(rng, egress)
            entries[(egress, item["RuleNumber"])] = item
        entries[(egress, 32767)] = entry(32767, "deny", egress=egress)
    return list(entries.values())


def _random_rules(rng: random.Random) -> list[dict]:
    rules = []
    for _ in range(rng.randint(0, 4)):
        protocol = rng.choice(["tcp", "udp", "-1", "icmp"])
        low = rng.choice([22, 80, 443, 3306, 8000])
        cidr = rng.choice([INTERNET, INTERNET6, "192.168.0.0/16"])
        rules.append(perm(protocol, low, low + rng.choice([0, 100]), cidr))
    return rules


def _closed(tier: ExactReachability, node: str) -> PortSet:
    return tier.definite(node) | tier.possible(node)


def test_random_estates_definite_is_within_tier_a_and_parts_partition_it():
    rng = random.Random(1010)
    for _ in range(150):
        graph, assets = estate(
            _random_rules(rng), _random_entries(rng), wide_edge=rng.random() < 0.5
        )
        tier = ExactReachability(graph, assets=assets)
        for node, result in tier.compute().items():
            tier_a = tier.tier_a().ports_of(node)
            assert result.definite <= tier_a
            assert (result.definite | result.possible | result.blocked) == tier_a
            assert (result.definite & result.possible).is_empty()
            assert (result.definite & result.blocked).is_empty()


def test_random_estates_adding_a_deny_never_grows_the_answer():
    rng = random.Random(2020)
    for _ in range(150):
        rules, entries = _random_rules(rng), _random_entries(rng)
        before = exact(rules, entries, wide_edge=True)
        deny = _random_entry(rng, rng.random() < 0.3)
        deny["RuleAction"] = "deny"
        taken = {(e["Egress"], e["RuleNumber"]) for e in entries}
        if (deny["Egress"], deny["RuleNumber"]) in taken:
            continue
        after = exact(rules, entries + [deny], wide_edge=True)
        assert after.definite("vm") <= before.definite("vm")
        assert _closed(after, "vm") <= _closed(before, "vm")
