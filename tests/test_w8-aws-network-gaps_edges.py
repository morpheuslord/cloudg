"""Edge builders of the opt-in ``aws.extended_network_edges`` option
(:mod:`cloudg.collectors.aws_services_network`), without AWS calls."""

from __future__ import annotations

import asyncio
from typing import Any

import pytest

from cloudg.collectors import aws_services_network as net
from cloudg.collectors.aws import AsyncAWSCollector, apply_network_edge_options
from cloudg.config import AWSConfig, CloudGConfig
from cloudg.graph.builder import GraphBuilder
from cloudg.graph.reachability import ReachabilityAnalyzer
from cloudg.schema.models import AssetType, CloudAsset, CloudProvider, EdgeType

ACCOUNT = "123456789012"


def _asset(asset_type: AssetType, name: str, **metadata: Any) -> CloudAsset:
    return CloudAsset(
        arn=f"arn:aws:ec2:us-east-1:{ACCOUNT}:{name}",
        name=name,
        asset_type=asset_type,
        provider=CloudProvider.AWS,
        region="us-east-1",
        account_id=ACCOUNT,
        metadata=metadata,
    )


def _sg(group_id: str, ingress: list[dict] | None = None, egress: list[dict] | None = None):
    return _asset(
        AssetType.SECURITY_GROUP,
        group_id,
        group_id=group_id,
        ingress_rules=ingress or [],
        egress_rules=egress or [],
    )


def _tcp(port: int, **sources: Any) -> dict[str, Any]:
    return {"IpProtocol": "tcp", "FromPort": port, "ToPort": port, **sources}


def _ctx(*assets: CloudAsset, prefix_lists: dict | None = None) -> net.EdgeContext:
    return net.build_context(list(assets), ACCOUNT, prefix_lists)


# ── IPv6 ranges ──


def test_ipv6_ingress_rule_becomes_internet_edge():
    sg = _sg("sg-a", ingress=[_tcp(22, Ipv6Ranges=[{"CidrIpv6": "::/0"}])])
    [edge] = net.sg_extended_edges(sg, _ctx(sg))
    assert (edge.source_id, edge.target_id) == ("::/0", sg.id)
    assert edge.edge_type == EdgeType.SECURITY_GROUP_RULE
    assert (edge.cidr, edge.direction, edge.port_range, edge.protocol) == (
        "::/0",
        "ingress",
        "22",
        "TCP",
    )
    assert edge.ports == [22]
    assert edge.properties["source_kind"] == "ipv6"


def test_ipv6_egress_rule_points_from_group():
    sg = _sg("sg-a", egress=[{"IpProtocol": "-1", "Ipv6Ranges": [{"CidrIpv6": "::/0"}]}])
    [edge] = net.sg_extended_edges(sg, _ctx(sg))
    assert (edge.source_id, edge.target_id, edge.direction) == (sg.id, "::/0", "egress")
    assert edge.ports == []
    assert (edge.port_range, edge.protocol) == ("0-65535", "ALL")


def test_ipv4_ranges_are_left_to_the_default_edges():
    sg = _sg("sg-a", ingress=[_tcp(22, IpRanges=[{"CidrIp": "0.0.0.0/0"}])])
    assert net.sg_extended_edges(sg, _ctx(sg)) == []


# ── Security group references ──


def test_group_pair_in_collection_links_the_groups():
    db = _sg("sg-db", ingress=[_tcp(5432, UserIdGroupPairs=[{"GroupId": "sg-app"}])])
    app = _sg("sg-app")
    [edge] = net.sg_extended_edges(db, _ctx(db, app))
    assert (edge.source_id, edge.target_id) == (app.id, db.id)
    assert edge.properties["cross_account"] is False
    assert edge.properties["group_id"] == "sg-app"
    assert edge.cidr is None


def test_cross_account_group_pair_is_a_stable_placeholder():
    pair = {"GroupId": "sg-app", "UserId": "999999999999"}
    db = _sg("sg-db", ingress=[_tcp(5432, UserIdGroupPairs=[pair])])
    # The same group id in this account must not be matched
    app = _sg("sg-app")
    [edge] = net.sg_extended_edges(db, _ctx(db, app))
    assert edge.source_id == "aws-sg:999999999999:sg-app"
    assert edge.properties["cross_account"] is True
    again = net.sg_extended_edges(db, _ctx(db, app))[0]
    assert again.source_id == edge.source_id


def test_unknown_group_in_same_account_is_a_placeholder():
    db = _sg("sg-db", ingress=[_tcp(5432, UserIdGroupPairs=[{"GroupId": "sg-gone"}])])
    [edge] = net.sg_extended_edges(db, _ctx(db))
    assert edge.source_id == f"aws-sg:{ACCOUNT}:sg-gone"
    assert edge.properties["cross_account"] is False


def test_self_reference_is_skipped():
    sg = _sg("sg-a", ingress=[_tcp(443, UserIdGroupPairs=[{"GroupId": "sg-a"}])])
    assert net.sg_extended_edges(sg, _ctx(sg)) == []


def test_group_pair_egress_points_to_the_peer():
    app = _sg("sg-app", egress=[_tcp(5432, UserIdGroupPairs=[{"GroupId": "sg-db"}])])
    db = _sg("sg-db")
    [edge] = net.sg_extended_edges(app, _ctx(app, db))
    assert (edge.source_id, edge.target_id, edge.direction) == (app.id, db.id, "egress")
    assert edge.description == "to security group sg-db"


# ── Prefix lists ──


def _pl_info(pid: str, *cidrs: str) -> net.PrefixListInfo:
    return net.PrefixListInfo(
        pid, f"aws-prefix-list:{pid}", name="corp", owner_id=ACCOUNT, cidrs=cidrs, resolved=True
    )


def test_prefix_list_with_internet_cidr_is_an_internet_source():
    sg = _sg("sg-a", ingress=[_tcp(22, PrefixListIds=[{"PrefixListId": "pl-1"}])])
    ctx = _ctx(sg, prefix_lists={"pl-1": _pl_info("pl-1", "10.0.0.0/8", "0.0.0.0/0")})
    [edge] = net.sg_extended_edges(sg, ctx)
    assert (edge.source_id, edge.target_id) == ("aws-prefix-list:pl-1", sg.id)
    assert edge.cidr == "0.0.0.0/0"
    assert edge.properties["internet"] is True
    assert edge.properties["prefix_list_cidrs"] == ["10.0.0.0/8", "0.0.0.0/0"]


def test_private_prefix_list_has_no_cidr():
    sg = _sg("sg-a", ingress=[_tcp(22, PrefixListIds=[{"PrefixListId": "pl-1"}])])
    ctx = _ctx(sg, prefix_lists={"pl-1": _pl_info("pl-1", "10.0.0.0/8")})
    [edge] = net.sg_extended_edges(sg, ctx)
    assert edge.cidr is None
    assert edge.properties["internet"] is False


def test_unread_prefix_list_is_an_unresolved_placeholder():
    sg = _sg("sg-a", ingress=[_tcp(443, PrefixListIds=[{"PrefixListId": "pl-x"}])])
    [edge] = net.sg_extended_edges(sg, _ctx(sg))
    assert edge.source_id == "aws-prefix-list:pl-x"
    assert edge.properties["resolved"] is False
    assert edge.cidr is None


def test_collected_prefix_list_asset_is_the_node():
    pl = _asset(
        AssetType.PREFIX_LIST,
        "pl-1",
        prefix_list_id="pl-1",
        owner_id=ACCOUNT,
        entry_count=3,
        entries=[{"cidr": "::/0"}, {"cidr": "10.0.0.0/8"}],
    )
    sg = _sg("sg-a", ingress=[_tcp(22, PrefixListIds=[{"PrefixListId": "pl-1"}])])
    lists = net.prefix_lists_from_assets([pl, sg])
    assert lists["pl-1"].node_id == pl.id
    assert lists["pl-1"].truncated is True
    assert lists["pl-1"].internet_cidr == "::/0"
    [edge] = net.sg_extended_edges(sg, _ctx(sg, pl, prefix_lists=lists))
    assert edge.source_id == pl.id
    assert edge.cidr == "::/0"


def test_referenced_prefix_list_ids_reads_both_directions():
    sg = _sg(
        "sg-a",
        ingress=[_tcp(22, PrefixListIds=[{"PrefixListId": "pl-1"}])],
        egress=[_tcp(443, PrefixListIds=[{"PrefixListId": "pl-2"}, {}])],
    )
    other = _asset(
        AssetType.VPC, "vpc-1", ingress_rules=[{"PrefixListIds": [{"PrefixListId": "x"}]}]
    )
    assert net.referenced_prefix_list_ids([sg, other]) == {"pl-1", "pl-2"}


class _FakePaginator:
    def __init__(self, pages: list[dict]) -> None:
        self._pages = pages

    def paginate(self, **_: Any):
        async def gen():
            for page in self._pages:
                yield page

        return gen()


class _FakeEc2:
    def __init__(self, entries: list[dict], fail: bool = False) -> None:
        self._entries = entries
        self._fail = fail

    async def describe_managed_prefix_lists(self, **_: Any) -> dict:
        if self._fail:
            raise RuntimeError("denied")
        return {"PrefixLists": [{"PrefixListName": "s3", "OwnerId": "AWS"}]}

    def get_paginator(self, _name: str) -> _FakePaginator:
        return _FakePaginator([{"Entries": self._entries[:1]}, {"Entries": self._entries[1:]}])


def test_fetch_prefix_list_reads_every_page():
    ec2 = _FakeEc2([{"Cidr": "1.0.0.0/8"}, {"Cidr": "2.0.0.0/8"}])
    info = asyncio.run(net.fetch_prefix_list(ec2, "pl-s3"))
    assert info.cidrs == ("1.0.0.0/8", "2.0.0.0/8")
    assert (info.resolved, info.truncated, info.owner_id) == (True, False, "AWS")
    assert info.node_id == "aws-prefix-list:pl-s3"


def test_fetch_prefix_list_caps_entries(monkeypatch):
    monkeypatch.setattr(net, "MAX_PREFIX_LIST_ENTRIES", 1)
    info = asyncio.run(net.fetch_prefix_list(_FakeEc2([{"Cidr": "a"}, {"Cidr": "b"}]), "pl-1"))
    assert info.cidrs == ("a",)
    assert info.truncated is True


def test_fetch_prefix_list_failure_is_unresolved():
    info = asyncio.run(net.fetch_prefix_list(_FakeEc2([], fail=True), "pl-1"))
    assert info == net.unresolved_prefix_list("pl-1")


# ── Network ACLs ──


def _entry(number: int, action: str, cidr: str = "0.0.0.0/0", **extra: Any) -> dict:
    key = "Ipv6CidrBlock" if ":" in cidr else "CidrBlock"
    return {
        "RuleNumber": number,
        "RuleAction": action,
        key: cidr,
        "Egress": extra.pop("egress", False),
        "Protocol": extra.pop("protocol", "-1"),
        **extra,
    }


def _nacl(*entries: dict) -> CloudAsset:
    return _asset(AssetType.NACL, "acl-1", network_acl_id="acl-1", entries=list(entries))


def test_default_nacl_gives_allow_edges_only():
    nacl = _nacl(
        _entry(100, "allow"),
        _entry(32767, "deny"),
        _entry(100, "allow", egress=True),
        _entry(32767, "deny", egress=True),
    )
    inbound, outbound = net.nacl_rule_edges(nacl)
    assert (inbound.source_id, inbound.target_id, inbound.direction) == (
        "0.0.0.0/0",
        nacl.id,
        "ingress",
    )
    assert (outbound.source_id, outbound.target_id, outbound.direction) == (
        nacl.id,
        "0.0.0.0/0",
        "egress",
    )
    for edge in (inbound, outbound):
        assert edge.edge_type == EdgeType.NACL_RULE
        assert edge.properties["rule_number"] == 100
        assert edge.properties["rule_action"] == "allow"
        assert edge.properties["deny_rules_before"] == []
    assert inbound.properties["egress"] is False and outbound.properties["egress"] is True
    assert (inbound.protocol, inbound.port_range) == ("ALL", "0-65535")
    assert outbound.ports == []


def test_deny_entries_never_become_edges():
    assert net.nacl_rule_edges(_nacl(_entry(10, "deny"), _entry(20, "deny", egress=True))) == []


def test_allow_fully_shadowed_by_earlier_deny_is_dropped():
    nacl = _nacl(
        _entry(100, "allow", protocol="6", PortRange={"From": 22, "To": 22}),
        _entry(50, "deny", protocol="tcp", PortRange={"From": 0, "To": 1024}),
    )
    assert net.nacl_rule_edges(nacl) == []


def test_partly_shadowed_allow_lists_the_deny():
    nacl = _nacl(
        _entry(50, "deny", cidr="10.0.0.0/8", protocol="6", PortRange={"From": 22, "To": 22}),
        _entry(100, "allow", protocol="6", PortRange={"From": 0, "To": 1023}),
    )
    [edge] = net.nacl_rule_edges(nacl)
    assert edge.properties["deny_rules_before"] == [
        {
            "rule_number": 50,
            "rule_action": "deny",
            "protocol": "TCP",
            "port_range": "22",
            "cidr": "10.0.0.0/8",
        }
    ]
    assert (edge.protocol, edge.port_range) == ("TCP", "0-1023")
    assert len(edge.ports) == 100


def test_deny_of_other_protocol_or_family_does_not_shadow():
    nacl = _nacl(
        _entry(10, "deny", protocol="17"),
        _entry(20, "deny", cidr="::/0"),
        _entry(30, "allow", protocol="6", PortRange={"From": 443, "To": 443}),
    )
    [edge] = net.nacl_rule_edges(nacl)
    assert edge.properties["deny_rules_before"] == []


def test_later_deny_does_not_shadow_earlier_allow():
    nacl = _nacl(_entry(200, "deny"), _entry(100, "allow"))
    [edge] = net.nacl_rule_edges(nacl)
    assert edge.properties["deny_rules_before"] == []


def test_ipv6_and_icmp_entries():
    nacl = _nacl(
        _entry(10, "allow", cidr="::/0", protocol="58", IcmpTypeCode={"Type": 8, "Code": 0}),
    )
    [edge] = net.nacl_rule_edges(nacl)
    assert (edge.source_id, edge.cidr, edge.protocol, edge.port_range) == (
        "::/0",
        "::/0",
        "ICMPV6",
        "8-0",
    )
    assert edge.ports == []


def test_icmp_deny_of_all_types_shadows_icmp_allow():
    nacl = _nacl(
        _entry(10, "deny", protocol="1", IcmpTypeCode={"Type": -1, "Code": -1}),
        _entry(20, "allow", protocol="1", IcmpTypeCode={"Type": 8, "Code": 0}),
    )
    assert net.nacl_rule_edges(nacl) == []


def test_entry_without_cidr_is_skipped():
    nacl = _nacl({"RuleNumber": 1, "RuleAction": "allow", "Egress": False, "Protocol": "-1"})
    assert net.nacl_rule_edges(nacl) == []


# ── Routes ──


def _route_table(*routes: dict) -> CloudAsset:
    return _asset(AssetType.ROUTE_TABLE, "rtb-1", route_table_id="rtb-1", routes=list(routes))


def _igw() -> CloudAsset:
    return _asset(AssetType.INTERNET_GATEWAY, "igw-1", internet_gateway_id="igw-1")


def test_split_blackhole_routes_keeps_order():
    routes = [
        {"GatewayId": "igw-1", "State": "active"},
        {"NatGatewayId": "nat-1", "State": "blackhole"},
        {"GatewayId": "local"},
    ]
    usable, blackhole = net.split_blackhole_routes(routes)
    assert usable == [routes[0], routes[2]]
    assert blackhole == [routes[1]]


def test_route_edge_carries_state_and_skips_blackhole_and_local():
    rt = _route_table(
        {"DestinationCidrBlock": "10.0.0.0/16", "GatewayId": "local", "State": "active"},
        {
            "DestinationCidrBlock": "0.0.0.0/0",
            "GatewayId": "igw-1",
            "State": "active",
            "Origin": "CreateRoute",
        },
        {"DestinationIpv6CidrBlock": "::/0", "GatewayId": "igw-1", "State": "active"},
        {"DestinationCidrBlock": "10.9.0.0/16", "NatGatewayId": "nat-gone", "State": "blackhole"},
    )
    igw = _igw()
    ctx = _ctx(rt, igw)
    [edge] = net.route_edges(rt, ctx)
    assert (edge.source_id, edge.target_id, edge.edge_type) == (rt.id, igw.id, EdgeType.ROUTE)
    assert edge.properties == {
        "state": "active",
        "destinations": ["0.0.0.0/0", "::/0"],
        "origins": ["CreateRoute"],
        "route_target": "igw-1",
    }


def test_blackhole_only_target_has_no_edge():
    rt = _route_table({"GatewayId": "igw-1", "State": "blackhole"})
    assert net.route_edges(rt, _ctx(rt, _igw())) == []


def test_route_edges_need_a_resolver():
    rt = _route_table({"GatewayId": "igw-1", "State": "active"})
    assert net.route_edges(rt, net.EdgeContext()) == []


# ── Entry point, order and reachability ──


def test_extended_edges_are_grouped_and_deterministic():
    sg = _sg("sg-a", ingress=[_tcp(22, Ipv6Ranges=[{"CidrIpv6": "::/0"}])])
    nacl = _nacl(_entry(100, "allow"))
    rt = _route_table({"GatewayId": "igw-1", "State": "active"})
    assets = [rt, nacl, sg, _igw()]
    ctx = net.build_context(assets, ACCOUNT)
    edges = net.extended_network_edges(assets, ctx)
    assert [e.edge_type for e in edges] == [
        EdgeType.SECURITY_GROUP_RULE,
        EdgeType.NACL_RULE,
        EdgeType.ROUTE,
    ]
    again = net.extended_network_edges(assets, net.build_context(assets, ACCOUNT))
    dump = [e.model_dump(exclude={"id"}) for e in edges]
    assert dump == [e.model_dump(exclude={"id"}) for e in again]


def test_build_context_skips_resolver_without_route_tables():
    assert net.build_context([_sg("sg-a")], ACCOUNT).resolve is None


def test_ipv6_only_opening_is_found_only_with_the_option():
    sg = _sg("sg-a", ingress=[_tcp(22, Ipv6Ranges=[{"CidrIpv6": "::/0"}])])

    def open_port_findings(edges):
        graph = GraphBuilder().build([sg], edges)
        return [f for f in ReachabilityAnalyzer(graph).generate_findings() if "port 22" in f.title]

    assert open_port_findings([]) == []
    [finding] = open_port_findings(net.sg_extended_edges(sg, _ctx(sg)))
    assert finding.resource_id == sg.id


# ── Option plumbing ──


def test_config_default_is_off():
    assert AWSConfig().extended_network_edges is False
    assert CloudGConfig().aws.extended_network_edges is False
    assert CloudGConfig.model_validate(
        {"aws": {"extended_network_edges": True}}
    ).aws.extended_network_edges


@pytest.mark.parametrize("enabled", [False, True])
def test_apply_network_edge_options(enabled):
    collector = AsyncAWSCollector(session=object(), account_id=ACCOUNT)
    assert collector.extended_network_edges is False
    result = apply_network_edge_options(collector, AWSConfig(extended_network_edges=enabled))
    assert result is collector
    assert collector.extended_network_edges is enabled


def test_apply_network_edge_options_ignores_other_collectors():
    class Other:
        pass

    other = Other()
    apply_network_edge_options(other, AWSConfig(extended_network_edges=True))
    assert not hasattr(other, "extended_network_edges")
