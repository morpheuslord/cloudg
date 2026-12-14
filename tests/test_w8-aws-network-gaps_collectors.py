"""``aws.extended_network_edges`` through the collectors (moto): off keeps
today's edges and assets, on adds the IPv6 / group / prefix-list / NACL /
route edges; route tables and NACLs are read with paginators."""

from __future__ import annotations

import asyncio
import os
from typing import Any

import boto3
import pytest
from moto import mock_aws

from cloudg.collectors.aws import AsyncAWSCollector
from cloudg.inventory.aws_deep import AWSDeepInventoryCollector
from cloudg.schema.models import AssetType, EdgeType

ACCOUNT = "123456789012"


@pytest.fixture
def session():
    for key in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"):
        os.environ[key] = "testing"
    os.environ["AWS_DEFAULT_REGION"] = "us-east-1"
    with mock_aws():
        yield boto3.Session(region_name="us-east-1")


def _seed(session: Any) -> dict[str, str]:
    """A VPC whose groups use every rule source: IPv4, IPv6, group pair and
    prefix list (one holding 0.0.0.0/0)."""
    ec2 = session.client("ec2", region_name="us-east-1")
    vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    web = ec2.create_security_group(GroupName="web", Description="w", VpcId=vpc)["GroupId"]
    db = ec2.create_security_group(GroupName="db", Description="d", VpcId=vpc)["GroupId"]
    pl = ec2.create_managed_prefix_list(
        PrefixListName="corp",
        MaxEntries=5,
        AddressFamily="IPv4",
        Entries=[{"Cidr": "0.0.0.0/0"}, {"Cidr": "10.1.0.0/16"}],
    )["PrefixList"]["PrefixListId"]
    ec2.authorize_security_group_ingress(
        GroupId=web,
        IpPermissions=[
            {
                "IpProtocol": "tcp",
                "FromPort": 80,
                "ToPort": 80,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            },
            {
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "Ipv6Ranges": [{"CidrIpv6": "::/0"}],
            },
            {
                "IpProtocol": "tcp",
                "FromPort": 3389,
                "ToPort": 3389,
                "PrefixListIds": [{"PrefixListId": pl}],
            },
        ],
    )
    ec2.authorize_security_group_ingress(
        GroupId=db,
        IpPermissions=[
            {
                "IpProtocol": "tcp",
                "FromPort": 5432,
                "ToPort": 5432,
                "UserIdGroupPairs": [{"GroupId": web}],
            }
        ],
    )
    return {"vpc": vpc, "web": web, "db": db, "pl": pl}


def _edge_view(assets: list, edges: list) -> list[tuple]:
    """Edges with asset ids replaced by ARNs (ids are fresh per collection)."""
    arn = {a.id: a.arn for a in assets}
    view = []
    for e in edges:
        data = e.model_dump(mode="json", exclude={"id", "source_id", "target_id"})
        view.append((arn.get(e.source_id, e.source_id), arn.get(e.target_id, e.target_id), data))
    return sorted(view, key=repr)


def _run(collector: Any) -> tuple[list, list]:
    assets = asyncio.run(collector.collect())
    return assets, asyncio.run(collector.collect_edges())


def _shallow(session: Any, **kwargs: Any) -> AsyncAWSCollector:
    return AsyncAWSCollector(session=session, region="us-east-1", account_id=ACCOUNT, **kwargs)


# ── Default: byte-identical ──


def test_default_and_explicit_off_give_identical_edges(session):
    _seed(session)
    default = _run(_shallow(session))
    explicit = _run(_shallow(session, extended_network_edges=False))
    assert _edge_view(*default) == _edge_view(*explicit)


def test_default_never_runs_the_extended_pass(session, monkeypatch):
    _seed(session)

    async def boom(self, assets):
        raise AssertionError("extended pass ran with the option off")

    monkeypatch.setattr(AsyncAWSCollector, "_collect_extended_network_edges", boom)
    assets, edges = _run(_shallow(session))
    rule_edges = [e for e in edges if e.edge_type == EdgeType.SECURITY_GROUP_RULE]
    # Only IPv4 ranges give edges by default: the IPv6, group-pair and
    # prefix-list rules of the fixture are invisible, as before the option
    assert {e.cidr for e in rule_edges} == {"0.0.0.0/0"}
    assert all(":" not in str(e.cidr) for e in rule_edges)
    assert not any(str(e.source_id).startswith("aws-") for e in edges)
    assert not any(e.edge_type == EdgeType.NACL_RULE for e in edges)


# ── Option on ──


def test_option_adds_ipv6_pair_and_prefix_list_edges(session):
    ids = _seed(session)
    off_assets, off_edges = _run(_shallow(session))
    assets, edges = _run(_shallow(session, extended_network_edges=True))
    by_group = {a.metadata.get("group_id"): a for a in assets}
    web, db = by_group[ids["web"]], by_group[ids["db"]]

    # Everything the default emits is still there
    on_view = _edge_view(assets, edges)
    assert all(item in on_view for item in _edge_view(off_assets, off_edges))

    added = [e for e in edges if e.properties.get("source_kind")]
    kinds = {e.properties["source_kind"]: e for e in added}
    assert set(kinds) == {"ipv6", "security_group", "prefix_list"}
    assert (kinds["ipv6"].source_id, kinds["ipv6"].target_id) == ("::/0", web.id)
    assert (kinds["security_group"].source_id, kinds["security_group"].target_id) == (
        web.id,
        db.id,
    )
    prefix = kinds["prefix_list"]
    assert prefix.source_id == f"aws-prefix-list:{ids['pl']}"
    assert prefix.cidr == "0.0.0.0/0"
    assert sorted(prefix.properties["prefix_list_cidrs"]) == ["0.0.0.0/0", "10.1.0.0/16"]
    assert prefix.properties["resolved"] is True


def test_option_set_after_construction_is_honoured(session):
    _seed(session)
    collector = _shallow(session)
    collector.extended_network_edges = True
    _, edges = _run(collector)
    assert any(e.cidr == "::/0" for e in edges)


def test_prefix_list_lookup_failure_leaves_placeholder(session, monkeypatch):
    ids = _seed(session)
    from cloudg.collectors import aws_services_network as net

    async def denied(ec2, pid):
        raise RuntimeError("denied")

    monkeypatch.setattr(net, "fetch_prefix_list", denied)
    _, edges = _run(_shallow(session, extended_network_edges=True))
    [prefix] = [e for e in edges if e.properties.get("source_kind") == "prefix_list"]
    assert prefix.source_id == f"aws-prefix-list:{ids['pl']}"
    assert prefix.properties["resolved"] is False
    assert prefix.cidr is None


# ── Deep inventory: route tables and NACLs ──


def _deep(session: Any, **options: Any) -> AWSDeepInventoryCollector:
    return AWSDeepInventoryCollector(session, "us-east-1", ACCOUNT, tagging_sweep=False, **options)


def _raw(session: Any, op: str, key: str) -> list[dict]:
    return session.client("ec2", region_name="us-east-1").__getattribute__(op)()[key]


def test_paginated_route_tables_match_the_single_call(session):
    ids = _seed(session)
    ec2 = session.client("ec2", region_name="us-east-1")
    rtb = ec2.create_route_table(VpcId=ids["vpc"])["RouteTable"]["RouteTableId"]
    ec2.create_tags(Resources=[rtb], Tags=[{"Key": "Name", "Value": "private"}])
    for options in ({}, {"extended_network_edges": False}):
        assets = asyncio.run(_deep(session, **options)._collect_route_tables())
        raw = _raw(session, "describe_route_tables", "RouteTables")
        assert [a.raw_data for a in assets] == raw
        assert [a.metadata["routes"] for a in assets] == [rt.get("Routes", []) for rt in raw]
        assert all("blackhole_routes" not in a.metadata for a in assets)
        assert "private" in {a.name for a in assets}


def test_paginated_nacls_match_the_single_call(session):
    _seed(session)
    assets = asyncio.run(_deep(session)._collect_nacls())
    raw = _raw(session, "describe_network_acls", "NetworkAcls")
    assert [a.raw_data for a in assets] == raw
    assert [a.metadata["entries"] for a in assets] == [n.get("Entries", []) for n in raw]
    assert all(a.asset_type == AssetType.NACL for a in assets)


class _Pages:
    def __init__(self, pages: list[dict]) -> None:
        self.pages = pages

    def paginate(self, **_: Any):
        async def gen():
            for page in self.pages:
                yield page

        return gen()


class _Client:
    def __init__(self, pages: list[dict]) -> None:
        self._pages = pages

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_: Any) -> None:
        return None

    def get_paginator(self, _name: str) -> _Pages:
        return _Pages(self._pages)


class _Session:
    def __init__(self, pages: list[dict]) -> None:
        self._pages = pages

    def client(self, *_: Any, **__: Any) -> _Client:
        return _Client(self._pages)


def _with_pages(collector: Any, pages: list[dict]) -> Any:
    collector._get_aio_session = lambda: _Session(pages)
    return collector


def test_truncated_route_table_listing_is_read_to_the_end(session):
    pages = [
        {"RouteTables": [{"RouteTableId": "rtb-1"}], "NextToken": "t"},
        {"RouteTables": [{"RouteTableId": "rtb-2"}]},
    ]
    assets = asyncio.run(_with_pages(_deep(session), pages)._collect_route_tables())
    assert [a.name for a in assets] == ["rtb-1", "rtb-2"]


def test_truncated_nacl_listing_is_read_to_the_end(session):
    pages = [
        {"NetworkAcls": [{"NetworkAclId": "acl-1"}], "NextToken": "t"},
        {"NetworkAcls": [{"NetworkAclId": "acl-2"}]},
    ]
    assets = asyncio.run(_with_pages(_deep(session), pages)._collect_nacls())
    assert [a.name for a in assets] == ["acl-1", "acl-2"]


_BLACKHOLE_TABLE = {
    "RouteTableId": "rtb-1",
    "VpcId": "vpc-1",
    "Routes": [
        {"DestinationCidrBlock": "0.0.0.0/0", "GatewayId": "igw-1", "State": "active"},
        {"DestinationCidrBlock": "10.9.0.0/16", "NatGatewayId": "nat-x", "State": "blackhole"},
    ],
}


def test_blackhole_routes_stay_in_routes_by_default(session):
    [asset] = asyncio.run(
        _with_pages(_deep(session), [{"RouteTables": [_BLACKHOLE_TABLE]}])._collect_route_tables()
    )
    assert asset.metadata["routes"] == _BLACKHOLE_TABLE["Routes"]
    assert "blackhole_routes" not in asset.metadata


def test_blackhole_routes_move_aside_with_the_option(session):
    collector = _deep(session, extended_network_edges=True)
    [asset] = asyncio.run(
        _with_pages(collector, [{"RouteTables": [_BLACKHOLE_TABLE]}])._collect_route_tables()
    )
    assert asset.metadata["routes"] == _BLACKHOLE_TABLE["Routes"][:1]
    assert asset.metadata["blackhole_routes"] == _BLACKHOLE_TABLE["Routes"][1:]
    assert asset.raw_data == _BLACKHOLE_TABLE


def test_deep_collector_option_defaults_off(session):
    assert _deep(session).extended_network_edges is False
    assert _deep(session, extended_network_edges=True).extended_network_edges is True


def _deep_edges(session: Any, ids: dict[str, str], enabled: bool) -> tuple[list, list]:
    """collect_edges of the deep collector over its SG, route table and NACL assets."""
    ec2 = session.client("ec2", region_name="us-east-1")
    igw = ec2.create_internet_gateway()["InternetGateway"]["InternetGatewayId"]
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=ids["vpc"])
    rtb = ec2.create_route_table(VpcId=ids["vpc"])["RouteTable"]["RouteTableId"]
    ec2.create_route(RouteTableId=rtb, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)
    collector = _deep(session, extended_network_edges=enabled)
    assets: list = []
    for name in ("_collect_security_groups", "_collect_route_tables", "_collect_nacls"):
        assets += asyncio.run(getattr(collector, name)())
    assets += asyncio.run(collector._collect_internet_gateways())
    collector._cached_assets = assets
    return assets, asyncio.run(collector.collect_edges())


def test_deep_option_off_adds_nothing(session):
    _, edges = _deep_edges(session, _seed(session), enabled=False)
    assert not any(e.edge_type in (EdgeType.NACL_RULE, EdgeType.ROUTE) for e in edges)
    assert not any(e.cidr == "::/0" for e in edges)


def test_deep_option_on_emits_nacl_and_route_edges(session):
    ids = _seed(session)
    assets, edges = _deep_edges(session, ids, enabled=True)
    vpc_nacl = next(
        a for a in assets if a.asset_type == AssetType.NACL and a.metadata["vpc_id"] == ids["vpc"]
    )
    mine = [
        e
        for e in edges
        if e.edge_type == EdgeType.NACL_RULE and vpc_nacl.id in (e.source_id, e.target_id)
    ]
    assert sorted(e.direction for e in mine) == ["egress", "ingress"]
    assert all(e.properties["rule_action"] == "allow" for e in mine)
    igw = next(a for a in assets if a.asset_type == AssetType.INTERNET_GATEWAY)
    [route] = [e for e in edges if e.edge_type == EdgeType.ROUTE and e.target_id == igw.id]
    assert route.properties["state"] == "active"
    assert route.properties["destinations"] == ["0.0.0.0/0"]
    assert any(e.cidr == "::/0" for e in edges)
