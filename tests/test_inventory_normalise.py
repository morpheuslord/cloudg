"""The dedup and account hierarchy passes split out of the inventory mapper,
plus the AWS option and governed-region steps pulled out of InventoryMapper.

The passes now live in cloudg.inventory.mapper_normalise; the mapper module
must keep handing out the very same functions.
"""

from __future__ import annotations

import logging
from types import SimpleNamespace

import pytest

from cloudg.config import CloudGConfig
from cloudg.inventory import mapper, mapper_normalise
from cloudg.inventory.mapper import InventoryMapper, add_account_hierarchy, deduplicate
from cloudg.schema.models import AssetType, CloudAsset, CloudProvider, EdgeType, NetworkEdge


def _asset(arn: str | None, account: str | None = "111111111111", **kw) -> CloudAsset:
    return CloudAsset(
        arn=arn,
        name=kw.pop("name", arn or "nameless"),
        asset_type=kw.pop("asset_type", AssetType.EC2),
        provider=kw.pop("provider", CloudProvider.AWS),
        region="us-east-1",
        account_id=account,
        **kw,
    )


# -- the split keeps the public surface ------------------------------------


@pytest.mark.parametrize("name", ["deduplicate", "add_account_hierarchy"])
def test_mapper_reexports_the_same_functions(name):
    assert getattr(mapper, name) is getattr(mapper_normalise, name)
    assert name in mapper.__all__


def test_mapper_public_names_still_importable():
    for name in mapper.__all__:
        assert hasattr(mapper, name)


def test_dedup_logs_under_the_mapper_logger(caplog):
    a, b = _asset("arn:x"), _asset("arn:x")
    with caplog.at_level(logging.INFO, logger="cloudg.inventory.mapper"):
        deduplicate([a, b], [])
    assert any(
        r.name == "cloudg.inventory.mapper" and "Deduplicated 1" in r.getMessage()
        for r in caplog.records
    )


# -- deduplicate -----------------------------------------------------------


def test_deduplicate_empty_inputs():
    assert deduplicate([], []) == ([], [])


def test_deduplicate_without_duplicates_returns_edges_untouched():
    edges = [NetworkEdge(source_id="a", target_id="b", edge_type=EdgeType.CONTAINS)]
    assets = [_asset("arn:1"), _asset("arn:2")]
    out_assets, out_edges = deduplicate(assets, edges)
    assert out_assets == assets
    assert out_edges is edges


def test_assets_without_arn_are_never_merged():
    a, b = _asset(None), _asset(None)
    out, _ = deduplicate([a, b], [])
    assert out == [a, b]


def test_detailed_copy_wins_and_edges_follow_it():
    sweep = _asset("arn:x", metadata={"discovered_via": "tagging", "aliases": ["s"]})
    detail = _asset("arn:x", metadata={"aliases": ["d"]})
    other = _asset("arn:y")
    edges = [
        NetworkEdge(source_id=other.id, target_id=sweep.id, edge_type=EdgeType.CONTAINS),
        NetworkEdge(source_id=other.id, target_id=detail.id, edge_type=EdgeType.CONTAINS),
        NetworkEdge(source_id=sweep.id, target_id=detail.id, edge_type=EdgeType.CONTAINS),
    ]
    out, out_edges = deduplicate([sweep, other, detail], edges)
    assert out == [detail, other]
    assert detail.metadata["aliases"] == ["d", "s"]
    # Both edges collapse into one, and the self loop is dropped
    assert [(e.source_id, e.target_id) for e in out_edges] == [(other.id, detail.id)]


# -- add_account_hierarchy -------------------------------------------------


def test_hierarchy_empty_inputs():
    assert add_account_hierarchy([], []) == ([], [])


@pytest.mark.parametrize("account", [None, "", "unknown"])
def test_assets_without_a_real_account_get_no_account_node(account):
    a = _asset("arn:x", account=account)
    assets, edges = add_account_hierarchy([a], [])
    assert assets == [a]
    assert edges == []


@pytest.mark.parametrize(
    "provider, ident",
    [
        (CloudProvider.AWS, "arn:aws:iam::123:root"),
        (CloudProvider.AZURE, "/subscriptions/123"),
        (CloudProvider.GCP, "//cloudresourcemanager.googleapis.com/projects/123"),
    ],
)
def test_account_node_identifier_per_provider(provider, ident):
    a = _asset("res", account="123", provider=provider)
    assets, edges = add_account_hierarchy([a], [])
    node = assets[-1]
    assert node.asset_type == AssetType.CLOUD_ACCOUNT
    assert node.arn == ident
    assert [(e.source_id, e.target_id) for e in edges] == [(node.id, a.id)]


def test_existing_account_asset_is_reused_not_duplicated():
    acct = _asset("arn:aws:iam::123:root", account="123", asset_type=AssetType.CLOUD_ACCOUNT)
    res = _asset("arn:r", account="123")
    assets, edges = add_account_hierarchy([acct, res], [])
    assert assets == [acct, res]
    assert [(e.source_id, e.target_id) for e in edges] == [(acct.id, res.id)]


def test_already_contained_resources_are_not_reparented():
    parent, child = _asset("arn:p", account="123"), _asset("arn:c", account="123")
    contains = NetworkEdge(source_id=parent.id, target_id=child.id, edge_type=EdgeType.CONTAINS)
    assets, edges = add_account_hierarchy([parent, child], [contains])
    node = assets[-1]
    assert edges[0] is contains
    assert {(e.source_id, e.target_id) for e in edges[1:]} == {(node.id, parent.id)}


# -- InventoryMapper._aws_options ------------------------------------------


def test_aws_options_from_config():
    cfg = CloudGConfig(providers=["aws"])
    cfg.inventory.services = ["ec2"]
    cfg.inventory.cloud_control_types = ["AWS::X::Y"]
    opts = InventoryMapper(cfg, tagging_sweep=False)._aws_options()
    assert opts["tagging_sweep"] is False
    assert opts["services"] == ["ec2"]
    assert opts["cloud_control_types"] == ["AWS::X::Y"]
    assert opts["cloud_control_concurrency"] == cfg.inventory.cloud_control_concurrency
    # Lists are copies, so the collector cannot change the config
    assert opts["services"] is not cfg.inventory.services


def test_aws_options_without_inventory_section():
    cfg = SimpleNamespace(inventory=None)
    assert InventoryMapper(cfg)._aws_options() == {"tagging_sweep": True}


def test_aws_collector_gets_the_options(monkeypatch):
    cfg = CloudGConfig(providers=["aws"])
    cfg.inventory.services = ["s3"]
    cls = InventoryMapper(cfg)._collector_overrides()["aws"]
    seen = {}

    def fake_init(self, session, region, account_id, **kw):
        seen.update(kw, region=region, account_id=account_id)

    monkeypatch.setattr(cls.__mro__[1], "__init__", fake_init)
    cls(object(), "eu-west-1", "123")
    assert seen["services"] == ["s3"]
    assert seen["region"] == "eu-west-1"
    assert seen["is_primary_region"] is True


# -- InventoryMapper._use_governed_regions ---------------------------------


def _org_cfg(regions: list[str], use_governed: bool) -> CloudGConfig:
    cfg = CloudGConfig(providers=["aws"])
    cfg.aws.regions = regions
    cfg.aws.organization.use_governed_regions = use_governed
    return cfg


@pytest.mark.parametrize(
    "regions, use_governed, governed, expected",
    [
        (["ALL"], True, ["us-east-1", "eu-west-1"], ["us-east-1", "eu-west-1"]),
        (["all"], True, ["eu-west-1"], ["eu-west-1"]),
        (["ALL"], False, ["eu-west-1"], ["ALL"]),
        (["ALL"], True, [], ["ALL"]),
        (["us-east-2"], True, ["eu-west-1"], ["us-east-2"]),
        (["ALL", "us-east-1"], True, ["eu-west-1"], ["ALL", "us-east-1"]),
    ],
)
def test_governed_regions_only_replace_an_all_regions_run(
    regions, use_governed, governed, expected
):
    cfg = _org_cfg(regions, use_governed)
    InventoryMapper._use_governed_regions(cfg, SimpleNamespace(governed_regions=governed))
    assert cfg.aws.regions == expected


def test_governed_regions_are_copied():
    governed = ["eu-west-1"]
    cfg = _org_cfg(["ALL"], True)
    InventoryMapper._use_governed_regions(cfg, SimpleNamespace(governed_regions=governed))
    assert cfg.aws.regions == governed
    assert cfg.aws.regions is not governed
