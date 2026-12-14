"""Tier B on Azure: NSG priority, Allow/Deny, default rules, subnet then NIC."""

from __future__ import annotations

import random

import networkx as nx

from cloudg.collectors.azure import AzureCollector
from cloudg.graph._exact_azure import DEFAULT_INBOUND_RULES
from cloudg.graph.builder import GraphBuilder
from cloudg.graph.exact_reachability import (
    STATUS_APPROXIMATE,
    STATUS_EXACT,
    ExactReachability,
)
from cloudg.graph.portset import PortSet
from cloudg.schema.models import AssetType, CloudAsset, CloudProvider, EdgeType, NetworkEdge

SUB = "/subscriptions/0000/resourceGroups/rg/providers/Microsoft.Network"
SUBNET_ID = f"{SUB}/virtualNetworks/vnet/subnets/app"
NIC_ID = f"{SUB}/networkInterfaces/nic-1"
NSG_SUBNET = f"{SUB}/networkSecurityGroups/nsg-subnet"
NSG_NIC = f"{SUB}/networkSecurityGroups/nsg-nic"


def _tcp(*ports: int) -> PortSet:
    return PortSet.of("tcp", [(p, p) for p in ports])


def rule(
    name: str,
    priority: int | None,
    access: str,
    ports: str = "*",
    *,
    source: str = "Internet",
    protocol: str = "Tcp",
    destination: str = "*",
    destination_asgs: list[str] | None = None,
) -> dict:
    """One NSG rule in the shape cloudg.inventory.azure_graph.network keeps."""
    return {
        "name": name,
        "priority": priority,
        "direction": "Inbound",
        "access": access,
        "protocol": protocol,
        "source_address_prefix": source,
        "source_address_prefixes": [source] if source else [],
        "source_application_security_groups": [],
        "destination_address_prefix": destination,
        "destination_address_prefixes": [destination] if destination else [],
        "destination_application_security_groups": destination_asgs or [],
        "destination_port_range": ports,
        "destination_port_ranges": [ports],
        "source_port_ranges": ["*"],
        "default": False,
    }


def defaults() -> list[dict]:
    return [dict(r, direction="Inbound") for r in DEFAULT_INBOUND_RULES]


def _asset(aid: str, asset_type: AssetType, arn: str, **metadata) -> CloudAsset:
    return CloudAsset(
        id=aid,
        name=aid,
        asset_type=asset_type,
        provider=CloudProvider.AZURE,
        arn=arn,
        metadata=metadata,
    )


def nsg(aid: str, arn: str, rules: list[dict] | None, **associations) -> CloudAsset:
    metadata = {"egress_rules": [], **associations}
    if rules is not None:
        metadata["ingress_rules"] = rules
    return _asset(aid, AssetType.NSG, arn, **metadata)


def nic(
    aid: str = "nic-1", arn: str = NIC_ID, *, nsg_id: str | None = NSG_NIC, **extra
) -> CloudAsset:
    metadata = {
        "nsg_id": nsg_id,
        "subnet_id": SUBNET_ID,
        "subnet_ids": [SUBNET_ID],
        "private_ip": "10.0.1.4",
        "private_ips": ["10.0.1.4"],
        "security_groups": [],
        **extra,
    }
    return _asset(aid, AssetType.NETWORK_INTERFACE, arn, **metadata)


def subnet(nsg_id: str | None = NSG_SUBNET) -> CloudAsset:
    return _asset("subnet", AssetType.SUBNET, SUBNET_ID, nsg_id=nsg_id)


def estate(
    subnet_rules: list[dict] | None,
    nic_rules: list[dict] | None,
    *,
    nics: list[CloudAsset] | None = None,
    subnet_asset: CloudAsset | None | bool = True,
    extra: list[CloudAsset] | None = None,
) -> tuple[nx.DiGraph, list[CloudAsset]]:
    """A NIC in a subnet, with an NSG on each; Tier A opened wide by an
    ``Internet`` allow-everything edge into each NSG the NICs use."""
    nics = nics if nics is not None else [nic()]
    assets: list[CloudAsset] = list(nics)
    if subnet_asset is True:
        assets.append(subnet())
    elif isinstance(subnet_asset, CloudAsset):
        assets.append(subnet_asset)
    if subnet_rules is not False:
        assets.append(nsg("nsg-subnet", NSG_SUBNET, subnet_rules))
    if nic_rules is not False:
        assets.append(nsg("nsg-nic", NSG_NIC, nic_rules))
    assets += extra or []
    edges = []
    for interface in nics:
        edges.append(
            NetworkEdge(
                source_id=interface.id,
                target_id="nsg-nic",
                edge_type=EdgeType.ATTACHED_TO,
                relationship="PROTECTED_BY_SG",
            )
        )
    edges.append(
        NetworkEdge(
            source_id="Internet",
            target_id="nsg-nic",
            edge_type=EdgeType.SECURITY_GROUP_RULE,
            port_range="*",
            protocol="*",
            cidr="Internet",
        )
    )
    builder = GraphBuilder()
    builder.build(assets, edges)
    return builder.graph, assets


def exact(*args, **kwargs) -> ExactReachability:
    graph, assets = estate(*args, **kwargs)
    return ExactReachability(graph, assets=assets)


class TestSubnetThenNic:
    """Both NSGs must allow (network-security-group-how-it-works)."""

    def test_both_levels_must_allow(self):
        tier = exact(
            [rule("ssh", 100, "Allow", "22")] + defaults(),
            [rule("ssh", 100, "Allow", "22"), rule("web", 110, "Allow", "80")] + defaults(),
        )
        assert tier.definite("nic-1") == _tcp(22)
        assert tier.node("nic-1").status == STATUS_EXACT
        status, segment = tier.decision("nic-1", "tcp", 80)
        assert status == "blocked"
        assert [(r.filter_kind, r.rule, r.action) for r in segment.chain] == [
            ("nsg-subnet", "DenyAllInBound", "deny")
        ]

    def test_chain_has_the_subnet_rule_then_the_nic_rule(self):
        tier = exact(
            [rule("ssh-sub", 100, "Allow", "22")] + defaults(),
            [rule("ssh-nic", 120, "Allow", "22")] + defaults(),
        )
        chain = tier.rule_chain("nic-1", "tcp", 22)
        assert [(r.filter_kind, r.rule) for r in chain] == [
            ("nsg-subnet", "ssh-sub"),
            ("nsg-nic", "ssh-nic"),
        ]
        assert "priority 100" in chain[0].detail

    def test_nic_deny_blocks_what_the_subnet_allows(self):
        tier = exact(
            [rule("all", 100, "Allow", "*")] + defaults(),
            [rule("no-ssh", 100, "Deny", "22"), rule("all", 200, "Allow", "*")] + defaults(),
        )
        assert _tcp(22) <= tier.blocked("nic-1")
        assert tier.definite("nic-1") == PortSet.of("tcp") - _tcp(22)
        assert tier.rule_chain("nic-1", "tcp", 22)[-1].rule == "no-ssh"

    def test_no_nsg_on_the_subnet_lets_the_nic_decide(self):
        tier = exact(
            False,
            [rule("ssh", 100, "Allow", "22")] + defaults(),
            subnet_asset=subnet(nsg_id=None),
        )
        assert tier.definite("nic-1") == _tcp(22)
        assert tier.rule_chain("nic-1", "tcp", 22)[0].detail.startswith("no NSG")

    def test_no_nsg_on_either_level_is_wide_open(self):
        tier = exact(False, False, nics=[nic(nsg_id=None)], subnet_asset=subnet(nsg_id=None))
        assert tier.definite("nic-1") == PortSet.all()
        assert [r.filter_kind for r in tier.rule_chain("nic-1", "udp", 53)] == [
            "nsg-subnet",
            "nsg-nic",
        ]

    def test_subnet_association_from_the_nsg_side(self):
        tier = exact(
            [rule("ssh", 100, "Allow", "22")] + defaults(),
            [rule("all", 100, "Allow", "*")] + defaults(),
            subnet_asset=False,
            extra=[],
        )
        assert tier.node("nic-1").status == STATUS_APPROXIMATE
        graph, assets = estate(
            False, [rule("all", 100, "Allow", "*")] + defaults(), subnet_asset=False
        )
        assets.append(
            nsg(
                "nsg-subnet",
                NSG_SUBNET,
                [rule("ssh", 100, "Allow", "22")] + defaults(),
                subnet_ids=[SUBNET_ID],
            )
        )
        tier = ExactReachability(graph, assets=assets)
        assert tier.definite("nic-1") == _tcp(22)


class TestPriority:
    def test_lower_priority_number_wins(self):
        tier = exact(
            False,
            [rule("deny", 100, "Deny", "22"), rule("allow", 200, "Allow", "22")] + defaults(),
            subnet_asset=subnet(nsg_id=None),
        )
        assert tier.definite("nic-1").is_empty()
        tier = exact(
            False,
            [rule("deny", 300, "Deny", "22"), rule("allow", 200, "Allow", "22")] + defaults(),
            subnet_asset=subnet(nsg_id=None),
        )
        assert tier.definite("nic-1") == _tcp(22)

    def test_defaults_are_assumed_when_not_collected(self):
        tier = exact(False, [rule("ssh", 100, "Allow", "22")], subnet_asset=subnet(nsg_id=None))
        assert tier.definite("nic-1") == _tcp(22)
        assert tier.rule_chain("nic-1", "tcp", 80)[-1].rule == "DenyAllInBound"

    def test_vnet_and_load_balancer_defaults_do_not_admit_the_internet(self):
        tier = exact(False, defaults(), subnet_asset=subnet(nsg_id=None))
        assert tier.definite("nic-1").is_empty()
        assert tier.blocked("nic-1") == PortSet.all()

    def test_rule_without_priority_is_missing_data(self):
        tier = exact(False, [rule("ssh", None, "Allow", "22")], subnet_asset=subnet(nsg_id=None))
        result = tier.node("nic-1")
        assert result.status == STATUS_APPROXIMATE
        assert result.definite.is_empty()
        assert result.possible == PortSet.all()


class TestMatching:
    def test_internal_sources_never_match(self):
        tier = exact(
            False,
            [rule("vnet", 100, "Allow", "22", source="VirtualNetwork")] + defaults(),
            subnet_asset=subnet(nsg_id=None),
        )
        assert tier.definite("nic-1").is_empty()

    def test_internet_spellings_match(self):
        for source in ("Internet", "*", "Any", "0.0.0.0/0"):
            tier = exact(
                False,
                [rule("ssh", 100, "Allow", "22", source=source)] + defaults(),
                subnet_asset=subnet(nsg_id=None),
            )
            assert tier.definite("nic-1") == _tcp(22), source

    def test_destination_prefix_outside_the_nic_is_skipped(self):
        rules = [
            rule("other", 100, "Deny", "22", destination="10.9.0.0/16"),
            rule("ssh", 200, "Allow", "22", destination="10.0.1.0/24"),
        ] + defaults()
        tier = exact(False, rules, subnet_asset=subnet(nsg_id=None))
        assert tier.definite("nic-1") == _tcp(22)

    def test_unknown_destination_tag_is_only_possible(self):
        rules = [rule("tagged", 100, "Allow", "22", destination="Storage")] + defaults()
        tier = exact(False, rules, subnet_asset=subnet(nsg_id=None))
        assert tier.definite("nic-1").is_empty()
        assert tier.possible("nic-1") == _tcp(22)

    def test_destination_application_security_group(self):
        asg = f"{SUB}/applicationSecurityGroups/web"
        rules = [rule("web", 100, "Allow", "443", destination="", destination_asgs=[asg])]
        rules += defaults()
        member = nic(security_groups=[asg])
        tier = exact(False, rules, nics=[member], subnet_asset=subnet(nsg_id=None))
        assert tier.definite("nic-1") == _tcp(443)
        tier = exact(False, rules, nics=[nic()], subnet_asset=subnet(nsg_id=None))
        assert tier.definite("nic-1").is_empty()


class TestMissingData:
    def test_subnet_not_collected(self):
        tier = exact(False, [rule("ssh", 100, "Allow", "22")] + defaults(), subnet_asset=False)
        result = tier.node("nic-1")
        assert result.status == STATUS_APPROXIMATE
        assert result.definite.is_empty()
        assert result.possible == _tcp(22)

    def test_nsg_rules_not_collected(self):
        tier = exact(False, None, subnet_asset=subnet(nsg_id=None))
        assert tier.node("nic-1").status == STATUS_APPROXIMATE
        assert tier.possible("nic-1") == PortSet.all()

    def test_admin_rules_make_it_approximate(self):
        admin = CloudAsset(
            id="avnm",
            name="avnm",
            asset_type=AssetType.NSG,
            provider=CloudProvider.AZURE,
            arn=f"{SUB}/networkManagers/nm/securityAdminConfigurations/c/ruleCollections/r",
            raw_data={
                "type": "microsoft.network/networkmanagers/securityadminconfigurations/rulecollections"
            },
        )
        tier = exact(
            False,
            [rule("ssh", 100, "Allow", "22")] + defaults(),
            subnet_asset=subnet(nsg_id=None),
            extra=[admin],
        )
        assert tier.node("nic-1").status == STATUS_APPROXIMATE
        assert tier.definite("nic-1").is_empty()


class TestVirtualMachine:
    def test_vm_is_reachable_through_any_interface(self):
        nic2_id = f"{SUB}/networkInterfaces/nic-2"
        nic2 = nic("nic-2", nic2_id, nsg_id=None)
        vm = CloudAsset(
            id="vm",
            name="vm",
            asset_type=AssetType.VIRTUAL_MACHINE,
            provider=CloudProvider.AZURE,
            arn="/subscriptions/0000/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm",
            metadata={"network_interfaces": [NIC_ID, nic2_id]},
        )
        graph, assets = estate(
            False,
            [rule("ssh", 100, "Allow", "22")] + defaults(),
            nics=[nic(), nic2],
            subnet_asset=subnet(nsg_id=None),
            extra=[vm],
        )
        graph.add_edge("nic-1", "vm", edge_type=EdgeType.ATTACHED_TO.value)
        tier = ExactReachability(graph, assets=assets)
        assert tier.definite("vm") == PortSet.all()  # nic-2 has no NSG at all
        assets = [a for a in assets if a.id != "nic-2"]
        tier = ExactReachability(graph, assets=assets)
        assert tier.definite("vm") == _tcp(22)
        assert tier.possible("vm") == PortSet.all() - _tcp(22)


def test_real_collector_edges_feed_tier_a():
    """Tier A from the collector's own NSG edges, narrowed by the deny."""
    rules = [rule("no-ssh", 100, "Deny", "22"), rule("ssh", 200, "Allow", "22")] + defaults()
    nic_nsg = nsg("nsg-nic", NSG_NIC, rules)
    interface = nic()
    edges = AzureCollector._rule_edges(nic_nsg, rules[1], {})
    edges.append(
        NetworkEdge(
            source_id="nic-1",
            target_id="nsg-nic",
            edge_type=EdgeType.ATTACHED_TO,
            relationship="PROTECTED_BY_SG",
        )
    )
    assets = [interface, nic_nsg, subnet(nsg_id=None)]
    builder = GraphBuilder()
    builder.build(assets, edges)
    tier = ExactReachability(builder.graph, assets=assets)
    assert tier.tier_a().ports_of("nic-1") == _tcp(22)
    assert tier.definite("nic-1").is_empty()
    assert tier.blocked("nic-1") == _tcp(22)
    assert tier.findings() == []


def test_random_nsgs_adding_a_deny_never_grows_and_stays_within_tier_a():
    rng = random.Random(3030)
    for _ in range(120):
        rules = []
        for priority in rng.sample(range(100, 4096, 10), rng.randint(0, 6)):
            port = rng.choice(["22", "80", "443", "1000-2000", "*"])
            source = rng.choice(["Internet", "*", "VirtualNetwork", "10.0.0.0/8"])
            rules.append(
                rule(f"r{priority}", priority, rng.choice(["Allow", "Deny"]), port, source=source)
            )
        base = exact(False, rules + defaults(), subnet_asset=subnet(nsg_id=None))
        free = sorted(set(range(100, 4096)) - {r["priority"] for r in rules})
        deny = rule("added", rng.choice(free), "Deny", rng.choice(["22", "443", "*"]))
        after = exact(False, rules + [deny] + defaults(), subnet_asset=subnet(nsg_id=None))
        for tier in (base, after):
            assert tier.definite("nic-1") <= tier.tier_a().ports_of("nic-1")
        assert after.definite("nic-1") <= base.definite("nic-1")
        assert (after.definite("nic-1") | after.possible("nic-1")) <= (
            base.definite("nic-1") | base.possible("nic-1")
        )
