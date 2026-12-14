"""Tier B on GCP: VPC firewall priority, deny wins ties, targets, implied deny."""

from __future__ import annotations

import random

import networkx as nx

from cloudg.graph.builder import GraphBuilder
from cloudg.graph.exact_reachability import (
    STATUS_APPROXIMATE,
    STATUS_EXACT,
    ExactReachability,
)
from cloudg.graph.portset import PortSet
from cloudg.schema.models import AssetType, CloudAsset, CloudProvider, EdgeType, NetworkEdge

NETWORK = "//compute.googleapis.com/projects/p1/global/networks/default"
INSTANCE = "//compute.googleapis.com/projects/p1/zones/us-central1-a/instances/vm"


def _tcp(*ports: int) -> PortSet:
    return PortSet.of("tcp", [(p, p) for p in ports])


def firewall(
    name: str,
    priority: int,
    action: str = "allow",
    protocols: list[dict] | None = None,
    *,
    sources: tuple[str, ...] = ("0.0.0.0/0",),
    direction: str = "INGRESS",
    target_tags: tuple[str, ...] = (),
    target_sas: tuple[str, ...] = (),
    destination_ranges: tuple[str, ...] = (),
    source_tags: tuple[str, ...] = (),
    disabled: bool = False,
    network: str = NETWORK,
) -> CloudAsset:
    """A firewall asset shaped like cloudg.inventory.gcp_relations.network._firewall."""
    rule = {
        "direction": direction,
        "action": action,
        "priority": priority,
        "disabled": disabled,
        "protocols": protocols if protocols is not None else [{"protocol": "tcp", "ports": ["22"]}],
        "source_ranges": list(sources),
        "destination_ranges": list(destination_ranges),
        "source_tags": list(source_tags),
        "source_service_accounts": [],
        "target_tags": list(target_tags),
        "target_service_accounts": list(target_sas),
    }
    return CloudAsset(
        id=name,
        name=name,
        asset_type=AssetType.SECURITY_GROUP,
        provider=CloudProvider.GCP,
        arn=f"//compute.googleapis.com/projects/p1/global/firewalls/{name}",
        metadata={
            "gcp_asset_type": "compute.googleapis.com/Firewall",
            "network": network,
            "direction": direction,
            "action": action,
            "priority": priority,
            "disabled": disabled,
            "target_tags": list(target_tags),
            "target_service_accounts": list(target_sas),
            "source_ranges": list(sources),
            "ingress_rules": [rule] if direction == "INGRESS" else [],
            "egress_rules": [rule] if direction == "EGRESS" else [],
        },
    )


def instance(**overrides) -> CloudAsset:
    metadata = {
        "gcp_asset_type": "compute.googleapis.com/Instance",
        "networks": [NETWORK],
        "network_tags": ["web"],
        "service_account_emails": ["app@p1.iam.gserviceaccount.com"],
        "public_ips": ["34.1.2.3"],
        "private_ips": ["10.128.0.2"],
        **overrides,
    }
    return CloudAsset(
        id="vm",
        name="vm",
        asset_type=AssetType.GCE_INSTANCE,
        provider=CloudProvider.GCP,
        arn=INSTANCE,
        metadata=metadata,
    )


def estate(
    firewalls: list[CloudAsset], vm: CloudAsset | None = None
) -> tuple[nx.DiGraph, list[CloudAsset]]:
    """The instance, its firewall rules and the collector's internet edge."""
    vm = vm or instance()
    assets = [vm, *firewalls]
    edges = [
        NetworkEdge(
            source_id="0.0.0.0/0",
            target_id=vm.id,
            edge_type=EdgeType.INTERNET_EXPOSED,
            cidr="0.0.0.0/0",
        )
    ]
    builder = GraphBuilder()
    builder.build(assets, edges)
    return builder.graph, assets


def exact(firewalls: list[CloudAsset], vm: CloudAsset | None = None) -> ExactReachability:
    graph, assets = estate(firewalls, vm)
    return ExactReachability(graph, assets=assets)


class TestPriority:
    """https://docs.cloud.google.com/vpc/docs/firewalls?hl=en."""

    def test_allow_from_the_internet(self):
        tier = exact([firewall("ssh", 1000)])
        assert tier.definite("vm") == _tcp(22)
        assert tier.node("vm").status == STATUS_EXACT
        chain = tier.rule_chain("vm", "tcp", 22)
        assert [(r.filter_kind, r.filter_id, r.rule, r.action) for r in chain] == [
            ("gcp-firewall", "ssh", "1000", "allow")
        ]

    def test_implied_deny_ingress(self):
        tier = exact([firewall("ssh", 1000)])
        assert tier.blocked("vm") == PortSet.all() - _tcp(22)
        chain = tier.rule_chain("vm", "tcp", 80)
        assert chain[0].rule == "implied-deny-ingress"

    def test_deny_wins_at_equal_priority(self):
        tier = exact([firewall("ssh", 1000), firewall("no-ssh", 1000, "deny")])
        assert tier.definite("vm").is_empty()
        assert tier.rule_chain("vm", "tcp", 22)[0].filter_id == "no-ssh"

    def test_higher_priority_allow_beats_lower_priority_deny(self):
        tier = exact([firewall("ssh", 900), firewall("no-ssh", 1000, "deny")])
        assert tier.definite("vm") == _tcp(22)

    def test_higher_priority_deny_beats_allow(self):
        tier = exact([firewall("ssh", 1000), firewall("no-ssh", 900, "deny")])
        assert tier.definite("vm").is_empty()

    def test_all_protocols_and_port_ranges(self):
        tier = exact([firewall("any", 1000, protocols=[{"protocol": "all"}])])
        assert tier.definite("vm") == PortSet.all()
        tier = exact(
            [firewall("range", 1000, protocols=[{"protocol": "tcp", "ports": ["8000-8080", "22"]}])]
        )
        assert tier.definite("vm") == PortSet.of("tcp", [(22, 22), (8000, 8080)])


class TestTargetsAndSources:
    def test_target_tags(self):
        assert exact([firewall("ssh", 1000, target_tags=("web",))]).definite("vm") == _tcp(22)
        assert exact([firewall("ssh", 1000, target_tags=("db",))]).definite("vm").is_empty()

    def test_target_service_accounts(self):
        sa = "app@p1.iam.gserviceaccount.com"
        assert exact([firewall("ssh", 1000, target_sas=(sa,))]).definite("vm") == _tcp(22)
        other = "x@p1.iam.gserviceaccount.com"
        assert exact([firewall("ssh", 1000, target_sas=(other,))]).definite("vm").is_empty()

    def test_deny_for_another_target_does_not_apply(self):
        tier = exact([firewall("ssh", 1000), firewall("no-ssh", 10, "deny", target_tags=("db",))])
        assert tier.definite("vm") == _tcp(22)

    def test_disabled_rules_do_not_apply(self):
        tier = exact([firewall("ssh", 1000), firewall("no-ssh", 10, "deny", disabled=True)])
        assert tier.definite("vm") == _tcp(22)

    def test_source_tags_and_private_ranges_are_internal(self):
        tier = exact(
            [
                firewall("tags", 1000, sources=(), source_tags=("bastion",)),
                firewall("private", 1000, sources=("10.0.0.0/8",)),
            ]
        )
        assert tier.definite("vm").is_empty()

    def test_ipv6_range(self):
        tier = exact([firewall("ssh6", 1000, sources=("::/0",))])
        assert tier.definite("vm") == _tcp(22)

    def test_destination_ranges(self):
        inside = firewall("ssh", 1000, destination_ranges=("10.128.0.0/20",))
        assert exact([inside]).definite("vm") == _tcp(22)
        outside = firewall("ssh", 1000, destination_ranges=("10.200.0.0/20",))
        assert exact([outside]).definite("vm").is_empty()
        unknown_ips = instance(public_ips=[], private_ips=[])
        tier = exact([inside], unknown_ips)
        assert tier.definite("vm").is_empty()
        assert tier.possible("vm") == _tcp(22)

    def test_egress_rules_are_ignored(self):
        tier = exact([firewall("ssh", 1000), firewall("out", 10, "deny", direction="EGRESS")])
        assert tier.definite("vm") == _tcp(22)


class TestMissingData:
    def test_no_firewall_collected_for_the_network(self):
        tier = exact([firewall("ssh", 1000, network="other")])
        result = tier.node("vm")
        assert result.status == STATUS_APPROXIMATE
        assert result.possible == PortSet.all()

    def test_firewall_policies_are_not_modelled(self):
        policy = CloudAsset(
            id="pol",
            name="pol",
            asset_type=AssetType.SECURITY_GROUP,
            provider=CloudProvider.GCP,
            arn="//compute.googleapis.com/locations/global/firewallPolicies/1",
            metadata={"gcp_asset_type": "compute.googleapis.com/FirewallPolicy"},
        )
        tier = exact([firewall("ssh", 1000), policy])
        assert tier.node("vm").status == STATUS_APPROXIMATE
        assert tier.definite("vm").is_empty()
        assert tier.findings() == []

    def test_rule_data_not_collected(self):
        fw = firewall("ssh", 1000)
        fw.metadata.pop("ingress_rules")
        tier = exact([fw])
        assert tier.node("vm").status == STATUS_APPROXIMATE

    def test_instance_on_two_networks_uses_either(self):
        other = "//compute.googleapis.com/projects/p1/global/networks/other"
        vm = instance(networks=[NETWORK, other])
        tier = exact(
            [
                firewall("ssh", 1000),
                firewall(
                    "web", 1000, network=other, protocols=[{"protocol": "tcp", "ports": ["443"]}]
                ),
            ],
            vm,
        )
        assert tier.definite("vm") == _tcp(22, 443)


def test_random_firewalls_adding_a_deny_never_grows():
    rng = random.Random(4040)
    for _ in range(120):
        fws = []
        for index in range(rng.randint(0, 6)):
            protocols = [
                {
                    "protocol": rng.choice(["tcp", "udp", "all"]),
                    "ports": rng.choice([[], ["22"], ["80-90"]]),
                }
            ]
            fws.append(
                firewall(
                    f"fw{index}",
                    rng.choice([100, 500, 1000, 1000, 2000]),
                    rng.choice(["allow", "allow", "deny"]),
                    protocols,
                    sources=(rng.choice(["0.0.0.0/0", "::/0", "10.0.0.0/8"]),),
                    target_tags=rng.choice([(), ("web",), ("db",)]),
                )
            )
        before = exact(fws)
        deny = firewall(
            "added",
            rng.choice([100, 1000, 3000]),
            "deny",
            [{"protocol": "tcp", "ports": [rng.choice(["22", "80", "0-65535"])]}],
        )
        after = exact(fws + [deny])
        for tier in (before, after):
            assert tier.definite("vm") <= tier.tier_a().ports_of("vm")
        assert after.definite("vm") <= before.definite("vm")
        assert (after.definite("vm") | after.possible("vm")) <= (
            before.definite("vm") | before.possible("vm")
        )
