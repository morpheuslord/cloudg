"""Azure part of the provider-exact ("Tier B") reachability evaluation.

Private helper of :mod:`cloudg.graph.exact_reachability`. It reads what
the Azure collector keeps on the assets (``cloudg.inventory.azure_graph``,
used by :class:`~cloudg.collectors.azure.AzureCollector`), never the graph:

- an NSG asset (``AssetType.NSG``) carries ``metadata["ingress_rules"]``:
  every inbound rule, custom (``securityRules``) and default
  (``defaultSecurityRules``, marked ``default: True``), each with ``name``,
  ``priority``, ``access`` (``Allow`` / ``Deny``), ``protocol``,
  ``source_address_prefix`` / ``source_address_prefixes``,
  ``source_application_security_groups``, ``destination_address_prefix`` /
  ``destination_address_prefixes``,
  ``destination_application_security_groups`` and
  ``destination_port_range`` / ``destination_port_ranges``; and the
  subnets and interfaces it is associated with in ``subnet_ids`` and
  ``network_interface_ids``;
- a subnet asset carries its NSG in ``metadata["nsg_id"]``;
- a network interface carries ``nsg_id``, ``subnet_id``, ``private_ips``
  and its application security groups in ``security_groups``;
- a VM carries its interfaces in ``metadata["network_interfaces"]``.

How Azure evaluates inbound traffic, and so how this module does
(https://learn.microsoft.com/azure/virtual-network/network-security-group-how-it-works
and https://learn.microsoft.com/en-us/azure/virtual-network/network-security-groups-overview):

- Rules are processed in priority order, "lower numbers processed before
  higher numbers", and "once traffic matches a rule, processing stops".
  Allow and Deny rules both count.
- The default rules ``AllowVnetInBound`` (65000),
  ``AllowAzureLoadBalancerInBound`` (65001) and ``DenyAllInBound`` (65500)
  sit under the custom ones. Only ``DenyAllInBound`` matches internet
  traffic. When an NSG's default rules were not collected, the documented
  ones are assumed.
- "For inbound traffic, Azure first processes the rules in a network
  security group associated with a subnet ... then ... the network
  interface", and both must allow: the subnet NSG and the NIC NSG are in
  series. A level with no NSG lets everything through.
- NSGs are stateful, so replies need no rule.

A rule matches internet traffic when its source is ``Internet``, ``*``,
``Any``, ``0.0.0.0/0`` or ``::/0`` (by address family). A rule whose
destination is a specific address range or application security group
applies only when the interface is in it; when cloudg cannot tell, the
traffic the rule decides is only possible.

Not modelled, so the result for every interface is marked approximate
when it is present: Azure Virtual Network Manager security admin rules,
which are evaluated before the NSGs
(https://learn.microsoft.com/azure/virtual-network-manager/concept-security-admins).
Rules without a priority, NSGs or subnets that were not collected are
missing data too: the result falls back to Tier A for that filter.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from cloudg.graph._exact_core import (
    ALL,
    FAMILIES,
    Rule,
    RuleRef,
    Segment,
    Verdict,
    describe,
    first_match,
    ip_in_prefixes,
    parallel,
    series,
    source_families,
    unknown,
)
from cloudg.graph.portset import PortSet
from cloudg.schema.models import AssetType, CloudAsset, CloudProvider

__all__ = ["DEFAULT_INBOUND_RULES", "AzureData", "applies", "azure_verdict"]

_PROVIDER = "azure"

# The documented default inbound rules, used when none were collected
DEFAULT_INBOUND_RULES: tuple[dict[str, Any], ...] = (
    {
        "name": "AllowVnetInBound",
        "priority": 65000,
        "access": "Allow",
        "protocol": "*",
        "source_address_prefix": "VirtualNetwork",
        "destination_address_prefix": "VirtualNetwork",
        "destination_port_range": "*",
        "default": True,
    },
    {
        "name": "AllowAzureLoadBalancerInBound",
        "priority": 65001,
        "access": "Allow",
        "protocol": "*",
        "source_address_prefix": "AzureLoadBalancer",
        "destination_address_prefix": "*",
        "destination_port_range": "*",
        "default": True,
    },
    {
        "name": "DenyAllInBound",
        "priority": 65500,
        "access": "Deny",
        "protocol": "*",
        "source_address_prefix": "*",
        "destination_address_prefix": "*",
        "destination_port_range": "*",
        "default": True,
    },
)

# Destinations every interface of the NSG's scope is in
_ANY_DESTINATION = frozenset({"*", "any", "virtualnetwork", "0.0.0.0/0", "::/0"})

_ADMIN_RULES_TYPE = "microsoft.network/networkmanagers/securityadminconfigurations"


def _key(resource_id: Any) -> str:
    return str(resource_id or "").strip().lower()


@dataclass(frozen=True)
class AzureData:
    """The Azure filters of one inventory, indexed by lower-cased resource id."""

    nsgs: Mapping[str, CloudAsset]
    subnets: Mapping[str, CloudAsset]
    nics: Mapping[str, CloudAsset]
    nsg_by_subnet: Mapping[str, str]
    nsg_by_nic: Mapping[str, str]
    admin_rules: bool

    @classmethod
    def from_assets(cls, assets: Iterable[CloudAsset]) -> AzureData:
        """Index NSGs, subnets and interfaces, and their NSG associations."""
        by_type: dict[AssetType, dict[str, CloudAsset]] = {
            AssetType.NSG: {},
            AssetType.SUBNET: {},
            AssetType.NETWORK_INTERFACE: {},
        }
        admin_rules = False
        for asset in assets:
            if asset.provider != CloudProvider.AZURE:
                continue
            admin_rules = admin_rules or _is_admin_rules(asset)
            if asset.asset_type in by_type and asset.arn:
                by_type[asset.asset_type][_key(asset.arn)] = asset
        nsgs = by_type[AssetType.NSG]
        return cls(
            nsgs,
            by_type[AssetType.SUBNET],
            by_type[AssetType.NETWORK_INTERFACE],
            _associations(nsgs, "subnet_ids"),
            _associations(nsgs, "network_interface_ids"),
            admin_rules,
        )


def _is_admin_rules(asset: CloudAsset) -> bool:
    kind = _key((asset.raw_data or {}).get("type"))
    return kind.startswith(_ADMIN_RULES_TYPE) or bool(asset.metadata.get("admin_rules"))


def _associations(nsgs: Mapping[str, CloudAsset], field: str) -> dict[str, str]:
    """Member resource id to NSG id, from the NSG's own association list."""
    found: dict[str, str] = {}
    for nsg_id, nsg in sorted(nsgs.items()):
        for member in nsg.metadata.get(field) or []:
            found.setdefault(_key(member), nsg_id)
    return found


def applies(asset: CloudAsset) -> bool:
    """Whether the asset is an Azure interface, or a VM listing its interfaces."""
    if asset.provider != CloudProvider.AZURE:
        return False
    return asset.asset_type == AssetType.NETWORK_INTERFACE or isinstance(
        asset.metadata.get("network_interfaces"), list
    )


def azure_verdict(asset: CloudAsset, data: AzureData) -> Verdict:
    """Internet traffic into an interface, or into any interface of a VM."""
    if data.admin_rules:
        return unknown(
            "Virtual Network Manager security admin rules were collected; they are "
            "evaluated before NSGs and are not modelled"
        )
    if asset.asset_type == AssetType.NETWORK_INTERFACE:
        return _nic_verdict(asset, data)
    nic_ids = [_key(n) for n in asset.metadata.get("network_interfaces") or [] if n]
    if not nic_ids:
        return unknown("no network interface recorded on the VM")
    verdicts = []
    for nic_id in sorted(set(nic_ids)):
        nic = data.nics.get(nic_id)
        verdicts.append(
            _nic_verdict(nic, data) if nic else unknown(f"interface {nic_id} was not collected")
        )
    return parallel(verdicts)


def _nic_verdict(nic: CloudAsset, data: AzureData) -> Verdict:
    by_family = [
        series(_subnet_stage(nic, data, family), _nic_stage(nic, data, family))
        for family in FAMILIES
    ]
    return parallel(by_family)


def _open(kind: str, resource: str, detail: str) -> Verdict:
    """A level with no NSG: everything passes it."""
    ref = RuleRef(_PROVIDER, kind, resource, "none", "allow", detail)
    return Verdict(allowed=(Segment(ALL, (ref,)),))


def _subnet_stage(nic: CloudAsset, data: AzureData, family: str) -> Verdict:
    subnet_id = _key(nic.metadata.get("subnet_id"))
    if not subnet_id:
        return unknown("no subnet recorded on the interface")
    subnet = data.subnets.get(subnet_id)
    nsg_id = _key(subnet.metadata.get("nsg_id")) if subnet else ""
    nsg_id = nsg_id or data.nsg_by_subnet.get(subnet_id, "")
    if not nsg_id and subnet is None:
        return unknown(f"subnet {subnet_id} was not collected, so its NSG is unknown")
    if not nsg_id:
        return _open("nsg-subnet", subnet_id, "no NSG is associated with the subnet")
    return _nsg_stage(nsg_id, "nsg-subnet", nic, data, family)


def _nic_stage(nic: CloudAsset, data: AzureData, family: str) -> Verdict:
    nsg_id = _key(nic.metadata.get("nsg_id")) or data.nsg_by_nic.get(_key(nic.arn), "")
    if not nsg_id:
        return _open(
            "nsg-nic", _key(nic.arn) or nic.name, "no NSG is associated with the interface"
        )
    return _nsg_stage(nsg_id, "nsg-nic", nic, data, family)


def _nsg_stage(nsg_id: str, kind: str, nic: CloudAsset, data: AzureData, family: str) -> Verdict:
    nsg = data.nsgs.get(nsg_id)
    if nsg is None:
        return unknown(f"NSG {nsg_id} was not collected")
    rules = nsg.metadata.get("ingress_rules")
    if not isinstance(rules, list):
        return unknown(f"the inbound rules of NSG {nsg.name} were not collected")
    rules = [r for r in rules if isinstance(r, dict)]
    if any(_priority(r) is None for r in rules):
        return unknown(f"NSG {nsg.name} has a rule without a priority")
    if not any(r.get("default") for r in rules):
        rules = rules + list(DEFAULT_INBOUND_RULES)
    built = [r for r in (_rule(nsg.name, kind, raw, nic) for raw in rules) if r is not None]
    implicit = RuleRef(_PROVIDER, kind, nsg.name, "DenyAllInBound", "deny", "default rule 65500")
    return first_match(built, family, implicit)


def _priority(rule: Mapping[str, Any]) -> int | None:
    try:
        return int(rule.get("priority"))  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None


def _values(rule: Mapping[str, Any], plural: str, singular: str) -> list[str]:
    values = [str(v) for v in rule.get(plural) or [] if v]
    if not values and rule.get(singular):
        values = [str(rule[singular])]
    return list(dict.fromkeys(values))


def _rule(nsg_name: str, kind: str, raw: Mapping[str, Any], nic: CloudAsset) -> Rule | None:
    """One NSG rule as a :class:`Rule`; None when it cannot apply to ``nic``."""
    applies_to_nic = _destination_applies(raw, nic)
    if applies_to_nic is False:
        return None
    ports_spec = _values(raw, "destination_port_ranges", "destination_port_range")
    protocol = str(raw.get("protocol") or "*")
    ports = PortSet.from_port_range(",".join(ports_spec) or "*", protocol)
    sources = _values(raw, "source_address_prefixes", "source_address_prefix")
    if not sources and not raw.get("source_application_security_groups"):
        sources = ["*"]
    families: frozenset[str] = frozenset()
    for source in sources:
        families = families | source_families(source)
    action = str(raw.get("access") or "").lower()
    name = str(raw.get("name") or raw.get("priority"))
    default = " (default)" if raw.get("default") else ""
    detail = f"priority {raw.get('priority')}{default}: {describe(ports)} from {','.join(sources) or '-'}"
    ref = RuleRef(_PROVIDER, kind, nsg_name, name, action, detail)
    return Rule(int(raw["priority"]), action, ports, ref, families, applies_to_nic is True)


def _destination_applies(raw: Mapping[str, Any], nic: CloudAsset) -> bool | None:
    """Whether the rule's destination covers the interface (None: cannot tell)."""
    asgs = {_key(a) for a in raw.get("destination_application_security_groups") or [] if a}
    if asgs:
        mine = nic.metadata.get("security_groups")
        if not isinstance(mine, list):
            return None
        return bool(asgs & {_key(a) for a in mine})
    prefixes = _values(raw, "destination_address_prefixes", "destination_address_prefix")
    if not prefixes or any(p.strip().lower() in _ANY_DESTINATION for p in prefixes):
        return True
    ips = list(nic.metadata.get("private_ips") or [])
    if nic.metadata.get("private_ip"):
        ips.append(nic.metadata["private_ip"])
    return ip_in_prefixes([str(ip) for ip in ips], prefixes)
