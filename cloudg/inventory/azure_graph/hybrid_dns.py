"""Extractors for DNS, Traffic Manager and private endpoint addresses.

- Public and private DNS zones and record sets (``DNS_RESOLVED`` to alias
  targets, IPs and CNAME hosts), DNS Private Resolver endpoints,
  forwarding rulesets, rules and VNet links.
- Traffic Manager profiles and endpoints (``SERVES_TRAFFIC_TO``).
- Private endpoint IPs as aliases, so private DNS A records resolve to
  the endpoint.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from cloudg.inventory.aws_services._base import rel
from cloudg.inventory.azure_graph.helpers import (
    _get,
    _list,
    _lower,
    _path,
    _props,
    _rid,
    _rids,
    parent_resource_id,
)
from cloudg.inventory.azure_graph.registry import _Draft, extractor, relation_row
from cloudg.schema.models import EdgeType

if TYPE_CHECKING:
    from cloudg.inventory.azure_graph.builder import AzureAssetBuilder

# ── DNS ──

DNS_RECORD_TYPES = ("a", "aaaa", "cname", "mx", "ns", "txt", "srv", "caa", "ptr", "soa", "ds")
DNS_RECORD_ARM_TYPES = tuple(
    f"microsoft.network/{zone}/{rec}"
    for zone in ("dnszones", "privatednszones")
    for rec in DNS_RECORD_TYPES
)


@extractor("microsoft.network/dnszones", "microsoft.network/privatednszones")
def _x_dns_zone(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    private = d.type.endswith("privatednszones")
    d.md.update(
        {
            "zone_name": d.name,
            "private": private,
            "record_set_count": _get(p, "numberOfRecordSets"),
            "name_servers": _list(_get(p, "nameServers")),
            "vnet_link_count": _get(p, "numberOfVirtualNetworkLinks"),
        }
    )
    for vnet in _rids(_get(p, "registrationVirtualNetworks")) + _rids(
        _get(p, "resolutionVirtualNetworks")
    ):
        d.add(rel(vnet, EdgeType.REFERENCES, "DNS_RESOLVED"))


@extractor(*DNS_RECORD_ARM_TYPES)
def _x_dns_record(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    rtype = d.type.rsplit("/", 1)[-1].upper()
    fqdn = str(_get(p, "fqdn") or "").rstrip(".").lower() or None
    values: list[str] = []
    for rec in _list(_get(p, "ARecords")) + _list(_get(p, "aRecords")):
        values.append(_get(rec, "ipv4Address"))
    for rec in _list(_get(p, "AAAARecords")) + _list(_get(p, "aaaaRecords")):
        values.append(_get(rec, "ipv6Address"))
    cname = _get(_get(p, "CNAMERecord") or _get(p, "cnameRecord") or {}, "cname")
    if cname:
        values.append(str(cname).rstrip(".").lower())
    for rec in _list(_get(p, "MXRecords")) + _list(_get(p, "mxRecords")):
        values.append(str(_get(rec, "exchange") or "").rstrip(".").lower())
    for rec in _list(_get(p, "NSRecords")) + _list(_get(p, "nsRecords")):
        values.append(str(_get(rec, "nsdname") or "").rstrip(".").lower())
    values = [v for v in dict.fromkeys(values) if v]
    if fqdn:
        d.name = fqdn
    target = _rid(_get(p, "targetResource"))
    d.md.update(
        {
            "record_type": rtype,
            "fqdn": fqdn,
            "ttl": _get(p, "TTL") or _get(p, "ttl"),
            "values": values[:50],
            "alias_target": target,
            "private_zone": "/privatednszones/" in d.id.lower(),
        }
    )
    d.add(rel(target, EdgeType.ROUTE, "DNS_RESOLVED", description="alias record"))
    if rtype in ("A", "AAAA", "CNAME"):
        for value in values:
            d.add(rel(value, EdgeType.ROUTE, "DNS_RESOLVED", description=f"{rtype} record"))
    if rtype == "SOA" or (rtype == "NS" and str(d.row.get("name")) == "@"):
        d.md["zone_apex"] = True


@extractor("microsoft.network/dnsresolvers")
def _x_dns_resolver(d: _Draft, b: "AzureAssetBuilder") -> None:
    d.add(rel(_rid(_get(d.props, "virtualNetwork")), EdgeType.REFERENCES, "DNS_RESOLVED"))


@extractor(
    "microsoft.network/dnsresolvers/inboundendpoints",
    "microsoft.network/dnsresolvers/outboundendpoints",
)
def _x_dns_resolver_endpoint(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    d.md["direction"] = "inbound" if d.type.endswith("inboundendpoints") else "outbound"
    subnets = [_rid(_get(c, "subnet")) for c in _list(_get(p, "ipConfigurations"))]
    subnets.append(_rid(_get(p, "subnet")))
    for subnet in subnets:
        d.add(rel(subnet, EdgeType.CONTAINS, "SUBNET_CONTAINS_INSTANCE", reverse=True))
    for cfg in _list(_get(p, "ipConfigurations")):
        d.alias(_get(cfg, "privateIpAddress"))


@extractor("microsoft.network/dnsforwardingrulesets")
def _x_forwarding_ruleset(d: _Draft, b: "AzureAssetBuilder") -> None:
    for ep in _rids(_get(d.props, "dnsResolverOutboundEndpoints")):
        d.add(rel(ep, EdgeType.REFERENCES, "DEPENDS_ON", description="outbound endpoint"))


@extractor("microsoft.network/dnsforwardingrulesets/forwardingrules")
def _x_forwarding_rule(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    targets = [_get(t, "ipAddress") for t in _list(_get(p, "targetDnsServers"))]
    d.md.update(
        {
            "domain_name": _get(p, "domainName"),
            "state": _get(p, "forwardingRuleState"),
            "target_dns_servers": [t for t in targets if t],
        }
    )
    for ip in targets:
        d.add(
            rel(ip, EdgeType.ROUTE, "DNS_RESOLVED", description=f"forward {_get(p, 'domainName')}")
        )


@relation_row("microsoft.network/dnsforwardingrulesets/virtualnetworklinks")
def _ruleset_vnet_link(row: dict[str, Any], b: "AzureAssetBuilder") -> None:
    vnet = _rid(_get(row.get("properties") or {}, "virtualNetwork"))
    b.defer(
        parent_resource_id(row.get("id")),
        rel(vnet, EdgeType.REFERENCES, "DNS_RESOLVED", description="ruleset VNet link"),
    )


@extractor("microsoft.network/trafficmanagerprofiles")
def _x_traffic_manager(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    fqdn = _path(p, "dnsConfig", "fqdn")
    d.alias(fqdn.lower() if isinstance(fqdn, str) else None)
    d.exposed = _lower(_get(p, "profileStatus") or "enabled") == "enabled"
    endpoints = []
    for ep in _list(_get(p, "endpoints")):
        ep_props = _props(ep)
        target = _get(ep_props, "targetResourceId") or (
            str(_get(ep_props, "target") or "").lower() or None
        )
        endpoints.append({"name": _get(ep, "name"), "target": target})
        d.add(
            rel(
                target,
                EdgeType.LOAD_BALANCER_TARGET,
                "SERVES_TRAFFIC_TO",
                description=f"{_get(ep, 'type') or 'endpoint'}",
                status=_get(ep_props, "endpointStatus"),
            )
        )
    d.md.update(
        {
            "fqdn": fqdn,
            "routing_method": _get(p, "trafficRoutingMethod"),
            "endpoints": endpoints,
        }
    )


# ── private endpoint DNS ──


@extractor("microsoft.network/privateendpoints")
def _x_private_endpoint_ips(d: _Draft, b: "AzureAssetBuilder") -> None:
    """Private IPs of an endpoint, so private DNS A records resolve to it."""
    for cfg in _list(_get(d.props, "customDnsConfigs")):
        d.alias(*[str(ip) for ip in _list(_get(cfg, "ipAddresses"))])
    for cfg in _list(_get(d.props, "ipConfigurations")):
        d.alias(_get(_props(cfg), "privateIPAddress"))


__all__ = ["DNS_RECORD_ARM_TYPES", "DNS_RECORD_TYPES"]
