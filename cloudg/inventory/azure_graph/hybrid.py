"""Extractors for hybrid networking: Virtual WAN, ExpressRoute, VPN, VNet Manager.

- Virtual WAN, virtual hubs, hub VNet connections, hub route tables and
  routing intent (``TRANSIT_ROUTED`` to VNets, firewalls and NVAs),
  ExpressRoute circuits / gateways / ports, vWAN VPN gateways and sites,
  point-to-site gateways, local network gateways, Route Server BGP peers.
- IP groups and public IP prefixes.
- Virtual Network Manager: network groups and members, connectivity
  configurations (hub-and-spoke / mesh ``TRANSIT_ROUTED``), security admin
  rule collections (``PROTECTS / PROTECTED_BY_NACL`` the groups).

DNS and Traffic Manager (``hybrid_dns``) and WAF, Front Door, Application
Gateway listeners and Private Link visibility (``hybrid_edge``) live in
their own modules, imported at the end of this one so they register too.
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
    host_of,
    owner_resource_id,
    parent_resource_id,
)
from cloudg.inventory.azure_graph.registry import _Draft, extractor, relation_row
from cloudg.schema.models import EdgeType

if TYPE_CHECKING:
    from cloudg.inventory.azure_graph.builder import AzureAssetBuilder


def _contained_by(d: _Draft, parent: Any, description: str | None = None) -> None:
    d.add(rel(_rid(parent), EdgeType.CONTAINS, reverse=True, description=description))


def _transit(d: _Draft, target: Any, description: str, **props: Any) -> None:
    d.add(rel(target, EdgeType.ROUTE, "TRANSIT_ROUTED", description=description, **props))


# ── Virtual WAN ──


@extractor("microsoft.network/virtualwans")
def _x_vwan(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    d.md.update(
        {
            "wan_type": _get(p, "type"),
            "branch_to_branch": _get(p, "allowBranchToBranchTraffic"),
            "hub_count": len(_list(_get(p, "virtualHubs"))),
        }
    )
    for hub in _rids(_get(p, "virtualHubs")):
        d.add(rel(hub, EdgeType.CONTAINS, description="virtual hub"))


@extractor("microsoft.network/virtualhubs")
def _x_virtual_hub(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    wan = _rid(_get(p, "virtualWan"))
    route_server = not wan and bool(_get(p, "virtualRouterIps"))
    d.md.update(
        {
            "address_prefix": _get(p, "addressPrefix"),
            "route_server": route_server,
            "routing_state": _get(p, "routingState"),
            "hub_routing_preference": _get(p, "hubRoutingPreference"),
            "virtual_router_ips": _list(_get(p, "virtualRouterIps")),
            "virtual_router_asn": _get(p, "virtualRouterAsn"),
        }
    )
    d.alias(*_list(_get(p, "virtualRouterIps")))
    _contained_by(d, wan, "virtual WAN")
    for key in ("azureFirewall", "vpnGateway", "expressRouteGateway", "p2SVpnGateway"):
        d.add(rel(_rid(_get(p, key)), EdgeType.CONTAINS, description=key))
    for conn in _list(_get(p, "virtualNetworkConnections")):  # legacy embedded connections
        _transit(d, _rid(_get(_props(conn), "remoteVirtualNetwork")), "hub VNet connection")
    d.add(rel(_rid(_get(p, "routeTable")), EdgeType.ATTACHED_TO, description="hub route table"))


@extractor("microsoft.network/virtualhubs/hubvirtualnetworkconnections")
def _x_hub_connection(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    vnet = _rid(_get(p, "remoteVirtualNetwork"))
    routing = _get(p, "routingConfiguration") or {}
    d.md.update(
        {
            "remote_virtual_network": vnet,
            "internet_security": _get(p, "enableInternetSecurity"),
            "allow_hub_to_remote_vnet_transit": _get(p, "allowHubToRemoteVnetTransit"),
        }
    )
    _transit(d, vnet, "hub VNet connection")
    d.add(
        rel(
            _rid(_get(routing, "associatedRouteTable")),
            EdgeType.ATTACHED_TO,
            description="associated route table",
        )
    )
    for rt in _rids(_path(routing, "propagatedRouteTables", "ids")):
        d.add(rel(rt, EdgeType.REFERENCES, "DEPENDS_ON", description="propagates to"))
    hub = parent_resource_id(d.id)
    if hub and vnet:
        b.defer(hub, rel(vnet, EdgeType.ROUTE, "TRANSIT_ROUTED", description="hub VNet connection"))


def _route_targets(d: _Draft, routes: Any) -> list[dict[str, Any]]:
    out = []
    for route in _list(routes):
        rp = _props(route)
        next_hop = _get(rp, "nextHop")
        entry = {
            "name": _get(route, "name"),
            "destinations": _list(_get(rp, "destinations")),
            "destination_type": _get(rp, "destinationType"),
            "next_hop_type": _get(rp, "nextHopType"),
            "next_hop": next_hop,
        }
        out.append(entry)
        _transit(
            d,
            next_hop if isinstance(next_hop, str) else None,
            f"route {','.join(map(str, entry['destinations']))} via next hop",
            destinations=entry["destinations"],
        )
    return out


@extractor("microsoft.network/virtualhubs/hubroutetables")
def _x_hub_route_table(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    d.md["routes"] = _route_targets(d, _get(p, "routes"))
    d.md["labels"] = _list(_get(p, "labels"))
    for conn in _list(_get(p, "associatedConnections")):
        d.add(rel(conn, EdgeType.ATTACHED_TO, description="associated connection"))


@extractor("microsoft.network/virtualhubs/routingintent")
def _x_routing_intent(d: _Draft, b: "AzureAssetBuilder") -> None:
    policies = []
    hub = parent_resource_id(d.id)
    for policy in _list(_get(d.props, "routingPolicies")):
        next_hop = _get(policy, "nextHop")
        destinations = _list(_get(policy, "destinations"))
        policies.append({"name": _get(policy, "name"), "destinations": destinations})
        _transit(d, next_hop, f"routing intent {destinations}", destinations=destinations)
        if hub and isinstance(next_hop, str):
            b.defer(
                hub,
                rel(
                    next_hop,
                    EdgeType.ROUTE,
                    "TRANSIT_ROUTED",
                    description="routing intent next hop",
                    destinations=destinations,
                ),
            )
    d.md["routing_policies"] = policies
    d.md["inspects_internet"] = any("Internet" in p["destinations"] for p in policies)
    d.md["inspects_private"] = any("PrivateTraffic" in p["destinations"] for p in policies)


@extractor("microsoft.network/virtualhubs/bgpconnections")
def _x_bgp_connection(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    peer = _get(p, "peerIp")
    d.md.update(
        {"peer_ip": peer, "peer_asn": _get(p, "peerAsn"), "state": _get(p, "connectionState")}
    )
    _transit(d, peer, "BGP peer", peer_asn=_get(p, "peerAsn"))
    d.add(rel(_rid(_get(p, "hubVirtualNetworkConnection")), EdgeType.REFERENCES, "DEPENDS_ON"))


@extractor("microsoft.network/virtualhubs/ipconfigurations")
def _x_hub_ip_configuration(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    d.add(rel(_rid(_get(p, "subnet")), EdgeType.CONTAINS, "SUBNET_CONTAINS_INSTANCE", reverse=True))
    d.add(rel(_rid(_get(p, "publicIPAddress")), EdgeType.ATTACHED_TO, reverse=True))
    d.alias(_get(p, "privateIPAddress"))


# ── ExpressRoute, VPN ──


@extractor("microsoft.network/expressroutecircuits")
def _x_er_circuit(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    provider = _get(p, "serviceProviderProperties") or {}
    peerings = []
    for peering in _list(_get(p, "peerings")):
        pp = _props(peering)
        peerings.append(
            {
                "name": _get(peering, "name"),
                "type": _get(pp, "peeringType"),
                "peer_asn": _get(pp, "peerASN"),
                "vlan": _get(pp, "vlanId"),
                "state": _get(pp, "state"),
            }
        )
        for conn in _list(_get(pp, "connections")):  # Global Reach
            other = _rid(_get(_props(conn), "peerExpressRouteCircuitPeering"))
            _transit(d, owner_resource_id(other), "Global Reach")
    d.md.update(
        {
            "provider": _get(provider, "serviceProviderName"),
            "peering_location": _get(provider, "peeringLocation"),
            "bandwidth_mbps": _get(provider, "bandwidthInMbps"),
            "peerings": peerings,
            "provider_state": _get(p, "serviceProviderProvisioningState"),
            "global_reach": _get(p, "globalReachEnabled"),
            "authorization_count": len(_list(_get(p, "authorizations"))),
        }
    )
    d.add(rel(_rid(_get(p, "expressRoutePort")), EdgeType.ATTACHED_TO, reverse=True))


@extractor("microsoft.network/expressroutegateways")
def _x_er_gateway(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    _contained_by(d, _get(p, "virtualHub"), "virtual hub")
    for conn in _list(_get(p, "expressRouteConnections")):
        peering = _rid(_get(_props(conn), "expressRouteCircuitPeering"))
        _transit(d, owner_resource_id(peering), "ExpressRoute connection")


@extractor("microsoft.network/vpngateways", "microsoft.network/p2svpngateways")
def _x_vwan_vpn_gateway(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    _contained_by(d, _get(p, "virtualHub"), "virtual hub")
    for conn in _list(_get(p, "connections")):
        _transit(d, _rid(_get(_props(conn), "remoteVpnSite")), "site-to-site connection")
    for cfg in _list(_get(p, "ipConfigurations")):
        d.alias(_get(cfg, "publicIpAddress"), _get(cfg, "privateIpAddress"))
    d.add(rel(_rid(_get(p, "vpnServerConfiguration")), EdgeType.REFERENCES, "DEPENDS_ON"))
    if _get(p, "p2SConnectionConfigurations"):
        d.exposed = True
    d.md["bgp_asn"] = _path(p, "bgpSettings", "asn")


@extractor("microsoft.network/vpnsites")
def _x_vpn_site(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    d.alias(_get(p, "ipAddress"))
    for link in _list(_get(p, "vpnSiteLinks")):
        lp = _props(link)
        d.alias(_get(lp, "ipAddress"), host_of(_get(lp, "fqdn")))
    d.md["address_space"] = _list(_path(p, "addressSpace", "addressPrefixes"))
    d.md["device_vendor"] = _path(p, "deviceProperties", "deviceVendor")
    _contained_by(d, _get(p, "virtualWan"), "virtual WAN")


@extractor("microsoft.network/localnetworkgateways")
def _x_local_gateway(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    d.alias(_get(p, "gatewayIpAddress"), host_of(_get(p, "fqdn")))
    d.md.update(
        {
            "gateway_ip": _get(p, "gatewayIpAddress"),
            "fqdn": _get(p, "fqdn"),
            "address_space": _list(_path(p, "localNetworkAddressSpace", "addressPrefixes")),
            "bgp_asn": _path(p, "bgpSettings", "asn"),
            "bgp_peering_address": _path(p, "bgpSettings", "bgpPeeringAddress"),
        }
    )


@extractor("microsoft.network/virtualnetworkgateways")
def _x_vnet_gateway_detail(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    client = _get(p, "vpnClientConfiguration") or {}
    d.md.update(
        {
            "gateway_type": _get(p, "gatewayType"),
            "vpn_type": _get(p, "vpnType"),
            "active_active": _get(p, "activeActive"),
            "bgp_enabled": _get(p, "enableBgp"),
            "bgp_asn": _path(p, "bgpSettings", "asn"),
            "point_to_site": bool(client),
            "vpn_client_protocols": _list(_get(client, "vpnClientProtocols")),
            "vpn_client_aad_tenant": _get(client, "aadTenant"),
        }
    )


# ── IP groups, prefixes ──


@extractor("microsoft.network/ipgroups")
def _x_ip_group(d: _Draft, b: "AzureAssetBuilder") -> None:
    d.md["ip_addresses"] = _list(_get(d.props, "ipAddresses"))[:500]
    for user in _rids(_get(d.props, "firewalls")) + _rids(_get(d.props, "firewallPolicies")):
        d.add(rel(user, EdgeType.REFERENCES, "DEPENDS_ON", reverse=True, description="IP group"))


@extractor("microsoft.network/publicipprefixes")
def _x_pip_prefix(d: _Draft, b: "AzureAssetBuilder") -> None:
    d.exposed = True
    d.md["ip_prefix"] = _get(d.props, "ipPrefix")
    d.md["prefix_length"] = _get(d.props, "prefixLength")
    for pip in _rids(_get(d.props, "publicIPAddresses")):
        d.add(rel(pip, EdgeType.CONTAINS, description="address from prefix"))
    d.add(rel(_rid(_get(d.props, "natGateway")), EdgeType.ATTACHED_TO))


# ── Virtual Network Manager ──


@extractor("microsoft.network/networkmanagers")
def _x_network_manager(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    scopes = _get(p, "networkManagerScopes") or {}
    d.md["scope_accesses"] = _list(_get(p, "networkManagerScopeAccesses"))
    for sub in _list(_get(scopes, "subscriptions")):
        d.add(rel(sub, EdgeType.GOVERNS, "COMPLIANCE_GOVERNS", description="network manager scope"))
    for mg in _list(_get(scopes, "managementGroups")):
        d.add(rel(mg, EdgeType.GOVERNS, "COMPLIANCE_GOVERNS", description="network manager scope"))


@extractor("microsoft.network/networkmanagers/networkgroups")
def _x_network_group(d: _Draft, b: "AzureAssetBuilder") -> None:
    d.md["member_type"] = _get(d.props, "memberType")


@relation_row("microsoft.network/networkmanagers/networkgroups/staticmembers")
def _static_member(row: dict[str, Any], b: "AzureAssetBuilder") -> None:
    member = _get(row.get("properties") or {}, "resourceId")
    b.defer(
        parent_resource_id(row.get("id")),
        rel(member, EdgeType.CONTAINS, description="static member"),
    )


@extractor("microsoft.network/networkmanagers/connectivityconfigurations")
def _x_connectivity_config(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    topology = _get(p, "connectivityTopology")
    d.md.update(
        {
            "topology": topology,
            "global_mesh": _get(p, "isGlobal"),
            "delete_existing_peering": _get(p, "deleteExistingPeering"),
        }
    )
    for hub in _list(_get(p, "hubs")):
        _transit(d, _get(hub, "resourceId"), f"{topology} hub")
    for group in _list(_get(p, "appliesToGroups")):
        d.add(
            rel(
                _get(group, "networkGroupId"),
                EdgeType.ROUTE,
                "TRANSIT_ROUTED",
                description=f"{topology} member group",
                use_hub_gateway=_get(group, "useHubGateway"),
                direct_connectivity=_get(group, "groupConnectivity"),
            )
        )


@extractor("microsoft.network/networkmanagers/securityadminconfigurations/rulecollections")
def _x_admin_rule_collection(d: _Draft, b: "AzureAssetBuilder") -> None:
    for group in _list(_get(d.props, "appliesToGroups")):
        d.add(
            rel(
                _get(group, "networkGroupId"),
                EdgeType.PROTECTS,
                "PROTECTED_BY_NACL",
                description="security admin rules",
            )
        )


@relation_row("microsoft.network/networkmanagers/securityadminconfigurations/rulecollections/rules")
def _admin_rule(row: dict[str, Any], b: "AzureAssetBuilder") -> None:
    p = row.get("properties") or {}
    collection = parent_resource_id(row.get("id"))
    if not collection:
        return
    b.state.setdefault("admin_rules", {}).setdefault(collection.lower(), []).append(
        {
            "name": row.get("name"),
            "access": _get(p, "access"),
            "direction": _get(p, "direction"),
            "priority": _get(p, "priority"),
            "protocol": _get(p, "protocol"),
            "sources": [_get(s, "addressPrefix") for s in _list(_get(p, "sources"))],
            "destination_ports": _list(_get(p, "destinationPortRanges")),
        }
    )
    b.at_build(_attach_admin_rules)


def _attach_admin_rules(b: "AzureAssetBuilder") -> None:
    for collection, rules in (b.state.get("admin_rules") or {}).items():
        d = b.draft(collection)
        if d is not None:
            d.md["rules"] = rules[:200]
            d.md["denies"] = any(_lower(r.get("access")) == "deny" for r in rules)


__all__ = ["DNS_RECORD_ARM_TYPES"]

# Split-out service areas register their extractors on import; the DNS
# record types are re-exported so existing imports keep working.
from cloudg.inventory.azure_graph.hybrid_dns import (  # noqa: E402,F401
    DNS_RECORD_ARM_TYPES,
    DNS_RECORD_TYPES,
)
from cloudg.inventory.azure_graph import hybrid_edge  # noqa: E402,F401
