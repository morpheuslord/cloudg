"""Opt-in AWS network edges: ``aws.extended_network_edges``.

By default the AWS collector turns only the ``IpRanges`` (IPv4 CIDRs) of
security group rules into ``SECURITY_GROUP_RULE`` edges. With
``aws.extended_network_edges: true`` (or ``extended_network_edges=True`` on
:class:`~cloudg.collectors.aws.AsyncAWSCollector`) it also emits the edges
below, all built from data the collectors already store. With the option off
none of this runs and the output is exactly what it was before the option
existed.

Security group rules (``SECURITY_GROUP_RULE``, same port and direction
spelling as the IPv4 edges; egress rules point from the group to the
destination and carry ``direction="egress"``, see :mod:`cloudg.graph.ports`):

- ``Ipv6Ranges``: an edge from the IPv6 CIDR node (``::/0`` is the same
  internet placeholder that :data:`cloudg.graph.ports.INTERNET_CIDRS` names).
- ``UserIdGroupPairs``: an edge from the referenced group's node. A group in
  the same collection is its asset; any other group (another account, region
  or a deleted group) is a placeholder node ``aws-sg:<account>:<group id>``,
  with ``cross_account`` set when the account differs. A rule that references
  its own group is skipped: a self-loop adds no path, and the inventory
  dedupe drops self-loops anyway.
- ``PrefixListIds``: an edge from the prefix list's node: its asset when the
  deep inventory collected it, else ``aws-prefix-list:<id>``. The list's
  CIDRs go into ``properties["prefix_list_cidrs"]`` when they could be read
  (customer and AWS-managed lists alike). A list holding ``0.0.0.0/0`` or
  ``::/0`` stands for the internet: the edge's ``cidr`` is that CIDR, so the
  exposure walk starts there like any internet rule.

Network ACL entries (``NACL_RULE``): one edge per **allow** entry, from the
entry's CIDR (``CidrBlock`` or ``Ipv6CidrBlock``) to the NACL for inbound
entries and from the NACL to the CIDR for outbound ones (``direction``
``egress``). Rule number, action, egress flag and protocol go into the edge
properties. Deny entries never become edges: the exposure walk
(:class:`~cloudg.graph.reachability.ReachabilityAnalyzer`) treats every rule
edge as an allow, so an edge for a deny entry would open the path it closes.
Instead each allow edge lists, under ``properties["deny_rules_before"]``, the
lower-numbered deny entries of the same direction that overlap it (each with
``rule_action="deny"``), and an allow entry that one earlier deny entry fully
covers is dropped, since NACLs apply the first matching rule and that allow
can never match. Partly shadowed allows stay edges, which keeps the walk an
over-approximation, as its docs state. Every entry, deny included, also
remains in the NACL asset's ``metadata["entries"]``.

Routes (``ROUTE``, deep inventory only, since only it collects route
tables): route-table-to-gateway edges carry ``properties["state"]``,
``destinations``, ``origins`` and ``route_target``. Blackhole routes (the
target no longer exists) are never emitted: every ``ROUTE`` edge is a
forward hop of the exposure walk. The deep collector moves them from the
route table's ``metadata["routes"]`` into ``metadata["blackhole_routes"]``,
so the relationship linker derives no edge from them either.

Why this is opt-in: these rules were invisible before, so turning them on
adds edges and, through them, exposure findings (an SG rule open only to
``::/0`` is a missed exposure today). The default stays as it was.

Sources:

- Security group rules (IPv4 / IPv6 CIDRs, referenced groups, prefix
  lists): https://docs.aws.amazon.com/vpc/latest/userguide/security-group-rules.html
- NACL rules, lowest number first, first match wins:
  https://docs.aws.amazon.com/vpc/latest/userguide/nacl-rules.html and
  https://docs.aws.amazon.com/vpc/latest/userguide/custom-network-acl.html
- Route ``State`` (``active`` / ``blackhole``, the target isn't available):
  https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_Route.html
- Reachability Analyzer's ``BAD_STATE_ROUTE`` for blackhole routes:
  https://docs.aws.amazon.com/vpc/latest/reachability/explanation-codes.html
"""

from __future__ import annotations

import ipaddress
import logging
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any

from cloudg.collectors.aws import _sg_rule_ports
from cloudg.graph.ports import INTERNET_CIDRS
from cloudg.schema.models import AssetType, CloudAsset, EdgeType, NetworkEdge

logger = logging.getLogger(__name__)

#: Node id prefix of a security group outside the collection
SG_PLACEHOLDER_PREFIX = "aws-sg:"
#: Node id prefix of a prefix list that was not collected as an asset
PREFIX_LIST_PLACEHOLDER_PREFIX = "aws-prefix-list:"
#: Most entries read from one prefix list
MAX_PREFIX_LIST_ENTRIES = 1000

# Port-list cap of ingress rule edges, as for the IPv4 edges
_MAX_PORT_LIST = 100

# NACL protocol numbers: canonical number per spelling, label per number
_PROTOCOL_NUMBERS = {"tcp": "6", "udp": "17", "icmp": "1", "icmpv6": "58", "all": "-1"}
_PROTOCOL_LABELS = {"-1": "ALL", "6": "TCP", "17": "UDP", "1": "ICMP", "58": "ICMPV6"}
_PORTED = frozenset({"6", "17"})
_ICMP = frozenset({"1", "58"})
_FULL_SPAN = (0, 65535)

# Route keys naming the next hop, as the relationship linker reads them
_ROUTE_TARGET_KEYS = (
    "GatewayId",
    "NatGatewayId",
    "TransitGatewayId",
    "VpcPeeringConnectionId",
    "NetworkInterfaceId",
)
_ROUTE_DESTINATION_KEYS = (
    "DestinationCidrBlock",
    "DestinationIpv6CidrBlock",
    "DestinationPrefixListId",
)


# ---------------------------------------------------------------------------
# Shared context
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PrefixListInfo:
    """What is known about one managed prefix list."""

    prefix_list_id: str
    node_id: str
    name: str = ""
    owner_id: str = ""
    cidrs: tuple[str, ...] = ()
    resolved: bool = False
    truncated: bool = False

    @property
    def internet_cidr(self) -> str | None:
        """``0.0.0.0/0`` or ``::/0`` when the list holds one, else None."""
        for cidr in sorted(INTERNET_CIDRS):
            if cidr in self.cidrs:
                return cidr
        return None


@dataclass
class EdgeContext:
    """Lookups the edge builders share for one collection.

    Attributes:
        account_id: Account the collector maps (None when unknown).
        groups: Security group id (``sg-...``) to asset id.
        prefix_lists: Prefix list id to what is known about it.
        resolve: Reference to asset id resolver used for route targets
            (``resolve(reference, context_asset)``).
    """

    account_id: str | None = None
    groups: dict[str, str] = field(default_factory=dict)
    prefix_lists: dict[str, PrefixListInfo] = field(default_factory=dict)
    resolve: Callable[[str, CloudAsset], str | None] | None = None


def unresolved_prefix_list(prefix_list_id: str) -> PrefixListInfo:
    """A prefix list whose entries could not be read."""
    return PrefixListInfo(prefix_list_id, f"{PREFIX_LIST_PLACEHOLDER_PREFIX}{prefix_list_id}")


def referenced_prefix_list_ids(assets: Iterable[CloudAsset]) -> set[str]:
    """Prefix list ids that the security group rules in ``assets`` reference."""
    ids: set[str] = set()
    for sg in assets:
        if sg.asset_type != AssetType.SECURITY_GROUP:
            continue
        for rule in _rules(sg):
            for ref in rule.get("PrefixListIds", []) or []:
                if ref.get("PrefixListId"):
                    ids.add(ref["PrefixListId"])
    return ids


def prefix_lists_from_assets(assets: Iterable[CloudAsset]) -> dict[str, PrefixListInfo]:
    """Prefix lists the deep inventory collected as ``PREFIX_LIST`` assets."""
    found: dict[str, PrefixListInfo] = {}
    for asset in assets:
        md = asset.metadata
        pid = md.get("prefix_list_id")
        if asset.asset_type != AssetType.PREFIX_LIST or not pid:
            continue
        entries = md.get("entries") or []
        cidrs = tuple(e["cidr"] for e in entries if isinstance(e, dict) and e.get("cidr"))
        found[pid] = PrefixListInfo(
            prefix_list_id=pid,
            node_id=asset.id,
            name=asset.name,
            owner_id=str(md.get("owner_id") or ""),
            cidrs=cidrs,
            resolved=True,
            truncated=int(md.get("entry_count") or 0) > len(cidrs),
        )
    return found


async def _read_entries(ec2: Any, prefix_list_id: str) -> tuple[list[str], bool]:
    """The list's CIDRs (at most :data:`MAX_PREFIX_LIST_ENTRIES`) and whether
    more were left unread."""
    cidrs: list[str] = []
    paginator = ec2.get_paginator("get_managed_prefix_list_entries")
    async for page in paginator.paginate(PrefixListId=prefix_list_id):
        for entry in page.get("Entries", []):
            if len(cidrs) >= MAX_PREFIX_LIST_ENTRIES:
                return cidrs, True
            if entry.get("Cidr"):
                cidrs.append(entry["Cidr"])
    return cidrs, False


async def fetch_prefix_list(ec2: Any, prefix_list_id: str) -> PrefixListInfo:
    """Read one prefix list and its entries; unresolved when either call fails."""
    try:
        page = await ec2.describe_managed_prefix_lists(PrefixListIds=[prefix_list_id])
        meta = (page.get("PrefixLists") or [{}])[0]
        cidrs, truncated = await _read_entries(ec2, prefix_list_id)
    except Exception as exc:
        logger.debug("Prefix list %s unavailable: %s", prefix_list_id, exc)
        return unresolved_prefix_list(prefix_list_id)
    return PrefixListInfo(
        prefix_list_id=prefix_list_id,
        node_id=f"{PREFIX_LIST_PLACEHOLDER_PREFIX}{prefix_list_id}",
        name=str(meta.get("PrefixListName") or ""),
        owner_id=str(meta.get("OwnerId") or ""),
        cidrs=tuple(cidrs),
        resolved=True,
        truncated=truncated,
    )


def _rules(sg: CloudAsset) -> list[dict[str, Any]]:
    md = sg.metadata
    return list(md.get("ingress_rules", []) or []) + list(md.get("egress_rules", []) or [])


# ---------------------------------------------------------------------------
# Security group rules
# ---------------------------------------------------------------------------


def _rule_edge(
    sg_id: str,
    rule: dict[str, Any],
    peer: str,
    direction: str,
    **extra: Any,
) -> NetworkEdge:
    """One SG rule edge between ``sg_id`` and ``peer``, spelled like the IPv4 edges."""
    from_port, to_port, protocol = _sg_rule_ports(rule)
    if direction == "egress":
        source, target, ports = sg_id, peer, []
        port_range = f"{from_port}-{to_port}"
    else:
        source, target = peer, sg_id
        port_range = f"{from_port}-{to_port}" if from_port != to_port else str(from_port)
        port_count = min(to_port - from_port + 1, _MAX_PORT_LIST)
        ports = list(range(from_port, from_port + port_count))
    return NetworkEdge(
        source_id=source,
        target_id=target,
        edge_type=EdgeType.SECURITY_GROUP_RULE,
        ports=ports,
        port_range=port_range,
        protocol=protocol,
        direction=direction,
        **extra,
    )


def _ipv6_edges(sg_id: str, rule: dict[str, Any], direction: str) -> list[NetworkEdge]:
    edges = []
    for ip_range in rule.get("Ipv6Ranges", []) or []:
        cidr = ip_range.get("CidrIpv6", "")
        if cidr:
            edges.append(
                _rule_edge(
                    sg_id, rule, cidr, direction, cidr=cidr, properties={"source_kind": "ipv6"}
                )
            )
    return edges


def _pair_node(pair: dict[str, Any], ctx: EdgeContext) -> tuple[str, bool]:
    """Node id of a referenced group, and whether it is in another account."""
    group_id = pair.get("GroupId") or pair.get("GroupName") or ""
    owner = pair.get("UserId") or ctx.account_id or "unknown"
    cross_account = bool(ctx.account_id and pair.get("UserId") and owner != ctx.account_id)
    if not cross_account and group_id in ctx.groups:
        return ctx.groups[group_id], False
    return f"{SG_PLACEHOLDER_PREFIX}{owner}:{group_id}", cross_account


def _pair_edges(
    sg: CloudAsset, rule: dict[str, Any], direction: str, ctx: EdgeContext
) -> list[NetworkEdge]:
    edges = []
    for pair in rule.get("UserIdGroupPairs", []) or []:
        group_id = pair.get("GroupId") or pair.get("GroupName")
        if not group_id:
            continue
        node, cross_account = _pair_node(pair, ctx)
        if node == sg.id:
            continue
        properties = {
            "source_kind": "security_group",
            "group_id": group_id,
            "user_id": pair.get("UserId"),
            "vpc_id": pair.get("VpcId"),
            "vpc_peering_connection_id": pair.get("VpcPeeringConnectionId"),
            "peering_status": pair.get("PeeringStatus"),
            "cross_account": cross_account,
        }
        word = "to" if direction == "egress" else "from"
        edges.append(
            _rule_edge(
                sg.id,
                rule,
                node,
                direction,
                description=f"{word} security group {group_id}",
                properties={k: v for k, v in properties.items() if v is not None},
            )
        )
    return edges


def _prefix_list_edges(
    sg_id: str, rule: dict[str, Any], direction: str, ctx: EdgeContext
) -> list[NetworkEdge]:
    edges = []
    for ref in rule.get("PrefixListIds", []) or []:
        pid = ref.get("PrefixListId")
        if not pid:
            continue
        info = ctx.prefix_lists.get(pid) or unresolved_prefix_list(pid)
        internet = info.internet_cidr
        properties = {
            "source_kind": "prefix_list",
            "prefix_list_id": pid,
            "prefix_list_name": info.name,
            "prefix_list_cidrs": list(info.cidrs),
            "resolved": info.resolved,
            "truncated": info.truncated,
            "aws_managed": info.owner_id == "AWS",
            "internet": internet is not None,
        }
        edges.append(
            _rule_edge(
                sg_id,
                rule,
                info.node_id,
                direction,
                cidr=internet,
                description=f"prefix list {pid}",
                properties=properties,
            )
        )
    return edges


def sg_extended_edges(sg: CloudAsset, ctx: EdgeContext) -> list[NetworkEdge]:
    """IPv6, group-reference and prefix-list edges of one security group."""
    edges: list[NetworkEdge] = []
    md = sg.metadata
    for direction, key in (("ingress", "ingress_rules"), ("egress", "egress_rules")):
        for rule in md.get(key, []) or []:
            edges.extend(_ipv6_edges(sg.id, rule, direction))
            edges.extend(_pair_edges(sg, rule, direction, ctx))
            edges.extend(_prefix_list_edges(sg.id, rule, direction, ctx))
    return edges


# ---------------------------------------------------------------------------
# Network ACL entries
# ---------------------------------------------------------------------------


def _nacl_protocol(entry: dict[str, Any]) -> str:
    """Canonical protocol number of a NACL entry (``-1`` for all)."""
    protocol = str(entry.get("Protocol", "-1")).strip().lower()
    return _PROTOCOL_NUMBERS.get(protocol, protocol)


def _nacl_span(entry: dict[str, Any]) -> tuple[int, int]:
    """Port span of a TCP / UDP entry; every port for other protocols."""
    port_range = entry.get("PortRange") or {}
    if _nacl_protocol(entry) in _PORTED and port_range:
        return int(port_range.get("From", 0)), int(port_range.get("To", 65535))
    return _FULL_SPAN


def _nacl_port_range(entry: dict[str, Any]) -> str:
    """``port_range`` spelling: ports, or ICMP ``type-code`` as AWS stores it."""
    if _nacl_protocol(entry) in _ICMP:
        icmp = entry.get("IcmpTypeCode") or {}
        low, high = icmp.get("Type", -1), icmp.get("Code", -1)
    else:
        low, high = _nacl_span(entry)
    return str(low) if low == high else f"{low}-{high}"


def _nacl_cidr(entry: dict[str, Any]) -> str:
    return str(entry.get("CidrBlock") or entry.get("Ipv6CidrBlock") or "")


def _network(cidr: str) -> Any:
    try:
        return ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return None


def _same_family_networks(deny: dict[str, Any], allow: dict[str, Any]) -> tuple[Any, Any] | None:
    deny_net, allow_net = _network(_nacl_cidr(deny)), _network(_nacl_cidr(allow))
    if deny_net is None or allow_net is None or deny_net.version != allow_net.version:
        return None
    return deny_net, allow_net


def _deny_overlaps(deny: dict[str, Any], allow: dict[str, Any]) -> bool:
    """Whether some traffic matches both entries."""
    deny_proto, allow_proto = _nacl_protocol(deny), _nacl_protocol(allow)
    if "-1" not in (deny_proto, allow_proto) and deny_proto != allow_proto:
        return False
    nets = _same_family_networks(deny, allow)
    if nets is None or not nets[0].overlaps(nets[1]):
        return False
    (deny_low, deny_high), (allow_low, allow_high) = _nacl_span(deny), _nacl_span(allow)
    return deny_low <= allow_high and allow_low <= deny_high


def _deny_protocol_covers(deny: dict[str, Any], allow: dict[str, Any]) -> bool:
    deny_proto = _nacl_protocol(deny)
    if deny_proto == "-1":
        return True
    if deny_proto != _nacl_protocol(allow):
        return False
    if deny_proto in _ICMP:
        icmp = deny.get("IcmpTypeCode") or {}
        return icmp.get("Type", -1) == -1 or icmp == (allow.get("IcmpTypeCode") or {})
    return True


def _deny_covers(deny: dict[str, Any], allow: dict[str, Any]) -> bool:
    """Whether ``deny`` matches every packet ``allow`` matches."""
    if not _deny_protocol_covers(deny, allow):
        return False
    nets = _same_family_networks(deny, allow)
    if nets is None or not nets[1].subnet_of(nets[0]):
        return False
    (deny_low, deny_high), (allow_low, allow_high) = _nacl_span(deny), _nacl_span(allow)
    return deny_low <= allow_low and allow_high <= deny_high


def _deny_record(entry: dict[str, Any]) -> dict[str, Any]:
    return {
        "rule_number": entry.get("RuleNumber"),
        "rule_action": "deny",
        "protocol": _PROTOCOL_LABELS.get(_nacl_protocol(entry), _nacl_protocol(entry)),
        "port_range": _nacl_port_range(entry),
        "cidr": _nacl_cidr(entry),
    }


def _nacl_allow_edge(
    nacl: CloudAsset, entry: dict[str, Any], denies: list[dict[str, Any]]
) -> NetworkEdge | None:
    """The edge of one allow entry, or None when an earlier deny shadows it."""
    cidr = _nacl_cidr(entry)
    if not cidr or any(_deny_covers(deny, entry) for deny in denies):
        return None
    egress = bool(entry.get("Egress"))
    protocol = _nacl_protocol(entry)
    ports: list[int] = []
    if not egress and protocol in _PORTED | {"-1"}:
        low, high = _nacl_span(entry)
        ports = list(range(low, low + min(high - low + 1, _MAX_PORT_LIST)))
    return NetworkEdge(
        source_id=nacl.id if egress else cidr,
        target_id=cidr if egress else nacl.id,
        edge_type=EdgeType.NACL_RULE,
        ports=ports,
        port_range=_nacl_port_range(entry),
        protocol=_PROTOCOL_LABELS.get(protocol, protocol),
        cidr=cidr,
        direction="egress" if egress else "ingress",
        description=f"NACL rule {entry.get('RuleNumber')}",
        properties={
            "rule_number": entry.get("RuleNumber"),
            "rule_action": "allow",
            "egress": egress,
            "network_acl_id": nacl.metadata.get("network_acl_id"),
            "deny_rules_before": [_deny_record(d) for d in denies if _deny_overlaps(d, entry)],
        },
    )


def _sorted_entries(nacl: CloudAsset, egress: bool) -> list[dict[str, Any]]:
    entries = [
        e
        for e in nacl.metadata.get("entries", []) or []
        if isinstance(e, dict) and bool(e.get("Egress")) == egress
    ]
    return sorted(entries, key=lambda e: int(e.get("RuleNumber") or 0))


def nacl_rule_edges(nacl: CloudAsset) -> list[NetworkEdge]:
    """``NACL_RULE`` edges of the allow entries of one network ACL, inbound
    first, each direction in rule-number order (see the module docstring for
    how deny entries are handled)."""
    edges: list[NetworkEdge] = []
    for egress in (False, True):
        denies: list[dict[str, Any]] = []
        for entry in _sorted_entries(nacl, egress):
            action = str(entry.get("RuleAction", "")).lower()
            if action == "deny":
                denies.append(entry)
            elif action == "allow":
                edge = _nacl_allow_edge(nacl, entry, denies)
                if edge is not None:
                    edges.append(edge)
    return edges


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------


def is_blackhole(route: dict[str, Any]) -> bool:
    """Whether a route's target is gone (``State`` ``blackhole``)."""
    return str(route.get("State") or "").lower() == "blackhole"


def split_blackhole_routes(
    routes: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """``(usable routes, blackhole routes)``, each in the original order."""
    usable = [r for r in routes if not is_blackhole(r)]
    return usable, [r for r in routes if is_blackhole(r)]


def _route_target(route: dict[str, Any]) -> str | None:
    target = next((route.get(k) for k in _ROUTE_TARGET_KEYS if route.get(k)), None)
    return None if target in (None, "local") else target


def _routes_by_target(rt: CloudAsset) -> dict[str, list[dict[str, Any]]]:
    grouped: dict[str, list[dict[str, Any]]] = {}
    for route in rt.metadata.get("routes", []) or []:
        target = _route_target(route) if isinstance(route, dict) else None
        if target and not is_blackhole(route):
            grouped.setdefault(target, []).append(route)
    return grouped


def _route_destination(route: dict[str, Any]) -> str:
    return next((str(route[k]) for k in _ROUTE_DESTINATION_KEYS if route.get(k)), "")


def route_edges(rt: CloudAsset, ctx: EdgeContext) -> list[NetworkEdge]:
    """``ROUTE`` edges from a route table to each gateway its usable routes
    reach, with the route state; blackhole routes are left out."""
    if ctx.resolve is None:
        return []
    edges: list[NetworkEdge] = []
    seen: set[str] = set()
    for gateway, routes in _routes_by_target(rt).items():
        target = ctx.resolve(gateway, rt)
        if not target or target == rt.id or target in seen:
            continue
        seen.add(target)
        first = routes[0]
        edges.append(
            NetworkEdge(
                source_id=rt.id,
                target_id=target,
                edge_type=EdgeType.ROUTE,
                description=f"route {first.get('DestinationCidrBlock', '')} via {gateway}",
                relationship="NAT_TRANSLATED" if first.get("NatGatewayId") else "TRANSIT_ROUTED",
                properties={
                    "state": str(first.get("State") or "active"),
                    "destinations": [_route_destination(r) for r in routes],
                    "origins": [r.get("Origin") for r in routes if r.get("Origin")],
                    "route_target": gateway,
                },
            )
        )
    return edges


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def _security_group_index(assets: Iterable[CloudAsset]) -> dict[str, str]:
    return {
        a.metadata["group_id"]: a.id
        for a in assets
        if a.asset_type == AssetType.SECURITY_GROUP and a.metadata.get("group_id")
    }


def _identifier_resolver(assets: list[CloudAsset]) -> Callable[[str, CloudAsset], str | None]:
    """Route target resolver matching the relationship linker's lookups."""
    from cloudg.inventory.linker_index import IdentifierIndex

    return IdentifierIndex(assets).resolve


def build_context(
    assets: list[CloudAsset],
    account_id: str | None,
    prefix_lists: dict[str, PrefixListInfo] | None = None,
) -> EdgeContext:
    """The :class:`EdgeContext` for one collection's assets."""
    has_routes = any(a.asset_type == AssetType.ROUTE_TABLE for a in assets)
    return EdgeContext(
        account_id=account_id,
        groups=_security_group_index(assets),
        prefix_lists=dict(prefix_lists or {}),
        resolve=_identifier_resolver(assets) if has_routes else None,
    )


def extended_network_edges(assets: list[CloudAsset], ctx: EdgeContext) -> list[NetworkEdge]:
    """Every opt-in edge for one collection: security groups first, then
    network ACLs, then route tables, each in asset order."""
    builders: dict[AssetType, Callable[[CloudAsset], list[NetworkEdge]]] = {
        AssetType.SECURITY_GROUP: lambda a: sg_extended_edges(a, ctx),
        AssetType.NACL: nacl_rule_edges,
        AssetType.ROUTE_TABLE: lambda a: route_edges(a, ctx),
    }
    edges: list[NetworkEdge] = []
    for asset_type, build in builders.items():
        for asset in assets:
            if asset.asset_type == asset_type:
                edges.extend(build(asset))
    return edges


__all__ = [
    "MAX_PREFIX_LIST_ENTRIES",
    "PREFIX_LIST_PLACEHOLDER_PREFIX",
    "SG_PLACEHOLDER_PREFIX",
    "EdgeContext",
    "PrefixListInfo",
    "build_context",
    "extended_network_edges",
    "fetch_prefix_list",
    "is_blackhole",
    "nacl_rule_edges",
    "prefix_lists_from_assets",
    "referenced_prefix_list_ids",
    "route_edges",
    "sg_extended_edges",
    "split_blackhole_routes",
    "unresolved_prefix_list",
]
