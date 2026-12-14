"""AWS part of the provider-exact ("Tier B") reachability evaluation.

Private helper of :mod:`cloudg.graph.exact_reachability`. It reads the
data the collectors already keep on the assets, never the graph:

- every network ACL entry, deny entries and the final ``*`` entry
  included, in the NACL asset's ``metadata["entries"]`` (the raw
  ``Entries`` of ``DescribeNetworkAcls``: ``RuleNumber``, ``RuleAction``,
  ``Egress``, ``Protocol``, ``PortRange``, ``CidrBlock`` /
  ``Ipv6CidrBlock``) and its subnets in ``metadata["associations"]``;
- the raw ``IpPermissions`` of every security group in
  ``metadata["ingress_rules"]``, keyed by ``metadata["group_id"]``;
- the ``security_groups`` and ``subnet_id`` of the workload (EC2
  instance, network interface and the other VPC resources that record
  them), and the CIDRs of collected prefix lists.

How AWS evaluates inbound internet traffic, and so how this module does:

- A network ACL is stateless and ordered: "Rules are evaluated starting
  with the lowest numbered rule. As soon as a rule matches traffic, it's
  applied regardless of any higher-numbered rule"
  (https://docs.aws.amazon.com/vpc/latest/userguide/nacl-rules.html).
  Anything no rule matches meets the final ``*`` deny. Because it is
  stateless, the reply needs its own outbound rule; AWS suggests allowing
  the ephemeral ports 1024-65535
  (https://docs.aws.amazon.com/vpc/latest/userguide/custom-network-acl.html).
  So traffic counts as definitely reachable only when the outbound
  entries let the reply out to the internet on every one of those ports;
  otherwise it is only possible (some clients may still get through, and
  the request itself still arrives).
- A security group is stateful and allow-only: the rules of every group
  on the interface are united, and replies go out whatever the outbound
  rules say
  (https://docs.aws.amazon.com/vpc/latest/userguide/security-group-rules.html).
- Traffic crosses the subnet's network ACL, then the interface's
  security groups: the two are filters in series.

IPv4 and IPv6 clients are evaluated apart (a ``0.0.0.0/0`` entry does not
match IPv6 traffic) and then united. Sources that are not the whole
internet (private ranges, restricted public ranges, referenced groups)
never match internet traffic, as in Tier A. A prefix list matches when its
collected CIDRs hold ``0.0.0.0/0`` or ``::/0``, and possibly when its
entries were not collected.

Where data is missing (no subnet recorded, NACL or group not collected,
NACL entries absent because the collection predates them) that filter is
marked unknown and the result falls back to Tier A for it.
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
    parallel,
    per_protocol,
    ported,
    series,
    source_families,
    unknown,
)
from cloudg.graph.portset import PortSet, canonical_protocol
from cloudg.schema.models import AssetType, CloudAsset, CloudProvider

__all__ = ["RETURN_TRAFFIC", "AwsData", "applies", "aws_verdict", "with_return"]

_PROVIDER = "aws"

# The reply to an inbound request: TCP, UDP and SCTP back to the client's
# ephemeral port (AWS suggests 1024-65535), any port-less protocol as is.
RETURN_TRAFFIC = PortSet(
    {"tcp": [(1024, 65535)], "udp": [(1024, 65535)], "sctp": [(1024, 65535)]}
) | (ALL - PortSet.of("tcp") - PortSet.of("udp") - PortSet.of("sctp"))

_RETURN_NOTE = (
    "the network ACL's outbound entries do not let the reply out to the internet "
    "on every ephemeral port 1024-65535"
)

_ALL_SPELLINGS = frozenset({"-1", "all", ""})


@dataclass(frozen=True)
class AwsData:
    """The AWS filters of one inventory, indexed for lookup."""

    groups: Mapping[str, CloudAsset]
    nacl_by_subnet: Mapping[str, CloudAsset]
    prefix_lists: Mapping[str, tuple[str, ...]]

    @classmethod
    def from_assets(cls, assets: Iterable[CloudAsset]) -> AwsData:
        """Index security groups, NACLs (by associated subnet) and prefix lists."""
        groups: dict[str, CloudAsset] = {}
        nacls: dict[str, CloudAsset] = {}
        prefix_lists: dict[str, tuple[str, ...]] = {}
        for asset in assets:
            if asset.provider != CloudProvider.AWS:
                continue
            md = asset.metadata
            if asset.asset_type == AssetType.SECURITY_GROUP and md.get("group_id"):
                groups[str(md["group_id"])] = asset
            elif asset.asset_type == AssetType.NACL:
                for subnet in _associated_subnets(md):
                    nacls[subnet] = asset
            elif asset.asset_type == AssetType.PREFIX_LIST and md.get("prefix_list_id"):
                prefix_lists[str(md["prefix_list_id"])] = _prefix_cidrs(md)
        return cls(groups, nacls, prefix_lists)


def _associated_subnets(md: Mapping[str, Any]) -> list[str]:
    return [
        str(a["SubnetId"])
        for a in md.get("associations") or []
        if isinstance(a, dict) and a.get("SubnetId")
    ]


def _prefix_cidrs(md: Mapping[str, Any]) -> tuple[str, ...]:
    return tuple(
        str(e["cidr"]) for e in md.get("entries") or [] if isinstance(e, dict) and e.get("cidr")
    )


def applies(asset: CloudAsset) -> bool:
    """Whether the asset is an AWS resource that records its security groups."""
    return asset.provider == CloudProvider.AWS and isinstance(
        asset.metadata.get("security_groups"), list
    )


def aws_verdict(asset: CloudAsset, data: AwsData) -> Verdict:
    """Internet traffic into ``asset``: subnet NACL, then its security groups."""
    by_family = [
        series(_nacl_verdict(asset, data, family), _groups_verdict(asset, data, family))
        for family in FAMILIES
    ]
    return parallel(by_family)


# --- protocol and ports ----------------------------------------------------


def _ports(protocol: Any, low: Any, high: Any) -> PortSet:
    """The traffic of an AWS protocol spelling and port span.

    ``-1`` is every protocol and port. For TCP, UDP and SCTP a missing or
    unreadable span is every port; for ICMP the numbers are type and code,
    not ports, and are ignored.
    """
    token = str(protocol if protocol is not None else "-1").strip().lower()
    if token in _ALL_SPELLINGS:
        return ALL
    name = canonical_protocol(token) or "other"
    if not ported(name):
        return PortSet.of(name)
    try:
        span = (int(low), int(high))
    except (TypeError, ValueError):
        span = (0, 65535)
    if span[0] < 0 or span[1] < 0:
        span = (0, 65535)
    return PortSet.of(name, [span])


# --- network ACL ---------------------------------------------------------


def _entry_rule(nacl_id: str, entry: Mapping[str, Any], direction: str) -> Rule:
    span = entry.get("PortRange") or {}
    ports = _ports(entry.get("Protocol"), span.get("From", 0), span.get("To", 65535))
    cidr = str(entry.get("CidrBlock") or entry.get("Ipv6CidrBlock") or "")
    number = entry.get("RuleNumber")
    action = str(entry.get("RuleAction") or "").lower()
    side = "to" if direction == "outbound" else "from"
    ref = RuleRef(
        _PROVIDER,
        f"nacl-{direction}",
        nacl_id,
        "*" if number == 32767 else str(number),
        action,
        f"{describe(ports)} {side} {cidr or '-'}",
    )
    return Rule(_order(number), action, ports, ref, source_families(cidr))


def _order(number: Any) -> int:
    try:
        return int(number)
    except (TypeError, ValueError):
        return 32767


def _nacl_rules(nacl_id: str, entries: list[Any], egress: bool) -> list[Rule]:
    direction = "outbound" if egress else "inbound"
    return [
        _entry_rule(nacl_id, e, direction)
        for e in entries
        if isinstance(e, dict)
        and bool(e.get("Egress")) == egress
        and str(e.get("RuleAction") or "").lower() in ("allow", "deny")
    ]


def _implicit(nacl_id: str, direction: str) -> RuleRef:
    return RuleRef(
        _PROVIDER, f"nacl-{direction}", nacl_id, "*", "deny", "no numbered entry matches"
    )


def _nacl_verdict(asset: CloudAsset, data: AwsData, family: str) -> Verdict:
    subnet = asset.metadata.get("subnet_id")
    if not subnet:
        return unknown("no subnet recorded, so the network ACL in front of it is unknown")
    nacl = data.nacl_by_subnet.get(str(subnet))
    if nacl is None:
        return unknown(f"the network ACL of subnet {subnet} was not collected")
    entries = nacl.metadata.get("entries")
    if not isinstance(entries, list):
        return unknown(f"the entries of network ACL {nacl.name} were not collected")
    nacl_id = str(nacl.metadata.get("network_acl_id") or nacl.name)
    inbound = first_match(
        _nacl_rules(nacl_id, entries, False), family, _implicit(nacl_id, "inbound")
    )
    outbound = first_match(
        _nacl_rules(nacl_id, entries, True), family, _implicit(nacl_id, "outbound")
    )
    return with_return(inbound, outbound)


def with_return(inbound: Verdict, outbound: Verdict) -> Verdict:
    """``inbound`` with every allowed protocol checked for its reply.

    A protocol stays allowed only when ``outbound`` certainly allows all of
    its reply traffic (:data:`RETURN_TRAFFIC`); the outbound rules that do
    so are added to the chain. Otherwise it becomes possible.
    """
    replies = outbound.allowed_ports()
    allowed: list[Segment] = []
    possible = list(inbound.possible)
    for segment in inbound.allowed:
        for name, part in per_protocol(segment.ports):
            need = RETURN_TRAFFIC & PortSet.of(name)
            refs = _reply_refs(outbound, need)
            if need <= replies:
                allowed.append(Segment(part, segment.chain + refs))
            else:
                possible.append(Segment(part, segment.chain + refs, _RETURN_NOTE))
    return Verdict(
        tuple(allowed), tuple(possible), inbound.blocked, inbound.approximate, inbound.notes
    )


def _reply_refs(outbound: Verdict, need: PortSet) -> tuple[RuleRef, ...]:
    refs = [
        ref
        for segment in outbound.allowed
        if not (segment.ports & need).is_empty()
        for ref in segment.chain
    ]
    return tuple(dict.fromkeys(refs))


# --- security groups -----------------------------------------------------


def _permission_rules(group_id: str, perm: Mapping[str, Any], data: AwsData) -> list[Rule]:
    """One rule per source of one ``IpPermission`` (all allow, no order)."""
    ports = _ports(perm.get("IpProtocol"), perm.get("FromPort"), perm.get("ToPort"))
    rules = []
    for cidr in _sources(perm, "IpRanges", "CidrIp") + _sources(perm, "Ipv6Ranges", "CidrIpv6"):
        ref = RuleRef(
            _PROVIDER,
            "security-group",
            group_id,
            "inbound",
            "allow",
            f"{describe(ports)} from {cidr}",
        )
        rules.append(Rule(0, "allow", ports, ref, source_families(cidr)))
    for pl_id in _sources(perm, "PrefixListIds", "PrefixListId"):
        rules.append(_prefix_list_rule(group_id, pl_id, ports, data))
    return rules


def _sources(perm: Mapping[str, Any], key: str, field: str) -> list[str]:
    return [
        str(item[field])
        for item in perm.get(key) or []
        if isinstance(item, dict) and item.get(field)
    ]


def _prefix_list_rule(group_id: str, pl_id: str, ports: PortSet, data: AwsData) -> Rule:
    cidrs = data.prefix_lists.get(pl_id)
    if cidrs is None:
        ref = RuleRef(
            _PROVIDER,
            "security-group",
            group_id,
            "inbound",
            "allow",
            f"{describe(ports)} from prefix list {pl_id} (entries not collected)",
        )
        return Rule(0, "allow", ports, ref, frozenset(FAMILIES), certain=False)
    families: frozenset[str] = frozenset()
    for cidr in cidrs:
        families = families | source_families(cidr)
    ref = RuleRef(
        _PROVIDER,
        "security-group",
        group_id,
        "inbound",
        "allow",
        f"{describe(ports)} from prefix list {pl_id}",
    )
    return Rule(0, "allow", ports, ref, families)


def _group_verdict(group_id: str, data: AwsData, family: str) -> Verdict:
    group = data.groups.get(group_id)
    if group is None:
        return unknown(f"security group {group_id} was not collected")
    perms = group.metadata.get("ingress_rules")
    if not isinstance(perms, list):
        return unknown(f"the inbound rules of security group {group_id} were not collected")
    rules = [r for p in perms if isinstance(p, dict) for r in _permission_rules(group_id, p, data)]
    implicit = RuleRef(
        _PROVIDER, "security-group", group_id, "none", "deny", "no inbound rule allows it"
    )
    return first_match(rules, family, implicit)


def _groups_verdict(asset: CloudAsset, data: AwsData, family: str) -> Verdict:
    group_ids = [str(g) for g in asset.metadata.get("security_groups") or [] if g]
    if not group_ids:
        return unknown("no security group recorded on the resource")
    return parallel([_group_verdict(g, data, family) for g in sorted(set(group_ids))])
