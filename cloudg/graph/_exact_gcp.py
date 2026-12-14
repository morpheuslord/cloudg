"""GCP part of the provider-exact ("Tier B") reachability evaluation.

Private helper of :mod:`cloudg.graph.exact_reachability`. It reads what
the GCP collector keeps on the assets (``cloudg.inventory.gcp_relations``),
never the graph:

- a VPC firewall rule (``metadata["gcp_asset_type"]`` is
  ``compute.googleapis.com/Firewall``) carries ``network``, ``direction``,
  ``action`` (``allow`` / ``deny``), ``priority``, ``disabled``,
  ``target_tags``, ``target_service_accounts``, and in
  ``metadata["ingress_rules"][0]`` its ``protocols`` (``protocol`` and
  ``ports`` per entry), ``source_ranges``, ``source_tags``,
  ``source_service_accounts`` and ``destination_ranges``;
- an instance (``compute.googleapis.com/Instance``) carries its
  ``networks``, ``network_tags``, ``service_account_emails``,
  ``public_ips`` and ``private_ips``.

How GCP evaluates ingress, and so how this module does
(https://docs.cloud.google.com/vpc/docs/firewalls?hl=en):

- Priority 0-65535, lower first; "only the highest-priority matching rule
  applies", and "a deny beats an allow only at equal priority".
- Unmatched ingress meets the implied deny-ingress rule (priority 65535).
- A rule targets instances by network tag or by service account (never
  both), or every instance of its network. Disabled rules do not apply.
- Source tags and source service accounts match only internal traffic, so
  only a source range of ``0.0.0.0/0`` (IPv4) or ``::/0`` (IPv6) matches
  internet clients. Destination ranges, when set, must hold one of the
  instance's addresses.
- Rules are stateful: replies need no rule.

An instance on several networks is reachable where any of its networks
lets traffic in.

Hierarchical, global and regional firewall policies are evaluated around
the VPC rules (by default before them; see
https://docs.cloud.google.com/firewall/docs/firewall-policies-rule-eval-order?hl=en
and https://docs.cloud.google.com/vpc/docs/firewall-policies). cloudg does
not evaluate them yet, so when any policy is in the inventory every GCP
result is marked approximate and falls back to Tier A. A network with no
collected firewall rule is missing data too.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from cloudg.graph._exact_core import (
    ALL,
    FAMILIES,
    Rule,
    RuleRef,
    Verdict,
    describe,
    first_match,
    ip_in_prefixes,
    parallel,
    source_families,
    unknown,
)
from cloudg.graph.portset import PortSet
from cloudg.schema.models import CloudAsset, CloudProvider

__all__ = ["GcpData", "applies", "gcp_verdict"]

_PROVIDER = "gcp"
_FIREWALL = "compute.googleapis.com/Firewall"
_INSTANCE = "compute.googleapis.com/Instance"
_POLICY_TYPES = frozenset(
    {
        "compute.googleapis.com/FirewallPolicy",
        "compute.googleapis.com/NetworkFirewallPolicy",
        "compute.googleapis.com/RegionNetworkFirewallPolicy",
    }
)
_IMPLIED_DENY_PRIORITY = 65535
_WHOLE_INTERNET = frozenset({"0.0.0.0/0", "::/0"})


@dataclass(frozen=True)
class GcpData:
    """The GCP VPC firewall rules of one inventory, by network."""

    firewalls: Mapping[str, tuple[CloudAsset, ...]]
    policies: bool

    @classmethod
    def from_assets(cls, assets: Iterable[CloudAsset]) -> GcpData:
        """Index firewall rules by network; note whether any policy exists."""
        by_network: dict[str, list[CloudAsset]] = defaultdict(list)
        policies = False
        for asset in assets:
            if asset.provider != CloudProvider.GCP:
                continue
            kind = asset.metadata.get("gcp_asset_type")
            policies = policies or kind in _POLICY_TYPES
            if kind == _FIREWALL and asset.metadata.get("network"):
                by_network[str(asset.metadata["network"])].append(asset)
        return cls({net: tuple(fws) for net, fws in by_network.items()}, policies)


def applies(asset: CloudAsset) -> bool:
    """Whether the asset is a GCP Compute Engine instance."""
    return asset.provider == CloudProvider.GCP and asset.metadata.get("gcp_asset_type") == _INSTANCE


def gcp_verdict(asset: CloudAsset, data: GcpData) -> Verdict:
    """Internet traffic into an instance through the VPC firewall rules."""
    if data.policies:
        return unknown(
            "firewall policies were collected; they are evaluated around the VPC rules "
            "and are not modelled"
        )
    networks = sorted({str(n) for n in asset.metadata.get("networks") or [] if n})
    if not networks:
        return unknown("no network recorded on the instance")
    return parallel([_network_verdict(asset, data, net) for net in networks])


def _network_verdict(asset: CloudAsset, data: GcpData, network: str) -> Verdict:
    firewalls = data.firewalls.get(network)
    if not firewalls:
        return unknown(f"no firewall rule was collected for network {_short(network)}")
    rules: list[Rule] = []
    for fw in sorted(firewalls, key=lambda a: a.arn or a.name):
        if str(fw.metadata.get("direction") or "").upper() != "INGRESS":
            continue
        raw = _ingress(fw)
        if raw is None or _priority(fw) is None:
            return unknown(f"the rule data of firewall {fw.name} was not collected")
        rule = _rule(fw, raw, asset)
        if rule is not None:
            rules.append(rule)
    implicit = RuleRef(
        _PROVIDER,
        "gcp-firewall",
        _short(network),
        "implied-deny-ingress",
        "deny",
        f"priority {_IMPLIED_DENY_PRIORITY}",
    )
    return parallel([first_match(rules, family, implicit) for family in FAMILIES])


def _short(name: str) -> str:
    return name.rstrip("/").rsplit("/", 1)[-1]


def _ingress(fw: CloudAsset) -> Mapping[str, Any] | None:
    rules = fw.metadata.get("ingress_rules")
    if not isinstance(rules, list) or not rules or not isinstance(rules[0], dict):
        return None
    return rules[0]


def _priority(fw: CloudAsset) -> int | None:
    try:
        return int(fw.metadata.get("priority"))  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None


def _targets(fw: CloudAsset, asset: CloudAsset) -> bool:
    """Target service accounts, else target tags, else every instance."""
    md = fw.metadata
    if md.get("target_service_accounts"):
        mine = {str(s).lower() for s in asset.metadata.get("service_account_emails") or []}
        return bool(mine & {str(s).lower() for s in md["target_service_accounts"]})
    if md.get("target_tags"):
        return bool(set(asset.metadata.get("network_tags") or []) & set(md["target_tags"]))
    return True


def _ports(raw: Mapping[str, Any]) -> PortSet | None:
    """The traffic a rule matches; None when it lists no protocol."""
    entries = [e for e in raw.get("protocols") or [] if isinstance(e, dict)]
    if not entries:
        return None
    result = PortSet.empty()
    for entry in entries:
        ports = ",".join(str(p) for p in entry.get("ports") or [])
        result = result | PortSet.from_port_range(ports, str(entry.get("protocol") or "all"))
    return result


def _destination_applies(raw: Mapping[str, Any], asset: CloudAsset) -> bool | None:
    ranges = [str(r) for r in raw.get("destination_ranges") or [] if r]
    if not ranges or any(r in _WHOLE_INTERNET for r in ranges):
        return True
    ips = [str(ip) for ip in (asset.metadata.get("public_ips") or [])]
    ips += [str(ip) for ip in (asset.metadata.get("private_ips") or [])]
    return ip_in_prefixes(ips, ranges)


def _rule(fw: CloudAsset, raw: Mapping[str, Any], asset: CloudAsset) -> Rule | None:
    """One firewall rule as a :class:`Rule`; None when it does not apply."""
    if fw.metadata.get("disabled") or raw.get("disabled") or not _targets(fw, asset):
        return None
    destination = _destination_applies(raw, asset)
    if destination is False:
        return None
    ports = _ports(raw)
    sources = [str(s) for s in raw.get("source_ranges") or [] if s]
    families: frozenset[str] = frozenset()
    for source in sources:
        families = families | source_families(source)
    action = str(fw.metadata.get("action") or raw.get("action") or "").lower()
    priority = int(fw.metadata["priority"])
    shown = describe(ports) if ports is not None else "unknown protocols"
    detail = f"priority {priority}: {shown} from {','.join(sources) or '-'}"
    ref = RuleRef(_PROVIDER, "gcp-firewall", fw.name, str(priority), action, detail)
    certain = destination is True and ports is not None
    return Rule(priority, action, ports if ports is not None else ALL, ref, families, certain)
