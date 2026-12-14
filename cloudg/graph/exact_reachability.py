"""Provider-exact internet reachability ("Tier B"), opt-in and additive.

:class:`ExactReachability` takes the port-aware exposure of
:class:`~cloudg.graph.port_reachability.PortAwareReachability` (Tier A) and
removes the over-approximations Tier A documents, wherever the inventory
carries the data to do so:

- **AWS**: network ACL entries in rule-number order, first match wins,
  deny entries and the final ``*`` deny included; NACLs are stateless, so
  the reply must also be allowed by the outbound entries on the ephemeral
  ports 1024-65535; security groups are stateful and allow-only, so the
  groups on an interface are united; and the subnet's NACL and the
  interface's groups are filters in series.
- **Azure**: NSG rules in priority order with Allow and Deny, the default
  rules (``AllowVnetInBound``, ``AllowAzureLoadBalancerInBound``,
  ``DenyAllInBound``) included, and the subnet NSG then the NIC NSG in
  series.
- **GCP**: VPC firewall rules by priority, deny winning ties, target tags
  and service accounts, and the implied ingress deny.

The provider rules, and where the data comes from, are in the private
helper modules ``cloudg.graph._exact_aws``, ``_exact_azure`` and
``_exact_gcp``; the ordered evaluation and the series / parallel
composition are in ``cloudg.graph._exact_core``.

For every node Tier A reports, the answer has three parts:

- **definite**: traffic the provider's rules certainly let in, each port
  with the chain of rules that decides it (one rule per filter crossed);
- **possible**: traffic cloudg cannot decide, because some filter's data
  was not collected (that filter then falls back to Tier A), a rule may or
  may not apply to the target, or a NACL may drop the reply; each with the
  reason;
- **blocked**: traffic Tier A lets through and the rules stop, with the
  deny rule (or implicit deny) that stops it.

Guarantees:

- **Refinement of Tier A.** Every part is cut to the node's Tier A port
  set, so the definite set is always a subset of it: Tier B never reports
  a port or a node Tier A does not. Nodes cloudg has no provider model for
  (load balancers, gateways, rule containers) keep their whole Tier A set
  as possible.
- **Monotone in deny rules.** Adding a deny rule, or moving one ahead of
  an allow, never grows the definite or the possible set.
- **Nothing existing changes.** The graph and the assets are only read.
  Nothing in cloudg calls this module unless a caller opts in.

Still out of scope: routes, public addresses, VPC Block Public Access,
load balancer listeners, Azure Virtual Network Manager admin rules and GCP
firewall policies (both make the affected results approximate), restricted
public sources (a rule from ``203.0.113.0/24`` is not "the internet", as
in Tier A), and whether an interface has an IPv6 address at all (IPv6
rules are evaluated as if it did).

References (from the cloudg network-reachability research notes):

- AWS, "Network ACL rules":
  https://docs.aws.amazon.com/vpc/latest/userguide/nacl-rules.html
- AWS, "Custom network ACLs for your VPC" (ephemeral ports):
  https://docs.aws.amazon.com/vpc/latest/userguide/custom-network-acl.html
- AWS, "Security group rules":
  https://docs.aws.amazon.com/vpc/latest/userguide/security-group-rules.html
- Microsoft, "How network security groups filter network traffic":
  https://learn.microsoft.com/azure/virtual-network/network-security-group-how-it-works
- Microsoft, "Network security groups overview":
  https://learn.microsoft.com/en-us/azure/virtual-network/network-security-groups-overview
- Google Cloud, "VPC firewall rules":
  https://docs.cloud.google.com/vpc/docs/firewalls?hl=en
- J. Backes et al., "Reachability Analysis for AWS-Based Networks"
  (Tiros), CAV 2019:
  https://cdn.amazon.science/3c/1d/f40c8400440ab085e8bd77b61e45/reachability-analysis-for-aws-based-networks.pdf
- A. Fogel et al., "A General Approach to Network Configuration Analysis"
  (Batfish), NSDI 2015: https://ratul.org/papers/nsdi2015-batfish.pdf
- P. Kazemian et al., "Header Space Analysis", NSDI 2012:
  https://people.cs.rutgers.edu/~sn624/552-S24/papers/hsa-nsdi12.pdf

Findings use their own rule id (``CLOUDG-NET-002``) and source tool
(``cloudg-reachability-exact``), with ids from
:func:`cloudg.identity.model.analysis_finding_id`.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from typing import Any

import networkx as nx

from cloudg.graph import _exact_aws, _exact_azure, _exact_gcp
from cloudg.graph._exact_core import EMPTY, RuleRef, Segment, Verdict, unknown
from cloudg.graph.port_reachability import (
    NON_WORKLOAD_TYPES,
    PortAwareReachability,
    hands_traffic_on,
)
from cloudg.graph.portset import PORTED_PROTOCOL_NAMES, PortSet
from cloudg.graph.reachability import SENSITIVE_ASSET_TYPES, SENSITIVE_PORTS, asset_key
from cloudg.identity.model import analysis_finding
from cloudg.schema.models import AssetType, CloudAsset, Finding, Severity

__all__ = [
    "EXACT_REACHABILITY_SOURCE_TOOL",
    "RULE_EXACT_SENSITIVE_PORT_REACHABLE",
    "STATUS_APPROXIMATE",
    "STATUS_EXACT",
    "STATUS_UNMODELLED",
    "ExactReachability",
    "NodeReachability",
    "RuleRef",
]

EXACT_REACHABILITY_SOURCE_TOOL = "cloudg-reachability-exact"

# A sensitive port reaches a workload after rule order and deny rules
RULE_EXACT_SENSITIVE_PORT_REACHABLE = "CLOUDG-NET-002"

# Every filter on the way was evaluated from provider data
STATUS_EXACT = "exact"
# Some filter's data was missing; that part fell back to Tier A
STATUS_APPROXIMATE = "approximate"
# No provider model for this kind of node; the whole Tier A set is possible
STATUS_UNMODELLED = "unmodelled"

_INTERFACE_TYPES = frozenset({AssetType.NETWORK_INTERFACE, AssetType.ELASTIC_IP})

_ProviderData = tuple[_exact_aws.AwsData, _exact_azure.AzureData, _exact_gcp.GcpData]

_NO_MODEL = "cloudg has no provider model for this kind of resource; Tier A applies"
_NO_ASSETS = "no asset data was given; Tier A applies"


@dataclass(frozen=True)
class NodeReachability:
    """The Tier B answer for one node Tier A reports.

    ``definite``, ``possible`` and ``blocked`` are disjoint and together
    make up ``tier_a``, the node's Tier A port set. ``verdict`` holds the
    segments with their rule chains; ``status`` is one of
    :data:`STATUS_EXACT`, :data:`STATUS_APPROXIMATE` and
    :data:`STATUS_UNMODELLED`.
    """

    node_id: str
    tier_a: PortSet
    verdict: Verdict
    status: str

    @property
    def definite(self) -> PortSet:
        """Traffic the provider's rules certainly let in."""
        return self.verdict.allowed_ports()

    @property
    def possible(self) -> PortSet:
        """Traffic cloudg cannot decide (see each segment's note)."""
        return self.verdict.possible_ports()

    @property
    def blocked(self) -> PortSet:
        """Traffic Tier A lets through that a deny rule stops."""
        return self.verdict.blocked_ports()

    @property
    def notes(self) -> tuple[str, ...]:
        """Why parts of the answer are approximate, if they are."""
        return self.verdict.notes


class ExactReachability:
    """Provider-exact internet reachability per node; see the module docstring.

    ``assets`` is the collected :class:`~cloudg.schema.models.CloudAsset`
    list the graph was built from (graph node ids are asset ids). The graph
    alone does not carry the rule order, deny rules or associations, so
    without ``assets`` every node is unmodelled and nothing is definite.
    ``tier_a`` hands in a :class:`PortAwareReachability` already built over
    the same ``graph`` (``cloudg paths --exact`` reuses the one ``--ports``
    computed), so the walk runs once; by default a new one is made.
    Read-only over both; results are computed once and cached.

    >>> ExactReachability(graph, assets=assets).definite("web-1")  # doctest: +SKIP
    PortSet('tcp:443')
    """

    def __init__(
        self,
        graph: nx.DiGraph,
        *,
        assets: Iterable[CloudAsset] | None = None,
        tier_a: PortAwareReachability | None = None,
    ) -> None:
        if tier_a is not None and tier_a.graph is not graph:
            raise ValueError("tier_a must be a PortAwareReachability over the same graph")
        self._graph = graph
        self._tier_a = tier_a if tier_a is not None else PortAwareReachability(graph)
        self._assets = list(assets) if assets is not None else None
        self._by_id: dict[str, CloudAsset] = {}
        self._by_arn: dict[str, CloudAsset] = {}
        for asset in self._assets or []:
            self._by_id[asset.id] = asset
            if asset.arn:
                self._by_arn.setdefault(asset.arn, asset)
        self._data: _ProviderData | None = None
        self._result: dict[str, NodeReachability] | None = None

    # --- evaluation --------------------------------------------------------

    def compute(self) -> dict[str, NodeReachability]:
        """Node id to its :class:`NodeReachability`, for every Tier A node."""
        if self._result is None:
            self._result = {
                node_id: self._evaluate(node_id, ports)
                for node_id, ports in sorted(self._tier_a.compute().items())
            }
        return dict(self._result)

    def tier_a(self) -> PortAwareReachability:
        """The Tier A analysis this one refines."""
        return self._tier_a

    def _provider_data(self) -> _ProviderData:
        if self._data is None:
            assets = self._assets or []
            self._data = (
                _exact_aws.AwsData.from_assets(assets),
                _exact_azure.AzureData.from_assets(assets),
                _exact_gcp.GcpData.from_assets(assets),
            )
        return self._data

    def asset_of(self, node_id: str) -> CloudAsset | None:
        """The asset behind a graph node: by id, else by the node's ARN."""
        if node_id in self._by_id:
            return self._by_id[node_id]
        arn = self._graph.nodes.get(node_id, {}).get("arn")
        return self._by_arn.get(arn) if arn else None

    def _model(self, asset: CloudAsset | None) -> Verdict | None:
        """The provider verdict for one asset; None when no model applies."""
        if asset is None:
            return None
        aws, azure, gcp = self._provider_data()
        if _exact_aws.applies(asset):
            return _exact_aws.aws_verdict(asset, aws)
        if _exact_azure.applies(asset):
            return _exact_azure.azure_verdict(asset, azure)
        if _exact_gcp.applies(asset):
            return _exact_gcp.gcp_verdict(asset, gcp)
        return None

    def _evaluate(self, node_id: str, tier_a: PortSet) -> NodeReachability:
        verdict = self._model(self.asset_of(node_id))
        if verdict is None:
            note = _NO_ASSETS if self._assets is None else _NO_MODEL
            return NodeReachability(
                node_id, tier_a, unknown(note).restrict(tier_a), STATUS_UNMODELLED
            )
        status = STATUS_APPROXIMATE if verdict.approximate else STATUS_EXACT
        return NodeReachability(node_id, tier_a, verdict.restrict(tier_a), status)

    # --- queries -----------------------------------------------------------

    def node(self, node_id: str) -> NodeReachability | None:
        """One node's answer; None when Tier A does not reach it."""
        return self.compute().get(node_id)

    def definite(self, node_id: str) -> PortSet:
        """Traffic certainly reaching ``node_id``; empty when none does."""
        found = self.node(node_id)
        return found.definite if found else EMPTY

    def possible(self, node_id: str) -> PortSet:
        """Traffic that may reach ``node_id`` (data missing); empty when none."""
        found = self.node(node_id)
        return found.possible if found else EMPTY

    def blocked(self, node_id: str) -> PortSet:
        """Tier A traffic to ``node_id`` that the provider's rules stop."""
        found = self.node(node_id)
        return found.blocked if found else EMPTY

    def exposed_nodes(self) -> set[str]:
        """Nodes some traffic definitely reaches; a subset of Tier A's nodes."""
        return {n for n, result in self.compute().items() if not result.definite.is_empty()}

    def decision(
        self, node_id: str, protocol: str, port: int | None = None
    ) -> tuple[str, Segment] | None:
        """How one protocol / port to ``node_id`` is decided.

        ``("definite" | "possible" | "blocked", segment)``, the segment
        holding the rule chain and note; None when Tier A does not let that
        traffic reach the node.
        """
        found = self.node(node_id)
        if found is None or not found.tier_a.contains(protocol, port):
            return None
        decided = found.verdict.decide(protocol, port)
        if decided is None:
            return None
        status, segment = decided
        return ("definite" if status == "allowed" else status), segment

    def rule_chain(self, node_id: str, protocol: str, port: int | None = None) -> list[RuleRef]:
        """The rules that decide one protocol / port to ``node_id`` (empty if none)."""
        decided = self.decision(node_id, protocol, port)
        return list(decided[1].chain) if decided else []

    # --- output ------------------------------------------------------------

    def to_json(self) -> dict[str, Any]:
        """JSON-serialisable result: one record per Tier A node, sorted by id."""
        return {
            "tier": "B",
            "source_tool": EXACT_REACHABILITY_SOURCE_TOOL,
            "nodes": [self._node_json(result) for result in self.compute().values()],
        }

    def _node_json(self, result: NodeReachability) -> dict[str, Any]:
        data = self._graph.nodes.get(result.node_id, {})
        verdict = result.verdict
        return {
            "id": result.node_id,
            "asset_key": asset_key(self._graph, result.node_id),
            "name": data.get("name", result.node_id),
            "asset_type": data.get("asset_type", ""),
            "status": result.status,
            "tier_a": str(result.tier_a),
            "definite": result.definite.to_json(),
            "possible": result.possible.to_json(),
            "blocked": result.blocked.to_json(),
            "summary": {
                "definite": str(result.definite),
                "possible": str(result.possible),
                "blocked": str(result.blocked),
            },
            "decisions": {
                "definite": [s.to_json() for s in verdict.allowed],
                "possible": [s.to_json() for s in verdict.possible],
                "blocked": [s.to_json() for s in verdict.blocked],
            },
            "notes": list(result.notes),
        }

    def findings(self) -> list[Finding]:
        """``CLOUDG-NET-002``: sensitive ports that definitely reach a workload.

        One finding per workload whose definite set holds a port of
        :data:`~cloudg.graph.reachability.SENSITIVE_PORTS` on some ported
        protocol, each port listed with the rule chain that lets it in.
        HIGH, or CRITICAL for the sensitive data stores of
        :data:`~cloudg.graph.reachability.SENSITIVE_ASSET_TYPES`, as for
        ``CLOUDG-NET-001``. Possible ports never raise a finding. Sorted by
        node id.
        """
        findings = []
        for node_id, result in self.compute().items():
            asset_type = self._workload_type(node_id)
            if asset_type is None:
                continue
            hits = list(_sensitive_hits(result.definite))
            if hits:
                findings.append(self._finding(node_id, asset_type, hits))
        return findings

    def _workload_type(self, node_id: str) -> AssetType | None:
        """The node's asset type when it is a workload (as CLOUDG-NET-001 decides)."""
        data = self._graph.nodes.get(node_id, {})
        if data.get("is_external"):
            return None
        try:
            asset_type = AssetType(data.get("asset_type", ""))
        except ValueError:
            return None
        if asset_type in NON_WORKLOAD_TYPES:
            return None
        if asset_type in _INTERFACE_TYPES and hands_traffic_on(self._graph, node_id):
            return None
        return asset_type

    def _finding(
        self, node_id: str, asset_type: AssetType, hits: list[tuple[int, str, list[str]]]
    ) -> Finding:
        data = self._graph.nodes.get(node_id, {})
        name = data.get("name", node_id)
        labels = ", ".join(f"{service} ({port})" for port, service, _protocols in hits)
        critical = asset_type in SENSITIVE_ASSET_TYPES
        return analysis_finding(
            rule=RULE_EXACT_SENSITIVE_PORT_REACHABLE,
            key=asset_key(self._graph, node_id),
            resource_id=node_id,
            resource_arn=data.get("arn") or None,
            severity=Severity.CRITICAL if critical else Severity.HIGH,
            title=(
                f"Sensitive ports reachable from the internet after rule order and deny "
                f"rules on {name}: {labels}"
            ),
            description=(
                f"Internet traffic on {labels} reaches the {asset_type.value} resource "
                f"'{name}': every filter in front of it was evaluated in the provider's "
                f"rule order, deny rules included, and lets it in."
            ),
            evidence=self._evidence(node_id, hits),
            remediation=(
                "Remove or narrow the allow rules in the chain for these ports, add a "
                "deny rule ahead of them, or put the resource behind a bastion, VPN or "
                "private endpoint."
            ),
            source_tool=EXACT_REACHABILITY_SOURCE_TOOL,
        )

    def _evidence(self, node_id: str, hits: list[tuple[int, str, list[str]]]) -> str:
        lines = []
        for port, service, protocols in hits:
            for protocol in protocols:
                chain = self.rule_chain(node_id, protocol, port)
                rendered = " -> ".join(str(ref) for ref in chain) or "none"
                lines.append(f"{protocol}/{port} ({service}): {rendered}")
        return "\n".join(lines)


def _sensitive_hits(ports: PortSet) -> Iterator[tuple[int, str, list[str]]]:
    """``(port, service, protocols)`` for each sensitive port in ``ports``."""
    for port, service in sorted(SENSITIVE_PORTS.items()):
        protocols = [p for p in PORTED_PROTOCOL_NAMES if ports.contains(p, port)]
        if protocols:
            yield port, service, protocols
