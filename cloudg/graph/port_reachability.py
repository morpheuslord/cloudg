"""Port-aware internet exposure ("Tier A"), opt-in and additive.

:class:`PortAwareReachability` answers, for every node the internet can
reach, *which protocols and ports* can reach it. It walks exactly the hops
of today's exposure analysis: the entry points come from
:meth:`ReachabilityAnalyzer.internet_entry_points` and each step from
:meth:`ReachabilityAnalyzer.flow_hops`, both used read-only. On top of
those hops it carries a :class:`~cloudg.graph.portset.PortSet`:

- every internet entry point sends every protocol and port;
- an ingress ``SECURITY_GROUP_RULE`` or ``NACL_RULE`` edge lets through
  only what it opens (the carried set intersected with
  :meth:`PortSet.from_edge`). A rule edge whose ports cannot be read at
  all narrows nothing, so malformed data never hides exposure;
- every other hop passes the set on unchanged;
- where several hops reach one node, the sets are united.

This is a monotone data-flow problem over a finite lattice (port sets
ordered by inclusion), solved with a worklist that sends only the part of
a node's set it has not sent before, until nothing changes. It is the same
fixed-point style as Datalog evaluation in Tiros and Batfish, and it
terminates for the reason MulVAL gives (monotone rules, finite domain).

Guarantees:

- **Refinement only.** Every node in :meth:`PortAwareReachability.exposed_nodes`
  is in ``ReachabilityAnalyzer(graph).find_internet_exposed()``: same
  entry points, same hops, and a hop is taken only when the carried set is
  not empty. Exposure can only shrink, never grow.
- **Nothing existing changes.** The graph is not modified (no
  ``is_internet_exposed`` marks, no attributes). Nothing in cloudg calls
  this module unless a caller opts in.

Still an over-approximation (these are Tier B, provider-exact evaluation,
and out of scope here):

- Security groups are stateful and NACLs stateless. Tier A checks ingress
  rules only: it never asks whether a NACL's egress rules let the reply
  out on the client's ephemeral ports.
- NACL rule order, deny rules and the final ``*`` deny are not modelled:
  the graph only holds allow rules as edges, so a lower-numbered deny that
  shadows an allow is invisible here. Azure NSG priority and GCP firewall
  priority and hierarchy are not modelled either.
- Filters in series (subnet NACL *then* instance security group, subnet
  NSG *then* NIC NSG) are united at merge points, not intersected,
  because the graph has no "series" structure.
- A rule whose source is another group or a workload is followed like
  any other ingress rule. Routes, public addresses and VPC Block Public
  Access are not checked.
- On a merged graph edge with several protocols (``"TCP,UDP"``) every
  listed protocol gets the union of the edge's ports.
- Port-less protocols (ICMP and the like) are in or out as a whole; the
  ICMP type and code are not tracked, and unnamed IP protocols share one
  ``other`` class.

References (from the cloudg network-reachability research notes):

- J. Backes et al., "Reachability Analysis for AWS-Based Networks"
  (Tiros), CAV 2019:
  https://cdn.amazon.science/3c/1d/f40c8400440ab085e8bd77b61e45/reachability-analysis-for-aws-based-networks.pdf
- P. Kazemian et al., "Header Space Analysis: Static Checking for
  Networks", NSDI 2012:
  https://people.cs.rutgers.edu/~sn624/552-S24/papers/hsa-nsdi12.pdf
- X. Ou et al., "MulVAL: A Logic-based Network Security Analyzer",
  USENIX Security 2005:
  https://www.usenix.org/legacy/event/sec05/tech/full_papers/ou/ou_html/index.html
- AWS, "Security group rules":
  https://docs.aws.amazon.com/vpc/latest/userguide/security-group-rules.html
- AWS, "Network ACL rules":
  https://docs.aws.amazon.com/vpc/latest/userguide/nacl-rules.html

Findings use their own rule id (``CLOUDG-NET-001``) and source tool
(``cloudg-reachability-ports``), and their ids come from
:func:`cloudg.identity.model.analysis_finding_id`, so they never collide
with the existing reachability findings.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Iterator
from typing import Any

import networkx as nx

from cloudg.graph.ports import FILTER_RULE_EDGES
from cloudg.graph.portset import PORTED_PROTOCOL_NAMES, PortSet
from cloudg.graph.reachability import (
    NON_RESOURCE_TYPES,
    SENSITIVE_ASSET_TYPES,
    SENSITIVE_PORTS,
    ReachabilityAnalyzer,
    asset_key,
)
from cloudg.identity.model import analysis_finding
from cloudg.schema.models import AssetType, EdgeType, Finding, Severity

__all__ = [
    "FILTER_ATTACHMENT_TYPES",
    "NON_WORKLOAD_TYPES",
    "PORT_REACHABILITY_SOURCE_TOOL",
    "RULE_SENSITIVE_PORT_REACHABLE",
    "PathStep",
    "PortAwareReachability",
    "hands_traffic_on",
]

PORT_REACHABILITY_SOURCE_TOOL = "cloudg-reachability-ports"

# A sensitive port reaches a workload end to end
RULE_SENSITIVE_PORT_REACHABLE = "CLOUDG-NET-001"

# Network plumbing: internet traffic passes through these on its way to a
# workload, so a port reaching them is reported on the workload instead.
_NETWORK_PLUMBING_TYPES = frozenset(
    {
        AssetType.VPC,
        AssetType.VNET,
        AssetType.SUBNET,
        AssetType.ROUTE_TABLE,
        AssetType.INTERNET_GATEWAY,
        AssetType.NAT_GATEWAY,
        AssetType.TRANSIT_GATEWAY,
        AssetType.PEERING_CONNECTION,
    }
)

# Asset types that never get a CLOUDG-NET-001 finding: the rule containers
# and routing constructs the existing exposure findings skip
# (reachability.NON_RESOURCE_TYPES), plus network plumbing. Interfaces and
# public IPs are skipped too while they hand their traffic on to a resource
# (an ATTACHED_TO edge out of them to something that is not a traffic
# filter; see hands_traffic_on), which then gets the finding.
NON_WORKLOAD_TYPES = frozenset(NON_RESOURCE_TYPES) | _NETWORK_PLUMBING_TYPES

# ATTACHED_TO targets that filter an interface's traffic rather than take
# it: an AWS ENI points at its own security groups and an Azure NIC at its
# NSG, but neither edge hands the traffic to another resource.
FILTER_ATTACHMENT_TYPES = frozenset(
    {
        AssetType.SECURITY_GROUP,
        AssetType.NSG,
        AssetType.NACL,
        AssetType.NETWORK_FIREWALL,
    }
)
_FILTER_ATTACHMENT_VALUES = frozenset(t.value for t in FILTER_ATTACHMENT_TYPES)

_INTERFACE_TYPES = frozenset({AssetType.NETWORK_INTERFACE, AssetType.ELASTIC_IP})

# One step of a path: (from node, to node, edge data, walked against the edge)
PathStep = tuple[str, str, dict[str, Any], bool]

# Path search state: (node, whether a filter rule was crossed on the way)
_State = tuple[str, bool]
_Parent = tuple[_State, PathStep]

_EMPTY = PortSet.empty()


def _is_filter_hop(data: dict[str, Any], walked_back: bool) -> bool:
    """Whether this hop is an ingress filter rule that narrows the traffic.

    ``flow_hops`` only yields rule edges forward and never egress ones, so
    a forward rule edge here is always an ingress rule.
    """
    return not walked_back and data.get("edge_type") in FILTER_RULE_EDGES


def _through(carried: PortSet, data: dict[str, Any], walked_back: bool) -> PortSet:
    """What of ``carried`` gets across one hop."""
    if not _is_filter_hop(data, walked_back):
        return carried
    opened = PortSet.from_edge(data)
    if opened.is_empty():
        return carried  # unreadable rule: narrow nothing rather than hide exposure
    return carried & opened


class PortAwareReachability:
    """Which protocols and ports the internet can carry to each node.

    Read-only over ``graph``; results are computed once and cached. See the
    module docstring for the rules and for what is still approximated.

    >>> PortAwareReachability(graph).compute()  # doctest: +SKIP
    {'sg-web': PortSet('tcp:443'), 'web-1': PortSet('tcp:443')}
    """

    def __init__(self, graph: nx.DiGraph) -> None:
        self._graph = graph
        self._analyzer = ReachabilityAnalyzer(graph)
        self._exposure: dict[str, PortSet] | None = None
        self._entries: list[str] | None = None
        self._rule_backed: dict[str, PortSet] | None = None
        self._parents: dict[str, dict[_State, _Parent]] = {}

    @property
    def graph(self) -> nx.DiGraph:
        """The graph this analysis walks (read-only), so callers can share it."""
        return self._graph

    # --- the walk ---------------------------------------------------------

    def compute(self) -> dict[str, PortSet]:
        """Node id to the non-empty set of traffic the internet can bring to it.

        Only nodes reached over at least one hop are listed, exactly as
        ``find_internet_exposed`` reports only reached nodes. The returned
        dict is a copy; the sets are immutable.
        """
        if self._exposure is None:
            everything = PortSet.all()
            sources = {node: everything for node in self._entry_points()}
            self._exposure = self._fixpoint(sources, {})
        return dict(self._exposure)

    def rule_backed(self) -> dict[str, PortSet]:
        """The part of :meth:`compute` that crossed a filter rule opening it.

        Traffic that reaches a node only over hops that carry no port
        information (an ``INTERNET_EXPOSED`` edge without ports, a load
        balancer target) is left out: cloudg does not know which ports
        those admit. Each set here is a subset of the node's set in
        :meth:`compute`. ``CLOUDG-NET-001`` findings are built from it.
        """
        if self._rule_backed is None:
            self._rule_backed = self._fixpoint({}, self._rule_seeds())
        return dict(self._rule_backed)

    def _entry_points(self) -> list[str]:
        if self._entries is None:
            self._entries = sorted(self._analyzer.internet_entry_points())
        return self._entries

    def _rule_seeds(self) -> dict[str, PortSet]:
        """What each ingress rule edge lets through, at the rule's target."""
        everything = PortSet.all()
        reaching = {node: everything for node in self._entry_points()}
        for node, ports in self.compute().items():
            reaching[node] = reaching.get(node, _EMPTY) | ports
        seeds: dict[str, PortSet] = {}
        for node in sorted(reaching):
            for nxt, data, walked_back in self._analyzer.flow_hops(node):
                if _is_filter_hop(data, walked_back):
                    passed = _through(reaching[node], data, walked_back)
                    seeds[nxt] = seeds.get(nxt, _EMPTY) | passed
        return {node: ports for node, ports in seeds.items() if not ports.is_empty()}

    def _fixpoint(
        self, sources: dict[str, PortSet], arrivals: dict[str, PortSet]
    ) -> dict[str, PortSet]:
        """Worklist fixpoint of the port sets that hops carry.

        ``sources`` send their set without counting as reached (the
        internet entry points); ``arrivals`` count as reached and send too.
        Each node only sends the part of its set it has not sent before.
        """
        reached = dict(arrivals)
        sent: dict[str, PortSet] = {}
        pending: dict[str, PortSet] = {}
        queue: deque[str] = deque()
        for node, ports in list(sources.items()) + list(arrivals.items()):
            _schedule(node, ports, sent, pending, queue)
        while queue:
            node = queue.popleft()
            delta = pending.pop(node)
            for nxt, data, walked_back in self._analyzer.flow_hops(node):
                arrived = _through(delta, data, walked_back) - reached.get(nxt, _EMPTY)
                if not arrived.is_empty():
                    reached[nxt] = reached.get(nxt, _EMPTY) | arrived
                    _schedule(nxt, arrived, sent, pending, queue)
        return reached

    def exposed_nodes(self) -> set[str]:
        """Nodes some internet traffic reaches; a subset of today's exposure set."""
        return set(self.compute())

    def ports_of(self, node_id: str) -> PortSet:
        """The traffic that reaches ``node_id``; empty when none does."""
        return self.compute().get(node_id, _EMPTY)

    # --- paths ------------------------------------------------------------

    def path_to(
        self, node_id: str, protocol: str, port: int, *, through_rule: bool = False
    ) -> list[PathStep] | None:
        """A shortest hop path along which ``protocol``/``port`` reaches ``node_id``.

        ``None`` when that traffic does not reach the node, and an empty list
        when the node is itself an internet entry point. ``protocol`` is a
        ported protocol (``tcp``, ``udp``, ``sctp``; any spelling). With
        ``through_rule`` the path must cross a filter rule that opens the
        port (see :meth:`rule_backed`).
        """
        if not self.ports_of(node_id).contains(protocol, port):
            return None
        single = PortSet.of(protocol, [(port, port)])
        if str(single) not in self._parents:
            self._parents[str(single)] = self._bfs_parents(single)
        parents = self._parents[str(single)]
        if through_rule:
            return _unwind(parents, (node_id, True)) if (node_id, True) in parents else None
        return _shorter(parents, node_id)

    def _bfs_parents(self, traffic: PortSet) -> dict[_State, _Parent]:
        """Breadth-first parents over (node, crossed a rule yet) states.

        Entry points start in state ``(entry, False)`` with no parent.
        """
        parents: dict[_State, _Parent] = {}
        seen: set[_State] = {(node, False) for node in self._entry_points()}
        queue = deque(sorted(seen))
        while queue:
            state = queue.popleft()
            for nxt, data, walked_back in self._analyzer.flow_hops(state[0]):
                if _through(traffic, data, walked_back).is_empty():
                    continue
                nxt_state = (nxt, state[1] or _is_filter_hop(data, walked_back))
                if nxt_state not in seen:
                    seen.add(nxt_state)
                    parents[nxt_state] = (state, (state[0], nxt, data, walked_back))
                    queue.append(nxt_state)
        return parents

    # --- output -----------------------------------------------------------

    def to_json(self) -> dict[str, Any]:
        """JSON-serialisable result: one record per exposed node, sorted by id."""
        nodes = []
        for node_id, ports in sorted(self.compute().items()):
            data = self._graph.nodes.get(node_id, {})
            nodes.append(
                {
                    "id": node_id,
                    "asset_key": asset_key(self._graph, node_id),
                    "name": data.get("name", node_id),
                    "asset_type": data.get("asset_type", ""),
                    "ports": ports.to_json(),
                    "summary": str(ports),
                }
            )
        return {"tier": "A", "source_tool": PORT_REACHABILITY_SOURCE_TOOL, "nodes": nodes}

    def findings(self) -> list[Finding]:
        """``CLOUDG-NET-001``: sensitive ports that reach a workload end to end.

        One finding per workload, listing every sensitive port
        (:data:`~cloudg.graph.reachability.SENSITIVE_PORTS`) that some
        ported protocol carries to it, each with the hop path and the rules
        on it. HIGH, or CRITICAL for the sensitive data stores of
        :data:`~cloudg.graph.reachability.SENSITIVE_ASSET_TYPES`.
        Sorted by node id.
        """
        findings = []
        for node_id, ports in sorted(self.rule_backed().items()):
            asset_type = self._workload_type(node_id)
            if asset_type is None:
                continue
            hits = list(_sensitive_hits(ports))
            if hits:
                findings.append(self._finding(node_id, asset_type, hits))
        return findings

    def _workload_type(self, node_id: str) -> AssetType | None:
        """The node's asset type when it is a workload, else None."""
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
            rule=RULE_SENSITIVE_PORT_REACHABLE,
            key=asset_key(self._graph, node_id),
            resource_id=node_id,
            resource_arn=data.get("arn") or None,
            severity=Severity.CRITICAL if critical else Severity.HIGH,
            title=f"Sensitive ports reachable from the internet on {name}: {labels}",
            description=(
                f"Internet traffic on {labels} reaches the {asset_type.value} resource "
                f"'{name}' through every filter rule on its path, not only through one "
                f"open rule."
            ),
            evidence=self._evidence(node_id, hits),
            remediation=(
                "Remove or narrow the internet-facing rules on the path for these ports, "
                "or put the resource behind a bastion, VPN or private endpoint."
            ),
            source_tool=PORT_REACHABILITY_SOURCE_TOOL,
        )

    def _evidence(self, node_id: str, hits: list[tuple[int, str, list[str]]]) -> str:
        lines = []
        for port, service, protocols in hits:
            path = self.path_to(node_id, protocols[0], port, through_rule=True) or []
            label = f"{','.join(protocols)}/{port} ({service})"
            lines.append(f"{label}: {self._render_path(node_id, path)}")
            rules = [self._render_rule(step) for step in path if _is_filter_hop(*step[2:])]
            lines.append(f"  rules: {'; '.join(rules) if rules else 'none'}")
        return "\n".join(lines)

    def _name(self, node_id: str) -> str:
        return str(self._graph.nodes.get(node_id, {}).get("name", node_id))

    def _render_path(self, node_id: str, path: list[PathStep]) -> str:
        if not path:
            return f"{self._name(node_id)} (internet entry point)"
        parts = [self._name(path[0][0])]
        for _source, target, data, walked_back in path:
            arrow = "<-" if walked_back else "->"
            parts.append(f"{arrow}[{data.get('edge_type', '')}]{arrow} {self._name(target)}")
        return " ".join(parts)

    def _render_rule(self, step: PathStep) -> str:
        source, target, data, _walked_back = step
        return (
            f"{data.get('edge_type', '')} {self._name(source)} -> {self._name(target)} "
            f"protocol={data.get('protocol') or '-'} ports={data.get('port_range') or '-'} "
            f"cidr={data.get('cidr') or '-'}"
        )


def hands_traffic_on(graph: nx.DiGraph, node_id: str) -> bool:
    """True when an interface or public IP passes its traffic on to a resource.

    That is an ``ATTACHED_TO`` edge out of ``node_id`` to an inventoried
    node that is not a traffic filter (:data:`FILTER_ATTACHMENT_TYPES`).
    The resource then carries the sensitive port finding instead of the
    interface. An edge to a security group, NSG, NACL or firewall does not
    count: an AWS ENI points at its own groups that way, and counting it
    left an ENI on its own without any finding. An edge to a placeholder
    (a reference that was never collected, which the graph builder marks
    external) does not count either, since that node could never carry
    the finding itself.
    """
    for _source, target, data in graph.out_edges(node_id, data=True):
        if data.get("edge_type") != EdgeType.ATTACHED_TO.value:
            continue
        attrs = graph.nodes[target]
        if attrs.get("is_external") or not attrs.get("asset_type"):
            continue
        if attrs["asset_type"] not in _FILTER_ATTACHMENT_VALUES:
            return True
    return False


def _sensitive_hits(ports: PortSet) -> Iterator[tuple[int, str, list[str]]]:
    """``(port, service, protocols)`` for each sensitive port in ``ports``."""
    for port, service in sorted(SENSITIVE_PORTS.items()):
        protocols = [p for p in PORTED_PROTOCOL_NAMES if ports.contains(p, port)]
        if protocols:
            yield port, service, protocols


def _schedule(
    node: str,
    arrived: PortSet,
    sent: dict[str, PortSet],
    pending: dict[str, PortSet],
    queue: deque[str],
) -> None:
    """Queue the part of ``arrived`` that ``node`` has not passed on yet."""
    fresh = arrived - sent.get(node, _EMPTY)
    if fresh.is_empty():
        return
    sent[node] = sent.get(node, _EMPTY) | fresh
    if node in pending:
        pending[node] = pending[node] | fresh
    else:
        pending[node] = fresh
        queue.append(node)


def _unwind(parents: dict[_State, _Parent], state: _State) -> list[PathStep]:
    """The path recorded by ``parents`` from an entry point to ``state``.

    Each state gets one parent, when first discovered, so the parents form
    a tree rooted at the entry states and the walk back ends at one.
    """
    path: list[PathStep] = []
    while state in parents:
        state, step = parents[state]
        path.append(step)
    return list(reversed(path))


def _shorter(parents: dict[_State, _Parent], node_id: str) -> list[PathStep]:
    """The shorter of the paths to ``node_id`` with and without a rule (rule on a tie)."""
    paths = [_unwind(parents, (node_id, flag)) for flag in (True, False)]
    found = [p for flag, p in zip((True, False), paths) if (node_id, flag) in parents]
    return min(found, key=len) if found else []
