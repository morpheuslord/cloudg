"""Fuzz the port-range parser (``cloudg.graph.ports``).

``port_range`` and ``protocol`` come straight from security group, NACL,
NSG and firewall rules, and from inventory files a user hands to cloudg.
Whatever the text, parsing must not raise and every range must be a valid,
ordered port interval.
"""

from __future__ import annotations

import sys

from _harness import check, instrumented, main, split, text

with instrumented():
    from cloudg.graph.ports import (
        MAX_PORT,
        MIN_PORT,
        covers_all_ports,
        edge_port_ranges,
        is_internet_source,
        parse_port_ranges,
        port_in_ranges,
    )

_EDGE_TYPES = ("SECURITY_GROUP_RULE", "NACL_RULE", "ROUTE", "")


def TestOneInput(data: bytes) -> None:  # noqa: N802 - the name atheris expects
    """Parse a port range, protocol and source cut from the input."""
    port_range, protocol, probe = (text(p) for p in split(data, 3))

    ranges = parse_port_ranges(port_range, protocol or None)
    for low, high in ranges:
        check(MIN_PORT <= low <= high <= MAX_PORT, (port_range, protocol, ranges))

    if covers_all_ports(ranges):
        for port in (MIN_PORT, MAX_PORT, len(probe) % (MAX_PORT + 1)):
            check(port_in_ranges(port, ranges), (port, ranges))

    edge_type = _EDGE_TYPES[len(data) % len(_EDGE_TYPES)]
    edge = {"port_range": port_range, "protocol": protocol, "edge_type": edge_type}
    for low, high in edge_port_ranges(edge):
        check(MIN_PORT <= low <= high <= MAX_PORT)

    check(isinstance(is_internet_source(probe), bool))


if __name__ == "__main__":
    main(TestOneInput, sys.argv)
