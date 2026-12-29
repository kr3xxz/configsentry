"""Do address ranges, taken together, cover a target such as the whole internet?

`0.0.0.0/1` and `128.0.0.0/1` in one list admit the same addresses as `0.0.0.0/0`. The question is
answered by merging the ranges as intervals of integers, separately for IPv4 and IPv6. The rule
language and the resource graph both ask it here, so a finding and an exposure path cannot differ.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable, Sequence

__all__ = ["INTERNET", "INTERNET_CIDRS", "Network", "cover", "covered", "covers_any", "parse_network"]

Network = ipaddress.IPv4Network | ipaddress.IPv6Network

INTERNET_CIDRS = ("0.0.0.0/0", "::/0")
INTERNET: dict[int, Network] = {network.version: network for network in map(ipaddress.ip_network, INTERNET_CIDRS)}


def parse_network(value: object) -> Network | None:
    """The network a text names (host bits are ignored), or None for anything else."""
    if not isinstance(value, str):
        return None
    try:
        return ipaddress.ip_network(value.strip(), strict=False)
    except ValueError:
        return None


def cover(networks: Sequence[Network], target: Network) -> list[int]:
    """Positions of the fewest networks that together contain every address of `target`.

    Empty when they leave a gap. Among networks that reach equally far the earlier one is taken.
    """
    found: list[int] = []
    missing, end = int(target.network_address), int(target.broadcast_address)
    order = sorted(
        (int(network.network_address), int(network.broadcast_address), position)
        for position, network in enumerate(networks)
        if network.version == target.version
    )
    index = 0
    while missing <= end:
        best: tuple[int, int] | None = None  # (last address, minus the position)
        while index < len(order) and order[index][0] <= missing:
            best = max(best or (-1, 0), (order[index][1], -order[index][2]))
            index += 1
        if best is None or best[0] < missing:
            return []
        found.append(-best[1])
        missing = best[0] + 1
    return sorted(found)


def covered(networks: Iterable[Network], target: Network) -> int:
    """How many addresses of `target` the networks contain together."""
    first, last = int(target.network_address), int(target.broadcast_address)
    total = 0
    for low, high in sorted(
        (int(network.network_address), int(network.broadcast_address))
        for network in networks
        if network.version == target.version
    ):
        if min(high, last) >= max(low, first):
            total += min(high, last) - max(low, first) + 1
            first = high + 1
    return total


def covers_any(values: Iterable[object], targets: Iterable[str]) -> bool:
    """Whether the ranges among `values` cover one of the targets. What is not a range is ignored."""
    networks = [network for network in map(parse_network, values) if network is not None]
    return any(cover(networks, target) for target in map(parse_network, targets) if target is not None)
