"""Resource relationship graph.

An edge `A -> B` means "A refers to B". Edges come from the references that the Terraform evaluator
recorded and from the names of buckets (`names.py`). The typed relationships below are used for the
exposure analysis.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any, TypeVar

import networkx as nx

from configsentry.cidr import INTERNET, INTERNET_CIDRS, Network, cover, covers_any, parse_network
from configsentry.models import Resource, Unknown, is_unknown
from configsentry.names import BUCKET, BucketNames, named_links, values_at
from configsentry.rules.items import Item, first_four
from configsentry.rules.partial import at_most, covers
from configsentry.rules.selectors import (
    PortRange,
    combine_rules,
    is_icmp,
    known_cidrs,
    port_label,
    port_range,
    ports_include,
    security_group_rules,
)

__all__ = [
    "Ingress",
    "ResourceGraph",
    "strip_indices",
]

# AWS allows at most 1,000 rules for the security groups of one network interface, and counts every
# address range as a rule. Rules of a group beyond that are not added up.
MAX_RULES_ADDED_UP = 1000
_GROUP_TYPES = ("aws_security_group", "aws_default_security_group")
_STANDALONE_RULE_TYPES = ("aws_security_group_rule", "aws_vpc_security_group_ingress_rule")

_INDEX = re.compile(r"\[\d+\]")
T = TypeVar("T")


@dataclass(frozen=True)
class Ingress:
    """What the inbound rules of a security group admit from every address of IPv4, or of IPv6."""

    rules: tuple[str, ...] = ()  # one text per open rule, alone or together with others
    uncertain: bool = False  # a rule has a source or a shape that is not known statically
    only_ping: bool = False  # ICMP is open to all, and no port is


def _sources(item: Item, version: int) -> list[Any]:
    """The sources of an inbound rule. One that is not known counts where its attribute can hold it."""
    wanted = version == 6
    return [
        source
        for index, source in enumerate(item.value["cidrs"])
        if not is_unknown(source) or ("ipv6" in item.path_map.get(f"cidrs[{index}]", "")) == wanted
    ]


def _open_rule(item: Item, target: Network) -> str:
    """`0.0.0.0/0 on tcp 22` or `the whole internet (0.0.0.0/1, 128.0.0.0/1) on tcp 22`"""
    cidrs = [cidr for cidr in known_cidrs(item) if at_most(cidr, target)]
    alone = next((cidr for cidr in cidrs if covers([cidr], target)[0]), None)
    shown = alone.strip() if alone else f"the whole internet ({first_four(cidrs)})"
    return f"{shown} on {port_label(item.value)}"


def strip_indices(path: str) -> str:
    """`ingress[2].security_groups[0]` -> `ingress.security_groups`."""
    return _INDEX.sub("", path)


class ResourceGraph:
    """Directed graph over resource ids with lookups by type and by relationship."""

    def __init__(self, resources: Iterable[Resource]) -> None:
        self.graph: nx.DiGraph = nx.DiGraph()
        self._by_id: dict[str, Resource] = {}
        self._by_type: dict[str, list[Resource]] = {}
        self._combined: dict[str, list[tuple[str, Item]]] = {}
        self._ingress: dict[tuple[str, int], Ingress] = {}
        self._open_ends: dict[tuple[str, ...], list[tuple[Resource, list[object]]]] = {}
        self._views: dict[object, Any] = {}
        for resource in resources:
            self._by_id[resource.id] = resource
            self._by_type.setdefault(resource.type, []).append(resource)
            self.graph.add_node(resource.id)
        for resource in self._by_id.values():
            for path, target in resource.refs:
                if target in self._by_id and target != resource.id:
                    self.link(resource.id, target, path)
        self._names = BucketNames(self._by_type, self._by_id)
        for source, target, via in (*self._names.links(), *named_links(self._by_type)):
            self.link(source, target, via)

    # ---- construction

    def link(self, source: str, target: str, via: str) -> None:
        """Add (or extend) the edge `source -> target`, remembering the attribute it came from."""
        data = self.graph.get_edge_data(source, target)
        if data is None:
            self.graph.add_edge(source, target, via={strip_indices(via)})
        else:
            data["via"].add(strip_indices(via))

    # ---- lookups

    def view(self, kind: Callable[[ResourceGraph], T]) -> T:
        """What is worked out from the graph once and asked for by many, such as `reach.Network`."""
        if kind not in self._views:
            self._views[kind] = kind(self)
        found: T = self._views[kind]
        return found

    def get(self, resource_id: str) -> Resource | None:
        return self._by_id.get(resource_id)

    def resources(self) -> list[Resource]:
        return list(self._by_id.values())

    def of_type(self, type_name: str, root: str | None = None) -> list[Resource]:
        """Resources of one type, optionally limited to one Terraform root."""
        members = self._by_type.get(type_name, [])
        return [r for r in members if root is None or r.root == root]

    def _filter(
        self, pairs: Iterable[tuple[str, set[str]]], types: Iterable[str] | None, via: Iterable[str] | None
    ) -> list[Resource]:
        wanted_types = set(types) if types is not None else None
        wanted_via = list(via) if via is not None else None
        found: list[Resource] = []
        for resource_id, edge_via in pairs:
            resource = self._by_id.get(resource_id)
            if resource is None or (wanted_types is not None and resource.type not in wanted_types):
                continue
            if wanted_via is not None and not any(
                path == name or path.startswith(f"{name}.") or path.endswith(f".{name}")
                for path in edge_via
                for name in wanted_via
            ):
                continue
            found.append(resource)
        return sorted(found, key=lambda r: r.id)

    def referrers(
        self, resource_id: str, types: Iterable[str] | None = None, via: Iterable[str] | None = None
    ) -> list[Resource]:
        """Resources that refer to `resource_id`, optionally by type and by the referring attribute."""
        if resource_id not in self.graph:
            return []
        pairs = ((source, data["via"]) for source, _, data in self.graph.in_edges(resource_id, data=True))
        return self._filter(pairs, types, via)

    def references(
        self, resource_id: str, types: Iterable[str] | None = None, via: Iterable[str] | None = None
    ) -> list[Resource]:
        """Resources that `resource_id` refers to, optionally by type and by its own attribute."""
        if resource_id not in self.graph:
            return []
        pairs = ((target, data["via"]) for _, target, data in self.graph.out_edges(resource_id, data=True))
        return self._filter(pairs, types, via)

    def undecided_referrers(self, resource: Resource, types: Iterable[str], via: Iterable[str]) -> list[Resource]:
        """Resources that may refer to this one: the files do not tell which resource they mean."""
        found: list[Resource] = []
        for type_name in types:
            for member, values in self._with_open_ends(resource, type_name, tuple(via)):
                if resource.type == BUCKET:
                    undecided = any(self._names.undecided(resource, member, value) for value in values)
                else:  # an id that AWS makes up is no value that comes from outside the files
                    undecided = any(isinstance(v, Unknown) and v.ref is None and v.origin is None for v in values)
                if undecided and member.id != resource.id:
                    found.append(member)
        return found

    def _with_open_ends(
        self, resource: Resource, type_name: str, via: tuple[str, ...]
    ) -> list[tuple[Resource, list[object]]]:
        """Resources of a type whose attribute names no resource of the other type in the files."""
        key = (resource.root, resource.type, type_name, *via)
        if key not in self._open_ends:
            self._open_ends[key] = [
                (member, [value for path in via for _, value in values_at(member.attributes, path)])
                for member in self.of_type(type_name, root=resource.root)
                if not self.references(member.id, types=[resource.type], via=via)
            ]
        return self._open_ends[key]

    def names_something_outside(self, resource: Resource, via: Iterable[str]) -> tuple[str, object] | None:
        """`(path, value)` of an attribute that is set: what it names is then not in the files."""
        return next((found for path in via for found in values_at(resource.attributes, path)), None)

    # ---- AWS network relationships (used by CS-AWS-033 and by exposure analysis)

    def _ingress_rules(self, group: Resource) -> list[tuple[Resource, Item]]:
        """Every inbound rule of a security group with the resource it is written in: its own first."""
        owners = [group]
        owners += self.referrers(group.id, types=_STANDALONE_RULE_TYPES, via=["security_group_id"])
        return [(owner, item) for owner in owners for item in security_group_rules(owner)]

    def _combinations(self, group: Resource) -> list[tuple[str, Item]]:
        """What rules of a group admit only together: `(id of the resource to report it on, rule)`.

        For the ports of each rule, the sources of all rules whose ports include them are added up.
        A result counts when they are the whole internet, no rule admits it alone, and the rules
        for exactly these ports are needed for it (else the wider ports have a result of their own).
        """
        if group.id in self._combined:
            return self._combined[group.id]
        found = self._combined[group.id] = []
        rules: list[tuple[Resource, Item, PortRange]] = []
        sources: list[tuple[Network, int]] = []  # every range with the position of its rule
        for owner, item in self._ingress_rules(group):
            networks = [network for network in map(parse_network, known_cidrs(item)) if network is not None]
            ports = port_range(item.value) if networks else None
            if ports is None or covers_any(known_cidrs(item), INTERNET_CIDRS):
                continue
            sources.extend((network, len(rules)) for network in networks)
            rules.append((owner, item, ports))
        if len(rules) < 2 or len(sources) > MAX_RULES_ADDED_UP:
            return found
        done: set[PortRange] = set()
        for target in map(ipaddress.ip_network, INTERNET_CIDRS):
            if not cover([network for network, _ in sources], target):
                continue
            for wanted in dict.fromkeys(ports for _, _, ports in rules):
                wider = {ports for _, _, ports in rules if ports != wanted and ports_include(ports, wanted)}
                pool = [s for s in sources if rules[s[1]][2] in wider or rules[s[1]][2] == wanted]
                if wanted in done or cover([n for n, rule in pool if rules[rule][2] != wanted], target):
                    continue
                needed = sorted({pool[position][1] for position in cover([n for n, _ in pool], target)})
                if not needed:
                    continue
                done.add(wanted)
                first = next(rule for rule in needed if rules[rule][2] == wanted)
                found.append(self._combined_rule([rules[r] for r in (first, *(r for r in needed if r != first))]))
        return found

    @staticmethod
    def _combined_rule(rules: list[tuple[Resource, Item, PortRange]]) -> tuple[str, Item]:
        home = rules[0][0]
        elsewhere = sorted({owner.address for owner, _, _ in rules if owner.id != home.id})
        parts = [(f"{owner.address} {item.path}".strip() if elsewhere else item.path, item) for owner, item, _ in rules]
        return home.id, combine_rules(parts, elsewhere)

    def combined_ingress(self, resource: Resource) -> list[Item]:
        """Inbound rules that only together admit the internet, on the resource that has the first one."""
        if resource.type in _GROUP_TYPES:
            groups = [resource]
        else:
            groups = self.references(resource.id, types=_GROUP_TYPES, via=["security_group_id"])
        return [item for group in groups for owner, item in self._combinations(group) if owner == resource.id]

    def internet_ingress(self, group: Resource, version: int = 4) -> Ingress:
        """What the inbound rules of a security group admit from every address of IPv4, or of IPv6.

        Worked out once per group: every instance the group is attached to asks for it.
        """
        if (group.id, version) not in self._ingress:
            self._ingress[group.id, version] = self._internet_ingress(group, version)
        return self._ingress[group.id, version]

    def _internet_ingress(self, group: Resource, version: int) -> Ingress:
        target = INTERNET[version]
        rules: list[str] = []
        uncertain = ping = False
        for _, item in self._ingress_rules(group):
            if not isinstance(item.value, dict):
                uncertain = True
                continue
            admits = covers(_sources(item, version), target)[0]
            if is_icmp(item.value):
                ping = ping or admits is True
            elif admits:
                rules.append(_open_rule(item, target))
            else:
                uncertain = uncertain or admits is None
        for _, item in self._combinations(group):
            if not is_icmp(item.value) and covers(known_cidrs(item), target)[0]:
                rules.append(_open_rule(item, target))
        return Ingress(tuple(rules), uncertain, ping and not rules)
