"""Can the internet open a connection to an AWS resource? Address, security groups and route.

All three have to agree, and for the same kind of address: a public IPv4 address is of no use to a
security group that only admits IPv6. Every question is answered with yes, no or "the files do not
tell", and with a reason. The rule CS-AWS-033 and the exposure model both ask here, so a finding and
an exposure path cannot contradict each other.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, replace
from typing import Any

from configsentry.cidr import INTERNET
from configsentry.graph import ResourceGraph
from configsentry.models import MaybeBlock, Resource, Unknown
from configsentry.names import values_at
from configsentry.public_access import is_on
from configsentry.rules.partial import covers

__all__ = [
    "BALANCER_TYPES",
    "LISTENERS",
    "LISTENER_RULES",
    "NOT_SAID",
    "NO_GROUP",
    "Answer",
    "Network",
    "Way",
]

IPV4, IPV6 = 4, 6
BALANCER_TYPES = ("aws_lb", "aws_alb", "aws_elb")
LISTENERS = ("aws_lb_listener", "aws_alb_listener")
LISTENER_RULES = ("aws_lb_listener_rule", "aws_alb_listener_rule")
_GROUPS = ("aws_security_group", "aws_default_security_group")
_SUBNETS = ("aws_subnet", "aws_default_subnet")
_TABLES = ("aws_route_table", "aws_default_route_table", "aws_vpc", "aws_default_vpc")
_GATEWAYS = ("aws_internet_gateway", "data.aws_internet_gateway")
_INTERFACE = ("aws_network_interface",)
_FLAG = "associate_public_ip_address"
_DESTINATIONS = {
    IPV4: ("cidr_block", "destination_cidr_block"),
    IPV6: ("ipv6_cidr_block", "destination_ipv6_cidr_block"),
}
_SUBNET_GROUPS = {
    "db_subnet_group_name": "aws_db_subnet_group",
    "cluster_subnet_group_name": "aws_redshift_subnet_group",
}
_TARGET_GROUPS = ("aws_lb_target_group", "aws_alb_target_group")
# What hands requests on, and the attribute that names who gets them (none: the resource itself does)
_RECEIVERS = {
    "aws_autoscaling_attachment": "autoscaling_group_name",
    "aws_autoscaling_group": "",
    "aws_autoscaling_traffic_source_attachment": "autoscaling_group_name",
    "aws_alb_target_group_attachment": "target_id",
    "aws_ecs_service": "",
    "aws_elb_attachment": "instance",
    "aws_lb_target_group_attachment": "target_id",
}


@dataclass(frozen=True)
class Answer:
    """Whether something holds, and why. None: the files do not tell."""

    holds: bool | None
    why: str = ""
    path: str = ""  # the attribute that decides, for the place of a finding
    rules: tuple[str, ...] = ()  # every inbound rule that is open, for the evidence


NOT_SAID = Answer(None, "the configuration does not say whether the instance gets a public IP")
NO_GROUP = Answer(None, "no security group is attached in the files")
NOT_SEEN = Answer(True)  # no route table in the files: nothing speaks against the way


@dataclass(frozen=True)
class Way:
    """One way in: a network interface and a kind of address."""

    address: Answer
    groups: Answer
    route: Answer

    @property
    def holds(self) -> bool | None:
        answers = (self.address.holds, self.groups.holds, self.route.holds)
        return False if False in answers else None if None in answers else True


@dataclass(frozen=True)
class _Named:
    """What one value of an attribute can name. None stands for something that is not in the files."""

    options: tuple[Resource | None, ...]
    every: bool = False  # it stands for several instances at once, and each option is one of them


def _any(answers: Sequence[Answer]) -> Answer | None:
    """One that holds is enough."""
    for wanted in (True, None, False):
        for answer in answers:
            if answer.holds is wanted:
                return answer
    return None


def _alike(answers: Sequence[Answer], what: str) -> Answer | None:
    """The answer when it is one of these cases and nobody knows which."""
    if not answers or len({answer.holds for answer in answers}) == 1:
        return answers[0] if answers else None
    unclear = Answer(None, f"a value that is not known statically decides which {what} it uses")
    return next((answer for answer in answers if answer.holds is None), unclear)


def _number(value: Any) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


class Network:
    """The network of one scan: what stands where, and who can reach it."""

    def __init__(self, graph: ResourceGraph) -> None:
        self.graph = graph
        self._ways: dict[str, list[Way]] = {}
        self._routes: dict[tuple[str, int], Answer] = {}

    # ---- what an attribute names

    def _meant(self, value: Any, linked: dict[str, Resource]) -> _Named:
        if isinstance(value, Unknown):
            if value.options is not None:
                found = [option for one in value.options for option in self._flat(one, linked)]
                return _Named(tuple(found), value.every)
            return _Named((linked.get(value.ref) if value.ref is not None and value.parts is None else None,))
        return _Named((next((r for r in linked.values() if value in r.attributes.values()), None),))

    def _flat(self, value: Any, linked: dict[str, Resource]) -> list[Resource | None]:
        """The options behind one option, which may be a list or nothing."""
        if isinstance(value, list):
            return [option for item in value for option in self._flat(item, linked)]
        return [] if value is None or value == "" else list(self._meant(value, linked).options)

    def _named(self, holder: Resource, paths: Iterable[str], types: Iterable[str]) -> list[_Named]:
        """What the values of some attributes name, one entry for each value."""
        found: list[_Named] = []
        for path in paths:
            linked = {target.id: target for target in self.graph.references(holder.id, types=types, via=[path])}
            entries = [self._meant(value, linked) for _, value in values_at(holder.attributes, path)]
            seen = {option.id for entry in entries for option in entry.options if option is not None}
            hidden = [_Named((resource,)) for name, resource in linked.items() if name not in seen]
            unclear = len(hidden)  # each stands in an expression that is not evaluated, and explains its value
            for entry in entries:
                if unclear and len(entry.options) == 1 and entry.options[0] is None:
                    unclear -= 1
                else:
                    found.append(entry)
            found.extend(hidden)
        return found

    @staticmethod
    def _each(entries: Iterable[_Named], what: str, test: Callable[[Resource | None], Answer]) -> list[Answer]:
        """The answer of every value. One that may be this or that is certain when all of them agree."""
        found: list[Answer] = []
        for entry in entries:
            answers = [test(option) for option in entry.options]
            answer = _any(answers) if entry.every else _alike(answers, what)
            if answer is not None:
                found.append(answer)
        return found

    # ---- security groups

    def _group(self, group: Resource | None, version: int) -> Answer:
        if group is None:
            return Answer(None, "an attached security group is not known statically or not in the files")
        found = self.graph.internet_ingress(group, version)
        if found.rules:
            rules = tuple(f"{group.address} allows {rule}" for rule in found.rules)
            return Answer(True, f"{group.address} ({found.rules[0]})", rules=rules)
        if found.uncertain:
            return Answer(None, "a security group rule has a source that is not known statically")
        if found.only_ping:
            return Answer(False, "its security groups admit the internet only for ICMP")
        other = IPV6 if version == IPV4 else IPV4
        if self.graph.internet_ingress(group, other).rules:
            return Answer(False, f"its security groups admit the internet only over IPv{other}")
        return Answer(False, "no attached security group admits the internet")

    def _groups(self, entries: list[_Named], version: int) -> Answer:
        """Whether one of the attached groups admits the whole internet."""
        answers = self._each(entries, "security group", lambda group: self._group(group, version))
        best = _any(answers)
        if best is None:
            return NO_GROUP
        return replace(best, rules=tuple(rule for answer in answers if answer.holds for rule in answer.rules))

    def _attached(self, holder: Resource) -> list[_Named]:
        """Groups that a resource of its own attaches to a network interface."""
        attachments = self.graph.referrers(
            holder.id, types=["aws_network_interface_sg_attachment"], via=["network_interface_id"]
        )
        return [entry for a in attachments for entry in self._named(a, ["security_group_id"], _GROUPS)]

    def _default_groups(self, subnets: list[_Named]) -> list[_Named]:
        """The group that AWS attaches when none is named: the default one of the network."""
        networks = {
            vpc.id: vpc
            for entry in subnets
            for subnet in entry.options
            if subnet is not None
            for vpc in self.graph.references(subnet.id, types=["aws_vpc", "aws_default_vpc"], via=["vpc_id"])
        }
        groups = [
            group
            for vpc in networks.values()
            for group in self.graph.referrers(vpc.id, types=["aws_default_security_group"], via=["vpc_id"])
        ]
        return [_Named(tuple(groups))] if groups else []

    # ---- routes

    def route(self, subnet: Resource | None, version: int) -> Answer:
        """Whether a subnet has a route to an internet gateway."""
        if subnet is None:
            return NOT_SEEN
        if (subnet.id, version) not in self._routes:
            self._routes[subnet.id, version] = self._route(subnet, version)
        return self._routes[subnet.id, version]

    def _route(self, subnet: Resource, version: int) -> Answer:
        associations = self.graph.referrers(subnet.id, types=["aws_route_table_association"], via=["subnet_id"])
        entries = [entry for a in associations for entry in self._named(a, ["route_table_id"], _TABLES)]
        if entries:
            found = _any(self._each(entries, "route table", lambda table: self._table(table, version)))
        else:
            networks = self._named(subnet, ["vpc_id"], ["aws_vpc", "aws_default_vpc"])
            found = _any(self._each(networks, "network", lambda vpc: self._main_table(vpc, version)))
        if found is None or not found.why:
            return found or NOT_SEEN
        told = f"({found.why})" if found.holds else f"has {found.why}"
        return replace(found, why=f"{subnet.address} {told}")

    def _main_table(self, vpc: Resource | None, version: int) -> Answer:
        """The table of the subnets that name none."""
        if vpc is None:
            return NOT_SEEN
        chosen = self.graph.referrers(vpc.id, types=["aws_main_route_table_association"], via=["vpc_id"])
        entries = [entry for a in chosen for entry in self._named(a, ["route_table_id"], _TABLES)]
        if entries:
            return _any(self._each(entries, "route table", lambda table: self._table(table, version))) or NOT_SEEN
        tables = self.graph.referrers(vpc.id, types=["aws_default_route_table"])
        routes = [route for holder in (vpc, *tables) for route in self._routes_of(holder)]
        return self._leads_out(routes, version, (tables or [vpc])[0]) if tables or routes else NOT_SEEN

    def _table(self, table: Resource | None, version: int) -> Answer:
        if table is None:
            return Answer(None, "a route table that is not known statically or not in the files")
        if table.type in {"aws_vpc", "aws_default_vpc"}:  # its main or its default table
            return self._main_table(table, version)
        return self._leads_out(self._routes_of(table), version, table)

    def _routes_of(self, table: Resource) -> list[tuple[Resource, Any]]:
        """`(resource, route)` for the routes that stand in the table, and for those that name it."""
        inline = table.attributes.get("route")
        own = inline if isinstance(inline, list) else [] if inline is None else [inline]
        others = self.graph.referrers(table.id, types=["aws_route"], via=["route_table_id"])
        return [(table, route) for route in own] + [(route, route.attributes) for route in others]

    def _leads_out(self, routes: list[tuple[Resource, Any]], version: int, table: Resource) -> Answer:
        sure: list[Any] = []
        perhaps: list[Any] = []
        gateways: list[str] = []
        for holder, route in routes:
            if not isinstance(route, dict):
                perhaps.append(route if isinstance(route, Unknown) else None)
                continue
            destinations = [route[name] for name in _DESTINATIONS[version] if route.get(name)]
            gateway = self._gateway(holder, route.get("gateway_id")) if destinations else Answer(False)
            if gateway.holds and not isinstance(route, MaybeBlock):
                if covers(destinations, INTERNET[version])[0]:
                    return Answer(True, f"route to {gateway.why}")
                sure.extend(destinations)
                gateways.append(gateway.why)
            elif gateway.holds is not False:
                perhaps.extend(destinations)
        if covers(sure, INTERNET[version])[0]:
            shown = ", ".join(dict.fromkeys(gateways))
            return Answer(True, f"routes to {shown} that together cover the internet")
        if covers(sure + perhaps, INTERNET[version])[0] is not False:
            return Answer(None, f"a route in {table.address} that is not known statically")
        return Answer(False, f"no route to an internet gateway in {table.address}")

    def _gateway(self, holder: Resource, value: Any) -> Answer:
        """Whether the gateway of a route is an internet gateway."""
        if isinstance(value, Unknown):
            if value.options is not None:
                return _alike([self._gateway(holder, option) for option in value.options], "gateway") or Answer(None)
            target = self.graph.get(value.ref) if value.ref is not None and value.parts is None else None
            return Answer(None) if target is None else Answer(target.type in _GATEWAYS, target.address)
        return Answer(isinstance(value, str) and value.startswith("igw-"), str(value))

    # ---- addresses

    def _elastic_ip(self, holder: Resource, place: str = "") -> Answer | None:
        found = self.graph.referrers(
            holder.id,
            types=["aws_eip", "aws_eip_association"],
            via=["instance", "instance_id", "network_interface", "network_interface_id"],
        )
        return Answer(True, f"Elastic IP {found[0].address}{place}") if found else None

    def _ipv4_of_subnet(self, subnet: Resource | None) -> Answer:
        if subnet is None:
            return NOT_SAID
        flag = subnet.attributes.get("map_public_ip_on_launch")
        on = subnet.type == "aws_default_subnet" if flag is None else is_on(flag)
        if on is None:
            return Answer(None, f"map_public_ip_on_launch of {subnet.address} is not known statically", "subnet_id")
        verb = "assigns" if on else "does not assign"
        return Answer(on, f"subnet {subnet.address} {verb} public IPs", "subnet_id")

    def _ipv6_of_subnet(self, subnet: Resource | None) -> Answer:
        flag = subnet.attributes.get("assign_ipv6_address_on_creation") if subnet is not None else None
        on = is_on(flag)
        if subnet is None or on is False:
            return Answer(False, "no IPv6 address")
        told = "assigns IPv6 addresses" if on else "may assign IPv6 addresses: the flag is not known statically"
        return Answer(on, f"subnet {subnet.address} {told}", "subnet_id")

    def _ipv6(self, holders: Iterable[tuple[Resource, str]], subnets: list[_Named]) -> Answer:
        """An IPv6 address is asked for by number or by value, or the subnet hands it out."""
        for holder, prefix in holders:
            place, path = (f" in {holder.address}", prefix.split(".")[0]) if prefix else ("", "")
            for _, count in values_at(holder.attributes, f"{prefix}ipv6_address_count"):
                number = _number(count)
                if isinstance(count, Unknown) or number:
                    shown = "is not known statically" if number is None else f"= {number:g}"
                    return Answer(
                        True if number else None, f"ipv6_address_count {shown}{place}", path or "ipv6_address_count"
                    )
            if any(True for _ in values_at(holder.attributes, f"{prefix}ipv6_addresses")):
                return Answer(True, f"ipv6_addresses is set{place}", path or "ipv6_addresses")
        return _any(self._each(subnets, "subnet", self._ipv6_of_subnet)) or Answer(False, "no IPv6 address")

    # ---- instances

    def ways(self, instance: Resource) -> list[Way]:
        """Every way in to an instance, that of its first network interface with IPv4 first."""
        if instance.id not in self._ways:
            self._ways[instance.id] = self._ways_of(instance)
        return self._ways[instance.id]

    def _ways_of(self, instance: Resource) -> list[Way]:
        by_name = self._named(instance, ["launch_template.id", "launch_template.name"], ["aws_launch_template"])
        templates = [option for entry in by_name for option in entry.options]
        template = templates[0] if len(templates) == 1 else None
        interfaces = self._named(
            instance,
            ["network_interface.network_interface_id", "primary_network_interface.network_interface_id"],
            _INTERFACE,
        )
        if not interfaces and template is not None:
            interfaces = self._named(template, ["network_interfaces.network_interface_id"], _INTERFACE)
        found = [] if interfaces else self._own_ways(instance, template, bool(templates))
        attached = self.graph.referrers(instance.id, types=["aws_network_interface_attachment"], via=["instance_id"])
        interfaces += [entry for a in attached for entry in self._named(a, ["network_interface_id"], _INTERFACE)]
        options = [option for entry in interfaces for option in entry.options]
        options += self.graph.referrers(instance.id, types=_INTERFACE, via=["attachment.instance"])
        for interface in dict.fromkeys(option.id if option is not None else None for option in options):
            found += self._interface_ways(self.graph.get(interface) if interface is not None else None, instance)
        return found

    def _own_ways(self, instance: Resource, template: Resource | None, by_template: bool) -> list[Way]:
        """The ways through the network interface that AWS makes with the instance."""
        inside = "network_interfaces."
        holders = [(instance, "")] + ([(template, inside)] if template is not None else [])
        subnets = self._named(instance, ["subnet_id"], _SUBNETS)
        if not subnets and template is not None:
            subnets = self._named(template, [f"{inside}subnet_id"], _SUBNETS)
        groups = self._named(instance, ["vpc_security_group_ids", "security_groups"], _GROUPS)
        if not groups and template is not None:
            places = ["vpc_security_group_ids", "security_group_names", f"{inside}security_groups"]
            groups = self._named(template, places, _GROUPS)
        if not groups:
            groups = [_Named((None,))] if by_template and template is None else self._default_groups(subnets)
        groups += self._attached(instance)

        def ipv4() -> Answer:
            address = self._elastic_ip(instance)
            if address is not None:
                return address
            for holder, prefix in holders:
                for _, flag in values_at(holder.attributes, f"{prefix}{_FLAG}"):
                    on = is_on(flag)
                    shown = "is not known statically" if on is None else f"= {str(on).lower()}"
                    place = f" in {holder.address}" if prefix else ""
                    return Answer(on, f"{_FLAG} {shown}{place}", "launch_template" if prefix else _FLAG)
            if by_template and template is None:
                return Answer(None, "its launch template is not in the files", "launch_template")
            return _any(self._each(subnets, "subnet", self._ipv4_of_subnet)) or NOT_SAID

        return self._both(ipv4(), self._ipv6(holders, subnets), groups, subnets)

    def _interface_ways(self, interface: Resource | None, instance: Resource) -> list[Way]:
        """The ways through a network interface that is a resource of its own."""
        if interface is None:
            return [Way(*[Answer(None, "one of its network interfaces is not in the files")] * 3)]
        subnets = self._named(interface, ["subnet_id"], _SUBNETS)
        groups = self._named(interface, ["security_groups"], _GROUPS) or self._default_groups(subnets)
        address = self._elastic_ip(interface, f" on {interface.address}") or self._elastic_ip(instance)
        ipv4 = address or Answer(False, f"no Elastic IP on {interface.address}")
        return self._both(ipv4, self._ipv6([(interface, "")], subnets), groups + self._attached(interface), subnets)

    def _both(self, ipv4: Answer, ipv6: Answer, groups: list[_Named], subnets: list[_Named]) -> list[Way]:
        def way(address: Answer, version: int) -> Way:
            route = _any(self._each(subnets, "subnet", lambda subnet: self.route(subnet, version))) or NOT_SEEN
            return Way(address, self._groups(groups, version), route)

        return [way(ipv4, IPV4), way(ipv6, IPV6)]

    # ---- databases

    def database_ways(self, database: Resource) -> list[Way]:
        """The ways in to a database: its public address, the groups and the subnets it stands in."""
        flag = database.attributes.get("publicly_accessible")
        on = is_on(flag)
        if flag is None and database.type == "aws_redshift_cluster":
            address = Answer(None, "publicly_accessible is not set and its default depends on the provider")
        elif on is None:
            address = Answer(None, "publicly_accessible is not known statically")
        else:
            address = Answer(on, "publicly_accessible = true" if on else "not publicly accessible")
        holders = [_Named((database,))]
        if database.type == "aws_rds_cluster_instance":
            holders = self._named(database, ["cluster_identifier"], ["aws_rds_cluster"])
        network = database.attributes.get("network_type")
        versions = (IPV4,) if network is None or str(network).upper() == "IPV4" else (IPV4, IPV6)

        def way(version: int) -> Way:
            def groups(holder: Resource | None) -> Answer:
                if holder is None:
                    return Answer(None, "its cluster is not in the files")
                return self._groups(self._named(holder, ["vpc_security_group_ids"], _GROUPS), version)

            places = [database, *(o for entry in holders for o in entry.options if o is not None)]
            routes = [
                answer for place in dict.fromkeys(p.id for p in places) for answer in self._stands(place, version)
            ]
            return Way(
                address,
                _any(self._each(holders, "cluster", groups)) or NO_GROUP,
                _any(routes) or NOT_SEEN,
            )

        return [way(version) for version in versions]

    def _stands(self, database: str, version: int) -> list[Answer]:
        """The routes of the subnets in the subnet group of a database."""
        holder = self.graph.get(database)
        if holder is None:
            return []
        return [
            answer
            for attribute, type_name in _SUBNET_GROUPS.items()
            for entry in self._named(holder, [attribute], [type_name])
            for group in entry.options
            if group is not None
            for answer in self._each(
                self._named(group, ["subnet_ids"], _SUBNETS), "subnet", lambda subnet: self.route(subnet, version)
            )
        ]

    # ---- load balancers

    def faces_internet(self, balancer: Resource) -> Answer:
        """Whether the internet can reach a load balancer."""
        attributes = balancer.attributes
        if str(attributes.get("load_balancer_type")).lower() == "gateway":
            return Answer(False, "gateway load balancer, which only endpoints in a network reach")
        internal = is_on(attributes.get("internal"))
        if internal is None:
            return Answer(None, "scheme is not known statically")
        if internal:
            return Answer(False, "internal load balancer")
        groups = self._named(balancer, ["security_groups"], _GROUPS)
        if groups and all(self._groups(groups, version).holds is False for version in (IPV4, IPV6)):
            return Answer(False, "internet-facing, but no attached security group admits the internet")
        return Answer(True, "internet-facing")

    def targets(self, balancer: Resource) -> list[tuple[Resource, str]]:
        """What stands behind a load balancer, with the target group in between."""
        graph = self.graph
        if balancer.type == "aws_elb":
            direct = graph.references(balancer.id, via=["instances"])
            return [(target, "") for target in [*direct, *self._receivers(balancer)]]
        groups: dict[str, Resource] = {}
        for listener in graph.referrers(balancer.id, types=LISTENERS, via=["load_balancer_arn"]):
            rules = graph.referrers(listener.id, types=LISTENER_RULES, via=["listener_arn"])
            for holder in (listener, *rules):
                groups.update({group.id: group for group in graph.references(holder.id, types=_TARGET_GROUPS)})
        ordered = sorted(groups.values(), key=lambda group: group.id)
        return [(target, group.address) for group in ordered for target in self._receivers(group)]

    def _receivers(self, end: Resource) -> list[Resource]:
        """What a target group or a classic load balancer hands its requests to."""
        found: list[Resource] = []
        for other in self.graph.referrers(end.id, types=_RECEIVERS):
            attribute = _RECEIVERS[other.type]
            found += self.graph.references(other.id, via=[attribute]) if attribute else [other]
        return found
