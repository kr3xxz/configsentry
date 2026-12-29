"""EC2 rules that need the resource graph."""

from __future__ import annotations

from collections.abc import Iterable

from configsentry.models import Match, Resource, Severity
from configsentry.reach import NO_GROUP, NOT_SAID, Network
from configsentry.rules.base import RuleContext, python_rule
from configsentry.rules.items import first_four

TITLE = "Instance has a public IP and a security group open to the internet"


@python_rule(
    id="CS-AWS-033",
    title=TITLE,
    severity=Severity.HIGH,
    category="Network Exposure",
    source="terraform",
    resource_types=["aws_instance"],
    description="""
        The instance gets a public IP address (its own associate_public_ip_address flag, an
        attached Elastic IP, or a subnet that assigns public IPs) and at least one attached
        security group has an inbound rule from every IPv4 or IPv6 address. The address ranges of
        one rule, and of the rules of one security group, are added up.
    """,
    rationale="""
        Each half is common on its own; together they put the instance directly on the internet.
        Whatever listens on the open port is exposed to every scanner, and the instance is one
        vulnerability away from being an entry point into the VPC.
    """,
    remediation="""
        Put the instance in a private subnet behind a load balancer, or restrict the security
        group to the sources that need it. If the instance must be public, open only the one
        port that serves users and keep administration ports closed.
    """,
    fix_snippet="""
resource "aws_instance" "example" {
  # ...
  subnet_id                   = aws_subnet.private.id
  associate_public_ip_address = false
  vpc_security_group_ids      = [aws_security_group.from_load_balancer.id]
}
""",
    references=[
        "AWS Well-Architected Framework, Security Pillar: Infrastructure protection - control traffic at all layers",
        "Amazon EC2 User Guide: Amazon EC2 instance IP addressing",
    ],
)
def public_instance_with_open_group(resource: Resource, ctx: RuleContext) -> Iterable[Match]:
    ways = ctx.graph.view(Network).ways(resource)
    ways = [way for way in ways if way.address.holds is not False and way.address != NOT_SAID]
    way = next((way for way in ways if way.address.holds and way.groups.holds), None)
    if way is not None:
        reason = way.address.why
        lead = "is reachable from the internet:" if way.holds else "has a public IP and an open security group:"
        yield Match(
            path=way.address.path,
            message=f"{resource.address} {lead} {reason}, and {way.groups.rules[0]}",
            evidence="; ".join([reason, first_four(list(way.groups.rules), "; ")]),
            key="public-and-open",
        )
        return
    way = next((way for way in ways if way.groups.holds), None)
    way = way or next((way for way in ways if way.address.holds and way.groups.holds is None), None)
    if way is not None and way.groups != NO_GROUP:
        yield Match(
            status="unknown",
            path=way.address.path,
            message=f"Needs review - {TITLE}: a value is not known statically ({resource.address})",
            evidence="; ".join([way.address.why, first_four(list(way.groups.rules), "; ") or way.groups.why]),
            key="public-and-open",
        )


RULES = [public_instance_with_open_group]
