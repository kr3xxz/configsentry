"""Resource graph tests: reference edges, literal-name links and lookups."""

from __future__ import annotations

import random
from pathlib import Path

from configsentry.cidr import INTERNET_CIDRS, covers_any
from configsentry.graph import MAX_RULES_ADDED_UP, Ingress, ResourceGraph
from configsentry.models import Location, Resource
from configsentry.reach import Network
from configsentry.rules.selectors import port_range, ports_include, security_group_rules
from helpers import FIXTURES, load

PAB = FIXTURES / "terraform" / "CS-AWS-003"


def _graph(path: Path) -> tuple[ResourceGraph, dict[str, str]]:
    loaded = load(path)
    return ResourceGraph(loaded.resources), {r.address: r.id for r in loaded.resources}


def test_reference_creates_an_edge_with_the_attribute_name() -> None:
    graph, ids = _graph(PAB / "pass")
    block = ids["aws_s3_bucket_public_access_block.data"]
    bucket = ids["aws_s3_bucket.data"]
    assert [r.id for r in graph.referrers(bucket)] == [block]
    assert [r.id for r in graph.references(block)] == [bucket]
    assert [r.id for r in graph.referrers(bucket, types=["aws_s3_bucket_public_access_block"], via=["bucket"])] == [
        block
    ]
    assert graph.referrers(bucket, via=["some_other_attribute"]) == []
    assert graph.referrers(bucket, types=["aws_s3_bucket_versioning"]) == []


def test_literal_bucket_name_links_like_a_reference() -> None:
    graph, ids = _graph(PAB / "pass")
    referrers = graph.referrers(ids["aws_s3_bucket.by_name"], types=["aws_s3_bucket_public_access_block"])
    assert [r.address for r in referrers] == ["aws_s3_bucket_public_access_block.by_name"]


def test_reference_through_an_attribute_that_resolves_to_a_literal_still_links() -> None:
    graph, ids = _graph(PAB / "pass")
    referrers = graph.referrers(ids["aws_s3_bucket.by_attribute"])
    assert [r.address for r in referrers] == ["aws_s3_bucket_public_access_block.by_attribute"]


def test_blocks_do_not_link_to_other_buckets() -> None:
    graph, ids = _graph(PAB / "fail")
    assert graph.referrers(ids["aws_s3_bucket.other"]) == []
    assert [r.address for r in graph.referrers(ids["aws_s3_bucket.covered"])] == [
        "aws_s3_bucket_public_access_block.covered"
    ]


def test_separate_roots_never_link() -> None:
    graph, ids = _graph(PAB)
    # pass/ and pass/near_miss_account_level/ are different Terraform roots in one scan
    account_bucket = ids["aws_s3_bucket.covered_by_account"]
    assert graph.referrers(account_bucket) == []
    assert graph.of_type("aws_s3_account_public_access_block", root="pass/near_miss_account_level")
    assert graph.of_type("aws_s3_account_public_access_block", root="pass") == []


def test_of_type_and_get() -> None:
    graph, ids = _graph(PAB / "pass")
    assert len(graph.of_type("aws_s3_bucket", root=".")) == 3
    assert len(graph.of_type("aws_s3_bucket")) == 4  # plus the bucket in the nested root
    bucket = graph.get(ids["aws_s3_bucket.data"])
    assert bucket is not None and bucket.address == "aws_s3_bucket.data"
    assert graph.get("no-such-id") is None


def test_module_reference_links_across_the_module_boundary() -> None:
    loaded = load(FIXTURES / "parsers" / "tf_module")
    graph = ResourceGraph(loaded.resources)
    group = loaded.get("module.net.aws_security_group.this")
    assert [r.address for r in graph.referrers(group.id, types=["aws_instance"])] == ["aws_instance.app"]


def test_internet_ingress_detects_cidrs_that_collectively_cover_the_world() -> None:
    group = Resource(
        id="aws_security_group.split",
        address="aws_security_group.split",
        kind="resource",
        type="aws_security_group",
        name="split",
        source="terraform",
        location=Location(file="main.tf"),
        attributes={
            "ingress": [
                {
                    "from_port": 22,
                    "to_port": 22,
                    "protocol": "tcp",
                    "cidr_blocks": ["0.0.0.0/1", "128.0.0.0/1"],
                }
            ]
        },
    )
    graph = ResourceGraph([group])
    assert graph.internet_ingress(group) == Ingress(("the whole internet (0.0.0.0/1, 128.0.0.0/1) on tcp 22",))
    assert graph.internet_ingress(group, 6) == Ingress(), "these are ranges of IPv4"


def _split_graph() -> tuple[ResourceGraph, dict[str, str]]:
    return _graph(FIXTURES / "risk" / "aws_instances_split")


def test_internet_ingress_adds_up_the_rules_of_a_group() -> None:
    graph, ids = _split_graph()
    group = graph.get(ids["aws_security_group.two_rules"])
    assert group is not None
    assert graph.internet_ingress(group) == Ingress(("the whole internet (0.0.0.0/1, 128.0.0.0/1) on tcp 22",))
    incomplete = graph.get(ids["aws_security_group.incomplete"])
    assert incomplete is not None and graph.internet_ingress(incomplete) == Ingress()


def test_rules_that_only_together_admit_the_internet_belong_to_the_first_of_them() -> None:
    graph, ids = _split_graph()
    low = graph.get(ids["aws_vpc_security_group_ingress_rule.a_low"])
    high = graph.get(ids["aws_vpc_security_group_ingress_rule.b_high"])
    split = graph.get(ids["aws_security_group.split"])
    assert low is not None and high is not None and split is not None
    (item,) = graph.combined_ingress(low)
    assert item.value["cidrs"] == ["0.0.0.0/1", "128.0.0.0/1"] and item.value["ports"] == "tcp 22"
    assert "aws_vpc_security_group_ingress_rule.b_high" in item.note
    assert graph.combined_ingress(high) == [], "one finding, not one per rule"
    assert graph.combined_ingress(split) == [], "a rule that needs no other rule is not combined"


def test_default_route_may_be_split_over_several_routes() -> None:
    graph, ids = _split_graph()
    split = graph.get(ids["aws_subnet.split_route"])
    half = graph.get(ids["aws_subnet.half_route"])
    whole = graph.get(ids["aws_subnet.public"])
    assert split is not None and half is not None and whole is not None
    network = Network(graph)
    routes = [network.route(subnet, 4) for subnet in (split, half, whole)]
    assert [route.holds for route in routes] == [True, False, True]
    assert routes[0].why == (
        "aws_subnet.split_route (routes to aws_internet_gateway.gw that together cover the internet)"
    )
    assert routes[2].why == "aws_subnet.public (route to aws_internet_gateway.gw)"


def test_combined_rules_agree_with_adding_up_the_sources_port_by_port() -> None:
    """Random groups against brute force: which single ports does the whole internet reach?

    A rule counts for a port it includes. Every port that the graph calls open must be open, and
    every port range of a rule that is open through nested rules must be called open.
    """
    pieces = ["0.0.0.0/1", "128.0.0.0/1", "0.0.0.0/2", "64.0.0.0/2", "128.0.0.0/2", "192.0.0.0/2", "10.0.0.0/8"]
    spans = [(22, 22), (22, 22), (20, 30), (0, 1024), (25, 40)]
    source = random.Random(20261221)  # noqa: S311 - test data, not a secret
    combined_seen = 0
    for _ in range(400):
        rules = []
        for _ in range(source.randrange(1, 7)):
            low, high = source.choice(spans)
            protocol = source.choice(["tcp", "tcp", "6", "udp", "-1"])
            cidrs = source.sample(pieces, source.randrange(1, 3))
            rules.append({"from_port": low, "to_port": high, "protocol": protocol, "cidr_blocks": cidrs})
        group = Resource(
            id="g",
            address="aws_security_group.g",
            kind="resource",
            type="aws_security_group",
            name="g",
            source="terraform",
            location=Location(file="main.tf"),
            attributes={"ingress": rules},
        )
        graph = ResourceGraph([group])
        ranges = [(port_range(item.value), item.value["cidrs"]) for item in security_group_rules(group)]
        combined = graph.combined_ingress(group)
        combined_seen += len(combined)
        called_open = [port_range(item.value) for item in combined]
        called_open += [ports for ports, cidrs in ranges if covers_any(cidrs, INTERNET_CIDRS)]
        for item in combined:
            wanted = port_range(item.value)
            assert wanted is not None
            allowed = [c for ports, cidrs in ranges if ports and ports_include(ports, wanted) for c in cidrs]
            assert set(item.value["cidrs"]) <= set(allowed) and covers_any(item.value["cidrs"], INTERNET_CIDRS)
        for wanted, _ in ranges:
            assert wanted is not None
            reached = [c for ports, cidrs in ranges if ports and ports_include(ports, wanted) for c in cidrs]
            if covers_any(reached, INTERNET_CIDRS):
                assert any(ports and ports_include(ports, wanted) for ports in called_open), (rules, wanted)
    assert combined_seen > 50


def test_a_group_with_more_rules_than_aws_allows_is_not_added_up() -> None:
    def group(count: int) -> Resource:
        halves = [{"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/1"]}] * (count - 1)
        last = {"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["128.0.0.0/1"]}
        return Resource(
            id="g",
            address="aws_security_group.g",
            kind="resource",
            type="aws_security_group",
            name="g",
            source="terraform",
            location=Location(file="main.tf"),
            attributes={"ingress": [*halves, last]},
        )

    for count, expected in ((MAX_RULES_ADDED_UP, 1), (MAX_RULES_ADDED_UP + 1, 0)):
        resource = group(count)
        assert len(ResourceGraph([resource]).combined_ingress(resource)) == expected
