"""Do address ranges, taken together, cover the whole internet?"""

from __future__ import annotations

import ipaddress
import random

import pytest

from configsentry.cidr import INTERNET_CIDRS, cover, covered, covers_any, parse_network


@pytest.mark.parametrize(
    ("ranges", "expected"),
    [
        (["0.0.0.0/0"], True),
        (["::/0"], True),
        ([" 0.0.0.0/0 "], True),
        (["0.0.0.0/1", "128.0.0.0/1"], True),
        (["128.0.0.0/1", "0.0.0.0/1"], True),
        (["::/1", "8000::/1"], True),
        (["0.0.0.0/1", "64.0.0.0/2", "128.0.0.0/1"], True),  # overlapping
        (["10.0.0.5/1", "128.0.0.0/1"], True),  # host bits set
        ([], False),
        (["0.0.0.0/1"], False),
        (["128.0.0.0/1"], False),
        (["0.0.0.0/2", "128.0.0.0/1"], False),  # a gap in the middle
        (["0.0.0.0/1", "8000::/1"], False),  # half of each family
        (["0.0.0.0/1", "128.0.0.0/2", "192.0.0.0/3", "224.0.0.0/4"], False),  # the last sixteenth is missing
        (["0.0.0.0/1", "not a range", None, 5, {"a": 1}, "128.0.0.0/33"], False),
    ],
)
def test_covers_the_internet(ranges: list[object], expected: bool) -> None:
    assert covers_any(ranges, INTERNET_CIDRS) is expected


def test_cover_names_the_fewest_ranges_it_takes() -> None:
    everything = ipaddress.ip_network("0.0.0.0/0")

    def needed(*texts: str) -> list[int]:
        return cover([ipaddress.ip_network(text) for text in texts], everything)

    assert needed("0.0.0.0/1", "128.0.0.0/1") == [0, 1]
    assert needed("10.0.0.0/8", "0.0.0.0/1", "0.0.0.0/2", "128.0.0.0/1", "128.0.0.0/1") == [1, 3]
    assert needed("0.0.0.0/1", "128.0.0.0/1", "0.0.0.0/0") == [2]
    assert needed("0.0.0.0/1", "::/0") == []


def test_only_the_target_that_was_asked_for_counts() -> None:
    assert covers_any(["::/0"], ["0.0.0.0/0"]) is False
    assert covers_any(["10.0.0.0/9", "10.128.0.0/9"], ["10.0.0.0/8"]) is True
    assert covers_any(["10.0.0.0/9", "11.0.0.0/8"], ["10.0.0.0/8"]) is False


def test_one_address_missing_is_not_the_internet() -> None:
    everything = ipaddress.ip_network("0.0.0.0/0")
    almost = [str(n) for n in everything.address_exclude(ipaddress.ip_network("203.0.113.7/32"))]  # type: ignore[arg-type]
    random.Random(7).shuffle(almost)  # noqa: S311 - an order, not a secret
    assert len(almost) == 32
    assert covers_any(almost, INTERNET_CIDRS) is False
    assert covers_any([*almost, "203.0.113.7/32"], INTERNET_CIDRS) is True


def test_agrees_with_the_standard_library_on_random_lists() -> None:
    """The same answer as merging the ranges with `ipaddress.collapse_addresses`."""
    source = random.Random(20261221)  # noqa: S311 - test data, not a secret
    seen = {True: 0, False: 0}
    for _ in range(600):
        pieces = [ipaddress.ip_network("0.0.0.0/0")]
        while len(pieces) < 9:
            pieces.extend(pieces.pop(source.randrange(len(pieces))).subnets())
        for _ in range(source.choice((0, 0, 1))):
            pieces.pop(source.randrange(len(pieces)))
        source.shuffle(pieces)
        expected = list(ipaddress.collapse_addresses(pieces)) == [ipaddress.ip_network("0.0.0.0/0")]
        seen[expected] += 1
        assert covers_any([str(piece) for piece in pieces], INTERNET_CIDRS) is expected
    assert min(seen.values()) > 100, "both answers were tried"


def test_parse_network_accepts_text_only() -> None:
    assert parse_network("10.1.2.3/8") == ipaddress.ip_network("10.0.0.0/8")
    for value in ("", "10.0.0.0/40", "0.0.0.0/00x", None, 0, True, ["10.0.0.0/8"]):
        assert parse_network(value) is None


@pytest.mark.parametrize(
    ("ranges", "target", "expected"),
    [
        ([], "0.0.0.0/0", 0),
        (["0.0.0.0/1"], "0.0.0.0/0", 2**31),
        (["0.0.0.0/1", "0.0.0.0/2", "64.0.0.0/2"], "0.0.0.0/0", 2**31),
        (["10.0.0.0/8", "10.0.0.0/9"], "10.0.0.0/16", 2**16),
        (["10.0.0.0/8", "::/0"], "11.0.0.0/8", 0),
        (["128.0.0.0/1", "0.0.0.0/1"], "0.0.0.0/0", 2**32),
        (["::/1"], "::/0", 2**127),
    ],
)
def test_covered_counts_every_address_once(ranges: list[str], target: str, expected: int) -> None:
    networks = [network for network in map(parse_network, ranges) if network is not None]
    wanted = parse_network(target)
    assert wanted is not None and covered(networks, wanted) == expected
