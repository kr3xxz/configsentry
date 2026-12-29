"""What blocks public access to an S3 bucket: the block of the bucket itself and that of the account.

Amazon S3 applies both. A flag works for a bucket when either of them sets it.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from configsentry.graph import ResourceGraph
from configsentry.models import Resource, Unknown

__all__ = ["ACCOUNT_BLOCK", "BUCKET_BLOCK", "FLAGS", "PublicAccessBlock", "is_on", "public_access_block"]

BUCKET_BLOCK, ACCOUNT_BLOCK = "aws_s3_bucket_public_access_block", "aws_s3_account_public_access_block"
FLAGS = ("block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets")

Sources = list[tuple[Resource, bool]]  # a block, and whether it is certain that it is meant for the bucket


@dataclass(frozen=True)
class PublicAccessBlock:
    """The four flags as they work for one bucket."""

    flags: dict[str, bool | None]  # None: not known
    block: Resource | None = None  # the block of the bucket itself
    doubtful: Resource | None = None  # one that decides a flag which is not known
    by_account: frozenset[str] = frozenset()  # the flags that only the block of the account sets

    @property
    def off(self) -> list[str]:
        return [flag for flag, state in self.flags.items() if state is False]

    @property
    def undecided(self) -> list[str]:
        return [flag for flag, state in self.flags.items() if state is None]

    def by(self, flag: str) -> str:
        """What sets a flag, for a sentence."""
        if self.block is None or flag in self.by_account:
            return "the account-level public access block"
        return self.block.address


def is_on(value: Any) -> bool | None:
    """Whether a flag is set; None when the files do not tell."""
    if isinstance(value, Unknown):
        answers = {is_on(option) for option in value.options or ()}
        return answers.pop() if len(answers) == 1 else None
    return value is True or (isinstance(value, str) and value.strip().lower() in {"true", "1"})


def _combined(block: Resource | None, sources: Sources) -> PublicAccessBlock:
    flags: dict[str, bool | None] = {}
    by_account: set[str] = set()
    doubtful: Resource | None = None
    for flag in FLAGS:
        states = [(is_on(source.attributes.get(flag)), certain, source) for source, certain in sources]
        setting = [source for state, certain, source in states if state is True and certain]
        if setting:
            flags[flag] = True
            if block not in setting:
                by_account.add(flag)
            continue
        open_ones = [source for state, _, source in states if state is not False]
        flags[flag] = None if open_ones else False
        doubtful = doubtful or next(iter(open_ones), None)
    return PublicAccessBlock(flags, block, doubtful, frozenset(by_account))


def public_access_block(bucket: Resource, graph: ResourceGraph) -> PublicAccessBlock:
    """The flags that work for a bucket. When several blocks name it, the most complete one counts."""
    account: Sources = [
        (block, block.provider == bucket.provider) for block in graph.of_type(ACCOUNT_BLOCK, root=bucket.root)
    ]
    own = graph.referrers(bucket.id, types=[BUCKET_BLOCK], via=["bucket"])
    if not own:
        perhaps = [(block, False) for block in graph.undecided_referrers(bucket, [BUCKET_BLOCK], ["bucket"])]
        return _combined(None, perhaps + account)
    return min(
        (_combined(block, [(block, True), *account]) for block in own),
        key=lambda found: (len(found.off), len(found.undecided)),
    )
