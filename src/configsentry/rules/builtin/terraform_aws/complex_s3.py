"""S3 rules that need to look at more than one resource."""

from __future__ import annotations

from collections.abc import Iterable

from configsentry.models import Match, Resource, Severity
from configsentry.public_access import BUCKET_BLOCK, public_access_block
from configsentry.rules.base import RuleContext, python_rule
from configsentry.rules.dsl import render_value


def _place(block: Resource) -> str:
    return f"{block.address} ({block.location.file}:{block.location.start_line})"


@python_rule(
    id="CS-AWS-003",
    title="S3 bucket has no complete public access block",
    severity=Severity.MEDIUM,
    category="Network Exposure",
    source="terraform",
    resource_types=["aws_s3_bucket"],
    description="""
        At least one of the four flags is not set for the bucket: neither by an
        aws_s3_bucket_public_access_block that points at it nor by an
        aws_s3_account_public_access_block in the same Terraform root. Amazon S3 applies both.
    """,
    rationale="""
        The public access block is the guard rail that keeps a bucket private even when someone
        later adds a public ACL or a public bucket policy. Without all four flags, one careless
        change is enough to expose the data.
    """,
    remediation="""
        Add an aws_s3_bucket_public_access_block for the bucket with all four flags set to true,
        or manage aws_s3_account_public_access_block for the whole account.
    """,
    fix_snippet="""
resource "aws_s3_bucket_public_access_block" "example" {
  bucket                  = aws_s3_bucket.example.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
""",
    references=[
        "CIS AWS Foundations Benchmark: Storage - S3 buckets are configured with Block Public Access",
        "Amazon S3 User Guide: Blocking public access to your Amazon S3 storage",
    ],
)
def has_public_access_block(resource: Resource, ctx: RuleContext) -> Iterable[Match]:
    found = public_access_block(resource, ctx.graph)
    off, undecided = found.off, found.undecided
    if off and found.block is None:
        evidence = "no public access block resource points at this bucket"
        if undecided and found.doubtful is not None:
            evidence += f"; {_place(found.doubtful)} may be meant for it, and leaves {', '.join(off)} off"
        yield Match(message=f"{resource.address} has no {BUCKET_BLOCK}", evidence=evidence, key="missing")
    elif off and found.block is not None:
        attributes = found.block.attributes
        shown = ", ".join(f"{flag} = {render_value(attributes.get(flag), ctx=ctx)}" for flag in off)
        yield Match(
            message=f"{resource.address}: public access block {found.block.address} leaves {', '.join(off)} off",
            evidence=f"{_place(found.block)}: {shown}",
            key="incomplete:" + ",".join(off),
        )
    elif undecided and found.doubtful is not None:
        flags = ", ".join(undecided)
        yield Match(
            status="unknown",
            message=f"{resource.address}: whether public access is blocked is not known statically ({flags})",
            evidence=f"{_place(found.doubtful)} decides {flags}",
            key="unknown:" + ",".join(undecided),
        )


RULES = [has_public_access_block]
