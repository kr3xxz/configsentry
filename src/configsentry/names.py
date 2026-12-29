"""What a resource belongs to when it repeats the name of the other one instead of referring to it.

`aws_s3_bucket_versioning` and the other settings of a bucket are resources of their own. Most of them
say `bucket = aws_s3_bucket.logs.id`. Others repeat the name, and the name may be a text, a variable,
or a text with a variable in it: two values from the same place are the same name, whatever it is.
Roles, functions and classic load balancers are named in the same way.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

from configsentry.models import Resource, Unknown

__all__ = ["BUCKET", "MODULE_OUTPUT", "BucketNames", "named_links", "values_at"]

BUCKET = "aws_s3_bucket"
MODULE_OUTPUT = "output of "  # begins the origin of a value that comes from a module outside the files
MAX_COMPARED = 1_000_000  # pairs of names in one scan; what is left then counts as "cannot tell"
_MAX_OPTIONS = 200
_MAX_STEPS = 5  # from a setting to a data source, or to another setting, that names the bucket
_NAMES = ("bucket", "target_bucket", "logging.target_bucket")

# The type and the attribute that hold a name -> the type that is named and the attribute with its name
_BY_NAME: dict[tuple[str, str], tuple[str, str]] = {
    ("aws_autoscaling_attachment", "autoscaling_group_name"): ("aws_autoscaling_group", "name"),
    ("aws_autoscaling_attachment", "elb"): ("aws_elb", "name"),
    ("aws_autoscaling_group", "load_balancers"): ("aws_elb", "name"),
    ("aws_autoscaling_traffic_source_attachment", "autoscaling_group_name"): ("aws_autoscaling_group", "name"),
    ("aws_ecs_service", "load_balancer.elb_name"): ("aws_elb", "name"),
    ("aws_elb_attachment", "elb"): ("aws_elb", "name"),
    ("aws_iam_instance_profile", "role"): ("aws_iam_role", "name"),
    ("aws_instance", "iam_instance_profile"): ("aws_iam_instance_profile", "name"),
    ("aws_instance", "launch_template.name"): ("aws_launch_template", "name"),
    ("aws_instance", "security_groups"): ("aws_security_group", "name"),
    ("aws_lambda_function_url", "function_name"): ("aws_lambda_function", "function_name"),
    ("aws_launch_template", "iam_instance_profile.name"): ("aws_iam_instance_profile", "name"),
    ("aws_launch_template", "security_group_names"): ("aws_security_group", "name"),
    ("aws_rds_cluster_instance", "cluster_identifier"): ("aws_rds_cluster", "cluster_identifier"),
    ("aws_redshift_cluster", "cluster_subnet_group_name"): ("aws_redshift_subnet_group", "name"),
    **{
        (type_name, "db_subnet_group_name"): ("aws_db_subnet_group", "name")
        for type_name in ("aws_db_instance", "aws_rds_cluster", "aws_rds_cluster_instance")
    },
    **{
        (f"aws_iam_{kind}_{setting}", f"{kind}{suffix}"): (f"aws_iam_{kind}", "name")
        for kind in ("group", "role", "user")
        for setting, suffix in (
            ("policy", ""),
            ("policy_attachment", ""),
            ("policy_attachments_exclusive", "_name"),
        )
    },
    **{("aws_iam_policy_attachment", f"{kind}s"): (f"aws_iam_{kind}", "name") for kind in ("group", "role", "user")},
}


def values_at(value: Any, path: str, prefix: str = "") -> Iterator[tuple[str, Any]]:
    """The values that are set at a path like `launch_template.id`, in every element of a list."""
    if isinstance(value, list):
        for index, item in enumerate(value):
            yield from values_at(item, path, f"{prefix}[{index}]")
    elif isinstance(value, dict) and path:
        name, _, rest = path.partition(".")
        if name in value:
            yield from values_at(value[name], rest, f"{prefix}.{name}" if prefix else name)
    elif value is not None and value != "" and (not path or isinstance(value, Unknown)):
        yield prefix, value


def _options(value: Any) -> list[Any]:
    """Every value a name can have."""
    if not isinstance(value, Unknown) or value.options is None:
        return [value]
    found: list[Any] = []
    for option in value.options:
        found.extend(_options(option))
        if len(found) > _MAX_OPTIONS:
            return [value.but(options=None, parts=None)]
    return found


def _key(name: Any) -> tuple[str, str] | None:
    """Two names with the same key are the same name."""
    if isinstance(name, str) and name:
        return "text", name
    return ("origin", name.origin) if isinstance(name, Unknown) and name.origin is not None else None


def _keys(value: Any) -> set[tuple[str, str]]:
    return {key for name in (value, *_options(value)) if (key := _key(name)) is not None}


def _fixed_ends(name: Unknown) -> tuple[str, str]:
    if not name.parts:
        return "", ""
    return name.parts[0] or "", name.parts[-1] or ""


def _as_name(value: Any) -> Any:
    """A name as Terraform takes it: a number or a truth value becomes text; a list or a map is
    refused (no name at all), so nothing can have it."""
    if isinstance(value, bool):
        return str(value).lower()
    if isinstance(value, int | float):
        return str(value)
    return value if isinstance(value, str | Unknown) else None


def _cannot_be(name: Any, other: Any) -> bool:
    """Whether the name of a bucket and the name in a setting are certainly not the same."""
    name, other = _as_name(name), _as_name(other)
    if not name or not other:  # AWS makes up the name of the bucket, or the setting names none
        return True
    if isinstance(other, Unknown) and (other.origin or "").startswith(MODULE_OUTPUT):
        return _key(name) != _key(other)  # the name of a bucket that the module makes
    if isinstance(name, Unknown) and isinstance(other, Unknown):
        (start, end), (begin, finish) = _fixed_ends(name), _fixed_ends(other)
        return not (
            (start.startswith(begin) or begin.startswith(start)) and (end.endswith(finish) or finish.endswith(end))
        )
    if isinstance(name, Unknown):
        return not (isinstance(other, str) and name.could_equal(other))
    return not other.could_equal(name) if isinstance(other, Unknown) else name != other


def _same(name: Any, other: Any) -> bool | None:
    """Whether a setting that names `other` belongs to the bucket called `name`; None: nobody can tell."""
    if _key(name) is not None and _key(name) == _key(other):
        return True
    mine, theirs = _options(name), _options(other)
    if not isinstance(other, Unknown) or other.every:  # the setting is there for every name it can have
        known = {_key(option) for option in theirs} - {None}
        if all(_key(option) in known for option in mine):
            return True
    # Each instance of a bucket is a bucket: one without the setting is enough.
    without = (all(_cannot_be(option, item) for item in theirs) for option in mine)
    ruled_out = any(without) if isinstance(name, Unknown) and name.every else all(without)
    return False if ruled_out else None


def named_links(by_type: dict[str, list[Resource]]) -> Iterator[tuple[str, str, str]]:
    """`(resource, the one it names, attribute)` for the resources that name another one of their root."""
    names: dict[tuple[str, str], dict[tuple[str, tuple[str, str]], list[Resource]]] = {}
    for (type_name, path), (target_type, attribute) in _BY_NAME.items():
        members, targets = by_type.get(type_name), by_type.get(target_type)
        if not members or not targets:
            continue
        if (target_type, attribute) not in names:
            known = names[target_type, attribute] = {}
            for target in targets:
                key = _key(target.attributes.get(attribute))
                if key is not None:
                    known.setdefault((target.root, key), []).append(target)
        for member in members:
            for _, value in values_at(member.attributes, path):
                key = _key(value)
                if key is not None:
                    found = names[target_type, attribute].get((member.root, key), [])
                    yield from ((member.id, target.id, path) for target in found)


class BucketNames:
    """The names of the buckets of a scan, and of the resources that belong to a bucket."""

    def __init__(self, by_type: dict[str, list[Resource]], by_id: dict[str, Resource]) -> None:
        self._by_type = by_type
        self._by_id = by_id
        self._compared = 0
        self._buckets: dict[tuple[str, tuple[str, str]], list[Resource]] = {}
        for bucket in by_type.get(BUCKET, []):
            for key in _keys(self._name(bucket)):
                self._buckets.setdefault((bucket.root, key), []).append(bucket)

    @staticmethod
    def _name(bucket: Resource) -> Any:
        name = bucket.attributes.get("bucket")
        return None if name == "" else name

    def _meant(self, resource: Resource, value: Any) -> Any:
        """The name behind a value: a data source and another setting of a bucket name it themselves."""
        for _ in range(_MAX_STEPS):
            if not isinstance(value, Unknown) or value.ref is None or value.parts is not None:
                break
            source = self._by_id.get(value.ref)
            if source is None or source.root != resource.root:
                break
            if source.type != f"data.{BUCKET}" and not source.type.startswith(f"{BUCKET}_"):
                break
            value = source.attributes.get("bucket")
        return value

    def links(self) -> Iterator[tuple[str, str, str]]:
        """`(setting, bucket, attribute)` for every setting that names a bucket of the files."""
        for type_name, members in self._by_type.items():
            if not type_name.startswith(BUCKET) or BUCKET not in self._by_type:
                continue
            for member in members:
                for path in _NAMES:
                    if path == "bucket" and type_name == BUCKET:
                        continue
                    for _, value in values_at(member.attributes, path):
                        yield from ((member.id, bucket.id, path) for bucket in self._named(member, value))

    def _named(self, member: Resource, value: Any) -> list[Resource]:
        value = self._meant(member, value)
        if isinstance(value, Unknown) and value.ref is not None and value.parts is None:
            bucket = self._by_id.get(value.ref)
            if bucket is not None and bucket.type == BUCKET and bucket.id != member.id:
                return [bucket]
        found = {b.id: b for key in _keys(value) for b in self._buckets.get((member.root, key), [])}
        return [b for b in found.values() if b.id != member.id and _same(self._name(b), value)]

    def undecided(self, bucket: Resource, member: Resource, value: Any) -> bool:
        """Whether nobody can tell if this value of another resource is the name of the bucket."""
        self._compared += 1
        return self._compared > MAX_COMPARED or _same(self._name(bucket), self._meant(member, value)) is None
