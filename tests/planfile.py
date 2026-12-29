"""Build Terraform plans in JSON for tests, in the format of `terraform show -json <plan file>`.

`python tests/planfile.py` writes the fixture tests/fixtures/plan/shop/plan.json again.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from configsentry.models import Resource, Unknown

SHOP = Path(__file__).resolve().parent / "fixtures" / "plan" / "shop"


def ref(*names: str) -> dict[str, Any]:
    """An expression that refers to something, with the names as Terraform lists them."""
    return {"references": list(names)}


def const(value: Any) -> dict[str, Any]:
    return {"constant_value": value}


def change(
    address: str,
    after: dict[str, Any] | None,
    unknown: dict[str, Any] | None = None,
    *,
    sensitive: dict[str, Any] | None = None,
    actions: tuple[str, ...] = ("create",),
    before: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """One entry of `resource_changes`."""
    module, _, local = address.rpartition("module.") if "module." in address else ("", "", address)
    if module or address.startswith("module."):
        match = re.match(r'((?:module\.[^.\[]+(?:\["[^"]*"\]|\[\d+\])?\.)+)(.*)', address)
        assert match
        module, local = match.group(1)[:-1], match.group(2)
    mode = "data" if local.startswith("data.") else "managed"
    parsed = re.fullmatch(r'(?:data\.)?([^.]+)\.([^.\[]+)(?:\[(?:"([^"]*)"|(\d+))\])?', local)
    assert parsed, address
    entry: dict[str, Any] = {"address": address}
    if module:
        entry["module_address"] = module
    entry |= {"mode": mode, "type": parsed.group(1), "name": parsed.group(2)}
    if parsed.group(3) is not None:
        entry["index"] = parsed.group(3)
    elif parsed.group(4) is not None:
        entry["index"] = int(parsed.group(4))
    entry["provider_name"] = "registry.terraform.io/hashicorp/aws"
    entry["change"] = {
        "actions": list(actions),
        "before": before,
        "after": after,
        "after_unknown": unknown or {},
        "before_sensitive": False if before is None else {},
        "after_sensitive": sensitive or {},
    }
    return entry


def configured(address: str, expressions: dict[str, Any] | None = None, **extra: Any) -> dict[str, Any]:
    """One entry of `resources` in the configuration part."""
    type_name, name = address.removeprefix("data.").split(".")
    return {
        "address": address,
        "mode": "data" if address.startswith("data.") else "managed",
        "type": type_name,
        "name": name,
        "provider_config_key": "aws",
        "expressions": expressions or {},
        "schema_version": 0,
        **extra,
    }


def _planned_values(changes: list[dict[str, Any]]) -> dict[str, Any]:
    """The same resources once more, nested by module, as Terraform writes them."""
    root: dict[str, Any] = {}
    for entry in changes:
        if entry["change"]["after"] is None:
            continue
        here = root
        path = ""
        for step in re.findall(r'module\.[^.\[]+(?:\["[^"]*"\]|\[\d+\])?', entry.get("module_address", "")):
            path = f"{path}.{step}" if path else step
            children = here.setdefault("child_modules", [])
            found = next((child for child in children if child["address"] == path), None)
            if found is None:
                found = {"address": path}
                children.append(found)
            here = found
        here.setdefault("resources", []).append(
            {
                **{k: entry[k] for k in ("address", "mode", "type", "name", "index", "provider_name") if k in entry},
                "schema_version": 0,
                "values": entry["change"]["after"],
                "sensitive_values": entry["change"]["after_sensitive"],
            }
        )
    return root


def plan(
    changes: list[dict[str, Any]],
    resources: list[dict[str, Any]] | None = None,
    *,
    variables: dict[str, Any] | None = None,
    declared: dict[str, Any] | None = None,
    modules: dict[str, Any] | None = None,
    provider: dict[str, Any] | None = None,
    **extra: Any,
) -> dict[str, Any]:
    """A whole plan. `variables` are the values in use, `declared` the variable blocks."""
    root: dict[str, Any] = {"resources": resources or []}
    if modules:
        root["module_calls"] = modules
    if declared or variables:
        root["variables"] = declared if declared is not None else {name: {} for name in variables or {}}
    document: dict[str, Any] = {"format_version": "1.2", "terraform_version": "1.9.8"}
    if variables:
        document["variables"] = {name: {"value": value} for name, value in variables.items()}
    document |= {
        "planned_values": {"root_module": _planned_values(changes)},
        "resource_changes": changes,
        "configuration": {
            "provider_config": {
                "aws": {"name": "aws", "full_name": "registry.terraform.io/hashicorp/aws", **(provider or {})}
            },
            "root_module": root,
        },
        "timestamp": "2026-12-22T09:00:00Z",
        "applyable": True,
        "complete": True,
        "errored": False,
    }
    return document | extra


def already_read(address: str, values: dict[str, Any], sensitive: dict[str, Any] | None = None) -> dict[str, Any]:
    """`prior_state` with one data source that Terraform read while it made the plan."""
    entry = change(address, values)
    resource = {
        key: entry[key] for key in ("address", "mode", "type", "name", "index", "provider_name") if key in entry
    }
    resource |= {"schema_version": 0, "values": values, "sensitive_values": sensitive or {}}
    module: dict[str, Any] = {"resources": [resource]}
    if "module_address" in entry:
        module = {"child_modules": [{"address": entry["module_address"], **module}]}
    return {"format_version": "1.0", "terraform_version": "1.9.8", "values": {"root_module": module}}


def _split(value: Any) -> tuple[Any, Any, Any]:
    """A parsed value as a plan would hold it: `(after, after_unknown, expression)`."""
    if isinstance(value, Unknown):
        return None, True, ref(*([value.ref + ".id", value.ref] if value.ref else ["var.not_known"]))
    if isinstance(value, dict):
        parts = {key: _split(item) for key, item in value.items()}
        after = {key: part[0] for key, part in parts.items() if part[1] is not True}
        marks = {key: part[1] for key, part in parts.items() if part[1] not in (False, {})}
        return after, marks, {key: part[2] for key, part in parts.items()}
    if isinstance(value, list):
        items = [_split(item) for item in value]
        blocks = bool(value) and all(isinstance(item, dict) for item in value)
        names = [name for item in items if isinstance(item[2], dict) for name in item[2].get("references", [])]
        expression = [item[2] for item in items] if blocks else ref(*names) if names else const(value)
        return [item[0] for item in items], [item[1] for item in items], expression
    return value, False, const(value)


def plan_of(resources: Iterable[Resource]) -> dict[str, Any]:
    """The plan for parsed Terraform resources: it knows what they know, and nothing more.

    Like a real one it lists attributes that nobody set: some null or empty, some known after apply.
    """
    changes = []
    entries = []
    for resource in resources:
        if resource.kind not in {"resource", "data"} or resource.module_path:
            continue
        after, marks, expressions = _split(resource.attributes)
        for path, target in resource.refs:  # a known value that came from another resource still names it
            if marks.get(path) is None and path in after:
                expressions[path] = ref(f"{target}.id", target)
        noise = {"timeouts": None, "tags_all": {}, "description_of_nothing": "", "blocks_of_nothing": []}
        changes.append(change(resource.address, {**noise, **after}, {"arn": True, "id": True, **marks}))
        entries.append(configured(resource.address, expressions))
    return plan(changes, entries)


def ssh(cidrs: list[Any], **more: Any) -> dict[str, Any]:
    """An `ingress` block for port 22 as the provider returns it, with every attribute present."""
    return {
        "cidr_blocks": cidrs,
        "description": "",
        "from_port": 22,
        "ipv6_cidr_blocks": [],
        "prefix_list_ids": [],
        "protocol": "tcp",
        "security_groups": [],
        "self": False,
        "to_port": 22,
        **more,
    }


def ssh_config(cidrs: dict[str, Any]) -> list[dict[str, Any]]:
    return [{"cidr_blocks": cidrs, "from_port": const(22), "protocol": const("tcp"), "to_port": const(22)}]


def shop() -> dict[str, Any]:
    group_unknown = {"arn": True, "egress": True, "id": True, "owner_id": True, "vpc_id": True, "tags_all": True}
    instance_unknown = {
        "arn": True,
        "ebs_block_device": True,
        "id": True,
        "kms_key_id": True,
        "metadata_options": [{"http_endpoint": True, "instance_metadata_tags": True}],
        "root_block_device": True,
        "vpc_security_group_ids": True,
    }
    bucket_unknown = {
        "acl": True,
        "arn": True,
        "id": True,
        "logging": [],
        "policy": True,
        "server_side_encryption_configuration": True,
        "versioning": True,
    }
    changes = [
        change(
            "aws_db_instance.main",
            {
                "allocated_storage": 20,
                "deletion_protection": None,
                "engine": "postgres",
                "identifier": "shop",
                "instance_class": "db.t3.micro",
                "password": "Zk7-Winter-Falcon-91",
                "publicly_accessible": False,
                "storage_encrypted": False,
                "username": "shop",
            },
            {"arn": True, "endpoint": True, "id": True, "kms_key_id": True},
            sensitive={"password": True},
        ),
        *(
            change(
                f"aws_instance.worker[{index}]",
                {
                    "ami": "ami-0123456789abcdef0",
                    "associate_public_ip_address": True,
                    "instance_type": "t3.micro",
                    "metadata_options": [{"http_tokens": "optional"}],
                    "user_data": None,
                },
                instance_unknown,
            )
            for index in range(2)
        ),
        *(
            change(
                f'aws_s3_bucket.data["{name}"]',
                {"bucket": f"shop-{name}", "force_destroy": False, "tags": None},
                bucket_unknown,
            )
            for name in ("exports", "logs")
        ),
        change("aws_s3_bucket.site", {"bucket": "shop-site", "force_destroy": False, "tags": None}, bucket_unknown),
        change("aws_s3_bucket_policy.site", {}, {"bucket": True, "id": True, "policy": True}),
        *(
            change(
                f'aws_s3_bucket_public_access_block.data["{name}"]',
                {
                    "block_public_acls": blocked,
                    "block_public_policy": blocked,
                    "ignore_public_acls": blocked,
                    "restrict_public_buckets": blocked,
                },
                {"bucket": True, "id": True},
            )
            for name, blocked in (("exports", False), ("logs", True))
        ),
        change(
            "aws_security_group.admin",
            {
                "description": "Managed by Terraform",
                "ingress": [ssh(["0.0.0.0/0"])],
                "name": "admin",
            },
            group_unknown,
        ),
        change(
            "aws_security_group.office",
            {
                "description": "Managed by Terraform",
                "ingress": [ssh(["203.0.113.0/24"])],
                "name": "office",
            },
            group_unknown,
        ),
        change(
            "module.network.aws_security_group.clients",
            {
                "description": "Managed by Terraform",
                "ingress": [ssh(["0.0.0.0/0"])],
                "name": "clients",
            },
            group_unknown,
        ),
        change(
            "module.queue.aws_sqs_queue.orders",
            {"name": "orders", "sqs_managed_sse_enabled": False},
            {"arn": True, "id": True, "url": True},
        ),
    ]
    each = ref("each.value")
    resources = [
        configured(
            "aws_db_instance.main",
            {
                "allocated_storage": const(20),
                "engine": const("postgres"),
                "identifier": const("shop"),
                "instance_class": const("db.t3.micro"),
                "password": ref("var.db_password"),
                "storage_encrypted": ref("var.encrypt_database"),
                "username": const("shop"),
            },
        ),
        *(
            configured(
                f"aws_instance.{name}",
                {
                    "ami": const("ami-0123456789abcdef0"),
                    "associate_public_ip_address": const(True),
                    "instance_type": const("t3.micro"),
                    **({"metadata_options": [{"http_tokens": ref("var.imds_tokens")}]} if name == "worker" else {}),
                    "vpc_security_group_ids": ref("aws_security_group.admin.id", "aws_security_group.admin"),
                },
                count_expression=ref(count),
            )
            for name, count in (("spare", "var.spare_workers"), ("worker", "var.workers"))
        ),
        configured("aws_s3_bucket.data", {"bucket": ref("each.key")}, for_each_expression=ref("var.buckets")),
        configured("aws_s3_bucket.site", {"bucket": const("shop-site")}),
        configured(
            "aws_s3_bucket_policy.site",
            {
                "bucket": ref("aws_s3_bucket.site.id", "aws_s3_bucket.site"),
                "policy": ref("aws_s3_bucket.site.arn", "aws_s3_bucket.site"),
            },
        ),
        configured(
            "aws_s3_bucket_public_access_block.data",
            {
                "block_public_acls": each,
                "block_public_policy": each,
                "bucket": ref("aws_s3_bucket.data", "each.key"),
                "ignore_public_acls": each,
                "restrict_public_buckets": each,
            },
            for_each_expression=ref("var.buckets"),
        ),
        configured(
            "aws_security_group.admin",
            {
                "ingress": ssh_config(ref("var.admin_cidr")),
                "name": const("admin"),
            },
        ),
        configured(
            "aws_security_group.office",
            {
                "ingress": ssh_config(ref("var.office_cidr")),
                "name": const("office"),
            },
        ),
    ]
    return plan(
        changes,
        resources,
        variables={
            "admin_cidr": "0.0.0.0/0",
            "buckets": {"exports": False, "logs": True},
            "db_password": "Zk7-Winter-Falcon-91",
            "encrypt_database": False,
            "imds_tokens": "optional",
            "office_cidr": "203.0.113.0/24",
            "spare_workers": 0,
            "workers": 2,
        },
        declared={
            "admin_cidr": {},
            "buckets": {"description": "Bucket name to whether public access is blocked."},
            "db_password": {"sensitive": True},
            "encrypt_database": {},
            "imds_tokens": {},
            "office_cidr": {},
            "spare_workers": {},
            "workers": {},
        },
        modules={
            "network": {
                "source": "example/network/aws",
                "expressions": {"client_cidr": ref("var.admin_cidr")},
                "module": {
                    "resources": [
                        configured(
                            "aws_security_group.clients",
                            {
                                "ingress": ssh_config(ref("var.client_cidr")),
                                "name": const("clients"),
                            },
                        )
                    ],
                    "variables": {"client_cidr": {}},
                },
                "version_constraint": "1.4.0",
            },
            "queue": {
                "source": "./modules/queue",
                "expressions": {"encrypted": const(False)},
                "module": {
                    "resources": [
                        configured(
                            "aws_sqs_queue.orders",
                            {
                                "name": const("orders"),
                                "sqs_managed_sse_enabled": ref("var.encrypted"),
                            },
                        )
                    ],
                    "variables": {"encrypted": {}},
                },
            },
        },
    )


if __name__ == "__main__":
    (SHOP / "plan.json").write_text(json.dumps(shop(), indent=1) + "\n", encoding="utf-8", newline="\n")
