"""Normalised views that rules iterate over with `for_each: "@name"`.

A selector hides shape differences between resource types so that one declarative condition can
cover all of them: three kinds of security-group rule, a pod spec inside eight workload kinds,
and policy documents written as JSON text, `jsonencode(...)` or `aws_iam_policy_document`.
"""

from __future__ import annotations

import posixpath
import re
from typing import Any

from configsentry.cidr import parse_network
from configsentry.models import Resource, Unknown, contains_unknown, is_unknown
from configsentry.rules.items import Item, Selector, digest, first_four
from configsentry.rules.policies import policy_statements

__all__ = [
    "POD_SPEC_PATHS",
    "SELECTORS",
    "SELECTOR_USE",
    "TYPE_ALIASES",
    "Item",
    "combine_rules",
    "known_cidrs",
    "pod_spec",
    "port_label",
    "port_range",
    "ports_include",
    "security_group_rules",
]

WORKLOAD_KINDS = (
    "Pod",
    "Deployment",
    "StatefulSet",
    "DaemonSet",
    "ReplicaSet",
    "ReplicationController",
    "Job",
    "CronJob",
)
LONG_RUNNING_KINDS = ("Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "ReplicationController")
POD_SPEC_PATHS = {
    "Pod": "spec",
    "Deployment": "spec.template.spec",
    "StatefulSet": "spec.template.spec",
    "DaemonSet": "spec.template.spec",
    "ReplicaSet": "spec.template.spec",
    "ReplicationController": "spec.template.spec",
    "Job": "spec.template.spec",
    "CronJob": "spec.jobTemplate.spec.template.spec",
}
SECURITY_GROUP_TYPES = (
    "aws_security_group",
    "aws_default_security_group",
    "aws_security_group_rule",
    "aws_vpc_security_group_ingress_rule",
)
TYPE_ALIASES: dict[str, tuple[str, ...]] = {
    "@workloads": WORKLOAD_KINDS,
    "@long_running_workloads": LONG_RUNNING_KINDS,
    "@security_groups": SECURITY_GROUP_TYPES,
}


# --------------------------------------------------------------------------- Kubernetes


def pod_spec(resource: Resource) -> tuple[dict[str, Any], str] | None:
    """The pod spec of a workload and its attribute path, or None for other kinds."""
    path = POD_SPEC_PATHS.get(resource.type)
    if path is None:
        return None
    current: Any = resource.attributes
    for part in path.split("."):
        if not isinstance(current, dict):
            return None
        current = current.get(part)
    return (current, path) if isinstance(current, dict) else None


def _pod_spec(resource: Resource, ctx: Any, args: tuple[str, ...]) -> list[Item]:
    found = pod_spec(resource)
    if found is None:
        return []
    return [Item(value=found[0], path=found[1], key="pod", label="pod spec")]


_INHERITED_SECURITY_FIELDS = ("runAsNonRoot", "runAsUser", "runAsGroup", "seccompProfile")
_CONTAINER_FIELDS = (
    ("containers", "container"),
    ("initContainers", "init container"),
    ("ephemeralContainers", "ephemeral container"),
)


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


_SECCOMP_ANNOTATION = "seccomp.security.alpha.kubernetes.io/pod"


def _legacy_seccomp(resource: Resource, spec_path: str) -> tuple[str, str] | None:
    """Seccomp profile type from the pre-1.19 pod annotation, with the annotation's path."""
    metadata_path = spec_path[: -len("spec")] + "metadata"
    current: Any = resource.attributes
    for part in metadata_path.split("."):
        current = current.get(part) if isinstance(current, dict) else None
    annotations = current.get("annotations") if isinstance(current, dict) else None
    value = annotations.get(_SECCOMP_ANNOTATION) if isinstance(annotations, dict) else None
    if not isinstance(value, str):
        return None
    path = f'{metadata_path}.annotations["{_SECCOMP_ANNOTATION}"]'
    if value in {"runtime/default", "docker/default"}:
        return "RuntimeDefault", path
    if value.startswith("localhost/"):
        return "Localhost", path
    return "Unconfined", path


_TRUE_WORDS = frozenset({"true", "yes", "on", "y"})  # YAML 1.1, which Kubernetes reads
_OS_LABELS = ("kubernetes.io/os", "beta.kubernetes.io/os")


def _is_true(value: Any) -> bool:
    return value is True or (isinstance(value, str) and value.strip().lower() in _TRUE_WORDS)


def _pod_os(spec: dict[str, Any]) -> str:
    """`windows` for a pod that runs on Windows nodes, else an empty text."""
    named = _as_dict(spec.get("os")).get("name")
    selector = _as_dict(spec.get("nodeSelector"))
    chosen = [named, *(selector.get(label) for label in _OS_LABELS)]
    return "windows" if any(isinstance(os, str) and os.strip().lower() == "windows" for os in chosen) else ""


def _kustomized_images(ctx: Any) -> frozenset[str]:
    """Names of images whose tag or digest a kustomization of the scan sets (`images: newTag`)."""
    cache = getattr(ctx, "cache", None)
    if isinstance(cache, dict) and "kustomized_images" in cache:
        found: frozenset[str] = cache["kustomized_images"]
        return found
    names: set[str] = set()
    graph = getattr(ctx, "graph", None)
    for kustomization in graph.of_type("Kustomization") if graph is not None else ():
        entries = kustomization.attributes.get("images")
        for entry in entries if isinstance(entries, list) else []:
            entry = _as_dict(entry)
            if isinstance(entry.get("name"), str) and any(entry.get(key) for key in ("newTag", "digest")):
                names.add(entry["name"].strip())
    found = frozenset(names)
    if isinstance(cache, dict):
        cache["kustomized_images"] = found
    return found


def _image_name(image: Any) -> str:
    """An image reference without tag and digest."""
    name = str(image).strip().split("@", 1)[0]
    return name[: name.rfind(":")] if ":" in name.rsplit("/", 1)[-1] else name


def _limits(spec: dict[str, Any]) -> dict[str, Any]:
    return _as_dict(_as_dict(spec.get("resources")).get("limits"))


def _containers(resource: Resource, ctx: Any, args: tuple[str, ...]) -> list[Item]:
    """Every container with `effective.*`: the container's own security setting, else the pod's.

    Limits that are set for the whole pod count for each of its containers that sets none itself.
    """
    found = pod_spec(resource)
    if found is None:
        return []
    spec, prefix = found
    pod_context = _as_dict(spec.get("securityContext"))
    pod_os = _pod_os(spec)
    pod_limits = _limits(spec)
    kustomized = _kustomized_images(ctx)
    legacy_seccomp = _legacy_seccomp(resource, prefix)
    wanted = set(args) if args else {name for name, _ in _CONTAINER_FIELDS}
    items: list[Item] = []
    for field_name, kind in _CONTAINER_FIELDS:
        entries = spec.get(field_name)
        if field_name not in wanted or not isinstance(entries, list):
            continue
        for index, container in enumerate(entries):
            if not isinstance(container, dict):
                continue
            path = f"{prefix}.{field_name}[{index}]"
            own = _as_dict(container.get("securityContext"))
            effective: dict[str, Any] = {}
            path_map: dict[str, str] = {}
            for name in _INHERITED_SECURITY_FIELDS:
                if own.get(name) is not None:
                    effective[name] = own[name]
                    path_map[f"effective.{name}"] = f"{path}.securityContext.{name}"
                elif pod_context.get(name) is not None:
                    effective[name] = pod_context[name]
                    path_map[f"effective.{name}"] = f"{prefix}.securityContext.{name}"
            if "seccompProfile" not in effective and legacy_seccomp is not None:
                effective["seccompProfile"] = {"type": legacy_seccomp[0]}
                path_map["effective.seccompProfile"] = legacy_seccomp[1]
            raw_name = container.get("name")
            shown = raw_name if isinstance(raw_name, str) and raw_name else f"#{index}"
            value = {**container, "effective": effective, "container_type": kind, "pod_os": pod_os}
            value["kustomize_tag"] = bool(kustomized) and _image_name(container.get("image")) in kustomized
            own_limits = _limits(container)
            shared = {name: limit for name, limit in pod_limits.items() if name not in own_limits}
            if shared:
                resources = _as_dict(container.get("resources"))
                value["resources"] = {**resources, "limits": {**shared, **own_limits}}
                path_map |= {f"resources.limits.{name}": f"{prefix}.resources.limits.{name}" for name in shared}
            items.append(
                Item(
                    value=value,
                    path=path,
                    key=f"{field_name}/{shown}",
                    label=f"{kind} '{shown}'",
                    path_map=path_map,
                )
            )
    return items


def _host_volumes(resource: Resource, ctx: Any, args: tuple[str, ...]) -> list[Item]:
    """Every hostPath volume of a pod, with how the containers mount it.

    `read_only` is true when at least one container mounts the volume and every mount has
    `readOnly: true`. A volume that nothing mounts, or that one container mounts writable, is not
    read-only.
    """
    found = pod_spec(resource)
    if found is None:
        return []
    spec, prefix = found
    volumes = spec.get("volumes")
    if not isinstance(volumes, list):
        return []
    modes: dict[str, list[bool]] = {}
    for field_name, _ in _CONTAINER_FIELDS:
        containers = spec.get(field_name)
        for container in containers if isinstance(containers, list) else []:
            mounts = container.get("volumeMounts") if isinstance(container, dict) else None
            for mount in mounts if isinstance(mounts, list) else []:
                if isinstance(mount, dict) and isinstance(mount.get("name"), str):
                    modes.setdefault(mount["name"], []).append(_is_true(mount.get("readOnly")))
    items: list[Item] = []
    for index, volume in enumerate(volumes):
        if not isinstance(volume, dict) or not isinstance(volume.get("hostPath"), dict):
            continue
        raw_name = volume.get("name")
        name = raw_name if isinstance(raw_name, str) and raw_name else f"#{index}"
        mounted = modes.get(name, [])
        path = host_path(volume["hostPath"].get("path"))
        items.append(
            Item(
                value={**volume, "read_only": bool(mounted) and all(mounted), "mounted": bool(mounted), "path": path},
                path=f"{prefix}.volumes[{index}]",
                key=f"volume/{name}/{path}",
                label=f"volume '{name}'",
                path_map={"path": f"{prefix}.volumes[{index}].hostPath.path"},
            )
        )
    return items


def host_path(value: Any) -> str:
    """A path of the node as the kernel reads it: `//etc/./` is `/etc`."""
    if not isinstance(value, str):
        return ""
    text = re.sub("/+", "/", value.strip())
    return posixpath.normpath(text) if text.startswith("/") else text


def _rbac_rules(resource: Resource, ctx: Any, args: tuple[str, ...]) -> list[Item]:
    """The rules of a Role or ClusterRole. A rule is known by what it says, not by its place."""
    rules = resource.attributes.get("rules")
    items: list[Item] = []
    for index, rule in enumerate(rules if isinstance(rules, list) else []):
        if isinstance(rule, dict):
            items.append(
                Item(value=rule, path=f"rules[{index}]", key=f"rule/{digest(rule)}", label=f"rule {index + 1}")
            )
    return items


# --------------------------------------------------------------------------- AWS security groups


def _number(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int | float):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value.strip())
        except ValueError:
            return None
    return None


def _protocol(value: Any) -> str:
    """`tcp`, `udp`, ... and `all`, however the protocol is written (`6`, `"TCP"`, `-1`)."""
    number = _number(value)
    text = str(int(number)) if number is not None and number.is_integer() else str(value).strip().lower()
    return {"-1": "all", "6": "tcp", "17": "udp", "1": "icmp", "58": "icmpv6"}.get(text, text)


def _shown(value: Any) -> str:
    """A part of a rule in its key. Why one is not known is worded here and may be worded otherwise."""
    return "?" if is_unknown(value) else str(value)


def _all_ports(protocol: Any, from_port: Any, to_port: Any) -> Any:
    if not is_unknown(protocol) and _protocol(protocol) == "all":
        return True
    low, high = _number(from_port), _number(to_port)
    if is_unknown(protocol):  # with all protocols the ports are left out or 0
        some = low is not None and high is not None and (low, high) not in {(0, 0), (-1, -1)}
        if some and not (low <= 1 and high >= 65535):  # type: ignore[operator]
            return False
        return Unknown(f"protocol is not known statically ({protocol.reason})")
    if is_unknown(from_port) or is_unknown(to_port):
        return Unknown("port range is not known statically")
    return low is not None and high is not None and low <= 1 and high >= 65535


PortRange = tuple[str, float, float]


def port_range(rule: dict[str, Any]) -> PortRange | None:
    """Protocol, first and last port of a normalised rule; None when one is not known."""
    protocol, low, high = rule.get("protocol"), rule.get("from_port"), rule.get("to_port")
    if is_unknown(protocol):
        return None
    if _protocol(protocol) == "all":
        return "all", 0, 65535
    first, last = _number(low), _number(high)
    return None if first is None or last is None else (_protocol(protocol), first, last)


def ports_include(outer: PortRange, inner: PortRange) -> bool:
    """Whether a rule for the outer ports lets in everything a rule for the inner ones does."""
    return outer[0] == "all" or (outer[0] == inner[0] and outer[1] <= inner[1] and inner[2] <= outer[2])


def is_icmp(rule: dict[str, Any]) -> bool:
    """Whether a normalised rule is about ping and the like, and opens no port."""
    protocol = rule.get("protocol")
    return not is_unknown(protocol) and _protocol(protocol) in {"icmp", "icmpv6"}


def port_label(rule: dict[str, Any]) -> str:
    """Protocol and ports of a normalised rule in words: `tcp 22`, `udp 3000-4000`, `all ports`."""
    if rule.get("all_ports") is True:
        return "all ports"
    protocol = str(rule.get("protocol", "tcp")).strip().lower()
    name = {"6": "tcp", "17": "udp"}.get(protocol, protocol)
    low, high = rule.get("from_port"), rule.get("to_port")
    if is_unknown(rule.get("protocol")):
        name = "unknown protocol"
    if is_unknown(low) or is_unknown(high) or low is None or high is None:
        return f"{name}, ports not known"
    return f"{name} {low}" if str(low) == str(high) else f"{name} {low}-{high}"


def _sg_rule(rule: dict[str, Any], base: str, v4: str, v6: str, protocol_name: str) -> Item:
    cidrs: list[Any] = []
    path_map: dict[str, str] = {}
    for attribute in (v4, v6):
        raw = rule.get(attribute)
        if raw is None:
            continue
        attribute_path = f"{base}{attribute}"
        path_map.setdefault("cidrs", attribute_path)
        if isinstance(raw, list):
            for index, value in enumerate(raw):
                path_map[f"cidrs[{len(cidrs)}]"] = f"{attribute_path}[{index}]"
                cidrs.append(value)
        else:
            path_map[f"cidrs[{len(cidrs)}]"] = attribute_path
            cidrs.append(raw)
    names = {"protocol": protocol_name, "from_port": "from_port", "to_port": "to_port"}
    protocol, from_port, to_port = (rule.get(name) for name in names.values())
    path_map.update({name: f"{base}{attribute}" for name, attribute in names.items()})
    decides = next((name for name in ("protocol", "from_port", "to_port") if is_unknown(rule.get(names[name]))), None)
    path_map["all_ports"] = path_map[decides or ("protocol" if _protocol(protocol) == "all" else "from_port")]
    known = sorted(str(c) for c in cidrs if not is_unknown(c))
    value = {
        "cidrs": cidrs,
        "protocol": protocol,
        "from_port": from_port,
        "to_port": to_port,
        "all_ports": _all_ports(protocol, from_port, to_port),
    }
    value["ports"] = port_label(value)
    return Item(
        value=value,
        path=base.rstrip("."),
        key=digest(known, *(_shown(part) for part in (protocol, from_port, to_port))),
        label="inbound rule",
        path_map=path_map,
    )


def security_group_rules(resource: Resource) -> list[Item]:
    """Inbound rules of a security-group resource as `{cidrs, protocol, from_port, to_port, all_ports}`."""
    attributes = resource.attributes
    if resource.type in {"aws_security_group", "aws_default_security_group"}:
        rules = attributes.get("ingress")
        if is_unknown(rules):
            return [Item(value=rules, path="ingress", key="ingress", label="inbound rules")]
        items: list[Item] = []
        for index, rule in enumerate(rules if isinstance(rules, list) else []):
            if isinstance(rule, dict):
                items.append(_sg_rule(rule, f"ingress[{index}].", "cidr_blocks", "ipv6_cidr_blocks", "protocol"))
            elif is_unknown(rule):
                items.append(Item(value=rule, path=f"ingress[{index}]", key=f"ingress-{index}", label="inbound rule"))
        return items
    if resource.type == "aws_security_group_rule":
        direction = attributes.get("type")
        if is_unknown(direction):
            described = [attributes.get(name) for name in ("cidr_blocks", "ipv6_cidr_blocks", "from_port", "to_port")]
            if all(value is None or contains_unknown(value) for value in described):
                return []  # a template: direction, source and ports all come from somewhere else
            return [Item(value=direction, path="type", key="type", label="security group rule")]
        if direction != "ingress":
            return []
        return [_sg_rule(attributes, "", "cidr_blocks", "ipv6_cidr_blocks", "protocol")]
    if resource.type == "aws_vpc_security_group_ingress_rule":
        return [_sg_rule(attributes, "", "cidr_ipv4", "cidr_ipv6", "ip_protocol")]
    return []


def known_cidrs(rule: Item) -> list[str]:
    """The address ranges of a normalised inbound rule that are written in the files."""
    cidrs = rule.value["cidrs"] if isinstance(rule.value, dict) else []
    return [cidr for cidr in cidrs if parse_network(cidr) is not None]


def combine_rules(parts: list[tuple[str, Item]], elsewhere: list[str]) -> Item:
    """One inbound rule that stands for several, each given with the name to show for it.

    The first part decides where a finding points and which ports it is about. `elsewhere` are the
    other resources that take part; the message names them.
    """
    first = parts[0][1]
    cidrs = [cidr for _, item in parts for cidr in known_cidrs(item)]
    value = {**first.value, "cidrs": cidrs}
    admitted = [f"{name} admits {first_four(known_cidrs(item))}" for name, item in parts]
    return Item(
        value=value,
        path=first.path,
        key=digest(sorted(cidrs), *(_shown(value[name]) for name in ("protocol", "from_port", "to_port"))),
        label=first.label,
        path_map={name: path for name, path in first.path_map.items() if not name.startswith("cidrs[")},
        evidence=first_four(admitted, "; "),
        note=f" together with {first_four(elsewhere)}" if elsewhere else "",
    )


def _sg_ingress(resource: Resource, ctx: Any, args: tuple[str, ...]) -> list[Item]:
    return security_group_rules(resource)


def _effective_sg_ingress(resource: Resource, ctx: Any, args: tuple[str, ...]) -> list[Item]:
    """The inbound rules, and what rules of one group admit only together (see `ResourceGraph`)."""
    return [*security_group_rules(resource), *ctx.graph.combined_ingress(resource)]


# --------------------------------------------------------------------------- policies


def _policy_statements(resource: Resource, ctx: Any, args: tuple[str, ...]) -> list[Item]:
    return policy_statements(resource, ctx, args, follow_documents=False)


def _resolved_policy_statements(resource: Resource, ctx: Any, args: tuple[str, ...]) -> list[Item]:
    return policy_statements(resource, ctx, args, follow_documents=True)


SELECTORS: dict[str, Selector] = {
    "containers": _containers,
    "host_volumes": _host_volumes,
    "pod_spec": _pod_spec,
    "rbac_rules": _rbac_rules,
    "sg_ingress": _sg_ingress,
    "effective_sg_ingress": _effective_sg_ingress,
    "policy_statements": _policy_statements,
    "resolved_policy_statements": _resolved_policy_statements,
}

# The kind of rule each selector is made for, and the arguments it knows (None: any attribute path).
SELECTOR_USE: dict[str, tuple[str, tuple[str, ...] | None]] = {
    "containers": ("kubernetes", tuple(name for name, _ in _CONTAINER_FIELDS)),
    "host_volumes": ("kubernetes", ()),
    "pod_spec": ("kubernetes", ()),
    "rbac_rules": ("kubernetes", ()),
    "sg_ingress": ("terraform", ()),
    "effective_sg_ingress": ("terraform", ()),
    "policy_statements": ("terraform", None),
    "resolved_policy_statements": ("terraform", None),
}
