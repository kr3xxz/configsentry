"""What Kubernetes objects mean for each other: who a pod runs as, and who reaches it.

Objects find each other by namespace and name or by labels. A repository often holds one folder for
each environment, with the same names in all of them. Those are different clusters, so when several
objects of one kind have the same name, the one that stands nearest is meant.
"""

from __future__ import annotations

import ipaddress
import math
from collections.abc import Iterable, Iterator
from typing import Any

from configsentry.graph import ResourceGraph
from configsentry.models import Resource
from configsentry.rules.dsl import as_bool
from configsentry.rules.selectors import POD_SPEC_PATHS, pod_spec

__all__ = ["Cluster", "external_addresses", "inside_by"]

Account = tuple[str, str]  # namespace and name

_POD_NAME = "statefulset.kubernetes.io/pod-name"
_ALL_ACCOUNTS = ("system:serviceaccounts", "system:authenticated")
_BINDINGS = ("ClusterRoleBinding", "RoleBinding")
# Annotations that put an Ingress on a load balancer inside the network
_INSIDE = (
    ("alb.ingress.kubernetes.io/scheme", "internal"),
    ("kubernetes.io/ingress.class", "gce-internal"),
    ("appgw.ingress.kubernetes.io/use-private-ip", "true"),
)
_NOT_PUBLIC = tuple(
    ipaddress.ip_network(text)
    for text in (
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
    )
)


def _dicts(value: Any) -> list[dict[str, Any]]:
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _spec(resource: Resource) -> dict[str, Any]:
    return _dict(resource.attributes.get("spec"))


def external_addresses(service: Resource) -> list[str]:
    """The addresses of the internet at which the nodes accept traffic for a Service (`externalIPs`)."""
    found: list[str] = []
    listed = _spec(service).get("externalIPs")
    for text in listed if isinstance(listed, list) else []:
        try:
            address = ipaddress.ip_address(str(text).strip())
        except ValueError:
            continue
        if not any(address.version == network.version and address in network for network in _NOT_PUBLIC):
            found.append(str(address))
    return found


def inside_by(ingress: Resource) -> str:
    """The annotation that keeps an Ingress inside the network, or an empty string."""
    annotations = _dict(_dict(ingress.attributes.get("metadata")).get("annotations"))
    for name, wanted in _INSIDE:
        if str(annotations.get(name)).strip().lower() == wanted:
            return f"{name} = {wanted}"
    return ""


def _pod_labels(workload: Resource) -> dict[str, Any]:
    """Labels of the pods a workload creates (the Pod's own labels, or the template's)."""
    current: Any = workload.attributes
    for part in (POD_SPEC_PATHS[workload.type][: -len("spec")] + "metadata").split("."):
        current = _dict(current).get(part)
    return _dict(_dict(current).get("labels"))


def _selects(selector: dict[str, Any], workload: Resource) -> bool:
    """Whether the pods of a workload have all the labels of a selector."""
    labels = _pod_labels(workload)
    if workload.type == "StatefulSet":  # every pod gets a label with its own name: db-0, db-1, ...
        name, _, number = str(selector.get(_POD_NAME)).rpartition("-")
        if name == workload.name and number.isdigit():
            labels = {**labels, _POD_NAME: selector[_POD_NAME]}
    return all(labels.get(key) == value for key, value in selector.items())


def _backends(ingress: Resource) -> Iterator[str]:
    """Names of the Services an Ingress sends traffic to (v1 and v1beta1 shapes)."""
    spec = _spec(ingress)
    backends = [spec.get("defaultBackend"), spec.get("backend")]
    for rule in _dicts(spec.get("rules")):
        backends += [path.get("backend") for path in _dicts(_dict(rule.get("http")).get("paths"))]
    for backend in map(_dict, backends):
        name = _dict(backend.get("service")).get("name", backend.get("serviceName"))
        if isinstance(name, str):
            yield name


def _nearness(one: Resource, other: Resource) -> float:
    """How many folders two files share, counted from the top. Nothing is nearer than the same file."""
    if one.location.file == other.location.file:
        return math.inf
    shared = 0
    for mine, theirs in zip(one.location.file.split("/")[:-1], other.location.file.split("/")[:-1], strict=False):
        if mine != theirs:
            break
        shared += 1
    return shared


def _nearest(source: Resource, candidates: Iterable[Resource]) -> list[Resource]:
    """The candidates, without those that have the same kind and name as one that stands nearer."""
    same: dict[tuple[str, str | None, str], list[tuple[float, Resource]]] = {}
    for found in candidates:
        same.setdefault((found.type, found.namespace, found.name), []).append((_nearness(source, found), found))
    nearest: list[Resource] = []
    for group in same.values():
        best = max(near for near, _ in group)
        nearest += [found for near, found in group if near == best]
    return nearest


def _covers(subject: dict[str, Any], binding: Resource, account: Account) -> str:
    """Whether a subject of a binding means a service account: `named` (by its name, its user name
    or the group of its namespace), `everyone` (all accounts, all who sign in), or not at all."""
    kind, name = subject.get("kind"), subject.get("name")
    namespace, own_name = account
    if kind == "ServiceAccount":
        named = name == own_name and (subject.get("namespace") or binding.namespace or "default") == namespace
    elif kind == "Group":
        named = name == f"system:serviceaccounts:{namespace}"
        if name in _ALL_ACCOUNTS:
            return "everyone"
    else:
        named = kind == "User" and name == f"system:serviceaccount:{namespace}:{own_name}"
    return "named" if named else ""


class Cluster:
    """The Kubernetes objects of one scan."""

    def __init__(self, graph: ResourceGraph) -> None:
        self._objects: dict[tuple[str, str | None, str], list[Resource]] = {}
        self.workloads: list[Resource] = []
        holders: dict[Account, list[Resource]] = {}  # the account objects, and the workloads that run as one
        for found in graph.resources():
            if found.source != "kubernetes":
                continue
            self._objects.setdefault((found.type, found.namespace, found.name), []).append(found)
            account = self.account_of(found)
            if found.type in POD_SPEC_PATHS:
                self.workloads.append(found)
            elif found.type == "ServiceAccount":
                account = (found.namespace or "default", found.name)
            if account is not None:
                holders.setdefault(account, []).append(found)
        self._bindings: dict[str, list[Resource]] = {}
        self._named: dict[str, list[Resource]] = {}  # bindings that are made for the account
        for binding in (binding for kind in _BINDINGS for binding in graph.of_type(kind)):
            meant: dict[str, Resource] = {}
            named: set[str] = set()
            for subject in _dicts(binding.attributes.get("subjects")):
                for account, members in holders.items():
                    how = _covers(subject, binding, account)
                    if how:
                        meant.update((member.id, member) for member in members)
                    if how == "named":
                        named.update(member.id for member in members)
            for member in _nearest(binding, meant.values()):
                self._bindings.setdefault(member.id, []).append(binding)
                if member.id in named:
                    self._named.setdefault(member.id, []).append(binding)

    # ---- who a pod runs as

    @staticmethod
    def account_of(workload: Resource) -> Account | None:
        """The service account a workload runs as."""
        found = pod_spec(workload)
        if found is None:
            return None
        name = found[0].get("serviceAccountName") or found[0].get("serviceAccount") or "default"
        return (workload.namespace or "default", name) if isinstance(name, str) else None

    def bindings(self, holder: Resource, *, named: bool = False) -> list[Resource]:
        """What gives rights to a service account, or to the one a workload runs as. `named`: only
        bindings made for that account, not those for all accounts or all who sign in."""
        return (self._named if named else self._bindings).get(holder.id, [])

    def holds_token(self, workload: Resource) -> bool:
        """Whether the pods of a workload get the credentials of their service account."""
        found, account = pod_spec(workload), self.account_of(workload)
        if found is None or account is None:
            return False
        for volume in _dicts(found[0].get("volumes")):
            if any("serviceAccountToken" in source for source in _dicts(_dict(volume.get("projected")).get("sources"))):
                return True
        flag = as_bool(found[0].get("automountServiceAccountToken"))
        if flag is not None:
            return flag
        accounts = _nearest(workload, self._objects.get(("ServiceAccount", *account), []))
        return all(as_bool(one.attributes.get("automountServiceAccountToken")) is not False for one in accounts)

    def administrator(self, holder: Resource) -> Resource | None:
        """The binding that makes a service account, or the pods of a workload, a cluster administrator."""
        if holder.type in POD_SPEC_PATHS and not self.holds_token(holder):
            return None
        for binding in self.bindings(holder):
            role = _dict(binding.attributes.get("roleRef"))
            if role.get("name") == "cluster-admin" and role.get("kind") != "Role":
                return binding
        return None

    # ---- who reaches a pod

    def services_of(self, ingress: Resource) -> list[Resource]:
        """The Services an Ingress sends traffic to."""
        found: dict[str, Resource] = {}
        for name in _backends(ingress):
            services = self._objects.get(("Service", ingress.namespace, name), [])
            # An overlay often holds only what it changes. Such a piece has no selector and replaces no other.
            pieces = [service for service in services if not _spec(service).get("selector")]
            whole = [service for service in services if _spec(service).get("selector")]
            found.update((service.id, service) for service in [*_nearest(ingress, whole), *pieces])
        return list(found.values())

    def pods_of(self, service: Resource) -> list[Resource]:
        """The workloads whose pods a Service selects."""
        selector = _dict(_spec(service).get("selector"))
        if not selector:
            return []
        members = [workload for workload in self.workloads if workload.namespace == service.namespace]
        return _nearest(service, [workload for workload in members if _selects(selector, workload)])
