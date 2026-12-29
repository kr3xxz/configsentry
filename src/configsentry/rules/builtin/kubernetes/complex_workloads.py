"""Kubernetes workload rules that need configuration or other objects."""

from __future__ import annotations

from collections.abc import Iterable

from configsentry.kube import Cluster
from configsentry.models import Match, Resource, Severity
from configsentry.rules.base import RuleContext, python_rule
from configsentry.rules.dsl import as_bool
from configsentry.rules.selectors import SELECTORS, pod_spec

# Names of Docker Hub. Its images may leave out the registry, and its official images `library/`.
DOCKER_HUB = frozenset({"docker.io", "index.docker.io", "registry-1.docker.io", "registry.hub.docker.com"})


def normalise_image(image: str) -> str:
    """`registry/repository` of an image reference, without tag or digest.

    Docker Hub images get their implicit registry and the `library/` prefix, so `nginx:1.25`,
    `docker.io/nginx` and `index.docker.io/library/nginx` all become `docker.io/library/nginx`.
    """
    name = image.strip().split("@", 1)[0]
    if ":" in name.rsplit("/", 1)[-1]:
        name = name[: name.rfind(":")]
    first, _, rest = name.partition("/")
    if rest and ("." in first or ":" in first or first == "localhost") and first.lower() not in DOCKER_HUB:
        return f"{first.lower()}/{rest}"
    if rest and first.lower() in DOCKER_HUB:
        name = rest
    return f"docker.io/{name}" if "/" in name else f"docker.io/library/{name}"


def is_trusted_image(image: str, trusted: Iterable[str]) -> bool:
    """True when the image lives under one of the trusted `host[/path]` entries."""
    normalised = normalise_image(image)
    for raw in trusted:
        host, _, path = raw.strip().strip("/").partition("/")
        host = "docker.io" if host.lower() in DOCKER_HUB else host.lower()
        entry = host + (f"/{path}" if path else "")
        if entry and (normalised == entry or normalised.startswith(f"{entry}/")):
            return True
    return False


@python_rule(
    id="CS-K8S-019",
    title="Image comes from an untrusted registry",
    severity=Severity.MEDIUM,
    category="Supply Chain",
    source="kubernetes",
    resource_types=["@workloads"],
    description="""
        The image is not located under any entry of `trusted_registries` in the configuration.
        The rule reports nothing until that list is set, because ConfigSentry cannot know which
        registries an organisation trusts.
    """,
    rationale="""
        Images from arbitrary registries are outside the organisation's build, scan and signing
        process. A typo-squatted or abandoned public image runs with the same access as the
        team's own code.
    """,
    remediation="""
        Mirror or build the image into a registry you control and reference it from there, or add
        the registry to `trusted_registries` after reviewing it.
    """,
    fix_snippet="""
# .configsentry.yaml
trusted_registries:
  - registry.example.com
  - gcr.io/my-project

# manifest
containers:
  - name: app
    image: registry.example.com/team/app:1.4.2
""",
    references=[
        "Kubernetes documentation: Images - using a private registry",
        "CIS Kubernetes Benchmark: section 5.5 Extensible Admission Control - image provenance",
    ],
)
def untrusted_registry(resource: Resource, ctx: RuleContext) -> Iterable[Match]:
    trusted = ctx.config.trusted_registries
    if not trusted:
        return
    for item in SELECTORS["containers"](resource, ctx, ()):
        image = item.value.get("image")
        if isinstance(image, str) and image.strip() and not is_trusted_image(image, trusted):
            yield Match(
                path=f"{item.path}.image",
                message=f"{item.label} in {resource.address} pulls {normalise_image(image)}, "
                "which is not under a trusted registry",
                evidence=f"image = {image.strip()}",
                key=item.key,
            )


@python_rule(
    id="CS-K8S-021",
    title="Service account token is mounted automatically",
    severity=Severity.LOW,
    category="Identity & Access",
    source="kubernetes",
    resource_types=["@workloads"],
    description="""
        The pod does not set automountServiceAccountToken to false, its ServiceAccount (when it is
        part of the scan) does not either, and no RoleBinding or ClusterRoleBinding in the scan
        names that ServiceAccount: as a ServiceAccount, by its user name or through the group of
        its namespace. A workload whose ServiceAccount is bound to a role that way is taken to need
        the token and is not reported. A binding for all service accounts or for everyone who signs
        in says nothing about one workload and does not count here.
    """,
    rationale="""
        Every container gets a credential for the Kubernetes API that the application does not
        use. After a compromise it is the attacker's first tool for exploring the cluster, and it
        becomes dangerous the day someone grants the default ServiceAccount more rights.
    """,
    remediation="""
        Set automountServiceAccountToken to false on the pod spec (or on the ServiceAccount) for
        workloads that do not talk to the API server.
    """,
    fix_snippet="""
spec:
  automountServiceAccountToken: false
""",
    references=[
        "CIS Kubernetes Benchmark: section 5.1 RBAC and Service Accounts - "
        "service account tokens are only mounted where necessary",
        "Kubernetes documentation: Configure Service Accounts for Pods - opt out of API credential automounting",
    ],
)
def service_account_token(resource: Resource, ctx: RuleContext) -> Iterable[Match]:
    found = pod_spec(resource)
    if found is None:
        return
    spec, prefix = found
    cluster = ctx.graph.view(Cluster)
    flag = as_bool(spec.get("automountServiceAccountToken"))
    if flag is False or cluster.bindings(resource, named=True):
        return
    if flag is True:
        yield Match(
            path=f"{prefix}.automountServiceAccountToken",
            message=f"{resource.address} explicitly mounts its service account token",
            evidence="automountServiceAccountToken = true",
            key="token",
        )
        return
    account = cluster.account_of(resource)
    if account is None or not cluster.holds_token(resource):
        return
    yield Match(
        path=prefix,
        message=f"{resource.address} mounts the token of service account '{account[1]}', "
        "which no role binding in this scan names",
        evidence="automountServiceAccountToken is not set to false on the pod or on its ServiceAccount",
        key="token",
    )


RULES = [untrusted_registry, service_account_token]
