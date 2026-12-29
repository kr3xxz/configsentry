"""Who a Kubernetes workload runs as, and who reaches it. Every answer is worked out by hand. Found in Phase 14."""

from __future__ import annotations

from pathlib import Path

import pytest

from configsentry import Config, scan
from configsentry.models import ResourceRisk, ScanResult
from helpers import answer, write

INTERNET, INTERNAL, UNKNOWN = "internet", "internal", "unknown"


def workload(pod: str = "", kind: str = "Deployment", name: str = "web", labels: str = "{app: web}") -> str:
    return f"""---
apiVersion: apps/v1
kind: {kind}
metadata: {{name: {name}, namespace: shop}}
spec:
  template:
    metadata:
      labels: {labels}
    spec:
      serviceAccountName: web
      containers:
        - {{name: c, image: registry.example.com/web:1}}
{pod}
"""


def service(spec: str = "type: NodePort", selector: str = "{app: web}", name: str = "web") -> str:
    return f"""---
apiVersion: v1
kind: Service
metadata: {{name: {name}, namespace: shop}}
spec:
  {spec}
  selector: {selector}
  ports: [{{port: 80}}]
"""


def binding(subject: str, role: str = "ClusterRole", kind: str = "ClusterRoleBinding") -> str:
    return f"""---
apiVersion: rbac.authorization.k8s.io/v1
kind: {kind}
metadata: {{name: b{", namespace: shop" if kind == "RoleBinding" else ""}}}
roleRef: {{apiGroup: rbac.authorization.k8s.io, kind: {role}, name: cluster-admin}}
subjects:
  - {subject}
"""


def account(settings: str = "") -> str:
    return f"---\napiVersion: v1\nkind: ServiceAccount\nmetadata: {{name: web, namespace: shop}}\n{settings}\n"


def ingress(annotation: str = "", name: str = "web") -> str:
    return f"""---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: {name}
  namespace: shop
  annotations: {{{annotation}}}
spec:
  defaultBackend: {{service: {{name: web, port: {{number: 80}}}}}}
"""


def _scan(folder: Path, *texts: str, **files: str) -> ScanResult:
    """The texts as one manifest, or one manifest for each folder that is named."""
    manifests = {f"{name}/all.yaml": text for name, text in files.items()} if files else {"all.yaml": "".join(texts)}
    return scan(write(folder, manifests), Config())


def _risk(result: ScanResult, resource: str) -> ResourceRisk:
    (found,) = [risk for risk in result.risks if risk.resource_id == resource]
    return found


# --------------------------------------------------------------------------- who is a cluster administrator

ACCOUNT = "{kind: ServiceAccount, name: web, namespace: shop}"
NO_TOKEN = "      automountServiceAccountToken: false"
OWN_TOKEN = """      volumes:
        - name: token
          projected:
            sources:
              - serviceAccountToken: {path: token}
"""
ADMINISTRATORS = {
    "the account itself": (binding(ACCOUNT), "", True),
    "the account of a namespace, in the namespace": (
        binding("{kind: ServiceAccount, name: web}", kind="RoleBinding"),
        "",
        True,
    ),
    "all accounts of the namespace": (binding('{kind: Group, name: "system:serviceaccounts:shop"}'), "", True),
    "all accounts of another namespace": (binding('{kind: Group, name: "system:serviceaccounts:office"}'), "", False),
    "all accounts": (binding('{kind: Group, name: "system:serviceaccounts"}'), "", True),
    "everybody with credentials": (binding('{kind: Group, name: "system:authenticated"}'), "", True),
    "the account as a user": (binding('{kind: User, name: "system:serviceaccount:shop:web"}'), "", True),
    "another account as a user": (binding('{kind: User, name: "system:serviceaccount:shop:worker"}'), "", False),
    "a person with the same name": (binding("{kind: User, name: web}"), "", False),
    "a group with the same name": (binding("{kind: Group, name: web}"), "", False),
    "a role of a namespace that is called the same": (
        binding(ACCOUNT, role="Role", kind="RoleBinding"),
        "",
        False,
    ),
    "a pod without a token": (binding(ACCOUNT), NO_TOKEN, False),
    "a pod that asks for a token of its own": (binding(ACCOUNT), f"{NO_TOKEN}\n{OWN_TOKEN}", True),
    "an account without tokens": (binding(ACCOUNT) + account("automountServiceAccountToken: false"), "", False),
    "an account without tokens and a pod that wants one": (
        binding(ACCOUNT) + account("automountServiceAccountToken: false"),
        "      automountServiceAccountToken: true",
        True,
    ),
}


@pytest.mark.parametrize(("objects", "pod", "expected"), ADMINISTRATORS.values(), ids=list(ADMINISTRATORS))
def test_who_runs_as_a_cluster_administrator(tmp_path: Path, objects: str, pod: str, expected: bool) -> None:
    result = _scan(tmp_path, workload(pod), service(), objects)
    assert answer(result, "CS-RISK-005") == ("fail" if expected else "nothing")
    assert _risk(result, "all.yaml:Deployment/shop/web").sensitive == expected


def test_a_role_of_a_namespace_is_not_the_cluster_role(tmp_path: Path) -> None:
    assert answer(_scan(tmp_path / "a", binding(ACCOUNT)), "CS-K8S-026") == "fail"
    assert answer(_scan(tmp_path / "b", binding(ACCOUNT, "Role", "RoleBinding")), "CS-K8S-026") == "nothing"


BOUND = {
    "the account itself": ACCOUNT,
    "all accounts of the namespace": '{kind: Group, name: "system:serviceaccounts:shop"}',
    "the account as a user": '{kind: User, name: "system:serviceaccount:shop:web"}',
}
EVERYONE = {
    "all accounts": '{kind: Group, name: "system:serviceaccounts"}',
    "all who sign in": '{kind: Group, name: "system:authenticated"}',
}


@pytest.mark.parametrize("pod", ["", "      automountServiceAccountToken: true"], ids=["by default", "on purpose"])
@pytest.mark.parametrize("subject", BOUND.values(), ids=list(BOUND))
def test_an_account_that_has_rights_needs_its_token(tmp_path: Path, subject: str, pod: str) -> None:
    assert answer(_scan(tmp_path / "a", workload(pod)), "CS-K8S-021") == "fail"
    assert answer(_scan(tmp_path / "b", workload(pod), binding(subject)), "CS-K8S-021") == "nothing"


@pytest.mark.parametrize("subject", EVERYONE.values(), ids=list(EVERYONE))
def test_rights_for_everyone_say_nothing_about_one_workload(tmp_path: Path, subject: str) -> None:
    """They make every pod with a token an administrator, but not every pod a user of the API."""
    result = _scan(tmp_path, workload(), service(), binding(subject))
    assert answer(result, "CS-K8S-021") == "fail"
    assert answer(result, "CS-RISK-005") == "fail"


# --------------------------------------------------------------------------- which Service reaches which workload

POD_NAME = "{statefulset.kubernetes.io/pod-name: %s}"
REACHED = {
    "labels": (workload() + service(), INTERNET),
    "other labels": (workload() + service(selector="{app: shop}"), INTERNAL),
    "the pod of a stateful set": (
        workload(kind="StatefulSet") + service(selector=POD_NAME % "web-0"),
        INTERNET,
    ),
    "the pod of another stateful set": (
        workload(kind="StatefulSet") + service(selector=POD_NAME % "database-0"),
        INTERNAL,
    ),
    "the name of a pod that nobody numbers": (
        workload(kind="Deployment") + service(selector=POD_NAME % "web-0"),
        INTERNAL,
    ),
    "a pod by its name and labels that do not fit": (
        workload(kind="StatefulSet") + service(selector="{statefulset.kubernetes.io/pod-name: web-0, app: shop}"),
        INTERNAL,
    ),
    "a public external address": (workload() + service("externalIPs: [203.0.113.7]"), INTERNET),
    "a private external address": (workload() + service("externalIPs: [10.1.2.3]"), INTERNAL),
    "no external address": (workload() + service("externalIPs: []"), INTERNAL),
    "an ingress": (workload() + service("type: ClusterIP") + ingress(), INTERNET),
    "an ingress inside the network, AWS": (
        workload() + service("type: ClusterIP") + ingress("alb.ingress.kubernetes.io/scheme: internal"),
        INTERNAL,
    ),
    "an ingress on the internet, AWS": (
        workload() + service("type: ClusterIP") + ingress("alb.ingress.kubernetes.io/scheme: internet-facing"),
        INTERNET,
    ),
    "an ingress inside the network, Google": (
        workload() + service("type: ClusterIP") + ingress("kubernetes.io/ingress.class: gce-internal"),
        INTERNAL,
    ),
    "an ingress inside the network, Azure": (
        workload() + service("type: ClusterIP") + ingress('appgw.ingress.kubernetes.io/use-private-ip: "true"'),
        INTERNAL,
    ),
    "an ingress inside and one outside": (
        workload()
        + service("type: ClusterIP")
        + ingress("alb.ingress.kubernetes.io/scheme: internal", "inside")
        + ingress(name="outside"),
        INTERNET,
    ),
}


@pytest.mark.parametrize(("text", "expected"), REACHED.values(), ids=list(REACHED))
def test_who_reaches_a_workload(tmp_path: Path, text: str, expected: str) -> None:
    result = _scan(tmp_path, text)
    (risk,) = [r for r in result.risks if r.resource_type in {"Deployment", "StatefulSet"}]
    assert risk.exposure == expected, risk.exposure_path


def test_the_path_names_the_external_address(tmp_path: Path) -> None:
    result = _scan(tmp_path, workload(), service("externalIPs: [203.0.113.7]"))
    path = "Service/shop/web (ClusterIP, external address 203.0.113.7)"
    assert _risk(result, "all.yaml:Service/shop/web").exposure_path == path
    assert _risk(result, "all.yaml:Deployment/shop/web").exposure_path == f"Deployment/shop/web <- {path}"


def test_an_internal_ingress_says_so(tmp_path: Path) -> None:
    result = _scan(tmp_path, ingress("alb.ingress.kubernetes.io/scheme: internal"))
    risk = _risk(result, "all.yaml:Ingress/shop/web")
    assert (risk.exposure, risk.exposure_path) == (
        INTERNAL,
        "Ingress/shop/web: internal (alb.ingress.kubernetes.io/scheme = internal)",
    )


# --------------------------------------------------------------------------- one folder for each environment


def test_the_same_names_in_two_folders_are_two_clusters(tmp_path: Path) -> None:
    result = _scan(
        tmp_path,
        dev=workload() + service() + binding(ACCOUNT),
        prod=workload() + service("type: ClusterIP"),
    )
    found = {name: _risk(result, f"{name}/all.yaml:Deployment/shop/web") for name in ("dev", "prod")}
    assert (found["dev"].exposure, found["dev"].sensitive) == (INTERNET, True)
    assert (found["prod"].exposure, found["prod"].sensitive) == (INTERNAL, False)
    assert [f.resource_id for f in result.findings if f.rule_id == "CS-RISK-005"] == [
        "dev/all.yaml:Deployment/shop/web"
    ]


def test_objects_that_stand_once_belong_to_every_folder(tmp_path: Path) -> None:
    result = _scan(tmp_path, base=workload(), dev=service(), prod=service("type: ClusterIP"), rbac=binding(ACCOUNT))
    risk = _risk(result, "base/all.yaml:Deployment/shop/web")
    assert (risk.exposure, risk.sensitive) == (INTERNET, True)


def test_an_ingress_reaches_the_service_of_its_own_folder(tmp_path: Path) -> None:
    both = workload() + service("type: ClusterIP")
    result = _scan(tmp_path, dev=both + ingress(), prod=both)
    assert _risk(result, "dev/all.yaml:Service/shop/web").exposure == INTERNET
    assert _risk(result, "prod/all.yaml:Service/shop/web").exposure == INTERNAL
    assert _risk(result, "prod/all.yaml:Deployment/shop/web").exposure == INTERNAL


def test_a_piece_of_a_service_in_an_overlay_replaces_no_service(tmp_path: Path) -> None:
    piece = service("type: ClusterIP").replace("  selector: {app: web}\n", "")
    result = _scan(tmp_path, base=workload() + service("type: ClusterIP"), dev=piece + ingress())
    assert _risk(result, "base/all.yaml:Service/shop/web").exposure == INTERNET
    assert _risk(result, "base/all.yaml:Deployment/shop/web").exposure == INTERNET


def test_the_account_of_the_own_folder_counts(tmp_path: Path) -> None:
    shared = workload() + service()
    result = _scan(
        tmp_path,
        dev=shared + account(),
        prod=shared + account("automountServiceAccountToken: false"),
        rbac=binding(ACCOUNT),
    )
    assert _risk(result, "dev/all.yaml:Deployment/shop/web").sensitive
    assert not _risk(result, "prod/all.yaml:Deployment/shop/web").sensitive
    assert answer(result, "CS-K8S-021") == "nothing"


def test_a_name_that_stands_twice_in_one_folder_is_one_object_written_twice(tmp_path: Path) -> None:
    """A later document replaces an earlier one: each of them may be the one that counts."""
    result = _scan(tmp_path, workload(), service("type: ClusterIP"), service())
    assert _risk(result, "all.yaml:Deployment/shop/web").exposure == INTERNET
