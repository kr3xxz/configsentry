"""Kubernetes manifests that were read wrongly: what kubectl, Kustomize and the API server do with them."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from configsentry import scan
from configsentry.config import Config
from configsentry.models import ScanResult
from configsentry.suppress import write_baseline

TAB = chr(9)
PRIVILEGED = "{hostNetwork: true, containers: [{name: c, image: 'x:1', securityContext: {privileged: true}}]}"


def _scan(folder: Path, config: Config | None = None, **files: str) -> ScanResult:
    for name, text in files.items():
        for suffix in ("yaml", "json"):
            name = name.removesuffix(f"_{suffix}") + f".{suffix}" if name.endswith(f"_{suffix}") else name
        path = folder / name.replace("__", "/")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return scan(folder, config or Config(), strict=True)


def _rules(result: ScanResult, resource: str | None = None, *, open_only: bool = True) -> set[str]:
    return {
        f.rule_id
        for f in result.findings
        if (resource is None or f.resource == resource) and (not open_only or not (f.suppressed or f.baselined))
    }


def _pod(spec: str, name: str = "p", meta: str = "") -> str:
    return f"apiVersion: v1\nkind: Pod\nmetadata: {{name: {name}, namespace: a{meta}}}\nspec: {spec}\n"


def _warnings(result: ScanResult) -> list[str]:
    return [f"{n.kind}: {n.message}" for n in result.notices]


# --------------------------------------------------------------------------- reading files


def test_items_of_a_typed_list_get_its_kind(tmp_path: Path) -> None:
    pods = f"apiVersion: v1\nkind: PodList\nitems:\n- metadata: {{name: p, namespace: a}}\n  spec: {PRIVILEGED}\n"
    assert {"CS-K8S-001", "CS-K8S-007"} <= _rules(_scan(tmp_path, pods_yaml=pods), "Pod/a/p")


@pytest.mark.parametrize(
    "line",
    [f"  hostNetwork: true{TAB}# needed", f"  hostNetwork:{TAB}true", f"  hostNetwork: true{TAB}"],
    ids=["before a comment", "after the colon", "at the end"],
)
def test_a_tab_after_a_value_is_blank_space(tmp_path: Path, line: str) -> None:
    text = f"apiVersion: v1\nkind: Pod\nmetadata: {{name: p, namespace: a}}\nspec:\n{line}\n"
    text += "  containers: [{name: c, image: 'x:1', securityContext: {privileged: true}}]\n"
    result = _scan(tmp_path, main_yaml=text)
    assert {"CS-K8S-001", "CS-K8S-007"} <= _rules(result, "Pod/a/p") and not _warnings(result)


def test_a_tab_inside_a_quoted_text_stays(tmp_path: Path) -> None:
    text = f'apiVersion: v1\nkind: ConfigMap\nmetadata: {{name: c, namespace: a}}\ndata: {{x: "a{TAB}b"}}\n'
    (resource,) = _scan(tmp_path, main_yaml=text).resources
    assert resource.attributes["data"]["x"] == f"a{TAB}b"


def test_documents_before_a_broken_one_keep_their_findings(tmp_path: Path) -> None:
    first = _pod(PRIVILEGED, meta=", annotations: {summary: '{{ $labels.instance }} is down'}")
    result = _scan(tmp_path, main_yaml=first + "---\nkind: [\n")
    assert {"CS-K8S-001", "CS-K8S-007"} <= _rules(result, "Pod/a/p")
    assert any(n.kind == "parse_error" for n in result.notices)


def test_an_emoji_written_as_two_json_escapes_is_one_character(tmp_path: Path) -> None:
    pod = {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": "p"},
        "spec": {
            "containers": [
                {
                    "name": "c",
                    "image": "x:1",
                    "env": [{"name": "DB_PASSWORD", "value": chr(0x1F680) + "Winter2026-prod"}],
                }
            ]
        },
    }
    result = _scan(tmp_path, main_json=json.dumps(pod))
    assert "CS-K8S-020" in _rules(result) and not [n for n in result.notices if "failed" in n.message]


def test_a_byte_order_mark_before_a_later_document_is_ignored(tmp_path: Path) -> None:
    text = "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: c, namespace: a}\n---\n" + chr(0xFEFF) + _pod(PRIVILEGED)
    result = _scan(tmp_path, main_yaml=text)
    assert {"CS-K8S-001", "CS-K8S-007"} <= _rules(result, "Pod/a/p") and not _warnings(result)


def test_every_object_of_a_json_stream_is_read(tmp_path: Path) -> None:
    config = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "c", "namespace": "a"}}
    pod = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "p", "namespace": "a"}}
    pod["spec"] = {
        "hostNetwork": True,
        "containers": [{"name": "c", "image": "x:1", "securityContext": {"privileged": True}}],
    }
    result = _scan(tmp_path, main_json=json.dumps(config) + "\n" + json.dumps(pod, indent=1) + "\n")
    assert {"CS-K8S-001", "CS-K8S-007"} <= _rules(result, "Pod/a/p") and not _warnings(result)
    finding = next(f for f in result.findings if f.rule_id == "CS-K8S-001")
    assert finding.location.start_line >= 2, "lines are those of the file"


def test_a_yaml_list_says_nothing(tmp_path: Path) -> None:
    playbook = "- hosts: all\n  tasks:\n    - name: ping\n      ping:\n"
    assert _warnings(_scan(tmp_path, site_yaml=playbook)) == []


def test_a_kind_of_another_api_group_is_not_the_built_in_kind(tmp_path: Path) -> None:
    openshift = (
        "apiVersion: config.openshift.io/v1\nkind: Ingress\nmetadata: {name: cluster}\n"
        "spec: {domain: apps.example.com}\n"
    )
    knative = (
        "apiVersion: serving.knative.dev/v1\nkind: Service\nmetadata: {name: web, namespace: a}\n"
        "spec: {template: {spec: {containers: [{image: 'x:1'}]}}}\n"
    )
    result = _scan(tmp_path, cluster_yaml=openshift, web_yaml=knative)
    assert _rules(result) == set()
    assert {r.type for r in result.resources} == {"Ingress.config.openshift.io", "Service.serving.knative.dev"}


def test_the_built_in_kinds_of_every_api_version_stay_what_they_are(tmp_path: Path) -> None:
    old = (
        "apiVersion: extensions/v1beta1\nkind: Ingress\nmetadata: {name: i, namespace: a}\n"
        "spec: {backend: {serviceName: s, servicePort: 80}}\n"
    )
    result = _scan(tmp_path, old_yaml=old)
    assert [r.type for r in result.resources] == ["Ingress"] and "CS-K8S-032" in _rules(result)


# --------------------------------------------------------------------------- Kustomize

BASE = """apiVersion: apps/v1
kind: Deployment
metadata: {name: web, namespace: a}
spec:
  template:
    spec:
      containers:
        - name: web
          image: shop/web
          securityContext: {privileged: true}
"""
PATCH = (
    "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: web, namespace: a}\nspec:\n  template:\n    spec:\n"
    "      containers:\n        - name: web\n          resources: {limits: {memory: 256Mi}}\n"
)


@pytest.mark.parametrize(
    "kustomization",
    [
        "patches:\n  - path: patch.yaml\n",
        "patchesStrategicMerge:\n  - patch.yaml\n",
        "patches:\n  - path: ./patch.yaml\n    target: {kind: Deployment}\n",
    ],
)
def test_a_kustomize_patch_is_not_a_manifest(tmp_path: Path, kustomization: str) -> None:
    text = "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nresources: [web.yaml]\n" + kustomization
    result = _scan(tmp_path, kustomization_yaml=text, web_yaml=BASE, patch_yaml=PATCH)
    assert not [f for f in result.findings if f.location.file == "patch.yaml"]
    assert "CS-K8S-001" in _rules(result, "Deployment/a/web")


def test_a_deletion_patch_is_not_a_manifest(tmp_path: Path) -> None:
    text = "$patch: delete\napiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata: {name: web, namespace: a}\n"
    assert _scan(tmp_path, delete_yaml=text).findings == []


def test_an_image_tag_that_kustomize_sets_is_a_tag(tmp_path: Path) -> None:
    text = "kind: Kustomization\nresources: [web.yaml]\nimages:\n  - name: shop/web\n    newTag: '1.4.2'\n"
    assert "CS-K8S-017" not in _rules(_scan(tmp_path, kustomization_yaml=text, web_yaml=BASE))
    assert "CS-K8S-017" in _rules(_scan(tmp_path / "alone", web_yaml=BASE))


# --------------------------------------------------------------------------- one finding for each bad value

CAPABILITIES = """apiVersion: v1
kind: Pod
metadata: {name: p, namespace: a}
spec:
  containers:
    - name: c
      image: x:1
      securityContext:
        capabilities:
          add:
            - NET_RAW  # configsentry:ignore CS-K8S-005 reason="ping"
            - SYS_ADMIN
      ports:
        - containerPort: 8080
          hostPort: 8080  # configsentry:ignore CS-K8S-012 reason="the proxy"
        - containerPort: 22
          hostPort: 22
"""


def test_an_ignored_value_does_not_hide_the_next_one(tmp_path: Path) -> None:
    result = _scan(tmp_path, main_yaml=CAPABILITIES)
    shown = {
        (f.rule_id, f.suppressed, "SYS_ADMIN" in f.message or "22 " in f.message + " ")
        for f in result.findings
        if f.rule_id in {"CS-K8S-005", "CS-K8S-012"}
    }
    assert ("CS-K8S-005", False, True) in shown and ("CS-K8S-012", False, True) in shown
    assert len([f for f in result.findings if f.rule_id in {"CS-K8S-005", "CS-K8S-012"}]) == 4


HOST = """apiVersion: v1
kind: Pod
metadata: {name: p, namespace: a}
spec:
  containers:
    - name: c
      image: x:1
      securityContext: {capabilities: {add: [CAPABILITY]}}
      ports: [{containerPort: 1, hostPort: PORT}]
      volumeMounts: [{name: host, mountPath: /h}]
  volumes:
    - name: host
      hostPath: {path: PATH}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: r}
rules:
  - apiGroups: ['']
    resources: [RESOURCE]
    verbs: [VERB]
"""


def _host(capability: str, port: int, path: str, resource: str, verb: str) -> str:
    text = HOST.replace("CAPABILITY", capability).replace("PORT", str(port)).replace("PATH", path)
    return text.replace("RESOURCE", resource).replace("VERB", verb)


def test_a_baseline_does_not_take_another_value_for_the_recorded_one(tmp_path: Path) -> None:
    recorded = tmp_path / "recorded"
    _scan(recorded, main_yaml=_host("NET_RAW", 8080, "/etc", "pods", "*"))
    baseline = tmp_path / "baseline.json"
    write_baseline(baseline, scan(recorded, Config()))
    changed = tmp_path / "changed"
    result = _scan(changed, Config(baseline=str(baseline)), main_yaml=_host("SYS_ADMIN", 22, "/", "'*'", "escalate"))
    assert {"CS-K8S-005", "CS-K8S-012", "CS-K8S-011", "CS-K8S-025", "CS-K8S-029"} <= _rules(result)
    same = scan(recorded, Config(baseline=str(baseline)), strict=True)
    assert _rules(same) == set()


# --------------------------------------------------------------------------- host paths


@pytest.mark.parametrize(
    "path",
    [
        "/var",
        "/var/lib",
        "/run/containerd",
        "/var/run/docker",
        "/run/crio",
        "/run/k3s/containerd",
        "//etc",
        "/./etc",
        "/etc/../",
    ],
)
def test_a_folder_that_holds_a_sensitive_path_is_sensitive(tmp_path: Path, path: str) -> None:
    text = _pod(
        f"{{containers: [{{name: c, image: 'x:1', volumeMounts: [{{name: h, mountPath: /h}}]}}], "
        f"volumes: [{{name: h, hostPath: {{path: '{path}'}}}}]}}"
    )
    assert "CS-K8S-011" in _rules(_scan(tmp_path, main_yaml=text))


@pytest.mark.parametrize(("flag", "rule"), [("yes", "CS-K8S-034"), ("true", "CS-K8S-034"), ("no", "CS-K8S-011")])
def test_read_only_is_read_in_every_spelling(tmp_path: Path, flag: str, rule: str) -> None:
    text = _pod(
        f"{{containers: [{{name: c, image: 'x:1', volumeMounts: [{{name: h, mountPath: /h, "
        f"readOnly: {flag}}}]}}], volumes: [{{name: h, hostPath: {{path: /etc}}}}]}}"
    )
    found = _rules(_scan(tmp_path, main_yaml=text)) & {"CS-K8S-011", "CS-K8S-034"}
    assert found == {rule}


# --------------------------------------------------------------------------- load balancers and Ingresses

LB = (
    "apiVersion: v1\nkind: Service\nmetadata:\n  name: s\n  namespace: a\n  annotations: {ANNOTATIONS}\n"
    "spec: {type: LoadBalancer, selector: {app: x}, ports: [{port: 443}]EXTRA}\n"
)
BEHIND = (
    "---\napiVersion: v1\nkind: Pod\nmetadata: {name: p, namespace: a, labels: {app: x}}\n"
    "spec: {containers: [{name: c, image: 'x:1', securityContext: {privileged: true}}]}\n"
)


def _balancer(annotations: str = "", extra: str = "") -> str:
    return LB.replace("ANNOTATIONS", annotations).replace("EXTRA", extra) + BEHIND


def test_an_empty_list_of_source_ranges_admits_everyone(tmp_path: Path) -> None:
    result = _scan(tmp_path, main_yaml=_balancer(extra=", loadBalancerSourceRanges: []"))
    assert "CS-K8S-024" in _rules(result, "Service/a/s") and "CS-RISK-001" in _rules(result, "Pod/a/p")


@pytest.mark.parametrize(
    "annotations",
    [
        "service.beta.kubernetes.io/load-balancer-source-ranges: '10.0.0.0/8, 192.168.0.0/16'",
        "service.beta.kubernetes.io/openstack-internal-load-balancer: 'true'",
        "service.kubernetes.io/ibm-load-balancer-cloud-provider-ip-type: private",
        "service.beta.kubernetes.io/alibaba-cloud-loadbalancer-address-type: intranet",
        "service.kubernetes.io/qcloud-loadbalancer-internal-subnetid: subnet-12345678",
        "service.beta.kubernetes.io/aws-load-balancer-type: external",
        "service.beta.kubernetes.io/aws-load-balancer-type: nlb-ip",
    ],
)
def test_a_load_balancer_kept_inside_by_an_annotation_is_not_open(tmp_path: Path, annotations: str) -> None:
    result = _scan(tmp_path, main_yaml=_balancer(annotations))
    assert "CS-K8S-024" not in _rules(result) and "CS-RISK-001" not in _rules(result)


@pytest.mark.parametrize(
    "annotations",
    [
        "service.beta.kubernetes.io/load-balancer-source-ranges: '10.0.0.0/8,0.0.0.0/0'",
        (
            "{service.beta.kubernetes.io/aws-load-balancer-type: external, "
            "service.beta.kubernetes.io/aws-load-balancer-scheme: internet-facing}"
        ),
        "service.beta.kubernetes.io/aws-load-balancer-type: nlb",
    ],
)
def test_a_load_balancer_that_the_annotations_open_stays_open(tmp_path: Path, annotations: str) -> None:
    annotations = annotations.strip("{}")
    assert "CS-K8S-024" in _rules(_scan(tmp_path, main_yaml=_balancer(annotations)))


INGRESS = (
    "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: i\n  namespace: a\n"
    "  annotations: {ANNOTATIONS}\nspec: {rules: [{host: shop.example.com}]}\n"
)


@pytest.mark.parametrize(
    "annotations",
    [
        "alb.ingress.kubernetes.io/listen-ports: '[{\"HTTPS\":443}]'",
        "appgw.ingress.kubernetes.io/appgw-ssl-certificate: shop-cert",
        "traefik.ingress.kubernetes.io/router.tls: 'true'",
    ],
)
def test_tls_that_an_ingress_controller_sets_up_counts(tmp_path: Path, annotations: str) -> None:
    assert "CS-K8S-032" not in _rules(_scan(tmp_path, main_yaml=INGRESS.replace("ANNOTATIONS", annotations)))


def test_an_alb_that_listens_on_http_only_has_no_tls(tmp_path: Path) -> None:
    text = INGRESS.replace("ANNOTATIONS", "alb.ingress.kubernetes.io/listen-ports: '[{\"HTTP\":80}]'")
    assert "CS-K8S-032" in _rules(_scan(tmp_path, main_yaml=text))


# --------------------------------------------------------------------------- workloads


def _windows(where: str) -> str:
    if where == "os":
        return _pod("{os: {name: windows}, containers: [{name: c, image: 'x:1'}]}")
    return _pod("{nodeSelector: {kubernetes.io/os: windows}, containers: [{name: c, image: 'x:1'}]}")


@pytest.mark.parametrize("where", ["os", "nodeSelector"])
def test_settings_that_windows_does_not_have_are_not_asked_for(tmp_path: Path, where: str) -> None:
    found = _rules(_scan(tmp_path, main_yaml=_windows(where)))
    assert not found & {"CS-K8S-002", "CS-K8S-006", "CS-K8S-013", "CS-K8S-014"}
    assert "CS-K8S-015" in found


@pytest.mark.parametrize(("policy", "probes"), [("Never", False), ("OnFailure", False), ("Always", True)])
def test_a_pod_that_runs_once_needs_no_probes(tmp_path: Path, policy: str, probes: bool) -> None:
    found = _rules(
        _scan(tmp_path, main_yaml=_pod(f"{{restartPolicy: {policy}, containers: [{{name: c, image: 'x:1'}}]}}"))
    )
    assert ({"CS-K8S-030", "CS-K8S-031"} <= found) is probes


def test_limits_for_the_whole_pod_are_limits(tmp_path: Path) -> None:
    text = _pod(
        "{resources: {limits: {cpu: '1', memory: 1Gi}}, containers: [{name: c, image: 'x:1'}, {name: d, image: 'y:1'}]}"
    )
    assert "CS-K8S-015" not in _rules(_scan(tmp_path, main_yaml=text))


def test_a_limit_of_zero_is_no_limit(tmp_path: Path) -> None:
    text = _pod("{containers: [{name: c, image: 'x:1', resources: {limits: {cpu: '0', memory: 0}}}]}")
    assert "CS-K8S-015" in _rules(_scan(tmp_path, main_yaml=text))


@pytest.mark.parametrize("image", ["${IMAGE}", "$(IMAGE)", "{{ .Values.image }}"])
def test_an_image_that_is_filled_in_later_has_an_unknown_tag(tmp_path: Path, image: str) -> None:
    text = _pod(f"{{containers: [{{name: c, image: '{image}'}}]}}")
    assert "CS-K8S-017" not in _rules(_scan(tmp_path, main_yaml=text))


@pytest.mark.parametrize(
    ("image", "trusted"),
    [
        ("docker.io/nginx:1", "docker.io/library"),
        ("index.docker.io/team/web:1", "docker.io"),
        ("registry-1.docker.io/team/web:1", "docker.io/team"),
        ("nginx:1", "index.docker.io/library"),
    ],
)
def test_every_spelling_of_docker_hub_is_docker_hub(tmp_path: Path, image: str, trusted: str) -> None:
    text = _pod(f"{{containers: [{{name: c, image: '{image}'}}]}}")
    assert "CS-K8S-019" not in _rules(_scan(tmp_path, Config(trusted_registries=[trusted]), main_yaml=text))


# --------------------------------------------------------------------------- RBAC


def test_a_role_that_only_calls_itself_built_in_is_judged(tmp_path: Path) -> None:
    text = (
        "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata:\n  name: system:x\n"
        "  labels: {kubernetes.io/bootstrapping: rbac-defaults}\nrules: [{apiGroups: ['*'], resources: ['*'], "
        "verbs: ['*']}]\n"
    )
    assert "CS-K8S-025" in _rules(_scan(tmp_path, main_yaml=text))


def test_a_built_in_role_is_not_judged(tmp_path: Path) -> None:
    text = (
        "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata:\n"
        "  name: system:controller:generic-garbage-collector\n"
        "  labels: {kubernetes.io/bootstrapping: rbac-defaults}\nrules: [{apiGroups: ['*'], resources: ['*'], "
        "verbs: [get, list, watch, patch, update, delete]}]\n"
    )
    assert _rules(_scan(tmp_path, main_yaml=text)) == set()


@pytest.mark.parametrize(
    ("groups", "reads"), [("['']", True), ("['*']", True), ("[example.com]", False), ("[]", False)]
)
def test_secrets_are_the_core_secrets_only(tmp_path: Path, groups: str, reads: bool) -> None:
    text = (
        f"apiVersion: rbac.authorization.k8s.io/v1\nkind: Role\nmetadata: {{name: r, namespace: a}}\n"
        f"rules: [{{apiGroups: {groups}, resources: [secrets], verbs: [get]}}]\n"
    )
    assert ("CS-K8S-027" in _rules(_scan(tmp_path, main_yaml=text))) is reads
