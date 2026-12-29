"""Exposure analysis, risk score and combined-risk findings.

For every resource this module answers three questions:

* exposure: is it reachable from the internet (`internet`), not (`internal`), or can the files
  not tell (`unknown`)? The answer comes with the path that explains it;
* sensitivity: does it hold data, secrets or administrative power?
* score: 0-100, from its findings, multiplied by exposure and sensitivity.

It also reports dangerous combinations (CS-RISK-001..005) as findings of their own.
The formula is documented, with a worked example, in docs/RISK_MODEL.md.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any

from configsentry.config import Config
from configsentry.engine import load_builtin_rules, make_fingerprint
from configsentry.graph import ResourceGraph
from configsentry.kube import Cluster, external_addresses, inside_by
from configsentry.models import Finding, Location, Resource, ResourceRisk, Rule, Severity
from configsentry.public_access import public_access_block
from configsentry.reach import BALANCER_TYPES, LISTENER_RULES, LISTENERS, Network, Way
from configsentry.rules.base import RuleContext
from configsentry.rules.policies import DOCUMENT
from configsentry.rules.selectors import POD_SPEC_PATHS
from configsentry.sanitize import clean_line

__all__ = [
    "COMBINED_BONUS",
    "EXPOSURE_MULTIPLIER",
    "SENSITIVITY_MULTIPLIER",
    "SEVERITY_WEIGHTS",
    "Exposure",
    "assess",
    "compute_score",
]

SEVERITY_WEIGHTS: dict[Severity, float] = {
    Severity.CRITICAL: 50.0,
    Severity.HIGH: 35.0,
    Severity.MEDIUM: 20.0,
    Severity.LOW: 8.0,
    Severity.INFO: 2.0,
}
OTHER_FINDINGS_SHARE = 0.2
OTHER_FINDINGS_CAP = 15.0
EXPOSURE_MULTIPLIER: dict[str, float] = {"internet": 1.5, "unknown": 1.2, "internal": 1.0}
SENSITIVITY_MULTIPLIER = 1.25
COMBINED_BONUS = 10.0
COMBINED_BONUS_CAP = 20.0

_DATABASE_TYPES = frozenset(
    {
        "aws_db_instance",
        "aws_rds_cluster",
        "aws_rds_cluster_instance",
        "aws_dynamodb_table",
        "aws_redshift_cluster",
        "aws_docdb_cluster",
        "aws_neptune_cluster",
        "aws_elasticache_cluster",
        "aws_elasticache_replication_group",
        "aws_opensearch_domain",
        "aws_elasticsearch_domain",
        "aws_efs_file_system",
    }
)
_SECRET_TYPES = frozenset({"aws_secretsmanager_secret", "aws_secretsmanager_secret_version", "aws_kms_key"})
_IDENTITY_TYPES = frozenset({"aws_iam_role", "aws_iam_user", "aws_iam_group", "aws_iam_policy"})
_POLICY_ATTACHMENTS = frozenset(
    {
        "aws_iam_role_policy_attachment",
        "aws_iam_user_policy_attachment",
        "aws_iam_group_policy_attachment",
        "aws_iam_policy_attachment",
        "aws_iam_role_policy_attachments_exclusive",
        "aws_iam_user_policy_attachments_exclusive",
        "aws_iam_group_policy_attachments_exclusive",
    }
)
_INLINE_POLICIES = frozenset({"aws_iam_role_policy", "aws_iam_user_policy", "aws_iam_group_policy"})
_PUBLIC_DATABASE_TYPES = frozenset({"aws_db_instance", "aws_rds_cluster_instance", "aws_redshift_cluster"})
_SCORED_KINDS = frozenset({"resource", "manifest"})
_DOCUMENTS_IN_DOCUMENTS = (
    "source_policy_documents",
    "override_policy_documents",
    "source_json",
    "override_json",
)
# How a bucket becomes public: the rule that finds it, the resource that can hold it, what to call it,
# and the flag of a public access block that takes the effect away. The other two flags only refuse
# such a setting when somebody makes it.
_PUBLIC_BUCKETS = (
    ("CS-AWS-001", "aws_s3_bucket_acl", "public ACL", "ignore_public_acls"),
    ("CS-AWS-002", "aws_s3_bucket_policy", "policy allows any principal", "restrict_public_buckets"),
)
_BUCKETS = ("aws_s3_bucket", "aws_s3_directory_bucket")  # AWS never lets a directory bucket become public
_BUCKET_SETTINGS = "aws_s3_bucket_"


def _belongs_to(kind: str) -> tuple[Sequence[str], str, str] | None:
    """What a companion resource belongs to: the types, the attribute that names it, and a word for it."""
    if kind.startswith(_BUCKET_SETTINGS):
        return _BUCKETS, "bucket", "bucket"
    if kind in LISTENERS:
        return BALANCER_TYPES, "load_balancer_arn", "load balancer"
    if kind in LISTENER_RULES:
        return LISTENERS, "listener_arn", "listener"
    return None


@dataclass(frozen=True)
class Exposure:
    """Reachability of one resource and the path (or reason) behind the verdict."""

    state: str
    path: str = ""


_NOT_MODELLED = Exposure("internal", "")


def compute_score(
    severities: Sequence[Severity],
    exposure: str,
    sensitive: bool,
    combined: int | Sequence[str] = 0,
    sensitivity_reason: str = "",
) -> tuple[float, list[str]]:
    """Risk score (0-100) and the factors that produced it.

    base  = highest severity weight + min(15, 20% of the sum of the other weights)
    score = min(100, base x exposure multiplier x sensitivity multiplier + 10 per combined risk)
    """
    if not severities:
        return 0.0, []
    weights = sorted((SEVERITY_WEIGHTS[s] for s in severities), reverse=True)
    top = max(severities, key=lambda s: SEVERITY_WEIGHTS[s])
    factors = [f"highest severity {top.value}: {weights[0]:g}"]
    others = min(OTHER_FINDINGS_CAP, OTHER_FINDINGS_SHARE * sum(weights[1:]))
    if len(weights) > 1:
        plural = "s" if len(weights) > 2 else ""
        factors.append(f"{len(weights) - 1} other finding{plural}: +{others:g}")
    value = weights[0] + others
    multiplier = EXPOSURE_MULTIPLIER[exposure]
    if multiplier != 1.0:
        label = "internet exposure" if exposure == "internet" else "exposure unknown"
        factors.append(f"{label} x{multiplier:g}")
        value *= multiplier
    if sensitive:
        reason = f" ({sensitivity_reason})" if sensitivity_reason else ""
        factors.append(f"sensitive{reason} x{SENSITIVITY_MULTIPLIER:g}")
        value *= SENSITIVITY_MULTIPLIER
    ids = [f"x{combined}"] if isinstance(combined, int) else list(combined)
    count = combined if isinstance(combined, int) else len(ids)
    if count:
        bonus = min(COMBINED_BONUS_CAP, COMBINED_BONUS * count)
        factors.append(f"combined risk {', '.join(ids)}: +{bonus:g}")
        value += bonus
    return min(100.0, round(value, 1)), factors


class _Signals:
    """Answers "does rule X fail on resource R?" from the built-in rules, whatever is enabled.

    Exposure is a fact about the configuration, so it must not change when a user disables or
    suppresses a rule. Combined-risk findings, by contrast, are built from real findings.
    """

    def __init__(self, graph: ResourceGraph, config: Config, sources: dict[str, str]) -> None:
        self._rules = {rule.id: rule for rule in load_builtin_rules() if rule.check is not None}
        self._context = RuleContext(graph=graph, config=config, sources=sources)
        self._cache: dict[tuple[str, str], str | None] = {}

    def status(self, rule_id: str, resource: Resource) -> str | None:
        """`fail`, `unknown` or None (the rule does not report this resource)."""
        key = (rule_id, resource.id)
        if key not in self._cache:
            rule = self._rules.get(rule_id)
            statuses: set[str] = set()
            if rule is not None and rule.check is not None and resource.type in rule.resource_types:
                try:
                    statuses = {match.status for match in rule.check(resource, self._context)}
                except Exception:  # a signal must never break the scan; no signal means "not established"
                    statuses = set()
            self._cache[key] = "fail" if "fail" in statuses else ("unknown" if statuses else None)
        return self._cache[key]

    def fails(self, rule_id: str, resource: Resource) -> bool:
        return self.status(rule_id, resource) == "fail"


class _Analysis:
    """Exposure and sensitivity of the resources of one scan."""

    def __init__(self, graph: ResourceGraph, signals: _Signals) -> None:
        self.graph = graph
        self.network = graph.view(Network)
        self.cluster = graph.view(Cluster)
        self.signals = signals
        self._exposure: dict[str, Exposure] = {}
        self._behind_balancer: dict[str, Exposure] = {}
        self._kubernetes()
        self._load_balancers()

    # ---- AWS

    def _load_balancers(self) -> None:
        balancers = [balancer for type_name in BALANCER_TYPES for balancer in self.graph.of_type(type_name)]
        schemes = [(balancer, self.network.faces_internet(balancer)) for balancer in balancers]
        for balancer, scheme in schemes:
            if scheme.holds:
                path = f"{balancer.address} ({scheme.why})"
                self._exposure[balancer.id] = Exposure("internet", path)
                self._hand_on(balancer, path)
        for balancer, scheme in schemes:
            if scheme.holds is None:
                self._exposure[balancer.id] = Exposure("unknown", f"{balancer.address}: {scheme.why}")
                self._hand_on(balancer, "", f"behind {balancer.address}, whose {scheme.why}")
        for balancer, scheme in schemes:
            internal = Exposure("internal", f"{balancer.address}: {scheme.why}")
            self._exposure.setdefault(balancer.id, self._behind_balancer.get(balancer.id, internal))

    def _hand_on(self, balancer: Resource, path: str, doubt: str = "") -> None:
        """Whoever reaches a load balancer reaches what stands behind it, and behind that."""
        waiting = [(balancer, path)]
        while waiting:
            front, path = waiting.pop(0)
            for target, group in self.network.targets(front):
                if target.id in self._behind_balancer or target.id == balancer.id:
                    continue
                way = f"{target.address} <- {f'{group} <- ' if group else ''}{path}"
                self._behind_balancer[target.id] = (
                    Exposure("unknown", f"{target.address}: {doubt}") if doubt else Exposure("internet", way)
                )
                if target.type in BALANCER_TYPES:
                    waiting.append((target, way))

    def _by_ways(self, name: str, ways: list[Way], no_address: str, address: str = "") -> Exposure:
        """The exposure of something with an address of its own, from all the ways in.

        `no_address` and `address` are what to say when it has no public address, and when it has one.
        """
        for way in ways:
            if way.holds:
                steps = (f"{name} ({way.address.why})", way.groups.why, way.route.why)
                return Exposure("internet", " <- ".join(step for step in steps if step))
        for way in ways:
            if way.holds is None:
                doubts = [answer.why for answer in (way.address, way.groups, way.route) if answer.holds is None]
                lead = f"{address}; " if address and way.address.holds else ""
                return Exposure("unknown", f"{name}: {lead}{'; '.join(dict.fromkeys(doubts))}")
        way = next((way for way in ways if way.address.holds is not False), ways[0])
        if way.address.holds is False:
            return Exposure("internal", f"{name}: {no_address % way.address.why}")
        why = way.groups.why if way.groups.holds is False else way.route.why
        lead = f"{address}, but " if address and way.address.holds else ""
        return Exposure("internal", f"{name}: {lead}{why}")

    def _instance(self, instance: Resource) -> Exposure:
        return self._by_ways(instance.address, self.network.ways(instance), "no public IP (%s)")

    def _database(self, database: Resource) -> Exposure:
        ways = self.network.database_ways(database)
        return self._by_ways(database.address, ways, "%s", "public address")

    def _cluster(self, cluster: Resource) -> Exposure:
        """A database cluster is reached through its instances."""
        instances = self.graph.referrers(cluster.id, types=["aws_rds_cluster_instance"], via=["cluster_identifier"])
        found = [self.exposure(instance) for instance in instances]
        for state in ("internet", "unknown"):
            for exposure in found:
                if exposure.state == state:
                    sign = " <- " if state == "internet" else ": "
                    return Exposure(state, f"{cluster.address}{sign}{exposure.path}")
        if found:
            return Exposure("internal", f"{cluster.address}: no instance of it can be reached from the internet")
        return _NOT_MODELLED

    def _bucket(self, bucket: Resource) -> Exposure:
        name = bucket.address
        block = public_access_block(bucket, self.graph)
        doubt = ""
        blocked = ""
        for rule_id, companion, why, flag in _PUBLIC_BUCKETS:
            own = [bucket, *self.graph.referrers(bucket.id, types=[companion], via=["bucket"])]
            perhaps = self.graph.undecided_referrers(bucket, [companion], ["bucket"])
            answers = [(holder, self.signals.status(rule_id, holder)) for holder in own]
            public = next((holder for holder, status in answers if status == "fail"), None)
            uncertain = any(status for _, status in answers) or any(self.signals.status(rule_id, r) for r in perhaps)
            if not uncertain:
                continue
            if block.flags[flag]:
                blocked = blocked or f"{name}: public access is blocked by {block.by(flag)}"
            elif public is None:
                doubt = doubt or f"{name}: its ACL or policy is not known statically"
            elif block.flags[flag] is None:
                doubt = doubt or f"{name}: {why}, and it is not known statically whether {flag} is set"
            else:
                step = f" <- {public.address}" if public.id != bucket.id else ""
                return Exposure("internet", f"{name}{step} ({why})")
        if doubt:
            return Exposure("unknown", doubt)
        return Exposure("internal", blocked or f"{name}: no public ACL or policy")

    def _by_signal(self, resource: Resource, rule_id: str, why: str) -> Exposure:
        status = self.signals.status(rule_id, resource)
        if status == "fail":
            return Exposure("internet", f"{resource.address} ({why})")
        if status == "unknown":
            return Exposure("unknown", f"{resource.address}: a deciding value is not known statically")
        return Exposure("internal", "")

    def _function(self, function: Resource) -> Exposure:
        doubt = ""
        for url in self.graph.referrers(function.id, types=["aws_lambda_function_url"], via=["function_name"]):
            status = self.signals.status("CS-AWS-081", url)
            if status == "fail":
                return Exposure("internet", f"{function.address} <- {url.address} (no authentication)")
            if status == "unknown":
                doubt = f"{function.address}: the authentication of {url.address} is not known statically"
        return Exposure("unknown", doubt) if doubt else _NOT_MODELLED

    # ---- Kubernetes

    def _kubernetes(self) -> None:
        behind: dict[str, str] = {}  # the Services and workloads the internet reaches -> how it gets there
        for ingress in self.graph.of_type("Ingress"):
            inside = inside_by(ingress)
            if inside:
                self._exposure[ingress.id] = Exposure("internal", f"{ingress.address}: internal ({inside})")
                continue
            self._exposure[ingress.id] = Exposure("internet", ingress.address)
            for service in self.cluster.services_of(ingress):
                behind.setdefault(service.id, ingress.address)
        for service in self.graph.of_type("Service"):
            spec = service.attributes.get("spec")
            kind = spec.get("type") if isinstance(spec, dict) else None
            kind = kind if isinstance(kind, str) else "ClusterIP"
            addresses = external_addresses(service)
            path = f"{service.address} ({', '.join([kind, *(f'external address {one}' for one in addresses[:1])])})"
            if service.id in behind:
                path = f"{path} <- {behind[service.id]}"
            elif not (
                addresses
                or kind == "NodePort"
                or (kind == "LoadBalancer" and self.signals.fails("CS-K8S-024", service))
            ):
                self._exposure[service.id] = Exposure(
                    "internal", f"{service.address}: {kind} Service that is not reachable from outside the cluster"
                )
                continue
            self._exposure[service.id] = Exposure("internet", path)
            for workload in self.cluster.pods_of(service):
                behind.setdefault(workload.id, f"{workload.address} <- {path}")
        for workload in self.cluster.workloads:
            if workload.id in behind:
                self._exposure[workload.id] = Exposure("internet", behind[workload.id])
            elif self.signals.fails("CS-K8S-007", workload) or self.signals.fails("CS-K8S-012", workload):
                self._exposure[workload.id] = Exposure(
                    "unknown",
                    f"{workload.address}: uses the node's network (hostNetwork or hostPort); "
                    "whether it is reachable depends on the node",
                )
            else:
                self._exposure[workload.id] = Exposure(
                    "internal", f"{workload.address}: no Service or Ingress exposes it"
                )

    # ---- public API

    def exposure(self, resource: Resource) -> Exposure:
        if resource.id not in self._exposure:
            behind = self._behind_balancer.get(resource.id)
            result = behind if behind is not None and behind.state == "internet" else self._own_exposure(resource)
            if behind is not None and result.state == "internal":
                result = behind
            self._exposure[resource.id] = result
        return self._exposure[resource.id]

    def _own_exposure(self, resource: Resource) -> Exposure:
        """The exposure of a resource without the load balancers in front of it."""
        kind = resource.type
        if kind == "aws_instance":
            return self._instance(resource)
        if kind in _PUBLIC_DATABASE_TYPES:
            return self._database(resource)
        if kind == "aws_rds_cluster":
            return self._cluster(resource)
        if kind == "aws_s3_bucket":
            return self._bucket(resource)
        if kind == "aws_eks_cluster":
            return self._by_signal(resource, "CS-AWS-070", "public API endpoint open to the internet")
        if kind == "aws_lambda_function_url":
            return self._by_signal(resource, "CS-AWS-081", "no authentication")
        if kind == "aws_lambda_function":
            return self._function(resource)
        belongs = _belongs_to(kind)
        if belongs is None:
            return _NOT_MODELLED
        parent = self._parent(resource)
        if parent is None:
            return Exposure("unknown", f"{resource.address}: its {belongs[2]} is not in the files")
        inherited = self.exposure(parent)
        lead = f"{resource.address} -> " if inherited.state == "internet" else ""
        return Exposure(inherited.state, f"{lead}{inherited.path}")

    def _parent(self, resource: Resource) -> Resource | None:
        """The resource whose exposure a companion resource shares (bucket settings, listeners)."""
        belongs = _belongs_to(resource.type)
        parents = self.graph.references(resource.id, types=belongs[0], via=[belongs[1]]) if belongs is not None else []
        return parents[0] if parents else None

    def _grants_all(self, policy: Resource, rule_id: str, attribute: str = "policy") -> bool:
        """Whether a policy allows everything, in its own text or in the documents it is made from."""
        if self.signals.fails(rule_id, policy):
            return True
        waiting = self.graph.references(policy.id, types=[DOCUMENT], via=[attribute])
        seen: set[str] = set()
        while waiting:
            document = waiting.pop()
            if document.id in seen:
                continue
            seen.add(document.id)
            if self.signals.fails("CS-AWS-040", document):
                return True
            waiting += self.graph.references(document.id, types=[DOCUMENT], via=_DOCUMENTS_IN_DOCUMENTS)
        return False

    def admin_reason(self, identity: Resource) -> str:
        """Why an IAM identity or policy has administrator rights, or an empty string."""
        if identity.type == "aws_iam_policy":
            grants = self._grants_all(identity, "CS-AWS-040")
            return "it allows every action on every resource" if grants else ""
        if self._grants_all(identity, "CS-AWS-042", "inline_policy"):
            return "an inline policy allows every action on every resource"
        if self.signals.fails("CS-AWS-044", identity):
            return "AdministratorAccess is attached"
        for other in self.graph.referrers(identity.id):
            if other.type in _POLICY_ATTACHMENTS:
                if self.signals.fails("CS-AWS-044", other):
                    return f"AdministratorAccess attached by {other.address}"
                for policy in self.graph.references(
                    other.id, types=["aws_iam_policy"], via=["policy_arn", "policy_arns"]
                ):
                    if self._grants_all(policy, "CS-AWS-040"):
                        return f"{policy.address} allows every action on every resource"
            elif other.type in _INLINE_POLICIES and self._grants_all(other, "CS-AWS-042"):
                return f"inline policy {other.address} allows every action on every resource"
        return ""

    def instance_role(self, instance: Resource) -> tuple[Resource, str] | None:
        """The administrator role an instance runs with, and why it is one."""
        holders = [instance]
        if not instance.attributes.get("iam_instance_profile"):
            holders = self.graph.references(instance.id, types=["aws_launch_template"], via=["launch_template"])
        for holder in holders:
            for profile in self.graph.references(
                holder.id, types=["aws_iam_instance_profile"], via=["iam_instance_profile"]
            ):
                for role in self.graph.references(profile.id, types=["aws_iam_role"], via=["role"]):
                    reason = self.admin_reason(role)
                    if reason:
                        return role, reason
        return None

    def sensitivity(self, resource: Resource) -> str:
        """Why a resource is sensitive, or an empty string."""
        kind = resource.type
        if kind in _DATABASE_TYPES:
            return "database"
        if kind in _BUCKETS or kind.startswith(_BUCKET_SETTINGS):
            return "data bucket"
        if kind in _SECRET_TYPES or (kind == "Secret" and resource.source == "kubernetes"):
            return "secret store"
        if kind == "aws_ssm_parameter" and resource.attributes.get("type") == "SecureString":
            return "secret store"
        if kind == "aws_eks_cluster":
            return "cluster control plane"
        if kind in _IDENTITY_TYPES:
            reason = self.admin_reason(resource)
            return f"administrator identity: {reason}" if reason else ""
        if kind in _POLICY_ATTACHMENTS or kind in _INLINE_POLICIES:
            grants = self.signals.fails("CS-AWS-044", resource) or self._grants_all(resource, "CS-AWS-042")
            return "grants administrator rights" if grants else ""
        if kind in {"ClusterRoleBinding", "RoleBinding"} and resource.source == "kubernetes":
            return "grants cluster-admin" if self.signals.fails("CS-K8S-026", resource) else ""
        if resource.source == "kubernetes":
            administrator = self.cluster.administrator(resource) is not None
            if administrator and kind == "ServiceAccount":
                return "cluster-admin service account"
            account = self.cluster.account_of(resource)
            if administrator and account is not None:
                return f"runs as cluster-admin service account {account[0]}/{account[1]}"
        return ""


def _part(finding: Finding) -> str:
    return f"{finding.rule_id}: {finding.message} ({finding.location.file}:{finding.location.start_line})"


def _combinations(
    resource: Resource, exposure: Exposure, active: dict[str, Finding], analysis: _Analysis
) -> list[tuple[str, str, list[str]]]:
    """Combined risks of one resource as `(rule id, message, parts)`."""
    if exposure.state != "internet":
        return []
    name = resource.address
    lead = f"exposure: {exposure.path}"
    found: list[tuple[str, str, list[str]]] = []
    if resource.source == "kubernetes" and resource.type in POD_SPEC_PATHS:
        if "CS-K8S-001" in active:
            found.append(
                (
                    "CS-RISK-001",
                    f"{name} is reachable from the internet and runs a privileged container",
                    [lead, _part(active["CS-K8S-001"])],
                )
            )
        account, binding = analysis.cluster.account_of(resource), analysis.cluster.administrator(resource)
        if account is not None and binding is not None:
            found.append(
                (
                    "CS-RISK-005",
                    f"{name} is reachable from the internet and runs as cluster-admin service account "
                    f"{account[0]}/{account[1]}",
                    [lead, f"service account {account[0]}/{account[1]} is bound to cluster-admin by {binding.address}"],
                )
            )
    elif resource.type == "aws_instance" and "CS-AWS-032" in active:
        role = analysis.instance_role(resource)
        if role is not None:
            found.append(
                (
                    "CS-RISK-002",
                    f"{name} is reachable from the internet, allows IMDSv1 and runs with administrator role "
                    f"{role[0].address}",
                    [lead, _part(active["CS-AWS-032"]), f"role {role[0].address}: {role[1]}"],
                )
            )
    elif resource.type == "aws_s3_bucket" and "CS-AWS-004" in active:
        found.append(
            (
                "CS-RISK-003",
                f"{name} is public and has no encryption configuration",
                [lead, _part(active["CS-AWS-004"])],
            )
        )
    elif resource.type in {"aws_db_instance", "aws_rds_cluster"} and "CS-AWS-021" in active:
        found.append(
            (
                "CS-RISK-004",
                f"{name} is reachable from the internet and its storage is not encrypted",
                [lead, _part(active["CS-AWS-021"])],
            )
        )
    return found


def assess(
    resources: list[Resource],
    graph: ResourceGraph,
    findings: list[Finding],
    rules: list[Rule],
    config: Config,
    sources: dict[str, str] | None = None,
    suppress: Callable[[Finding], None] | None = None,
) -> tuple[list[ResourceRisk], list[Finding]]:
    """Exposure, sensitivity and score per resource, plus the combined-risk findings.

    Findings that are suppressed do not count. `rules` is the selected rule set: a combined-risk
    rule that is disabled there produces nothing. `suppress` is called on every new combined
    finding so that an accepted one adds nothing to the score either.
    """
    analysis = _Analysis(graph, _Signals(graph, config, sources or {}))
    combined_rules = {rule.id: rule for rule in rules if rule.combined}
    counted: dict[str, list[Finding]] = {}
    for finding in findings:
        if finding.status == "fail" and not finding.suppressed:
            counted.setdefault(finding.resource_id, []).append(finding)

    risks: list[ResourceRisk] = []
    new_findings: list[Finding] = []
    for resource in resources:
        own = counted.get(resource.id, [])
        if not own and resource.kind not in _SCORED_KINDS:
            continue
        exposure = analysis.exposure(resource)
        active: dict[str, Finding] = {}
        for finding in own:
            active.setdefault(finding.rule_id, finding)
        combined_ids: list[str] = []
        for rule_id, message, parts in _combinations(resource, exposure, active, analysis):
            rule = combined_rules.get(rule_id)
            if rule is None:
                continue
            combined = Finding(
                rule_id=rule.id,
                title=rule.title,
                severity=rule.severity,
                category=rule.category,
                resource_id=resource.id,
                resource=resource.address,
                resource_type=resource.type,
                source=resource.source,
                location=Location(
                    file=resource.location.file,
                    start_line=resource.location.start_line,
                    end_line=resource.location.start_line,
                ),
                message=clean_line(message, 400),
                evidence=clean_line("; ".join(parts), 900),
                remediation=rule.remediation,
                fix_snippet=rule.fix_snippet,
                references=list(rule.references),
                status="fail",
                fingerprint=make_fingerprint(rule.id, resource.id, "", "combined"),
                parts=[clean_line(part, 400) for part in parts],
            )
            if suppress is not None:
                suppress(combined)
            if not combined.suppressed:
                combined_ids.append(rule_id)
            new_findings.append(combined)
        reason = analysis.sensitivity(resource)
        score, factors = compute_score([f.severity for f in own], exposure.state, bool(reason), combined_ids, reason)
        risks.append(
            ResourceRisk(
                resource_id=resource.id,
                resource=resource.address,
                resource_type=resource.type,
                location=resource.location,
                score=score,
                exposure=exposure.state,  # type: ignore[arg-type]
                exposure_path=clean_line(exposure.path, 600),
                sensitive=bool(reason),
                sensitivity_reason=reason,
                factors=factors,
                findings=len(own) + len(combined_ids),
            )
        )
    risks.sort(key=lambda r: (-r.score, r.resource_id))
    return risks, new_findings


def describe(risk: ResourceRisk) -> dict[str, Any]:
    """A risk entry as plain data (used by the documentation example and the reports)."""
    return {
        "resource": risk.resource,
        "score": risk.score,
        "exposure": risk.exposure,
        "exposure_path": risk.exposure_path,
        "sensitive": risk.sensitivity_reason or False,
        "factors": risk.factors,
    }
