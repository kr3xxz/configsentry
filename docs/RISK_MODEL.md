# ConfigSentry risk model

A finding says what is wrong with one setting. The risk model says how much that matters for the
resource it belongs to: a database that is unencrypted *and* reachable from the internet is a
different problem from the same database in a private subnet. Everything here is computed by
`src/configsentry/risk.py` from the files alone.

## 1. Exposure

Every resource gets one of three states, with the path or reason that explains it:

| State | Meaning |
|-------|---------|
| `internet` | The files show a complete way in from `0.0.0.0/0` / `::/0`. |
| `internal` | The files show that there is no such way (or the resource type has no network exposure to model). |
| `unknown` | A link in the chain depends on a value or a resource that is not in the files. |

How the state is decided:

| Resource | `internet` when | `internal` when | `unknown` when |
|----------|-----------------|-----------------|----------------|
| `aws_instance` (also through its network interfaces, Elastic IPs and launch template) | it gets a public address of a family (own flag, an Elastic IP, an IPv6 address, or a subnet that assigns them), a security group attached to it admits the internet on that family (ICMP alone does not count), and its subnet routes that family to an internet gateway; or it is a target of an internet-facing load balancer | it gets no public address, or no attached group admits the internet, or its subnet has no such route | an address, a group, a route or a gateway is not known, or comes from outside the files |
| `aws_db_instance`, `aws_rds_cluster_instance`, `aws_redshift_cluster` | `publicly_accessible = true`, an attached security group admits the internet, and its subnets are public | not publicly accessible, or no attached group admits the internet, or all its subnets are private | the flag, a group or a subnet is not known |
| `aws_rds_cluster` (Aurora) | one of its instances is publicly accessible and the cluster's group admits the internet | otherwise | as above |
| `aws_s3_bucket` | a public ACL (CS-AWS-001) or a policy that allows any principal (CS-AWS-002), on the bucket or on its `aws_s3_bucket_acl` / `aws_s3_bucket_policy`, and the public access blocks of the bucket and the account do not take it away (`ignore_public_acls` for an ACL, `restrict_public_buckets` for a policy) | no public ACL or policy, or a block takes it away; an `aws_s3_directory_bucket` is never public | the ACL, the policy or a flag of a block is not known |
| `aws_lb`, `aws_alb`, `aws_elb` | internet-facing (`internal` is not true), not a gateway load balancer, and its own security group (when it has one) admits the internet | `internal = true`, a gateway load balancer, or its own group is closed | `internal` or its group is not known |
| targets of a load balancer | the load balancer is internet-facing (listener -> target group -> attachment, Auto Scaling group, classic attachment, ECS service, Lambda target, or another load balancer) | | the load balancer is `unknown` |
| `aws_eks_cluster` | the public API endpoint is open to `0.0.0.0/0` (CS-AWS-070) | otherwise | a deciding value is not known |
| `aws_lambda_function_url`, `aws_lambda_function` | the function URL has no authentication (CS-AWS-081); the function is found by reference or by its literal name | otherwise | the URL's settings or its function are not known |
| Kubernetes `Service` | type `NodePort`; type `LoadBalancer` open to any source (CS-K8S-024); `externalIPs` outside the private ranges; or a public `Ingress` routes to it | otherwise | |
| Kubernetes `Ingress` | it is an entry point, unless an annotation makes it internal | `alb.ingress.kubernetes.io/scheme: internal`, `kubernetes.io/ingress.class: gce-internal`, `appgw.ingress.kubernetes.io/use-private-ip: "true"` | |
| Kubernetes workloads | a Service that is reachable as above selects its pods (same namespace, selector labels are a subset of the pod labels; a StatefulSet's pods also by their `statefulset.kubernetes.io/pod-name`) | no Service or Ingress exposes it | it uses `hostNetwork` or a `hostPort` |
| companion resources: `aws_s3_bucket_*` (ACL, policy, versioning, ...), load balancer listeners and listener rules | the bucket or load balancer they belong to is (the path starts with `companion -> parent`) | the parent is internal | the parent is unknown, or is not in the files |
| everything else | | not modelled: treated as internal, with an empty path | |

IPv4 and IPv6 are worked out apart: an instance with only a public IPv4 address and a group that is
open only to `::/0` is internal. When the same Kubernetes object (kind, namespace and name) stands in
several folders, each folder is taken for a cluster of its own: an object belongs to the twin that
stands nearest to it (the longest common folder), and an object that stands once belongs to every
folder. Overlays and copies per environment are kept apart that way; files of one application in
several folders still belong together.

Exposure is a statement about the configuration, so it is computed from the built-in checks even when
the user has disabled or suppressed the corresponding rule.

Path examples (real output):

```
aws_instance.web (associate_public_ip_address = true) <- aws_security_group.web (0.0.0.0/0 on tcp 22) <- aws_subnet.public (route to aws_internet_gateway.gw)
aws_instance.app <- aws_lb_target_group.app <- aws_lb.front (internet-facing)
aws_s3_bucket.public <- aws_s3_bucket_acl.public (public ACL)
Deployment/shop/api <- Service/shop/api (ClusterIP) <- Ingress/shop/api
```

## 2. Sensitivity

A resource is sensitive when compromise of it means loss of data, secrets or control:

| Reason | Resources |
|--------|-----------|
| database | RDS instances and clusters, DynamoDB, Redshift, DocumentDB, Neptune, ElastiCache, OpenSearch / Elasticsearch, EFS |
| data bucket | `aws_s3_bucket` and the `aws_s3_bucket_*` resources that configure it |
| secret store | Secrets Manager secrets, KMS keys, `SecureString` SSM parameters, Kubernetes `Secret` |
| cluster control plane | `aws_eks_cluster` |
| administrator identity | an IAM role, user, group or policy with `*` on `*`, an inline admin policy, or AdministratorAccess attached |
| grants administrator rights | a policy attachment that attaches AdministratorAccess, an inline policy with `*` on `*` |
| cluster-admin service account | a `ServiceAccount` bound to the ClusterRole `cluster-admin` (by its name, its user name, the group of its namespace, or the groups of all service accounts or all who sign in), and every workload that runs as one and holds its token |
| grants cluster-admin | a `RoleBinding` or `ClusterRoleBinding` to the ClusterRole `cluster-admin` (other than the built-in one; a namespaced Role of that name is another role) |

## 3. Score

For one resource, using its failing findings that are not suppressed:

```
base  = weight of the most severe finding
        + min(15, 0.2 x sum of the weights of its other findings)
score = min(100, base x exposure multiplier x sensitivity multiplier
                 + 10 for each combined-risk finding (at most 20))
```

| Severity | Weight |   | Exposure | Multiplier |   | Sensitive | Multiplier |
|----------|-------:|---|----------|-----------:|---|-----------|-----------:|
| CRITICAL | 50 |   | internet | 1.5 |   | yes | 1.25 |
| HIGH | 35 |   | unknown | 1.2 |   | no | 1.0 |
| MEDIUM | 20 |   | internal | 1.0 |   | | |
| LOW | 8 |   | | | | | |
| INFO | 2 |   | | | | | |

Why it is built this way:

- The worst finding dominates. Ten LOW findings do not outrank one CRITICAL finding; the other
  findings add at most 15 points.
- Exposure and sensitivity multiply, because they scale how much the same weakness matters.
- A combined-risk finding adds a fixed bonus instead of being counted again as a CRITICAL
  severity: it is built from findings that are already in the base.
- "Needs review" (unknown) findings and suppressed findings do not count. Findings that are only
  hidden by a baseline still count: the risk exists whether or not it is new.
- A resource without findings scores 0, however exposed it is. Exposure alone is not a
  misconfiguration.

The constants live at the top of `risk.py` (`SEVERITY_WEIGHTS`, `EXPOSURE_MULTIPLIER`,
`SENSITIVITY_MULTIPLIER`, `COMBINED_BONUS`). The score is a ranking aid, not a probability.

## 4. Combined-risk findings

When a resource is exposed to the internet and has a second weakness that turns the exposure into a
direct path to compromise, ConfigSentry reports the combination as a finding of its own. It lists its
parts, counts towards `--fail-on`, and can be suppressed like any other finding.

| ID | Severity | Reported when |
|----|----------|---------------|
| CS-RISK-001 | CRITICAL | a workload is reachable from the internet and has a privileged container (CS-K8S-001) |
| CS-RISK-002 | CRITICAL | an instance is reachable from the internet, allows IMDSv1 (CS-AWS-032) and its instance profile has an administrator role |
| CS-RISK-003 | HIGH | a bucket is public and has no encryption configuration (CS-AWS-004) |
| CS-RISK-004 | CRITICAL | a database is reachable from the internet and its storage is not encrypted (CS-AWS-021); for Aurora the finding stands on the cluster |
| CS-RISK-005 | CRITICAL | a workload is reachable from the internet, holds the token of its service account, and that account is bound to `cluster-admin` |

A combined finding needs its parts to be active findings: if CS-K8S-001 is disabled or suppressed for a
workload, CS-RISK-001 is not reported for it.

## 5. Worked example (real output)

`tests/fixtures/risk/aws_databases/main.tf` defines the same unencrypted PostgreSQL instance three
times: reachable from the internet, with a public address behind a security group that only admits
an office range, and private. This is the output of
`scan("tests/fixtures/risk/aws_databases")`, printed by a few lines of Python:

```
aws_db_instance.public_db  score=83.1  exposure=internet  sensitive=database
  path: aws_db_instance.public_db (publicly_accessible = true) <- aws_security_group.db_open (0.0.0.0/0 on tcp 5432)
  finding: CS-RISK-004 CRITICAL Internet-reachable database without storage encryption
  finding: CS-AWS-020 HIGH     RDS instance is publicly accessible
  finding: CS-AWS-021 MEDIUM   RDS storage is not encrypted
  factor:  highest severity HIGH: 35
  factor:  1 other finding: +4
  factor:  internet exposure x1.5
  factor:  sensitive (database) x1.25
  factor:  combined risk CS-RISK-004: +10

aws_db_instance.guarded_db  score=48.8  exposure=internal  sensitive=database
  path: aws_db_instance.guarded_db: public address, but no attached security group admits the internet
  finding: CS-AWS-020 HIGH     RDS instance is publicly accessible
  finding: CS-AWS-021 MEDIUM   RDS storage is not encrypted
  factor:  highest severity HIGH: 35
  factor:  1 other finding: +4
  factor:  sensitive (database) x1.25

aws_db_instance.private_db  score=25.0  exposure=internal  sensitive=database
  path: aws_db_instance.private_db: not publicly accessible
  finding: CS-AWS-021 MEDIUM   RDS storage is not encrypted
  factor:  highest severity MEDIUM: 20
  factor:  sensitive (database) x1.25

combined finding: CS-RISK-004 CRITICAL - aws_db_instance.public_db is reachable from the internet and its storage is not encrypted
  part: exposure: aws_db_instance.public_db (publicly_accessible = true) <- aws_security_group.db_open (0.0.0.0/0 on tcp 5432)
  part: CS-AWS-021: aws_db_instance.public_db does not encrypt its storage (main.tf:25)

top of the resource ranking:
   83.1  internet  aws_db_instance.public_db
   48.8  internal  aws_db_instance.guarded_db
   35.0  internal  aws_security_group.db_open
   25.0  internal  aws_db_instance.private_db
    0.0  internal  aws_security_group.db_office
```

The arithmetic for `aws_db_instance.public_db`:

```
base  = 35 (HIGH, CS-AWS-020) + min(15, 0.2 x 20 (MEDIUM, CS-AWS-021)) = 35 + 4 = 39
score = 39 x 1.5 (internet) x 1.25 (database) + 10 (CS-RISK-004)
      = 73.125 + 10 = 83.125 -> 83.1
```

The same two findings on `guarded_db` give 39 x 1.0 x 1.25 = 48.75 -> 48.8, and the single MEDIUM
finding on `private_db` gives 20 x 1.25 = 25.0. The unencrypted database that is reachable from the
internet ranks first, as intended.

## 6. Limits

- Only relationships that are visible in the scanned files are followed. A security group defined in
  another Terraform root, a route table managed elsewhere, or a remote module leads to `unknown`
  or to a missing hop, never to a guess.
- Network ACLs, prefix lists, WAF rules, NetworkPolicies and service meshes are not modelled.
- Address ranges count as "the internet" when they add up to every IPv4 or every IPv6 address:
  `0.0.0.0/0`, or `0.0.0.0/1` with `128.0.0.0/1`. They are added up within one rule, over the
  inbound rules of one security group whose ports include each other, and over the routes of one
  route table that lead to an internet gateway. Not added up: rules whose port ranges overlap
  without one including the other, rules of different groups, more than 1,000 ranges in one group
  (AWS allows no more), and standalone rules that name their group by a literal id. A list that
  leaves something out, such as everything but the private ranges, is not the internet.
- `NodePort` Services and Ingresses are treated as internet-reachable, because whether the nodes or
  the ingress controller are public is not in the manifests; an Ingress with one of the internal
  annotations above is the exception.
- Gateway API routes (`HTTPRoute` and the others) are not followed. A ClusterRole that grants `*`
  on `*` under another name than `cluster-admin` does not make an administrator, and a token from a
  Secret volume is not seen.
- Folders as clusters is a guess from the layout: a repository that applies files of several folders
  to one cluster can see a Service in one folder called internal while the pods it selects in
  another folder are "internet" through the Ingress of a third (microservices-demo shows this).
- With a Terraform plan alone, an expression for a whole list of blocks that names several
  resources says nothing about which of them a value that is known only after the apply comes from:
  such a route or group is `unknown`.
