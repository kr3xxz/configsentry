# Validation on real-world code (Phase 7)

Sections 1 to 8 were produced on 2026-12-02 by the commands named in each section; the later
sections carry their own dates. The corpora, their commits and licences are in `corpora/SOURCES.md`.
"Before" means ConfigSentry as it left Phase 6 (93 rules); "after" means the state after the fixes
of this phase (97 rules).

Phase 14 (2026-12-22) changed what ConfigSentry reports on these corpora. Section 11 has the
results of that day, on the same commits, and the cause of every finding that differs.

Who judged what: the true/false marks below are mine (the author of the rules), made by reading the
source lines of each sampled finding. The criteria were written into the phase plan before the
sample was drawn. Two of the corpora are vulnerable on purpose, which flatters any scanner's
precision; that is why the four maintained repositories are reported separately in section 4.

## 1. Corpora and how they were scanned

| Corpus | Role | Files scanned (Terraform / YAML) | Resources |
|--------|------|----------------------------------|-----------|
| TerraGoat | vulnerable by design, Terraform (AWS, Azure, GCP, others) | 51 (47 / 4) | 182 |
| Kubernetes Goat | vulnerable by design, Kubernetes | 29 (0 / 29) | 37 |
| terraform-aws-vpc | maintained module with examples | 83 (77 / 6) | 13,322 |
| terraform-aws-s3-bucket | maintained module with examples | 111 (105 / 6) | 3,802 |
| terraform-aws-rds | maintained module with examples | 110 (104 / 6) | 8,679 |
| microservices-demo | maintained demo with hardened manifests | 111 (8 / 103) | 196 |

The resource counts of the three module repositories are high because every example instantiates
the module, and each instance is evaluated with that example's inputs.

```
python -I scripts/corpus_stats.py corpora/<name> ... --out reports/corpus_stats_after.json --findings reports/corpora_after
```

Python runs in isolated mode and from the project root; nothing in a corpus is executed.

## 2. Findings per corpus

| Corpus | Open before | Open after | Critical | High | Medium | Low | Info | Needs review (before -> after) | Notices (before -> after) | Scan time |
|---|---|---|---|---|---|---|---|---|---|---|
| terragoat | 80 | 82 | 1 | 18 | 34 | 29 | 0 | 0 -> 0 | 4 -> 0 | 0.27 s |
| kubernetes-goat | 232 | 210 | 15 | 30 | 61 | 76 | 28 | 0 -> 0 | 11 -> 5 | 0.08 s |
| terraform-aws-vpc | 15 | 15 | 0 | 0 | 0 | 15 | 0 | 10 -> 0 | 10 -> 4 | 1.16 s |
| terraform-aws-s3-bucket | 36 | 36 | 0 | 0 | 0 | 36 | 0 | 37 -> 21 | 22 -> 16 | 0.59 s |
| terraform-aws-rds | 32 | 32 | 0 | 1 | 14 | 17 | 0 | 0 -> 0 | 38 -> 32 | 0.63 s |
| microservices-demo | 188 | 148 | 0 | 0 | 15 | 91 | 42 | 0 -> 0 | 32 -> 16 | 0.27 s |

The severity columns are the "after" state. No file in any corpus failed to parse (0 parse errors
before and after). The remaining notices are all "not scanned": remote Terraform modules (55 module
calls in the three module repositories and the demo) and unrendered Helm templates (5 in Kubernetes
Goat, 13 in the demo).

Exit codes with the default gate (`configsentry scan corpora/<name> --fail-on high`):

| Corpus | Exit code | Verdict line |
|--------|-----------|--------------|
| terragoat | 1 | FAIL - 19 at or above HIGH (82 open, 0 need review) |
| kubernetes-goat | 1 | FAIL - 45 at or above HIGH (210 open, 0 need review) |
| terraform-aws-vpc | 0 | PASS - nothing at or above HIGH (15 open, 0 need review) |
| terraform-aws-s3-bucket | 0 | PASS - nothing at or above HIGH (36 open, 21 need review) |
| terraform-aws-rds | 1 | FAIL - 1 at or above HIGH (32 open, 0 need review) |
| microservices-demo | 0 | PASS - nothing at or above HIGH (148 open, 0 need review) |

Open findings per rule, after:

- **terragoat**: CS-AWS-003 6, CS-AWS-004 5, CS-AWS-005 3, CS-AWS-006 4, CS-AWS-010 1, CS-AWS-020 1,
  CS-AWS-021 10, CS-AWS-022 3, CS-AWS-023 10, CS-AWS-030 1, CS-AWS-032 2, CS-AWS-033 2, CS-AWS-034 2,
  CS-AWS-043 1, CS-AWS-046 3, CS-AWS-060 1, CS-AWS-070 1, CS-AWS-071 1, CS-AWS-072 1, CS-AWS-093 1,
  CS-AWS-110 1, CS-AWS-111 1, CS-AWS-120 1, CS-AWS-121 1, CS-AWS-126 1, CS-AWS-127 1, CS-AWS-129 4,
  CS-SEC-001 1, CS-SEC-002 1, CS-SEC-004 11.
- **kubernetes-goat**: CS-K8S-001 6, CS-K8S-002 11, CS-K8S-003 2, CS-K8S-004 15, CS-K8S-006 11,
  CS-K8S-007 1, CS-K8S-008 4, CS-K8S-009 2, CS-K8S-010 17, CS-K8S-011 9, CS-K8S-013 17, CS-K8S-014 11,
  CS-K8S-015 8, CS-K8S-017 17, CS-K8S-018 17, CS-K8S-021 13, CS-K8S-022 5, CS-K8S-023 1, CS-K8S-025 2,
  CS-K8S-026 1, CS-K8S-030 11, CS-K8S-031 11, CS-K8S-034 15, CS-K8S-035 3.

## 3. Precision on a sample of 50

```
python -I scripts/sample_findings.py reports/corpora_before/terragoat.json reports/corpora_before/kubernetes-goat.json --size 50 --seed 7
```

The sample is drawn with a fixed seed from all open findings of the two vulnerable corpora
(312 before, 292 after). Each finding was read together with the source lines around it; where the
excerpt was not enough, the file was opened.

Criteria (from the phase plan): **true** = the reported condition really is in the code at that
place and the rule's risk applies to it; **false** = the condition is not there, or the rule's
premise does not hold for that resource.

### 3.1 Before the fixes: 45 of 50 true (90%)

| Verdict | Count | Which |
|---------|-------|-------|
| true | 43 | see the table |
| true, severity too high | 2 | CS-K8S-011 (CRITICAL) on `/etc/systemd` and `/etc/cni/net.d`, both mounted read-only by an audit job |
| false: advice cannot be followed | 4 | CS-K8S-002 (three times) and CS-K8S-006 on containers that are privileged. Kubernetes rejects `allowPrivilegeEscalation: false` on a privileged container, and a privileged container keeps all capabilities whatever it drops. CS-K8S-001 already reports these containers. |
| false: not provable from the file | 1 | CS-K8S-022 on a manifest without `metadata.namespace`. Where it runs is decided when it is applied. |

Counting the two findings with the wrong severity as wrong as well gives 43 of 50 (86%).

| # | Corpus | Rule | Resource | Location | Verdict | Why |
|---|---|---|---|---|---|---|
| 1 | kubernetes-goat | CS-K8S-014 | `Job/default/batch-check-job` | `batch-check/job.yaml:11` | true | no seccomp profile |
| 2 | kubernetes-goat | CS-K8S-022 | `Deployment/default/build-code-deployment` | `build-code/deployment.yaml:5` | true | namespace: default |
| 3 | kubernetes-goat | CS-K8S-013 | `Deployment/secure-middleware/cache-store-deployment` | `cache-store/deployment.yaml:36` | true | readOnlyRootFilesystem not set |
| 4 | kubernetes-goat | CS-K8S-015 | `Deployment/secure-middleware/cache-store-deployment` | `cache-store/deployment.yaml:36` | true | no resource limits |
| 5 | kubernetes-goat | CS-K8S-008 | `DaemonSet/default/docker-bench-security` | `docker-bench-security/deployment.yaml:27` | true | hostPID: true |
| 6 | kubernetes-goat | CS-K8S-017 | `DaemonSet/default/docker-bench-security` | `docker-bench-security/deployment.yaml:35` | true | image tag latest or missing |
| 7 | kubernetes-goat | CS-K8S-002 | `DaemonSet/default/docker-bench-security` | `docker-bench-security/deployment.yaml:55` | false | container is privileged: the advice cannot be applied (reported by CS-K8S-001) |
| 8 | kubernetes-goat | CS-K8S-001 | `DaemonSet/default/docker-bench-security` | `docker-bench-security/deployment.yaml:56` | true | securityContext.privileged: true |
| 9 | kubernetes-goat | CS-K8S-031 | `DaemonSet/default/docker-bench-security` | `docker-bench-security/deployment.yaml:58` | true | no readiness probe |
| 10 | kubernetes-goat | CS-K8S-002 | `DaemonSet/default/docker-bench-security` | `docker-bench-security/deployment.yaml:69` | false | container is privileged: the advice cannot be applied (reported by CS-K8S-001) |
| 11 | kubernetes-goat | CS-K8S-011 | `DaemonSet/default/docker-bench-security` | `docker-bench-security/deployment.yaml:107` | true | sensitive host path or runtime socket |
| 12 | kubernetes-goat | CS-K8S-011 | `DaemonSet/default/docker-bench-security` | `docker-bench-security/deployment.yaml:133` | true | sensitive host path or runtime socket |
| 13 | kubernetes-goat | CS-K8S-004 | `Deployment/default/health-check-deployment-simple` | `health-check/deployment-simple-alternative.yaml:21` | true | runAsNonRoot not set on container or pod |
| 14 | kubernetes-goat | CS-K8S-002 | `Deployment/default/health-check-deployment-simple` | `health-check/deployment-simple-alternative.yaml:29` | false | container is privileged: the advice cannot be applied (reported by CS-K8S-001) |
| 15 | kubernetes-goat | CS-K8S-006 | `Deployment/default/health-check-deployment` | `health-check/deployment.yaml:54` | false | container is privileged: dropping capabilities has no effect |
| 16 | kubernetes-goat | CS-K8S-022 | `Job/default/hidden-in-layers` | `hidden-in-layers/deployment.yaml:3` | false | no namespace in the file: 'default' is not provable |
| 17 | kubernetes-goat | CS-K8S-006 | `Job/default/hidden-in-layers` | `hidden-in-layers/deployment.yaml:11` | true | capabilities.drop has no ALL |
| 18 | kubernetes-goat | CS-K8S-013 | `Job/default/hidden-in-layers` | `hidden-in-layers/deployment.yaml:11` | true | readOnlyRootFilesystem not set |
| 19 | kubernetes-goat | CS-K8S-018 | `Deployment/big-monolith/hunger-check-deployment` | `hunger-check/deployment.yaml:72` | true | image without digest |
| 20 | kubernetes-goat | CS-K8S-002 | `Deployment/default/internal-proxy-deployment` | `internal-proxy/deployment.yaml:18` | true | allowPrivilegeEscalation not set; container not privileged |
| 21 | kubernetes-goat | CS-K8S-018 | `Deployment/default/internal-proxy-deployment` | `internal-proxy/deployment.yaml:19` | true | image without digest |
| 22 | kubernetes-goat | CS-K8S-013 | `Deployment/default/internal-proxy-deployment` | `internal-proxy/deployment.yaml:29` | true | readOnlyRootFilesystem not set |
| 23 | kubernetes-goat | CS-K8S-014 | `Deployment/default/internal-proxy-deployment` | `internal-proxy/deployment.yaml:29` | true | no seccomp profile |
| 24 | kubernetes-goat | CS-K8S-031 | `Deployment/default/internal-proxy-deployment` | `internal-proxy/deployment.yaml:29` | true | no readiness probe |
| 25 | kubernetes-goat | CS-K8S-004 | `Job/default/kube-bench-master` | `kube-bench-security/master-job.yaml:28` | true | runAsNonRoot not set on container or pod |
| 26 | kubernetes-goat | CS-K8S-006 | `Job/default/kube-bench-master` | `kube-bench-security/master-job.yaml:28` | true | capabilities.drop has no ALL |
| 27 | kubernetes-goat | CS-K8S-017 | `Job/default/kube-bench-master` | `kube-bench-security/master-job.yaml:29` | true | image tag latest or missing |
| 28 | kubernetes-goat | CS-K8S-011 | `Job/default/kube-bench-master` | `kube-bench-security/master-job.yaml:89` | true, severity too high | /etc/systemd mounted read-only by an audit job; CRITICAL overstates it |
| 29 | kubernetes-goat | CS-K8S-008 | `Job/default/kube-bench-node` | `kube-bench-security/node-job.yaml:9` | true | hostPID: true |
| 30 | kubernetes-goat | CS-K8S-010 | `Job/default/kube-bench-node` | `kube-bench-security/node-job.yaml:53` | true | hostPath volume |
| 31 | kubernetes-goat | CS-K8S-010 | `Job/default/kube-bench-node` | `kube-bench-security/node-job.yaml:62` | true | hostPath volume |
| 32 | kubernetes-goat | CS-K8S-011 | `Job/default/kube-bench-node` | `kube-bench-security/node-job.yaml:81` | true, severity too high | /etc/cni/net.d mounted read-only by an audit job; CRITICAL overstates it |
| 33 | kubernetes-goat | CS-K8S-022 | `Deployment/default/kubernetes-goat-home-deployment` | `kubernetes-goat-home/deployment.yaml:5` | true | namespace: default |
| 34 | kubernetes-goat | CS-K8S-021 | `Deployment/default/kubernetes-goat-home-deployment` | `kubernetes-goat-home/deployment.yaml:14` | true | service account token mounted by default |
| 35 | kubernetes-goat | CS-K8S-014 | `Deployment/default/poor-registry-deployment` | `poor-registry/deployment.yaml:16` | true | no seccomp profile |
| 36 | kubernetes-goat | CS-K8S-022 | `Deployment/default/system-monitor-deployment` | `system-monitor/deployment.yaml:15` | true | namespace: default |
| 37 | terragoat | CS-SEC-002 | `aws_instance.web_host` | `aws/ec2.tf:16` | true | AWS secret key in user data |
| 38 | terragoat | CS-AWS-129 | `aws_subnet.web_subnet` | `aws/ec2.tf:139` | true | map_public_ip_on_launch = true |
| 39 | terragoat | CS-AWS-129 | `aws_subnet.eks_subnet1` | `aws/eks.tf:66` | true | map_public_ip_on_launch = true |
| 40 | terragoat | CS-AWS-070 | `aws_eks_cluster.eks_cluster` | `aws/eks.tf:122` | true | public endpoint, no public_access_cidrs |
| 41 | terragoat | CS-AWS-126 | `aws_neptune_cluster.default` | `aws/neptune.tf:9` | true | storage_encrypted = false |
| 42 | terragoat | CS-AWS-021 | `aws_rds_cluster.app1-rds-cluster` | `aws/rds.tf:1` | true | storage_encrypted not set or false |
| 43 | terragoat | CS-AWS-023 | `aws_rds_cluster.app5-rds-cluster` | `aws/rds.tf:65` | true | deletion_protection not set |
| 44 | terragoat | CS-AWS-023 | `aws_rds_cluster.app6-rds-cluster` | `aws/rds.tf:81` | true | deletion_protection not set |
| 45 | terragoat | CS-AWS-004 | `aws_s3_bucket.data` | `aws/s3.tf:1` | true | no encryption configuration on the bucket |
| 46 | terragoat | CS-AWS-006 | `aws_s3_bucket.data` | `aws/s3.tf:1` | true | no access logging |
| 47 | terragoat | CS-AWS-005 | `aws_s3_bucket.financials` | `aws/s3.tf:42` | true | versioning not enabled |
| 48 | terragoat | CS-AWS-006 | `aws_s3_bucket.financials` | `aws/s3.tf:42` | true | no access logging |
| 49 | terragoat | CS-SEC-004 | `azurerm_mssql_server.mssql3` | `azure/mssql.tf:64` | true | password written in the file |
| 50 | terragoat | CS-SEC-004 | `azurerm_sql_server.example` | `azure/sql.tf:15` | true | password written in the file |

### 3.2 After the fixes: 50 of 50 true

The same command on the "after" reports draws a different sample, because the population changed.
All 50 were read the same way; every one is a real condition at the reported line. The entries that
needed a second look: CS-K8S-002 four times (none of these containers is privileged), CS-K8S-022
twice (both say `namespace: default` explicitly), CS-K8S-011 twice (both are container runtime
sockets), CS-K8S-034 three times (the read-only audit mounts, now HIGH), CS-K8S-025 on a Role that
reads every resource in its namespace, and CS-SEC-004 on `variable "password"` with a literal
default.

| # | Corpus | Rule | Resource | Location | Verdict | Why |
|---|---|---|---|---|---|---|
| 1 | kubernetes-goat | CS-K8S-025 | `ClusterRole/all-your-base` | `templates/clusterrole.yaml:8` | true | wildcard in an RBAC rule |
| 2 | kubernetes-goat | CS-K8S-002 | `Job/default/batch-check-job` | `batch-check/job.yaml:11` | true | allowPrivilegeEscalation not set; container not privileged |
| 3 | kubernetes-goat | CS-K8S-014 | `Job/default/batch-check-job` | `batch-check/job.yaml:11` | true | no seccomp profile |
| 4 | kubernetes-goat | CS-K8S-017 | `Job/default/batch-check-job` | `batch-check/job.yaml:12` | true | image tag latest or missing |
| 5 | kubernetes-goat | CS-K8S-022 | `Deployment/default/build-code-deployment` | `build-code/deployment.yaml:5` | true | namespace: default |
| 6 | kubernetes-goat | CS-K8S-002 | `Deployment/default/build-code-deployment` | `build-code/deployment.yaml:16` | true | allowPrivilegeEscalation not set; container not privileged |
| 7 | kubernetes-goat | CS-K8S-004 | `Deployment/default/build-code-deployment` | `build-code/deployment.yaml:16` | true | runAsNonRoot not set on container or pod |
| 8 | kubernetes-goat | CS-K8S-030 | `Deployment/default/build-code-deployment` | `build-code/deployment.yaml:16` | true | no liveness probe |
| 9 | kubernetes-goat | CS-K8S-002 | `Deployment/secure-middleware/cache-store-deployment` | `cache-store/deployment.yaml:36` | true | allowPrivilegeEscalation not set; container not privileged |
| 10 | kubernetes-goat | CS-K8S-004 | `Deployment/secure-middleware/cache-store-deployment` | `cache-store/deployment.yaml:36` | true | runAsNonRoot not set on container or pod |
| 11 | kubernetes-goat | CS-K8S-007 | `DaemonSet/default/docker-bench-security` | `docker-bench-security/deployment.yaml:29` | true | hostNetwork: true |
| 12 | kubernetes-goat | CS-K8S-017 | `Deployment/default/health-check-deployment-simple` | `health-check/deployment-simple-alternative.yaml:22` | true | image tag latest or missing |
| 13 | kubernetes-goat | CS-K8S-018 | `Deployment/default/health-check-deployment-simple` | `health-check/deployment-simple-alternative.yaml:22` | true | image without digest |
| 14 | kubernetes-goat | CS-K8S-001 | `Deployment/default/health-check-deployment-simple` | `health-check/deployment-simple-alternative.yaml:30` | true | securityContext.privileged: true |
| 15 | kubernetes-goat | CS-K8S-011 | `Deployment/default/health-check-deployment-simple` | `health-check/deployment-simple-alternative.yaml:60` | true | sensitive host path or runtime socket |
| 16 | kubernetes-goat | CS-K8S-015 | `Deployment/default/health-check-deployment` | `health-check/deployment.yaml:16` | true | no resource limits |
| 17 | kubernetes-goat | CS-K8S-004 | `Deployment/default/health-check-deployment` | `health-check/deployment.yaml:54` | true | runAsNonRoot not set on container or pod |
| 18 | kubernetes-goat | CS-K8S-030 | `Deployment/default/health-check-deployment` | `health-check/deployment.yaml:54` | true | no liveness probe |
| 19 | kubernetes-goat | CS-K8S-011 | `Deployment/default/health-check-deployment` | `health-check/deployment.yaml:93` | true | sensitive host path or runtime socket |
| 20 | kubernetes-goat | CS-K8S-025 | `Role/big-monolith/secret-reader` | `hunger-check/deployment.yaml:14` | true | wildcard in an RBAC rule |
| 21 | kubernetes-goat | CS-K8S-004 | `Deployment/big-monolith/hunger-check-deployment` | `hunger-check/deployment.yaml:71` | true | runAsNonRoot not set on container or pod |
| 22 | kubernetes-goat | CS-K8S-006 | `Deployment/big-monolith/hunger-check-deployment` | `hunger-check/deployment.yaml:71` | true | capabilities.drop has no ALL |
| 23 | kubernetes-goat | CS-K8S-014 | `Deployment/big-monolith/hunger-check-deployment` | `hunger-check/deployment.yaml:71` | true | no seccomp profile |
| 24 | kubernetes-goat | CS-K8S-022 | `Deployment/default/internal-proxy-deployment` | `internal-proxy/deployment.yaml:5` | true | namespace: default |
| 25 | kubernetes-goat | CS-K8S-018 | `Deployment/default/internal-proxy-deployment` | `internal-proxy/deployment.yaml:19` | true | image without digest |
| 26 | kubernetes-goat | CS-K8S-002 | `Job/default/kube-bench-master` | `kube-bench-security/master-job.yaml:28` | true | allowPrivilegeEscalation not set; container not privileged |
| 27 | kubernetes-goat | CS-K8S-018 | `Job/default/kube-bench-master` | `kube-bench-security/master-job.yaml:29` | true | image without digest |
| 28 | kubernetes-goat | CS-K8S-034 | `Job/default/kube-bench-master` | `kube-bench-security/master-job.yaml:77` | true | sensitive host path, mounted read-only |
| 29 | kubernetes-goat | CS-K8S-010 | `Job/default/kube-bench-master` | `kube-bench-security/master-job.yaml:82` | true | hostPath volume |
| 30 | kubernetes-goat | CS-K8S-034 | `Job/default/kube-bench-master` | `kube-bench-security/master-job.yaml:98` | true | sensitive host path, mounted read-only |
| 31 | kubernetes-goat | CS-K8S-034 | `Job/default/kube-bench-master` | `kube-bench-security/master-job.yaml:113` | true | sensitive host path, mounted read-only |
| 32 | kubernetes-goat | CS-K8S-010 | `Job/default/kube-bench-node` | `kube-bench-security/node-job.yaml:62` | true | hostPath volume |
| 33 | kubernetes-goat | CS-K8S-021 | `Deployment/default/poor-registry-deployment` | `poor-registry/deployment.yaml:14` | true | service account token mounted by default |
| 34 | kubernetes-goat | CS-K8S-035 | `Secret/default/goatvault` | `system-monitor/deployment.yaml:8` | true | Secret manifest with a literal value |
| 35 | kubernetes-goat | CS-K8S-009 | `Deployment/default/system-monitor-deployment` | `system-monitor/deployment.yaml:26` | true | hostIPC: true |
| 36 | terragoat | CS-SEC-004 | `var.password` | `aws/consts.tf:42` | true | password written in the file |
| 37 | terragoat | CS-AWS-033 | `aws_instance.web_host` | `aws/ec2.tf:8` | true | public address and security group open to the internet |
| 38 | terragoat | CS-SEC-001 | `aws_instance.web_host` | `aws/ec2.tf:15` | true | AWS access key id in user data |
| 39 | terragoat | CS-SEC-002 | `aws_instance.web_host` | `aws/ec2.tf:16` | true | AWS secret key in user data |
| 40 | terragoat | CS-AWS-093 | `aws_elb.weblb` | `aws/elb.tf:9` | true | lb_protocol http |
| 41 | terragoat | CS-AWS-043 | `aws_iam_access_key.user` | `aws/iam.tf:21` | true | long-lived access key resource |
| 42 | terragoat | CS-AWS-021 | `aws_rds_cluster.app6-rds-cluster` | `aws/rds.tf:81` | true | storage_encrypted not set or false |
| 43 | terragoat | CS-AWS-023 | `aws_rds_cluster.app8-rds-cluster` | `aws/rds.tf:113` | true | deletion_protection not set |
| 44 | terragoat | CS-AWS-023 | `aws_rds_cluster.app9-rds-cluster` | `aws/rds.tf:130` | true | deletion_protection not set |
| 45 | terragoat | CS-AWS-004 | `aws_s3_bucket.financials` | `aws/s3.tf:42` | true | no encryption configuration on the bucket |
| 46 | terragoat | CS-AWS-006 | `aws_s3_bucket.financials` | `aws/s3.tf:42` | true | no access logging |
| 47 | terragoat | CS-AWS-004 | `aws_s3_bucket.data_science` | `aws/s3.tf:89` | true | no encryption configuration on the bucket |
| 48 | terragoat | CS-SEC-004 | `azurerm_mssql_server.mssql2` | `azure/mssql.tf:45` | true | password written in the file |
| 49 | terragoat | CS-SEC-004 | `azurerm_mssql_server.mssql5` | `azure/mssql.tf:102` | true | password written in the file |
| 50 | terragoat | CS-SEC-004 | `azurerm_sql_server.example` | `azure/sql.tf:15` | true | password written in the file |

This is one sample of 50, judged by the author, on code that is insecure on purpose. It shows that
the reported conditions are real; it does not show how many findings a team would act on.

## 4. The maintained repositories: every finding explained

These four repositories are examples and reusable modules, not production. No finding on them is a
scanner error after the fixes; they are true by the letter of the rule and mostly hygiene. The counts
are those of 2 December; section 11.2 explains each change since then.

| Corpus | Rule | Count | What it is |
|--------|------|-------|------------|
| terraform-aws-vpc | CS-AWS-127 (LOW) | 15 | One per example that creates a VPC without flow logs. The examples that switch flow logs on are not reported. |
| terraform-aws-s3-bucket | CS-AWS-006 (LOW) | 21 | Example buckets without access logging. |
| terraform-aws-s3-bucket | CS-AWS-005 (LOW) | 15 | Example buckets without versioning. |
| terraform-aws-rds | CS-AWS-023 (LOW) | 17 | Examples set `deletion_protection = false` so that they can be destroyed. |
| terraform-aws-rds | CS-AWS-022 (MEDIUM) | 14 | Examples set `backup_retention_period` to 0 or 1 (8 times 1, 5 times 0, once unset). Read replicas are not reported. |
| terraform-aws-rds | CS-SEC-004 (HIGH) | 1 | `examples/complete-mssql`: a directory service password written in the file. It is an example value, and it is a password in source. This is the one finding that fails the default gate. |
| microservices-demo | CS-K8S-014 (LOW) | 42 | The manifests set most of the restricted profile but no `seccompProfile`. |
| microservices-demo | CS-K8S-021 (LOW) | 38 | Service account token mounted by default; no role binding in the scan uses these accounts. |
| microservices-demo | CS-K8S-018 (INFO) | 37 | Images referenced by tag, not by digest. |
| microservices-demo | CS-K8S-017 (MEDIUM) | 12 | `image: adservice` and similar, without a tag. A build tool fills the tag in at deploy time; the file as written floats. |
| microservices-demo | CS-K8S-015 / 030 / 031 (LOW, INFO) | 5 each | Init containers, a load generator and a collector without limits or probes. |
| microservices-demo | CS-K8S-024 (MEDIUM) | 3 | The public front end is a LoadBalancer without source ranges. Intended; the same Service appears in three copies of the manifests. |
| microservices-demo | CS-K8S-013 (LOW) | 1 | One container sets `readOnlyRootFilesystem: false`. |

The demo repository keeps the same manifests in three places (`kubernetes-manifests/`,
`kustomize/base/`, `release/`), which triples its counts.

What still needs review, all in terraform-aws-s3-bucket (21): CS-AWS-002 nine times (bucket policies
assembled with `replace()` from ARNs that exist only after apply), CS-AWS-040/041/046 six times (one
policy written as text with an interpolated bucket ARN, one statement built from a collection that
is not in the files), CS-AWS-005 three times (versioning status passed through a variable map),
CS-AWS-045 twice (trust policy with principals from a variable) and CS-AWS-044 once (policy ARN from
`each.value`). These are honest "cannot know from the files" answers. Two improvements would remove
most of them and are listed in section 8.

False positives found here and fixed (section 5): a `GOOGLE_API_KEY_VAL` placeholder reported as a
HIGH secret, 39 "default namespace" findings on manifests without a namespace, 16 false "needs
review" items, and 4 to 16 "skipped" notices per repository for YAML files that are not manifests.

## 5. What was fixed, and the regression test for each

| # | Finding from the corpora | Fix | Regression test or fixture |
|---|--------------------------|-----|----------------------------|
| 1 | CS-K8S-002, 006 and 014 repeated on privileged containers (sample: 4 of 50) | The three rules skip a container with `privileged: true`; CS-K8S-001 reports it | `tests/fixtures/kubernetes/CS-K8S-002`, `-006`, `-014` `/pass/near_miss_privileged.yaml` |
| 2 | CS-K8S-022 on manifests without a namespace (sample: 1; demo: 39) | Only an explicit `namespace: default` is reported | `CS-K8S-022/pass/near_miss_no_namespace.yaml`, `fail/main.yaml` |
| 3 | CS-K8S-011 CRITICAL on read-only audit mounts (sample: 2) | New selector `@host_volumes` knows how each volume is mounted. CRITICAL stays for writable mounts and runtime sockets; read-only mounts of sensitive paths are the new CS-K8S-034 (HIGH). `/var/lib/etcd` and any `*.sock` under `/run` joined the sensitive paths | `CS-K8S-034/*`, `CS-K8S-011/fail/near_miss_writable.yaml`, `CS-K8S-011/pass/near_miss_read_only.yaml` |
| 4 | `GOOGLE_API_KEY: GOOGLE_API_KEY_VAL` reported as a secret (demo) | A value that repeats its own name is a placeholder | `CS-K8S-020/pass/near_miss.yaml`, `test_a_value_that_repeats_its_own_name_is_a_placeholder` |
| 5 | JSON inside a Secret counted as a template because it ends in `}}` (found while writing fix 9) | A template is `{{ ... }}`, not any `}}` | `test_literal_values_that_look_like_secrets` |
| 6 | `no attribute 'not_actions'` gave "needs review" (vpc, s3-bucket) | Reading an attribute an object does not have yields null, as Terraform does for optional attributes | `test_an_attribute_the_object_does_not_have_is_not_set` |
| 7 | `data....assume_role[0].json` was not followed (6 "needs review") | A counted policy document is rendered through its index | `test_a_counted_policy_document_is_followed_through_its_index` |
| 8 | Fully templated security group rules and policy statements gave 3 to 4 "needs review" each | An `all` whose every part is unknown is not a review item; a statement whose whole content is unknown is skipped; a rule of unknown direction with unknown source and ports is skipped. One known dangerous half still needs review | `tests/test_validation_regressions.py` (six tests) |
| 9 | Miss: Secret manifests with literal base64 values (Kubernetes Goat) | New rule CS-K8S-035 (HIGH), one finding per Secret; known credential formats inside a Secret keep their own rule, also inside base64 | `CS-K8S-035/*` |
| 10 | Miss: classic load balancer with an HTTP listener (TerraGoat) | New rule CS-AWS-093 (MEDIUM) | `CS-AWS-093/*` |
| 11 | Miss: Elasticsearch domain policy open to any principal (TerraGoat) | New rule CS-AWS-121 (HIGH), also for OpenSearch and inline policies | `CS-AWS-121/*` |
| 12 | "skipped" notices for CI workflows, values files, `Chart.yaml` | A YAML file without any manifest is ignored silently; a stray document between manifests is still reported | `test_yaml_file_that_is_not_a_manifest_is_ignored_silently`, `test_chart_and_kustomization_files_are_not_reported_either` |

## 6. Misses

Found by listing every AWS resource in TerraGoat and every object in Kubernetes Goat that had no
finding, and reading those files and the projects' own descriptions.

| Miss | Decision |
|------|----------|
| TerraGoat `elb.tf`: classic ELB serving plain HTTP | Fixed: CS-AWS-093 |
| TerraGoat `es.tf`: domain access policy allows every AWS principal | Fixed: CS-AWS-121 |
| Kubernetes Goat: three Secret manifests with their values in the file | Fixed: CS-K8S-035 |
| TerraGoat `providers.tf` and `lambda.tf`: `AKIAIOSFODNN7EXAMPLE` and its secret key | Not reported, on purpose. These are the example keys from the AWS documentation, not credentials. A real key in the same places is reported (CS-SEC-001/002, CS-AWS-080); the keys in `ec2.tf` user data, which are not the documentation values, are reported. Checkov reports all of them. |
| TerraGoat: Azure, GCP, Alibaba and Oracle resources (about half the repository) | Out of scope: ConfigSentry's Terraform rules are for AWS. The secret rules do apply to any Terraform, which is where the 8 Azure password findings come from. |
| TerraGoat `es.tf`: no HTTPS enforcement, no node-to-node encryption, domain not in a VPC | Not implemented. Candidates for a later rule pack. |
| TerraGoat: default security group of a VPC not locked down | Not implemented. Candidate. |
| TerraGoat `lambda.tf`: no VPC, no dead-letter queue, no tracing, deprecated runtime | Out of scope: operations hygiene rather than exposure. |
| TerraGoat: port 80 open to the internet, unrestricted egress | Not reported, on purpose: a public web port is normal, and egress filtering is not modelled. |
| Kubernetes Goat: pods without a NetworkPolicy | Not reported, on purpose: a policy defined elsewhere would make the finding false, and absence across files is not provable. |
| Kubernetes Goat: Helm chart templates (5 files) | Reported as "not scanned"; they have to be rendered first. |
| Kubernetes Goat: a Dockerfile with an embedded secret | Out of scope: Dockerfiles are not scanned. |

## 7. Comparison with Checkov

Checkov 3.4.14, installed in its own environment inside the project (`.venv-checkov`, because it
needs an older `networkx` than ConfigSentry pins), run without an account or token, with
`--skip-download`, and with the proxy variables pointing at a closed local port so that no request
could leave:

```
python -I -m checkov.main -d corpora/terragoat --framework terraform secrets --skip-download -o json --quiet --compact --soft-fail
python -I -m checkov.main -d corpora/kubernetes-goat --framework kubernetes secrets --skip-download -o json --quiet --compact --soft-fail
python -I scripts/compare_checkov.py terraform reports/corpora_after/terragoat.json reports/checkov/terragoat.json --prefix terraform/aws/
python -I scripts/compare_checkov.py kubernetes reports/corpora_after/kubernetes-goat.json reports/checkov/kubernetes-goat.json
```

Checkov reported 483 failed checks on TerraGoat (219 of them in `terraform/aws/`) and 274 on
Kubernetes Goat. Checks were paired by what they are about, by reading both tools' output; the
pairs are in `scripts/compare_checkov.py`. Resources are compared by address. No rule logic or text
was taken from Checkov.

### 7.1 TerraGoat, AWS folder: paired checks

| ConfigSentry | Checkov | Both | Only ConfigSentry | Only Checkov | Decision on the difference |
|---|---|---|---|---|---|
| CS-AWS-003 public access block | CKV2_AWS_6 | 6 | 0 | 0 | |
| CS-AWS-004 bucket encryption | CKV_AWS_145 | 5 | 0 | 0 | Same buckets; Checkov asks for a KMS key, ConfigSentry for any explicit configuration |
| CS-AWS-005 versioning | CKV_AWS_21 | 3 | 0 | 0 | |
| CS-AWS-006 access logging | CKV_AWS_18 | 4 | 0 | 1 | Checkov also reports the bucket that receives the logs. ConfigSentry exempts log targets on purpose: logging a log bucket into itself is not wanted. ConfigSentry's answer stands. |
| CS-AWS-010 SSH from the internet | CKV_AWS_24 | 1 | 0 | 0 | |
| CS-AWS-020 public database | CKV_AWS_17 | 1 | 0 | 0 | |
| CS-AWS-021 storage encryption | CKV_AWS_16, CKV_AWS_96 | 10 | 0 | 0 | |
| CS-AWS-022 backup retention | CKV_AWS_133 | 2 | 1 | 0 | `app2-rds-cluster` sets one day. Checkov's paired check covers instances only. ConfigSentry is right. |
| CS-AWS-023 deletion protection | CKV_AWS_139, CKV_AWS_293 | 10 | 0 | 0 | |
| CS-AWS-030 volume encryption | CKV_AWS_3 | 1 | 0 | 0 | |
| CS-AWS-032 IMDSv1 | CKV_AWS_79 | 2 | 0 | 0 | |
| CS-AWS-034 instance disk encryption | CKV_AWS_8 | 2 | 0 | 0 | |
| CS-AWS-046 broad IAM policy | CKV_AWS_355, 356, 290, 289, 288, 287, 286, 111, 109 | 3 | 0 | 0 | Same three policies; Checkov splits the topic into nine checks |
| CS-AWS-060 key rotation | CKV_AWS_7 | 1 | 0 | 0 | |
| CS-AWS-070 / 071 / 072 EKS | CKV_AWS_38, 58, 37 | 1 each | 0 | 0 | |
| CS-AWS-093 classic ELB over HTTP | CKV_AWS_376 | 1 | 0 | 0 | A miss before this phase |
| CS-AWS-110 / 111 ECR | CKV_AWS_51, 163 | 1 each | 0 | 0 | |
| CS-AWS-120 search domain encryption | CKV_AWS_5 | 1 | 0 | 0 | |
| CS-AWS-121 policy for any principal | CKV_AWS_283 | 0 | 1 | 1 | The same policy: Checkov names the policy document, ConfigSentry the resource that uses it. Agreement in substance. A miss before this phase. |
| CS-AWS-126 Neptune encryption | CKV_AWS_44 | 1 | 0 | 0 | |
| CS-AWS-127 flow logs | CKV2_AWS_11 | 1 | 0 | 0 | |
| CS-AWS-129 public IPs in subnet | CKV_AWS_130 | 4 | 0 | 0 | |
| CS-SEC-001 / 002 AWS keys | CKV_AWS_46, 41, 45, CKV_SECRET_2 | 1 | 0 | 5 | The keys in `ec2.tf` are reported by both (Checkov additionally per file). The other four are the AWS documentation example keys in the provider and the Lambda function: Checkov reports them, ConfigSentry does not, on purpose (section 6). For a training repository Checkov's answer is the intended one; for real code the example keys are not a leak. |

In the 26 pairs both tools report the same 65 resources; 2 are reported only by ConfigSentry and 7
only by Checkov, and each of those 9 is explained above.

ConfigSentry rules with findings here and no paired Checkov result: CS-AWS-033 (instance with a
public address and an open security group, 2), CS-AWS-043 (long-lived access key, 1), CS-SEC-004
(passwords written in the file, 2 in the AWS folder).

Checkov checks with results here and no ConfigSentry rule: 57 check ids, 135 results. By topic:
customer-managed KMS keys instead of default encryption; replication, lifecycle and event
notifications for buckets; database IAM authentication, log exports, monitoring, Multi-AZ, backtrack
and tag copying; Lambda concurrency, dead-letter queue, VPC, tracing and code signing; search-domain
logging, dedicated masters, VPC placement and TLS policy; security group descriptions, egress and
port 80; ELB access logs. Most are resilience or operations checks that ConfigSentry leaves out on
purpose (decision D-011 and the severity scale). The security-relevant ones are listed as candidates
in section 6.

### 7.2 Kubernetes Goat: paired checks

| ConfigSentry | Checkov | Both | Only ConfigSentry | Only Checkov | Decision on the difference |
|---|---|---|---|---|---|
| CS-K8S-001 privileged | CKV_K8S_16 | 4 | 0 | 0 | |
| CS-K8S-002 privilege escalation | CKV_K8S_20 | 10 | 0 | 4 | The four are the privileged workloads. ConfigSentry reports them once, as privileged (fix 1). No workload is lost: all four are in the row above. |
| CS-K8S-003 / 004 root | CKV_K8S_23, 40 | 14 | 0 | 0 | |
| CS-K8S-006 capabilities | CKV_K8S_28, 37 | 10 | 0 | 4 | Same four privileged workloads, same reason |
| CS-K8S-007 / 008 / 009 host namespaces | CKV_K8S_19, 17, 18 | 1 / 4 / 2 | 0 | 0 | |
| CS-K8S-011 sensitive host path | CKV_K8S_27 | 3 | 1 | 0 | Checkov's check is about the Docker socket. ConfigSentry also reports a writable mount of another sensitive path. ConfigSentry is right. |
| CS-K8S-013 read-only root | CKV_K8S_22 | 14 | 0 | 0 | |
| CS-K8S-014 seccomp | CKV_K8S_31 | 10 | 0 | 4 | Same four privileged workloads |
| CS-K8S-015 limits | CKV_K8S_11, 13 | 8 | 0 | 0 | |
| CS-K8S-017 image tag | CKV_K8S_14 | 14 | 0 | 0 | |
| CS-K8S-018 image digest | CKV_K8S_43 | 14 | 0 | 0 | |
| CS-K8S-021 token mount | CKV_K8S_38 | 13 | 0 | 1 | The service account of that workload is bound to a role in the same file, so it uses its token. ConfigSentry leaves it out on purpose; the over-broad role itself is reported (CS-K8S-025). |
| CS-K8S-022 default namespace | CKV_K8S_21 | 5 | 0 | 15 | The 15 have no namespace in the file. Checkov assumes `default`; ConfigSentry no longer does (fix 2). For this repository the assumption happens to be true; in general it is not provable. |
| CS-K8S-025 RBAC wildcards | CKV_K8S_49 | 1 | 1 | 1 | The same ClusterRole under two spellings of its name. Agreement. |
| CS-K8S-030 / 031 probes | CKV_K8S_8, 9 | 10 each | 0 | 0 | |
| CS-K8S-035 Secret values in the file | CKV_SECRET_6 | 1 | 1 | 1 | Checkov's entropy check misses one Secret that ConfigSentry reports, and reports a Dockerfile, which ConfigSentry does not scan. |
| CS-K8S-005 added capabilities | CKV_K8S_25 | 0 | 0 | 1 | A privileged container that also adds a capability. Reported as privileged. |

Across the 20 pairs both tools report the same 148 workload-level results; 3 only ConfigSentry, 31
only Checkov. Of those 31, 12 are the deliberate "report a privileged container once", 15 are the
namespace assumption, and 4 are explained in their rows.

ConfigSentry rules with findings here and no paired Checkov result: CS-K8S-010 (other host paths),
CS-K8S-023 (NodePort), CS-K8S-026 (cluster-admin binding), CS-K8S-034 (sensitive paths read-only).

Checkov checks with results here and no ConfigSentry rule: 11 ids, 57 results: pods without a
NetworkPolicy (12), CPU and memory requests (16), "apply a security context" (23, covered by the
specific rules), secrets as files rather than environment variables (1), and four checks on
escalation-capable ClusterRoles that hit the wildcard role ConfigSentry already reports.

### 7.3 Reading of the comparison

On the topics both tools cover, they agree on almost every resource, and every difference traces to
a stated design choice (compared again on 22 December: section 11.3). Checkov covers far more topics. ConfigSentry adds the combined view (CS-AWS-033
and the risk stage), read-only versus writable host mounts, and plain-password detection; it does not
try to match Checkov's breadth in resilience and operations checks.

## 8. What the false positives and misses say about the parser and the rule language

- **The evaluator was the main source of noise, not the rules.** Three patterns that every reusable
  module uses produced almost all false "needs review" items: `count = cond ? 1 : 0` with `[0]`,
  optional object attributes, and blocks generated from collections that are not in the files. All
  three were fixed at the root (fixes 6, 7, 8) in the one loop back to Phases 2 and 3 that the plan
  allows.
- **"Unknown" needed a second level.** A condition where one part is known to be dangerous and one
  part is missing deserves a look; a condition where nothing is known does not. The rule language
  now tells the two apart.
- **Rules that depend on each other need an owner.** Privileged containers, sensitive mounts and
  Secret manifests each had findings that overlapped or contradicted the advice of another rule.
  Each topic now has one rule that reports it.
- **Absence is only a finding when the file is the whole truth.** A missing namespace, a missing
  NetworkPolicy, a YAML file without `kind`: in each case the first version treated "not in this
  file" as "not there".
- Two limits remain and explain the 21 open review items: policy text with interpolated values is
  not parsed into statements (the `jsonencode` form is), and `for_each` resources are one
  representative instance, so `each.value` is unknown even when the collection is a literal. Both
  are candidates for later work; neither produces a wrong finding.

## 9. Performance

```
python scripts/make_synthetic_corpus.py scratch/perf-corpus --files 1000 --seed 7
python scripts/measure_performance.py scratch/perf-corpus [--format html|json]
```

1,000 files (500 Terraform in 25 module directories, 500 Kubernetes), 2.27 MB, 8,559 resources,
6,655 findings. Each run is a fresh process on this machine (Windows 11, CPU only), while other
programs were running.

| Measurement | Result |
|-------------|--------|
| Scan only, 8 runs | 5.26 to 5.33 s in seven runs; 9.46 s in the first run after the files were written |
| Whole process (imports + scan), same runs | 5.68 to 5.76 s; 9.89 s for the first run |
| Scan + HTML report (23.5 MB) | 6.85 s, peak memory 319 MB |
| Scan + JSON report (14.0 MB) | 6.02 s, peak memory 225 MB |
| Peak memory, scan only | 191 to 192 MB (peak working set of the process) |
| After the evaluator work budget of Phase 8, scan only, 6 consecutive runs | 5.39 to 6.01 s (whole process 5.88 to 6.61 s) |
| Slowest run seen, started right after a CPU-heavy job on this shared machine | scan 9.99 s, whole process 10.58 s |
| Target (Phases 7 and 8; sections 9.1 and 9.2 have the later measurements) | scan under 10 s: met in all 19 measured runs; typical 5.3 to 5.6 s, slowest 9.99 s |

Where the time goes (cProfile of one scan, which itself takes 19.4 s under the profiler): the HCL
parser 41%, the YAML parser 41%, everything ConfigSentry does on top (evaluation, graph, 97 rules,
risk) the remaining 18%. The slowest rule takes 0.16 s for all 8,559 resources. The target was met,
so nothing was optimised. The two obvious levers, if needed later, are parsing files in parallel and
a compiled YAML parser (not installed in this environment).

### 9.1 Re-measured in the final audit (Phase 9): the result depends on the core

The processor of this machine is an Intel Core i7-14700K with 8 performance cores (16 threads) and
12 efficiency cores. Which kind of core Windows gives a process depends on what else is running.
Same corpus, same script, final state of the code:

| Measurement | Scan only | Whole process |
|-------------|-----------|---------------|
| Five consecutive runs while another session ran a multi-core job on this machine | 11.02 to 12.21 s | 11.77 to 12.98 s |
| Pinned to the performance cores (`start /affinity FFFF`), 2 runs | 5.32 and 5.40 s | 5.75 and 5.84 s |
| Pinned to the efficiency cores (`start /affinity FFF0000`), 2 runs | 11.33 and 12.20 s | 12.13 and 13.12 s |
| Not pinned, a few minutes later, 2 runs | 5.61 and 6.08 s | 6.08 and 6.87 s |

Peak memory was 191 to 192 MB in all of them.

**The 10 s target is met on a fast core (5.3 to 6.1 s) and missed on a slow one (11.0 to 12.2 s).**
The code is not slower than in Phase 8: pinned to a performance core it takes the same 5.3 to 5.4 s.
That the five slow runs were on efficiency cores is an inference from the two pinned measurements,
not an observation; the two runs near 10 s in the table above probably have the same cause. As a
rate: about 0.43 MB of files per second on a performance core and 0.19 MB per second on an
efficiency core.

Profile of the final state (20.5 s under the profiler; own time, with the built-in functions each
part calls): the YAML parser 40.5%, the HCL parser 42.0%, ConfigSentry's own modules 14.6%. The slow
runs need a saving of 9% to 18% just to reach 10 s, so no change to ConfigSentry's own code gives a
safe margin; the time is in the two parsers.

One experiment was made, `scripts/parallel_parse_experiment.py`: parse the 1,000 files in worker
processes and send the parse trees back to the main process.

| Cores | Workers | Parse step | Unpacking the trees | Script total |
|-------|---------|-----------|---------------------|--------------|
| performance | none (one process) | 4.44 s | 2.34 s | 6.83 s |
| performance | 4 | 1.36 s | 2.38 s | 3.80 s |
| performance | 8 | 0.90 s | 2.42 s | 3.37 s |
| efficiency | none (one process) | 8.53 s | 4.62 s | 13.29 s |
| efficiency | 4 | 2.63 s | 4.80 s | 7.57 s |
| efficiency | 8 | 1.60 s | 4.78 s | 6.51 s |

The parse step itself scales well, but the parse trees are 47.7 MB for 2.27 MB of source and
unpacking them in the main process costs more than half of what parsing costs. On the efficiency
cores parsing and unpacking alone would still take 6.5 s, before evaluation, rules and risk. A
version that works has to let the workers return finished resources instead of parse trees. That
means restructuring both parsers, starting processes from a library function (on Windows this
breaks a caller whose script has no `__main__` guard), and re-deriving the work limits of Phase 8,
which rely on one evaluator per scan. It was not done in the last phase (decision D-078) and is the
first item of the future work in `docs/HANDOFF.md`.

Correction (Phase 10): the last paragraph read the experiment wrongly. Unpacking was slow because
Python's cyclic garbage collector was running, not because of the amount of data, and the workers
do not have to return finished Terraform resources. Section 9.2 has the measurement and what was
built.

### 9.2 Parallel parsing (Phase 10): under 10 s on both kinds of cores

Since Phase 10 a scan that is large enough parses its files in worker processes
(`src/configsentry/parallel.py`). The command line decides automatically (`--jobs 0`, its default);
`--jobs 1` keeps everything in one process, and so does `scan()` in Python unless it is given
`jobs`. Same corpus and same script as above, which now has `--jobs` and also reports all processes
together (a Windows job object: peak committed memory and processor time of the scan and its
workers). Final state of the code, 2 December 2026, five runs per line, each a fresh process:

| Cores | Mode | Scan only: min / median / max | Whole process | Memory, all processes | Processor time |
|-------|------|-------------------------------|---------------|-----------------------|----------------|
| performance (`start /affinity FFFF`) | one process | 5.37 / 5.66 / 5.83 s | 5.80 to 6.30 s | 181 to 182 MB | 5.7 to 6.2 s |
| performance | automatic: 6 workers | 2.59 / 2.61 / 2.63 s | 3.00 to 3.04 s | 459 to 462 MB | 8.4 to 8.7 s |
| efficiency (`start /affinity FFF0000`) | one process | 10.90 / 11.11 / 11.28 s | 11.64 to 12.51 s | 182 MB | 11.3 to 11.8 s |
| efficiency | automatic: 6 workers | 5.04 / 5.07 / 5.33 s | 5.79 to 6.19 s | 458 to 461 MB | 16.4 to 16.9 s |
| not pinned, other sessions busy on the machine | one process | 11.56 / 11.75 / 11.89 s | 12.24 to 12.95 s | 182 MB | 11.8 to 12.1 s |
| not pinned | automatic: 6 workers | 4.98 / 5.20 / 5.38 s | 5.63 to 6.26 s | 459 to 461 MB | 16.4 to 17.5 s |

**The default command-line scan now meets the 10 s target on both kinds of cores: 5.0 to 5.4 s
where one process takes 10.9 to 11.9 s.** In one process the numbers are those of section 9.1, so
a program that calls `scan()` without `jobs` on a slow core still needs about 11 s. The price is
memory and processor time: all processes together commit 2.5 times the memory (460 MB instead of
182 MB) and use about 45% more processor time. "Memory, all processes" is not the figure of
sections 9 and 9.1, which is the peak working set of the one process (191 to 194 MB in every
measurement; 255 to 256 MB for the main process when workers are used).

Measured again on 3 December 2026, after the review fix described further down, with the same
script and five runs per line (`reports/phase10-review/timing.txt`):

| Cores | Mode | Scan only: min / median / max | Whole process | Memory, all processes | Processor time |
|-------|------|-------------------------------|---------------|-----------------------|----------------|
| performance | one process | 5.40 / 5.49 / 5.58 s | 5.83 to 5.99 s | 182 to 183 MB | 5.7 to 5.8 s |
| performance | automatic: 6 workers | 2.71 / 2.79 / 2.95 s | 3.14 to 3.39 s | 458 to 460 MB | 8.9 to 10.1 s |
| efficiency | one process | 10.75 / 11.02 / 11.06 s | 11.47 to 11.80 s | 182 MB | 11.5 to 11.7 s |
| efficiency | automatic: 6 workers | 4.91 / 5.00 / 5.09 s | 5.64 to 5.81 s | 458 to 460 MB | 16.4 to 16.6 s |

Three of the four lines are inside the ranges of the first table or below them. The run with
workers on the performance cores is 0.1 to 0.3 s slower, and a second series of five gave the
same (2.70 / 2.75 / 2.92 s; one process 5.46 / 5.54 / 5.69 s). To find out whether the fix costs
that time, runs with and without its two guards were alternated on the performance cores with
workers, eight runs each: medians 2.67 and 2.65 s, and both series between 2.60 and 2.76 s
(`reports/phase10-review/timing-ab.txt`). The fix is not measurable. Where the difference to the
first table comes from is NOT VERIFIED; it was measured on another day with other programs
running. `tests/fixtures` in one process takes 0.60 s (0.61 s before).

The same through the installed command (`configsentry.exe scan scratch\perf-corpus --format json
--output <file>`), wall time of the whole process including the 14.0 MB report, three runs each:

| Cores | Default | `--jobs 1` |
|-------|---------|-----------|
| performance | 3.92, 3.96 and 4.06 s | 6.43, 6.46 and 6.66 s |
| efficiency | 7.60, 8.20 and 8.26 s | 13.97, 14.03 and 14.23 s |

**What crosses the process boundary.** A worker does what needs one file: it reads, decodes and
parses it, and for a manifest it also builds the resources. It sends back the text, the notices and
either the resources (Kubernetes) or the blocks with their unevaluated expressions (Terraform).
Everything that needs more than one file stays in the main process: loading modules, evaluating
expressions with the work budget of the scan, the graph, the rules, suppressions and the risk
stage. The limits of Phase 8 that are counted per scan are therefore still counted in one place.

**Why the experiment of section 9.1 misled.** Measured before the design, pinned to the
performance cores, on the 500 Terraform files (1.37 MB) and 500 manifests of the corpus:

| Step | With the cyclic collector running | With it paused |
|------|-----------------------------------|----------------|
| Unpacking the Terraform block models of all files (19.6 MB pickled) | 1.49 and 1.70 s | 0.26 s |
| Unpacking the Kubernetes results of all files (3.9 MB) | 0.02 s | not measured |
| Evaluating the Terraform files right after the results arrived | 1.14 to 1.32 s | 0.24 s |
| A whole scan in one process | 5.57 and 5.63 s | 4.80 and 4.86 s |

The collector walks every object that is new, once per generation, and the results of 1,000 files
are a few million new objects that contain no reference cycle. `parallel.py` therefore pauses the
collector while results arrive, and runs one collection when the last one is in (0.3 to 0.4 s),
which moves the results to the oldest generation in one walk; the evaluation then takes 0.24 to
0.25 s as well. Leaner encodings of the trees were measured too (10.3 and 8.5 MB instead of
19.6 MB; 0.10 and 0.08 s to unpack) and not built:
with the collector handled, the plain trees are cheap enough and the evaluator stays untouched.
Pausing the collector for a whole scan in one process would save the 14% of the last line; that
was not done, because cyclic garbage of failed parses would then pile up until the end of the
scan, and a scanned repository decides how many files fail to parse.

**Where the time goes now** (one instrumented run each, six workers, whole process):

| Phase | Performance cores | Efficiency cores |
|-------|-------------------|------------------|
| Imports of the main process | 0.42 s | 0.84 s |
| Rule loading, file discovery | 0.14 s | 0.30 s |
| Workers: until the first chunk is back | 0.40 s | 0.69 s |
| Workers: from then until the last of the 63 chunks is back | 0.83 s | 1.54 s |
| Stopping the workers and the one collection | 0.39 s | 0.61 s |
| Terraform evaluation | 0.25 s | 0.52 s |
| Graph, 97 rules, suppressions | 0.57 s | 1.20 s |
| Risk stage | 0.13 s | 0.26 s |
| Total | 3.11 s | 5.95 s |

The phases are rounded one by one, so they add up to 0.02 and 0.01 s more than the totals.

For comparison, one process on the performance cores spends 2.59 s on parsing and evaluating the
Terraform files and 1.97 s on the manifests. A worker needs 0.28 to 0.30 s (0.57 to 0.58 s on an
efficiency core) to import what it uses before it can parse. That was 0.47 s (0.87 to 0.89 s)
while importing the package also loaded the rule engine and the graph library; the package now
loads its public names on first use.

**How many workers, and from which size.** Medians, 1,000 files, five runs each:

| Workers | Performance cores | Efficiency cores | Memory, all processes |
|---------|-------------------|------------------|-----------------------|
| none | 5.64 s | 11.71 s | 182 to 183 MB |
| 4 | 3.17 s | 6.12 s | 379 to 382 MB |
| 6 | 2.66 s | 5.29 s | 459 to 463 MB |
| 8 | 2.59 s | 4.99 s | 540 to 542 MB |

Six is where the gain flattens, so automatic mode stops there. Starting workers costs about as
much as parsing 0.45 MB (medians of three runs, performance cores, scan only):

| Input | One process | 2 workers | 4 workers | 6 workers |
|-------|-------------|-----------|-----------|-----------|
| 100 files, 0.22 MB | 0.64 s | 0.88 s | 0.85 s | 0.82 s |
| `tests/fixtures`, 377 files, 0.17 MB | 0.63 s | 0.85 s | 0.81 s | 0.84 s |
| 200 files, 0.45 MB | 1.13 s | 1.17 s | 1.00 s | 1.04 s |
| 300 files, 0.68 MB | 1.71 s | 1.55 s | 1.25 s | 1.19 s |
| 500 files, 1.13 MB | 2.76 s | 2.31 s | 1.82 s | 1.72 s |

Automatic mode therefore uses no worker below 512 KiB of files and then one worker per 128 KiB, up
to six and never more than the machine has processors (decision D-082). Scans below the threshold
run exactly as with `--jobs 1`; five runs each on the performance cores, automatic against one
process: `tests/fixtures` 0.61 against 0.61 s, `examples/demo` 0.13 against 0.13 s, the 200-file
corpus 1.18 against 1.16 s (medians).

**The result is the same.** `scripts/compare_jobs.py` scans a tree in one process and with up to
four workers and compares everything both scans produced, in order: findings, resources with all
attribute values and line maps, risk entries, notices, the text of every file and the detected
secrets.

```
python -I scripts/compare_jobs.py corpora/terragoat corpora/kubernetes-goat corpora/terraform-aws-vpc
       corpora/terraform-aws-s3-bucket corpora/terraform-aws-rds corpora/microservices-demo
       scratch/perf-corpus tests/fixtures
```

All eight lines say `identical`, and in every one the workers delivered every file (51, 29, 83,
111, 110, 111, 1,000 and 377 files). The findings are those of section 2 (82, 210, 15, 57, 32, 148
including review items). The same comparison on the fixture tree is a test
(`test_scan_with_worker_processes_gives_the_same_result`); a second test compares the report
model that all five writers are fed by, and the JSON, SARIF and JUnit reports byte for byte.

Since the review after Phase 10 the script also writes a tree of its own into `scratch/`, compares
it and removes it: 29 YAML files nested 462 to 490 levels deep and eight files with `kind: List`
documents nested in each other, the inputs for which the two modes once disagreed (see below).
Run again on 3 December 2026 with the same eight arguments, it prints nine lines, all
`identical`: the eight above with the same numbers of files, findings, resources and notices as
before the fix, and `generated: YAML nested 462 to 490 levels and lists in lists: identical;
0 findings, 0 resources, 37 notices; 3 workers delivered 37 of 37 files`
(`reports/phase10-review/compare-jobs.txt`).

**A difference that was found, recorded as harmless, and was not.** The first version of this
section said that one notice can be worded differently between the modes and that no resource or
finding is involved. The second half was wrong. A YAML document nested hundreds of levels deep was
rejected either by ConfigSentry's depth check, after the YAML library had built all its nodes, or
by the library running into Python's recursion limit while building them; which came first
depended on the depth of the call stack, and a worker process calls the parser from a different
depth than the command line does. After the depth check the whole file is dropped. After the
recursion limit the documents before the deep one were kept. A file with a pod followed by a
document nested 490 levels therefore gave nine findings in one mode and none in the other
(reproduced with a throwaway script before the fix; through the command line the band was 462 to
490 levels). The independent re-check asked for the fix, and it is this: the library is given the
limit and stops by count (decision D-086), so the outcome is the depth check's in every process.
`test_nesting_past_the_limit_is_rejected_the_same_way_from_any_stack_depth` parses four shapes at
eight depths from call stacks of three depths, and
`test_deeply_nested_yaml_gives_the_same_json_report_with_and_without_workers` compares the whole
JSON report of `--jobs 1` and `--jobs 4` on the band.

Checking that fix by probing through the command line turned up a second difference, on stderr:
the YAML library prints a warning of its own, once per process, for an anchor that is defined
twice and for a number such as `1e3` in a `%YAML 1.1` file (10 lines on stderr in one process and
28 with workers for 40 such files). Python warnings are now switched off while YAML is read
(decision D-087), and `test_everything_the_command_line_prints_is_the_same_with_workers` compares
stdout and stderr of real processes for both modes.

**What is not covered.**
- Worker processes were run on Windows only, where a worker is started by loading the main module
  again. On Linux workers are forked by default; that path is NOT VERIFIED.
- A program that asks `scan()` for workers must call it from under `if __name__ == "__main__":` on
  Windows and macOS. Without the guard every worker runs the program again and fails to start with
  Python's own error message; the calling process then parses everything itself and still returns
  the right result (`test_a_script_without_a_main_guard_still_gets_the_right_result`). The same
  happens to a program that Python reads from standard input: its workers cannot load a main
  module called `<stdin>` (seen once during this phase; the scan returned the right result with no
  file from a worker).
- There is no time limit for a worker. A parser that hangs on one file blocks the scan, as it did
  in one process.
- On a machine whose processors are all busy the workers compete with everything else; the table
  above was measured with other sessions running, not under full load.
- "The same" was checked for what a scan returns and for what the command line prints, on the
  trees and inputs named above. Nothing proves that no other input exists for which a file gives
  something else in a worker.

### 9.3 After Phase 14 (22 December 2026)

Phase 14 checked every feature from outside and fixed what was wrong (`reports/phase14/`). The
scanner now does more per resource: exposure per address family, names that link resources, the
Kubernetes identity model, partly known texts, and more. Same corpus and script, pinned with
`start /affinity`, each run a fresh process (`measure_performance.py --jobs N`):

| Cores | Mode | Scan only | Whole process | Memory, all processes | Processor time |
|-------|------|-----------|---------------|-----------------------|----------------|
| performance (`FFFF`) | one process | 6.69 and 6.72 s (10.11 s in the first run after the files were written) | 7.19 and 7.25 s | 196 MB | 7.1 to 7.3 s |
| performance | automatic: 6 workers | 3.97, 4.12, 4.13, 4.14 and 4.16 s | 4.49 to 4.70 s | 468 to 474 MB | 10.6 to 11.3 s |
| efficiency (`FFF0000`) | one process | 13.88 and 15.11 s | 14.85 and 18.23 s | 196 MB | 14.8 to 15.9 s |
| efficiency | automatic: 6 workers | 7.86 and 7.87 s | 8.79 and 8.84 s | 469 and 470 MB | 20.7 and 21.1 s |

**The default command line still meets the 10 s target on both kinds of cores (4.0 to 4.2 s and
7.9 s), but a scan takes about 1.5 times as long as after Phase 10 (2.6 s and 5.0 to 5.4 s).** In one
process, pinned to a performance core, the stages take: parsing Terraform 3.1 s (of it 2.4 s in the
HCL library), Kubernetes 2.0 s (1.7 s in the YAML library), the rules 1.3 s (the secret search 0.35 s
of it), the risk stage 0.2 s. On top of the two libraries ConfigSentry now spends about 2.8 s where
it spent about 1 s; with workers the libraries run in parallel and this part does not, which is why
the parallel scan grew most. Findings: 6,547 (8,559 resources).

Four changes in the evaluator and the rule engine that give the same results were made after the
first measurement (finding P17); they took the expensive-loop test from 5.2 s to 3.1 s pinned and
the corpus scan, one process, from 6.75 s to 6.64 s. Nothing else was optimised: the target is met.

### 10. Phase 14: what was checked, and how

| Check | Result |
|-------|--------|
| Test suite (four processes, against `src/`) | 2,871 passed, 0 failed |
| `ruff check`, `ruff format --check`, `mypy` (58 files) | clean |
| Command line: 101 calls of every option and combination (`reports/phase14/tools/cli.py`) | 99 as promised; the 2 others were mistaken expectations of the probe (Typer prints its usage to stderr) |
| Five formats on 16 inputs against their schemas and each other | 0 problems |
| Relations on 11 inputs, 2,637 findings: second scan, workers, CRLF, moved code, baseline of itself, ignore on every reported line, config ignores, a third of the rules at a time | all hold |
| Respelling: Kubernetes as JSON, flow YAML, reversed keys; Terraform literals moved to variables, locals, conditionals, modules | same findings |
| Surroundings: console encodings, widths, pipes, colours (47 checks) | 0 not as expected |
| Python API (`reports/phase14/tools/api.py`) | as documented |
| Fuzzing: fixture files with odd values, all five formats, strict mode | seeds 1 to 3 before the merge (8,301 scans) and 4 to 6 after it (20,543 scans): one crash (P15), fixed; seed 5 again: 8,755 scans, no crash |
| Page logic: every control of the HTML report against the JSON report, two reports | 1,015 checks, 0 wrong |
| HTML report in Chrome, Edge, Brave and Firefox (`reports/phase13/tools/browsers.mjs`, twelve checks each) | first run, one theme each: 40 of 48 PASS; the 8 others were the two counts the script expected from the old TerraGoat report (82 open findings, now 80). With those two numbers set to the new report, second run in the other theme: 48 of 48 PASS |
| AWS rules: 1,523 cases of the third reviewer | 0 errors; every difference to the earlier run read |
| Exposure: 314 cases of the fourth reviewer | every difference read |
| Kubernetes: the smallest input of each of the 31 findings of the fifth reviewer | all as expected |
| Terraform: 67 reproductions of the first reviewer | 64 right; the 3 others are documented (decimals, `.tf.json`, a question for `try(replace(...))`) |
| Ten projects before and after (`reports/phase14/before`, `after`) | every changed finding read; for the six corpora each change and its cause are in section 11 |

NOT VERIFIED, as before: a plan written by Terraform itself, Safari, a real phone, a screen reader in
use, Linux and macOS, the GitHub workflow and the pre-commit hook in use.

## 11. The corpora after Phase 14 (22 December 2026)

Phase 14 checked every feature from outside and fixed what was wrong (section 10). That changed
what ConfigSentry reports on the six corpora. On 22 December 2026 the scans of section 2 were run
again on the same commits, the comparison of section 7 was repeated with Checkov's stored output
(Checkov itself was not run again), and every finding that differs from the reports of 2 December
was traced to its cause:

```
python -I scripts/corpus_stats.py corpora/<name> ... --out reports/phase14/corpus_stats.json --findings reports/phase14/corpora
python -I scripts/compare_checkov.py terraform reports/phase14/corpora/terragoat.json reports/checkov/terragoat.json --prefix terraform/aws/ --out reports/phase14/checkov/compare_terragoat.json
python -I scripts/compare_checkov.py kubernetes reports/phase14/corpora/kubernetes-goat.json reports/checkov/kubernetes-goat.json --out reports/phase14/checkov/compare_kubernetes-goat.json
configsentry scan corpora/<name> --fail-on high
```

The names in brackets (T7, S10, A12, K8 and so on) are entries of the findings files of Phase 14:
`reports/phase14/findings-terraform.md`, `findings-secrets.md`, `findings-aws-rules.md` and
`findings-kubernetes.md`. Scan times are not given: these scans ran at low priority beside other
work. Section 9.3 has measured times.

### 11.1 Findings per corpus

| Corpus | Files | Resources | Open: 2 Dec -> 22 Dec | Critical | High | Medium | Low | Info | Needs review | Exit code with `--fail-on high` |
|---|---|---|---|---|---|---|---|---|---|---|
| terragoat | 51 | 182 | 82 -> 80 | 1 | 17 | 33 | 29 | 0 | 0 | 1: 18 at or above HIGH (19 before) |
| kubernetes-goat | 29 | 37 | 210 -> 210 | 15 | 31 | 60 | 76 | 28 | 0 | 1: 46 at or above HIGH (45 before) |
| terraform-aws-vpc | 83 | 13,322 | 15 -> 14 | 0 | 0 | 0 | 14 | 0 | 0 | 0 |
| terraform-aws-s3-bucket | 111 | 3,758 (3,802 before) | 36 -> 54 | 0 | 0 | 0 | 54 | 0 | 21 -> 12 | 0 |
| terraform-aws-rds | 110 | 8,679 | 32 -> 38 | 0 | 5 | 16 | 17 | 0 | 0 | 1: 5 at or above HIGH (1 before) |
| microservices-demo | 112 (111 before) | 196 | 148 -> 148 | 0 | 0 | 15 | 91 | 42 | 0 | 0 |

The severity columns are those of 22 December. The notices are the same as in section 2: only "not
scanned", for remote modules and Helm templates.

Open findings per rule on 22 December, where they differ from section 2:

- **terragoat**: CS-AWS-046 2 (was 3), CS-SEC-004 10 (was 11).
- **kubernetes-goat**: CS-K8S-010 16 (was 17), CS-K8S-034 16 (was 15).

### 11.2 What changed, and why

**terragoat, 82 -> 80.**

- `aws_db_instance.default` (`terraform/aws/db-app.tf`, line 15) no longer has a CS-SEC-004 of its
  own. Its password is written once, as the default of `var.password` in `terraform/aws/consts.tf`
  (line 42), and that finding stays. The use of the variable was a second finding for the same
  secret (S24).
- `data.aws_iam_policy_document.policy` (`terraform/aws/es.tf`, line 32) no longer has a CS-AWS-046.
  It is the access policy of the Elasticsearch domain (`aws_elasticsearch_domain_policy`), a resource
  policy, and the rules for identity policies no longer judge resource policies (A12). CS-AWS-121
  still reports that this policy lets any principal in.
- Wording only: the two other CS-AWS-046 findings name every service their policy grants, and
  CS-SEC-002 names the variable in the user data.

**kubernetes-goat, 210 -> 210.**

- `docker-bench-security` mounts the node's `/var/lib` read-only. A directory that holds the state
  of the kubelet, the container runtime or etcd now counts as sensitive, as those directories do
  (K8): CS-K8S-034 (HIGH) instead of CS-K8S-010 (MEDIUM). That is the one more finding at or above
  HIGH.
- Wording only: CS-K8S-021 says that no role binding "names" the service account, where it said
  "uses" (13 findings; D-106).

**terraform-aws-vpc, 15 -> 14.**

- `examples/flow-log`: the VPC of `module "vpc"` has flow logs. The modules that create them
  (`module "flow_log"` and others, with `vpc_id = module.vpc.vpc_id`) stand above `module "vpc"` in
  the file, and an output of a module further down the file was not read before (T7). The other 14
  are the examples of section 4 that create a VPC without flow logs.

**terraform-aws-rds, 32 -> 38.**

- Four more CS-SEC-004 (HIGH): `password_wo = "UberSecretPassword"` in
  `examples/blue-green-deployment` (twice), `examples/replica-mysql` and `examples/replica-postgres`.
  A name with a word behind the secret one, such as `password_wo` (a write-only argument), is now
  recognised (S10). Like the directory password of section 4 these are example values, and passwords
  in source all the same. The repository fails the default gate with 5 findings instead of 1.
- Two CS-AWS-021 (MEDIUM): `module "db"` in `examples/complete-mssql` and `module "master"` in
  `examples/replica-postgres` set `storage_encrypted = false`. The module always writes a
  `dynamic "restore_to_point_in_time"` block, which is empty when no restore is asked for. An empty
  `dynamic` block counted as a block that is there (T6), so every database of the module looked like
  a point-in-time restore, which the rule exempts. The read replica in `examples/replica-postgres`
  also sets `false` and stays exempt, because a replica's encryption follows its source.

**terraform-aws-s3-bucket, 36 open and 21 needing review -> 54 and 12.**

- 20 more CS-AWS-004 (LOW, no server-side encryption configuration). The module creates its
  encryption configuration only when `server_side_encryption_configuration.rule` is set, and these
  20 example buckets do not set it. `rule` is an `optional()` attribute, and before this phase an
  `optional()` attribute that was not given counted as set (T2). They are hygiene findings of the
  same kind as the versioning and logging findings of section 4.
- `module "s3_bucket_with_object_lock"` in `examples/object` no longer has a CS-AWS-005: a bucket with
  object lock keeps versioning on (A20).
- `module "log_bucket"` in `examples/bucket-policies` no longer has a CS-AWS-006. It receives the
  access logs of `module "s3_bucket"`, which stands above it in the file (T7), and a bucket that
  receives access logs is exempt, as before.
- Needs review went from 21 to 12. Gone: CS-AWS-005 three times (the module works out the
  versioning status with `try(...)`, which is now evaluated as Terraform does it, T12; the three
  examples set `status = true`, so versioning is on); CS-AWS-040, 041 and 046 once each on the
  policy of the S3 file system (`modules/file-system`), a resource policy (A12); CS-AWS-045 twice on
  the trust policy of the file system's role, which is known now that `source_policy_documents = []`
  no longer makes a policy document unknown (T16): it trusts a service, with conditions on the source
  account and the source ARN; CS-AWS-044 once (`iam_role_policies` is `optional(map(string), {})`, so
  there is no attachment, T2). Still needing review: CS-AWS-002 nine times and CS-AWS-040, 041 and
  046 once each on the policy text of `examples/s3-replication`, both as described in section 4.
- 44 resources fewer (3,758). The files are the same, so the difference is in the instances that
  `count` and `for_each` make. 20 of them are the encryption configurations above; the other 24 were
  not traced one by one.

**microservices-demo, 148 -> 148.**

- No finding changed. One file more is read, `terraform/terraform.tfvars` (S16). CS-K8S-021 has the
  new wording (38 findings).

Every finding that is new or gone was checked against the files named above; none of them is a
scanner error.

### 11.3 Comparison with Checkov, repeated

| Corpus | Pairs | Same resources | Only ConfigSentry | Only Checkov |
|---|---|---|---|---|
| TerraGoat, AWS folder | 26 | 65 -> 64 | 2 | 7 -> 8 |
| Kubernetes Goat | 20 | 148 | 3 | 31 |

The one change is in the CS-AWS-046 row of section 7.1: the policy document of the Elasticsearch
domain is now "only Checkov" (A12, above). ConfigSentry reports the same document through
CS-AWS-121 (row "policy for any principal"), so on this policy the two tools still agree in
substance. Among ConfigSentry's rules without a paired check, CS-SEC-004 has 1 finding in the AWS
folder instead of 2 (S24, above). Kubernetes Goat gives the same comparison as on 2 December.

The sample of section 3 was not drawn again: its marks are about the reports of 2 December.
