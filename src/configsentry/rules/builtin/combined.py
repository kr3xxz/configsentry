"""Combined-risk rules: metadata only.

These rules have no check function. The risk stage (`configsentry.risk`) creates their findings
when a resource is exposed to the internet *and* has a second weakness that makes the exposure
dangerous. Each finding lists the parts it was built from.
"""

from __future__ import annotations

import textwrap

from configsentry.models import Rule, Severity

CATEGORY = "Combined Risk"
_REFERENCES = (
    "AWS Well-Architected Framework, Security Pillar: Infrastructure protection - defence in depth",
    "MITRE ATT&CK for Cloud and Containers: Initial Access and Privilege Escalation tactics",
)


def _combined(
    rule_id: str,
    title: str,
    severity: Severity,
    source: str,
    description: str,
    rationale: str,
    remediation: str,
    fix_snippet: str,
    needs: tuple[str, ...] = (),
) -> Rule:
    return Rule(
        id=rule_id,
        title=title,
        severity=severity,
        category=CATEGORY,
        source=source,  # type: ignore[arg-type]
        resource_types=("*",),
        description=" ".join(description.split()),
        rationale=" ".join(rationale.split()),
        remediation=" ".join(remediation.split()),
        fix_snippet=textwrap.dedent(fix_snippet).strip(),
        references=_REFERENCES,
        check=None,
        origin="combined.py",
        combined=True,
        needs=needs,
    )


RULES = [
    _combined(
        "CS-RISK-001",
        "Internet-exposed workload runs a privileged container",
        Severity.CRITICAL,
        "kubernetes",
        """
        A workload that is reachable from the internet (through a LoadBalancer or NodePort Service
        or an Ingress) has a container with securityContext.privileged set to true (CS-K8S-001).
        """,
        """
        A remote code execution bug in the application is then enough to take over the node: the
        attacker lands in a container that can mount the host disk and load kernel modules, with
        nothing in between.
        """,
        """
        Remove privileged mode from the container, or take the workload off the internet. A
        public-facing service should run with the restricted Pod Security settings.
        """,
        """
        containers:
          - name: web
            image: registry.example.com/web:3.2.0
            securityContext:
              privileged: false
              allowPrivilegeEscalation: false
              runAsNonRoot: true
              capabilities:
                drop: ["ALL"]
        """,
        needs=("CS-K8S-001",),
    ),
    _combined(
        "CS-RISK-002",
        "Internet-exposed instance with IMDSv1 and an administrative role",
        Severity.CRITICAL,
        "terraform",
        """
        An EC2 instance is reachable from the internet, its metadata service still answers IMDSv1
        requests (CS-AWS-032), and its instance profile carries a role with administrator rights.
        """,
        """
        One server-side request forgery bug in anything the instance serves hands the attacker
        the role's temporary credentials, and those credentials administer the whole account.
        This is the chain behind several well-known cloud breaches.
        """,
        """
        Require IMDSv2 (http_tokens = "required"), give the instance a role limited to what it
        does, and put it behind a load balancer in a private subnet.
        """,
        """
        resource "aws_instance" "app" {
          ami                         = var.ami_id
          instance_type               = "t3.small"
          subnet_id                   = aws_subnet.private.id
          associate_public_ip_address = false
          iam_instance_profile        = aws_iam_instance_profile.app_least_privilege.name

          metadata_options {
            http_endpoint = "enabled"
            http_tokens   = "required"
          }
        }
        """,
        needs=("CS-AWS-032",),
    ),
    _combined(
        "CS-RISK-003",
        "Public bucket without encryption configuration",
        Severity.HIGH,
        "terraform",
        """
        An S3 bucket is public through its ACL or its policy and has no explicit server-side
        encryption configuration (CS-AWS-004).
        """,
        """
        The bucket is open to everyone and nothing in the configuration shows that the exposure
        or the data protection was a deliberate choice. Buckets like this are usually public by
        mistake.
        """,
        """
        Make the bucket private and add a public access block. If the content is meant to be
        public, serve it through CloudFront and keep the bucket itself closed.
        """,
        """
        resource "aws_s3_bucket_public_access_block" "site" {
          bucket                  = aws_s3_bucket.site.id
          block_public_acls       = true
          block_public_policy     = true
          ignore_public_acls      = true
          restrict_public_buckets = true
        }

        resource "aws_s3_bucket_server_side_encryption_configuration" "site" {
          bucket = aws_s3_bucket.site.id

          rule {
            apply_server_side_encryption_by_default {
              sse_algorithm = "aws:kms"
            }
          }
        }
        """,
        needs=("CS-AWS-004",),
    ),
    _combined(
        "CS-RISK-004",
        "Internet-reachable database without storage encryption",
        Severity.CRITICAL,
        "terraform",
        """
        A database instance has a public address, a security group that admits the internet, and
        unencrypted storage (CS-AWS-021).
        """,
        """
        The database can be attacked directly from anywhere, and once it or a snapshot of it is
        reached, the data is in clear text. Two independent protections are missing at the same
        time on the resource that holds the data.
        """,
        """
        Set publicly_accessible to false, restrict the security group to the application tier,
        and recreate the database with storage_encrypted = true.
        """,
        """
        resource "aws_db_instance" "orders" {
          identifier             = "orders"
          engine                 = "postgres"
          instance_class         = "db.t3.medium"
          publicly_accessible    = false
          storage_encrypted      = true
          vpc_security_group_ids = [aws_security_group.db_from_app_only.id]
        }
        """,
        needs=("CS-AWS-021",),
    ),
    _combined(
        "CS-RISK-005",
        "Internet-exposed workload uses a cluster-admin service account",
        Severity.CRITICAL,
        "kubernetes",
        """
        A workload that is reachable from the internet runs as a service account that a
        RoleBinding or ClusterRoleBinding ties to the cluster-admin role.
        """,
        """
        The pod carries a token that can do anything in the cluster. Whoever compromises the
        public-facing application can read every Secret, schedule privileged pods and take over
        every node.
        """,
        """
        Bind the service account to a role with only the rights the application uses, and do not
        mount a token at all if the application never calls the Kubernetes API.
        """,
        """
        apiVersion: rbac.authorization.k8s.io/v1
        kind: RoleBinding
        metadata:
          name: web-reads-its-config
          namespace: shop
        subjects:
          - kind: ServiceAccount
            name: web
            namespace: shop
        roleRef:
          apiGroup: rbac.authorization.k8s.io
          kind: Role
          name: read-own-configmaps
        """,
    ),
]
