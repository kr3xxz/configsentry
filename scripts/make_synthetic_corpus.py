"""Generate a synthetic corpus for the performance test: N files, half Terraform and half Kubernetes.

    python scripts/make_synthetic_corpus.py scratch/perf-corpus --files 1000 --seed 7

Every file is different (names, ports, flags vary with a seeded random generator) and looks like
real code: a Terraform file holds a VPC slice, security groups, an instance, a bucket with its
companion resources, a database and an IAM policy; a Kubernetes file holds a Deployment, a Service,
a ServiceAccount, a ConfigMap and sometimes an Ingress and RBAC. Roughly a third of the settings
are insecure, so the rules and the risk stage have work to do. Terraform files are grouped twenty
to a directory (one directory is one module).
"""

from __future__ import annotations

import argparse
import random
from pathlib import Path

TERRAFORM = """\
variable "environment_{n}" {{
  default = "{env}"
}}

locals {{
  name_{n} = "svc-{n}-${{var.environment_{n}}}"
  tags_{n} = {{ Service = "svc-{n}", Owner = "team-{team}" }}
}}

resource "aws_vpc" "net_{n}" {{
  cidr_block = "10.{octet}.0.0/16"
  tags       = local.tags_{n}
}}

resource "aws_subnet" "app_{n}" {{
  vpc_id                  = aws_vpc.net_{n}.id
  cidr_block              = "10.{octet}.1.0/24"
  map_public_ip_on_launch = {public}
}}

resource "aws_security_group" "app_{n}" {{
  name   = "${{local.name_{n}}}-app"
  vpc_id = aws_vpc.net_{n}.id

  ingress {{
    description = "service port"
    from_port   = {port}
    to_port     = {port}
    protocol    = "tcp"
    cidr_blocks = ["{cidr}"]
  }}

  ingress {{
    description = "admin"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["{admin_cidr}"]
  }}

  egress {{
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }}
}}

resource "aws_instance" "app_{n}" {{
  ami                         = "ami-0123456789abcdef0"
  instance_type               = "t3.small"
  subnet_id                   = aws_subnet.app_{n}.id
  vpc_security_group_ids      = [aws_security_group.app_{n}.id]
  associate_public_ip_address = {public}

  metadata_options {{
    http_tokens = "{tokens}"
  }}

  root_block_device {{
    encrypted = {encrypted}
  }}

  tags = merge(local.tags_{n}, {{ Name = local.name_{n} }})
}}

resource "aws_s3_bucket" "data_{n}" {{
  bucket = "${{local.name_{n}}}-data"
  tags   = local.tags_{n}
}}

resource "aws_s3_bucket_public_access_block" "data_{n}" {{
  bucket                  = aws_s3_bucket.data_{n}.id
  block_public_acls       = true
  block_public_policy     = {block}
  ignore_public_acls      = true
  restrict_public_buckets = {block}
}}

resource "aws_s3_bucket_versioning" "data_{n}" {{
  bucket = aws_s3_bucket.data_{n}.id
  versioning_configuration {{
    status = "{versioning}"
  }}
}}

resource "aws_db_instance" "db_{n}" {{
  identifier              = "${{local.name_{n}}}-db"
  engine                  = "postgres"
  instance_class          = "db.t3.medium"
  allocated_storage       = 20
  storage_encrypted       = {encrypted}
  publicly_accessible     = {db_public}
  backup_retention_period = {retention}
  deletion_protection     = {encrypted}
  vpc_security_group_ids  = [aws_security_group.app_{n}.id]
}}

data "aws_iam_policy_document" "app_{n}" {{
  statement {{
    sid       = "ReadData"
    actions   = ["s3:GetObject", "s3:ListBucket"]
    resources = [aws_s3_bucket.data_{n}.arn, "${{aws_s3_bucket.data_{n}.arn}}/*"]
  }}

  statement {{
    sid       = "Service"
    actions   = ["{action}"]
    resources = ["{resource}"]
  }}
}}

resource "aws_iam_policy" "app_{n}" {{
  name   = "${{local.name_{n}}}-policy"
  policy = data.aws_iam_policy_document.app_{n}.json
}}
"""

KUBERNETES = """\
apiVersion: v1
kind: ServiceAccount
metadata:
  name: svc-{n}
  namespace: team-{team}
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: svc-{n}-settings
  namespace: team-{team}
data:
  LOG_LEVEL: "{level}"
  UPSTREAM_URL: "http://svc-{upstream}.team-{team}.svc.cluster.local:8080"
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: svc-{n}
  namespace: team-{team}
  labels:
    app: svc-{n}
spec:
  replicas: {replicas}
  selector:
    matchLabels:
      app: svc-{n}
  template:
    metadata:
      labels:
        app: svc-{n}
    spec:
      serviceAccountName: svc-{n}
      automountServiceAccountToken: {automount}
      containers:
        - name: app
          image: registry.internal.test/team-{team}/svc-{n}:{tag}
          ports:
            - containerPort: {port}
          envFrom:
            - configMapRef:
                name: svc-{n}-settings
          resources:
            requests:
              cpu: 100m
              memory: 128Mi
            limits:
              cpu: 500m
              memory: 256Mi
          readinessProbe:
            httpGet:
              path: /healthz
              port: {port}
          securityContext:
            privileged: {privileged}
            allowPrivilegeEscalation: {escalation}
            readOnlyRootFilesystem: {read_only}
            runAsNonRoot: {non_root}
            capabilities:
              drop: ["ALL"]
---
apiVersion: v1
kind: Service
metadata:
  name: svc-{n}
  namespace: team-{team}
spec:
  type: {service_type}
  selector:
    app: svc-{n}
  ports:
    - port: 80
      targetPort: {port}
"""

INGRESS = """\
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: svc-{n}
  namespace: team-{team}
spec:
  rules:
    - host: svc-{n}.apps.internal.test
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: svc-{n}
                port:
                  number: 80
"""

RBAC = """\
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: svc-{n}
  namespace: team-{team}
rules:
  - apiGroups: [""]
    resources: ["{rbac_resource}"]
    verbs: ["get", "list"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: svc-{n}
  namespace: team-{team}
subjects:
  - kind: ServiceAccount
    name: svc-{n}
    namespace: team-{team}
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: svc-{n}
"""


def _flag(generator: random.Random, share_true: float) -> str:
    return "true" if generator.random() < share_true else "false"


def generate(target: Path, files: int, seed: int) -> tuple[int, int]:
    """Write the corpus and return the number of Terraform and Kubernetes files."""
    generator = random.Random(seed)
    terraform_files = files // 2
    kubernetes_files = files - terraform_files
    for index in range(terraform_files):
        folder = target / "terraform" / f"stack-{index // 20:03d}"
        folder.mkdir(parents=True, exist_ok=True)
        text = TERRAFORM.format(
            n=index,
            env=generator.choice(["prod", "staging", "dev"]),
            team=generator.randrange(12),
            octet=index % 250,
            public=_flag(generator, 0.3),
            port=generator.choice([80, 443, 5432, 8080, 8443]),
            cidr=generator.choice(["0.0.0.0/0", "10.0.0.0/8", "10.20.0.0/16"]),
            admin_cidr=generator.choice(["0.0.0.0/0", "10.0.0.0/8", "192.168.10.0/24"]),
            tokens=generator.choice(["required", "optional"]),
            encrypted=_flag(generator, 0.65),
            block=_flag(generator, 0.7),
            versioning=generator.choice(["Enabled", "Suspended"]),
            db_public=_flag(generator, 0.2),
            retention=generator.choice([0, 1, 7, 14]),
            action=generator.choice(["sqs:SendMessage", "s3:*", "*", "logs:PutLogEvents"]),
            resource=generator.choice(["*", "arn:aws:sqs:eu-west-1:123456789012:queue-1"]),
        )
        (folder / f"service-{index}.tf").write_text(text, encoding="utf-8", newline="\n")
    for index in range(kubernetes_files):
        folder = target / "kubernetes" / f"team-{index % 12:02d}"
        folder.mkdir(parents=True, exist_ok=True)
        values = {
            "n": index,
            "team": index % 12,
            "level": generator.choice(["info", "debug"]),
            "upstream": generator.randrange(kubernetes_files),
            "replicas": generator.choice([1, 2, 3]),
            "automount": _flag(generator, 0.5),
            "tag": generator.choice(["1.4.2", "2.0.0", "latest"]),
            "port": generator.choice([8080, 8443, 9000]),
            "privileged": _flag(generator, 0.1),
            "escalation": _flag(generator, 0.3),
            "read_only": _flag(generator, 0.6),
            "non_root": _flag(generator, 0.6),
            "service_type": generator.choice(["ClusterIP", "ClusterIP", "NodePort", "LoadBalancer"]),
            "rbac_resource": generator.choice(["configmaps", "secrets", "*"]),
        }
        text = KUBERNETES.format(**values)
        if generator.random() < 0.3:
            text += INGRESS.format(**values)
        if generator.random() < 0.4:
            text += RBAC.format(**values)
        (folder / f"svc-{index}.yaml").write_text(text, encoding="utf-8", newline="\n")
    return terraform_files, kubernetes_files


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("target", type=Path)
    parser.add_argument("--files", type=int, default=1000)
    parser.add_argument("--seed", type=int, default=7)
    arguments = parser.parse_args()
    if arguments.target.exists() and any(arguments.target.iterdir()):
        parser.error(f"{arguments.target} exists and is not empty")
    terraform_files, kubernetes_files = generate(arguments.target, arguments.files, arguments.seed)
    size = sum(path.stat().st_size for path in arguments.target.rglob("*") if path.is_file())
    megabytes = f"{size / 1e6:.2f} MB"
    print(
        f"wrote {terraform_files} Terraform and {kubernetes_files} Kubernetes files, {megabytes}, to {arguments.target}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
