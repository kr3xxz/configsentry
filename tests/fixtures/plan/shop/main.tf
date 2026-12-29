# Every resource here leaves something open that only a plan knows. plan.json beside this file is
# the plan for it, written by hand in the format of `terraform show -json` (see ../README.md).

variable "admin_cidr" {}
variable "office_cidr" {}
variable "imds_tokens" {}
variable "workers" {}
variable "spare_workers" {}

variable "db_password" {
  sensitive = true
}

variable "encrypt_database" {}

variable "buckets" {
  description = "Bucket name to whether public access is blocked."
}

# Open to the world, but only the plan knows: a finding with the plan, "needs review" without.
resource "aws_security_group" "admin" {
  name = "admin"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [var.admin_cidr]
  }
}

# One office range: nothing with the plan, "needs review" without.
resource "aws_security_group" "office" {
  name = "office"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [var.office_cidr]
  }
}

resource "aws_instance" "worker" {
  count                       = var.workers
  ami                         = "ami-0123456789abcdef0"
  instance_type               = "t3.micro"
  associate_public_ip_address = true
  vpc_security_group_ids      = [aws_security_group.admin.id]

  metadata_options {
    http_tokens = var.imds_tokens
  }
}

# The plan has none of these.
resource "aws_instance" "spare" {
  count                       = var.spare_workers
  ami                         = "ami-0123456789abcdef0"
  instance_type               = "t3.micro"
  associate_public_ip_address = true
  vpc_security_group_ids      = [aws_security_group.admin.id]
}

resource "aws_s3_bucket" "data" {
  for_each = var.buckets
  bucket   = "shop-${each.key}"
}

resource "aws_s3_bucket_public_access_block" "data" {
  for_each                = var.buckets
  bucket                  = aws_s3_bucket.data[each.key].id
  block_public_acls       = each.value
  block_public_policy     = each.value
  ignore_public_acls      = each.value
  restrict_public_buckets = each.value
}

resource "aws_s3_bucket" "site" {
  bucket = "shop-site"
}

# The policy holds the ARN of a bucket that does not exist yet, so the plan does not know it.
# The source does: anyone may read.
resource "aws_s3_bucket_policy" "site" {
  bucket = aws_s3_bucket.site.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = "*"
      Action    = "s3:GetObject"
      Resource  = "${aws_s3_bucket.site.arn}/*"
    }]
  })
}

resource "aws_db_instance" "main" {
  identifier        = "shop"
  engine            = "postgres"
  instance_class    = "db.t3.micro"
  allocated_storage = 20
  username          = "shop"
  password          = var.db_password
  storage_encrypted = var.encrypt_database
}

module "queue" {
  source    = "./modules/queue"
  encrypted = false
}

# Not downloaded, so its resources are known from the plan only.
module "network" {
  source      = "example/network/aws"
  version     = "1.4.0"
  client_cidr = var.admin_cidr
}
