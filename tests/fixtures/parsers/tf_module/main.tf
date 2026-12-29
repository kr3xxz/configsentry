variable "region" {
  default = "eu-west-1"
}

module "net" {
  source      = "./modules/net"
  open_cidr   = "0.0.0.0/0"
  name_prefix = "shop-${var.region}"
}

module "vpc" {
  source  = "terraform-aws-modules/vpc/aws"
  version = "5.1.0"
}

module "escape" {
  source = "../../../../../../outside"
}

resource "aws_instance" "app" {
  ami                    = "ami-12345678"
  vpc_security_group_ids = [module.net.sg_id]
  subnet_id              = module.vpc.private_subnets[0]
  tags = {
    Name = module.net.sg_name
  }
}
