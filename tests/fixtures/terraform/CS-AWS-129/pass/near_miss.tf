# Explicitly off for IPv4; assigning IPv6 addresses on creation is a different setting.
resource "aws_subnet" "ipv6_only_assignment" {
  vpc_id                          = "vpc-0123456789abcdef0"
  cidr_block                      = "10.0.3.0/24"
  map_public_ip_on_launch         = false
  assign_ipv6_address_on_creation = true
  ipv6_cidr_block                 = "2001:db8:1234:1a00::/64"
}
