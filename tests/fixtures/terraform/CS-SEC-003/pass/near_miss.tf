# Public material and prose that mentions private keys.
resource "aws_ssm_parameter" "public_parts" {
  name  = "/cs-fixture/public-parts"
  type  = "String"
  value = <<EOF
-----BEGIN PUBLIC KEY-----
FIXTUREFIXTUREFIXTUREFIXTUREFIXTUREFIXTUREFIXTUREFIXTUREFIXTURE4
-----END PUBLIC KEY-----
-----BEGIN CERTIFICATE-----
FIXTUREFIXTUREFIXTUREFIXTUREFIXTUREFIXTUREFIXTUREFIXTUREFIXTURE5
-----END CERTIFICATE-----
The PRIVATE KEY for this certificate is kept in the HSM, never in this repository.
EOF
}
