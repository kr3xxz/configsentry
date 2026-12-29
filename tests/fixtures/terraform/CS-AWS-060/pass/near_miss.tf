# Automatic rotation does not exist for asymmetric and HMAC keys.
resource "aws_kms_key" "signing" {
  description              = "cs fixture signing key"
  customer_master_key_spec = "RSA_2048"
  key_usage                = "SIGN_VERIFY"
}

resource "aws_kms_key" "hmac" {
  description              = "cs fixture hmac key"
  customer_master_key_spec = "HMAC_256"
  key_usage                = "GENERATE_VERIFY_MAC"
}
