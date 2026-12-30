resource "aws_kms_key" "wrap" {
  description             = "Archive DEK wrapping key"
  key_usage               = "ENCRYPT_DECRYPT"
  customer_master_key_spec = "RSA_2048"
}

resource "tls_private_key" "internal" {
  algorithm = "RSA"
  rsa_bits  = 2048
}
