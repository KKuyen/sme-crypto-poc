ui            = false
disable_mlock = true
api_addr      = "https://vault:8200"
storage "file" { path = "/vault-data" }
listener "tcp" {
  address         = "0.0.0.0:8200"
  tls_cert_file   = "/tls/tls.pem"
  tls_key_file    = "/tls/tls.key"
  tls_min_version = "tls13"
}
