# Vulnerable dev-style Vault / OpenBao configuration
ui = true
disable_mlock = true
raw_storage_endpoint = true

storage "inmem" {}

listener "tcp" {
  address                        = "0.0.0.0:8200"
  tls_disable                    = true
  tls_min_version                = "tls10"
  unauthenticated_metrics_access = true
}
