# Hardened production Vault / OpenBao configuration
ui = false
disable_mlock = false
raw_storage_endpoint = false

default_lease_ttl = "1h"
max_lease_ttl     = "24h"

storage "raft" {
  path    = "/opt/openbao/data"
  node_id = "bao-node-01"
}

listener "tcp" {
  address                            = "10.60.0.15:8200"
  tls_disable                        = false
  tls_cert_file                      = "/etc/openbao/tls/server.crt"
  tls_key_file                       = "/etc/openbao/tls/server.key"
  tls_client_ca_file                 = "/etc/openbao/tls/ca.crt"
  tls_min_version                    = "tls13"
  tls_require_and_verify_client_cert = true
  unauthenticated_metrics_access     = false
}

api_addr     = "https://10.60.0.15:8200"
cluster_addr = "https://10.60.0.15:8201"
