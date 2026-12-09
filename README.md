# Vault HCL Guard

Zero-dependency **HashiCorp Vault & OpenBao (`vault.hcl` / `openbao.hcl`) Server Security Auditor** — available as both a **100% client-side web studio** and a **Python 3 CLI** for CI/CD gates.

- **Live Web Auditor (100% client-side, zero upload):** https://ontechnologyco.github.io/vault-hcl-guard/
- **GitHub Release (`v1.0.0`):** https://github.com/OnTechnologyCo/vault-hcl-guard/releases/tag/v1.0.0

## 8 Built-In Security Rules (`VLT-001` – `VLT-008`)

| Rule ID | Severity | Category | What It Checks |
| :--- | :--- | :--- | :--- |
| `VLT-001` | CRITICAL | Listener TLS Disabled | Blocks `tls_disable = true` / `1` |
| `VLT-002` | CRITICAL | Memory Swap Exposure | Blocks `disable_mlock = true` |
| `VLT-003` | CRITICAL | TLS Floor & Metrics Auth | Blocks `unauthenticated_metrics_access = true` and enforces `tls_min_version = "tls12"/"tls13"` |
| `VLT-004` | HIGH | Wildcard Listener Without mTLS | Flags `0.0.0.0` / `[::]` listener lacking `tls_require_and_verify_client_cert = true` |
| `VLT-005` | HIGH | Public Web UI Exposure | Flags `ui = true` paired with wildcard `0.0.0.0` listener |
| `VLT-006` | HIGH | Raw Storage Endpoint Enabled | Blocks `raw_storage_endpoint = true` |
| `VLT-007` | MEDIUM | Non-HA Storage Backend | Flags `storage "inmem"` / `storage "file"` in production |
| `VLT-008` | MEDIUM | Token Lease TTL Bounds | Verifies `default_lease_ttl` and `max_lease_ttl` ceilings |

## Quick Start (CLI)

Requires Python 3.9+ (zero external dependencies):

```bash
python cli/vault_hcl_guard.py samples/hardened_vault.hcl
python cli/vault_hcl_guard.py samples/vulnerable_vault.hcl --json
python cli/vault_hcl_guard.py /etc/openbao/openbao.hcl --min-score 85
```

## Run Unit Tests

```bash
python -m unittest discover -v
```

## License

MIT — see [LICENSE](LICENSE).
