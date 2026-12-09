(() => {
  "use strict";

  const SEVERITY_PENALTY = { CRITICAL: 20, HIGH: 15, MEDIUM: 10, LOW: 5 };

  const TLS_DISABLE_TRUE_RE = /^\s*tls_disable\s*=\s*(true|1|"true"|"1")\b/i;
  const DISABLE_MLOCK_TRUE_RE = /^\s*disable_mlock\s*=\s*(true|1)\b/i;
  const UNAUTH_METRICS_RE = /^\s*unauthenticated_metrics_access\s*=\s*true\b/i;
  const TLS_MIN_GOOD_RE = /^\s*tls_min_version\s*=\s*"tls1[23]"/i;
  const TLS_MIN_WEAK_RE = /^\s*tls_min_version\s*=\s*"tls1[01]"/i;
  const WILDCARD_ADDR_RE = /^\s*address\s*=\s*"(0\.0\.0\.0|\[::\]|:\d+)/i;
  const MTLS_REQUIRED_RE = /^\s*tls_require_and_verify_client_cert\s*=\s*true\b/i;
  const UI_TRUE_RE = /^\s*ui\s*=\s*true\b/i;
  const RAW_STORAGE_TRUE_RE = /^\s*raw_storage_endpoint\s*=\s*true\b/i;
  const DEV_STORAGE_RE = /^\s*storage\s+"(inmem|file)"/i;
  const DEFAULT_LEASE_RE = /^\s*default_lease_ttl\s*=\s*"[^"]+"/i;
  const MAX_LEASE_RE = /^\s*max_lease_ttl\s*=\s*"[^"]+"/i;

  const VULNERABLE_SAMPLE = `# Vulnerable dev-style Vault / OpenBao configuration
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
`;

  const HARDENED_SAMPLE = `# Hardened production Vault / OpenBao configuration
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
`;

  function stripComment(line) {
    let inD = false;
    for (let i = 0; i < line.length; i += 1) {
      const ch = line[i];
      if (ch === '"') inD = !inD;
      else if (!inD && (ch === "#" || (ch === "/" && line[i + 1] === "/"))) {
        return line.slice(0, i);
      }
    }
    return line;
  }

  function auditVaultHcl(text) {
    const lines = text.split(/\r?\n/);
    const findings = [];

    const tlsDisableLines = [];
    const disableMlockLines = [];
    const unauthMetricsLines = [];
    let hasTlsMinGood = false;
    const tlsMinWeakLines = [];
    const wildcardAddrLines = [];
    let hasMtls = false;
    const uiTrueLines = [];
    const rawStorageLines = [];
    const devStorageLines = [];
    let hasDefaultLease = false;
    let hasMaxLease = false;

    lines.forEach((raw, idx) => {
      const lineno = idx + 1;
      const code = stripComment(raw).trim();
      if (!code) return;

      if (TLS_DISABLE_TRUE_RE.test(code)) tlsDisableLines.push(lineno);
      if (DISABLE_MLOCK_TRUE_RE.test(code)) disableMlockLines.push(lineno);
      if (UNAUTH_METRICS_RE.test(code)) unauthMetricsLines.push(lineno);
      if (TLS_MIN_GOOD_RE.test(code)) hasTlsMinGood = true;
      if (TLS_MIN_WEAK_RE.test(code)) tlsMinWeakLines.push(lineno);
      if (WILDCARD_ADDR_RE.test(code)) wildcardAddrLines.push(lineno);
      if (MTLS_REQUIRED_RE.test(code)) hasMtls = true;
      if (UI_TRUE_RE.test(code)) uiTrueLines.push(lineno);
      if (RAW_STORAGE_TRUE_RE.test(code)) rawStorageLines.push(lineno);
      if (DEV_STORAGE_RE.test(code)) devStorageLines.push(lineno);
      if (DEFAULT_LEASE_RE.test(code)) hasDefaultLease = true;
      if (MAX_LEASE_RE.test(code)) hasMaxLease = true;
    });

    if (tlsDisableLines.length > 0) {
      findings.push({
        rule_id: "VLT-001",
        severity: "CRITICAL",
        category: "Listener TLS Disabled",
        message: `'tls_disable = true/1' exposes Vault/OpenBao API tokens in plaintext on line(s): ${tlsDisableLines.slice(0, 4).join(", ")}.`,
        remediation: "Set 'tls_disable = false' and configure 'tls_cert_file' and 'tls_key_file'.",
      });
    }

    if (disableMlockLines.length > 0) {
      findings.push({
        rule_id: "VLT-002",
        severity: "CRITICAL",
        category: "Memory Swap Exposure",
        message: `'disable_mlock = true' permits unsealed keys/secrets in RAM to swap to disk on line(s): ${disableMlockLines.slice(0, 4).join(", ")}.`,
        remediation: "Set 'disable_mlock = false' (with CAP_IPC_LOCK) or disable OS swap completely.",
      });
    }

    if (unauthMetricsLines.length > 0 || tlsMinWeakLines.length > 0 || !hasTlsMinGood) {
      const reasons = [];
      if (unauthMetricsLines.length > 0) {
        reasons.push(`'unauthenticated_metrics_access = true' on line(s) ${unauthMetricsLines.slice(0, 3).join(", ")}`);
      }
      if (tlsMinWeakLines.length > 0 || !hasTlsMinGood) {
        reasons.push('missing or weak \'tls_min_version\' (require "tls12" or "tls13")');
      }
      findings.push({
        rule_id: "VLT-003",
        severity: "CRITICAL",
        category: "TLS Floor & Metrics Auth",
        message: `Listener hardening violation: ${reasons.join("; ")}.`,
        remediation: 'Set \'tls_min_version = "tls13"\' (or "tls12") and keep \'unauthenticated_metrics_access = false\'.',
      });
    }

    if (wildcardAddrLines.length > 0 && !hasMtls) {
      findings.push({
        rule_id: "VLT-004",
        severity: "HIGH",
        category: "Wildcard Listener Without mTLS",
        message: `Wildcard listener address ('0.0.0.0' / '[::]') on line(s) ${wildcardAddrLines.slice(0, 3).join(", ")} lacks 'tls_require_and_verify_client_cert = true'.`,
        remediation: "Bind strictly to private interface IPs or enforce mTLS ('tls_require_and_verify_client_cert = true').",
      });
    }

    if (uiTrueLines.length > 0 && wildcardAddrLines.length > 0) {
      findings.push({
        rule_id: "VLT-005",
        severity: "HIGH",
        category: "Public Web UI Exposure",
        message: `'ui = true' (line ${uiTrueLines.slice(0, 2).join(", ")}) paired with wildcard '0.0.0.0' listener.`,
        remediation: "Disable 'ui = false' in automated clusters or isolate the UI behind an internal VPN/private interface.",
      });
    }

    if (rawStorageLines.length > 0) {
      findings.push({
        rule_id: "VLT-006",
        severity: "HIGH",
        category: "Raw Storage Endpoint Enabled",
        message: `'raw_storage_endpoint = true' bypasses logical ACL barrier on line(s): ${rawStorageLines.slice(0, 4).join(", ")}.`,
        remediation: "Set 'raw_storage_endpoint = false' immediately in all production environments.",
      });
    }

    if (devStorageLines.length > 0) {
      findings.push({
        rule_id: "VLT-007",
        severity: "MEDIUM",
        category: "Non-HA Storage Backend",
        message: `Development/local storage backend ('inmem' or 'file') on line(s): ${devStorageLines.slice(0, 4).join(", ")}.`,
        remediation: 'Use Integrated Raft Storage (\'storage "raft"\') with TLS peer encryption for production HA.',
      });
    }

    if (!hasDefaultLease || !hasMaxLease) {
      const missing = [];
      if (!hasDefaultLease) missing.push("default_lease_ttl");
      if (!hasMaxLease) missing.push("max_lease_ttl");
      findings.push({
        rule_id: "VLT-008",
        severity: "MEDIUM",
        category: "Token Lease TTL Bounds",
        message: `Missing lease TTL ceiling(s): ${missing.join(", ")}.`,
        remediation: 'Explicitly bound \'default_lease_ttl = "1h"\' and \'max_lease_ttl = "24h"\' to limit stolen token blast radius.',
      });
    }

    const penalty = findings.reduce((sum, f) => sum + (SEVERITY_PENALTY[f.severity] || 10), 0);
    const score = Math.max(0, 100 - penalty);
    const hasCrit = findings.some((f) => f.severity === "CRITICAL");
    const grade = score >= 85 && !hasCrit ? "VAULT_HARDENED" : score >= 50 ? "NEEDS_HARDENING" : "AT_RISK";

    return { lineCount: lines.length, score, grade, findingCount: findings.length, findings };
  }

  const hclInput = document.getElementById("hclInput");
  const metaLine = document.getElementById("metaLine");
  const scoreSummary = document.getElementById("scoreSummary");
  const findingsList = document.getElementById("findingsList");

  function clearEl(el) {
    while (el.firstChild) el.removeChild(el.firstChild);
  }

  function render() {
    const report = auditVaultHcl(hclInput.value || "");
    metaLine.textContent = `${report.lineCount} line(s) analyzed`;
    scoreSummary.textContent = `${report.score}/100 (${report.grade}) · ${report.findingCount} finding(s)`;
    scoreSummary.classList.remove("score-pass", "score-warn", "score-fail");
    scoreSummary.classList.add(report.grade === "VAULT_HARDENED" ? "score-pass" : report.grade === "NEEDS_HARDENING" ? "score-warn" : "score-fail");

    clearEl(findingsList);
    if (report.findings.length === 0) {
      const ok = document.createElement("div");
      ok.className = "pass-card";
      ok.textContent = "PASS: vault.hcl satisfies all 8 Vault/OpenBao security & hardening checks.";
      findingsList.appendChild(ok);
      return;
    }

    for (const f of report.findings) {
      const card = document.createElement("article");
      card.className = `finding-card sev-${f.severity}`;
      const top = document.createElement("div");
      top.className = "finding-top";
      const tag = document.createElement("span");
      tag.className = "sev-tag";
      tag.textContent = f.severity;
      const title = document.createElement("span");
      title.textContent = `${f.rule_id} · ${f.category}`;
      top.appendChild(tag);
      top.appendChild(title);
      const msg = document.createElement("div");
      msg.className = "finding-msg";
      msg.textContent = f.message;
      const fix = document.createElement("div");
      fix.className = "finding-fix";
      fix.textContent = `Remediation: ${f.remediation}`;
      card.appendChild(top);
      card.appendChild(msg);
      card.appendChild(fix);
      findingsList.appendChild(card);
    }
  }

  document.getElementById("loadVulnerableBtn").addEventListener("click", () => { hclInput.value = VULNERABLE_SAMPLE; render(); });
  document.getElementById("loadHardenedBtn").addEventListener("click", () => { hclInput.value = HARDENED_SAMPLE; render(); });
  document.getElementById("auditBtn").addEventListener("click", render);
  document.getElementById("fileInput").addEventListener("change", (ev) => {
    const file = ev.target.files && ev.target.files[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => { hclInput.value = String(reader.result || ""); render(); };
    reader.readAsText(file);
  });

  hclInput.value = VULNERABLE_SAMPLE;
  render();
})();
