#!/usr/bin/env python3
"""Vault HCL Guard — Zero-Dependency HashiCorp Vault & OpenBao Server Config Auditor."""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List


SEVERITY_PENALTY = {
    "CRITICAL": 20,
    "HIGH": 15,
    "MEDIUM": 10,
    "LOW": 5,
}

TLS_DISABLE_TRUE_RE = re.compile(r"^\s*tls_disable\s*=\s*(true|1|\"true\"|\"1\")\b", re.IGNORECASE)
DISABLE_MLOCK_TRUE_RE = re.compile(r"^\s*disable_mlock\s*=\s*(true|1)\b", re.IGNORECASE)
UNAUTH_METRICS_RE = re.compile(r"^\s*unauthenticated_metrics_access\s*=\s*true\b", re.IGNORECASE)
TLS_MIN_GOOD_RE = re.compile(r"^\s*tls_min_version\s*=\s*\"tls1[23]\"", re.IGNORECASE)
TLS_MIN_WEAK_RE = re.compile(r"^\s*tls_min_version\s*=\s*\"tls1[01]\"", re.IGNORECASE)
WILDCARD_ADDR_RE = re.compile(r"^\s*address\s*=\s*\"(0\.0\.0\.0|\[::\]|:\d+)", re.IGNORECASE)
MTLS_REQUIRED_RE = re.compile(r"^\s*tls_require_and_verify_client_cert\s*=\s*true\b", re.IGNORECASE)
UI_TRUE_RE = re.compile(r"^\s*ui\s*=\s*true\b", re.IGNORECASE)
RAW_STORAGE_TRUE_RE = re.compile(r"^\s*raw_storage_endpoint\s*=\s*true\b", re.IGNORECASE)
DEV_STORAGE_RE = re.compile(r"^\s*storage\s+\"(inmem|file)\"", re.IGNORECASE)
DEFAULT_LEASE_RE = re.compile(r"^\s*default_lease_ttl\s*=\s*\"[^\"]+\"", re.IGNORECASE)
MAX_LEASE_RE = re.compile(r"^\s*max_lease_ttl\s*=\s*\"[^\"]+\"", re.IGNORECASE)


@dataclass
class Finding:
    rule_id: str
    severity: str
    category: str
    message: str
    remediation: str


def _strip_comment(line: str) -> str:
    in_d = False
    for idx, ch in enumerate(line):
        if ch == '"':
            in_d = not in_d
        elif not in_d and (ch == "#" or (ch == "/" and idx + 1 < len(line) and line[idx + 1] == "/")):
            return line[:idx]
    return line


def audit_vault_hcl(text: str) -> Dict[str, Any]:
    lines = text.splitlines()
    findings: List[Finding] = []

    tls_disable_lines: List[int] = []
    disable_mlock_lines: List[int] = []
    unauth_metrics_lines: List[int] = []
    has_tls_min_good = False
    tls_min_weak_lines: List[int] = []
    wildcard_addr_lines: List[int] = []
    has_mtls = False
    ui_true_lines: List[int] = []
    raw_storage_lines: List[int] = []
    dev_storage_lines: List[int] = []
    has_default_lease = False
    has_max_lease = False

    for lineno, raw in enumerate(lines, start=1):
        code = _strip_comment(raw).strip()
        if not code:
            continue

        if TLS_DISABLE_TRUE_RE.search(code):
            tls_disable_lines.append(lineno)
        if DISABLE_MLOCK_TRUE_RE.search(code):
            disable_mlock_lines.append(lineno)
        if UNAUTH_METRICS_RE.search(code):
            unauth_metrics_lines.append(lineno)
        if TLS_MIN_GOOD_RE.search(code):
            has_tls_min_good = True
        if TLS_MIN_WEAK_RE.search(code):
            tls_min_weak_lines.append(lineno)
        if WILDCARD_ADDR_RE.search(code):
            wildcard_addr_lines.append(lineno)
        if MTLS_REQUIRED_RE.search(code):
            has_mtls = True
        if UI_TRUE_RE.search(code):
            ui_true_lines.append(lineno)
        if RAW_STORAGE_TRUE_RE.search(code):
            raw_storage_lines.append(lineno)
        if DEV_STORAGE_RE.search(code):
            dev_storage_lines.append(lineno)
        if DEFAULT_LEASE_RE.search(code):
            has_default_lease = True
        if MAX_LEASE_RE.search(code):
            has_max_lease = True

    # VLT-001: Listener TLS Disabled
    if tls_disable_lines:
        findings.append(
            Finding(
                rule_id="VLT-001",
                severity="CRITICAL",
                category="Listener TLS Disabled",
                message=f"'tls_disable = true/1' exposes Vault/OpenBao API tokens in plaintext on line(s): {', '.join(map(str, tls_disable_lines[:4]))}.",
                remediation="Set 'tls_disable = false' and configure 'tls_cert_file' and 'tls_key_file'.",
            )
        )

    # VLT-002: Memory Swap Lock Disabled
    if disable_mlock_lines:
        findings.append(
            Finding(
                rule_id="VLT-002",
                severity="CRITICAL",
                category="Memory Swap Exposure",
                message=f"'disable_mlock = true' permits unsealed keys/secrets in RAM to swap to disk on line(s): {', '.join(map(str, disable_mlock_lines[:4]))}.",
                remediation="Set 'disable_mlock = false' (with CAP_IPC_LOCK) or disable OS swap completely.",
            )
        )

    # VLT-003: Unauthenticated Metrics / Weak TLS Floor
    if unauth_metrics_lines or tls_min_weak_lines or not has_tls_min_good:
        reasons = []
        if unauth_metrics_lines:
            reasons.append(f"'unauthenticated_metrics_access = true' on line(s) {', '.join(map(str, unauth_metrics_lines[:3]))}")
        if tls_min_weak_lines or not has_tls_min_good:
            reasons.append("missing or weak 'tls_min_version' (require \"tls12\" or \"tls13\")")
        findings.append(
            Finding(
                rule_id="VLT-003",
                severity="CRITICAL",
                category="TLS Floor & Metrics Auth",
                message=f"Listener hardening violation: {'; '.join(reasons)}.",
                remediation="Set 'tls_min_version = \"tls13\"' (or \"tls12\") and keep 'unauthenticated_metrics_access = false'.",
            )
        )

    # VLT-004: Wildcard Listener Without mTLS
    if wildcard_addr_lines and not has_mtls:
        findings.append(
            Finding(
                rule_id="VLT-004",
                severity="HIGH",
                category="Wildcard Listener Without mTLS",
                message=f"Wildcard listener address ('0.0.0.0' / '[::]') on line(s) {', '.join(map(str, wildcard_addr_lines[:3]))} lacks 'tls_require_and_verify_client_cert = true'.",
                remediation="Bind strictly to private interface IPs or enforce mTLS ('tls_require_and_verify_client_cert = true').",
            )
        )

    # VLT-005: Web UI Exposed on Wildcard Listener
    if ui_true_lines and wildcard_addr_lines:
        findings.append(
            Finding(
                rule_id="VLT-005",
                severity="HIGH",
                category="Public Web UI Exposure",
                message=f"'ui = true' (line {', '.join(map(str, ui_true_lines[:2]))}) paired with wildcard '0.0.0.0' listener.",
                remediation="Disable 'ui = false' in automated clusters or isolate the UI behind an internal VPN/private interface.",
            )
        )

    # VLT-006: Raw Storage Endpoint Backdoor
    if raw_storage_lines:
        findings.append(
            Finding(
                rule_id="VLT-006",
                severity="HIGH",
                category="Raw Storage Endpoint Enabled",
                message=f"'raw_storage_endpoint = true' bypasses logical ACL barrier on line(s): {', '.join(map(str, raw_storage_lines[:4]))}.",
                remediation="Set 'raw_storage_endpoint = false' immediately in all production environments.",
            )
        )

    # VLT-007: Non-Production Storage Backend
    if dev_storage_lines:
        findings.append(
            Finding(
                rule_id="VLT-007",
                severity="MEDIUM",
                category="Non-HA Storage Backend",
                message=f"Development/local storage backend ('inmem' or 'file') on line(s): {', '.join(map(str, dev_storage_lines[:4]))}.",
                remediation="Use Integrated Raft Storage ('storage \"raft\"') with TLS peer encryption for production HA.",
            )
        )

    # VLT-008: Missing Lease TTL Guardrails
    if not has_default_lease or not has_max_lease:
        missing = []
        if not has_default_lease:
            missing.append("default_lease_ttl")
        if not has_max_lease:
            missing.append("max_lease_ttl")
        findings.append(
            Finding(
                rule_id="VLT-008",
                severity="MEDIUM",
                category="Token Lease TTL Bounds",
                message=f"Missing lease TTL ceiling(s): {', '.join(missing)}.",
                remediation="Explicitly bound 'default_lease_ttl = \"1h\"' and 'max_lease_ttl = \"24h\"' to limit stolen token blast radius.",
            )
        )

    penalty = sum(SEVERITY_PENALTY.get(f.severity, 10) for f in findings)
    score = max(0, 100 - penalty)
    if score >= 85 and not any(f.severity == "CRITICAL" for f in findings):
        grade = "VAULT_HARDENED"
    elif score >= 50:
        grade = "NEEDS_HARDENING"
    else:
        grade = "AT_RISK"

    return {
        "lineCount": len(lines),
        "score": score,
        "grade": grade,
        "findingCount": len(findings),
        "findings": [asdict(f) for f in findings],
    }


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Vault HCL Guard — Zero-Dependency HashiCorp Vault & OpenBao Server Config Auditor"
    )
    parser.add_argument("hcl_file", help="Path to vault.hcl or openbao.hcl")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Output JSON report")
    parser.add_argument("--min-score", type=int, default=85, help="Minimum passing score (default: 85)")
    args = parser.parse_args(argv)

    path = Path(args.hcl_file)
    if not path.is_file():
        print(f"Error: file not found: {path}", file=sys.stderr)
        return 2

    text = path.read_text(encoding="utf-8-sig")
    report = audit_vault_hcl(text)
    report["file"] = str(path)

    if args.as_json:
        print(json.dumps(report, indent=2))
    else:
        print(f"Vault HCL Guard — {path.name}")
        print(
            f"Lines: {report['lineCount']} | Score: {report['score']}/100 ({report['grade']}) | "
            f"Findings: {report['findingCount']}"
        )
        if not report["findings"]:
            print("PASS: vault.hcl satisfies all 8 Vault/OpenBao security & hardening checks.")
        else:
            for f in report["findings"]:
                print(f"  [{f['severity']}] {f['rule_id']} ({f['category']}): {f['message']}")
                print(f"      Fix: {f['remediation']}")

    return 0 if report["score"] >= args.min_score else 1


if __name__ == "__main__":
    raise SystemExit(main())
