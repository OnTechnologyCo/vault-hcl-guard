import unittest
from pathlib import Path

from cli.vault_hcl_guard import audit_vault_hcl, main


SAMPLES = Path(__file__).parent / "samples"


class TestVaultHclGuard(unittest.TestCase):
    def test_hardened_hcl_scores_100(self) -> None:
        text = (SAMPLES / "hardened_vault.hcl").read_text(encoding="utf-8")
        report = audit_vault_hcl(text)
        self.assertEqual(report["score"], 100)
        self.assertEqual(report["grade"], "VAULT_HARDENED")
        self.assertEqual(report["findingCount"], 0)
        self.assertEqual(main([str(SAMPLES / "hardened_vault.hcl")]), 0)

    def test_vulnerable_hcl_catches_all_8_rules(self) -> None:
        text = (SAMPLES / "vulnerable_vault.hcl").read_text(encoding="utf-8")
        report = audit_vault_hcl(text)
        rule_ids = {f["rule_id"] for f in report["findings"]}
        expected = {f"VLT-00{i}" for i in range(1, 9)}
        self.assertEqual(rule_ids, expected)
        self.assertEqual(report["score"], 0)
        self.assertEqual(report["grade"], "AT_RISK")
        self.assertEqual(main([str(SAMPLES / "vulnerable_vault.hcl")]), 1)


if __name__ == "__main__":
    unittest.main()
