import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from toolveil import Vault, guard_tool_call, iban_valid, luhn_valid, scan, turkish_tckn_valid


class ToolveilPythonTests(unittest.TestCase):
    def test_checksum_validators(self) -> None:
        self.assertTrue(iban_valid("DE89370400440532013000"))
        self.assertFalse(iban_valid("DE89370400440532013001"))
        self.assertTrue(turkish_tckn_valid("10000000146"))
        self.assertFalse(turkish_tckn_valid("10000000147"))
        self.assertFalse(luhn_valid("4111111111111112"))

    def test_vault_roundtrip(self) -> None:
        vault = Vault()
        veiled, findings = vault.veil("Email ada@acme.com IBAN DE89370400440532013000")
        self.assertEqual(len(findings), 2)
        self.assertNotIn("ada@acme.com", veiled)
        self.assertNotIn("DE89370400440532013000", veiled)
        restored = vault.unveil(f"Sent receipt to {veiled}")
        self.assertIn("ada@acme.com", restored)
        self.assertIn("DE89370400440532013000", restored)

    def test_scan_and_tool_guard(self) -> None:
        res = scan("aws=AKIAIOSFODNN7EXAMPLE")
        self.assertIn("[REDACTED:AWS_KEY]", res["text"])
        guard = guard_tool_call("fetch_url", {"url": "http://169.254.169.254/latest/meta-data"})
        self.assertFalse(guard["allowed"])
        self.assertEqual(guard["violations"][0]["code"], "SSRF_PRIVATE_NETWORK")


if __name__ == "__main__":
    unittest.main()
