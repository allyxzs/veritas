import json
import os
import tempfile
import unittest

from veritasduo.ledger import append_record, list_records, verify_chain
from veritasduo.osint import inspect_osint


class TestJsonlLedger(unittest.TestCase):
    def _tmp(self):
        path = os.path.join(tempfile.mkdtemp(), "ledger.jsonl")
        self.addCleanup(os.unlink, path)
        return path

    def test_append_list_and_verify(self):
        path = self._tmp()
        r1 = append_record(path, {"task_id": "vrt-1", "status": "VERIFIED"})
        r2 = append_record(path, {"task_id": "vrt-2", "status": "HEALED"})
        self.assertEqual(r1["prev_hash"], "0" * 64)
        self.assertEqual(r2["prev_hash"], r1["chain_hash"])
        self.assertEqual(len(r1["chain_hash"]), 64)
        records = list_records(path)
        self.assertEqual([r["task_id"] for r in records], ["vrt-1", "vrt-2"])
        ok, msg = verify_chain(path)
        self.assertTrue(ok, msg)
        self.assertIn("2 registro", msg)

    def test_tamper_is_detected(self):
        path = self._tmp()
        append_record(path, {"task_id": "vrt-1", "status": "VERIFIED"})
        append_record(path, {"task_id": "vrt-2", "status": "VERIFIED"})
        with open(path, "r", encoding="utf-8") as f:
            lines = f.readlines()
        tampered = json.loads(lines[0])
        tampered["status"] = "QUARANTINED"
        lines[0] = json.dumps(tampered, sort_keys=True) + "\n"
        with open(path, "w", encoding="utf-8") as f:
            f.writelines(lines)
        ok, msg = verify_chain(path)
        self.assertFalse(ok)
        self.assertIn("adulterado", msg)

    def test_missing_file_is_empty_and_valid(self):
        path = os.path.join(tempfile.mkdtemp(), "nao-existe.jsonl")
        self.assertEqual(list_records(path), [])
        ok, _ = verify_chain(path)
        self.assertTrue(ok)


class TestOfflineOsint(unittest.TestCase):
    def test_phishing_like_url_is_high(self):
        result = inspect_osint("http://192.168.1.50/secure-login-update.tk")
        self.assertEqual(result.kind, "url")
        self.assertEqual(result.verdict, "HIGH")
        self.assertGreaterEqual(result.risk_score, 0.70)
        joined = " ".join(result.flags)
        self.assertIn("HTTP sem TLS", joined)
        self.assertIn("IP literal", joined)
        self.assertIn("login", joined)

    def test_suspicious_tld_is_flagged(self):
        result = inspect_osint("http://secure-login-update.tk/login")
        self.assertTrue(any(".tk" in f for f in result.flags))

    def test_clean_https_github_is_low(self):
        result = inspect_osint("https://github.com/allyxzs/veritas")
        self.assertEqual(result.verdict, "LOW")
        self.assertEqual(result.risk_score, 0.0)
        self.assertEqual(result.flags, [])

    def test_punycode_is_flagged(self):
        result = inspect_osint("https://xn--pple-43d.com/login")
        self.assertTrue(any("punycode" in f for f in result.flags))

    def test_private_ip_is_flagged(self):
        result = inspect_osint("10.0.0.5")
        self.assertEqual(result.kind, "ip")
        self.assertTrue(any("privado" in f for f in result.flags))

    def test_url_shortener_is_flagged(self):
        result = inspect_osint("https://bit.ly/3abcXYZ")
        self.assertTrue(any("Encurtador" in f for f in result.flags))

    def test_unrecognizable_indicator(self):
        result = inspect_osint("")
        self.assertEqual(result.kind, "unknown")
        self.assertTrue(any("irreconhecível" in f for f in result.flags))


if __name__ == "__main__":
    unittest.main()
