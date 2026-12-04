import json
import tempfile
import unittest
from pathlib import Path

from guardianfx.util import AuditChain, atomic_write_json, human_bytes, read_json


class StorageTests(unittest.TestCase):
    def test_round_trip_and_default(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "nested" / "state.json"
            atomic_write_json(path, {"a": 1, "b": "two"})
            self.assertEqual(read_json(path, None), {"a": 1, "b": "two"})
            self.assertEqual(read_json(Path(folder) / "missing.json", {"fallback": True}), {"fallback": True})

    def test_invalid_json_names_the_file(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "bad.json"
            path.write_text("{not json", encoding="utf-8")
            with self.assertRaises(ValueError) as caught:
                read_json(path, None)
            self.assertIn("bad.json", str(caught.exception))

    def test_bytes_rendering(self):
        self.assertEqual(human_bytes(0), "0 B")
        self.assertEqual(human_bytes(1023), "1023 B")
        self.assertEqual(human_bytes(1024), "1.0 KB")
        self.assertEqual(human_bytes(5 * 1024**3), "5.0 GB")


class AuditChainTests(unittest.TestCase):
    def test_chain_links_and_verifies(self):
        with tempfile.TemporaryDirectory() as folder:
            chain = AuditChain(Path(folder) / "audit.jsonl")
            first = chain.append("scan", "lan-1", {"devices": 3})
            second = chain.append("rename", "192.168.0.5", {"name": "printer"})
            self.assertEqual(first["prev"], "0" * 64)
            self.assertEqual(second["prev"], first["hash"])
            self.assertEqual(chain.verify(), {"ok": True, "checked": 2, "broken_at": None, "reason": "intact"})
            self.assertEqual([row["seq"] for row in chain.tail(10)], [2, 1])

    def test_tampered_record_is_detected_and_not_repaired(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "audit.jsonl"
            chain = AuditChain(path)
            chain.append("scan", "lan-1")
            chain.append("rename", "192.168.0.5")
            rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
            rows[0]["subject"] = "something-else"
            path.write_text("\n".join(json.dumps(row) for row in rows) + "\n", encoding="utf-8")
            result = chain.verify()
            self.assertFalse(result["ok"])
            self.assertEqual(result["broken_at"], 1)
            self.assertIn("hash", result["reason"])

    def test_removed_link_is_detected(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "audit.jsonl"
            chain = AuditChain(path)
            chain.append("a", "one")
            chain.append("b", "two")
            chain.append("c", "three")
            rows = path.read_text(encoding="utf-8").splitlines()
            path.write_text(rows[0] + "\n" + rows[2] + "\n", encoding="utf-8")
            result = chain.verify()
            self.assertFalse(result["ok"])
            self.assertEqual(result["broken_at"], 2)


if __name__ == "__main__":
    unittest.main()
