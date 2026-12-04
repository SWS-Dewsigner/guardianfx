import tempfile
import unittest
from pathlib import Path

from guardianfx.threatintel import ThreatIntel


def cache(rows):
    return {
        "fetchedAt": "2026-12-01T10:00:00+00:00",
        "catalogVersion": "2026.12.01",
        "source": "https://example.invalid/kev.json",
        "count": len(rows),
        "vulnerabilities": rows,
    }


ROWS = [
    {"cveID": "CVE-2024-0001", "vendorProject": "TP-Link", "product": "Archer AX21",
     "name": "TP-Link Archer command injection", "dateAdded": "2024-05-01",
     "shortDescription": "Command injection in the web interface.", "requiredAction": "Patch firmware.",
     "dueDate": "2024-05-22", "ransomware": "Known"},
    {"cveID": "CVE-2023-9999", "vendorProject": "Microsoft", "product": "Windows SMB",
     "name": "SMB remote code execution", "dateAdded": "2023-03-14",
     "shortDescription": "SMBv3 flaw.", "requiredAction": "Apply updates.",
     "dueDate": "2023-04-04", "ransomware": "Known"},
]


class ThreatTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.path = Path(self.folder.name) / "threats.json"

    def tearDown(self):
        self.folder.cleanup()

    def write(self):
        from guardianfx.util import atomic_write_json

        atomic_write_json(self.path, cache(ROWS))

    def test_missing_cache_says_so(self):
        status = ThreatIntel(self.path).status()
        self.assertFalse(status["available"])
        self.assertIn("Sync", status["message"])

    def test_status_reports_date_and_version(self):
        self.write()
        status = ThreatIntel(self.path).status()
        self.assertTrue(status["available"])
        self.assertEqual(status["entries"], 2)
        self.assertEqual(status["catalogVersion"], "2026.12.01")

    def test_search_by_cve_vendor_and_product(self):
        self.write()
        intel = ThreatIntel(self.path)
        self.assertEqual([row["cveID"] for row in intel.search("CVE-2024-0001")], ["CVE-2024-0001"])
        self.assertEqual(len(intel.search("tp-link")), 1)
        self.assertEqual(len(intel.search("smb")), 1)
        self.assertEqual(intel.search("nothing-here"), [])

    def test_empty_query_lists_cache(self):
        self.write()
        self.assertEqual(len(ThreatIntel(self.path).search("", limit=10)), 2)

    def test_vendor_filter_ignores_unknown(self):
        self.write()
        intel = ThreatIntel(self.path)
        self.assertEqual(len(intel.for_vendor("Microsoft")), 1)
        self.assertEqual(intel.for_vendor("Unknown"), [])

    def test_product_matching_is_labelled_a_lead(self):
        self.write()
        matches = ThreatIntel(self.path).match_products(["Microsoft Windows SMB Client", "Notepad"])
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["cveID"], "CVE-2023-9999")
        self.assertIn("string match", matches[0]["confidence"])

    def test_sync_failure_keeps_cache_and_explains(self):
        self.write()
        intel = ThreatIntel(self.path, url="http://127.0.0.1:9/kev.json")
        with self.assertRaises(RuntimeError) as caught:
            intel.sync(timeout=1.0)
        self.assertIn("kept the existing cache", str(caught.exception))
        self.assertTrue(intel.status()["available"])


if __name__ == "__main__":
    unittest.main()
