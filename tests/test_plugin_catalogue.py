import json
import os
import tempfile
import unittest
from pathlib import Path

from guardianfx.plugins import PluginHost, validate_manifest

ROOT = Path(__file__).resolve().parent.parent
BUILTIN = ROOT / "plugins"
REGISTRY_ONLY = ROOT / "registry-plugins"

EXPECTED_BUILTIN = {
    "finding-triage", "lan-patrol", "temp-audit",
    "startup-audit", "disk-map", "privacy-audit",
    "listening-ports", "malware-hygiene", "device-profile",
}
EXPECTED_REGISTRY = {"usb-audit", "scheduled-tasks"}


class PluginCatalogueTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.host = PluginHost(BUILTIN, self.root / "user", self.root / "state.json")

    def tearDown(self):
        self._tmp.cleanup()

    def test_every_builtin_manifest_is_valid(self):
        self.assertEqual(self.host.errors(), [])
        self.assertEqual({plugin["id"] for plugin in self.host.list()}, EXPECTED_BUILTIN)

    def test_registry_only_manifests_are_valid(self):
        for folder in sorted(REGISTRY_ONLY.iterdir()):
            raw = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
            manifest = validate_manifest(raw, folder, "registry")
            self.assertEqual(manifest.id, folder.name)
            self.assertEqual(manifest.actions.keys(), {"list"} if folder.name != "scheduled-tasks" else {"list"})

    def test_disk_map_measures_a_real_folder(self):
        target = self.root / "tree"
        (target / "big").mkdir(parents=True)
        (target / "big" / "payload.bin").write_bytes(b"x" * 4096)
        (target / "small.txt").write_text("hello", encoding="utf-8")
        result = self.host.invoke("disk-map", "measure", {"path": str(target)})
        self.assertEqual(result["bytes"], 4101)
        self.assertEqual(result["deleted"], 0)
        self.assertEqual(result["folders"][0]["name"], "big")

    def test_malware_hygiene_hashes_and_flags(self):
        target = self.root / "downloads"
        target.mkdir()
        (target / "invoice.pdf.exe").write_bytes(b"MZ" + b"0" * 100)
        (target / "normal.exe").write_bytes(b"MZ" + b"1" * 50)
        (target / "notes.txt").write_text("ignored", encoding="utf-8")
        result = self.host.invoke("malware-hygiene", "scan", {"path": str(target)})
        self.assertEqual(result["executables"], 2)
        self.assertEqual(result["doubleExtension"], 1)
        self.assertTrue(result["heuristic"])
        self.assertEqual(len(result["hashes"][0]["sha256"]), 64)

    def test_startup_audit_reads_the_registry(self):
        result = self.host.invoke("startup-audit", "list", {})
        self.assertIn("runKeys", result)
        self.assertFalse(result["changed"])
        self.assertEqual(result["runKeyCount"], len(result["runKeys"]))

    def test_privacy_audit_reports_each_check(self):
        result = self.host.invoke("privacy-audit", "check", {})
        self.assertEqual(result["checked"], 4)
        self.assertFalse(result["changed"])
        for row in result["checks"]:
            self.assertIn("state", row)

    def test_listening_ports_come_from_netstat(self):
        result = self.host.invoke("listening-ports", "list", {})
        self.assertGreaterEqual(result["count"], 1)
        self.assertTrue(any(row["port"] > 0 for row in result["listening"]))

    def test_device_profile_describes_this_machine(self):
        result = self.host.invoke("device-profile", "describe", {})
        self.assertTrue(result["hostname"])
        self.assertEqual(result["os"]["build"] is None, False)
        self.assertIsInstance(result["disks"], list)

    def test_registry_only_plugins_run_from_their_own_folder(self):
        host = PluginHost(REGISTRY_ONLY, self.root / "user2", self.root / "state2.json")
        self.assertEqual(host.errors(), [])
        result = host.invoke("usb-audit", "list", {})
        self.assertIn("devices", result)
        self.assertEqual(result["attachedRemovableDrives"], len(result["attached"]))
        tasks = host.invoke("scheduled-tasks", "list", {})
        self.assertGreaterEqual(tasks["count"], 1)
        self.assertEqual(tasks["count"], len(tasks["tasks"]))

    def test_undeclared_action_is_refused(self):
        with self.assertRaises(Exception) as caught:
            self.host.invoke("disk-map", "delete", {})
        self.assertIn("does not declare action", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
