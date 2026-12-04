import json
import tempfile
import unittest
from pathlib import Path

from guardianfx.cloudsync import CloudSync, SyncError
from guardianfx.github import GitHub
from guardianfx.util import AuditChain, Paths, atomic_write_json
from tests.fake_github import FakeGitHub


class CloudSyncTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.paths = Paths(self.root / "home").ensure()
        self.audit = AuditChain(self.paths.audit)
        atomic_write_json(self.paths.users, {"users": [{"email": "a@b.c", "password": "scrypt$secret"}]})
        atomic_write_json(self.paths.last_scan, {
            "devices": [{"ip": "192.168.0.10", "hostname": "laptop"}],
            "findings": [{"id": "TELNET_OPEN", "severity": "critical"}],
            "startedAt": "2026-12-04T10:00:00+00:00",
            "finishedAt": "2026-12-04T10:00:20+00:00",
        })
        self.api = FakeGitHub(private=True)
        self.url = self.api.start()
        self.cloud = CloudSync(self.paths, self.audit, GitHub(token="test-token", api=self.url),
                               "demo", "guardianfx")

    def tearDown(self) -> None:
        self.api.stop()
        self._tmp.cleanup()

    def test_snapshot_carries_state_but_no_credentials(self) -> None:
        payload = self.cloud.snapshot()
        text = json.dumps(payload)
        self.assertEqual(payload["data"]["lastScan"]["devices"][0]["ip"], "192.168.0.10")
        self.assertIn("auditTail", payload["data"])
        self.assertNotIn("scrypt", text)
        self.assertNotIn("users", payload["data"])

    def test_device_identity_is_stable(self) -> None:
        first = self.cloud.device()
        second = self.cloud.device()
        self.assertEqual(first["id"], second["id"])
        self.assertEqual(len(first["id"]), 12)

    def test_push_writes_snapshot_and_audit_record(self) -> None:
        result = self.cloud.push(actor="tester")
        self.assertEqual(result["status"], "pushed")
        self.assertIn(result["path"], self.api.files)
        stored = json.loads(self.api.files[result["path"]])
        self.assertEqual(stored["schema"], 1)
        self.assertTrue(self.audit.verify()["ok"])
        self.assertEqual(self.audit.tail(1)[0]["kind"], "cloud.push")

    def test_push_refuses_a_public_repository(self) -> None:
        self.api.private = False
        with self.assertRaises(SyncError) as caught:
            self.cloud.push()
        self.assertIn("private", str(caught.exception))

    def test_push_refuses_to_overwrite_a_newer_snapshot(self) -> None:
        result = self.cloud.push()
        remote = json.loads(self.api.files[result["path"]])
        remote["updated"] = "2999-01-01T00:00:00+00:00"
        self.api.files[result["path"]] = json.dumps(remote).encode("utf-8")
        with self.assertRaises(SyncError) as caught:
            self.cloud.push()
        self.assertIn("newer", str(caught.exception))
        forced = self.cloud.push(force=True)
        self.assertEqual(forced["status"], "pushed")

    def test_pull_saves_the_remote_snapshot(self) -> None:
        remote = {
            "schema": 1,
            "device": {"id": "abc123", "name": "desktop"},
            "updated": "2026-12-04T12:00:00+00:00",
            "data": {"lastScan": {"devices": [{"ip": "10.0.0.5"}], "finishedAt": "2026-12-04T11:00:00+00:00"}},
        }
        self.api.seed(f"devices/{self.cloud.device()['id']}.json", json.dumps(remote))
        result = self.cloud.pull(apply_scan=True)
        self.assertEqual(result["status"], "pulled")
        self.assertTrue(result["adoptedScan"])
        saved = json.loads((self.paths.sync / f"{self.cloud.device()['id']}.json").read_text(encoding="utf-8"))
        self.assertEqual(saved["device"]["name"], "desktop")
        adopted = json.loads(self.paths.last_scan.read_text(encoding="utf-8"))
        self.assertEqual(adopted["devices"][0]["ip"], "10.0.0.5")
        self.assertTrue(self.paths.last_scan.with_name("last_scan.backup.json").is_file())
        self.assertEqual(self.audit.tail(1)[0]["kind"], "cloud.pull")

    def test_pull_keeps_a_newer_local_scan(self) -> None:
        atomic_write_json(self.paths.last_scan, {
            "devices": [{"ip": "10.9.9.9"}],
            "finishedAt": "2999-01-01T00:00:00+00:00",
        })
        remote = {
            "schema": 1,
            "device": {"id": "abc123", "name": "desktop"},
            "updated": "2026-12-04T12:00:00+00:00",
            "data": {"lastScan": {"devices": [{"ip": "10.0.0.5"}], "finishedAt": "2026-12-04T11:00:00+00:00"}},
        }
        self.api.seed(f"devices/{self.cloud.device()['id']}.json", json.dumps(remote))
        result = self.cloud.pull(apply_scan=True)
        self.assertFalse(result["adoptedScan"])
        kept = json.loads(self.paths.last_scan.read_text(encoding="utf-8"))
        self.assertEqual(kept["devices"][0]["ip"], "10.9.9.9")

    def test_missing_configuration_explains_what_to_set(self) -> None:
        unconfigured = CloudSync(self.paths, self.audit, GitHub(token="", api=self.url), "", "")
        self.assertFalse(unconfigured.status()["configured"])
        with self.assertRaises(SyncError) as caught:
            unconfigured.push()
        self.assertIn("GUARDIANFX_SYNC_REPO", str(caught.exception))

    def test_pull_without_a_snapshot_is_actionable(self) -> None:
        with self.assertRaises(SyncError) as caught:
            self.cloud.pull()
        self.assertIn("No snapshot", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
