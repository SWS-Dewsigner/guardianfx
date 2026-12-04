import json
import tempfile
import unittest
from pathlib import Path

from guardianfx.plugins import PluginError, PluginHost, validate_manifest

CORE = Path(__file__).resolve().parent.parent
BUILTIN = CORE / "plugins"


def write_plugin(folder: Path, manifest: dict, body: str) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    (folder / "plugin.py").write_text(body, encoding="utf-8")
    return folder


class ManifestTests(unittest.TestCase):
    def base(self):
        return {
            "id": "demo",
            "name": "Demo",
            "version": "1.0.0",
            "description": "demo plugin",
            "type": "lan_patrol",
            "platform": "any",
            "permissions": ["network.scan"],
            "actions": {"run": {"permissions": ["network.scan"], "timeout": 5}},
        }

    def test_valid_manifest_parses(self):
        with tempfile.TemporaryDirectory() as folder:
            path = write_plugin(Path(folder) / "demo", self.base(), "def run(a,p,x): return {}")
            manifest = validate_manifest(json.loads((path / "manifest.json").read_text()), path)
            self.assertEqual(manifest.id, "demo")
            self.assertEqual(manifest.actions["run"].timeout, 5.0)

    def test_missing_entry_file_is_refused(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "demo"
            path.mkdir()
            with self.assertRaises(PluginError) as caught:
                validate_manifest(self.base(), path)
            self.assertIn("entry point", str(caught.exception))

    def test_unknown_permission_names_the_documented_set(self):
        with tempfile.TemporaryDirectory() as folder:
            manifest = self.base()
            manifest["permissions"] = ["root.everything"]
            path = write_plugin(Path(folder) / "demo", manifest, "def run(a,p,x): return {}")
            with self.assertRaises(PluginError) as caught:
                validate_manifest(json.loads((path / "manifest.json").read_text()), path)
            self.assertIn("network.scan", str(caught.exception))

    def test_action_cannot_exceed_declared_permissions(self):
        with tempfile.TemporaryDirectory() as folder:
            manifest = self.base()
            manifest["actions"]["run"]["permissions"] = ["filesystem.read"]
            path = write_plugin(Path(folder) / "demo", manifest, "def run(a,p,x): return {}")
            with self.assertRaises(PluginError) as caught:
                validate_manifest(json.loads((path / "manifest.json").read_text()), path)
            self.assertIn("does not declare", str(caught.exception))

    def test_bad_version_and_type_are_refused(self):
        with tempfile.TemporaryDirectory() as folder:
            for key, value, needle in (("version", "1.0", "major.minor.patch"), ("type", "rootkit", "not one of")):
                manifest = self.base()
                manifest[key] = value
                path = write_plugin(Path(folder) / key, manifest, "def run(a,p,x): return {}")
                with self.assertRaises(PluginError) as caught:
                    validate_manifest(json.loads((path / "manifest.json").read_text()), path)
                self.assertIn(needle, str(caught.exception))


class HostTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        root = Path(self.folder.name)
        self.user_dir = root / "user"
        self.user_dir.mkdir()
        self.host = PluginHost(BUILTIN, self.user_dir, root / "plugins.state.json")

    def tearDown(self):
        self.folder.cleanup()

    def test_builtin_plugins_load(self):
        ids = {plugin["id"] for plugin in self.host.list()}
        folders = {folder.name for folder in BUILTIN.iterdir() if (folder / "manifest.json").is_file()}
        self.assertEqual(ids, folders)
        self.assertEqual(self.host.errors(), [])

    def test_digest_is_real_calculation(self):
        devices = [
            {"ip": "192.168.0.10", "name": "camera", "openPortCount": 3, "riskScore": 40},
            {"ip": "192.168.0.11", "name": "laptop", "openPortCount": 0, "riskScore": 0},
        ]
        findings = [
            {"code": "RTSP_OPEN", "severity": "medium", "title": "Camera", "ip": "192.168.0.10"},
            {"code": "TELNET_OPEN", "severity": "critical", "title": "Telnet", "ip": "192.168.0.10"},
        ]
        result = self.host.invoke("lan-patrol", "digest", {"devices": devices, "findings": findings})
        self.assertEqual(result["deviceCount"], 2)
        self.assertEqual(result["topFindings"][0]["code"], "TELNET_OPEN")
        self.assertEqual(result["exposure"][0]["ip"], "192.168.0.10")
        self.assertEqual(result["quietDevices"], ["192.168.0.11"])

    def test_undeclared_action_is_refused(self):
        with self.assertRaises(PluginError) as caught:
            self.host.invoke("lan-patrol", "delete_everything", {})
        self.assertIn("does not declare", str(caught.exception))

    def test_disabled_plugin_will_not_run(self):
        self.host.set_enabled("lan-patrol", False)
        with self.assertRaises(PluginError) as caught:
            self.host.invoke("lan-patrol", "digest", {"devices": [], "findings": []})
        self.assertIn("disabled", str(caught.exception))
        self.host.set_enabled("lan-patrol", True)

    def test_temp_audit_reads_a_real_folder(self):
        target = Path(self.folder.name) / "scratch"
        target.mkdir()
        (target / "one.bin").write_bytes(b"x" * 2048)
        result = self.host.invoke("temp-audit", "measure", {"path": str(target)})
        self.assertEqual(result["files"], 1)
        self.assertEqual(result["bytes"], 2048)
        self.assertEqual(result["deleted"], 0)

    def test_plugin_exception_is_returned_as_plugin_error(self):
        write_plugin(
            self.user_dir / "boom",
            {"id": "boom", "name": "Boom", "version": "1.0.0", "description": "raises",
             "type": "lan_patrol", "platform": "any", "permissions": [], "actions": {"run": {"timeout": 5}}},
            "def run(action, payload, permissions):\n    raise RuntimeError('deliberate failure')\n",
        )
        self.host.reload()
        self.host.set_enabled("boom", True)
        with self.assertRaises(PluginError) as caught:
            self.host.invoke("boom", "run", {})
        self.assertIn("deliberate failure", str(caught.exception))

    def test_timeout_stops_the_worker(self):
        write_plugin(
            self.user_dir / "slow",
            {"id": "slow", "name": "Slow", "version": "1.0.0", "description": "sleeps",
             "type": "lan_patrol", "platform": "any", "permissions": [], "actions": {"run": {"timeout": 1}}},
            "import time\ndef run(action, payload, permissions):\n    time.sleep(30)\n    return {}\n",
        )
        self.host.reload()
        self.host.set_enabled("slow", True)
        with self.assertRaises(PluginError) as caught:
            self.host.invoke("slow", "run", {})
        self.assertIn("timeout", str(caught.exception))

    def test_dependency_must_exist_before_enable(self):
        write_plugin(
            self.user_dir / "needs",
            {"id": "needs", "name": "Needs", "version": "1.0.0", "description": "dependency",
             "type": "lan_patrol", "platform": "any", "permissions": [],
             "dependencies": ["missing-plugin"], "actions": {"run": {"timeout": 5}}},
            "def run(a,p,x): return {}\n",
        )
        self.host.reload()
        with self.assertRaises(PluginError) as caught:
            self.host.set_enabled("needs", True)
        self.assertIn("missing dependency", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
