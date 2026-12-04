import json
import tempfile
import unittest
from pathlib import Path

from guardianfx.github import GitHub
from guardianfx.pluginrepo import ConsentRequired, PluginRegistry, RegistryError, bundle_digest
from guardianfx.plugins import PluginHost
from guardianfx.signing import generate_keypair, sign_bytes
from guardianfx.util import AuditChain, Paths
from tests.fake_github import FakeGitHub

PLUGIN_ID = "remote-audit"
PLUGIN_FILES = {
    "manifest.json": json.dumps({
        "id": PLUGIN_ID,
        "name": "Remote Audit",
        "version": "1.0.0",
        "description": "A plugin served from the signed registry.",
        "type": "device_management",
        "platform": "any",
        "entry": "plugin.py",
        "permissions": ["system.inventory"],
        "dependencies": [],
        "actions": {"inspect": {"permissions": ["system.inventory"], "timeout": 10}},
    }, indent=2).encode("utf-8"),
    "plugin.py": (
        "def run(action, payload, permissions):\n"
        "    return {\"action\": action, \"permissions\": permissions}\n"
    ).encode("utf-8"),
}


class PluginRegistryTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.paths = Paths(self.root / "home").ensure()
        self.audit = AuditChain(self.paths.audit)
        self.builtin = self.root / "builtin"
        self.builtin.mkdir()
        self.host = PluginHost(self.builtin, self.paths.plugins_user, self.root / "plugins.state.json")

        self.private = self.root / "release.pem"
        self.public = self.root / "release.pub.pem"
        generate_keypair(self.private, self.public)

        self.api = FakeGitHub(private=True)
        self.url = self.api.start()
        self.github = GitHub(token="test-token", api=self.url)
        self._seed_registry()

    def tearDown(self) -> None:
        self.api.stop()
        self._tmp.cleanup()

    def _entry(self, **overrides) -> dict:
        entry = {
            "id": PLUGIN_ID,
            "name": "Remote Audit",
            "version": "1.0.0",
            "summary": "A plugin served from the signed registry.",
            "type": "device_management",
            "permissions": ["system.inventory"],
            "minCore": "1.0.0",
            "path": f"plugins/{PLUGIN_ID}",
            "files": sorted(PLUGIN_FILES),
            "digest": bundle_digest(PLUGIN_FILES),
        }
        entry.update(overrides)
        return entry

    def _seed_registry(self, entry: dict | None = None, signature: str | None = None) -> None:
        for path in [name for name in self.api.files if name.startswith(f"plugins/{PLUGIN_ID}/")]:
            del self.api.files[path]
        for name, data in PLUGIN_FILES.items():
            self.api.seed(f"plugins/{PLUGIN_ID}/{name}", data)
        payload = {
            "schema": 1,
            "generatedAt": "2026-12-04T12:00:00+00:00",
            "plugins": [entry or self._entry()],
        }
        raw = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
        self.api.seed("registry.json", raw)
        self.api.seed("registry.json.sig", signature if signature is not None else sign_bytes(raw, self.private) + "\n")

    def _registry(self) -> PluginRegistry:
        return PluginRegistry(self.paths, self.host, self.github, "demo", "guardianfx",
                              audit=self.audit, public_key=self.public)

    def test_refresh_verifies_and_caches(self) -> None:
        result = self._registry().refresh(actor="tester")
        self.assertTrue(result["verified"])
        self.assertEqual(result["plugins"], 1)
        self.assertTrue((self.paths.home / "registry.cache.json").is_file())
        self.assertEqual(self.audit.tail(1)[0]["kind"], "registry.refresh")

    def test_tampered_registry_signature_is_refused(self) -> None:
        self._seed_registry(signature="AAAA")
        with self.assertRaises(RegistryError) as caught:
            self._registry().refresh()
        self.assertIn("signature", str(caught.exception))
        self.assertFalse((self.paths.home / "registry.cache.json").exists())

    def test_catalog_marks_installed_plugins(self) -> None:
        registry = self._registry()
        self.assertFalse(registry.catalog()["verified"])
        registry.refresh()
        first = registry.catalog()["plugins"][0]
        self.assertFalse(first["installed"])
        self.assertIsNone(first["source"])
        registry.install(PLUGIN_ID, accept_permissions=True)
        second = registry.catalog()["plugins"][0]
        self.assertTrue(second["installed"])
        self.assertEqual(second["source"], "user")
        self.assertFalse(second["updateAvailable"])

    def test_install_requires_permission_consent(self) -> None:
        registry = self._registry()
        registry.refresh()
        with self.assertRaises(ConsentRequired) as caught:
            registry.install(PLUGIN_ID)
        self.assertIn("system.inventory", str(caught.exception))
        self.assertFalse((self.paths.plugins_user / PLUGIN_ID).exists())

    def test_install_verifies_then_copies_plugin(self) -> None:
        registry = self._registry()
        registry.refresh()
        result = registry.install(PLUGIN_ID, actor="tester", accept_permissions=True)
        self.assertEqual(result["status"], "installed")
        target = self.paths.plugins_user / PLUGIN_ID
        self.assertTrue((target / "plugin.py").is_file())
        provenance = json.loads((target / "provenance.json").read_text(encoding="utf-8"))
        self.assertTrue(provenance["signatureVerified"])
        self.assertEqual(provenance["source"], "demo/guardianfx")
        self.assertIn(PLUGIN_ID, {item["id"] for item in self.host.list()})
        self.assertEqual(self.audit.tail(1)[0]["kind"], "registry.install")
        self.assertEqual(registry.install(PLUGIN_ID, accept_permissions=True)["status"], "already-installed")

    def test_install_rejects_a_digest_mismatch(self) -> None:
        bad = self._entry(digest="sha256:" + "0" * 64)
        self._seed_registry(entry=bad)
        registry = self._registry()
        registry.refresh()
        with self.assertRaises(RegistryError) as caught:
            registry.install(PLUGIN_ID, accept_permissions=True)
        self.assertIn("integrity", str(caught.exception))
        self.assertFalse((self.paths.plugins_user / PLUGIN_ID).exists())

    def test_install_rejects_permissions_the_registry_did_not_advertise(self) -> None:
        self._seed_registry(entry=self._entry(permissions=[]))
        registry = self._registry()
        registry.refresh()
        with self.assertRaises(RegistryError) as caught:
            registry.install(PLUGIN_ID, accept_permissions=True)
        self.assertIn("did not advertise", str(caught.exception))

    def test_install_rejects_a_plugin_for_a_newer_core(self) -> None:
        self._seed_registry(entry=self._entry(minCore="99.0.0"))
        registry = self._registry()
        registry.refresh()
        with self.assertRaises(RegistryError) as caught:
            registry.install(PLUGIN_ID, accept_permissions=True)
        self.assertIn("Update the core first", str(caught.exception))

    def test_uninstall_moves_the_plugin_to_a_backup(self) -> None:
        registry = self._registry()
        registry.refresh()
        registry.install(PLUGIN_ID, accept_permissions=True)
        result = registry.uninstall(PLUGIN_ID)
        self.assertEqual(result["status"], "removed")
        self.assertFalse((self.paths.plugins_user / PLUGIN_ID).exists())
        self.assertTrue(Path(result["backup"]).is_dir())
        self.assertNotIn(PLUGIN_ID, {item["id"] for item in self.host.list()})


if __name__ == "__main__":
    unittest.main()
