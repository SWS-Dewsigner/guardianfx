import json
import tempfile
import unittest
import zipfile
from pathlib import Path

from guardianfx.github import GitHub
from guardianfx.signing import generate_keypair, sha256_hex, sign_bytes
from guardianfx.updater import UpdateError, Updater, parse_version, safe_extract
from guardianfx.util import AuditChain, Paths
from tests.fake_github import FakeGitHub


class UpdaterTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.paths = Paths(self.root / "home").ensure()
        self.audit = AuditChain(self.paths.audit)
        self.private = self.root / "release.pem"
        self.public = self.root / "release.pub.pem"
        generate_keypair(self.private, self.public)

        self.install = self.root / "install" / "guardianfx"
        self.install.mkdir(parents=True)
        (self.install / "__init__.py").write_text('__version__ = "1.0.0"\n', encoding="utf-8")
        (self.install / "old-only.py").write_text("OLD = True\n", encoding="utf-8")

        self.api = FakeGitHub(private=True)
        self.url = self.api.start()
        self.github = GitHub(token="test-token", api=self.url)

    def tearDown(self) -> None:
        self.api.stop()
        self._tmp.cleanup()

    # -- helpers ---------------------------------------------------------
    def _package(self, package_version: str, with_plugins: bool = False) -> bytes:
        source = self.root / f"src-{package_version}" / "guardianfx"
        source.mkdir(parents=True, exist_ok=True)
        (source / "__init__.py").write_text(f'__version__ = "{package_version}"\n', encoding="utf-8")
        (source / "feature.py").write_text("FEATURE = 'cloud'\n", encoding="utf-8")
        if with_plugins:
            plugin = source.parent / "plugins" / "demo-plugin"
            plugin.mkdir(parents=True, exist_ok=True)
            (plugin / "manifest.json").write_text('{"id": "demo-plugin"}', encoding="utf-8")
            (plugin / "plugin.py").write_text("def run(action, payload, permissions):\n    return {}\n", encoding="utf-8")
        archive = self.root / f"guardianfx-{package_version}.zip"
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as bundle:
            for path in sorted((source.parent).rglob("*")):
                if path.is_file():
                    bundle.write(path, path.relative_to(source.parent).as_posix())
        return archive.read_bytes()

    def _seed_channel(self, manifest_version: str, package_version: str | None = None,
                      digest: str | None = None, with_plugins: bool = False) -> None:
        data = self._package(package_version or manifest_version, with_plugins=with_plugins)
        name = f"dist/guardianfx-{package_version or manifest_version}.zip"
        self.api.seed(name, data)
        manifest = {
            "schema": 1,
            "version": manifest_version,
            "released": "2026-12-04T12:00:00+00:00",
            "package": name,
            "sha256": digest or sha256_hex(data),
            "minCore": "1.0.0",
            "notes": "Signed test release.",
        }
        raw = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
        self.api.seed("update.json", raw)
        self.api.seed("update.json.sig", sign_bytes(raw, self.private) + "\n")

    def _updater(self, current: str = "1.0.0") -> Updater:
        return Updater(self.paths, self.github, "demo", "guardianfx", self.install,
                       audit=self.audit, public_key=self.public, current_version=current)

    # -- tests -----------------------------------------------------------
    def test_check_reports_a_signed_newer_release(self) -> None:
        self._seed_channel("1.1.0")
        info = self._updater().check()
        self.assertTrue(info["available"])
        self.assertTrue(info["verified"])
        self.assertEqual(info["latest"], "1.1.0")
        self.assertEqual(info["notes"], "Signed test release.")

    def test_check_reports_up_to_date(self) -> None:
        self._seed_channel("1.1.0")
        self.assertFalse(self._updater(current="1.1.0").check()["available"])

    def test_tampered_update_manifest_is_refused(self) -> None:
        self._seed_channel("1.1.0")
        self.api.seed("update.json.sig", "AAAA")
        with self.assertRaises(UpdateError) as caught:
            self._updater().check()
        self.assertIn("signature", str(caught.exception))

    def test_apply_verifies_and_activates(self) -> None:
        self._seed_channel("1.1.0")
        result = self._updater().apply(activate=True, actor="tester")
        self.assertEqual(result["status"], "activated")
        self.assertEqual(result["latest"], "1.1.0")
        self.assertTrue(result["restartRequired"])
        self.assertIn('__version__ = "1.1.0"', (self.install / "__init__.py").read_text(encoding="utf-8"))
        self.assertTrue((self.install / "feature.py").is_file())
        self.assertFalse((self.install / "old-only.py").exists())
        self.assertTrue(Path(result["backup"]).is_dir())
        self.assertTrue((Path(result["backup"]) / "old-only.py").is_file())
        self.assertTrue((self.paths.updates / "state.json").is_file())
        self.assertEqual(self.audit.tail(1)[0]["kind"], "update.activate")

    def test_apply_installs_the_plugins_shipped_in_the_archive(self) -> None:
        previous = self.install.parent / "plugins" / "old-plugin"
        previous.mkdir(parents=True)
        (previous / "plugin.py").write_text("OLD = True\n", encoding="utf-8")
        self._seed_channel("1.1.0", with_plugins=True)
        result = self._updater().apply(activate=True)
        self.assertTrue(result["pluginsUpdated"])
        plugins = self.install.parent / "plugins"
        self.assertTrue((plugins / "demo-plugin" / "plugin.py").is_file())
        self.assertFalse((plugins / "old-plugin").exists())
        self.assertTrue((Path(result["pluginsBackup"]) / "old-plugin" / "plugin.py").is_file())

    def test_existing_plugins_survive_an_archive_without_them(self) -> None:
        plugins = self.install.parent / "plugins" / "kept-plugin"
        plugins.mkdir(parents=True)
        (plugins / "plugin.py").write_text("KEPT = True\n", encoding="utf-8")
        self._seed_channel("1.1.0")
        result = self._updater().apply(activate=True)
        self.assertFalse(result["pluginsUpdated"])
        self.assertIsNone(result["pluginsBackup"])
        self.assertTrue((plugins / "plugin.py").is_file())

    def test_apply_rejects_a_hash_mismatch(self) -> None:
        self._seed_channel("1.1.0", digest="0" * 64)
        with self.assertRaises(UpdateError) as caught:
            self._updater().apply(activate=True)
        self.assertIn("hash", str(caught.exception))
        self.assertIn('__version__ = "1.0.0"', (self.install / "__init__.py").read_text(encoding="utf-8"))

    def test_apply_rolls_back_when_the_package_reports_the_wrong_version(self) -> None:
        self._seed_channel("1.1.0", package_version="0.9.0")
        with self.assertRaises(UpdateError) as caught:
            self._updater().apply(activate=True)
        self.assertIn("restored", str(caught.exception))
        self.assertIn('__version__ = "1.0.0"', (self.install / "__init__.py").read_text(encoding="utf-8"))
        self.assertTrue((self.install / "old-only.py").is_file())

    def test_apply_can_stage_without_swapping(self) -> None:
        self._seed_channel("1.1.0")
        result = self._updater().apply(activate=False)
        self.assertEqual(result["status"], "downloaded")
        self.assertIn('__version__ = "1.0.0"', (self.install / "__init__.py").read_text(encoding="utf-8"))
        self.assertTrue(Path(result["staged"]).is_dir())

    def test_safe_extract_rejects_path_traversal(self) -> None:
        archive = self.root / "evil.zip"
        with zipfile.ZipFile(archive, "w") as bundle:
            bundle.writestr("../escape.txt", "owned")
        with self.assertRaises(UpdateError) as caught:
            safe_extract(archive, self.root / "extract")
        self.assertIn("unsafe path", str(caught.exception))
        self.assertFalse((self.root / "escape.txt").exists())

    def test_parse_version(self) -> None:
        self.assertEqual(parse_version("1.10.2"), (1, 10, 2))
        with self.assertRaises(UpdateError):
            parse_version("1.1")


if __name__ == "__main__":
    unittest.main()
