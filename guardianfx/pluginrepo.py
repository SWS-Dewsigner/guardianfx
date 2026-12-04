"""Remote plugin registry backed by a GitHub repository.

The registry is a plain file, ``registry.json``, signed with the project's
Ed25519 release key. Each entry names the plugin folder, the exact file list and
a digest over those files. Verification therefore covers both the catalogue and
the bytes that are about to be installed:

1. ``registry.json`` must carry a valid detached signature (``registry.json.sig``)
   made by the key baked into this package.
2. Every downloaded file is hashed, and the digest over the sorted
   ``path -> sha256`` list must match the signed entry.
3. The manifest is validated with the same rules as a local plugin, and the
   permissions in the manifest must match the ones the registry advertised.
4. A user must accept the advertised permissions before the plugin lands in the
   user plugin directory.

If any step fails the staging directory is discarded and nothing is installed.
"""

from __future__ import annotations

import json
import shutil
import tempfile
import threading
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .github import GitHub, GitHubError
from .plugins import Manifest, PluginError, PluginHost, validate_manifest
from .signing import DEFAULT_PUBLIC_KEY, SigningError, public_key_fingerprint, sha256_hex, verify_bytes
from .util import atomic_write_json, now_iso, read_json

REGISTRY_PATH = "registry.json"
REGISTRY_SIGNATURE = "registry.json.sig"
SKIP_NAMES = {"__pycache__", ".pytest_cache"}
SKIP_SUFFIXES = {".pyc", ".pyo"}


class RegistryError(Exception):
    """The registry could not be trusted or the plugin could not be installed."""


class ConsentRequired(RegistryError):
    def __init__(self, plugin_id: str, permissions: list[str]) -> None:
        self.plugin_id = plugin_id
        self.permissions = permissions
        super().__init__(
            f"Installing '{plugin_id}' grants {', '.join(permissions) or 'no permissions'}. "
            "Confirm the permission list before installing."
        )


def bundle_digest(files: dict[str, bytes]) -> str:
    """Digest over a plugin folder: sorted path + sha256 of each file."""
    lines = [f"{path}\0{sha256_hex(data)}" for path, data in sorted(files.items())]
    return "sha256:" + sha256_hex("\n".join(lines).encode("utf-8"))


def parse_version(text: str) -> tuple[int, int, int]:
    try:
        parts = [int(piece) for piece in str(text).split(".")]
    except ValueError as exc:
        raise RegistryError(f"Version '{text}' is not numeric major.minor.patch") from exc
    if len(parts) != 3:
        raise RegistryError(f"Version '{text}' is not major.minor.patch")
    return parts[0], parts[1], parts[2]


class PluginRegistry:
    def __init__(self, paths, host: PluginHost, github: GitHub, owner: str, repo: str,
                 audit=None, public_key: Path = DEFAULT_PUBLIC_KEY) -> None:
        self.paths = paths
        self.host = host
        self.github = github
        self.owner = owner
        self.repo = repo
        self.audit = audit
        self.public_key = Path(public_key)
        self.cache_path = paths.home / "registry.cache.json"
        self._lock = threading.RLock()

    # -- fetch -----------------------------------------------------------
    def refresh(self, actor: str = "system") -> dict:
        with self._lock:
            try:
                raw, blob_sha = self.github.contents(self.owner, self.repo, REGISTRY_PATH)
                signature, _ = self.github.contents(self.owner, self.repo, REGISTRY_SIGNATURE)
            except GitHubError as exc:
                raise RegistryError(
                    f"Could not read the plugin registry from {self.owner}/{self.repo}: {exc}"
                ) from exc
            signature_text = signature.decode("utf-8", "replace").strip()
            if not verify_bytes(raw, signature_text, self.public_key):
                raise RegistryError(
                    f"The registry signature from {self.owner}/{self.repo} does not verify against "
                    f"{self.public_key.name}. Refusing to use it."
                )
            try:
                payload = json.loads(raw.decode("utf-8"))
            except json.JSONDecodeError as exc:
                raise RegistryError(f"registry.json is not valid JSON: {exc}") from exc
            if not isinstance(payload, dict) or payload.get("schema") != 1:
                raise RegistryError("registry.json must be an object with schema 1")
            plugins = payload.get("plugins")
            if not isinstance(plugins, list):
                raise RegistryError("registry.json must contain a 'plugins' list")
            for entry in plugins:
                for key in ("id", "name", "version", "path", "files", "digest"):
                    if key not in entry:
                        raise RegistryError(f"registry entry {entry.get('id', '<unknown>')} is missing '{key}'")
            cache = {
                "schema": 1,
                "source": f"{self.owner}/{self.repo}",
                "blobSha": blob_sha,
                "fetchedAt": now_iso(),
                "verified": True,
                "fingerprint": public_key_fingerprint(self.public_key),
                "plugins": plugins,
            }
            atomic_write_json(self.cache_path, cache)
            if self.audit:
                self.audit.append(
                    "registry.refresh",
                    f"{self.owner}/{self.repo}",
                    {"plugins": len(plugins), "blobSha": blob_sha, "verified": True},
                    actor=actor,
                )
            return {"verified": True, "plugins": len(plugins), "source": f"{self.owner}/{self.repo}",
                    "fetchedAt": cache["fetchedAt"]}

    def cached(self) -> dict:
        data = read_json(self.cache_path, {})
        if not isinstance(data, dict) or data.get("schema") != 1:
            raise RegistryError(
                f"No verified registry is cached. Run 'guardianfx registry refresh' first "
                f"(cache: {self.cache_path})."
            )
        return data

    # -- catalogue -------------------------------------------------------
    def catalog(self) -> dict:
        installed = {item["id"]: item for item in self.host.list()}
        try:
            cache = self.cached()
        except RegistryError as exc:
            return {"verified": False, "source": f"{self.owner}/{self.repo}", "plugins": [],
                    "error": str(exc), "fetchedAt": None}
        rows = []
        for entry in cache["plugins"]:
            current = installed.get(entry["id"])
            rows.append({
                "id": entry["id"],
                "name": entry.get("name", entry["id"]),
                "version": entry["version"],
                "summary": entry.get("summary", ""),
                "type": entry.get("type", ""),
                "permissions": list(entry.get("permissions", [])),
                "minCore": entry.get("minCore", "0.0.0"),
                "installed": current is not None,
                "installedVersion": current["version"] if current else None,
                "source": current["source"] if current else None,
                "updateAvailable": bool(current and parse_version(entry["version"]) > parse_version(current["version"])),
                "verified": True,
            })
        return {
            "verified": True,
            "source": cache["source"],
            "fetchedAt": cache["fetchedAt"],
            "fingerprint": cache.get("fingerprint"),
            "plugins": rows,
        }

    # -- install ---------------------------------------------------------
    def _entry(self, plugin_id: str) -> dict:
        for entry in self.cached()["plugins"]:
            if entry["id"] == plugin_id:
                return entry
        known = ", ".join(sorted(plugin["id"] for plugin in self.cached()["plugins"])) or "none"
        raise RegistryError(f"'{plugin_id}' is not in the registry. Available: {known}")

    def _download(self, entry: dict) -> tuple[Path, dict[str, bytes]]:
        staging = Path(tempfile.mkdtemp(prefix=f"gfx-{entry['id']}-"))
        files: dict[str, bytes] = {}
        try:
            for name in entry["files"]:
                if Path(name).name in SKIP_NAMES or Path(name).suffix in SKIP_SUFFIXES:
                    continue
                remote = f"{entry['path'].rstrip('/')}/{name}"
                data, _ = self.github.contents(self.owner, self.repo, remote)
                target = staging / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
                files[name] = data
        except GitHubError as exc:
            shutil.rmtree(staging, ignore_errors=True)
            raise RegistryError(f"Could not download '{entry['id']}': {exc}") from exc
        except BaseException:
            shutil.rmtree(staging, ignore_errors=True)
            raise

        expected = str(entry["digest"]).removeprefix("sha256:")
        actual = bundle_digest(files).removeprefix("sha256:")
        if actual != expected:
            shutil.rmtree(staging, ignore_errors=True)
            raise RegistryError(
                f"'{entry['id']}' failed integrity verification: the downloaded files hash to "
                f"{actual[:16]}... but the signed registry says {expected[:16]}... Nothing was installed."
            )
        return staging, files

    def install(self, plugin_id: str, actor: str = "system", accept_permissions: bool = False) -> dict:
        with self._lock:
            entry = self._entry(plugin_id)
            if parse_version(entry.get("minCore", "0.0.0")) > parse_version(__version__):
                raise RegistryError(
                    f"'{plugin_id}' needs GuardianFX {entry['minCore']} or newer; this is {__version__}. "
                    "Update the core first."
                )
            permissions = sorted(entry.get("permissions", []))
            if permissions and not accept_permissions:
                raise ConsentRequired(plugin_id, permissions)

            staging, files = self._download(entry)
            try:
                manifest = validate_manifest(read_json(staging / "manifest.json", None), staging, "registry")
                if manifest.id != entry["id"]:
                    raise RegistryError(
                        f"The registry entry '{entry['id']}' contains a manifest for '{manifest.id}'. "
                        "Refusing the install."
                    )
                if manifest.version != entry["version"]:
                    raise RegistryError(
                        f"Registry says '{entry['id']}' is {entry['version']} but its manifest says "
                        f"{manifest.version}. Refusing the install."
                    )
                if set(manifest.permissions) - set(permissions):
                    raise RegistryError(
                        f"The manifest for '{entry['id']}' requests {', '.join(sorted(set(manifest.permissions) - set(permissions)))}, "
                        "which the signed registry did not advertise. Refusing the install."
                    )

                target = self.host.user_dir / manifest.id
                replaced = None
                if target.exists():
                    installed_manifest = next((item for item in self.host.list() if item["id"] == manifest.id), None)
                    if installed_manifest and installed_manifest["source"] != "user":
                        raise RegistryError(f"'{manifest.id}' is a built-in plugin and cannot be replaced by the registry")
                    if installed_manifest and parse_version(installed_manifest["version"]) >= parse_version(manifest.version):
                        return {
                            "status": "already-installed",
                            "id": manifest.id,
                            "version": installed_manifest["version"],
                            "registryVersion": manifest.version,
                        }
                    backups = self.paths.home / "plugin-backups"
                    backups.mkdir(parents=True, exist_ok=True)
                    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")
                    replaced = backups / f"{manifest.id}-{stamp}"
                    shutil.move(str(target), str(replaced))

                self.host.user_dir.mkdir(parents=True, exist_ok=True)
                shutil.copytree(staging, target, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
                provenance = {
                    "source": f"{self.owner}/{self.repo}",
                    "registryBlobSha": self.cached().get("blobSha"),
                    "digest": entry["digest"],
                    "signatureVerified": True,
                    "fingerprint": public_key_fingerprint(self.public_key),
                    "installedAt": now_iso(),
                    "installedBy": actor,
                    "permissions": permissions,
                }
                atomic_write_json(target / "provenance.json", provenance)
                self.host.reload()
                installed = self.host.get(manifest.id)
                enabled = self.host.enabled(installed.id)
                note = None
                if accept_permissions and not enabled:
                    known = {item["id"] for item in self.host.list()}
                    missing = [dep for dep in installed.dependencies if dep not in known]
                    if missing:
                        note = f"Installed but left disabled: it needs {', '.join(missing)}."
                    else:
                        enabled = bool(self.host.set_enabled(installed.id, True)["enabled"])
                if self.audit:
                    self.audit.append(
                        "registry.install",
                        manifest.id,
                        {"version": installed.version, "digest": entry["digest"],
                         "permissions": permissions, "replaced": str(replaced) if replaced else None},
                        actor=actor,
                    )
                return {
                    "status": "installed",
                    "id": installed.id,
                    "version": installed.version,
                    "permissions": list(installed.permissions),
                    "digest": entry["digest"],
                    "backup": str(replaced) if replaced else None,
                    "enabled": enabled,
                    "note": note,
                }
            except (PluginError, ValueError) as exc:
                raise RegistryError(f"'{plugin_id}' failed manifest validation: {exc}") from exc
            finally:
                shutil.rmtree(staging, ignore_errors=True)

    def uninstall(self, plugin_id: str, actor: str = "system") -> dict:
        with self._lock:
            try:
                manifest: Manifest = self.host.get(plugin_id)
            except PluginError as exc:
                raise RegistryError(str(exc)) from exc
            if manifest.source != "user":
                raise RegistryError(f"'{plugin_id}' is a built-in plugin; only registry-installed plugins can be removed here")
            backups = self.paths.home / "plugin-backups"
            backups.mkdir(parents=True, exist_ok=True)
            stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")
            destination = backups / f"{plugin_id}-removed-{stamp}"
            shutil.move(str(manifest.path), str(destination))
            self.host.reload()
            if self.audit:
                self.audit.append("registry.uninstall", plugin_id, {"movedTo": str(destination)}, actor=actor)
            return {"status": "removed", "id": plugin_id, "backup": str(destination)}
