"""Signed auto-update for the GuardianFX core.

The channel is one small file in a GitHub repository: ``update.json`` plus its
detached Ed25519 signature ``update.json.sig``. The manifest names the release
archive, its SHA-256 and the notes; the signature covers those bytes, so the
archive hash it advertises cannot be swapped by whoever controls the repository.
Only a maintainer holding the release key can publish an update.

``apply`` downloads the archive, checks the hash, extracts it with path-traversal
and symlink guards, verifies the package looks like GuardianFX, swaps the
package directory while keeping the old one as a backup, then imports the new
package in a subprocess and compares the version. If the import fails or the
version is wrong the old directory is restored and the error is reported.

The running service imports the old modules, so activation takes effect on the
next start. ``apply`` says so instead of pretending the process changed.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .github import GitHub, GitHubError
from .signing import DEFAULT_PUBLIC_KEY, SigningError, public_key_fingerprint, sha256_hex, verify_bytes
from .util import atomic_write_json, now_iso

MANIFEST_PATH = "update.json"
SIGNATURE_PATH = "update.json.sig"
VERSION_RE = re.compile(r"^\d+\.\d+\.\d+$")


class UpdateError(Exception):
    """The update channel could not be trusted, downloaded or activated."""


def parse_version(text: str) -> tuple[int, int, int]:
    if not VERSION_RE.match(str(text)):
        raise UpdateError(f"Version '{text}' is not numeric major.minor.patch")
    major, minor, patch = (int(piece) for piece in str(text).split("."))
    return major, minor, patch


def safe_extract(archive: Path, destination: Path) -> None:
    """Extract a zip, refusing absolute paths, drive letters, '..' and symlinks."""
    destination = Path(destination)
    destination.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(archive) as bundle:
        for info in bundle.infolist():
            name = info.filename
            if not name or name.endswith("/"):
                continue
            parts = Path(name).parts
            if name.startswith(("/", "\\")) or ".." in parts or re.match(r"^[A-Za-z]:", name):
                raise UpdateError(f"The update archive contains an unsafe path: {name!r}")
            mode = (info.external_attr >> 16) & 0o170000
            if mode == 0o120000:
                raise UpdateError(f"The update archive contains a symlink, which is not allowed: {name!r}")
            target = destination / name
            target.parent.mkdir(parents=True, exist_ok=True)
            with bundle.open(info) as source, target.open("wb") as handle:
                shutil.copyfileobj(source, handle)


class Updater:
    def __init__(self, paths, github: GitHub, owner: str, repo: str, package_dir: Path,
                 audit=None, public_key: Path = DEFAULT_PUBLIC_KEY, current_version: str = __version__) -> None:
        self.paths = paths
        self.github = github
        self.owner = owner
        self.repo = repo
        self.package_dir = Path(package_dir)
        self.audit = audit
        self.public_key = Path(public_key)
        self.current_version = current_version
        self._staged_plugins: Path | None = None

    # -- channel ---------------------------------------------------------
    def _manifest(self) -> dict:
        try:
            raw, blob_sha = self.github.contents(self.owner, self.repo, MANIFEST_PATH)
            signature, _ = self.github.contents(self.owner, self.repo, SIGNATURE_PATH)
        except GitHubError as exc:
            raise UpdateError(f"Could not read the update channel from {self.owner}/{self.repo}: {exc}") from exc
        if not verify_bytes(raw, signature.decode("utf-8", "replace").strip(), self.public_key):
            raise UpdateError(
                f"The update manifest signature does not verify against {self.public_key.name}. "
                "Refusing to offer this update."
            )
        try:
            manifest = json.loads(raw.decode("utf-8"))
        except json.JSONDecodeError as exc:
            raise UpdateError(f"update.json is not valid JSON: {exc}") from exc
        for key in ("version", "package", "sha256"):
            if key not in manifest:
                raise UpdateError(f"update.json is missing '{key}'")
        if not VERSION_RE.match(str(manifest["version"])):
            raise UpdateError(f"update.json version '{manifest['version']}' is not major.minor.patch")
        if not re.fullmatch(r"[0-9a-f]{64}", str(manifest["sha256"])):
            raise UpdateError("update.json sha256 must be 64 lowercase hex characters")
        manifest["_blobSha"] = blob_sha
        return manifest

    def check(self) -> dict:
        manifest = self._manifest()
        latest = str(manifest["version"])
        available = parse_version(latest) > parse_version(self.current_version)
        return {
            "available": available,
            "current": self.current_version,
            "latest": latest,
            "released": manifest.get("released"),
            "notes": manifest.get("notes", ""),
            "package": manifest["package"],
            "sha256": manifest["sha256"],
            "verified": True,
            "fingerprint": public_key_fingerprint(self.public_key),
            "channel": f"{self.owner}/{self.repo}",
        }

    # -- apply -----------------------------------------------------------
    def download(self, manifest: dict) -> Path:
        try:
            archive_bytes, _ = self.github.contents(self.owner, self.repo, manifest["package"])
        except GitHubError as exc:
            raise UpdateError(f"Could not download the update package: {exc}") from exc
        digest = sha256_hex(archive_bytes)
        if digest != manifest["sha256"]:
            raise UpdateError(
                f"The update package hash is {digest[:16]}... but the signed manifest says "
                f"{manifest['sha256'][:16]}... Nothing was installed."
            )
        version = str(manifest["version"])
        stage_root = self.paths.updates / f"stage-{version}"
        if stage_root.exists():
            shutil.rmtree(stage_root, ignore_errors=True)
        stage_root.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(suffix=".zip", delete=False) as handle:
            handle.write(archive_bytes)
            archive = Path(handle.name)
        try:
            safe_extract(archive, stage_root)
        finally:
            archive.unlink(missing_ok=True)
        staged = stage_root / "guardianfx"
        if not (staged / "__init__.py").is_file():
            raise UpdateError(
                f"The update archive does not contain a guardianfx/ package (looked in {stage_root}). "
                "Nothing was installed."
            )
        staged_plugins = stage_root / "plugins"
        self._staged_plugins = staged_plugins if staged_plugins.is_dir() and any(staged_plugins.iterdir()) else None
        return staged

    def apply(self, activate: bool = True, actor: str = "system") -> dict:
        manifest = self._manifest()
        latest = str(manifest["version"])
        if parse_version(latest) <= parse_version(self.current_version):
            return {"status": "up-to-date", "current": self.current_version, "latest": latest}
        minimum = manifest.get("minCore")
        if minimum and parse_version(self.current_version) < parse_version(str(minimum)):
            raise UpdateError(
                f"This update needs GuardianFX {minimum} first; this installation is {self.current_version}."
            )
        staged = self.download(manifest)
        result = {
            "status": "downloaded",
            "current": self.current_version,
            "latest": latest,
            "staged": str(staged),
            "sha256": manifest["sha256"],
            "verified": True,
            "restartRequired": True,
            "pluginsUpdated": self._staged_plugins is not None,
        }
        if activate:
            result.update(self._activate(staged, latest, actor))
            result["status"] = "activated"
        atomic_write_json(self.paths.updates / "state.json", {
            **result,
            "at": now_iso(),
            "packageDir": str(self.package_dir),
        })
        return result

    def _activate(self, staged: Path, latest: str, actor: str) -> dict:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")
        backup = self.paths.updates / f"backup-{self.current_version}-{stamp}"
        backup.parent.mkdir(parents=True, exist_ok=True)
        plugins_target = self.package_dir.parent / "plugins"
        staged_plugins = self._staged_plugins
        plugins_backup: Path | None = None
        if staged_plugins is not None and plugins_target.exists():
            plugins_backup = self.paths.updates / f"backup-plugins-{self.current_version}-{stamp}"
            shutil.copytree(plugins_target, plugins_backup)
        try:
            shutil.copytree(self.package_dir, backup)
            shutil.rmtree(self.package_dir)
            shutil.copytree(staged, self.package_dir)
            if staged_plugins is not None:
                if plugins_target.exists():
                    shutil.rmtree(plugins_target)
                shutil.copytree(staged_plugins, plugins_target)
        except OSError as exc:
            self._rollback(backup, plugins_backup, plugins_target)
            raise UpdateError(f"Could not swap in the new package: {exc}. The previous files were kept.") from exc

        environment = {
            "PYTHONPATH": str(self.package_dir.parent),
            "PYTHONIOENCODING": "utf-8",
            "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
            "PATH": os.environ.get("PATH", ""),
        }
        try:
            completed = subprocess.run(
                [sys.executable, "-c", "import guardianfx; print(guardianfx.__version__)"],
                capture_output=True, text=True, encoding="utf-8", errors="replace",
                cwd=str(self.package_dir.parent), env={k: v for k, v in environment.items() if v},
                timeout=60, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            self._rollback(backup, plugins_backup, plugins_target)
            raise UpdateError(f"The new package could not be import-tested ({exc}); the previous files were restored.") from exc

        reported = (completed.stdout or "").strip().splitlines()[-1] if completed.stdout.strip() else ""
        if completed.returncode != 0 or reported != latest:
            detail = (completed.stderr or completed.stdout or "").strip()[-400:]
            self._rollback(backup, plugins_backup, plugins_target)
            raise UpdateError(
                f"The new package reported '{reported or 'nothing'}' instead of {latest} "
                f"(exit {completed.returncode}). The previous files were restored. {detail}".strip()
            )

        if self.audit:
            self.audit.append(
                "update.activate", latest,
                {"from": self.current_version, "backup": str(backup), "restartRequired": True}, actor=actor,
            )
        return {"backup": str(backup), "activatedVersion": reported, "restartRequired": True,
                "pluginsUpdated": staged_plugins is not None,
                "pluginsBackup": str(plugins_backup) if plugins_backup else None}

    def _rollback(self, backup: Path, plugins_backup: Path | None = None, plugins_target: Path | None = None) -> None:
        if not backup.exists():
            raise UpdateError(f"Cannot roll back: the backup directory {backup} is gone.")
        shutil.rmtree(self.package_dir, ignore_errors=True)
        shutil.copytree(backup, self.package_dir)
        if plugins_backup is not None and plugins_target is not None:
            shutil.rmtree(plugins_target, ignore_errors=True)
            shutil.copytree(plugins_backup, plugins_target)
