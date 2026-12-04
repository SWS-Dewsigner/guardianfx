"""Plugin host.

A plugin is a folder with ``manifest.json`` and ``plugin.py``. The host validates
the manifest, resolves dependencies, keeps an enable/disable state file, and runs
every action in a fresh isolated interpreter (``python -I``) so a plugin crash,
import cycle or leaked module state cannot reach the service.

Isolation is a separate process with a capability declaration and a hard
timeout. It is not an OS-level sandbox; see SECURITY.md for exactly what that
does and does not stop.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .util import atomic_write_json, read_json

PLUGIN_ID_RE = re.compile(r"^[A-Za-z][A-Za-z0-9._-]{1,63}$")
SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+$")

PLUGIN_TYPES = {
    "lan_patrol",
    "malware",
    "cleaner",
    "optimizer",
    "storage",
    "network_scanner",
    "privacy",
    "cloud_sync",
    "ui_theme",
    "device_management",
    "threat_intel",
}

PERMISSIONS = {
    "network.scan": "Open TCP connections to hosts on the local network",
    "filesystem.read": "Read files the user selects for analysis",
    "system.inventory": "Read installed software and hardware inventory",
    "ai.infer": "Send a prompt to a local Ollama model",
    "ui.notify": "Ask the host to surface a notification",
    "vault.read": "Read stored device credentials",
}

RUNNER = Path(__file__).with_name("plugin_runner.py")
MAX_OUTPUT_BYTES = 1_000_000
DEFAULT_TIMEOUT = 30.0


class PluginError(Exception):
    pass


@dataclass
class ActionSpec:
    name: str
    permissions: tuple[str, ...] = ()
    timeout: float = DEFAULT_TIMEOUT


@dataclass
class Manifest:
    id: str
    name: str
    version: str
    description: str
    type: str
    platform: str
    entry: str
    permissions: tuple[str, ...]
    dependencies: tuple[str, ...]
    actions: dict[str, ActionSpec]
    path: Path
    source: str = "builtin"
    raw: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "version": self.version,
            "description": self.description,
            "type": self.type,
            "platform": self.platform,
            "entry": self.entry,
            "permissions": list(self.permissions),
            "permissionDetails": [{"id": p, "description": PERMISSIONS.get(p, "")} for p in self.permissions],
            "dependencies": list(self.dependencies),
            "actions": {name: {"permissions": list(spec.permissions), "timeout": spec.timeout} for name, spec in self.actions.items()},
            "path": str(self.path),
            "source": self.source,
        }


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise PluginError(message)


def validate_manifest(raw: Any, path: Path, source: str = "builtin") -> Manifest:
    _require(isinstance(raw, dict), f"{path}: manifest must be a JSON object")
    for key in ("id", "name", "version", "description", "type", "platform", "actions"):
        _require(key in raw, f"{path}: manifest is missing required key '{key}'")
    plugin_id = str(raw["id"])
    _require(bool(PLUGIN_ID_RE.match(plugin_id)), f"{path}: id '{plugin_id}' must start with a letter and contain only letters, digits, dot, dash or underscore")
    _require(bool(SEMVER_RE.match(str(raw["version"]))), f"{path}: version '{raw['version']}' is not major.minor.patch")
    _require(str(raw["type"]) in PLUGIN_TYPES, f"{path}: type '{raw['type']}' is not one of {', '.join(sorted(PLUGIN_TYPES))}")

    permissions = raw.get("permissions", [])
    _require(isinstance(permissions, list), f"{path}: permissions must be a list")
    unknown = [p for p in permissions if p not in PERMISSIONS]
    _require(not unknown, f"{path}: unknown permission(s) {', '.join(map(str, unknown))}; documented permissions are {', '.join(sorted(PERMISSIONS))}")
    granted = set(permissions)

    dependencies = raw.get("dependencies", [])
    _require(isinstance(dependencies, list), f"{path}: dependencies must be a list")
    _require(all(isinstance(d, str) and PLUGIN_ID_RE.match(d) for d in dependencies), f"{path}: dependencies must be plugin ids")

    raw_actions = raw["actions"]
    _require(isinstance(raw_actions, dict) and raw_actions, f"{path}: actions must be a non-empty object")
    actions: dict[str, ActionSpec] = {}
    for name, spec in raw_actions.items():
        _require(re.fullmatch(r"[a-z][a-z0-9_]{1,40}", name) is not None, f"{path}: action name '{name}' must be lower_snake_case")
        _require(isinstance(spec, dict), f"{path}: action '{name}' must be an object")
        needed = spec.get("permissions", [])
        _require(isinstance(needed, list), f"{path}: action '{name}' permissions must be a list")
        not_declared = [p for p in needed if p not in granted]
        _require(not not_declared, f"{path}: action '{name}' needs {', '.join(map(str, not_declared))}, which the manifest does not declare")
        timeout = float(spec.get("timeout", DEFAULT_TIMEOUT))
        _require(0 < timeout <= 600, f"{path}: action '{name}' timeout must be between 1 and 600 seconds")
        actions[name] = ActionSpec(name=name, permissions=tuple(needed), timeout=timeout)

    entry = str(raw.get("entry", "plugin.py"))
    _require(Path(entry).name == entry, f"{path}: entry must be a file inside the plugin folder")
    _require((path / entry).is_file(), f"{path}: entry point '{entry}' does not exist")

    return Manifest(
        id=plugin_id,
        name=str(raw["name"]),
        version=str(raw["version"]),
        description=str(raw["description"]),
        type=str(raw["type"]),
        platform=str(raw["platform"]),
        entry=entry,
        permissions=tuple(sorted(granted)),
        dependencies=tuple(dependencies),
        actions=actions,
        path=path,
        source=source,
        raw=raw,
    )


class PluginHost:
    """Discovers plugins, owns their enabled state, and runs actions."""

    def __init__(self, builtin_dir: Path, user_dir: Path, state_path: Path) -> None:
        self.builtin_dir = Path(builtin_dir)
        self.user_dir = Path(user_dir)
        self.state_path = Path(state_path)
        self._lock = threading.RLock()
        self._manifests: dict[str, Manifest] = {}
        self._errors: list[dict] = []
        self._enabled: dict[str, bool] = self._load_state()
        self.reload()

    def _load_state(self) -> dict[str, bool]:
        raw = read_json(self.state_path, {"enabled": {}})
        enabled = raw.get("enabled", {}) if isinstance(raw, dict) else {}
        return {str(k): bool(v) for k, v in enabled.items()}

    def _save_state(self) -> None:
        atomic_write_json(self.state_path, {"enabled": self._enabled})

    def reload(self) -> dict:
        with self._lock:
            manifests: dict[str, Manifest] = {}
            errors: list[dict] = []
            for directory, source in ((self.builtin_dir, "builtin"), (self.user_dir, "user")):
                if not directory.exists():
                    continue
                for child in sorted(directory.iterdir()):
                    if not child.is_dir():
                        continue
                    manifest_path = child / "manifest.json"
                    if not manifest_path.is_file():
                        errors.append({"path": str(child), "error": "manifest.json is missing"})
                        continue
                    try:
                        raw = read_json(manifest_path, None)
                        manifest = validate_manifest(raw, child, source)
                        if manifest.id in manifests and manifests[manifest.id].source == "user":
                            continue
                        manifests[manifest.id] = manifest
                    except (PluginError, ValueError) as exc:
                        errors.append({"path": str(child), "error": str(exc)})
            self._manifests = manifests
            self._errors = errors
            for plugin_id in manifests:
                self._enabled.setdefault(plugin_id, manifests[plugin_id].source == "builtin")
            self._save_state()
            return {"loaded": len(manifests), "errors": errors}

    def list(self) -> list[dict]:
        with self._lock:
            rows = []
            for manifest in sorted(self._manifests.values(), key=lambda m: m.id.lower()):
                item = manifest.to_dict()
                item["enabled"] = bool(self._enabled.get(manifest.id, False))
                item["dependencyMissing"] = [
                    dep for dep in manifest.dependencies if dep not in self._manifests
                ]
                rows.append(item)
            return rows

    def errors(self) -> list[dict]:
        return list(self._errors)

    def get(self, plugin_id: str) -> Manifest:
        with self._lock:
            manifest = self._manifests.get(plugin_id)
        if manifest is None:
            raise PluginError(f"No plugin with id '{plugin_id}'. Loaded plugins: {', '.join(sorted(self._manifests)) or 'none'}")
        return manifest

    def set_enabled(self, plugin_id: str, enabled: bool) -> dict:
        manifest = self.get(plugin_id)
        with self._lock:
            if enabled:
                missing = [dep for dep in manifest.dependencies if dep not in self._manifests]
                if missing:
                    raise PluginError(f"Cannot enable '{plugin_id}': missing dependency {', '.join(missing)}")
                for dep in manifest.dependencies:
                    self._enabled[dep] = True
            self._enabled[plugin_id] = enabled
            self._save_state()
        return {"id": plugin_id, "enabled": enabled}

    def enabled(self, plugin_id: str) -> bool:
        return bool(self._enabled.get(plugin_id, False))

    def install_from(self, source_dir: Path) -> Manifest:
        """Copy a plugin folder into the user plugin directory."""
        source_dir = Path(source_dir)
        manifest_path = source_dir / "manifest.json"
        if not manifest_path.is_file():
            raise PluginError(f"{source_dir} has no manifest.json")
        manifest = validate_manifest(read_json(manifest_path, None), source_dir, "user")
        target = self.user_dir / manifest.id
        if target.exists():
            raise PluginError(f"Plugin '{manifest.id}' is already installed at {target}; remove it first")
        self.user_dir.mkdir(parents=True, exist_ok=True)
        shutil.copytree(source_dir, target)
        self.reload()
        return self.get(manifest.id)

    def invoke(self, plugin_id: str, action: str, payload: dict | None = None, actor: str = "system") -> Any:
        manifest = self.get(plugin_id)
        with self._lock:
            if not self.enabled(plugin_id):
                raise PluginError(f"Plugin '{plugin_id}' is disabled. Enable it before running '{action}'")
        spec = manifest.actions.get(action)
        if spec is None:
            raise PluginError(f"Plugin '{plugin_id}' does not declare action '{action}'. Declared: {', '.join(sorted(manifest.actions))}")

        permissions = sorted(set(spec.permissions) | set(manifest.permissions))
        environment = {
            "PATH": os.environ.get("PATH", ""),
            "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
            "GUARDIANFX_PERMISSIONS": json.dumps(permissions),
            "PYTHONIOENCODING": "utf-8",
        }
        command = [sys.executable, "-I", str(RUNNER), str(manifest.path), action]
        try:
            completed = subprocess.run(
                command,
                input=json.dumps(payload or {}, ensure_ascii=False),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=spec.timeout,
                cwd=str(manifest.path),
                env={k: v for k, v in environment.items() if v},
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0,
            )
        except subprocess.TimeoutExpired as exc:
            raise PluginError(f"Plugin '{plugin_id}' action '{action}' exceeded its {spec.timeout:g}s timeout and was stopped") from exc
        except OSError as exc:
            raise PluginError(f"Could not start the plugin worker for '{plugin_id}': {exc}") from exc

        if len(completed.stdout) > MAX_OUTPUT_BYTES:
            raise PluginError(f"Plugin '{plugin_id}' returned {len(completed.stdout)} bytes, over the 1 MB limit")
        try:
            envelope = json.loads(completed.stdout.strip() or "{}")
        except json.JSONDecodeError as exc:
            detail = (completed.stderr or completed.stdout).strip()[-400:]
            raise PluginError(f"Plugin '{plugin_id}' did not return JSON. Worker output: {detail or 'empty'}") from exc
        if not isinstance(envelope, dict) or not envelope.get("ok"):
            message = envelope.get("error") if isinstance(envelope, dict) else None
            raise PluginError(f"Plugin '{plugin_id}' action '{action}' failed: {message or 'unknown error'}")
        return envelope.get("result")
