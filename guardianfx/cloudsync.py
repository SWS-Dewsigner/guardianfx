"""Cloud sync of GuardianFX snapshots through a private GitHub repository.

What syncs: the latest LAN scan, device inventory, enabled-plugin state,
workforce assignments and a tail of the audit chain. What never syncs: the user
store, password hashes, session secrets, the bootstrap password file, the raw
OUI table or the full CISA feed.

The target repository must be private, and the client refuses to push to a
public one even if asked. Each device writes ``devices/<device-id>.json`` so two
machines sharing a repository do not overwrite each other. Because GitHub's
contents API is last-writer-wins, every push compares the remote ``updated``
timestamp first and refuses to clobber a newer snapshot unless ``force`` is set;
a pull can adopt a newer scan locally, keeping the previous file as a backup.
"""

from __future__ import annotations

import json
import socket
import threading
import uuid

from . import __version__
from .github import GitHub, GitHubError
from .util import atomic_write_json, now_iso, read_json

SCHEMA = 1


class SyncError(Exception):
    """A snapshot could not be pushed or pulled."""


class CloudSync:
    def __init__(self, paths, audit, github: GitHub, owner: str, repo: str) -> None:
        self.paths = paths
        self.audit = audit
        self.github = github
        self.owner = owner
        self.repo = repo
        self._lock = threading.RLock()
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()

    # -- identity --------------------------------------------------------
    @property
    def configured(self) -> bool:
        return bool(self.owner and self.repo and self.github.configured)

    def device(self) -> dict:
        data = read_json(self.paths.home / "device.json", {})
        if not isinstance(data, dict) or not data.get("id"):
            data = {
                "id": uuid.uuid4().hex[:12],
                "name": socket.gethostname(),
                "createdAt": now_iso(),
            }
            atomic_write_json(self.paths.home / "device.json", data)
        return data

    def snapshot_path(self) -> str:
        return f"devices/{self.device()['id']}.json"

    # -- payload ---------------------------------------------------------
    def snapshot(self) -> dict:
        scan = read_json(self.paths.last_scan, {})
        devices = read_json(self.paths.devices, {})
        plugin_state = read_json(self.paths.home / "plugins.state.json", {})
        workforce = read_json(self.paths.workforce, {})
        workforce_safe = {
            key: workforce.get(key)
            for key in ("consent", "assignments")
            if isinstance(workforce, dict) and key in workforce
        }
        return {
            "schema": SCHEMA,
            "device": self.device(),
            "updated": now_iso(),
            "core": __version__,
            "data": {
                "lastScan": scan if isinstance(scan, dict) else {},
                "devices": devices if isinstance(devices, dict) else {},
                "pluginState": plugin_state if isinstance(plugin_state, dict) else {},
                "workforce": workforce_safe,
                "auditTail": self.audit.tail(50),
            },
        }

    # -- transport helpers ----------------------------------------------
    def _repository(self) -> dict:
        try:
            info = self.github.repository(self.owner, self.repo)
        except GitHubError as exc:
            raise SyncError(f"Could not read {self.owner}/{self.repo}: {exc}") from exc
        if not info.get("private"):
            raise SyncError(
                f"{self.owner}/{self.repo} is public. Sync carries household device names and findings, "
                "so it only writes to a private repository."
            )
        return info

    def _read_remote(self) -> tuple[dict | None, str | None]:
        try:
            raw, sha = self.github.contents(self.owner, self.repo, self.snapshot_path())
        except GitHubError as exc:
            if exc.status == 404:
                return None, None
            raise SyncError(f"Could not read the remote snapshot: {exc}") from exc
        try:
            return json.loads(raw.decode("utf-8")), sha
        except json.JSONDecodeError as exc:
            raise SyncError(f"The remote snapshot is not valid JSON ({exc}); refusing to merge it") from exc

    def _state(self) -> dict:
        data = read_json(self.paths.home / "sync-state.json", {})
        return data if isinstance(data, dict) else {}

    def _remember(self, **values) -> None:
        state = self._state()
        state.update(values)
        atomic_write_json(self.paths.home / "sync-state.json", state)

    # -- operations ------------------------------------------------------
    def push(self, force: bool = False, actor: str = "system") -> dict:
        if not self.configured:
            raise SyncError(
                "Cloud sync is not configured. Set GUARDIANFX_GITHUB_TOKEN and "
                "GUARDIANFX_SYNC_REPO=owner/repo (a private repository)."
            )
        with self._lock:
            self._repository()
            remote, sha = self._read_remote()
            payload = self.snapshot()
            if remote is not None and not force:
                remote_updated = str(remote.get("updated", ""))
                if remote_updated and remote_updated > payload["updated"]:
                    raise SyncError(
                        f"The copy in {self.owner}/{self.repo} is newer ({remote_updated}). Pull it first, "
                        "or push with force to overwrite it."
                    )
            body = json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False).encode("utf-8")
            try:
                result = self.github.put(
                    self.owner, self.repo, self.snapshot_path(), body,
                    f"sync: {payload['device']['name']} at {payload['updated']}",
                    sha=sha,
                )
            except GitHubError as exc:
                raise SyncError(f"Could not push the snapshot: {exc}") from exc
            commit = (result.get("commit") or {}).get("sha", "")
            self._remember(lastPush=payload["updated"], lastCommit=commit, remote=str(self.snapshot_path()))
            if self.audit:
                self.audit.append(
                    "cloud.push", f"{self.owner}/{self.repo}",
                    {"path": self.snapshot_path(), "bytes": len(body), "commit": commit}, actor=actor,
                )
            return {
                "status": "pushed",
                "repository": f"{self.owner}/{self.repo}",
                "path": self.snapshot_path(),
                "bytes": len(body),
                "commit": commit,
                "updated": payload["updated"],
            }

    def pull(self, apply_scan: bool = False, force: bool = False, actor: str = "system") -> dict:
        if not self.configured:
            raise SyncError(
                "Cloud sync is not configured. Set GUARDIANFX_GITHUB_TOKEN and "
                "GUARDIANFX_SYNC_REPO=owner/repo (a private repository)."
            )
        with self._lock:
            self._repository()
            remote, sha = self._read_remote()
            if remote is None:
                raise SyncError(f"No snapshot for {self.device()['name']} at {self.snapshot_path()} in {self.owner}/{self.repo}")
            if remote.get("schema") != SCHEMA:
                raise SyncError(f"Remote snapshot schema {remote.get('schema')} is not supported (expected {SCHEMA})")
            data = remote.get("data")
            if not isinstance(data, dict):
                raise SyncError("Remote snapshot has no data object")

            target = self.paths.sync / f"{self.device()['id']}.json"
            atomic_write_json(target, remote)
            local_scan = read_json(self.paths.last_scan, {})
            local_updated = str((local_scan or {}).get("finishedAt") or (local_scan or {}).get("startedAt") or "")
            remote_scan = data.get("lastScan") or {}
            remote_updated = str(remote_scan.get("finishedAt") or remote_scan.get("startedAt") or "")
            adopted = False
            backup = None
            if apply_scan and isinstance(remote_scan, dict) and remote_scan.get("devices") is not None:
                if force or not local_updated or remote_updated >= local_updated:
                    if self.paths.last_scan.exists():
                        backup = self.paths.last_scan.with_name("last_scan.backup.json")
                        backup.write_bytes(self.paths.last_scan.read_bytes())
                    atomic_write_json(self.paths.last_scan, remote_scan)
                    adopted = True

            self._remember(lastPull=now_iso(), remoteUpdated=remote.get("updated"), blobSha=sha)
            if self.audit:
                self.audit.append(
                    "cloud.pull", f"{self.owner}/{self.repo}",
                    {"path": self.snapshot_path(), "remoteUpdated": remote.get("updated"), "adoptedScan": adopted},
                    actor=actor,
                )
            return {
                "status": "pulled",
                "repository": f"{self.owner}/{self.repo}",
                "savedTo": str(target),
                "remoteUpdated": remote.get("updated"),
                "remoteDevice": (remote.get("device") or {}).get("name"),
                "adoptedScan": adopted,
                "scanBackup": str(backup) if backup else None,
                "devices": len((remote_scan.get("devices") or [])),
            }

    def status(self) -> dict:
        state = self._state()
        return {
            "configured": self.configured,
            "repository": f"{self.owner}/{self.repo}" if self.owner and self.repo else None,
            "tokenPresent": self.github.configured,
            "device": self.device(),
            "lastPush": state.get("lastPush"),
            "lastPull": state.get("lastPull"),
            "remoteUpdated": state.get("remoteUpdated"),
            "autoSync": bool(self._thread and self._thread.is_alive()),
            "reason": None if self.configured else (
                "Set GUARDIANFX_GITHUB_TOKEN and GUARDIANFX_SYNC_REPO=owner/repo to enable sync."
            ),
        }

    # -- background push -------------------------------------------------
    def start_auto(self, interval_seconds: int = 900, actor: str = "auto-sync") -> dict:
        if not self.configured:
            raise SyncError("Cloud sync needs GUARDIANFX_GITHUB_TOKEN and GUARDIANFX_SYNC_REPO before it can run on a schedule")
        if interval_seconds < 60:
            raise SyncError("Auto-sync interval must be at least 60 seconds")
        self.stop_auto()
        self._stop.clear()

        def loop() -> None:
            while not self._stop.wait(interval_seconds):
                try:
                    self.push(actor=actor)
                except SyncError as exc:
                    self.audit.append("cloud.push_failed", f"{self.owner}/{self.repo}", {"error": str(exc)}, actor=actor)

        self._thread = threading.Thread(target=loop, name="guardianfx-sync", daemon=True)
        self._thread.start()
        return {"autoSync": True, "intervalSeconds": interval_seconds}

    def stop_auto(self) -> dict:
        self._stop.set()
        thread = self._thread
        self._thread = None
        if thread and thread.is_alive():
            thread.join(timeout=2)
        return {"autoSync": False}
