"""GuardianFX HTTP service.

Standard-library HTTP/1.1 server behind a small router. Every API route ranks
the caller's role, every response carries security headers, every privileged
action appends to the audit chain, and every request is logged with an id and a
duration.
"""

from __future__ import annotations

import http.server
import json
import os
import secrets
import threading
import time
import traceback
import urllib.parse
import uuid
from pathlib import Path
from typing import Any, Callable

from . import __version__
from .cloudsync import CloudSync, SyncError
from .github import GitHub, repo_slug
from .lan import LanPatrol
from .oui import OuiRegistry
from .pluginrepo import ConsentRequired, PluginRegistry, RegistryError
from .plugins import PluginError, PluginHost
from .security import ApiError, ROLES, RateLimiter, can, hash_password, sign_token, verify_password, verify_token
from .threatintel import ThreatIntel
from .updater import UpdateError, Updater
from .util import AuditChain, Paths, atomic_write_json, now_iso, read_json
from .workforce import Guardian, Workforce, catalog_entry

DEFAULT_PLUGIN_REPO = "SWS-Dewsigner/guardianfx-plugins"
DEFAULT_UPDATE_REPO = "SWS-Dewsigner/guardianfx"


def _repo_from_env(variable: str, default: str | None = None) -> tuple[str, str]:
    return repo_slug(os.environ.get(variable) or default) or ("", "")

ACCESS_TTL = 3600
REFRESH_TTL = 30 * 24 * 3600
MAX_BODY = 1_000_000
UI_DIR = Path(__file__).with_name("ui")

BOOTSTRAP_NOTE = (
    "GuardianFX generated this administrator password on first start. "
    "Sign in, then change it from the Account panel. Delete this file after saving the password."
)


class UserStore:
    def __init__(self, path: Path, audit: AuditChain) -> None:
        self.path = Path(path)
        self.audit = audit
        self._lock = threading.RLock()
        self._data = read_json(self.path, {"users": []})
        if not isinstance(self._data, dict) or not isinstance(self._data.get("users"), list):
            raise ValueError(f"{self.path} is not a valid user store")
        self.bootstrap_password: str | None = None
        if not self._data["users"]:
            self._bootstrap()

    def _bootstrap(self) -> None:
        password = secrets.token_urlsafe(15)
        user = {
            "id": "u-" + secrets.token_hex(6),
            "email": "admin@guardianfx.local",
            "name": "Guardian Administrator",
            "role": "superadmin",
            "password": hash_password(password),
            "createdAt": now_iso(),
            "mustChangePassword": True,
        }
        self._data["users"] = [user]
        self._save()
        self.bootstrap_password = password
        password_file = self.path.parent / "admin-password.txt"
        password_file.write_text(
            f"{BOOTSTRAP_NOTE}\n\nemail: {user['email']}\npassword: {password}\n",
            encoding="utf-8",
        )
        self.audit.append("user.bootstrap", user["email"], {"role": "superadmin", "passwordFile": str(password_file)})

    def _save(self) -> None:
        atomic_write_json(self.path, self._data)

    def list(self) -> list[dict]:
        return [{k: v for k, v in user.items() if k != "password"} for user in self._data["users"]]

    def by_email(self, email: str) -> dict | None:
        needle = (email or "").strip().lower()
        return next((u for u in self._data["users"] if u["email"].lower() == needle), None)

    def by_id(self, user_id: str) -> dict | None:
        return next((u for u in self._data["users"] if u["id"] == user_id), None)

    def authenticate(self, email: str, password: str) -> dict:
        user = self.by_email(email)
        if not user or not verify_password(password or "", user["password"]):
            raise ApiError(401, "Email or password is incorrect.", "invalid_credentials")
        with self._lock:
            user["lastLogin"] = now_iso()
            self._save()
        return user

    def create(self, email: str, name: str, role: str, password: str) -> dict:
        if role not in ROLES:
            raise ApiError(400, f"Role must be one of {', '.join(ROLES)}", "role_invalid")
        if self.by_email(email):
            raise ApiError(409, f"{email} already has an account.", "email_taken")
        try:
            encoded = hash_password(password)
        except ValueError as exc:
            raise ApiError(400, str(exc), "weak_password") from exc
        user = {
            "id": "u-" + secrets.token_hex(6),
            "email": email.strip().lower(),
            "name": name.strip() or email,
            "role": role,
            "password": encoded,
            "createdAt": now_iso(),
        }
        with self._lock:
            self._data["users"].append(user)
            self._save()
        return {k: v for k, v in user.items() if k != "password"}

    def change_password(self, user_id: str, current: str, new: str) -> None:
        user = self.by_id(user_id)
        if not user:
            raise ApiError(404, "Account not found.", "user_unknown")
        if not verify_password(current or "", user["password"]):
            raise ApiError(401, "Current password is incorrect.", "invalid_credentials")
        try:
            encoded = hash_password(new)
        except ValueError as exc:
            raise ApiError(400, str(exc), "weak_password") from exc
        with self._lock:
            user["password"] = encoded
            user["mustChangePassword"] = False
            self._save()


class GuardianService:
    """All state and behaviour the HTTP layer exposes."""

    def __init__(self, home: Path | None = None) -> None:
        self.paths = Paths(home).ensure()
        self.audit = AuditChain(self.paths.audit)
        state = read_json(self.paths.state, {})
        if not isinstance(state, dict):
            state = {}
        if not state.get("sessionSecret"):
            state["sessionSecret"] = secrets.token_hex(32)
            state["createdAt"] = now_iso()
            atomic_write_json(self.paths.state, state)
        self._state = state
        self.secret = state["sessionSecret"]
        self.started_at = time.time()
        self.users = UserStore(self.paths.users, self.audit)
        self.workforce = Workforce(self.paths.workforce)
        self.guardian = Guardian(self.workforce)
        self.oui = OuiRegistry(self.paths.oui_cache)
        self.lan = LanPatrol(self.oui, self.paths.last_scan)
        self.threats = ThreatIntel(self.paths.threat_cache)
        self.plugins = PluginHost(Path(__file__).parent.parent / "plugins", self.paths.plugins_user,
                                  self.paths.home / "plugins.state.json")
        self.github = GitHub()
        self.cloud = CloudSync(self.paths, self.audit, self.github, *_repo_from_env("GUARDIANFX_SYNC_REPO"))
        self.registry = PluginRegistry(self.paths, self.plugins, self.github,
                                       *_repo_from_env("GUARDIANFX_PLUGIN_REPO", DEFAULT_PLUGIN_REPO),
                                       audit=self.audit)
        self.updater = Updater(self.paths, self.github,
                               *_repo_from_env("GUARDIANFX_UPDATE_REPO", DEFAULT_UPDATE_REPO),
                               package_dir=Path(__file__).resolve().parent, audit=self.audit)
        self.limiter = RateLimiter(240, 60.0)
        self.login_limiter = RateLimiter(8, 300.0)
        self._log_lock = threading.Lock()
        self.log(self.paths.logs / "service.log", {"event": "service.start", "version": __version__})

    # -- logging ---------------------------------------------------------
    def log(self, path: Path, record: dict) -> None:
        record.setdefault("at", now_iso())
        line = json.dumps(record, ensure_ascii=False)
        with self._log_lock:
            with Path(path).open("a", encoding="utf-8") as handle:
                handle.write(line + "\n")

    # -- auth ------------------------------------------------------------
    def issue_tokens(self, user: dict) -> dict:
        claims = {"sub": user["id"], "email": user["email"], "name": user["name"], "role": user["role"], "typ": "access"}
        access = sign_token(claims, self.secret, ACCESS_TTL)
        refresh = sign_token({**claims, "typ": "refresh"}, self.secret, REFRESH_TTL)
        return {
            "accessToken": access,
            "refreshToken": refresh,
            "expiresIn": ACCESS_TTL,
            "user": {"id": user["id"], "email": user["email"], "name": user["name"], "role": user["role"],
                     "mustChangePassword": bool(user.get("mustChangePassword"))},
        }

    def authenticate_header(self, header: str | None) -> dict:
        if not header or not header.startswith("Bearer "):
            raise ApiError(401, "Authentication required. Sign in.", "auth_required")
        claims = verify_token(header[7:].strip(), self.secret)
        if claims.get("typ") != "access":
            raise ApiError(401, "A refresh token cannot be used as a session token.", "token_type")
        user = self.users.by_id(str(claims.get("sub")))
        if not user:
            raise ApiError(401, "This account no longer exists.", "user_unknown")
        return {**claims, "role": user["role"], "user": user}

    def require(self, actor: dict | None, role: str | None) -> None:
        if role is None:
            return
        if actor is None:
            raise ApiError(401, "Authentication required. Sign in.", "auth_required")
        if not can(actor.get("role", "user"), role):
            raise ApiError(403, f"This action needs the {role} role; you are signed in as {actor.get('role')}.", "forbidden")

    # -- routing ---------------------------------------------------------
    def handle(self, method: str, path: str, query: dict, body: dict, headers: dict, client: str) -> tuple[int, Any, str]:
        self.limiter.check(client)
        actor = self.authenticate_header(headers.get("authorization")) if path.startswith("/api/") and path != "/api/auth/login" and path != "/api/auth/refresh" and path != "/api/health" else None

        route = self._match(method, path)
        if route is None:
            raise ApiError(404, f"No route for {method} {path}.", "not_found")
        handler, role, match = route
        self.require(actor, role)
        result = handler(actor, match, body, query)
        return result

    def _match(self, method: str, path: str):
        for route_method, pattern, name, role in ROUTES:
            if route_method != method:
                continue
            match = pattern.match(path)
            if match:
                return getattr(self, name), role, match
        return None

    # -- routes ----------------------------------------------------------
    def health(self, actor, match, body, query):
        return 200, {"status": "ok", "version": __version__, "uptime": int(time.time() - self.started_at)}, "application/json"

    def login(self, actor, match, body, query):
        email = str(body.get("email", "")).strip()
        password = str(body.get("password", ""))
        if not email or not password:
            raise ApiError(422, "Email and password are required.", "validation")
        # Limiting per account blunts password guessing without letting someone
        # lock out the whole LAN by failing logins for an account they do not own.
        self.login_limiter.check(email.lower())
        try:
            user = self.users.authenticate(email, password)
        except ApiError as exc:
            self.audit.append("auth.login.failed", email[:120], {"reason": exc.message})
            raise
        self.login_limiter.reset(email.lower())
        self.audit.append("auth.login", user["email"], {"role": user["role"]}, actor=user["email"])
        return 200, self.issue_tokens(user), "application/json"

    def refresh(self, actor, match, body, query):
        token = str(body.get("refreshToken", ""))
        claims = verify_token(token, self.secret)
        if claims.get("typ") != "refresh":
            raise ApiError(401, "That token is not a refresh token.", "token_type")
        user = self.users.by_id(str(claims.get("sub")))
        if not user:
            raise ApiError(401, "This account no longer exists.", "user_unknown")
        return 200, self.issue_tokens(user), "application/json"

    def me(self, actor, match, body, query):
        user = actor["user"]
        return 200, {"id": user["id"], "email": user["email"], "name": user["name"], "role": user["role"],
                     "roleLabel": {1: "User", 2: "Admin", 3: "Super Admin"}[ROLES[user["role"]]],
                     "mustChangePassword": bool(user.get("mustChangePassword")),
                     "lastLogin": user.get("lastLogin")}, "application/json"

    def change_password(self, actor, match, body, query):
        self.users.change_password(actor["sub"], str(body.get("currentPassword", "")), str(body.get("newPassword", "")))
        self.audit.append("auth.password.changed", actor["email"], actor=actor["email"])
        return 200, {"ok": True}, "application/json"

    def status(self, actor, match, body, query):
        devices = self.lan.devices()
        findings = [f for d in devices for f in d.get("findings", [])]
        workforce = self.workforce.status()
        return 200, {
            "version": __version__,
            "uptime": int(time.time() - self.started_at),
            "deviceCount": len(devices),
            "findingCount": len(findings),
            "criticalCount": sum(1 for f in findings if f["severity"] == "critical"),
            "plugins": {"loaded": len(self.plugins.list()), "errors": len(self.plugins.errors())},
            "workforce": {"ready": not workforce["requiresConsent"] and workforce["ollama"]["reachable"],
                          "consent": not workforce["requiresConsent"],
                          "models": len(workforce["installed"])},
            "threats": self.threats.status(),
            "audit": {"records": len(self.audit.tail(10_000))},
            "lastScan": (self.lan.last_result or {}).get("at"),
            "lan": self.lan.status()["scan"],
            "host": os.environ.get("COMPUTERNAME", os.uname().nodename if hasattr(os, "uname") else "localhost"),
        }, "application/json"

    def lan_scan_start(self, actor, match, body, query):
        scan = self.lan.start()
        self.audit.append("lan.scan.started", scan["id"], {"actor": actor["email"]}, actor=actor["email"])
        return 202, scan, "application/json"

    def lan_scan_status(self, actor, match, body, query):
        return 200, self.lan.status(), "application/json"

    def lan_scan_cancel(self, actor, match, body, query):
        try:
            result = self.lan.cancel()
        except RuntimeError as exc:
            raise ApiError(409, str(exc), "no_scan") from exc
        self.audit.append("lan.scan.cancelled", result["id"], actor=actor["email"])
        return 200, result, "application/json"

    def lan_devices(self, actor, match, body, query):
        return 200, {"devices": self.lan.devices(), "lastScan": self.lan.last_result}, "application/json"

    def lan_device(self, actor, match, body, query):
        ip = match.group("ip")
        try:
            device = self.lan.device(ip)
        except KeyError as exc:
            raise ApiError(404, f"No device at {ip} in the last scan.", "device_unknown") from exc
        return 200, device, "application/json"

    def lan_rename(self, actor, match, body, query):
        ip = match.group("ip")
        try:
            device = self.lan.rename(ip, str(body.get("name", "")), actor["email"])
        except KeyError as exc:
            raise ApiError(404, f"No device at {ip} in the last scan.", "device_unknown") from exc
        except ValueError as exc:
            raise ApiError(400, str(exc), "validation") from exc
        self.audit.append("lan.device.renamed", ip, {"name": device["name"]}, actor=actor["email"])
        return 200, device, "application/json"

    def lan_assess(self, actor, match, body, query):
        ip = match.group("ip")
        try:
            device = self.lan.device(ip)
        except KeyError as exc:
            raise ApiError(404, f"No device at {ip} in the last scan.", "device_unknown") from exc
        result = self.guardian.run("device_identification", {
            "ip": ip, "vendor": device.get("vendor"), "hostname": device.get("hostname"),
            "openPorts": [p["port"] for p in device.get("openPorts", [])],
            "isGateway": device.get("isGateway"), "findings": device.get("findings", []),
        })
        self.audit.append("guardian.task", "device_identification", {"ip": ip, "usedAi": result["usedAi"]}, actor=actor["email"])
        return 200, result, "application/json"

    def guardian_run(self, actor, match, body, query):
        task = str(body.get("task", ""))
        context = body.get("context") or {}
        if not isinstance(context, dict):
            raise ApiError(422, "context must be a JSON object", "validation")
        result = self.guardian.run(task, context)
        self.audit.append("guardian.task", task, {"usedAi": result["usedAi"], "model": (result.get("model") or {}).get("tag")}, actor=actor["email"])
        return 200, result, "application/json"

    def workforce_status(self, actor, match, body, query):
        return 200, self.workforce.status(), "application/json"

    def workforce_consent(self, actor, match, body, query):
        accepted = body.get("accepted")
        if accepted is not None and (not isinstance(accepted, list) or not all(isinstance(a, str) for a in accepted)):
            raise ApiError(422, "accepted must be a list of model ids", "validation")
        consent = self.workforce.grant_consent(actor["email"], accepted)
        self.audit.append("workforce.consent.granted", "model download", {"accepted": consent["accepted"]}, actor=actor["email"])
        return 200, consent, "application/json"

    def workforce_revoke(self, actor, match, body, query):
        consent = self.workforce.revoke_consent(actor["email"])
        self.audit.append("workforce.consent.revoked", "model download", actor=actor["email"])
        return 200, consent, "application/json"

    def workforce_install(self, actor, match, body, query):
        model_id = match.group("model")
        job = self.workforce.install(model_id, actor["email"])
        self.audit.append("workforce.install", model_id, {"job": job.get("id"), "state": job.get("state")}, actor=actor["email"])
        return 202, job, "application/json"

    def workforce_jobs(self, actor, match, body, query):
        return 200, {"jobs": self.workforce.jobs()}, "application/json"

    def workforce_job(self, actor, match, body, query):
        return 200, self.workforce.job(match.group("job")), "application/json"

    def workforce_assign(self, actor, match, body, query):
        model_id = body.get("modelId")
        if model_id is not None and not isinstance(model_id, str):
            raise ApiError(422, "modelId must be a string or null", "validation")
        result = self.workforce.assign(str(body.get("task", "")), model_id)
        self.audit.append("workforce.assign", result["task"], {"modelId": model_id}, actor=actor["email"])
        return 200, result, "application/json"

    def threats_status(self, actor, match, body, query):
        return 200, self.threats.status(), "application/json"

    def threats_list(self, actor, match, body, query):
        q = (query.get("q") or [""])[0]
        limit = min(200, max(1, int((query.get("limit") or ["50"])[0] or 50)))
        return 200, {"query": q, "results": self.threats.search(q, limit), "status": self.threats.status()}, "application/json"

    def threats_sync(self, actor, match, body, query):
        try:
            result = self.threats.sync()
        except RuntimeError as exc:
            raise ApiError(502, str(exc), "feed_unavailable") from exc
        self.audit.append("threats.sync", "CISA KEV", result, actor=actor["email"])
        return 200, result, "application/json"

    def plugins_list(self, actor, match, body, query):
        return 200, {"plugins": self.plugins.list(), "errors": self.plugins.errors()}, "application/json"

    def plugins_reload(self, actor, match, body, query):
        result = self.plugins.reload()
        self.audit.append("plugins.reload", "all", result, actor=actor["email"])
        return 200, result, "application/json"

    def plugins_toggle(self, actor, match, body, query):
        plugin_id = match.group("plugin")
        enabled = bool(body.get("enabled"))
        try:
            result = self.plugins.set_enabled(plugin_id, enabled)
        except PluginError as exc:
            raise ApiError(400, str(exc), "plugin_error") from exc
        self.audit.append("plugins.toggle", plugin_id, {"enabled": enabled}, actor=actor["email"])
        return 200, result, "application/json"

    def plugins_invoke(self, actor, match, body, query):
        plugin_id = match.group("plugin")
        action = str(body.get("action", ""))
        payload = body.get("payload") or {}
        if not isinstance(payload, dict):
            raise ApiError(422, "payload must be a JSON object", "validation")
        try:
            result = self.plugins.invoke(plugin_id, action, payload, actor=actor["email"])
        except PluginError as exc:
            raise ApiError(400, str(exc), "plugin_error") from exc
        self.audit.append("plugins.invoke", f"{plugin_id}:{action}", {"actor": actor["email"]}, actor=actor["email"])
        return 200, {"plugin": plugin_id, "action": action, "result": result}, "application/json"

    def audit_list(self, actor, match, body, query):
        limit = min(500, max(1, int((query.get("limit") or ["100"])[0] or 100)))
        return 200, {"records": self.audit.tail(limit), "verify": self.audit.verify()}, "application/json"

    def audit_verify(self, actor, match, body, query):
        return 200, self.audit.verify(), "application/json"

    # -- distribution ----------------------------------------------------
    def cloud_status(self, actor, match, body, query):
        return 200, self.cloud.status(), "application/json"

    def cloud_push(self, actor, match, body, query):
        try:
            result = self.cloud.push(force=bool(body.get("force")), actor=actor["email"])
        except SyncError as exc:
            raise ApiError(400, str(exc), "sync_error") from exc
        return 200, result, "application/json"

    def cloud_pull(self, actor, match, body, query):
        try:
            result = self.cloud.pull(apply_scan=bool(body.get("apply")), force=bool(body.get("force")),
                                     actor=actor["email"])
        except SyncError as exc:
            raise ApiError(400, str(exc), "sync_error") from exc
        return 200, result, "application/json"

    def registry_catalog(self, actor, match, body, query):
        return 200, self.registry.catalog(), "application/json"

    def registry_refresh(self, actor, match, body, query):
        try:
            result = self.registry.refresh(actor=actor["email"])
        except (RegistryError, ValueError) as exc:
            raise ApiError(400, str(exc), "registry_error") from exc
        return 200, result, "application/json"

    def registry_install(self, actor, match, body, query):
        plugin_id = str(body.get("id", "")).strip()
        if not plugin_id:
            raise ApiError(422, "id is required", "validation")
        try:
            result = self.registry.install(plugin_id, actor=actor["email"],
                                           accept_permissions=bool(body.get("acceptPermissions")))
        except ConsentRequired as exc:
            raise ApiError(409, str(exc), "consent_required") from exc
        except (RegistryError, ValueError) as exc:
            raise ApiError(400, str(exc), "registry_error") from exc
        return 200, result, "application/json"

    def update_check(self, actor, match, body, query):
        try:
            result = self.updater.check()
        except (UpdateError, ValueError) as exc:
            raise ApiError(502, str(exc), "update_error") from exc
        return 200, result, "application/json"

    def update_apply(self, actor, match, body, query):
        try:
            result = self.updater.apply(activate=bool(body.get("activate", True)), actor=actor["email"])
        except (UpdateError, ValueError) as exc:
            raise ApiError(400, str(exc), "update_error") from exc
        return 200, result, "application/json"


import re  # noqa: E402  (used only for the route table below)

ROUTES: list[tuple[str, re.Pattern[str], str, str | None]] = [
    ("GET", re.compile(r"^/api/health$"), "health", None),
    ("POST", re.compile(r"^/api/auth/login$"), "login", None),
    ("POST", re.compile(r"^/api/auth/refresh$"), "refresh", None),
    ("GET", re.compile(r"^/api/auth/me$"), "me", "user"),
    ("POST", re.compile(r"^/api/auth/password$"), "change_password", "user"),
    ("GET", re.compile(r"^/api/status$"), "status", "user"),
    ("POST", re.compile(r"^/api/lan/scan$"), "lan_scan_start", "admin"),
    ("GET", re.compile(r"^/api/lan/scan$"), "lan_scan_status", "user"),
    ("POST", re.compile(r"^/api/lan/scan/cancel$"), "lan_scan_cancel", "admin"),
    ("GET", re.compile(r"^/api/lan/devices$"), "lan_devices", "user"),
    ("GET", re.compile(r"^/api/lan/devices/(?P<ip>\d{1,3}(?:\.\d{1,3}){3})$"), "lan_device", "user"),
    ("POST", re.compile(r"^/api/lan/devices/(?P<ip>\d{1,3}(?:\.\d{1,3}){3})/name$"), "lan_rename", "admin"),
    ("POST", re.compile(r"^/api/lan/devices/(?P<ip>\d{1,3}(?:\.\d{1,3}){3})/assess$"), "lan_assess", "admin"),
    ("POST", re.compile(r"^/api/guardian/run$"), "guardian_run", "admin"),
    ("GET", re.compile(r"^/api/workforce$"), "workforce_status", "user"),
    ("POST", re.compile(r"^/api/workforce/consent$"), "workforce_consent", "superadmin"),
    ("POST", re.compile(r"^/api/workforce/consent/revoke$"), "workforce_revoke", "superadmin"),
    ("POST", re.compile(r"^/api/workforce/install/(?P<model>[A-Za-z0-9._-]+)$"), "workforce_install", "superadmin"),
    ("GET", re.compile(r"^/api/workforce/jobs$"), "workforce_jobs", "user"),
    ("GET", re.compile(r"^/api/workforce/jobs/(?P<job>[A-Za-z0-9._-]+)$"), "workforce_job", "user"),
    ("POST", re.compile(r"^/api/workforce/assign$"), "workforce_assign", "superadmin"),
    ("GET", re.compile(r"^/api/threats/status$"), "threats_status", "user"),
    ("GET", re.compile(r"^/api/threats$"), "threats_list", "user"),
    ("POST", re.compile(r"^/api/threats/sync$"), "threats_sync", "admin"),
    ("GET", re.compile(r"^/api/plugins$"), "plugins_list", "user"),
    ("POST", re.compile(r"^/api/plugins/reload$"), "plugins_reload", "superadmin"),
    ("POST", re.compile(r"^/api/plugins/(?P<plugin>[A-Za-z0-9._-]+)/state$"), "plugins_toggle", "superadmin"),
    ("POST", re.compile(r"^/api/plugins/(?P<plugin>[A-Za-z0-9._-]+)/invoke$"), "plugins_invoke", "admin"),
    ("GET", re.compile(r"^/api/audit$"), "audit_list", "admin"),
    ("GET", re.compile(r"^/api/audit/verify$"), "audit_verify", "admin"),
    ("GET", re.compile(r"^/api/cloud$"), "cloud_status", "user"),
    ("POST", re.compile(r"^/api/cloud/push$"), "cloud_push", "admin"),
    ("POST", re.compile(r"^/api/cloud/pull$"), "cloud_pull", "admin"),
    ("GET", re.compile(r"^/api/cloud/registry$"), "registry_catalog", "user"),
    ("POST", re.compile(r"^/api/cloud/registry/refresh$"), "registry_refresh", "admin"),
    ("POST", re.compile(r"^/api/cloud/registry/install$"), "registry_install", "superadmin"),
    ("POST", re.compile(r"^/api/cloud/update/check$"), "update_check", "user"),
    ("POST", re.compile(r"^/api/cloud/update/apply$"), "update_apply", "superadmin"),
]

STATIC = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/app.css": ("app.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "application/javascript; charset=utf-8"),
}

SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "connect-src 'self'; font-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
}


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "GuardianFX"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args) -> None:  # replaced by structured logging
        return

    def _send(self, status: int, payload: Any, content_type: str) -> None:
        body = payload if isinstance(payload, bytes) else json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for key, value in SECURITY_HEADERS.items():
            self.send_header(key, value)
        self.send_header("Cache-Control", "no-store")
        if status >= 400:
            self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _error(self, status: int, message: str, code: str, request_id: str) -> None:
        self._send(status, {"error": {"status": status, "code": code, "message": message, "requestId": request_id}}, "application/json")

    def _static(self, path: str) -> bool:
        entry = STATIC.get(path)
        if not entry:
            return False
        filename, content_type = entry
        candidate = UI_DIR / filename
        if not candidate.is_file():
            self._error(500, f"The UI file {filename} is missing from {UI_DIR}.", "ui_missing", "-")
            return True
        self._send(200, candidate.read_bytes(), content_type)
        return True

    def _handle(self, method: str) -> None:
        started = time.perf_counter()
        request_id = uuid.uuid4().hex[:10]
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)
        service: GuardianService = self.server.service  # type: ignore[attr-defined]
        client = self.client_address[0]
        status = 0
        actor_email = None
        try:
            if method == "GET" and self._static(path):
                status = 200
                return
            body: dict = {}
            length = int(self.headers.get("Content-Length") or 0)
            if length > MAX_BODY:
                raise ApiError(413, f"Request body is {length} bytes; the limit is {MAX_BODY}.", "body_too_large")
            if length:
                raw = self.rfile.read(length)
                try:
                    body = json.loads(raw.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    raise ApiError(400, f"Request body is not valid JSON: {exc}", "bad_json") from exc
                if not isinstance(body, dict):
                    raise ApiError(400, "Request body must be a JSON object.", "bad_json")
            headers = {key.lower(): value for key, value in self.headers.items()}
            status, payload, content_type = service.handle(method, path, query, body, headers, client)
            actor_email = (payload.get("user") or {}).get("email") if isinstance(payload, dict) else None
            self._send(status, payload, content_type)
        except ApiError as exc:
            status = exc.status
            self._error(exc.status, exc.message, exc.code, request_id)
        except Exception as exc:  # a bug must not take the service down
            status = 500
            traceback.print_exc()
            service.log(service.paths.logs / "errors.log", {
                "event": "unhandled", "requestId": request_id, "path": path,
                "error": f"{type(exc).__name__}: {exc}", "trace": traceback.format_exc(),
            })
            self._error(500, f"GuardianFX hit an internal error (request {request_id}). The details are in the service log.", "internal", request_id)
        finally:
            if path.startswith("/api/"):
                service.log(service.paths.logs / "service.log", {
                    "event": "request", "requestId": request_id, "method": method, "path": path,
                    "status": status or 200, "ms": round((time.perf_counter() - started) * 1000, 1),
                    "actor": actor_email, "client": client,
                })

    def do_GET(self) -> None:
        self._handle("GET")

    def do_POST(self) -> None:
        self._handle("POST")

    def do_HEAD(self) -> None:
        self._handle("GET")


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address: tuple[str, int], service: GuardianService) -> None:
        super().__init__(address, Handler)
        self.service = service


def create_service(home: Path | None = None) -> GuardianService:
    return GuardianService(home)


def serve(service: GuardianService | None = None, host: str = "127.0.0.1", port: int = 7900) -> Server:
    service = service or create_service()
    server = Server((host, port), service)
    if service.users.bootstrap_password:
        print("GuardianFX first start")
        print(f"  email:    admin@guardianfx.local")
        print(f"  password: {service.users.bootstrap_password}")
        print(f"  saved to: {service.paths.admin_password}")
        print("  Change it after signing in; the password is only printed once.")
    print(f"GuardianFX {__version__} listening on http://{host}:{server.server_address[1]}")
    print(f"Data directory: {service.paths.home}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping GuardianFX.")
    finally:
        server.server_close()
    return server
