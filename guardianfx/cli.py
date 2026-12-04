"""GuardianFX command line."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

from . import __version__
from .cloudsync import CloudSync, SyncError
from .github import GitHub, repo_slug
from .pluginrepo import ConsentRequired, PluginRegistry, RegistryError
from .server import create_service, serve
from .signing import SigningError
from .updater import UpdateError, Updater
from .util import Paths

DEFAULT_PLUGIN_REPO = "SWS-Dewsigner/guardianfx-plugins"
DEFAULT_UPDATE_REPO = "SWS-Dewsigner/guardianfx"


def _print(value) -> None:
    print(json.dumps(value, indent=2, ensure_ascii=False, default=str))


def _target(value: str | None, env: str, default: str | None = None) -> tuple[str, str]:
    parsed = repo_slug(value or os.environ.get(env) or default)
    return parsed or ("", "")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="guardianfx", description="EchoCraft GuardianFX core service")
    parser.add_argument("--home", help="data directory (defaults to %%LOCALAPPDATA%%\\EchoCraft\\GuardianFX)")
    parser.add_argument("--version", action="version", version=f"GuardianFX {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    serve_cmd = sub.add_parser("serve", help="start the HTTP service and UI")
    serve_cmd.add_argument("--host", default="127.0.0.1")
    serve_cmd.add_argument("--port", type=int, default=7900)

    sub.add_parser("scan", help="run one LAN Patrol scan and print the result")

    workforce = sub.add_parser("workforce", help="inspect or change the AI workforce")
    workforce.add_argument("action", choices=["status", "consent", "install", "assign"])
    workforce.add_argument("value", nargs="?")
    workforce.add_argument("--model", help="model id for assign")
    workforce.add_argument("--actor", default="cli")

    threats = sub.add_parser("threats", help="inspect or sync the CISA KEV feed")
    threats.add_argument("action", choices=["status", "sync", "search"])
    threats.add_argument("query", nargs="?", default="")

    oui = sub.add_parser("oui", help="MAC vendor registry")
    oui.add_argument("action", choices=["status", "sync"])

    plugins = sub.add_parser("plugins", help="list or reload plugins")
    plugins.add_argument("action", choices=["list", "reload", "run"])
    plugins.add_argument("plugin", nargs="?")
    plugins.add_argument("--action", dest="plugin_action")
    plugins.add_argument("--payload", default="{}")

    cloud = sub.add_parser("cloud", help="sync snapshots through a private GitHub repository")
    cloud.add_argument("action", choices=["status", "push", "pull", "auto"])
    cloud.add_argument("--repo", help="owner/repo; defaults to GUARDIANFX_SYNC_REPO")
    cloud.add_argument("--force", action="store_true", help="overwrite a newer remote snapshot, or adopt an older scan")
    cloud.add_argument("--apply", action="store_true", help="on pull, adopt the remote scan locally (keeps a backup)")
    cloud.add_argument("--interval", type=int, default=900, help="seconds between automatic pushes")

    registry = sub.add_parser("registry", help="signed remote plugin registry")
    registry.add_argument("action", choices=["refresh", "catalog", "install", "uninstall"])
    registry.add_argument("plugin", nargs="?")
    registry.add_argument("--accept-permissions", action="store_true")
    registry.add_argument("--repo", help="owner/repo; defaults to GUARDIANFX_PLUGIN_REPO")

    update = sub.add_parser("update", help="signed auto-update channel")
    update.add_argument("action", choices=["check", "apply"])
    update.add_argument("--stage-only", action="store_true", help="download and verify without swapping the package")
    update.add_argument("--repo", help="owner/repo; defaults to GUARDIANFX_UPDATE_REPO")

    password = sub.add_parser("password", help="show where the bootstrap password file is")
    password.add_argument("--email", default="admin@guardianfx.local")

    return parser


def main(argv: list[str] | None = None) -> int:
    # Windows consoles default to cp1252; a device hostname with an accent or a
    # CJK character must not crash the command after a scan has already run.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    args = build_parser().parse_args(argv)
    home = Paths(args.home).home if args.home else Paths().home

    if args.command == "serve":
        serve(create_service(home), args.host, args.port)
        return 0

    service = create_service(home)

    if args.command == "scan":
        result = service.lan.scan_sync()
        _print(result)
        return 0

    if args.command == "workforce":
        if args.action == "status":
            _print(service.workforce.status())
        elif args.action == "consent":
            _print(service.workforce.grant_consent(args.actor))
        elif args.action == "install":
            if not args.value:
                print("install needs a model id, for example: guardianfx workforce install guardian-core", file=sys.stderr)
                return 2
            _print(service.workforce.install(args.value, args.actor))
        elif args.action == "assign":
            if not args.value:
                print("assign needs a task id", file=sys.stderr)
                return 2
            _print(service.workforce.assign(args.value, args.model))
        return 0

    if args.command == "threats":
        if args.action == "status":
            _print(service.threats.status())
        elif args.action == "sync":
            _print(service.threats.sync())
        else:
            _print(service.threats.search(args.query))
        return 0

    if args.command == "oui":
        if args.action == "status":
            _print({"source": service.oui.source, "cached": service.paths.oui_cache.exists(),
                    "cache": str(service.paths.oui_cache)})
        else:
            _print(service.oui.sync_ieee())
        return 0

    if args.command == "plugins":
        if args.action == "list":
            _print({"plugins": service.plugins.list(), "errors": service.plugins.errors()})
        elif args.action == "reload":
            _print(service.plugins.reload())
        else:
            if not args.plugin or not args.plugin_action:
                print("run needs a plugin id and --action", file=sys.stderr)
                return 2
            _print(service.plugins.invoke(args.plugin, args.plugin_action, json.loads(args.payload)))
        return 0

    if args.command == "cloud":
        owner, repo = _target(args.repo, "GUARDIANFX_SYNC_REPO")
        client = CloudSync(service.paths, service.audit, GitHub(), owner, repo)
        try:
            if args.action == "status":
                _print(client.status())
            elif args.action == "push":
                _print(client.push(force=args.force, actor="cli"))
            elif args.action == "pull":
                _print(client.pull(apply_scan=args.apply, force=args.force, actor="cli"))
            else:
                _print(client.start_auto(args.interval, actor="cli"))
                print("Auto-sync running. Press Ctrl+C to stop.", file=sys.stderr)
                try:
                    while True:
                        time.sleep(3600)
                except KeyboardInterrupt:
                    _print(client.stop_auto())
        except SyncError as exc:
            print(f"Cloud sync failed: {exc}", file=sys.stderr)
            return 1
        return 0

    if args.command == "registry":
        owner, repo = _target(args.repo, "GUARDIANFX_PLUGIN_REPO", DEFAULT_PLUGIN_REPO)
        client = PluginRegistry(service.paths, service.plugins, GitHub(), owner, repo, audit=service.audit)
        try:
            if args.action == "refresh":
                _print(client.refresh(actor="cli"))
            elif args.action == "catalog":
                _print(client.catalog())
            elif args.action == "install":
                if not args.plugin:
                    print("install needs a plugin id, for example: guardianfx registry install temp-audit", file=sys.stderr)
                    return 2
                _print(client.install(args.plugin, actor="cli", accept_permissions=args.accept_permissions))
            else:
                if not args.plugin:
                    print("uninstall needs a plugin id", file=sys.stderr)
                    return 2
                _print(client.uninstall(args.plugin, actor="cli"))
        except ConsentRequired as exc:
            print(f"{exc}\nRe-run with --accept-permissions to grant them.", file=sys.stderr)
            return 1
        except (RegistryError, SigningError) as exc:
            print(f"Plugin registry failed: {exc}", file=sys.stderr)
            return 1
        return 0

    if args.command == "update":
        owner, repo = _target(args.repo, "GUARDIANFX_UPDATE_REPO", DEFAULT_UPDATE_REPO)
        client = Updater(service.paths, GitHub(), owner, repo, Path(__file__).resolve().parent, audit=service.audit)
        try:
            if args.action == "check":
                _print(client.check())
            else:
                _print(client.apply(activate=not args.stage_only, actor="cli"))
        except (UpdateError, SigningError) as exc:
            print(f"Update failed: {exc}", file=sys.stderr)
            return 1
        return 0

    if args.command == "password":
        user = service.users.by_email(args.email)
        if not user:
            print(f"No account for {args.email}", file=sys.stderr)
            return 1
        print(f"Bootstrap password file: {service.paths.admin_password}")
        print("It is written on first start only. If it is gone, reset the account with the desktop app or delete users.json.")
        return 0

    return 2


if __name__ == "__main__":
    sys.exit(main())
