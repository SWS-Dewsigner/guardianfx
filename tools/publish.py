"""Release publisher for GuardianFX.

This is a maintainer tool, not part of the running service. It builds the two
signed artifacts the clients verify:

* ``registry.json`` + ``registry.json.sig`` for the public plugin repository,
* ``dist/guardianfx-<version>.zip`` + ``update.json`` + ``update.json.sig`` for
  the update channel.

The private key is read from the path given on the command line and is never
copied into the repository or printed. Publish the printed files by committing
them to the public repositories.

Examples
--------
    python tools/publish.py keygen --private ../keys/guardianfx-release.pem --public guardianfx/trust/guardianfx-release.pub.pem
    python tools/publish.py registry --plugins plugins --key ../keys/guardianfx-release.pem --out dist
    python tools/publish.py update --version 1.1.0 --key ../keys/guardianfx-release.pem --out dist
"""

from __future__ import annotations

import argparse
import json
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from guardianfx.pluginrepo import bundle_digest  # noqa: E402
from guardianfx.signing import fingerprint_of_private, generate_keypair, sha256_hex, sign_bytes  # noqa: E402
from guardianfx.util import now_iso  # noqa: E402

SKIP_DIRS = {"__pycache__", ".pytest_cache"}
SKIP_SUFFIXES = {".pyc", ".pyo"}


def _files(folder: Path) -> dict[str, bytes]:
    collected: dict[str, bytes] = {}
    for path in sorted(folder.rglob("*")):
        if not path.is_file():
            continue
        relative = path.relative_to(folder)
        if any(part in SKIP_DIRS for part in relative.parts) or path.suffix in SKIP_SUFFIXES:
            continue
        collected[relative.as_posix()] = path.read_bytes()
    return collected


def publish_registry(plugins_dir: Path, key: Path, out: Path) -> dict:
    entries = []
    for folder in sorted(path for path in plugins_dir.iterdir() if path.is_dir()):
        manifest_path = folder / "manifest.json"
        if not manifest_path.is_file():
            raise SystemExit(f"{folder} has no manifest.json")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        files = _files(folder)
        if "plugin.py" not in files:
            raise SystemExit(f"{folder} has no plugin.py")
        entries.append({
            "id": manifest["id"],
            "name": manifest["name"],
            "version": manifest["version"],
            "summary": manifest["description"],
            "type": manifest["type"],
            "permissions": sorted(manifest.get("permissions", [])),
            "minCore": manifest.get("minCore", "1.1.0"),
            "path": f"plugins/{folder.name}",
            "files": sorted(files),
            "digest": bundle_digest(files),
        })
    registry = {
        "schema": 1,
        "generatedAt": now_iso(),
        "keyFingerprint": fingerprint_of_private(key),
        "plugins": entries,
    }
    data = (json.dumps(registry, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
    out.mkdir(parents=True, exist_ok=True)
    (out / "registry.json").write_bytes(data)
    (out / "registry.json.sig").write_text(sign_bytes(data, key) + "\n", encoding="ascii")
    return {"registry": str(out / "registry.json"), "signature": str(out / "registry.json.sig"),
            "plugins": len(entries), "digest": sha256_hex(data)}


def publish_update(version: str, key: Path, out: Path, notes: str) -> dict:
    """Archive the package and the built-in plugins that ship beside it.

    The archive carries ``guardianfx/`` and ``plugins/`` at its root, so an
    existing installation receives new built-in plugins as well as new code.
    User plugins live in the data folder and are never part of the archive.
    """
    package = ROOT / "guardianfx"
    if not (package / "__init__.py").is_file():
        raise SystemExit(f"{package} is not a GuardianFX package")
    out.mkdir(parents=True, exist_ok=True)
    archive = out / f"guardianfx-{version}.zip"
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as bundle:
        for tree in (package, ROOT / "plugins"):
            if not tree.is_dir():
                continue
            for path in sorted(tree.rglob("*")):
                if not path.is_file():
                    continue
                relative = path.relative_to(ROOT)
                if any(part in SKIP_DIRS for part in relative.parts) or path.suffix in SKIP_SUFFIXES:
                    continue
                bundle.write(path, relative.as_posix())
    data = archive.read_bytes()
    manifest = {
        "schema": 1,
        "version": version,
        "released": now_iso(),
        "package": f"dist/{archive.name}",
        "sha256": sha256_hex(data),
        "minCore": "1.0.0",
        "notes": notes,
    }
    manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
    (out / "update.json").write_bytes(manifest_bytes)
    (out / "update.json.sig").write_text(sign_bytes(manifest_bytes, key) + "\n", encoding="ascii")
    return {"archive": str(archive), "bytes": len(data), "sha256": manifest["sha256"],
            "manifest": str(out / "update.json"), "signature": str(out / "update.json.sig")}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="publish", description="Sign GuardianFX release artifacts")
    sub = parser.add_subparsers(dest="command", required=True)

    keygen = sub.add_parser("keygen")
    keygen.add_argument("--private", required=True)
    keygen.add_argument("--public", required=True)

    registry = sub.add_parser("registry")
    registry.add_argument("--plugins", default=str(ROOT / "plugins"))
    registry.add_argument("--key", required=True)
    registry.add_argument("--out", default=str(ROOT / "dist"))

    update = sub.add_parser("update")
    update.add_argument("--version", required=True)
    update.add_argument("--key", required=True)
    update.add_argument("--out", default=str(ROOT / "dist"))
    update.add_argument("--notes", default="")

    args = parser.parse_args(argv)
    if args.command == "keygen":
        result = generate_keypair(Path(args.private), Path(args.public))
    elif args.command == "registry":
        result = publish_registry(Path(args.plugins), Path(args.key), Path(args.out))
    else:
        result = publish_update(args.version, Path(args.key), Path(args.out), args.notes)
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
