"""Detached Ed25519 signatures for plugin bundles and update manifests.

GuardianFX does not install code it has not verified. The plugin registry and
the update manifest are published with a detached signature made by the
project's release key. Only the public half is shipped inside this package
(``trust/guardianfx-release.pub.pem``), so someone who can rewrite the GitHub
repository still cannot hand a client a bundle it will accept.

The primitives come from the OpenSSL 3 CLI, which ships with Git for Windows
and every mainstream Linux distribution. That keeps the runtime free of
third-party Python packages. The private key never leaves the machine that
signed, and is never written into the repository.

Verification is deliberately fail-closed: a missing key, an unreadable
signature, a malformed base64 blob or a missing OpenSSL binary all refuse the
install instead of falling back to "trust the download".
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

TRUST_DIR = Path(__file__).with_name("trust")
DEFAULT_PUBLIC_KEY = TRUST_DIR / "guardianfx-release.pub.pem"


class SigningError(Exception):
    """Signing or verification could not be carried out."""


def _binary() -> str:
    override = os.environ.get("GUARDIANFX_OPENSSL")
    if override:
        return override
    found = shutil.which("openssl")
    if not found:
        raise SigningError(
            "OpenSSL was not found on PATH, so GuardianFX cannot sign or verify releases. "
            "Install OpenSSL 3 (Git for Windows already includes it) or point "
            "GUARDIANFX_OPENSSL at the openssl executable."
        )
    return found


def _run(args: list[str], *, what: str) -> subprocess.CompletedProcess:
    try:
        completed = subprocess.run(
            [_binary(), *args],
            capture_output=True,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0,
        )
    except OSError as exc:
        raise SigningError(f"Could not start OpenSSL to {what}: {exc}") from exc
    return completed


def _output(args: list[str], *, what: str) -> bytes:
    completed = _run(args, what=what)
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout).decode("utf-8", "replace").strip()
        raise SigningError(f"OpenSSL could not {what}: {detail or f'exit code {completed.returncode}'}")
    return completed.stdout


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def generate_keypair(private_path: Path, public_path: Path) -> dict:
    """Create an Ed25519 signing key. Refuses to overwrite an existing key."""
    private_path = Path(private_path)
    public_path = Path(public_path)
    if private_path.exists():
        raise SigningError(f"{private_path} already exists; refusing to overwrite the release key")
    private_path.parent.mkdir(parents=True, exist_ok=True)
    public_path.parent.mkdir(parents=True, exist_ok=True)
    _output(["genpkey", "-algorithm", "ed25519", "-out", str(private_path)], what="generate a signing key")
    try:
        private_path.chmod(0o600)
    except OSError:
        pass  # Windows ACLs already restrict the file to the creating user.
    public_der = _output(["pkey", "-in", str(private_path), "-pubout"], what="derive the public key")
    public_path.write_bytes(public_der)
    return {
        "privateKey": str(private_path),
        "publicKey": str(public_path),
        "fingerprint": public_key_fingerprint(public_path),
        "algorithm": "ed25519",
    }


def public_key_fingerprint(public_key: Path) -> str:
    """Stable identifier for a public key, safe to print and pin."""
    public_key = Path(public_key)
    if not public_key.is_file():
        raise SigningError(f"Public key {public_key} does not exist")
    der = _output(["pkey", "-pubin", "-in", str(public_key), "-outform", "DER"], what="read the public key")
    return "SHA256:" + hashlib.sha256(der).hexdigest()


def fingerprint_of_private(private_key: Path) -> str:
    """Fingerprint of the public half derived from a private key.

    Lets a publisher stamp the registry with the same fingerprint clients pin
    without keeping the public key next to the private one.
    """
    private_key = Path(private_key)
    if not private_key.is_file():
        raise SigningError(f"Signing key {private_key} does not exist")
    der = _output(["pkey", "-in", str(private_key), "-pubout", "-outform", "DER"], what="derive the public key")
    return "SHA256:" + hashlib.sha256(der).hexdigest()


def sign_bytes(data: bytes, private_key: Path) -> str:
    """Return a base64 Ed25519 signature over ``data``."""
    private_key = Path(private_key)
    if not private_key.is_file():
        raise SigningError(f"Signing key {private_key} does not exist")
    with tempfile.TemporaryDirectory(prefix="gfx-sign-") as tmp:
        payload = Path(tmp) / "payload.bin"
        signature = Path(tmp) / "payload.sig"
        payload.write_bytes(data)
        _output(
            [
                "pkeyutl", "-sign", "-rawin",
                "-inkey", str(private_key),
                "-in", str(payload),
                "-out", str(signature),
            ],
            what="sign the payload",
        )
        return base64.b64encode(signature.read_bytes()).decode("ascii")


def verify_bytes(data: bytes, signature: str, public_key: Path) -> bool:
    """True only when ``signature`` is a valid signature of ``data``."""
    public_key = Path(public_key)
    if not public_key.is_file():
        raise SigningError(f"Trusted public key {public_key} is missing; refusing to verify anything")
    try:
        raw = base64.b64decode(str(signature).strip(), validate=True)
    except (binascii.Error, ValueError):
        return False
    if len(raw) != 64:
        return False
    with tempfile.TemporaryDirectory(prefix="gfx-verify-") as tmp:
        payload = Path(tmp) / "payload.bin"
        signature_file = Path(tmp) / "payload.sig"
        payload.write_bytes(data)
        signature_file.write_bytes(raw)
        completed = _run(
            [
                "pkeyutl", "-verify", "-rawin", "-pubin",
                "-inkey", str(public_key),
                "-in", str(payload),
                "-sigfile", str(signature_file),
            ],
            what="verify the payload",
        )
    # pkeyutl exits non-zero for an invalid signature; every other failure
    # (missing key, bad PEM) is reported by _run's caller as a SigningError.
    return completed.returncode == 0


def sign_file(path: Path, private_key: Path) -> str:
    return sign_bytes(Path(path).read_bytes(), private_key)


def verify_file(path: Path, signature: str, public_key: Path = DEFAULT_PUBLIC_KEY) -> bool:
    return verify_bytes(Path(path).read_bytes(), signature, public_key)


def trusted_key() -> Path:
    if not DEFAULT_PUBLIC_KEY.is_file():
        raise SigningError(
            f"The bundled release key {DEFAULT_PUBLIC_KEY} is missing. Reinstall GuardianFX from a "
            "release you trust; verification cannot proceed without it."
        )
    return DEFAULT_PUBLIC_KEY
