"""Storage and audit primitives.

Everything GuardianFX persists is a JSON document written atomically, plus one
append-only audit journal whose records are hash-chained so a tampered or
truncated journal is detectable rather than silently trusted.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

GENESIS = "0" * 64


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def now_iso() -> str:
    return utc_now().isoformat(timespec="seconds")


def human_bytes(value: int | float) -> str:
    """Render a byte count the way the UI shows it."""
    n = float(value)
    if n < 1024:
        return f"{int(n)} B"
    for unit in ("KB", "MB", "GB", "TB"):
        n /= 1024.0
        if n < 1024 or unit == "TB":
            return f"{n:.1f} {unit}"
    return f"{n:.1f} TB"


def data_home() -> Path:
    """Return the writable GuardianFX data directory.

    ``GUARDIANFX_HOME`` overrides it, which is what the tests and the portable
    build use. On Windows the default is ``%LOCALAPPDATA%\\EchoCraft\\GuardianFX``.
    """
    override = os.environ.get("GUARDIANFX_HOME")
    if override:
        return Path(override).expanduser().resolve()
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / "EchoCraft" / "GuardianFX"
    return Path.home() / ".local" / "share" / "echocraft" / "guardianfx"


class Paths:
    """All files GuardianFX owns, rooted at one directory."""

    def __init__(self, home: Path | None = None) -> None:
        self.home = Path(home) if home else data_home()
        self.state = self.home / "state.json"
        self.users = self.home / "users.json"
        self.audit = self.home / "audit.jsonl"
        self.workforce = self.home / "workforce.json"
        self.devices = self.home / "devices.json"
        self.last_scan = self.home / "last_scan.json"
        self.threat_cache = self.home / "threats.json"
        self.oui_cache = self.home / "oui.csv"
        self.admin_password = self.home / "admin-password.txt"
        self.logs = self.home / "logs"
        self.plugins_user = self.home / "plugins"
        self.sync = self.home / "sync"
        self.updates = self.home / "updates"

    def ensure(self) -> "Paths":
        self.home.mkdir(parents=True, exist_ok=True)
        self.logs.mkdir(parents=True, exist_ok=True)
        self.plugins_user.mkdir(parents=True, exist_ok=True)
        self.sync.mkdir(parents=True, exist_ok=True)
        self.updates.mkdir(parents=True, exist_ok=True)
        return self


def atomic_write_json(path: Path, data: Any) -> None:
    """Write JSON so a crash mid-write cannot leave a half document."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".tmp-", suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2, ensure_ascii=False, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def read_json(path: Path, default: Any) -> Any:
    try:
        with Path(path).open("r", encoding="utf-8") as handle:
            return json.load(handle)
    except FileNotFoundError:
        return default
    except json.JSONDecodeError as exc:
        raise ValueError(f"{path} is not valid JSON ({exc}); delete it or restore it from a backup") from exc


class AuditChain:
    """Append-only journal where each record hashes the one before it."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.touch(exist_ok=True)
        self._lock = threading.Lock()

    def _read(self) -> list[dict]:
        rows: list[dict] = []
        with self.path.open("r", encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    rows.append(json.loads(line))
                except json.JSONDecodeError:
                    rows.append({"corrupt": line})
        return rows

    @staticmethod
    def _digest(record: dict) -> str:
        body = "|".join(
            [
                str(record["seq"]),
                record["prev"],
                record["at"],
                record["actor"],
                record["kind"],
                record["subject"],
                json.dumps(record["details"], sort_keys=True, ensure_ascii=False),
            ]
        )
        return hashlib.sha256(body.encode("utf-8")).hexdigest()

    def append(self, kind: str, subject: str, details: dict | None = None, actor: str = "system") -> dict:
        with self._lock:
            rows = self._read()
            previous = rows[-1] if rows else None
            prev_hash = previous.get("hash", GENESIS) if isinstance(previous, dict) else GENESIS
            record = {
                "seq": len(rows) + 1,
                "at": now_iso(),
                "actor": actor,
                "kind": kind,
                "subject": subject,
                "details": details or {},
                "prev": prev_hash,
            }
            record["hash"] = self._digest(record)
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
                handle.flush()
                os.fsync(handle.fileno())
            return record

    def tail(self, limit: int = 100) -> list[dict]:
        rows = self._read()
        return rows[-limit:][::-1]

    def verify(self) -> dict:
        """Recompute every link. Never repairs: a broken chain stays broken."""
        rows = self._read()
        expected_prev = GENESIS
        for index, row in enumerate(rows, start=1):
            if not isinstance(row, dict) or "hash" not in row:
                return {"ok": False, "checked": index - 1, "broken_at": index, "reason": "record is not valid JSON"}
            if row.get("seq") != index:
                return {"ok": False, "checked": index - 1, "broken_at": index, "reason": f"sequence {row.get('seq')} at position {index}"}
            if row.get("prev") != expected_prev:
                return {"ok": False, "checked": index - 1, "broken_at": index, "reason": "previous-hash link does not match"}
            if self._digest(row) != row.get("hash"):
                return {"ok": False, "checked": index - 1, "broken_at": index, "reason": "record content does not match its hash"}
            expected_prev = row["hash"]
        return {"ok": True, "checked": len(rows), "broken_at": None, "reason": "intact"}


def clamp(value: int, low: int, high: int) -> int:
    return max(low, min(high, value))
