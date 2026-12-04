"""Listening port inventory.

Parses ``netstat -ano`` for TCP listeners and maps each PID to a process name
with ``tasklist``. Both are Windows system tools; no socket is opened and no
traffic is generated. Anything the parser cannot understand is counted and
reported instead of silently dropped.
"""

import csv
import io
import subprocess

CREATE_NO_WINDOW = 0x08000000


def _run(args):
    completed = subprocess.run(
        args, capture_output=True, text=True, encoding="utf-8", errors="replace",
        timeout=20, creationflags=CREATE_NO_WINDOW,
    )
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout).strip()[:300]
        raise RuntimeError(f"{args[0]} failed with exit code {completed.returncode}: {detail}")
    return completed.stdout


def _process_names():
    names = {}
    for row in csv.reader(io.StringIO(_run(["tasklist", "/FO", "CSV", "/NH"]))):
        if len(row) >= 2:
            try:
                names[int(row[1])] = row[0]
            except ValueError:
                continue
    return names


def run(action, payload, permissions):
    if action != "list":
        raise ValueError(f"unsupported action '{action}'")
    if "system.inventory" not in permissions:
        raise PermissionError("system.inventory was not granted to this plugin")

    names = _process_names()
    listed = []
    skipped = 0
    for line in _run(["netstat", "-ano", "-p", "TCP"]).splitlines():
        parts = line.split()
        if len(parts) < 5 or parts[0] != "TCP" or parts[3].upper() != "LISTENING":
            continue
        local, pid_text = parts[1], parts[4]
        try:
            pid = int(pid_text)
            address, port_text = local.rsplit(":", 1)
            port = int(port_text)
        except ValueError:
            skipped += 1
            continue
        listed.append({
            "address": address.strip("[]"),
            "port": port,
            "pid": pid,
            "process": names.get(pid, "unknown (elevation may be required)"),
        })

    listed.sort(key=lambda row: (row["port"], row["address"]))
    exposed = [row for row in listed if row["address"] not in ("127.0.0.1", "::1")]
    return {
        "listening": listed,
        "count": len(listed),
        "exposedBeyondLoopback": len(exposed),
        "unparsedLines": skipped,
    }
