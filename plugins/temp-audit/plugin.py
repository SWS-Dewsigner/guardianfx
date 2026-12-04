"""Temp folder audit.

Reads the folder the host passes in (defaulting to the OS temp folder), walks it
with a bounded depth and reports the largest files. It deletes nothing: cleanup
is a separate, explicit user action in the desktop app.
"""

import os
import tempfile


def _human(value):
    size = float(value)
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            return f"{size:.1f} {unit}" if unit != "B" else f"{int(size)} B"
        size /= 1024
    return f"{size:.1f} GB"


def run(action, payload, permissions):
    if action != "measure":
        raise ValueError(f"unsupported action '{action}'")
    if "filesystem.read" not in permissions:
        raise PermissionError("filesystem.read was not granted to this plugin")
    root = payload.get("path") or tempfile.gettempdir()
    root = os.path.abspath(root)
    if not os.path.isdir(root):
        raise NotADirectoryError(f"{root} is not a folder")

    total = 0
    count = 0
    errors = 0
    largest = []
    for base, _dirs, files in os.walk(root):
        if os.path.relpath(base, root).count(os.sep) > 3:
            continue
        for name in files:
            path = os.path.join(base, name)
            try:
                size = os.path.getsize(path)
            except OSError:
                errors += 1
                continue
            total += size
            count += 1
            largest.append((size, path))
    largest.sort(reverse=True)
    return {
        "root": root,
        "files": count,
        "bytes": total,
        "human": _human(total),
        "unreadable": errors,
        "largest": [{"bytes": size, "human": _human(size), "path": path} for size, path in largest[:10]],
        "deleted": 0,
    }
