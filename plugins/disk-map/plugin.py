"""Disk map plugin.

Measures one folder the caller names and reports its biggest sub-folders and
biggest files. It is a measurement, not a cleanup: nothing is opened for
writing, nothing is deleted, and the walk is bounded so a huge tree cannot run
past the action timeout.

Every number in the result comes from ``os.scandir`` and ``stat``; the
``truncated`` flag says when the bound was hit so the caller can tell a partial
measurement from a complete one.
"""

import os

MAX_ENTRIES = 200_000
MAX_DEPTH = 6


def _human(value):
    size = float(value)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024 or unit == "TB":
            return f"{int(size)} B" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} TB"


def run(action, payload, permissions):
    if action != "measure":
        raise ValueError(f"unsupported action '{action}'")
    if "filesystem.read" not in permissions:
        raise PermissionError("filesystem.read was not granted to this plugin")

    root = payload.get("path") or os.path.expanduser("~")
    root = os.path.abspath(root)
    if not os.path.isdir(root):
        raise NotADirectoryError(f"{root} is not a folder")

    folders = {}
    files = []
    scanned = 0
    unreadable = 0
    truncated = False

    for base, dirs, names in os.walk(root, followlinks=False):
        depth = os.path.relpath(base, root).count(os.sep)
        if depth >= MAX_DEPTH:
            dirs[:] = []
        for name in names:
            path = os.path.join(base, name)
            try:
                stat = os.stat(path)
            except OSError:
                unreadable += 1
                continue
            scanned += 1
            if scanned > MAX_ENTRIES:
                truncated = True
                break
            relative = os.path.relpath(path, root)
            top = relative.split(os.sep, 1)[0]
            key = top if os.sep in relative else "(files in this folder)"
            folders[key] = folders.get(key, 0) + stat.st_size
            files.append((stat.st_size, relative))
        if truncated:
            break

    files.sort(reverse=True)
    ranked = sorted(folders.items(), key=lambda item: item[1], reverse=True)[:15]
    total = sum(folders.values())
    return {
        "root": root,
        "bytes": total,
        "human": _human(total),
        "filesScanned": scanned,
        "unreadable": unreadable,
        "truncated": truncated,
        "folders": [{"name": name, "bytes": size, "human": _human(size)} for name, size in ranked],
        "largestFiles": [{"path": path, "bytes": size, "human": _human(size)} for size, path in files[:10]],
        "deleted": 0,
    }
