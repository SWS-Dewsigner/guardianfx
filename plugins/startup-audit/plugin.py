"""Startup audit plugin.

Reads the four places Windows starts programs from, without changing any of
them:

* ``HKCU\\...\\Run`` and ``HKLM\\...\\Run`` for the current machine
* the per-user and all-users Startup folders

The result is evidence for the user to judge. Nothing is disabled, deleted or
moved; that would need a write capability this plugin does not declare.
"""

import os

try:
    import winreg
except ImportError:  # pragma: no cover - the plugin is Windows-only
    winreg = None

RUN_PATHS = [
    ("current user", "HKCU", r"Software\Microsoft\Windows\CurrentVersion\Run"),
    ("all users", "HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
    ("all users (32-bit)", "HKLM", r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
]


def _hive(name):
    return getattr(winreg, "HKEY_CURRENT_USER" if name == "HKCU" else "HKEY_LOCAL_MACHINE")


def _run_entries():
    entries = []
    for label, hive, path in RUN_PATHS:
        try:
            key = winreg.OpenKey(_hive(hive), path, 0, winreg.KEY_READ)
        except OSError:
            continue
        with key:
            index = 0
            while True:
                try:
                    name, value, kind = winreg.EnumValue(key, index)
                except OSError:
                    break
                entries.append({
                    "source": label,
                    "key": f"{hive}\\{path}",
                    "name": name,
                    "command": str(value),
                    "type": {1: "string", 2: "expand-string", 4: "dword", 7: "multi-string"}.get(kind, str(kind)),
                })
                index += 1
    return entries


def _startup_folders():
    folders = []
    candidates = []
    appdata = os.environ.get("APPDATA")
    programdata = os.environ.get("ProgramData")
    if appdata:
        candidates.append(("current user", os.path.join(appdata, r"Microsoft\Windows\Start Menu\Programs\Startup")))
    if programdata:
        candidates.append(("all users", os.path.join(programdata, r"Microsoft\Windows\Start Menu\Programs\Startup")))
    for label, path in candidates:
        if not os.path.isdir(path):
            continue
        for name in sorted(os.listdir(path)):
            full = os.path.join(path, name)
            try:
                size = os.path.getsize(full)
            except OSError:
                size = None
            folders.append({"source": label, "folder": path, "name": name, "bytes": size})
    return folders


def run(action, payload, permissions):
    if action != "list":
        raise ValueError(f"unsupported action '{action}'")
    if "system.inventory" not in permissions:
        raise PermissionError("system.inventory was not granted to this plugin")
    if winreg is None:
        raise RuntimeError("startup-audit reads the Windows registry and only runs on Windows")

    entries = _run_entries()
    folders = _startup_folders()
    entries.sort(key=lambda row: (row["source"], row["name"].lower()))
    return {
        "runKeyCount": len(entries),
        "startupFileCount": len(folders),
        "runKeys": entries,
        "startupFolders": folders,
        "changed": False,
    }
