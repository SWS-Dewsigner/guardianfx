"""Device profile plugin.

Reads the machine's own description: Windows version and build from the
registry, processor name and architecture from the platform module, physical
memory from ``GlobalMemoryStatusEx`` through ctypes, and fixed disks from
``os.listdrives`` with ``shutil.disk_usage``.

Every field is read at call time. A field the OS does not expose is returned as
``null`` with the reason in ``unavailable`` rather than filled with a guess.
"""

import ctypes
import os
import platform
import shutil

try:
    import winreg
except ImportError:  # pragma: no cover - the plugin is Windows-only
    winreg = None


class _MemoryStatus(ctypes.Structure):
    _fields_ = [
        ("dwLength", ctypes.c_ulong),
        ("dwMemoryLoad", ctypes.c_ulong),
        ("ullTotalPhys", ctypes.c_ulonglong),
        ("ullAvailPhys", ctypes.c_ulonglong),
        ("ullTotalPageFile", ctypes.c_ulonglong),
        ("ullAvailPageFile", ctypes.c_ulonglong),
        ("ullTotalVirtual", ctypes.c_ulonglong),
        ("ullAvailVirtual", ctypes.c_ulonglong),
        ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
    ]


def _registry_value(hive, key, name):
    if winreg is None:
        return None
    try:
        with winreg.OpenKey(hive, key, 0, winreg.KEY_READ) as handle:
            return winreg.QueryValueEx(handle, name)[0]
    except OSError:
        return None


def _memory():
    status = _MemoryStatus()
    status.dwLength = ctypes.sizeof(_MemoryStatus)
    if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
        raise OSError("GlobalMemoryStatusEx failed")
    return {
        "totalBytes": int(status.ullTotalPhys),
        "availableBytes": int(status.ullAvailPhys),
        "loadPercent": int(status.dwMemoryLoad),
    }


def _disks():
    rows = []
    for drive in os.listdrives():  # Python 3.12+
        try:
            usage = shutil.disk_usage(drive)
        except OSError:
            continue
        rows.append({
            "drive": drive,
            "totalBytes": usage.total,
            "freeBytes": usage.free,
            "usedPercent": round((usage.used / usage.total) * 100, 1) if usage.total else None,
        })
    return rows


def run(action, payload, permissions):
    if action != "describe":
        raise ValueError(f"unsupported action '{action}'")
    if "system.inventory" not in permissions:
        raise PermissionError("system.inventory was not granted to this plugin")
    if os.name != "nt":
        raise RuntimeError("device-profile uses Windows APIs and only runs on Windows")

    unavailable = []
    product = _registry_value(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "ProductName")
    display = _registry_value(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "DisplayVersion")
    build = _registry_value(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "CurrentBuildNumber")
    if product is None:
        unavailable.append("Windows product name")

    try:
        memory = _memory()
    except OSError:
        memory = None
        unavailable.append("physical memory")

    disks = _disks()
    if not disks:
        unavailable.append("fixed disks")

    return {
        "hostname": platform.node(),
        "os": {
            "product": product,
            "displayVersion": display,
            "build": build,
            "machine": platform.machine(),
            "platform": platform.platform(),
        },
        "processor": platform.processor() or None,
        "pythonVersion": platform.python_version(),
        "memory": memory,
        "disks": disks,
        "unavailable": unavailable,
    }
