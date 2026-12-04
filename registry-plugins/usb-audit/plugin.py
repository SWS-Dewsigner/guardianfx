"""USB history plugin.

Two independent readings, both read-only:

* ``HKLM\\SYSTEM\\CurrentControlSet\\Enum\\USBSTOR`` — every USB storage device
  Windows has recorded, with its friendly name and serial.
* ``GetDriveTypeW`` — which drives are removable right now.

The registry keeps history after a device is unplugged, so ``attachedNow`` is
the field that answers "is it plugged in", not the registry list.
"""

import ctypes
import os

try:
    import winreg
except ImportError:  # pragma: no cover - the plugin is Windows-only
    winreg = None

USBSTOR = r"SYSTEM\CurrentControlSet\Enum\USBSTOR"
DRIVE_REMOVABLE = 2


def _recorded():
    if winreg is None:
        raise RuntimeError("usb-audit reads the Windows registry and only runs on Windows")
    devices = []
    try:
        root = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, USBSTOR, 0, winreg.KEY_READ)
    except FileNotFoundError:
        return devices
    with root:
        index = 0
        while True:
            try:
                model = winreg.EnumKey(root, index)
            except OSError:
                break
            index += 1
            try:
                model_key = winreg.OpenKey(root, model, 0, winreg.KEY_READ)
            except OSError:
                continue
            with model_key:
                serial_index = 0
                while True:
                    try:
                        serial = winreg.EnumKey(model_key, serial_index)
                    except OSError:
                        break
                    serial_index += 1
                    try:
                        with winreg.OpenKey(model_key, serial, 0, winreg.KEY_READ) as instance:
                            friendly = winreg.QueryValueEx(instance, "FriendlyName")[0]
                    except OSError:
                        friendly = model.replace("&", " ").split()[1:] or model
                    devices.append({
                        "model": model.replace("_", " "),
                        "friendlyName": friendly if isinstance(friendly, str) else model,
                        "serial": serial,
                    })
    devices.sort(key=lambda row: (row["model"].lower(), row["serial"]))
    return devices


def _removable_now():
    kernel32 = ctypes.windll.kernel32
    rows = []
    for letter in "ABCDEFGHIJKLMNOPQRSTUVWXYZ":
        drive = f"{letter}:\\"
        if not os.path.exists(drive):
            continue
        if kernel32.GetDriveTypeW(ctypes.c_wchar_p(drive)) == DRIVE_REMOVABLE:
            try:
                usage_free = ctypes.c_ulonglong()
                total = ctypes.c_ulonglong()
                kernel32.GetDiskFreeSpaceExW(
                    ctypes.c_wchar_p(drive),
                    ctypes.byref(usage_free), ctypes.byref(total), None,
                )
                rows.append({"drive": drive, "totalBytes": int(total.value), "freeBytes": int(usage_free.value)})
            except OSError:
                rows.append({"drive": drive, "totalBytes": None, "freeBytes": None})
    return rows


def run(action, payload, permissions):
    if action != "list":
        raise ValueError(f"unsupported action '{action}'")
    if "system.inventory" not in permissions:
        raise PermissionError("system.inventory was not granted to this plugin")

    recorded = _recorded()
    attached = _removable_now()
    return {
        "recordedDevices": len(recorded),
        "attachedRemovableDrives": len(attached),
        "devices": recorded,
        "attached": attached,
        "note": "The registry list is history, not current state; 'attached' is what is mounted now.",
    }
