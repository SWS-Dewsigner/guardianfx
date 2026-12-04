"""Privacy audit plugin.

Reads four documented Windows privacy switches and reports their stored values:

* the telemetry policy ``AllowTelemetry`` (0 disabled .. 3 full)
* the advertising ID switch under the current user
* activity history upload under the current user
* the diagnostic data opt-in key

A missing value is reported as ``not set`` rather than guessed, and nothing is
written. The plugin does not claim the machine is private; it reports what the
registry currently says.
"""

try:
    import winreg
except ImportError:  # pragma: no cover - the plugin is Windows-only
    winreg = None

CHECKS = [
    {
        "id": "telemetry-policy",
        "name": "Diagnostic data policy",
        "hive": "HKLM",
        "key": r"SOFTWARE\Policies\Microsoft\Windows\DataCollection",
        "value": "AllowTelemetry",
        "meaning": {0: "disabled", 1: "required only", 2: "optional", 3: "full"},
    },
    {
        "id": "advertising-id",
        "name": "Advertising ID",
        "hive": "HKCU",
        "key": r"Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo",
        "value": "Enabled",
        "meaning": {0: "off", 1: "on"},
    },
    {
        "id": "activity-upload",
        "name": "Activity history upload",
        "hive": "HKCU",
        "key": r"Software\Microsoft\Windows\CurrentVersion\Privacy",
        "value": "PublishUserActivities",
        "meaning": {0: "off", 1: "on"},
    },
    {
        "id": "feedback-frequency",
        "name": "Feedback requests",
        "hive": "HKCU",
        "key": r"Software\Microsoft\Siuf\Rules",
        "value": "NumberOfSIUFInPeriod",
        "meaning": {},
    },
]


def _read(hive, key, value):
    if winreg is None:
        raise RuntimeError("privacy-audit reads the Windows registry and only runs on Windows")
    root = getattr(winreg, "HKEY_CURRENT_USER" if hive == "HKCU" else "HKEY_LOCAL_MACHINE")
    try:
        with winreg.OpenKey(root, key, 0, winreg.KEY_READ) as handle:
            data, kind = winreg.QueryValueEx(handle, value)
            return data, kind
    except FileNotFoundError:
        return None, None
    except OSError as exc:
        raise PermissionError(f"could not read {hive}\\{key}\\{value}: {exc}") from exc


def run(action, payload, permissions):
    if action != "check":
        raise ValueError(f"unsupported action '{action}'")
    if "system.inventory" not in permissions:
        raise PermissionError("system.inventory was not granted to this plugin")

    rows = []
    for check in CHECKS:
        value, _kind = _read(check["hive"], check["key"], check["value"])
        rows.append({
            "id": check["id"],
            "name": check["name"],
            "location": f"{check['hive']}\\{check['key']}",
            "valueName": check["value"],
            "value": value,
            "state": check["meaning"].get(value, "set" if value is not None else "not set"),
        })

    configured = sum(1 for row in rows if row["value"] is not None)
    return {
        "checks": rows,
        "checked": len(rows),
        "configured": configured,
        "changed": False,
        "note": "Values are read as stored; a missing value means Windows is using its default.",
    }
