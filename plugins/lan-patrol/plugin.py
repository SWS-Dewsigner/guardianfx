"""LAN Patrol digest plugin.

Pure calculation over the scan payload; it opens no sockets and reads no files.
"""

ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def run(action, payload, permissions):
    if action != "digest":
        raise ValueError(f"unsupported action '{action}'")
    devices = payload.get("devices") or []
    findings = payload.get("findings") or []
    if not isinstance(devices, list) or not isinstance(findings, list):
        raise ValueError("devices and findings must be lists")

    ranked = sorted(
        findings,
        key=lambda item: (ORDER.get(str(item.get("severity", "info")).lower(), 5), str(item.get("ip", ""))),
    )
    surface = sorted(
        (
            {
                "ip": device.get("ip"),
                "name": device.get("name"),
                "openPorts": device.get("openPortCount", 0),
                "riskScore": device.get("riskScore", 0),
            }
            for device in devices
        ),
        key=lambda row: (-int(row["riskScore"]), -int(row["openPorts"])),
    )
    return {
        "deviceCount": len(devices),
        "findingCount": len(findings),
        "topFindings": ranked[:10],
        "exposure": surface[:10],
        "quietDevices": [row["ip"] for row in surface if row["openPorts"] == 0],
    }
