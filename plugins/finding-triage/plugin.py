"""Finding triage plugin.

Groups findings by their rule code so one root cause on five devices is one
row with five devices, not five rows. No model, no network, no file access.
"""

ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def run(action, payload, permissions):
    if action != "group":
        raise ValueError(f"unsupported action '{action}'")
    findings = payload.get("findings")
    if not isinstance(findings, list):
        raise ValueError("findings must be a list")

    groups = {}
    for finding in findings:
        code = finding.get("code") or "UNKNOWN"
        entry = groups.setdefault(
            code,
            {
                "code": code,
                "severity": finding.get("severity", "info"),
                "title": finding.get("title", code),
                "hosts": [],
                "count": 0,
                "recommendation": finding.get("recommendation"),
            },
        )
        entry["count"] += 1
        if finding.get("ip") and finding["ip"] not in entry["hosts"]:
            entry["hosts"].append(finding["ip"])
        if ORDER.get(str(finding.get("severity", "info")), 9) < ORDER.get(str(entry["severity"]), 9):
            entry["severity"] = finding.get("severity")

    rows = sorted(groups.values(), key=lambda g: (ORDER.get(str(g["severity"]), 9), -g["count"], g["code"]))
    return {"groupCount": len(rows), "groups": rows}
