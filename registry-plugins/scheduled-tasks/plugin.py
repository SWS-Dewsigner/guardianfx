"""Scheduled task inventory.

Runs ``schtasks /query /fo CSV /v`` (a read-only query), parses the CSV and
returns the tasks with their state, next run time and the command they execute.

Non-Microsoft tasks are counted separately because a persistence entry hiding
in the task scheduler usually is not signed by Microsoft. Nothing is created,
run, changed or deleted.
"""

import csv
import io
import subprocess

CREATE_NO_WINDOW = 0x08000000


def _query():
    completed = subprocess.run(
        ["schtasks", "/query", "/fo", "CSV", "/v"],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
        timeout=50, creationflags=CREATE_NO_WINDOW,
    )
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout).strip()[:300]
        raise RuntimeError(f"schtasks failed with exit code {completed.returncode}: {detail}")
    return completed.stdout


def run(action, payload, permissions):
    if action != "list":
        raise ValueError(f"unsupported action '{action}'")
    if "system.inventory" not in permissions:
        raise PermissionError("system.inventory was not granted to this plugin")

    rows = list(csv.reader(io.StringIO(_query())))
    if not rows:
        raise RuntimeError("schtasks returned no rows")

    header = [column.strip() for column in rows[0]]
    def index_of(*candidates):
        for candidate in candidates:
            if candidate in header:
                return header.index(candidate)
        return None

    name_at = index_of("TaskName")
    status_at = index_of("Status")
    next_at = index_of("Next Run Time", "Next RunTime")
    command_at = index_of("Task To Run")
    author_at = index_of("Author")
    folder_at = index_of("TaskPath")
    if name_at is None or command_at is None:
        raise RuntimeError(f"schtasks output did not contain the expected columns: {', '.join(header[:8])}")

    tasks = []
    for row in rows[1:]:
        if len(row) <= max(name_at, command_at):
            continue
        author = row[author_at] if author_at is not None and len(row) > author_at else ""
        tasks.append({
            "name": row[name_at],
            "path": row[folder_at] if folder_at is not None and len(row) > folder_at else "",
            "status": row[status_at] if status_at is not None and len(row) > status_at else "",
            "nextRun": row[next_at] if next_at is not None and len(row) > next_at else "",
            "command": row[command_at],
            "author": author,
            "microsoft": "microsoft" in author.lower(),
        })

    third_party = [task for task in tasks if not task["microsoft"]]
    ready = [task for task in tasks if task["status"].lower() == "ready"]
    return {
        "tasks": tasks,
        "count": len(tasks),
        "thirdParty": len(third_party),
        "ready": len(ready),
        "nonMicrosoftTasks": third_party[:50],
        "changed": False,
    }
