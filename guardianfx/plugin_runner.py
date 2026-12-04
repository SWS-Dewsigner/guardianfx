"""Isolated plugin worker.

Launched as ``python -I plugin_runner.py <plugin_dir> <action>`` with one JSON
request on stdin. The host enforces the manifest before this process starts;
this process only loads ``plugin.py`` from the plugin folder and calls its
``run(action, payload, permissions)`` function.
"""

from __future__ import annotations

import importlib.util
import json
import os
import sys
import traceback

MAX_REQUEST_BYTES = 1_000_000


def main() -> int:
    if len(sys.argv) != 3:
        print(json.dumps({"ok": False, "error": "runner expects <plugin_dir> <action>"}))
        return 2
    plugin_dir, action = sys.argv[1], sys.argv[2]
    raw = sys.stdin.read(MAX_REQUEST_BYTES + 1)
    if len(raw) > MAX_REQUEST_BYTES:
        print(json.dumps({"ok": False, "error": "request larger than 1 MB"}))
        return 2
    try:
        payload = json.loads(raw or "{}")
        if not isinstance(payload, dict):
            raise ValueError("request body must be a JSON object")
    except ValueError as exc:
        print(json.dumps({"ok": False, "error": f"invalid request JSON: {exc}"}))
        return 2

    try:
        permissions = json.loads(os.environ.get("GUARDIANFX_PERMISSIONS", "[]"))
    except json.JSONDecodeError:
        permissions = []

    entry = os.path.join(plugin_dir, "plugin.py")
    if not os.path.isfile(entry):
        print(json.dumps({"ok": False, "error": "plugin.py is missing from the plugin folder"}))
        return 2

    try:
        spec = importlib.util.spec_from_file_location("guardianfx_plugin_entry", entry)
        if spec is None or spec.loader is None:
            raise ImportError(f"cannot load {entry}")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        runner = getattr(module, "run", None)
        if not callable(runner):
            raise AttributeError("plugin.py must define run(action, payload, permissions)")
        result = runner(action, payload, permissions)
        print(json.dumps({"ok": True, "result": result}, ensure_ascii=False, default=str))
        return 0
    except Exception as exc:  # the host turns this into an actionable API error
        print(
            json.dumps(
                {
                    "ok": False,
                    "error": f"{type(exc).__name__}: {exc}",
                    "trace": traceback.format_exc(limit=4),
                },
                ensure_ascii=False,
            )
        )
        return 1


if __name__ == "__main__":
    sys.exit(main())
