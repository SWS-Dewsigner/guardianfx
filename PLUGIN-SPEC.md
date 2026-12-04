# GuardianFX plugin specification

## Folder

```
plugins/<id>/
  manifest.json
  plugin.py
```

A plugin folder must be self-contained: imports resolve to the standard library
or to files you load relative to `__file__`. The worker is started isolated
(`python -I`), so the folder is not added to `sys.path` and `plugin.py` must not
rely on bare sibling imports.

## Manifest

```json
{
  "id": "temp-audit",
  "name": "Temp File Audit",
  "version": "1.0.0",
  "description": "Measures the temp folder. Reports only; deletes nothing.",
  "type": "cleaner",
  "platform": "any",
  "entry": "plugin.py",
  "permissions": ["filesystem.read"],
  "dependencies": [],
  "actions": {
    "measure": { "permissions": ["filesystem.read"], "timeout": 45 }
  }
}
```

Validation is strict, because a manifest that loads but cannot work is worse
than one that is refused:

| Field | Rule |
|---|---|
| `id` | starts with a letter; letters, digits, `.`, `-`, `_`; 2–64 chars |
| `version` | `major.minor.patch` |
| `type` | one of `lan_patrol`, `malware`, `cleaner`, `optimizer`, `storage`, `network_scanner`, `privacy`, `cloud_sync`, `ui_theme`, `device_management`, `threat_intel` |
| `entry` | a file name inside the plugin folder that exists |
| `permissions` | only the documented ids below |
| `actions` | at least one, lower_snake_case, each with a `timeout` in 1–600 s |
| action `permissions` | must be a subset of the manifest's declared permissions |

## Permissions

| Id | Meaning |
|---|---|
| `network.scan` | open TCP connections to hosts on the local network |
| `filesystem.read` | read files the user selected |
| `system.inventory` | read installed software and hardware |
| `ai.infer` | send a prompt to the local Ollama model |
| `ui.notify` | ask the host to show a notification |
| `vault.read` | read stored device credentials |

The documented permissions are the whole set. An unknown id is refused with the
list, so a typo cannot silently grant nothing while the UI claims a capability.

## Code contract

```python
def run(action: str, payload: dict, permissions: list[str]) -> dict:
    ...
```

- `action` is the manifest action the host authorised.
- `payload` is the request's JSON object (possibly `{}`).
- `permissions` is the union the host granted this invocation.
- The return value must be JSON-serialisable. It is wrapped as
  `{"ok": true, "result": ...}` on stdout.
- A raised exception is returned to the caller as an actionable `PluginError`
  containing the exception type and message; it is not a crash.

## Isolation and limits

- Separate interpreter, `-I` (no user site, no environment inheritance beyond
  `PATH`, `SYSTEMROOT`, `GUARDIANFX_PERMISSIONS`, `PYTHONIOENCODING`).
- Working directory is the plugin folder.
- Hard timeout per action; the process is killed at the limit.
- Request body capped at 1 MB, response capped at 1 MB.
- Every invocation is a new process, so editing `plugin.py` takes effect on the
  next call — that is what "hot reload" means here. `POST /api/plugins/reload`
  re-reads manifests.
- New user plugins start **disabled**. Enabling one is audited.

## Discovery order

1. `guardian-core/plugins/` — built in, enabled by default.
2. `%LOCALAPPDATA%\EchoCraft\GuardianFX\plugins\` — user plugins; a user plugin
   wins over a built-in with the same id.
3. `plugins.state.json` — the enabled map, so a plugin switched off stays off.

A manifest that fails validation appears in `GET /api/plugins` under `errors`
with its folder and reason, rather than being silently skipped.

## Worked examples in this repository

Built in (`plugins/`, enabled by default):

- `plugins/lan-patrol` — pure digest of scan results, no permissions.
- `plugins/finding-triage` — groups findings by rule code, no permissions.
- `plugins/temp-audit` — walks a folder the caller supplies, measures sizes,
  reports the largest files, and returns `deleted: 0`.
- `plugins/startup-audit` — Run keys and Startup folders, read-only.
- `plugins/disk-map` — bounded folder measurement with a file cap.
- `plugins/privacy-audit` — four Windows privacy switches, read-only.
- `plugins/listening-ports` — `netstat` plus `tasklist` attribution.
- `plugins/malware-hygiene` — SHA-256 and name heuristics, labelled `heuristic`
  because it is not an antivirus.
- `plugins/device-profile` — OS build, CPU, memory and fixed disks.

Registry-only (`registry-plugins/`, installed from the signed registry):

- `registry-plugins/usb-audit` — recorded USB storage devices and the removable
  drives mounted now.
- `registry-plugins/scheduled-tasks` — scheduled tasks with state, author and
  command, flagging the ones not authored by Microsoft.

A registry install lands in the user plugin folder and is enabled when the
caller accepted the permission list; see `docs/DISTRIBUTION.md`.
