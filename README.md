# EchoCraft GuardianFX — core intelligence service

The shared engine behind the GuardianFX ecosystem: LAN Patrol, the AI workforce
GuardianFX schedules work onto, the plugin host, and the secured local API the
desktop and mobile clients call.

Python 3.11+ and the standard library only. No pip install, no Node runtime, no
hosted service, no account, no subscription. Everything it measures is measured
on the machine it runs on.

```
guardian-core/
  guardianfx/
    server.py        HTTP service, users, JWT, roles, rate limits, request log
    plugins.py       manifest validation, discovery, isolated worker invocation
    plugin_runner.py the worker process a plugin action actually runs in
    workforce.py     model catalogue, consent, Ollama inventory/pull, routing
    lan.py           discovery, port/banner probes, risk rules
    oui.py           MAC vendor table (curated seed + IEEE registry sync)
    threatintel.py   CISA KEV cache, search and product leads
    security.py      scrypt, HS256 tokens, roles, sliding-window limiter
    util.py          atomic JSON, hash-chained audit journal
    github.py        GitHub REST client for sync, registry and updates
    signing.py       Ed25519 detached signatures via the OpenSSL CLI
    cloudsync.py     snapshots to a private GitHub repository
    pluginrepo.py    signed remote plugin registry (verify, install, remove)
    updater.py       signed auto-update with import test and rollback
    cli.py           serve / scan / workforce / threats / oui / plugins / cloud / registry / update
    ui/              the Aero web client served by the same process
  plugins/           nine built-in plugins (LAN, cleaner, triage, startup, disk,
                     privacy, ports, executable hygiene, device profile)
  registry-plugins/  plugins published only through the signed registry
  tests/             147 unit and integration tests
  tools/publish.py   maintainer tool that signs the registry and the release
  dist/              signed release archive and update manifest
```

## Run it

```bash
cd "EchoCraft FX Aero/Apps/EchoCraft GuardFX/guardian-core"
python -m guardianfx serve            # http://127.0.0.1:7900
```

First start prints the administrator password once and writes it to
`%LOCALAPPDATA%\EchoCraft\GuardianFX\admin-password.txt`. Data lives in that
folder; `--home` or `GUARDIANFX_HOME` moves it (the tests use a temp folder).

```bash
python -m guardianfx scan                      # one LAN Patrol scan, JSON on stdout
python -m guardianfx workforce status           # consent + installed models + routing
python -m guardianfx workforce consent          # record the download permission
python -m guardianfx workforce install guardian-core
python -m guardianfx oui sync                   # full IEEE OUI registry
python -m guardianfx threats sync               # CISA KEV catalogue
python -m guardianfx plugins list
python -m guardianfx plugins run temp-audit --action measure
```

Tests:

```bash
python -m unittest discover -s tests -t . -v
```

## What it does

### LAN Patrol
Discovers hosts on every active IPv4 subnet by bounded TCP connect against
common service ports, seeded from the ARP cache. No administrator rights, no
raw sockets, no packets outside the local subnet. Then, per host: reverse DNS,
MAC vendor, 34 service ports with real banners (`Server:`, `SSH-2.0-`, HTTP
status), and evidence-based findings — Telnet, TR-069, FTP, SMB, RDP, VNC,
plain-HTTP router admin, UPnP, RTSP cameras, raw printer ports, unknown vendors,
randomised MACs. Every finding quotes the port and address that fired it.

The risk score sums severity weights and never falls below the worst single
finding, so one critical exposure makes the device critical.

### The AI workforce
`guardianfx/workforce.py` is a catalogue of free, open-weight models served by
Ollama, each with its licence, approximate download size, and the tasks it
covers. GuardianFX is the orchestrator:

| Task | Default worker |
|---|---|
| Identify a device | `qwen3:8b` (Apache-2.0) |
| Triage findings | `deepseek-r1:8b` (MIT) |
| Plan remediation | `qwen3:8b` |
| Write the report | `qwen3:8b` |
| Author a rule | `qwen2.5-coder:7b` (Apache-2.0) |
| Group similar findings | `nomic-embed-text` (Apache-2.0) |

Downloads require a recorded consent (`POST /api/workforce/consent`) and report
the bytes Ollama actually moves. If no model is installed, Ollama is down, or
the answer is empty, the task returns a deterministic analysis marked
`estimated: true` with the reason — never fabricated model output. An operator
can pin a model to a task, and clearing the pin restores the catalogue default.

### Plugins
A plugin is a folder with `manifest.json` and `plugin.py`. Every action runs in
a fresh `python -I` worker with the manifest's permissions in its environment,
a hard timeout, a 1 MB output cap, and no shared interpreter state. See
`PLUGIN-SPEC.md`.

### Threat intelligence
The CISA Known Exploited Vulnerabilities catalogue is cached with its fetch
time and catalog version. Matching installed product names against it is a
string match, and the payload says so (`confidence: "string match - verify the
version"`). A failed sync keeps the previous cache and says which.

### API and security
JWT access tokens (1 h) plus refresh tokens (30 d), scrypt password hashes,
three ranked roles, per-account login limits, a 240 request/minute ceiling,
CSP and the other hardening headers, one structured log line per API request
with an id and a duration, and an append-only audit journal where each record
hashes the previous one. `SECURITY.md` lists the boundary precisely.

### Sync, registry, signing and updates
A GuardianFX installation can keep itself current without a hosted service. All
three flows use one GitHub repository each and one Ed25519 release key whose
public half ships inside the package (`guardianfx/trust/`).

- **Cloud sync** writes `devices/<device-id>.json` snapshots to a private
  repository: last scan, device inventory, plugin state, workforce assignments,
  audit tail. Credentials, password hashes and the session secret are excluded
  by construction, and a public repository is refused. Pushes compare the remote
  `updated` timestamp first; a pull can adopt a newer scan and keeps a backup.
- **Remote plugin registry** (`SWS-Dewsigner/guardianfx-plugins`) is
  `registry.json` plus a detached signature, with a per-plugin digest over its
  exact file set. Install re-hashes the download, re-validates the manifest,
  refuses permissions the signed entry did not advertise, writes
  `provenance.json` into the installed folder and enables the plugin, since the
  caller just accepted its permission list. The registry carries only plugins
  the core does not ship (`usb-audit`, `scheduled-tasks`); the nine built-ins
  arrive with the package.
- **Auto-update** reads a signed `update.json`, verifies the archive SHA-256,
  extracts with path-traversal and symlink guards, keeps the previous package and
  plugins as backups, swaps in the new `guardianfx/` and `plugins/` trees,
  import-tests the package in a subprocess and compares the version. A failure
  restores both. Activation needs a service restart and says so. User plugins
  live in the data folder and are never part of an update archive.

```bash
guardianfx cloud status | push | pull --apply | auto --interval 900
guardianfx registry refresh | catalog | install usb-audit --accept-permissions
guardianfx update check | apply
```

`GUARDIANFX_GITHUB_TOKEN` and `GUARDIANFX_SYNC_REPO=owner/private-repo` enable
sync; the plugin and update repositories have defaults. `SYNC-AND-UPDATES.md`
and `docs/DISTRIBUTION.md` cover the formats, key handling and failure modes.

## Verified on 2026-12-04

| Check | Result |
|---|---|
| Unit + integration suite | `python -m unittest discover -s tests -t .` → **147 tests, OK** |
| Real LAN scan (this machine, two /24s) | **9 devices, 8 findings, 27.3 s** over 504 probed hosts; gateway `192.168.0.1` (TP-Link) |
| Risk rules on that scan | `192.168.1.200` (TL-SG2210P) **critical** for open Telnet; gateway **medium** for UPnP; own SMB listeners **low** |
| IEEE OUI registry sync | **40,617 assignments**, 3.9 MB, cached and used for vendor names |
| CISA KEV sync | **1,811 entries**, catalog `2026.12.03`, 503 ms, rendered in the UI |
| Local model task | Qwen3 8B returned a grounded report in **178 s** (24% CPU / 76% GPU split) |
| Plugin through the UI | `lan-patrol` digest returned 9 devices / 8 findings with `TELNET_OPEN` first |
| Audit chain | *Verify chain* → “Chain intact: 6 records verified.” |
| CLI JSON output on a cp1252 console | crashed on non-ASCII hostnames → `sys.stdout.reconfigure(utf-8)`; rerun exit 0 |
| Plugin isolation | a 30 s worker is killed at its 1 s timeout; an undeclared action is refused; `temp-audit` measured a real folder and deleted nothing |
| Nine built-in plugins | `plugins list` and the Plugins view show all nine enabled, each with its declared actions; `tests/test_plugin_catalogue.py` runs every one against real machine data |
| Signed registry, live | `registry refresh` against `SWS-Dewsigner/guardianfx-plugins` → signature verified, 2 plugins; `registry install usb-audit --accept-permissions` into a clean home → enabled, digest matched, provenance written, plugin executed and returned this machine's USB history (0 recorded devices, 0 removable drives) |
| Registry install through the UI | Cloud → *Refresh registry* → *Install* on USB History → in-page confirmation → toast `usb-audit: installed`, card switched to INSTALLED |
| Signed update apply, live | a copy of the package at 1.1.0 with an empty `plugins/` ran `update apply` against `SWS-Dewsigner/guardianfx`: manifest signature verified, the 1.2.0 archive downloaded from GitHub, SHA-256 matched `2c274d28…`, package swapped, import test printed `1.2.0`, **all nine plugins restored from the archive**, and backups of both the package and the old plugins were kept |
| Windows client (WinUI 3) | `clients/winui` builds with Windows App SDK 1.8 (0 warnings) and launches a responding window titled `EchoGuardFX`; the sign-in and plugin flows were not clicked inside the app |
| Cloud sync | push, pull, conflict, public-repository refusal and audit records covered by tests against a loopback GitHub API stand-in; a live push needs a token and a private repository |

The UI was driven in a browser: sign-in, LAN scan, device detail, workforce
consent, a real model task, plugin invocation, threat sync and audit
verification, then the Cloud panel (sync status, registry install and update
check). `HONEST-STATUS.md` records what those runs broke and what was not
observed.

## Windows client (WinUI 3)

`clients/winui/` is a WinUI 3 (Windows App SDK 1.8, .NET 8) desktop client for
this service: sign-in against the real API with token refresh, a live overview,
the plugin list with each manifest's actions, and the JSON a plugin returns.
Mica backdrop on Windows 11.

It is a new client, not a port of the 36,000-line WPF application in
`windows-app/EchoGuardFX`, which is unchanged and still builds on its own.

```bash
cd "EchoCraft FX Aero/Apps/EchoCraft GuardFX/guardian-core/clients/winui"
dotnet build -c Release
./bin/Release/net8.0-windows10.0.19041.0/win-x64/EchoGuardFX.WinUI.exe
```

## Repositories

- Core, update channel and documentation:
  <https://github.com/SWS-Dewsigner/guardianfx>
- Signed plugin registry:
  <https://github.com/SWS-Dewsigner/guardianfx-plugins>
