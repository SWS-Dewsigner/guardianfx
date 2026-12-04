# GuardianFX — status against the master directive

Written 2026-12-04. This file exists because the directive asks for an entire
ecosystem and the repository does not contain all of it. Everything below was
checked against the files in this repository; nothing is assumed.

## What this increment adds

A complete, running **core intelligence service** in `guardian-core/`:

- plugin host with manifest validation, capability declarations, isolated
  worker processes, timeouts and hot reload (`guardianfx/plugins.py`);
- the AI workforce: catalogue, recorded consent, real Ollama inventory and
  pulls with byte progress, per-task routing, deterministic fallback
  (`guardianfx/workforce.py`);
- LAN Patrol: discovery on every active subnet, MAC vendor attribution,
  banners, evidence-based risk rules (`guardianfx/lan.py`, `oui.py`);
- CISA KEV threat feed with cache honesty (`guardianfx/threatintel.py`);
- JWT + scrypt auth, three roles, rate limits, security headers, structured
  logging, hash-chained audit (`guardianfx/server.py`, `security.py`, `util.py`);
- an Aero web client served by the same process (`guardianfx/ui/`);
- a CLI for every subsystem (`guardianfx/cli.py`);
- **85 tests**, all passing.

## Verified on this machine

| Check | Command / path | Result |
|---|---|---|
| Test suite | `python -m unittest discover -s tests -t .` | 85 tests, OK, 7.3 s |
| Real LAN scan | `python -m guardianfx scan` and the UI | 9 devices, 8 findings, 27.3 s, 504 hosts over two `/24` subnets |
| Rule outcomes | UI device table | `192.168.1.200` (TL-SG2210P) critical — Telnet 23; `192.168.0.1` medium — UPnP 1900; own SMB listeners low; two randomised MACs informational |
| IEEE OUI sync | `guardianfx oui sync` | 40,617 assignments, 3.9 MB; vendor names resolved after it (TP-Link, Samsung) |
| CISA KEV sync | *Sync feed* in the UI | 1,811 entries, catalog `2026.12.03`, 503 ms, 100 rows rendered |
| Local model task | *Ask GuardianFX* → Write the report | Qwen3 8B, Apache-2.0, 178 s, answer quoted the scan's own addresses and severities |
| Plugin through the UI | Plugins → `lan-patrol` → digest | 9 devices, 8 findings, `TELNET_OPEN` first |
| Audit chain | Audit → *Verify chain* | “Chain intact: 6 records verified.” |
| CLI encoding | rerun after `sys.stdout.reconfigure(utf-8)` | exit 0 (first run crashed printing a non-ASCII hostname after writing the result) |
| Plugin timeout | `test_timeout_stops_the_worker` | a 30 s sleep is killed at 1 s with a `PluginError` |
| Plugin refusal | `test_undeclared_action_is_refused` | action not in manifest → refused before start |
| Non-destructive cleaner | `temp-audit` test | measured a real folder, `deleted: 0` |
| Auth | `test_server` | public health, 401 without token, 403 for `user` on admin routes, 428 before consent |

## Defects the live runs found and fixed

These were not found by the unit tests; each was reproduced and then covered by
a regression test where a test could express it.

1. **Port rules never fired.** The fingerprinter stored `openPorts` while
   `assess_device` read `ports`, so a TP-Link switch with Telnet open was
   reported `clear`. Fixed to accept both keys; regression test
   `test_fingerprinter_open_ports_key_is_assessed`.
2. **A restart hid the last scan.** `LanPatrol` kept results only in memory, so
   the overview said “no scan yet” beside a saved `last_scan.json`. It now loads
   the saved result and a corrupt cache is ignored rather than fatal; tests
   `test_previous_scan_is_loaded_after_a_restart` and
   `test_corrupt_cache_does_not_stop_the_service`.
3. **Narrow layout overflowed.** At a 564 px viewport the collapsed sidebar
   wrapped and scrolled sideways. Rebuilt as a two-row top bar; re-inspected in
   the browser.
4. **CLI crashed on non-ASCII output.** A hostname outside cp1252 aborted the
   command after the scan had already run. stdout/stderr are reconfigured to
   UTF-8 with replacement.
5. **Binary banners were unreadable.** Telnet negotiation bytes decoded to
   replacement characters; binary greetings now print as hex, text greetings
   are collapsed (`render_banner`, tested).
6. **HTTPS banners were misread.** Sending plaintext HTTP to 443 produced a
   bogus status line. The probe now performs a TLS handshake and reports the
   negotiated version (seen: `TLSv1.2 handshake completed`).

## Not observed

- The model's first report contained one unsupported sentence (“No new devices
  were detected compared to previous scans”); there is no history in the prompt.
  The report system prompt now states that only the supplied snapshot is
  available, but that change was **not** re-run through the model, so it is not
  claimed to remove the behaviour. Treat model prose as advisory, which is why
  the UI labels the model and the deterministic path differently.
- The consent screen's download buttons were not used: every model needed for
  the demonstration was already installed. The pull path is exercised by unit
  tests against a fake client, not against Ollama's download endpoint.
- Sign-out, password change and refresh-token rotation were unit-tested but not
  clicked in the browser.

## The rest of the directive

| Directive item | State | Reason |
|---|---|---|
| Windows 11 desktop app | **WPF app untouched; a WinUI 3 client added** | `windows-app/EchoGuardFX` is a WPF/.NET 8 application with its own plugin API, quarantine, firewall, evidence and installer work (see the app's `GuardFX Research.md`); it is still WPF and this pass did not rewrite its 36,000 lines. `guardian-core/clients/winui` is a new WinUI 3 (Windows App SDK 1.8) client for the core service that builds and launches; see §7 of `WINDOWS-SETUP.md`. |
| Single-file wizard installer (Windows) | **Exists, not rebuilt here** | `packaging/build-guardfx.ps1` produces `dist/GuardFX-Setup.exe` with a seven-step WPF wizard, hash-verified payload, silent switches and uninstall. The core service is not packaged by it. |
| iOS app | **Absent** | Needs macOS and Xcode; nothing can be built or verified on this Windows machine. Shipping Swift that was never compiled would be the exact thing the directive forbids. |
| Android app | **Source exists, unbuilt** | `android-app/` holds Kotlin/Gradle sources. No APK or AAB has been produced in this repository, and none is claimed. |
| Backend (Node/Express/MongoDB) | **Exists, separate** | `server-backend/server.js` implements JWT, bcrypt, Helmet, rate limiting, Winston, licence models. MongoDB is not required by the core service, which is deliberately dependency-free. |
| LAN Patrol AI subsystem | **Built here** | Real discovery, assessment, local model routing and deterministic fallback. |
| Auto-login to routers / automatic fixes | **Not built, deliberately** | Requires a credential vault and a scoped, reversible change mechanism; credential stuffing against a home router can lock the household out, and blind automation contradicts the non-destructive rule. Detection and recommendations ship instead. |
| "Research top cybersecurity sources" | **Partly** | CISA KEV is synced and cached for real. Continuous crawling of vendor advisories and zero-day sources is not implemented; the UI does not pretend it is. |
| Plugin repository + auto-update | **Built in 1.1.0** | A signed `registry.json` in `SWS-Dewsigner/guardianfx-plugins` and a signed `update.json` in `SWS-Dewsigner/guardianfx`. Installs and updates are verified against an Ed25519 key baked into the package; see `SYNC-AND-UPDATES.md`. |
| Cloud sync | **Built in 1.1.0** | Snapshot push/pull to a **private** GitHub repository with attention to what is excluded, timestamp conflict checks and audit records. Still no hosted component, account or telemetry. |
| macOS / Linux installers | **Not built** | Optional in the directive; the service itself runs anywhere Python 3.11 runs. |
| Code signing | **Artifact signing shipped; no OS certificate** | Plugin bundles and update manifests carry Ed25519 detached signatures verified by the client. The Windows executable is still unsigned, so SmartScreen will warn on the existing installer. |
| Windows Hello / Secure Enclave / biometrics | **Not in this service** | Device-local auth belongs to the clients; the service authenticates tokens only. |
| Certificate pinning | **Client-side, not applicable here** | A loopback service has no certificate to pin. Mobile clients pin the reverse proxy. |

## Known limits of this increment

1. **Process isolation is not a sandbox.** See `SECURITY.md`.
2. **Only two /24-scale subnets are probed per scan** (`/22` floor, 512 hosts).
   A larger network is truncated and the result says `truncated: true`.
3. **Discovery is TCP connect, not ICMP.** A device that exposes none of the
   liveness ports is missed rather than guessed at.
4. **HTTPS banners do not include the certificate CN.** Parsing X.509 without a
   dependency is out of scope; the banner shows the HTTP status and `Server:`
   header where the service speaks plain HTTP.
5. **Threat matching is a string match against product names**, labelled as a
   lead, not a version comparison.
6. **Model sizes in the catalogue are published download estimates** and marked
   with `~`; installed sizes come from Ollama.
7. **The bootstrap password file is plain text** in the data folder until the
   operator deletes it.
8. **No TLS in-process**, by design; see `SECURITY.md`.
9. **The UI was exercised in a browser** (login, overview, scan, device detail,
   workforce consent, a real model task, plugin run, threat sync, audit verify).
   Anything beyond those flows is unverified.
10. **The desktop app still runs its previous build.** This increment did not
    rebuild `dist/GuardFX-Setup.exe`; the existing installer predates it.

## Distribution layer, 1.1.0

| Check | Result |
|---|---|
| Test suite after the change | **137 tests, OK** (52 new: signing, GitHub client, sync, registry, updater, new API routes) |
| Signed registry, live GitHub | `registry refresh` against `SWS-Dewsigner/guardianfx-plugins` → signature verified, 3 plugins; `registry install temp-audit` into a clean data home → digest matched, provenance written, plugin ran under the isolated worker |
| Signed update channel, live GitHub | `update check` against `SWS-Dewsigner/guardianfx` → manifest signature verified against the bundled key, current 1.1.0, latest 1.1.0 |
| Update activation and rollback | Covered by tests that download a real zip over loopback HTTP, verify SHA-256 and signature, swap the package, import-test it and restore the backup when the version is wrong |
| Sync push/pull/conflict | Covered by tests against a loopback GitHub API stand-in; a public repository is refused, a newer remote snapshot is not clobbered, adoption keeps `last_scan.backup.json` |
| Signing key | Ed25519, fingerprint `SHA256:8d4786e091064a0a323a7f19d2bc5b2927012b6f428b7ec7065d3680fae16fb6`; private key only in `.release-keys/` (gitignored) |

### Known limits of the distribution layer

1. **A live sync push was not run.** It needs a fine-grained token and a private
   repository; neither exists on this machine. The client, conflict rules and
   refusals were exercised over real HTTP against a loopback API stand-in.
2. **Sync is plaintext JSON in a private repository**, last-writer-wins with a
   timestamp check, not end-to-end encrypted and not a lock.
3. **Auto-update replaces Python files**, not a compiled installer, and needs a
   service restart before the new modules load.
4. **The release archive must be uploaded once.** The GitHub integration used
   here caps single-file writes, so `dist/guardianfx-1.1.0.zip` is committed
   from the local repository (`git push`) rather than through the API. Until
   then `update apply` would find the manifest but not the archive.
5. **Signing is not an OS certificate.** It proves who produced a bundle; it
   does not stop SmartScreen warnings or make a plugin harmless.
6. **The Cloud panel was exercised in the browser** (status, registry install,
   update check). Push and pull buttons were not clicked because no token is
   configured on this machine.

## Release 1.2.0 (this pass)

### What changed

- **Six more built-in plugins**, so the core now ships nine: `startup-audit`,
  `disk-map`, `privacy-audit`, `listening-ports`, `malware-hygiene` and
  `device-profile`, each with a manifest, declared permissions and a real
  implementation. `tests/test_plugin_catalogue.py` runs every plugin against
  this machine rather than a mock.
- **The registry now carries only what the core does not ship**
  (`registry-plugins/usb-audit`, `registry-plugins/scheduled-tasks`). The three
  earlier entries duplicated built-ins and were removed; a registry full of
  "Built-in" cards was a dead end.
- **Installing from the registry enables the plugin.** The permission list is
  what the user just accepted, so a fresh install that had to be enabled by hand
  was an unfinished flow; a plugin with a missing dependency still installs
  disabled and the result names the dependency.
- **The browser UI no longer uses `window.confirm` or `window.prompt`.** They
  block the page's main thread and do not exist in Electron. This was found by
  clicking Install: the tab froze with the native dialog. All three call sites
  now use an in-page `<dialog>` (`askDialog` in `ui/app.js`).
- **Distribution code trimmed.** `GitHub.user`, `create_repository`, `directory`,
  `put_text` and `delete` were removed: nothing in the product called them (only
  the client's own tests), which contradicted the module's stated rule that it
  implements only the endpoints its features need. The tests now exercise `put`
  directly.
- **The update archive carries `plugins/`.** Publishing previously zipped only
  the `guardianfx/` package, so a 1.1.0 installation could have updated the code
  and never received the six new built-in plugins. The archive now contains both
  trees, activation swaps both and keeps a backup of each, and two tests cover
  the case where an archive has no plugins (the existing ones are left alone).

### Verified in this pass

| Check | Result |
|---|---|
| Suite after the changes | `python -m unittest discover -s tests -t .` → **147 tests, OK**; `compileall` clean; `node --check ui/app.js` clean |
| Nine plugins, real data | `usb-audit` was installed from GitHub and run; the nine built-ins render in the Plugins view with their manifest actions and `ENABLED` state |
| Registry, live | `registry refresh` → signature verified, 2 plugins; `registry install usb-audit --accept-permissions` into a clean home → enabled, digest matched, provenance written, then executed (0 recorded USB devices, 0 removable drives on this machine) |
| Registry install through the UI | Cloud → Refresh registry → Install USB History → in-page confirmation → toast `usb-audit: installed`, card switched to INSTALLED |
| Update apply, live | a 1.1.0 copy with an empty `plugins/` ran `update apply` against `SWS-Dewsigner/guardianfx`: manifest signature verified, 1.2.0 archive downloaded from GitHub, SHA-256 matched `2c274d28…`, `pluginsUpdated: true`, all nine plugins restored from the archive, both backups written, import test printed `1.2.0` and the CLI then reported 1.2.0 |
| WinUI 3 client | `clients/winui` builds with Windows App SDK 1.8 (0 warnings, 0 errors) and launches a responding window titled `EchoGuardFX` |

### Not verified in this pass

- **The WinUI client's own flows were not clicked.** The window opens and
  responds, but sign-in, the overview and a plugin run were exercised through the
  web UI and CLI, not inside the WinUI app. Its HTTP client is therefore
  compiled but not exercised at runtime.
- **`usb-audit` returned an empty list**: this machine has no USB storage history
  recorded, so a populated device list was not observed. `scheduled-tasks`
  returned real tasks (AMD, JetBrains, a `wscript` entry), which is the evidence
  that the registry-only code runs against the OS.
- **A live cloud-sync push still needs a token and a private repository**, and
  was not run.
- **The 36,000-line WPF application is still WPF.** Full WinUI 3 migration was
  not attempted in this pass; the new client is additional, not a replacement.
