# GuardianFX core — architecture

## Shape

```
 Desktop (WPF)     iPhone (Swift)      Android (Kotlin)
        \                |                  /
         +------ HTTPS + JWT (loopback / LAN) ------+
                              |
                    +---------+----------+
                    |   guardianfx.server |
                    |  router / auth /    |
                    |  audit / rate limit |
                    +----+----+----+------+
                         |    |    |
              +----------+    |    +-----------+
              |               |                |
        +-----v-----+   +-----v-----+    +-----v------+
        |  lan.py   |   | workforce |    | plugins.py |
        | discovery |   | catalogue |    | manifests  |
        | risk      |   | consent   |    | worker     |
        +-----+-----+   | routing   |    | sandbox    |
              |         +-----+-----+    +-----+------+
        +-----v-----+         |                |
        |  oui.py   |   +-----v-----+    +-----v------+
        |  IEEE     |   |  Ollama   |    | plugin.py  |
        |  registry |   |  :11434   |    | (separate  |
        +-----------+   +-----------+    |  process)  |
                                          +------------+
        +----------------+   +------------------+
        | threatintel.py |   | util.AuditChain  |
        | CISA KEV cache |   | hash-linked JSONL|
        +----------------+   +------------------+
```

One process serves the API and the UI. Work that must not take the API down
(LAN scan, model downloads) runs on its own thread and is polled. Work that must
not share state with the service (plugins) runs in subprocesses.

## Request lifecycle

1. `Handler` parses method, path, query and a JSON body capped at 1 MB.
2. `GuardianService.handle` applies the global rate limit, resolves the bearer
   token, looks the account up (a deleted account invalidates its tokens), and
   ranks the role against the route's requirement.
3. The route handler runs. Privileged actions append to the audit chain.
4. A structured line goes to `logs/service.log`: request id, method, path,
   status, duration, actor, client.
5. Responses carry `Content-Security-Policy`, `nosniff`, `DENY`,
   `no-referrer`, a permissions policy and `no-store`.

Unhandled exceptions are logged with a traceback to `logs/errors.log` and
returned as JSON naming a request id — never a stack trace.

## State

| File | Contents |
|---|---|
| `state.json` | session signing secret, created once |
| `users.json` | accounts, scrypt hashes, roles |
| `workforce.json` | consent record and task→model pins |
| `plugins.state.json` | which plugin ids are enabled |
| `last_scan.json` | the last LAN Patrol result |
| `threats.json` | CISA KEV cache with fetch time and catalog version |
| `oui.csv` | IEEE OUI registry cache |
| `audit.jsonl` | append-only, hash-chained journal |
| `logs/` | `service.log`, `errors.log` |

Every JSON write goes to a temp file in the same directory and is renamed into
place, so a crash cannot leave a truncated document.

## LAN Patrol pipeline

1. **Interfaces** — parse `ipconfig` for IPv4 address, mask and gateway, with a
   UDP-socket fallback. Loopback and link-local are dropped.
2. **Targets** — usable addresses per subnet, capped at 512 (`/22` floor) so a
   misconfigured `/16` cannot stall a scan. The local address and the gateway
   are handled separately.
3. **Discovery** — 128 concurrent TCP connects against liveness ports with a
   0.35 s timeout; ARP entries seed and enrich the result. A host that answers
   nothing in that set is not reported as present rather than guessed.
4. **Fingerprint** — reverse DNS (1 s cap), OUI vendor, 34 service ports at
   32 concurrency, banner grab per open port.
5. **Assess** — rules in `assess_device`, each producing `code`, `severity`,
   `detail`, `evidence`, `recommendation`. Score and level from `risk_of`.
6. **Persist** — `last_scan.json`, devices kept in memory for rename and
   per-device GuardianFX tasks.

Discovery is TCP connect, not ICMP: it needs no elevation, and it reports
"open" only after a completed handshake or a banner.

## Workforce routing

`route_model(task)` resolves in this order:

1. an operator pin for the task, if that model is installed;
2. the first catalogue entry that covers the task and is installed;
3. `None` — the caller uses `heuristic_analysis`, which is deterministic and
   marked estimated.

Installs are jobs: `POST /api/workforce/install/{id}` returns immediately with a
job id; a thread streams Ollama's pull events into `progress`, `completed`,
`total` and `status`, and records `failed` with the message if the pull dies.

## Why the plugin host is a subprocess

A security product that loads plugin code in-process inherits every bug the
plugin has. Running each action as `python -I plugin_runner.py` buys:

- no shared globals, no import side effects on the host;
- a real timeout that kills the worker;
- a capability declaration the host checks before starting it;
- output that cannot exceed 1 MB.

It does **not** stop a malicious plugin from using the host's filesystem rights,
opening sockets, or reading the user's files. `SECURITY.md` is explicit about
that; the honest description is "process isolation with capability gating", not
"a sandbox".
