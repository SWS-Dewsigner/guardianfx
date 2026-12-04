# GuardianFX core — security model

## Authentication

- Passwords: scrypt, `n=2^14, r=8, p=1`, 16-byte random salt, 32-byte derived
  key, stored as `scrypt$n$r$p$salt$hash`. Minimum length 10, refused with a
  message. Comparison is constant-time.
- Sessions: HS256 JWTs signed with a 32-byte secret generated on first start and
  kept in `state.json` (`0600` is not enforceable on Windows, so the data folder
  inherits the user's ACL — see *Limits*). Access tokens last **1 hour**; refresh
  tokens last **30 days** and carry `typ: "refresh"`, which the API refuses as an
  access token.
- Every request re-reads the account, so deleting a user invalidates their live
  tokens.
- Login is limited to **8 attempts per 5 minutes per account** and resets on
  success. The global ceiling is **240 requests per minute per client address**.
- The bootstrap administrator password is generated once, printed once, and
  written to `admin-password.txt` with a note to delete it. `mustChangePassword`
  is surfaced in the UI until it is changed.

## Authorisation

| Role | Rank | May |
|---|---|---|
| `user` | 1 | read status, devices, workforce, threats, plugins |
| `admin` | 2 | start/stop scans, rename devices, run GuardianFX tasks, invoke plugins, read/verify the audit log, sync the threat feed |
| `superadmin` | 3 | grant or revoke workforce consent, download models, pin task routing, enable/disable/reload plugins |

Routes declare their minimum role in one table; a route with no declaration is
public by construction, so adding one is a visible decision in review.

## Transport

The service binds **127.0.0.1** by default. There is no TLS in this process: a
certificate on loopback protects nothing, and a self-signed one on the LAN
trains users to click through warnings. To reach it from another device, put it
behind a TLS-terminating reverse proxy on the same host and keep the bind on
loopback, or bind to the LAN address only on a trusted network and accept that
tokens cross in clear text. The mobile clients pin the proxy certificate, not
this service.

Response headers: `Content-Security-Policy` (`default-src 'self'`, no inline
script or style), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
`Referrer-Policy: no-referrer`, `Permissions-Policy` denying camera, microphone
and geolocation, and `Cache-Control: no-store`.

## Input handling

- JSON bodies capped at 1 MB; anything larger is `413`. A body that is not a
  JSON object is `400` with the parse error.
- Path parameters are matched by anchored regular expressions; device addresses
  must be dotted quads and plugin ids must match the manifest id grammar.
- The UI builds DOM with `textContent`, never `innerHTML`, so a hostile
  hostname or banner cannot become markup.
- Device names are 1–64 characters.
- No route accepts SQL; there is no SQL store.

## Data at rest

- `users.json` holds scrypt hashes, never passwords or tokens.
- `workforce.json` holds the consent record and routing pins.
- `audit.jsonl` is append-only and hash-chained: each record includes the
  previous record's SHA-256 over `seq|prev|at|actor|kind|subject|details`.
  `GET /api/audit/verify` recomputes every link and reports the first broken
  position. It never repairs.
- Logs contain request metadata, not bodies or tokens.

## Plugin boundary — what it actually is

Each action runs in a separate `python -I` process with a minimal environment, a
declared permission set, a hard timeout and a 1 MB output cap. That is process
isolation. It is **not** an OS sandbox and does not prevent a malicious plugin
from:

- reading any file the service user can read;
- opening network connections;
- spawning processes;
- writing to the data folder.

The manifest permission list is enforced as a declaration: the host will not
invoke an action whose manifest does not declare the permissions it needs, and
passes the granted set to the worker. It is a contract and an audit aid, not a
kernel boundary. Treat installing a plugin exactly like installing a program.

## Limits and non-goals

- **No code signing.** The service and its plugins are unsigned; a user cannot
  verify a publisher from the artifact.
- **No OS-level sandbox, no driver, no privilege separation.** The service runs
  with the invoking user's rights. It never asks for elevation.
- **No credential vault, no router login, no device reconfiguration.** The
  product deliberately does not try credentials or change third-party devices;
  brute-forcing a router can lock a household out, and remote configuration
  without a scoped, revocable credential store is worse than the risk it
  addresses.
- **No cloud sync, telemetry or update check.** The only outbound requests are
  the two the operator starts: the IEEE OUI registry and the CISA KEV feed, plus
  the local Ollama endpoint. `docs` and the About panel list them.
- **Rate limits are per process and reset on restart.** A single local service
  does not justify persisting attacker budget.
