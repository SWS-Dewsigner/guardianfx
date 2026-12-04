# Sync, registry, signing and updates

## Trust anchor

One Ed25519 keypair signs the registry and the update manifest.

- Public key: `guardianfx/trust/guardianfx-release.pub.pem`
- Fingerprint: `SHA256:8d4786e091064a0a323a7f19d2bc5b2927012b6f428b7ec7065d3680fae16fb6`
- Private key: maintainer machine only, gitignored, never logged or sent

Clients verify against the key inside their own package, so rewriting a
repository is not enough to deliver code. Losing the private key means shipping
a new public key in a new release.

OpenSSL 3 provides the primitives; set `GUARDIANFX_OPENSSL` if it is not on
`PATH`.

## Environment

| Variable | Meaning |
| --- | --- |
| `GUARDIANFX_GITHUB_TOKEN` | Contents: read/write token; needed for sync writes |
| `GUARDIANFX_SYNC_REPO` | `owner/repo`, must be private |
| `GUARDIANFX_PLUGIN_REPO` | registry repo, default `SWS-Dewsigner/guardianfx-plugins` |
| `GUARDIANFX_UPDATE_REPO` | update repo, default `SWS-Dewsigner/guardianfx` |
| `GUARDIANFX_GITHUB_API` | API base for GitHub Enterprise or tests |

Tokens are read from the environment only and never persisted.

## Cloud sync

Snapshots are written to `devices/<device-id>.json` in the private repository.
Each machine has a stable id in `<home>/device.json`. The payload holds the last
scan, device inventory, plugin state, workforce consent and assignments, and the
last 50 audit records. It excludes the user store, password hashes, the session
secret, the bootstrap password file, the OUI table and the full threat feed.

Rules: a public repository is refused before any write; a push refuses to
overwrite a newer remote `updated` unless `force` is set; a pull validates the
schema, saves the file under `<home>/sync/`, and adopts a newer scan only after
copying the current one to `last_scan.backup.json`. Every push and pull appends
to the audit chain. `cloud auto --interval N` pushes on a timer (minimum 60 s).

This is backup and transfer, not real-time replication.

## Plugin registry

`registry.json` (schema 1) lists each plugin with `id`, `version`, `path`,
`files`, `permissions`, `minCore` and `digest`. The digest is over sorted
`path\0sha256(file)` lines, so it covers the file set and the bytes.

Installation refuses: an invalid registry signature, a digest mismatch, a
manifest id or version that disagrees with the entry, a permission the entry did
not advertise, a `minCore` newer than the running core, and an unaccepted
permission list. Installed folders get `provenance.json` with the source
repository, registry blob SHA, digest and fingerprint, and the plugin is enabled
because the caller just accepted its permissions (a plugin whose declared
dependency is missing stays disabled and the result says which). Replacement and
removal move the old folder to `<home>/plugin-backups/`; nothing is deleted.

The published registry carries only plugins the core does not ship, so every
entry is something a user cannot already install. Build it from
`registry-plugins/`:

```bash
python tools/publish.py registry --plugins registry-plugins --key .release-keys/release.pem --out dist
```

Sign after the last edit: the signature covers the exact bytes.

## Update channel

`update.json` (schema 1) names `version`, `package`, `sha256`, `minCore` and
`notes`; `update.json.sig` signs those bytes.

The archive contains `guardianfx/` and `plugins/`. The plugins tree is the
built-in engines only; user plugins live in the data folder and are never part
of a release.

Client sequence: fetch and verify the manifest, compare versions, download the
archive, verify SHA-256, extract with path-traversal and symlink guards, require
`guardianfx/__init__.py` at the archive root, copy the current package to
`<home>/updates/backup-<version>-<stamp>/` and the current plugins to
`backup-plugins-<version>-<stamp>/`, swap in both trees, import-test in a
subprocess and compare the printed version. Any failure restores both backups
and reports the reason. Activation takes effect on the next service start.

Publish:

```bash
python tools/publish.py update --version 1.2.0 --key .release-keys/release.pem --out dist --notes "..."
```

## Limits

- The contents API is last-writer-wins; the timestamp check narrows the race but
  is not a lock.
- Sync payloads are plaintext JSON in a private repository, not end-to-end
  encrypted.
- Unauthenticated GitHub reads are limited to 60 per hour.
- Updates replace Python files, not a compiled installer, and need a restart.
- Signatures prove who produced a bundle, not that it is harmless.
