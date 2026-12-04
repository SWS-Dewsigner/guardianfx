# Sync, registry, signing and updates

How the distribution layer works, what it trusts, and how to operate it.

## 1. Trust anchor

One Ed25519 keypair signs everything:

- public key: `guardianfx/trust/guardianfx-release.pub.pem`, shipped in the package
- fingerprint: `SHA256:8d4786e091064a0a323a7f19d2bc5b2927012b6f428b7ec7065d3680fae16fb6`
- private key: `.release-keys/release.pem` on the maintainer machine, gitignored

Clients verify against the public key in their own package. Rewriting the
registry or the update manifest in GitHub is therefore not enough to deliver
code: without the private key the signature check fails and the client refuses.

Losing the private key means shipping a new public key in a new release and
re-signing everything afterwards. Rotating a key is a deliberate, visible event.

OpenSSL 3 is the only external tool. Set `GUARDIANFX_OPENSSL` if it is not on
`PATH`.

## 2. Environment variables

| Variable | Meaning |
| --- | --- |
| `GUARDIANFX_GITHUB_TOKEN` | fine-grained token, Contents: read/write. Needed for sync writes; reads of public repos work without it. |
| `GUARDIANFX_SYNC_REPO` | `owner/repo`, must be private |
| `GUARDIANFX_PLUGIN_REPO` | registry repository, default `SWS-Dewsigner/guardianfx-plugins` |
| `GUARDIANFX_UPDATE_REPO` | update channel repository, default `SWS-Dewsigner/guardianfx` |
| `GUARDIANFX_GITHUB_API` | API base, for GitHub Enterprise or tests |
| `GUARDIANFX_OPENSSL` | openssl binary |

Tokens are read from the environment only. They are not written to `state.json`,
the audit log or any snapshot, and are never printed by the CLI or the UI.

## 3. Cloud sync

Snapshot layout in the private repository:

```
devices/<device-id>.json
```

Each machine has a stable 12-character id in `<home>/device.json`, so two
machines can share one repository without clobbering each other. The file holds
`schema`, `device`, `updated`, `core` and `data` with `lastScan`, `devices`,
`pluginState`, `workforce` (consent and assignments only) and `auditTail` (the
last 50 chained records).

Excluded on purpose: the user store and password hashes, the session secret,
the bootstrap password file, the OUI vendor table, the full CISA feed and model
job outputs.

Rules the client enforces:

- the target repository must be private; a public one is refused before any write
- a push refuses to overwrite a remote snapshot with a newer `updated` timestamp
  unless `force` is set
- a pull validates `schema`, saves the remote file under `<home>/sync/`, and only
  adopts `lastScan` when it is newer, after copying the current scan to
  `last_scan.backup.json`
- every push and pull appends an audit record (`cloud.push`, `cloud.pull`)

`cloud auto --interval <seconds>` pushes on a timer (minimum 60 s), logs failures
to the audit chain and stops with `Ctrl+C`.

## 4. Plugin registry

`registry.json` (schema 1) in the registry repository:

```json
{
  "schema": 1,
  "generatedAt": "...",
  "keyFingerprint": "SHA256:...",
  "plugins": [
    {
      "id": "temp-audit", "name": "Temp File Audit", "version": "1.0.0",
      "summary": "...", "type": "cleaner", "permissions": ["filesystem.read"],
      "minCore": "1.1.0", "path": "plugins/temp-audit",
      "files": ["manifest.json", "plugin.py"],
      "digest": "sha256:..."
    }
  ]
}
```

The digest is over sorted `path\0sha256(file)` lines, so it covers the file set
as well as the bytes. Installation refuses: an invalid registry signature, a
digest mismatch, a manifest id or version that disagrees with the entry, a
permission the entry did not advertise, a `minCore` newer than the running core,
and an unaccepted permission list. Installed folders contain `provenance.json`
with the source repository, registry blob SHA, digest and fingerprint.

Replacing an installed plugin moves the old folder to `<home>/plugin-backups/`.
Uninstalling does the same; nothing is deleted.

Publishing:

```bash
python tools/publish.py registry --plugins plugins --key .release-keys/release.pem --out dist
# commit dist/registry.json and dist/registry.json.sig to the registry repository
```

Sign after the last edit: the signature covers the exact bytes of
`registry.json`.

## 5. Update channel

`update.json` (schema 1):

```json
{
  "schema": 1, "version": "1.1.0", "released": "...",
  "package": "dist/guardianfx-1.1.0.zip",
  "sha256": "<64 hex>", "minCore": "1.0.0", "notes": "..."
}
```

`update.json.sig` is a detached Ed25519 signature over those bytes.

Client sequence: fetch manifest and signature, verify signature, compare
versions, download the archive through the contents API, verify SHA-256, extract
with guards, require `guardianfx/__init__.py` at the archive root, copy the
current package to `<home>/updates/backup-<version>-<stamp>/`, swap the new files
in, run `python -c "import guardianfx; print(guardianfx.__version__)"` and compare
the printed version. Any failure restores the backup and returns the reason.

Publishing:

```bash
python tools/publish.py update --version 1.1.0 --key .release-keys/release.pem --out dist --notes "..."
# commit dist/guardianfx-1.1.0.zip, dist/update.json and dist/update.json.sig
```

## 6. Known limits

- Sync uses the contents API; concurrent writers can race between the read and
  the write. The timestamp check narrows the window; it is not a lock.
- Sync is plaintext JSON in a private repository. It is not end-to-end encrypted.
- GitHub rate limits apply to unauthenticated reads (60 per hour).
- Auto-update replaces Python files, not a compiled Windows installer, and needs
  a service restart.
- Signatures prove who produced a bundle, not that the bundle is safe. The
  permission prompt and the plugin process boundary are separate controls.
