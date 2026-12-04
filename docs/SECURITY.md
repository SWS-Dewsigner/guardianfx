# Security model (distribution)

## Assets

- **Release key** — Ed25519 private key on the maintainer machine. Never in
  version control, never in CI logs, never sent to a client.
- **Client trust anchor** — the public key inside the installed package. It is
  the only key a client accepts for a registry or an update.
- **Sync data** — household device names, addresses, findings, plugin state.
  Private repository only.
- **GitHub token** — environment only, read at call time, never persisted.

## What signatures stop

Someone who can write to the registry repository, the update repository, or both
still cannot make a client install their code: the signature will not verify.
Swapping the archive behind a signed manifest fails the SHA-256 check.

## What they do not stop

- A compromised maintainer machine holding the private key.
- A plugin the user explicitly installs and grants permissions to. A signature
  says who published it, not that it is harmless.
- A local attacker who can replace the package and the public key together.
- Traffic analysis of a private repository.

## Plugin boundary

Each action runs in a separate `python -I` process with a declared permission
set, a hard timeout (1-600 s), a 1 MB output cap and a minimal environment. That
isolates crashes and module state. It is not an OS sandbox: a plugin holding
`filesystem.read` can read what the user can read.

## Sync privacy

Snapshots exclude credentials, password hashes, the session secret, the
bootstrap password file, the OUI table and the full threat feed. They are not
encrypted; the controls are the private repository and the client's refusal to
write to a public one.

## Update safety

Signature over the manifest, SHA-256 over the archive, guarded extraction, a
backup before the swap, an import test after it, and automatic rollback on
failure. Activation needs a restart.

## Reporting

Open an issue for a suspected verification bypass, or a private security
advisory for an exploit. Include the version, the command and the fingerprint in
use.
