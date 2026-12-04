# EchoCraft GuardianFX core

LAN Patrol, the local AI workforce, the plugin host, a secured HTTP API/UI, and
the distribution layer that keeps installs current. Python 3.11+ standard
library only.

## Run it

```bash
python -m guardianfx serve --port 7900
```

First start writes the administrator password into the data folder and prints
the path. Sign in, then change it.

## Distribution layer

- Cloud sync to a private GitHub repository, with timestamp conflict checks and
  a refusal to write to a public repository.
- A signed remote plugin registry, with a bundle digest per plugin and a
  permission prompt before install.
- Signed auto-update with SHA-256 verification, guarded extraction, an
  import test and rollback to the previous package.
- Ed25519 code signing; the public key ships inside the package.

See `docs/DISTRIBUTION.md` for the flows and `docs/SECURITY.md` for the threat
model.

## Verification

137 unit tests pass. The registry was refreshed, installed and executed
against the live plugin repository, and the update channel was checked against
this repository with a valid signature. Sync is covered by tests against a
loopback GitHub API stand-in.

MIT licensed.
