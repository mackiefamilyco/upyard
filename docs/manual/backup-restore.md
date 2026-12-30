# Backup & restore

Upyard writes almost nothing to disk: no monitor data. The state you must protect is **configuration, secrets, the auth store, and the audit log** — plus the Compose file that ties them together.

| What | Where (Compose example) | Where (binary guide) |
| --- | --- | --- |
| Configuration | `config/config.json` | `/etc/upyard/config.json` |
| Password hash, store key, Uptime Kuma API keys | `secrets/` (`password.hash`, `store.key`, `*.key`) | `/etc/upyard/` (`password.hash`, `store.key`, `kuma.key`) |
| Auth store (passkeys, TOTP, recovery codes) | `data/auth/auth.json` (on the data volume) | `/var/lib/upyard/auth.json` once written |
| Audit log | `data/audit/audit.log` + rotated archives | `/var/lib/upyard/audit.log` |
| Compose definition | `compose.yml` | — |

Rules that keep restores painless:

- **Stop writes first** (`docker compose stop`, or stop `upyard serve`) so the auth store and audit log are copied mid-quiet.
- **Keep archives encrypted and offline** — they contain the keys to everything.
- **Back the store key and the data directory up together.** The 32-byte `store.key` encrypts TOTP secrets at rest; restoring data without its original key is unrecoverable. Never regenerate the key for an existing store.
- **Never delete individual files** from a deployment or quick-start volume. Always restore the complete set.

## Compose deployment

From the deployment directory:

```bash
docker compose stop
(umask 077; set -C; sudo tar -cpf - config data secrets compose.yml > upyard-backup.tar)
docker compose start
```

Restore into a **new empty directory** on the target host, with the old deployment stopped:

```bash
sudo tar --numeric-owner -xpf /path/to/upyard-backup.tar
docker compose up -d
```

## Plain binary

Use the same tar procedure from `/` with the paths `etc/upyard` and `var/lib/upyard`, restoring on a fresh host with a matching service UID/GID before starting the binary.

## Quick-start volume

For a `serve --quick-start` deployment, save the Uptime Kuma settings and API key separately in a secret manager, then archive the entire named volume — including the initialization marker, store key, and auth store — and restore to a **new** volume:

```bash
helper_image=alpine@sha256:4bcff63911fcb4448bd4fdacec207030997caf25e9bea4045fa6c8c44de311d1
docker stop upyard
(umask 077; set -C; docker run --rm --network none -v upyard-data:/v:ro "$helper_image" tar -C /v -cpf - . > quick.tar)
docker start upyard
```

Restore when needed (volume must be empty):

```bash
docker stop upyard
docker run --rm -i --network none -v upyard-restored:/v "$helper_image" \
  sh -ec 'test -z "$(ls -A /v)" && tar -C /v -xpf -' < quick.tar
```

Then start a new container with `upyard-restored:/quickstart` (new name, saved environment). Verify login and `check --quick-start` before retiring the original volume. The full script — including how to recover a lost quick-start password — is in the [install guide](../install.md#backup-and-restore) and [operator recovery](../recovery.md#quick-start-volumes).

## Verifying a backup

Periodically confirm a backup actually restores: extract to a scratch directory, run `upyard check -config <restored>/config.json`, and confirm the audit log and auth store are present with the expected ownership and modes. A backup you have not restored is a hypothesis.
