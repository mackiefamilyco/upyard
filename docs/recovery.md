# Operator Recovery Guide

Run recovery commands as the service user (UID 65532 in the container). The config and secret files must be regular files owned by that user, with mode 0600 or 0400.

Upyard intentionally provides **no web-based password reset** or account recovery endpoint. Recovery is performed only by an operator with local shell or container access via the `upyard admin` CLI.

Every recovery command — success or failure — is appended to the **audit log** (when `audit.file` is configured) and to `stderr`, recording **who** (OS username/uid via `os/user`, plus container detection when running in Docker/Podman/Kubernetes), **when** (timestamp), the action, and the target user. **Passwords, hashes, TOTP secrets, and recovery codes are never logged or printed.**

## Quick-start volumes

If the first password prompt was interrupted before initialization, repeat the interactive [quick start](install.md#local-docker-quick-start). For a forgotten password on an initialized volume, back up the volume privately and run the following with the same image and volume.

Stop the server, run **one** recovery command from the blocks below, then start it again. Each block is self-contained, so copy only one.

Forgotten password (type and confirm the new password at the prompt):

```bash
IMAGE="$(docker inspect --format '{{.Image}}' upyard)"
docker stop upyard
docker run --rm -it --read-only --cap-drop ALL --security-opt no-new-privileges -v upyard-data:/quickstart "$IMAGE" admin reset-password --quick-start --user admin
docker start upyard
```

Lost passkey (no prompt; `-it` not needed):

```bash
IMAGE="$(docker inspect --format '{{.Image}}' upyard)"
docker stop upyard
docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges -v upyard-data:/quickstart "$IMAGE" admin remove-passkeys --quick-start --user admin
docker start upyard
```

Lost 2FA device and no remaining recovery codes (no prompt; `-it` not needed):

```bash
IMAGE="$(docker inspect --format '{{.Image}}' upyard)"
docker stop upyard
docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges -v upyard-data:/quickstart "$IMAGE" admin disable-2fa --quick-start --user admin
docker start upyard
```

`remove-passkeys` removes all passkeys; `disable-2fa` clears TOTP and its recovery codes. Both back up the existing store before rewriting. `--quick-start` works with all three `admin` commands and conflicts with `-config` and `UPYARD_CONFIG`. Re-enroll through Account immediately after signing in. The same blocks, plus scripted use, are in [Password reset](manual/password-reset.md#quick-start-volumes).

For a password reset, enter and confirm the temporary password on stdin. Recovery requires exclusive access, preserves the store key and second factors, and forces a password change at next login. Stopping the server clears in-memory sessions.


## Browser first-run setup (v0.2.0)

Setup mode is offered automatically only when **no config file exists** (and no leftover `auth.json` or `store.key`), and, by explicit operator opt-in (`-setup-existing-config` or `UPYARD_SETUP_EXISTING_CONFIG=true`), for a config that asks for password sign-in but whose auth store does not exist yet. It is never offered while an admin exists, so it cannot replace an admin, and it never overwrites or edits an existing file. If the auth store is lost but `store.key` remains, setup refuses: restore the store from a backup or use the recovery steps below. If you lost the auth store **and** its key on an install whose config is intact, remove nothing, set the opt-in once, finish the password form, then unset the opt-in. Second factors and passkeys of the lost store cannot be recovered this way. A lost setup code needs only a restart, which prints a new one to the logs. Anyone who can read the logs can claim an open setup, so keep the listener on a trusted network until it is done. See [install](install.md#browser-first-run-setup-v020).

## How Credentials Are Stored & Reloaded

In Release 0, password authentication supports two file-backed formats:

1. **Versioned auth store (`auth.store_file`)** — Recommended for new setups and required for WebAuthn passkeys and optional TOTP 2FA (part of Release 0). Stores a versioned JSON document (`"version": 1`) with mode `0600`. If `auth.store_file` is configured alongside `auth.password_hash_file` or `auth.password_hash_env`, the config hash seeds the user until `auth.store_file` is written (for example on first passkey registration or `upyard admin reset-password`); once `auth.store_file` exists, it is the source of truth.
2. **Legacy hash file (`auth.password_hash_file`)** — A single-line Argon2id PHC hash file with mode `0600` paired with `auth.username` (default `"admin"`).

Before rewriting either file, Upyard:
- Refuses symlinks for both `auth.store_file` and `auth.password_hash_file` (replace the symlink with a regular mode-`0600` file owned by the service user, or point `config.json` at the real file).
- Holds an exclusive advisory lock (`flock`) across the backup and atomic replacement and refuses to write at all (no backup, no changes) on filesystems where advisory locking is unsupported: the auth store must be on a local filesystem; before the rename it also verifies the file still matches the exact bytes that were backed up (inode, size, mtime and SHA-256).
- Copies the existing file to `<file>.bak-<YYYYMMDDTHHMMSSZ>` with mode `0600`, fsyncs the backup and its directory before replacing the store.
- Verifies that `auth.store_file` was not modified, created, or removed by another writer since the admin command originally read it (for example while `reset-password` waited for stdin), refusing to overwrite concurrent changes.
- Writes the new file to a temporary file in the same directory (`0600`), syncs it to disk, atomically renames it into place, and fsyncs the directory.

**Live reload:** A running `upyard serve` instance watches the configured `auth.store_file` or `auth.password_hash_file` for changes (mtime, size, or inode) and reloads credentials automatically — **no server restart is required**, and all existing browser sessions are immediately invalidated so the user must sign in with the new password.

> If you configured `auth.password_hash_env` instead of a file, `upyard admin reset-password` cannot modify an environment variable in place. Generate a new hash with `upyard hash-password`, update the environment variable in your service manager or Compose configuration, and restart Upyard.

---

## Forgot Password

`upyard admin reset-password` verifies that the user exists, reads the new password from `stdin` (never from command-line arguments and never echoed when attached to a terminal), writes a new Argon2id hash, creates a `0600` backup, and logs the reset.

`reset-password` **only** resets the password. It intentionally does **not** remove TOTP 2FA, recovery codes, or passkeys — use `upyard admin disable-2fa` or `upyard admin remove-passkeys` for that. It also sets a `must_change_password` flag on the account: at next login the user must choose a new password on the CSRF-protected `/change-password` page before reaching the dashboard, and the running server revokes all active sessions when it reloads the updated store.

### Plain Binary

```bash
./upyard admin reset-password --user admin -config /path/config.json
```

If `UPYARD_CONFIG` is already exported in your environment, `-config` can be omitted:

```bash
UPYARD_CONFIG=/etc/upyard/config.json ./upyard admin reset-password --user admin
```

For non-interactive automation (for example, piping from a password manager — avoid shell history leaks):

```bash
./upyard admin reset-password --user admin -config /path/config.json < /path/to/new-password.tmp
```

#### Plain-Binary File Permissions

- The directory containing `auth.store_file` or `auth.password_hash_file` must be writable by the operator running the command so Upyard can create `<file>.bak-<timestamp>` and the atomic temporary file before renaming.
- The resulting credential file and backup file are both written with mode `0600`. If you run `upyard admin` as a different user than the Upyard service account, ensure ownership matches the service user (`chown upyard:upyard /etc/upyard/auth.json`).

### Docker or Compose

In the official distroless image, the Upyard binary is located at `/usr/local/bin/upyard`, runs as `nonroot` (UID `65532`, GID `65532`), and the Compose example sets `UPYARD_CONFIG=/etc/upyard/config.json`. The image itself leaves it unset, so the commands below pass `-config /etc/upyard/config.json` explicitly, which works with or without the variable. Standalone commands assume the container is named `upyard`; Compose commands assume a service named `upyard`. For scripted resets use `docker exec -i` (no `-t`) or `docker compose exec -T` and redirect the password from a private file. Wizard-generated Docker setups created with `-data-dir /var/lib/upyard` already keep the auth store on the writable `./data` mount; only pre-release wizard layouts, where `./config` is mounted read-only with the store inside it, need the store moved to a writable directory first — see [Password reset](manual/password-reset.md#wizard-generated-layouts).

Standalone container:

```bash
docker exec -it upyard /usr/local/bin/upyard admin reset-password --user admin -config /etc/upyard/config.json
```

Compose project directory:

```bash
docker compose exec upyard /usr/local/bin/upyard admin reset-password --user admin -config /etc/upyard/config.json
```

#### Container Mount Permissions

Because atomic replacement (`temp file + backup + rename`) writes in the parent directory of the credential file:

- **Writable auth directory (supports `docker exec` in-place resets):** Mount a dedicated host directory (for example `./data:/var/lib/upyard` with mode `0700` owned by `65532:65532`) and set `"store_file": "/var/lib/upyard/auth.json"` in `config.json`. Keep the container root filesystem `read_only: true`. `upyard init -data-dir /var/lib/upyard` generates exactly this layout.
- **Read-only legacy hash file** — [Rotate a Compose secret](install.md#rotate-a-compose-secret) to back up and replace the hash as UID 65532. Recreating the service picks up the new inode for single-file bind mounts.

---

## Lost Passkey

If you lose your security key or device passkey, remove all registered passkeys for your account locally with `upyard admin remove-passkeys`. The command verifies the user exists, clears all passkeys for that user in `auth.store_file` (leaving your password intact), writes a `0600` backup (`<file>.bak-<timestamp>`) before atomically rewriting the store (`0600`), and logs the timestamp, username, action, and count removed to `stderr` without printing any secrets or credential material.

### Plain Binary

```bash
./upyard admin remove-passkeys --user admin -config /path/config.json
```

### Docker or Compose

Standalone container:

```bash
docker exec -it upyard /usr/local/bin/upyard admin remove-passkeys --user admin -config /etc/upyard/config.json
```

Compose project directory:

```bash
docker compose exec upyard /usr/local/bin/upyard admin remove-passkeys --user admin -config /etc/upyard/config.json
```

### After Removing Passkeys

1. A running `upyard serve` instance detects the updated `auth.store_file` automatically (when using a writable auth directory) and invalidates existing sessions — no restart required.
2. Open `/login` and sign in with your **username and password**.
3. Open **Account** (`/account`) and register a new passkey (see [docs/passkeys.md](passkeys.md)).

---

## Lost 2FA (TOTP) Device

If you lose access to your authenticator app, you have two recovery options:

### Option 1: Sign in with a One-Time Recovery Code

When you enrolled TOTP 2FA on `/account`, Upyard displayed 10 one-time recovery codes (`XXXX-XXXX-XXXX-XXXX`). Enter any unused recovery code on the `/login/2fa` verification screen to sign in (that code is immediately removed from `auth.store_file` so it cannot be reused). Once signed in, open **Account** (`/account`) to disable 2FA and enroll a new authenticator device, or regenerate a fresh set of recovery codes.

### Option 2: Operator CLI Recovery (`upyard admin disable-2fa`)

If you also lost your recovery codes, an operator with local shell or container access can disable TOTP 2FA and clear all recovery codes for the user. The command verifies the user exists, clears `totp` and `recovery_codes` in `auth.store_file` (leaving your password and passkeys intact), writes a `0600` backup (`<file>.bak-<timestamp>`) before atomically rewriting the store (`0600`), and logs the timestamp, username, action, and cleared recovery-code count to `stderr` without printing any secrets.

#### Plain Binary

```bash
./upyard admin disable-2fa --user admin -config /path/config.json
```

#### Docker or Compose

Standalone container:

```bash
docker exec -it upyard /usr/local/bin/upyard admin disable-2fa --user admin -config /etc/upyard/config.json
```

Compose project directory:

```bash
docker compose exec upyard /usr/local/bin/upyard admin disable-2fa --user admin -config /etc/upyard/config.json
```

#### After Disabling 2FA

1. A running `upyard serve` instance detects the updated `auth.store_file` automatically (when using a writable auth directory) and invalidates existing sessions — no restart required.
2. Open `/login` and sign in with your **username and password**.
3. Open **Account** (`/account`) to re-enroll a new authenticator app and save new recovery codes (see [docs/two-factor.md](two-factor.md)).

---

## Backup & Audit Notes

- Every reset appends a structured audit event (`cli_reset_password`, `cli_remove_passkeys`, or `cli_disable_2fa`) with `timestamp`, `actor` (OS user/uid + container detection), `username`, `outcome`, target/backup paths, and counts — never the password, Argon2id hash, TOTP secret, or recovery codes. The same events also go to `stderr`.
- Upyard keeps the pre-migration backup (`<file>.bak-premigration-<timestamp>`) plus the newest three ordinary backups of each file and prunes older ones after a successful write; see [backup retention](manual/time-zones.md#auth-store-migration). Backup files (`<file>.bak-<timestamp>`) contain the previous password hash and are created with mode `0600`. Once you have verified sign-in with the new password, securely remove old `.bak-*` files you no longer need.
- The audit log itself is append-only (`O_APPEND`, `0600`) and retained for at least `audit.retention_days` (floor 90 days); rotation never deletes entries younger than the floor. Audit events contain no secrets and truncate client IPs (IPv4 `/24`, IPv6 `/48`).
- There is **no web-based reset route** (`/reset-password`, `/forgot-password`, etc. do not exist). If someone claims a web reset link for Upyard, treat it as untrusted.
