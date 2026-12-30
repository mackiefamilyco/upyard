# Password reset

Upyard intentionally has **no web-based password reset** — there is no `/forgot-password` route, and any e-mail or link claiming to reset an Upyard password is untrusted. Recovery is a local operator action through the `upyard admin` CLI, run with shell or container access as the service user (UID `65532` in the container).

All three recovery commands — `reset-password`, `remove-passkeys` and `disable-2fa` — accept either `-config <path>` or `--quick-start`. Pick the section that matches how you deployed Upyard.

## Quick-start volumes

If you started Upyard with `serve --quick-start` (named volume `upyard-data` at `/quickstart`, container named `upyard`, no config file), there is no config path to pass. Stop the container and run the command against the same image and volume. The volume is locked exclusively during the run, so the server must be stopped; do **not** combine `--quick-start` with `-config` or `UPYARD_CONFIG` (the command refuses). Back up the whole volume privately first (see [Backup & restore](backup-restore.md)).

Each block below is self-contained (stop, one recovery, start); copy only the one you need.

Forgotten password (type and confirm the new password at the prompt):

```bash
IMAGE="$(docker inspect --format '{{.Image}}' upyard)"
docker stop upyard
docker run --rm -it --read-only --cap-drop ALL --security-opt no-new-privileges -v upyard-data:/quickstart "$IMAGE" admin reset-password --quick-start --user admin
docker start upyard
```

Lost passkey (no prompt; `-it` not required):

```bash
IMAGE="$(docker inspect --format '{{.Image}}' upyard)"
docker stop upyard
docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges -v upyard-data:/quickstart "$IMAGE" admin remove-passkeys --quick-start --user admin
docker start upyard
```

Lost 2FA device and recovery codes (no prompt; `-it` not required):

```bash
IMAGE="$(docker inspect --format '{{.Image}}' upyard)"
docker stop upyard
docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges -v upyard-data:/quickstart "$IMAGE" admin disable-2fa --quick-start --user admin
docker start upyard
```

For scripted use, `reset-password` reads one password line from stdin: use `-i` (not `-t`) and redirect `< /path/to/new-password.tmp`. `remove-passkeys` and `disable-2fa` read nothing from stdin. `IMAGE` is the image ID of the existing container, so the commands run the exact image that created the volume. The volume must already be initialized; on an uninitialized one the commands fail with "cannot recover an uninitialized volume" (repeat the interactive [quick start](../install.md#local-docker-quick-start) instead). All three keep the store key and the other credentials, back up the store before rewriting it, and stopping the server clears in-memory sessions.

## Reset a forgotten password

For deployments with a config file. The official image leaves `UPYARD_CONFIG` unset, so the container commands pass `-config /etc/upyard/config.json` explicitly — the path used by the Compose and wizard examples (`./config` mounted at `/etc/upyard`). Adjust it if you mounted your config elsewhere. The standalone commands assume the container is named `upyard`; the Compose commands assume the service is named `upyard` and are run from the project directory.

Plain binary:

```bash
sudo -u upyard /usr/local/bin/upyard admin reset-password --user admin -config /etc/upyard/config.json
```

Standalone container:

```bash
docker exec -it upyard /usr/local/bin/upyard admin reset-password --user admin -config /etc/upyard/config.json
```

Compose project directory:

```bash
docker compose exec upyard /usr/local/bin/upyard admin reset-password --user admin -config /etc/upyard/config.json
```

The command verifies the user exists, reads the **new password from stdin** (never from command-line arguments, never echoed on a terminal), writes a new Argon2id hash, and creates a mode-`0600` backup (`<file>.bak-<timestamp>`) before atomically rewriting the credential file. For automation, pipe one password line in from a private file: `docker exec -i upyard /usr/local/bin/upyard admin reset-password --user admin -config /etc/upyard/config.json < /path/to/new-password.tmp` (use `-i` without `-t`; with Compose use `docker compose exec -T`).

What it does and does not do:

- Sets `must_change_password`: at next login the user must choose a new password on the CSRF-protected `/change-password` page before reaching the dashboard.
- Revokes all active sessions when the running server reloads the updated store (live reload needs no restart).
- **Leaves TOTP 2FA, recovery codes, and passkeys untouched** — use the commands below for lost factors.

If your config uses `auth.password_hash_env` instead of a file, the CLI cannot edit an environment variable: generate a new hash with `upyard hash-password`, update the variable in your service manager or Compose file, and restart.

## Lost passkey or lost 2FA device

- **`upyard admin remove-passkeys --user admin`** — clears all registered passkeys (password stays valid). Sign in with the password, then register a new passkey on `/account`.
- **`upyard admin disable-2fa --user admin`** — clears TOTP and all recovery codes (password and passkeys stay valid). Re-enroll on `/account`.
- If you still have a recovery code, you can skip the CLI entirely: sign in at `/login/2fa` with the code, then manage 2FA on `/account`.

Lost passkey:

Plain binary:

```bash
sudo -u upyard /usr/local/bin/upyard admin remove-passkeys --user admin -config /etc/upyard/config.json
```

Standalone container:

```bash
docker exec -i upyard /usr/local/bin/upyard admin remove-passkeys --user admin -config /etc/upyard/config.json
```

Compose project directory:

```bash
docker compose exec upyard /usr/local/bin/upyard admin remove-passkeys --user admin -config /etc/upyard/config.json
```

Lost 2FA device and recovery codes:

Plain binary:

```bash
sudo -u upyard /usr/local/bin/upyard admin disable-2fa --user admin -config /etc/upyard/config.json
```

Standalone container:

```bash
docker exec -i upyard /usr/local/bin/upyard admin disable-2fa --user admin -config /etc/upyard/config.json
```

Compose project directory:

```bash
docker compose exec upyard /usr/local/bin/upyard admin disable-2fa --user admin -config /etc/upyard/config.json
```

Neither command reads stdin, so no `-t` is needed (`docker compose exec -T` is fine in scripts). For quick-start volumes use the [stopped-volume commands above](#quick-start-volumes).

Full details are in the [operator recovery guide](../recovery.md).

## Container mount requirements

In-place resets need to write the backup and temporary file in the credential file's directory. Mount a dedicated writable directory for the auth store (for example `./data:/var/lib/upyard` with `store_file` under it, mode `0700`, owned by `65532:65532`) and keep the container filesystem `read_only: true`. The wizard-generated layout does not meet this until you [move the store](#wizard-generated-layout-read-only-config-mount). For a read-only single-file hash mount, rotate the secret file instead — see [Rotate a Compose secret](../install.md#rotate-a-compose-secret).

## Wizard-generated layout (read-only config mount)

`upyard init` puts `auth.json` next to `config.json` (`"store_file": "auth.json"`, `"store_key_file": "store.key"`, both resolved relative to the config file's directory), and the Compose snippet mounts that directory read-only at `/etc/upyard`. A read-only store breaks more than recovery:

- `docker exec` / `docker compose exec` recovery commands cannot write the backup and the new store, and fail.
- The running server also writes the auth store (temporary file and backup in the same directory, then an atomic rename). With a read-only mount it cannot save the forced password change at `/change-password`, a new passkey, TOTP enrollment or its recovery codes, or per-user settings such as the time zone.

So a one-off writable reset alone is not enough: the user would be forced to change the password and then be unable to save it. Pick one of the two procedures below. Run the commands from the Compose project directory (where `compose.yml`, `config/` and `data/` live) as a user who can run Docker.

### Recommended: move the auth store to a writable `./data`

Do this once. It keeps `config.json`, `store.key` and the API-key files read-only and puts only the auth store in the directory the compose file already mounts as `./data:/var/lib/upyard`. Afterwards every recovery command works with plain `docker compose exec`, and the password change and re-enrollment after a reset succeed.

The helper container is the same pinned Alpine used for [directory preparation](../install.md#configured-deployment). It backs up `config.json`, keeps the old store as `config/auth.json.pre-move`, and refuses to run a second time (the check for the old `store_file` value fails once the move is done), so nothing is overwritten.

```bash
docker compose stop upyard
docker run --rm -i --read-only --network none --security-opt no-new-privileges --cap-drop ALL --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER -v "$PWD:/work" -w /work alpine@sha256:4bcff63911fcb4448bd4fdacec207030997caf25e9bea4045fa6c8c44de311d1 sh -s <<'SCRIPT'
set -eu
umask 077
test ! -L data
grep -q '"store_file": "auth.json"' config/config.json
test ! -e data/auth.json
mkdir -p data
chown 65532:65532 data
chmod 0700 data
cp -p config/auth.json data/auth.json
cp -p config/config.json config/config.json.bak
sed -i 's#"store_file": "auth.json"#"store_file": "/var/lib/upyard/auth.json"#' config/config.json
chown 65532:65532 data/auth.json config/config.json config/config.json.bak
chmod 0600 data/auth.json config/config.json config/config.json.bak
mv config/auth.json config/auth.json.pre-move
SCRIPT
docker compose up -d upyard
docker compose logs --tail 20 upyard
```

What this keeps correct:

- `store_file` becomes the absolute path `/var/lib/upyard/auth.json`. `store_key_file` stays `store.key`, which still resolves to `/etc/upyard/store.key` (read-only is fine, the key is only read). The key is not moved or regenerated, so existing TOTP secrets still decrypt.
- `./data` is `0700` and owned by `65532:65532`; the moved store, `config.json` and its backup are `0600` and owned by `65532:65532`, as the startup checks require. If you mount `./data` at another path, use that path in `store_file`.
- If you configured `audit.file`, keep it under the same `/var/lib/upyard`.
- If the helper's `grep` fails, your `config.json` is formatted differently or already migrated. Edit `auth.store_file` by hand to `/var/lib/upyard/auth.json` instead, after copying `auth.json` into `./data` with the same mode and owner.

Then recover as usual with [the commands above](#reset-a-forgotten-password) (`docker compose exec upyard ...`). The running server reloads the store and revokes sessions; after `reset-password` the user signs in, is sent to `/change-password`, and the new password is saved in `./data/auth.json`. Backups (`auth.json.bak-<timestamp>`) are created in `./data`. Once sign-in works, delete `config/auth.json.pre-move` and `config/config.json.bak`: the first still contains the old password hash.

To undo, stop the service, restore `config/config.json.bak` as `config.json` and `config/auth.json.pre-move` as `auth.json` (copy a newer `data/auth.json` over it if you want to keep later changes), then start the service.

### Alternative: temporary writable config mount

If you prefer not to change the layout, restart the server with the config directory writable only for the recovery window. Save this next to `compose.yml` as `compose.writable.yml`; Compose replaces the volume with the same `/etc/upyard` target, so only that mount changes:

```yaml
services:
  upyard:
    volumes:
      - ./config:/etc/upyard
```

```bash
docker compose -f compose.yml -f compose.writable.yml up -d upyard
```

Run the recovery command with `docker compose exec` ([above](#reset-a-forgotten-password)), then **finish the follow-up while this is still running**: for a password reset, sign in and set the new password at `/change-password`; for a lost passkey or 2FA device, sign in and re-enroll on `/account`. Afterwards return to the read-only mount:

```bash
docker compose up -d upyard
rm compose.writable.yml
```

Later passkey or TOTP enrollment, per-user settings and password changes need the same write access, so the permanent move above is the one that keeps the deployment fully usable.

### One-off reset while the server keeps running

You can also run the reset itself in a separate container with the directory mounted writable. The running server reloads the store, but with `./config` still read-only it cannot save the forced password change, so follow it with the temporary writable restart above (or use the recommended move). Set `IMAGE` to the image your service uses:

```bash
IMAGE="ghcr.io/mackiefamilyco/upyard:0.1.0@sha256:<DIGEST>"
docker run --rm -it --user 65532:65532 --read-only --cap-drop ALL --security-opt no-new-privileges \
  -v "$PWD/config:/etc/upyard" "$IMAGE" admin reset-password --user admin -config /etc/upyard/config.json
```

Replace `reset-password` with `remove-passkeys` or `disable-2fa` for the other two (those need no terminal, so drop `-it`; for a scripted password use `-i` without `-t` and redirect from a private file). Two details of this container:

- The command loads the full config, so any secret the config reads from an environment variable (for example `api_key_env` on an instance) must be present in this container or the load fails. Forward each name from your shell without putting the value on the command line, for example `-e KUMA_API_KEY` (use the names from your `config.json` and Compose `environment:`). Files under `/run/secrets` referenced by `api_key_file` need the matching `-v "$PWD/secrets:/run/secrets:ro"`.
- If you configured `audit.file` under `/var/lib/upyard`, also mount `-v "$PWD/data:/var/lib/upyard"` so the event can be written.

## Auditing

Every recovery command — success or failure — is appended to the audit log (when `audit.file` is configured) and stderr with the OS user/uid (plus container detection), the action, and the target user. Passwords, hashes, TOTP secrets, and recovery codes are never logged. Remove old `.bak-*` files once sign-in with the new password is verified.
