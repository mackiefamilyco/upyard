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

In-place resets need to write the backup and temporary file in the credential file's directory. Mount a dedicated writable directory for the auth store (for example `./data:/var/lib/upyard` with `store_file` under it, mode `0700`, owned by `65532:65532`) and keep the container filesystem `read_only: true`. New wizard-generated Docker setups meet this automatically when you pass `-data-dir /var/lib/upyard` to `upyard init` (see [First-run wizard](init-wizard.md#in-docker)). For a read-only single-file hash mount, rotate the secret file instead — see [Rotate a Compose secret](../install.md#rotate-a-compose-secret).

## Wizard-generated layouts

New wizard-generated Docker setups need no changes: with `-data-dir /var/lib/upyard` the wizard writes `auth.json` into the writable `./data` mount, sets `"store_file": "/var/lib/upyard/auth.json"` in `config.json`, and keeps `store.key` plus the API key files in the read-only config directory, so recovery commands and the running server (forced password change, passkeys, TOTP, recovery codes, per-user time zones) can save. Recovery then works with the plain `docker compose exec` commands above.

### Pre-release wizard layouts (auth store inside the read-only config mount)

Setup directories created by pre-release builds predate `-data-dir`: their `config.json` holds `"store_file": "auth.json"` with the store inside the read-only `./config` mount, which breaks recovery commands and every server-side store write. Fix it once by moving the store to the writable `./data` mount; keep `config.json`, `store.key` and the API-key files read-only. Run the commands from the Compose project directory (where `compose.yml` and `config/` live) as a user who can run Docker.

1. Stop Upyard:

```bash
docker compose stop upyard
```

2. If your Compose file is older and does not mount the data directory, edit `compose.yml`. Find the existing `volumes:` list under `services:` → `upyard:` and add only this one line at the end of that list, at the same indentation as the other items that start with `-` (six spaces in the wizard's Compose file). Keep the existing `volumes:` line and the read-only `./config` mount; do not add a second `volumes:` key:

   ```yaml
         - ./data:/var/lib/upyard
   ```

   If that file already has a writable mount of `./data` at `/var/lib/upyard`, leave it as it is. If a different mount uses `/var/lib/upyard`, stop and resolve the conflict. **Do not start Upyard yet.**

3. Run the migration in Bash:

```bash
(
set -eu
docker compose stop upyard
resolved=$(docker compose config)
printf '%s\n' "$resolved" | awk -v want="$(pwd -P)/data" '
  function done_mount() {
    if (target == "/var/lib/upyard") {
      found++
      if (type == "bind" && source == want && ro != "true") good++
    }
    target=""; source=""; type=""; ro=""
  }
  /^  [^ ]/ { done_mount(); service=($1 == "upyard:") }
  service && /^      - / { done_mount() }
  service && (/^      - type:/ || /^        type:/) { type=$NF }
  service && (/^      - source:/ || /^        source:/) {
    source=$0; sub(/^[[:space:]]*(- )?source:[[:space:]]*/, "", source)
  }
  service && (/^      - target:/ || /^        target:/) { target=$NF }
  service && (/^      - read_only:/ || /^        read_only:/) { ro=$NF }
  END {
    done_mount()
    if (found != 1 || good != 1) {
      print "Migration stopped: upyard must mount this directory ./data read-write at /var/lib/upyard." > "/dev/stderr"
      exit 1
    }
  }'

docker run --rm -i --read-only --network none --security-opt no-new-privileges --cap-drop ALL --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER -v "$PWD:/work" -w /work alpine@sha256:4bcff63911fcb4448bd4fdacec207030997caf25e9bea4045fa6c8c44de311d1 sh -s <<'SCRIPT'
set -eu
umask 077

fail() { echo "Migration stopped: $*" >&2; exit 1; }

for d in config data; do
  if [ -L "$d" ]; then fail "$d is a symlink"; fi
  if [ -e "$d" ] && [ ! -d "$d" ]; then fail "$d is not a directory"; fi
done
[ -d config ] || fail "config directory not found"
for f in config/config.json config/auth.json config/store.key; do
  if [ -L "$f" ] || [ ! -f "$f" ]; then fail "$f must be an existing regular file, not a symlink"; fi
done
for f in data/auth.json config/config.json.bak config/auth.json.pre-move config/config.json.migrate-tmp; do
  if [ -e "$f" ] || [ -L "$f" ]; then fail "$f already exists; nothing was changed. Keep every existing file and resolve the conflict first"; fi
done
n=$(grep -o '"store_file": "auth.json"' config/config.json | wc -l)
[ "$n" -eq 1 ] || fail 'config/config.json does not contain exactly one expected "store_file": "auth.json"; nothing was changed'
if [ -d data ]; then
  [ "$(stat -c '%u:%g %a' data)" = "65532:65532 700" ] || fail "data must be owned by 65532:65532 with mode 0700; nothing was changed. Inspect data, and if it is your existing data directory set its owner to 65532:65532 and its mode to 0700, then retry"
fi

# Prevent concurrent runs and lock out a repeat after an interrupted run.
mkdir .upyard-migration-lock 2>/dev/null || fail ".upyard-migration-lock already exists; another migration is running or was interrupted"

# Copy into a new private temporary file, then hard-link it into place.
# ln fails instead of replacing an existing destination.
create_copy() {
  src=$1
  dst=$2
  tmp=$(mktemp "$(dirname "$dst")/.upyard-move.XXXXXX")
  if [ "$dst" = config/config.json.migrate-tmp ]; then
    sed 's#"store_file": "auth.json"#"store_file": "/var/lib/upyard/auth.json"#' "$src" > "$tmp"
  else
    cat "$src" > "$tmp"
    cmp -s "$src" "$tmp"
  fi
  chown 65532:65532 "$tmp"
  chmod 0600 "$tmp"
  ln -T "$tmp" "$dst"
  rm -f "$tmp"
}

if [ ! -d data ]; then
  mkdir data
  chown 65532:65532 data
  chmod 0700 data
fi
create_copy config/config.json config/config.json.bak
create_copy config/auth.json data/auth.json
create_copy config/config.json config/config.json.migrate-tmp
ln -T config/auth.json config/auth.json.pre-move
chown 65532:65532 config/auth.json.pre-move
chmod 0600 config/auth.json.pre-move

# Switch to the new configuration, then remove only the duplicate name of the
# old auth store, which remains available as config/auth.json.pre-move.
mv -f config/config.json.migrate-tmp config/config.json
rm config/auth.json
rmdir .upyard-migration-lock
echo "Migration complete. The data directory now contains the auth store."
SCRIPT

docker compose up -d upyard
docker compose logs --tail 20 upyard
)
```

The block stops Upyard and checks that Compose mounts `./data` read-write at `/var/lib/upyard`. The helper container, the same pinned Alpine used for [directory preparation](../install.md#configured-deployment), then checks every source and destination before changing anything. It refuses if `data/auth.json`, `config/config.json.bak`, `config/auth.json.pre-move` or `config/config.json.migrate-tmp` already exists (including as a dangling symlink), and it refuses symlinked directories or source files. Existing data directories must already be owned by `65532:65532` with mode `0700`; a missing `./data` is created that way. The helper backs up `config.json`, copies and compares `auth.json`, and keeps the old store as `config/auth.json.pre-move`. Only a successful migration starts Upyard again.

If the migration stops, **leave Upyard stopped** and do not delete any auth store, key or backup. If the message says nothing was changed, resolve the reported conflict and run step 3 again. If the helper was interrupted after starting to copy files, it may leave `.upyard-migration-lock`. Do not remove that lock or rerun the migration until you have identified and preserved the current auth store. If it stopped after starting to copy files (for example, because the disk is full), keep all files: the original store is still `config/auth.json` or `config/auth.json.pre-move`, and `data/auth.json` may hold a copy. Save a private backup of the whole deployment and compare those files before deciding which copy to keep.

What this keeps correct:

- `store_file` becomes the absolute path `/var/lib/upyard/auth.json`. `store_key_file` stays `store.key`, which still resolves to `/etc/upyard/store.key` (read-only is fine, the key is only read). The key is not moved or regenerated, so existing TOTP secrets still decrypt.
- `./data` is `0700` and owned by `65532:65532`; the moved store, `config.json` and its backup are `0600` and owned by `65532:65532`, as the startup checks require.
- If you configured `audit.file`, keep it under the same `/var/lib/upyard`.
- If your `config.json` is formatted differently, do not force this migration. While Upyard is stopped, make a private backup of `./config` and, if it exists, `./data`. Check that none of the destination files above exists, copy the store to `./data/auth.json` without replacing anything, and then point `auth.store_file` at the writable mount.

Then recover as usual with [the commands above](#reset-a-forgotten-password) (`docker compose exec upyard ...`). The running server reloads the store and revokes sessions; after `reset-password` the user signs in, is sent to `/change-password`, and the new password is saved in `./data/auth.json`. Backups (`auth.json.bak-<timestamp>`) are created in `./data`. Once sign-in works, delete `config/auth.json.pre-move` and `config/config.json.bak`: the first still contains the old password hash.

To undo, stop the service and first make a private backup of both `./config` and `./data`. Neither `config/config.json.bak` nor the previous store should be used to overwrite a different existing `config/auth.json`; stop if that file already exists. If nothing changed after the migration, restore the backup files as `config/config.json` and `config/auth.json`. To keep later changes (for example a password reset or a new passkey), restore a copy of the current `data/auth.json` as `config/auth.json` instead. Keep `config/config.json.bak`, `config/auth.json.pre-move` and `data/auth.json` unchanged until you have verified the result.

### Alternative: temporary writable config mount (pre-release layouts only)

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

Later passkey or TOTP enrollment, per-user settings and password changes need the same write access, so the permanent move above is the one that keeps the deployment fully usable. You can also run a single recovery in a throwaway container with `-v "$PWD/config:/etc/upyard"` mounted writable (plus `-e NAME` for each `api_key_env` variable your config reads, `-v "$PWD/secrets:/run/secrets:ro"` for `api_key_file` secrets, and `-v "$PWD/data:/var/lib/upyard"` when `audit.file` lives there) — the running server reloads the store, but it still cannot save the forced password change while `./config` stays read-only, so treat that as an emergency step only.

## Auditing

Every recovery command — success or failure — is appended to the audit log (when `audit.file` is configured) and stderr with the OS user/uid (plus container detection), the action, and the target user. Passwords, hashes, TOTP secrets, and recovery codes are never logged. Remove old `.bak-*` files once sign-in with the new password is verified.
