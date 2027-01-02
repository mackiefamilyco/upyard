# First-run wizard

`upyard init` is the fastest first run. It interactively writes a validated configuration plus all private key files next to it, and the auth store (next to the config, or in `-data-dir` when given), refuses to overwrite anything, and finishes by running `upyard check` against every configured instance.

```bash
sudo -u upyard /usr/local/bin/upyard init -config /etc/upyard/config.json
```

!!! tip "Run it as the service user"
    Run the wizard as the account that will run `upyard serve` (UID `65532` in the container) so every generated file stays owned by that user and keeps mode `0600`.

!!! tip "Pick a dedicated directory"
    Without `-config` (and without `UPYARD_CONFIG`), the wizard targets `./config.json` in the current directory — often your home or project directory, which the safety checks refuse to treat as private. Point it at its own directory instead, e.g. `upyard init -config ./upyard-data/config.json`; a missing directory is created with mode `0700`.

!!! tip "Docker: put the auth store on the writable data mount"
    Containers mount the config directory read-only, but the server must write the auth store (password changes, passkeys, TOTP, recovery codes, per-user time zones) and the recovery commands must write it too. Pass `-data-dir /var/lib/upyard` so the wizard writes `auth.json` there and points `auth.store_file` at that absolute path, while `store.key` and the API key files stay in the read-only config directory. The data directory is checked with the same private-directory rules as the config directory (real directory, owned by the running user, mode `0700`, no symlinks; a missing one is created that way).

## In Docker

The image's entrypoint is `upyard`, so `init` is passed as the container command. The wizard only writes into real directories owned by `65532:65532` with mode `0700`; the first `docker run` below prepares `./config` and `./data` that way (it refuses a symlinked directory and never changes anything recursively). Run both commands from an empty deployment directory:

```bash
IMAGE="ghcr.io/mackiefamilyco/upyard:0.1.1@sha256:b19f38d2752e73d7cbcba2397fc8be6eba78780f32cfebb0d528407f4f14c94c"
docker run --rm --read-only --network none --security-opt no-new-privileges --cap-drop ALL --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER -v "$PWD:/setup" -w /setup alpine@sha256:4bcff63911fcb4448bd4fdacec207030997caf25e9bea4045fa6c8c44de311d1 sh -ec 'for d in config data; do test ! -L "$d"; done; umask 077 && mkdir -p config data && chown 65532:65532 config data && chmod 0700 config data'
docker run --rm -it --user 65532:65532 --read-only --cap-drop ALL --security-opt no-new-privileges \
  -v "$PWD/config:/setup" -v "$PWD/data:/var/lib/upyard" -w /setup \
  "$IMAGE" init -config /setup/config.json -data-dir /var/lib/upyard
```

The image is pinned to the signed v0.1.1 index digest. Keep `-it`: the hidden API-key and password prompts need a terminal (`-t`). Answer `0.0.0.0:8080` for the listen address so the published port works. The files land in `./config` and `./data` on the host; mount `config` read-only at `/etc/upyard` and `data` read-write at `/var/lib/upyard` for `serve` (see [Start Upyard after the wizard](installation.md#start-upyard-after-the-wizard)). Because the auth store already lives on the writable `./data` mount, the running server and the `docker compose exec` recovery commands can save password changes, passkeys, TOTP, recovery codes and per-user time zones with no further changes.

If the wizard reports that some instances failed their first check, it has still saved the configuration. The `./config` directory is private: it is owned by UID/GID `65532:65532` with mode `0700`, and its files have mode `0600`. From the deployment directory, run `sudoedit config/config.json` to fix the URL, TLS settings or the name of an environment variable used for an API key. To replace an API key stored in a file, edit that file the same way, for example `sudoedit config/kuma-1.key`. `sudoedit` saves changes into the existing file and keeps its ownership and permissions; do not change those permissions or replace the file with a copy. Then run this check from the deployment directory before continuing to the start steps below:

```bash
IMAGE="ghcr.io/mackiefamilyco/upyard:0.1.1@sha256:b19f38d2752e73d7cbcba2397fc8be6eba78780f32cfebb0d528407f4f14c94c"
docker run --rm --user 65532:65532 --read-only --cap-drop ALL --security-opt no-new-privileges \
  --mount type=bind,source="$PWD/config",target=/etc/upyard,readonly \
  --mount type=bind,source="$PWD/data",target=/var/lib/upyard,readonly \
  "$IMAGE" check -config /etc/upyard/config.json
```

Do not rerun the wizard over the saved files. The same pinned image applies to this command.

### Start Upyard after the wizard

In the same deployment directory, choose **one** of the following. Use the same pinned image digest you used for the wizard. The wizard already saved its store key and API keys in `./config`, so this setup needs no `./secrets` directory.

**Docker Compose (recommended).** Run this in Bash. It saves [`deploy/compose.wizard.yml`](https://github.com/mackiefamilyco/upyard/blob/main/deploy/compose.wizard.yml) as `compose.yml`, refusing to overwrite an existing file, and starts Upyard.

```bash
(
set -e
set -C
cat > compose.yml <<'YAML'
services:
  upyard:
    image: ghcr.io/mackiefamilyco/upyard:0.1.1@sha256:b19f38d2752e73d7cbcba2397fc8be6eba78780f32cfebb0d528407f4f14c94c
    restart: unless-stopped
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    tmpfs: ["/tmp:noexec,nosuid,nodev,size=16m"]
    ports: ["127.0.0.1:8080:8080"]
    environment:
      # Upyard stores, compares and logs times in UTC; the container defaults
      # to UTC. Set TZ only to change the container clock, not log timestamps.
      # TZ: Europe/Berlin
      UPYARD_CONFIG: /etc/upyard/config.json
    volumes:
      - type: bind
        source: ./config
        target: /etc/upyard
        read_only: true
        bind:
          create_host_path: false
      - type: bind
        source: ./data
        target: /var/lib/upyard
        bind:
          create_host_path: false
    healthcheck:
      test: ["CMD", "/usr/local/bin/upyard", "healthcheck"]
      interval: 30s
      timeout: 5s
      retries: 3
      start_period: 10s
YAML
docker compose up -d
)
```

**Standalone Docker.** If you do not use Compose, run this instead. The container name `upyard` is the one used by the recovery commands in [Password reset](password-reset.md#reset-a-forgotten-password).

```bash
IMAGE="ghcr.io/mackiefamilyco/upyard:0.1.1@sha256:b19f38d2752e73d7cbcba2397fc8be6eba78780f32cfebb0d528407f4f14c94c"
docker run -d --name upyard --restart unless-stopped \
  --user 65532:65532 --read-only --cap-drop ALL --security-opt no-new-privileges \
  --tmpfs /tmp:noexec,nosuid,nodev,size=16m \
  -p 127.0.0.1:8080:8080 \
  -e UPYARD_CONFIG=/etc/upyard/config.json \
  --mount type=bind,source="$PWD/config",target=/etc/upyard,readonly \
  --mount type=bind,source="$PWD/data",target=/var/lib/upyard \
  "$IMAGE" serve
```

Open <http://localhost:8080> and sign in with the username and password you chose in the wizard (`admin` by default). If the page does not open, check `docker compose logs --tail 30 upyard` (Compose) or `docker logs --tail 30 upyard` (standalone Docker). Then read [Backup & restore](backup-restore.md).

The wizard leaves passkeys off. To turn them on, follow [Passkeys](../passkeys.md#configuration). For Docker, add the passkey settings to the existing `auth` object in `./config/config.json` with `sudoedit config/config.json`, and keep your existing `auth.store_file` value (`/var/lib/upyard/auth.json` in the Docker wizard setup) instead of copying the path from the example.

## What it asks

In prompt order:

1. **Listen address** — default `127.0.0.1:8080`; use `0.0.0.0:8080` inside Docker so the container port can be forwarded.
2. **Served over HTTPS or localhost?** — defaults to yes and enables `cookie_secure`. Answer no only for plain-HTTP LAN setups; the wizard warns that session cookies then travel unencrypted.
3. **Enable automatic update checks?** — defaults to no. Yes sets `update_check: true`, which contacts api.github.com at most once a day. See [Update checks & upgrades](upgrades.md).
4. **One block per Uptime Kuma instance:**
    - **Instance name** — unique, `1–64` characters matching `[A-Za-z0-9._-]`; used in filters and MCP arguments.
    - **Uptime Kuma URL** — `https://host[:port]`. A plain `http://` URL additionally asks for explicit consent, which sets `allow_http: true` (see [TLS to Uptime Kuma](tls.md)).
    - **API key storage** — `file` (default; the key is read as hidden input and written to a new `kuma-N.key`, mode `0600`) or `env` (the name of an existing, non-empty environment variable).
    - **Browser `link_url`** (optional) — a browser base such as `https://status.example.com/kuma`; blank means the dashboard links to the polling URL.
    - **TLS preferences** (HTTPS only, in this order): a private **CA file**, then a `tls_fingerprint_sha256` **certificate pin**, then last-resort `tls_skip_verify` with an explicit warning. See [TLS to Uptime Kuma](tls.md).
    - **Add another instance?** — repeat until done.
5. **Admin username** — default `admin`.
6. **Admin password and confirmation** — hidden input; stored only as an Argon2id hash, never in plaintext.

## What it writes

All files are written with mode `0600`. `config.json`, `store.key` and the `kuma-N.key` files land next to the `-config` path; `auth.json` lands next to the config too, unless `-data-dir` was given, in which case it lands in the data directory and the config references it by absolute path:

| File | Location | Contents |
| --- | --- | --- |
| `config.json` | next to `-config` | The generated configuration (relative paths to the sibling files, absolute `auth.store_file` with `-data-dir`) |
| `auth.json` | `-data-dir`, or next to the config by default | Seeded versioned auth store for the admin user |
| `store.key` | next to `-config` | New random 32-byte key (hex) used to encrypt TOTP secrets at rest |
| `kuma-N.key` | next to `-config` | One file per instance when you chose file-based API keys |

The generated `config.json` leaves passkeys off. To turn them on, add the settings described in [Passkeys](../passkeys.md#configuration) to its existing `auth` object. Docker users should keep the existing `auth.store_file` path (`/var/lib/upyard/auth.json` when the wizard used `-data-dir /var/lib/upyard`); the examples on that page use other paths.

Safety properties:

- **Private data directories** — before writing anything, the directory holding the config and (with `-data-dir`) the data directory must each be a real directory owned by the running user with mode `0700` (a missing one is created that way). A symlink — even a dangling one, even addressed with a trailing slash — a directory owned by another user, or a looser mode such as `0755`/`0777` stops the setup with the exact `chmod 0700` / `chown` / `mkdir` fix. The wizard never modifies, re-permissions, or deletes an existing directory or its contents. Symlinks in the *parent* path are checked as well: an ancestor symlink is accepted only when the link is owned by root or the running user **and** the directory containing it is owned by root or the running user and is not group- or other-writable (unless it has the sticky bit, like `/tmp`). That keeps Docker mounts, systemd paths such as `/etc/upyard` and `/var/lib/upyard`, and system links such as macOS `/tmp` → `private/tmp` working, while a link that another account could have planted or redirected stops the setup before anything is created, with an error naming the symlinked component. Pass the real path instead (for example the output of `realpath` or `pwd -P`). Relative paths are resolved against the working directory first, and links found inside an accepted link's target are checked the same way.
- **Never overwrites** — an existing config, auth store (in either directory), store key, or key file stops the setup before anything changes. With a separate `-data-dir`, an existing `auth.json` beside the config also stops the setup without changing anything on disk.
- **Validated like startup** — the generated config is checked with the exact loader `upyard serve` uses (permissions, TLS settings, key references, seeded store).
- **Rolls back on failure** — if the input is rejected or validation fails before the configuration is saved, every file the wizard created is removed again, along with any directory this run created (only when empty). Rollback acts by identity, not by path: only directories whose creation this run performed are recorded (a directory another process created first is never touched), each created file and directory is remembered by device and inode and kept open until rollback finishes (so the inode cannot be reused by a replacement; anything that cannot be held open is left in place), and removal happens relative to an open handle on its parent directory, only if the same object is still there. A file replaced, or a directory recreated or swapped for a symlink, after the wizard created it is left in place and the wizard prints a short note (`Rollback: left <path> in place`). A narrow window remains between the final identity check and the removal itself; the wizard never overwrites existing files in any case.
- **Interrupted runs roll back** — SIGINT or SIGTERM (Ctrl-C, `docker stop`, a deploy restart) during the wizard stops the run, unblocks a prompt that is waiting for input on a terminal or a pipe, and triggers the same identity-based rollback: only the files and directories this run created are removed, and the wizard reports that the setup was interrupted.
- **Ends with a real check** — the wizard runs `upyard check` and reports per-instance diagnostics. If this first connection check fails, the saved configuration and all files the wizard created are **kept**, and the wizard exits with a nonzero status. Fix the URL, key or TLS settings, then run `upyard check` again; do not rerun `upyard init` over the saved files.

## Scripted (non-interactive) setup

When stdin is not a terminal, the wizard reads each answer as one line in prompt order — secrets included, never echoed, never taken from argv.

Edit the non-secret answers (such as the Uptime Kuma URL) before running these commands in **Bash**. Do **not** type secrets into the commands themselves: interactive shells can save that text in shell history. The blocks below read the API key and password from hidden terminal prompts, write them to a temporary file with mode `0600`, and delete that file when the block ends, whether setup succeeds or fails. SIGINT or SIGTERM while setup is running stops the wizard and rolls back the files and directories it created; a forced kill (SIGKILL), a power loss, or closing the terminal can still prevent cleanup, so if any of those happens, check the temporary directory (usually `/tmp`) and delete the leftover temporary file.

For fully unattended automation, have your secret manager or automation system create a `0600` file containing the same answers in the same order, redirect that file into the wizard, and delete it afterwards.

```bash
(
  set +x
  set -euo pipefail
  umask 077
  answers=$(mktemp)
  trap 'rm -f -- "$answers"' EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM HUP
  chmod 0600 "$answers"

  IFS= read -rs -p 'Uptime Kuma API key: ' api_key </dev/tty; echo >&2
  IFS= read -rs -p 'Admin password: ' admin_password </dev/tty; echo >&2
  IFS= read -rs -p 'Confirm admin password: ' admin_confirm </dev/tty; echo >&2
  [ -n "$api_key" ] && [ -n "$admin_password" ] || { echo 'API key and password must not be empty.' >&2; exit 1; }
  [ "$admin_password" = "$admin_confirm" ] || { echo 'Passwords do not match.' >&2; exit 1; }

  {
    printf '%s\n' '0.0.0.0:8080' 'yes' 'no' 'Demo' 'https://kuma.example.com'
    # Empty API key storage answer selects file storage.
    printf '%s\n' '' "$api_key"
    # Empty link_url, CA file and certificate pin; do not skip TLS verification.
    printf '%s\n' '' '' '' 'no'
    printf '%s\n' 'no' 'admin' "$admin_password" "$admin_confirm"
  } > "$answers"

  sudo -u upyard /usr/local/bin/upyard init -config /etc/upyard/config.json < "$answers"
)
```

The empty answer before the API key selects the default `file` key mode; the three empty answers after the key are the empty `link_url`, empty CA file, and skipped pin. A rejected answer aborts the run (after printing the validation error), so scripted input stays deterministic — keep answers in exact prompt order.

### Scripted in Docker

Use `-i` without `-t`: stdin must stay open for the piped answers, and with no terminal attached the wizard reads one line per answer. Prepare `./config` and `./data` exactly as above, then:

```bash
IMAGE="ghcr.io/mackiefamilyco/upyard:0.1.1@sha256:b19f38d2752e73d7cbcba2397fc8be6eba78780f32cfebb0d528407f4f14c94c"
docker run --rm --read-only --network none --security-opt no-new-privileges --cap-drop ALL --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER -v "$PWD:/setup" -w /setup alpine@sha256:4bcff63911fcb4448bd4fdacec207030997caf25e9bea4045fa6c8c44de311d1 sh -ec 'for d in config data; do test ! -L "$d"; done; umask 077 && mkdir -p config data && chown 65532:65532 config data && chmod 0700 config data'
```

Then enter the secrets at the hidden prompts:

```bash
IMAGE="ghcr.io/mackiefamilyco/upyard:0.1.1@sha256:b19f38d2752e73d7cbcba2397fc8be6eba78780f32cfebb0d528407f4f14c94c"
(
  set +x
  set -euo pipefail
  umask 077
  answers=$(mktemp)
  trap 'rm -f -- "$answers"' EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM HUP
  chmod 0600 "$answers"

  IFS= read -rs -p 'Uptime Kuma API key: ' api_key </dev/tty; echo >&2
  IFS= read -rs -p 'Admin password: ' admin_password </dev/tty; echo >&2
  IFS= read -rs -p 'Confirm admin password: ' admin_confirm </dev/tty; echo >&2
  [ -n "$api_key" ] && [ -n "$admin_password" ] || { echo 'API key and password must not be empty.' >&2; exit 1; }
  [ "$admin_password" = "$admin_confirm" ] || { echo 'Passwords do not match.' >&2; exit 1; }

  {
    printf '%s\n' '0.0.0.0:8080' 'yes' 'no' 'Demo' 'https://kuma.example.com'
    # Empty API key storage answer selects file storage.
    printf '%s\n' '' "$api_key"
    # Empty link_url, CA file and certificate pin; do not skip TLS verification.
    printf '%s\n' '' '' '' 'no'
    printf '%s\n' 'no' 'admin' "$admin_password" "$admin_confirm"
  } > "$answers"

  docker run --rm -i --user 65532:65532 --read-only --cap-drop ALL --security-opt no-new-privileges \
    -v "$PWD/config:/setup" -v "$PWD/data:/var/lib/upyard" -w /setup \
    "$IMAGE" init -config /setup/config.json -data-dir /var/lib/upyard < "$answers"
)
```

After the scripted Docker run, continue with [Start Upyard after the wizard](installation.md#start-upyard-after-the-wizard).

The answers and their order are identical to the plain-binary example above (`-data-dir` is a command-line flag, not a prompt, so scripted stdin order is unchanged). For scripted recovery in a running container, use `docker exec -i` (without `-t`) or `docker compose exec -T` and redirect the new password from a private file, for example `docker exec -i upyard /usr/local/bin/upyard admin reset-password --user admin -config /etc/upyard/config.json < /path/to/new-password.tmp`; for one-off recovery containers whose config uses `api_key_env`, forward each variable with `-e NAME` (see [Password reset](password-reset.md#container-mount-requirements)). This container needs network access to reach Uptime Kuma for the closing check, so do not add `--network none` to it (only the directory-prep command uses it).

To keep the audit log across restarts, add `"audit": {"file": "/var/lib/upyard/audit.log"}` (on a `0700` directory owned by the service user) to the generated config before starting `serve`.
