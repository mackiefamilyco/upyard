# Installing Upyard

Upyard can run either as a standalone static binary or inside a hardened rootless/non-root container. Release 0 never writes monitor data to disk; the only disk writes during normal serving are append-only audit log entries when `audit.file` is configured (as in `config.example.json`), plus `0600` auth store updates (passkey/TOTP/recovery-code changes and explicit local operator `upyard admin` recovery commands), each with a backup before rewrite.

> **Exposing Upyard over HTTPS?** Keep Upyard on localhost or an internal Docker network with no published port and place it behind a TLS reverse proxy — see [docs/reverse-proxy.md](reverse-proxy.md) for copy-paste Caddy, Traefik, and nginx + certbot configs. For operator password recovery, see [docs/recovery.md](recovery.md).

## Prerequisites: Uptime Kuma API Keys

Upyard polls each Uptime Kuma instance's `/metrics` endpoint using HTTP Basic Auth (empty username, API key as password).

1. In each Uptime Kuma instance, go to **Settings > API Keys** and create a dedicated key for Upyard.
2. Save each key into its own file with permissions `0600` (or `0400`).

> **Important Uptime Kuma version warnings:**
> - **Uptime Kuma v2:** Creating your first API key **permanently disables username/password access to `/metrics`**. Update any existing Prometheus scrapers to use an API key before enabling API keys.
> - **Uptime Kuma v3:** The `/metrics` endpoint is **disabled by default** and must be explicitly enabled in Uptime Kuma settings before Upyard can poll it.

## Option 1: Build and Run the Binary

Use a fresh Linux host with Git, Go 1.27.5+, Bash and OpenSSL. This creates a dedicated service account and stops if the account or installation directories already exist. Use an Uptime Kuma HTTPS origin without a trailing slash.

### Guided setup with `upyard init`

The interactive wizard is the fastest first run: it asks for each Uptime Kuma instance (name, URL, API key with hidden input stored in a new mode-`0600` file or an existing environment variable, optional `link_url`, and TLS preferences in the order `ca_file`, `tls_fingerprint_sha256` pin, last-resort `tls_skip_verify` with an explicit warning), then the listen address, cookie security, the opt-in `update_check`, and the admin username/password (stored only as an Argon2id hash). It writes the config plus `store.key` and `kuma-N.key` next to the config — all mode `0600` — puts `auth.json` there too unless `-data-dir` names a separate writable directory (the Docker wizard uses `-data-dir /var/lib/upyard`), and **refuses to run** if the config, auth store, or store key already exists. Before writing anything, it also checks the data directory: an existing one must be a real directory (symlinks are refused, even dangling ones or via a trailing slash) owned by the running user with mode `0700`, and a missing one is created with mode `0700`; an unsafe directory stops the setup with the exact `chmod`/`chown`/`mkdir` fix and is never modified. The generated config is validated with the same loader `upyard serve` uses, and anything the wizard created is removed again when the input or the validation fails before the configuration is saved. The wizard ends by running `upyard check`. If that first connection check fails, the saved configuration is kept and the wizard exits with a nonzero status: fix the URL, key or TLS settings and run `upyard check` again.

```bash
sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin upyard
sudo mkdir -m 0700 /etc/upyard && sudo chown upyard:upyard /etc/upyard
sudo -u upyard /usr/local/bin/upyard init -config /etc/upyard/config.json
sudo -u upyard /usr/local/bin/upyard serve -config /etc/upyard/config.json
```

The wizard also reads its answers from stdin in prompt order when stdin is not a terminal, so scripted setups can send every answer — secrets included — on stdin without putting them on argv. Use hidden prompts or a private `0600` file for secrets; never type them into a command that the shell can save in its history. See the [README quick start](https://github.com/mackiefamilyco/upyard/blob/main/README.md#option-1-plain-binary) for a complete example. Run it with `-config` pointing at a dedicated private directory — without `-config` (or `UPYARD_CONFIG`) the wizard targets `./config.json` in the current directory, and its safety checks then judge that directory (a `0755` project checkout, say) instead of a private one; `-config ./upyard-data/config.json` gives it its own directory, created with mode `0700` when missing. To keep the audit log across restarts, add `"audit": {"file": "/var/lib/upyard/audit.log"}` (on a `0700` directory owned by the service user) to the generated config before starting `serve`.

### Manual setup

The manual equivalent of the wizard (full control over every file) is:

```bash
(
set +x
set -eu -o pipefail
git clone --branch v0.1.1 https://github.com/mackiefamilyco/upyard.git
cd upyard
go build -trimpath -ldflags "-s -w -X github.com/mackiefamilyco/upyard/internal/version.Version=0.1.1" -o dist/upyard ./cmd/upyard
sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin upyard
sudo mkdir -m 0700 /etc/upyard /var/lib/upyard
sudo chown upyard:upyard /etc/upyard /var/lib/upyard
sudo install -m 0755 dist/upyard /usr/local/bin/upyard
write_private() {
  sudo -u upyard sh -ec 'umask 077; set -C; cat > "$1"' sh "/etc/upyard/$1"
}
IFS= read -rp 'Uptime Kuma HTTPS origin: ' origin
[[ $origin =~ ^https://[A-Za-z0-9.-]+(:[0-9]+)?$ ]]
IFS= read -rs -p 'Uptime Kuma metrics API key: ' key
printf '\n'
printf '%s\n' "${key:?}" | write_private kuma.key
unset key
openssl rand -hex 32 | write_private store.key
/usr/local/bin/upyard hash-password | write_private password.hash
write_private config.json <<JSON
{
  "listen_addr": "127.0.0.1:8080",
  "auth": {"mode":"password","username":"admin","cookie_secure":true,
    "password_hash_file":"/etc/upyard/password.hash",
    "store_key_file":"/etc/upyard/store.key",
    "store_file":"/var/lib/upyard/auth.json"},
  "audit":{"file":"/var/lib/upyard/audit.log"},
  "instances":[{"name":"Demo","url":"$origin","api_key_file":"/etc/upyard/kuma.key"}]
}
JSON
sudo -u upyard /usr/local/bin/upyard check -config /etc/upyard/config.json
sudo -u upyard /usr/local/bin/upyard serve -config /etc/upyard/config.json
)
```

Use a current browser for `http://localhost` and HTTPS elsewhere. If the browser rejects Secure cookies on localhost, use HTTPS there too.

Sign in at <http://localhost:8080> as `admin`. The installed binary is `/usr/local/bin/upyard`. Back up all four files under `/etc/upyard` (`config.json`, `password.hash`, `store.key`, `kuma.key`) together with `/var/lib/upyard` (`audit.log`, rotated logs, `auth.json` once written, and its backups).

### Browser first-run setup (v0.1.1)

Start `upyard serve` with nothing configured and finish setup in the browser instead of running `upyard init`. `upyard init` still works exactly as before and writes identical files.

| Startup state | Result |
| --- | --- |
| No config file, none of `auth.json` / `store.key` beside it or in the data directory | **Setup mode** (automatic) |
| Config file exists with `auth.mode` `none` or `trusted_proxy`, a legacy password hash, or an existing auth store | Normal startup, never setup |
| Config file exists, `auth.mode` is `password` with an `auth.store_file` that does not exist yet, **and** the operator opts in (`-setup-existing-config` or `UPYARD_SETUP_EXISTING_CONFIG=true`) | **Setup mode for the password only**: creates the missing auth store (and `store.key` where the config names one) and changes nothing else |
| Same as above without the opt-in | Normal startup, as before (the loader reports what is missing) |
| Config exists and the store key file exists but the auth store does not | Refused, even with the opt-in; restore the store from a backup or see [recovery](recovery.md) |
| No config file but `auth.json` or `store.key` exists | Refused; restore the config or move the leftovers |
| Config path or a required file cannot be inspected | Refused |

A config that exists is never reopened for setup without the explicit opt-in: a hand-written or older config cannot be told apart from a missing data volume, and reopening it could replace an admin. With the opt-in the form shows the username from your config read-only, asks only for a password, and never overwrites or edits any existing file.

**How it works.** Setup mode serves only the setup page, its embedded static assets and a status-only `/healthz`; every other path redirects to `/setup` (pages) or is refused with `503` (API, MCP, all non-GET methods). Upyard prints a one-time code (160 bits from `crypto/rand`; only a SHA-256 digest is kept, in memory only, never on disk) to the logs and nowhere else. Read it with `docker compose logs upyard` or the service journal. The page asks for the code first; the account and Uptime Kuma fields are not sent to the browser until the code is verified (compared in constant time). The code:

- expires 60 minutes after start or on first successful entry. The form stays open for a full 15 minutes from entry, even past the code deadline. If the session expires, restart for a new code;
- reports a 15-minute lockout on the fifth consecutive wrong entry and permanent expiry on the twentieth wrong entry overall (restart for a new code);
- is single-use: after a successful setup it is gone, and setup mode cannot reopen while an admin exists. Concurrent submissions are serialised, so at most one installation is created, and the next start detects the existing config and starts normally.

Every form carries a CSRF token (double-submit cookie) and is also checked against the Origin / `Sec-Fetch-Site` headers. Cookies are `HttpOnly`, `SameSite=Strict`, and `Secure` (with the `__Host-` prefix) only when `cookie_secure` / `UPYARD_COOKIE_SECURE` is true or the connection is TLS, so plain-HTTP LAN installs work. The pages use the same security headers and embedded styles as the rest of the app, with no external assets. Passwords and API keys are never placed back into HTML, not even after an error; re-enter them to retry.

The form collects the admin username and password (same rules as `init`, Argon2id hash) and up to three Uptime Kuma instances (name, URL, API key in a hidden field, optional link URL, TLS options: CA file, pinned fingerprint, last-resort skip verification, or explicit plain-HTTP consent). Input goes through `upyard init`'s validators and writer, so both paths create the same files with the same modes (`0600` files, `0700` directories), ownership checks and startup-loader check. Files are never overwritten. Any failure rolls back everything this attempt created (nothing half-configured is left behind) and the form stays open for another try with the same code, within the same form session; if the session expires, restart Upyard for a new code and start over.

**After success** `serve` shuts the setup listener down and continues in the same process with normal operation on the same address; reload and sign in. If you stop the container before finishing, the next start simply enters setup mode again because nothing was kept. If the code expires before you enter it, restart the container for a new one.

> **Anyone who can read the container logs can claim setup, so keep the listener on a trusted network until setup is done.** Bind to loopback or a trusted LAN address, and do not publish the port to the internet until you have signed in.

**Read-only-root container.** Use [deploy/compose.setup.yml](https://github.com/mackiefamilyco/upyard/blob/main/deploy/compose.setup.yml): the root filesystem stays read-only, `config/` is a **writable** bind mount at `/etc/upyard` (setup writes `config.json`, `store.key`, `kuma-1.key`), `data/` is a writable bind mount at `/var/lib/upyard` (setup writes `auth.json`), both owned by UID/GID `65532` with mode `0700` (prepare them with the helper in [Compose setup](#configured-deployment)), and the environment sets `UPYARD_CONFIG=/etc/upyard/config.json`, `UPYARD_DATA_DIR=/var/lib/upyard` (or `-data-dir`) and `UPYARD_LISTEN_ADDR=0.0.0.0:8080`. The container health check reports healthy during setup. After setup you may remount `config/` read-only as in `deploy/compose.wizard.yml`; the layout is identical to the wizard's. Setup refuses unsafe directories (symlinks, wrong owner or mode) with the same messages as `init`. `--quick-start` does not use browser setup.

## Option 2: Docker / Docker Compose (Hardened)

[Build from source](#build-from-source) or [verify the signed image](manual/upgrades.md#verify-the-image).

### Container Networking & Authentication Requirement

Bind Upyard to `0.0.0.0:8080` inside the container so Docker can forward requests. Enable authentication for this non-loopback listener and publish the port on host loopback for local access.

#### Local Docker quick start

The signed Linux amd64 and arm64 image ships with v0.1.1. The commands below pin the verified, signed multi-platform index digest of v0.1.1 (`sha256:b19f38d2752e73d7cbcba2397fc8be6eba78780f32cfebb0d528407f4f14c94c`).

> **v0.1.0 arm64 artifacts are broken:** the published v0.1.0 linux/arm64 image and the `upyard-linux-arm64` release asset both contained an amd64 binary. Use v0.1.1 or later on arm64 hosts; the v0.1.0 linux/amd64 image and `upyard-linux-amd64` asset are correct.

Create a metrics API key in Uptime Kuma under **Settings → API Keys**. In Bash, replace the digest and enter an HTTPS origin without a trailing slash. The first command runs interactively. Enter and confirm the dashboard password, wait for startup, then press Ctrl-C once to stop the foreground server. If Docker reports an interrupt (130), the script checks the initialization marker before restarting detached. The final check tests Uptime Kuma connectivity using the container environment while Upyard holds the volume lock.

```bash
IMAGE="ghcr.io/mackiefamilyco/upyard:0.1.1@sha256:b19f38d2752e73d7cbcba2397fc8be6eba78780f32cfebb0d528407f4f14c94c"
(
set +x
IFS= read -rp 'Uptime Kuma HTTPS origin: ' origin
[[ $origin =~ ^https://[A-Za-z0-9.-]+(:[0-9]+)?$ ]] || exit 1
IFS= read -rs -p 'Uptime Kuma metrics API key: ' KUMA_KEY
printf '\n'
test -n "$KUMA_KEY" || exit 1
export KUMA_KEY
export UPYARD_INSTANCES="[{\"name\":\"Demo\",\"url\":\"$origin\",\"api_key_env\":\"KUMA_KEY\"}]"
# Upyard stores, compares and logs times in UTC; the container defaults to UTC.
# Add -e TZ=Europe/Berlin to the options below only to change the container clock, not log timestamps.
opts=(--read-only --cap-drop ALL --security-opt no-new-privileges
      -p 127.0.0.1:8080:8080 -v upyard-data:/quickstart -e KUMA_KEY -e UPYARD_INSTANCES)
docker run --rm -it "${opts[@]}" "$IMAGE" serve --quick-start || {
  [[ $? == 130 ]] || exit 1
  docker run --rm --read-only --network none --cap-drop ALL --security-opt no-new-privileges \
    --user 65532:65532 -v upyard-data:/quickstart:ro \
    alpine@sha256:4bcff63911fcb4448bd4fdacec207030997caf25e9bea4045fa6c8c44de311d1 test -s /quickstart/data/ready || exit 1
}
docker run -d --restart unless-stopped --name upyard "${opts[@]}" "$IMAGE" serve --quick-start || exit 1
docker ps --filter name=upyard
docker logs --tail 30 upyard
docker exec upyard /usr/local/bin/upyard check --quick-start
)
```

Open <http://localhost:8080> as `admin`. Docker administrators can inspect environment variables. Use Compose for mounted secrets. The volume retains credentials across restarts. If interrupted before entering the password, repeat initialization. If initialization partially wrote files, restore the complete volume from a private backup. Never delete individual files. Use `docker start upyard` after a normal stop. See [lost passkey, 2FA and password recovery](recovery.md#quick-start-volumes) and [backups](install.md#backup-and-restore).

For a standalone password hash, pipe one password line from a secret manager into this command and redirect the result to a private file.

```bash
docker run --rm -i "$IMAGE" hash-password
```

**Down only** keeps instance health and totals visible. Bookmark `/?status=down&instance=Demo`. Desktop notifications are off by default and work only while the dashboard tab is open. Use HTTPS or localhost. The browser saves your choice locally. All instances contribute to the tab count and alerts even when filtered. Monitor changes while an instance is stale or unreachable do not trigger desktop notifications. The first fresh poll establishes a new baseline. Browser polling can be suspended or miss short outages. Configure **Uptime Kuma’s own notifications for real alerting**.

#### Configured deployment

The setup script includes the full single-instance JSON configuration. Its `create` helper preserves an existing `config/config.json`, so you can rerun setup without overwriting your settings.

Alternatively, run the interactive `upyard init` wizard inside the container to generate the configuration. It writes `config.json`, `store.key` and `kuma-1.key` (all mode `0600`) into the config directory you mount read-only for `serve`, and — with `-data-dir /var/lib/upyard` — writes the auth store into the writable data mount (`./data`) so the server and the recovery commands can save it. Answer `0.0.0.0:8080` for the listen address. The wizard never overwrites existing files, so re-running it on a configured directory stops before changing anything. It only writes into real directories owned by `65532:65532` with mode `0700` — prepare `config` and `data` with the Alpine helper below (it refuses a symlinked directory and adjusts only the directory itself, never recursively):

```bash
IMAGE="ghcr.io/mackiefamilyco/upyard:0.1.1@sha256:b19f38d2752e73d7cbcba2397fc8be6eba78780f32cfebb0d528407f4f14c94c"
docker run --rm --read-only --network none --security-opt no-new-privileges --cap-drop ALL --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER -v "$PWD:/setup" -w /setup alpine@sha256:4bcff63911fcb4448bd4fdacec207030997caf25e9bea4045fa6c8c44de311d1 sh -ec 'for d in config data; do test ! -L "$d"; done; umask 077 && mkdir -p config data && chown 65532:65532 config data && chmod 0700 config data'
docker run --rm -it --user 65532:65532 --read-only --cap-drop ALL --security-opt no-new-privileges \
  -v "$PWD/config:/setup" -v "$PWD/data:/var/lib/upyard" -w /setup \
  "$IMAGE" init -config /setup/config.json -data-dir /var/lib/upyard
```

Keep `-it` on that command for interactive use: the wizard reads the Uptime Kuma API key and the admin password as hidden input, which needs a terminal (`-t`). For scripted runs use `-i` without `-t` and supply the answers through the hidden prompts or a private answer file; see [Scripted in Docker](manual/init-wizard.md#scripted-in-docker) for a complete example.

If the wizard reports that some instances failed their first check, it has still saved the configuration. The `./config` directory is private: it is owned by UID/GID `65532:65532` with mode `0700`, and its files have mode `0600`. From the deployment directory, run `sudoedit config/config.json` to fix the URL, TLS settings or the name of an environment variable used for an API key. To replace an API key stored in a file, edit that file the same way, for example `sudoedit config/kuma-1.key`. `sudoedit` saves changes into the existing file and keeps its ownership and permissions; do not change those permissions or replace the file with a copy. Then run this check from the deployment directory before continuing to the start steps below:

```bash
IMAGE="ghcr.io/mackiefamilyco/upyard:0.1.1@sha256:b19f38d2752e73d7cbcba2397fc8be6eba78780f32cfebb0d528407f4f14c94c"
docker run --rm --user 65532:65532 --read-only --cap-drop ALL --security-opt no-new-privileges \
  --mount type=bind,source="$PWD/config",target=/etc/upyard,readonly \
  --mount type=bind,source="$PWD/data",target=/var/lib/upyard,readonly \
  "$IMAGE" check -config /etc/upyard/config.json
```

Do not rerun the wizard over the saved files. The same pinned image applies to this command.

#### Start Upyard after the wizard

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

**Standalone Docker.** If you do not use Compose, run this instead. The container name `upyard` is the one used by the recovery commands in [Password reset](manual/password-reset.md#reset-a-forgotten-password).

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

Open <http://localhost:8080> and sign in with the username and password you chose in the wizard (`admin` by default). If the page does not open, check `docker compose logs --tail 30 upyard` (Compose) or `docker logs --tail 30 upyard` (standalone Docker). Then read [Backup & restore](manual/backup-restore.md).

The wizard leaves passkeys off. To turn them on, follow [Passkeys](passkeys.md#configuration). For Docker, add the passkey settings to the existing `auth` object in `./config/config.json` with `sudoedit config/config.json`, and keep your existing `auth.store_file` value (`/var/lib/upyard/auth.json` in the Docker wizard setup) instead of copying the path from the example.

#### Manual Docker setup

**If you used the wizard, follow [Start Upyard after the wizard](#start-upyard-after-the-wizard) above and skip the manual setup script and the Compose file below.** Use this section only to create the configuration manually.

This concise subset of `deploy/compose.example.yml` mounts directories for first-time setup. Save it as `compose.yml` in a new deployment directory and run the commands there. It pins the signed v0.1.1 index digest; to use a different release, substitute its tag and index digest from that release's notes, or [build from source](#build-from-source).

```yaml
services:
  upyard:
    image: ghcr.io/mackiefamilyco/upyard:0.1.1@sha256:b19f38d2752e73d7cbcba2397fc8be6eba78780f32cfebb0d528407f4f14c94c
    restart: unless-stopped
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    ports: ["127.0.0.1:8080:8080"]
    environment:
      # Upyard stores, compares and logs times in UTC; the container defaults
      # to UTC. Set TZ only to change the container clock, not log timestamps.
      # TZ: Europe/Berlin
      UPYARD_CONFIG: /etc/upyard/config.json
    volumes:
      - ./config:/etc/upyard:ro
      - ./secrets:/run/secrets:ro
      - ./data:/var/lib/upyard
    healthcheck:
      test: ["CMD", "/usr/local/bin/upyard", "healthcheck"]
      interval: 30s
      timeout: 5s
      retries: 3
```

Use Bash, Docker Compose and OpenSSL. On Linux, run this preparation command first. Alpine sets ownership for Upyard without host root privileges. On Docker Desktop for macOS or Windows, use a Linux filesystem (such as WSL2) if shared folders cannot preserve Unix ownership and permissions.

```bash
docker run --rm --read-only --network none --security-opt no-new-privileges --cap-drop ALL --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER -v "$PWD:/setup" -w /setup alpine@sha256:4bcff63911fcb4448bd4fdacec207030997caf25e9bea4045fa6c8c44de311d1 sh -ec 'for d in config secrets data; do test ! -L "$d"; done; umask 077 && mkdir -p config secrets data && chown 65532:65532 config secrets data && chmod 0700 config secrets data'
```

For a **new installation**, enter the Uptime Kuma HTTPS origin when prompted. You can repeat both steps after an interruption. The script skips existing files and stops if the store key is missing while data exists. For an existing deployment, back up the store key and data together and restore the matching key if needed. Never regenerate it.

```bash
(
set +x
set -eC -o pipefail
helper() {
  docker run --rm -i --user 65532:65532 --read-only --network none --security-opt no-new-privileges --cap-drop ALL -v "$PWD:/setup" -w /setup alpine@sha256:4bcff63911fcb4448bd4fdacec207030997caf25e9bea4045fa6c8c44de311d1 "$@"
}
helper sh -ec '
  for dir in config secrets data; do test -w "$dir"; done
  entries=$(ls -A data)
  test -s secrets/store.key || test -z "$entries" || {
    echo "Restore the original store key before continuing." >&2
    exit 1
  }
' < /dev/null
docker compose pull upyard
umask 077
tmp=$(mktemp -d)
trap 'rm -f "$tmp/file"; rmdir "$tmp"' EXIT
create() {
  local path=$1
  if helper test -e "$path" < /dev/null; then
    helper test -s "$path" < /dev/null
    return
  fi
  shift
  "$@" > "$tmp/file"
  test -s "$tmp/file"
  helper sh -ec '
    temp=$(mktemp "$1.tmp.XXXXXX")
    trap '\''rm -f "$temp"'\'' EXIT
    cat > "$temp"
    chmod 0400 "$temp"
    ln -T "$temp" "$1"
  ' sh "$path" < "$tmp/file"
  rm "$tmp/file"
}
password_hash() {
  local pw
  IFS= read -rs -p 'New dashboard password: ' pw
  printf '\n' >&2
  printf '%s\n' "${pw:?Missing password}" | docker compose run --rm -T upyard hash-password
}
kuma_key() {
  local key
  IFS= read -rs -p 'Uptime Kuma metrics API key: ' key
  printf '\n' >&2
  printf '%s\n' "${key:?Missing API key}"
}
create secrets/password.hash password_hash
create secrets/store.key openssl rand -hex 32
create secrets/kuma.key kuma_key
write_config() {
  local origin
  IFS= read -rp 'Uptime Kuma HTTPS origin: ' origin
  [[ $origin =~ ^https://[A-Za-z0-9.-]+(:[0-9]+)?$ ]] || return 1
  cat <<JSON
{
  "listen_addr": "0.0.0.0:8080",
  "auth": {
    "mode": "password", "username": "admin",
    "password_hash_file": "/run/secrets/password.hash",
    "store_file": "/var/lib/upyard/auth/auth.json",
    "store_key_file": "/run/secrets/store.key",
    "cookie_secure": true
  },
  "audit": {"file": "/var/lib/upyard/audit/audit.log"},
  "instances": [{
    "name": "Demo", "url": "$origin",
    "api_key_file": "/run/secrets/kuma.key"
  }]
}
JSON
}
create config/config.json write_config
docker compose up -d
docker compose ps
docker compose logs --tail 30 upyard
)
```

Open <http://localhost:8080> and sign in as `admin`. Directory mounts let `docker compose run --rm upyard hash-password` work before any files exist. The pipeline adds `-T` to keep the hash separate from terminal output.

For the two-instance example, copy `deploy/compose.example.yml` as `compose.yml` and `config.example.json` as `config.json` into a new deployment directory outside the repository. Prepare its individual files there first, including `secrets/prod-kuma.key` and `secrets/eu-kuma.key`, with UID/GID `65532:65532`, files `0400` and data directory `0700`. Run `docker compose up -d` from that deployment directory; all paths in this Compose file are relative to it.

#### Rotate a Compose secret

From the Compose directory, run this in Bash with tracing off. For a legacy hash-only login, change `file=kuma.key` to `file=password.hash`. If you use `auth.store_file`, [reset the account](recovery.md#container-mount-permissions) instead. The script keeps the old file as `.bak` and stops if that backup already exists. Archive it privately before rotating again.

```bash
(
set -e -o pipefail
file=kuma.key
IFS= read -rs -p "New value for $file: " value
printf '\n'
case "$file" in
  password.hash) value=$(printf '%s\n' "${value:?}" | docker compose run --rm -T upyard hash-password) ;;
  kuma.key) ;;
  *) exit 1 ;;
esac
printf '%s\n' "${value:?}" | docker run --rm -i --user 65532:65532 --read-only --network none --security-opt no-new-privileges --cap-drop ALL -v "$PWD/secrets:/secrets" -w /secrets alpine@sha256:4bcff63911fcb4448bd4fdacec207030997caf25e9bea4045fa6c8c44de311d1 sh -ec '
  test -f "$1" && test ! -L "$1" || exit 1
  tmp=$(mktemp "$1.tmp.XXXXXX")
  trap '\''rm -f "$tmp"'\'' EXIT
  cat > "$tmp"
  test -s "$tmp"
  chmod 0400 "$tmp"
  ln -T "$1" "$1.bak"
  mv -f "$tmp" "$1"
' sh "$file"
docker compose up -d --force-recreate upyard
)
```

### Editing the Uptime Kuma origin

Before granting viewer access, set `"link_url": "https://status.example.com/kuma"` on each instance with a private polling origin. Instance and monitor links use this browser address, including the optional path. Upyard still polls `url`. If you omit [`link_url`](configuration.md), the dashboard and `/api/status` expose `url` to viewers.

Stop Upyard. Back up the directories below and edit `config/config.json` as UID 65532 (for example `sudo -u '#65532' vi config/config.json` after temporarily setting file mode 0600). Preserve ownership, restore mode 0400, run `docker compose run --rm upyard check` and restart with `docker compose up -d`.

### Docker to HTTP Uptime Kuma on port 3001

For Uptime Kuma on the Docker host, add this under the Upyard service on Linux (Docker Desktop normally provides the name). Uptime Kuma must listen on an address reachable from the bridge. Restrict access with the host firewall.

```yaml
    extra_hosts:
      - "host.docker.internal:host-gateway"
```

Use `"url": "http://host.docker.internal:3001", "allow_http": true` in the instance. For quick start pass `--add-host host.docker.internal:host-gateway` to both runs and supply that instance in `UPYARD_INSTANCES`.

Alternatively create `docker network create monitoring`, attach an existing container with `docker network connect --alias kuma monitoring kuma-container`, and add this network to Compose (merge into the existing service).

```yaml
services:
  upyard:
    networks: [monitoring]
networks:
  monitoring:
    external: true
```

Use `"url": "http://kuma:3001", "allow_http": true`. **Insecure HTTP** warns that anyone able to observe this hop can read the API key and metrics. Prefer HTTPS. The dashboard’s TLS proxy protects a different connection.

### Backup and restore

Stop writes first. Keep archives encrypted and offline. If you created the configuration with the Docker wizard, use the [wizard-generated Docker backup and restore steps](manual/backup-restore.md#wizard-generated-docker-deployment). For the manual directory-based Compose example run these commands in the deployment directory.

```bash
docker compose stop
(umask 077; set -C; sudo tar -cpf - config data secrets compose.yml > upyard-backup.tar)
docker compose start
```

Restore a trusted archive into a new empty directory with `sudo tar --numeric-owner -xpf /path/to/upyard-backup.tar`, then run `docker compose up -d` there with the old deployment stopped. For the binary use the same tar procedure from `/` with `etc/upyard var/lib/upyard`, restoring on a fresh host with matching service UID and GID before starting the binary.

For quick start save the Uptime Kuma settings and key separately in a secret manager. Archive the entire named volume including the marker, store key and auth store, then restore to a **new** volume using the same UID.

```bash
helper_image=alpine@sha256:4bcff63911fcb4448bd4fdacec207030997caf25e9bea4045fa6c8c44de311d1
docker stop upyard
(umask 077; set -C; docker run --rm --network none -v upyard-data:/v:ro "$helper_image" tar -C /v -cpf - . > quick.tar)
docker start upyard

# Restore when needed
docker stop upyard
docker run --rm -i --network none -v upyard-restored:/v "$helper_image" sh -ec 'test -z "$(ls -A /v)" && tar -C /v -xpf -' < quick.tar
```

Repeat the detached run with `upyard-restored:/quickstart`, a new container name and the saved environment. Verify login and `check --quick-start` before retiring the original.

In later backup and [recovery](manual/password-reset.md#quick-start-volumes) commands, use your new container name wherever a command names the container `upyard`, and use `upyard-restored:/quickstart` wherever it mounts `upyard-data:/quickstart`. Otherwise those commands act on the original container or volume.

### Container Health Checks

Because the distroless image does not include `curl`, `wget`, or a shell, Upyard provides a built-in `healthcheck` subcommand that sends `GET /healthz` over loopback to the port configured in `-config` / `UPYARD_CONFIG` (or `UPYARD_LISTEN_ADDR`, defaulting to `127.0.0.1:8080`) and exits `0` on `HTTP 200` or `1` otherwise:

```yaml
healthcheck:
  test: ["CMD", "/usr/local/bin/upyard", "healthcheck"]
  interval: 30s
  timeout: 5s
  retries: 3
  start_period: 10s
```

### Container Hardening Flags Used in `deploy/compose.example.yml`

- `read_only: true` — immutable root filesystem
- `cap_drop: [ALL]` — drop all Linux capabilities
- `security_opt: ["no-new-privileges:true"]` — block privilege escalation
- `tmpfs: ["/tmp:noexec,nosuid,nodev,size=16m"]` — bounded temporary storage
- `ports: ["127.0.0.1:8080:8080"]` — loopback-only host bind (place behind a TLS reverse proxy for LAN/remote access)
- Secret files mounted read-only under `/run/secrets/`
- One writable bind mount (`./data` → `/var/lib/upyard`, mode `0700`, owned by UID `65532`) for the auth store and audit log; everything else stays read-only

## Build from source

Clone with `git clone --branch v0.1.1 https://github.com/mackiefamilyco/upyard.git` and run `cd upyard`. Save the directory-based `compose.yml` above in the repository root. Replace the Upyard `image:` line with the following block and use `docker compose build upyard` in place of `docker compose pull upyard` during setup.

```yaml
    build:
      context: .
      args:
        VERSION: "0.1.1"
```
