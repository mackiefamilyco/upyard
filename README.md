<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/lockup-horizontal-dark.svg">
    <img src="assets/brand/lockup-horizontal.svg" alt="Upyard by SteadyHarden" width="360">
  </picture>
</p>

# Upyard™ by SteadyHarden

**A central dashboard for Uptime Kuma.** See all your Uptime Kuma instances on one page.

Upyard is a free, open-source (MIT) dashboard you host yourself, in one Docker container or as a single binary. Upyard is read-only toward your Uptime Kuma instances. By default, it contacts only those instances. It also contacts api.github.com if you enable update_check, and sends messages to the Discord or ntfy destinations you configure if you enable alerts. Both are off by default.

**[Jump to Quick Start](#quick-start)** · [Documentation](#documentation) · [Security](SECURITY.md)

## Features

Upyard is an early release.

- **All your instances on one page**, with monitors and total counts across every instance.
- **Honest status:** if an instance can't be reached or its data is stale, its monitors show as Unknown, never Up.
- **Down-only filter**, plus filtering by instance, collapsible groups and a compact view.
- **Heartbeat bars**, last-checked times and certificate expiry warnings.
- **Wall/TV mode** with large, auto-refreshing tiles.
- **Down count in the browser tab**, and optional desktop notifications while the tab is open.
- **Connection test** with clear errors for each instance.
- **Sign-in with a password**, optional passkeys and 2FA with recovery codes, and command-line recovery if you're locked out.
- **Setup wizard** (`upyard init`), per-user time zones, and light and dark themes on desktop and phone.
- **Read-only MCP server** so an MCP client can read monitoring status without changing anything.
- **Optional update notices**, checked once a day. Off by default.

## How it connects

Upyard reads each instance's Prometheus `/metrics` endpoint with an API key. It can't add, change, pause or delete monitors.

Put it behind your own HTTPS with a reverse proxy such as Caddy, Traefik or nginx; see the [Reverse Proxy Guide](docs/reverse-proxy.md).

Community-supported via GitHub issues. No SLA or guaranteed response time.

Upyard by SteadyHarden is an independent project by Mackie Family Co. LLC. It is not affiliated with, endorsed by, or sponsored by Uptime Kuma or its maintainers.

## Screenshots (demo data)

<p align="center">
  <picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/dashboard-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/screenshots/dashboard-light.png">
  <img alt="Upyard dashboard, desktop: an optional desktop-notifications toggle, summary counts (1 down, 0 pending, 0 unknown, 1 maintenance, 14 up, 4 of 4 instances reachable), a certificate-expiring-soon panel for Office Portal, four demo instance cards with OK badges and last-checked ages paired with the absolute UTC time, display-option buttons for the compact layout and collapsible per-instance monitor groups, and a down-first monitor table with heartbeat bars, status, type, response time, certificate expiry, target URLs and tags. Linked instance and monitor names open Uptime Kuma in a new tab." src="docs/screenshots/dashboard-light.png">
</picture>

**Certificate warnings — desktop**

<img alt="Certificate expiry panel on the Upyard dashboard, light theme: a 'Certificates expiring within 14 days or overdue' strip listing the demo monitors Office Portal (0 d), Office Mail (5 d) and Home NAS (9 d)." src="docs/screenshots/certificates-light.png">

**Wall view — desktop**

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/wall-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/screenshots/wall-light.png">
  <img alt="Upyard wall view at /?view=wall: summary counts, instance health cards and large per-monitor status cards with heartbeat bars for the demo instances, each tile keeping its status badge on a separate line below the monitor name, without navigation, filters or footer, for kiosk or always-on displays." src="docs/screenshots/wall-light.png">
</picture>

**Dashboard — mobile**

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/phone-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/screenshots/phone-light.png">
  <img alt="Upyard dashboard on a mobile viewport: a desktop-notifications toggle, stacked summary cards, a certificate-expiring-soon panel, four demo instance cards with OK badges, display options, and per-monitor cards with status badges, heartbeat bars, response times, certificate expiry and targets." src="docs/screenshots/phone-light.png" width="375">
</picture>

**Down only filter — desktop**

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/down-only-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/screenshots/down-only-light.png">
  <img alt="Upyard dashboard with the Down only filter active: the notifications toggle, summary counts and instance health stay visible while the monitor table lists only the one down monitor, Public API." src="docs/screenshots/down-only-light.png">
</picture>

**Unreachable instance — desktop**

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/instance-unreachable-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/screenshots/instance-unreachable-light.png">
  <img alt="Upyard dashboard with the demo Edge instance unreachable: a network connection error on its instance card, three instances reachable, and the four Edge monitors marked unknown." src="docs/screenshots/instance-unreachable-light.png">
</picture>

## Quick Start

> **Putting Upyard online?** Do not expose port `8080` directly to the internet — see the beginner-friendly **[Reverse Proxy Guide](docs/reverse-proxy.md)** for copy-paste **Caddy**, **Traefik**, and **nginx + certbot** setups (plus WireGuard/Tailscale and Cloudflare Access alternatives).

> **v0.1.1: browser first-run setup.** Start `upyard serve` with no config and finish setup in the browser: Upyard prints a one-time code to its logs (`docker compose logs upyard`), the page asks for it first, then the admin account and your Uptime Kuma instance. Enter the code within 60 minutes. First use consumes it and gives you a full 15 minutes to finish. Restart for a new code if the form expires. The fifth wrong entry triggers a 15-minute lockout and the twentieth invalidates the code immediately. **Anyone who can read the container logs can claim setup, so keep the listener on a trusted network until setup is done.** Existing installs never enter setup mode, and `upyard init` works as before. For Docker use [deploy/compose.setup.yml](deploy/compose.setup.yml) (read-only root, writable `config` and `data` volumes owned by UID 65532). Which startup states enter setup, and the opt-in for a config with no auth store: [docs/install.md](docs/install.md#browser-first-run-setup-v011).

### Option 1: Plain Binary

Follow the [binary installation guide](docs/install.md#option-1-build-and-run-the-binary) for the service user, local files and loopback listener. The fastest path is the interactive wizard (it also works inside the container image — see Option 2): it asks for each Uptime Kuma instance (URL, API key with hidden input, optional `link_url`, and TLS preferences in the order `ca_file`, `tls_fingerprint_sha256`, last-resort `tls_skip_verify`), then the admin username and password (stored only as an Argon2id hash), writes every file with mode `0600` (by default all files go next to the config; with `-data-dir`, `auth.json` goes into that data directory instead), refuses to overwrite an existing config, auth store or store key, validates the result with the same loader `serve` uses, and ends with a connection check. Before writing anything it also verifies the data directory: it must be a real directory (never a symlink itself) owned by the running user with mode `0700` — a missing directory is created that way, and an unsafe existing one stops the setup with instructions to fix it (nothing is modified or deleted). A symlink in a parent path is accepted only when it is owned by root or you and sits in a directory only root or you can write to (or a sticky one such as `/tmp`); otherwise pass the real path (`realpath` / `pwd -P`). If setup fails, rollback removes only the exact files and directories this run created. Run it as the service user so file ownership stays private, and point `-config` at a dedicated private directory — without `-config` (or `UPYARD_CONFIG`) the wizard targets `./config.json` in the current directory, and its safety checks then judge that directory; `-config ./upyard-data/config.json` gives the wizard its own directory, created `0700` when missing:

```bash
sudo -u upyard /usr/local/bin/upyard init -config /etc/upyard/config.json
```

For scripted (non-interactive) setup, send the answers on stdin in prompt order (listen address, HTTPS?, update checks?, then per instance: name, URL, HTTP consent if applicable, key mode, key, link_url, ca_file, pin, skip_verify, add another?, and finally username, password, confirmation). Secrets are plain lines on stdin — never argv — and are never echoed. Edit the non-secret answers and run this in Bash; enter the secrets only at the hidden prompts so they do not enter shell history. The temporary answer file has mode `0600` and is deleted when the block ends. SIGINT or SIGTERM while setup is running stops the wizard and rolls back the files and directories it created; a forced kill (SIGKILL), a power loss, or closing the terminal can still prevent cleanup, so if any of those happens, check the temporary directory (usually `/tmp`) and delete the leftover temporary file. Use this block:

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

The wizard stops without changing anything when a file already exists or an answer is invalid, and it removes every file it created when the input or validation fails before the configuration is saved. If the first connection check fails after saving, the saved configuration is kept and the wizard exits with a nonzero status.

### Option 2: Docker / Docker Compose

#### Local Docker quick start

The [release workflow](docs/ci.md) scans both platforms and extracts both binaries and both SPDX SBOMs from one OCI archive. Cosign attaches separate amd64 and arm64 SPDX SBOM attestations to the signed index digest. The signed Linux amd64 and arm64 image ships with v0.1.1. **Replace the `<DIGEST>` placeholder** with the 64 hexadecimal characters of the signed multi-platform index digest from the release notes.

> **v0.1.0 arm64 artifacts are broken:** the published v0.1.0 linux/arm64 image and the `upyard-linux-arm64` release asset both contained an amd64 binary (see the v0.1.1 changelog entry). Use v0.1.1 or later on arm64 hosts; the v0.1.0 linux/amd64 image and `upyard-linux-amd64` asset are correct.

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

Open <http://localhost:8080> as `admin`. Docker administrators can inspect environment variables. Use Compose for mounted secrets. The volume retains credentials across restarts. If interrupted before entering the password, repeat initialization. If initialization partially wrote files, restore the complete volume from a private backup. Never delete individual files. Use `docker start upyard` after a normal stop. See [lost passkey, 2FA and password recovery](docs/recovery.md#quick-start-volumes) and [backups](docs/install.md#backup-and-restore).

For a configured deployment you can also run the interactive wizard inside the container. It writes `config.json`, `store.key`, and `kuma-1.key` (all mode `0600`) into a config directory you mount, refusing to touch existing files; enter `0.0.0.0:8080` as the listen address when asked. The wizard only writes into real directories owned by `65532:65532` with mode `0700` — prepare `config` and `data` with the same helper as in [Compose setup](docs/install.md#configured-deployment) (it refuses a symlinked directory and adjusts only the directory itself, never recursively, so an existing deployment's files are untouched) and run:

```bash
IMAGE="ghcr.io/mackiefamilyco/upyard:0.1.1@sha256:b19f38d2752e73d7cbcba2397fc8be6eba78780f32cfebb0d528407f4f14c94c"
docker run --rm --read-only --network none --security-opt no-new-privileges --cap-drop ALL --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER -v "$PWD:/setup" -w /setup alpine@sha256:4bcff63911fcb4448bd4fdacec207030997caf25e9bea4045fa6c8c44de311d1 sh -ec 'for d in config data; do test ! -L "$d"; done; umask 077 && mkdir -p config data && chown 65532:65532 config data && chmod 0700 config data'
docker run --rm -it --user 65532:65532 --read-only --cap-drop ALL --security-opt no-new-privileges \
  -v "$PWD/config:/setup" -v "$PWD/data:/var/lib/upyard" -w /setup \
  "$IMAGE" init -config /setup/config.json -data-dir /var/lib/upyard
```

For a scripted run use `-i` without `-t` and use the hidden prompts or a private answer file (see [Scripted in Docker](docs/manual/init-wizard.md#scripted-in-docker)). Recovery commands (`admin reset-password`, `remove-passkeys`, `disable-2fa`) for Docker, Compose and quick-start volumes, including `--quick-start` for all three, are in [Password reset](docs/manual/password-reset.md). With `-data-dir /var/lib/upyard` the wizard puts `auth.json` on the writable `./data` mount and points `auth.store_file` at that absolute path, so in-place recovery, password changes and passkey/TOTP enrollment all save while the config directory stays read-only.

The generated config references `store.key` and the API key files relatively, next to itself, and the auth store by its absolute `-data-dir` path.

If the wizard reports that some instances failed their first check, it has still saved the configuration. The `./config` directory is private: it is owned by UID/GID `65532:65532` with mode `0700`, and its files have mode `0600`. From the deployment directory, run `sudoedit config/config.json` to fix the URL, TLS settings or the name of an environment variable used for an API key. To replace an API key stored in a file, edit that file the same way, for example `sudoedit config/kuma-1.key`. `sudoedit` saves changes into the existing file and keeps its ownership and permissions; do not change those permissions or replace the file with a copy. Then run this check from the deployment directory before continuing to the start steps below:

```bash
IMAGE="ghcr.io/mackiefamilyco/upyard:0.1.1@sha256:b19f38d2752e73d7cbcba2397fc8be6eba78780f32cfebb0d528407f4f14c94c"
docker run --rm --user 65532:65532 --read-only --cap-drop ALL --security-opt no-new-privileges \
  --mount type=bind,source="$PWD/config",target=/etc/upyard,readonly \
  --mount type=bind,source="$PWD/data",target=/var/lib/upyard,readonly \
  "$IMAGE" check -config /etc/upyard/config.json
```

Do not rerun the wizard over the saved files. The same `<DIGEST>` replacement applies to this command.

#### Start Upyard after the wizard

In the same deployment directory, choose **one** of the following. Replace `<DIGEST>` with the same signed index digest you used for the wizard. The wizard already saved its store key and API keys in `./config`, so this setup needs no `./secrets` directory.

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

**Standalone Docker.** If you do not use Compose, run this instead. The container name `upyard` is the one used by the recovery commands in [Password reset](docs/manual/password-reset.md#reset-a-forgotten-password).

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

Open <http://localhost:8080> and sign in with the username and password you chose in the wizard (`admin` by default). If the page does not open, check `docker compose logs --tail 30 upyard` (Compose) or `docker logs --tail 30 upyard` (standalone Docker). Then read [Backup & restore](docs/manual/backup-restore.md).

The wizard leaves passkeys off. To turn them on, follow [Passkeys](docs/passkeys.md#configuration). For Docker, add the passkey settings to the existing `auth` object in `./config/config.json` with `sudoedit config/config.json`, and keep your existing `auth.store_file` value (`/var/lib/upyard/auth.json` in the Docker wizard setup) instead of copying the path from the example.

For a standalone password hash, pipe one password line from a secret manager into this command and redirect the result to a private file.

```bash
docker run --rm -i "$IMAGE" hash-password
```

Open `/?view=wall` for large, down-first tiles without navigation. Each tile shows its status on a separate line below the monitor name. Wall mode uses the same login, filters and refresh interval. Pause updates to read a snapshot, then resume to fetch fresh data. On the regular dashboard, toggle **Compact** or collapse monitors by instance. Your browser remembers these choices across filters and refreshes.

Heartbeat bars show up to 60 samples, oldest first. Tall bars mean up and shorter bars indicate other states. The count gives the exact number up. Unreachable or stale instances show no bars or certificate warnings. The expiry list respects the instance filter and includes overdue certificates even with **Down only** selected.

**Uptime** shows each monitor's 24h uptime (plus 30d and 365d on cards) from Uptime Kuma. Values are truncated, never rounded up, so only an exact 100% shows `100%`; missing data shows `unavailable`, and values from a stale or unreachable instance are marked last known (a window with no value is just `unavailable`, never labelled last known). **Search** filters monitors by name (case-insensitive) and **Tag** by Uptime Kuma tag (hidden when no monitor has tags; the list updates on auto-refresh); both combine with the instance and Down only filters and are bookmarkable, for example `/?q=web&tag=env%3Dprod&status=down`. A tag matches the full displayed tag string exactly: `env=prod` for a tag named `env` with value `prod`, or just `team` for a tag without a value, so `tag=prod` alone matches nothing. A tag that matches no monitor stays selected and shows the empty state rather than being dropped. Search text has control and format characters removed and is capped at 100 characters. Wall mode (`?view=wall`) has no filter bar and ignores `q` and `tag`.

**Down only** keeps instance health and totals visible. Bookmark `/?status=down&instance=Demo`. Desktop alerts show the monitor name and its new status. Notifications are off by default and work only while the dashboard tab is open. Use HTTPS or localhost. The browser saves your choice locally. All instances contribute to the tab count and alerts even when filtered. Monitor changes while an instance is stale or unreachable do not trigger desktop notifications. The first fresh poll establishes a new baseline. Browser polling can be suspended or miss short outages. Configure **Uptime Kuma’s own notifications for real alerting**.

#### Configured deployment

This section is for a manually prepared deployment and mounts `./secrets`. If you used the wizard, follow [Start Upyard after the wizard](#start-upyard-after-the-wizard) instead.

Save this as `compose.yml` in a new directory. Replace `<DIGEST>` with the signed index digest as above.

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

Prepare the directories on Linux. The optional second command prints a password hash. The setup script generates and saves one for you.

```bash
docker run --rm --read-only --network none --security-opt no-new-privileges --cap-drop ALL --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER -v "$PWD:/setup" -w /setup alpine@sha256:4bcff63911fcb4448bd4fdacec207030997caf25e9bea4045fa6c8c44de311d1 sh -ec 'for d in config secrets data; do test ! -L "$d"; done; umask 077 && mkdir -p config secrets data && chown 65532:65532 config secrets data && chmod 0700 config secrets data'
docker compose run --rm upyard hash-password
```

Continue with [Compose setup](docs/install.md#configured-deployment) to create secrets, write the configuration and start Upyard. See also [HTTP Uptime Kuma networking](docs/install.md#docker-to-http-uptime-kuma-on-port-3001), [source builds](docs/install.md#build-from-source) and [signature verification](docs/manual/upgrades.md#verify-the-image).

## Creating an Uptime Kuma API Key

Upyard authenticates to each Uptime Kuma instance's `/metrics` endpoint using HTTP Basic Auth with an empty username and the API key as the password.

1. In Uptime Kuma, open **Settings > API Keys** and create a dedicated key for Upyard.
2. Save the key to a `0600` file (or provide it via `api_key_env`).

> **Important Uptime Kuma version warnings:**
> - **Uptime Kuma v2:** Creating the first API key **permanently disables username/password access to `/metrics`**. Any existing Prometheus scrapers using username/password auth against `/metrics` must be updated to use an API key.
> - **Uptime Kuma v3:** The `/metrics` endpoint is **disabled by default** and must be explicitly enabled in Uptime Kuma settings before Upyard can poll it.

## Configuration

**Upgrade notes** — If you omit `link_url`, logged-in users can see the configured Uptime Kuma base URL (`url`) through the new instance links. Use regular files owned by the running user for config and secrets. Set `chmod 0600 config.json` and have an administrator set container file ownership to `65532:65532`. Secure cookies now use the `__Host-` prefix. HTTPS users may need to sign in again. MCP HTTP requires at least 32 bytes for its bearer token. The dashboard flags instances configured with `allow_http: true` as **Insecure HTTP**, even when unreachable.

Pass the configuration path with `-config /path/to/config.json` or `UPYARD_CONFIG`. See [config.example.json](config.example.json) for a starting template for the two-instance [deploy/compose.example.yml](deploy/compose.example.yml) setup described in the [installation manual](docs/manual/installation.md#option-1-docker-compose-recommended). The manual script for the [README configured deployment](#configured-deployment) generates its own configuration and creates differently named files in `./secrets` (`password.hash`, `store.key` and `kuma.key`); if you use `config.example.json` there, change its paths to match those files or create and reference the files it names. See also [docs/configuration.md](docs/configuration.md) for the complete reference.

Key settings:
- `listen_addr`: Default `127.0.0.1:8080` (`UPYARD_LISTEN_ADDR`). Non-loopback requires auth.
- `timezone`: Optional instance display time zone, default `UTC`. Accepts only `UTC` or a name from the supported time-zone list (the list offered on `/account`), such as `Europe/Berlin`; `Local`, abbreviations (`CET`, `EST`), fixed offsets (`+02:00`) and unknown names fail startup. See [Time zones](#time-zones).
- `log_timezone`: Optional time zone for application log timestamps. Unset or `UTC` keeps the RFC 3339 `Z` output exactly; any other name from the supported time-zone list (same rule as `timezone`) renders RFC 3339 with that zone's explicit numeric offset at the logged instant (including all structured-log time values), so DST transitions show as offset changes. Invalid values fail startup. The append-only audit log always stays in UTC.
- `poll_interval`: Default `60s`, minimum `60s` (`UPYARD_POLL_INTERVAL`) to respect Uptime Kuma's 60 req/min rate limit.
- `request_timeout`: Default `10s`, maximum `30s` (`UPYARD_REQUEST_TIMEOUT`).
- `cert_expiry_days` sets the certificate warning window (1–3650 days, default 14, `UPYARD_CERT_EXPIRY_DAYS`).
- `history_length`: Default `60` in-memory samples per monitor (`UPYARD_HISTORY_LENGTH`).
- `update_check`: Default `false`. When `true`, Upyard checks the public GitHub releases API for the `mackiefamilyco/upyard` repository at most once every 24 hours (5s timeout, plain `upyard/<version>` User-Agent, in-memory cache) and shows signed-in admins a dismissible "vX.Y.Z available" banner when a newer stable release exists. Failures are silent, pre-releases are ignored, and no telemetry is sent. The banner's Dismiss only hides it for the current page — it returns on the next page load while a newer release stays cached (the "What's new" panel dismissal, in contrast, persists per user in the auth store).
- `auth`: `"none"` (loopback only), `"password"`, or `"trusted_proxy"`.
- `mcp`: Optional read-only MCP over HTTP (disabled unless `mcp.http_enabled: true`).
- For [private or self-signed Uptime Kuma certificates](docs/configuration.md#private-or-self-signed-uptime-kuma-certificates), prefer `ca_file`, then `tls_fingerprint_sha256`. Use `tls_skip_verify: true` only as a last resort. A `ca_file` must be a regular file (symlinks are never followed) of at most 1 MiB; public CA bundles do not need secret-file permissions. Quick start supports the pin and skip options per instance.
- `instances`: One or more Uptime Kuma origins (`https://` required unless `allow_http: true`), each with a unique `name` and exactly one of `api_key_file` (`0600`) or `api_key_env`. `HTTP_PROXY` / `HTTPS_PROXY` environment variables are not used for instance polling.
- Set `"link_url": "https://status.example.com/kuma"` on an instance to give viewers a browser address while keeping its polling origin private. Omitting it exposes `url` as the link base. Instance and monitor names marked ↗ open Uptime Kuma in a new tab. **Filter** limits the Upyard view, **Monitors** toggles the group, and the target link opens the monitored service.

## Webhook alerts (v0.1.1)

An optional top-level `alerts` object lets Upyard post up/down changes to Discord or ntfy. It is off by default and existing configs are unaffected. When enabled, up/down changes from an in-memory decision engine are delivered by background workers with a bounded queue, limited retries, a per-destination cap per period ("and N more" summaries) and neutralized text (instance name, monitor name, state and time, plus counts in batches and rate-limit summaries). Whoever can open the dashboard sees "alerts failing since <time>" and a dropped count per destination label on the dashboard and About page (signed-in users only with `password` or `trusted_proxy`; with `auth.mode` `none` that is every visitor). With alerts off nothing is created and nothing is sent. Destination addresses, topics and tokens live in private files (`0600`) referenced from the server config only. Alert messages name instances and monitors; Discord and any ntfy server you don't run yourself are third parties that receive them; an unprotected ntfy topic is readable by anyone who knows it, so it is a secret; Upyard can't alert if it or its host is down; changes during a restart may be missed; and alerts shouldn't be your only alerting. Plain `http` ntfy sends messages and tokens unencrypted. See the [alerts guide](docs/alerts.md), [docs/configuration.md](docs/configuration.md#alerts-object-optional-webhook-alerts) and [docs/security.md](docs/security.md).

## Time zones

Upyard stores and compares all times in UTC — that never changes. What you can configure is how times are *displayed* and how application logs are *stamped*:

- `timezone` (top level, optional): the instance display time zone. Default `UTC`. Accepts only `UTC` or a name from the supported time-zone list (the list offered on `/account`), such as `Europe/Berlin` or `America/Phoenix`; `Local`, abbreviations (`CET`, `EST`), fixed offsets (`+02:00`, `-0500`) and unknown names are rejected at startup with a clear error. Existing configs without the field keep working unchanged.
- `log_timezone` (top level, optional): the zone used for application log timestamps. Unset or `UTC` produces exactly the previous output — RFC 3339 with a trailing `Z` — while any other name from the supported time-zone list (same rule as `timezone`) renders RFC 3339 with the explicit numeric offset of that zone at the logged instant (for example `2026-01-15T07:00:00-05:00` for `America/New_York`), including every time value in structured logs. Because the offset is computed per instant, DST transitions appear as offset changes. Invalid values fail startup. `log_timezone` applies to `serve`, `mcp`, and the three `admin` recovery commands (`reset-password`, `remove-passkeys`, `disable-2fa`), and errors emitted before the config is loaded are already stamped in the default UTC format; `check` discards its structured logs (printing plain status output instead), and `init` and `healthcheck` do not emit structured logs or apply `log_timezone`.
- The append-only audit log is always kept in UTC regardless of these settings: it is a security record meant for correlation across systems, so it never shifts with display preferences.
- The IANA time-zone database is embedded in the binary, so minimal container images work without a `tzdata` package; the container still defaults to UTC and the commented `TZ` line only changes the container clock, never Upyard's rendering.

**UI timestamp rendering & per-user overrides.** Every UI timestamp — dashboard "Updated", "Last checked" (relative age paired with the absolute time), pinned certificate expiry, and account-page TOTP "Enabled" and passkey "Added"/"Last used", including wall mode (`/?view=wall`) and `app.js` auto-refresh — renders in the request's effective display zone: a signed-in user's personal override from `auth.store_file` when set, otherwise the instance `timezone`. Auth modes without a per-user auth store (`none`, `trusted_proxy`) and signed-in users without a personal override always use the instance `timezone`. Each timestamp carries a single zone label (abbreviation such as `UTC`/`CET`/`EST`, or explicit offset such as `+08:00`) using the DST offset active at that specific instant, with the exact UTC RFC 3339 instant in `datetime` and hover `title`. Stored data, machine-readable API timestamps (`/api/status`, MCP), and the append-only audit log always remain in UTC. Each user's display preference is stored per user in the versioned JSON auth store (`auth.store_file`) as an explicit `timezone` field on every user: a validated zone name for an override, or the empty string meaning "use the instance default" (pre-release builds that predate the field preserve it as an unknown field). Signed-in users can view their current effective zone (and whether it is inherited), choose `UTC` or any IANA time zone, or reset to the instance default on `/account` (`POST /account/timezone`, same-origin + CSRF-protected, deriving the user solely from the authenticated session, logging a `user_timezone_changed` audit event, and returning a retryable error on concurrent store changes); setting or clearing one user never touches another user's override or any credential. When `auth.store_file` is not configured in `password` mode, `/account` shows the inherited instance zone and notes that an auth store is required to save personal overrides.

**Auth store migration.** The per-user field is an additive, forward-compatible change: the store version stays `1`, so pre-release builds keep reading (and preserving) stores written by this release, and this release reads existing stores created by pre-release builds unchanged. Migration is driven by the schema, not by byte comparison: on startup (`upyard serve`, `upyard mcp`) every existing store that does not yet carry the explicit per-user `timezone` field on each user — including one written canonically by a pre-release build that predates the field — is migrated exactly once. Upyard writes a private (`0600`) backup of the exact previous bytes first — fsyncing the backup and its directory before replacing the store, and aborting without any modification if the backup fails — then rewrites atomically (temp file, fsync, rename, directory fsync) so each user gains the explicit marker. A store already in the per-user format is left completely alone (no backup, no byte changes) even when its formatting differs from the canonical encoding, so restarts and repeated runs are free. The same rule protects every write path: CLI admin commands and authenticated writes migrate an unmigrated store in the same locked write with a single backup of the exact pre-migration bytes, and admin commands refuse to overwrite store changes made after they originally read the store. A read-only store or data directory does not stop startup — whether the volume is mounted read-only (EROFS) or only write permission is missing, Upyard logs a warning and keeps serving the previous schema (every user inherits the instance display zone) until the store can be migrated; errors while merely reading the store stay fatal. Migrations and writes hold an exclusive advisory lock (`flock`) through the rename, reopen the current file if it was replaced while waiting for the lock, retry bounded times on concurrent startup migration changes, refuse every write (fail closed, with no backup, pruning or modification) when the filesystem does not support advisory locking (such as NFS/nolock/FUSE) because the auth store requires file locking and must be on a local filesystem, verify before every rename that the target still has the same inode, size, mtime and SHA-256 content hash as the bytes that were read and backed up (so a same-size in-place change with a restored mtime is caught), and refuse symlinked stores. Users, password hashes, passkeys, encrypted TOTP secrets, recovery codes and unknown fields are preserved; sessions are never in the store (they live in server memory), so none are affected. Fresh installs and auth modes without a store are no-ops. To roll back, stop Upyard and copy the `auth.json.bak-premigration-<timestamp>` file printed in the startup log over `auth.json` (keep mode `0600`), or restore the whole data directory from your pre-upgrade backup. The pre-migration backup is named `auth.json.bak-premigration-<timestamp>` and is never pruned; every other write keeps its backup as `auth.json.bak-<timestamp>`, and only the newest three of those are retained per file (older ones are pruned after a successful write; symlinks, directories, manual backups and other files' backups are never touched, and ambiguous backups from earlier pre-release builds that might be the only pre-migration copy are preserved). Saving an unchanged time zone on `/account` writes nothing, and `POST /account/timezone` is limited to 10 requests per user per minute (`429` with `Retry-After`).

**Unsupported stored zone.** An unsupported time zone stored for one user (for example `US/Eastern`, accepted by an earlier pre-release build) does not make the auth store invalid. That user loads with an explicit `UTC` display zone — even if the instance `timezone` is different — and other users are unaffected. Upyard logs one warning per process naming the user index and the quoted, length-limited value; `serve`, `mcp` and every `admin` command still start and work. The value is replaced by `"UTC"` on the next write to the store (which makes the usual backup first); there is no separate startup rewrite. To fix it by hand instead, stop Upyard, set that user's `"timezone"` to `""` (inherit the instance zone) or `"UTC"`, and keep the file mode `0600`. Everything else stays strict: corrupt JSON, bad credentials, unknown versions and insecure permissions still fail, new time zones submitted by users are still validated, and an invalid `timezone` or `log_timezone` in the config still fails startup. See [docs/manual/upgrades.md](docs/manual/upgrades.md).

Details: [docs/manual/time-zones.md](docs/manual/time-zones.md).

## Authentication

- **Password, Passkeys & Optional TOTP 2FA (`"password"`)**: Username + password login (`auth.username`, default `"admin"` — existing configs without `auth.username` keep working) with optional **WebAuthn passkeys** (`auth.passkeys`) and optional **TOTP two-factor authentication** (RFC 6238 HMAC-SHA1, 6 digits, 30s period, `+/-1` skew, replay rejection, same-origin server-generated QR SVG, and 10 one-time salted-SHA-256 recovery codes shown once). Generate an Argon2id PHC hash via `upyard hash-password` (reads from stdin only, never CLI arguments) and configure `auth.password_hash_file` (`0600`), `auth.password_hash_env`, or the versioned JSON `auth.store_file` (`0600`, required for passkeys and TOTP 2FA; `auth.store_key_file`, a `0600` 32-byte key file outside the auth store, is required whenever TOTP can be enabled — TOTP secrets are AES-256-GCM encrypted at rest with no plaintext fallback, and legacy plaintext secrets migrate on next write with a backup first or startup refuses with a clear error). Passkey RP ID and allowed origins come only from explicit configuration — `auth.passkeys.rp_id` / `rp_origins` or a `public_url` that derives them; with no `public_url` or RP config, passkeys work only on `localhost`, `127.0.0.1`, and `::1` (the UI explains why they are unavailable elsewhere). Signed-in users can enroll/manage TOTP 2FA and passkeys on `/account`; adding or removing a passkey and regenerating recovery codes always require fresh re-authentication (current password, current TOTP/recovery code, or passkey verification). Password logins with TOTP enabled enter a 5-minute single-use pending-2FA verification step with a pending cookie scoped to `/login/2fa`; passkey sign-in enforces mandatory user verification and completes multi-factor login directly. Password logins verify usernames in constant time and always run Argon2id verification so timing does not leak whether a username exists. Provides 256-bit `HttpOnly`, `SameSite=Strict` session cookies (marked `Secure` when native TLS is enabled or `auth.cookie_secure` is `true`), progressive login delays applied before Argon2id verification (rolling 15-minute window; per-account `1s`→`30s` and per-IP-bucket `5s`→`30s` schedules, `max(account, IP)` capped at `30s`, never a hard lockout, `429` + `Retry-After` only when 32 delayed requests are already waiting) with bounded concurrent Argon2id verification, CSRF validation (`Sec-Fetch-Site`, same-host `Origin`, and CSRF token), automatic credential reload when the hash or store file changes externally on disk, and an append-only audit log (`audit.file`, `O_APPEND`, `0600`, plus stderr; retention floor 90 days) recording logins, 2FA/passkey changes, recovery-code use, and CLI resets with OS-user/container actor — never secrets, with client IPs truncated (IPv4 `/24`, IPv6 `/48`).
- **Trusted proxy mode (`"trusted_proxy"`)**: Trusts only direct TCP peers matching `trusted_proxies` CIDRs (never `X-Forwarded-For`; wildcard CIDRs `0.0.0.0/0` and `::/0` are rejected) and optionally enforces `required_header` (e.g. `Remote-User`). Your reverse proxy must authenticate every user.
- **Local operator recovery (no web reset)**: Forgot your password, lost your passkey, or lost your 2FA device? Recover locally via `upyard admin reset-password --user admin`, `upyard admin remove-passkeys --user admin`, or `upyard admin disable-2fa --user admin` (no web password reset route exists; every action is logged without secrets — with OS-user/container actor — and creates a `0600` backup before rewriting). `reset-password` only resets the password: TOTP 2FA, recovery codes, and passkeys stay untouched, all sessions are revoked on reload, and the user must set a new password on the CSRF-protected `/change-password` page before reaching the dashboard. See [docs/recovery.md](docs/recovery.md).

Full details: [docs/authentication.md](docs/authentication.md), [docs/passkeys.md](docs/passkeys.md), [docs/two-factor.md](docs/two-factor.md), [docs/recovery.md](docs/recovery.md), and [docs/reverse-proxy.md](docs/reverse-proxy.md).

## Read-Only MCP Usage

`upyard mcp` runs a standalone, read-only Model Context Protocol (MCP) server over stdio (newline-delimited JSON on stdin/stdout; all logs go to stderr). It does not open a web listener and caches on-demand instance polls for at least 60 seconds per instance.

Example MCP client configuration (stdio):

```json
{
  "mcpServers": {
    "upyard": {
      "command": "/usr/local/bin/upyard",
      "args": ["mcp", "-config", "/etc/upyard/config.json"]
    }
  }
}
```

Available read-only tools (all marked `readOnlyHint: true`):
- `list_instances`
- `list_monitors` (optional configured `instance` name, `status`, `name` substring, `limit`, `offset`)
- `get_monitor` (configured `instance` name plus `id` or exact `name`)
- `summary` (optional configured `instance` name)

Instance arguments accept configured instance **names only** and reject URLs, `host:port`, or paths with `invalid_arguments`. Optional MCP over HTTP (`/mcp` with constant-time bearer auth, Host allowlist, and Origin allowlist) is documented in [docs/mcp.md](docs/mcp.md).

## Security & Container Hardening

Upyard is read-only toward your Uptime Kuma instances. By default, it contacts only those instances. It also contacts api.github.com if you enable update_check, and sends messages to the Discord or ntfy destinations you configure if you enable alerts. Both are off by default.

- **Read-only end to end**: Outbound `GET /metrics` only enforced by a structural `RoundTripper` guard (no redirects followed, `HTTP(S)_PROXY` env vars ignored, 5 MiB response cap, TLS verified by default). No write operations on Uptime Kuma, no browser API keys, no telemetry. Alert messages go only to the Discord or ntfy destinations you configure, and only when alerts are enabled.
- **Secret redaction**: Upyard is designed to keep these values out of logs. API keys, password hashes, and MCP bearer tokens use a redacted `Secret` type (`[redacted]`), require `0600` (`mode & 0077 == 0`) permissions for files, and are scrubbed from error messages, logs, HTML, JSON, and MCP outputs.
- **Hardened container**: Built statically (`CGO_ENABLED=0 -trimpath -ldflags "-s -w"`) on a digest-pinned `golang:1.27.5` stage and packaged in digest-pinned `gcr.io/distroless/static-debian12:nonroot` (`USER nonroot:nonroot`). The Compose example enforces `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, loopback port publishing (`127.0.0.1:8080:8080`), read-only secret file mounts, a single writable `0700` data volume (owned by UID `65532`) for the auth store and audit log, and a bounded `/tmp` tmpfs.

See [SECURITY.md](SECURITY.md) and [docs/security.md](docs/security.md) for full details and vulnerability reporting.

## Documentation

- [docs/manual/](docs/manual/) — The Upyard instruction manual: installation, first-run wizard, configuration, TLS, notifications, wall mode, updates & upgrades, backup & restore, password reset, troubleshooting, FAQ, time zones
- [docs/install.md](docs/install.md) — Binary & Docker installation
- [docs/reverse-proxy.md](docs/reverse-proxy.md) — Reverse proxy guide (Caddy, Traefik, nginx + certbot)
- [docs/configuration.md](docs/configuration.md) — Complete configuration reference
- [docs/authentication.md](docs/authentication.md) — Username/password, auth store & trusted-proxy auth
- [docs/passkeys.md](docs/passkeys.md) — WebAuthn passkeys setup, HTTPS/origin rules & troubleshooting
- [docs/two-factor.md](docs/two-factor.md) — Optional TOTP 2FA (RFC 6238), QR enrollment, recovery codes & `auth.store_key_file`
- [docs/recovery.md](docs/recovery.md) — Operator CLI recovery (forgot password, lost passkey, lost 2FA device)
- [docs/mcp.md](docs/mcp.md) — Read-only MCP (stdio & HTTP)
- [docs/alerts.md](docs/alerts.md) — Optional Discord and ntfy webhook alerts (v0.1.1)
- [docs/security.md](docs/security.md) — Security model & hardening
- [docs/ci.md](docs/ci.md) — CI, security scanning & runner policy

## Support

Upyard is **community-supported, with no SLA**.

## Legal, License & Trademarks

Licensed under the [MIT License](LICENSE). Copyright (c) 2026 Mackie Family Co. LLC.

The **Upyard** and **SteadyHarden** names and logos are reserved by Mackie Family Co. LLC; the MIT License does not grant trademark rights.

Upyard, by SteadyHarden is an independent project by Mackie Family Co. LLC. It is not affiliated with, endorsed by, or sponsored by Uptime Kuma or its maintainers.
