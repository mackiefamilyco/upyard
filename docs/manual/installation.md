# Installation

Upyard runs two ways: as a **plain static binary** on a Linux host, or as a **hardened container image** (Docker / Docker Compose). Both use the same configuration file and the same `upyard` CLI. For copy-paste setup scripts, see the [install guide](../install.md).

!!! warning "Before you expose it"
    Do not publish port `8080` directly to the internet. Keep Upyard on `127.0.0.1` or an internal Docker network and place it behind a TLS reverse proxy — see the [reverse proxy guide](../reverse-proxy.md).

## Prerequisites

You need one **Uptime Kuma API key per instance** you want to poll:

1. In Uptime Kuma, open **Settings → API Keys** and create a dedicated key for Upyard.
2. Keep each key in its own file with mode `0600` (or `0400`), or in an environment variable referenced by `api_key_env`.

!!! important "Uptime Kuma version notes"
    - **Uptime Kuma v2:** creating your first API key permanently disables username/password access to `/metrics`. Update existing Prometheus scrapers to use an API key first.
    - **Uptime Kuma v3:** the `/metrics` endpoint is disabled by default and must be enabled in Uptime Kuma settings before Upyard can poll it.

!!! important "Auth store needs a local filesystem"
    If you use `auth.store_file`, keep it (and its data directory) on a local filesystem that supports `flock` advisory locking. Network filesystems and some volume drivers (NFS with `nolock`, certain FUSE mounts) do not; Upyard refuses to write the store there rather than write without a lock.

## Option 1 — Docker Compose (recommended)

To use the setup wizard, go directly to [Running the wizard inside the container](#running-the-wizard-inside-the-container), which has its own Compose file. For a manually written configuration, use the example Compose file from the repository: [`deploy/compose.example.yml`](https://github.com/mackiefamilyco/upyard/blob/main/deploy/compose.example.yml).

1. Copy `deploy/compose.example.yml` to `compose.yml` in a new deployment directory outside the repository, and copy [`config.example.json`](https://github.com/mackiefamilyco/upyard/blob/main/config.example.json) to `config.json` next to it.
2. The image is pinned to the signed v0.1.1 index digest (see [Verify the image](upgrades.md#verify-the-image) to verify the signature).
3. Prepare the bind directories as UID/GID `65532:65532` with files `0400` and the data directory `0700` (a helper command is in the [install guide](../install.md#configured-deployment)).
4. Prepare `secrets/password.hash`, `secrets/store.key` (one per deployment, never regenerated), and one `secrets/<name>.key` per instance; the setup script in the install guide creates all of these for you.
5. Start with `docker compose up -d`.

The Compose example runs the container read-only with all capabilities dropped, publishes only `127.0.0.1:8080:8080`, mounts secrets read-only, and keeps the one writable path (`./data` → `/var/lib/upyard`) for the auth store and audit log. A built-in health check calls `upyard healthcheck`, which requests `GET /healthz` on the configured listen address — no `curl` needed in the image.

### Running the wizard inside the container

If you do not want to hand-write `config.json`, run the interactive wizard in the container and mount the result read-only. The wizard only writes into real directories owned by `65532:65532` with mode `0700`; the helper below prepares `config` and `data` that way (it refuses a symlinked directory and adjusts only the directory itself, never recursively):

```bash
IMAGE="ghcr.io/mackiefamilyco/upyard:0.1.1@sha256:b19f38d2752e73d7cbcba2397fc8be6eba78780f32cfebb0d528407f4f14c94c"
docker run --rm --read-only --network none --security-opt no-new-privileges --cap-drop ALL --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER -v "$PWD:/setup" -w /setup alpine@sha256:4bcff63911fcb4448bd4fdacec207030997caf25e9bea4045fa6c8c44de311d1 sh -ec 'for d in config data; do test ! -L "$d"; done; umask 077 && mkdir -p config data && chown 65532:65532 config data && chmod 0700 config data'
docker run --rm -it --user 65532:65532 --read-only --cap-drop ALL --security-opt no-new-privileges \
  -v "$PWD/config:/setup" -v "$PWD/data:/var/lib/upyard" -w /setup \
  "$IMAGE" init -config /setup/config.json -data-dir /var/lib/upyard
```

Answer `0.0.0.0:8080` when asked for the listen address. The wizard writes `config.json`, `store.key`, and `kuma-N.key` (all mode `0600`) into the mounted config directory, writes `auth.json` into the writable data mount, and never overwrites existing files. For a scripted run use `-i` instead of `-it` and use the hidden prompts or a private answer file; see [First-run wizard](init-wizard.md#scripted-in-docker). The auth store stays writable for the running server (forced password change, passkeys, TOTP, per-user time zones) and for the recovery commands, while the config directory mount remains read-only.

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

### Quick start without a config file

For a single-instance trial you can skip the config file entirely: `docker run ... "$IMAGE" serve --quick-start` reads the instance list from the `UPYARD_INSTANCES` environment variable, asks for an admin password on stdin, and stores credentials in a named volume. The full quick-start script is in the [install guide](../install.md#local-docker-quick-start). Use Compose for mounted secrets in any real deployment.

## Option 2 — Plain binary

Build the static binary from source with Go 1.27.5+:

```bash
git clone --branch v0.1.1 https://github.com/mackiefamilyco/upyard.git
cd upyard
go build -trimpath -ldflags "-s -w -X github.com/mackiefamilyco/upyard/internal/version.Version=0.1.1" -o dist/upyard ./cmd/upyard
sudo install -m 0755 dist/upyard /usr/local/bin/upyard
```

Then create a dedicated service account and a private config directory:

```bash
sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin upyard
sudo mkdir -m 0700 /etc/upyard && sudo chown upyard:upyard /etc/upyard
sudo -u upyard /usr/local/bin/upyard init -config /etc/upyard/config.json
sudo -u upyard /usr/local/bin/upyard serve -config /etc/upyard/config.json
```

The wizard asks for the listen address, HTTPS/cookie security, the opt-in update check, each Uptime Kuma instance (URL, API key, optional `link_url`, TLS preferences), and the admin username and password — and writes all files with mode `0600`. By default every file goes next to the config; with `-data-dir`, `auth.json` goes into that data directory instead. See [First-run wizard](init-wizard.md).

If you prefer to write the files yourself, the manual equivalent (including `openssl rand -hex 32` for the store key and `upyard hash-password` for the password hash) is documented step by step in the [install guide](../install.md#manual-setup).

## After installing

1. Test Uptime Kuma connectivity once: `upyard check -config /etc/upyard/config.json` (or `docker compose run --rm upyard check`).
2. Open the dashboard at `http://127.0.0.1:8080` and sign in as `admin` (or the username you chose). Use HTTPS or localhost so secure cookies work.
3. Put a TLS reverse proxy in front for anything beyond local access.
4. Read [Backup & restore](backup-restore.md) before you rely on the deployment.

The Upyard CLI also provides `upyard hash-password` (print an Argon2id PHC hash from stdin), `upyard admin` recovery commands ([Password reset](password-reset.md)), `upyard mcp` (the [read-only MCP server](../mcp.md)), and `upyard healthcheck` for containers.
