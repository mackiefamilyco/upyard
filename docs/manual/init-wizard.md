# First-run wizard

`upyard init` is the fastest first run. It interactively writes a validated configuration plus all private sibling files, refuses to overwrite anything, and finishes by running `upyard check` against every configured instance.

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
IMAGE="ghcr.io/mackiefamilyco/upyard:0.1.0@sha256:<DIGEST>"
docker run --rm --read-only --network none --security-opt no-new-privileges --cap-drop ALL --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER -v "$PWD:/setup" -w /setup alpine@sha256:4bcff63911fcb4448bd4fdacec207030997caf25e9bea4045fa6c8c44de311d1 sh -ec 'for d in config data; do test ! -L "$d"; done; umask 077 && mkdir -p config data && chown 65532:65532 config data && chmod 0700 config data'
docker run --rm -it --user 65532:65532 --read-only --cap-drop ALL --security-opt no-new-privileges \
  -v "$PWD/config:/setup" -v "$PWD/data:/var/lib/upyard" -w /setup \
  "$IMAGE" init -config /setup/config.json -data-dir /var/lib/upyard
```

Replace `<DIGEST>` with the digest from the release notes. Keep `-it`: the hidden API-key and password prompts need a terminal (`-t`). Answer `0.0.0.0:8080` for the listen address so the published port works. The files land in `./config` and `./data` on the host; mount `config` read-only at `/etc/upyard` and `data` read-write at `/var/lib/upyard` for `serve` (see [Installation](installation.md#running-the-wizard-inside-the-container)). Because the auth store already lives on the writable `./data` mount, the running server and the `docker compose exec` recovery commands can save password changes, passkeys, TOTP, recovery codes and per-user time zones with no further changes.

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

Safety properties:

- **Private data directories** — before writing anything, the directory holding the config and (with `-data-dir`) the data directory must each be a real directory owned by the running user with mode `0700` (a missing one is created that way). A symlink — even a dangling one, even addressed with a trailing slash — a directory owned by another user, or a looser mode such as `0755`/`0777` stops the setup with the exact `chmod 0700` / `chown` / `mkdir` fix. The wizard never modifies, re-permissions, or deletes an existing directory or its contents.
- **Never overwrites** — an existing config, auth store (in either directory), store key, or key file stops the setup before anything changes.
- **Validated like startup** — the generated config is checked with the exact loader `upyard serve` uses (permissions, TLS settings, key references, seeded store).
- **Rolls back on failure** — if validation or the closing connection check cannot finish, every file the wizard created is removed again, along with any directory this run created (only when empty).
- **Ends with a real check** — the wizard runs `upyard check` and reports per-instance diagnostics; a saved config with failing instances still needs its URL, key, or TLS settings fixed.

## Scripted (non-interactive) setup

When stdin is not a terminal, the wizard reads each answer as one line in prompt order — secrets included, never echoed, never taken from argv:

```bash
sudo -u upyard /usr/local/bin/upyard init -config /etc/upyard/config.json <<'EOF'
0.0.0.0:8080
yes
no
Demo
https://kuma.example.com

kuma-api-key-from-your-secret-manager



no
no
admin
admin-password-from-your-secret-manager
admin-password-from-your-secret-manager
EOF
```

The blank line is the default `file` key mode; the three blank answers after the key are the empty `link_url`, empty CA file, and skipped pin. A rejected answer aborts the run (after printing the validation error), so scripted input stays deterministic — keep answers in exact prompt order.

### Scripted in Docker

Use `-i` without `-t`: stdin must stay open for the piped answers, and with no terminal attached the wizard reads one line per answer. Prepare `./config` and `./data` exactly as above, then:

```bash
IMAGE="ghcr.io/mackiefamilyco/upyard:0.1.0@sha256:<DIGEST>"
docker run --rm --read-only --network none --security-opt no-new-privileges --cap-drop ALL --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER -v "$PWD:/setup" -w /setup alpine@sha256:4bcff63911fcb4448bd4fdacec207030997caf25e9bea4045fa6c8c44de311d1 sh -ec 'for d in config data; do test ! -L "$d"; done; umask 077 && mkdir -p config data && chown 65532:65532 config data && chmod 0700 config data'
docker run --rm -i --user 65532:65532 --read-only --cap-drop ALL --security-opt no-new-privileges \
  -v "$PWD/config:/setup" -v "$PWD/data:/var/lib/upyard" -w /setup \
  "$IMAGE" init -config /setup/config.json -data-dir /var/lib/upyard <<'EOF'
0.0.0.0:8080
yes
no
Demo
https://kuma.example.com

kuma-api-key-from-your-secret-manager



no
no
admin
admin-password-from-your-secret-manager
admin-password-from-your-secret-manager
EOF
```

The answers and their order are identical to the plain-binary example above (`-data-dir` is a command-line flag, not a prompt, so scripted stdin order is unchanged). For scripted recovery in a running container, use `docker exec -i` (without `-t`) or `docker compose exec -T` and redirect the new password from a private file, for example `docker exec -i upyard /usr/local/bin/upyard admin reset-password --user admin -config /etc/upyard/config.json < /path/to/new-password.tmp`; for one-off recovery containers whose config uses `api_key_env`, forward each variable with `-e NAME` (see [Password reset](password-reset.md#container-mount-requirements)). This container needs network access to reach Uptime Kuma for the closing check, so do not add `--network none` to it (only the directory-prep command uses it).

To keep the audit log across restarts, add `"audit": {"file": "/var/lib/upyard/audit.log"}` (on a `0700` directory owned by the service user) to the generated config before starting `serve`.
