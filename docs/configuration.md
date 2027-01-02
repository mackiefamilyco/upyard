# Upyard Configuration Reference

Only `serve --quick-start` without a config path permits zero instances. It reads `UPYARD_INSTANCES` as a JSON array of the instance objects using `api_key_env` and system CAs by default (pins and verification bypass are supported, file paths are excluded) on each launch and requires secure cookies. Run `upyard check -config /etc/upyard/config.json` or `upyard check --quick-start` with the same instance and key variables. Quick checks need no volume. The command returns nonzero for an empty list, configuration failure or any failed connection. A down monitor still counts as a successful connection. Authentication failures indicate HTTP 401 or 403. Unsupported Uptime Kuma version indicates an unrecognized metrics response. Check that metrics are enabled and the proxy routes /metrics correctly. Quick start validates origins and key references before saving the admin password.

The dashboard adds `signals=all` to its existing `/api/status` request to receive current up/down states across filters. It saves notification consent in browser localStorage under `upyard-notifications`. Monitor changes while an instance is stale or unreachable do not trigger desktop notifications. The first fresh poll establishes a new baseline. No background push service is involved. See [Docker setup](install.md#local-docker-quick-start).

Upyard reads a single JSON configuration file specified by `-config /path/to/config.json` or the `UPYARD_CONFIG` environment variable. Unknown JSON fields are rejected at startup.

`upyard serve` also accepts two setup-only settings that are not config-file fields: `-data-dir` / `UPYARD_DATA_DIR` (writable directory where browser first-run setup puts `auth.json`, e.g. `/var/lib/upyard` in the container) and `-setup-existing-config` / `UPYARD_SETUP_EXISTING_CONFIG=true` (opt-in that lets setup create the missing auth store for an existing password-mode config). See [browser first-run setup](install.md#browser-first-run-setup-v011).

Use a regular config file owned by the running user (UID 65532 in Docker), mode `0600` or `0400`. Upyard rejects symlinks and any group or other permissions. The same checks apply to secret files.

Secure mode uses `__Host-upyard_session` and `__Host-upyard_csrf` with `Secure`, `Path=/` and no Domain. Sign in again after upgrading if prompted. With Secure disabled the original names remain in use.

MCP HTTP bearer tokens from either source must contain at least 32 bytes after trimming whitespace. Generate one with `openssl rand -hex 32`.

See [config.example.json](https://github.com/mackiefamilyco/upyard/blob/main/config.example.json) for a ready-to-edit template.

## Top-Level Fields

| Field | Type | Default | Env Override | Notes |
| --- | --- | --- | --- | --- |
| `listen_addr` | string | `"127.0.0.1:8080"` | `UPYARD_LISTEN_ADDR` | `host:port`. Non-loopback binds (`0.0.0.0:8080`, `:8080`, LAN IPs) **require** `auth.mode` to be `"password"` or `"trusted_proxy"`. |
| `public_url` | string | `""` | — | Public origin of the dashboard (e.g. `"https://upyard.example.com"`). Used to derive passkey `rp_id`/`rp_origins` (and browser-visible URLs) when those are not set explicitly. Never derived from request headers. |
| `poll_interval` | duration | `"60s"` | `UPYARD_POLL_INTERVAL` | Minimum `"60s"` to respect Uptime Kuma's 60 req/min `/metrics` limit. |
| `request_timeout` | duration | `"10s"` | `UPYARD_REQUEST_TIMEOUT` | Must be `> 0s` and `<= 30s`. |
| `cert_expiry_days` | integer | `14` | `UPYARD_CERT_EXPIRY_DAYS` | The dashboard shows a separate warning strip for fresh certificate readings at or below this many days remaining, including overdue certificates, sorted by earliest expiry first. Accepts 1–3650. |
| `history_length` | integer | `60` | `UPYARD_HISTORY_LENGTH` | Number of in-memory status samples retained per monitor (`1`–`10000`). |
| `update_check` | bool | `false` | — | Opt-in check for newer Upyard releases. When `true`, the server queries the public GitHub releases API for `mackiefamilyco/upyard` at most once every 24 hours (5s timeout, plain `upyard/<version>` User-Agent, in-memory cache, silent failures, no other data) and shows signed-in **admin** users a dismissible "vX.Y.Z available" banner when a newer stable semver release exists. Pre-releases are ignored and dev builds never show a banner. The banner's **Dismiss** button only hides it for the current page (client-side); it reappears on the next page load while a newer release stays cached — unlike the "What's new" panel, whose dismissal persists per user in the auth store. |
| `timezone` | string | `"UTC"` | — | Instance display time zone for dashboard, wall mode, and account UI timestamps (default `"UTC"`, overridden per signed-in user when set on `/account` in `auth.store_file`). Only `"UTC"` or a canonical IANA name from the supported list offered on `/account` (e.g. `"Europe/Berlin"`; names such as `"Etc/GMT+1"` are rejected); `"Local"`, abbreviations (`"CET"`, `"EST"`), fixed offsets (`"+02:00"`) and unknown names fail startup. Storage, APIs, MCP, and audit logs stay UTC regardless. |
| `log_timezone` | string | unset (`"UTC"`) | — | Time zone for application log timestamps. Unset or `"UTC"` keeps RFC 3339 with a trailing `Z` exactly; any other name from the supported time-zone list (same rule as `timezone`: only `"UTC"` or a listed name) renders RFC 3339 with that zone's explicit numeric offset at the logged instant (DST transitions show as offset changes), including all structured-log time values. The append-only audit log always stays in UTC. Invalid values fail startup. |
| `tls_cert_file` | string | `""` | — | Optional PEM certificate chain for native HTTPS. Must be paired with `tls_key_file`. |
| `tls_key_file` | string | `""` | — | Optional PEM private key (`mode & 0077 == 0`, e.g. `0600`). |
| `auth` | object | `{"mode":"none"}` | see below | Dashboard authentication settings. |
| `audit` | object | see below | — | Append-only security audit log settings. |
| `mcp` | object | disabled | — | Optional read-only MCP over HTTP settings. |
| `alerts` | object | disabled | — | Optional webhook alerts (v0.1.1). See [`alerts` Object](#alerts-object-optional-webhook-alerts). |
| `instances` | array | **required** | — | One or more Uptime Kuma instances to poll. |

Relative file paths inside the JSON config are resolved relative to the directory containing the config file.

## `auth` Object

See [docs/authentication.md](authentication.md) for detailed examples and reverse-proxy requirements.

| Field | Type | Default | Env Override | Notes |
| --- | --- | --- | --- | --- |
| `mode` | string | `"none"` | — | `"none"` (loopback only), `"password"`, or `"trusted_proxy"`. |
| `public_url` | string | `""` | — | Same as top-level `public_url`; must match it when both are set. |
| `username` | string | `"admin"` | — | Username for `"password"` mode (`^[A-Za-z0-9._-]{1,64}$`). Optional for backward compatibility; defaults to `"admin"`. |
| `store_file` | string | `""` | — | Optional path to a versioned JSON auth store file (`mode & 0077 == 0`, e.g. `0600`) for `"password"` mode. Required for passkeys and TOTP 2FA. When present on disk, it is the source of truth; if it does not yet exist, it is seeded from `username` + `password_hash_file` / `password_hash_env`. Must be on a local filesystem that supports `flock` advisory locking; where locking is unavailable (for example NFS with `nolock`), writes are refused (fail closed). |
| `store_key_file` | string | `""` | — | Path to a 32-byte key file (`mode & 0077 == 0`, e.g. `0600`, encoded as 64 hex chars or base64) **outside** `auth.store_file`, used to encrypt TOTP secrets at rest with AES-256-GCM. **Required** whenever TOTP can be enabled: enabling or starting with TOTP fails without it, existing plaintext secrets are migrated to encrypted form on the next write (backup first), and without a key Upyard refuses to start if plaintext secrets exist. See [docs/two-factor.md](two-factor.md). |
| `password_hash_file` | string | `""` | — | Path to Argon2id PHC hash file (`mode & 0077 == 0`). Required in `"password"` mode unless `password_hash_env` or an existing `store_file` is provided. |
| `password_hash_env` | string | `""` | — | Environment variable name holding the Argon2id PHC hash. Mutually exclusive with `password_hash_file`. |
| `session_ttl` | duration | `"12h"` | `UPYARD_SESSION_TTL` | Range `5m`–`720h` (`30d`). |
| `cookie_secure` | bool | `false` | `UPYARD_COOKIE_SECURE` | Marks session and login CSRF cookies `Secure`. Always enabled automatically when native TLS (`tls_cert_file`/`tls_key_file`) is configured. `config.example.json` sets `true`, which works on `http://127.0.0.1:8080` / `http://localhost:8080` in modern browsers and behind an HTTPS reverse proxy; set `false` only for plain HTTP on a non-loopback host/IP without TLS. |
| `passkeys` | object | disabled | — | Optional WebAuthn passkeys configuration (valid only in `"password"` mode; requires `auth.store_file`). See below and [docs/passkeys.md](passkeys.md). |
| `trusted_proxies` | []string | `[]` | — | Required non-empty CIDR list in `"trusted_proxy"` mode (matched against direct TCP `RemoteAddr`). Also accepted in `"password"` mode, where it only marks which direct peers' `X-Forwarded-For` header is trusted for the client IP used by login rate limiting and audit logging (it never authenticates; `required_header` stays invalid in `"password"` mode). From a trusted proxy peer the header is scanned right to left and the first entry that is not itself a trusted proxy is used, so client-spoofed leftmost entries are never picked. Wildcard prefix length `0` (`0.0.0.0/0`, `::/0`) is rejected. |
| `required_header` | string | `""` | — | Optional HTTP header that must be non-empty in `"trusted_proxy"` mode (e.g. `"Remote-User"`). |

### `auth.passkeys` Object (Optional WebAuthn Passkeys)

Passkeys are disabled unless `auth.passkeys.enabled` is `true`. RP ID and origins come strictly from config (`auth.passkeys.rp_id`/`rp_origins`, or derived from top-level/`auth` `public_url` when those are omitted) — never from `Host` or `Origin` headers. With neither configured, passkeys are limited to `localhost`/`127.0.0.1`/`::1`. See [docs/passkeys.md](passkeys.md).

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `enabled` | bool | `false` | Enables WebAuthn passkey login and `/account` management. Requires `auth.mode: "password"` and `auth.store_file`. |
| `rp_id` | string | derived from `public_url` | Bare domain/hostname (e.g. `"upyard.example.com"`, `"localhost"`, `"127.0.0.1"`, or `"::1"`). No scheme, port, or path. Required unless derived from `public_url`. |
| `rp_origins` | []string | derived from `public_url` | Non-empty list of full origins (`scheme://host[:port]`). Must use `https://`, except `http://localhost`, `http://127.0.0.1`, and `http://[::1]` for local testing; other plain-`http://` origins are rejected. Every origin's host must equal `rp_id` or be a subdomain of `rp_id`. |
| `rp_display_name` | string | `"Upyard"` | Optional display name shown in browser passkey dialogs (max 64 characters). |

## `audit` Object (Append-Only Security Audit Log)

Security-relevant events are always written to **stderr**; when `audit.file` is set they are also appended to that file. See [docs/authentication.md](authentication.md) and [docs/security.md](security.md).

> **Password mode:** when `auth.mode` is `"password"` and no `audit.file` is configured, security events go to stderr only (typically discarded by container runtimes) and are **not** covered by the 90-day retention floor. `upyard serve` logs a startup warning in that case; set `audit.file` to a writable path (for example `/var/lib/upyard/audit/audit.log` on the Docker Compose data volume).

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `file` | string | `""` (stderr only) | Path to the audit log file, opened append-only (`O_APPEND`) with mode `0600`. Existing files with group/other permission bits are rejected. Relative paths resolve against the config file directory. |
| `retention_days` | integer | `90` | Minimum retention floor for audit entries (values below `90` are rejected). Rotation never deletes entries younger than the floor, and there is no UI to lower or delete retention. |
| `max_file_bytes` | integer | `10485760` (10 MiB) | Size threshold that triggers rotation into a timestamped archive (minimum `4096`). Pruning only removes archives whose newest entry is older than the retention floor. |

Logged events include logins (success/failure/pending-2FA, password and passkey), 2FA and passkey changes, passkey clone warnings, recovery-code use and regeneration, personal display time-zone changes, CLI resets (with OS user/uid and container detection as actor), session revocations, and config load/reload differences (secret-free, with only non-reversible key digests). Client IPs are truncated (IPv4 `/24`, IPv6 `/48`) and no secret values are ever written. Every audit entry timestamp is RFC 3339 UTC with a trailing `Z` regardless of `log_timezone` or the container's `TZ`; Upyard stores and compares times in UTC.

## `mcp` Object (Optional MCP over HTTP)

MCP over HTTP is **disabled** unless `mcp.http_enabled` is `true`. Standalone stdio mode (`upyard mcp`) does not require this section. See [docs/mcp.md](mcp.md).

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `http_enabled` | bool | `false` | Enables the `POST /mcp` read-only JSON-RPC endpoint. |
| `listen_addr` | string | `""` | Optional dedicated `host:port` listener for `/mcp`. When empty, `/mcp` is mounted on the main dashboard listener. Non-loopback dedicated listeners fail closed unless TLS is configured or `behind_tls_proxy: true`. |
| `tls_cert_file` | string | `""` | Optional PEM certificate chain for a dedicated `mcp.listen_addr`. Must be paired with `mcp.tls_key_file`. If omitted, a dedicated MCP listener inherits top-level `tls_cert_file`/`tls_key_file` when set. |
| `tls_key_file` | string | `""` | Optional PEM private key (`mode & 0077 == 0`, e.g. `0600`) for a dedicated `mcp.listen_addr`. |
| `behind_tls_proxy` | bool | `false` | Explicitly acknowledges that a non-loopback dedicated `mcp.listen_addr` sits behind a TLS-terminating trusted proxy when native TLS is not configured. |
| `bearer_token_file` | string | `""` | Path to bearer token file (`mode & 0077 == 0`, e.g. `0600`). Exactly one of `bearer_token_file` or `bearer_token_env` is required when `http_enabled` is `true`. |
| `bearer_token_env` | string | `""` | Environment variable name holding the bearer token. |
| `allowed_hosts` | []string | **required** | Non-empty allowlist of accepted HTTP `Host` header values (e.g. `["127.0.0.1:8080"]`). Requests with any other `Host` are rejected (`403`). |
| `allowed_origins` | []string | `[]` | Optional allowlist of accepted `Origin` header origins (`scheme://host[:port]`). Whenever an `Origin` header is present, missing/empty/unknown origins are rejected (`403`). |

## `alerts` Object (Optional Webhook Alerts)

*New in v0.1.1.* See the [alerts guide](alerts.md) for setup. With `enabled: true` the poller feeds an in-memory up/down decision engine (first load, restarts, new, renamed and removed monitors never alert; monitors are tracked by their Uptime Kuma `monitor_id`, or type plus name when there is none; an instance is unreachable after 2 failed polls in a row) and its events are delivered to the destinations by background workers that never block polling. Destinations can only be set here, in the server config; there is no UI, API or MCP way to add, change, test or trigger one.

**Delivery behaviour.** Each destination has its own bounded queue (`queue_size`) and worker. Failed sends are retried up to 3 times (2s, 4s, 8s) for network errors, timeouts, `429` and `5xx` only; `Retry-After` (seconds or an HTTP date) is honoured up to 5 minutes; past, current, negative or invalid values fall back to the normal wait. `401`, `403` and `404` stop that destination until restart. Messages older than 30 minutes are dropped. At most `max_per_period` messages go to a destination per `period`; further alerts are dropped and counted, and a later message says "and N more alerts were not sent". Down alerts go ahead of recoveries, and the events of one poll are grouped into one message. Alerts are in memory only: queued alerts are lost on restart. Messages contain only the instance name, monitor name (unless `include_monitor_names` is `false`), state and a UTC time; names are stripped of control, bidi and zero-width characters, shortened, and neutralized so they cannot create links, mentions or markdown. Whoever can open the dashboard and About page sees "alerts failing since <time>", "stopped until restart" and the dropped count per destination label (signed-in users with `password` or `trusted_proxy`; every visitor with `auth.mode` `none`); the address, topic, token and remote responses are never shown.

Alerts are off unless `alerts.enabled` is `true`. Configs without an `alerts` object behave exactly as before. While alerts are off, `destinations` is not validated and no secret file is read. Unknown fields are rejected.

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `enabled` | bool | `false` | Master switch. When `true`, at least one destination is required. |
| `queue_size` | integer | `100` | Bounded in-memory queue (1–1000). |
| `max_per_period` | integer | `20` | Messages per destination per `period`; further alerts are dropped, counted and summarized as "and N more" (1–1000). |
| `period` | duration | `"1h"` | Rate-limit window (`1m`–`24h`). |
| `destinations` | array | — | 1–8 destinations (below). |

### `alerts.destinations[]` Items

| Field | Type | Applies to | Notes |
| --- | --- | --- | --- |
| `label` | string | all | Required, unique, `^[A-Za-z0-9._-]{1,64}$`. The only destination identifier ever logged or shown. |
| `type` | string | all | `"discord"` or `"ntfy"`. |
| `url_file` | string | discord | Private file holding the webhook URL. |
| `server` | string | ntfy | Origin only: `https://host[:port]` (no path, query, fragment or userinfo). Any admin-chosen host; not a secret. |
| `topic_file` | string | ntfy | Private file holding the topic (`^[-_A-Za-z0-9]{1,64}$`). **The topic is a secret**: anyone who knows the topic of an unprotected ntfy server can read its messages. |
| `token_file` | string | ntfy | Optional private file with an access token, sent only to the configured `server`. |
| `include_monitor_names` | bool | all | Default `true`. Set `false` to send "A monitor on <instance> is down" instead. Names may contain hostnames; Discord and any ntfy server you don't run yourself are third parties that receive them. |
| `allow_private_network` | bool | ntfy | Default `false`. Allows RFC 1918, `100.64.0.0/10`, `198.18.0.0/15` and `fc00::/7` addresses. Ignored for Discord, which must always resolve to public addresses. |
| `allow_http` | bool | ntfy | Default `false`. Permits `http://` **only** when the dialed address is private, so it requires `allow_private_network`. Messages and any token then travel unencrypted; Upyard logs a startup warning. |
| `ca_file` | string | all | Optional PEM CA bundle (same rules as the instance `ca_file`) for a private CA. There is no option to skip TLS verification. |

Secret files (`url_file`, `topic_file`, `token_file`) are checked like API key files: regular file, no symlink, owned by the running user, mode `0600` or stricter. One trailing newline is removed. Errors name the field and path, never the contents.

Discord URLs must be exactly `https://discord.com/api/webhooks/<digits>/<token>` (port 443 only if any; no userinfo, query or fragment; lookalike or `xn--` hosts are rejected).

Never reachable, whatever the settings: loopback, link-local, unspecified, multicast, broadcast, and the cloud metadata addresses `169.254.169.254`, `fd00:ec2::254`, `100.100.100.200` and `168.63.129.16`. IPv4-mapped (`::ffff:a.b.c.d`), NAT64 (`64:ff9b::/96`), 6to4 and Teredo addresses are unwrapped first. The check runs on the actual address of every connection attempt (including each address of a multi-address name and every retry), so DNS changes between attempts cannot bypass it.

```json
"alerts": {
  "enabled": true,
  "destinations": [
    {"label": "ops-chat", "type": "discord", "url_file": "/run/secrets/alert_discord_url", "include_monitor_names": false},
    {"label": "phone", "type": "ntfy", "server": "https://ntfy.example.org",
     "topic_file": "/run/secrets/alert_ntfy_topic", "token_file": "/run/secrets/alert_ntfy_token"}
  ]
}
```

## `instances[]` Items

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `name` | string | yes | Unique identifier matching `^[A-Za-z0-9._-]{1,64}$`. Used in dashboard filters and MCP tool arguments. |
| `url` | string | yes | Origin only (`scheme://host[:port]`, no userinfo, path, query, or fragment). `https://` is required unless `allow_http: true`. |
| `link_url` | string | no | Browser base for Uptime Kuma links in HTML and `/api/status`. Omit to use `url`. Set this when the polling origin should stay private. Accepts absolute HTTP or HTTPS URLs with an optional path, for example `https://status.example.com/kuma/`. Empty values, userinfo, queries and fragments fail startup. Monitor 42 opens at `https://status.example.com/kuma/dashboard/42`. Applies to config files and `UPYARD_INSTANCES`. Polling still uses `url`. |
| `api_key_file` | string | one of file/env | Path to a regular file containing the Uptime Kuma API key (`mode & 0077 == 0`, e.g. `0600`). |
| `api_key_env` | string | one of file/env | Environment variable name containing the Uptime Kuma API key. Inline `api_key` fields are rejected. |
| `allow_http` | bool | no (`false`) | Must be explicitly `true` to allow plain `http://` polling (e.g. localhost or private LAN). |
| `ca_file` | string | no | Optional PEM CA certificate bundle for verifying an internal TLS certificate. Must be a regular file (symlinks are never followed) of at most 1 MiB; world-readable bundles need no secret-file permissions. |
| `tls_fingerprint_sha256` | string | no | SHA-256 of the DER leaf certificate. |
| `tls_skip_verify` | bool | no (`false`) | Disable certificate verification for this instance only. |

### Private or self-signed Uptime Kuma certificates

Existing configurations keep normal TLS verification. Choose one option per HTTPS instance. Redirects remain blocked and HTTP still requires `allow_http`.

1. **Prefer a trusted CA**. Add `"ca_file": "/etc/upyard/kuma-ca.pem"` to the instance in the config file. This retains hostname, chain and validity checks and allows renewal under the same CA.
2. **Pin the leaf**. Add `"tls_fingerprint_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"`. Replace the example with the value after the equals sign from this command, verified independently with the server operator.

   ```sh
   openssl s_client -connect host:443 -servername host </dev/null | openssl x509 -noout -fingerprint -sha256
   ```

   Use 64 hex digits in either case, optionally separating every byte with a colon. Invalid pins prevent startup. A pin overrides `tls_skip_verify` and replaces hostname, chain and validity checks. Dashboard and wall cards show the last matching certificate’s expiry, including after auto-refresh. TLS settings apply to the polling origin only. They do not affect the browser’s verification of `link_url`. Update the pin whenever the leaf changes, including renewals.
3. **Last resort**. Add `"tls_skip_verify": true`. An impersonator could steal the API key or forge metrics. Startup and `upyard check` report the risk and the dashboard shows **TLS not verified** even when unreachable.

Quick start accepts the same pin and skip fields in `UPYARD_INSTANCES`. For example, after replacing the sample pin and setting `KUMA_KEY`, use

```sh
export UPYARD_INSTANCES='[{"name":"kuma","url":"https://kuma.example","api_key_env":"KUMA_KEY","tls_fingerprint_sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}]'
```

> **Proxy environment variables:** Outbound instance polling intentionally does **not** use `HTTP_PROXY`, `HTTPS_PROXY`, or `NO_PROXY` environment variables. Upyard connects directly to each configured Uptime Kuma origin.

## Secret File Permission Rule

Every secret file (`api_key_file`, `password_hash_file`, `auth.store_file`, `auth.store_key_file`, `bearer_token_file`, `tls_key_file`, `mcp.tls_key_file`) must be a regular file with no group or other permission bits (`mode & 0077 == 0`, such as `0600` or `0400`). Upyard refuses to start if any secret file is readable by group or world. The `audit.file` must likewise be `0600` (Upyard refuses to append to an audit file with broader permissions).
