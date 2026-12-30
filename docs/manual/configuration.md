# Configuration

Upyard reads a single JSON configuration file. Point every command at it with `-config /path/to/config.json` or the `UPYARD_CONFIG` environment variable. Unknown JSON fields are rejected at startup, so a typo fails loudly instead of being ignored.

For the complete field-by-field reference — including the `auth`, `audit`, `mcp`, and `instances` objects — see the [configuration reference](../configuration.md). A ready-to-edit template ships in the repository as [`config.example.json`](https://github.com/mackiefamilyco/upyard/blob/main/config.example.json).

## File rules

- Use a **regular file** owned by the running user (UID `65532` in Docker), mode `0600` or `0400`. Symlinks, group, or other permission bits are rejected.
- `auth.store_file` must be on a local filesystem with `flock` support; writes are refused (fail closed) where locking is unavailable.
- The same permission rule applies to every secret file the config references (`api_key_file`, `password_hash_file`, `auth.store_file`, `auth.store_key_file`, `bearer_token_file`, `tls_key_file`).
- Relative paths inside the config resolve against the directory containing the config file.

## Environment overrides

Several fields can be overridden without editing the file (handy for containers): `UPYARD_LISTEN_ADDR`, `UPYARD_POLL_INTERVAL`, `UPYARD_REQUEST_TIMEOUT`, `UPYARD_CERT_EXPIRY_DAYS`, `UPYARD_HISTORY_LENGTH`, `UPYARD_SESSION_TTL`, `UPYARD_COOKIE_SECURE`. The config path itself comes from `UPYARD_CONFIG`.

## The settings that matter most

| Field | Default | Notes |
| --- | --- | --- |
| `listen_addr` | `127.0.0.1:8080` | Non-loopback binds **require** `auth.mode` `"password"` or `"trusted_proxy"` — Upyard refuses to start otherwise. |
| `auth` | `{"mode":"none"}` | `"none"` (loopback only), `"password"`, or `"trusted_proxy"`. See [Authentication](../authentication.md). |
| `poll_interval` | `60s` | Minimum `60s` to respect Uptime Kuma's 60 req/min `/metrics` limit. |
| `request_timeout` | `10s` | Must be `> 0s` and `≤ 30s`. |
| `cert_expiry_days` | `14` | Certificate warning window (1–3650 days). |
| `history_length` | `60` | In-memory status samples kept per monitor (1–10000). Nothing is written to disk. |
| `update_check` | `false` | Opt-in check for newer releases; see [Update checks & upgrades](upgrades.md). |
| `timezone` | `UTC` | Instance display zone: `UTC` or a valid IANA name only. See [Time zones](time-zones.md). |
| `log_timezone` | unset (`UTC`) | Application log zone; unset/`UTC` keeps RFC 3339 `Z`, otherwise RFC 3339 with the zone's numeric offset. The audit log always stays UTC. |
| `tls_cert_file` / `tls_key_file` | empty | Optional native HTTPS for the dashboard itself. |
| `audit` | stderr only | Set `audit.file` to retain security events (retention floor 90 days). |
| `mcp` | disabled | Optional read-only MCP over HTTP. See the [MCP guide](../mcp.md). |
| `instances` | required | One or more Uptime Kuma origins. |

## Minimal example

```json
{
  "listen_addr": "127.0.0.1:8080",
  "auth": {
    "mode": "password",
    "username": "admin",
    "password_hash_file": "/etc/upyard/password.hash",
    "session_ttl": "12h",
    "cookie_secure": true
  },
  "instances": [
    {
      "name": "prod-kuma",
      "url": "https://kuma.example.com",
      "api_key_file": "/etc/upyard/prod-kuma.key"
    }
  ]
}
```

Each instance needs a unique `name`, an origin-only `url` (`https://` unless `allow_http: true`), and exactly one of `api_key_file` or `api_key_env`. Inline `api_key` fields are rejected. Optional per-instance fields:

- `link_url` — browser base for the dashboard's Uptime Kuma links; set it when the polling origin should stay private.
- `ca_file`, `tls_fingerprint_sha256`, `tls_skip_verify` — TLS options for private or self-signed certificates, in that order of preference. See [TLS to Uptime Kuma](tls.md).

!!! note "Outbound polling"
    `HTTP_PROXY`, `HTTPS_PROXY`, and `NO_PROXY` environment variables are intentionally ignored for instance polling — Upyard connects directly to each configured origin and never follows redirects.

## Validating a config

Run `upyard check -config /path/to/config.json` (or `docker compose run --rm upyard check`). It loads the config exactly like `serve`, then tests every instance once, returning nonzero for an empty instance list, a configuration failure, or any failed connection. A down monitor still counts as a successful connection; HTTP 401/403 points at an authentication problem, and an unrecognized metrics response points at disabled metrics (Uptime Kuma v3) or a proxy that does not route `/metrics`.
