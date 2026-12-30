# Upyard Security Model & Hardening

This document summarizes the security design and operational assumptions of **Upyard by SteadyHarden** (v0.1.0). To report a vulnerability privately, use [GitHub private vulnerability reporting](https://github.com/mackiefamilyco/upyard/security/advisories/new) or the [SteadyHarden contact form](https://steadyharden.com/contact/). Please do not post security issues in public GitHub issues. See [SECURITY.md](https://github.com/mackiefamilyco/upyard/blob/main/SECURITY.md) for details.

## Security Design

Upyard sends no telemetry; it stores your data only on your server, and returns it only to your browsers and any MCP clients you connect.

The server polls configured instances with `GET /metrics`. The optional healthcheck command calls the local `/healthz` endpoint. With the operator-opt-in `update_check` (off by default), Upyard also checks `api.github.com` for newer releases at most once every 24 hours. Upyard embeds its web assets. Upyard contacts only your Uptime Kuma instances, plus api.github.com if you enable update_check. Footer links open only on activation. Upyard disables DNS prefetch and includes no preconnect or prefetch hints.

Uptime Kuma links open only on activation and use `noopener noreferrer`. The dashboard and status API expose the configured browser base. Set `link_url` for each private polling origin before granting viewer access. Without it, viewers receive the polling origin. Keep secrets out of browser paths. Upyard never appends the polling API key.

1. **Read-only by construction**
   - Outbound HTTP requests to Uptime Kuma use `GET /metrics` exclusively, enforced both by client construction and a structural `RoundTripper` guard that rejects any non-`GET` method, any path other than `/metrics`, or any query/fragment.
   - `HTTP_PROXY` / `HTTPS_PROXY` / `NO_PROXY` environment variables are intentionally ignored for instance polling so outbound polling traffic cannot be silently diverted by environment proxy variables.
   - HTTP redirects are rejected and never followed (`CheckRedirect` fails closed).
   - Responses are capped at `5 MiB`, 10,000 distinct monitors and 64 tags per monitor. Exceeding any limit fails the poll and marks previous monitors unknown. Valid responses are parsed without panics, and never executed or trusted as HTML.
   - Upyard never writes to Uptime Kuma, never sends credentials to browsers, and never writes monitor data to disk in Release 0. The only disk writes are append-only audit log entries when `audit.file` is configured (as in `config.example.json`) and `0600` auth store updates (`auth.store_file` passkey/TOTP/recovery-code changes, persisted "What's new" dismissals, and explicit local operator `upyard admin` recovery commands), each with a `0600` backup before rewrite.

2. **No telemetry or external dependencies at runtime**
   - Zero external CDNs, remote fonts, remote scripts, or analytics.
   - Update checks are off by default; when the operator sets `update_check: true`, Upyard contacts only `api.github.com` (releases API, at most once per 24 hours, plain `upyard/<version>` User-Agent, in-memory cache, silent failures, no other data).
   - All HTML templates, CSS, JavaScript, and icons are embedded into the single static Go binary via `go:embed`, and release notes shown by the "What's new" panel come from the same embedded changelog — no network fetch.

3. **Fail-closed authentication and network exposure**
   - Default listen address is `127.0.0.1:8080`.
   - There are no default passwords or tokens.
   - Binding any non-loopback address (`0.0.0.0:8080`, `:8080`, `[::]:8080`, LAN IPs) without `auth.mode` set to `"password"` or `"trusted_proxy"` causes startup to fail immediately.
   - See [docs/authentication.md](authentication.md), [docs/passkeys.md](passkeys.md), [docs/two-factor.md](two-factor.md), and [docs/recovery.md](recovery.md) for username+password authentication (constant-time username check + always-run Argon2id PHC verification), optional WebAuthn passkeys (config- or `public_url`-pinned `rp_id`/`rp_origins` never derived from request headers, localhost-only mode with UI explanation when unconfigured, `userVerification: "required"`, single-use 5-minute session/ceremony-bound in-memory challenges, origin and RP ID hash verified on every ceremony, sign-count clone detection that logs and rejects, step-up re-authentication for adding/removing passkeys, same-origin `/static/passkeys.js`), optional TOTP 2FA (RFC 6238 HMAC-SHA1, 6 digits, 30s period, `+/-1` skew, replay rejection with the per-user last-accepted-step persisted in the auth store and re-seeded on reload/restart, same-origin server-generated QR SVG, mandatory confirmation code, 10 one-time salted-SHA-256 recovery codes shown once, regeneration behind re-authentication, disable requiring **both** password and a current code, AES-256-GCM at-rest encryption via **required** `auth.store_key_file` with automatic plaintext migration or fail-closed startup, 5-minute single-use pending-2FA login state, progressive login delays), versioned `0600` auth store (`auth.store_file`) with atomic backup+rename writes and live reload that revokes sessions, local-only operator recovery CLI with must-change-password enforcement after reset (no web password reset route), 256-bit `HttpOnly`/`SameSite=Strict` session cookies (marked `Secure` when native TLS is enabled or `auth.cookie_secure` is `true`), progressive login delays applied before Argon2id verification (rolling 15-minute window, per-account 1s→30s and per-IP-bucket 5s→30s schedules, `max(account, IP)` capped at 30s, never a hard lockout, 429 only when 32 delayed requests are already waiting), CSRF validation, and trusted-proxy CIDR enforcement (rejecting wildcard `0.0.0.0/0` and `::/0` CIDRs).

4. **Secret handling and redaction**
   - API keys, password hashes, TOTP secrets, store encryption keys, and MCP bearer tokens are wrapped in `internal/secret.Secret`, whose `String()`, `GoString()`, `Format()`, `MarshalText()`, `MarshalJSON()`, and `LogValue()` methods always return `[redacted]`.
   - All secret files (`api_key_file`, `password_hash_file`, `auth.store_file`, `auth.store_key_file`, `bearer_token_file`, `tls_key_file`, `mcp.tls_key_file`) are verified on open to be regular files with `mode & 0077 == 0` (e.g. `0600` or `0400`).
   - Non-secret bundles read from disk — the per-instance `ca_file` PEM CA bundle — are opened with `O_NOFOLLOW` (symlinks, including dangling ones, are refused), verified on the open descriptor to be a regular file (directories and FIFOs are refused, with `O_NONBLOCK` so a FIFO can never stall the open), and capped at 1 MiB (larger files are rejected, never silently truncated). No ownership or permission check is applied, so world-readable public CA bundles work as-is.
   - `upyard init` writes only into a data directory it has verified to be a real directory (never a symlink, including trailing-slash paths) owned by the running user with mode `0700`, and refuses a path whose parent components include a symlink that is not owned by root or the running user or that sits in a directory others can write to (non-sticky), asking for the real path (`realpath`/`pwd -P`); unsafe existing directories are refused with the exact fix and are never re-permissioned, modified, or deleted. If setup fails, rollback removes only the files and directories this run itself created and only while the same device/inode is still at that location (every created file and directory is held open meanwhile so inode numbers cannot be reused), relative to open parent directory handles, so a replaced file or swapped parent symlink is never followed or deleted.
   - Inline `api_key` fields in JSON configuration are rejected (`DisallowUnknownFields`).
   - Prometheus metric labels and URLs from Uptime Kuma are treated as hostile input: control/format characters are stripped, lengths are capped, URL userinfo/query/fragment and push-monitor tokens are redacted, URL paths stay percent-escaped so decoded control/bidi characters or `?`/`#` delimiters are never reintroduced, and non-`http(s)` schemes (`javascript:`, `data:`, etc.) are dropped.

5. **Append-only audit log**
   - Security-relevant events (logins success/failure/pending-2FA including passkey and 2FA methods, 2FA/passkey changes, passkey clone warnings, recovery-code use and regeneration, CLI resets with OS user/uid + container actor, session revocations, and config load/reload differences) are appended to `audit.file` (open `O_APPEND`, mode `0600`) and to stderr.
   - No secret values are ever written; client IPs are truncated (IPv4 `/24`, IPv6 `/48`) so full addresses are never stored long-term; unknown usernames are recorded as `unknown` so a password accidentally typed into the username field is never persisted; config diffs record only non-secret metadata and non-reversible truncated SHA-256 key digests.
   - Retention floor: entries are kept at least `audit.retention_days` (minimum 90 days), rotation never deletes entries younger than the floor, and there is no UI to lower retention or delete entries. When `auth.mode` is `"password"` and no `audit.file` is configured, events go to stderr only (not retained) and `upyard serve` logs a clear startup warning telling the operator to set a writable `audit.file` — for example `/var/lib/upyard/audit/audit.log` on the writable data volume in the Docker Compose quick-start layout.

6. **Web & browser defenses**
   - Every HTTP response sets:
     - `Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`
     - `X-Content-Type-Options: nosniff`
     - `Referrer-Policy: same-origin` on web UI responses. The MCP endpoint keeps `Referrer-Policy: no-referrer`. `same-origin` still withholds the Referer from cross-origin requests, and it lets browsers send the real `Origin` on same-origin form posts. `no-referrer` made browsers send `Origin: null`, which the same-origin check rejects.
     - `X-Frame-Options: DENY`
     - `Cache-Control: no-store` on dynamic HTML, JSON, API, health, auth, and MCP routes (static embedded assets use `Cache-Control: public, max-age=3600`)
   - All HTML is rendered with Go's contextual-escaping `html/template`; client-side updates build DOM nodes with `textContent` only (no `innerHTML`).
   - All `http.Server` instances enforce bounded `ReadHeaderTimeout`, `ReadTimeout`, `WriteTimeout`, `IdleTimeout`, `MaxHeaderBytes`, and request body limits (`http.MaxBytesReader`).

7. **Fail-safe monitor state**
   - Unreachable instances and stale instances (`now - last_success > 3 * poll_interval`) are reported as `unreachable`, and all of their monitors are forced to `unknown` — never `up` — with stale response time and certificate expiry omitted (`—`) rather than shown as current.

8. **Read-only MCP hardening**
   - All MCP tools are strictly read-only (`readOnlyHint: true`).
   - Instance arguments accept configured instance names only and reject URLs, `host:port`, paths, and unknown names with `invalid_arguments` (preventing SSRF).
   - Standalone `upyard mcp` enforces a minimum 60-second per-instance cache and opens no listening sockets.
   - Optional MCP over HTTP (`/mcp`) is disabled by default and requires constant-time SHA-256 `Authorization: Bearer` validation with per-IP exponential backoff on failed attempts, a non-empty `Host` allowlist, an `Origin` allowlist whenever an `Origin` header is present, and a `64 KiB` body size limit.
   - A dedicated non-loopback `mcp.listen_addr` fails closed unless TLS (`mcp.tls_cert_file`/`mcp.tls_key_file` or top-level TLS) is configured or `mcp.behind_tls_proxy: true` explicitly acknowledges a TLS-terminating trusted proxy.

9. **Container hardening**
   - Multi-stage build pinned by base-image digests (`golang:1.27.5@sha256:...` -> `gcr.io/distroless/static-debian12:nonroot@sha256:...`).
   - Static binary (`CGO_ENABLED=0 -trimpath -ldflags "-s -w"`) running as `USER nonroot:nonroot` (`65532:65532`).
   - `deploy/compose.example.yml` configures `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, loopback host port binding (`127.0.0.1:8080:8080`), read-only secret mounts, and a bounded `noexec,nosuid,nodev` `/tmp` tmpfs. The versioned auth store (`auth.store_file`) and append-only audit log (`audit.file`) live on a single writable bind mount (`./data` -> `/var/lib/upyard`, mode `0700`, owned by UID `65532`), matching `config.example.json`; the 32-byte `auth.store_key_file` is mounted read-only from `/run/secrets/upyard_store_key` because Upyard only ever reads it.

### Webhook alert client (v0.2.0, in progress)

The alert client is separate from the `/metrics` client, which stays locked to `GET /metrics`. It is off unless `alerts.enabled` is set, only feeds an in-memory decision engine for now and sends nothing at runtime. It allows only `POST` to the single configured destination, never follows redirects, ignores `HTTP_PROXY`-style variables, always verifies TLS (optional `ca_file`, no skip option), uses short timeouts, and reads at most 64 KiB of any response and discards it. The dial policy checks the real address of every connection: loopback, link-local, unspecified, multicast, broadcast and cloud metadata addresses are always refused (after unwrapping IPv4-mapped, NAT64, 6to4 and Teredo forms); private ranges need `allow_private_network` and are never allowed for Discord; plain `http` is ntfy-only, needs `allow_http`, and only reaches private addresses. Webhook URLs, topics and tokens come from private files, never appear in logs or errors (only the destination label and a safe error class), and cannot be set from the UI, API or MCP. See [configuration](configuration.md#alerts-object-optional-webhook-alerts).
