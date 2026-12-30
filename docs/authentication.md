# Upyard Authentication & Network Exposure

Upyard fails closed by default:

- Default bind address is `127.0.0.1:8080`.
- There are **no default credentials**.
- If `listen_addr` is **not** a loopback address (`127.0.0.1`, `127.0.0.0/8`, `::1`, or `localhost`), Upyard **refuses to start** unless `auth.mode` is set to `"password"` or `"trusted_proxy"`.
- On loopback with `auth.mode` set to `"none"` (or omitted), Upyard permits local access and logs a startup warning.

## Mode 1: Built-in Username + Password Authentication (`"password"`)

Password mode authenticates a username (`auth.username`, defaulting to `"admin"` for backward compatibility with configs that omit it) and a password verified against an Argon2id PHC hash (`$argon2id$v=19$m=...,t=...,p=...$<salt>$<hash>`).

Username comparison runs in constant time over fixed-length SHA-256 digests and Argon2id password verification always executes even when the username does not match, so login timing does not reveal whether a username exists. Failed login responses always return the generic error `"Invalid username or password."` and never log the submitted username or password.

### Generating a Hash

Use the `upyard hash-password` subcommand. It reads the password from stdin (prompting silently when attached to a TTY) and **never** accepts a password on the command line:

```bash
umask 077
upyard hash-password > /etc/upyard/password.hash
chmod 0600 /etc/upyard/password.hash
```

### Configuration with `password_hash_file`

The file must be a regular file not accessible by group or others (`mode & 0077 == 0`, e.g. `0600`). `username` is optional and defaults to `"admin"`:

```json
{
  "listen_addr": "0.0.0.0:8080",
  "auth": {
    "mode": "password",
    "username": "admin",
    "password_hash_file": "/etc/upyard/password.hash",
    "session_ttl": "12h",
    "cookie_secure": true
  },
  "instances": [ ... ]
}
```

### Configuration with `password_hash_env`

Alternatively, supply the environment variable name holding the PHC hash:

```json
{
  "listen_addr": "0.0.0.0:8080",
  "auth": {
    "mode": "password",
    "username": "admin",
    "password_hash_env": "UPYARD_PASSWORD_HASH",
    "cookie_secure": true
  },
  "instances": [ ... ]
}
```

### Versioned Auth Store (`store_file`), WebAuthn Passkeys & Optional TOTP 2FA

Upyard's versioned JSON auth store (`auth.store_file`, `0600` regular file) stores password hashes, registered WebAuthn passkeys, TOTP 2FA settings, and salted SHA-256 recovery code hashes for Release 0:

```json
{
  "listen_addr": "0.0.0.0:8080",
  "auth": {
    "mode": "password",
    "username": "admin",
    "store_file": "/etc/upyard/auth.json",
    "store_key_file": "/etc/upyard/store.key",
    "password_hash_file": "/etc/upyard/password.hash",
    "session_ttl": "12h",
    "cookie_secure": true,
    "passkeys": {
      "enabled": true,
      "rp_id": "upyard.example.com",
      "rp_origins": ["https://upyard.example.com"],
      "rp_display_name": "Upyard"
    }
  },
  "instances": [ ... ]
}
```

- If `store_file` does not exist yet, Upyard seeds its in-memory store from `username` + `password_hash_file` (or `password_hash_env`) until `store_file` is created (for example, on first passkey registration, TOTP enrollment, or `upyard admin reset-password`).
- Once `store_file` exists, it is the source of truth (and `password_hash_file` / `password_hash_env` may be omitted).
- Store files use a versioned JSON schema (`"version": 1`) with `passkeys`, `totp`, `recovery_codes`, and optional per-user `timezone` (display-zone override; absent means inherit the instance `timezone`) fields; unknown future fields are preserved across rewrites, and older stores without `passkeys`, `totp`, `recovery_codes`, or `timezone` load cleanly and are normalized on startup with a 0600 backup first (see [Time zones](manual/time-zones.md)).
- Every write to `store_file` (whether from passkey updates, TOTP enrollment/recovery-code use, or `upyard admin` CLI commands) creates a `0600` backup (`<file>.bak-<timestamp>`; the pre-migration one is `<file>.bak-premigration-<timestamp>`) first, keeps only the pre-migration backup plus the newest three ordinary backups after a successful write, and atomically replaces the target file (`temp file + fsync + chmod 0600 + rename`).
- **TOTP 2FA (RFC 6238):** Whenever `auth.store_file` is configured, signed-in users can enroll an authenticator app on `/account` (160-bit secret, same-origin server-generated QR SVG, base32 manual entry, **a confirmation code is required before enabling**, 10 one-time hashed recovery codes shown once, regeneration that requires re-authentication, and disable gated by **both** password **and** a current code). `auth.store_key_file` (`0600`, 32-byte hex or base64 key, kept outside the auth store) is **required** whenever TOTP can be enabled: stored TOTP secrets are always AES-256-GCM encrypted at rest, there is no plaintext fallback, and legacy plaintext secrets from earlier builds are migrated to encrypted form on the next write (backup first) or the server refuses to start with a clear error. Password logins for TOTP-enabled users enter a 5-minute single-use pending-2FA state (`/login/2fa`) before receiving a full session. See [docs/two-factor.md](two-factor.md).
- **Passkeys (WebAuthn):** When `auth.passkeys.enabled` is `true`, signed-in users can register, view, and remove passkeys on `/account`, and sign in via **"Sign in with a passkey"** on `/login`. RP ID and allowed origins come **only** from explicit configuration — `auth.passkeys.rp_id` / `rp_origins`, or a top-level / `auth` `public_url` from which they are derived; they are never taken from request `Host` headers. With no `public_url` and no explicit RP config, passkeys work only on `localhost`, `127.0.0.1`, and `::1`, and the UI explains why they are unavailable elsewhere. User verification is required, challenges are single-use in-memory with a 5-minute expiry, origin and RP ID hash are verified on every ceremony, sign-count rollbacks are rejected and audited as a clone warning, and adding or removing a passkey always requires fresh re-authentication (current password, current TOTP/recovery code, or passkey verification) even inside an existing session. Because passkeys enforce mandatory user verification (possession + biometrics/PIN), passkey sign-in already satisfies multi-factor authentication and completes login directly without prompting for TOTP. See [docs/passkeys.md](passkeys.md) for full setup and troubleshooting.

### Automatic Credential Reload, Operator Recovery & Audit Log

- When `auth.store_file` or `auth.password_hash_file` changes externally on disk (mtime, size, or inode after atomic rename), `upyard serve` reloads credentials automatically and invalidates active in-memory sessions — no server restart is required. (Upyard's own in-process passkey and TOTP updates keep the active session intact while staying synchronized with disk.)
- There is **no web-based password reset route**. Local operator recovery (`upyard admin reset-password`, `upyard admin remove-passkeys`, and `upyard admin disable-2fa`) is documented in [docs/recovery.md](recovery.md). `reset-password` only resets the password: it leaves TOTP 2FA, recovery codes, and passkeys untouched, sets a `must_change_password` flag that forces the user to choose a new password before reaching the dashboard (CSRF-protected `/change-password` page), and the running server revokes all sessions on the next credential reload. Every CLI recovery is appended to the audit log with the OS user/uid (and container detection) as the actor.
- Security-relevant events — logins (success, failure, pending-2FA, passkey), 2FA and passkey changes, personal display time-zone changes, recovery-code use, CLI resets, session revocations, and config load/reload differences (secret-free) — are appended to the audit log: configure `audit.file` (append-only, `0600`) plus stderr; see [docs/configuration.md](configuration.md). Entries are retained for at least `audit.retention_days` (floor: 90 days) and rotation never deletes entries younger than the floor. Client IPs are truncated (IPv4 `/24`, IPv6 `/48`) so full addresses are never stored long-term.

> Note: Set `"cookie_secure": true` (or `UPYARD_COOKIE_SECURE=true`) whenever Upyard sits behind an HTTPS reverse proxy. When Upyard serves native TLS (`tls_cert_file` / `tls_key_file`), the `Secure` flag is always enabled automatically. Modern browsers also accept `Secure` cookies on `http://127.0.0.1` and `http://localhost`, so `config.example.json` works both on local Docker Compose (`http://127.0.0.1:8080`) and behind an HTTPS reverse proxy. Set `"cookie_secure": false` only if accessing over plain HTTP on a non-loopback hostname or LAN IP without TLS.

### Security Protections in Password Mode

- **Session cookies**: 256-bit cryptographically random session ID stored hashed (SHA-256) in bounded in-memory storage, with `HttpOnly`, `SameSite=Strict`, `Secure` (when native TLS is enabled or `auth.cookie_secure` is `true`), and configurable expiry (`session_ttl`, default `12h`).
- **Rate limiting & bounded hashing**: Login protection uses a **progressive delay** policy — never a hard lockout. Failures are tracked in a rolling 15-minute window per account and per IP bucket (IPv4 `/32`, IPv6 `/64`); the delay is applied **before** Argon2id verification. Per account: `0–4` failures `0s`, 5th `1s`, 6th `2s`, 7th `4s`, 8th `8s`, 9th `16s`, 10th+ `30s` ceiling. Per IP: fewer than `50` failures `0s`, 50 failures `5s`, then `+1s` per additional failure up to `30s`. Effective delay = `max(account, IP)`, capped at `30s`; at most 32 delayed requests may wait concurrently (extras get `429` + `Retry-After`). TOTP and recovery-code verification counts toward the same windows, and per-user TOTP replay rejection prevents code reuse. Concurrent Argon2id verifications are bounded globally by a process-wide semaphore (at most 3 concurrent hashes) to protect memory and CPU.
- **CSRF protection**: `POST /login`, `POST /logout`, `POST /login/2fa*`, `POST /change-password`, `POST /account/timezone`, `POST /account/2fa/*`, and all passkey `POST` endpoints (`/login/passkey/*`, `/account/reauth/passkey/*`, `/account/passkeys/*`) validate Fetch Metadata (`Sec-Fetch-Site`, which must be `same-origin` or `none` when sent), the `Origin` header, `SameSite=Strict` cookies, and a constant-time CSRF token. A present `Origin` must be `http(s)` with exactly the request's host and port (`null`, cross-site and cross-port origins are rejected) and, when Upyard knows the external scheme, the same scheme. The scheme is known from, in order: a configured `public_url` / `auth.public_url`; native TLS; or an exact `http`/`https` `X-Forwarded-Proto` from a directly connected peer listed in `auth.trusted_proxies` (forwarded headers from any other peer are ignored). With none of these (for example a TLS-terminating proxy without `public_url` or trusted proxies) the scheme is unknown and either `http` or `https` is accepted for the same host, so such setups keep working; set `public_url` for the stricter check. A **missing** `Origin` is still accepted when the CSRF token is valid and `Sec-Fetch-Site` is absent, `same-origin` or `none`, because non-browser clients and some legitimate requests omit it; the token plus `SameSite=Strict` cookies remain the defence. Tradeoff: with `public_url` set to `https://`, a browser reaching Upyard directly over plain `http://` (for example `http://127.0.0.1:8080`) is rejected on POSTs.
- **Unauthenticated behavior**: HTML routes (`/`, `/account`, `/about`) redirect `303` to `/login`; JSON endpoints (`/api/status`, `/account/passkeys/*`) return `401 Unauthorized`.
- **Client IP behind your own reverse proxy**: `auth.trusted_proxies` is also accepted in `password` mode, where it does **not** authenticate anyone and `required_header` remains invalid. It only marks which direct peers' `X-Forwarded-For` header is trusted when resolving the client IP used for login rate limiting and audit logging: from a listed proxy peer the header is scanned **right to left** and the first entry that is **not itself a trusted proxy** is used — each proxy appends the peer address it observed (e.g. nginx `$proxy_add_x_forwarded_for`), so proxy-appended entries are trustworthy while leftmost entries can be client-spoofed; if every entry is itself a trusted proxy, the direct peer is used. From any peer not in `trusted_proxies` the header is ignored entirely and the direct TCP peer is used, so clients cannot spoof the IP that rate limiting and audit records see. Without `trusted_proxies`, the direct peer is always the client IP.

## Mode 2: Trusted Reverse Proxy (`"trusted_proxy"`)

Use `trusted_proxy` mode only when an authenticating reverse proxy (such as Authelia, Authentik, oauth2-proxy, Pomerium, Tailscale, or mTLS-enforcing nginx/Caddy) sits directly in front of Upyard. See [docs/reverse-proxy.md](reverse-proxy.md) for complete copy-paste Caddy, Traefik, and nginx examples.

> **Important:** Upyard does **not** authenticate users itself in `trusted_proxy` mode. **Your reverse proxy must authenticate every user** and strip any client-supplied identity headers before forwarding requests to Upyard.

```json
{
  "listen_addr": "0.0.0.0:8080",
  "auth": {
    "mode": "trusted_proxy",
    "trusted_proxies": ["127.0.0.1/32", "10.20.0.0/24"],
    "required_header": "Remote-User"
  },
  "instances": [ ... ]
}
```

### Enforcement Rules

- **Direct peer check only**: Upyard checks the TCP remote address (`r.RemoteAddr`) against `trusted_proxies`. It never trusts `X-Forwarded-For` to establish proxy trust. Requests from any other peer are rejected with `403 Forbidden`.
- **No wildcard CIDRs**: Prefix length `0` entries (`0.0.0.0/0`, `::/0`, and IPv4-mapped `::ffff:0.0.0.0/96`) are rejected at startup.
- **Optional `required_header`**: When configured, the named header must be present and non-empty on requests from trusted proxies, otherwise Upyard rejects the request with `401 Unauthorized`.
- `/login` and `/logout` are disabled (`404 Not Found`) in `trusted_proxy` mode.

## Health Endpoints

`GET /healthz` and `GET /readyz` are intentionally unauthenticated and return only `ok\n` with no instance or monitor details so container/service health checks (including `upyard healthcheck`) work safely regardless of auth mode.

### Docker-only hash generation

Use the [configured deployment](install.md#configured-deployment) to create the initial hash as UID 65532 without replacing existing files. For a legacy hash-only login, see [Rotate a Compose secret](install.md#rotate-a-compose-secret). For a versioned auth store, use [account recovery](recovery.md).
