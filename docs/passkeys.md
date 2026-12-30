# Passkeys (WebAuthn) in Upyard

Release 0 of Upyard includes optional **WebAuthn passkeys** alongside built-in username + password authentication (`auth.mode: "password"`). Once configured, you can register hardware security keys (such as YubiKey) or platform passkeys (Touch ID, Face ID, Windows Hello, or password managers) and use **"Sign in with a passkey"** on the login page.

## Requirements

1. **`auth.mode: "password"`** — Passkeys extend built-in authentication (they cannot be combined with `"none"` or `"trusted_proxy"`).
2. **`auth.store_file`** — Registered passkeys (credential ID, COSE public key, sign count, transports, flags, AAGUID, name, and timestamps) are stored in Upyard's versioned `0600` JSON auth store. Every write backs up the existing file (`<file>.bak-<timestamp>`, mode `0600`) and atomically replaces the store file (`0600`).
3. **HTTPS or localhost** — Browsers only allow WebAuthn in secure contexts:
   - **Production / remote access:** Serve Upyard over **HTTPS** behind a TLS-terminating reverse proxy (see [docs/reverse-proxy.md](reverse-proxy.md) for copy-paste Caddy, Traefik, and nginx + certbot setups) or with native `tls_cert_file` / `tls_key_file`.
   - **Local testing only:** Plain `http://localhost`, `http://127.0.0.1`, and `http://[::1]` (with optional port) are permitted. All other plain `http://` origins are rejected at startup.

## Configuration

Relying Party ID (`rp_id`) and allowed origins (`rp_origins`) come **strictly from explicit configuration** — either `auth.passkeys.rp_id` / `rp_origins`, or a top-level `public_url` (or `auth.public_url`) from which Upyard derives them — and are **never** taken from incoming HTTP `Host` or `Origin` headers.

### Production Example (Behind an HTTPS Reverse Proxy)

Set `public_url` to the HTTPS origin browsers use; Upyard derives `rp_id` (`upyard.example.com`) and the allowed origin from it:

```json
{
  "listen_addr": "127.0.0.1:8080",
  "public_url": "https://upyard.example.com",
  "poll_interval": "60s",
  "request_timeout": "10s",
  "history_length": 60,
  "auth": {
    "mode": "password",
    "username": "admin",
    "store_file": "/etc/upyard/auth.json",
    "session_ttl": "12h",
    "cookie_secure": true,
    "passkeys": {
      "enabled": true,
      "rp_display_name": "Upyard"
    }
  },
  "instances": [ ... ]
}
```

Equivalently, you can pin them explicitly (needed for extra origins or subdomains):

```json
"passkeys": {
  "enabled": true,
  "rp_id": "upyard.example.com",
  "rp_origins": ["https://upyard.example.com"],
  "rp_display_name": "Upyard"
}
```

### Local Testing Example (`localhost`)

With **no** `public_url` and no explicit `rp_id`/`rp_origins`, passkeys run in **localhost-only** mode: ceremonies are accepted only from `http://localhost`, `http://127.0.0.1`, and `http://[::1]` origins (any port). The `/account` page explains that passkeys are unavailable from other hostnames until `public_url` or RP config is set.

```json
{
  "listen_addr": "127.0.0.1:8080",
  "auth": {
    "mode": "password",
    "username": "admin",
    "store_file": "./auth.json",
    "cookie_secure": true,
    "passkeys": {
      "enabled": true,
      "rp_display_name": "Upyard"
    }
  },
  "instances": [ ... ]
}
```

### Validation Rules

| Field | Required | Rules |
| --- | --- | --- |
| `auth.passkeys.enabled` | yes (`true`) | Enables passkey registration, management, and login. Requires `auth.store_file`. |
| `public_url` (top-level or `auth`) | derived when RP fields omitted | Full origin such as `"https://upyard.example.com"`. When `auth.passkeys.rp_id`/`rp_origins` are omitted, Upyard derives the RP ID (hostname) and the single allowed origin from it. Loopback IPs other than `127.0.0.1`/`::1` are rejected. |
| `auth.passkeys.rp_id` | yes, unless derived | Bare domain or hostname (e.g. `"upyard.example.com"`, `"example.com"`, `"localhost"`, `"127.0.0.1"`, or `"::1"`). No scheme, port, or path. |
| `auth.passkeys.rp_origins` | yes, unless derived | Non-empty list of exact full origins (`scheme://host[:port]`, no path/query/userinfo). Must be `https://`, except `http://localhost`, `http://127.0.0.1`, and `http://[::1]`. Every origin's host must equal `rp_id` or be a subdomain of `rp_id`. |
| `auth.passkeys.rp_display_name` | no | Display name shown in browser passkey prompts (defaults to `"Upyard"`, max 64 characters). |

> **Docker wizard users:** keep the `auth.store_file` path that the wizard wrote (`/var/lib/upyard/auth.json` with `-data-dir /var/lib/upyard`) and add only the passkey settings to the existing `auth` object. You do not need another mount.

> **Docker note:** Because registering a passkey and updating authenticator sign counts write atomically to `auth.store_file` (creating a backup in the same directory), mount a dedicated writable auth directory (for example `./auth:/var/lib/upyard/auth`, mode `0700`, owned by UID/GID `65532:65532`) and point `auth.store_file` to `/var/lib/upyard/auth/auth.json` while keeping the container root filesystem `read_only: true`.

## Registering & Managing Passkeys

Adding or removing a passkey is a sensitive action: **it always requires fresh re-authentication**, even inside an existing session — your current password, a current TOTP/recovery code, or a passkey verification (5-minute step-up grant). The `/account` page shows which re-authentication method was used.

1. Sign in with your username and password at `/login`.
2. Open **Account** (`/account`) from the navigation bar.
3. Enter a descriptive **Passkey name** (for example `Laptop Touch ID` or `YubiKey 5`) and complete the re-authentication prompt.
4. Complete the browser/device user verification prompt (biometrics or PIN — user verification is required).
5. Your registered passkeys appear with their name, creation timestamp, and last-used timestamp, and can be removed individually from `/account` (also behind re-authentication).

Once registered, you can sign in directly from `/login` by clicking **Sign in with a passkey** (discoverable / usernameless sign-in).

## Troubleshooting Origin & HTTPS Errors

If you open Upyard at an address that does not match `auth.passkeys.rp_origins` (for example, visiting `http://192.168.1.50:8080` or a different hostname than configured), or over plain HTTP on a non-localhost host, Upyard displays a clear warning and rejects passkey ceremonies:

- Confirm your browser address bar exactly matches one of the entries in `auth.passkeys.rp_origins`.
- Confirm `auth.passkeys.rp_id` matches the domain (or parent domain) in `rp_origins`.
- Confirm you are accessing Upyard over **HTTPS** (or `http://localhost` / `http://127.0.0.1` for local testing) and that `"cookie_secure": true` is set behind an HTTPS reverse proxy.
- Follow [docs/reverse-proxy.md](reverse-proxy.md) to put Upyard behind Caddy, Traefik, or nginx + certbot with automatic HTTPS.

## Security Model

- **User verification required (satisfies 2FA)**: Both registration and login enforce `userVerification: "required"`. Because a passkey assertion with mandatory user verification already combines possession of the authenticator with biometric/PIN verification, passkey sign-in completes login directly even when optional TOTP 2FA is enabled (see [docs/two-factor.md](two-factor.md)).
- **Single-use short-TTL challenges**: Random 256-bit challenge tokens are stored in memory for at most 5 minutes, bound to the authenticated session (for registration and re-authentication) or login CSRF ceremony (for login), and deleted atomically on first use so replay is rejected.
- **Origin & RP ID verification on every ceremony**: Each registration and assertion verifies the browser origin against the configured allowed origins and the authenticator's RP ID hash against the configured RP ID; mismatches are rejected.
- **Cloned authenticator detection**: Sign counts are persisted after each assertion; any sign-count rollback or stalled non-zero counter is **rejected, logged, and written to the audit log as a clone warning** (`passkey_clone_warning`) — never silently accepted.
- **Step-up re-authentication**: Adding or removing a passkey requires a fresh re-authentication (current password, current TOTP/recovery code, or passkey verification) valid for 5 minutes.
- **CSRF & progressive delays**: All passkey `POST` endpoints enforce `Sec-Fetch-Site` / same-host `Origin` checks and constant-time CSRF tokens; login ceremonies participate in the progressive-delay policy (never a hard lockout; `429` + `Retry-After` only when 32 delayed requests are already waiting).
- **Strict CSP**: WebAuthn client logic lives in same-origin `/static/passkeys.js` (`script-src 'self'`, no inline scripts).

## Lost Passkey Recovery

If you lose access to your passkey, see [docs/recovery.md](recovery.md) to remove all passkeys locally via `upyard admin remove-passkeys --user <name>`, sign in with your password, and register a replacement passkey.
