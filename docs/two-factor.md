# Two-Factor Authentication (TOTP) in Upyard

Release 0 of Upyard includes optional **TOTP two-factor authentication (RFC 6238)** with one-time hashed recovery codes alongside built-in username + password authentication (`auth.mode: "password"`).

## Standards & Parameters

- **Algorithm**: HMAC-SHA1 (RFC 6238)
- **Digits**: 6 decimal digits
- **Period**: 30 seconds
- **Clock skew tolerance**: Accepts `+/- 1` time step (`+/- 30s`); rejects `+/- 2` or greater
- **Secret strength**: 160-bit (20-byte) cryptographically random secret encoded as unpadded base32
- **QR code generation**: Self-contained, server-generated same-origin SVG (`GET /account/2fa/qr.svg`, `Cache-Control: no-store`) — zero external QR services, keeping Upyard's strict Content Security Policy intact
- **Recovery codes**: 10 one-time codes per set, 80 bits of entropy each (`XXXX-XXXX-XXXX-XXXX` in Crockford Base32), displayed **once** on enrollment or regeneration and stored exclusively as per-code salted SHA-256 hashes

## Requirements & Secret Storage Protection

1. **`auth.mode: "password"`**, **`auth.store_file`**, and **`auth.store_key_file`** — TOTP settings and hashed recovery codes are stored in the versioned `0600` JSON auth store's `totp` and `recovery_codes` sections, and the TOTP secret is always encrypted at rest with a key kept **outside** the auth store. Create the key file once (any random 32 bytes, 64 hex characters or base64):

```bash
openssl rand -hex 32 > /etc/upyard/store.key
chmod 0600 /etc/upyard/store.key
```

Then point `auth.store_key_file` at it (the file must satisfy `mode & 0077 == 0`, e.g. `0600`, and must not be the same file as `auth.store_file`). Every store update creates a `0600` backup (`<file>.bak-<timestamp>`) before atomically replacing `auth.store_file` (`0600`). Older auth store files without `totp` or `recovery_codes` load unchanged.

Upyard encrypts TOTP secrets with **AES-256-GCM** using a random 96-bit nonce and username-bound associated data (`secret_enc: "aes256gcm$v1$..."`). **There is no plaintext fallback**: Upyard refuses to enable or start with TOTP unless a valid 32-byte `auth.store_key_file` is configured, and refuses to start if an existing store contains secrets that cannot be decrypted.

**Migrating existing plaintext secrets:** If an auth store written by an earlier build still contains plaintext TOTP secrets, start Upyard once with `auth.store_key_file` configured: the next store write migrates every plaintext secret to AES-256-GCM (creating a `0600` backup first) and clears the plaintext field. Without a configured key, Upyard refuses to start with a clear error instead of silently keeping plaintext secrets.

### Example Configuration

```json
{
  "listen_addr": "127.0.0.1:8080",
  "poll_interval": "60s",
  "request_timeout": "10s",
  "history_length": 60,
  "auth": {
    "mode": "password",
    "username": "admin",
    "store_file": "/etc/upyard/auth.json",
    "store_key_file": "/etc/upyard/store.key",
    "password_hash_file": "/etc/upyard/password.hash",
    "session_ttl": "12h",
    "cookie_secure": true
  },
  "instances": [ ... ]
}
```

> **Docker note:** The two-instance Compose example keeps all writable state on one data volume — mount `./data:/var/lib/upyard` (mode `0700`, owned by UID/GID `65532:65532`) and point `auth.store_file` at `/var/lib/upyard/auth/auth.json` — and mounts `store.key` read-only at `/run/secrets/upyard_store_key` (`0400`, owned by `65532:65532`, created once by the [Compose setup](install.md#configured-deployment)) so the container root filesystem stays `read_only: true`. See [deploy/compose.example.yml](https://github.com/mackiefamilyco/upyard/blob/main/deploy/compose.example.yml) and [docs/install.md](install.md).

## Enrolling & Managing 2FA

1. Sign in at `/login` and open **Account** (`/account`).
2. Under **Two-Factor Authentication (TOTP)**, click **Set up two-factor authentication**.
3. Scan the same-origin QR code with your authenticator app (or enter the displayed base32 key manually).
4. Enter a current 6-digit code from your authenticator app and click **Confirm and enable 2FA**.
5. **Save your 10 one-time recovery codes immediately** — they are displayed once on confirmation and never shown again.

From `/account`, a signed-in user with 2FA enabled can also:

- **Regenerate recovery codes**: Always requires fresh re-authentication (your current password, or a current authenticator code, or a passkey verification) even inside an existing session. Generates 10 new recovery codes, shows them once, and immediately invalidates all previous recovery codes.
- **Disable 2FA**: Requires entering **both** your **current password** AND a current 6-digit authenticator code or one-time recovery code (both, never either alone). Disabling removes the TOTP secret and clears all recovery codes atomically.

## Login Flow & Passkey Interaction

### Password + TOTP Login

1. After submitting a valid username and password on `/login`, Upyard does **not** create a full session when TOTP is enabled.
2. Instead, it creates a short-lived, single-use **pending-2FA state** (`upyard_pending_2fa` cookie scoped to `/login/2fa`, `HttpOnly`, `SameSite=Strict`, `Secure` when TLS/`cookie_secure` is enabled, expiring in **5 minutes**) and redirects to `/login/2fa`.
3. Entering a valid 6-digit TOTP code (or a one-time recovery code) consumes the pending-2FA state atomically and issues a full authenticated session (`__Host-upyard_session` with Secure enabled, otherwise `upyard_session`).
4. If a **recovery code** is used, its hash is atomically removed from `auth.store_file` so it can never be reused.

### Passkeys with User Verification

When both WebAuthn passkeys and TOTP 2FA are configured, signing in with a **passkey** completes full login directly without prompting for a TOTP code. Upyard enforces WebAuthn `userVerification: "required"` on every passkey registration and sign-in, meaning a passkey assertion already combines possession of the cryptographic authenticator (something you have) with biometric or device PIN verification (something you are/know) and provides multi-factor authentication designed to help resist phishing.

## Security Protections

- **Replay rejection**: Each accepted TOTP time step is recorded per user (including the enrollment confirmation step), rejecting any replay of the same code within its acceptance window or any earlier skewed step (RFC 6238 Section 5.2). The per-user marker (`totp.last_used_step`) is persisted in the versioned auth store — monotonic, backup-before-rewrite, never secret data — and re-seeds the in-memory guard on every auth-store reload and process restart, so a captured code cannot be replayed by restarting Upyard or reloading credentials. Disabling 2FA clears the marker with the rest of the `totp` section.
- **Progressive login delays (never a hard lockout)**: Failed password, TOTP, recovery-code, and re-authentication attempts are tracked in a rolling 15-minute window per account and per IP bucket (IPv4 `/32`, IPv6 `/64`). The delay applied **before** Argon2id verification follows the progressive-delay policy: per account `0–4` failures `0s`, 5th `1s`, 6th `2s`, 7th `4s`, 8th `8s`, 9th `16s`, 10th+ `30s` ceiling; per IP fewer than `50` failures `0s`, 50 failures `5s`, then `+1s` per additional failure up to `30s`; the effective delay is `max(account, IP)` capped at `30s`. At most 32 requests may wait concurrently — extras get `429 Too Many Requests` + `Retry-After`. Failed attempts are designed only to delay sign-in, so a user with a correct password and code can retry.
- **Single-use expiring pending state**: Pending-2FA cookies expire after 5 minutes, cannot be accepted as full sessions on `/`, `/account`, or `/api/status`, and are atomically deleted upon first successful verification.
- **CSRF protection**: Every 2FA `POST` endpoint (`/login/2fa`, `/login/2fa/cancel`, `/account/2fa/enroll`, `/account/2fa/cancel`, `/account/2fa/confirm`, `/account/2fa/recovery/regenerate`, `/account/2fa/disable`) enforces `Sec-Fetch-Site`, same-host `Origin`, `SameSite=Strict` cookies, and constant-time CSRF tokens.
- **Secret redaction**: Upyard is designed to keep these values out of logs. TOTP secrets, encrypted ciphertexts, recovery codes, and store keys are never logged or printed in error messages, stdout, or stderr.

## Lost 2FA Device Recovery

If you lose your authenticator app or device:

1. **Use a saved one-time recovery code** at `/login/2fa` to sign in, then disable and re-enroll 2FA (or regenerate recovery codes) on `/account`.
2. **Or recover locally via CLI**: An operator with shell or container access can run `upyard admin disable-2fa --user <name>` to disable TOTP and clear all recovery codes with a `0600` backup and secret-free audit log. See [docs/recovery.md](recovery.md).
