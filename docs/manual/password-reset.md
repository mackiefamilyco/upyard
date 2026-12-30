# Password reset

Upyard intentionally has **no web-based password reset** — there is no `/forgot-password` route, and any e-mail or link claiming to reset an Upyard password is untrusted. Recovery is a local operator action through the `upyard admin` CLI, run with shell or container access as the service user (UID `65532` in the container).

## Reset a forgotten password

```bash
# Plain binary
sudo -u upyard /usr/local/bin/upyard admin reset-password --user admin -config /etc/upyard/config.json

# Standalone container
docker exec -it upyard /usr/local/bin/upyard admin reset-password --user admin

# Compose project directory
docker compose exec upyard /usr/local/bin/upyard admin reset-password --user admin
```

The command verifies the user exists, reads the **new password from stdin** (never from command-line arguments, never echoed on a terminal), writes a new Argon2id hash, and creates a mode-`0600` backup (`<file>.bak-<timestamp>`) before atomically rewriting the credential file. For automation, pipe one password line in: `upyard admin reset-password --user admin < /path/to/new-password.tmp`.

What it does and does not do:

- Sets `must_change_password`: at next login the user must choose a new password on the CSRF-protected `/change-password` page before reaching the dashboard.
- Revokes all active sessions when the running server reloads the updated store (live reload needs no restart).
- **Leaves TOTP 2FA, recovery codes, and passkeys untouched** — use the commands below for lost factors.

If your config uses `auth.password_hash_env` instead of a file, the CLI cannot edit an environment variable: generate a new hash with `upyard hash-password`, update the variable in your service manager or Compose file, and restart.

## Lost passkey or lost 2FA device

- **`upyard admin remove-passkeys --user admin`** — clears all registered passkeys (password stays valid). Sign in with the password, then register a new passkey on `/account`.
- **`upyard admin disable-2fa --user admin`** — clears TOTP and all recovery codes (password and passkeys stay valid). Re-enroll on `/account`.
- If you still have a recovery code, you can skip the CLI entirely: sign in at `/login/2fa` with the code, then manage 2FA on `/account`.

Full details, including the stopped-volume variant for quick-start deployments, are in the [operator recovery guide](../recovery.md).

## Container mount requirements

In-place resets need to write the backup and temporary file in the credential file's directory. Mount a dedicated writable directory for the auth store (for example `./data:/var/lib/upyard` with `store_file` under it, mode `0700`, owned by `65532:65532`) and keep the container filesystem `read_only: true`. For a read-only single-file hash mount, rotate the secret file instead — see [Rotate a Compose secret](../install.md#rotate-a-compose-secret).

## Auditing

Every recovery command — success or failure — is appended to the audit log (when `audit.file` is configured) and stderr with the OS user/uid (plus container detection), the action, and the target user. Passwords, hashes, TOTP secrets, and recovery codes are never logged. Remove old `.bak-*` files once sign-in with the new password is verified.
