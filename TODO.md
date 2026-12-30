# Upyard Release 0 Roadmap & TODO

## Round F

- [x] Business Office documentation review round: bare "Kuma" in prose now reads "Uptime Kuma" across `docs/` and `README.md` (44 places per the review; identifiers like `kuma.key`, config keys, URLs and code untouched), including the user-facing prompt text in the copy-paste script examples; rechecked all heading anchors and updated links to renamed headings (`README.md` links to `#docker-to-http-uptime-kuma-on-port-3001` and `#private-or-self-signed-uptime-kuma-certificates`).
- [x] Name style: `docs/index.md` now opens "**Upyard™ by SteadyHarden™**" and `docs/security.md` carries "**Upyard by SteadyHarden** (v0.1.0)"; the non-affiliation line on every page is untouched.
- [x] Support/warranty framing: `docs/index.md` and the end of `docs/manual/troubleshooting.md` state that Upyard v0.1.0 is an early release, community-supported via GitHub issues with no SLA, provided under the MIT License "as is" without warranty of any kind.
- [x] Vulnerability reporting: `docs/security.md` and the repository `SECURITY.md` now direct reports to GitHub private vulnerability reporting or the SteadyHarden contact form (https://steadyharden.com/contact/), never public GitHub issues.
- [x] Softer wording: "zero public attack surface" -> "helps reduce public exposure" (`docs/reverse-proxy.md`), "## Core Guarantees" -> "## Security Design" (`docs/security.md`), "A correct password and code always eventually succeeds." -> "Failed attempts are designed only to delay sign-in...", "**Zero secret leaks**:" -> "**Secret redaction**: Upyard is designed to keep these values out of logs." (`docs/two-factor.md` and the matching `README.md` bullet), and "phishing-resistant multi-factor authentication" -> "multi-factor authentication designed to help resist phishing".
- [x] `docs/ci.md` stays in the repository for maintainers but is excluded from the published site (`exclude_docs` in `mkdocs.yml`, "CI & releases" dropped from the nav); its "Verify the image" section moved verbatim into `docs/manual/upgrades.md` (same heading, same `#verify-the-image` anchor) and all docs links (`docs/install.md`, `docs/manual/installation.md`, `docs/manual/upgrades.md`, `docs/index.md`, `README.md`) were relinked.
- [x] Site footer now notes that Uptime Kuma, Docker, GitHub, and other names are trademarks of their respective owners (`overrides/partials/footer.html`); `docs/mcp.md` warns that a connected MCP client can read monitoring data and may send it to its own services, including an AI provider, under that client's settings; `docs/security.md` and `README.md` state that Upyard returns data only to your browsers and any MCP clients you connect; `docs/manual/upgrades.md` notes the "Check for updates" link opens GitHub in the browser with no server-side request, and `docs/index.md` adds that update checks are off by default next to the standard privacy sentence (which is preserved verbatim).
- [x] Upstreamed `overrides/partials/source.html` (wired via the existing `theme.custom_dir: overrides`): it renders the repository link without `data-md-component="source"` so visitors' browsers no longer call the GitHub API.
- [x] `mkdocs build --strict` passes; `scripts/forbidden-strings.sh` (tree and `--history`) and `gitleaks` (committed tree and history) are clean. Updated `README.md`, `CHANGELOG.md`, and `TODO.md` to match.

## Round E

- [x] Documentation hygiene round: removed every leftover mention of an internal sibling-product codename from `README.md`, `TODO.md`, `docs/` (`authentication.md`, `passkeys.md`, `two-factor.md`, `security.md`), `internal/` (`auth/ratelimit.go`, `auth/auth_test.go`, `web/server.go`, `web/totp.go`), and `web/static/style.css` — the progressive login-delay policy and the design tokens now stand on their own — and extended `scripts/forbidden-strings.py` with a fragment-assembled check for that name (separated spellings included), enforced on the current tree — including the scanner's own files — and on `HEAD` via a dedicated pass that history deduplication cannot skip; every pre-existing pattern still scans all history. Regression tests cover the working tree, the dedup-skipping HEAD case, and a clean `HEAD` with the name only in old history. Tree scans also skip Python bytecode caches.
- [x] Fixed the MkDocs reverse-proxy guide's broken examples-directory link by pointing it at the existing GitHub folder `docs/examples/reverse-proxy/` (verified with `git ls-tree`); no other docs carry directory links that break the same way.
- [x] Upstreamed the MkDocs post-build hook as `scripts/csp_hook.py` and enabled it via `hooks` in `mkdocs.yml`: it moves inline scripts into hashed external files, strips source maps, and removes non-English search stemmers from the English-only site (skipping the stemmer cleanup entirely when the built site has no `lunr/min` directory), defaulting to a `/` path prefix when `site_url` is unset.

## Round D

- [x] Harden first-run and CA file handling defense-in-depth: `upyard init` verifies the config's data directory before writing anything (real directory, no symlinks — dangling or trailing-slash included — owned by the running user, mode `0700`; missing directories are created `0700`; unsafe ones are refused with the exact `chmod`/`chown`/`mkdir` fix and never modified), and `ca_file` bundles are read via a shared helper that opens with `O_NOFOLLOW` + `O_NONBLOCK`, requires a regular file via `fstat`, and rejects bundles over 1 MiB instead of truncating (`internal/config.EnsurePrivateDir`, `internal/secret.ReadPublicFile`; both ca_file call sites share the helper). Public CA files need no secret-file permissions; existing valid configurations keep working. Tests cover new/safe/refused directories and valid/limit/oversized/symlink/directory/FIFO CA files at both call sites; existing wizard tests moved to secure `0700` directories. Updated `README.md`, `docs/install.md`, `docs/configuration.md`, `docs/security.md`, `docs/manual/` (init wizard, TLS, upgrades, troubleshooting, FAQ), `CHANGELOG.md`, and `TODO.md`.
- [x] Review follow-up before merging: the container wizard examples in `README.md`, `docs/install.md` and `docs/manual/installation.md` now prepare the config directory through the same Alpine helper as the Compose setup (`chown 65532:65532` + `chmod 0700`, symlink-refusing, non-recursive) instead of `mkdir -p config && chmod 0700 config`; the wizard intro and the `EnsurePrivateDir` mode/owner refusals suggest a dedicated directory via `-config` (e.g. `-config ./upyard-data/config.json`) because `upyard init` without `-config` targets `./config.json` in the current directory, with a new test asserting the suggestion; the upgrade guide and changelog spell out that an existing symlinked `ca_file` (distribution CA bundles, Kubernetes ConfigMap/Secret mounts) must be repointed to the actual regular file or a copied PEM file before upgrading, with nothing auto-migrated or modified.
- [x] Write the Round D instruction manual under `docs/manual/` covering installation (Compose and binary), the `upyard init` wizard, configuration, TLS to Kuma (`ca_file`, then `tls_fingerprint_sha256` pin, last-resort `tls_skip_verify`), notifications, wall mode, update checks, upgrades, backup & restore, password reset, troubleshooting, FAQ, and time zones (UTC storage and logs, UTC-labeled UI timestamps, UTC-default container, commented `TZ` line).
- [x] Add the MkDocs Material site: `docs/index.md` landing page, `mkdocs.yml` merged from the Marketing & Web theme pack (`overrides/partials/footer.html` with the verbatim non-affiliation line, `overrides/partials/logo.html`, `docs/stylesheets/extra.css`, `docs/assets/upyard/` brand marks), and a nav covering the manual plus the existing docs. Build with `mkdocs build --strict`; do not publish the site or enable GitHub Pages.
- [x] Fix links that leave `docs/` for the MkDocs build by pointing them at absolute GitHub URLs (`README.md`, `SECURITY.md`, `config.example.json`, `deploy/compose.example.yml`); README docs links stay relative. `site/` build output is gitignored and not committed.
- [x] Update `README.md`, `CHANGELOG.md`, and `TODO.md` to mention the manual without claiming the docs site is published.

## Round C2

- [x] UTC everywhere: times are stored and compared in UTC; all slog handlers format every time value as RFC 3339 UTC with a trailing `Z` (new `newLogHandler` in `cmd/upyard`, replacing the five per-command `slog.NewTextHandler` setups); the append-only audit log already emitted UTC `Z` timestamps. Dashboard "Updated", "Last checked", pinned certificate expiry, account TOTP "Enabled" and passkey "Added"/"Last used" timestamps carry a `UTC` zone label plus the exact UTC instant in `datetime`/`title` attributes (rendered and after auto-refresh in `app.js`, wall mode included; "Last checked" shows the absolute UTC time in parentheses next to the relative age). The inline Compose examples (`README.md`, `docs/install.md`, `deploy/compose.example.yml`) show a commented `TZ=` line noting the container defaults to UTC. No storage or schema change, so no migration is needed. Updated `README.md`, `docs/configuration.md`, `CHANGELOG.md`, and `TODO.md`.
- [x] Fix review findings on the UTC round: the About page privacy line states the exact sentence "Upyard contacts only your Uptime Kuma instances, plus api.github.com if you enable update_check." as plain text, and `internal/web/server_test.go` asserts that verbatim string in the rendered About page. The remaining inline Compose examples (`docs/reverse-proxy.md` Options 2A/2B and `docs/examples/reverse-proxy/traefik/compose.password.yml` / `compose.trusted-proxy.yml`) carry the same commented `TZ=` line, as do the Docker quick-start `opts` arrays in `README.md` and `docs/install.md` (the `docs/install.md` networks-only merge fragment has no environment section, so none was added there). `newLogHandler` keeps sub-second precision via RFC 3339 Nano UTC with a trailing `Z`. Regenerated the five captures that show "Last checked" — `dashboard-light.png`, `dashboard-dark.png`, `dashboard-mobile.png`, `dashboard-down-light.png`, `wall-dark.png` — from the local demo rig (fictional Home/Office/Cloud/Edge instances, fictional example domains, self-signed Edge demo flagged TLS not verified, `v0.1.0` injected via `-ldflags`) so the instance cards show the absolute UTC time; `certificates-light.png` shows no timestamps and stays unchanged. README alt text now mentions the UTC pairing.

## Round C

- [x] Add `upyard init`: interactive first-run wizard writing config, auth store, store key, and API key files with 0600 permissions, hidden secret input, refuse-overwrite safety, startup-loader validation, rollback on failure, stdin scripting, and a closing `upyard check` run.
- [x] Add the "Check for updates" footer/About link and the opt-in `update_check` config (off by default): GitHub releases API check at most once per 24h, short timeout, plain version User-Agent, in-memory cache, silent failures, numeric semver comparison, admin-only dismissible banner.
- [x] Add the post-upgrade "What's new in vX.Y.Z" panel from the build-embedded changelog, per-user persisted dismissal via CSRF-protected POST into the auth store's forward-compatible per-user Extra map (0600 backup before rewrite, no session invalidation, idempotent), reachable later from About.
- [x] Update `README.md`, `SECURITY.md`, `docs/security.md`, `docs/configuration.md`, `docs/install.md`, `CHANGELOG.md`, and `TODO.md`; Docker build embeds `CHANGELOG.md`.
- [x] Re-capture dashboard screenshots (demo data only) for the Round C footer: `dashboard-light.png`, `dashboard-dark.png`, `dashboard-mobile.png`, and `dashboard-down-light.png` show a release build (`v0.1.0`, injected with `-ldflags "-X github.com/mackiefamilyco/upyard/internal/version.Version=0.1.0"`) with the "Check for updates" footer link. The "What's new" panel only renders with an `auth.store_file` setup (the `upyard init` wizard, Docker quick start and Compose example all configure one; a hand-written `password_hash_file`-only config never shows it), and the update banner requires opt-in `update_check: true` plus a newer published release, so neither appears in these default-config captures; `wall-dark.png` and `certificates-light.png` are unchanged.

## Round B

- [x] Link instance and monitor names to Kuma with an optional per-instance `link_url` and separate filter and target controls.

- [x] Separate wall badges from monitor names and space the certificate warning strip evenly.
- [x] Add heartbeat bars, wall mode, certificate warnings, compact display and collapsible instance groups.
- [x] Generate and attest release SPDX SBOMs for both architectures.
- [x] Refresh screenshots and verify both themes at 375, 768 and 1440 px against WCAG 2.2 AA.
- [x] Add wall view and certificate warning captures (`wall-dark.png`, `certificates-light.png`) to the README Screenshots section.

## Round A

- [x] Add instance checks, last checked time, global down count and optional desktop notifications.
- [x] Validate quick-start instances before initialization and support second-factor recovery.
- [x] Configure tag-only GHCR publication, index signature and separate SPDX attestations for amd64 and arm64.
- [x] Refresh dashboard screenshots and verify WCAG 2.2 AA at 375px, 768px and desktop in both themes.

## Part 1 — Core (Completed)
- [x] Document hardened Docker helpers, retry-safe Compose setup and secret rotation with backups.
- [x] Validate the inline Compose configuration in the Docker install guide with the config loader.
- [x] Local Docker bootstrap and hash instructions, Down only dashboard filter and GitHub issue forms
- [x] Share version and product links across the footer, Account and About. Document outbound traffic and persistent Traefik auth storage.
- [x] Require owner-only config and secrets, host-prefixed secure cookies and minimum MCP HTTP token length
- [x] Warn on insecure HTTP, strip proxy identity headers before authentication and bound monitor and tag counts
- [x] Add history scans, Dependabot, Go 1.27.5 builder check and release checksums
- [x] Scan both Linux platforms and derive v0.1.0 binaries, matching notices and amd64 and arm64 SPDX SBOMs from the single OCI archive published by digest
- [ ] Verify clean public history with the private literal list before publication
- [x] Go module setup (`github.com/mackiefamilyco/upyard`, Go 1.27) and `.gitignore`
- [x] Secret wrapper (`[redacted]`) and permission-checked file/env loader (`internal/secret`)
- [x] JSON config loader, validation, and non-secret env overrides (`internal/config`)
- [x] Safe GET-only `/metrics` HTTP client with TLS, CA support, leaf pinning and per-instance verification warnings, no redirects, 5 MiB cap (`internal/httpclient`)
- [x] Uptime Kuma v2 `/metrics` parser, sanitizer/redactor, and fixtures (`internal/metrics`)
- [x] Thread-safe in-memory snapshot store with bounded history and stale/unreachable -> `unknown` enforcement (`internal/state`)
- [x] Independent jittered per-instance poller (`internal/poller`)
- [x] Core unit tests and `go vet` verification

## Part 2 — Web Dashboard & Auth (Completed)
- [x] Embedded `html/template` web dashboard, About page, Login page, and static assets (`web/`, `go:embed`)
- [x] Light/dark design tokens, mobile and tablet cards below 68rem and a desktop table at 68rem, 44x44 px tap targets, `:focus-visible`, WCAG 2.2 AA contrast, theme toggle
- [x] Down-first monitor ordering (`down`, `pending`, `unknown`, `maintenance`, `up`), instance filter validation, unreachable/stale -> `unknown` enforcement, and same-origin auto-refresh (`GET /api/status` + `<noscript>` fallback)
- [x] Security headers on every response (strict CSP with no inline scripts/styles, `X-Content-Type-Options`, `Referrer-Policy`, `X-Frame-Options`; `Cache-Control: no-store` on dynamic routes and `public, max-age=3600` on static assets)
- [x] Fail-closed authentication: loopback-only without auth (with warning), refusal to start on non-loopback without auth, Argon2id PHC password auth (`upyard hash-password`, `password_hash_file` 0600 check / `password_hash_env`, 256-bit `HttpOnly`/`SameSite=Strict` session cookies marked `Secure` when TLS or `cookie_secure: true`, atomic per-IP login backoff + bounded Argon2id concurrency semaphore, CSRF protection), and explicit `trusted_proxy` CIDR (rejecting `0.0.0.0/0` and `::/0`) + optional header mode
- [x] Hardened `http.Server` limits/timeouts and read-only method enforcement in `cmd/upyard` (`serve` default + `hash-password`)
- [x] `httptest` and config/auth/CLI test coverage

## Part 3 — MCP, Container, CI, Brand Assets & Docs (Completed)
- [x] Read-only MCP server over stdio (`upyard mcp`, 60s per-instance cache, standalone without web listener) and optional authenticated HTTP (`/mcp` with constant-time bearer auth, Host allowlist, Origin allowlist, body limit)
- [x] Final brand lockups (`assets/brand/`) and embedded favicons, Apple touch icons, and light/dark header marks (`web/static/`); placeholder SVGs removed
- [x] Digest-pinned multi-stage `Dockerfile`, `.dockerignore`, hardened `deploy/compose.example.yml`, and `config.example.json`
- [x] SHA-pinned CI workflows (`.github/workflows/ci.yml`, `.github/workflows/security.yml`) using `ubuntu-latest` for every job, `gofmt`, `go test -race`, `golangci-lint`, `govulncheck`, checksum-verified `gitleaks`, `scripts/forbidden-strings.sh`, Trivy image scan, SPDX SBOM artifact, and release-gated cosign signing
- [x] `LICENSE`, `SECURITY.md`, `README.md`, `CHANGELOG.md`, `docs/configuration.md`, `docs/install.md`, `docs/mcp.md`, `docs/security.md`, and `docs/ci.md`

## Release 0 Review Hardening (Completed)
- [x] Fixed plain-HTTP loopback login with `cookie_secure: true` (`CheckSameOrigin` accepts `http`/`https` matching exact `Host`, rejecting cross-site/cross-port origins)
- [x] Atomic pre-verification rate-limit reservation (`LoginLimiter.Reserve`) and global Argon2id concurrency semaphore (`3` concurrent)
- [x] Fail-closed TLS / `behind_tls_proxy` requirement on non-loopback dedicated `mcp.listen_addr` plus per-IP failed bearer token throttling
- [x] Rejected prefix-length-0 wildcard CIDRs (`0.0.0.0/0`, `::/0`) in `trusted_proxy` mode
- [x] Preserved escaped URL paths in `metrics.SanitizeURL` to prevent percent-decoded control/bidi characters or `?`/`#` delimiters
- [x] Suppressed stale response times and certificate expiry (`—`) on monitors whose instances are unreachable/stale
- [x] UI & a11y fixes: >= 3:1 light-theme input border (`#64748b`), >= 44px tap targets on monitor URLs and footer link, pre-paint blocking same-origin `theme-init.js`, non-conflicting theme toggle (`aria-pressed` with stable label), removed `autocomplete="off"` on login form
- [x] Structural `RoundTripper` guard enforcing `GET /metrics` only, single `-ldflags "-X"` version variable for User-Agent and MCP `serverInfo`, `upyard healthcheck` subcommand + Compose healthcheck
- [x] CI & hygiene hardening: removed private lab hostnames from `scripts/forbidden-strings.txt`, wired `secrets.FORBIDDEN_STRINGS` in CI and enabled nested Git checkout detection in `forbidden-strings.sh`, safe `["ubuntu-latest"]` CI runner default with fork-PR guard, dedicated tag-gated `.github/workflows/release.yml` for cosign signing of pushed images only

## Release 0 Auth, Recovery & Reverse-Proxy Docs (Completed)
- [x] Username + password login (`auth.username`, default `"admin"` for backward compatibility; `autocomplete="username"` + `autocomplete="current-password"`; constant-time username check + always-run Argon2id verification)
- [x] Versioned auth store (`internal/authstore`, `"version": 1`, optional `auth.store_file`) designed for future WebAuthn passkeys and TOTP 2FA + hashed recovery codes without breaking migrations; preserves unknown future fields, accepts missing optional sections, backs up to `<file>.bak-<timestamp>` (mode `0600`), writes atomically (`0600`), and auto-reloads credentials on file change with session invalidation
- [x] Local operator recovery CLI (`upyard admin reset-password --user X`, plus `remove-passkeys` and `disable-2fa` placeholders logging attempts), with tests proving no web-based password reset route exists
- [x] Added `docs/recovery.md`, `docs/reverse-proxy.md`, and `docs/examples/reverse-proxy/` (Caddy, Traefik, nginx + certbot for both built-in password and `trusted_proxy` modes); updated `README.md`, `config.example.json`, `docs/authentication.md`, `docs/configuration.md`, `docs/install.md`, `docs/security.md`, `CHANGELOG.md`, and `TODO.md`

## Release 0 WebAuthn Passkeys (Completed)
- [x] WebAuthn passkeys (`github.com/go-webauthn/webauthn` v0.18.2): config-pinned `auth.passkeys` (`enabled`, `rp_id`, `rp_origins`, `rp_display_name`) validating HTTPS-or-localhost origins and RP ID host/subdomain matching, `UserVerificationRequired`, single-use 5-minute in-memory challenges bound to session/ceremony, and sign-count clone detection
- [x] Versioned `auth.store_file` passkey persistence (credential ID, public key, sign count, transports, flags, AAGUID, name, created/last-used timestamps; atomic `0600` writes with backup before rewrite; older stores without `passkeys` load cleanly)
- [x] Discoverable **"Sign in with a passkey"** on `/login`, authenticated **Account & Security** page (`/account`) to list, add, and remove passkeys, same-origin `/static/passkeys.js` (CSP `script-src 'self'`), CSRF and per-IP rate limiting on all passkey POST endpoints, and clear origin-mismatch / plain-HTTP warnings linking `docs/reverse-proxy.md`
- [x] Session `SessionStatePending2FA` hook ready for optional TOTP 2FA
- [x] Real `upyard admin remove-passkeys --user <name>` CLI recovery command (backup before rewrite, atomic `0600`, structured audit logs with zero secrets)
- [x] Added `docs/passkeys.md` and updated `docs/recovery.md`, `docs/authentication.md`, `docs/configuration.md`, `docs/security.md`, `README.md`, `CHANGELOG.md`, and `TODO.md`

## Release 0 Optional TOTP Two-Factor Authentication & Complete Recovery CLI (Completed)
- [x] Standard RFC 6238 TOTP (`crypto/hmac`, `crypto/sha1`, 6 digits, 30s period, `+/-1` skew accepted, `+/-2` rejected), 160-bit secrets, `otpauth://` URIs, per-user replay rejection, pure-Go same-origin server-generated QR SVG (strict CSP unchanged), and 10 one-time 80-bit Crockford Base32 recovery codes stored as salted SHA-256 hashes
- [x] Versioned `auth.store_file` TOTP and recovery-code storage with optional `auth.store_key_file` (`0600`, 32-byte key) AES-256-GCM encryption at rest (now required whenever TOTP can be enabled — see the Security Review hardening section below), full backward compatibility with older stores, atomic `0600` writes with backup before rewrite
- [x] Short-lived (5 min) single-use pending-2FA login flow (`/login/2fa`) accepting TOTP or one-time recovery codes (atomic hash removal), documented passkey user-verification MFA completion, `/account` enrollment/confirm/regenerate/disable (password or current TOTP code) UI (mobile-friendly, >= 44px targets, light/dark, accessible labels), per-IP and per-user rate limiting, and CSRF checks on all auth POST endpoints
- [x] Real `upyard admin disable-2fa --user <name>` CLI recovery command (clears TOTP and recovery codes, creates `0600` backup before atomic rewrite, logs audit info with zero secrets) alongside `reset-password` and `remove-passkeys`
- [x] Added `docs/two-factor.md` and updated `docs/recovery.md`, `docs/authentication.md`, `docs/configuration.md`, `docs/passkeys.md`, `docs/security.md`, `README.md`, `CHANGELOG.md`, and `TODO.md`

## Release 0 Security Review Auth & Reverse-Proxy Hardening (Completed)
- [x] Append-only audit log (`internal/audit`): `audit.file` opened `O_APPEND` with mode `0600` plus stderr; logs logins (success/failure incl. 2FA & passkey), 2FA/passkey changes, recovery-code use, CLI resets (OS user/uid + container actor), session revocations, and secret-free config diffs; truncates client IPs (IPv4 `/24`, IPv6 `/48`); retention floor `audit.retention_days` with minimum 90, no UI to lower/delete, rotation never deletes entries younger than the floor
- [x] Progressive login delays replacing exponential backoff: rolling 15-minute window, per account `0–4` → `0s`, 5th `1s`, 6th `2s`, 7th `4s`, 8th `8s`, 9th `16s`, 10th+ `30s`; per IP `/32`/`/64` bucket `<50` → `0s`, 50th `5s`, `+1s` each up to `30s`; `max(account, IP)` capped at `30s`, delay before Argon2id, never a hard lockout, 32 concurrent delayed requests max then `429` + `Retry-After`
- [x] Passkey RP ID / allowed origins from explicit config only (`auth.passkeys.rp_id`/`rp_origins` or `public_url`-derived), never the request `Host` header; localhost-only mode (`localhost`, `127.0.0.1`, `::1`) with UI explanation when unconfigured; step-up re-authentication (password, TOTP/recovery code, or passkey, 5-minute freshness) required to add/remove passkeys and regenerate recovery codes; sign-count rollback rejected and audited as clone warning
- [x] `auth.store_key_file` (0600, 32-byte key outside the auth store) required whenever TOTP can be enabled; no plaintext fallback; legacy plaintext secrets migrate to AES-256-GCM on next write (backup first) or startup refuses with a clear error; CLI recovery commands work on TOTP stores with the key configured and tolerate key-less fixtures without TOTP
- [x] `reset-password` sets `must_change_password` and forces a CSRF-protected `/change-password` page before dashboard access; revokes all sessions on store reload; leaves 2FA/passkeys untouched (separate `disable-2fa` / `remove-passkeys` commands)
- [x] Reverse-proxy docs & examples: LAN-only/VPN warning, `127.0.0.1`/internal-network binds with no published port, HTTPS everywhere, `trusted_proxies` scoped to the proxy only, incoming auth header stripped before the proxy sets it, HSTS commented out with warnings, no example disables built-in auth
- [x] Updated `README.md`, `docs/authentication.md`, `docs/security.md`, `docs/recovery.md`, `docs/passkeys.md`, `docs/two-factor.md`, `docs/configuration.md`, `docs/reverse-proxy.md`, `docs/examples/reverse-proxy/`, `config.example.json`, `CHANGELOG.md`, and `TODO.md`

## Release 0 Review Round 2 — Review-Fix Hardening (Completed)
- [x] Docker quick-start consistency blocker: `config.example.json` + `deploy/compose.example.yml` now agree and boot on a `read_only: true` container — auth store and audit log on one writable `./data` -> `/var/lib/upyard` volume (mode `0700`, UID `65532`, subdirectories auto-created `0700` on write), 32-byte `auth.store_key_file` mounted read-only from `/run/secrets/upyard_store_key`; `internal/config/example_test.go` (`TestExampleConfigConsistentWithComposeMounts`) proves the example pair is internally consistent and writable in the Compose layout
- [x] Failed-login audit events never persist a raw unknown username (possible mistyped password): unknown accounts are recorded as `unknown` (`TestFailedLoginAuditNeverStoresUnknownUsername`)
- [x] Unknown usernames fold into one shared, non-evicting rate-limit bucket so junk names cannot evict known accounts' progressive-delay history or exhaust bucket memory (`TestLoginProtectorUnknownAccountsShareBucketAndCannotEvictKnownAccounts`)
- [x] `upyard serve` warns at startup when `auth.mode` is `"password"` without `audit.file` (stderr-only events are outside the 90-day retention floor), pointing at a writable path (`TestAuditFileMissingWarningOnlyForPasswordModeWithoutFile`)
- [x] `X-Forwarded-For` honored only from `auth.trusted_proxies` peers (now also accepted in `"password"` mode for client-IP resolution only) for rate limiting and audit client IP; untrusted peers' headers ignored (`TestClientIPRateLimitAndAuditBehindTrustedProxy`)
- [x] Docker socket warning in `docs/reverse-proxy.md` and both Traefik examples (socket is root-equivalent, `:ro` is not a read-only API boundary; recommend isolation, `docker-socket-proxy`, or the `file` provider)
- [x] TOTP replay protection persists across auth-store reloads and restarts: monotonic non-secret `totp.last_used_step` per user in the versioned store (0600 backup before rewrite, legacy stores compatible, cleared on 2FA disable) re-seeds the in-memory guard at startup and on every reload (`TestTOTPReplayStepPersistence`, `TestTOTPReplayGuardLoadLastSteps`, `TestTOTPReplayPersistsAcrossRestartAndReload`)

## Release 0 Review Round 3 — Review-Fix Hardening (Completed)
- [x] Inline README Compose example with directory mounts, stdin-only credential setup and locked quick-start password recovery
- [x] Spoof-safe proxy client IP: `clientIP` scans `X-Forwarded-For` right to left from trusted proxy peers and uses the first entry that is not itself a trusted proxy (leftmost entries are client-spoofable under nginx `$proxy_add_x_forwarded_for`), falling back to the direct peer when every entry is trusted; untrusted peers still ignored entirely (`TestForwardedClientIPRightToLeft`, spoofed-leftmost step in `TestClientIPRateLimitAndAuditBehindTrustedProxy`)
- [x] Password-mode reverse-proxy examples set a narrow `auth.trusted_proxies` for client-IP resolution (`127.0.0.1/32` same-host, pinned Traefik container IP `192.0.2.10/32` in Docker) with a note that it never authenticates and must never be `0.0.0.0/0`; Traefik password-mode Compose pins the Traefik IP on a declared subnet; `docs/authentication.md` / `docs/configuration.md` describe the right-to-left resolution

## Remaining Before Public Release 0 Launch
- [x] Capture and commit sanitized demo-data dashboard screenshots under `docs/screenshots/` (`dashboard-light.png`, `dashboard-dark.png`, `dashboard-mobile.png`, `dashboard-down-light.png`, `wall-dark.png`, `certificates-light.png`) and embed them in the `README.md` Screenshots section with light/dark responsive `<picture>` elements
- [ ] Upload `social-preview.png` (1280 x 640 px) in GitHub repository settings at publish time (do not commit to repo)
- [x] Quick start reads the admin password from stdin once, persists only the hash and refuses legacy plaintext volumes without modifying them.
- [x] CI hardcodes `runs-on: ubuntu-latest` in every workflow; the forbidden-strings job prints a `::warning::` whenever the private list is skipped and never exposes `FORBIDDEN_STRINGS` to `pull_request` workflows (see `docs/ci.md`)
- [ ] Saturday, January 2, 2027 — make Upyard public with v0.1.0 and its signed GHCR image.
- [ ] At publication, verify the signed index and replace every `<DIGEST>` in README, docs and deploy examples with its hex digest (see [release checklist](docs/ci.md#release-checklist)).
- [ ] Verify container build, Trivy scan, and SPDX SBOM workflows on `ubuntu-latest` once GitHub-hosted Actions minutes return, then publish signed Release 0 container image by digest (any image built manually beforehand is a manual build and must be disclosed as such in release notes and `README.md`)
