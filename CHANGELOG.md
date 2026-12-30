# Changelog

## v0.1.0 (planned for January 2, 2027)

### Setup and upgrades

- Run `upyard init` for an interactive first-run wizard: it asks for each Uptime Kuma instance (URL, hidden-input API key stored in a new mode-`0600` file or an existing environment variable, optional `link_url`, and TLS options in the order `ca_file`, `tls_fingerprint_sha256` pin, last-resort `tls_skip_verify`), the listen address, cookie security, and the admin user, then writes the config, auth store, store key, and key files next to the config. It refuses to overwrite anything existing, validates with the startup config loader, rolls back its own files on failure, and finishes with an `upyard check` connection test. Before writing anything it also verifies the data directory: the config's directory must be a real directory (symlinks are refused, even dangling ones or through a trailing slash) owned by the running user with mode `0700`; a missing directory is created with mode `0700`, and an unsafe existing one stops the setup with the exact `chmod 0700`/`chown`/`mkdir` fix plus a pointer to a dedicated directory via `-config` (e.g. `-config ./upyard-data/config.json`) instead of loosening a shared one — it is never re-permissioned, modified, or deleted. The container wizard examples prepare the mounted directory as UID/GID `65532:65532` with mode `0700` using the same Alpine helper as the Compose setup, which refuses a symlinked directory and never recursively changes an existing deployment. Answers can be piped on stdin for scripted setups.
- Hardened `ca_file` handling for private CA bundles: the file is opened without following symlinks (`O_NOFOLLOW`), verified on the open descriptor to be a regular file (directories and FIFOs are refused, with `O_NONBLOCK` so a FIFO can never stall startup), and capped at 1 MiB — larger bundles are rejected with a clear error instead of being silently truncated. Public CA bundles keep working with their normal world-readable permissions; no secret-file permissions are required. The `ca_file` → pin → `tls_skip_verify` preference order is unchanged, and regular existing bundles keep working. Upgrades never migrate or modify files automatically: an existing `ca_file` that is a symlink — a distribution CA bundle such as `/etc/ssl/certs/ca-certificates.crt`, or a Kubernetes ConfigMap/Secret mount — must be repointed to the actual regular file or to a copied PEM file (for example `cp -L … ./ca.pem`) before the new binary starts, or startup fails with a named fix.
- A "Check for updates" link sits next to the footer version and on the About page. Opt in with `update_check: true` (off by default) to check the public GitHub releases API at most once every 24 hours; signed-in admins see a dismissible "vX.Y.Z available" banner when a newer stable release exists. The check times out quickly, sends only a plain `upyard/<version>` User-Agent, caches in memory, and fails silently.
- After an upgrade, the first dashboard view shows each user a dismissible "What's new in vX.Y.Z" panel compiled from the changelog embedded at build time — no network fetch. Dismissing it persists per user in the versioned auth store (0600 backup before rewrite, existing users, passkeys, TOTP, recovery codes, sessions and unknown fields untouched), and the notes stay reachable from the About page. Dev builds never nag.
- Refreshed the README dashboard captures (desktop light/dark, mobile, Down only) and the wall view with demo data only: they show the release build version, the "Check for updates" footer link, and "Last checked" ages paired with the absolute UTC time.
- The About page privacy note states verbatim: "Upyard contacts only your Uptime Kuma instances, plus api.github.com if you enable update_check."

### Monitoring

- Times are stored and compared in UTC. All `upyard` structured logs and the append-only audit log use RFC 3339 UTC with a trailing `Z` (never a bare local time), and every dashboard and account timestamp — "Updated", pinned certificate expiry, TOTP enabled and passkey added/last-used — carries a `UTC` zone label with the exact UTC instant in the hover/title attribute; "Last checked" pairs its relative age with the absolute zone-labeled UTC time (for example `Last checked 15s ago (2026-12-28 11:59:45 UTC)`), also with the exact instant on hover. Structured log timestamps keep sub-second precision (RFC 3339 Nano UTC). The container defaults to UTC; the inline Compose examples show a commented `TZ=` line.

- Wall tiles keep status badges on one line below monitor names. The certificate warning strip now has equal spacing above and below.

- Instance and monitor names open Uptime Kuma in a new tab. Set `link_url` to override the browser address and preserve a reverse proxy subpath.

- Added heartbeat bars, collapsible instance groups, compact display and an auto-refreshing wall view at `/?view=wall`.
- Show certificates due within `cert_expiry_days` (default 14), earliest expiry first, and keep connection diagnostics secondary to friendly labels. Desktop alerts skip changes during stale periods.
- Refresh the README dashboard screenshots in both themes (desktop, mobile and Down only) and add wall view and certificate warning captures.
- Added per-instance Uptime Kuma leaf certificate pinning with expiry display and opt-in `tls_skip_verify` with startup, check and dashboard warnings. Both settings work in config files and quick start.

- Added `upyard check` with redacted configuration errors, per-instance diagnostics, highlighted authentication and TLS failures and last check age.
- The tab title and favicon count down monitors across filters. Optional desktop alerts name the monitor on individual up/down transitions while the dashboard is open.

- View multiple Uptime Kuma instances in one read-only dashboard. Filter by instance or Down only, bookmark filters, and review recent monitor history.
- Use the read-only MCP server to query monitoring data. HTTP transport requires a bearer token of at least 32 bytes.
- Identify instances using plain HTTP. Upyard limits response sizes, monitor counts and tag counts to bound resource use.

### Access and recovery

- Validate quick-start instance settings before initialization and recover lost passkeys and TOTP on stopped quick-start volumes.

- Sign in with a password, enroll passkeys or enable TOTP with recovery codes. Operators can also configure trusted reverse-proxy authentication.
- Review security events in the audit log. Local recovery commands back up credentials before changes and force a password change after an operator reset.
- Keep configuration and secret files private and owned by the service user. Secure cookies use host prefixes, so preview users may need to sign in again.

### Installation

- Prepare private Compose directories with Docker, resume interrupted setup without replacing existing files, and rotate Uptime Kuma keys or legacy password hashes with a backup.
- Verify the prompted Compose configuration in the install guide. Release tags publish the GHCR index with a keyless signature and separate SPDX attestations attached for amd64 and arm64.
- Docker and Compose default to the signed `ghcr.io/mackiefamilyco/upyard:0.1.0` image pinned by index digest. Run a Linux amd64 or arm64 binary, build a hardened container from source or use Docker Compose. Both platforms are scanned from the same OCI build used for signing and release downloads. Downloads include SHA256SUMS, amd64 and arm64 SPDX SBOMs and third-party license notices. Cosign attests both SBOMs separately against the image index digest.
- Restore the inline README Compose example and verify initialization after Ctrl-C exits with status 130. Start with a private Docker volume and enter the admin password on stdin. Use `admin reset-password --quick-start --user admin` with the server stopped to recover access.
- Older preview volumes containing `initial-password` require recovery with the previous build. Back up the entire volume before recovery.

### Documentation

- Added the Round D instruction manual under `docs/manual/` (installation, first-run wizard, configuration, TLS to Uptime Kuma, notifications, wall mode, update checks & upgrades, backup & restore, password reset, troubleshooting, FAQ, time zones) with a new MkDocs landing page at `docs/index.md`.
- Added a MkDocs Material site configuration (`mkdocs.yml`) built from the Marketing & Web theme pack (custom footer with the non-affiliation line, light/dark brand marks, site styles). `mkdocs build --strict` passes.
- Rewrote links that leave `docs/` (to `README.md`, `SECURITY.md`, `config.example.json`, `deploy/compose.example.yml`) as absolute GitHub URLs so the MkDocs build resolves them.
- Fixed the reverse-proxy guide's broken examples link: it pointed at a relative `examples/reverse-proxy/` directory that never exists in the built site, so it now links the GitHub folder `docs/examples/reverse-proxy/` (verified against the git tree).
- Added a MkDocs post-build hook (`scripts/csp_hook.py`, enabled via `hooks` in `mkdocs.yml`) that moves inline scripts into hashed external files, strips `sourceMappingURL` comments and `.map` assets, and removes non-English search stemmers (`lunr/min/*`, `tinyseg.js`, `wordcut.js`) from the English-only site; it defaults to a `/` path prefix when `site_url` is unset.
- Scrubbed leftover references to an internal sibling-product codename from documentation, code comments, and tests, and taught `scripts/forbidden-strings.py` to reject that name (matched from fragments, including separated spellings) on the working tree and on `HEAD`; every pre-existing pattern still scans all history as before.
- Applied the Business Office review of the documentation site: bare "Kuma" in prose now reads "Uptime Kuma" throughout the docs and README (identifiers such as `kuma.key` are unchanged), the landing and security pages carry the "Upyard™ by SteadyHarden™" / "Upyard by SteadyHarden (v0.1.0)" naming, and the docs state the community-support, MIT "as is" no-warranty framing plus the private vulnerability-reporting channels (GitHub private vulnerability reporting or the SteadyHarden contact form, never public issues). "Verify the image" moved from `docs/ci.md` into `docs/manual/upgrades.md` (same heading and `#verify-the-image` anchor); `docs/ci.md` stays in the repository for maintainers but is excluded from the published site via `exclude_docs` and dropped from the nav, with all docs links relinked. The footer now notes that Uptime Kuma, Docker, GitHub, and other names are trademarks of their respective owners, and absolute security claims ("zero public attack surface", "core guarantees", "always eventually succeeds", "zero secret leaks", "phishing-resistant") were softened to design-intent wording. Added `overrides/partials/source.html` (wired through the existing `theme.custom_dir: overrides`) so the built site no longer calls the GitHub API from visitors' browsers.
