# Update checks & upgrades

## Update checks (opt-in)

A **"Check for updates"** link sits next to the footer version and on the About page. It opens the Upyard releases page on GitHub in your browser; Upyard makes no server-side request when you click it. Automatic checks are **off by default**; enable them with:

```json
{
  "update_check": true
}
```

When enabled, the server queries the public GitHub releases API for `mackiefamilyco/upyard`:

- at most **once every 24 hours** (in-memory cache), with a 5-second timeout and silent failures;
- identifying itself only with a plain `upyard/<version>` User-Agent — no other data is sent;
- pre-releases are ignored, and dev builds never show a banner.

Signed-in **admin** users see a dismissible "vX.Y.Z available" banner when a newer stable release exists. The banner's **Dismiss** hides it only for the current page; it reappears on the next page load while a newer release stays cached.

!!! quote "Privacy"
    Upyard is read-only toward your Uptime Kuma instances. By default, it contacts only those instances. It also contacts api.github.com if you enable update_check, and sends messages to the Discord or ntfy destinations you configure if you enable alerts. Both are off by default.

## Upgrading

### Docker Compose

1. Check the release notes for the new signed multi-platform index digest.
2. Verify the signature if you have not already — see [Verify the image](#verify-the-image) (keyless Cosign, plus per-architecture SPDX SBOM attestations).
3. Update the `image:` line in `compose.yml` (pin by digest, for example v0.1.1: `ghcr.io/mackiefamilyco/upyard:0.1.1@sha256:b19f38d2752e73d7cbcba2397fc8be6eba78780f32cfebb0d528407f4f14c94c`). For a later release, use its new version tag and the index digest from that release's notes.
4. `docker compose pull upyard && docker compose up -d`.
5. Confirm with `docker compose ps`, `docker compose logs --tail 30 upyard`, and `docker compose exec upyard /usr/local/bin/upyard check`.

Your data lives in the mounted config, secrets, and the data volume — the container itself is disposable. Always pin deployments by the signed index digest.

### Plain binary

1. Build or download the new binary for your platform.
2. Stop `upyard serve`.
3. Replace the binary (for a source build: `go build ... && sudo install -m 0755 dist/upyard /usr/local/bin/upyard`).
4. Start again and watch the log.

Configuration and secrets are untouched by an upgrade. If a startup validation error appears, the config uses a field the new binary does not know — check the release notes.

Three validations were tightened for v0.1.0; valid setups keep working unchanged:

- A `ca_file` must be a regular file of at most 1 MiB and is never read through a symlink. A regular bundle that already worked keeps working. If an existing `ca_file` path is a symlink — a distribution CA bundle under `/etc/ssl/certs`, a Kubernetes ConfigMap/Secret mount, or any other link — update the configuration **before** upgrading to point at the actual regular file, or copy the bundle into a real PEM file (for example `cp -L /etc/ssl/certs/ca-certificates.crt ./ca.pem`) and set `ca_file` to the copy. Nothing is migrated or modified automatically: a symlinked, oversized, or non-regular `ca_file` fails with a named fix (replace the symlink, trim the bundle) instead of being silently followed or truncated.
- Symlinked auth stores (`auth.store_file`) and a symlinked `auth.password_hash_file` (including when rewritten by `upyard admin reset-password`) are now refused instead of being followed. Regular mode-`0600` files owned by the service user keep working unchanged. Before upgrading, replace any symlink with a regular mode-`0600` file owned by the service user, or point `auth.store_file` / `auth.password_hash_file` in `config.json` directly at the real file.
- `upyard init` only writes into a data directory that is a real directory owned by the running user with mode `0700`. This affects new setups, not existing configurations; `upyard serve` does not re-check the directory.

Starting with v0.1.0, `upyard serve` and `upyard mcp` also migrate an existing `auth.store_file` to the current layout when it is not yet in the per-user time-zone format (an explicit `timezone` field on every user — a zone name for an override, or the empty string to inherit the instance default). The change is additive — the store version stays `1`. Migration is schema driven, not byte driven: a store already carrying the explicit per-user field is left completely untouched (no rewrite, no backup), even when its formatting differs from the canonical encoding; every other existing store — including one written canonically by a pre-release build that predates the field — is migrated exactly once. Before rewriting, Upyard writes a private (`0600`) backup of the exact previous bytes (`auth.json.bak-premigration-<timestamp>`, path printed in the startup log) and fsyncs both the backup and its directory before replacing the store; if the backup fails, the store is left untouched and startup stops. CLI admin commands and authenticated writes migrate in the same locked write with a single pre-migration backup, and admin commands refuse to overwrite concurrent store changes made since they originally read the store. Migrations and writes hold an exclusive advisory lock through the rename, reopen the current file if it was replaced while waiting on the lock, retry bounded times on concurrent startup migration changes, refuse every write (fail closed, with no backup, pruning or modification) when the filesystem does not support advisory locking (such as NFS/nolock/FUSE) because the auth store requires file locking and must be on a local filesystem, verify before every rename that the target still has the same inode, size, mtime and SHA-256 content hash as the bytes that were read and backed up (so a same-size in-place change with a restored mtime is caught), and refuse symlinked stores on read, backup and write. A read-only store or data directory — a read-only mount (EROFS) or a write-permission denial — only produces a startup warning: Upyard keeps serving the previous schema until the store can be migrated (read errors stay fatal). Users, password hashes, passkeys, encrypted TOTP secrets, recovery codes and unknown fields are preserved. To roll back the store only, stop Upyard and copy the backup over `auth.json` (mode `0600`) — v0.1.0 reads the version-`1` store directly and preserves the new field. Backups are pruned automatically: the pre-migration backup (`auth.json.bak-premigration-<timestamp>`) is kept permanently next to the newest three ordinary backups; see [Time zones](time-zones.md).

### Unsupported stored time zone

An unsupported time zone stored for one user (for example `US/Eastern`, accepted by an earlier pre-release build) does not make the auth store invalid. That user loads with an explicit `UTC` display zone — even if the instance `timezone` is different — and other users are unaffected. Upyard logs one warning per process naming the user index and the quoted, length-limited value; `serve`, `mcp` and every `admin` command still start and work. The value is replaced by `"UTC"` on the next write to the store (which makes the usual backup first); there is no separate startup rewrite. To fix it by hand instead, stop Upyard, set that user's `"timezone"` to `""` (inherit the instance zone) or `"UTC"`, and keep the file mode `0600`. Everything else stays strict: corrupt JSON, bad credentials, unknown versions and insecure permissions still fail, new time zones submitted by users are still validated, and an invalid `timezone` or `log_timezone` in the config still fails startup.


## Verify the image

Install Cosign and use the v0.1.1 digest below, or for a later release substitute the 64 hex digits from that release's notes. Match the workflow identity, tag and GitHub issuer on both checks. The signed subject is the multi-platform index. Cosign attaches separate SPDX attestations for amd64 and arm64 to that index digest.

> **v0.1.0 arm64 artifacts are broken:** the published v0.1.0 linux/arm64 image and the `upyard-linux-arm64` release asset both contained an amd64 binary. Run v0.1.1 or later on arm64 hosts; the v0.1.0 linux/amd64 image and `upyard-linux-amd64` asset are correct.

```bash
ref='ghcr.io/mackiefamilyco/upyard@sha256:b19f38d2752e73d7cbcba2397fc8be6eba78780f32cfebb0d528407f4f14c94c'
identity='https://github.com/mackiefamilyco/upyard/.github/workflows/release.yml@refs/tags/v0.1.1'
issuer='https://token.actions.githubusercontent.com'
cosign verify --certificate-identity "$identity" --certificate-oidc-issuer "$issuer" "$ref"
cosign verify-attestation --type spdxjson --certificate-identity "$identity" --certificate-oidc-issuer "$issuer" "$ref"
```

`cosign verify-attestation` returns both SPDX attestations. To identify each platform, decode each verified envelope’s base64 `payload` and compare its `predicate` as JSON with the release assets. The workflow uses `upyard-<version>.spdx.json` for amd64 and `upyard-<version>-arm64.spdx.json` for arm64 (omit the tag’s leading `v`). Check for a distinct match to each file. The shared subject digest and predicate type cannot distinguish the platforms.

## "What's new" after an upgrade

After an upgrade, the first dashboard view shows a dismissible **"What's new in vX.Y.Z"** panel compiled from the changelog embedded in the binary — no network fetch. Dismissing it persists **per user** in the auth store, and the notes stay reachable from the About page. If the panel never appears, verify the deployment runs a release build (dev builds never nag) and that `auth.store_file` is configured (the wizard and Compose example both set one).

## Rolling back

Restore your [backup](backup-restore.md) (config, secrets, data directory or volume) and re-run the previous image or binary. Roll back the whole set of files together — never delete individual files from a quick-start volume; restore the complete volume instead.
