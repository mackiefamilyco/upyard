# Time zones

Upyard keeps one time scale everywhere: **storage and comparison always run in
UTC**. What you can configure is how times are *displayed* in the UI and how
application logs are *stamped*.

## Storage and logs

- **Storage and comparison.** Upyard stores and compares times in UTC.
  Staleness decisions (an instance is stale when its last success is older
  than `3 × poll_interval`) and TOTP window checks all run against UTC clocks.
- **Application logs.** By default — and whenever `log_timezone` is unset or
  `UTC` — every `upyard` structured log uses RFC 3339 UTC with a trailing `Z`,
  keeping sub-second precision (RFC 3339 Nano), exactly as before. Set
  `log_timezone` to an IANA zone to stamp log lines with that zone's explicit
  numeric offset at the logged instant, e.g.
  `time=2026-01-15T07:00:00-05:00 msg=...` for `America/New_York`. Because the
  offset is computed per instant, DST transitions appear as offset changes, and
  every time value carried in structured log attributes is rendered the same
  way. All subcommands initialize logging identically; errors emitted before
  the config is loaded already use the default UTC format.
- **Audit log.** The append-only audit log is always kept in UTC regardless of
  `log_timezone`: it is a security record meant for correlation across
  systems, so it never shifts with display preferences.

## Configuration

Two optional top-level settings, both validated at startup (invalid values
stop `upyard` with a clear error):

```json
{
  "timezone": "Europe/Berlin",
  "log_timezone": "America/New_York"
}
```

- `timezone` — the instance display time zone. Default `UTC`.
- `log_timezone` — the application log time zone. Unset or `UTC` keeps the
  RFC 3339 `Z` output exactly; otherwise log timestamps use the explicit
  numeric offset described above.

Accepted values are only `UTC` or valid **IANA** time-zone names such as
`Europe/Berlin`, `America/Phoenix` or `Australia/Sydney`. These are rejected:

- `Local` (binds to the container/host clock and renders unpredictably),
- abbreviations (`CET`, `EST`, `GMT`),
- fixed offsets (`+02:00`, `-0500`),
- anything that is not in the IANA database.

Existing v0.1.0 configs keep working unchanged: omitting both fields is
equivalent to `"timezone": "UTC"` / no `log_timezone`.

## Per-user display zone

Each signed-in user can carry a personal display-zone override in the versioned
JSON auth store (`auth.store_file`), stored per user as an optional
`timezone` field:

- **Absent or cleared** — the user sees the instance display zone
  (`timezone`, default UTC).
- **Set** — only that user's rendering changes; other users and every
  credential (password hash, passkeys, TOTP secret, recovery codes) are
  untouched.

The storage, validation and safe migration for this field ship in this
release; the web UI for choosing a zone is wired in an upcoming release. Until
then, new installs simply have no overrides and everyone sees the instance
zone.

## Auth store migration

The per-user field is an **additive, forward-compatible** change: the store
version stays `1`, older binaries keep reading (and preserving) stores written
by this release, and this release reads v0.1.0 stores unchanged.

On startup (`upyard serve`, `upyard mcp`) Upyard normalizes an existing store
to the current layout, but only when needed:

1. The store is read and parsed with the usual safety checks (regular file,
   mode `0600`, size cap). A missing store (fresh install) or an auth mode
   without `auth.store_file` is a graceful no-op.
2. If the canonical encoding equals the bytes on disk, nothing happens — no
   write, no backup. The migration is idempotent, so restarts and repeated
   runs never change data or pile up backups.
3. Otherwise a private (`0600`) backup of the exact previous bytes is written
   next to the store as `auth.json.bak-<timestamp>`. If the backup fails, the
   store is left completely untouched and startup stops with an error.
4. The store is rewritten atomically (temp file, fsync, rename, mode `0600`).
   Users, password hashes, passkeys, encrypted TOTP secrets, recovery codes,
   forced-password-change flags and unknown fields are preserved. Sessions are
   never stored in the auth store (they live in server memory), so the
   migration cannot sign anyone out.

**Rollback.** Stop Upyard, copy the backup path printed in the startup log
over `auth.json` (keep mode `0600`), and start the previous release — the
store is version `1`, so v0.1.0 reads it directly (it preserves the new field
as an unknown field). Restoring the whole data directory from a pre-upgrade
backup works too; see [backup & restore](backup-restore.md).

## Container clock

The container image defaults to UTC and embeds the IANA time-zone database, so
minimal images work without a `tzdata` package. The Compose examples carry a
commented line you can enable if you want a different *container* clock:

```yaml
environment:
  # Upyard stores, compares and logs times in UTC unless configured otherwise;
  # the container defaults to UTC. Set TZ only to change the container clock.
  # TZ: Europe/Berlin
  UPYARD_CONFIG: /etc/upyard/config.json
```

Changing `TZ` affects programs inside the container that read the local clock
— it does not change Upyard's display zones or log timestamps, which follow
`timezone` / `log_timezone`.

## Correlating with other systems

Every Upyard timestamp is an unambiguous instant: either UTC with a `Z` suffix
or a local rendering with an explicit numeric offset, and the audit log is
always UTC. You can correlate logs with your reverse proxy, Uptime Kuma, and
SIEM systems by normalizing everything to UTC. If a local-time comparison
looks off by an hour, check the other system's time-zone setting first.

!!! question "Can I display times in my local time zone?"
    Yes — set the top-level `timezone` to your IANA zone for the whole
    instance. Per-user display preferences are stored in the auth store as of
    this release; the dashboard UI for changing them lands in an upcoming
    release.
