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
  way. `log_timezone` applies to `serve`, `mcp`, and the three `admin`
  recovery commands (`reset-password`, `remove-passkeys`, `disable-2fa`), with
  errors emitted before the config is loaded already using the default UTC
  format; `check` discards its structured logs, and `init` and `healthcheck`
  do not emit structured logs or apply `log_timezone`.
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

Accepted values are only `UTC` or a canonical **IANA** time-zone name from the
list offered by the account-page selector, such as `Europe/Berlin`,
`America/Phoenix` or `Australia/Sydney`. Names must match exactly. These are
rejected:

- `Local` (binds to the container/host clock and renders unpredictably),
- abbreviations (`CET`, `EST`, `GMT`),
- fixed offsets (`+02:00`, `-0500`),
- anything that is not in the supported list, including valid-looking names
  such as `Etc/GMT+1` or `US/Eastern`.

Existing v0.1.0 configs keep working unchanged: omitting both fields is
equivalent to `"timezone": "UTC"` / no `log_timezone`.

## Display timestamps in the UI

Every timestamp shown in the dashboard and account UI renders in the request's
**effective display time zone** — never the browser or server local clock:

- **Signed-in users** (`auth.mode: "password"`): every UI timestamp — on the
  dashboard, in wall mode (`/?view=wall`), and on `/account` — uses the user's
  personal override in `auth.store_file` when set, otherwise the instance
  `timezone` (default `UTC`).
- **Auth modes without a per-user auth store** (`auth.mode: "none"` and
  `auth.mode: "trusted_proxy"`), as well as signed-in users without a personal
  override (including `password` mode without `auth.store_file`): always use
  the instance `timezone` (default `UTC`). For a shared kiosk or NOC wall
  screen pinned to the instance zone, view it with an account that inherits
  the instance default, or under `trusted_proxy` / `none` mode.
- **Every UI timestamp** — dashboard **Updated**, **Last checked** (relative
  age paired with the absolute time in parentheses), **Pinned certificate
  expiry**, and account-page **TOTP Enabled** and **Passkey Added / Last
  used** — renders through a single escaped helper with one zone label
  (the IANA abbreviation such as `UTC`, `CET`, `CEST`, `EST`, `EDT`, or an
  explicit numeric offset such as `+08:00` when the zone database uses numeric
  labels) and puts the exact UTC RFC 3339 instant in both the `datetime`
  attribute and hover `title`.
- **Auto-refresh and wall mode**: `app.js` updates dashboard and wall-mode
  timestamps in the same effective zone on every refresh.
- **DST-aware per instant**: each timestamp is converted using the zone's
  offset at that specific instant, so winter and summer timestamps shown on
  the same page each carry the right offset and label (for example `CET` for a
  winter check and `CEST` for a summer certificate expiry).
- **APIs, storage, and exports stay in UTC**: stored data, machine-readable
  JSON API fields (`generated_at`, `last_poll`, `last_success`,
  `pinned_expiry` on `/api/status`, plus `/account/passkeys/register/finish`),
  all MCP tool responses, and the append-only audit log always remain in UTC
  (RFC 3339 with trailing `Z`).

## Per-user display zone

Each signed-in user can carry a personal display-zone override in the versioned
JSON auth store (`auth.store_file`), stored per user as an explicit
`timezone` field on every user:

- **`"timezone": ""` (the default marker)** — the user sees the instance
  display zone (`timezone`, default UTC).
- **Set to a validated zone name** — every UI timestamp for that user
  (dashboard, wall mode, and account page) renders in the chosen zone; other
  users and every credential (password hash, passkeys, TOTP secret, recovery
  codes) are untouched. An explicit `"UTC"` override lets a user stay in UTC
  even when the instance default is a regional zone.

Stores written before this field existed do not carry it yet; the migration
below adds the explicit marker to every user (empty = inherit the instance
zone). A `null` or absent field only exists in not-yet-migrated stores.

### Managing your time zone on `/account`

Signed-in users in `password` mode can view and change their display zone on
the **Account & Security** page (`/account`):

- The **Display Time Zone** section shows your current effective time zone and
  whether it is inherited from the instance default or set as a personal
  override.
- When `auth.store_file` is configured, choose `UTC` or any IANA time zone
  from the selector and click **Save time zone**, or click **Use instance
  default** to clear your personal override and inherit the instance zone
  again.
- Updates are sent via an authenticated, same-origin, CSRF-protected
  `POST /account/timezone` that derives the target user solely from the active
  session (a user can only change their own zone), rejects invalid zones,
  records a `user_timezone_changed` entry in the audit log, and persists
  through the locked atomic backup-and-rename store write without signing you
  out. Saving the zone you already have (or clearing an inherited zone)
  changes nothing: no rewrite, no backup and no audit event, though
  authentication, origin, CSRF and zone validation still apply. Each user may
  submit at most 10 requests per minute; beyond that Upyard answers `429` with
  `Retry-After`. If the auth store changes concurrently on disk while saving, Upyard
  aborts without overwriting the other change and asks you to reload and try
  again.
- **Modes without a per-user auth store.** If `auth.mode` is `"password"`
  without `auth.store_file` (for example `password_hash_file` only), `/account`
  shows your inherited instance zone and notes that `auth.store_file` is
  required to save a personal override. In `trusted_proxy` and `none` modes
  there is no per-user auth store or `/account` page; every view uses the
  instance `timezone`.

## Auth store migration

The per-user field is an **additive, forward-compatible** change: the store
version stays `1`, pre-release builds keep reading (and preserving) stores
written by this release, and this release reads existing stores created by
pre-release builds unchanged.

Migration is **schema driven, not byte driven**. On startup (`upyard serve`,
`upyard mcp`) Upyard migrates an existing store when — and only when — it is
not yet in the per-user time-zone format:

1. The store is read and parsed with the usual safety checks (regular file,
   mode `0600`, size cap). A missing store (fresh install) or an auth mode
   without `auth.store_file` is a graceful no-op.
2. If every user already carries an explicit `timezone` string, nothing
   happens — no write, no backup — even when the bytes are not the canonical
   encoding (for example unusual whitespace). The migration is idempotent, so
   restarts and repeated runs never change data or pile up backups.
3. Otherwise — including a store whose bytes are exactly what a pre-release
   build wrote, or one with a `null` `timezone` — a private (`0600`) backup
   of the exact previous bytes is written next to the store as
   `auth.json.bak-premigration-<timestamp>` and both the backup file and its directory are
   fsynced before replacing the store. If the backup fails, the store is left
   completely untouched and startup stops with an error.
4. The store is rewritten atomically (temp file, fsync, unchanged-before-rename
   verification, rename, directory fsync, mode `0600`) while holding the
   exclusive advisory lock (`flock`) through the rename, so each user gains the
   explicit marker. If another process replaced the store while waiting for the
   lock, Upyard reopens the current file (bounded) instead of reading the old
   inode; on concurrent startup migration races, it retries a bounded number of
   times and continues only if the current store is safe, readable, and
   migrated. The unchanged-before-rename check also compares a SHA-256 of the current
   file with the exact bytes that were backed up, so a same-size in-place change
   with a restored mtime is detected. **The auth store requires file locking and
   must be placed on a local filesystem.** On filesystems where advisory locking
   is unsupported (for example NFS `EBADF` on read-only descriptors, `nolock`
   `ENOLCK`, FUSE/driver `ENOTSUP`/`EOPNOTSUPP`/`ENOSYS`, or `EROFS`), Upyard
   fails closed: it refuses every write (migration, account time-zone changes,
   admin commands, password hash files) without creating backups, pruning or
   modifying anything, and the account page shows a clear error. Startup stops
   with the same message, except on a read-only volume, where an existing valid
   store is still served read-only with a warning. Users,
   password hashes, passkeys, encrypted TOTP secrets, recovery codes,
   forced-password-change flags and unknown fields are preserved. Sessions are
   never stored in the auth store (they live in server memory), so the
   migration cannot sign anyone out.

The same guarantee covers every write path: CLI admin commands (`admin
reset-password`, `admin remove-passkeys`, `admin disable-2fa`) and
authenticated writes migrate an unmigrated store in the same locked write with
a single backup of the exact pre-migration bytes, so an unmigrated store is
never modified without its pre-migration backup. Admin commands also refuse to
overwrite changes made to the store after they originally read it (for example
while `reset-password` waits for stdin).

**Read-only stores.** If the store or its data directory is read-only (for
example a volume mounted read-only), the backup cannot be created. Startup is
not stopped: Upyard logs a warning, keeps serving the previous schema, and
every user inherits the instance display zone. Writes that would modify the
store still fail with their usual error. To migrate later, make the directory
writable (mode `0700`, store file `0600`, owned by the service user), restart
Upyard — or run any admin command, which migrates before writing.

**Rollback.** Stop Upyard, copy the backup path printed in the startup log
over `auth.json` (keep mode `0600`), and start the pre-release build you
upgraded from — the store is version `1`, so it reads the file directly
(preserving the new field as an unknown field). Restoring the whole data
directory from a pre-upgrade backup works too; see [backup & restore](backup-restore.md).

**Backup retention.** Every auth-store write that replaces an existing file first writes a private (`0600`) backup next to it, then prunes after the write succeeded. The backup of a store that is not yet in the per-user time-zone format is the pre-migration backup, named `<file>.bak-premigration-<UTC timestamp>[-N]` (for example `auth.json.bak-premigration-20270102T093000Z`); it is never pruned. Every other backup is `<file>.bak-<UTC timestamp>[-N]` (for example `auth.json.bak-20270102T093000Z`), and Upyard keeps the backup just made plus the newest two others — three in total. Only regular files whose names exactly match this file's pattern are ever deleted: symlinks, directories, the live store, manual backups (any other name) and another file's backups (such as a password hash file) are left alone, and pruning runs under the store lock. A pruning failure is logged as a warning and never fails or undoes the write. Backups made by earlier pre-release builds all used `<file>.bak-<timestamp>` and did not mark the pre-migration one, so an older ordinary-named backup is deleted only when its bounded contents (at most 1 MiB, opened without following symlinks) parse as a store that already has the explicit per-user `timezone` field; one that lacks it, is too large or unreadable, or looks like JSON but does not parse is conservatively preserved, because it might be the only pre-migration copy. Remove such leftovers yourself once you have confirmed they are not needed.

## Unsupported stored zone

An unsupported time zone stored for one user (for example `US/Eastern`, accepted by an earlier pre-release build) does not make the auth store invalid. That user loads with an explicit `UTC` display zone — even if the instance `timezone` is different — and other users are unaffected. Upyard logs one warning per process naming the user index and the quoted, length-limited value; `serve`, `mcp` and every `admin` command still start and work. The value is replaced by `"UTC"` on the next write to the store (which makes the usual backup first); there is no separate startup rewrite. To fix it by hand instead, stop Upyard, set that user's `"timezone"` to `""` (inherit the instance zone) or `"UTC"`, and keep the file mode `0600`. Everything else stays strict: corrupt JSON, bad credentials, unknown versions and insecure permissions still fail, new time zones submitted by users are still validated, and an invalid `timezone` or `log_timezone` in the config still fails startup.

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
    instance, and/or set a personal IANA override (including `UTC`) on
    `/account` when `auth.store_file` is configured. Every UI timestamp renders
    in your effective zone with a zone label and the exact UTC instant on
    hover, while storage, APIs, MCP, and audit logs stay in UTC.
