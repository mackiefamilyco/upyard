# FAQ

**Is Upyard really read-only?**
Yes. Outbound traffic to Uptime Kuma is `GET /metrics` only, enforced structurally: no other method, path, or redirect is possible, and nothing is ever written back to Uptime Kuma. The MCP server is read-only as well.

**Does Upyard send telemetry?**
No. Upyard is read-only toward your Uptime Kuma instances. By default, it contacts only those instances. It also contacts api.github.com if you enable update_check, and sends messages to the Discord or ntfy destinations you configure if you enable alerts. Both are off by default. There are no CDNs, remote fonts, analytics, or third-party scripts; the dashboard assets are embedded in the binary.

**How many Uptime Kuma instances can I combine?**
One or more — each instance becomes a filterable group in one dashboard, with its own API key and optional TLS settings.

**Why is the minimum poll interval 60 seconds?**
Uptime Kuma rate-limits `/metrics` to about 60 requests per minute; the 60 s default (and floor) respects that limit. Upyard polls each instance independently with jitter.

**Which Uptime Kuma versions work?**
Instances that expose the Prometheus `/metrics` endpoint with an API key. Note that on Uptime Kuma v2 the first API key disables username/password access to `/metrics`, and on v3 `/metrics` is off until enabled in Uptime Kuma settings.

**Can Upyard alert me when a monitor goes down?**
Yes. v0.1.1 can send up/down messages to Discord and ntfy; see [Webhook alerts](../alerts.md). Alerts go through Discord or the ntfy server you choose, so those services receive the instance names and, unless you turn monitor names off, the monitor names. It is off by default and shouldn't be your only alerting, because Upyard can't alert if it or its host is down. The dashboard also offers opt-in desktop notifications while a tab is open (see [Notifications](notifications.md)). For real alerting use Uptime Kuma's own notification channels.

**Does Upyard store monitor history?**
Only in memory: `history_length` samples per monitor (default 60) for the heartbeat bars. No monitor data is written to disk; the only disk writes are append-only audit log entries and auth store updates.

**Where do sessions and credentials live?**
Sessions are in-memory. The Argon2id password hash (and optionally the versioned auth store with passkeys, TOTP, and recovery codes) lives in mode-`0600` files you control. Session TTL defaults to 12 hours.

**Can I change the time zone of the UI or logs?**
Yes: set the top-level `timezone` (instance display zone) and/or `log_timezone` (application log zone) to an IANA name such as `Europe/Berlin`. When `auth.store_file` is configured in `password` mode, each signed-in user can also choose a personal IANA time zone (including `UTC`) or reset to the instance default on `/account`. Every UI timestamp (dashboard, wall mode, and account page) renders in the signed-in user's override when set, otherwise the instance `timezone`, with a zone label and the exact UTC instant on hover. Times are still stored and compared in UTC, JSON APIs and MCP stay UTC, and the audit log always stays UTC. See [Time zones](time-zones.md).

**Can I run Upyard behind my corporate HTTP proxy?**
No — outbound polling ignores `HTTP_PROXY`/`HTTPS_PROXY`/`NO_PROXY` by design and connects directly to each Uptime Kuma origin.

**How do I expose Upyard to my team?**
Keep it on loopback or an internal network and put a TLS reverse proxy in front, or keep it fully private via WireGuard/Tailscale/Cloudflare Access. Copy-paste configs: [reverse proxy guide](../reverse-proxy.md).

**What are the resource limits?**
Responses are capped at 5 MiB, 10,000 monitors, and 64 tags per monitor; excess fails the poll safely. The dashboard auto-refreshes from the in-memory snapshot.

**What happens if my Uptime Kuma certificate renews?**
With the default system trust or a `ca_file`, nothing — verification keeps working. With a leaf pin (`tls_fingerprint_sha256`), update the pin or the instance stops passing verification. With `tls_skip_verify`, renewals are invisible but so is impersonation.

**Why does `upyard init` refuse my data directory, and why won't it just fix the permissions?**
The wizard writes keys and credentials, so it only trusts a directory that is verifiably private: a real directory (never a symlink, even dangling or trailing-slash) owned by the running user with mode `0700`. It never re-permissions or deletes anything itself, because silently "fixing" a directory could hide a shared or swapped location. Run the `chmod 0700` / `chown` / fresh-`mkdir` command from its error message and start it again.

**Does a `ca_file` need `0600` permissions like the API key files?**
No. The CA bundle is not a secret, so it stays readable with its normal permissions (for example a world-readable system bundle). It must simply be a regular file, not a symlink, and at most 1 MiB.

**Is there a web-based password reset?**
No, by design. Recovery requires local shell or container access via `upyard admin`; see [Password reset](password-reset.md).

**Which release am I reading about?**
These docs describe v0.1.0. The footer version in your dashboard shows what you are running, and the About page links to release information.
