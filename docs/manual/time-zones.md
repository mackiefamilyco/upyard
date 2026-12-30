# Time zones

Upyard keeps one time scale everywhere: **UTC**. There is nothing to configure — every timestamp you see in logs, the dashboard, and the account pages is a UTC instant.

## What that means in practice

- **Storage and comparison.** Upyard stores and compares times in UTC. Staleness decisions (an instance is stale when its last success is older than `3 × poll_interval`) and TOTP window checks all run against UTC clocks.
- **Logs.** All `upyard` structured logs and the append-only audit log use RFC 3339 UTC with a trailing `Z` — never a bare local time — keeping sub-second precision (RFC 3339 Nano). A log line always tells you the exact instant without a time zone lookup.
- **Dashboard and account pages.** Every timestamp — "Updated", "Last checked", pinned certificate expiry, TOTP "Enabled", passkey "Added"/"Last used" — carries a visible `UTC` zone label, and hovering shows the exact UTC instant. "Last checked" pairs its relative age with the absolute time, for example `Last checked 15s ago (2026-12-28 11:59:45 UTC)`. The same rendering applies after auto-refresh and in [wall mode](wall-mode.md).
- **Container clock.** The container image defaults to UTC. The Compose examples carry a commented line you can enable if you want a different *container* clock:

    ```yaml
    environment:
      # Upyard stores, compares and logs times in UTC; the container defaults
      # to UTC. Set TZ only to change the container clock, not log timestamps.
      # TZ: Europe/Berlin
      UPYARD_CONFIG: /etc/upyard/config.json
    ```

    Changing `TZ` affects programs inside the container that read the local clock — it does not change Upyard's log timestamps or the UI, which stay UTC.

## Correlating with other systems

Because every Upyard timestamp is an unambiguous UTC instant with a `Z` suffix, you can correlate logs with your reverse proxy, Uptime Kuma, and SIEM systems by normalizing everything to UTC — no ambiguous local offsets or DST gaps. If a local-time comparison looks off by an hour, check the other system's time zone setting first; Upyard will not be the source of a DST shift.

!!! question "Can I display times in my local time zone instead?"
    No. The dashboard shows all times in UTC by design: one unambiguous scale for operators, logs, and screenshots. Per-user display preferences are not available in this release.
