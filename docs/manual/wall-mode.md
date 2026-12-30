# Wall mode

Wall mode is the always-on display view for kiosks, TVs, and NOC screens: open **`/?view=wall`** to get large, down-first status tiles without navigation, filters, or footer.

![Upyard wall view, dark theme: summary counts, instance health cards and large per-monitor status tiles with heartbeat bars.](../screenshots/wall-dark.png)

## What it shows

- The same summary counts and instance health as the dashboard, with large per-monitor status tiles ordered down-first.
- Each tile keeps its compact text status badge, aligned to the start, on a separate line below the monitor name, with heartbeat bars for recent history. Monitor names scale to the width of their card and wrap between words when possible; the external-link arrow stays with the last word. Only names too long for the card break within a word.
- It uses the **same login, filters, and refresh interval** as the regular dashboard — sign in first, and an instance filter in the URL still applies.

## Operating tips

- **Pause to read, resume to refresh.** Use the pause control to freeze a snapshot for reading or screenshots, then resume to fetch fresh data.
- **Light/dark follows the browser.** The pre-paint theme initialization honors `prefers-color-scheme`, and the theme toggle is available in the header where shown; pick dark for TV walls.
- Wall mode renders timestamps in the same effective display time zone as the dashboard — the signed-in user's personal override when set on `/account`, otherwise the instance display `timezone` (default UTC) — with a zone label and the exact UTC instant on hover, including across auto-refreshes. For a shared kiosk or wall screen fixed to the instance zone, view it with an account that inherits the instance default (or under `trusted_proxy` / `none` mode). See [Time zones](time-zones.md).
- Unreachable or stale instances show no heartbeat bars or certificate warnings, exactly like the dashboard.

For everyday interactive use, the regular dashboard offers the monitor table, certificate warning strip, filters, and display toggles.
