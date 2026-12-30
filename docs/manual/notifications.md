# Notifications

Upyard offers **opt-in desktop notifications** in the dashboard: when a monitor changes state, the browser can show an alert naming the monitor and its new status, and the tab title/favicon counts down monitors across filters.

!!! info "Off by default"
    Notifications are disabled until each user enables them with the dashboard toggle. The choice is stored in the browser's localStorage (`upyard-notifications`) — nothing is sent to a server.

## How to enable

1. Open the dashboard and use the desktop-notifications toggle (visible when the browser supports it).
2. Approve the browser's permission prompt. Browsers require a **secure context** — use HTTPS or `http://localhost` / `http://127.0.0.1`.
3. Keep the dashboard tab open. Notifications are delivered by the page itself; there is no background push service, so a closed or suspended tab cannot alert.

## Limitations to plan around

- **Tab must be open.** Browser tabs can suspend background polling or miss very short outages.
- **First poll sets the baseline.** The first fresh poll after opening the dashboard establishes the current state, so pre-existing outages do not alert.
- **Stale or unreachable instances stay silent.** Monitor changes while an instance is unreachable or stale do not trigger alerts (fail-safe state changes never fire notifications).
- **All instances count, even when filtered.** The tab count and alerts include every instance, not just the filtered view.
- **Per-browser setting.** Each browser stores its own consent; other viewers are unaffected.

!!! tip "Real alerting lives in Uptime Kuma"
    Configure Uptime Kuma's own notifications (e-mail, Slack, …) for production alerting. v0.2.0 also offers optional [webhook alerts](../alerts.md) to Discord or ntfy, which shouldn't be your only alerting either. Upyard desktop notifications are a convenience for an open dashboard tab, not an alerting pipeline.

## Related display options

The same toolbar offers **Down only** (`?status=down`) and an instance filter (`?instance=<name>`); both keep instance health and totals visible. **Compact** display and collapsible per-instance monitor groups are also per-browser preferences remembered across refreshes and filters. Each **Monitors** button shows a minus (−) when that instance’s monitors are expanded and a plus (+) when they are collapsed. The button supports keyboard activation with Enter or Space. Bookmarks such as `/?status=down&instance=Demo` restore a filtered view directly.
