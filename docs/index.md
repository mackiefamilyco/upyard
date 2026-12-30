# Upyard documentation

**Upyard™ by SteadyHarden™** is a free, open-source, self-hosted, **read-only** dashboard that combines several [Uptime Kuma](https://github.com/louislam/uptime-kuma) instances into one view. It ships as a single static binary or a hardened, non-root container image, polls each instance's Prometheus `/metrics` endpoint with an API key, and never writes to Uptime Kuma.

Upyard stays read-only toward your Uptime Kuma instances. It contacts api.github.com only if you enable update_check, and it sends messages to the Discord or ntfy destinations you configure only if you enable alerts (off by default). Update checks and alerts are both off by default, and Upyard sends nothing to api.github.com or to any alert destination unless you enable them.

This documentation describes Upyard v0.1.0, an early release. Upyard is community-supported via [GitHub issues](https://github.com/mackiefamilyco/upyard/issues), with no SLA or guaranteed response time. It is provided under the [MIT License](https://github.com/mackiefamilyco/upyard/blob/main/LICENSE), "as is", without warranty of any kind. This manual covers setup, day-to-day operation, deeper guides, and reference material:

<div class="grid cards" markdown>

-   :material-rocket-launch-outline: __Start with the manual__

    ---

    Install Upyard with Docker Compose or the plain binary, run the first-run wizard, tune the configuration, and operate it day to day.

    [Read the manual](manual/installation.md){ .md-button }

-   :material-shield-outline: __Put it online safely__

    ---

    Keep Upyard on loopback or an internal network and put a TLS reverse proxy in front. Copy-paste Caddy, Traefik and nginx + certbot setups.

    [Reverse proxy guide](reverse-proxy.md){ .md-button }

-   :material-account-key-outline: __Sign in and recover__

    ---

    Password login, optional passkeys and TOTP 2FA, trusted-proxy authentication, and local operator recovery when credentials are lost.

    [Authentication](authentication.md){ .md-button } [Recovery](recovery.md){ .md-button }

-   :material-file-cog-outline: __Look up a setting__

    ---

    The complete configuration reference: every top-level field, the `auth`, `audit`, `mcp` and `instances` objects, file permission rules and environment overrides.

    [Configuration reference](configuration.md){ .md-button }

</div>

![Upyard dashboard, light theme, showing summary counts, instance health cards, certificate warnings and a down-first monitor table with heartbeat bars.](screenshots/dashboard-light.png)

## The manual

1. [Installation](manual/installation.md) — Docker Compose and plain-binary installs, prerequisites, health checks
2. [First-run wizard](manual/init-wizard.md) — `upyard init`, interactive and scripted
3. [Configuration](manual/configuration.md) — config file rules and the settings that matter most
4. [TLS to Uptime Kuma](manual/tls.md) — private CAs, certificate pinning, last-resort verification bypass
5. [Notifications](manual/notifications.md) — opt-in desktop notifications and their limits
6. [Wall mode](manual/wall-mode.md) — the always-on kiosk view at `/?view=wall`
7. [Update checks & upgrades](manual/upgrades.md) — opt-in update checks and how to upgrade safely
8. [Backup & restore](manual/backup-restore.md) — what to back up and how to restore it
9. [Password reset](manual/password-reset.md) — operator CLI recovery, no web reset
10. [Troubleshooting](manual/troubleshooting.md) — common failures and fixes
11. [FAQ](manual/faq.md) — short answers to frequent questions
12. [Time zones](manual/time-zones.md) — how Upyard handles time

## More resources

- [Install guide (copy-paste scripts)](install.md) — the long-form installation guide with complete setup and rotation scripts
- [Passkeys](passkeys.md) and [Two-factor authentication](two-factor.md) — stronger sign-in
- [Read-only MCP server](mcp.md) — query Upyard from MCP clients
- [Security model](security.md) — how Upyard is designed to protect your data
- [Project homepage](https://steadyharden.com/upyard/) and [GitHub repository](https://github.com/mackiefamilyco/upyard)

Upyard, by SteadyHarden is an independent project by Mackie Family Co. LLC. It is not affiliated with, endorsed by, or sponsored by Uptime Kuma or its maintainers.
