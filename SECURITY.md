# Security Policy

## Reporting a Vulnerability

Please report security vulnerabilities privately using **GitHub Private Vulnerability Reporting** or the [SteadyHarden contact form](https://steadyharden.com/contact/):

1. Open this repository on GitHub.
2. Select the **Security** tab.
3. Click **Report a vulnerability** and submit the details privately.

Or use the [SteadyHarden contact form](https://steadyharden.com/contact/).

**Do not open public GitHub issues, pull requests, or discussions for security vulnerabilities.**

Please include:
- A clear description of the issue and affected component (web server, authentication, MCP server, metrics parser, configuration loader, or container image).
- Reproduction steps or a minimal proof of concept.
- Any suggested mitigations if known.

## Telemetry and Network Privacy

Upyard collects **no telemetry**, analytics, crash reports, or usage metrics and never phones home. Upyard is read-only toward your Uptime Kuma instances. By default, it contacts only those instances. It also contacts api.github.com if you enable update_check, and sends messages to the Discord or ntfy destinations you configure if you enable alerts. Both are off by default.

When `update_check` and `alerts.enabled` are both left at their default `false`, all outbound network requests go strictly to the Uptime Kuma instances explicitly configured by the operator (using `GET /metrics` only). When an operator explicitly sets `update_check: true`, Upyard additionally checks the public GitHub releases API for this repository at most once every 24 hours, identifies itself with a plain `upyard/<version>` User-Agent, caches the result in memory, fails silently, and sends no other data. When an operator enables `alerts` (off by default), Upyard also sends up/down messages to the Discord or ntfy destinations the operator configured, using a separate POST-only client. Each alert includes the instance name, the state, the time and, for monitor alerts unless the operator turns it off, the monitor name. These names may contain hostnames. Discord and any ntfy server you don't run yourself are third parties that will receive them. Batched messages and rate-limit summaries can also include counts and the configured message limit, and a standalone rate-limit summary contains only those counts and that limit. Each request also sends Upyard's version in its User-Agent. As with any web request, the destination can also see the IP address it comes from. What Discord or an ntfy operator does with this data is governed by their own terms and privacy policies. On an ntfy server without access control, including public topics on ntfy.sh, anyone who knows the topic name can read the messages, so use a hard-to-guess topic or an access-controlled one. See [docs/alerts.md](docs/alerts.md).

## First-run setup code

When no configuration exists, Upyard enters setup mode and serves only a browser setup page protected by a one-time code (160 bits, generated with `crypto/rand`) printed only to the logs, never to the web page. The code is kept in memory as a SHA-256 digest (nothing is stored at rest), compared in constant time, expires after 60 minutes, is single-use, and wrong entries are rate-limited (5 in a row lock entry for 15 minutes; 20 burn the code). All setup forms use CSRF tokens and Origin checks, the account and Uptime Kuma fields are only sent after the code is verified, and passwords and API keys are never echoed into HTML or logs. **Anyone who can read the container logs can claim setup, so keep the listener on a trusted network until setup is done.** Setup mode never opens while an admin exists, including across restarts and concurrent submissions. A config that already exists enters setup only with the explicit opt-in `-setup-existing-config` / `UPYARD_SETUP_EXISTING_CONFIG=true`, and then only to create the missing auth store without touching any existing file. See [docs/install.md](docs/install.md#browser-first-run-setup-v011).

## Security Architecture

See [docs/security.md](docs/security.md) for the full threat model, read-only design, authentication modes, secret handling rules, MCP protections, and container hardening guidance.

## Support

Upyard is community-supported with no SLA. Security reports are triaged on a best-effort basis.
