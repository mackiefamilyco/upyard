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

Upyard collects **no telemetry**, analytics, crash reports, or usage metrics and never phones home. Upyard contacts only your Uptime Kuma instances, plus api.github.com if you enable update_check.

When `update_check` is left at its default `false`, all outbound network requests go strictly to the Uptime Kuma instances explicitly configured by the operator (using `GET /metrics` only). When an operator explicitly sets `update_check: true`, Upyard additionally checks the public GitHub releases API for this repository at most once every 24 hours, identifies itself with a plain `upyard/<version>` User-Agent, caches the result in memory, fails silently, and sends no other data.

## Security Architecture

See [docs/security.md](docs/security.md) for the full threat model, read-only design guarantees, authentication modes, secret handling rules, MCP protections, and container hardening guidance.

## Support

Upyard is community-supported with no SLA. Security reports are triaged on a best-effort basis.
