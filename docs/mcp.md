# Read-Only MCP Server

Upyard includes a **read-only** Model Context Protocol (MCP) server in the same binary. It exposes only sanitized, read-only monitor and instance state and never modifies Uptime Kuma or returns API keys, tokens, password hashes, or credential-bearing URLs. An MCP client you connect can read this monitoring data and may send it to its own services, including an AI provider, under that client's settings.

## Modes of Operation

### 1. Stdio Mode (`upyard mcp`, default)

Run `upyard mcp` directly from an MCP host/client:

```bash
upyard mcp -config /etc/upyard/config.json
```

- Speaks newline-delimited JSON-RPC 2.0 on `stdin`/`stdout`.
- Writes all logs exclusively to `stderr`.
- **Standalone**: does not start the web dashboard or bind any network port.
- **On-demand polling with 60-second cache**: polls configured Uptime Kuma instances on demand when tools are called, and caches each instance's result (success or failure) for at least `60s` (`max(poll_interval, 60s)`) so repeated tool calls never exceed Uptime Kuma's 60 req/min rate limit.

Example MCP client configuration:

```json
{
  "mcpServers": {
    "upyard": {
      "command": "/usr/local/bin/upyard",
      "args": ["mcp", "-config", "/etc/upyard/config.json"]
    }
  }
}
```

### 2. Optional MCP over HTTP (`/mcp`, disabled by default)

MCP over HTTP is disabled unless `mcp.http_enabled` is explicitly set to `true` in the config file used by `upyard serve`.

When enabled inside `upyard serve`, `/mcp` reuses the background poller's in-memory `state.Store` directly (no extra polling of Uptime Kuma).

#### Configuration Example (Shared Listener or Separate Listener)

```json
{
  "listen_addr": "127.0.0.1:8080",
  "mcp": {
    "http_enabled": true,
    "listen_addr": "127.0.0.1:8081",
    "bearer_token_file": "/etc/upyard/mcp-bearer.token",
    "allowed_hosts": ["127.0.0.1:8081", "localhost:8081"],
    "allowed_origins": ["https://mcp-client.example.com"]
  },
  "instances": [ ... ]
}
```

- Set `"listen_addr": ""` (or omit it) under `mcp` to mount `POST /mcp` on the main dashboard listener (inheriting native TLS if configured).
- Set `"listen_addr": "127.0.0.1:8081"` to serve `POST /mcp` on a dedicated hardened HTTP listener.
- **Fail-closed non-loopback rule**: If `mcp.listen_addr` is non-loopback (e.g. `0.0.0.0:8081`), Upyard refuses to start unless either:
  - dedicated TLS is configured via `mcp.tls_cert_file` and `mcp.tls_key_file` (`0600`),
  - top-level `tls_cert_file` and `tls_key_file` are configured (inherited by the dedicated MCP listener), or
  - `"behind_tls_proxy": true` is explicitly set under `mcp` to acknowledge a TLS-terminating trusted reverse proxy in front of the listener.
- Generate a strong random bearer token with `openssl rand -hex 32` (minimum accepted length of 32 bytes after trimming whitespace) and store it in a `0600` file (`bearer_token_file`) or an environment variable (`bearer_token_env`).

#### HTTP Security Controls Enforced on `/mcp`

1. **Method enforcement**: Only `POST` is accepted (`405 Method Not Allowed` otherwise).
2. **Host allowlist**: Every request's `Host` header must match `mcp.allowed_hosts` (prevents DNS rebinding; `403 Forbidden` otherwise).
3. **Origin allowlist**: Whenever an `Origin` header is present on the request, it must be non-empty, not `"null"`, and an exact match in `mcp.allowed_origins` (`403 Forbidden` otherwise). Non-browser MCP clients that omit `Origin` are permitted.
4. **Constant-time bearer authentication with throttling**: Requires `Authorization: Bearer <token>`, verified with SHA-256 + `subtle.ConstantTimeCompare` (`401 Unauthorized` otherwise). Failed attempts are tracked atomically per direct peer IP with exponential backoff after 5 failures (`429 Too Many Requests` + `Retry-After`).
5. **Request body cap**: Maximum `64 KiB` (`413 Request Entity Too Large` if exceeded).
6. **Security headers**: `Content-Security-Policy: default-src 'none'`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, `Cache-Control: no-store`.

## Supported Protocol Subset

- `initialize`
- `notifications/initialized` (returns no response on stdio; `202 Accepted` on HTTP)
- `ping`
- `tools/list`
- `tools/call`

## Read-Only Tools

Every tool declares `annotations.readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, and `openWorldHint: false`.

### `list_instances`
Lists all configured Uptime Kuma instances with `name`, `status` (`"reachable"` or `"unreachable"`), `stale`, `last_poll`, `last_success`, `error_class`, and `monitor_count`. Takes no arguments.

### `list_monitors`
Lists monitors sorted down-first (`down`, `pending`, `unknown`, `maintenance`, `up`). Monitors belonging to an unreachable or stale instance are always reported with `status: "unknown"`, never `"up"`.

Optional arguments:
- `instance` (string): Configured instance **NAME** only.
- `status` (string): One of `down`, `pending`, `unknown`, `maintenance`, `up`.
- `name` (string): Case-insensitive monitor name substring.
- `limit` (integer): `1`–`500` (default `100`).
- `offset` (integer): `>= 0` (default `0`).

### `get_monitor`
Returns detailed status, certificate fields, uptime ratios, sanitized tags, and bounded in-memory status history for one monitor.

Arguments:
- `instance` (string, **required**): Configured instance **NAME** only.
- `id` (string, optional): Monitor ID.
- `name` (string, optional): Exact monitor name.

At least one of `id` or `name` is required.

### `summary`
Returns aggregate monitor counts (`down`, `pending`, `unknown`, `maintenance`, `up`, `total_monitors`) and instance reachability counts (`instances_reachable`, `instances_unreachable`, `total_instances`).

Optional arguments:
- `instance` (string): Configured instance **NAME** only.

## Strict Instance Name Validation (SSRF Protection)

Every `instance` argument must match a configured instance name from your configuration file (`^[A-Za-z0-9._-]{1,64}$`). Anything that looks like a URL (`https://...`), `host:port`, path (`/metrics`, `../...`), query/fragment, or unconfigured name is rejected with JSON-RPC error `-32602` (`invalid_arguments`). Upyard never constructs outbound URLs from MCP tool arguments.
