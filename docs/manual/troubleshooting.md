# Troubleshooting

### Startup and configuration

**`refusing to start: non-loopback listen_addr requires authentication`**
Binding `0.0.0.0:8080`, `:8080`, or a LAN IP without auth fails closed. Set `auth.mode` to `"password"` or `"trusted_proxy"`, or bind loopback and use a reverse proxy.

**`refusing to overwrite existing file …` (from `upyard init`)**
The wizard never replaces a config, auth store, store key, or key file. If a previous run was interrupted, restore the complete set from your [backup](backup-restore.md) or delete the leftovers only when you have a private backup.

**`upyard init` reports an unsafe data directory**
Before writing, the wizard requires the config's directory to be a real directory (no symlinks — including dangling ones and trailing-slash paths) owned by the running user with mode `0700`. If the error names a symlinked parent component, pass the real path instead (resolve it with `realpath` or `pwd -P`): ancestor symlinks are accepted only when owned by root or you and held in a directory that only root or you can write to (or a sticky one such as `/tmp`). Apply the fix from the error itself — `chmod 0700 <dir>`, `chown <uid> <dir>`, or move the data into a fresh `mkdir -m 0700` directory — then re-run. The wizard never changes an existing directory for you; existing files inside a safe directory are left untouched.

**`ca_file` read errors at startup or in `upyard check`**
A `ca_file` must be a regular file of at most 1 MiB and is never read through a symlink (a directory, FIFO, or symlink fails with a named fix). Replace the symlink with the real bundle, trim bundles larger than 1 MiB to the certificates you actually trust, and keep world-readable CA bundles as-is — no `0600` requirement applies to public CA files. Secret files such as `api_key_file` still need `0600`; see the next entry.

**Secret or config file permission errors**
Every config and secret file must be a regular file with no group/other bits (`0600` or `0400`, no symlinks), owned by the running user (UID `65532` in Docker). `chmod 0600 <file>` and fix ownership; see the [configuration rules](configuration.md#file-rules).

**`unknown field` in the config at startup**
The loader rejects unknown JSON fields. Check for typos against the [configuration reference](../configuration.md); quick start reads instance settings from `UPYARD_INSTANCES`, not a file.

**Secure-cookie problems on plain HTTP**
`cookie_secure: true` (the default in the wizard and examples) works over HTTPS and on `http://127.0.0.1` / `http://localhost` in modern browsers. For plain HTTP on another host or LAN IP, set `cookie_secure: false` — and prefer fixing the exposure with TLS instead.

### Polling and status

**An instance shows `unreachable` and all its monitors `unknown`**
The instance did not answer, or its last success is older than `3 × poll_interval` (stale). Check the Uptime Kuma URL and network path, then run `upyard check -config /path/to/config.json` for per-instance diagnostics. This fail-safe behavior is deliberate — stale data is never shown as `up`.

**`upyard check` reports HTTP 401/403**
Authentication failure against `/metrics`: wrong or revoked API key, or the key file is unreadable by the service user.

**`upyard check` reports an unsupported/unknown Uptime Kuma version**
The `/metrics` response was not recognized. On **Uptime Kuma v3** the endpoint is disabled by default — enable it in Uptime Kuma settings. Behind a reverse proxy, confirm `/metrics` is routed to Uptime Kuma.

**TLS verification errors to a private Uptime Kuma**
Use `ca_file` for your private CA, or pin the leaf with `tls_fingerprint_sha256`. If a pin suddenly fails after a renewal, update it. Last resort only: `tls_skip_verify: true` (flagged **TLS not verified**). See [TLS to Uptime Kuma](tls.md).

**Uptime Kuma sits behind an outbound corporate proxy**
`HTTP_PROXY`/`HTTPS_PROXY` are ignored for instance polling by design. Give Upyard direct network access to each Uptime Kuma origin.

### Web UI and containers

**Desktop notifications never fire**
The tab must be open, the browser must have granted permission (secure context required), the first fresh poll must have established a baseline, and stale/unreachable instances do not alert. Use Uptime Kuma's own notifications for real alerting — see [Notifications](notifications.md).

**Container health check unhealthy**
The image ships no shell or curl; use the built-in `upyard healthcheck` command (as in the Compose example), which calls `GET /healthz` on the configured listen address. Verify `UPYARD_CONFIG`/`UPYARD_LISTEN_ADDR` point where you expect inside the container.

**Quick-start initialization was interrupted**
If the first password prompt never completed, re-run the quick start. If files were partially written, stop the container and restore the **entire** volume from a private backup — never delete individual files. Recovery on a stopped volume uses `admin reset-password --quick-start --user admin`; see [Password reset](password-reset.md).

**"I lost my password / passkey / 2FA device"**
There is no web reset. Use the operator CLI: [Password reset](password-reset.md) and the [operator recovery guide](../recovery.md).

Still stuck? Run `upyard check` first — its per-instance diagnostics cover URL, authentication, TLS, and version problems — then review the startup log and audit log. Times in both are UTC (see [Time zones](time-zones.md)). If you need more help, open a [GitHub issue](https://github.com/mackiefamilyco/upyard/issues). Upyard is an early release and is community-supported, with no SLA or guaranteed response time. It is provided under the [MIT License](https://github.com/mackiefamilyco/upyard/blob/main/LICENSE), "as is", without warranty of any kind.
