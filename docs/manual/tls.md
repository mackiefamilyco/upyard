# TLS to Uptime Kuma

Normal instance polling verifies the Uptime Kuma server's certificate against the system trust store. For private or self-signed certificates, pick **one** option per HTTPS instance, in this order of preference:

1. [`ca_file`](#option-1-private-ca-file) — trust your own CA; keeps full verification.
2. [`tls_fingerprint_sha256`](#option-2-pin-the-leaf-certificate) — pin the exact leaf certificate.
3. [`tls_skip_verify`](#option-3-last-resort-tls_skip_verify) — disable verification; flagged **TLS not verified** everywhere.

Redirects remain blocked in all cases, and plain HTTP still requires the explicit per-instance `allow_http: true` (which marks the instance **Insecure HTTP**).

## Option 1 — private CA file

Add the CA bundle that signed the Uptime Kuma certificate to the instance:

```json
{
  "name": "prod-kuma",
  "url": "https://kuma.internal.example",
  "api_key_file": "/run/secrets/prod_kuma_api_key",
  "ca_file": "/etc/upyard/kuma-ca.pem"
}
```

This retains hostname, chain, and validity checks, and renewals under the same CA keep working. Prefer this whenever you control the issuing CA.

The bundle is read with the same care as the rest of the TLS stack: it must be a **regular file** — symlinks are never followed (including dangling ones), and directories or FIFOs are refused — and it is **capped at 1 MiB**; larger files are rejected instead of truncated. No secret-file permissions are required, so a world-readable system or operator-installed bundle works as-is.

## Option 2 — pin the leaf certificate

Set `tls_fingerprint_sha256` to the SHA-256 of the Uptime Kuma leaf certificate's DER form — 64 hex digits, optionally colon-separated per byte:

```json
{
  "name": "edge-kuma",
  "url": "https://kuma-edge.example",
  "api_key_file": "/run/secrets/edge_kuma_api_key",
  "tls_fingerprint_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
}
```

Obtain the pin with:

```sh
openssl s_client -connect kuma-edge.example:443 -servername kuma-edge.example </dev/null \
  | openssl x509 -noout -fingerprint -sha256
```

Use the value after the `=` sign, verified independently with the server operator. An invalid pin prevents startup. A pin **overrides** `tls_skip_verify` and replaces hostname, chain, and validity checks, so **update the pin whenever the leaf changes — including renewals**. Dashboard and wall cards show the last matching certificate's expiry.

## Option 3 — last resort: `tls_skip_verify`

```json
{
  "name": "lab-kuma",
  "url": "https://kuma-lan.example",
  "api_key_file": "/run/secrets/lab_kuma_api_key",
  "tls_skip_verify": true
}
```

This disables certificate verification entirely: an attacker on the path could impersonate the server, steal the API key, or forge metrics. Startup and `upyard check` report the risk, and the dashboard flags the instance **TLS not verified** even when it is unreachable. Use it only for throwaway lab setups.

## Quick start and link URLs

- `serve --quick-start` accepts the same pin and skip fields inside `UPYARD_INSTANCES` (file paths such as `ca_file` are excluded there — quick start uses system CAs, a pin, or the skip flag).
- These TLS settings apply to the **polling origin only**. They do not affect the browser's verification of `link_url`, and they never weaken the dashboard listener itself. For TLS on the dashboard side, use a reverse proxy (recommended) or native `tls_cert_file`/`tls_key_file`.

!!! note "No proxy environment variables"
    Outbound polling intentionally ignores `HTTP_PROXY`/`HTTPS_PROXY`/`NO_PROXY`. Upyard connects directly to each configured origin.
