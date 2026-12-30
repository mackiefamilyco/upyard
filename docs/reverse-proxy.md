# Running Upyard Behind a Reverse Proxy

> **LAN only / use a VPN.** Upyard is designed for private, operator-scale use: keep it on `127.0.0.1` or an internal Docker network, reachable only from your LAN, a VPN (**WireGuard**, **Tailscale**), or a zero-trust access proxy (**Cloudflare Access**). If you cannot name everyone who could reach the dashboard, put it behind a VPN instead of exposing a reverse proxy publicly.

> **Do not expose Upyard raw to the internet.** Never publish port `8080` directly to `0.0.0.0` on a public server without HTTPS and authentication. Always place Upyard behind a TLS-terminating reverse proxy (below), or keep it completely private behind a VPN (**WireGuard**, **Tailscale**) or zero-trust access proxy (**Cloudflare Access**).

If you only need private access for yourself or a small team, a mesh VPN like **Tailscale** or **WireGuard** (or **Cloudflare Access** with no open inbound firewall ports) is often simpler and helps reduce public exposure compared to exposing a reverse proxy on ports `80`/`443`.

If you do want browser access over HTTPS at a domain like `https://upyard.example.com`, pick one of the three setups below. Copy-paste files for every example are also available in [docs/examples/reverse-proxy/](https://github.com/mackiefamilyco/upyard/tree/main/docs/examples/reverse-proxy).

## Two Authentication Choices

Every reverse-proxy example below keeps Upyard on `127.0.0.1:8080` (bare metal) or on an internal Docker network with **no published port** on the `upyard` service, and shows both authentication modes:

1. **Built-in username + password login (`auth.mode: "password"`)** — Upyard renders its own login page using `auth.username` (default `"admin"`), Argon2id password hashing (`auth.password_hash_file` or `auth.store_file`), rate limiting, and `cookie_secure: true`. Your reverse proxy only terminates HTTPS and forwards traffic to port `8080`.
2. **Proxy authentication (`auth.mode: "trusted_proxy"`)** — Your reverse proxy (or an SSO forward-auth service such as Authelia, Authentik, or oauth2-proxy) authenticates every user and sets a header such as `Remote-User`. Upyard checks that the direct TCP connection comes from a CIDR in `auth.trusted_proxies` (never `X-Forwarded-For`) and verifies `auth.required_header` is non-empty.

> **Client IP resolution in `password` mode:** Behind a reverse proxy every request arrives from the proxy's IP, so without `auth.trusted_proxies` all users share one login-rate-limit bucket and one audit `client_net`. Add your proxy's CIDR to `auth.trusted_proxies` — as narrow as possible (`127.0.0.1/32` for a same-host proxy, or the proxy's own address such as `192.0.2.10/32` for a container IP) — so Upyard resolves each client's real IP from the `X-Forwarded-For` entries the proxy appends. In `password` mode `trusted_proxies` never authenticates anyone (built-in password login stays the only auth, and `required_header` remains invalid); it only controls which peers' `X-Forwarded-For` is trusted for the client IP. Never use `0.0.0.0/0`. All password-mode examples below set it.

For all examples use a regular `config.json` owned by the service user with mode `0600`. For Docker, use the [Compose setup](install.md#configured-deployment) to create `config/config.json` as UID 65532 with mode `0400`.

> **Critical rule for `trusted_proxy` mode:** Your proxy **must** authenticate every user and **must** overwrite/strip any client-supplied `Remote-User` header (or your configured `auth.required_header`) before forwarding to Upyard. Set `X-Forwarded-Proto` and `X-Forwarded-For` at the proxy (Caddy and Traefik do this automatically; the nginx examples set them explicitly) — Upyard never trusts inbound copies of the auth header.

> **Passkeys behind a proxy:** passkey RP ID and allowed origins come from configuration only, never from request headers. For passkeys to work at `https://upyard.example.com`, set top-level `public_url: "https://upyard.example.com"` (or explicit `auth.passkeys.rp_id` + `rp_origins`) in `config.json`. Without it, passkeys are limited to `localhost` / `127.0.0.1` / `::1` origins. See [docs/passkeys.md](passkeys.md).

> **HSTS:** every example below leaves the `Strict-Transport-Security` header **commented out on purpose**. Enable it (uncomment) only after HTTPS works end-to-end for the domain and every subdomain you plan to serve — enabling too early can permanently lock browsers out of plain-HTTP variants.

> **CSRF Origin scheme:** browsers send `Origin: https://upyard.example.com` even though the proxy talks plain HTTP to Upyard, and that keeps working. Upyard rejects an Origin whose scheme differs from the known external scheme: set `public_url` to the HTTPS address (recommended), or list the proxy's address in `auth.trusted_proxies` and have it send `X-Forwarded-Proto` (it is trusted only from those peers). With neither, the scheme is unknown and Upyard accepts an `http` or `https` Origin for the same host. See [authentication](authentication.md).

---

## 1. Caddy (Simplest — Automatic HTTPS, Recommended)

Caddy obtains and renews Let's Encrypt TLS certificates automatically with almost zero configuration.

### Option 1A: Caddy + Upyard Built-in Username/Password Login

Keep Upyard bound to `127.0.0.1:8080` (no public port):

`config.json` ([docs/examples/reverse-proxy/caddy/config.password.json](examples/reverse-proxy/caddy/config.password.json)):

```json
{
  "listen_addr": "127.0.0.1:8080",
  "poll_interval": "60s",
  "request_timeout": "10s",
  "history_length": 60,
  "auth": {
    "mode": "password",
    "username": "admin",
    "password_hash_file": "/etc/upyard/password.hash",
    "trusted_proxies": ["127.0.0.1/32"],
    "session_ttl": "12h",
    "cookie_secure": true
  },
  "instances": [
    {
      "name": "prod-kuma",
      "url": "https://kuma.example.com",
      "api_key_file": "/etc/upyard/prod-kuma.key"
    }
  ]
}
```

`trusted_proxies` is `127.0.0.1/32` because Caddy runs on the same host here; it only enables real client-IP resolution from `X-Forwarded-For` for rate limiting and audit (see the note at the top of this page) and does not change authentication. If Caddy runs on a different host, use that host's exact IP/CIDR instead — never `0.0.0.0/0`.

`Caddyfile` ([docs/examples/reverse-proxy/caddy/Caddyfile](examples/reverse-proxy/caddy/Caddyfile)):

```caddyfile
upyard.example.com {
	# HSTS: keep commented out until HTTPS works for this domain AND every
	# subdomain you plan to serve. Enabling too early can lock users out.
	# header Strict-Transport-Security "max-age=31536000; includeSubDomains"

	# Caddy sets X-Forwarded-Proto and X-Forwarded-For automatically.
	reverse_proxy 127.0.0.1:8080
}
```

Caddy automatically obtains a certificate for `upyard.example.com`, redirects HTTP to HTTPS, and preserves the `Host` header so Upyard's same-origin CSRF check and `Secure` session cookies work out of the box.

### Option 1B: Caddy + Proxy Authentication (`trusted_proxy`)

Generate a bcrypt hash for Caddy's `basic_auth` (or replace `basic_auth` with Caddy's `forward_auth` pointing to Authelia/Authentik):

```bash
caddy hash-password
```

`config.json` ([docs/examples/reverse-proxy/caddy/config.trusted-proxy.json](examples/reverse-proxy/caddy/config.trusted-proxy.json)):

```json
{
  "listen_addr": "127.0.0.1:8080",
  "poll_interval": "60s",
  "request_timeout": "10s",
  "history_length": 60,
  "auth": {
    "mode": "trusted_proxy",
    "trusted_proxies": ["127.0.0.1/32"],
    "required_header": "Remote-User"
  },
  "instances": [
    {
      "name": "prod-kuma",
      "url": "https://kuma.example.com",
      "api_key_file": "/etc/upyard/prod-kuma.key"
    }
  ]
}
```

`Caddyfile` ([docs/examples/reverse-proxy/caddy/Caddyfile.trusted-proxy](examples/reverse-proxy/caddy/Caddyfile.trusted-proxy)):

```caddyfile
upyard.example.com {
	# HSTS: keep commented out until HTTPS works for this domain AND every
	# subdomain you plan to serve. Enabling too early can lock users out.
	# header Strict-Transport-Security "max-age=31536000; includeSubDomains"

	basic_auth {
		# Replace with the output of `caddy hash-password`
		admin $2a$14$REPLACE_WITH_CADDY_HASH_PASSWORD_OUTPUT
	}

	reverse_proxy 127.0.0.1:8080 {
		# Caddy sets X-Forwarded-Proto and X-Forwarded-For automatically.

		# Strip any client-supplied Remote-User header first, then set it to
		# the user authenticated by this proxy so clients cannot spoof it.
		header_up -Remote-User
		header_up Remote-User {http.auth.user.id}
	}
}
```

> If Caddy runs on a separate proxy host or dedicated Docker network instead of localhost, replace `127.0.0.1/32` in `trusted_proxies` with the exact proxy IP/CIDR (for example `192.0.2.10/32`).

---

## 2. Traefik (Docker Labels + Let's Encrypt)

> **Docker socket warning:** the Traefik examples below mount `/var/run/docker.sock` so Traefik can discover container labels. That socket is **root-equivalent on the Docker host** — any process that reaches it can start privileged containers and read or modify any volume, and the `:ro` mount flag does not make the Docker API read-only. Isolate this setup (dedicated Docker host or VM, no other workloads), or replace the socket provider with a hardened alternative: a socket proxy such as `tecnativa/docker-socket-proxy` (allow only `CONTAINERS`/`NETWORKS` read APIs, never `EXEC`/`POST`), or Traefik's `file` provider with hand-written route configs and no socket at all.

In Docker Compose, put `traefik` and `upyard` on a dedicated Docker network (`upyard_internal`) and **do not add a `ports:` block to `upyard`**. Only Traefik publishes ports `80` and `443`.

Inside the container, Upyard listens on `0.0.0.0:8080` so Traefik can reach it over the internal Docker network, while remaining unreachable from the host or internet.

> Replace `<DIGEST>` with the signed index digest hex from the release notes or [build from source](install.md#build-from-source). Replace `<your-email>` with your Let's Encrypt contact address.

### Option 2A: Traefik + Upyard Built-in Username/Password Login

Create the writable host directory with `install -d -m 0700 -o 65532 -g 65532 ./data` for passkeys, TOTP state and audit logs. For a new installation, follow the [store key setup](install.md) to create `./secrets/store.key` owned by UID/GID 65532:65532 with mode 0400. Mount it read-only and keep it with your backups. Reuse the original key for an existing store.

`config.json` ([docs/examples/reverse-proxy/traefik/config.password.json](examples/reverse-proxy/traefik/config.password.json)):

```json
{
  "listen_addr": "0.0.0.0:8080",
  "poll_interval": "60s",
  "request_timeout": "10s",
  "history_length": 60,
  "auth": {
    "mode": "password",
    "username": "admin",
    "password_hash_file": "/run/secrets/upyard_password_hash",
    "store_file": "/var/lib/upyard/auth/auth.json",
    "store_key_file": "/run/secrets/upyard_store_key",
    "passkeys": { "enabled": true, "rp_display_name": "Upyard" },
    "trusted_proxies": ["192.0.2.10/32"],
    "session_ttl": "12h",
    "cookie_secure": true
  },
  "audit": {
    "file": "/var/lib/upyard/audit/audit.log",
    "retention_days": 90
  },
  "instances": [
    {
      "name": "prod-kuma",
      "url": "https://kuma.example.com",
      "api_key_file": "/run/secrets/prod_kuma_api_key"
    }
  ]
}
```

`trusted_proxies` is pinned to the Traefik container IP (`192.0.2.10/32`) assigned in the Compose file below, so Upyard resolves each client's real IP from `X-Forwarded-For` for rate limiting and audit without trusting anything else on the Docker network (see the note at the top of this page). It does not change authentication.

`compose.yml` ([docs/examples/reverse-proxy/traefik/compose.password.yml](examples/reverse-proxy/traefik/compose.password.yml)):

```yaml
services:
  traefik:
    image: traefik:v3.3
    restart: unless-stopped
    command:
      - "--providers.docker=true"
      - "--providers.docker.exposedbydefault=false"
      - "--entrypoints.web.address=:80"
      - "--entrypoints.web.http.redirections.entrypoint.to=websecure"
      - "--entrypoints.web.http.redirections.entrypoint.scheme=https"
      - "--entrypoints.websecure.address=:443"
      - "--certificatesresolvers.letsencrypt.acme.tlschallenge=true"
      - "--certificatesresolvers.letsencrypt.acme.email=<your-email>"
      - "--certificatesresolvers.letsencrypt.acme.storage=/letsencrypt/acme.json"
    ports:
      - "80:80"
      - "443:443"
    volumes:
      # SECURITY: docker.sock is root-equivalent on the host; :ro is NOT a real
      # read-only boundary. Isolate this host, or use docker-socket-proxy / the
      # Traefik file provider instead (see the warning at the top of section 2).
      - /var/run/docker.sock:/var/run/docker.sock:ro
      - ./letsencrypt:/letsencrypt
    networks:
      upyard_internal:
        # Pin Traefik's IP so auth.trusted_proxies in config.json can be a
        # single /32 (192.0.2.10/32) for client-IP resolution in password mode.
        ipv4_address: 192.0.2.10

  upyard:
    # Replace <DIGEST> with the signed release index digest (64 hex characters).
    image: ghcr.io/mackiefamilyco/upyard:0.1.0@sha256:<DIGEST>
    restart: unless-stopped
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - "no-new-privileges:true"
    tmpfs:
      - /tmp:noexec,nosuid,nodev,size=16m
    healthcheck:
      test: ["CMD", "/usr/local/bin/upyard", "healthcheck"]
      interval: 30s
      timeout: 5s
      retries: 3
      start_period: 10s
    # No published ports — reachable only through Traefik on upyard_internal.
    environment:
      # Upyard stores, compares and logs times in UTC; the container defaults
      # to UTC. Set TZ only to change the container clock, not log timestamps.
      # TZ: Europe/Berlin
      UPYARD_CONFIG: /etc/upyard/config.json
    volumes:
      - ./config.json:/etc/upyard/config.json:ro
      - ./data:/var/lib/upyard
      - ./secrets/store.key:/run/secrets/upyard_store_key:ro
      - ./secrets/password.hash:/run/secrets/upyard_password_hash:ro
      - ./secrets/prod-kuma.key:/run/secrets/prod_kuma_api_key:ro
    networks:
      - upyard_internal
    labels:
      - "traefik.enable=true"
      - "traefik.docker.network=upyard_internal"
      - "traefik.http.routers.upyard.rule=Host(`upyard.example.com`)"
      - "traefik.http.routers.upyard.entrypoints=websecure"
      - "traefik.http.routers.upyard.tls.certresolver=letsencrypt"
      # Traefik sets X-Forwarded-Proto and X-Forwarded-For automatically.
      # HSTS: keep commented out until HTTPS works end-to-end for this domain AND
      # every subdomain you plan to serve. Enabling too early can lock users out.
      # - "traefik.http.middlewares.upyard-sts.headers.stsseconds=31536000"
      # - "traefik.http.middlewares.upyard-sts.headers.stsincludesubdomains=true"
      # Then add upyard-sts to traefik.http.routers.upyard.middlewares.
      - "traefik.http.services.upyard.loadbalancer.server.port=8080"

networks:
  upyard_internal:
    # Fixed subnet so the Traefik container IP above is stable.
    # TEST-NET-1 (RFC 5737) is for documentation. Substitute an unused
    # private subnet and update ipv4_address and trusted_proxies together.
    ipam:
      config:
        - subnet: 192.0.2.0/24
```

### Option 2B: Traefik + Proxy Authentication (`trusted_proxy`)

Assign a fixed subnet to `upyard_internal` (using `192.0.2.0/24` from TEST-NET-1 (RFC 5737) here — replace with a private RFC 1918 subnet on your host if needed) and configure Traefik's `basicAuth` (or `forwardAuth` for Authelia/Authentik) to set `Remote-User`. Restrict `auth.trusted_proxies` to the Traefik container IP **only** (`192.0.2.10/32` below) — never the whole subnet and never `0.0.0.0/0`:

`config.json` ([docs/examples/reverse-proxy/traefik/config.trusted-proxy.json](examples/reverse-proxy/traefik/config.trusted-proxy.json)):

```json
{
  "listen_addr": "0.0.0.0:8080",
  "poll_interval": "60s",
  "request_timeout": "10s",
  "history_length": 60,
  "auth": {
    "mode": "trusted_proxy",
    "trusted_proxies": ["192.0.2.10/32"],
    "required_header": "Remote-User"
  },
  "instances": [
    {
      "name": "prod-kuma",
      "url": "https://kuma.example.com",
      "api_key_file": "/run/secrets/prod_kuma_api_key"
    }
  ]
}
```

`compose.yml` ([docs/examples/reverse-proxy/traefik/compose.trusted-proxy.yml](examples/reverse-proxy/traefik/compose.trusted-proxy.yml)):

```yaml
services:
  traefik:
    image: traefik:v3.3
    restart: unless-stopped
    command:
      - "--providers.docker=true"
      - "--providers.docker.exposedbydefault=false"
      - "--entrypoints.web.address=:80"
      - "--entrypoints.web.http.redirections.entrypoint.to=websecure"
      - "--entrypoints.web.http.redirections.entrypoint.scheme=https"
      - "--entrypoints.websecure.address=:443"
      - "--certificatesresolvers.letsencrypt.acme.tlschallenge=true"
      - "--certificatesresolvers.letsencrypt.acme.email=<your-email>"
      - "--certificatesresolvers.letsencrypt.acme.storage=/letsencrypt/acme.json"
    ports:
      - "80:80"
      - "443:443"
    volumes:
      # SECURITY: docker.sock is root-equivalent on the host; :ro is NOT a real
      # read-only boundary. Isolate this host, or use docker-socket-proxy / the
      # Traefik file provider instead (see the warning at the top of section 2).
      - /var/run/docker.sock:/var/run/docker.sock:ro
      - ./letsencrypt:/letsencrypt
    networks:
      upyard_internal:
        ipv4_address: 192.0.2.10

  upyard:
    # Replace <DIGEST> with the signed release index digest (64 hex characters).
    image: ghcr.io/mackiefamilyco/upyard:0.1.0@sha256:<DIGEST>
    restart: unless-stopped
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - "no-new-privileges:true"
    tmpfs:
      - /tmp:noexec,nosuid,nodev,size=16m
    healthcheck:
      test: ["CMD", "/usr/local/bin/upyard", "healthcheck"]
      interval: 30s
      timeout: 5s
      retries: 3
      start_period: 10s
    # No published ports — reachable only through Traefik on upyard_internal.
    environment:
      # Upyard stores, compares and logs times in UTC; the container defaults
      # to UTC. Set TZ only to change the container clock, not log timestamps.
      # TZ: Europe/Berlin
      UPYARD_CONFIG: /etc/upyard/config.json
    volumes:
      - ./config.json:/etc/upyard/config.json:ro
      - ./secrets/prod-kuma.key:/run/secrets/prod_kuma_api_key:ro
    networks:
      - upyard_internal
    labels:
      - "traefik.enable=true"
      - "traefik.docker.network=upyard_internal"
      - "traefik.http.routers.upyard.rule=Host(`upyard.example.com`)"
      - "traefik.http.routers.upyard.entrypoints=websecure"
      - "traefik.http.routers.upyard.tls.certresolver=letsencrypt"
      # Traefik sets X-Forwarded-Proto and X-Forwarded-For automatically.
      # HSTS: keep commented out until HTTPS works end-to-end for this domain AND
      # every subdomain you plan to serve. Enabling too early can lock users out.
      # - "traefik.http.middlewares.upyard-sts.headers.stsseconds=31536000"
      # - "traefik.http.middlewares.upyard-sts.headers.stsincludesubdomains=true"
      # Then add upyard-sts to traefik.http.routers.upyard.middlewares.
      - "traefik.http.routers.upyard.middlewares=upyard-strip,upyard-auth"
      # Replace with an htpasswd-generated bcrypt entry (escape $ as $$ in Compose).
      - "traefik.http.middlewares.upyard-auth.basicauth.users=admin:$$2y$$10$$REPLACE_WITH_BCRYPT_HASH"
      # Drop client-supplied identity before basicAuth sets Remote-User.
      - "traefik.http.middlewares.upyard-strip.headers.customrequestheaders.Remote-User="
      - "traefik.http.middlewares.upyard-auth.basicauth.headerField=Remote-User"
      - "traefik.http.services.upyard.loadbalancer.server.port=8080"

networks:
  upyard_internal:
    ipam:
      config:
        - subnet: 192.0.2.0/24
```

> Tip: For stronger SSO (passkeys/OIDC/2FA at the proxy layer), replace `basicauth` with a Traefik `forwardauth` middleware pointing at Authelia or Authentik and copy `Remote-User` via `authResponseHeaders=Remote-User`. Keep `trusted_proxies` scoped to the Traefik container IP (`192.0.2.10/32`) — never the whole Docker subnet or `0.0.0.0/0`.

---

## 3. nginx + Certbot

Keep Upyard bound strictly to `127.0.0.1:8080` so nothing outside the host can bypass nginx.

### Step 1: Obtain a Certificate with Certbot

Install `nginx` and `certbot` (`python3-certbot-nginx`), point DNS at the host and enable only an HTTP site with `listen 80` and `server_name upyard.example.com`. Check that port 80 is reachable and nginx is running. Obtain the certificate before installing either 443 block below.

```bash
sudo certbot certonly --nginx -d upyard.example.com
```

Certbot will prompt for your email, obtain a Let's Encrypt certificate, and configure automatic renewal.

### Option 3A: nginx + Upyard Built-in Username/Password Login

`config.json` ([docs/examples/reverse-proxy/nginx/config.password.json](examples/reverse-proxy/nginx/config.password.json)):

```json
{
  "listen_addr": "127.0.0.1:8080",
  "poll_interval": "60s",
  "request_timeout": "10s",
  "history_length": 60,
  "auth": {
    "mode": "password",
    "username": "admin",
    "password_hash_file": "/etc/upyard/password.hash",
    "trusted_proxies": ["127.0.0.1/32"],
    "session_ttl": "12h",
    "cookie_secure": true
  },
  "instances": [
    {
      "name": "prod-kuma",
      "url": "https://kuma.example.com",
      "api_key_file": "/etc/upyard/prod-kuma.key"
    }
  ]
}
```

`trusted_proxies` is `127.0.0.1/32` because nginx runs on the same host here; it only enables real client-IP resolution from the `X-Forwarded-For` header nginx appends (`$proxy_add_x_forwarded_for`) for rate limiting and audit (see the note at the top of this page) and does not change authentication. If nginx runs on a different host, use that host's exact IP/CIDR instead — never `0.0.0.0/0`.

`/etc/nginx/sites-available/upyard.conf` ([docs/examples/reverse-proxy/nginx/upyard-password.conf](examples/reverse-proxy/nginx/upyard-password.conf)):

```nginx
server {
    listen 80;
    listen [::]:80;
    server_name upyard.example.com;
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl http2;
    listen [::]:443 ssl http2;
    server_name upyard.example.com;

    ssl_certificate     /etc/letsencrypt/live/upyard.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/upyard.example.com/privkey.pem;

    # HSTS: keep commented out until HTTPS works end-to-end for this domain AND
    # every subdomain you plan to serve. Enabling too early can lock users out.
    # add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }
}
```

### Option 3B: nginx + Proxy Authentication (`trusted_proxy`)

Create an htpasswd file (for example with `htpasswd -B -c /etc/nginx/upyard.htpasswd admin`, chmod `0640` owned by `root:www-data`), or wire `auth_request` to Authelia/oauth2-proxy.

`config.json` ([docs/examples/reverse-proxy/nginx/config.trusted-proxy.json](examples/reverse-proxy/nginx/config.trusted-proxy.json)):

```json
{
  "listen_addr": "127.0.0.1:8080",
  "poll_interval": "60s",
  "request_timeout": "10s",
  "history_length": 60,
  "auth": {
    "mode": "trusted_proxy",
    "trusted_proxies": ["127.0.0.1/32"],
    "required_header": "Remote-User"
  },
  "instances": [
    {
      "name": "prod-kuma",
      "url": "https://kuma.example.com",
      "api_key_file": "/etc/upyard/prod-kuma.key"
    }
  ]
}
```

`/etc/nginx/sites-available/upyard.conf` ([docs/examples/reverse-proxy/nginx/upyard-trusted-proxy.conf](examples/reverse-proxy/nginx/upyard-trusted-proxy.conf)):

```nginx
server {
    listen 80;
    listen [::]:80;
    server_name upyard.example.com;
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl http2;
    listen [::]:443 ssl http2;
    server_name upyard.example.com;

    ssl_certificate     /etc/letsencrypt/live/upyard.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/upyard.example.com/privkey.pem;

    # HSTS: keep commented out until HTTPS works end-to-end for this domain AND
    # every subdomain you plan to serve. Enabling too early can lock users out.
    # add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;

    auth_basic "Upyard";
    auth_basic_user_file /etc/nginx/upyard.htpasswd;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        # Strip any client-supplied Remote-User header first, then set it to
        # the user authenticated by this proxy so clients cannot spoof it.
        proxy_set_header Remote-User "";
        proxy_set_header Remote-User $remote_user;
    }
}
```

Reload nginx after checking syntax (`nginx -t && systemctl reload nginx`).

---

## Private Alternatives (No Public Ports)

If you do not want a public HTTPS endpoint at all:

- **WireGuard or Tailscale:** Bind Upyard to `127.0.0.1:8080` (with Tailscale Serve) or your WireGuard interface IP (for example `192.0.2.20:8080` with `auth.mode: "password"` or `"trusted_proxy"`), and never expose ports `80`/`443`/`8080` publicly.
- **Cloudflare Access (`cloudflared`):** Run Upyard on `127.0.0.1:8080` or an internal Docker network with no published port, route `cloudflared` to `http://127.0.0.1:8080` (or `http://upyard:8080`), enforce an Access policy, and pair with either `auth.mode: "password"` (defense in depth) or `auth.mode: "trusted_proxy"` with `trusted_proxies` restricted strictly to the `cloudflared` peer IP and `required_header: "Cf-Access-Authenticated-User-Email"`.
