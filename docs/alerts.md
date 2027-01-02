# Webhook alerts

*New in v0.1.1.* Upyard can send a short message to Discord or ntfy when a monitor goes down or comes back up, or when a whole Uptime Kuma instance becomes unreachable. Alerts are **off by default**. A config without an `alerts` object behaves exactly as before, and nothing about stored data changes.

!!! warning "Read this first"
    - **Upyard can't alert if Upyard or its host is down.** A stopped container, a crashed host or a lost network connection means no message at all.
    - **Changes during a restart may be missed.** Alert state lives in memory only. After a restart Upyard learns the current state silently, so a monitor that changed while Upyard was stopped is not announced, and alerts still queued at shutdown are lost.
    - **Alerts shouldn't be anyone's only alerting.** Keep Uptime Kuma's own notifications for anything that matters. Upyard alerts are a convenience on top of them.
    - **Names go to the destination and may contain hostnames.** Instance and monitor names are sent to Discord or to your ntfy server; Discord and any ntfy server you don't run yourself are third parties. Monitor names often contain hostnames or service names. Set `include_monitor_names` to `false` to leave monitor names out.
    - **Anyone who knows an unprotected ntfy topic can read it.** On a server without access control the topic is the only secret, so treat it like a password.
    - **Plain `http` sends messages and tokens unencrypted.** Use it only on a network you trust.

## What Upyard contacts

Upyard stays read-only toward Uptime Kuma: it only reads each instance's `/metrics`. When alerts are enabled it also sends messages to the Discord or ntfy destinations you configure. With alerts off (the default) no alert client, queue or worker exists and nothing is sent. Destinations can only be set in the server config file. There is no way to add, change, test or trigger one from the UI, the JSON API or MCP.

## What is and is not alerted

Upyard compares each poll with the previous one in memory. Only two kinds of poll result are fed to the decision engine: a freshly scraped successful poll, and a failed poll. Old data that the dashboard shows as stale is not a separate input, so it never produces an alert by itself; an instance that stops answering becomes unreachable through the failed polls instead. It alerts only on these events:

| Event | Alerts? |
| --- | --- |
| A monitor changes from up to down | Yes, "Monitor *name* on *instance* is down". |
| A monitor changes from down to up | Yes, "is up again". |
| An instance fails 2 polls in a row (after at least one earlier success) | Yes, one "Instance *name* is unreachable" message, not one per monitor. Further failures stay silent. |
| An unreachable instance answers again | Yes, one "has recovered" message. Monitors are compared with their last good state, so monitors that changed during the outage are announced and monitors that were already down are not repeated. |
| First load, or the first successful poll of an instance | No. This sets the baseline silently. |
| Upyard restart | No. State is rebuilt silently, so changes that happened while Upyard was stopped are missed. |
| A failed poll (network error, timeout, bad response, unsupported or oversized metrics) | Only as part of the outage rule above: one failure is silent, and a failure before any success is silent. A successful poll resets the count. |
| A monitor's first definite state | No. It only sets that monitor's baseline. |
| Pending, maintenance or unknown | No. These are neither up nor down. The last definite state is kept, so down, pending, down does not repeat, and down, pending, up gives one recovery. |
| A new monitor, a removed monitor | No. |
| A monitor renamed in Uptime Kuma | No. Monitors are tracked by their Uptime Kuma `monitor_id`. Without an id Upyard falls back to type plus name, so a rename looks like one removed and one new monitor, and both stay silent. |

A monitor with neither id nor name, or whose key appears twice in one poll, is ignored.

## Configuration

All keys live in the `alerts` object of the server config. Unknown fields are rejected. While `enabled` is `false` (or the object is missing) nothing else in the object is validated and no secret file is read, so a stale secret path cannot stop Upyard from starting.

| Key | Type | Default | Notes |
| --- | --- | --- | --- |
| `enabled` | bool | `false` | Master switch. When `true`, at least one destination is required. |
| `queue_size` | integer | `100` | Bounded in-memory queue per destination, 1 to 1000. |
| `max_per_period` | integer | `20` | Most messages sent to one destination per `period`, 1 to 1000. |
| `period` | duration | `"1h"` | Length of the cap window, `1m` to `24h`. |
| `destinations` | array | none | 1 to 8 destinations. Labels must be unique. |

Each destination takes:

| Key | Type | Applies to | Default | Notes |
| --- | --- | --- | --- | --- |
| `label` | string | all | required | `^[A-Za-z0-9._-]{1,64}$`. The only name for the destination that appears in logs and on the status banner. |
| `type` | string | all | required | `"discord"` or `"ntfy"`. |
| `url_file` | string | discord | required | Path to the file holding the webhook URL. Not allowed for ntfy. |
| `server` | string | ntfy | required | Origin only, `https://host[:port]`. No path, query, fragment or user info. Not a secret. Not allowed for Discord. |
| `topic_file` | string | ntfy | required | Path to the file holding the topic (letters, digits, `-` and `_`, at most 64 characters). Not allowed for Discord. |
| `token_file` | string | ntfy | none | Optional path to a file holding an ntfy access token, sent as a bearer token to the configured `server` only. Not allowed for Discord. |
| `include_monitor_names` | bool | all | `true` | When `false`, messages say "A monitor on *instance* is down" instead of naming the monitor. Monitor events are counted per instance, so "3 monitors on *instance* are down". Instance names are still sent. |
| `allow_private_network` | bool | ntfy | `false` | Lets an ntfy server resolve to a private address (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`, `198.18.0.0/15` benchmarking, `fc00::/7`). Discord always requires public addresses and ignores this key. |
| `allow_http` | bool | ntfy | `false` | Permits an `http://` ntfy `server`. Requires `allow_private_network: true`, because plain `http` is only ever sent to private addresses. Rejected for Discord. |
| `ca_file` | string | all | none | PEM bundle of extra trusted CA certificates, for a private CA. Same rules as an instance `ca_file`: a regular file (no symlink) of at most 1 MiB, and it need not be secret. There is no option to skip TLS verification. |

Relative paths in `url_file`, `topic_file`, `token_file` and `ca_file` are resolved against the directory of the config file.

### Secret files and permissions

`url_file`, `topic_file` and `token_file` are checked like API key files. Each must be a regular file (symlinks are refused), owned by the user running Upyard, with mode `0600` or stricter, no larger than 4096 bytes and not empty. One trailing newline is removed. Errors name the config field and path, never the contents. Webhook URLs, topics and tokens are never logged, never shown in the UI, and never returned by the JSON API or MCP.

```bash
umask 077
printf '%s\n' 'https://discord.com/api/webhooks/123456789012345678/PLACEHOLDER_TOKEN' > alert_discord_url
printf '%s\n' 'upyard-example-topic-change-me' > alert_ntfy_topic
chmod 600 alert_discord_url alert_ntfy_topic
```

In Docker, mount the files read-only (for example `/run/secrets/...`) and make them owned by the container user.

### Discord

1. In Discord open the channel settings, choose **Integrations**, then **Webhooks**, and create a webhook.
2. Copy the webhook URL into the `url_file` file. It must look like `https://discord.com/api/webhooks/<digits>/<token>` exactly, with no query string, fragment or other host.
3. Add the destination:

```json
"alerts": {
  "enabled": true,
  "destinations": [
    {"label": "ops-chat", "type": "discord", "url_file": "/run/secrets/alert_discord_url"}
  ]
}
```

Discord messages are sent with mentions disabled, and links, mentions, channel tags, emoji tags and markdown in names are neutralized.

### ntfy

1. Pick an ntfy server (your own, or a hosted one) and a hard-to-guess topic. Put the topic in `topic_file`.
2. If the server needs authentication, create an access token and put it in `token_file`.
3. Add the destination:

```json
"alerts": {
  "enabled": true,
  "destinations": [
    {"label": "phone", "type": "ntfy", "server": "https://ntfy.example.com",
     "topic_file": "/run/secrets/alert_ntfy_topic", "token_file": "/run/secrets/alert_ntfy_token"}
  ]
}
```

On a server with no access control, anyone who knows or guesses the topic can read every message sent to it, so treat the topic as a secret and prefer a server with authentication and a token.

For a server on your own network, add `"allow_private_network": true`. Only if that server has no TLS certificate, also add `"allow_http": true` and `"server": "http://192.168.1.20:8080"`. Plain `http` sends messages and any token unencrypted, and Upyard logs a warning at startup for such a destination. A private CA can be trusted with `ca_file`.

### Network rules

Some addresses are never reachable, whatever you set: loopback, link-local, unspecified, multicast, broadcast and the cloud metadata addresses, plus the documentation and reserved ranges of the IANA special-purpose address registries that are not globally reachable (for example `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `192.0.0.0/24`, `192.88.99.0/24` and `240.0.0.0/4` in IPv4, and `2001:db8::/32`, `3fff::/20`, `100::/64`, `100:0:0:1::/64`, `2001:2::/48`, `2001:10::/28` (deprecated ORCHID), `2001:20::/28` (ORCHIDv2, listed as globally reachable by IANA but blocked because it carries endpoint identifiers and is not meant to be routed as a normal destination), `fec0::/10` and `5f00::/16` in IPv6). IPv4-mapped, NAT64, IPv4-translated (`::ffff:0:0:0/96`), 6to4 and Teredo forms are unwrapped before the check, so an embedded documentation or reserved address is refused too. The check runs on the actual address of every connection attempt, so a DNS change between attempts cannot bypass it. Private ranges (RFC 1918, `100.64.0.0/10`, `198.18.0.0/15`, `fc00::/7`) are refused unless `allow_private_network` is set, and never allowed for Discord. Plain `http` is accepted for ntfy only and only reaches private addresses.

The alert client sends only `POST` requests to the one configured destination, never follows redirects, ignores `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY`, always verifies TLS, uses short timeouts, and reads and discards at most 64 KiB of any response.

## What a message contains

Messages carry the instance name, the monitor name (unless `include_monitor_names` is `false`), the state and a UTC time. They never contain URLs, hostnames from the config, monitor ids or raw error text. Names have control, bidirectional and zero-width characters removed, are shortened to 80 characters and are neutralized so they cannot create links or mentions.

All events from one decision form one message of at most 10 lines, followed by "and N more" if there were more. ntfy messages use the title "Upyard alert".

## Delivery, retries and caps

- Each destination has its own worker and bounded queue (`queue_size`), so a slow or failing destination never blocks polling or other destinations.
- Failed sends are retried up to 3 times (4 attempts in all) after 2, 4 and 8 seconds. Only network errors and timeouts, `429` and `5xx` are retried. `Retry-After` is honoured, as either a number of seconds or an HTTP date, but capped at 5 minutes; a date in the past or the present, a negative number or an unreadable value is ignored and the normal 2, 4 and 8 second wait is used. TLS errors, blocked addresses, redirects and other `4xx` responses are not retried.
- `401`, `403` and `404` stop that destination until Upyard restarts. Its later alerts are counted as dropped.
- A message older than 30 minutes is dropped.
- At most `max_per_period` messages go to one destination in each `period` (a fixed window). Further alerts are dropped and counted. Once the window allows, the next message says "and N more alerts were not sent because the limit of ... messages per period was reached."
- Down alerts go ahead of recoveries. When the queue is full a down alert replaces the oldest queued recovery. Otherwise the new alert is dropped and counted.

## The status banner

When a destination has problems, an "Alert delivery problems" banner appears on the dashboard (including wall mode) and the About page for whoever is allowed to open those pages. With `auth.mode` `password` or `trusted_proxy` that means signed-in users only. With `auth.mode` `none` there is no sign-in and every visitor is treated as the operator, so **anyone who can open the page sees the banner**, including each destination label it lists. For each destination label it can show "alerts failing since *time*" (the last send failed), "stopped until restart" (after `401`, `403` or `404`) and the number of alerts dropped. The failing note clears after a send succeeds. The dropped count is cumulative since Upyard started, so the banner stays visible until a restart once any alert has been dropped. The banner carries only the destination label you chose, a time, a count and these two notes. It never shows a webhook URL, ntfy server address, topic, token or any raw response from the remote service. Choose labels you are happy for every dashboard viewer to read. The banner is not part of the JSON API. In `password` and `trusted_proxy` modes it is not shown to signed-out visitors.

Logs carry only the destination label, a safe error class and the status code.

## Reliability checklist

- Keep Uptime Kuma's own notification channels. Upyard can't tell you when Upyard or its host is down.
- Expect to miss anything that changed while Upyard was restarting.
- Check the banner after changing a destination, because there is no test command.
- Restart Upyard after fixing the cause of a "stopped until restart" destination.

See the [configuration reference](configuration.md#alerts-object-optional-webhook-alerts) and the [security model](security.md).
