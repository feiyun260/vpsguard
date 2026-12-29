# VPSGuard

VPSGuard monitors Nginx, OpenSSH and web roots on a Linux server. One statically built Go binary runs the node agent and an optional read-only fleet dashboard. The agent starts in dry-run mode and stores its state locally. No third-party Go packages or database are required.

| Component | What it does |
| --- | --- |
| Static directory quarantine (v0.7.0) | Off by default. Retains evidence and supports local recovery in explicitly script-free directories. Upgrade the hub first and check [permissions and manifest requirements](docs/CURRENT.md). |
| Nginx and OpenSSH logs | Detects suspicious requests and repeated authentication failures. Reads incrementally with bounded per-poll I/O. |
| File checks | Detects new SSH keys and recently changed executable files in selected web roots. |
| Local response | Can temporarily deny source IPs through UFW, firewalld or iptables. |
| Notifications and hub | Sends grouped alerts and optionally reports node health, recent events and tracked bans to a small central service. |

VPSGuard complements a WAF or upstream DDoS filtering. Use it for local detection and response on small servers. It observes logs after the application receives a request and cannot mitigate upstream link saturation.

[简体中文](README.zh-CN.md) · [Current specification](docs/CURRENT.md)

## Five-minute Linux or BaoTa setup

The source supports Go 1.25. Build with the `toolchain` version in `go.mod` or a newer patched release. The target Linux server only needs the binary. Live blocking uses the host's existing firewall tools.

```sh
CGO_ENABLED=0 go build -trimpath -o vpsguard ./cmd/vpsguard
sudo install -m 0755 vpsguard /usr/local/bin/vpsguard
sudo install -d -m 0700 /etc/vpsguard
sudo vpsguard init --mode agent --config /etc/vpsguard/agent.json
sudoedit /etc/vpsguard/agent.json
```

1. Choose a unique `node_id` and set `state_dir` to `/var/lib/vpsguard-agent` for systemd. Leave `firewall.dry_run` set to `true`.
2. On BaoTa (BT Panel), `init` detects the local panel configuration and configures `/www/wwwlogs/*.log` plus alias discovery from its `title` field. On other Linux hosts, it uses `/var/log/nginx/*access*.log`. Narrow the glob to actual access logs. The parser accepts the Nginx combined-log prefix and uses the first column as the client IP. With a proxy, set Nginx real-IP handling to trust only your proxies and add those proxies and management endpoints to `allow_ips`.
3. Point `ssh_logs` at the readable OpenSSH auth log (`/var/log/auth.log` or `/var/log/secure`). If services log only to journald, configure forwarding to a readable file first. Set `ssh_key_allow` from `ssh-keygen -lf` output, list each relevant `authorized_keys` file, and set `ssh_key_only` when that is your actual SSH policy. Set `web_roots` to small application roots that you want to watch.
4. Verify and start. The first poll checkpoints logs at EOF and establishes the current authorized-key baseline. Future polls read appended entries.

```sh
sudo vpsguard doctor --config /etc/vpsguard/agent.json
sudo vpsguard agent --config /etc/vpsguard/agent.json --once --dry-run
sudo install -m 0644 deploy/vpsguard-agent.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now vpsguard-agent
sudo vpsguard status --config /etc/vpsguard/agent.json
```

For cron, run `agent --once` on a regular schedule with the same config and state directory. Run one agent per host firewall. The state directory must be dedicated to VPSGuard and writable only by its service account.

## Safe blocking

Keep dry-run enabled until log attribution, alerts, allowlist and backend behavior are verified. Review shared gateways, CDN addresses and management networks before enabling live blocking. VPSGuard refuses loopback, private, link-local, CGNAT and selected reserved addresses, static allows, and active SSH peers. If live SSH peer inspection fails, the agent refuses to add a rule. Session inspection and firewall mutation are separate OS operations. Maintain out-of-band access when enabling live response.

Live bans have a TTL and stay in a persistent rollback registry. An hourly fuse pauses new bans at the configured limit, including manual requests. Keep the agent or cron running to remove expired rules. Use a dedicated host or serialize changes with other firewall managers. UFW verifies ownership from the rule list before deleting by rule specification. Serialize UFW changes with other firewall managers. The firewalld adapter requires rich rule priorities (upstream 0.7.0 or a distribution with the feature backported) and applies runtime rules to all active zones, or the default zone when none are listed. The agent restores tracked unexpired rules after a reload on the same boot. A host reboot clears these runtime bans, including when the agent starts again. The iptables adapter uses owned rules and a dedicated chain. Cleanup may leave an empty owned chain and jump in place.

Rollback guardian: before every new live-ban batch (including promoting a TTL ban to permanent), the agent first schedules an independent `systemd-run` rollback timer (`vpsguard-rollback-<id>`, a two-minute window) and only then persists the pending rollback credential. Confirm the batch locally with `vpsguard confirm --config /etc/vpsguard/agent.json <batch-id>` within the window, or the timer runs `rollback-batch` to revoke only that batch's unconfirmed bans. The credential records the kernel boot ID, so a restart (or any round) revokes unconfirmed and cross-boot pending bans unconditionally, even in dry-run. If the independent timer cannot be scheduled or verified, the agent refuses live bans and stays in simulated mode, recording a P0 `FIREWALL_SUSPENDED`.

```sh
sudo vpsguard ban <reviewed-ip> --ttl 24h --reason "Operator-reviewed source" --config /etc/vpsguard/agent.json
sudo vpsguard unban <reviewed-ip> --config /etc/vpsguard/agent.json
sudo vpsguard cleanup --config /etc/vpsguard/agent.json
```

Replace `<reviewed-ip>` only with a verified source that is safe to block. Run `cleanup` before disabling live mode or removing the agent when you want to remove all tracked rules. Dry-run, including `agent --dry-run`, leaves both new and existing host rules untouched.

## Notifications

Set `notifications` to a list of channels. Keep the configuration file private. Each channel receives a batch per poll, with a default 30-minute cooldown for the same rule and source.

| Type | Fields |
| --- | --- |
| `feishu` | `url` + optional signing `secret` (or `format: "app"` with `token`/`secret`/`chat_id`), sends Card JSON 2.0 interactive cards; optional `hub.public_url` (`https://`) adds a dashboard button in Hub, agent-direct, and `test-notify` deliveries (if a custom bot uses keyword security verification, use a keyword present in the card such as `VPSGuard`) |
| `webhook` | `url`, optional `headers`, `format` of `generic`, `dingtalk`, `wecom` or `slack` |
| `sms` | `url`, `headers`, `body`, optional signing `secret`, `format` of `json`, `form`, `raw` or `hmac-json` |
| `telegram` | `token`, `chat_id` |

SMS supports `{{message}}` in URL queries, header values and the body. For JSON templates put the placeholder inside a quoted string, for example `{"text":"{{message}}"}`. HTTP timeouts and redirects are handled locally. Delivery is best effort. Check service logs and use `vpsguard test-notify --config /etc/vpsguard/agent.json` to verify each provider.

In v0.6.3, the Hub defaults to a five-minute notification cooldown. Generic webhooks (`type: "webhook"` with `format: "generic"` or no `format`) can set `cooldown_seconds` (0 for the five-minute default, or 300–86400 seconds for five minutes to 24 hours) and `dedup_by_node_ip` (default `false`) for non-P0 alerts. Folding groups only `SCAN_404` and `SENSITIVE_PROBE` with HTTP status 403, 404 or 444 from the same node and source IP. P0 alerts always use the original five-minute cooldown and are never folded, even on the example channel below. Feishu, SMS and all other non-generic channels also keep the original five-minute cooldown without folding. For `SENSITIVE_PROBE`, agent-direct and Hub delivery both key `2xx` separately from other unblocked responses, even without a source IP. Changing a generic webhook to another channel type or format in the dashboard automatically clears omitted doorbell options. Explicit unsupported options are rejected.

Example entry in the Hub’s `notifications` array:

```json
{
 "type": "webhook",
 "format": "generic",
 "url": "https://example.com/vpsguard-alerts",
 "severities": ["P0", "P1"],
 "dedup_by_node_ip": true,
 "cooldown_seconds": 3600
}
```

Before rolling back to an older binary, remove both new fields from the static JSON configuration, and restore the pre-upgrade `hub.json` backup if the new `startup_grace` field was added (older hub binaries reject unknown fields).

## Optional fleet hub

`vpsguard init --mode hub --config hub.json` generates distinct read/write tokens in a mode-0600 file. Run `vpsguard hub --config hub.json`, then open the configured local Hub address. The responsive dashboard defaults to Chinese, supports English, and follows the host color scheme unless you choose another theme. Sign in using a configured password account or the read token; login issues a strict HttpOnly session cookie. The UI stores only language and theme preferences in local storage. For each agent configure `hub.url` and `hub.write_token`. Use HTTPS through a trusted reverse proxy or a private tunnel for remote access. Keep the default loopback bind when using a local proxy.

To give each node its own write access, configure `hub.node_tokens` on the hub as a JSON object mapping each agent's `node_id` to a distinct secret. Each agent uses its assigned secret in its own `hub.write_token`. When `node_tokens` is nonempty, the hub accepts only those per-node credentials. Using one node's token to post another node's heartbeat or events returns HTTP 403. Leave the map empty to use the shared write token. Offline transitions appear in the dashboard's recent alerts, even when no notification channels are configured. Run `doctor` to check the permissions on credential-bearing configuration.

For the [hub systemd unit](deploy/vpsguard-hub.service), store the config at `/etc/vpsguard/hub.json` and set its `state_dir` to `/var/lib/vpsguard-hub`. The hub uses a separate state directory from the agent. The Hub supports session, login, logout, overview, audit, and retention APIs documented in the [current specification](docs/CURRENT.md). Security and intrusion audit logs are protected from dashboard cleanup and rotated to gzip archives at configured thresholds; the total security-log cap is also fixed by host policy. Normal audit logs have configurable age, size, and cleanup interval. Configure password accounts with `hub.ui_users`, session expiry with `hub.session_ttl`, and proxy-derived client addresses only when the trusted proxy boundary is well defined with `hub.trust_proxy`. Password hashes can be generated with `vpsguard hash-password --stdin`; do not put plaintext passwords in shell arguments.

## Password hashes

Create a Hub UI password hash without putting the plaintext in shell history or process arguments:

```sh
printf '%s\\n' 'choose-a-long-password' | vpsguard hash-password --stdin
```

## Verify and build

```sh
go vet ./...
go test -race -v ./...
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o vpsguard ./cmd/vpsguard
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o vpsguard ./cmd/vpsguard
```

[MIT License](LICENSE)
