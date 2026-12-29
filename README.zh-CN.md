# VPSGuard

VPSGuard 是小型 Linux 服务器的安全哨兵。一个 Go 静态二进制可运行节点探针，也可运行可选的多机只读看板。默认只告警和记录模拟封禁，状态保存在本机。无需第三方 Go 包或数据库。

| 能力 | 用途 |
| --- | --- |
| 静态目录隔离（v0.7.0） | 默认关闭。仅在明确禁止脚本的目录启用，支持取证与本地恢复。先升级看台并核对[权限与清单要求](docs/CURRENT.md)。 |
| Nginx、OpenSSH 日志 | 识别常见注入特征、敏感路径扫描、后台和 SSH 爆破。增量读取，每轮有字节上限。 |
| 文件监控 | 发现新增 SSH 公钥，以及指定 Web 目录内近期变动的脚本。 |
| 本机响应 | 启用后可通过 UFW、firewalld 或 iptables 临时封禁来源地址。 |
| 告警和看板 | 合并推送告警，可集中查看节点在线状态、近期告警和最后上报的封禁。 |

它适合独立站长和小团队，和 WAF、云防护配合。探针根据访问后生成的日志判断，无法缓解上游链路拥塞。

[English](README.md) · [现行规格](docs/CURRENT.md)

## 宝塔和 Linux 五分钟接入

源码兼容 Go 1.25。请使用 `go.mod` 中 `toolchain` 指定的 Go 版本或更新的安全补丁版本构建。目标 Linux 机器只需复制二进制，启用实封时使用机器现有防火墙。

```sh
CGO_ENABLED=0 go build -trimpath -o vpsguard ./cmd/vpsguard
sudo install -m 0755 vpsguard /usr/local/bin/vpsguard
sudo install -d -m 0700 /etc/vpsguard
sudo vpsguard init --mode agent --config /etc/vpsguard/agent.json
sudoedit /etc/vpsguard/agent.json
```

1. 给每台节点设置唯一的 `node_id`。用 systemd 时把 `state_dir` 设为 `/var/lib/vpsguard-agent`。保留默认的 `firewall.dry_run: true`。
2. 宝塔环境生成 `/www/wwwlogs/*.log` 并从面板配置的 `title` 发现节点别名。普通 Linux 默认检查 `/var/log/nginx/*access*.log`。确认只匹配访问日志。解析器读取 Nginx combined 格式的开头并取首列为来源 IP。站点有反向代理时，只信任明确配置的代理回传 IP，并将代理、运维网和跳板机加入 `allow_ips`。
3. `ssh_logs` 指向机器可读的 `/var/log/auth.log` 或 `/var/log/secure`。只写 journald 的机器先配置文件转发。可用 `ssh-keygen -lf` 获取允许的指纹，填入 `ssh_key_allow`，把各账号的 `authorized_keys` 加入监控。如果机器实际仅允许密钥登录，设置 `ssh_key_only`。把要监控的应用目录填入 `web_roots`。
4. 自检并启动。首次巡检把现有日志游标设到末尾，并记录已存在的公钥作为基线，之后处理追加内容。

```sh
sudo vpsguard doctor --config /etc/vpsguard/agent.json
sudo vpsguard agent --config /etc/vpsguard/agent.json --once --dry-run
sudo install -m 0644 deploy/vpsguard-agent.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now vpsguard-agent
sudo vpsguard status --config /etc/vpsguard/agent.json
```

用 cron 时按固定间隔运行 `agent --once`，保持同一份配置和状态目录。每台防火墙只运行一个探针实例，状态目录只允许服务账号写入。

## 防误封与回滚

先在 dry-run 核对 IP 归属、告警和防火墙，再考虑实封。内置豁免覆盖回环、私网、链路本地地址、运营商级 NAT 地址、部分保留网段、配置白名单和活跃 SSH 来源。无法核实活跃 SSH 来源时拒绝新增实封。会话检查与防火墙改规则是两个系统操作，启用时应保留带外运维入口。

封禁记录先写盘再改规则。TTL 到期后由持续运行的探针或 cron 负责解封。单位时间达到上限会暂停新增封禁，包括手工操作。UFW 先核验规则归属，再按规则内容删除，避免与其他工具同时改规则。firewalld 后端需要支持 rich rule 优先级（上游 0.7.0 起，或发行版已回移植该功能），对所有活跃 zone 下发运行时规则，没有活跃 zone 时使用默认 zone。同一次系统启动中重载防火墙后，探针会恢复未到期且仍通过白名单检查的规则。主机重启后不会恢复上一轮启动留下的 firewalld 封禁。iptables 仅在独立链中增删封禁，清理后可能保留空链和专用跳转。

回滚守护：每次新实封批次（含限时封禁升级为永久封禁）前，探针先用 `systemd-run` 布置一个独立的超时回滚定时器（`vpsguard-rollback-<id>`，2 分钟窗口），再落盘回滚凭据。若未在窗口内本地执行 `vpsguard confirm --config /etc/vpsguard/agent.json <batch-id>` 确认，定时器会调用 `rollback-batch` 只撤销该批次尚未确认的封禁。凭据记录发起时的内核 boot ID，重启后启动/每轮会无条件撤销未确认或 boot ID 已变化的凭据，即便在 dry-run 模式下也不跳过。无法布置或核验独立回滚定时器时强制仅模拟并记 P0 `FIREWALL_SUSPENDED`。

```sh
sudo vpsguard ban <已核对的来源 IP> --ttl 24h --reason "已核对来源" --config /etc/vpsguard/agent.json
sudo vpsguard unban <已核对的来源 IP> --config /etc/vpsguard/agent.json
sudo vpsguard cleanup --config /etc/vpsguard/agent.json
```

请仅对已核实且允许封禁的来源 IP 执行这些命令。要下线探针或切回 dry-run 并移除既有规则时，先在实封模式运行 `cleanup`。任何 dry-run 巡检都不会修改防火墙。

## 接入告警

在私有配置中设置 `notifications`。每个通道每轮收到一批告警，同一条规则和来源默认冷却 30 分钟。发送结果可从服务日志查看，运行 `vpsguard test-notify --config /etc/vpsguard/agent.json` 验证实际通道。

| 类型 | 字段 |
| --- | --- |
| `feishu` | `url`、可选签名 `secret`（或自建应用 `format: "app"` + `token`/`secret`/`chat_id`），发送飞书 Card JSON 2.0 语义色卡片；配置 `hub.public_url`（`https://`）后在 Hub 代发、探针直发及 `test-notify` 中自动附带看台按钮（自定义机器人若启用关键词安全校验，请保留 `VPSGuard` 等卡片内包含的关键词） |
| `webhook` | `url`、可选 `headers`，`format` 可设为 `generic`、`dingtalk`、`wecom`、`slack` |
| `sms` | `url`、`headers`、`body`、可选签名 `secret`，`format` 可设为 `json`、`form`、`raw`、`hmac-json` |
| `telegram` | `token`、`chat_id` |

短信通道的 URL 查询参数、请求头值和请求体支持 `{{message}}`。JSON 请求体内放在字符串引号里面，例如 `{"text":"{{message}}"}`。消息发送设有超时且拒绝重定向，发送失败会报错，历史告警仍保留在本地。

从 v0.6.3 起，Hub代发默认冷却 5 分钟。仅 `type: "webhook"` 且 `format` 为 `generic` 或未填写的渠道，可为非 P0 告警配置 `cooldown_seconds`（0 表示默认 5 分钟，或填写 300–86400 秒（5 分钟到 24 小时））和 `dedup_by_node_ip`（默认 `false`）。后者仅合并同节点、同来源 IP 且响应为 403、404 或 444 的 `SCAN_404` 和 `SENSITIVE_PROBE`。即使同一渠道同时接收 P0/P1，P0仍沿用原有 5 分钟冷却，不参与合并。飞书、短信和其他非通用 Webhook 渠道也固定为 5 分钟、不参与合并。探针直发和 Hub代发都会将 `SENSITIVE_PROBE` 的 `2xx` 响应与其他未拦截响应分开去重，即使没有来源 IP也不会混用。后台将通用 Webhook 改为其他类型或格式时，未提交的门铃选项会自动清零；显式提交不适用的选项仍会报错。

Hub 的 `notifications` 数组示例项：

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

回滚旧版二进制前，先从静态 JSON 配置中删除这两个新字段，并恢复升级前的 `hub.json` 备份（若新增了 `startup_grace` 字段，旧版 hub 二进制会拒绝未知字段）。

## 多机只读看板

运行 `vpsguard init --mode hub --config hub.json` 生成独立读写令牌和权限为 0600 的配置。启动 `vpsguard hub --config hub.json` 后，打开配置中指定的本机 Hub 地址。看板默认中文，支持切换英文；主题默认跟随主机深浅色设置，也可固定为浅色或深色。可用已配置账号密码或只读令牌登录，登录后使用严格策略的 HttpOnly 会话 Cookie；本地存储仅保存语言和主题偏好，不保存密码、令牌或会话标识。每台探针配置 `hub.url` 和 `hub.write_token`。远程访问请使用可信 HTTPS 反向代理或专用隧道；使用本地代理时保持默认回环监听。

需要限制单个节点的上报权限时，在 Hub 的 `hub.node_tokens` 中按节点 `node_id` 配置各自独立的密钥。探针把分配给自己的密钥填到本机 `hub.write_token`。映射非空时 Hub 仅接受节点令牌，冒用其他节点上报返回 HTTP 403。映射为空时继续使用共享写令牌。未配置通知通道时，节点掉线记录仍可在看板告警流水中查看。可用 `doctor` 检查含凭据配置的文件权限。

用 [Hub systemd 单元](deploy/vpsguard-hub.service) 时，配置放在 `/etc/vpsguard/hub.json`，将 `state_dir` 设为 `/var/lib/vpsguard-hub`，与探针分开。接口包括 `/api/v1/session`、`/api/v1/login`、`/api/v1/logout`、`/api/v1/overview`、`/api/v1/audit`、`/api/v1/settings/retention` 及 `/api/v1/settings/retention/cleanup`；所有写操作使用 `X-VPSGuard-Action: 1`。安全与入侵审计日志受底层只读策略保护，超过单文件阈值后 gzip 归档；达到总量上限时不删除既有安全日志。普通审计日志可配置保留天数、体积和清理周期。账号通过 `hub.ui_users` 配置，密码用 `vpsguard hash-password --stdin` 生成 PBKDF2-SHA256 哈希；`hub.session_ttl` 设置会话时长，`hub.trust_proxy` 仅在代理可信且边界明确时启用。详细 Schema 和限制见[现行规格](docs/CURRENT.md)。

## 本地验证和构建

```sh
go vet ./...
go test -race -v ./...
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o vpsguard ./cmd/vpsguard
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o vpsguard ./cmd/vpsguard
```

[MIT 许可证](LICENSE)


## 密码哈希

使用 `vpsguard hash-password --stdin` 从标准输入读取一行密码并生成 PBKDF2-SHA256 哈希；不要将明文密码作为命令参数。
