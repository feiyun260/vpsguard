# VPSGuard v0.2.0 现行规格

本文件是仓内现行规格。核心规则、配置、CLI 和 HTTP 契约随代码一并更新。

## 部署形态与模块边界

Go 1.25+ 标准库。一个二进制同时支持 agent 与 hub。Linux amd64/arm64 可用 `CGO_ENABLED=0` 交叉编译。实封依赖目标 Linux 现有 UFW、firewalld 或 iptables/ip6tables；dry-run 不执行防火墙修改。单机 JSON 状态使用锁、私有文件和原子替换，依赖本地磁盘。

| 目录 | 职责 |
| --- | --- |
| `cmd/vpsguard` | 解析参数、处理 SIGINT/SIGTERM、启动轮询或 HTTP 服务 |
| `internal/hub` | 鉴权上报、聚合、离线提醒和 embed.FS 看板 |
| `internal/engine` | 编排增量监控、去重、封禁、状态、通知和上报 |
| `internal/detector` | 日志识别、密钥基线和 Web 文件巡检 |
| `internal/firewall` | 所有封禁入口共用的白名单、命令适配、持久 TTL 和熔断 |
| `internal/notify`、`internal/store`、`internal/config` | 通知协议、持久化原语、唯一配置 Schema |
| `internal/model` | 各层共享的事件、封禁和心跳数据结构 |

入口依赖编排层或共用基础模块，编排层依赖检测器和防火墙，检测和防火墙层可使用基础模块。基础模块只依赖标准库和共享数据结构。Hub 不导入检测器、防火墙或 agent 编排。

## 命令与默认值

- `hash-password [--stdin]` 使用 PBKDF2-SHA256 生成密码哈希；明文不得作为参数传递。
- Hub 支持可选 `ui_users`、会话 TTL、可信代理开关与保留策略；`GET /api/v1/session`、`POST /api/v1/login`、`POST /api/v1/logout` 提供账号/令牌登录及会话 Cookie。
- 审计分级模型与审计日志文件名为 `audit_security.jsonl`、`audit_normal.jsonl`；安全等级默认永久保留。
- `init --mode agent|hub` 生成 0600 JSON，拒绝覆盖。Hub 模式生成两个随机令牌。Agent 模式识别 BaoTa 配置并填充日志 glob。配置依次使用 JSON 显式值和内建默认。未知字段、无效类型和范围拒绝运行。
- `agent [--once] [--dry-run]` 常驻或单轮。默认每轮等 15 秒再次巡检。默认告警冷却 30 分钟，配置中的 dry-run 默认打开，CLI 可将其强制打开。
- `doctor [--mode agent|hub]` 验证配置、日志读取和后端探测；Agent 实封时检查 SSH 来源探测。无日志匹配会报告警告。若含凭据配置的组或其他用户权限未关闭，提示 `chmod 600`。
- `ban <ip> [--ttl 24h] [--reason "..."]`、`unban <ip>`、`cleanup`、`status`、`test-notify`、`hub`、`version`。除 version 外可用 `--config`，默认 `vpsguard.json`。相对状态目录以配置文件目录为基准；相对监控路径以进程工作目录为基准。
- 通知支持飞书签名、通用 Webhook、钉钉/企业微信/Slack 格式、自定义 HTTP 短信模板和 Telegram。HTTP 单次超时 5 秒，不跟随 3xx。送达失败写服务错误日志，当前版本无持久重试队列。

## 检测、封禁和状态

| 检测 | 分级与动作 |
| --- | --- |
| `SQLI`、`RCE` | HTTP 请求目标 URL 解码后匹配明确特征，P0，可候选封禁。计时函数要求 SQL 上下文，eval 要求代码式参数，base64_decode 要求函数调用。 |
| `ADMIN_BRUTE` | 单源 POST 到配置登录路径，5 分钟内默认 30 次，P1，可候选封禁 |
| `SCAN_404`、`SENSITIVE_PROBE` | 单源 403/404 默认 60 次、敏感路径默认 5 次，P1，可候选封禁 |
| `SSH_BRUTE` | 单源 OpenSSH 失败认证默认 20 次，P1，可候选封禁 |
| `SSH_PASSWORD_LOGIN`、`SSH_UNKNOWN_KEY`、`SSH_KEY_ADDED` | 确认接受密码（仅密钥策略）、缺少白名单指纹、首次基线后新增未授权公钥，P0，只告警。监控文件短暂缺失时保留基线。 |
| `WEBSHELL_DROP` | 近期新增或修改的 PHP/JSP/ASP 脚本，检测到危险函数为 P0，其他近期改动为 P1，只告警 |

- 首次发现的日志从 EOF 开始，之后按设备号、inode、offset 处理追加；替换时先在同一预算内读完设备号和 inode 相符的 `.1` 旧文件尾部，然后从新文件头读取。若无匹配的未压缩 `.1`，从新文件头读取。观测到同 inode 文件变短时从头读取。默认每轮合计读 512 KiB，单行上限 32 KiB。Nginx combined 前缀的首列必须是可信客户端地址。Web 行以日志时间做新鲜度检查，阈值以探针消费时间计入窗口。OpenSSH 使用可读文本日志。
- Web 根目录只读扫描改动窗口内的脚本（默认 10 分钟）。跳过目录 `runtime`、`vendor`、`.git`、`node_modules`、`cache` 和符号链接。每根目录每轮最多检查 50,000 个条目，读取单个文件前 64 KiB。规则是启发式，应用发布时可能产生告警。
- 封禁 IP 经 `netip.ParseAddr` 校验后以参数方式传给系统命令。自动和手动入口共享回环、私网、链路本地、运营商级 NAT（`100.64.0.0/10`）、`192.0.0.0/24`、`240.0.0.0/4`、静态 IP/CIDR、`SSH_CONNECTION`、`SSH_CLIENT` 和活跃会话豁免。实封前读取 `ss`，失败时保守豁免 proc TCP 表中的活动对端。无法读取时拒绝实封。SSH 会话快照与防火墙命令之间存在系统级时间差。
- 默认 TTL 1 小时。1 小时内达到 50 次实封尝试，或活跃封禁记录达到 512 条时，暂停新增封禁并记录一次 P0 `BAN_FUSE`。写入回滚记录后才调用后端。到期或出现豁免时，运行中的 agent 尝试解封，失败留记录重试。模拟记录可出现在告警，永不成为活跃规则。回滚针对登记过的规则，UFW 需避免同时外部改规则，iptables 保留专用空链及跳转。规则到期依赖 agent 持续运行。firewalld 后端依赖 rich rule 的 `priority="-100"`，需要上游 0.7.0 或已回移植该功能的发行版。探针对全部活跃 zone 下发并查验运行时规则。如果没有活跃 zone，则使用默认 zone。agent 对本次主机启动内的未过期规则补齐重载漂移，补齐前重新核实活跃 SSH。主机重启不恢复上一轮启动的 firewalld 封禁。iptables 的专用跳转若被放在 INPUT 的 ACCEPT 之后，将在下发时移到链首。
- 单轮最多 128 条告警，持久历史保留最近 512 条。按规则与 IP 去重，无源 IP 的文件和密钥事件区分各变动对象。检测规则、事件正文和命令均不得含实际业务域名、服务器 IP 或凭据。

## Hub HTTP

默认监听 `127.0.0.1:18990`，上报与查询使用各自的 Bearer 令牌。可配置 `hub.node_tokens`，将独立令牌绑定到 `node_id`。映射非空时仅接受节点令牌，匹配的令牌上报其他节点时返回 403。映射为空时使用共享 `hub.write_token`。探针将选定的写令牌配置为本机 `hub.write_token`。Body 上限 1 MiB，单 hub 64 个节点，默认 1 分钟无心跳判为离线。状态文件保留最新心跳和 512 条近期事件。掉线转换写入 `NODE_OFFLINE`，重启保留离线通知标记，收到新心跳后清除标记。

| 方法与路径 | 访问 | 内容 |
| --- | --- | --- |
| POST `/api/v1/heartbeat` | 节点或共享写令牌 | `{node_id, alias, bans}`，bans 是该节点的最新实封快照，成功返回 204 |
| POST `/api/v1/events` | 节点或共享写令牌 | `{node_id, events}`，每批 1–128 条，成功返回 204 |
| GET `/api/v1/overview` | 读令牌 | `{nodes, events}`，节点含 `online`、`last_seen` 和最后一次上报的 `bans` |
| GET `/` | 公开静态页面 | 内置界面只读取查询 API，令牌不写浏览器存储，无外链 |

发布门禁使用 `gofmt -l .`、`go vet ./...`、`go test -race -v ./...`、Linux amd64/arm64 静态交叉编译。实封后端需在隔离 Linux 上检查系统规则与回滚，再进入发布验收。
