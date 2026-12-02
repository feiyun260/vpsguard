# VPSGuard 现行架构与规格基线

> 本文件是仓库内唯一现行规格真源；任何核心业务、接口契约、模块边界或部署形态变更，须在同一次 Git commit 同步更新。

## 1. 系统定位与技术栈
- **定位**：面向中小团队与独立站长（含宝塔 / 1Panel / 裸机 Linux）的零侵入服务器安全哨兵——单二进制同时支持「节点轻探针（检测 + 多通道告警 + 防误封自动封禁）」与「可选轻量中心看台（多机状态与告警聚合）」。
- **技术栈**：Go（纯标准库优先、`CGO_ENABLED=0` 静态单二进制，内置 `embed.FS` 离线看板，零外部数据库依赖，使用原子 JSON/JSONL 状态文件）。
- **测试与校验命令**：
  - `go vet ./...`
  - `go test -race ./...`
  - `CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o /tmp/vpsguard-linux-amd64 ./cmd/vpsguard`

## 2. 目录所有权与依赖方向
| 目录 | 唯一职责 | 允许依赖 | 禁止依赖 |
|---|---|---|---|
| `cmd/vpsguard` | CLI 入口（`agent` / `hub` / `init` / `doctor` / `ban` / `unban` / `test-notify` / `version`） | `internal/*` | 业务规则硬编码 |
| `internal/config` | 配置解析、校验、默认模板与初始化向导 | 标准库 | 其他业务层 |
| `internal/model` | 统一事件、告警级别（P0/P1/P2）、封禁记录与心跳数据结构 | 标准库 | 其他内部包 |
| `internal/detector` | 多攻击面检测器（Nginx SQLi/RCE/敏感路径/后台爆破/404扫描、SSH 爆破/密码登录/陌生密钥指纹/新增密钥、Webshell 落地新增 PHP） | `internal/model`, `internal/config` | 防火墙/通知/HTTP |
| `internal/firewall` | 防火墙适配器（`ufw` / `firewalld` / `iptables` / `noop-dryrun`）、白名单豁免、TTL 到期自动解封与封禁率熔断 | `internal/model`, `internal/config` | 检测器/HTTP |
| `internal/notify` | 多通道通知与冷却去重（飞书 Webhook、通用 Webhook、钉钉/企业微信兼容、自定义短信 HTTP 网关、Telegram） | `internal/model`, `internal/config` | 检测器/防火墙 |
| `internal/engine` | 编排单轮/常驻巡检状态机（读取偏移量增量消费日志 → 跑检测器 → 冷却去重 → 触发安全封禁 → 发告警 → 上报中心） | `internal/*` | `cmd/*` |
| `internal/hub` | 可选轻量中心看台服务（Token 鉴权上报 API + 内置零外链只读 Web UI 看板 + 离线节点告警） | `internal/model`, `internal/config`, `internal/store`, `internal/notify` | `internal/detector`, `internal/firewall` |
| `internal/store` | 轻量并发安全状态持久化（日志读取偏移、活跃封禁表、历史告警环形缓冲） | `internal/model` | 外部数据库 |

## 3. 外部契约硬边界
- **CLI 子命令**：`vpsguard agent` / `vpsguard hub` / `vpsguard init` / `vpsguard doctor` / `vpsguard ban <ip>` / `vpsguard unban <ip>` / `vpsguard status` / `vpsguard test-notify` / `vpsguard version`
- **配置文件**：JSON（零第三方依赖）或极简结构化配置（默认 `vpsguard.json`），支持自动发现宝塔面板站点日志（`/www/wwwlogs/*.log`）与宝塔别名（`/www/server/panel/config/config.json` `title` 字段）
- **Hub HTTP API**（Bearer Token 鉴权）：
  - `POST /api/v1/heartbeat`（节点状态与摘要上报）
  - `POST /api/v1/events`（告警与封禁事件上报）
  - `GET /api/v1/overview`（多机总览 JSON，含主机、在线状态、近期告警与当前封禁）
  - `GET /`（内置 `embed.FS` 轻量单页只读看板，零外链 CDN）

## 4. 核心安全防线与防误封铁律
- **检测覆盖（汲取真实线上攻防经验）**：
  1. **Web 攻击面（Nginx 增量读取）**：低频精准 SQL 注入（`UNION SELECT` / `extractvalue` / `updatexml` / `SLEEP(` / `INTO OUTFILE`）、RCE/代码执行（`invokefunction` / `call_user_func` / `eval(` / `base64_decode` / `pearcmd`）、后台登录爆破（可配置合理阈值，支持按单 IP 统计且不依赖 UA）、高频 404/403 扫描、敏感文件（`/.env` / `/.git`）探测；
  2. **SSH 攻击面**：SSH 暴力破解（高频失败登录）、密码登录成功 P0 告警、非白名单公钥指纹登录 P0 告警、`authorized_keys` 异常新增公钥 P0 告警；
  3. **Webshell / 文件落地**：指定 webroot（自动排除 `runtime` / `vendor` / `.git` / `node_modules`）下新创建/修改的可疑脚本文件（`.php`/`.jsp`/`.asp`）P0 告警（带内容特征辅助判断）。
- **防误封铁律**：
  - 永不封禁回环/私网/静态白名单/活跃 SSH 客户端 IP；
  - 仅对高置信度攻击或达到显式阈值的 IP 执行封禁，支持 `dry_run` 模式与单周期最大封禁数熔断；
  - 所有封禁默认带 TTL（如 1h / 24h）并持久化，重启后自动续管到期解封。

## 5. 开发与发布约定
- 开发分支：`test`；发布分支：`main`（推 GitHub 公开仓须老板明确授权）
- 开源脱敏红线：零真实 IP、零真实域名、零真实凭据、中英文 README + MIT License + GitHub Actions CI（`go vet` + `go test -race` + Linux 交叉构建）。
