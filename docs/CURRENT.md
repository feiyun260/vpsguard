# VPSGuard v0.7.5 现行规格

唯一现行规格，随实现更新。

## 部署与模块边界

Go1.25+ 标准库，一个二进制支持 agent/hub；Linux amd64/arm64 用 `CGO_ENABLED=0`。实封依赖已有 UFW/firewalld/iptables+ip6tables；默认 dry-run 不改防火墙。JSON 状态锁定、私有文件、原子替换并依赖本地磁盘。Hub 不导入 detector/firewall/agent 编排。

| 模块 | 职责 |
|---|---|
| `cmd/vpsguard`、`internal/engine` | 参数、信号、agent/Hub 启动；增量监控、去重、封禁、状态、通知与上报编排 |
| `internal/detector`、`internal/firewall` | 日志、密钥基线与 Web 巡检；封禁入口共享白名单、后端、持久 TTL 和熔断 |
| `internal/hub` | 鉴权、聚合、离线告警、嵌入看板 |
| `internal/notify`、`internal/store`、`internal/config`、`internal/model` | 通知协议、持久化、唯一配置 Schema、共用事件/封禁/心跳类型 |

## 配置、命令与日常检测

- `init --mode agent|hub`生成0600 JSON，不覆盖；Hub生成分开的读写令牌，agent识别宝塔日志。配置显式值优先于内建默认；未知键、无效类型/范围拒绝。`--config` 默认 `vpsguard.json`（`version`除外），相对状态路径按配置所在目录、相对监控路径按工作目录。含凭据文件应0600，禁入仓或输出明文。`hash-password [--stdin]` 用标准输入，禁止密码上命令行；管理员哈希、会话时长、可信代理由 `hub.ui_users/session_ttl/trust_proxy` 管理。
- `agent [--once] [--dry-run]` 默认轮询15s、冷却30min、dry-run开启且 CLI 可强开；`doctor --mode agent|hub`核配置、日志、后端、实封 SSH可见性。命令还有 `hub`、`version`、`ban <ip> [--ttl 24h|permanent] [--reason …]`、`unban <ip>`、`cleanup`、`status`、`test-notify`。
- 日志首次从 EOF、记 dev/inode/offset，轮替补读同身份 `.1`，截断重读；512KiB/轮、32KiB/行。Nginx combined 首列须可信；日志时刻判新鲜度、消费时刻计阈值。
- `SQLI`、`RCE` 明确特征为 P0、可候选封禁；`ADMIN_BRUTE`5分钟默认30次、`SCAN_404` 默认60、`SENSITIVE_PROBE` 默认5、`SSH_BRUTE` 默认20 为 P1、可候选封禁。`SSH_PASSWORD_LOGIN`、`SSH_UNKNOWN_KEY`、`SSH_KEY_ADDED` 为 P0只告警；短暂缺文件不丢公钥基线。`ssh_key_allow` 仅识别指纹，不授予登录权限；监控新增公钥须另配 `authorized_keys`，自检仅提示，不自动改授权。`WEBSHELL_DROP`危险函数 P0、普通脚本变动 P2，只告警；`WEB_SCAN_LIMIT` P2覆盖不完整且不暴露目录。单轮最多128告警，近期512；按规则和IP去重，无源事件按对象区分。规则、事件文字、命令不带业务域名/IP/凭据。
- `web_roots` 为字符串数组，去重不改软链语义；默认10min窗口。`web_scan_interval` 默认60s、受轮询及半窗口约束；动态覆盖上次成功并加重叠，失败不推进游标，`--once`/回拨立即扫。跳过软链及默认忽略目录，`web_exclude_dirs`仅目录名或相对子路径。5万条目/根、64KiB/文件。
- 文件真相：≤2MiB全摘要、大小与dev/inode 不变才消 mtime 重报；inode变化必复扫。`git-clean`核字节与固定 HEAD，不是内核原子快照；同设备向上最多3级、不查根、不越过不可信 `.git`；受信链路无软链/世界可写；双 `OpenRoot`前后核身份、去外部 `GIT_*`、有界读取。失败记 `deploy_verified=false`及脱敏短原因，不作隔离证据。

## 防火墙生产红线

- 所有入口严格解析 IP，共用 `model.IsProtectedIP` 与静态 `allow_ips`、SSH 环境/活跃会话、本机接口及解析出的 `hub.url`/`hub.public_url` 豁免。快照最多缓存5min，枚举或解析失败拒绝新增/补齐，检测告警继续；额外 NAT 或代理转发 SSH 管理源显式加 `allow_ips`。
- 活动连接的 SSH 信息缺失或畸形时豁免；22端口、OpenSSH、Dropbear 默认豁免，仅在全部进程是精确 OpenSSH 且 `/proc` 明确全为未认证阶段时例外。已认证、不可读、Dropbear 均豁免；`ss`失败保守走 proc TCP，均不可读则拒绝实封。启用前核独立管理通道、Linux root、监听端口及 systemd；端口清单只预检。**封禁阻断来源全部入站，不额外放行 SSH**。清扫精确旧版 TCP/22 放行并复核，不改无关规则；有旧规则的构建不可直接回退。
- 默认TTL1h，永久命中白名单或活跃 SSH仍撤销。1小时50次实封尝试或512活跃条触发 P0 `BAN_FUSE` 停新增。记录/回滚凭据先于规则，agent到期清退、失败重试；模拟不产活跃规则。UFW 不得外部并改，iptables 前移跳转前清扫复核旧 DROP，firewalld 用 priority=-100 覆盖全部活跃 zone（无则默认），仅同次启动复核SSH后补齐。
- 本地手动、永久及转永久先布独立 systemd 回滚再写 `pending`，2分钟内 `confirm <batch-id>`；仅独立定时器调用 `rollback-batch --state-dir <dir> <batch-id>`。回滚路径须稳定私有绝对路径、root 所有；过期/boot ID 未核实撤销，无法部署或核验回滚时记录 `FIREWALL_SUSPENDED` 并停新增。自动及 Hub 限时按原 TTL，不读旧 `pending`；混合批次中手动、永久仍须确认。`enter-dry-run`先持久化开关，再撤销且核验自有实封；`resume-live`先预检。
- `ignore_ips` 和 Hub免告警名单 IPv4最宽/16、IPv6最宽/48。命中不告警、不封禁；Hub即时过滤，节点按心跳版本更新 `StateDir/hub_allowlist.json`。初启先安全解封后尝试同步；版本或缓存无效不得当作空名单，P0 `HUB_ALLOWLIST_INVALID`、停新增、`resync`，恢复前仅模拟。持久化单调请求代次丢弃反序应答，不改变协议。

## 静态路径防御与本机隔离（默认关闭）

- `deploy/nginx/static-guard.conf`仅确认绝不运行脚本、无用户上传 JS 的单站 `/static/`；允许可信静态，拒脚本扩展段/点文件/动态回落。`static-images.conf`仅纯图片目录。逐站核 alias、其他入口、rewrite/error_page/继承；探针不改或重载 Nginx。HTTP 拒绝不是本地包含防护，也不禁用 `.user.ini` 或证明未执行。
- 顶层 `quarantine_targets` 每项 `root/static_dir/service_uid/vault/manifest/manifest_sha256`；站根已登记、静态绝对子目录、UID 非0、站外同设备专用空 vault 与节点状态目录为 root:root0700；受信祖先不可被服务账号改写，允许写入直接父目录但不能被替换。不跨挂载，需 Linux amd64/arm64、内核≥5.6，支持 openat2/租约/无覆盖改名。
- 管理员发布站外 root:root0444 清单固定原字节 SHA-256：`schema:1`、递增 `generation`、RFC3339 `published`、`root/static_dir/files[]`，项为相对 `path` 与小写 `sha256`。发布一致性：先暂停并停旧探针，再一起切文件、清单和配置。先用 `quarantine_paused:true` 执行 `quarantine-init`，dry-run和无害样本演练。生产启用、现存文件处置须另授权，无远程移动/恢复 API，隔离不能代替查明来源。
- 独立复查不依赖 mtime、IP或冷却；每轮5/每小时10，单文件16MiB、双份预留256MiB；`.user.ini`只报告。同路径复发通过全条件才以新ID隔离。冲突/限额仅停隔离；冻结后仍用可信目录描述符只读巡检，P0只提示复核不代表恶意/已隔离。`observation_id`不能恢复，仅 `record_id`可用；共享状态失信则拒绝，dry-run不写隔离账本/清单固定值。
- 撤回/中断先暂停并确认停旧进程；`quarantine-verify -config PATH RECORD_ID`按身份和摘要逐项核实，只有未建证据目录且原件未动可无目录核销。`quarantine-restore -config PATH RECORD_ID`只从私有副本无覆盖恢复、不加执行位/特殊权限、留原件和证据；重试用新的独占文件。清完全部未决后 `quarantine-resume -config PATH`复核账/库/内核再取消暂停；未知冲突不自动解冻，禁删账或盖证据。

## Hub 鉴权与接口

- 默认 `localhost:18990`；Body≤1MiB，64节点、无心跳1min离线；`hub.startup_grace` 默认3min（≤0关闭，最高24h）。离线通知标记跨重启，离线→在线才清并结非P0未人工处置的 `NODE_OFFLINE`，不翻转人工重开。心跳12s，事件/回执5s；正常复用连接、失败连接关闭；直连 DNS失败地址避让2min，TLS仍校验原主机名。
- `hub.node_tokens` 非空仅节点令牌且绑定 `node_id`，跨节点403；为空才共享 `hub.write_token`，agent 本机也用该键装选定令牌。读接口允许 Cookie 或读 Bearer；交互写必须密码管理员会话 + `X-VPSGuard-Action:1`，无 `hub.ui_users` 或只读令牌拒写。联合用户名/IP频控，5次失败锁15min返429；成功审计，Cookie HttpOnly+SameSite=Strict，`/api/v1/session|login|logout`；本地存储仅主题与语言。公开静态 embed.FS 无外链/同源严格 CSP。
- `/api/v1/heartbeat`204 无变更，否则给指令与白名单；`/events` 每批1–128，先过白名单，可附脱敏 evidence；`/commands/ack` 刷活跃快照（成功解封即移除）并永久审计。以上均节点/共享写 Bearer。下列路径均以 `/api/v1`为前缀。
- `/nodes/{id}/actions`、`/nodes/batch-actions`：仅 `ban|unban`，TTL5m–720h 或永久；Hub先验保护IP/名单，节点再验名单/SSH/dry-run。远程限时不覆原有效 TTL；单节点可原位升永久（无规则空窗，仍过回滚、SSH预检），批量对已封永久请求返回 `already_banned`，过期记录按不存在；批量节点列表或组ID二选一，逐节点10s，持久化0600且安全审计。`/actions`只读回执；`/nodes/{id}/records`聚合单节点取证、独立处置、命令/实封/审计，4并发、限窗、明显标记截断，归档不算待处理。
- `/overview` 总览含节点状态、事件、命令、分组、名单。`repeat_sources`仅独立令牌模式，近24h≥3台不同节点同来源真实实封才聚合，不从未标认证历史反推，不含白名单；批量24h需管理员二次确认且保留现有实封。`hub.ip_geo_enabled`默认关；仅启用才发公网 HTTPS 查询，私网本地标记、异步不阻塞，缓存7天、失败冷却10min。
- `/settings/allowlist`读/增/删、上限256，0600原子存并随心跳同步；`/settings/groups` 管分组（最多32）、`/assign` 指派，空组显式未分、reset回探针默认。`/audit`查分级活动审计，最多1000；`/settings/retention`只改普通保留，`/cleanup`只清普通。
- `/alerts/status` 管 `open|investigating|resolved|ignored`，P0结单需显式IDs和结论/备注、永久审计，滤选批量只P1/P2，不改取证。`/alerts/{id}/analyze`、`/alerts/analyze-batch`仅研判不改防火墙；BYOK 默认关，单项在途去重、每小时熔断，批最多20/并发3，35s软/48s硬预算，超时返回部分结果且错误脱敏；后台90s、同步和测试30s。AI只能自动结高置信无害P1/P2且审计，不能结P0或自动实封。
- `/settings/ai`及其 `/providers`、`/models` 支持 OpenAI兼容/Anthropic/Gemini、Ollama；模型测试/枚举限频、限体，跨源不复用已存密钥。`/settings/notifications`增删改测都有安全审计，留空敏感字段沿用原值，读接口脱敏。AI/通知出站默认仅公网HTTPS且拨号复验解析IP拒SSRF；仅静态 `hub.allow_local_ai_urls` / `hub.allow_local_notify_urls` 显式边界内准本地。API不得回显凭据。

## 处置、取证、通知与发布

- `audit_security.jsonl` / `security_events.jsonl` 及安全归档永久保留，普通清理不碰。阈值先原子改名再gzip，确认落盘才删暂存；总量达顶拒新不删旧。后台不可改安全保留参数，仅 `normal_days/normal_max_mb/cleanup_interval`（5min–168h）；普通日志独立 `audit_normal.jsonl`。
- `/settings/triage`落 `StateDir/triage_policy.json`0600；`auto_archive_scan_noise`、`auto_archive_verified_deploy`、`auto_archive_banned` 默认开，仅自动归档证据匹配的低级事件：可信 HTTP 拦截/一致回退、Git已验证P2发版、符合源/规则/有效期的真实封禁。普通 HTTP503 故障不得压；503只有事件自带实封且锁内匹配有效实封快照才可处理。已处理、落盘失败、并发策略变化回原流程；人工重开保留。降级到不认识 `blocked_scan` 的版本前须恢复备份或迁移枚举。
- P0 默认保留：`auto_archive_verified_deploy_p0=false`（仅确认为干净发版且永久取证/安全审计成功才可结）；`auto_resolve_banned_p0=false`（真实实封、至少一条匹配通知实际送达、取证及审计均落盘才结）。`hub.auto_suppress_blocked_banned_p0`默认关且只影响新上报：需明确非模拟、公网实封有效并与快照匹配、确认 HTTP403/444 或代码严格识别的小体 `RCE GET400`（通用400、SQLI400不适用）；没有可信证据、已解封或写盘失败回原P0。静默前永久取证及完整 `AUTO_TRIAGE_P0_CLOSED` 均须 fsync。
- `hub.auto_suppress_blocked_loopback_p0`独立默认关：只真实回环403/444、`action=protected`、无ban，同节点±10min最多3条，窗口证据不足/同批达4/RFC1918/其他状态坚持告警；需持久窗口及取证审计落盘，旧无窗口不得回扫。回扫只未人工接管的旧告警，不计公网波次；日志不能区分自检与被阻拦本机请求，默认不启用。
- 熔断期同开关降噪须探针证实跳过封禁、匹配 `BAN_FUSE` 时窗和确认拦截；P0留档待核不冒充实封，缺证据按P0红卡。BAN_FUSE保留红卡；通知/取证按确认拦截、严格400和未确认分桶。`SCAN_SWARM` 合成P0不当封禁对象、不得由探针上报；`hub.swarm_detect`默认开，窗口24h、至少5个不同IP；静默波次跨路径/规则按节点聚合，汇总独立队列/预算，落盘或入队失败回原通知。飞书静默/熔断汇总蓝P2属展示，非飞书及相应筛选仍按原等级。
- Hub 有界队列代发，短信默认P0/20每小时，其余P0+P1/60每小时，默认按通道+节点+规则+IP去重5min。飞书独立队列不阻塞其他渠道，卡片脱敏，GeoIP关闭时不外联；配置 `hub.public_url` 才出看板按钮。Agent 通知5s不跟3xx、失败记日志、不持久重试；支持飞书、钉钉/企微/Slack、Webhook、SMS、Telegram。仅 Hub generic webhook 可配 `cooldown_seconds=0|300..86400`、`dedup_by_node_ip=false`（opt-in仅合并特定非P0已拦截扫描，P0/其他渠道保持原桶），回旧版前删新静态键。SMS `hmac-json` 强制时间戳和随机防重放字段，签名密钥及模板正文不进读接口。
- 发布门禁 `gofmt -l .`、`go vet ./...`、`go test -race -v ./...`，Linux amd64/arm64静态交叉编译；实封后端先在隔离 Linux 实测系统规则及回滚，未授权不动现役机器。

历史归档（瘦身前全量原文，非现行规格）：[CURRENT-history-202612.md](archive/CURRENT-history-202612.md)。
