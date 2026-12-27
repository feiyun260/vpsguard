# docs/CURRENT.md 历史归档（2026-12-27 瘦身前全量原文）

- 归档日：2026-12-27
- 来源：`docs/CURRENT.md`（原样逐字，未改一字），取自基准分支 `origin/main` 提交 `f83379e8e1f0ae1b7b4b183eec16142590ffbd03`
- 性质：历史归档，**非第二份基线**，现行规格唯一真源仍为 `docs/CURRENT.md`
- 用途：查阅被迁出的历史阶段流水账、已完成批次明细与历史踩坑原文

---

# VPSGuard v0.7.4 现行规格

本文件是仓内现行规格。核心规则、配置、CLI 和 HTTP 契约随代码一并更新。

## 纯静态路径阻断与本机隔离（默认关闭）

`deploy/nginx/static-guard.conf`只用于确认不允许运行任何脚本的单站 `/static/`：允许受信发布的 JS、CSS、字体和图片，包括 `app.min.js` 等多点文件；拒绝脚本扩展段、点文件和动态回落。不得用于用户上传 JS 的目录。`deploy/nginx/static-images.conf` 是单独的纯图片目录示例，不要把它直接套到整个混合静态目录。应用前逐站检查 alias、其他入口、rewrite、error_page 和继承配置；探针不改动或重载 Nginx。Web 拒绝不是防止本地包含，不会禁用 `.user.ini`，也不能证明此前没有代码执行。

`web_roots` 保持字符串数组；可选顶层 `quarantine_targets` 中每项含 `root`（已登记站根）、`static_dir`（绝对静态子目录）、`service_uid`（非零）、`vault`（站外同设备专属 root:root0700 空目录）、`manifest` 和 `manifest_sha256`。节点状态目录须为绝对路径、root:root0700。只允许 Linux amd64/arm64、内核 5.6+ 且目标文件系统支持 openat2、租约和无覆盖重命名。受信任祖先不可由服务账户改写；静态文件所在直接父目录可允许写入，但该目录自身不可被服务账号替换。跨挂载不处理。

发布清单由管理员在站外生成，root:root0444，配置固定其完整原始字节 SHA-256。JSON 必填 `schema:1`、递增整数 `generation`、RFC3339 `published`、`root`、`static_dir` 和 `files` 数组；每项 `path` 相对于静态目录，`sha256` 为小写十六进制。发布前暂停并确认旧探针已停止，以一致的文件、清单和配置重启；不以 Git失败作为移动证据。`quarantine_paused:true` 后管理员先执行 `vpsguard quarantine-init -config PATH` 显式初始化，再用 dry-run 和无害样本演练。撤回时先暂停并停原进程；逐条复核后才能用 `vpsguard quarantine-restore -config PATH RECORD_ID` 从私有副本原位无覆盖恢复。恢复不添加执行位、不恢复特殊权限；原件和取证记录不删除。无远程移动或恢复 API。

独立复查不依赖 mtime、访客 IP 或通知冷却；最多每轮5 次、滚动一小时10 次，单文件16 MiB，双份内容累计预留256 MiB。点配置 `.user.ini`只报告。同路径复发仍须满足全部安全条件，重新隔离后以新 ID 报 P0。冲突、限额或状态不可用只停止隔离，正常文件检测与网络策略继续。冻结后仍从可信目录描述符做有界只读巡检，不依赖 mtime，不修改隔离账本；命中脚本名即报 P0 待复核，不代表已确认恶意或已隔离。文件观察以不含原路径的摘要 `observation_id` 区分文件与变更，不能用于恢复；恢复只认 `record_id`。共享状态目录失信则拒绝使用。时钟小幅回拨等到追平，不改冻结位。dry-run 不写隔离账本或清单固定值。

处置中断后先暂停策略、停旧进程；对每个未决 ID 执行 `vpsguard quarantine-verify -config PATH RECORD_ID`，在无写者、身份与摘要相符时核对实物。只有预留尚未创建证据目录且原件未动，才允许无目录核销。其他已移项目仍可单独恢复。恢复重试使用新的独占私有文件，旧证据保留。核清所有未决项后显式 `vpsguard quarantine-resume -config PATH`复核账本、库清单与内核能力，再取消暂停重启；未知冲突不自动解冻，禁止删除状态或覆盖证据。生产启用、现存文件处置须另行授权；隔离不替代查明写入来源。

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

- `hash-password [--stdin]` 从标准输入读取密码，以 PBKDF2-SHA256 生成哈希；明文不得作为参数传递。Hub 用户配置位于 `hub.ui_users`，哈希验证、会话时长 `hub.session_ttl` 与可信代理选项 `hub.trust_proxy` 均在本机配置中管理。代理地址仅在可信代理边界明确时读取。
- `GET /api/v1/session` 返回 `authenticated`、`username`、`auth_method`、`password_login_enabled` 与 `version`；`POST /api/v1/login` 接收 `{username,password,remember}` 或 `{token,remember}` 并签发 `vpsguard_session` HttpOnly、SameSite=Strict Cookie；`POST /api/v1/logout` 需 `X-VPSGuard-Action: 1` 并返回 204。读接口允许 Cookie 会话或单一读令牌 Bearer；写接口一律要求管理员密码会话，只读令牌与只读 Bearer 仅能读，未配置 `hub.ui_users` 时所有写操作拒绝。UI 仅将 `vpsguard_theme` 和 `vpsguard_lang` 保存在 `localStorage`，不存密码、令牌或会话 ID。
- 审计分级模型与活动日志文件名为 `audit_security.jsonl`、`audit_normal.jsonl`；安全等级默认永久保留。Hub UI 提供双语界面、系统/浅/深三态主题、登录页、全宽响应式自适应看台（宽屏总览左右分栏、移动端单栏自动居中横滑标签与热区 ≥44px）、节点分组筛选管理、按节点查询页（左侧可搜节点目录 + 右侧单节点档案，支持从总览与告警列表点击节点名直达，聚合该节点 P0/P1/P2 告警日志与永久归档取证、告警处置、远程封禁/解封指令、活跃封禁及关联审计，支持内联二次确认解封）、告警 4 态分级处置闭环与渐进式引导的多渠道 AI 只读研判工作台（BYOK，默认关闭），静态资源内嵌且无 CDN。
- `init --mode agent|hub` 生成 0600 JSON，拒绝覆盖。Hub 模式生成两个随机令牌。Agent 模式识别 BaoTa 配置并填充日志 glob。配置依次使用 JSON 显式值和内建默认。未知字段、无效类型和范围拒绝运行。
- `agent [--once] [--dry-run]` 常驻或单轮。默认每轮等 15 秒再次巡检。默认告警冷却 30 分钟，配置中的 dry-run 默认打开，CLI 可将其强制打开。
- `doctor [--mode agent|hub]` 验证配置、日志读取和后端探测；Agent 实封时检查 SSH 来源探测。无日志匹配会报告警告。若含凭据配置的组或其他用户权限未关闭，提示 `chmod 600`。
- 本地显式运维命令：`enter-dry-run`（先原子持久化 dry-run 开关，再撤销并核验自有实封后切入模拟）、`resume-live`（预检通过后切回实封）、`confirm <batch-id>`（在 2 分钟窗口内确认待回滚批次，防止超时守护撤掉刚下的实封）、`rollback-batch --state-dir <dir> <batch-id>`（仅供独立 systemd 定时器调用，撤销未确认批次；批次 ID 不进入 Hub 或通知协议）。
- `ban <ip> [--ttl 24h|permanent] [--reason "..."]`、`unban <ip>`、`cleanup`、`status`、`test-notify`、`hub`、`version`。除 version 外可用 `--config`，默认 `vpsguard.json`。相对状态目录以配置文件目录为基准；相对监控路径以进程工作目录为基准。
- 通知支持飞书签名、通用 Webhook、钉钉/企业微信/Slack 格式、自定义 HTTP 短信模板和 Telegram。HTTP 单次超时 5 秒，不跟随 3xx。送达失败写服务错误日志，当前版本无持久重试队列。

## 检测、封禁和状态

| 检测 | 分级与动作 |
| --- | --- |
| `SQLI`、`RCE` | HTTP 请求目标 URL 解码后匹配明确特征，P0，可候选封禁。计时及常见元数据/转换函数要求 SQL 上下文，eval 要求代码式参数，base64_decode 要求函数调用。 |
| `ADMIN_BRUTE` | 单源 POST 到配置登录路径，5 分钟内默认 30 次，P1，可候选封禁 |
| `SCAN_404`、`SENSITIVE_PROBE` | 单源 403/404 默认 60 次、敏感路径默认 5 次，P1，可候选封禁 |
| `SSH_BRUTE` | 单源 OpenSSH 失败认证默认 20 次，P1，可候选封禁 |
| `SSH_PASSWORD_LOGIN`、`SSH_UNKNOWN_KEY`、`SSH_KEY_ADDED` | 确认接受密码（仅密钥策略）、缺少白名单指纹、首次基线后新增未授权公钥，P0，只告警。监控文件短暂缺失时保留基线。 |
| `WEB_SCAN_LIMIT` | Web 根目录超过条目预算时报告覆盖不完整，P2，只告警。仅报告超限根数，不上报本机目录。 |
| `WEBSHELL_DROP` | 近期新增或修改的 PHP/JSP/ASP 脚本，检测到危险函数为 P0，其他近期改动为 P2，只告警 |

- 首次发现的日志从 EOF 开始，之后按设备号、inode、offset 处理追加；替换时先在同一预算内读完设备号和 inode 相符的 `.1` 旧文件尾部，然后从新文件头读取。若无匹配的未压缩 `.1`，从新文件头读取。观测到同 inode 文件变短时从头读取。默认每轮合计读 512 KiB，单行上限 32 KiB。Nginx combined 前缀的首列必须是可信客户端地址。Web 行以日志时间做新鲜度检查，阈值以探针消费时间计入窗口。OpenSSH 使用可读文本日志。
- Web 根目录只读扫描改动窗口内的脚本（默认 10 分钟）。加载与运行期自动对 `web_roots` 去重（仅剥离非根路径尾部冗余斜杠，不改写含 `..` 的符号链接路径语义）；可通过可选字段 `web_scan_interval` 设置全量目录扫描最小间隔（默认值 `60s` 并受 `poll_interval` 与 `web_window/2` 约束，显式配置合法范围 `1s`–`web_window/2`；实际扫描窗口动态覆盖至上一次成功扫描并加 `poll_interval` 重叠余量〔防溢出上限 365 天〕，消除非整除轮询、慢轮或超 24h 停机造成的漏检；去重状态按本次扫描窗口保留并仅在超过 4,000 条时按最旧 `mtime` 裁剪，单轮遇超 5,000 真实改动脚本时不中止遍历、继续检查并上报尾部可疑脚本，彻底消除状态上限漏检；根目录报错、超条目上限或取消时不推进 `last_web_scan`，下轮立即重试；`agent --once` 与时钟回拨时强制立即扫描；日志检测、心跳、封禁与静默隔离巡检不受该间隔影响）。默认跳过目录 `runtime`、`vendor`、`.git`、`node_modules`、`cache` 和符号链接，并支持通过 `web_exclude_dirs` 追加自定义忽略目录名（如 `"tests"`，任意深度大小写不敏感匹配）或相对子路径（如 `"site-a/extend/payments"`，仅跳过指定子目录，拒绝绝对路径、`..` 与通配符）。每根目录每轮最多检查 50,000 个条目，读取单个文件前 64 KiB。规则是启发式，应用发布时可能产生告警。
- 封禁 IP 经 `netip.ParseAddr` 校验后以参数方式传给系统命令。自动和手动入口共享回环、私网、链路本地、运营商级 NAT、IETF 保留网络、受限广播网段（全仓统一复用 `model.IsProtectedIP` 单一事实来源）、静态 IP/CIDR、`SSH_CONNECTION`、`SSH_CLIENT` 和活跃会话豁免。实封前读取 `ss -Htnp state established`：缺失 `users:(` 或格式不完整/畸形（要求每项严格携带唯一纯数字 `pid=` 与唯一纯数字 `fd=`，无额外未知字段）的连接一律 fail-closed 豁免（免疫端口换绑）；命中 22 端口或 `sshd`/`sshd-session`/`sshd-auth`/`dropbear` 进程的连接默认豁免，**仅当全部进程名为精确 OpenSSH（`sshd`/`sshd-session`/`sshd-auth`）且全部 PID 的 `/proc/<pid>/cmdline` 可读并明确处于未认证阶段（`[accepted]`、`[net]` 或伴随 `[net]` 且无 `@` 的 `[priv]`）时才允许封禁**，任何已认证会话（`@pts/*`、`@notty`、`@internal-sftp`）、单独 `[priv]`、Dropbear、含 `@` 标题或 `/proc` 不可读一律豁免（注意：管理员在未完成认证的 preauth 瞬间无其他已认证会话，或经 `nginx`/`haproxy`/`envoy` 等 TCP 代理在非 22 端口转发 SSH 时无法凭进程名与普通流量区分，须通过 `allow_ips` 显式豁免管理员来源 IP）。`ss` 失败时保守豁免 proc TCP 表中的活动对端，无法读取时拒绝实封。SSH 会话快照与防火墙命令之间存在系统级时间差。本机网卡地址及 `hub.url`、`hub.public_url` 的解析地址同样豁免；快照在单次管理器生命周期内最多缓存5 分钟，枚举或解析失败时拒绝新增及补齐封禁，检测与告警仍继续。未配置在网卡或 Hub URL 中的其他 NAT 地址须显式加入 `allow_ips`。
- 默认 TTL 1 小时，手动或远程封禁支持 `permanent` 永久封禁（不自动过期，可随时 `unban` / 远程解封，且若命中白名单或活跃 SSH 会话仍自动撤销）。1 小时内达到 50 次实封尝试，或活跃封禁记录达到 512 条时，暂停新增封禁并记录一次 P0 `BAN_FUSE`。写入封禁记录及适用的回滚凭据后才调用后端。到期或出现豁免时，运行中的 agent 尝试解封，失败留记录重试。模拟记录可出现在告警，永不成为活跃规则。回滚针对登记过的规则，UFW 需避免同时外部改规则，iptables 保留专用空链及跳转。规则到期依赖 agent 持续运行。firewalld 后端依赖 rich rule 的 `priority="-100"`，需要上游 0.7.0 或已回移植该功能的发行版。探针对全部活跃 zone 下发并查验运行时规则。如果没有活跃 zone，则使用默认 zone。agent 对本次主机启动内的未过期规则补齐重载漂移，补齐前重新核实活跃 SSH。主机重启不恢复上一轮启动的 firewalld 封禁。iptables 的专用跳转若被放在 INPUT 的 ACCEPT 之后，将在下发时移到链首；前移前核验链内既有 DROP 规则不命中受保护来源（白名单/本机/活跃 SSH），命中则拒绝前移，绝不激活旧规则锁死管理连接。
- 探针自动封禁与 Hub 远端限时封禁按原 TTL 管理，firewalld 同一主机启动内补齐规则也沿用原 TTL。升级读取旧 `bans.json` 时，agent 和独立定时器均忽略这两类封禁的旧 `pending` 凭据，保留活跃记录和到期时间。混合批次中的本地手动和永久封禁仍须确认。
- 本地手动封禁、永久封禁及限时转永久先用 `systemd-run` 布置独立回滚，再落盘本地 `pending` 凭据。操作员须在两分钟内执行 `confirm <batch-id>`。超时由 `rollback-batch` 撤销本批次未确认的条目。凭据过期或 boot ID 无法核验或已改变时，agent 对账也会撤销对应条目，含模拟模式。无法布置或核验所需回滚时停止新增实封并记 P0 `FIREWALL_SUSPENDED`。独立定时器要求 root 所有的稳定私有绝对路径，拒绝临时目录、缺失或异常的登记文件。所有实封继续执行 Linux root、监听端口和 systemd 预检，端口盘点仅用于检查。切入模拟先持久化开关，再撤销并核验自有实封。
- TCP/22 管理通道：封禁阻断该来源的全部入站流量，不新增 SSH 放行；监听端口预检仅盘点监听端口，绝不据此新增 SSH 放行。避免锁死依赖 `allow_ips`、活跃 SSH 会话和 Hub URL／本机网卡地址豁免；启用实封前确认有独立管理通道。新增封禁、解封、清理和对账会清扫对应后端的精确旧版 TCP/22 放行规则，包括已不在封禁登记中的来源；其他放行保持不变。iptables 未通过清扫复查不得前移跳转；firewalld 清扫失败会报告，但不阻止合规的 DROP 补齐。回退前先停用写规则并使用本版清理、复核存量；旧版不会识别所有历史放行规则，曾安装 TCP/22 放行的构建不可直接回退。
- 免报警白名单：支持在探针配置 `ignore_ips`（IPv4 `≥/16`、IPv6 `≥/48`）及 Hub 看台集中管理免报警白名单（`StateDir/allowlist.json`），命中白名单的来源 IP 既不触发告警/通知、也不被封禁；Hub 侧即时过滤上报事件并通过心跳增量版本号（`allowlist_version`）同步至在线探针（持久化于 `StateDir/hub_allowlist.json`）。探针启动时（含 `agent --once`），配置 Hub 且未指定模拟运行的节点若无有效缓存，会先处理本地即可判定的安全解封，再于首轮巡检前尝试同步一次。该缓存按 fail-closed 读取：实封模式下缺失、内容非法、条目越界或版本不匹配时绝不当作空名单，暂停新增实封并记 P0 `HUB_ALLOWLIST_INVALID`，心跳置 `allowlist_version` 为 `resync` 强制重同步，恢复可用前仅模拟。同步在 Agent 本地通过独立持久化的单调递增代次防乱序——请求代次在 agent lock 内严格递增分配（不进入心跳协议字段），收到同步响应后加锁校验请求代次严格大于已应用代次才写盘，同号或更小一律丢弃，既零协议破坏又彻底防覆盖。
- 单轮最多 128 条告警，持久历史保留最近 512 条。按规则与 IP 去重，无源 IP 的文件和密钥事件区分各变动对象。检测规则、事件正文和命令均不得含实际业务域名、服务器 IP 或凭据。

## Hub HTTP

同规则同脱敏路径的 `SQLI`/`RCE` 在窗口内达到不同来源 IP 阈值时，Hub 合成 `SCAN_SWARM` P0，无单一封禁目标。`hub.swarm_detect` 默认开启，`hub.swarm_window` 默认 `24h`（`1m`–`8760h`），`hub.swarm_min_ips` 默认 `5`（`2`–`64`）；旧配置不必补键。聚合不替代原始 P0，不参与自动归档或自动解决，探针不得直接上报此保留规则。聚合走独立通知队列和小时预算（`swarm_sent_this_hour`），通道总发送量可达 `2 × max_per_hour`。

探针心跳单次超时 12 秒，事件上报和命令回执单次超时 5 秒，正常连接跨轮复用。传输失败、超时或心跳响应读取失败会关闭涉事 TCP 连接，同一 HTTP/2 连接上的并发请求可能随之退出。DNS 多地址直连时，刚失败的地址避让 2 分钟；所有候选均在冷却期则按解析结果重试。TLS 仍使用配置的主机名进行 SNI 和证书校验。配置出站代理时，探针只能避让自己实际拨号的代理地址。

默认监听 `localhost:18990`，上报与查询使用各自的 Bearer 令牌。可配置 `hub.node_tokens`，将独立令牌绑定到 `node_id`。映射非空时仅接受节点令牌，匹配的令牌上报其他节点时返回 403。映射为空时使用共享 `hub.write_token`。探针将选定的写令牌配置为本机 `hub.write_token`。Body 上限 1 MiB，单 hub 64 个节点，默认 1 分钟无心跳判为离线。`hub.startup_grace` 默认 `3m`（空或 `<=0` 关闭，上限 `24h`）：Hub 启动后的宽限期内暂缓 `NODE_OFFLINE`，避免迁移/重启后探针尚未重新上报时批量误报，宽限期后真实失联正常报警。状态文件保留最新心跳和 512 条近期事件。认证采用 PBKDF2-SHA256 密码哈希，登录按来源 IP 与用户名分别限速，成功登录写审计。掉线转换写入 `NODE_OFFLINE`，重启保留离线通知标记，收到新心跳后清除标记。表内「管理员会话」一律指「管理员密码会话」：只读令牌登录仅可读，未配置 `hub.ui_users` 时所有写操作返回 403。

| 方法与路径 | 访问 | 内容 |
| --- | --- | --- |
| POST `/api/v1/heartbeat` | 节点或共享写令牌 | `{node_id, alias, group?, bans, dry_run?, supports_commands?, allowlist_version?}`，`group` 为可选探针默认分组，`bans` 是最新实封快照（含 `permanent` 标记）；无待执行指令且白名单版本一致或旧探针返回 204，否则返回 200 `{commands?, allowlist?, allowlist_version?, sync_allowlist?}` |
| POST `/api/v1/events` | 节点或共享写令牌 | `{node_id, events}`，每批 1–128 条；命中 Hub 免报警白名单的事件静默过滤不入库不通知；Web/封禁事件可附脱敏 `evidence`（请求方法、脱敏路径、HTTP 状态码、响应字节与本机封禁动作），成功返回 204 |
| POST `/api/v1/commands/ack` | 节点或共享写令牌 | `{node_id, command_id, status, message, bans?}`，节点执行远程封禁或解封后回执状态并刷新活跃封禁快照。解封成功时即使回执省略 `bans`，Hub 也从快照移除目标 IP。记入永久 `security` 审计 `REMOTE_ACTION_ACK`，返回 204 |
| POST `/api/v1/nodes/{id}/actions` | 管理员会话 + `X-VPSGuard-Action: 1` | 向指定节点下发受控远程动作（仅限 `ban` / `unban`，`ttl` 支持 `5m`–`720h` 或 `permanent` 永久封禁），Hub 先拦截回环/私网/CGNAT 等受保护地址及 Hub 白名单 IP，节点端二次强制校验白名单与活跃 SSH 会话并尊重 `dry_run` 开关，持久化于 `StateDir/commands.json`（0600），记入永久 `security` 审计。目标 IP 已有活跃封禁时不再静默跳过：下发 `permanent` 且原记录非永久则就地升级为永久（三套后端的内核规则均不带 TTL、到期由 agent 回收，故只更新状态记录，不重复下发也不产生解封空窗；`dry_run` 节点只回报模拟结果不落盘；升级前复核活跃 SSH 与会话豁免），其余情况回执 `applied` + `IP is already banned until <RFC3339>` / `... permanently`（`dry_run` 节点回 `dry_run`），需先 `unban` 再下发才改变 TTL；已过期但尚未被 agent 回收的记录按不存在处理，重新下发真实规则；firewalld 记录在主机重启（boot ID 变化）后先按启动期清理再重新下发 |
| POST `/api/v1/nodes/batch-actions` | 管理员会话 + `X-VPSGuard-Action: 1` | 对多个节点下发相同的远程封禁/解封指令。请求体 `{node_ids?[], group_id?string, action, target_ip, ttl?, reason?}`（`node_ids` 与 `group_id` 二选一）。Hub 侧先校验回环/私网/白名单 IP，单节点 10s 顺序超时。已有活跃未过期封禁的 IP：若请求 `permanent` 返回 `already_banned` 状态含升级提示，其余返回新命令。返回 `{results: [{node_id, status ("queued"/"already_banned"/"error"/"skipped"), message, command?}], succeeded, failed, skipped}`，记入永久 `security` 审计 `BATCH_ACTION_REQUESTED` 包含目标节点列表 |
| GET `/api/v1/settings/allowlist` | Cookie 会话或读令牌 Bearer | 返回全舰队免报警白名单条目 `{entries}`（持久化于 `StateDir/allowlist.json`，0600 原子写） |
| POST `/api/v1/settings/allowlist` | 管理员会话 + `X-VPSGuard-Action: 1` | 新增免报警白名单 IP/CIDR（严格校验 IPv4 `≥/16`、IPv6 `≥/48`，去重、上限 256），即时生效并随心跳同步至在线节点，记入永久 `security` 审计 `ALLOWLIST_ADDED` |
| DELETE `/api/v1/settings/allowlist/{id}` | 管理员会话 + `X-VPSGuard-Action: 1` | 移除白名单条目并随心跳同步至在线节点，记入永久 `security` 审计 `ALLOWLIST_DELETED` |
| GET `/api/v1/actions` | Cookie 会话或读令牌 Bearer | 返回近期远程封禁/解封指令及执行回执状态 |
| GET `/api/v1/nodes/{id}/records` | Cookie 会话或读令牌 Bearer | 只读返回指定节点的单机档案 `{node, summary, events, dispositions, bans, commands, audits, ip_geo, truncated?, warnings?}`（4 并发护栏，不修改磁盘状态，`node` 不重复携带未截断 `bans`，`ip_geo` 仅覆盖当前返回记录中的 IP）：合并活跃历史与 `security_events.jsonl` 归档永久取证日志（标注 `archived:true`，不计入待处理；单文件超 32 MiB 时自动尾读最新 32 MiB 并写 `warnings`，超 1 MiB 异常行跳过并写 `warnings`）、独立按处置时间排序的 `dispositions` 告警处置列表（不受 500 条事件窗或 `status=pending` 筛选挤压）、未过期活跃封禁、完整存储窗口内远程指令（只读推导过期状态）及流式过滤的节点级审计（优先匹配 `auditEntry.nodes` 结构化节点列表，旧日志回退节点域白名单动作并在 `note=`/`msg=` 自由文本前截断）；支持 `severity`（`P0`/`P1`/`P2`，仅筛事件）、`status`（`pending`/`handled`/`open`/`investigating`/`resolved`/`ignored`，仅筛事件）、`q`（关键词，≤128 字节）与 `limit`（1–500，默认 200，按各列表分别生效，超限返回 `truncated`），`summary` 始终反映该节点全量统计 |
| GET `/api/v1/session` | 公开 | 返回当前会话状态、密码登录是否启用及 Hub 版本 |
| POST `/api/v1/login` | 登录凭据 | 密码账号或只读令牌登录，成功时设置 HttpOnly、SameSite=Strict Cookie；失败 5 次触发 15 分钟 IP/用户锁定并返回 429 与 `Retry-After` |
| POST `/api/v1/logout` | Cookie 会话 | 需要 `X-VPSGuard-Action: 1`；清除会话并返回 204 |
| GET `/api/v1/overview` | Cookie 会话或读令牌 Bearer | `{nodes, events, groups, ai_ready, commands, allowlist, repeat_sources?, ip_geo}`，节点按 `node_id` 自然排序，含 `online`、`last_seen`、`dry_run`、`supports_commands`、生效分组和活跃 `bans`；事件含 `id`、处置元数据、脱敏 `evidence` 与可选研判结果 `ai`；`commands` 为近期远程封禁/解封指令状态；`repeat_sources` 仅在启用独立节点令牌（`hub.node_tokens` 非空）时输出，聚合近 24 小时内在 ≥3 台不同节点具备严格一致实封记录（非 dry-run、`Ban.IP` 非空且匹配、`Ban.Backend` 为 `ufw`/`firewalld`/`iptables`）且未入白名单的公网来源（单 IP 保留上限 64 条命中，独立持久化于 `StateDir/repeat_sources.json`，绝不从无认证模式标记的历史 `security_events.jsonl` 反推；看板「活跃封禁」页签有命中时展示，并支持管理员二次确认一键通过 `batch-actions` 对未封禁在线实封节点下发 24h 封禁，已有活跃封禁的节点保留原规则并跳过）；`ip_geo` 为来源 IP 的异步地域与服务商/ASN 缓存（内网/回环本地标注不发外网请求，公网归属外联查询默认关闭，仅当 `hub.ip_geo_enabled: true` 显式开启时才通过纯 HTTPS 后台队列查询（启动预热、事件入队、飞书通知标注三处均受此开关约束）并持久化于 `StateDir/ip_geo.json`，0600 权限，7 天 TTL、失败 10 分钟冷却、不阻塞看板响应，同步供 AI 研判参考与前端关键词搜索） |
| PUT `/api/v1/alerts/status` | 管理员会话 + `X-VPSGuard-Action: 1` | 告警 4 态闭环更新（`open` / `investigating` / `resolved` / `ignored`），持久化于 `StateDir/alert_states.json`（0600 原子写，不修改或删除 `security_events.jsonl` 永久取证日志）；支持按 `event_ids` 精准更新或按 `filter` 批量更新 P1/P2；涉及 P0 关闭（`resolved`/`ignored`）强制要求显式点选 `event_ids` 且填写快捷结论（`blocked_ip`/`blocked_scan`/`verified_safe`/`normal_deploy`/`false_positive`/`other`）或备注并写入永久 `security` 级审计 `ALERT_STATUS_UPDATED` |
| POST `/api/v1/alerts/{id}/analyze` | 管理员会话 + `X-VPSGuard-Action: 1` | 对单条告警调用已启用的 AI 渠道生成白话结构化研判建议（持久化于 `StateDir/ai_triage.json`），受单条在途去重与每小时调用上限熔断保护；开启 `auto_resolve_low_risk` 时仅允许对高置信无害 P1/P2 自动标记处置并写入 `ALERT_AI_AUTO_HANDLED` 审计。未提供有效建议结论时，`routine_noise` 按扫描拦截证据使用 `blocked_scan` 或 `verified_safe`，`likely_false_positive` 默认使用 `false_positive`。AI 使用 `blocked_scan` 须有 HTTP 拦阻证据，或敏感路径探测的统一兜底证据。无证据的历史 `SCAN_404` 仍可由确定性策略归档。代码硬拦截绝不自动关闭 P0 或修改防火墙 |
| POST `/api/v1/alerts/analyze-batch` | 管理员会话 + `X-VPSGuard-Action: 1` | 对当前筛选范围内的待处理告警批量执行 AI 研判（单批上限 20 条、3 并发、受每小时调用上限熔断及 35s 软预算 / 48s 硬上限保护，超时前优雅收口并返回 `partial:true` 与已完成结果，避免触发常见 60s 反向代理 504；看板 UI 按每片 3 条顺序推进并展示实时进度，同时清洗网关/上游 HTML 错误页），高置信无害 P1/P2 自动消警并留痕，P0 高危与低/中置信告警保留待人工拍板，记入 `ALERT_AI_BATCH_ANALYZED` 审计 |
| GET `/api/v1/settings/ai` | Cookie 会话或读令牌 Bearer | 返回脱敏后的多渠道 AI 研判配置（绝不回显 API Key 明文）、本小时用量与本机放行白名单前缀 |
| PUT `/api/v1/settings/ai` | 管理员会话 + `X-VPSGuard-Action: 1` | 更新默认渠道、可选自动研判开关/级别、每小时上限（1–500）与输出语言，持久化于 `StateDir/ai_config.json`（0600），记入永久 `security` 审计 `AI_SETTINGS_UPDATED` |
| POST `/api/v1/settings/ai/models` | 管理员会话 + `X-VPSGuard-Action: 1` | 按选定协议与接口地址拉取当前渠道可用模型列表（OpenAI 兼容自动探测 `/v1/models` 并返回 `suggested_base_url`，支持 Anthropic `/v1/models`、Gemini `/v1beta/models` 及 Ollama `/api/tags`）；复用公网 HTTPS 拨号级 SSRF 防线、2s 限频、2 MiB 响应上限与同源已存密钥保护（跨源绝不复用密钥） |
| POST `/api/v1/settings/ai/providers` | 管理员会话 + `X-VPSGuard-Action: 1` | 新增 AI 渠道（OpenAI 兼容 / Anthropic Messages / Google Gemini Header Auth；覆盖 OpenAI / DeepSeek / 通义千问 / 智谱 / OpenRouter / 本地 Ollama 等），复用公网 HTTPS 拨号级 SSRF 防线（本地地址仅当只读配置 `hub.allow_local_ai_urls` 显式放行），记入永久 `security` 审计 |
| PUT `/api/v1/settings/ai/providers/{id}` | 管理员会话 + `X-VPSGuard-Action: 1` | 更新 AI 渠道（留空 API Key 自动沿用原值），记入永久 `security` 审计 |
| DELETE `/api/v1/settings/ai/providers/{id}` | 管理员会话 + `X-VPSGuard-Action: 1` | 删除 AI 渠道，记入永久 `security` 审计 |
| POST `/api/v1/settings/ai/providers/{id}/test` | 管理员会话 + `X-VPSGuard-Action: 1` | 发送只读连通性测试（单渠道 10s 限频，错误与回显均强制脱敏 API Key），返回 `{ok, latency_ms, reply?, error?}` 并记入永久 `security` 审计 |
| GET `/api/v1/settings/groups` | Cookie 会话或读令牌 Bearer | 返回托管节点分组列表与节点指派表 `{groups, assignments}`（持久化于 `StateDir/groups.json`，0600 原子写） |
| POST `/api/v1/settings/groups` | 管理员会话 + `X-VPSGuard-Action: 1` | 新建节点分组（上限 32 个，大小写不敏感去重），记入 `GROUP_CREATED` 审计 |
| PUT `/api/v1/settings/groups/{id}` | 管理员会话 + `X-VPSGuard-Action: 1` | 重命名节点分组，记入 `GROUP_UPDATED` 审计 |
| DELETE `/api/v1/settings/groups/{id}` | 管理员会话 + `X-VPSGuard-Action: 1` | 删除节点分组并解除该组节点指派，记入 `GROUP_DELETED` 审计 |
| PUT `/api/v1/settings/groups/assign` | 管理员会话 + `X-VPSGuard-Action: 1` | 单台或批量分配节点分组（`{group_id, node_ids, reset?}`，`group_id=""` 显式设为未分组并覆盖探针默认，`reset:true` 恢复探针默认），记入 `NODE_GROUP_ASSIGNED` 审计 |
| GET `/api/v1/audit?level=all\|normal\|security&limit=200` | Cookie 会话或读令牌 Bearer | 活动审计条目 `{entries,stats}`；最多 1000 条。统计含活动安全/普通日志、gzip 归档及安全事件文件 |
| GET `/api/v1/settings/retention` | Cookie 会话或读令牌 Bearer | 返回 `{policy,stats,last_cleanup_at,last_cleanup_removed,last_cleanup_freed_bytes}` |
| PUT `/api/v1/settings/retention` | 管理员密码会话 + `X-VPSGuard-Action: 1` | 只允许更新 `normal_days`、`normal_max_mb`、`cleanup_interval`；任何安全保留字段均拒绝 |
| POST `/api/v1/settings/retention/cleanup` | 管理员密码会话 + `X-VPSGuard-Action: 1` | 立即只清理普通审计日志与过期普通事件；返回 `{removed,freed_bytes}` |
| GET `/api/v1/settings/triage` | Cookie 会话或读令牌 Bearer | 返回当前确定性告警自动处置策略 `{policy}`（持久化于 `StateDir/triage_policy.json`，0600，未配置时回退 `hub.json`） |
| PUT `/api/v1/settings/triage` | 管理员密码会话 + `X-VPSGuard-Action: 1`（严禁读令牌，无 `ui_users` 时亦拒绝） | 更新自动处置策略，落盘并写安全审计 `TRIAGE_POLICY_UPDATED`，回扫未人工干预的待处理告警后返回 `{policy,auto_closed}`。`auto_suppress_blocked_banned_p0` 仅影响公网实封新上报（不回扫历史）；`auto_suppress_blocked_loopback_p0`（默认 `false`）启用时同时回扫未人工标注/重开的历史回环 `403`/`444` P0（受单节点 10 分钟 3 条上限约束）；两个字段省略时均保留当前值，显式 `false` 关闭 |
| GET `/api/v1/settings/notifications` | Cookie 会话或读令牌 Bearer | 返回脱敏后的动态通知渠道列表、本地白名单前缀与冷却时长（绝不回显密钥/Token 明文） |
| POST `/api/v1/settings/notifications` | 管理员会话 + `X-VPSGuard-Action: 1` | 新增通知渠道（飞书机器人/飞书自建应用 `feishu:app` 均发送 Card JSON 2.0 语义色结构化卡片，按严重级别优先展示并剥离请求路径中的查询参数与凭据段，配置 `hub.public_url` 后在 Hub/探针/`test-notify` 均渲染看台按钮，自定义机器人关键词校验需匹配 `VPSGuard` 等卡片词；钉钉/企微/短信/Telegram/Slack/Webhook），持久化到 `StateDir/notifications.json`（0600），记入安全审计 |
| PUT `/api/v1/settings/notifications/{id}` | 管理员会话 + `X-VPSGuard-Action: 1` | 更新通知渠道；留空敏感字段（URL/密钥/Token/已脱敏请求头）自动沿用原值，记入安全审计 |
| DELETE `/api/v1/settings/notifications/{id}` | 管理员会话 + `X-VPSGuard-Action: 1` | 删除通知渠道，记入安全审计 |
| POST `/api/v1/settings/notifications/{id}/test` | 管理员会话 + `X-VPSGuard-Action: 1` | 通过该渠道发送一条 P2 测试消息（单渠道 10s 限频），返回 `{ok,error?}` 并记入安全审计 |
| GET `/`、`/app.js`、`/style.css`、`/favicon.svg`、`/favicon.ico` | 公开静态页面 | embed.FS 同源资源。CSP 为 `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`；无外链。仅语言和主题使用浏览器本地存储。

发布门禁使用 `gofmt -l .`、`go vet ./...`、`go test -race -v ./...`、Linux amd64/arm64 静态交叉编译。实封后端需在隔离 Linux 上检查系统规则与回滚，再进入发布验收。


### Hub 安全日志与清理

默认安全日志策略为只读 `keep_security_forever: true`；后台 PUT 不能变更 `security_days`、`security_rotate_mb`、`security_max_total_mb` 或关闭永久保护。超过单文件阈值后先原子改名暂存，再无损 gzip 压缩到 `archives/*.jsonl.gz`，确认归档落盘后才删除暂存文件。归档不会被普通清理删除。所有安全文件及归档计入总量上限；达到上限后保留既有记录并拒绝新安全日志写入，不会为了腾空间删旧文件。普通审计支持按 `normal_days` 与 `normal_max_mb` 清理，`cleanup_interval` 有效范围为 5 分钟至 168 小时。安全日志防护说明在看板始终可见。

### Hub 统一通知代发与自动处置护栏

v0.6.1 在 v0.6.0 的宿主真相与 Hub 确定性自动处置引擎基础上，补充两项生产运维优化（策略持久化于 `StateDir/triage_policy.json`，0600，可通过 `/api/v1/settings/triage` 与看板「日志清理策略」页签实时切换，更新后立即回扫待处理队列）：

- **探针侧宿主真相取证（由各节点 `node_tokens` 鉴权声明）**：
  - `ScanWeb`（`WEBSHELL_DROP`）在全文件（≤2 MiB）SHA-256 摘要、文件大小与 `(dev, ino)` 均未变时跳过纯 mtime 重复上报（旧版无 `Ino` 且带完整摘要的记录会在首轮自动补齐且不重复告警，超大无摘要文件除外；已追踪文件即使被替换后回拨窗口外 mtime 也会因 inode 变化强制重扫；超大文件不做部分摘要去重）；并执行 fail-closed 的 `git-clean` 发版验真（校验脚本文件本身、`repoRoot`、`.git`、`.git/HEAD`、符号引用目标 ref/`packed-refs`、`.git/objects`、`.git/refs`、`.git/config` 均非符号链接、非世界可写且仅对 `root:root` 允许组可写、非未知 UID 与非 Web 进程属主；对仓库根之下的中间工作树目录兼容宝塔等面板 `www:www 0755` 目录属主；当 `web_root` 指向单仓多目录的子目录〔如 `code/app-php`、`public`〕且其内部未找到 `.git` 时，v0.7.4 起受控向上查找最多 **3** 级同设备号（`st_dev`）父目录的 `.git`——拒绝跨 `st_dev` 设备边界（不区分同设备 Linux bind mount）、拒绝 `repoRoot` 至 `leafDir` 链路内（含 `repoRoot` 与 `cleanWebRoot`）的符号链接或世界可写目录（不校验 `repoRoot` 之上的系统路径前缀）、严禁越过未通过校验的内层/上层 `.git`、严禁查至文件系统根目录 `/`——并通过 `os.OpenRoot(repoRoot)` 与 `os.OpenRoot(webRoot)` 双重锚定在 git 验真前后校验完整目录链、`cleanWebRoot` 绑定及目标文件 `(dev, ino)` 身份一致，且仅在后置路径与目录链校验通过后才按 `(repoRoot, dev, ino)` 缓存仓库快照以收窄竞态窗口，剥离外部 `GIT_*` 环境、单次解析 40 位 `HEAD` SHA 后流式有界读取 `ls-tree` ≤4 MiB / 全扫描 ≤10 万条目），在 `evidence` 中附带 `deploy_verified`、`file_owner`、`git_commit`（证明扫描时读取到的精确字节匹配 `HEAD`，而非内核级原子路径冻结）；当 `deploy_verified=false` 时，Agent 将诊断原因以静态短文案（不含路径/UID/git输出）追加在事件正文尾部 `(deploy_unverified: <reason>)`，不引入新 JSON 字段以兼容旧 Hub 的 DisallowUnknownFields 严格解码。
  - `Network` 使用独立于主阈值计数（2048 槽位）的 `Probes` 表（独立上限 512）追踪同 IP 窗口内不同敏感探测/RCE 路径：窗口内任一异尺寸/异状态 `2xx/3xx` 响应立即锁存 `Mixed=true`（整窗不可被后续样本冲掉），仅在无混合尺寸且 ≥3 个未过期不同路径返回完全一致的非零 `2xx/3xx` `(status, bytes)` 时标记 `evidence.uniform_fallback=true`。
  - `model.IsBlockedHTTPStatus` 扩展覆盖 `400`、`403`、`404`、`405`、`410`、`429`、`444`、`451`（`499` 仍不视为拦截）。
- **Hub 确定性自动处置规则（默认策略与安全底线）**：
  - `auto_archive_scan_noise`（默认 `true`）：非 P0 `SCAN_404`（无证据或拦阻状态码）与非 P0 `SENSITIVE_PROBE`（拦阻状态码或 `uniform_fallback=true`）自动归档并跳过通知与自动 AI。当前探针仅在 HTTP 403/404 生成 `SCAN_404`，在命中敏感路径探测条件时生成 `SENSITIVE_PROBE`（含 HTTP 503）。Hub 对两类上报的 HTTP 503 统一复核，事件必须自带实封证据，且 Hub 在处置锁内核实该节点明确处于实封模式、最新快照仍有同 IP、同规则、同创建时间和后端的有效封禁。单纯后端故障返回的 503 缺少扫洞规则和当场实封证据，保留通知。过期、已解封或证据不足时保留通知。探针提供有效实封证据时记为 `resolved / blocked_ip`，其余命中事件记为 `resolved / blocked_scan`。历史 `false_positive` 处置仍可读取和编辑，不迁移旧记录。一旦 `alert_states.json` 写入 `blocked_scan`，回滚至未包含该枚举的 Hub 前须先恢复发版前备份，或将状态文件中的 `blocked_scan` 映射回 `false_positive`，因为旧版加载器拒绝未知枚举。
  - `auto_archive_verified_deploy`（默认 `true`）：`P2 WEBSHELL_DROP` 且 `deploy_verified=true`（非 Web 属主 + git HEAD 一致）自动归档 `resolved / normal_deploy`，跳过通知与自动 AI；未入库/改脏/Web 属主脚本绝不豁免。
  - `auto_archive_banned`（默认 `true`）：`P2 MANUAL_BAN` 及探针已真实执行防火墙封禁（严格核对 `ban.ip == target_ip`、`ban.rule == rule`、`!dry_run`、`backend != noop` 且未过期）的 `SSH_BRUTE`/`ADMIN_BRUTE`/`SCAN_404` 自动归档 `resolved / blocked_ip`；两类 HTTP 503 扫洞统一由 `auto_archive_scan_noise` 处置。绝不因事后封禁关闭未拦截的 `SENSITIVE_PROBE`。
  - `auto_archive_verified_deploy_p0`（**默认 `false`，可选开关**）：关闭时保留 P0 待处理并展示「已验 git 干净发版」徽标及传入 AI 研判；管理员密码登录显式开启后，**仅在对应事件已确认落盘 `security_events.jsonl` 且 `AUTO_TRIAGE_P0_CLOSED` 完整事件 ID 安全审计先写入成功的前提下**，才自动标为 `resolved / normal_deploy`（无 IP 的多条脚本事件在安全日志去重键中纳入事件 ID，绝不互吞）。
  - `auto_resolve_banned_p0`（**默认 `false`，可选开关**）：开启后，对探针已真实实封的 `P0 SQLI`/`RCE`，入库时保持待处理并正常入队推送飞书/短信，**仅当至少 1 条匹配 P0 通知渠道真实投递成功，且永久取证与完整 `AUTO_TRIAGE_P0_CLOSED` 审计均确认落盘后**，才自动标为 `resolved / blocked_ip`；队列满、发送失败或未配置 P0 渠道时保持待处理。
  - `hub.auto_suppress_blocked_banned_p0`（默认 `false`，旧配置和旧策略文件可省略）：启用后，仅对新上报的公网实封 P0 `SQLI` / `RCE` 生效。公网实封静默处置的 HTTP 响应必须满足 `HasConfirmedHTTPBlock()`：即 `403`、`444`，或仅限 `RCE` 的已知小响应体（`1..1024B`，拒缺字节/0B）纯 `GET` 单层解码越根路径穿越 `400`（严格满足 `/<无..安全前缀>*/<连续..且数量大于前缀数>/etc/(passwd|shadow)`，禁止 `?`/`#`/`\`/`%`/双斜杠/`.`/截断/交错目录/大小写变体及代码执行关键词；默认 Nginx/Apache 会在 URI 解析阶段直接拒掉该类请求，标准 `combined` 日志无法额外区分代理是否转发给返回同形态小体量 `400` 的后端，通用应用 `400`、双层编码、`HEAD`/`POST`、含查询串与全部 `SQLI 400` 均不静默），且节点明确上报非模拟模式。事件自带的实封须与节点当前活跃封禁清单相符。无自带封禁的跟发事件仅放行 `action=alert_only`，并要求当前节点快照中存在同 IP、具备创建时间且未过期的 SQLI/RCE 实封。按 Agent 本机时钟比较，事件时间最迟可为封禁创建后 10 秒（含边界），允许封禁创建前已记录的请求。熔断跳过证据仅进入熔断路径。Hub 在提交处置前重新核对策略与封禁证据，写完安全审计后再次检查有效期。Hub 依次确认 `security_events.jsonl` 与 `AUTO_TRIAGE_P0_CLOSED` 安全审计写入并 `fsync` 成功，再提交 `resolved / blocked_ip` 处置，之后才从飞书、短信和门铃 Webhook 的共同通知入口移除单条事件。无有效实封证据、已解封、到期、模拟模式或模式未知、写入失败时走原 P0 通知路径。该选项与发版 P0 策略独立，先于投递后结单策略判定，且公网实封路径不会回扫历史事件。
  - `hub.auto_suppress_blocked_loopback_p0`（**默认 `false`，独立 opt-in 开关**，v0.7.3）：与公网实封静默彻底解耦，仅在管理员显式启用后，对严格满足真实回环来源（`127.0.0.0/8` 或 `::1`，绝不含 RFC1918 内网）、HTTP 状态码为 `403` 或 `444`、探针明确上报 `action=protected` 且 `ban==nil` 的 P0 `SQLI` / `RCE`（典型如本机 Nginx 规则自检探针）生效。启用后须满足三重硬护栏：① 单节点 ±10 分钟窗口（含边界）内最多自动归档 **3** 条（独立持久化于 `hub.json` 的按节点窗口记录 `loopback_p0s`，单节点最多留存 32 条、最多 64 个节点，不受全局 512 条历史淘汰与重启重置影响；顺序上报自第 4 条起、同批达 4 条及以上则整批退出静默，且节点记录满载或窗口前缘被 32 条上限截断导致证据不完整时一律 fail-closed 退出静默，保留 `open` 并触发完整 P0 告警与 AI 研判）；② 必须先确认 `security_events.jsonl` 永久取证与 `AUTO_TRIAGE_P0_CLOSED` 安全审计均已 `fsync` 落盘，再自动标为 `resolved / blocked_scan` 并抑制单条通知与自动 AI，且绝不计入公网 `blocked_p0_waves`；③ 启动及 `PUT /api/v1/settings/triage` 开启时仅回扫从未被人工标注、且具备持久化窗口记录（`loopback_p0s`）的未处置回环 `403`/`444` P0（旧版升级前缺失原始持久化窗口记录的历史事件一律 fail-closed 保留 `open`），管理员通过 `PUT /api/v1/alerts/status` 手工重新打开（`status="open"`）的告警会持久化显式 `open` 人工记录，重启或策略保存均绝不重新归档。安全边界声明：因标准 Nginx `combined` 访问日志无法区分运维单次本机自检与单次被 403 拒绝的本机 SSRF，故该开关默认关闭；非 `403`/`444`（如 `200`/`302`/`400`/`404`/`500`）、RFC1918 内网来源及超 3 条/窗口突发均强制保留 P0 告警。
  - 静默波次按节点聚合已处置的不同源 IP，跨路径和规则计数，复用 `swarm_window` 和 `swarm_min_ips`。达到阈值后，`SCAN_SWARM` 汇总列出规则、响应码、脱敏路径摘要和实封来源数，走独立汇总队列和通道预算。`swarm_detect` 控制旧的跨节点路径聚合。静默波次在窗口内只在成功进入两个汇总队列后记录已发标记。波次状态写入或汇总入队失败时，当批事件走原 P0 通知路径，已落盘的取证和处置继续保留。
  - 飞书将静默波次显示为蓝色 P2「已拦截扫描汇总」，正文说明观测窗口、来源数量、拦截响应码和实时封禁结果。看板、通道级别筛选和非飞书通知继续使用原始 P0，Webhook 保留原字段与英文消息。常规 `SCAN_SWARM`、封禁熔断和疑似木马仍显示红色 P0。飞书内置规则以中文说明观测结果及需要核查的事项。
  - 同一开关启用时，Hub 还对同节点熔断窗口内的 P0 `SQLI` / `RCE` 降噪。仅在收到 `BAN_FUSE` 上报的窗口上限、请求满足 `HasConfirmedHTTPBlock()`（`403`/`444` 或上述越根路径穿越 `RCE 400`）、且探针确认该次封禁被熔断跳过时，才停发单条通知。原事件按 P0 留档待核，飞书蓝色 P2「熔断期拦截汇总」说明请求已拦截、来源未自动封禁。该波次单独累计并复用汇总队列和小时预算。Hub 在锁内复核节点状态和熔断窗口后才写入波次。窗口过期、状态变化、证据缺失、节点模式未知或为模拟、写入或入队失败时走原 P0 通知路径。两类静默波次互斥，最终仍需通知的事件参与旧路径聚合。其他响应码继续发 P0 红卡。
  - 探针在分批上报前优先排列 `BAN_FUSE`，该事件继续发红卡。成功心跳返回 `VPSGuard-Ban-Fuse-Evidence: 1` 时，探针才在该轮 Hub 上报中带上熔断证据。通用 Webhook 和旧 Hub 继续接收原有 JSON 字段。探针和 Hub 通知对 P0 `SQLI` / `RCE` 分别按 `403`/`444`（`blocked`）、越根路径穿越 `400`（`blocked_400`）与其他未确认响应（`unconfirmed`）三桶独立冷却，互不压制。
  - 带熔断证据的批次收到未携带 `VPSGuard-Ban-Fuse-Evidence: 1` 响应头的 HTTP 400 时（确认为旧 Hub），探针关闭该轮证据上报，去掉这两个字段后立即重发同批一次；新版 Hub 自身校验失败返回的带头 400 不触发降级重送。`security_events.jsonl` 的 1 分钟去重同样将 `403`/`444`（`blocked`）、越根路径穿越 `400`（`blocked_400`）与其他响应（`other`）三桶分开。带 `banned`、`alert_only` 动作的已拦 P0 SQLI/RCE，以及满足上述边界的回环 `403`/`444`（`action=protected`）P0 SQLI/RCE 均按事件 ID 独立取证，仍受安全日志磁盘硬上限保护。
  - **节点恢复自动结单 `NODE_OFFLINE`（v0.6.1）**：仅当节点从离线状态转为在线（`offline -> online` 心跳恢复转换）时，Hub 在同一锁一致性边界内自动将该节点历史未处置（仍为 `open` 且未被人工标记 `investigating`）的非 P0 `NODE_OFFLINE` 告警结单为 `resolved / verified_safe`（`updated_by=system`），保留原事件于 Hub 有界事件历史中，且后续常态在线心跳绝不重新关闭操作员手工重开的告警。
- 告警列表默认折叠非 P0、由系统自动归档且结论为已拦截的 SCAN_404 与 SENSITIVE_PROBE 告警。按钮高亮表示折叠已开启。工具栏显示当前筛选范围内的隐藏条数，可一键展开搜索或已处理列表中的匹配项。
- 自动结单仅在 `alert_states.json` 持久化成功后才跳过对应通知或自动 AI；写入失败、并发策略代数变更或已有处置状态时按 fail-closed 保留原流程。已验发版和统一回退响应等证据以节点声明口径注入 AI 研判提示词与飞书 Card JSON 2.0 元信息栏；Hub 为飞书通道设立独立异步队列（`feishuNotifyCh`），确保短信等非飞书通道在同批及跨批场景下均绝不等待 GeoIP；飞书卡片发送前基于 GeoIP 缓存（缺失公网 IP 限时 2 秒内同步补查最多 4 个，超时不阻塞告警）为来源 IP 自动标注「地域 · 运营商」（仅用于展示字段 `TargetGeo`，不接受探针 JSON 伪造，不影响短信简短格式）。

Hub 收到节点上报事件与离线事件后，通过有界异步队列统一按渠道勾选的严重级别（`P0`/`P1`/`P2`，短信默认 `P0`，其余默认 `P0`+`P1`）分流代发，内置 5 分钟「渠道+节点+规则+目标 IP」冷却去重与单渠道每小时发送上限熔断（短信默认 20/h，其余默认 60/h）。对于不含危险函数的普通脚本变动（`WEBSHELL_DROP` 非 `P0`），探针与 Hub 均按 `P2` 归档展示（兼容旧版探针上报的 `P1 WEBSHELL_DROP` 亦自动降级为 `P2`），仅含危险函数的疑似木马（`P0`）触发高危告警与永久安全留痕，避免正常发版刷屏。动态渠道持久化于 `StateDir/notifications.json`（0600，跨进程 `notifications` 锁），若文件不存在则回退读取只读配置中的 `notifications`。安全护栏：默认仅允许公网 `https://` 目标并在拨号阶段复验解析 IP（严格按 IANA 排除回环、私网、CGNAT、广播/组播、保留与 `169.254.0.0/16` 云元数据 SSRF），仅当只读配置 `hub.allow_local_notify_urls` 显式放行字面回环或私网 IP 前缀时才允许对应本地目标（如本地短信中转服务）；启用管理员密码登录后，通知渠道增删改测仅允许密码会话操作（拒绝携带 `Authorization` 读令牌）且所有变更记入永久 `security` 审计日志。

- **Optional generic webhook cooldown (v0.6.3):** Hub only, for `type: "webhook"` with an empty or `generic` format. `cooldown_seconds` accepts 0 for the five-minute default, or an integer from 300 to 86400 (five minutes to 24 hours). `dedup_by_node_ip` defaults to `false`; when enabled it folds non-P0 `SCAN_404` / `SENSITIVE_PROBE` with HTTP status 403, 404 or 444 and the same node and source IP. An opted-in channel uses a separate in-memory table (4096 entries shared across opted-in channels). For `SENSITIVE_PROBE`, both the agent and every Hub channel key `2xx` separately from other unblocked responses, including when no source IP is available. P0 always uses the shared five-minute table, even on mixed-severity webhooks. Feishu, SMS and all other non-generic channels always keep the original five-minute window with no folding. The opt-in Hub options do not change agent-direct cooldown windows, auto-disposition or hourly channel limits.
- Both options can be set in static `notifications` or via the notification settings API. Static and dynamic files and the settings API reject unknown fields, invalid values and non-default options on ineligible channels. On `PUT`, omitted options are preserved if the target remains a generic webhook and cleared if the target no longer supports them. Explicit unsupported values are rejected; `false` and `0` clear the options. The per-channel `cooldown_effective_seconds` reports the non-P0 window; the top-level `cooldown_seconds` still reports the five-minute default. Before rolling back to an older binary, remove `dedup_by_node_ip` and `cooldown_seconds` from every static JSON notification entry: older versions reject unknown static fields.
- SMS 支持 `hmac-json`：以 JSON 对象模板构造请求，每次发送强制生成时间戳与随机防重放字段，并使用 Secret 对规范化 JSON 执行 HMAC-SHA256 签名；只读访问不返回短信模板正文。
- 后台异步自动 AI 研判的单次上游请求超时为 90 秒；同步单条与连通性测试仍为 30 秒，批量软预算 35 秒、硬上限 48 秒。
