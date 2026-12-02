# VPSGuard（vpsguard）仓库工程守则

> 开源零依赖 Go 单二进制服务器安全哨兵：轻探针检测 + 多通道告警 + 自动封禁 IP（含防误封护栏）+ 可选轻量中心看台。

## 架构防乱底线（从第 1 天起执行）

1. **单一事实来源与唯一实现**：同一安全检测规则、配置 Schema、告警事件模型与防火墙抽象只保留 1 份权威实现；新增标准实现必须同步迁移所有内部旧调用方并删除已退役内部旧代码，禁止新旧并存。
2. **三层单向依赖**：
   - `cmd/vpsguard` & `internal/hub`（入口 CLI / HTTP 看台与上报 API）→ `internal/engine` & `internal/detector` & `internal/firewall`（核心检测引擎、去噪冷却、封禁策略与状态机）→ `internal/notify` & `internal/store` & `internal/config`（通知通道、轻量持久化与配置加载）。
   - 禁止逆向依赖、循环依赖；核心检测逻辑与防火墙抽象不得散落在 CLI 入口或 HTTP Handler 中。
3. **零外部运行时依赖与深模块设计**：优先使用 Go 标准库（`CGO_ENABLED=0` 静态单二进制，跨平台 2 秒交叉编译 `linux/amd64` 与 `linux/arm64`，常驻内存目标 <20MB）；每层封装须通过删除测试，不堆无用抽象。
4. **防误封与外部契约硬边界**：
   - **绝对白名单铁律**：回环地址（`127.0.0.0/8`、`::1`）、RFC1918/ULA 私网、用户静态 `allow_ips`、以及当前活跃 SSH 连接来源 IP 必须永远豁免封禁，任何规则不得绕过；
   - **独立防火墙命名空间与 TTL 自动解封**：防火墙操作严格限定在专属链/注释（`VPSGUARD`），带 TTL 到期自动解封与单窗口封禁率熔断开关，支持 `--dry-run`（仅告警不封禁）和一键 `unban` / `cleanup` 回滚；
   - **脱敏红线**：开源仓库严禁出现任何真实业务域名、服务器公网 IP、真实手机号、私钥、Token 或甲方名称。
5. **唯一现行基线随代码同提交**：本仓只维护 1 份唯一现行规格基线 `docs/CURRENT.md`（不另建 `PROGRESS.md`/`BACKLOG.md`/`ADR.md`），改动核心模块、CLI 参数、配置 Schema 或 HTTP API 必须在同一次 commit 同步更新。
6. **自动化防回归门禁**：每次提交前必须通过：`go vet ./...`、`go test -race ./...`、`CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build ./cmd/vpsguard`。
