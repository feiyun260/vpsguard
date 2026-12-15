package notify

import (
	"fmt"
	"strings"
	"time"

	"vpsguard/internal/model"
)

func isFeishuBlockedWave(ev model.Event) bool {
	return ev.Rule == model.ScanSwarm && ev.Swarm != nil && (ev.Swarm.BlockedAndBanned || ev.Swarm.BlockedDuringFuse)
}

func feishuCardSeverity(ev model.Event) model.Severity {
	if isFeishuBlockedWave(ev) {
		return model.P2
	}
	return ev.Severity
}

func feishuSwarmMessage(ev model.Event) string {
	const urgent = "尚未确认全部拦截并封禁，请立即核查是否有漏网请求或来源尚未封禁。"
	summary := ev.Swarm
	if summary == nil {
		return "多个来源集中扫描同一路径。" + urgent
	}
	window := summary.Window.Round(time.Minute)
	var period string
	if hours := window / time.Hour; hours > 0 {
		period = fmt.Sprintf("%d 小时", hours)
	}
	if minutes := window % time.Hour / time.Minute; minutes > 0 {
		period += fmt.Sprintf(" %d 分钟", minutes)
	}
	var rules []string
	for _, rule := range summary.Rules {
		rules = append(rules, feishuRuleLabel(rule))
	}
	attempts := fmt.Sprintf("过去 %s内，%d 个不同 IP 发起%s探测。", strings.TrimSpace(period), summary.SourceCount, strings.Join(rules, "、"))
	if !isFeishuBlockedWave(ev) {
		return attempts + fmt.Sprintf("涉及 %d 台节点。", summary.NodeCount) + urgent
	}
	message := attempts + fmt.Sprintf("汇总中的请求均已返回 %s 拦截。", strings.Join(summary.Statuses, "、"))
	if summary.BlockedDuringFuse {
		message += "节点处于封禁熔断期时未自动拉黑这些新来源，请关注封禁恢复。"
	} else {
		message += "探针已实时封禁这些来源，暂无需处理。"
	}
	var paths []string
	for _, raw := range summary.Paths {
		if path := feishuSanitizePath(raw, 96); path != "" {
			paths = append(paths, "`"+path+"`")
		}
	}
	if len(paths) > 0 {
		message += "命中路径：" + strings.Join(paths, "、")
		if summary.PathCount > len(paths) {
			message += fmt.Sprintf("等 %d 条", summary.PathCount)
		}
	}
	return message
}

func feishuRequestOutcome(ev model.Event) string {
	if ev.Evidence == nil || ev.Evidence.Status == 0 {
		return "缺少响应状态，无法确认请求已被拦截。"
	}
	status := ev.Evidence.Status
	blocked := model.IsBlockedHTTPStatus(status)
	if ev.Rule == "SQLI" || ev.Rule == "RCE" {
		blocked = ev.HasConfirmedHTTPBlock()
	}
	if blocked {
		return fmt.Sprintf("服务器返回 %d，已拒绝该请求。", status)
	}
	return fmt.Sprintf("服务器返回了 %d，无法确认请求已被拦截。", status)
}

func feishuBanOutcome(ev model.Event) string {
	if ev.Evidence != nil {
		switch ev.Evidence.Action {
		case "dry_run":
			return "探针处于演练模式，未实封来源。"
		case "protected":
			return "来源受保护，探针未封禁。"
		case "alert_only":
			if !ev.Evidence.BanFuseSkippedAt.IsZero() {
				return "探针当时触发封禁熔断，该来源未被自动封禁。"
			}
		case "banned":
			ban := ev.Ban
			if ban != nil && ev.TargetIP != "" && ban.IP == ev.TargetIP && ban.Rule == ev.Rule &&
				!ban.DryRun && ban.Backend != "" && ban.Backend != "noop" && (ban.Permanent || ban.ExpiresAt.After(ev.At)) {
				return "探针上报当时已封禁该来源。"
			}
		}
	}
	return "本次告警未确认来源已实封。"
}

func feishuEventMessage(ev model.Event) string {
	switch ev.Rule {
	case model.ScanSwarm:
		return feishuSwarmMessage(ev)
	case "SQLI", "RCE":
		return "请求中发现" + feishuRuleLabel(ev.Rule) + "特征。" + feishuRequestOutcome(ev) +
			feishuBanOutcome(ev) + "请立即核查访问日志和封禁状态。"
	case "ADMIN_BRUTE":
		return "同一来源多次向后台登录页提交请求。" + feishuRequestOutcome(ev) +
			feishuBanOutcome(ev) + "请核查是否有异常登录。"
	case "SSH_BRUTE":
		return "同一来源 SSH 多次登录失败，疑似暴力破解。" + feishuBanOutcome(ev) + "请核查是否有异常登录。"
	case "SSH_PASSWORD_LOGIN":
		return "SSH 已接受密码登录。请立即核查登录记录和 SSH 配置。"
	case "SSH_UNKNOWN_KEY":
		return "SSH 已接受未列入白名单的公钥。请立即核查登录来源和授权公钥。"
	case "SSH_KEY_ADDED", "SSH_KEY_CHANGE":
		return "发现未列入白名单的 SSH 授权公钥。请立即核查公钥归属和添加记录。"
	case "WEBSHELL_DROP":
		message := "发现近期变动的可执行脚本，请核对是否来自正常发布。"
		if ev.Severity == model.P0 {
			message = "发现可能是木马的脚本，请立即核查文件来源和近期访问。"
		}
		// The built-in detector appends the quoted filename to these messages.
		for _, prefix := range []string{"Recently changed executable script: ", "Recently changed executable script contains a dangerous function: "} {
			if name, ok := strings.CutPrefix(ev.Message, prefix); ok {
				message += " 文件：" + name
				break
			}
		}
		return feishuCleanText(message, 260)
	case "SENSITIVE_PROBE":
		return "同一来源反复探测敏感文件。" + feishuRequestOutcome(ev) +
			feishuBanOutcome(ev) + "请核查敏感文件是否可被外部访问。"
	case "SCAN_404":
		return "同一来源反复扫描网站路径。" + feishuRequestOutcome(ev) +
			feishuBanOutcome(ev) + "请留意同一来源是否还有未被拒绝的请求。"
	case "BAN_FUSE":
		return "封禁速率或生效中的封禁条数达到上限，系统已触发保护，暂停新增自动和手动封禁。请立即检查是否出现集中扫描或规则误封。"
	case "HUB_ALLOWLIST_INVALID":
		return "探针缺少可用的中控白名单，已暂停新增实际封禁。请检查探针与中控的连接和同步日志。同步成功后会恢复。"
	case "EVENT_LIMIT":
		return "本轮发现的事件超过记录上限，部分事件未纳入报告。请立即检查探针日志和流量。"
	case "WEB_SCAN_LIMIT":
		return "部分目录达到文件扫描上限，检查未覆盖全部文件。请缩小扫描目录范围。"
	case model.StaticQuarantine:
		return "探针报告了静态目录的脚本检查或隔离结果，请在看板查看处置记录。"
	case "MANUAL_BAN":
		return "探针收到人工封禁操作，请在看板核对封禁状态。"
	case "NODE_OFFLINE":
		return "节点已超过心跳时限未上报，请检查探针进程和网络连接。"
	case "TEST_NOTIFY":
		return "收到此卡片表示飞书通知通道可用。"
	default:
		return feishuCleanText(ev.Message, 260)
	}
}
