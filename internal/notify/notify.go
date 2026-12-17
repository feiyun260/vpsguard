package notify

import (
	"bytes"
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"vpsguard/internal/config"
	"vpsguard/internal/model"
)

var (
	feishuAPIBase = "https://open.feishu.cn"
	nonPublicIPv4 = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.0.0.0/24"),
		netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("192.31.196.0/24"),
		netip.MustParsePrefix("192.52.193.0/24"),
		netip.MustParsePrefix("192.88.99.0/24"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("192.175.48.0/24"),
		netip.MustParsePrefix("198.18.0.0/15"),
		netip.MustParsePrefix("198.51.100.0/24"),
		netip.MustParsePrefix("203.0.113.0/24"),
		netip.MustParsePrefix("224.0.0.0/4"),
		netip.MustParsePrefix("240.0.0.0/4"),
	}
	ipv6GlobalUnicast = netip.MustParsePrefix("2000::/3")
	nonPublicIPv6     = []netip.Prefix{
		netip.MustParsePrefix("2001::/23"),
		netip.MustParsePrefix("2001:db8::/32"),
		netip.MustParsePrefix("2002::/16"),
		netip.MustParsePrefix("2620:4f:8000::/48"),
		netip.MustParsePrefix("3fff::/20"),
		netip.MustParsePrefix("5f00::/16"),
	}
)

func isLinkLocalOrMetadata(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast()
}

func isAllowedLocalIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsValid() && ip.Zone() == "" && (ip.IsLoopback() || ip.IsPrivate())
}

func isPublicIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.Zone() != "" {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
		return false
	}
	if ip.Is4() {
		for _, p := range nonPublicIPv4 {
			if p.Contains(ip) {
				return false
			}
		}
		return true
	}
	if !ipv6GlobalUnicast.Contains(ip) {
		return false
	}
	for _, p := range nonPublicIPv6 {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

func defaultPort(scheme string) string {
	if scheme == "https" {
		return "443"
	}
	return "80"
}

func matchesAllowPrefix(target *url.URL, allowLocalPrefixes []string) bool {
	if target == nil || target.User != nil || target.Fragment != "" {
		return false
	}
	targetIP, err := netip.ParseAddr(target.Hostname())
	if err != nil || !isAllowedLocalIP(targetIP) {
		return false
	}
	targetIP = targetIP.Unmap()
	targetPort := target.Port()
	if targetPort == "" {
		targetPort = defaultPort(target.Scheme)
	}
	targetPath := target.Path
	if targetPath == "" {
		targetPath = "/"
	}
	escaped := strings.ToLower(target.EscapedPath())
	if strings.Contains(escaped, "..") || strings.Contains(escaped, "%2e") || strings.Contains(escaped, "%2f") || strings.Contains(escaped, "\\") || strings.Contains(escaped, "%5c") {
		return false
	}
	for _, raw := range allowLocalPrefixes {
		p, err := url.Parse(raw)
		if err != nil || p.Scheme != target.Scheme || p.User != nil || p.Fragment != "" {
			continue
		}
		pIP, err := netip.ParseAddr(p.Hostname())
		if err != nil || !isAllowedLocalIP(pIP) || pIP.Unmap() != targetIP {
			continue
		}
		pPort := p.Port()
		if pPort == "" {
			pPort = defaultPort(p.Scheme)
		}
		if pPort != targetPort {
			continue
		}
		pPath := p.Path
		if pPath == "" {
			pPath = "/"
		}
		if targetPath == pPath || strings.HasPrefix(targetPath, strings.TrimRight(pPath, "/")+"/") {
			return true
		}
	}
	return false
}

// ValidateTargetURL checks whether a dynamically configured notification URL
// satisfies the public-HTTPS / explicit-local-allowlist SSRF guard.
func ValidateTargetURL(rawURL string, allowLocalPrefixes []string) error {
	sample := strings.NewReplacer("{{message}}", "example", "{{node}}", "node1", "{{severity}}", "P0", "{{rule}}", "TEST").Replace(rawURL)
	u, err := url.Parse(sample)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return errors.New("invalid notification URL")
	}
	host := u.Hostname()
	if ip, err := netip.ParseAddr(host); err == nil {
		if isLinkLocalOrMetadata(ip) {
			return errors.New("link-local and metadata addresses are blocked")
		}
	}
	if matchesAllowPrefix(u, allowLocalPrefixes) {
		return nil
	}
	if u.Scheme != "https" {
		return errors.New("notification URL must use https unless explicitly allowlisted")
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if !isPublicIP(ip) {
			return errors.New("private or local notification target is not allowlisted")
		}
	} else if strings.EqualFold(host, "localhost") || strings.HasSuffix(strings.ToLower(host), ".localhost") {
		return errors.New("localhost notification target is not allowlisted")
	}
	return nil
}

func safeClient(rawURL string, allowLocalPrefixes []string) (*http.Client, error) {
	return SafeHTTPClient(rawURL, allowLocalPrefixes, 5*time.Second)
}

// SafeHTTPClient builds an HTTP client enforcing the public-HTTPS / explicit-local-allowlist
// dial guard with a caller-specified timeout (default 5s).
func SafeHTTPClient(rawURL string, allowLocalPrefixes []string, timeout time.Duration) (*http.Client, error) {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	sample := strings.NewReplacer("{{message}}", "example", "{{node}}", "node1", "{{severity}}", "P0", "{{rule}}", "TEST").Replace(rawURL)
	u, err := url.Parse(sample)
	if err != nil {
		return nil, errors.New("invalid notification URL")
	}
	allowLocal := matchesAllowPrefix(u, allowLocalPrefixes)
	var allowedIP netip.Addr
	if allowLocal {
		if parsed, parseErr := netip.ParseAddr(u.Hostname()); parseErr == nil {
			allowedIP = parsed.Unmap()
		}
	}
	if !allowLocal && u.Scheme != "https" {
		return nil, errors.New("notification URL must use https unless explicitly allowlisted")
	}
	dialer := &net.Dialer{Timeout: min(timeout, 10*time.Second)}
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			var addrs []netip.Addr
			if ip, err := netip.ParseAddr(host); err == nil {
				addrs = []netip.Addr{ip}
			} else {
				addrs, err = net.DefaultResolver.LookupNetIP(ctx, "ip", host)
				if err != nil || len(addrs) == 0 {
					return nil, errors.New("cannot resolve notification host")
				}
			}
			var selected netip.Addr
			for _, ip := range addrs {
				ip = ip.Unmap()
				if isLinkLocalOrMetadata(ip) {
					return nil, errors.New("blocked link-local or metadata IP")
				}
				if allowLocal {
					if !isAllowedLocalIP(ip) || ip != allowedIP {
						return nil, errors.New("blocked non-allowlisted local IP")
					}
				} else if !isPublicIP(ip) {
					return nil, errors.New("blocked non-public notification IP")
				}
				if !selected.IsValid() {
					selected = ip
				}
			}
			if !selected.IsValid() {
				return nil, errors.New("no valid notification IP")
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(selected.String(), port))
		},
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, nil
}

func Client() *http.Client {
	return &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func Key(event model.Event) string {
	if event.Rule == model.StaticQuarantine && event.Evidence != nil {
		key := event.Rule + "|" + string(event.Severity) + "|" + event.Evidence.RecordID + "|" + event.Evidence.Action + "|" + event.Evidence.Result
		if event.Evidence.Action != "stop" && event.Evidence.ObservationID != "" {
			key += "|" + event.Evidence.ObservationID
		}
		return key
	}
	if event.Rule == "WEBSHELL_DROP" && event.Evidence != nil && event.Evidence.ObservationID != "" {
		return event.Rule + "|" + event.Evidence.ObservationID
	}
	if event.Rule == "WEBSHELL_DROP" || event.Rule == "SSH_KEY_ADDED" {
		// File and local key events have no source IP; distinct findings remain visible.
		return event.Rule + "|" + event.Message
	}
	if event.Rule == model.ScanSwarm {
		// No single source IP; the probed path is the identity so two swarms in one batch
		// do not collapse into one notification.
		path := ""
		if event.Evidence != nil {
			path = event.Evidence.Path
		}
		return event.Rule + "|" + path
	}
	if event.Rule == "SENSITIVE_PROBE" && (event.Evidence == nil || !model.IsBlockedHTTPStatus(event.Evidence.Status)) {
		if event.Evidence != nil && 200 <= event.Evidence.Status && event.Evidence.Status < 300 {
			return "SENSITIVE_PROBE|2xx|" + event.TargetIP
		}
		return "SENSITIVE_PROBE|unblocked|" + event.TargetIP
	}
	if event.Severity == model.P0 && (event.Rule == "SQLI" || event.Rule == "RCE") {
		if event.HasConfirmedHTTPBlock() {
			if event.Evidence != nil && event.Evidence.Status == 400 {
				return event.Rule + "|blocked_400|" + event.TargetIP
			}
			return event.Rule + "|blocked|" + event.TargetIP
		}
		return event.Rule + "|unconfirmed|" + event.TargetIP
	}
	return event.Rule + "|" + event.TargetIP
}

func Filter(events []model.Event, last map[string]time.Time, cooldown time.Duration, now time.Time) []model.Event {
	for key, at := range last {
		if !at.Add(cooldown).After(now) {
			delete(last, key)
		}
	}
	var selected []model.Event
	for _, event := range events {
		key := Key(event)
		if _, suppressed := last[key]; suppressed {
			continue
		}
		if len(last) >= 4096 {
			break
		}
		last[key] = now
		selected = append(selected, event)
	}
	return selected
}

func Send(ctx context.Context, channels []config.Channel, events []model.Event, at time.Time) error {
	return SendWithDashboard(ctx, channels, events, at, "")
}

// SendWithDashboard sends events to all enabled channels and passes an optional https:// dashboard URL
// for interactive card channels.
func SendWithDashboard(ctx context.Context, channels []config.Channel, events []model.Event, at time.Time, dashboardURL string) error {
	if len(events) == 0 {
		return nil
	}
	client := Client()
	results := make([]error, len(channels))
	var pending sync.WaitGroup
	for i, channel := range channels {
		if !channel.IsEnabled() {
			continue
		}
		pending.Add(1)
		go func(idx int, ch config.Channel) {
			defer pending.Done()
			if err := sendWithDashboard(ctx, client, ch, events, at, dashboardURL); err != nil {
				results[idx] = fmt.Errorf("notification %d (%s): %w", idx+1, ch.Type, err)
			}
		}(i, channel)
	}
	pending.Wait()
	return errors.Join(results...)
}

// SendChannelSafe sends events to a single channel with SSRF-safe DNS/IP validation.
func SendChannelSafe(ctx context.Context, ch config.Channel, events []model.Event, at time.Time, allowLocalPrefixes []string) error {
	return SendChannelSafeWithDashboard(ctx, ch, events, at, allowLocalPrefixes, "")
}

// SendChannelSafeWithDashboard sends events to a single channel with SSRF-safe validation
// and an optional https:// dashboard URL rendered as an action button on supported card channels.
func SendChannelSafeWithDashboard(ctx context.Context, ch config.Channel, events []model.Event, at time.Time, allowLocalPrefixes []string, dashboardURL string) error {
	if len(events) == 0 || !ch.IsEnabled() {
		return nil
	}
	targetURL := ch.URL
	if ch.Type == "sms" {
		var err error
		targetURL, err = smsEndpoint(ch, events)
		if err != nil {
			return err
		}
		ch.URL = targetURL
	}
	base := feishuAPIBase
	if ch.Type == "telegram" {
		targetURL = "https://api.telegram.org/bot" + ch.Token + "/sendMessage"
	} else if ch.Type == "feishu" && ch.Format == "app" {
		targetURL = base + "/open-apis/auth/v3/tenant_access_token/internal"
	} else {
		if err := ValidateTargetURL(targetURL, allowLocalPrefixes); err != nil {
			return err
		}
	}
	client, err := safeClient(targetURL, allowLocalPrefixes)
	if err != nil {
		return err
	}
	if tr, ok := client.Transport.(*http.Transport); ok {
		defer tr.CloseIdleConnections()
	}
	return sendWithBase(ctx, client, base, ch, events, at, dashboardURL)
}

func summary(events []model.Event) string {
	var message strings.Builder
	fmt.Fprintf(&message, "VPSGuard · %d event(s)\n", len(events))
	for _, event := range events {
		line := fmt.Sprintf("[%s] %s %s %s %s\n", event.Severity, event.Rule, event.NodeID, event.TargetIP, event.Message)
		if message.Len()+len(line) > 3300 {
			message.WriteString("Additional events available in VPSGuard status.")
			break
		}
		message.WriteString(line)
	}
	return message.String()
}

func send(ctx context.Context, client *http.Client, ch config.Channel, events []model.Event, at time.Time) error {
	return sendWithDashboard(ctx, client, ch, events, at, "")
}

func sendWithDashboard(ctx context.Context, client *http.Client, ch config.Channel, events []model.Event, at time.Time, dashboardURL string) error {
	if ch.Type == "sms" {
		endpoint, err := smsEndpoint(ch, events)
		if err != nil {
			return err
		}
		ch.URL = endpoint
	}
	return sendWithBase(ctx, client, feishuAPIBase, ch, events, at, dashboardURL)
}

func smsEndpoint(ch config.Channel, events []model.Event) (string, error) {
	if ch.Format == "hmac-json" {
		if strings.Contains(ch.URL, "{{") || strings.Contains(ch.URL, "}}") {
			return "", errors.New("hmac-json URL cannot contain placeholders")
		}
		return ch.URL, nil
	}
	node, sev, rule, ip := "", "", "", ""
	if len(events) > 0 {
		node, sev, rule, ip = events[0].NodeID, string(events[0].Severity), events[0].Rule, events[0].TargetIP
	}
	return strings.NewReplacer("{{message}}", url.QueryEscape(strings.Join(strings.Fields(summary(events)), " ")), "{{node}}", url.QueryEscape(node), "{{severity}}", url.QueryEscape(sev), "{{rule}}", url.QueryEscape(rule), "{{ip}}", url.QueryEscape(ip)).Replace(ch.URL), nil
}

func renderSMSValues(v any, replacer *strings.Replacer) any {
	switch x := v.(type) {
	case string:
		return replacer.Replace(x)
	case map[string]any:
		for k, value := range x {
			x[k] = renderSMSValues(value, replacer)
		}
	case []any:
		for i, value := range x {
			x[i] = renderSMSValues(value, replacer)
		}
	}
	return v
}

func sendWithBase(ctx context.Context, client *http.Client, feishuBase string, ch config.Channel, events []model.Event, at time.Time, dashboardURL string) error {
	endpoint := ch.URL
	text := summary(events)
	contentType := "application/json"
	var payload any
	var body []byte
	textPayload := map[string]string{"text": text}
	switch ch.Type {
	case "feishu":
		card := buildFeishuCard(events, at, dashboardURL)
		if ch.Format == "app" {
			return sendFeishuApp(ctx, client, feishuBase, ch, card)
		}
		payload := map[string]any{"msg_type": "interactive", "card": card}
		if ch.Secret != "" {
			timestamp := strconv.FormatInt(at.Unix(), 10)
			hash := hmac.New(sha256.New, []byte(timestamp+"\n"+ch.Secret))
			payload["timestamp"] = timestamp
			payload["sign"] = base64.StdEncoding.EncodeToString(hash.Sum(nil))
		}
		encoded, err := json.Marshal(payload)
		if err != nil {
			return errors.New("cannot encode feishu card payload")
		}
		body = encoded
	case "telegram":
		endpoint = "https://api.telegram.org/bot" + ch.Token + "/sendMessage"
		payload = map[string]string{"chat_id": ch.ChatID, "text": text}
	case "sms":
		compact := strings.Join(strings.Fields(text), " ")
		node, sev, rule, ip := "", "", "", ""
		if len(events) > 0 {
			node, sev, rule, ip = events[0].NodeID, string(events[0].Severity), events[0].Rule, events[0].TargetIP
		}

		encodeField := func(v string) string {
			switch ch.Format {
			case "form":
				return url.QueryEscape(v)
			case "raw":
				return v
			default:
				encoded, _ := json.Marshal(v)
				return string(encoded[1 : len(encoded)-1])
			}
		}
		switch ch.Format {
		case "form":
			contentType = "application/x-www-form-urlencoded"
		case "raw":
			contentType = "text/plain; charset=utf-8"
		}
		content := encodeField(compact)
		if ch.Format == "hmac-json" {
			object, err := config.ParseSMSJSONObject(ch.Body)
			if err != nil {
				return errors.New("invalid hmac-json object template")
			}
			renderSMSValues(object, strings.NewReplacer("{{message}}", compact, "{{node}}", node, "{{severity}}", sev, "{{rule}}", rule, "{{ip}}", ip))
			body, err = signSMSJSON(object, ch.Secret, at)
			if err != nil {
				return err
			}
		} else {
			body = []byte(strings.NewReplacer("{{message}}", content, "{{node}}", encodeField(node), "{{severity}}", encodeField(sev), "{{rule}}", encodeField(rule), "{{ip}}", encodeField(ip)).Replace(ch.Body))
		}
		if ch.Body == "" {
			switch ch.Format {
			case "form":
				body = []byte("message=" + content)
			case "raw":
				body = []byte(compact)
			default:
				payload = map[string]string{"message": compact}
			}
		}
	case "webhook":
		switch ch.Format {
		case "dingtalk":
			payload = map[string]any{"msgtype": "text", "text": map[string]string{"content": text}}
		case "wecom":
			payload = map[string]any{"msgtype": "text", "text": map[string]string{"content": truncate(text, 2000)}}
		case "slack":
			payload = textPayload
		default:
			wireEvents := slices.Clone(events)
			for i, ev := range wireEvents {
				wireEvents[i] = ev.WithoutBanFuseEvidence()
			}
			payload = map[string]any{"text": text, "events": wireEvents}
		}
	default:
		return errors.New("unknown notification channel")
	}
	if body == nil || ch.Type == "sms" && payload != nil {
		encoded, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		body = encoded
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return errors.New("cannot construct notification request")
	}
	request.Header.Set("Content-Type", contentType)
	for key, value := range ch.Headers {
		request.Header.Set(key, strings.ReplaceAll(value, "{{message}}", strings.Map(func(r rune) rune {
			if unicode.IsControl(r) {
				return ' '
			}
			return r
		}, text)))
	}
	if ch.Type == "sms" && ch.Format == "hmac-json" {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := client.Do(request)
	if err != nil {
		// HTTP client errors may include credential-bearing endpoints.
		return errors.New("notification transport failed")
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return fmt.Errorf("unexpected HTTP status %d", response.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, 8193))
	if err != nil {
		return errors.New("cannot read notification response")
	}
	if ch.Type == "sms" && ch.Format == "hmac-json" {
		if len(data) > 8192 {
			return errors.New("notification provider response too large")
		}
		// Non-JSON 2xx replies retain the legacy HTTP-only acceptance policy.
		var reply map[string]json.RawMessage
		if json.Unmarshal(data, &reply) == nil && (bytes.Equal(bytes.TrimSpace(reply["success"]), []byte("false")) || bytes.Equal(bytes.TrimSpace(reply["ok"]), []byte("false"))) {
			return errors.New("notification provider rejected the message")
		}
	}
	if ch.Type == "telegram" || ch.Type == "feishu" || ch.Format == "dingtalk" || ch.Format == "wecom" {
		var reply struct {
			OK         bool `json:"ok"`
			Code       *int `json:"code"`
			StatusCode *int `json:"StatusCode"`
			ErrCode    *int `json:"errcode"`
		}
		if len(data) > 8192 || json.Unmarshal(data, &reply) != nil {
			return errors.New("notification provider returned an invalid response")
		}
		accepted := false
		switch ch.Type {
		case "telegram":
			accepted = reply.OK
		case "feishu":
			accepted = reply.Code != nil && *reply.Code == 0 || reply.StatusCode != nil && *reply.StatusCode == 0
		default:
			accepted = reply.ErrCode != nil && *reply.ErrCode == 0
		}
		if !accepted {
			return errors.New("notification provider rejected the message")
		}
	}
	return nil
}

func canonicalJSON(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}

func signSMSJSON(payload map[string]any, secret string, at time.Time) ([]byte, error) {
	if strings.TrimSpace(secret) == "" {
		return nil, errors.New("hmac-json requires a secret")
	}
	delete(payload, "signature")
	payload["timestamp"] = at.Unix()
	for _, field := range []string{"nonce", "requestId"} {

		size := 16
		if field == "requestId" {
			size = 8
		}
		random := make([]byte, size)
		if _, err := rand.Read(random); err != nil {
			return nil, errors.New("cannot generate hmac-json random value")
		}
		value := hex.EncodeToString(random)
		if field == "requestId" {
			value = fmt.Sprintf("vg-%d-%s", at.Unix(), value)
		}
		payload[field] = value
	}
	canonical, err := canonicalJSON(payload)
	if err != nil {
		return nil, errors.New("cannot encode hmac-json payload")
	}
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(canonical)
	payload["signature"] = hex.EncodeToString(mac.Sum(nil))
	return canonicalJSON(payload)
}

func feishuRuleLabel(rule string) string {
	switch rule {
	case "SQLI":
		return "SQL 注入"
	case model.ScanSwarm:
		return "多源扫描聚集"
	case "RCE":
		return "远程命令执行"
	case "WEBSHELL_DROP":
		return "可疑脚本变更"
	case "SSH_BRUTE":
		return "SSH 暴力破解"
	case "SSH_PASSWORD_LOGIN":
		return "SSH 密码登录"
	case "SSH_UNKNOWN_KEY":
		return "SSH 未知公钥登录"
	case "SSH_KEY_ADDED", "SSH_KEY_CHANGE":
		return "SSH 公钥新增"
	case "ADMIN_BRUTE":
		return "后台暴力登录"
	case "SENSITIVE_PROBE":
		return "敏感路径探测"
	case "SCAN_404":
		return "目录扫描"
	case "BAN_FUSE":
		return "封禁熔断触发"
	case "HUB_ALLOWLIST_INVALID":
		return "白名单同步异常"
	case "EVENT_LIMIT":
		return "单轮事件超限"
	case "WEB_SCAN_LIMIT":
		return "文件扫描超限"
	case model.StaticQuarantine:
		return "静态目录脚本处置"
	case "MANUAL_BAN":
		return "手动封禁"
	case "NODE_OFFLINE":
		return "节点心跳离线"
	case "TEST_NOTIFY":
		return "通知通道测试"
	default:
		if rule == "" {
			return "安全事件"
		}
		return rule
	}
}

func feishuCleanInline(s string, maxBytes int) string {
	cleaned := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == '`' {
			return ' '
		}
		return r
	}, s)
	cleaned = strings.Join(strings.Fields(cleaned), " ")
	cleaned = strings.NewReplacer("<", "＜", ">", "＞").Replace(cleaned)
	return truncate(cleaned, maxBytes)
}

func feishuCleanText(s string, maxBytes int) string {
	cleaned := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	cleaned = strings.Join(strings.Fields(cleaned), " ")
	cleaned = strings.NewReplacer(
		"\\", "\\\\",
		"`", "'",
		"*", "\\*",
		"_", "\\_",
		"[", "\\[",
		"]", "\\]",
		"<", "＜",
		">", "＞",
	).Replace(cleaned)
	return truncate(cleaned, maxBytes)
}

// feishuSanitizePath strips query strings, fragments, URL credentials/hosts, matrix params,
// and credential-like segments (both raw and percent-encoded) before rendering an event path in an external card.
func feishuSanitizePath(raw string, maxBytes int) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if !strings.HasPrefix(s, "/") || strings.HasPrefix(s, "//") {
		u, err := url.Parse(s)
		if err != nil || u.Host == "" || u.Opaque != "" {
			// Fail closed on malformed, hostless, or opaque URL-like inputs so embedded credentials cannot leak.
			return "[redacted]"
		}
		s = u.EscapedPath()
	}
	if idx := strings.IndexAny(s, "?#"); idx >= 0 {
		s = s[:idx]
	}
	if s == "" {
		return ""
	}
	parts := strings.Split(s, "/")
	for i, seg := range parts {
		if seg == "" {
			continue
		}
		if semi := strings.IndexByte(seg, ';'); semi >= 0 {
			seg = seg[:semi]
			if seg == "" {
				parts[i] = ""
				continue
			}
		}
		dec, err := url.PathUnescape(seg)
		if err != nil ||
			strings.ContainsAny(dec, "@=?;#") ||
			(len(dec) >= 6 && strings.HasPrefix(dec, "eyJ")) ||
			(len(seg) >= 6 && strings.HasPrefix(seg, "eyJ")) {
			seg = "[redacted]"
		}
		parts[i] = seg
	}
	return feishuCleanInline(strings.Join(parts, "/"), maxBytes)
}

func feishuPathHasQuery(raw string) bool {
	s := strings.TrimSpace(raw)
	if hash := strings.IndexByte(s, '#'); hash >= 0 {
		s = s[:hash]
	}
	q := strings.IndexByte(s, '?')
	return q >= 0 && q+1 < len(s)
}

func feishuSeverityRank(s model.Severity) int {
	switch s {
	case model.P0:
		return 0
	case model.P1:
		return 1
	case model.P2:
		return 2
	default:
		return 3
	}
}

func buildFeishuCard(events []model.Event, at time.Time, dashboardURL string) map[string]any {
	topSev := model.P2
	hasP0, hasP1, hasBlockedWave, hasFuseWave := false, false, false, false
	seenNodes := make(map[string]struct{})
	nodeOrder := make([]string, 0, 4)
	for _, ev := range events {
		if isFeishuBlockedWave(ev) {
			hasBlockedWave = true
			hasFuseWave = hasFuseWave || ev.Swarm.BlockedDuringFuse
		}
		switch feishuCardSeverity(ev) {
		case model.P0:
			hasP0 = true
		case model.P1:
			hasP1 = true
		}
		node := strings.TrimSpace(ev.NodeID)
		if node != "" {
			if _, ok := seenNodes[node]; !ok {
				seenNodes[node] = struct{}{}
				nodeOrder = append(nodeOrder, node)
			}
		}
	}
	template := "blue"
	title := "VPSGuard 安全通知"
	if hasP0 {
		topSev = model.P0
		template = "red"
		title = "VPSGuard 安全告警 · P0 紧急"
	} else if hasP1 {
		topSev = model.P1
		template = "orange"
		title = "VPSGuard 安全告警 · P1 警告"
	} else if len(events) == 1 && events[0].Rule == "TEST_NOTIFY" {
		template = "green"
		title = "VPSGuard 通知通道测试"
	} else if hasFuseWave {
		title = "VPSGuard 熔断期拦截汇总"
	} else if hasBlockedWave {
		title = "VPSGuard 已拦截扫描汇总"
	}

	nodeSummary := "未标注"
	if len(nodeOrder) == 1 {
		nodeSummary = feishuCleanInline(nodeOrder[0], 48)
	} else if len(nodeOrder) > 1 {
		shownNodes := nodeOrder
		suffix := ""
		if len(shownNodes) > 3 {
			shownNodes = shownNodes[:3]
			suffix = fmt.Sprintf(" 等 %d 台", len(nodeOrder))
		}
		cleanNodes := make([]string, 0, len(shownNodes))
		for _, n := range shownNodes {
			cleanNodes = append(cleanNodes, feishuCleanInline(n, 32))
		}
		nodeSummary = strings.Join(cleanNodes, "、") + suffix
	}

	ts := at
	if ts.IsZero() {
		ts = time.Now()
	}
	subtitle := fmt.Sprintf("%s · 共 %d 条事件 · 涉及 %d 台节点", ts.Local().Format("2006-01-02 15:04:05"), len(events), len(nodeOrder))

	elements := make([]map[string]any, 0, 14)
	elements = append(elements, map[string]any{
		"tag":     "markdown",
		"content": fmt.Sprintf("**最高级别**：`%s` ｜ **事件数**：`%d 条` ｜ **节点**：`%s`", topSev, len(events), nodeSummary),
	})
	elements = append(elements, map[string]any{"tag": "hr"})

	const maxShown = 8
	const maxTotalBytes = 3000
	ordered := append([]model.Event(nil), events...)
	slices.SortStableFunc(ordered, func(a, b model.Event) int {
		return cmp.Compare(feishuSeverityRank(feishuCardSeverity(a)), feishuSeverityRank(feishuCardSeverity(b)))
	})
	shown := 0
	totalBytes := 0
	for _, ev := range ordered {
		if shown >= maxShown {
			break
		}
		label := feishuRuleLabel(ev.Rule)
		if isFeishuBlockedWave(ev) {
			label = "已拦截扫描汇总"
			if ev.Swarm.BlockedDuringFuse {
				label = "熔断期拦截汇总"
			}
		}
		headerLine := fmt.Sprintf("**[%s] %s**", feishuCardSeverity(ev), feishuCleanText(label, 64))
		if ev.Rule != "" && label != ev.Rule {
			headerLine += fmt.Sprintf(" (`%s`)", feishuCleanInline(ev.Rule, 40))
		}
		if node := feishuCleanInline(ev.NodeID, 48); node != "" {
			headerLine += fmt.Sprintf(" · `%s`", node)
		}
		var b strings.Builder
		b.WriteString(headerLine)

		metaParts := make([]string, 0, 3)
		if ip := feishuCleanInline(ev.TargetIP, 64); ip != "" {
			if geo := feishuCleanText(ev.TargetGeo, 80); geo != "" {
				metaParts = append(metaParts, fmt.Sprintf("来源：`%s`（%s）", ip, geo))
			} else {
				metaParts = append(metaParts, fmt.Sprintf("来源：`%s`", ip))
			}
		}
		if ev.Evidence != nil {
			if ev.Evidence.Status > 0 {
				if method := feishuCleanInline(ev.Evidence.Method, 16); method != "" {
					metaParts = append(metaParts, fmt.Sprintf("请求：`%s %d`", method, ev.Evidence.Status))
				} else {
					metaParts = append(metaParts, fmt.Sprintf("状态码：`%d`", ev.Evidence.Status))
				}
			}
			if path := feishuSanitizePath(ev.Evidence.Path, 96); path != "" {
				if feishuPathHasQuery(ev.Evidence.Path) {
					metaParts = append(metaParts, fmt.Sprintf("路径：`%s`（含查询参数，详情见看台）", path))
				} else {
					metaParts = append(metaParts, fmt.Sprintf("路径：`%s`", path))
				}
			}
			if ev.Evidence.DeployVerified && ev.Evidence.GitCommit != "" {
				metaParts = append(metaParts, fmt.Sprintf("发版：`已验 git 干净 (%s · %s)`", feishuCleanInline(ev.Evidence.GitCommit, 16), feishuCleanInline(ev.Evidence.FileOwner, 24)))
			} else if owner := feishuCleanInline(ev.Evidence.FileOwner, 24); owner != "" {
				metaParts = append(metaParts, fmt.Sprintf("属主：`%s`", owner))
			}
			if ev.Evidence.UniformFallback {
				metaParts = append(metaParts, "特征：`统一回退响应`")
			}
		}
		if len(metaParts) > 0 {
			b.WriteByte('\n')
			b.WriteString(strings.Join(metaParts, " ｜ "))
		}
		if msg := feishuEventMessage(ev); msg != "" {
			b.WriteByte('\n')
			b.WriteString(msg)
		}
		block := b.String()
		if shown > 0 && totalBytes+len(block) > maxTotalBytes {
			break
		}
		elements = append(elements, map[string]any{
			"tag":     "markdown",
			"content": block,
		})
		totalBytes += len(block)
		shown++
	}
	if remaining := len(events) - shown; remaining > 0 {
		elements = append(elements, map[string]any{"tag": "hr"})
		elements = append(elements, map[string]any{
			"tag":     "markdown",
			"content": fmt.Sprintf("其余 **%d** 条事件已折叠，请登录 VPSGuard 看板查看详情。", remaining),
		})
	}
	if config.ValidPublicHTTPSURL(dashboardURL) {
		elements = append(elements, map[string]any{"tag": "hr"})
		elements = append(elements, map[string]any{
			"tag":                "column_set",
			"flex_mode":          "none",
			"horizontal_spacing": "small",
			"columns": []map[string]any{
				{
					"tag":            "column",
					"width":          "weighted",
					"weight":         1,
					"vertical_align": "top",
					"elements": []map[string]any{
						{
							"tag":  "button",
							"type": "primary",
							"size": "medium",
							"text": map[string]any{"tag": "plain_text", "content": "打开 VPSGuard 看板"},
							"behaviors": []map[string]any{
								{"type": "open_url", "default_url": dashboardURL},
							},
						},
					},
				},
			},
		})
	}

	return map[string]any{
		"schema": "2.0",
		"config": map[string]any{"wide_screen_mode": true},
		"header": map[string]any{
			"template": template,
			"title":    map[string]any{"tag": "plain_text", "content": title},
			"subtitle": map[string]any{"tag": "plain_text", "content": subtitle},
		},
		"body": map[string]any{"elements": elements},
	}
}

func sendFeishuApp(ctx context.Context, client *http.Client, base string, ch config.Channel, card map[string]any) error {
	authBody, err := json.Marshal(struct {
		AppID            string `json:"app_id"`
		ClientCredential string `json:"app_secret"`
	}{AppID: ch.Token, ClientCredential: ch.Secret})
	if err != nil {
		return err
	}
	authReq, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/open-apis/auth/v3/tenant_access_token/internal", bytes.NewReader(authBody))
	if err != nil {
		return errors.New("cannot construct feishu auth request")
	}
	authReq.Header.Set("Content-Type", "application/json")
	authResp, err := client.Do(authReq)
	if err != nil {
		return errors.New("feishu auth transport failed")
	}
	defer authResp.Body.Close()
	if authResp.StatusCode < 200 || authResp.StatusCode >= 300 {
		return fmt.Errorf("feishu auth unexpected HTTP status %d", authResp.StatusCode)
	}
	authData, err := io.ReadAll(io.LimitReader(authResp.Body, 8193))
	if err != nil || len(authData) > 8192 {
		return errors.New("cannot read feishu auth response")
	}
	var tokenReply struct {
		Code              *int   `json:"code"`
		TenantAccessToken string `json:"tenant_access_token"`
	}
	if json.Unmarshal(authData, &tokenReply) != nil || tokenReply.Code == nil || *tokenReply.Code != 0 || tokenReply.TenantAccessToken == "" {
		return errors.New("feishu rejected app credentials")
	}
	idType := "chat_id"
	if strings.HasPrefix(ch.ChatID, "ou_") {
		idType = "open_id"
	} else if strings.HasPrefix(ch.ChatID, "on_") {
		idType = "union_id"
	}
	contentJSON, err := json.Marshal(card)
	if err != nil {
		return err
	}
	msgBody, err := json.Marshal(map[string]string{
		"receive_id": ch.ChatID,
		"msg_type":   "interactive",
		"content":    string(contentJSON),
	})
	if err != nil {
		return err
	}
	msgReq, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/open-apis/im/v1/messages?receive_id_type="+idType, bytes.NewReader(msgBody))
	if err != nil {
		return errors.New("cannot construct feishu message request")
	}
	msgReq.Header.Set("Content-Type", "application/json")
	msgReq.Header.Set("Authorization", "Bearer "+tokenReply.TenantAccessToken)
	msgResp, err := client.Do(msgReq)
	if err != nil {
		return errors.New("feishu message transport failed")
	}
	defer msgResp.Body.Close()
	if msgResp.StatusCode < 200 || msgResp.StatusCode >= 300 {
		return fmt.Errorf("feishu message unexpected HTTP status %d", msgResp.StatusCode)
	}
	const maxFeishuMsgRespBytes = 64 << 10
	msgData, err := io.ReadAll(io.LimitReader(msgResp.Body, maxFeishuMsgRespBytes+1))
	if err != nil || len(msgData) > maxFeishuMsgRespBytes {
		return errors.New("cannot read feishu message response")
	}
	var sendReply struct {
		Code *int `json:"code"`
	}
	if json.Unmarshal(msgData, &sendReply) != nil || sendReply.Code == nil || *sendReply.Code != 0 {
		return errors.New("feishu rejected the message")
	}
	return nil
}

func truncate(text string, maximum int) string {
	if maximum <= 0 {
		return ""
	}
	text = strings.ToValidUTF8(text, "")
	if len(text) <= maximum {
		return text
	}
	const ellipsis = "…"
	if maximum <= len(ellipsis) {
		cut := 0
		for index := range text {
			if index > maximum {
				break
			}
			cut = index
		}
		return text[:cut]
	}
	limit := maximum - len(ellipsis)
	cut := 0
	for index := range text {
		if index > limit {
			break
		}
		cut = index
	}
	return text[:cut] + ellipsis
}
