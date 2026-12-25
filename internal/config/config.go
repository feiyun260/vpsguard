package config

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const BaotaConfig = "/www/server/panel/config/config.json"

const (
	// MinChannelCooldownSeconds keeps an override at least as long as the default.
	MinChannelCooldownSeconds = 300
	// MaxChannelCooldownSeconds caps the configurable window at one day.
	MaxChannelCooldownSeconds = 86400
)

type Config struct {
	NodeID             string             `json:"node_id"`
	Alias              string             `json:"alias,omitempty"`
	Group              string             `json:"group,omitempty"`
	BaotaAlias         bool               `json:"baota_alias,omitempty"`
	StateDir           string             `json:"state_dir"`
	PollInterval       string             `json:"poll_interval"`
	MaxLogBytes        int                `json:"max_log_bytes"`
	NginxLogs          []string           `json:"nginx_logs"`
	SSHLogs            []string           `json:"ssh_logs"`
	SSHKeyOnly         bool               `json:"ssh_key_only"`
	SSHKeyAllow        []string           `json:"ssh_key_allow"`
	AuthorizedKeys     []string           `json:"authorized_keys"`
	WebRoots           []string           `json:"web_roots"`
	QuarantineTargets  []QuarantineTarget `json:"quarantine_targets,omitempty"`
	QuarantinePaused   bool               `json:"quarantine_paused,omitempty"`
	WebExcludeDirs     []string           `json:"web_exclude_dirs,omitempty"`
	WebWindow          string             `json:"web_window"`
	WebScanInterval    string             `json:"web_scan_interval,omitempty"`
	AdminPaths         []string           `json:"admin_paths"`
	Window             string             `json:"window"`
	AdminThreshold     int                `json:"admin_threshold"`
	ScanThreshold      int                `json:"scan_threshold"`
	SensitiveThreshold int                `json:"sensitive_threshold"`
	SSHThreshold       int                `json:"ssh_threshold"`
	IgnoreIPs          []string           `json:"ignore_ips,omitempty"`
	Firewall           Firewall           `json:"firewall"`
	Cooldown           string             `json:"cooldown"`
	Notifications      []Channel          `json:"notifications"`
	Hub                Hub                `json:"hub"`
}

type Firewall struct {
	Backend  string   `json:"backend"`
	DryRun   bool     `json:"dry_run"`
	AllowIPs []string `json:"allow_ips"`
	TTL      string   `json:"ttl"`
	Window   string   `json:"window"`
	Limit    int      `json:"limit"`
}

type Channel struct {
	ID         string            `json:"id,omitempty"`
	Name       string            `json:"name,omitempty"`
	Enabled    *bool             `json:"enabled,omitempty"`
	Type       string            `json:"type"`
	URL        string            `json:"url,omitempty"`
	Format     string            `json:"format,omitempty"`
	Secret     string            `json:"secret,omitempty"`
	Token      string            `json:"token,omitempty"`
	ChatID     string            `json:"chat_id,omitempty"`
	Headers    map[string]string `json:"headers,omitempty"`
	Body       string            `json:"body,omitempty"`
	Severities []string          `json:"severities,omitempty"`
	MaxPerHour int               `json:"max_per_hour,omitempty"`
	// DedupByNodeIP folds blocked non-P0 scans by node and source IP on generic webhooks.
	DedupByNodeIP bool `json:"dedup_by_node_ip,omitempty"`
	// CooldownSeconds overrides non-P0 Hub cooldowns on generic webhooks; zero uses five minutes.
	CooldownSeconds int `json:"cooldown_seconds,omitempty"`
}

// AllowsDoorbellDedup reports whether the channel is a generic webhook.
// P0 is exempt at dispatch time, not at channel configuration time.
func (ch Channel) AllowsDoorbellDedup() bool {
	return ch.Type == "webhook" && (ch.Format == "" || ch.Format == "generic")
}

func (ch Channel) IsEnabled() bool {
	return ch.Enabled == nil || *ch.Enabled
}

func (ch Channel) AcceptsSeverity(sev string) bool {
	if len(ch.Severities) == 0 {
		return true
	}
	for _, s := range ch.Severities {
		if s == sev {
			return true
		}
	}
	return false
}

func DefaultSeverities(chType string) []string {
	if chType == "sms" {
		return []string{"P0"}
	}
	return []string{"P0", "P1"}
}

func DefaultMaxPerHour(chType string) int {
	if chType == "sms" {
		return 20
	}
	return 60
}

type Hub struct {
	IPGeoEnabled                  bool              `json:"ip_geo_enabled"`
	Listen                        string            `json:"listen"`
	URL                           string            `json:"url,omitempty"`
	PublicURL                     string            `json:"public_url,omitempty"`
	WriteToken                    string            `json:"write_token,omitempty"`
	NodeTokens                    map[string]string `json:"node_tokens,omitempty"`
	ReadToken                     string            `json:"read_token,omitempty"`
	OfflineAfter                  string            `json:"offline_after"`
	StartupGrace                  string            `json:"startup_grace,omitempty"`
	UIUsers                       []UIUser          `json:"ui_users,omitempty"`
	SessionTTL                    string            `json:"session_ttl,omitempty"`
	TrustProxy                    bool              `json:"trust_proxy,omitempty"`
	Retention                     *RetentionPolicy  `json:"retention,omitempty"`
	AllowLocalNotifyURLs          []string          `json:"allow_local_notify_urls,omitempty"`
	AllowLocalAIURLs              []string          `json:"allow_local_ai_urls,omitempty"`
	AutoArchiveScanNoise          *bool             `json:"auto_archive_scan_noise,omitempty"`
	AutoArchiveVerifiedDeploy     *bool             `json:"auto_archive_verified_deploy,omitempty"`
	AutoArchiveBanned             *bool             `json:"auto_archive_banned,omitempty"`
	AutoArchiveVerifiedDeployP0   *bool             `json:"auto_archive_verified_deploy_p0,omitempty"`
	AutoResolveBannedP0           *bool             `json:"auto_resolve_banned_p0,omitempty"`
	AutoSuppressBlockedBannedP0   *bool             `json:"auto_suppress_blocked_banned_p0,omitempty"`
	AutoSuppressBlockedLoopbackP0 *bool             `json:"auto_suppress_blocked_loopback_p0,omitempty"`
	SwarmDetect                   *bool             `json:"swarm_detect,omitempty"`
	SwarmWindow                   string            `json:"swarm_window,omitempty"`
	SwarmMinIPs                   int               `json:"swarm_min_ips,omitempty"`
}

// maxSwarmMinIPs mirrors the hub swarm bucket source cap in internal/hub; a
// higher threshold could never be reached by a single bucket.
const maxSwarmMinIPs = 64

func (h Hub) SwarmDetectEnabled() bool {
	return h.SwarmDetect == nil || *h.SwarmDetect
}

func (h Hub) AutoArchiveScanNoiseEnabled() bool {
	return h.AutoArchiveScanNoise == nil || *h.AutoArchiveScanNoise
}

func (h Hub) AutoArchiveVerifiedDeployEnabled() bool {
	return h.AutoArchiveVerifiedDeploy == nil || *h.AutoArchiveVerifiedDeploy
}

func (h Hub) AutoArchiveBannedEnabled() bool {
	return h.AutoArchiveBanned == nil || *h.AutoArchiveBanned
}

func (h Hub) AutoArchiveVerifiedDeployP0Enabled() bool {
	return h.AutoArchiveVerifiedDeployP0 != nil && *h.AutoArchiveVerifiedDeployP0
}

func (h Hub) AutoResolveBannedP0Enabled() bool {
	return h.AutoResolveBannedP0 != nil && *h.AutoResolveBannedP0
}

// StartupGraceDuration returns the post-startup window during which the Hub
// suppresses NODE_OFFLINE alerts so a brief migration/restart does not
// batch-fire false offline alarms before agents re-heartbeat. An empty or
// non-positive value disables the grace period.
func (h Hub) StartupGraceDuration() time.Duration {
	if h.StartupGrace == "" {
		return 0
	}
	return Duration(h.StartupGrace)
}

func (h Hub) AutoSuppressBlockedBannedP0Enabled() bool {
	return h.AutoSuppressBlockedBannedP0 != nil && *h.AutoSuppressBlockedBannedP0
}

func (h Hub) AutoSuppressBlockedLoopbackP0Enabled() bool {
	return h.AutoSuppressBlockedLoopbackP0 != nil && *h.AutoSuppressBlockedLoopbackP0
}

type UIUser struct {
	Username     string `json:"username"`
	PasswordHash string `json:"password_hash"`
}
type RetentionPolicy struct {
	NormalDays          int    `json:"normal_days"`
	NormalMaxMB         int    `json:"normal_max_mb"`
	CleanupInterval     string `json:"cleanup_interval"`
	KeepSecurityForever bool   `json:"keep_security_forever"`
	SecurityDays        int    `json:"security_days"`
	SecurityRotateMB    int    `json:"security_rotate_mb"`
	SecurityMaxTotalMB  int    `json:"security_max_total_mb"`
}

func Defaults() Config {
	host, _ := os.Hostname()
	if !ValidNode(host) {
		host = "node-1"
	}
	return Config{
		NodeID: host, StateDir: ".vpsguard", PollInterval: "15s", MaxLogBytes: 512 << 10,
		AdminPaths: []string{"/manage/common/login", "/admin/login"},
		Window:     "5m", WebWindow: "10m", Cooldown: "30m",
		AdminThreshold: 30, ScanThreshold: 60, SensitiveThreshold: 5, SSHThreshold: 20,
		Firewall: Firewall{Backend: "auto", DryRun: true, TTL: "1h", Window: "1h", Limit: 50},
		Hub:      Hub{Listen: "127.0.0.1:18990", OfflineAfter: "1m", StartupGrace: "3m", SessionTTL: "168h", Retention: &RetentionPolicy{NormalDays: 30, NormalMaxMB: 20, CleanupInterval: "1h", KeepSecurityForever: true, SecurityDays: 365, SecurityRotateMB: 20, SecurityMaxTotalMB: 200}},
	}
}

func ValidNode(node string) bool {
	if len(node) == 0 || len(node) > 128 {
		return false
	}
	for _, c := range node {
		if !strings.ContainsRune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.", c) {
			return false
		}
	}
	return true
}

func validWebExcludeDir(raw string) bool {
	if len(raw) == 0 || len(raw) > 256 || strings.HasPrefix(raw, "/") || filepath.IsAbs(raw) {
		return false
	}
	if strings.ContainsAny(raw, "\\*?") {
		return false
	}
	for _, r := range raw {
		if r < 32 || r == 127 {
			return false
		}
	}
	trimmed := strings.TrimSuffix(raw, "/")
	if trimmed == "" {
		return false
	}
	for _, seg := range strings.Split(trimmed, "/") {
		if seg == "" || seg == "." || seg == ".." || strings.TrimSpace(seg) != seg {
			return false
		}
	}
	return true
}

func ValidGroupName(name string) bool {
	trimmed := strings.TrimSpace(name)
	if len(trimmed) == 0 || len(trimmed) > 64 {
		return false
	}
	for _, r := range trimmed {
		if r < 32 || r == 127 {
			return false
		}
	}
	return true
}

func Duration(value string) time.Duration {
	duration, _ := time.ParseDuration(value)
	return duration
}

func Load(path string) (Config, error) {
	cfg := Defaults()
	f, err := os.Open(path)
	if err != nil {
		return cfg, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > 1<<20 {
		return cfg, errors.New("configuration must be a regular file under 1 MiB")
	}
	decoder := json.NewDecoder(io.LimitReader(f, 1<<20))
	decoder.DisallowUnknownFields()
	value := &cfg
	if err := decoder.Decode(&value); err != nil {
		return cfg, fmt.Errorf("invalid configuration JSON: %w", err)
	}
	if value == nil {
		return cfg, errors.New("configuration must be a JSON object")
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return cfg, errors.New("configuration must contain one JSON object")
	}
	if len(cfg.QuarantineTargets) > 0 {
		if err := trustedQuarantineConfig(path, info); err != nil {
			return cfg, err
		}
	}
	if err := cfg.Validate(); err != nil {
		return cfg, err
	}
	cfg.WebRoots = CleanWebRoots(cfg.WebRoots)
	if !filepath.IsAbs(cfg.StateDir) {
		cfg.StateDir = filepath.Join(filepath.Dir(path), cfg.StateDir)
	}
	return cfg, nil
}

// CleanWebRoots deduplicates web_roots while preserving order and symlink
// semantics (it trims redundant trailing slashes without collapsing ".." segments).
func CleanWebRoots(roots []string) []string {
	if len(roots) == 0 {
		return roots
	}
	out := make([]string, 0, len(roots))
	seen := make(map[string]bool, len(roots))
	for _, raw := range roots {
		if raw == "" {
			continue
		}
		norm := strings.TrimRight(raw, "/")
		if norm == "" {
			norm = "/"
		}
		if seen[norm] {
			continue
		}
		seen[norm] = true
		out = append(out, norm)
	}
	return out
}

const defaultWebScanInterval = 60 * time.Second

func maxWebScanInterval(webWindow time.Duration) time.Duration {
	if webWindow <= 0 {
		return 0
	}
	if webWindow >= 2*time.Second {
		return webWindow / 2
	}
	return webWindow
}

// EffectiveWebScanInterval returns the minimum interval between full web_roots
// scans. Unset configs default to 60s, clamped to at most web_window/2 (when
// web_window >= 2s) so consecutive scans retain overlap margin.
func (c Config) EffectiveWebScanInterval() time.Duration {
	maxAllowed := maxWebScanInterval(Duration(c.WebWindow))
	if c.WebScanInterval != "" {
		if d, err := time.ParseDuration(c.WebScanInterval); err == nil && d >= time.Second {
			if maxAllowed > 0 && d > maxAllowed {
				return maxAllowed
			}
			return d
		}
	}
	d := defaultWebScanInterval
	if poll := Duration(c.PollInterval); poll > d {
		d = poll
	}
	if maxAllowed > 0 && d > maxAllowed {
		d = maxAllowed
	}
	return d
}

// ValidPublicHTTPSURL validates a clean public-facing https:// base URL suitable for dashboard links.
func ValidPublicHTTPSURL(value string) bool {
	if len(value) == 0 || len(value) > 256 || strings.TrimSpace(value) != value || strings.ContainsAny(value, "?#") {
		return false
	}
	u, err := url.Parse(value)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	for _, r := range value {
		if r < 0x21 || r == 0x7f {
			return false
		}
	}
	return true
}

func HTTPURL(value string) bool {
	u, err := url.Parse(value)
	return err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Hostname() != "" && u.User == nil && u.Fragment == ""
}

func (c Config) Validate() error {
	if err := c.validateTargets(); err != nil {
		return err
	}
	if !ValidNode(c.NodeID) || len(c.Alias) > 256 || (c.Group != "" && !ValidGroupName(c.Group)) || strings.TrimSpace(c.StateDir) == "" {
		return errors.New("invalid node_id, alias, group or state_dir")
	}
	for key, value := range map[string]string{
		"poll_interval": c.PollInterval, "window": c.Window, "web_window": c.WebWindow,
		"cooldown": c.Cooldown, "firewall.ttl": c.Firewall.TTL,
		"firewall.window": c.Firewall.Window, "hub.offline_after": c.Hub.OfflineAfter,
	} {
		if d := Duration(value); d < time.Second || d > 365*24*time.Hour {
			return fmt.Errorf("%s must be between 1s and 8760h", key)
		}
	}
	if c.WebScanInterval != "" {
		d, err := time.ParseDuration(c.WebScanInterval)
		if err != nil || d < time.Second || d > 365*24*time.Hour {
			return errors.New("web_scan_interval must be between 1s and 8760h")
		}
		if maxAllowed := maxWebScanInterval(Duration(c.WebWindow)); maxAllowed > 0 && d > maxAllowed {
			return errors.New("web_scan_interval must not exceed half of web_window")
		}
	}
	if c.Hub.StartupGrace != "" {
		d, err := time.ParseDuration(c.Hub.StartupGrace)
		if err != nil {
			return errors.New("hub.startup_grace must be a valid duration (or empty/<=0 to disable)")
		}
		if d > 24*time.Hour {
			return errors.New("hub.startup_grace must be at most 24h (or empty/<=0 to disable)")
		}
	}
	if c.MaxLogBytes < 4096 || c.MaxLogBytes > 16<<20 {
		return errors.New("max_log_bytes must be between 4096 and 16777216")
	}
	for _, threshold := range []int{c.AdminThreshold, c.ScanThreshold, c.SensitiveThreshold, c.SSHThreshold, c.Firewall.Limit} {
		if threshold < 1 || threshold > 1000 {
			return errors.New("thresholds and firewall limit must be between 1 and 1000")
		}
	}
	for _, paths := range [][]string{c.NginxLogs, c.SSHLogs, c.AuthorizedKeys, c.WebRoots, c.AdminPaths} {
		if len(paths) > 256 {
			return errors.New("a path list may contain at most 256 entries")
		}
		for _, path := range paths {
			if path == "" {
				return errors.New("path entries must be nonempty")
			}
		}
	}
	if len(c.WebExcludeDirs) > 256 {
		return errors.New("web_exclude_dirs may contain at most 256 entries")
	}
	for _, dir := range c.WebExcludeDirs {
		if !validWebExcludeDir(dir) {
			return errors.New("web_exclude_dirs entries must be clean relative directory names or paths")
		}
	}
	for _, pattern := range append(append([]string(nil), c.NginxLogs...), c.SSHLogs...) {
		if _, err := filepath.Match(pattern, ""); err != nil {
			return errors.New("invalid log path pattern")
		}
	}
	switch c.Firewall.Backend {
	case "auto", "ufw", "firewalld", "iptables", "noop":
	default:
		return errors.New("unknown firewall backend")
	}
	if len(c.IgnoreIPs) > 256 {
		return errors.New("ignore_ips may contain at most 256 entries")
	}
	for _, item := range c.IgnoreIPs {
		if _, _, err := ParseStrictAllow(item); err != nil {
			return errors.New("invalid ignore_ips entry")
		}
	}
	for _, item := range c.Firewall.AllowIPs {
		if _, err := ParseAllow(item); err != nil {
			return errors.New("invalid firewall allow_ips entry")
		}
	}
	if _, _, err := net.SplitHostPort(c.Hub.Listen); err != nil {
		return errors.New("invalid hub.listen")
	}
	if c.Hub.URL != "" && (!HTTPURL(c.Hub.URL) || strings.ContainsAny(c.Hub.URL, "?#") || !ValidToken(c.Hub.WriteToken)) {
		return errors.New("hub.url requires an HTTP(S) base URL and a valid write_token")
	}
	if c.Hub.PublicURL != "" && !ValidPublicHTTPSURL(c.Hub.PublicURL) {
		return errors.New("hub.public_url must be a clean https:// URL without credentials, query or fragment")
	}
	if err := c.Hub.validateNodeTokens(); err != nil {
		return err
	}
	if c.Hub.SwarmWindow != "" {
		if d := Duration(c.Hub.SwarmWindow); d < time.Minute || d > 365*24*time.Hour {
			return errors.New("hub.swarm_window must be between 1m and 8760h")
		}
	}
	if c.Hub.SwarmMinIPs != 0 && (c.Hub.SwarmMinIPs < 2 || c.Hub.SwarmMinIPs > maxSwarmMinIPs) {
		return errors.New("hub.swarm_min_ips must be between 2 and 64")
	}
	if err := c.Hub.validateUI(); err != nil {
		return err
	}
	if len(c.Notifications) > 16 {
		return errors.New("at most 16 notification channels are supported")
	}
	for i, channel := range c.Notifications {
		if err := channel.Validate(); err != nil {
			return fmt.Errorf("notification channel %d: %w", i+1, err)
		}
	}
	return nil
}

func (ch Channel) Validate() error {
	if ch.ID != "" && !ValidNode(ch.ID) {
		return errors.New("invalid channel id")
	}
	if len(ch.Name) > 64 {
		return errors.New("channel name too long")
	}
	for _, r := range ch.Name {
		if r < 32 || r == 127 {
			return errors.New("channel name contains control characters")
		}
	}
	if len(ch.URL) > 2048 || len(ch.Body) > 4096 || len(ch.Headers) > 16 {
		return errors.New("channel field exceeds size limit")
	}
	if ch.MaxPerHour < 0 || ch.MaxPerHour > 1000 {
		return errors.New("channel max_per_hour must be 0..1000")
	}
	if ch.CooldownSeconds != 0 && (ch.CooldownSeconds < MinChannelCooldownSeconds || ch.CooldownSeconds > MaxChannelCooldownSeconds) {
		return fmt.Errorf("channel cooldown_seconds must be 0 or %d..%d", MinChannelCooldownSeconds, MaxChannelCooldownSeconds)
	}
	if (ch.DedupByNodeIP || ch.CooldownSeconds != 0) && !ch.AllowsDoorbellDedup() {
		return errors.New("dedup_by_node_ip/cooldown_seconds require a generic webhook")
	}
	seenSev := map[string]bool{}
	for _, s := range ch.Severities {
		if (s != "P0" && s != "P1" && s != "P2") || seenSev[s] {
			return errors.New("invalid or duplicate channel severity")
		}
		seenSev[s] = true
	}
	switch ch.Type {
	case "telegram":
		if ch.Token == "" || strings.ContainsAny(ch.Token, "/?#% \r\n") || ch.ChatID == "" {
			return errors.New("telegram requires a bot token and chat_id")
		}
	case "feishu":
		if ch.Format == "app" {
			if ch.Token == "" || len(ch.Token) > 128 || strings.ContainsAny(ch.Token, " \t\r\n") ||
				ch.Secret == "" || len(ch.Secret) > 256 || strings.ContainsAny(ch.Secret, " \t\r\n") ||
				ch.ChatID == "" || len(ch.ChatID) > 128 || strings.ContainsAny(ch.ChatID, " \t\r\n/?#&") ||
				!(strings.HasPrefix(ch.ChatID, "oc_") || strings.HasPrefix(ch.ChatID, "ou_") || strings.HasPrefix(ch.ChatID, "on_")) {
				return errors.New("feishu app requires app_id (token), app_secret (secret), and receive_id (oc_/ou_/on_)")
			}
		} else {
			sample := strings.NewReplacer("{{message}}", "example", "{{node}}", "node1", "{{severity}}", "P0", "{{rule}}", "TEST").Replace(ch.URL)
			if !HTTPURL(sample) {
				return errors.New("channel requires an HTTP(S) URL")
			}
		}
	case "webhook", "sms":
		sample := strings.NewReplacer("{{message}}", "example", "{{node}}", "node1", "{{severity}}", "P0", "{{rule}}", "TEST").Replace(ch.URL)
		if !HTTPURL(sample) {
			return errors.New("channel requires an HTTP(S) URL")
		}
	default:
		return errors.New("unknown channel type")
	}
	switch ch.Type + ":" + ch.Format {
	case "webhook:", "webhook:generic", "webhook:dingtalk", "webhook:wecom", "webhook:slack",
		"sms:", "sms:json", "sms:form", "sms:raw", "sms:hmac-json", "telegram:", "feishu:", "feishu:app":
	default:
		return errors.New("unsupported channel format")
	}
	if ch.Type == "sms" && ch.Format == "hmac-json" {
		if strings.TrimSpace(ch.Secret) == "" || strings.TrimSpace(ch.Body) == "" {
			return errors.New("hmac-json requires secret and JSON object body")
		}
		if strings.Contains(ch.URL, "{{") || strings.Contains(ch.URL, "}}") {
			return errors.New("hmac-json URL cannot contain placeholders")
		}
		if _, err := ParseSMSJSONObject(ch.Body); err != nil {
			return errors.New("hmac-json body must be a valid JSON object without duplicate keys")
		}
	}
	for name, value := range ch.Headers {
		if name == "" || strings.ContainsAny(name, " \t\r\n:") || strings.ContainsAny(value, "\r\n") {
			return errors.New("invalid channel header")
		}
	}
	return nil
}

// ParseSMSJSONObject parses a template losslessly and rejects duplicate keys at every depth.
func ParseSMSJSONObject(raw string) (map[string]any, error) {
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	value, err := parseSMSJSONValue(dec)
	if err != nil {
		return nil, err
	}
	object, ok := value.(map[string]any)
	if !ok {
		return nil, errors.New("expected object")
	}
	if _, err = dec.Token(); err != io.EOF {
		return nil, errors.New("trailing JSON content")
	}
	return object, nil
}

func parseSMSJSONValue(dec *json.Decoder) (any, error) {
	token, err := dec.Token()
	if err != nil {
		return nil, err
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return token, nil
	}
	switch delim {
	case '{':
		result := map[string]any{}
		for dec.More() {
			keyToken, err := dec.Token()
			if err != nil {
				return nil, err
			}
			key, ok := keyToken.(string)
			if !ok {
				return nil, errors.New("invalid object key")
			}
			if _, exists := result[key]; exists {
				return nil, errors.New("duplicate JSON key")
			}
			value, err := parseSMSJSONValue(dec)
			if err != nil {
				return nil, err
			}
			result[key] = value
		}
		end, err := dec.Token()
		if err != nil || end != json.Delim('}') {
			return nil, errors.New("invalid object")
		}
		return result, nil
	case '[':
		result := []any{}
		for dec.More() {
			value, err := parseSMSJSONValue(dec)
			if err != nil {
				return nil, err
			}
			result = append(result, value)
		}
		end, err := dec.Token()
		if err != nil || end != json.Delim(']') {
			return nil, errors.New("invalid array")
		}
		return result, nil
	}
	return nil, errors.New("invalid JSON value")
}

func ValidToken(value string) bool {
	if len(value) < 24 || len(value) > 256 {
		return false
	}
	for _, char := range value {
		if char < 33 || char > 126 {
			return false
		}
	}
	return true
}

func (h Hub) validateUI() error {
	seen := map[string]bool{}
	for _, u := range h.UIUsers {
		if len(u.Username) < 1 || len(u.Username) > 64 || seen[u.Username] {
			return errors.New("invalid or duplicate hub.ui_users username")
		}
		for _, c := range u.Username {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("._@-", c)) {
				return errors.New("invalid hub.ui_users username")
			}
		}
		seen[u.Username] = true
		if !validPasswordHash(u.PasswordHash) {
			return errors.New("invalid hub.ui_users password_hash")
		}
	}
	if h.SessionTTL != "" {
		d, e := time.ParseDuration(h.SessionTTL)
		if e != nil || d < 10*time.Minute || d > 720*time.Hour {
			return errors.New("hub.session_ttl must be between 10m and 720h")
		}
	}
	for _, pair := range []struct {
		field string
		list  []string
	}{
		{"hub.allow_local_notify_urls", h.AllowLocalNotifyURLs},
		{"hub.allow_local_ai_urls", h.AllowLocalAIURLs},
	} {
		if len(pair.list) > 16 {
			return fmt.Errorf("%s supports at most 16 entries", pair.field)
		}
		for _, raw := range pair.list {
			if !HTTPURL(raw) {
				return fmt.Errorf("invalid %s entry", pair.field)
			}
			u, err := url.Parse(raw)
			if err != nil {
				return fmt.Errorf("invalid %s entry", pair.field)
			}
			ip, err := netip.ParseAddr(u.Hostname())
			if err != nil || ip.Zone() != "" || !(ip.Unmap().IsLoopback() || ip.Unmap().IsPrivate()) {
				return fmt.Errorf("%s must use a literal loopback or private IP host", pair.field)
			}
		}
	}
	return validateRetention(h.Retention)
}

func (h Hub) ValidateServer() error {
	if !ValidToken(h.ReadToken) {
		return errors.New("hub requires a read_token with 24–256 visible ASCII characters")
	}
	if len(h.NodeTokens) != 0 {
		return h.validateNodeTokens()
	}
	if !ValidToken(h.WriteToken) || h.ReadToken == h.WriteToken {
		return errors.New("hub requires distinct read_token and write_token values (24–256 visible ASCII characters)")
	}
	return nil
}

func (h Hub) validateNodeTokens() error {
	if len(h.NodeTokens) > 64 {
		return errors.New("hub.node_tokens supports at most 64 nodes")
	}
	used := map[string]bool{h.ReadToken: true}
	for id, token := range h.NodeTokens {
		if !ValidNode(id) || !ValidToken(token) || used[token] {
			return errors.New("hub.node_tokens requires valid node IDs and distinct tokens independent of the read_token")
		}
		used[token] = true
	}
	return nil
}

func ParseAllow(item string) (netip.Prefix, error) {
	if address, err := netip.ParseAddr(item); err == nil && address.Zone() == "" {
		address = address.Unmap()
		return netip.PrefixFrom(address, address.BitLen()), nil
	}
	prefix, err := netip.ParsePrefix(item)
	if err != nil {
		return netip.Prefix{}, err
	}
	if prefix.Addr().Is4In6() && prefix.Bits() >= 96 {
		prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
	}
	return prefix.Masked(), nil
}

const MaxAllowlistEntries = 256

// AllowlistVersion fingerprints a canonical snapshot without changing the wire order.
func AllowlistVersion(entries []string) string {
	if len(entries) == 0 {
		return ""
	}
	ordered := slices.Clone(entries)
	slices.Sort(ordered)
	sum := sha256.Sum256([]byte(strings.Join(ordered, "\n")))
	return hex.EncodeToString(sum[:8])
}

// ParseStrictAllow parses a single IP or bounded CIDR (IPv4 /16..32, IPv6 /48..128)
// and returns its canonical prefix and display string.
func ParseStrictAllow(item string) (netip.Prefix, string, error) {
	trimmed := strings.TrimSpace(item)
	if trimmed == "" || len(trimmed) > 64 {
		return netip.Prefix{}, "", errors.New("invalid IP or CIDR")
	}
	prefix, err := ParseAllow(trimmed)
	if err != nil {
		return netip.Prefix{}, "", err
	}
	if prefix.Addr().Is4() && prefix.Bits() < 16 {
		return netip.Prefix{}, "", errors.New("IPv4 CIDR prefix must be /16 or narrower")
	}
	if prefix.Addr().Is6() && prefix.Bits() < 48 {
		return netip.Prefix{}, "", errors.New("IPv6 CIDR prefix must be /48 or narrower")
	}
	if prefix.Bits() == prefix.Addr().BitLen() {
		return prefix, prefix.Addr().String(), nil
	}
	return prefix, prefix.String(), nil
}

func (c Config) NodeAlias() string {
	if c.Alias != "" {
		return c.Alias
	}
	if c.BaotaAlias {
		f, err := os.Open(BaotaConfig)
		if err == nil {
			defer f.Close()
			var panel struct {
				Title string `json:"title"`
			}
			if json.NewDecoder(io.LimitReader(f, 64<<10)).Decode(&panel) == nil {
				title := strings.TrimSpace(strings.Map(func(c rune) rune {
					if c < 0x20 || c == 0x7f {
						return -1
					}
					return c
				}, panel.Title))
				if title != "" && len(title) <= 256 {
					return title
				}
			}
		}
	}
	return c.NodeID
}

func Init(path, mode string) error {
	cfg := Defaults()
	// Keep generated examples portable and free of this host's name.
	cfg.NodeID = "node-1"
	switch mode {
	case "agent":
		// startup_grace is a Hub-only knob; never write it into an agent config
		// (older agent binaries reject unknown fields).
		cfg.Hub.StartupGrace = ""
		if _, err := os.Stat(BaotaConfig); err == nil {
			cfg.BaotaAlias = true
			cfg.NginxLogs = []string{"/www/wwwlogs/*.log"}
		} else {
			cfg.NginxLogs = []string{"/var/log/nginx/*access*.log"}
		}
		cfg.SSHLogs = []string{"/var/log/auth.log", "/var/log/secure"}
	case "hub":
		for _, target := range []*string{&cfg.Hub.ReadToken, &cfg.Hub.WriteToken} {
			var secret [32]byte
			if _, err := rand.Read(secret[:]); err != nil {
				return err
			}
			*target = hex.EncodeToString(secret[:])
		}
	default:
		return errors.New("init mode must be agent or hub")
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	encoder := json.NewEncoder(f)
	encoder.SetIndent("", "  ")
	if err := errors.Join(encoder.Encode(cfg), f.Close()); err != nil {
		return errors.Join(err, os.Remove(path))
	}
	return nil
}
