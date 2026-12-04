package detector

import (
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"vpsguard/internal/config"
	"vpsguard/internal/model"
)

const (
	SQLI           = "SQLI"
	RCE            = "RCE"
	AdminBrute     = "ADMIN_BRUTE"
	Scan404        = "SCAN_404"
	SensitiveProbe = "SENSITIVE_PROBE"
	SSHBrute       = "SSH_BRUTE"
	SSHPassword    = "SSH_PASSWORD_LOGIN"
	SSHUnknownKey  = "SSH_UNKNOWN_KEY"
	SSHKeyAdded    = "SSH_KEY_ADDED"
	WebshellDrop   = "WEBSHELL_DROP"
)

var (
	sqli           = regexp.MustCompile(`(?i)\b(?:union\s+(?:all\s+)?select\b|into\s+(?:dump|out)file\b|(?:extractvalue|updatexml)\s*\()|(?:(?:\b[0-9]+|['")])\s*(?:\band\b|\bor\b)|\|\||&&|[;,]|(?:^|[='";])\s*select\b[^&#]*?|--)\s*(?:sleep|benchmark)\s*\(`)
	rce            = regexp.MustCompile(`(?i)\b(?:invokefunction|think\\+app|pearcmd)\b|\b(?:call_user_func(?:_array)?|base64_decode)\s*\(|\beval\s*\(\s*(?:\$|['"]|(?:base64_decode|gzinflate|str_rot13|chr)\s*\()|<\?php\b|(?:\.\./)+etc/(?:passwd|shadow)\b`)
	sqlComment     = regexp.MustCompile(`/\*[^*]{0,512}\*/`)
	nginx          = regexp.MustCompile(`^([^\s]+) \S+ \S+ \[([^\]]+)\] "([^\s"]+) ([^\s"]+) HTTP/[0-9.]+" ([0-9]{3})(?:\s+([0-9]+))?(?:\s|$)`)
	sensitiveQuery = regexp.MustCompile(`(?i)([?&](?:token|access_token|auth|authorization|password|passwd|pwd|secret|api_key|apikey|cookie|session|sid)=)[^&#]*`)
	ssh            = regexp.MustCompile(`(?:^|\s)sshd(?:-session|-auth)?(?:\[[0-9]+\])?: (Failed (?:password|publickey|keyboard-interactive[/a-z]*)|Accepted (?:password|publickey))\b[^\r\n]*\bfrom ([0-9a-fA-F:.]+) port [0-9]+\b(.*)$`)
	fingerprint    = regexp.MustCompile(`\bSHA256:[A-Za-z0-9+/]{43}=?\b`)
)

type Counter struct {
	Start time.Time `json:"start"`
	Hits  []int32   `json:"hits"`
}

type Network struct {
	Config   config.Config
	Counters map[string]Counter
}

func (n Network) Prune(now time.Time) {
	window := config.Duration(n.Config.Window)
	for key, value := range n.Counters {
		if len(value.Hits) == 0 || !value.Start.Add(time.Duration(value.Hits[len(value.Hits)-1])*time.Second+window).After(now) {
			delete(n.Counters, key)
		}
	}
}

func (n Network) threshold(rule, ip string, limit int, now time.Time) bool {
	key := rule + "|" + ip
	counter, exists := n.Counters[key]
	if !exists && len(n.Counters) >= 2048 {
		return false
	}
	cutoff := now.Add(-config.Duration(n.Config.Window))
	first := 0
	for first < len(counter.Hits) && !counter.Start.Add(time.Duration(counter.Hits[first])*time.Second).After(cutoff) {
		first++
	}
	counter.Hits = counter.Hits[first:]
	now = now.Truncate(time.Second)
	if len(counter.Hits) == 0 || now.Before(counter.Start) {
		counter = Counter{Start: now}
	}
	if len(counter.Hits) >= limit {
		counter.Hits = counter.Hits[len(counter.Hits)-limit+1:]
	}
	counter.Hits = append(counter.Hits, int32(now.Sub(counter.Start)/time.Second))
	// Rebase on the oldest live timestamp to keep offsets small indefinitely.
	shift := counter.Hits[0]
	if shift != 0 {
		counter.Start = counter.Start.Add(time.Duration(shift) * time.Second)
		for index := range counter.Hits {
			counter.Hits[index] -= shift
		}
	}
	n.Counters[key] = counter
	return len(counter.Hits) == limit
}

func BanEligible(rule string) bool {
	switch rule {
	case SQLI, RCE, AdminBrute, Scan404, SensitiveProbe, SSHBrute:
		return true
	default:
		return false
	}
}

func Event(at time.Time, rule string, level model.Severity, ip, message string) model.Event {
	return model.Event{At: at, Rule: rule, Severity: level, TargetIP: ip, Message: message}
}

func address(raw string) (string, bool) {
	ip, err := netip.ParseAddr(raw)
	if err != nil || ip.Zone() != "" || !ip.IsGlobalUnicast() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() {
		return "", false
	}
	return ip.Unmap().String(), true
}

func decode(value string, query bool) string {
	unescape := url.PathUnescape
	if query {
		unescape = url.QueryUnescape
	}
	for i := 0; i < 2; i++ {
		decoded, err := unescape(value)
		if err != nil || decoded == value {
			break
		}
		value = decoded
	}
	return value
}

func sanitizeEvidencePath(raw string) string {
	s := sensitiveQuery.ReplaceAllString(raw, `${1}[REDACTED]`)
	var b strings.Builder
	b.Grow(min(len(s), 180))
	for _, r := range s {
		if r < 32 || r == 127 {
			continue
		}
		if b.Len()+len(string(r)) > 177 {
			b.WriteString("...")
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}

func (n Network) Web(line string, now time.Time) []model.Event {
	m := nginx.FindStringSubmatch(line)
	if m == nil {
		return nil
	}
	ip, ok := address(m[1])
	at, err := time.Parse("02/Jan/2006:15:04:05 -0700", m[2])
	if !ok || err != nil || at.Before(now.Add(-config.Duration(n.Config.Window))) || at.After(now.Add(time.Minute)) {
		return nil
	}
	var events []model.Event
	rawPath, rawQuery, _ := strings.Cut(m[4], "?")
	requestPath := decode(rawPath, false)
	target := requestPath + "?" + decode(rawQuery, true)
	status, _ := strconv.Atoi(m[5])
	respBytes, _ := strconv.Atoi(m[6])
	makeEv := func() *model.EventEvidence {
		return &model.EventEvidence{
			Method: m[3],
			Path:   sanitizeEvidencePath(m[4]),
			Status: status,
			Bytes:  respBytes,
		}
	}
	if sqli.MatchString(sqlComment.ReplaceAllString(target, " ")) {
		ev := Event(at, SQLI, model.P0, ip, "SQL injection signature in HTTP request")
		ev.Evidence = makeEv()
		events = append(events, ev)
	}
	if rce.MatchString(target) {
		ev := Event(at, RCE, model.P0, ip, "Code execution signature in HTTP request")
		ev.Evidence = makeEv()
		events = append(events, ev)
	}
	clean := path.Clean(requestPath)
	if m[3] == "POST" {
		for _, adminPath := range n.Config.AdminPaths {
			if clean == adminPath && n.threshold(AdminBrute, ip, n.Config.AdminThreshold, now) {
				ev := Event(at, AdminBrute, model.P1, ip, "Repeated POST requests to an administrative login")
				ev.Evidence = makeEv()
				events = append(events, ev)
				break
			}
		}
	}
	if (status == 404 || status == 403) && n.threshold(Scan404, ip, n.Config.ScanThreshold, now) {
		ev := Event(at, Scan404, model.P1, ip, "Repeated HTTP 403/404 responses")
		ev.Evidence = makeEv()
		events = append(events, ev)
	}
	lower := strings.ToLower(clean)
	if (strings.HasPrefix(lower, "/.env") || lower == "/.git" || strings.HasPrefix(lower, "/.git/")) &&
		n.threshold(SensitiveProbe, ip, n.Config.SensitiveThreshold, now) {
		ev := Event(at, SensitiveProbe, model.P1, ip, "Repeated requests for sensitive files")
		ev.Evidence = makeEv()
		events = append(events, ev)
	}
	return events
}

func (n Network) SSH(line string, now time.Time) []model.Event {
	m := ssh.FindStringSubmatch(line)
	if m == nil {
		return nil
	}
	ip, ok := address(m[2])
	if !ok {
		return nil
	}
	switch {
	case strings.HasPrefix(m[1], "Failed"):
		// This counts the failed attempt, excluding its separate "Invalid user" marker.
		if n.threshold(SSHBrute, ip, n.Config.SSHThreshold, now) {
			return []model.Event{Event(now, SSHBrute, model.P1, ip, "Repeated SSH authentication failures")}
		}
	case m[1] == "Accepted password" && n.Config.SSHKeyOnly:
		return []model.Event{Event(now, SSHPassword, model.P0, ip, "SSH accepted a password while key-only access is expected")}
	case m[1] == "Accepted publickey":
		key := strings.TrimRight(fingerprint.FindString(m[3]), "=")
		for _, allowed := range n.Config.SSHKeyAllow {
			if key != "" && strings.TrimRight(allowed, "=") == key {
				return nil
			}
		}
		return []model.Event{Event(now, SSHUnknownKey, model.P0, ip, "SSH accepted a public key without a matching allowlisted fingerprint")}
	}
	return nil
}
