package hub

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	maxIPGeoCache     = 2048
	ipGeoCacheTTL     = 7 * 24 * time.Hour
	ipGeoFailCooldown = 10 * time.Minute
	ipGeoReqTimeout   = 5 * time.Second
	ipGeoMaxRespBytes = 64 << 10
	ipGeoPaceInterval = 250 * time.Millisecond
)

type IPGeo struct {
	IP          string    `json:"ip"`
	CountryCode string    `json:"country_code,omitempty"`
	Country     string    `json:"country,omitempty"`
	Region      string    `json:"region,omitempty"`
	City        string    `json:"city,omitempty"`
	ISP         string    `json:"isp,omitempty"`
	ASN         string    `json:"asn,omitempty"`
	Private     bool      `json:"private,omitempty"`
	UpdatedAt   time.Time `json:"updated_at,omitempty"`
	FailedUntil time.Time `json:"failed_until,omitempty"`
}

func (g IPGeo) LocationText() string {
	if g.Private {
		return "内网 / 本机"
	}
	parts := make([]string, 0, 3)
	for _, s := range []string{g.Country, g.Region, g.City} {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if len(parts) > 0 && strings.EqualFold(parts[len(parts)-1], s) {
			continue
		}
		parts = append(parts, s)
	}
	return strings.Join(parts, " · ")
}

func (g IPGeo) SummaryText() string {
	loc := g.LocationText()
	if g.Private {
		return loc
	}
	isp := strings.TrimSpace(g.ISP)
	switch {
	case loc != "" && isp != "":
		return loc + " · " + isp
	case loc != "":
		return loc
	default:
		return isp
	}
}

func isDocTestIP(ip string) bool {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	for _, pfx := range []string{"192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32"} {
		if netip.MustParsePrefix(pfx).Contains(addr) {
			return true
		}
	}
	return false
}

// resolveIPGeoForNotify returns a display map (ip -> "地域 · 运营商") for outbound alert cards.
// Cached and private IPs resolve immediately; up to 4 cache-missing public IPs are resolved
// synchronously under a bounded 2s total budget so urgent P0 alerts are never stalled by GeoIP.
func (h *Hub) resolveIPGeoForNotify(ctx context.Context, ips []string) map[string]string {
	out := make(map[string]string)
	if !h.cfg.Hub.IPGeoEnabled || len(ips) == 0 {
		return out
	}
	now := time.Now().UTC()
	var missing []string
	seen := make(map[string]bool, len(ips))

	h.geoMu.Lock()
	for _, raw := range ips {
		ip := strings.TrimSpace(raw)
		if ip == "" || seen[ip] || !validIP(ip) {
			continue
		}
		seen[ip] = true
		if isHubProtectedIP(ip) {
			out[ip] = (IPGeo{IP: ip, Private: true}).SummaryText()
			continue
		}
		if cached, ok := h.ipGeo[ip]; ok {
			if cached.Country != "" || cached.ISP != "" {
				if summary := cached.SummaryText(); summary != "" {
					out[ip] = summary
				}
				continue
			}
			if !cached.FailedUntil.IsZero() && now.Before(cached.FailedUntil) {
				continue
			}
		}
		if h.ipGeoLookupFn == nil && isDocTestIP(ip) {
			continue
		}
		if len(missing) < 4 {
			missing = append(missing, ip)
		}
	}
	h.geoMu.Unlock()

	if len(missing) == 0 {
		return out
	}
	geoCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	for _, ip := range missing {
		if geoCtx.Err() != nil {
			break
		}
		geo, err := h.resolveIPGeo(geoCtx, ip)
		lookupNow := time.Now().UTC()
		h.geoMu.Lock()
		if err == nil && (geo.Country != "" || geo.ISP != "") {
			geo.IP = ip
			geo.UpdatedAt = lookupNow
			geo.FailedUntil = time.Time{}
			h.ipGeo[ip] = geo
			pruneIPGeoLocked(h.ipGeo)
			if summary := geo.SummaryText(); summary != "" {
				out[ip] = summary
			}
		} else {
			prev := h.ipGeo[ip]
			prev.IP = ip
			prev.FailedUntil = lookupNow.Add(ipGeoFailCooldown)
			h.ipGeo[ip] = prev
			pruneIPGeoLocked(h.ipGeo)
		}
		h.geoMu.Unlock()
	}
	return out
}

func (h *Hub) loadIPGeo() error {
	h.geoMu.Lock()
	defer h.geoMu.Unlock()
	h.ipGeo = make(map[string]IPGeo)
	h.ipGeoQueued = make(map[string]bool)
	p := filepath.Join(h.cfg.StateDir, "ip_geo.json")
	b, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var loaded map[string]IPGeo
	if err := json.Unmarshal(b, &loaded); err != nil {
		// Corrupted cache can safely be rebuilt without blocking Hub startup.
		return nil
	}
	for ip, entry := range loaded {
		if validIP(ip) {
			entry.IP = ip
			h.ipGeo[ip] = entry
		}
	}
	pruneIPGeoLocked(h.ipGeo)
	return nil
}

func pruneIPGeoLocked(m map[string]IPGeo) {
	if len(m) <= maxIPGeoCache {
		return
	}
	type item struct {
		ip string
		at time.Time
	}
	all := make([]item, 0, len(m))
	for ip, v := range m {
		all = append(all, item{ip: ip, at: v.UpdatedAt})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].at.Before(all[j].at) })
	for i := 0; i < len(all) && len(m) > maxIPGeoCache; i++ {
		delete(m, all[i].ip)
	}
}

func (h *Hub) enqueueIPGeo(ips ...string) {
	if !h.cfg.Hub.IPGeoEnabled || h.ipGeoCh == nil || len(ips) == 0 {
		return
	}
	now := time.Now().UTC()
	h.geoMu.Lock()
	defer h.geoMu.Unlock()
	for _, raw := range ips {
		ip := strings.TrimSpace(raw)
		if ip == "" || !validIP(ip) || isHubProtectedIP(ip) {
			continue
		}
		if h.ipGeoQueued[ip] {
			continue
		}
		if cached, ok := h.ipGeo[ip]; ok {
			if !cached.UpdatedAt.IsZero() && now.Sub(cached.UpdatedAt) < ipGeoCacheTTL && (cached.Country != "" || cached.ISP != "") {
				continue
			}
			if !cached.FailedUntil.IsZero() && now.Before(cached.FailedUntil) {
				continue
			}
		}
		select {
		case h.ipGeoCh <- ip:
			h.ipGeoQueued[ip] = true
		default:
			return
		}
	}
}

func (h *Hub) ipGeoSnapshotFor(ips []string) map[string]IPGeo {
	out := make(map[string]IPGeo)
	var missing []string
	now := time.Now().UTC()
	enabled := h.cfg.Hub.IPGeoEnabled

	h.geoMu.Lock()
	for _, raw := range ips {
		ip := strings.TrimSpace(raw)
		if ip == "" || !validIP(ip) {
			continue
		}
		if _, done := out[ip]; done {
			continue
		}
		if isHubProtectedIP(ip) {
			out[ip] = IPGeo{IP: ip, Private: true}
			continue
		}
		// When external geolocation is disabled, never serve stale cached public
		// lookups (e.g. into AI triage prompts); only local private labels remain.
		if !enabled {
			continue
		}
		if cached, ok := h.ipGeo[ip]; ok && (cached.Country != "" || cached.ISP != "") {
			out[ip] = IPGeo{
				IP:          ip,
				CountryCode: cached.CountryCode,
				Country:     cached.Country,
				Region:      cached.Region,
				City:        cached.City,
				ISP:         cached.ISP,
				ASN:         cached.ASN,
			}
			if now.Sub(cached.UpdatedAt) >= ipGeoCacheTTL {
				missing = append(missing, ip)
			}
			continue
		}
		missing = append(missing, ip)
	}
	h.geoMu.Unlock()

	if len(missing) > 0 {
		h.enqueueIPGeo(missing...)
	}
	return out
}

func (h *Hub) ipGeoWorker(ctx context.Context) {
	if !h.cfg.Hub.IPGeoEnabled {
		return
	}
	// Warm cache for IPs already present in Hub state at startup (newest events first).
	h.mu.Lock()
	var seed []string
	for i := len(h.state.Events) - 1; i >= 0; i-- {
		if ip := h.state.Events[i].TargetIP; ip != "" {
			seed = append(seed, ip)
		}
	}
	for _, n := range h.state.Nodes {
		for _, b := range n.Bans {
			if b.IP != "" {
				seed = append(seed, b.IP)
			}
		}
	}
	h.mu.Unlock()
	h.cmdMu.Lock()
	for _, c := range h.commands {
		if c.TargetIP != "" {
			seed = append(seed, c.TargetIP)
		}
	}
	h.cmdMu.Unlock()
	h.enqueueIPGeo(seed...)

	dirty := false
	flushTicker := time.NewTicker(5 * time.Second)
	defer flushTicker.Stop()

	flush := func() {
		if !dirty {
			return
		}
		h.geoMu.Lock()
		snapshot := maps.Clone(h.ipGeo)
		h.geoMu.Unlock()
		if err := h.atomicWriteJSON("ip_geo", "ip_geo.json", snapshot); err == nil {
			dirty = false
		}
	}

	for {
		select {
		case <-ctx.Done():
			flush()
			return
		case <-flushTicker.C:
			flush()
		case ip := <-h.ipGeoCh:
			lookupCtx, cancel := context.WithTimeout(ctx, ipGeoReqTimeout*2)
			geo, err := h.resolveIPGeo(lookupCtx, ip)
			cancel()

			now := time.Now().UTC()
			h.geoMu.Lock()
			delete(h.ipGeoQueued, ip)
			if err == nil && (geo.Country != "" || geo.ISP != "") {
				geo.IP = ip
				geo.UpdatedAt = now
				geo.FailedUntil = time.Time{}
				h.ipGeo[ip] = geo
				pruneIPGeoLocked(h.ipGeo)
				dirty = true
			} else {
				prev := h.ipGeo[ip]
				prev.IP = ip
				prev.FailedUntil = now.Add(ipGeoFailCooldown)
				h.ipGeo[ip] = prev
				pruneIPGeoLocked(h.ipGeo)
			}
			h.geoMu.Unlock()

			select {
			case <-ctx.Done():
				flush()
				return
			case <-time.After(ipGeoPaceInterval):
			}
		}
	}
}

func (h *Hub) resolveIPGeo(ctx context.Context, ip string) (IPGeo, error) {
	if !h.cfg.Hub.IPGeoEnabled {
		return IPGeo{}, errors.New("external IP geolocation is disabled")
	}
	if h.ipGeoLookupFn != nil {
		return h.ipGeoLookupFn(ctx, ip)
	}
	if _, err := netip.ParseAddr(ip); err != nil {
		return IPGeo{}, errors.New("invalid ip")
	}
	client := &http.Client{
		Timeout: ipGeoReqTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	if geo, err := fetchIPWhois(ctx, client, ip); err == nil && (geo.Country != "" || geo.ISP != "") {
		return geo, nil
	}
	return fetchIPInfo(ctx, client, ip)
}

func fetchIPWhois(ctx context.Context, client *http.Client, ip string) (IPGeo, error) {
	endpoint := "https://ipwho.is/" + url.PathEscape(ip) + "?lang=zh-CN"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return IPGeo{}, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "VPSGuard/0.4")
	resp, err := client.Do(req)
	if err != nil {
		return IPGeo{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return IPGeo{}, fmt.Errorf("ipwho.is HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, ipGeoMaxRespBytes))
	if err != nil {
		return IPGeo{}, err
	}
	var out struct {
		Success     bool   `json:"success"`
		CountryCode string `json:"country_code"`
		Country     string `json:"country"`
		Region      string `json:"region"`
		City        string `json:"city"`
		Connection  struct {
			ASN int    `json:"asn"`
			Org string `json:"org"`
			ISP string `json:"isp"`
		} `json:"connection"`
	}
	if err := json.Unmarshal(body, &out); err != nil || !out.Success {
		return IPGeo{}, errors.New("ipwho.is lookup failed")
	}
	rawISP := strings.TrimSpace(out.Connection.ISP)
	if rawISP == "" {
		rawISP = strings.TrimSpace(out.Connection.Org)
	}
	asn := ""
	if out.Connection.ASN > 0 {
		asn = fmt.Sprintf("AS%d", out.Connection.ASN)
	}
	return IPGeo{
		IP:          ip,
		CountryCode: sanitizeAudit(strings.ToUpper(strings.TrimSpace(out.CountryCode)), 8),
		Country:     sanitizeAudit(strings.TrimSpace(out.Country), 48),
		Region:      sanitizeAudit(strings.TrimSpace(out.Region), 48),
		City:        sanitizeAudit(strings.TrimSpace(out.City), 48),
		ISP:         sanitizeAudit(normalizeISPName(rawISP, out.Connection.Org), 64),
		ASN:         sanitizeAudit(asn, 24),
	}, nil
}

func fetchIPInfo(ctx context.Context, client *http.Client, ip string) (IPGeo, error) {
	endpoint := "https://ipinfo.io/" + url.PathEscape(ip) + "/json"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return IPGeo{}, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "VPSGuard/0.4")
	resp, err := client.Do(req)
	if err != nil {
		return IPGeo{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return IPGeo{}, fmt.Errorf("ipinfo HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, ipGeoMaxRespBytes))
	if err != nil {
		return IPGeo{}, err
	}
	var out struct {
		Country string `json:"country"`
		Region  string `json:"region"`
		City    string `json:"city"`
		Org     string `json:"org"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return IPGeo{}, err
	}
	cc := strings.ToUpper(strings.TrimSpace(out.Country))
	country := countryNameZh(cc)
	asn, orgName := splitASNOrg(out.Org)
	return IPGeo{
		IP:          ip,
		CountryCode: sanitizeAudit(cc, 8),
		Country:     sanitizeAudit(country, 48),
		Region:      sanitizeAudit(strings.TrimSpace(out.Region), 48),
		City:        sanitizeAudit(strings.TrimSpace(out.City), 48),
		ISP:         sanitizeAudit(normalizeISPName(orgName, ""), 64),
		ASN:         sanitizeAudit(asn, 24),
	}, nil
}

func splitASNOrg(raw string) (string, string) {
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(s, "AS") {
		if idx := strings.IndexByte(s, ' '); idx > 2 {
			return s[:idx], strings.TrimSpace(s[idx+1:])
		}
	}
	return "", s
}

func normalizeISPName(primary, fallback string) string {
	combined := strings.ToLower(primary + " " + fallback)
	switch {
	case strings.Contains(combined, "alibaba") || strings.Contains(combined, "aliyun"):
		return "阿里云 (Alibaba)"
	case strings.Contains(combined, "tencent"):
		return "腾讯云 (Tencent)"
	case strings.Contains(combined, "huawei"):
		return "华为云 (Huawei)"
	case strings.Contains(combined, "china unicom") || strings.Contains(combined, "china169"):
		return "中国联通"
	case strings.Contains(combined, "china telecom") || strings.Contains(combined, "chinanet"):
		return "中国电信"
	case strings.Contains(combined, "china mobile") || strings.Contains(combined, "cmnet"):
		return "中国移动"
	case strings.Contains(combined, "amazon") || strings.Contains(combined, "aws"):
		return "Amazon AWS"
	case strings.Contains(combined, "google"):
		return "Google Cloud"
	case strings.Contains(combined, "microsoft") || strings.Contains(combined, "azure"):
		return "Microsoft Azure"
	case strings.Contains(combined, "cloudflare"):
		return "Cloudflare"
	case strings.Contains(combined, "digitalocean"):
		return "DigitalOcean"
	case strings.Contains(combined, "hetzner"):
		return "Hetzner"
	case strings.Contains(combined, "ovh"):
		return "OVHcloud"
	case strings.Contains(combined, "vultr") || strings.Contains(combined, "choopa"):
		return "Vultr"
	case strings.Contains(combined, "linode") || strings.Contains(combined, "akamai"):
		return "Akamai / Linode"
	case strings.Contains(combined, "oracle"):
		return "Oracle Cloud"
	}
	if primary != "" {
		return primary
	}
	return fallback
}

func countryNameZh(cc string) string {
	names := map[string]string{
		"CN": "中国", "HK": "中国香港", "TW": "中国台湾", "MO": "中国澳门",
		"US": "美国", "SG": "新加坡", "JP": "日本", "KR": "韩国",
		"DE": "德国", "GB": "英国", "FR": "法国", "NL": "荷兰",
		"RU": "俄罗斯", "CA": "加拿大", "AU": "澳大利亚", "IN": "印度",
		"BR": "巴西", "SE": "瑞典", "FI": "芬兰", "CH": "瑞士",
		"PL": "波兰", "RO": "罗马尼亚", "BG": "保加利亚", "UA": "乌克兰",
		"VN": "越南", "TH": "泰国", "MY": "马来西亚", "ID": "印度尼西亚",
		"TR": "土耳其", "IT": "意大利", "ES": "西班牙", "IE": "爱尔兰",
		"LU": "卢森堡", "LT": "立陶宛", "LV": "拉脱维亚", "CZ": "捷克",
		"AT": "奥地利", "BE": "比利时", "NO": "挪威", "DK": "丹麦",
	}
	if v, ok := names[cc]; ok {
		return v
	}
	return cc
}
