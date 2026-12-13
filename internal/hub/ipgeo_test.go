package hub

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"vpsguard/internal/config"
	"vpsguard/internal/model"
)

func TestIPGeoHelpers(t *testing.T) {
	if got := (IPGeo{Private: true}).LocationText(); got != "内网 / 本机" {
		t.Fatalf("private LocationText = %q", got)
	}
	if got := (IPGeo{Country: "新加坡", Region: "新加坡", City: "新加坡"}).LocationText(); got != "新加坡" {
		t.Fatalf("dedup LocationText = %q", got)
	}
	if got := (IPGeo{Country: "德国", Region: "巴伐利亚州", City: "奥格斯堡"}).LocationText(); got != "德国 · 巴伐利亚州 · 奥格斯堡" {
		t.Fatalf("full LocationText = %q", got)
	}
	if asn, org := splitASNOrg("AS4837 CHINA UNICOM China169 Backbone"); asn != "AS4837" || org != "CHINA UNICOM China169 Backbone" {
		t.Fatalf("splitASNOrg = (%q, %q)", asn, org)
	}
	if got := normalizeISPName("CHINA UNICOM China169 Backbone", ""); got != "中国联通" {
		t.Fatalf("normalizeISPName(unicom) = %q", got)
	}
	if got := normalizeISPName("Alibaba (US) Technology Co., Ltd.", ""); got != "阿里云 (Alibaba)" {
		t.Fatalf("normalizeISPName(alibaba) = %q", got)
	}
	if got := normalizeISPName("Amazon.com, Inc.", ""); got != "Amazon AWS" {
		t.Fatalf("normalizeISPName(aws) = %q", got)
	}
	if got := normalizeISPName("Limited Network LTD", "IIC RAIL LIMITED"); got != "Limited Network LTD" {
		t.Fatalf("normalizeISPName(custom) = %q", got)
	}
	if got := countryNameZh("DE"); got != "德国" {
		t.Fatalf("countryNameZh(DE) = %q", got)
	}
}

func TestIPGeoPrivateAndAsyncPersistence(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Defaults()
	cfg.Hub.IPGeoEnabled = true
	cfg.StateDir = dir
	cfg.Hub.WriteToken = strings.Repeat("w", 32)
	cfg.Hub.ReadToken = strings.Repeat("r", 32)

	h, err := Open(cfg)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	var lookups atomic.Int32
	h.ipGeoLookupFn = func(_ context.Context, ip string) (IPGeo, error) {
		lookups.Add(1)
		switch ip {
		case "77.90.185.243":
			return IPGeo{
				IP:          ip,
				CountryCode: "DE",
				Country:     "德国",
				Region:      "巴伐利亚州",
				City:        "奥格斯堡",
				ISP:         "Limited Network LTD",
				ASN:         "AS49870",
			}, nil
		case "198.51.100.9":
			return IPGeo{}, errors.New("upstream error")
		default:
			return IPGeo{IP: ip, CountryCode: "US", Country: "美国", ISP: "Amazon AWS"}, nil
		}
	}

	// Private / loopback IPs must resolve locally without triggering any outbound lookup.
	priv := h.ipGeoSnapshotFor([]string{"127.0.0.1", "10.0.0.5", "192.168.1.2"})
	for _, ip := range []string{"127.0.0.1", "10.0.0.5", "192.168.1.2"} {
		g, ok := priv[ip]
		if !ok || !g.Private {
			t.Fatalf("expected private geo for %s, got %+v", ip, g)
		}
	}
	if lookups.Load() != 0 {
		t.Fatalf("expected 0 lookups for private IPs, got %d", lookups.Load())
	}

	// Seed an event and start background worker.
	h.mu.Lock()
	h.appendEvents([]model.Event{
		{
			At:       time.Now().UTC(),
			Rule:     "SCAN_404",
			Severity: model.P1,
			NodeID:   "node-1",
			TargetIP: "77.90.185.243",
			Message:  "Repeated HTTP 403/404 responses",
		},
		{
			At:       time.Now().UTC(),
			Rule:     "SSH_BRUTE",
			Severity: model.P1,
			NodeID:   "node-1",
			TargetIP: "198.51.100.9",
			Message:  "Failed SSH logins",
		},
	})
	h.mu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	workerDone := make(chan struct{})
	go func() {
		defer close(workerDone)
		h.ipGeoWorker(ctx)
	}()

	// Wait until 77.90.185.243 resolves and appears in Overview.IPGeo.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		ov := h.snapshot(time.Now())
		if g, ok := ov.IPGeo["77.90.185.243"]; ok && g.Country == "德国" && g.ISP == "Limited Network LTD" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	ov := h.snapshot(time.Now())
	got, ok := ov.IPGeo["77.90.185.243"]
	if !ok || got.Country != "德国" || got.City != "奥格斯堡" || got.ISP != "Limited Network LTD" {
		t.Fatalf("unexpected Overview.IPGeo entry: %+v", got)
	}

	// Verify AI prompt includes cached target_ip_geo context.
	_, userPrompt := buildTriagePrompts(ov.Events[0].Event, "node-1", "zh-CN", &got)
	if !strings.Contains(userPrompt, "德国 · 巴伐利亚州 · 奥格斯堡") || !strings.Contains(userPrompt, "Limited Network LTD") {
		t.Fatalf("expected IP geo & ISP in AI prompt, got:\n%s", userPrompt)
	}

	// Cancel worker to force flush of ip_geo.json, then verify permissions and reload.
	cancel()
	<-workerDone

	cachePath := filepath.Join(dir, "ip_geo.json")
	info, err := os.Stat(cachePath)
	if err != nil {
		t.Fatalf("expected ip_geo.json to be persisted: %v", err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Fatalf("ip_geo.json perm = %o, want 0600", mode)
	}

	// Re-open Hub and confirm cache reloaded without making another lookup.
	h2, err := Open(cfg)
	if err != nil {
		t.Fatalf("re-Open: %v", err)
	}
	var lookups2 atomic.Int32
	h2.ipGeoLookupFn = func(_ context.Context, ip string) (IPGeo, error) {
		lookups2.Add(1)
		return IPGeo{}, errors.New("should not be called for cached ip")
	}
	snap := h2.ipGeoSnapshotFor([]string{"77.90.185.243"})
	if g := snap["77.90.185.243"]; g.Country != "德国" || g.ISP != "Limited Network LTD" {
		t.Fatalf("reloaded cache mismatch: %+v", g)
	}
	if lookups2.Load() != 0 {
		t.Fatalf("unexpected lookup after reload")
	}
}

func TestIPGeoOptIn(t *testing.T) {
	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.Hub.ReadToken, cfg.Hub.WriteToken = strings.Repeat("r", 32), strings.Repeat("w", 32)
	h, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ip := "192.0.2.32"
	var calls atomic.Int32
	h.ipGeoLookupFn = func(context.Context, string) (IPGeo, error) { calls.Add(1); return IPGeo{Country: "test"}, nil }
	h.enqueueIPGeo(ip)
	h.ipGeoSnapshotFor([]string{ip})
	h.resolveIPGeoForNotify(context.Background(), []string{ip})
	if calls.Load() != 0 || len(h.ipGeoCh) != 0 {
		t.Errorf("disabled geo: lookups=%d queued=%d", calls.Load(), len(h.ipGeoCh))
	}
	h.state.Events = []model.Event{{TargetIP: ip}}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	h.ipGeoWorker(ctx)
	if calls.Load() != 0 || len(h.ipGeoCh) != 0 {
		t.Error("disabled startup allowed geo work")
	}
	// A stale cached public lookup must never be served once geolocation is
	// disabled (e.g. into AI triage prompts or node records).
	h.geoMu.Lock()
	h.ipGeo[ip] = IPGeo{IP: ip, Country: "stale", UpdatedAt: time.Now().UTC()}
	h.geoMu.Unlock()
	if snap := h.ipGeoSnapshotFor([]string{ip}); len(snap) != 0 {
		t.Fatalf("disabled geo served stale cached lookup: %+v", snap)
	}
}
