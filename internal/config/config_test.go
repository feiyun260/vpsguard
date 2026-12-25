package config

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestInitAndStrictLoad(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "hub.local.json")
	if err := Init(path, "hub"); err != nil {
		t.Fatal(err)
	}
	if err := Init(path, "hub"); err == nil {
		t.Fatal("init overwrote existing config")
	}
	cfg, err := Load(path)
	if err != nil || cfg.Hub.ValidateServer() != nil || cfg.StateDir != filepath.Join(dir, ".vpsguard") {
		t.Fatalf("generated hub is invalid: %v", err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("generated credential file permissions: %v %v", info, err)
	}
	for _, body := range []string{`null`, `{} {}`, `{"poll_interva":"1m"}`, `{"firewall":{"allow_ips":["not an IP"]}}`} {
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); err == nil {
			t.Fatalf("accepted invalid config %q", body)
		}
	}
}

func TestInitAgentOmitsHubOnlyStartupGrace(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "agent.local.json")
	if err := Init(path, "agent"); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("startup_grace")) {
		t.Fatalf("agent config must not write the Hub-only startup_grace field: %s", raw)
	}
}

func TestHubAutoArchiveScanNoiseConfig(t *testing.T) {
	for _, tc := range []struct {
		name  string
		field string
		want  bool
	}{
		{"omitted", "", true},
		{"enabled", `"auto_archive_scan_noise":true`, true},
		{"disabled", `"auto_archive_scan_noise":false`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "hub.json")
			if err := os.WriteFile(path, []byte(`{"hub":{`+tc.field+`}}`), 0600); err != nil {
				t.Fatal(err)
			}
			cfg, err := Load(path)
			if err != nil {
				t.Fatal(err)
			}
			if got := cfg.Hub.AutoArchiveScanNoiseEnabled(); got != tc.want {
				t.Fatalf("AutoArchiveScanNoiseEnabled() = %t, want %t", got, tc.want)
			}
			b, err := json.Marshal(cfg.Hub)
			if err != nil {
				t.Fatal(err)
			}
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(b, &fields); err != nil {
				t.Fatal(err)
			}
			key := "auto_archive_scan_noise"
			if tc.field == "" {
				if _, ok := fields[key]; ok {
					t.Fatalf("default must omit %s on marshal", key)
				}
			} else if string(fields[key]) != strconv.FormatBool(tc.want) {
				t.Fatalf("explicit value lost on marshal: %s", b)
			}
		})
	}
}

func TestValidatePerNodeHubTokens(t *testing.T) {
	cfg := Defaults()
	cfg.Hub.ReadToken = strings.Repeat("r", 32)
	secret := strings.Repeat("a", 32)
	cfg.Hub.NodeTokens = map[string]string{"node-a": secret}
	if err := cfg.Hub.ValidateServer(); err != nil {
		t.Fatalf("node tokens should not require a shared write token: %v", err)
	}
	for _, tokens := range []map[string]string{
		{"node-a": cfg.Hub.ReadToken},
		{"bad node": secret},
		{"node-a": "short"},
		{"node-a": secret, "node-b": secret},
	} {
		cfg.Hub.NodeTokens = tokens
		if cfg.Hub.ValidateServer() == nil || cfg.Validate() == nil {
			t.Fatal("accepted invalid or ambiguous node tokens")
		}
	}
}

func TestValidateWebExcludeDirs(t *testing.T) {
	cfg := Defaults()
	cfg.WebExcludeDirs = []string{"tests", "tests/", "site-a/code/tests", "extend/org/payments/"}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid web_exclude_dirs rejected: %v", err)
	}
	for _, bad := range []string{
		"",
		"/",
		".",
		"..",
		"/etc",
		"a/../b",
		"a/./b",
		"a//b",
		"tests/*",
		"tests?",
		`site\tests`,
		" tests",
		"tests\n",
	} {
		cfg.WebExcludeDirs = []string{bad}
		if err := cfg.Validate(); err == nil {
			t.Fatalf("accepted invalid web_exclude_dirs entry %q", bad)
		}
	}
}

func TestValidateIgnoreIPsAndStrictAllow(t *testing.T) {
	cfg := Defaults()
	cfg.IgnoreIPs = []string{"198.51.100.5", "198.51.100.0/24", "10.0.0.0/16", "2001:db8:1::/48"}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid ignore_ips rejected: %v", err)
	}
	for _, bad := range []string{"", "not-an-ip", "0.0.0.0/0", "10.0.0.0/8", "172.16.0.0/12", "::/0", "2001:db8::/32"} {
		cfg.IgnoreIPs = []string{bad}
		if err := cfg.Validate(); err == nil {
			t.Fatalf("accepted overly broad or invalid ignore_ips entry %q", bad)
		}
	}
}

func TestValidateStartupGraceBoundary(t *testing.T) {
	valid := Defaults()
	for _, g := range []string{"3m", "0", "-1s", "24h", "1h"} {
		valid.Hub.StartupGrace = g
		if err := valid.Validate(); err != nil {
			t.Fatalf("startup_grace %q should be accepted, got %v", g, err)
		}
	}
	for _, g := range []string{"24h1s", "48h", "8760h", "bogus"} {
		bad := Defaults()
		bad.Hub.StartupGrace = g
		if err := bad.Validate(); err == nil {
			t.Fatalf("startup_grace %q should be rejected", g)
		}
	}
}

func TestHMACSMSValidation(t *testing.T) {
	ch := Channel{Type: "sms", Format: "hmac-json", URL: "https://sms.example.com/api/v1/messages/send", Secret: "demo-" + "secret", Body: `{"message":"{{message}}"}`}
	if err := ch.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{"", `null`, `[]`, `{"message":`} {
		bad := ch
		bad.Body = body
		if bad.Validate() == nil {
			t.Fatalf("accepted body %q", body)
		}
	}
	ch.Secret = ""
	if ch.Validate() == nil {
		t.Fatal("accepted missing secret")
	}
}

func TestHMACSMSRejectsDuplicateKeysAndURLTemplates(t *testing.T) {
	ch := Channel{Type: "sms", Format: "hmac-json", URL: "https://sms.example.com/api/v1/messages/send", Secret: "demo-" + "secret", Body: `{"x":{"a":1,"a":2}}`}
	if ch.Validate() == nil {
		t.Fatal("accepted duplicate JSON keys")
	}
	ch.Body = `{}`
	ch.URL = "https://sms.example.com/{{node}}"
	if ch.Validate() == nil {
		t.Fatal("accepted templated URL")
	}
}

func TestHubPublicURLValidation(t *testing.T) {
	cfg := Defaults()
	cfg.Hub.PublicURL = "https://hub.example.com"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid https public_url rejected: %v", err)
	}
	for _, bad := range []string{
		"http://hub.example.com",
		"https://user" + ":demo@" + "hub.example.com",
		"https://hub.example.com?",
		"https://hub.example.com#",
		"https://hub.example.com/?token=abc",
		"https://hub.example.com/#frag",
		"https://hub.example.com/ trailing",
	} {
		cfg.Hub.PublicURL = bad
		if cfg.Validate() == nil {
			t.Fatalf("invalid hub.public_url accepted: %q", bad)
		}
	}
}

func TestWebScanIntervalAndCleanWebRoots(t *testing.T) {
	cfg := Defaults()
	if got := cfg.EffectiveWebScanInterval(); got != 60*time.Second {
		t.Fatalf("default EffectiveWebScanInterval=%v, want 60s", got)
	}
	cfg.WebWindow = "30s"
	if got := cfg.EffectiveWebScanInterval(); got != 15*time.Second {
		t.Fatalf("clamped EffectiveWebScanInterval=%v, want 15s (web_window/2)", got)
	}
	cfg.WebWindow = "10m"
	cfg.WebScanInterval = "2m"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid web_scan_interval rejected: %v", err)
	}
	if got := cfg.EffectiveWebScanInterval(); got != 2*time.Minute {
		t.Fatalf("explicit EffectiveWebScanInterval=%v, want 2m", got)
	}
	cfg.WebScanInterval = "6m"
	if err := cfg.Validate(); err == nil {
		t.Fatal("web_scan_interval exceeding web_window/2 must be rejected")
	}
	cfg.WebScanInterval = "500ms"
	if err := cfg.Validate(); err == nil {
		t.Fatal("sub-second web_scan_interval must be rejected")
	}

	got := CleanWebRoots([]string{"/srv/app/", "/srv/app", "/srv/link/../real", "/srv/other/"})
	if len(got) != 3 || got[0] != "/srv/app" || got[1] != "/srv/link/../real" || got[2] != "/srv/other" {
		t.Fatalf("CleanWebRoots=%v", got)
	}
}
