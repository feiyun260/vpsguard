package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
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
	cfg.IgnoreIPs = []string{"198.51.100.5", "198.51.100.0/24", "198.51.0.0/16", "2001:db8:1::/48"}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid ignore_ips rejected: %v", err)
	}
	for _, bad := range []string{"", "not-an-ip", "0.0.0.0/0", "10.0.0.0/8", "198.0.0.0/15", "::/0", "2001:db8::/32"} {
		cfg.IgnoreIPs = []string{bad}
		if err := cfg.Validate(); err == nil {
			t.Fatalf("accepted overly broad or invalid ignore_ips entry %q", bad)
		}
	}
}
