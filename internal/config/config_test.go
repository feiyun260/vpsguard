package config

import (
	"os"
	"path/filepath"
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
