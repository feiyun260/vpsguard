package engine

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"

	"sync/atomic"
	"testing"
	"time"

	"vpsguard/internal/config"
	"vpsguard/internal/firewall"
	"vpsguard/internal/model"
	"vpsguard/internal/store"
)

func TestDoctorSSHKeyMonitoringWarning(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "sample.log")
	keysPath := filepath.Join(dir, "keys")
	for _, path := range []string{logPath, keysPath} {
		if err := os.WriteFile(path, nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name               string
		logs, allow, paths []string
		warn               bool
	}{
		{"仅读取登录日志", []string{logPath}, nil, nil, true},
		{"仅配置已知指纹", nil, []string{"sample-fingerprint"}, nil, true},
		{"已配置授权文件", []string{logPath}, nil, []string{keysPath}, false},
		{"仅监控网站", nil, nil, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.Defaults()
			cfg.StateDir, cfg.Firewall.Backend = dir, "noop"
			cfg.NginxLogs = []string{logPath}
			cfg.SSHLogs, cfg.SSHKeyAllow, cfg.AuthorizedKeys = tc.logs, tc.allow, tc.paths
			lines, err := Doctor(t.Context(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			out := strings.Join(lines, "\n")
			if strings.Contains(out, "warning: 未配置 authorized_keys") != tc.warn || strings.Contains(out, "sample-fingerprint") {
				t.Fatalf("授权文件监控提示不符，期望警告=%t", tc.warn)
			}
		})
	}
}

func TestHeartbeatTimeout(t *testing.T) {
	for _, body := range []bool{false, true} {
		name := "headers"
		if body {
			name = "body"
		}
		t.Run(name, func(t *testing.T) {
			started := make(chan struct{})
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				if body {
					w.WriteHeader(http.StatusOK)
					w.(http.Flusher).Flush()
				}
				close(started)
				select {
				case <-r.Context().Done():
				case <-time.After(4 * time.Second):
				}
			}))
			defer server.Close()
			const timeout = 200 * time.Millisecond
			client := newHeartbeatClient(timeout)
			defer client.CloseIdleConnections()
			start := time.Now()
			_, _, err := postHeartbeat(context.Background(), client, config.Hub{URL: server.URL}, model.Heartbeat{})
			elapsed := time.Since(start)
			select {
			case <-started:
			default:
				t.Fatal("请求未到达服务端")
			}
			t.Logf("耗时 %v，结果 %v", elapsed, err)
			if err == nil || elapsed < timeout/2 || elapsed > 2*time.Second {
				t.Fatal("心跳未按时超时")
			}
		})
	}
}

func TestHeartbeatConnectionReuse(t *testing.T) {
	if heartbeatClient.Timeout != 12*time.Second || heartbeatClient.Transport == nil || heartbeatClient.Transport == http.DefaultTransport {
		t.Fatal("心跳客户端未隔离或超时错误")
	}
	for _, failure := range []string{"502", "408", "json", "oversize", "truncated"} {
		t.Run(failure, func(t *testing.T) {
			var connections, requests atomic.Int32
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if requests.Add(1) == 3 {
					// 空响应可复用连接，确保换连接确实由客户端清池触发。
					w.Header().Set("Content-Length", "0")
					switch failure {
					case "502":
						w.WriteHeader(http.StatusBadGateway)
					case "408":
						w.WriteHeader(http.StatusRequestTimeout)
					case "json":
						w.WriteHeader(http.StatusOK)
					case "oversize":
						w.Header().Del("Content-Length")
						io.WriteString(w, "{}"+strings.Repeat(" ", (256<<10)-2)+"!")
					case "truncated":
						w.Header().Set("Content-Length", "10")
						io.WriteString(w, "{}")
					}
					return
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
				if state == http.StateNew {
					connections.Add(1)
				}
			}
			server.Start()
			defer server.Close()
			client := newHeartbeatClient(heartbeatTimeout)
			defer client.CloseIdleConnections()
			for i, want := range []int32{1, 1, 1, 2, 2} {
				_, _, err := postHeartbeat(context.Background(), client, config.Hub{URL: server.URL}, model.Heartbeat{})
				if i == 2 && err != nil {
					if failure == "oversize" && !strings.Contains(err.Error(), "exceeds 256 KiB") {
						t.Fatal(err)
					}
					if failure == "truncated" && !strings.Contains(err.Error(), "response read failed") {
						t.Fatal(err)
					}
				}
				got := connections.Load()
				t.Logf("心跳 %d，累计连接 %d，结果 %v", i+1, got, err)
				if (err != nil) != (i == 2) || got != want {
					t.Fatalf("预期累计连接 %d", want)
				}
			}
		})
	}
}

func TestHeartbeatConcurrentReset(t *testing.T) {
	// 固定一条在途请求，另一条连接失败后清池。CloseIdleConnections
	// 只关闭闲置连接，下一次请求应新建连接，且在途请求仍能完成。
	started, release := make(chan struct{}), make(chan struct{})
	var connections atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/hold/api/v1/heartbeat":
			close(started)
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
		case "/fail/api/v1/heartbeat":
			w.Header().Set("Content-Length", "0")
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			connections.Add(1)
		}
	}
	server.Start()
	defer server.Close()
	client := newHeartbeatClient(heartbeatTimeout)
	defer client.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	send := func(path string) error {
		_, _, err := postHeartbeat(ctx, client, config.Hub{URL: server.URL + path}, model.Heartbeat{})
		return err
	}
	done := make(chan error, 1)
	go func() { done <- send("/hold") }()
	select {
	case <-started:
	case err := <-done:
		t.Fatalf("在途请求提前结束: %v", err)
	}
	if err := send("/fail"); err == nil || !strings.Contains(err.Error(), "HTTP 502") {
		t.Fatalf("预期502，得到 %v", err)
	}
	if n := connections.Load(); n != 2 {
		t.Fatalf("清池时累计连接 %d，预期2", n)
	}
	for range 2 {
		if err := send(""); err != nil {
			t.Fatal(err)
		}
		if n := connections.Load(); n != 3 {
			t.Fatalf("清池后累计连接 %d，预期3", n)
		}
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatalf("在途心跳被中断: %v", err)
	}
}

func TestInitialHubSyncReapsBeforeHeartbeat(t *testing.T) {
	const expired, pending, protected, active = "192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"
	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.Firewall.DryRun = false
	cfg.Firewall.Backend = "iptables"
	cfg.Firewall.AllowIPs = []string{protected}
	bin := t.TempDir()
	t.Setenv("PATH", bin)
	t.Setenv("VPSGUARD_TEST_UNBAN_LOG", filepath.Join(cfg.StateDir, "unban.log"))
	firewalldLog := filepath.Join(cfg.StateDir, "firewalld.log")
	t.Setenv("VPSGUARD_TEST_FIREWALLD_LOG", firewalldLog)
	for name, script := range map[string]string{
		"ss":          "#!/bin/sh\nexit 0\n",
		"systemctl":   "#!/bin/sh\nexit 0\n",
		"systemd-run": "#!/bin/sh\nexit 0\n",
		// 模拟外部清空 firewalld 后，现有 zone 中没有 VPSGuard 规则。
		"firewall-cmd": `#!/bin/sh
printf '%s\n' "$*" >> "$VPSGUARD_TEST_FIREWALLD_LOG"
case "$*" in
	--get-active-zones|--get-zones) printf '%s\n' public ;;
	*--query-rich-rule*) printf '%s\n' no; exit 1 ;;
esac
`,
		"iptables": `#!/bin/sh
case "$3" in
	-S) printf '%s\n' '-N VPSGUARD' ;;
	-C) test ! -f "$VPSGUARD_TEST_UNBAN_LOG.$6" ;;
	-D) : > "$VPSGUARD_TEST_UNBAN_LOG.$6" ;;
	*) exit 2 ;;
esac
`,
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0700); err != nil {
			t.Fatal(err)
		}
	}

	now := time.Now()
	registry := struct {
		Active  map[string]model.Ban        `json:"active"`
		Pending map[string]firewall.Receipt `json:"pending"`
	}{
		Active: map[string]model.Ban{
			expired:   {IP: expired, Backend: "iptables", ExpiresAt: now.Add(-time.Minute)},
			pending:   {IP: pending, Backend: "iptables", ExpiresAt: now.Add(time.Hour)},
			protected: {IP: protected, Backend: "iptables", ExpiresAt: now.Add(time.Hour)},
			active:    {IP: active, Backend: "firewalld", ExpiresAt: now.Add(time.Hour)},
		},
		Pending: map[string]firewall.Receipt{
			pending: {ID: strings.Repeat("a", 32), Deadline: now.Add(time.Hour), Boot: "fixture-previous-boot"},
		},
	}
	if err := store.Write(filepath.Join(cfg.StateDir, "bans.json"), registry); err != nil {
		t.Fatal(err)
	}

	started := make(chan model.Heartbeat, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var hb model.Heartbeat
		if err := json.NewDecoder(r.Body).Decode(&hb); err != nil {
			t.Error(err)
		}
		started <- hb
		<-r.Context().Done()
	}))
	defer srv.Close()
	cfg.Hub.URL = srv.URL
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- SyncInitialHubAllowlist(ctx, cfg, false) }()
	select {
	case hb := <-started:
		if len(hb.Bans) != 1 || hb.Bans[0].IP != active || hb.Bans[0].Backend != "firewalld" || hb.DryRun == nil || !*hb.DryRun {
			t.Errorf("startup heartbeat reported pre-reap bans or live mode: %+v", hb)
		}
		var saved struct {
			Active  map[string]model.Ban        `json:"active"`
			Pending map[string]firewall.Receipt `json:"pending"`
		}
		if err := store.Read(filepath.Join(cfg.StateDir, "bans.json"), &saved); err != nil || len(saved.Active) != 1 || saved.Active[active].Backend != "firewalld" || len(saved.Pending) != 0 {
			t.Errorf("bans were not reaped before the blocked heartbeat: %+v, %v", saved, err)
		}
		for _, ip := range []string{expired, pending, protected} {
			if _, err := os.Stat(os.Getenv("VPSGUARD_TEST_UNBAN_LOG") + "." + ip); err != nil {
				t.Errorf("local firewall removal for %s did not precede heartbeat: %v", ip, err)
			}
		}
		if data, err := os.ReadFile(firewalldLog); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("suspended reap touched the cleared firewalld rules: %q, %v", data, err)
		}
	case err := <-done:
		t.Fatalf("startup ended before heartbeat: %v", err)
	case <-ctx.Done():
		t.Fatal("startup did not reach heartbeat")
	}
	cancel()
	if err := <-done; err == nil {
		t.Fatal("interrupted heartbeat reported success")
	}
}

func TestInitialHubSyncSkipsUnneededHeartbeats(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	for _, scenario := range []string{"noop", "no hub URL", "valid cache"} {
		t.Run(scenario, func(t *testing.T) {
			cfg := config.Defaults()
			cfg.StateDir = t.TempDir()
			cfg.Firewall.DryRun = false
			cfg.Hub.URL = srv.URL
			switch scenario {
			case "noop":
				cfg.Firewall.Backend = "noop"
			case "no hub URL":
				cfg.Hub.URL = ""
			case "valid cache":
				if err := saveHubAllowlist(cfg.StateDir, config.AllowlistVersion(nil), nil); err != nil {
					t.Fatal(err)
				}
			}
			if err := SyncInitialHubAllowlist(t.Context(), cfg, false); err != nil || requests.Load() != 0 {
				t.Fatalf("unexpected sync, requests=%d, error=%v", requests.Load(), err)
			}
			if _, err := os.Stat(filepath.Join(cfg.StateDir, "hub_allowlist_seq.json")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("startup allocated a heartbeat sequence: %v", err)
			}
		})
	}
}
