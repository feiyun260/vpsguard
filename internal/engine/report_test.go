package engine

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"

	"sync/atomic"
	"testing"
	"time"

	"vpsguard/internal/config"
	"vpsguard/internal/model"
)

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
