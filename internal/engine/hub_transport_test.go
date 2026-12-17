package engine

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"vpsguard/internal/config"
	"vpsguard/internal/model"
)

func TestHeartbeatClosesTimedOutHTTP2Socket(t *testing.T) {
	testHeartbeatClosesTimedOutHTTP2Socket(t, false)
}

func TestHeartbeatDefaultALPNClosesTimedOutHTTP2Socket(t *testing.T) {
	testHeartbeatClosesTimedOutHTTP2Socket(t, true)
}

func TestHubDialTLSALPN(t *testing.T) {
	server := newHubTestServer(t, "example.invalid", http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	for _, test := range []struct {
		name   string
		protos []string
		want   string
	}{
		{name: "default", want: "h2"},
		{name: "explicit", protos: []string{"http/1.1"}, want: "http/1.1"},
	} {
		t.Run(test.name, func(t *testing.T) {
			dialer := newHubDialer()
			dialer.dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
			}
			dialer.lookup = func(context.Context, string, string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
			}
			transport := dialer.client(heartbeatTimeout).Transport.(*http.Transport)
			transport.TLSClientConfig = &tls.Config{RootCAs: roots, NextProtos: test.protos}
			// 直接调用 TLS 拨号钩子，独立检查该钩子自己的 ALPN 配置。
			conn, err := transport.DialTLSContext(t.Context(), "tcp", "example.invalid:443")
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if got := conn.(*tls.Conn).ConnectionState().NegotiatedProtocol; got != test.want {
				t.Fatalf("negotiated ALPN %q, want %q", got, test.want)
			}
		})
	}
}

func testHeartbeatClosesTimedOutHTTP2Socket(t *testing.T, defaultALPN bool) {
	t.Helper()
	started := make(chan string, 2)
	closed := make(chan string, 2)
	recovered := make(chan string, 1)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 {
			t.Errorf("expected HTTP/2, got %s", r.Proto)
		}
		_, _ = io.Copy(io.Discard, r.Body)
		if r.URL.Path == "/probe" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.URL.Path == "/hold/api/v1/heartbeat" || r.URL.Path == "/timeout/api/v1/heartbeat" {
			started <- r.RemoteAddr
			<-r.Context().Done()
			return
		}
		recovered <- r.RemoteAddr
		w.WriteHeader(http.StatusNoContent)
	}))
	server.EnableHTTP2 = true
	firstConn := make(chan *hubBlackholeConn, 1)
	server.Listener = &hubBlackholeListener{Listener: server.Listener, firstConn: firstConn}
	server.Config.ConnState = func(c net.Conn, state http.ConnState) {
		if state == http.StateClosed {
			closed <- c.RemoteAddr().String()
		}
	}
	server.StartTLS()
	defer server.Close()

	client := newHubDialer().client(heartbeatTimeout)
	transport := client.Transport.(*http.Transport)
	transport.TLSClientConfig = server.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	if defaultALPN {
		roots := x509.NewCertPool()
		roots.AddCert(server.Certificate())
		transport.TLSClientConfig = &tls.Config{RootCAs: roots}
	}
	defer client.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	probe, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+"/probe", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(probe)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.ProtoMajor != 2 {
		t.Fatalf("expected HTTP/2 response, got %s", resp.Proto)
	}
	send := func(ctx context.Context, path string) error {
		_, _, err := postHeartbeat(ctx, client, config.Hub{URL: server.URL + path}, model.Heartbeat{})
		return err
	}
	done := make(chan error, 1)
	go func() { done <- send(ctx, "/hold") }()
	oldPeer := waitHubTestResult(t, ctx, started)
	// 完成 TLS 和首个请求后，让原连接静默丢弃所有服务端输出。
	waitHubTestResult(t, ctx, firstConn).dropWrites.Store(true)
	requestCtx, stopRequest := context.WithTimeout(ctx, 300*time.Millisecond)
	defer stopRequest()
	if err := send(requestCtx, "/timeout"); err == nil || requestCtx.Err() != context.DeadlineExceeded {
		t.Fatalf("expected heartbeat timeout, got %v", err)
	}
	if got := waitHubTestResult(t, ctx, started); got != oldPeer {
		t.Fatalf("timeout used %s, want the active socket %s", got, oldPeer)
	}
	if err := send(ctx, ""); err != nil {
		t.Fatalf("heartbeat after timeout: %v", err)
	}
	if got := waitHubTestResult(t, ctx, recovered); got == oldPeer {
		t.Fatalf("heartbeat reused timed-out socket %s", got)
	}
	if got := waitHubTestResult(t, ctx, closed); got != oldPeer {
		t.Fatalf("closed %s, want %s", got, oldPeer)
	}
	if err := waitHubTestResult(t, ctx, done); err == nil {
		t.Fatal("stream sharing the failed socket was not released")
	}
}

func TestHubEdgeFailoverPreservesTLS(t *testing.T) {
	for _, failure := range []string{"dial", "heartbeat", "response-body", "event", "ack"} {
		t.Run(failure, func(t *testing.T) {
			const host = "example.invalid"
			bad := netip.MustParseAddr("198.51.100.1")
			good := netip.MustParseAddr("198.51.100.2")
			ips := []netip.Addr{bad, good}
			var blackholeRequests, completed atomic.Int32
			blackhole := newHubTestServer(t, host, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				blackholeRequests.Add(1)
				_, _ = io.Copy(io.Discard, r.Body)
				if failure == "response-body" {
					w.WriteHeader(http.StatusOK)
					w.(http.Flusher).Flush()
				}
				<-r.Context().Done()
			}))
			healthy := newHubTestServer(t, host, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Host != host || r.TLS.ServerName != host || r.ProtoMajor != 2 {
					t.Errorf("Host=%q SNI=%q proto=%s", r.Host, r.TLS.ServerName, r.Proto)
				}
				completed.Add(1)
				w.WriteHeader(http.StatusNoContent)
			}))
			var badDials, goodDials atomic.Int32
			dialer := newHubDialer()
			dialer.lookup = func(_ context.Context, network, name string) ([]netip.Addr, error) {
				if network != "ip" || (name != host && name != "wrong.example.invalid") {
					return nil, errors.New("unexpected lookup")
				}
				return ips, nil
			}
			dialer.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
				switch address {
				case net.JoinHostPort(bad.String(), "443"):
					badDials.Add(1)
					if failure == "dial" {
						return nil, errors.New("simulated TCP failure")
					}
					address = blackhole.Listener.Addr().String()
				case net.JoinHostPort(good.String(), "443"):
					goodDials.Add(1)
					address = healthy.Listener.Addr().String()
				default:
					return nil, errors.New("unexpected dial")
				}
				return (&net.Dialer{}).DialContext(ctx, network, address)
			}
			client := dialer.client(heartbeatTimeout)
			reports := dialer.client(heartbeatTimeout)
			for _, c := range []*http.Client{client, reports} {
				transport := c.Transport.(*http.Transport)
				transport.Proxy = nil
				roots := x509.NewCertPool()
				roots.AddCert(blackhole.Certificate())
				roots.AddCert(healthy.Certificate())
				transport.TLSClientConfig = &tls.Config{RootCAs: roots}
				t.Cleanup(c.CloseIdleConnections)
			}
			hub := config.Hub{URL: "https://" + host}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			deadline, stop := context.WithTimeout(ctx, 400*time.Millisecond)
			defer stop()
			var err error
			switch failure {
			case "event":
				_, _, err = post(deadline, reports, hub, "/api/v1/events", model.EventBatch{})
			case "ack":
				_, _, err = post(deadline, reports, hub, "/api/v1/commands/ack", model.CommandAck{})
			default:
				_, _, err = postHeartbeat(deadline, client, hub, model.Heartbeat{})
			}
			if failure == "dial" {
				if err != nil || goodDials.Load() != 1 {
					t.Fatalf("TCP dial did not fall through to next edge: %v", err)
				}
				// 独立池强制触发拨号，同时保留共享冷却记录。
				client = reports
			} else if err == nil || deadline.Err() != context.DeadlineExceeded || blackholeRequests.Load() != 1 {
				t.Fatalf("expected timeout after reaching first edge: %v, requests=%d", err, blackholeRequests.Load())
			}
			if _, _, err := postHeartbeat(ctx, client, hub, model.Heartbeat{}); err != nil {
				t.Fatalf("heartbeat on healthy edge: %v", err)
			}
			wantSuccesses := int32(1)
			if failure == "dial" {
				wantSuccesses = 2
			}
			if badDials.Load() != 1 || goodDials.Load() != wantSuccesses || completed.Load() != wantSuccesses {
				t.Fatalf("bad dials=%d good dials=%d completed=%d, want %d successes", badDials.Load(), goodDials.Load(), completed.Load(), wantSuccesses)
			}
			// 证书在信任根中，但主机名错误，必须拒绝且记录 TLS 失败边缘。
			wrongHost := config.Hub{URL: "https://wrong.example.invalid"}
			if _, _, err := postHeartbeat(ctx, client, wrongHost, model.Heartbeat{}); err == nil {
				t.Fatal("accepted certificate for the wrong hostname")
			}
			if failure != "dial" {
				if candidates := dialer.candidates("wrong.example.invalid:443", ips, time.Now()); !slices.Equal(candidates, []netip.Addr{good}) {
					t.Fatalf("TLS failure did not cool the first edge: %v", candidates)
				}
			}
		})
	}
}

func TestHubDialWhenAllEdgesCooling(t *testing.T) {
	const address = "example.invalid:80"
	bad := netip.MustParseAddr("198.51.100.1")
	good := netip.MustParseAddr("198.51.100.2")
	ips := []netip.Addr{bad, good}
	dialer := newHubDialer()
	dialer.lookup = func(context.Context, string, string) ([]netip.Addr, error) { return ips, nil }
	var attempts []string
	dialer.dial = func(_ context.Context, _ string, address string) (net.Conn, error) {
		attempts = append(attempts, address)
		if address == net.JoinHostPort(bad.String(), "80") {
			return nil, errors.New("simulated TCP failure")
		}
		client, server := net.Pipe()
		t.Cleanup(func() { _ = server.Close() })
		return client, nil
	}
	now := time.Now()
	dialer.markBad(hubEdge{address, bad}, now)
	dialer.markBad(hubEdge{address, good}, now)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	conn, err := dialer.dialContext(ctx, "tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	want := []string{"198.51.100.1:80", "198.51.100.2:80"}
	if !slices.Equal(attempts, want) {
		t.Fatalf("all-cooling fallback tried %v, want %v", attempts, want)
	}
	dialer.markBad(hubEdge{address, good}, time.Now().Add(-hubEdgeCooldown))
	if got := dialer.candidates(address, ips, time.Now()); !slices.Equal(got, []netip.Addr{good}) {
		t.Fatalf("expired edge remained in cooldown: %v", got)
	}
}

func TestHubDialWithoutDeadline(t *testing.T) {
	const address = "198.51.100.1:80"
	dialer := newHubDialer()
	dialer.dial = func(ctx context.Context, _, _ string) (net.Conn, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if _, ok := ctx.Deadline(); ok {
			return nil, errors.New("unexpected dial deadline")
		}
		client, peer := net.Pipe()
		t.Cleanup(func() { _ = peer.Close() })
		return client, nil
	}
	conn, err := dialer.dialContext(context.WithoutCancel(t.Context()), "tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
}

func TestHubDialExhaustedBudgetDoesNotCoolUntriedEdges(t *testing.T) {
	const address = "example.invalid:80"
	dialer := newHubDialer()
	dialer.lookup = func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("198.51.100.1"), netip.MustParseAddr("198.51.100.2")}, nil
	}
	attempts := 0
	dialer.dial = func(ctx context.Context, _, _ string) (net.Conn, error) {
		attempts++
		return nil, context.DeadlineExceeded
	}
	// 模拟绝对截止时间刚过，但父 context 的定时器尚未发布 Err。
	ctx := hubElapsedDeadline{Context: t.Context(), deadline: time.Now().Add(-time.Nanosecond)}
	if _, err := dialer.dialContext(ctx, "tcp", address); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected exhausted budget, got %v", err)
	}
	if attempts != 0 || len(dialer.bad) != 0 {
		t.Fatalf("attempts=%d, cooled=%d after budget expired", attempts, len(dialer.bad))
	}
}

type hubElapsedDeadline struct {
	context.Context
	deadline time.Time
}

func (c hubElapsedDeadline) Deadline() (time.Time, bool) { return c.deadline, true }

func TestHubConcurrentFailuresReleaseConnections(t *testing.T) {
	const requests = 8
	started := make(chan struct{}, requests)
	closed := make(chan struct{}, requests)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		started <- struct{}{}
		<-r.Context().Done()
	}))
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateClosed {
			closed <- struct{}{}
		}
	}
	server.Start()
	t.Cleanup(server.Close)
	dialer := newHubDialer()
	client := dialer.client(heartbeatTimeout)
	t.Cleanup(client.CloseIdleConnections)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	results := make(chan error, requests)
	var workers sync.WaitGroup
	defer func() {
		cancel()
		workers.Wait()
	}()
	for range requests {
		workers.Go(func() {
			_, _, err := postHeartbeat(ctx, client, config.Hub{URL: server.URL}, model.Heartbeat{})
			results <- err
		})
	}
	for range requests {
		waitHubTestResult(t, ctx, started)
	}
	// 由服务端关闭活跃 socket，让并发请求同时走失败回收路径。
	server.CloseClientConnections()
	for range requests {
		if err := waitHubTestResult(t, ctx, results); err == nil {
			t.Fatal("interrupted heartbeat returned success")
		}
		waitHubTestResult(t, ctx, closed)
	}
}

func newHubTestServer(t *testing.T, host string, handler http.Handler) *httptest.Server {
	t.Helper()
	key, signer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{host},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, &cert, &cert, key, signer)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(handler)
	server.EnableHTTP2 = true
	server.TLS = &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: signer}},
		NextProtos:   []string{"h2", "http/1.1"},
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server
}

type hubBlackholeListener struct {
	net.Listener
	firstConn chan *hubBlackholeConn
	accepted  bool // httptest 只有一个 Accept 循环。
}

func (l *hubBlackholeListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil || l.accepted {
		return conn, err
	}
	l.accepted = true
	wrapped := &hubBlackholeConn{Conn: conn}
	l.firstConn <- wrapped
	return wrapped, nil
}

type hubBlackholeConn struct {
	net.Conn
	dropWrites atomic.Bool
}

func (c *hubBlackholeConn) Write(p []byte) (int, error) {
	if c.dropWrites.Load() {
		return len(p), nil
	}
	return c.Conn.Write(p)
}

func waitHubTestResult[T any](t *testing.T, ctx context.Context, results <-chan T) T {
	t.Helper()
	select {
	case result := <-results:
		return result
	case <-ctx.Done():
		t.Fatalf("waiting for connection test: %v", ctx.Err())
		var zero T
		return zero
	}
}
