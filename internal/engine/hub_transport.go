package engine

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"vpsguard/internal/notify"
)

const (
	hubEdgeCooldown = 2 * time.Minute
	hubDialTimeout  = 4 * time.Second
	hubMaxBadEdges  = 256
)

var hubDialer = newHubDialer()

func newHeartbeatClient(timeout time.Duration) *http.Client {
	return hubDialer.client(timeout)
}

func newHubDialer() *hubEdgeDialer {
	return &hubEdgeDialer{
		lookup: net.DefaultResolver.LookupNetIP,
		dial:   (&net.Dialer{KeepAlive: 30 * time.Second}).DialContext,
		bad:    make(map[hubEdge]time.Time),
	}
}

type hubEdge struct {
	address string // 原始主机和端口。代理连接使用代理端点。
	ip      netip.Addr
}

type hubEdgeDialer struct {
	lookup func(context.Context, string, string) ([]netip.Addr, error)
	dial   func(context.Context, string, string) (net.Conn, error)
	mu     sync.Mutex
	bad    map[hubEdge]time.Time
}

func (d *hubEdgeDialer) client(timeout time.Duration) *http.Client {
	client := notify.Client()
	client.Timeout = timeout
	transport := http.DefaultTransport.(*http.Transport).Clone()
	// 经代理建立隧道后的 TLS 仍由 net/http 处理。
	transport.TLSHandshakeTimeout = hubDialTimeout
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		ctx, cancel := context.WithTimeout(ctx, hubDialTimeout)
		defer cancel()
		return d.dialContext(ctx, network, address)
	}
	transport.DialTLSContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		ctx, cancel := context.WithTimeout(ctx, hubDialTimeout)
		defer cancel()
		conn, err := d.dialContext(ctx, network, address)
		if err != nil {
			return nil, err
		}
		// 自定义 TLS 拨号负责握手。证书与 SNI 使用原始主机名。
		cfg := &tls.Config{}
		if transport.TLSClientConfig != nil {
			cfg = transport.TLSClientConfig.Clone()
		}
		if transport.ForceAttemptHTTP2 && len(cfg.NextProtos) == 0 {
			cfg.NextProtos = []string{"h2", "http/1.1"}
		}
		if cfg.ServerName == "" {
			cfg.ServerName, _, _ = net.SplitHostPort(address)
		}
		tlsConn := tls.Client(conn, cfg)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			if errors.Is(err, context.Canceled) {
				_ = conn.Close()
			} else {
				conn.discard(err)
			}
			return nil, err
		}
		return tlsConn, nil
	}
	client.Transport = transport
	return client
}

func (d *hubEdgeDialer) dialContext(ctx context.Context, network, address string) (*hubConn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	ip, parseErr := netip.ParseAddr(host)
	ips := []netip.Addr{ip}
	if parseErr != nil {
		ips, err = d.lookup(ctx, "ip", host)
		if err != nil {
			return nil, err
		}
	}
	if len(ips) == 0 {
		return nil, errors.New("hub DNS returned no addresses")
	}
	ips = d.candidates(address, ips, time.Now())
	var dialErr error
	for i, ip := range ips {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		attempt := ctx
		cancel := func() {}
		if deadline, ok := ctx.Deadline(); ok {
			remaining := time.Until(deadline)
			if remaining <= 0 {
				return nil, context.DeadlineExceeded
			}
			// 给剩余地址分摊预算，小份额最多补足至 10ms。
			share := remaining / time.Duration(len(ips)-i)
			attempt, cancel = context.WithTimeout(ctx, min(remaining, max(share, 10*time.Millisecond)))
		}
		if err := attempt.Err(); err != nil {
			cancel()
			return nil, err
		}
		conn, err := d.dial(attempt, network, net.JoinHostPort(ip.String(), port))
		cancel()
		edge := hubEdge{address, ip}
		if err == nil {
			return &hubConn{Conn: conn, edge: edge, dialer: d}, nil
		}
		if !errors.Is(err, context.Canceled) {
			d.markBad(edge, time.Now())
		}
		dialErr = err
	}
	return nil, dialErr
}

func (d *hubEdgeDialer) candidates(address string, ips []netip.Addr, now time.Time) []netip.Addr {
	d.mu.Lock()
	defer d.mu.Unlock()
	var healthy []netip.Addr
	for _, ip := range ips {
		if !now.Before(d.bad[hubEdge{address, ip}]) {
			healthy = append(healthy, ip)
		}
	}
	if len(healthy) == 0 {
		return ips
	}
	return healthy
}

func (d *hubEdgeDialer) markBad(edge hubEdge, now time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	var oldest hubEdge
	var earliest time.Time
	for candidate, expiry := range d.bad {
		if !now.Before(expiry) {
			delete(d.bad, candidate)
		} else if earliest.IsZero() || expiry.Before(earliest) {
			oldest, earliest = candidate, expiry
		}
	}
	if _, exists := d.bad[edge]; !exists && len(d.bad) >= hubMaxBadEdges {
		delete(d.bad, oldest)
	}
	d.bad[edge] = now.Add(hubEdgeCooldown)
}

type hubConn struct {
	net.Conn
	edge   hubEdge
	dialer *hubEdgeDialer
	failed sync.Once
}

func (c *hubConn) discard(err error) {
	if errors.Is(err, context.Canceled) {
		return
	}
	c.failed.Do(func() {
		c.dialer.markBad(c.edge, time.Now())
		// 直接关闭底层 TCP，避免 TLS Close 等待对端以及 HTTP/2 继续复用。
		_ = c.Conn.Close()
	})
}

func traceHubConn(req *http.Request, client *http.Client) (*http.Request, func(error)) {
	var used atomic.Pointer[hubConn]
	trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
		conn := info.Conn
		for {
			tlsConn, ok := conn.(*tls.Conn)
			if !ok {
				break
			}
			conn = tlsConn.NetConn()
		}
		tracked, _ := conn.(*hubConn)
		used.Store(tracked)
	}}
	return req.WithContext(httptrace.WithClientTrace(req.Context(), trace)), func(err error) {
		if conn := used.Load(); conn != nil {
			conn.discard(err)
			return
		}
		// 请求可能在获得连接前超时。清池可取消已无等待者的拨号。
		client.CloseIdleConnections()
	}
}
