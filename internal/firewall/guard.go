package firewall

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"vpsguard/internal/config"
)

var ErrProtected = errors.New("address is protected")

type Guard struct {
	allow []netip.Prefix
	// Self reports the addresses this node must never ban. It is consulted on
	// every check so a node cannot ban its own public address or its Hub.
	Self  func(context.Context) (map[netip.Addr]bool, error)
	Peers func(context.Context) (map[netip.Addr]bool, error)
}

func NewGuard(items []string, selfHosts []string) (Guard, error) {
	g := Guard{Peers: SSHPeers, Self: SelfResolver(selfHosts)}
	for _, item := range items {
		prefix, err := config.ParseAllow(item)
		if err != nil {
			return g, err
		}
		g.allow = append(g.allow, prefix)
	}
	return g, nil
}

func ParseIP(raw string) (netip.Addr, error) {
	addr, err := netip.ParseAddr(raw)
	if err != nil || addr.Zone() != "" {
		return netip.Addr{}, errors.New("expected a literal IPv4 or IPv6 address")
	}
	return addr.Unmap(), nil
}

var reserved = [...]netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

func staticProtected(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return true
	}
	for _, prefix := range reserved {
		if prefix.Contains(ip) {
			return true
		}
	}
	return false
}

func (g Guard) Check(ctx context.Context, raw string, inspect bool) (netip.Addr, error) {
	addr, err := ParseIP(raw)
	if err != nil {
		return addr, err
	}
	if staticProtected(addr) {
		return addr, ErrProtected
	}
	for _, prefix := range g.allow {
		if prefix.Contains(addr) {
			return addr, ErrProtected
		}
	}
	if sessionPeers()[addr] {
		return addr, ErrProtected
	}
	if g.Self != nil {
		self, err := g.Self(ctx)
		if err != nil {
			// Failing closed keeps a node from banning itself when its own
			// addresses cannot be established; detection and alerting continue.
			return addr, fmt.Errorf("cannot verify protected self addresses: %w", err)
		}
		if self[addr] {
			return addr, ErrProtected
		}
	}
	if inspect {
		if g.Peers == nil {
			return addr, errors.New("active SSH inspection unavailable")
		}
		peers, err := g.Peers(ctx)
		if err != nil {
			return addr, fmt.Errorf("cannot verify active SSH peers: %w", err)
		}
		if peers[addr] {
			return addr, ErrProtected
		}
	}
	return addr, nil
}

func sessionPeers() map[netip.Addr]bool {
	peers := make(map[netip.Addr]bool)
	for _, name := range []string{"SSH_CONNECTION", "SSH_CLIENT"} {
		fields := strings.Fields(os.Getenv(name))
		if len(fields) != 0 {
			if peer, err := ParseIP(fields[0]); err == nil {
				peers[peer] = true
			}
		}
	}
	return peers
}

func SSHPeers(ctx context.Context) (map[netip.Addr]bool, error) {
	peers := sessionPeers()
	if runtime.GOOS != "linux" {
		return nil, errors.New("live firewall operations require Linux")
	}
	if os.Geteuid() != 0 {
		return nil, errors.New("root is required to verify active SSH peers")
	}
	// A record with hidden process ownership might still be SSH. Preserve it.
	out, err := systemRunner(ctx, "ss", "-Htnp", "state", "established")
	if err == nil {
		for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
			fields := strings.Fields(line)
			if len(fields) == 0 {
				continue
			}
			if len(fields) < 4 {
				err = errors.New("unrecognized ss output")
				break
			}
			local, peer := fields[2], fields[3]
			if fields[0] == "ESTAB" && len(fields) >= 5 {
				local, peer = fields[3], fields[4]
			}
			_, port, localErr := net.SplitHostPort(local)
			host, _, peerErr := net.SplitHostPort(peer)
			if localErr != nil || peerErr != nil {
				err = errors.New("unrecognized ss endpoint")
				break
			}
			host, _, _ = strings.Cut(host, "%")
			addr, parseErr := ParseIP(host)
			if parseErr != nil {
				err = parseErr
				break
			}
			if port == "22" || strings.Contains(line, "\"sshd") || !strings.Contains(line, "users:(") {
				peers[addr] = true
			}
		}
		if err == nil {
			return peers, nil
		}
	}
	// The kernel tables do not identify processes. Conservatively exempt every
	// established TCP peer, including SSH servers on custom ports.
	for _, path := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		f, openErr := os.Open(path)
		if path == "/proc/net/tcp6" && errors.Is(openErr, os.ErrNotExist) {
			continue
		}
		if openErr != nil {
			return nil, openErr
		}
		err := readProcPeers(f, peers)
		f.Close()
		if err != nil {
			return nil, err
		}
	}
	return peers, nil
}

func readProcPeers(source io.Reader, peers map[netip.Addr]bool) error {
	scanner := bufio.NewScanner(source)
	if !scanner.Scan() {
		return errors.Join(scanner.Err(), errors.New("missing proc TCP header"))
	}
	count := 0
	for scanner.Scan() {
		count++
		if count > 100000 {
			return errors.New("TCP connection table exceeds inspection limit")
		}
		fields := strings.Fields(scanner.Text())
		if len(fields) < 4 {
			return errors.New("invalid proc TCP row")
		}
		if fields[3] != "01" {
			continue
		}
		host, _, _ := strings.Cut(fields[2], ":")
		bytes, err := hex.DecodeString(host)
		if err != nil || (len(bytes) != 4 && len(bytes) != 16) {
			return errors.New("invalid proc TCP address")
		}
		// Supported Linux amd64/arm64 targets expose native little-endian
		// 32-bit words in these proc tables.
		for i := 0; i < len(bytes); i += 4 {
			bytes[i], bytes[i+1], bytes[i+2], bytes[i+3] = bytes[i+3], bytes[i+2], bytes[i+1], bytes[i]
		}
		address, _ := netip.AddrFromSlice(bytes)
		peers[address.Unmap()] = true
	}
	return scanner.Err()
}

// lookupHost is swapped in tests. Production resolves through the system resolver.
var lookupHost = func(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// interfaceAddrs is swapped in tests. Production reads the kernel interface list.
var interfaceAddrs = func() ([]net.Addr, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []net.Addr
	for _, iface := range ifaces {
		list, err := iface.Addrs()
		if err != nil {
			return nil, fmt.Errorf("list addresses of %s: %w", iface.Name, err)
		}
		out = append(out, list...)
	}
	return out, nil
}

// SelfAddrs reports every address this node must never ban: the global unicast
// addresses configured on its own interfaces plus the resolved addresses of the
// Hub hosts it talks to or advertises. A cloud node usually reaches the
// internet through NAT, so its public address is absent from the interface
// list; resolving the Hub hosts covers the node whose Hub address is its own.
// Addresses already covered by staticProtected are left out.
func SelfAddrs(ctx context.Context, hosts []string) (map[netip.Addr]bool, error) {
	list, err := interfaceAddrs()
	if err != nil {
		return nil, fmt.Errorf("list interface addresses: %w", err)
	}
	self := make(map[netip.Addr]bool)
	for _, raw := range list {
		var ip net.IP
		switch value := raw.(type) {
		case *net.IPNet:
			ip = value.IP
		case *net.IPAddr:
			ip = value.IP
		default:
			continue
		}
		addr, ok := netip.AddrFromSlice(ip)
		if !ok {
			continue
		}
		addr = addr.Unmap()
		if addr.Zone() != "" || staticProtected(addr) {
			continue
		}
		self[addr] = true
	}
	for _, raw := range hosts {
		host := strings.TrimSpace(raw)
		if host == "" {
			continue
		}
		if addr, err := ParseIP(host); err == nil {
			if !staticProtected(addr) {
				self[addr] = true
			}
			continue
		}
		resolved, err := lookupHost(ctx, host)
		if err != nil {
			return nil, fmt.Errorf("resolve protected host %s: %w", host, err)
		}
		for _, addr := range resolved {
			addr = addr.Unmap()
			if addr.Zone() == "" && !staticProtected(addr) {
				self[addr] = true
			}
		}
	}
	return self, nil
}

// selfCacheTTL bounds how often a ban sweep re-reads interfaces and DNS.
const selfCacheTTL = 5 * time.Minute

// SelfResolver caches SelfAddrs so a sweep over many active bans does not
// resolve DNS per candidate. A failure is cached for the same window: until
// the node can prove which addresses are its own, every ban is refused.
func SelfResolver(hosts []string) func(context.Context) (map[netip.Addr]bool, error) {
	var (
		mu     sync.Mutex
		cached map[netip.Addr]bool
		err    error
		at     time.Time
	)
	return func(ctx context.Context) (map[netip.Addr]bool, error) {
		mu.Lock()
		defer mu.Unlock()
		if !at.IsZero() && time.Since(at) < selfCacheTTL {
			return cached, err
		}
		cached, err = SelfAddrs(ctx, hosts)
		at = time.Now()
		return cached, err
	}
}
