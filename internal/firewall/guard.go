package firewall

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"vpsguard/internal/config"
	"vpsguard/internal/model"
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

func staticProtected(ip netip.Addr) bool {
	return model.IsProtectedIP(ip)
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
	// A record with hidden process ownership might still be SSH (e.g. a
	// surviving session after listener exit or port rebind). Preserve it.
	out, err := systemRunner(ctx, "ss", "-Htnp", "state", "established")
	if err == nil {
		parsed, parseErr := parseSSHPeersFromSS(out, readProcCmdline)
		if parseErr == nil {
			for addr := range parsed {
				peers[addr] = true
			}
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

type ssUserEntry struct {
	Name string
	PID  int
}

func extractSSPort(endpoint string) (string, error) {
	if _, port, err := net.SplitHostPort(endpoint); err == nil {
		if isValidPort(port) {
			return port, nil
		}
		return "", errors.New("unrecognized ss port")
	}
	idx := strings.LastIndexByte(endpoint, ':')
	if idx <= 0 || idx == len(endpoint)-1 {
		return "", errors.New("unrecognized ss endpoint")
	}
	port := endpoint[idx+1:]
	if !isValidPort(port) {
		return "", errors.New("unrecognized ss port")
	}
	return port, nil
}

func isValidPort(port string) bool {
	if port == "" || len(port) > 5 {
		return false
	}
	n, err := strconv.Atoi(port)
	return err == nil && n >= 1 && n <= 65535
}

func extractSSHost(endpoint string) (string, error) {
	if host, _, err := net.SplitHostPort(endpoint); err == nil {
		host, _, _ = strings.Cut(host, "%")
		return host, nil
	}
	idx := strings.LastIndexByte(endpoint, ':')
	if idx <= 0 || idx == len(endpoint)-1 || !isValidPort(endpoint[idx+1:]) {
		return "", errors.New("unrecognized ss endpoint")
	}
	host := endpoint[:idx]
	host, _, _ = strings.Cut(host, "%")
	host = strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
	if host == "" {
		return "", errors.New("unrecognized ss host")
	}
	return host, nil
}

func isOpenSSHProcName(name string) bool {
	return name == "sshd" || name == "sshd-session" || name == "sshd-auth"
}

// isAnySSHProcName matches every process name protected as SSH (strictly
// preserving baseline "sshd" prefix protection plus dropbear), while pre-auth
// exemption remains restricted to exact OpenSSH binaries via isOpenSSHProcName.
func isAnySSHProcName(name string) bool {
	return strings.HasPrefix(name, "sshd") || name == "dropbear"
}

// parseSSUserEntries strictly parses `users:(("proc",pid=N,fd=M),...)`.
// It returns ok=false whenever `users:(` is malformed, empty, or ANY entry lacks
// a valid process name or positive PID so callers fail closed.
func parseSSUserEntries(line string) ([]ssUserEntry, bool) {
	idx := strings.Index(line, "users:(")
	if idx < 0 {
		return nil, false
	}
	rest := line[idx+len("users:("):]
	depth := 1
	end := -1
	inQuote := false
	for i := 0; i < len(rest); i++ {
		c := rest[i]
		if c == '"' {
			inQuote = !inQuote
			continue
		}
		if inQuote {
			continue
		}
		if c == '(' {
			depth++
		} else if c == ')' {
			depth--
			if depth == 0 {
				end = i
				break
			}
		}
	}
	if end <= 0 || inQuote {
		return nil, false
	}
	inner := strings.TrimSpace(rest[:end])
	if inner == "" {
		return nil, false
	}
	var entries []ssUserEntry
	i := 0
	for i < len(inner) {
		for i < len(inner) && (inner[i] == ',' || inner[i] == ' ' || inner[i] == '\t') {
			i++
		}
		if i >= len(inner) {
			break
		}
		if inner[i] != '(' {
			return nil, false
		}
		j := i + 1
		q := false
		for j < len(inner) {
			if inner[j] == '"' {
				q = !q
			} else if !q && inner[j] == ')' {
				break
			}
			j++
		}
		if j >= len(inner) || q {
			return nil, false
		}
		tuple := strings.TrimSpace(inner[i+1 : j])
		entry, ok := parseSingleSSUserTuple(tuple)
		if !ok {
			return nil, false
		}
		entries = append(entries, entry)
		i = j + 1
	}
	if len(entries) == 0 {
		return nil, false
	}
	return entries, true
}

func isASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func parseSingleSSUserTuple(tuple string) (ssUserEntry, bool) {
	if !strings.HasPrefix(tuple, "\"") {
		return ssUserEntry{}, false
	}
	closeQ := strings.IndexByte(tuple[1:], '"')
	if closeQ <= 0 {
		return ssUserEntry{}, false
	}
	name := tuple[1 : 1+closeQ]
	rest := tuple[2+closeQ:]
	if rest == "" || rest[0] != ',' {
		return ssUserEntry{}, false
	}
	fields := strings.Split(rest[1:], ",")
	pid := 0
	sawFD := false
	for _, rawField := range fields {
		field := strings.TrimSpace(rawField)
		k, v, hasEq := strings.Cut(field, "=")
		if !hasEq || k == "" || !isASCIIDigits(v) {
			return ssUserEntry{}, false
		}
		switch k {
		case "pid":
			if pid != 0 {
				// Reject duplicate/conflicting pid= fields.
				return ssUserEntry{}, false
			}
			n, err := strconv.Atoi(v)
			if err != nil || n <= 0 {
				return ssUserEntry{}, false
			}
			pid = n
		case "fd":
			if sawFD {
				// Reject duplicate fd= fields.
				return ssUserEntry{}, false
			}
			sawFD = true
		default:
			return ssUserEntry{}, false
		}
	}
	if pid <= 0 || !sawFD {
		return ssUserEntry{}, false
	}
	return ssUserEntry{Name: name, PID: pid}, true
}

// parseSSHPeersFromSS parses `ss -Htnp state established` output and returns
// peer IPs that must be protected from banning.
//
// Fail-closed protection rules:
//   - Any socket missing `users:(` or carrying malformed/incomplete user tuples
//     (missing/duplicate pid= or fd=, or unexpected fields) is ALWAYS protected.
//   - Any socket on port 22 or owned by an SSH daemon (sshd/sshd-session/
//     sshd-auth/dropbear) is protected UNLESS every owning process is verified
//     as an exact OpenSSH binary whose /proc/<pid>/cmdline is conclusively
//     pre-auth ([accepted] / [net], optionally paired with [priv]).
//   - Established sockets on non-22 ports with strictly valid non-SSH process
//     tuples retain the existing non-SSH behavior; topologies that tunnel SSH
//     through a TCP reverse proxy (e.g. nginx/haproxy/envoy) must explicitly
//     exempt operator source IPs via firewall.allow_ips.
func parseSSHPeersFromSS(out string, readCmdline func(int) (string, error)) (map[netip.Addr]bool, error) {
	peers := make(map[netip.Addr]bool)
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if len(fields) < 4 {
			return nil, errors.New("unrecognized ss output")
		}
		local, peer := fields[2], fields[3]
		if fields[0] == "ESTAB" && len(fields) >= 5 {
			local, peer = fields[3], fields[4]
		}
		port, localErr := extractSSPort(local)
		host, peerErr := extractSSHost(peer)
		if localErr != nil || peerErr != nil {
			return nil, errors.New("unrecognized ss endpoint")
		}
		addr, parseErr := ParseIP(host)
		if parseErr != nil {
			return nil, parseErr
		}
		entries, ok := parseSSUserEntries(line)
		if !ok {
			// Missing, malformed, or partial users:( tuple -> fail closed.
			peers[addr] = true
			continue
		}
		hasSSHProc := false
		for _, e := range entries {
			if isAnySSHProcName(e.Name) {
				hasSSHProc = true
				break
			}
		}
		if port != "22" && !hasSSHProc {
			continue
		}
		if isConfirmedOpenSSHPreauth(entries, readCmdline) {
			continue
		}
		peers[addr] = true
	}
	return peers, nil
}

// isConfirmedOpenSSHPreauth returns true ONLY when every parsed user entry
// belongs to OpenSSH, every PID's /proc/<pid>/cmdline is readable, every PID
// is preauth ([accepted]/[net]) or [priv], and at least one PID is explicitly
// preauth. Any authenticated session, standalone [priv], non-OpenSSH daemon
// (e.g. Dropbear), username containing '@', or read error returns false
// (fail-closed -> protect the peer).
func isConfirmedOpenSSHPreauth(entries []ssUserEntry, readCmdline func(int) (string, error)) bool {
	if readCmdline == nil || len(entries) == 0 {
		return false
	}
	sawPreauth := false
	seenPID := make(map[int]bool, len(entries))
	for _, entry := range entries {
		if !isOpenSSHProcName(entry.Name) || entry.PID <= 0 {
			return false
		}
		if seenPID[entry.PID] {
			continue
		}
		seenPID[entry.PID] = true
		cmdline, err := readCmdline(entry.PID)
		if err != nil {
			return false
		}
		switch classifyOpenSSHCmdline(cmdline) {
		case "preauth":
			sawPreauth = true
		case "priv":
			// A [priv] monitor also stays alive after authentication alongside
			// user@pts/N or user@notty; only treat it as preauth when paired with
			// an explicit [net]/[accepted] holder on the same socket.
		default:
			return false
		}
	}
	return sawPreauth
}

func classifyOpenSSHCmdline(cmdline string) string {
	s := strings.TrimSpace(cmdline)
	var title string
	switch {
	case strings.HasPrefix(s, "sshd: "):
		title = strings.TrimSpace(strings.TrimPrefix(s, "sshd: "))
	case strings.HasPrefix(s, "sshd-session: "):
		title = strings.TrimSpace(strings.TrimPrefix(s, "sshd-session: "))
	case strings.HasPrefix(s, "sshd-auth: "):
		title = strings.TrimSpace(strings.TrimPrefix(s, "sshd-auth: "))
	default:
		return "other"
	}
	if title == "" || strings.Contains(title, "@") {
		return "other"
	}
	if title == "[accepted]" || strings.HasSuffix(title, " [net]") {
		return "preauth"
	}
	if strings.HasSuffix(title, " [priv]") {
		return "priv"
	}
	return "other"
}

func readProcCmdline(pid int) (string, error) {
	f, err := os.Open(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil {
		return "", err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 4096))
	if err != nil {
		return "", err
	}
	raw = bytes.TrimRight(raw, "\x00")
	if len(raw) == 0 {
		return "", errors.New("empty cmdline")
	}
	for i, b := range raw {
		if b == 0 {
			raw[i] = ' '
		}
	}
	return strings.TrimSpace(string(raw)), nil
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
