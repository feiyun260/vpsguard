package firewall

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"
)

const tag = "VPSGUARD"

type Firewall interface {
	Name() string
	ban(context.Context, netip.Addr, func() error) error
	unban(context.Context, netip.Addr) error
}

type runner func(context.Context, string, ...string) (string, error)

type backend struct {
	name      string
	run       runner
	exactOnly bool
	// checkSrc, when set, reports whether a chain rule source is protected
	// (allowlist, self address or active SSH peer). It is consulted before the
	// shared VPSGUARD jump is moved or inserted, so activating a previously
	// bypassed chain DROP can never lock out a management source.
	checkSrc func(context.Context, netip.Addr) error
}

func (b backend) Name() string { return b.name }

func systemRunner(ctx context.Context, bin string, args ...string) (string, error) {
	timeout, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(timeout, bin, args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	var output cappedOutput
	cmd.Stdout, cmd.Stderr = &output, &output
	err := cmd.Run()
	if output.overflow {
		return "", errors.New("command output exceeds limit")
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		err = commandStatus(exit.ExitCode())
	}
	return output.String(), err
}

type commandStatus int

func (status commandStatus) Error() string {
	return fmt.Sprintf("command exited with status %d", status)
}

type cappedOutput struct {
	bytes.Buffer
	overflow bool
}

func (c *cappedOutput) Write(data []byte) (int, error) {
	if c.Len()+len(data) > 2<<20 {
		c.overflow = true
		return 0, errors.New("command output exceeds limit")
	}
	return c.Buffer.Write(data)
}

func Select(ctx context.Context, name string) (Firewall, error) {
	if name == "noop" {
		return backend{name: "noop"}, nil
	}
	for _, candidate := range []string{"ufw", "firewalld", "iptables"} {
		if name != "auto" && candidate != name {
			continue
		}
		b := backend{name: candidate, run: systemRunner}
		bin, args := candidate, []string{"status", "numbered"}
		switch candidate {
		case "firewalld":
			bin, args = "firewall-cmd", []string{"--state"}
		case "iptables":
			args = []string{"-w", "2", "-S", "INPUT"}
		}
		out, err := b.run(ctx, bin, args...)
		if err == nil && (candidate != "ufw" || strings.Contains(out, "Status: active")) &&
			(candidate != "firewalld" || strings.TrimSpace(out) == "running") {
			return b, nil
		}
	}
	return nil, fmt.Errorf("no active usable %s firewall backend", name)
}

// recorded uses the backend written in each ban record so a config switch
// does not strand old bans. A stopped/unavailable backend remains retryable.
func recorded(name string) (Firewall, error) {
	switch name {
	case "ufw", "firewalld", "iptables", "noop":
		return backend{name: name, run: systemRunner}, nil
	default:
		return nil, errors.New("invalid recorded firewall backend")
	}
}

func (b backend) ban(ctx context.Context, ip netip.Addr, before func() error) error {
	if !ip.IsValid() || staticProtected(ip) || ip.Zone() != "" {
		return ErrProtected
	}
	return b.change(ctx, ip, true, before)
}

func (b backend) unban(ctx context.Context, ip netip.Addr) error {
	if !ip.IsValid() || ip.Zone() != "" {
		return errors.New("invalid recorded IP")
	}
	return b.change(ctx, ip, false, nil)
}

func (b backend) change(ctx context.Context, ip netip.Addr, add bool, before func() error) error {
	switch b.name {
	case "noop":
		return nil
	case "ufw":
		return b.ufw(ctx, ip, add, before)
	case "firewalld":
		return b.firewalld(ctx, ip, add, before)
	case "iptables":
		return b.iptables(ctx, ip, add, before)
	default:
		return errors.New("invalid firewall backend")
	}
}

// ufwRule reports whether a numbered UFW status line is one of the rules this
// package recognizes: the deny or the historical TCP/22 allow (removal only).
func ufwRule(fields []string, comment string, ip netip.Addr) (kind string, owned, match bool) {
	if len(fields) == 5 && fields[1] == "(v6)" {
		fields = []string{fields[0], fields[2], fields[3], fields[4]}
	}
	if len(fields) != 4 || fields[2] != "IN" {
		return "", false, false
	}
	action := fields[1]
	source := fields[len(fields)-1]
	found, err := ParseIP(source)
	if err != nil {
		prefix, perr := netip.ParsePrefix(source)
		if perr != nil || prefix.Bits() != prefix.Addr().BitLen() {
			return "", false, false
		}
		found = prefix.Addr().Unmap()
	}
	if ip.IsValid() && found != ip {
		return "", false, false
	}
	switch {
	case action == "DENY" && fields[0] == "Anywhere":
		return "deny", strings.TrimSpace(comment) == tag, true
	case action == "ALLOW" && fields[0] == "22/tcp":
		return "ssh", strings.TrimSpace(comment) == tag, true
	}
	return "", false, false
}

func (b backend) ufwRules(ctx context.Context, ip netip.Addr, strict bool) (deny, ssh bool, err error) {
	out, err := b.run(ctx, "ufw", "status", "numbered")
	if err != nil || !strings.Contains(out, "Status: active") {
		return false, false, errors.Join(err, errors.New("cannot inspect active UFW rules"))
	}
	for _, line := range strings.Split(out, "\n") {
		_, rule, bracket := strings.Cut(line, "]")
		if !bracket {
			continue
		}
		body, comment, _ := strings.Cut(rule, "#")
		kind, owned, match := ufwRule(strings.Fields(body), comment, ip)
		if !match {
			continue
		}
		switch {
		case kind == "deny" && owned && !deny:
			deny = true
		case kind == "ssh" && owned && !ssh:
			ssh = true
		case !strict && !owned && kind == "ssh":
			log.Print("skipping unowned equivalent UFW rule")
		default:
			return false, false, errors.New("duplicate or unowned equivalent UFW rule")
		}
	}
	return deny, ssh, nil
}

func (b backend) sweepUFW(ctx context.Context) error {
	list := func() ([]int, error) {
		out, err := b.run(ctx, "ufw", "status", "numbered")
		if err != nil || !strings.Contains(out, "Status: active") {
			return nil, errors.Join(err, errors.New("cannot inspect active UFW rules"))
		}
		var positions []int
		for _, line := range strings.Split(out, "\n") {
			n, rule, ok := strings.Cut(strings.TrimSpace(line), "]")
			if !ok || !strings.HasPrefix(n, "[") {
				continue
			}
			body, comment, _ := strings.Cut(rule, "#")
			kind, owned, _ := ufwRule(strings.Fields(body), comment, netip.Addr{})
			if kind != "ssh" || !owned {
				continue
			}
			pos, err := strconv.Atoi(strings.TrimSpace(n[1:]))
			if err != nil || pos <= 0 {
				return nil, errors.New("invalid UFW rule number")
			}
			positions = append(positions, pos)
		}
		return positions, nil
	}
	positions, err := list()
	if err != nil || len(positions) == 0 {
		return err
	}
	slices.Sort(positions)
	var result error
	for i := len(positions) - 1; i >= 0; i-- {
		if _, err := b.run(ctx, "ufw", "--force", "delete", strconv.Itoa(positions[i])); err != nil {
			return fmt.Errorf("remove legacy UFW TCP/22 allow: %w", err)
		}
	}
	remaining, err := list()
	if len(remaining) > 0 {
		result = errors.New("legacy UFW TCP/22 allow removal not verified")
	}
	return errors.Join(err, result)
}

func (b backend) ufw(ctx context.Context, ip netip.Addr, add bool, before func() error) error {
	var legacyErr error
	if !b.exactOnly {
		legacyErr = b.sweepUFW(ctx)
	}
	if legacyErr != nil && add {
		return legacyErr
	}
	deny, _, err := b.ufwRules(ctx, ip, add)
	if err != nil {
		return errors.Join(legacyErr, err)
	}
	if !add && deny {
		_, err := b.run(ctx, "ufw", "--force", "delete", "deny", "from", ip.String(), "comment", tag)
		if err == nil {
			var present bool
			present, _, err = b.ufwRules(ctx, ip, false)
			if present {
				err = errors.New("UFW deny removal not verified")
			}
		}
		return errors.Join(legacyErr, err)
	}
	if add && !deny {
		if err := before(); err != nil {
			return err
		}
		_, err := b.run(ctx, "ufw", "insert", "1", "deny", "from", ip.String(), "comment", tag)
		return err
	}
	return legacyErr
}

// ownedChainRule reports whether a VPSGUARD chain rule is one this package
// writes. iptables normalises argument order and inserts implicit matches, so
// the check looks at the ownership comment, the target and the SSH port rather
// than at one literal rendering.
func ownedChainRule(line string) bool {
	fields := strings.Fields(line)
	if len(fields) < 4 || fields[0] != "-A" || fields[1] != tag || fields[2] != "-s" {
		return false
	}
	if _, err := ParseIP(fields[3]); err != nil {
		prefix, err := netip.ParsePrefix(fields[3])
		if err != nil || prefix.Bits() != prefix.Addr().BitLen() {
			return false
		}
	}
	switch strings.Join(fields[4:], " ") {
	case "-m comment --comment VPSGUARD -j DROP",
		"-p tcp --dport 22 -m comment --comment VPSGUARD -j ACCEPT",
		"-p tcp -m tcp --dport 22 -m comment --comment VPSGUARD -j ACCEPT":
		return true
	default:
		return false
	}
}

func (b backend) iptablesRunner(ctx context.Context, bin string) func(...string) (string, error) {
	return func(args ...string) (string, error) {
		return b.run(ctx, bin, append([]string{"-w", "2"}, args...)...)
	}
}

// Sweep only exact historical rules and verify that none remain before moving a hook.
func sweepIPTablesSSH(run func(...string) (string, error), out string) (string, error) {
	var changed bool
	for _, line := range strings.Split(out, "\n") {
		if ownedChainRule(line) && strings.HasSuffix(line, " -j ACCEPT") {
			args := strings.Fields(line)
			args[0] = "-D"
			if _, err := run(args...); err != nil {
				return "", fmt.Errorf("remove legacy iptables TCP/22 ACCEPT: %w", err)
			}
			changed = true
		}
	}
	if !changed {
		return out, nil
	}
	out, err := run("-S")
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(out, "\n") {
		if ownedChainRule(line) && strings.HasSuffix(line, " -j ACCEPT") {
			return "", errors.New("legacy iptables TCP/22 ACCEPT removal not verified")
		}
	}
	return out, nil
}

func (b backend) sweepLegacySSH(ctx context.Context, strictIP netip.Addr) error {
	switch b.name {
	case "ufw":
		return b.sweepUFW(ctx)
	case "iptables":
		var result error
		for _, bin := range []string{"iptables", "ip6tables"} {
			if strictIP.IsValid() && strictIP.Is4() != (bin == "iptables") {
				continue
			}
			run := b.iptablesRunner(ctx, bin)
			out, err := run("-S")
			if err != nil && !strictIP.IsValid() && bin == "ip6tables" && unavailableIPv6Table(out, err) {
				continue
			}
			if err == nil {
				_, err = sweepIPTablesSSH(run, out)
			}
			result = errors.Join(result, err)
		}
		return result
	case "firewalld":
		return b.sweepRichSSH(ctx, strictIP)
	}
	return nil
}

func unavailableIPv6Table(out string, err error) bool {
	if strings.Contains(out, tag) {
		return false
	}
	if errors.Is(err, exec.ErrNotFound) {
		return true
	}
	msg := strings.ToLower(out + "\n" + err.Error())
	if strings.Contains(msg, "permission denied") || strings.Contains(msg, "operation not permitted") {
		return false
	}
	return strings.Contains(msg, "table does not exist") || strings.Contains(msg, "address family not supported")
}

func verifyIPTablesHooks(run func(...string) (string, error), hook int, want string) error {
	listed, err := run("-S", "INPUT")
	if err != nil {
		return fmt.Errorf("read iptables INPUT jumps: %w", err)
	}
	var input []string
	for _, line := range strings.Split(listed, "\n") {
		if strings.HasPrefix(line, "-A INPUT ") {
			input = append(input, line)
		}
	}
	if len(input) <= hook || input[0] != want || input[hook] != want {
		return errors.New("iptables INPUT jump positions changed; refusing positional delete")
	}
	return nil
}

// chainDropSources lists the source addresses of owned DROP rules already in
// the VPSGUARD chain. Moving the shared jump to the front activates every one
// of them, so each must be checked against protected sources first. Both bare
// IPs and /32 (IPv4) /128 (IPv6) prefixes are parsed; iptables normalises
// single-host masks into prefix form in saved output.
func chainDropSources(out string) []netip.Addr {
	var sources []netip.Addr
	for _, line := range strings.Split(out, "\n") {
		if !strings.HasPrefix(line, "-A "+tag+" ") || !strings.HasSuffix(line, " -j DROP") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 4 && fields[2] == "-s" {
			if ip, err := ParseIP(fields[3]); err == nil {
				sources = append(sources, ip)
			} else if prefix, err := netip.ParsePrefix(fields[3]); err == nil && prefix.Bits() == prefix.Addr().BitLen() {
				sources = append(sources, prefix.Addr().Unmap())
			}
		}
	}
	return sources
}

func (b backend) iptables(ctx context.Context, ip netip.Addr, add bool, before func() error) error {
	bin := "ip6tables"
	if ip.Is4() {
		bin = "iptables"
	}
	run := b.iptablesRunner(ctx, bin)
	const owner = "-m comment --comment VPSGUARD"
	out, err := run("-S")
	if err != nil {
		return err
	}
	var legacyErr error
	if !b.exactOnly {
		out, legacyErr = sweepIPTablesSSH(run, out)
	}
	if add && legacyErr != nil {
		return legacyErr
	}
	if legacyErr != nil {
		// The drop is an exact match; unrelated rules cannot prevent unban.
		return errors.Join(legacyErr, removeIPTablesDrop(run, ip))
	}
	chain, priorAccept := false, false
	hook, inputPosition := 0, 0
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "-A INPUT ") {
			inputPosition++
		}
		switch {
		case line == "-N "+tag:
			chain = true
		case strings.HasPrefix(line, "-A INPUT ") && strings.HasSuffix(line, " -j "+tag):
			if !add {
				continue
			}
			if line != "-A INPUT "+owner+" -j "+tag {
				return errors.New("iptables INPUT has an unowned VPSGUARD jump")
			}
			if hook != 0 {
				return errors.New("iptables INPUT has duplicate VPSGUARD jumps")
			}
			hook = inputPosition
		case hook == 0 && strings.HasPrefix(line, "-A INPUT ") && strings.Contains(line+" ", " -j ACCEPT "):
			priorAccept = true
		case strings.HasPrefix(line, "-A "+tag+" ") && (!ownedChainRule(line) || strings.HasSuffix(line, " -j ACCEPT")):
			if add {
				return errors.New("iptables VPSGUARD chain contains an unowned rule")
			}
			log.Print("skipping unowned rule in iptables VPSGUARD chain during unban")
		}
	}
	if !chain {
		if !add {
			return nil
		}
		if _, err := run("-N", tag); err != nil {
			return err
		}
	}
	if !add {
		return removeIPTablesDrop(run, ip)
	}
	drop := iptablesDrop(ip)
	dropPresent, err := iptablesPresent(run, drop)
	if err != nil {
		return err
	}
	if hook == 0 || priorAccept {
		// Moving or inserting the shared VPSGUARD jump at position 1 activates
		// every DROP already present in the chain, including rules that were
		// previously bypassed by an earlier ACCEPT. Refuse if any of them targets
		// a protected source, so a batch rollback can never leave a management
		// address locked out by a stale old rule.
		if b.checkSrc != nil {
			for _, src := range chainDropSources(out) {
				if err := b.checkSrc(ctx, src); err != nil {
					if errors.Is(err, ErrProtected) {
						return errors.New("refusing to move VPSGUARD jump: chain contains a protected source DROP")
					}
					return fmt.Errorf("cannot verify VPSGUARD chain sources before moving jump: %w", err)
				}
			}
		}
		jump := []string{"-m", "comment", "--comment", tag, "-j", tag}
		if err := before(); err != nil {
			return err
		}
		if _, err := run(append([]string{"-I", "INPUT", "1"}, jump...)...); err != nil {
			return err
		}
		if hook != 0 {
			want := "-A INPUT " + owner + " -j " + tag
			if err := verifyIPTablesHooks(run, hook, want); err != nil {
				return err
			}
			if _, err := run("-D", "INPUT", strconv.Itoa(hook+1)); err != nil {
				// Delete the newly inserted jump only if readback shows both copies.
				rollback, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
				defer cancel()
				retry := b.iptablesRunner(rollback, bin)
				inspectErr := verifyIPTablesHooks(retry, hook, want)
				if inspectErr == nil {
					_, inspectErr = retry("-D", "INPUT", "1")
				}
				return errors.Join(err, inspectErr)
			}
		}
	}
	if !dropPresent {
		if err := before(); err != nil {
			return err
		}
		if _, err := run(append([]string{"-A"}, drop...)...); err != nil {
			return err
		}
	}
	return nil
}

func iptablesDrop(ip netip.Addr) []string {
	return []string{tag, "-s", ip.String(), "-m", "comment", "--comment", tag, "-j", "DROP"}
}

func iptablesPresent(run func(...string) (string, error), rule []string) (bool, error) {
	_, err := run(append([]string{"-C"}, rule...)...)
	if err != nil && !exitOne(err) {
		return false, err
	}
	return err == nil, nil
}

func removeIPTablesDrop(run func(...string) (string, error), ip netip.Addr) error {
	drop := iptablesDrop(ip)
	present, err := iptablesPresent(run, drop)
	if err != nil || !present {
		return err
	}
	if _, err = run(append([]string{"-D"}, drop...)...); err != nil {
		return err
	}
	present, err = iptablesPresent(run, drop)
	if present {
		return errors.New("iptables drop removal not verified")
	}
	return err
}

func exitOne(err error) bool {
	return errors.Is(err, commandStatus(1))
}
