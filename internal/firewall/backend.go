package firewall

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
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
	name string
	run  runner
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
		return b.iptables(ctx, ip, add, false, before)
	default:
		return errors.New("invalid firewall backend")
	}
}

// ufwRule reports whether a numbered UFW status line is one of the rules this
// package owns for ip: the drop rule, or the TCP/22 escape rule that keeps the
// operator from being locked out of the node.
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
	if found != ip {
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

func (b backend) ufwRules(ctx context.Context, ip netip.Addr) (deny, ssh bool, err error) {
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
		default:
			return false, false, errors.New("duplicate or unowned equivalent UFW rule")
		}
	}
	return deny, ssh, nil
}

func (b backend) ufwRemoveLegacySSH(ctx context.Context, ip netip.Addr) error {
	if _, err := b.run(ctx, "ufw", "--force", "delete", "allow", "from", ip.String(), "to", "any", "port", "22", "proto", "tcp", "comment", tag); err != nil {
		return err
	}
	if _, present, err := b.ufwRules(ctx, ip); err != nil || present {
		return errors.Join(err, errors.New("legacy UFW TCP/22 allow removal not verified"))
	}
	return nil
}

func (b backend) ufw(ctx context.Context, ip netip.Addr, add bool, before func() error) error {
	deny, ssh, err := b.ufwRules(ctx, ip)
	if err != nil {
		return err
	}
	if ssh {
		if err := b.ufwRemoveLegacySSH(ctx, ip); err != nil {
			return fmt.Errorf("remove legacy UFW TCP/22 allow: %w", err)
		}
	}
	if !add && deny {
		_, err := b.run(ctx, "ufw", "--force", "delete", "deny", "from", ip.String(), "comment", tag)
		return err
	}
	if add && !deny {
		if err := before(); err != nil {
			return err
		}
		_, err := b.run(ctx, "ufw", "insert", "1", "deny", "from", ip.String(), "comment", tag)
		return err
	}
	return nil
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

func legacyIPTablesSSH(ip netip.Addr) []string {
	return []string{tag, "-s", ip.String(), "-p", "tcp", "--dport", "22", "-m", "comment", "--comment", tag, "-j", "ACCEPT"}
}

// removeLegacySSH only removes the old allow and never changes a drop or jump.
func (b backend) removeLegacySSH(ctx context.Context, ip netip.Addr) error {
	switch b.name {
	case "ufw":
		_, ssh, err := b.ufwRules(ctx, ip)
		if err != nil || !ssh {
			return err
		}
		return b.ufwRemoveLegacySSH(ctx, ip)
	case "iptables":
		return b.iptables(ctx, ip, false, true, nil)
	case "firewalld":
		return b.firewalldRemove(ctx, ip, true)
	}
	return nil
}

func (b backend) iptables(ctx context.Context, ip netip.Addr, add, legacyOnly bool, before func() error) error {
	bin := "ip6tables"
	if ip.Is4() {
		bin = "iptables"
	}
	run := func(args ...string) (string, error) {
		return b.run(ctx, bin, append([]string{"-w", "2"}, args...)...)
	}
	const owner = "-m comment --comment VPSGUARD"
	out, err := run("-S")
	if err != nil {
		return err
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
			if line != "-A INPUT "+owner+" -j "+tag {
				return errors.New("iptables INPUT has an unowned VPSGUARD jump")
			}
			if hook != 0 {
				return errors.New("iptables INPUT has duplicate VPSGUARD jumps")
			}
			hook = inputPosition
		case hook == 0 && strings.HasPrefix(line, "-A INPUT ") && strings.Contains(line+" ", " -j ACCEPT "):
			priorAccept = true
		case strings.HasPrefix(line, "-A "+tag+" ") && !ownedChainRule(line):
			return errors.New("iptables VPSGUARD chain contains an unowned rule")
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
	// Recognize the exact rule emitted by the old implementation for removal only.
	accept := legacyIPTablesSSH(ip)
	drop := []string{tag, "-s", ip.String(), "-m", "comment", "--comment", tag, "-j", "DROP"}
	present := func(rule []string) (bool, error) {
		_, err := run(append([]string{"-C"}, rule...)...)
		if err != nil && !exitOne(err) {
			return false, err
		}
		return err == nil, nil
	}
	acceptPresent, err := present(accept)
	if err != nil {
		return err
	}
	if acceptPresent {
		if _, err := run(append([]string{"-D"}, accept...)...); err != nil {
			return fmt.Errorf("remove legacy iptables TCP/22 ACCEPT: %w", err)
		}
		if stillPresent, err := present(accept); err != nil || stillPresent {
			return errors.Join(err, errors.New("legacy iptables TCP/22 ACCEPT removal not verified"))
		}
	}
	if legacyOnly {
		return nil
	}
	dropPresent, err := present(drop)
	if err != nil {
		return err
	}
	if !add {
		if dropPresent {
			_, err := run(append([]string{"-D"}, drop...)...)
			return err
		}
		return nil
	}
	if hook == 0 || priorAccept {
		jump := []string{"-m", "comment", "--comment", tag, "-j", tag}
		if hook != 0 {
			if err := before(); err != nil {
				return err
			}
			if _, err := run(append([]string{"-D", "INPUT"}, jump...)...); err != nil {
				return err
			}
		}
		if _, err := run(append([]string{"-I", "INPUT", "1"}, jump...)...); err != nil {
			if hook != 0 {
				_, restoreErr := run(append([]string{"-I", "INPUT", strconv.Itoa(hook)}, jump...)...)
				return errors.Join(err, restoreErr)
			}
			return err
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

func exitOne(err error) bool {
	return errors.Is(err, commandStatus(1))
}
