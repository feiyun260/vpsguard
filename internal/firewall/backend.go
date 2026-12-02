package firewall

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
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
		return b.iptables(ctx, ip, add, before)
	default:
		return errors.New("invalid firewall backend")
	}
}

func (b backend) ufw(ctx context.Context, ip netip.Addr, add bool, before func() error) error {
	out, err := b.run(ctx, "ufw", "status", "numbered")
	if err != nil || !strings.Contains(out, "Status: active") {
		return errors.Join(err, errors.New("cannot inspect active UFW rules"))
	}
	owned, conflict := false, false
	for _, line := range strings.Split(out, "\n") {
		_, rule, bracket := strings.Cut(line, "]")
		body, comment, _ := strings.Cut(rule, "#")
		fields := strings.Fields(body)
		if !bracket || len(fields) != 4 || fields[0] != "Anywhere" || fields[1] != "DENY" || fields[2] != "IN" {
			// UFW prints the IPv6 destination as "Anywhere (v6)".
			if !bracket || len(fields) != 5 || fields[0] != "Anywhere" || fields[1] != "(v6)" || fields[2] != "DENY" || fields[3] != "IN" {
				continue
			}
		}
		raw := fields[len(fields)-1]
		found, err := ParseIP(raw)
		if err != nil {
			if prefix, err := netip.ParsePrefix(raw); err == nil && prefix.Bits() == prefix.Addr().BitLen() {
				found = prefix.Addr().Unmap()
			}
		}
		if found != ip {
			continue
		}
		if strings.TrimSpace(comment) == tag && !owned {
			owned = true
		} else {
			conflict = true
		}
	}
	if conflict {
		return errors.New("duplicate or unowned equivalent UFW rule")
	}
	switch {
	case add && !owned:
		if err := before(); err != nil {
			return err
		}
		_, err = b.run(ctx, "ufw", "insert", "1", "deny", "from", ip.String(), "comment", tag)
	case !add && owned:
		_, err = b.run(ctx, "ufw", "--force", "delete", "deny", "from", ip.String(), "comment", tag)
	}
	return err
}

func (b backend) firewalld(ctx context.Context, ip netip.Addr, add bool, before func() error) error {
	family := "ipv6"
	if ip.Is4() {
		family = "ipv4"
	}
	// The logging prefix provides ownership in the rich-rule syntax.
	rule := fmt.Sprintf(`rule family="%s" priority="-100" source address="%s" log prefix="VPSGUARD" limit value="1/m" drop`, family, ip)
	out, err := b.run(ctx, "firewall-cmd", "--query-rich-rule", rule)
	present := err == nil && strings.TrimSpace(out) == "yes"
	if !present && (strings.TrimSpace(out) != "no" || !exitOne(err)) {
		return errors.Join(err, errors.New("cannot inspect firewalld rule"))
	}
	if present == add {
		return nil
	}
	action := "--remove-rich-rule"
	if add {
		if err := before(); err != nil {
			return err
		}
		action = "--add-rich-rule"
	}
	_, err = b.run(ctx, "firewall-cmd", action, rule)
	return err
}

func (b backend) iptables(ctx context.Context, ip netip.Addr, add bool, before func() error) error {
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
	chain, hook := false, false
	for _, line := range strings.Split(out, "\n") {
		switch {
		case line == "-N "+tag:
			chain = true
		case strings.HasPrefix(line, "-A INPUT ") && strings.HasSuffix(line, " -j "+tag):
			if line != "-A INPUT "+owner+" -j "+tag {
				return errors.New("iptables INPUT has an unowned VPSGUARD jump")
			}
			hook = true
		case strings.HasPrefix(line, "-A "+tag+" ") && !strings.Contains(line, " "+owner+" -j DROP"):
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
	rule := []string{tag, "-s", ip.String(), "-m", "comment", "--comment", tag, "-j", "DROP"}
	_, err = run(append([]string{"-C"}, rule...)...)
	if err != nil && !exitOne(err) {
		return err
	}
	present := err == nil
	if add {
		if !hook {
			if _, err := run("-I", "INPUT", "1", "-m", "comment", "--comment", tag, "-j", tag); err != nil {
				return err
			}
		}
		if !present {
			if err := before(); err != nil {
				return err
			}
			_, err = run(append([]string{"-A"}, rule...)...)
			return err
		}
	} else if present {
		_, err = run(append([]string{"-D"}, rule...)...)
		return err
	}
	return nil
}

func exitOne(err error) bool {
	return errors.Is(err, commandStatus(1))
}
