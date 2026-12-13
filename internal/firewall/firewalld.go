package firewall

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"time"
)

func richRule(ip netip.Addr) string {
	family := "ipv6"
	if ip.Is4() {
		family = "ipv4"
	}
	// Rich language binds limit to log here. The trailing drop is unconditional.
	return fmt.Sprintf(`rule priority="-100" family="%s" source address="%s" log prefix="VPSGUARD" limit value="1/m" drop`, family, ip)
}

// legacyRichSSH is the exact historical allow, scoped to a tracked source and zone.
func legacyRichSSH(ip netip.Addr) string {
	family := "ipv6"
	if ip.Is4() {
		family = "ipv4"
	}
	return fmt.Sprintf(`rule priority="-101" family="%s" source address="%s" port port="22" protocol="tcp" accept`, family, ip)
}

func (b backend) activeZones(ctx context.Context) ([]string, error) {
	out, err := b.run(ctx, "firewall-cmd", "--get-active-zones")
	if err != nil {
		return nil, fmt.Errorf("list active firewalld zones: %w", err)
	}
	var zones []string
	for _, line := range strings.Split(out, "\n") {
		if line == "" || strings.TrimLeft(line, " \t") != line {
			continue
		}
		// Recent firewalld can annotate an unindented zone with "(default)".
		zones = append(zones, strings.Fields(line)[0])
	}
	if len(zones) == 0 {
		zones = []string{""}
	}
	return zones, nil
}

func (b backend) zoneCommand(ctx context.Context, zone string, args ...string) (string, error) {
	if zone != "" {
		args = append([]string{"--zone=" + zone}, args...)
	}
	return b.run(ctx, "firewall-cmd", args...)
}

func (b backend) hasRichRule(ctx context.Context, zone, rule string) (bool, error) {
	out, err := b.zoneCommand(ctx, zone, "--query-rich-rule", rule)
	switch {
	case err == nil && strings.TrimSpace(out) == "yes":
		return true, nil
	case exitOne(err) && strings.TrimSpace(out) == "no":
		return false, nil
	default:
		return false, fmt.Errorf("query firewalld rule in zone %q: %w", zone, errors.Join(err, errors.New("unexpected response")))
	}
}

func (b backend) firewalld(ctx context.Context, ip netip.Addr, add bool, before func() error) error {
	if !add {
		return b.firewalldRemove(ctx, ip)
	}
	if err := b.sweepRichSSH(ctx, ip); err != nil {
		return err
	}
	zones, err := b.activeZones(ctx)
	if err != nil {
		return err
	}
	return b.addRichRules(ctx, zones, []string{richRule(ip)}, before)
}

var richSourceAddress = regexp.MustCompile(`(?:^| )source address="([^"]+)"(?: |$)`)
var loggedNonLegacyRichSSH sync.Map // 键为 zone 与完整规则，仅在进程内去重。

func (b backend) configuredZones(ctx context.Context) ([]string, error) {
	zones, err := b.activeZones(ctx)
	if err != nil {
		return nil, err
	}
	// A zone can become inactive after the ban was applied. Clean up owned
	// rules there as well so bringing the interface back cannot revive a ban.
	out, err := b.run(ctx, "firewall-cmd", "--get-zones")
	if err != nil {
		return nil, fmt.Errorf("list firewalld zones for removal: %w", err)
	}
	if configured := strings.Fields(out); len(configured) != 0 {
		zones = configured
	}
	return zones, nil
}

func (b backend) sweepRichSSH(ctx context.Context, strictIP netip.Addr) error {
	zones, err := b.configuredZones(ctx)
	if err != nil {
		return err
	}
	var result error
	for _, zone := range zones {
		out, err := b.zoneCommand(ctx, zone, "--list-rich-rules")
		if err != nil {
			result = errors.Join(result, err)
			continue
		}
		for _, line := range strings.Split(out, "\n") {
			line = strings.TrimSpace(line)
			if !strings.Contains(line, `port port="22" protocol="tcp"`) || !strings.Contains(" "+line+" ", " accept ") {
				continue
			}
			m := richSourceAddress.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			addr, err := netip.ParseAddr(m[1])
			if err == nil && line == legacyRichSSH(addr) {
				if _, err := b.zoneCommand(ctx, zone, "--remove-rich-rule", line); err != nil {
					result = errors.Join(result, fmt.Errorf("remove legacy firewalld TCP/22 accept in zone %q: %w", zone, err))
					continue
				}
				if present, err := b.hasRichRule(ctx, zone, line); err != nil || present {
					result = errors.Join(result, err, fmt.Errorf("legacy firewalld TCP/22 accept removal not verified in zone %q", zone))
					continue
				}
				log.Printf("removed legacy VPSGuard TCP/22 accept for %s in firewalld zone %q", addr, zone)
				continue
			}
			if err != nil {
				if prefix, err := netip.ParsePrefix(m[1]); err == nil && prefix.Bits() == prefix.Addr().BitLen() {
					addr = prefix.Addr()
				}
			}
			msg := fmt.Sprintf("skipping non-legacy TCP/22 firewalld accept for %s in zone %q", addr, zone)
			if strictIP.IsValid() && addr.Unmap() == strictIP {
				result = errors.Join(result, errors.New(msg))
			} else if _, logged := loggedNonLegacyRichSSH.LoadOrStore([2]string{zone, line}, struct{}{}); !logged {
				log.Print(msg)
			}
		}
	}
	return result
}

func (b backend) firewalldRemove(ctx context.Context, ip netip.Addr) error {
	var legacyErr error
	if !b.exactOnly {
		legacyErr = b.sweepRichSSH(ctx, netip.Addr{})
	}
	zones, err := b.configuredZones(ctx)
	if err != nil {
		return errors.Join(legacyErr, err)
	}
	result := legacyErr
	for _, zone := range zones {
		rule := richRule(ip)
		present, err := b.hasRichRule(ctx, zone, rule)
		if err == nil && present {
			_, err = b.zoneCommand(ctx, zone, "--remove-rich-rule", rule)
			if err == nil {
				present, err = b.hasRichRule(ctx, zone, rule)
				if present {
					err = errors.New("firewalld drop removal not verified")
				}
			}
		}
		result = errors.Join(result, err)
	}
	return result
}

type appliedRule struct {
	zone string
	rule string
}

func (b backend) addRichRules(ctx context.Context, zones, rules []string, before func() error) error {
	var added []appliedRule
	rollback := func(cause error) error {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		for i := len(added) - 1; i >= 0; i-- {
			entry := added[i]
			present, err := b.hasRichRule(cleanup, entry.zone, entry.rule)
			if err == nil && present {
				_, err = b.zoneCommand(cleanup, entry.zone, "--remove-rich-rule", entry.rule)
			}
			cause = errors.Join(cause, err)
		}
		return cause
	}
	for _, zone := range zones {
		for _, rule := range rules {
			present, err := b.hasRichRule(ctx, zone, rule)
			if err != nil {
				return rollback(err)
			}
			if present {
				continue
			}
			if err := before(); err != nil {
				return rollback(err)
			}
			// Journal the attempt before the call. A timeout may arrive after application.
			added = append(added, appliedRule{zone: zone, rule: rule})
			if _, err := b.zoneCommand(ctx, zone, "--add-rich-rule", rule); err != nil {
				return rollback(err)
			}
			if present, err := b.hasRichRule(ctx, zone, rule); !present || err != nil {
				return rollback(errors.Join(err, fmt.Errorf("firewalld rule missing after adding in zone %q", zone)))
			}
		}
	}
	return nil
}

func (b backend) reconcileRichRules(ctx context.Context, ips []netip.Addr, before func(netip.Addr) error) error {
	zones, err := b.activeZones(ctx)
	if err != nil {
		return err
	}
	var result error
	for _, ip := range ips {
		// addRichRules queries each zone through firewalld's rule parser
		// before adding anything rather than comparing display strings.
		result = errors.Join(result, b.addRichRules(ctx, zones, []string{richRule(ip)}, func() error { return before(ip) }))
	}
	return result
}
