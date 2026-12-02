package firewall

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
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
	zones, err := b.activeZones(ctx)
	if err != nil {
		return err
	}
	rule := richRule(ip)
	if add {
		return b.addRichRule(ctx, zones, rule, before)
	}
	// A zone can become inactive after the ban was applied. Clean up owned
	// rules there as well so bringing the interface back cannot revive a ban.
	out, err := b.run(ctx, "firewall-cmd", "--get-zones")
	if err != nil {
		return fmt.Errorf("list firewalld zones for removal: %w", err)
	}
	if configured := strings.Fields(out); len(configured) != 0 {
		zones = configured
	}
	var result error
	for _, zone := range zones {
		present, err := b.hasRichRule(ctx, zone, rule)
		if err == nil && present {
			_, err = b.zoneCommand(ctx, zone, "--remove-rich-rule", rule)
		}
		result = errors.Join(result, err)
	}
	return result
}

func (b backend) addRichRule(ctx context.Context, zones []string, rule string, before func() error) error {
	var added []string
	rollback := func(cause error) error {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		for _, zone := range added {
			present, err := b.hasRichRule(cleanup, zone, rule)
			if err == nil && present {
				_, err = b.zoneCommand(cleanup, zone, "--remove-rich-rule", rule)
			}
			cause = errors.Join(cause, err)
		}
		return cause
	}
	for _, zone := range zones {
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
		added = append(added, zone)
		if _, err := b.zoneCommand(ctx, zone, "--add-rich-rule", rule); err != nil {
			return rollback(err)
		}
		if present, err := b.hasRichRule(ctx, zone, rule); !present || err != nil {
			return rollback(errors.Join(err, fmt.Errorf("firewalld rule missing after adding in zone %q", zone)))
		}
	}
	return nil
}

func (b backend) reconcileRichRules(ctx context.Context, ips []netip.Addr, before func(netip.Addr) error) error {
	zones, err := b.activeZones(ctx)
	if err != nil {
		return err
	}
	present := make(map[string]map[string]bool, len(zones))
	for _, zone := range zones {
		out, err := b.zoneCommand(ctx, zone, "--list-rich-rules")
		if err != nil {
			return fmt.Errorf("list firewalld rules in zone %q: %w", zone, err)
		}
		present[zone] = make(map[string]bool)
		for _, line := range strings.Split(out, "\n") {
			present[zone][strings.TrimSpace(line)] = true
		}
	}
	var result error
	for _, ip := range ips {
		rule := richRule(ip)
		var missing []string
		for _, zone := range zones {
			if !present[zone][rule] {
				missing = append(missing, zone)
			}
		}
		if len(missing) != 0 {
			result = errors.Join(result, b.addRichRule(ctx, missing, rule, func() error { return before(ip) }))
		}
	}
	return result
}
