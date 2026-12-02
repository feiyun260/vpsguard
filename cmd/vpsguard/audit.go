package main

import (
	"strings"
	"unicode"

	"vpsguard/internal/config"
	"vpsguard/internal/hub"
)

func sanitizeCLI(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
}
func appendCLIAudit(cfg config.Config, entry map[string]any) error {
	return hub.AppendSecurityAudit(cfg.StateDir, hub.EffectiveRetention(cfg), entry)
}
