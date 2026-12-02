package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"unicode"

	"vpsguard/internal/store"
)

func sanitizeCLI(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
}
func appendCLIAudit(dir string, entry map[string]any) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	lock, err := store.Lock(dir, "audit")
	if err != nil {
		return err
	}
	defer lock.Close()
	f, err := os.OpenFile(filepath.Join(dir, "audit_security.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if err = f.Chmod(0600); err == nil {
		err = json.NewEncoder(f).Encode(entry)
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	return err
}
