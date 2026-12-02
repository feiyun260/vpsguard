package config

import (
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"time"
)

func validateRetention(p *RetentionPolicy) error {
	if p == nil {
		return nil
	}
	if p.NormalDays < 1 || p.NormalDays > 3650 || p.NormalMaxMB < 1 || p.NormalMaxMB > 500 || p.SecurityDays < 7 || p.SecurityDays > 3650 || p.SecurityRotateMB < 1 || p.SecurityRotateMB > 200 || p.SecurityMaxTotalMB < 10 || p.SecurityMaxTotalMB > 2000 {
		return errors.New("invalid hub.retention range")
	}
	d, e := time.ParseDuration(p.CleanupInterval)
	if e != nil || d < 5*time.Minute || d > 168*time.Hour {
		return errors.New("invalid hub.retention cleanup_interval")
	}
	return nil
}
func validPasswordHash(v string) bool {
	a := strings.Split(v, "$")
	if len(a) != 4 || a[0] != "pbkdf2-sha256" {
		return false
	}
	n, e := strconv.Atoi(a[1])
	if e != nil || n < 100000 || n > 2000000 {
		return false
	}
	salt, e := hex.DecodeString(a[2])
	if e != nil || len(salt) < 16 {
		return false
	}
	hash, e := hex.DecodeString(a[3])
	return e == nil && len(hash) == 32
}
