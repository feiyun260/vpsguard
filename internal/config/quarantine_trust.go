package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// Recheck the opened configuration against its protected namespace. A digest
// pin in a configuration replaceable by the service account is not a pin.
func trustedQuarantineConfig(path string, opened os.FileInfo) error {
	bad := errors.New("quarantine configuration must be administrator-controlled")
	p, e := filepath.Abs(path)
	if e != nil || filepath.Clean(path) != path {
		return bad
	}
	cur := "/"
	for _, component := range append([]string{""}, strings.Split(p[1:], "/")...) {
		cur = filepath.Join(cur, component)
		st, e := os.Lstat(cur)
		if e != nil {
			return bad
		}
		s, ok := st.Sys().(*syscall.Stat_t)
		if !ok || s.Uid != 0 || s.Gid != 0 || st.Mode().Perm()&0022 != 0 || st.Mode()&os.ModeSymlink != 0 {
			return bad
		}
		if cur == p {
			if !os.SameFile(st, opened) || s.Nlink != 1 || !st.Mode().IsRegular() {
				return bad
			}
		} else if !st.IsDir() {
			return bad
		}
	}
	return nil
}
