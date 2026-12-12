package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"
)

type QuarantineTarget struct {
	Root           string `json:"root"`
	StaticDir      string `json:"static_dir"`
	ServiceUID     uint32 `json:"service_uid"`
	Vault          string `json:"vault"`
	Manifest       string `json:"manifest"`
	ManifestSHA256 string `json:"manifest_sha256"`
}

func digest(s string) bool {
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == 32 && s == strings.ToLower(s)
}
func within(p, root string) bool { return p == root || strings.HasPrefix(p, root+"/") || root == "/" }
func (c Config) validateTargets() error {
	if len(c.QuarantineTargets) == 0 {
		return nil
	}
	if runtime.GOOS != "linux" || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") {
		return errors.New("quarantine requires Linux amd64/arm64")
	}
	if len(c.QuarantineTargets) > 16 {
		return errors.New("too many quarantine targets")
	}
	if !filepath.IsAbs(c.StateDir) || filepath.Clean(c.StateDir) != c.StateDir {
		return errors.New("quarantine requires absolute private state_dir")
	}
	var paths []string
	for _, q := range c.QuarantineTargets {
		if q.ServiceUID == 0 || !slices.Contains(c.WebRoots, q.Root) || q.StaticDir == q.Root || !within(q.StaticDir, q.Root) || !digest(q.ManifestSHA256) {
			return errors.New("invalid quarantine binding")
		}
		for _, p := range []string{q.Root, q.StaticDir, q.Manifest, q.Vault} {
			if p == "/" || !filepath.IsAbs(p) || filepath.Clean(p) != p {
				return errors.New("invalid quarantine path")
			}
		}
		for _, r := range c.WebRoots {
			if within(c.StateDir, r) || within(r, c.StateDir) || !filepath.IsAbs(r) || filepath.Clean(r) != r || within(q.Vault, r) || within(r, q.Vault) || within(q.Manifest, r) || within(r, q.Manifest) || (r != q.Root && (within(q.StaticDir, r) || within(r, q.StaticDir))) {
				return errors.New("overlapping quarantine and web roots")
			}
		}
		for _, p := range []string{q.StaticDir, q.Vault, q.Manifest} {
			for _, r := range append(slices.Clone(paths), c.StateDir) {
				if within(p, r) || within(r, p) {
					return errors.New("overlapping quarantine paths")
				}
			}
			paths = append(paths, p)
		}
	}
	return nil
}

// Reject ambiguous object keys before decoding the release document.
func uniqueJSON(d *json.Decoder, depth int) error {
	if depth > 8 {
		return errors.New("JSON nesting limit")
	}
	t, e := d.Token()
	if e != nil {
		return e
	}
	if t != json.Delim('{') && t != json.Delim('[') {
		return nil
	}
	seen := map[string]bool{}
	for d.More() {
		if t == json.Delim('{') {
			k, e := d.Token()
			s, ok := k.(string)
			if e != nil || !ok || seen[s] || s != strings.ToLower(s) {
				return errors.New("duplicate or invalid manifest key")
			}
			seen[s] = true
		}
		if e := uniqueJSON(d, depth+1); e != nil {
			return e
		}
	}
	_, e = d.Token()
	return e
}
func (q QuarantineTarget) ParseManifest(b []byte, now time.Time) (uint64, map[string]string, error) {
	bad := errors.New("invalid pinned release manifest")
	if len(b) > 4<<20 || fmt.Sprintf("%x", sha256.Sum256(b)) != q.ManifestSHA256 {
		return 0, nil, bad
	}
	d := json.NewDecoder(bytes.NewReader(b))
	if uniqueJSON(d, 0) != nil {
		return 0, nil, bad
	}
	if _, e := d.Token(); e != io.EOF {
		return 0, nil, bad
	}
	var m struct {
		Schema     int       `json:"schema"`
		Generation uint64    `json:"generation"`
		Published  time.Time `json:"published"`
		Root       string    `json:"root"`
		StaticDir  string    `json:"static_dir"`
		Files      []struct {
			Path string `json:"path"`
			SHA  string `json:"sha256"`
		} `json:"files"`
	}
	d = json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(&m) != nil || m.Schema != 1 || m.Generation == 0 || m.Published.IsZero() || m.Published.After(now) || m.Root != q.Root || m.StaticDir != q.StaticDir || m.Files == nil {
		return 0, nil, bad
	}
	files := map[string]string{}
	for _, f := range m.Files {
		if !fs.ValidPath(f.Path) || f.Path == "." || strings.ContainsAny(f.Path, "\\\x00") || !digest(f.SHA) || files[f.Path] != "" {
			return 0, nil, bad
		}
		files[f.Path] = f.SHA
	}
	return m.Generation, files, nil
}
