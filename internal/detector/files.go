package detector

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"vpsguard/internal/model"
)

// KeyChanges returns the new fingerprint set and reports only differences from an established baseline.
func KeyChanges(path string, previous []string, initialized bool, allowed []string, now time.Time) ([]string, []model.Event, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return previous, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > 512<<10 {
		return nil, nil, errors.New("authorized_keys must be a regular file under 512 KiB")
	}
	known := make(map[string]bool, len(previous)+len(allowed))
	for _, key := range previous {
		known[key] = true
	}
	for _, key := range allowed {
		known[strings.TrimRight(key, "=")] = true
	}
	current := []string{}
	seen := make(map[string]bool)
	scanner := bufio.NewScanner(io.LimitReader(f, (512<<10)+1))
	var events []model.Event
	for scanner.Scan() {
		key := keyFingerprint(scanner.Text())
		if key == "" || seen[key] {
			continue
		}
		seen[key] = true
		current = append(current, key)
		if initialized && !known[key] {
			events = append(events, Event(now, SSHKeyAdded, model.P0, "", "Unallowlisted authorized_keys addition: "+key))
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, nil, err
	}
	return current, events, nil
}

// The optional OpenSSH options column may contain quoted whitespace.
func keyFingerprint(line string) string {
	line = strings.TrimSpace(line)
	if strings.HasPrefix(line, "#") {
		return ""
	}
	quoted, escaped := false, false
	for i, char := range line {
		if escaped {
			escaped = false
			continue
		}
		if char == '\\' {
			escaped = true
			continue
		}
		if char == '"' {
			quoted = !quoted
		}
		if !quoted && (char == ' ' || char == '\t') {
			if key := decodeKey(strings.Fields(line)); key != "" {
				return key
			}
			return decodeKey(strings.Fields(line[i:]))
		}
	}
	return ""
}

func decodeKey(fields []string) string {
	if len(fields) < 2 || !(strings.HasPrefix(fields[0], "ssh-") || strings.HasPrefix(fields[0], "ecdsa-") || strings.HasPrefix(fields[0], "sk-")) {
		return ""
	}
	key, err := base64.StdEncoding.DecodeString(fields[1])
	if err != nil || len(key) < 4+len(fields[0]) || binary.BigEndian.Uint32(key) != uint32(len(fields[0])) ||
		string(key[4:4+len(fields[0])]) != fields[0] {
		return ""
	}
	sum := sha256.Sum256(key)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

var suspicious = regexp.MustCompile(`(?i)\b(?:eval|assert|base64_decode|system|passthru)\s*\(`)

type FileMark struct {
	Digest string `json:"digest"`
	MTime  int64  `json:"mtime"`
	Size   int64  `json:"size"`
}

func ScanWeb(ctx context.Context, rootName string, window time.Duration, now time.Time, previous map[string]FileMark, excludeDirs []string, emit func(model.Event)) error {
	root, err := os.OpenRoot(rootName)
	if err != nil {
		return err
	}
	defer root.Close()
	excludedNames := map[string]bool{
		"runtime":      true,
		"vendor":       true,
		".git":         true,
		"node_modules": true,
		"cache":        true,
	}
	excludedPaths := make(map[string]bool)
	for _, raw := range excludeDirs {
		norm := strings.TrimRight(strings.ToLower(strings.TrimSpace(raw)), "/")
		if norm == "" {
			continue
		}
		if strings.Contains(norm, "/") {
			excludedPaths[norm] = true
		} else {
			excludedNames[norm] = true
		}
	}
	var entries int
	var walk func(string, int) error
	walk = func(dir string, depth int) error {
		if depth > 64 {
			return nil
		}
		f, err := root.OpenFile(dir, os.O_RDONLY|syscall.O_NONBLOCK, 0)
		if err != nil {
			return err
		}
		defer f.Close()
		for {
			if err := ctx.Err(); err != nil {
				return err
			}
			batch, readErr := f.ReadDir(128)
			for _, entry := range batch {
				entries++
				if entries > 50000 {
					return errors.New("web root exceeds 50,000 entries per scan; configure narrower roots")
				}
				if entry.Type()&fs.ModeSymlink != 0 {
					continue
				}
				name := filepath.Join(dir, entry.Name())
				if entry.IsDir() {
					if excludedNames[strings.ToLower(entry.Name())] || excludedPaths[strings.ToLower(filepath.ToSlash(name))] {
						continue
					}
					if err := walk(name, depth+1); err != nil && !errors.Is(err, os.ErrNotExist) {
						return err
					}
					continue
				}
				switch strings.ToLower(filepath.Ext(name)) {
				case ".php", ".jsp", ".asp", ".aspx":
				default:
					continue
				}
				info, err := entry.Info()
				if err != nil {
					if errors.Is(err, os.ErrNotExist) {
						continue
					}
					return err
				}
				if !info.Mode().IsRegular() || info.ModTime().Before(now.Add(-window)) || info.ModTime().After(now) {
					continue
				}
				key := filepath.Join(rootName, name)
				last := previous[key]
				if last.MTime == info.ModTime().UnixNano() && last.Size == info.Size() {
					continue
				}
				body, err := readWebFile(root, name)
				if err != nil {
					if errors.Is(err, os.ErrNotExist) {
						continue
					}
					return err
				}
				sum := sha256.Sum256(body)
				mark := FileMark{Digest: hex.EncodeToString(sum[:]), MTime: info.ModTime().UnixNano(), Size: info.Size()}
				if len(previous) >= 5000 && last.Digest == "" {
					return errors.New("web file change state reached its limit")
				}
				previous[key] = mark
				level, detail := model.P2, "Recently changed executable script"
				if suspicious.Match(body) {
					level, detail = model.P0, "Recently changed executable script contains a dangerous function"
				}
				emit(Event(now, WebshellDrop, level, "", fmt.Sprintf("%s: %q", detail, name)))
			}
			if errors.Is(readErr, io.EOF) {
				return nil
			}
			if readErr != nil {
				return readErr
			}
		}
	}
	return walk(".", 0)
}

func readWebFile(root *os.Root, name string) ([]byte, error) {
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("script changed to a non-regular file")
	}
	return io.ReadAll(io.LimitReader(f, 64<<10))
}
