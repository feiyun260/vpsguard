package detector

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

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

// ErrWebRootTooLarge marks a web root that exceeded the per-scan entry budget.
// Callers must treat it as a coverage gap (file-change detection is off for that
// root), never as a benign error: a silently aborted root reports zero webshells.
var ErrWebRootTooLarge = errors.New("web root exceeds entry cap")

// maxWebEntries bounds the number of directory entries visited per root so an
// oversized root cannot peg a core. Variable only so tests can lower it.
var maxWebEntries = 50000
var maxTrackedWebFiles = 5000

type FileMark struct {
	Digest string `json:"digest"`
	MTime  int64  `json:"mtime"`
	Size   int64  `json:"size"`
	Dev    uint64 `json:"dev,omitempty"`
	Ino    uint64 `json:"ino,omitempty"`
}

type fileID struct {
	dev uint64
	ino uint64
}

// ObservationID separates directory entries (including hard links) and revisions.
// Only the truncated digest is sent; no path, content or credential leaves the node.
func ObservationID(local string, dev, ino uint64, change, size int64) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%x:%x:%d:%d:%s", dev, ino, change, size, local)))
	return fmt.Sprintf("%x", sum[:16])
}
func fileIdentity(info os.FileInfo) (fileID, bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fileID{}, false
	}
	return fileID{dev: uint64(st.Dev), ino: uint64(st.Ino)}, true
}

func ScanWeb(ctx context.Context, rootName string, window time.Duration, now time.Time, previous map[string]FileMark, excludeDirs []string, emit func(model.Event)) error {
	return ScanWebRedacted(ctx, rootName, window, now, previous, excludeDirs, nil, emit)
}

// ScanWebRedacted retains normal inspection while hiding private static-tree paths.
func ScanWebRedacted(ctx context.Context, rootName string, window time.Duration, now time.Time, previous map[string]FileMark, excludeDirs []string, dedicated map[string]bool, emit func(model.Event)) error {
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
	uidCache := make(map[uint32]resolvedOwner)
	repoCache := make(map[gitRepoKey]*gitRepoSnapshot)
	totalBlobs := 0
	cleanRoot := filepath.Clean(rootName)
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
				if entries > maxWebEntries {
					return fmt.Errorf("%w: %s exceeds %d entries; configure narrower web_roots", ErrWebRootTooLarge, rootName, maxWebEntries)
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
				if !info.Mode().IsRegular() {
					continue
				}
				key := filepath.Join(rootName, name)
				last := previous[key]
				fid, hasFID := fileIdentity(info)
				inodeChanged := last.Ino != 0 && hasFID && (last.Dev != fid.dev || last.Ino != fid.ino)
				needsBackfill := last.MTime != 0 && last.Ino == 0
				if !inodeChanged && !needsBackfill && (info.ModTime().Before(now.Add(-window)) || info.ModTime().After(now)) {
					continue
				}
				sameID := hasFID && last.Ino != 0 && last.Dev == fid.dev && last.Ino == fid.ino
				if last.MTime == info.ModTime().UnixNano() && last.Size == info.Size() && sameID {
					continue
				}
				body, fileInfo, fullSHA256, gitBlobSHA, complete, err := readWebFile(root, name)
				if err != nil {
					if errors.Is(err, os.ErrNotExist) {
						continue
					}
					return err
				}
				// Only store a dedup digest when the entire file was hashed (<= maxGitVerifyBytes);
				// oversized files keep Digest empty so tail modifications are never skipped.
				digest := ""
				if complete {
					digest = fullSHA256
				}
				readFID, _ := fileIdentity(fileInfo)
				mark := FileMark{
					Digest: digest,
					MTime:  fileInfo.ModTime().UnixNano(),
					Size:   fileInfo.Size(),
					Dev:    readFID.dev,
					Ino:    readFID.ino,
				}
				// Cap the deduplication cache at maxTrackedWebFiles without aborting
				// traversal: files beyond the cache cap are still inspected and
				// reported so a mass deploy can never hide later webshells.
				if len(previous) < maxTrackedWebFiles || last.Digest != "" || last.MTime != 0 {
					previous[key] = mark
				}
				// Content-hash dedup: skip mtime-only touches only when full-file SHA-256 and size match.
				if complete && last.Digest != "" && last.Digest == mark.Digest && last.Size == mark.Size &&
					(last.Ino == 0 || (last.Dev == mark.Dev && last.Ino == mark.Ino)) {
					continue
				}
				level, detail := model.P2, "Recently changed executable script"
				if suspicious.Match(body) {
					level, detail = model.P0, "Recently changed executable script contains a dangerous function"
				}
				baseMsg := fmt.Sprintf("%s: %q", detail, name)
				ev := Event(now, WebshellDrop, level, "", baseMsg)
				private := false
				for tree := range dedicated {
					if strings.HasPrefix(filepath.Join(cleanRoot, name), tree+string(filepath.Separator)) {
						private = true
						break
					}
				}
				if private {
					ev.Message = "Changed executable in private static tree"
					ev.Evidence = &model.EventEvidence{ObservationID: ObservationID(key+"\x00"+mark.Digest, mark.Dev, mark.Ino, mark.MTime, mark.Size)}
					emit(ev)
					continue
				}
				owner, verified, commit, reason := verifyGitCleanDeploy(ctx, root, cleanRoot, name, fileInfo, gitBlobSHA, complete, uidCache, repoCache, &totalBlobs)
				// The reason is a strictly static, operator-facing whitelist string
				// (never a path, UID or git output); it is appended to the existing
				// message rather than sent as a new JSON field, so old Hubs that
				// reject unknown fields keep accepting the whole batch.
				if !verified && reason != "" {
					ev.Message = appendDeployUnverifiedReason(baseMsg, reason)
				}
				ev.Evidence = &model.EventEvidence{
					FileOwner:      owner,
					DeployVerified: verified,
					GitCommit:      commit,
				}
				emit(ev)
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

const (
	maxWebScanBytes      = 64 << 10
	maxGitVerifyBytes    = 2 << 20
	maxGitReposCached    = 16
	maxGitTreeBytes      = 4 << 20
	maxGitTotalBlobs     = 100000
	maxAncestorGitLevels = 3
)

func readWebFile(root *os.Root, name string) (body []byte, info os.FileInfo, fullSHA256 string, gitBlobSHA string, complete bool, err error) {
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, nil, "", "", false, err
	}
	defer f.Close()
	info, err = f.Stat()
	if err != nil {
		return nil, nil, "", "", false, err
	}
	if !info.Mode().IsRegular() {
		return nil, nil, "", "", false, errors.New("script changed to a non-regular file")
	}
	body, err = io.ReadAll(io.LimitReader(f, maxWebScanBytes))
	if err != nil {
		return nil, nil, "", "", false, err
	}
	size := info.Size()
	if size < 0 || size > maxGitVerifyBytes {
		return body, info, "", "", false, nil
	}
	h256 := sha256.New()
	h1 := sha1.New()
	_, _ = fmt.Fprintf(h1, "blob %d\x00", size)
	_, _ = h256.Write(body)
	_, _ = h1.Write(body)
	total := int64(len(body))
	if total < size || len(body) == maxWebScanBytes {
		remLimit := maxGitVerifyBytes - total + 1
		n, copyErr := io.Copy(io.MultiWriter(h256, h1), io.LimitReader(f, remLimit))
		if copyErr != nil {
			return body, info, "", "", false, nil
		}
		total += n
	}
	if total == size {
		return body, info, hex.EncodeToString(h256.Sum(nil)), hex.EncodeToString(h1.Sum(nil)), true, nil
	}
	return body, info, "", "", false, nil
}

var webWorkerUsers = map[string]bool{
	"www":      true,
	"www-data": true,
	"_www":     true,
	"nginx":    true,
	"apache":   true,
	"apache2":  true,
	"httpd":    true,
	"http":     true,
	"php":      true,
	"php-fpm":  true,
	"caddy":    true,
	"lighttpd": true,
	"nobody":   true,
	"daemon":   true,
}

type resolvedOwner struct {
	uid   uint32
	name  string
	known bool
}

func resolveFileOwner(info os.FileInfo, cache map[uint32]resolvedOwner) (resolvedOwner, bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return resolvedOwner{}, false
	}
	if cached, hit := cache[st.Uid]; hit {
		return cached, true
	}
	num := strconv.FormatUint(uint64(st.Uid), 10)
	res := resolvedOwner{uid: st.Uid, name: num, known: st.Uid == 0}
	if u, err := user.LookupId(num); err == nil && u != nil && u.Username != "" {
		name := u.Username
		if len(name) > 64 {
			name = name[:64]
		}
		res.name = name
		res.known = true
	}
	cache[st.Uid] = res
	return res, true
}

func isTrustedOwner(owner resolvedOwner) bool {
	if !owner.known {
		return false
	}
	if owner.uid == 0 {
		return true
	}
	return !webWorkerUsers[strings.ToLower(strings.TrimSpace(owner.name))]
}

func hasSafeNonWritablePerms(info os.FileInfo) bool {
	perm := info.Mode().Perm()
	if perm&0002 != 0 {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	if perm&0020 != 0 && !(st.Uid == 0 && st.Gid == 0) {
		return false
	}
	return true
}

func sameInode(a, b os.FileInfo) bool {
	sa, okA := a.Sys().(*syscall.Stat_t)
	sb, okB := b.Sys().(*syscall.Stat_t)
	return okA && okB && sa.Dev == sb.Dev && sa.Ino == sb.Ino
}

type gitRepoKey struct {
	root string
	fid  fileID
}

type gitRepoSnapshot struct {
	ok     bool
	commit string
	blobs  map[string]string // slash-normalized repo-relative path -> git blob SHA-1
}

// maxEventMessageBytes mirrors the Hub's 2048-byte event message limit; a
// message longer than this makes the whole event batch rejected with 400.
const maxEventMessageBytes = 2048

// appendDeployUnverifiedReason appends a static deploy-unverified reason to the
// message while keeping the total at most maxEventMessageBytes. If the base
// message (which embeds the relative path) is too long, it is truncated at the
// nearest valid UTF-8 rune boundary so the suffix always fits and no partial
// rune is emitted.
func appendDeployUnverifiedReason(base, reason string) string {
	suffix := " (deploy_unverified: " + reason + ")"
	if len(base)+len(suffix) <= maxEventMessageBytes {
		return base + suffix
	}
	keep := maxEventMessageBytes - len(suffix)
	if keep < 0 {
		keep = 0
	}
	// Step back to a UTF-8 rune start so base[:keep] never splits a rune.
	for keep > 0 && !utf8.RuneStart(base[keep]) {
		keep--
	}
	return base[:keep] + suffix
}

// verifyGitCleanDeploy checks host-truth evidence for a changed script file:
//  1. Script file has safe non-writable perms (non-world-writable; group-writable allowed only for root:root)
//     and a known, non-web owner (UID 0 or resolved non-web user).
//  2. repoRoot plus .git, .git/HEAD, target ref/packed-refs, .git/objects, .git/refs, and .git/config
//     pass strict non-symlink, trusted non-web ownership, and safe permission checks; intermediate
//     working-tree directories strictly below repoRoot (which web panels like Baota commonly own as www:www 0755)
//     must be real non-symlink, non-world-writable directories with matching (dev, ino) identities before and after
//     git inspection.
//  3. The exact scanned file bytes match the pinned HEAD tree blob SHA-1 cryptographically, and the
//     os.Root-anchored file inode matches before and after git inspection (narrowing the TOCTOU window).
func verifyGitCleanDeploy(
	ctx context.Context,
	webRoot *os.Root,
	cleanWebRoot string,
	relName string,
	fileInfo os.FileInfo,
	gitBlobSHA string,
	blobComplete bool,
	uidCache map[uint32]resolvedOwner,
	repoCache map[gitRepoKey]*gitRepoSnapshot,
	totalBlobs *int,
) (owner string, verified bool, commit string, reason string) {
	fileOwner, hasOwner := resolveFileOwner(fileInfo, uidCache)
	if hasOwner {
		owner = fileOwner.name
	}
	if !hasOwner {
		return owner, false, "", "file owner could not be resolved"
	}
	if !isTrustedOwner(fileOwner) {
		return owner, false, "", "file owner is unknown or a web process user"
	}
	if !hasSafeNonWritablePerms(fileInfo) {
		return owner, false, "", "file is group-writable or world-writable"
	}
	if !blobComplete || gitBlobSHA == "" {
		return owner, false, "", "file too large or unreadable for git blob verification"
	}
	if webRoot == nil {
		return owner, false, "", "web root unavailable"
	}
	preStat, err := webRoot.Lstat(relName)
	if err != nil || preStat.Mode()&fs.ModeSymlink != 0 || !sameInode(fileInfo, preStat) {
		return owner, false, "", "file inode changed before git inspection"
	}
	webRootInfo, err := webRoot.Stat(".")
	if err != nil {
		return owner, false, "", "web root stat failed"
	}
	webRootFID, ok := fileIdentity(webRootInfo)
	if !ok {
		return owner, false, "", "web root stat failed"
	}
	absPath := filepath.Join(cleanWebRoot, relName)
	repoRoot := findTrustedGitRepo(cleanWebRoot, filepath.Dir(absPath), webRootFID, fileOwner.uid, uidCache)
	if repoRoot == "" {
		return owner, false, "", ".git repository missing or failed ownership/permission trust checks"
	}
	repoRel, err := filepath.Rel(repoRoot, absPath)
	if err != nil || repoRel == "." || strings.HasPrefix(repoRel, "..") {
		return owner, false, "", "file lies outside the git repository"
	}
	anchorRoot := webRoot
	anchorClean := cleanWebRoot
	ancestorWebRel := ""
	if relWeb, err := filepath.Rel(repoRoot, cleanWebRoot); err == nil && relWeb != "." && !strings.HasPrefix(relWeb, "..") {
		repoHandle, err := os.OpenRoot(repoRoot)
		if err != nil {
			return owner, false, "", "working-tree directory chain failed trust checks"
		}
		defer repoHandle.Close()
		anchorRoot = repoHandle
		anchorClean = repoRoot
		ancestorWebRel = relWeb
	}
	preDirChain, ok := verifyWorktreeDirChain(anchorRoot, anchorClean, repoRoot, filepath.Dir(absPath), fileOwner.uid, uidCache)
	if !ok || len(preDirChain) == 0 {
		return owner, false, "", "working-tree directory chain failed trust checks"
	}
	if ancestorWebRel != "" {
		for _, fid := range preDirChain {
			if fid.dev != webRootFID.dev {
				return owner, false, "", "working-tree directory chain failed trust checks"
			}
		}
		if !rootPathMatchesFileID(anchorRoot, ancestorWebRel, webRootFID) {
			return owner, false, "", "web root path binding diverged before git inspection"
		}
		repoPreStat, err := anchorRoot.Lstat(repoRel)
		if err != nil || repoPreStat.Mode()&fs.ModeSymlink != 0 || !sameInode(fileInfo, repoPreStat) {
			return owner, false, "", "file inode changed before git inspection"
		}
	}
	// Verify cleanWebRoot and repoRoot paths resolve to the exact same (dev, ino) as the os.Root-anchored directories
	// before invoking git -C repoRoot (closing path-rebind divergence between os.Root and subprocess path lookup).
	if !pathMatchesFileID(cleanWebRoot, webRootFID) {
		return owner, false, "", "web root path binding diverged before git inspection"
	}
	repoRootFID := preDirChain[len(preDirChain)-1]
	if !pathMatchesFileID(repoRoot, repoRootFID) {
		return owner, false, "", "repo root path binding diverged before git inspection"
	}
	cacheKey := gitRepoKey{root: repoRoot, fid: repoRootFID}
	snap, cached := repoCache[cacheKey]
	if !cached {
		if len(repoCache) >= maxGitReposCached {
			return owner, false, "", "git repository cache saturated"
		}
		snap = loadGitRepoSnapshot(ctx, repoRoot, totalBlobs)
	}
	// Re-check os.Root-anchored working-tree directory chain, path bindings, and file inode after git inspection
	// BEFORE publishing snap into repoCache so an unverified/swapped snapshot can never poison subsequent files.
	if !pathMatchesFileID(cleanWebRoot, webRootFID) || !pathMatchesFileID(repoRoot, repoRootFID) {
		return owner, false, "", "path binding diverged during git inspection"
	}
	postDirChain, ok := verifyWorktreeDirChain(anchorRoot, anchorClean, repoRoot, filepath.Dir(absPath), fileOwner.uid, uidCache)
	if !ok || !slices.Equal(preDirChain, postDirChain) {
		return owner, false, "", "working-tree directory chain changed during git inspection"
	}
	if ancestorWebRel != "" && !rootPathMatchesFileID(anchorRoot, ancestorWebRel, webRootFID) {
		return owner, false, "", "web root path binding diverged during git inspection"
	}
	if !cached {
		repoCache[cacheKey] = snap
	}
	if !snap.ok || snap.commit == "" {
		return owner, false, "", "git HEAD could not be resolved or inspected"
	}
	postStat, err := webRoot.Lstat(relName)
	if err != nil || postStat.Mode()&fs.ModeSymlink != 0 || !sameInode(fileInfo, postStat) {
		return owner, false, "", "file inode changed during git inspection"
	}
	if ancestorWebRel != "" {
		repoPostStat, err := anchorRoot.Lstat(repoRel)
		if err != nil || repoPostStat.Mode()&fs.ModeSymlink != 0 || !sameInode(fileInfo, repoPostStat) {
			return owner, false, "", "file inode changed during git inspection"
		}
	}
	expectedBlob, tracked := snap.blobs[filepath.ToSlash(repoRel)]
	if !tracked || expectedBlob != gitBlobSHA {
		return owner, false, "", "file is untracked or does not match the pinned HEAD blob"
	}
	return owner, true, snap.commit, ""
}

func isTrustedGitEntry(path string, expectDir bool, fileUID uint32, uidCache map[uint32]resolvedOwner) bool {
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&fs.ModeSymlink != 0 {
		return false
	}
	if expectDir && !info.IsDir() {
		return false
	}
	if !expectDir && !info.Mode().IsRegular() {
		return false
	}
	if !hasSafeNonWritablePerms(info) {
		return false
	}
	owner, ok := resolveFileOwner(info, uidCache)
	if !ok || !isTrustedOwner(owner) {
		return false
	}
	if owner.uid != 0 && owner.uid != fileUID {
		return false
	}
	return true
}

func pathMatchesFileID(path string, want fileID) bool {
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&fs.ModeSymlink != 0 || !info.IsDir() {
		return false
	}
	got, ok := fileIdentity(info)
	return ok && got == want
}

func rootPathMatchesFileID(root *os.Root, rel string, want fileID) bool {
	if root == nil {
		return false
	}
	info, err := root.Lstat(rel)
	if err != nil || info.Mode()&fs.ModeSymlink != 0 || !info.IsDir() {
		return false
	}
	got, ok := fileIdentity(info)
	return ok && got == want
}

func isSafeWorktreeSubdirInfo(info os.FileInfo) (fileID, bool) {
	if info == nil || info.Mode()&fs.ModeSymlink != 0 || !info.IsDir() {
		return fileID{}, false
	}
	if info.Mode().Perm()&0o002 != 0 {
		return fileID{}, false
	}
	return fileIdentity(info)
}

func isTrustedGitDirInfo(info os.FileInfo, fileUID uint32, uidCache map[uint32]resolvedOwner) (fileID, bool) {
	if info == nil || info.Mode()&fs.ModeSymlink != 0 || !info.IsDir() || !hasSafeNonWritablePerms(info) {
		return fileID{}, false
	}
	owner, ok := resolveFileOwner(info, uidCache)
	if !ok || !isTrustedOwner(owner) {
		return fileID{}, false
	}
	if owner.uid != 0 && owner.uid != fileUID {
		return fileID{}, false
	}
	return fileIdentity(info)
}

func verifyWorktreeDirChain(webRoot *os.Root, cleanWebRoot, repoRoot, leafDir string, fileUID uint32, uidCache map[uint32]resolvedOwner) ([]fileID, bool) {
	if webRoot == nil {
		return nil, false
	}
	dir := filepath.Clean(leafDir)
	rootClean := filepath.Clean(repoRoot)
	var chain []fileID
	for depth := 0; depth < 64; depth++ {
		rel, err := filepath.Rel(cleanWebRoot, dir)
		if err != nil || strings.HasPrefix(rel, "..") {
			return nil, false
		}
		info, err := webRoot.Lstat(rel)
		if err != nil {
			return nil, false
		}
		if dir == rootClean {
			fid, ok := isTrustedGitDirInfo(info, fileUID, uidCache)
			if !ok {
				return nil, false
			}
			chain = append(chain, fid)
			return chain, true
		}
		fid, ok := isSafeWorktreeSubdirInfo(info)
		if !ok {
			return nil, false
		}
		chain = append(chain, fid)
		parent := filepath.Dir(dir)
		if parent == dir {
			return nil, false
		}
		dir = parent
	}
	return nil, false
}

func verifyDirChainTrusted(repoRoot, leafDir string, fileUID uint32, uidCache map[uint32]resolvedOwner) bool {
	dir := filepath.Clean(leafDir)
	rootClean := filepath.Clean(repoRoot)
	for depth := 0; depth < 64; depth++ {
		if !isTrustedGitEntry(dir, true, fileUID, uidCache) {
			return false
		}
		if dir == rootClean {
			return true
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return false
		}
		dir = parent
	}
	return false
}

func verifyGitObjectsTrusted(objectsDir string, fileUID uint32, uidCache map[uint32]resolvedOwner) bool {
	// Reject external alternate object stores completely (fail closed).
	for _, alt := range []string{"alternates", "http-alternates"} {
		if _, err := os.Lstat(filepath.Join(objectsDir, "info", alt)); err == nil {
			return false
		}
	}
	entries, err := os.ReadDir(objectsDir)
	if err != nil || len(entries) > 512 {
		return false
	}
	for _, e := range entries {
		p := filepath.Join(objectsDir, e.Name())
		if e.Type()&fs.ModeSymlink != 0 {
			return false
		}
		if e.IsDir() {
			if !isTrustedGitEntry(p, true, fileUID, uidCache) {
				return false
			}
			// Also inspect pack/ and info/ children against symlinks or untrusted ownership/perms.
			if e.Name() == "pack" || e.Name() == "info" {
				sub, serr := os.ReadDir(p)
				if serr != nil || len(sub) > 512 {
					return false
				}
				for _, se := range sub {
					sp := filepath.Join(p, se.Name())
					if se.Type()&fs.ModeSymlink != 0 || !isTrustedGitEntry(sp, se.IsDir(), fileUID, uidCache) {
						return false
					}
				}
			}
		} else if !isTrustedGitEntry(p, false, fileUID, uidCache) {
			return false
		}
	}
	return true
}

func verifyGitMetadataTrusted(gitDir string, fileUID uint32, uidCache map[uint32]resolvedOwner) bool {
	if !isTrustedGitEntry(gitDir, true, fileUID, uidCache) {
		return false
	}
	headPath := filepath.Join(gitDir, "HEAD")
	if !isTrustedGitEntry(headPath, false, fileUID, uidCache) {
		return false
	}
	if !isTrustedGitEntry(filepath.Join(gitDir, "objects"), true, fileUID, uidCache) {
		return false
	}
	if !verifyGitObjectsTrusted(filepath.Join(gitDir, "objects"), fileUID, uidCache) {
		return false
	}
	if !isTrustedGitEntry(filepath.Join(gitDir, "refs"), true, fileUID, uidCache) {
		return false
	}
	cfgPath := filepath.Join(gitDir, "config")
	if _, err := os.Lstat(cfgPath); err == nil {
		if !isTrustedGitEntry(cfgPath, false, fileUID, uidCache) {
			return false
		}
	}
	// If HEAD is a symbolic ref, also validate its target ref file (or packed-refs).
	headData, err := os.ReadFile(headPath)
	if err != nil || len(headData) > 512 {
		return false
	}
	headLine := strings.TrimSpace(string(headData))
	if strings.HasPrefix(headLine, "ref:") {
		refRel := strings.TrimSpace(strings.TrimPrefix(headLine, "ref:"))
		if refRel == "" || strings.HasPrefix(refRel, "/") || strings.Contains(refRel, "..") || !strings.HasPrefix(refRel, "refs/") {
			return false
		}
		refPath := filepath.Join(gitDir, filepath.FromSlash(refRel))
		if _, err := os.Lstat(refPath); err == nil {
			if !isTrustedGitEntry(refPath, false, fileUID, uidCache) {
				return false
			}
			if !verifyDirChainTrusted(gitDir, filepath.Dir(refPath), fileUID, uidCache) {
				return false
			}
		} else {
			packedPath := filepath.Join(gitDir, "packed-refs")
			if !isTrustedGitEntry(packedPath, false, fileUID, uidCache) {
				return false
			}
		}
	}
	return true
}

func findTrustedGitRepo(cleanWebRoot, startDir string, webRootFID fileID, fileUID uint32, uidCache map[uint32]resolvedOwner) string {
	dir := filepath.Clean(startDir)
	reachedWebRoot := false
	for depth := 0; depth < 64; depth++ {
		gitDir := filepath.Join(dir, ".git")
		if _, err := os.Lstat(gitDir); err == nil {
			if verifyGitMetadataTrusted(gitDir, fileUID, uidCache) {
				return dir
			}
			// Found a .git entry that failed trust checks: fail closed, do not walk above it.
			return ""
		}
		if dir == cleanWebRoot {
			reachedWebRoot = true
			break
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		// Stay inside cleanWebRoot during the primary search.
		rel, err := filepath.Rel(cleanWebRoot, parent)
		if err != nil || strings.HasPrefix(rel, "..") {
			break
		}
		dir = parent
	}
	if !reachedWebRoot {
		return ""
	}
	// Controlled monorepo ancestor fallback: when web_root points to a subdirectory
	// (e.g. <repo>/code/app-php or <repo>/public), inspect at most maxAncestorGitLevels
	// parent directories on the same filesystem without crossing symlinks, world-writable
	// directories, untrusted .git entries, or filesystem root.
	wrInfo, err := os.Lstat(cleanWebRoot)
	if err != nil {
		return ""
	}
	wrFID, ok := isSafeWorktreeSubdirInfo(wrInfo)
	if !ok || wrFID != webRootFID {
		return ""
	}
	cur := cleanWebRoot
	for level := 1; level <= maxAncestorGitLevels; level++ {
		parent := filepath.Dir(cur)
		if parent == cur || filepath.Dir(parent) == parent {
			break
		}
		pInfo, err := os.Lstat(parent)
		if err != nil {
			break
		}
		pFID, ok := isSafeWorktreeSubdirInfo(pInfo)
		if !ok || pFID.dev != webRootFID.dev {
			break
		}
		gitDir := filepath.Join(parent, ".git")
		if _, err := os.Lstat(gitDir); err == nil {
			if _, ok := isTrustedGitDirInfo(pInfo, fileUID, uidCache); !ok {
				return ""
			}
			if verifyGitMetadataTrusted(gitDir, fileUID, uidCache) {
				return parent
			}
			// Found an untrusted .git in an ancestor: fail closed, do not walk above it.
			return ""
		}
		cur = parent
	}
	return ""
}

func cleanGitEnv(repoRoot string) []string {
	keep := make([]string, 0, 12)
	for _, kv := range os.Environ() {
		name, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		switch name {
		case "PATH", "HOME", "LANG", "LC_ALL", "TZ":
			keep = append(keep, kv)
		}
	}
	return append(keep,
		"GIT_DIR="+filepath.Join(repoRoot, ".git"),
		"GIT_WORK_TREE="+repoRoot,
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_OPTIONAL_LOCKS=0",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_ALLOW_PROTOCOL=",
		"GIT_NO_REPLACE_OBJECTS=1",
	)
}

func loadGitRepoSnapshot(ctx context.Context, repoRoot string, totalBlobs *int) *gitRepoSnapshot {
	snap := &gitRepoSnapshot{}
	if totalBlobs != nil && *totalBlobs >= maxGitTotalBlobs {
		return snap
	}
	gitBin, err := exec.LookPath("git")
	if err != nil {
		return snap
	}
	cmdCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	baseArgs := []string{
		"-C", repoRoot,
		"-c", "safe.directory=" + repoRoot,
		"-c", "core.fsmonitor=false",
		"-c", "core.hooksPath=/dev/null",
		"-c", "core.sshCommand=/bin/false",
	}
	env := cleanGitEnv(repoRoot)

	// Resolve full 40-char HEAD SHA once and pin ls-tree to that exact commit hash.
	revCmd := exec.CommandContext(cmdCtx, gitBin, append(append([]string(nil), baseArgs...), "rev-parse", "--verify", "HEAD")...)
	revCmd.Env = env
	revOut, err := revCmd.Output()
	if err != nil {
		return snap
	}
	fullSHA := strings.TrimSpace(string(revOut))
	if !isHexString(fullSHA, 40, 40) {
		return snap
	}

	treeCmd := exec.CommandContext(cmdCtx, gitBin, append(append([]string(nil), baseArgs...), "ls-tree", "-r", "-z", fullSHA)...)
	treeCmd.Env = env
	pipe, err := treeCmd.StdoutPipe()
	if err != nil {
		return snap
	}
	if err := treeCmd.Start(); err != nil {
		return snap
	}
	raw, readErr := io.ReadAll(io.LimitReader(pipe, maxGitTreeBytes+1))
	if len(raw) > maxGitTreeBytes {
		cancel()
		_ = treeCmd.Wait()
		return snap
	}
	waitErr := treeCmd.Wait()
	if readErr != nil || waitErr != nil {
		return snap
	}

	blobs := make(map[string]string, 256)
	for len(raw) > 0 {
		if totalBlobs != nil && *totalBlobs >= maxGitTotalBlobs {
			return snap
		}
		idx := bytes.IndexByte(raw, 0)
		var entry []byte
		if idx < 0 {
			entry, raw = raw, nil
		} else {
			entry, raw = raw[:idx], raw[idx+1:]
		}
		tab := bytes.IndexByte(entry, '\t')
		if tab <= 0 || tab+1 >= len(entry) {
			continue
		}
		meta := strings.Fields(string(entry[:tab]))
		if len(meta) != 3 || meta[1] != "blob" || (meta[0] != "100644" && meta[0] != "100755") {
			continue
		}
		sha := meta[2]
		if !isHexString(sha, 40, 40) {
			continue
		}
		blobs[string(entry[tab+1:])] = sha
		if totalBlobs != nil {
			*totalBlobs++
		}
	}
	snap.ok = true
	snap.commit = fullSHA[:8]
	snap.blobs = blobs
	return snap
}

func isHexString(s string, minLen, maxLen int) bool {
	if len(s) < minLen || len(s) > maxLen {
		return false
	}
	for _, r := range s {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')) {
			return false
		}
	}
	return true
}
