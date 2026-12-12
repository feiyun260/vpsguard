package config

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestPinnedManifest(t *testing.T) {
	now := time.Unix(100, 0)
	good := `{"schema":1,"generation":2,"published":"1970-01-01T00:00:01Z","root":"/srv/site","static_dir":"/srv/site/static","files":[{"path":"asset.png","sha256":"` + strings.Repeat("a", 64) + `"}]}`
	for _, s := range []string{good, strings.Replace(good, "asset.png", "../asset.png", 1), strings.Replace(good, `"schema":1`, `"schema":0,"schema":1`, 1), strings.Replace(good, "1970", "2099", 1), good + `{}`} {
		q := QuarantineTarget{Root: "/srv/site", StaticDir: "/srv/site/static", ManifestSHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(s)))}
		_, _, e := q.ParseManifest([]byte(s), now)
		if (s == good) != (e == nil) {
			t.Errorf("unexpected validity: %v", e)
		}
	}
}
