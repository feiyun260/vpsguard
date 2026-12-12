package detector

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

var staticCases = map[string]bool{"file.PHp": true, "file.php81": true, "file.pht": true, "file.phtml": true, "file.phar": true, "file.jsp": true, "file.asp": true, "file.aspx": true, "file.php.png": true, "file.jpg.PHP": true, "dir.PHP/path.png": true, "sub/.user.ini": false, "photo.png": false, "photoXpng": false, "theme.min.css": false, "app.min.js": false, "icons.v2.woff2": false, "a.PHP.min.js": true, "sub/.private.js": false}

func TestStaticCandidate(t *testing.T) {
	for name, want := range staticCases {
		if StaticScript(name) != want {
			t.Error(name)
		}
	}
}
func TestStaticNginx(t *testing.T) {
	bin, e := exec.LookPath("nginx")
	if e != nil {
		t.Skip("nginx unavailable")
	}
	d, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	conf, e := filepath.Abs("../../deploy/nginx/static-guard.conf")
	if e != nil {
		t.Fatal(e)
	}
	for name := range staticCases {
		p := filepath.Join(d, "static", name)
		if e = os.MkdirAll(filepath.Dir(p), 0755); e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(p, []byte("fixture"), 0644); e != nil {
			t.Fatal(e)
		}
	}
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	addr := l.Addr().String()
	l.Close()
	path := filepath.Join(d, "nginx.conf")
	e = os.WriteFile(path, []byte(fmt.Sprintf(`daemon off; master_process off; error_log stderr; pid "%s/pid"; events {} http { access_log off; server { listen %s; root "%s"; include "%s"; location / { return	202; } } }`, d, addr, d, conf)), 0600)
	if e != nil {
		t.Fatal(e)
	}
	args := []string{"-p", d, "-c", path}
	if out, e := exec.Command(bin, append(args, "-t")...).CombinedOutput(); e != nil {
		t.Fatalf("%s: %v", out, e)
	}
	cmd := exec.Command(bin, args...)
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	client := http.Client{Timeout: time.Second}
	check := func(name string, want int) {
		t.Helper()
		var r *http.Response
		for i := 0; i < 50; i++ {
			r, e = client.Get("http://" + addr + name)
			if e == nil {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if e != nil {
			t.Fatal(e)
		}
		defer r.Body.Close()
		b, e := io.ReadAll(r.Body)
		if e != nil || r.StatusCode != want || (want == 200 && string(b) != "fixture") {
			t.Fatalf("%s: %d", name, r.StatusCode)
		}
	}
	check("/outside", 202)
	for n := range staticCases {
		want := 404
		if n == "photo.png" || n == "theme.min.css" || n == "app.min.js" || n == "icons.v2.woff2" {
			want = 200
		}
		check("/static/"+n, want)
	}
}
