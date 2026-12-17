package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"vpsguard/internal/config"
	"vpsguard/internal/model"
)

func TestSensitiveProbeCooldownSeparatesSuccessfulResponses(t *testing.T) {
	now := time.Now()
	for _, ip := range []string{"198.51.100.1", ""} {
		for _, status := range []int{500, 0} {
			t.Run(fmt.Sprintf("ip=%t/status=%d", ip != "", status), func(t *testing.T) {
				failed := model.Event{Rule: "SENSITIVE_PROBE", TargetIP: ip, Evidence: &model.EventEvidence{Status: status}}
				success := failed
				success.Evidence = &model.EventEvidence{Status: 200}
				if got := Key(failed); got != "SENSITIVE_PROBE|unblocked|"+ip {
					t.Fatalf("failed response key: %q", got)
				}
				if got := Key(success); got != "SENSITIVE_PROBE|2xx|"+ip {
					t.Errorf("successful response key: %q", got)
				}
				last := make(map[string]time.Time)
				if got := Filter([]model.Event{failed}, last, time.Minute, now); len(got) != 1 {
					t.Fatal("first failed probe was filtered")
				}
				got := Filter([]model.Event{failed, success, success}, last, time.Minute, now.Add(time.Second))
				if len(got) != 1 || got[0].Evidence.Status != 200 {
					t.Fatalf("only the first 2xx probe should pass: %+v", got)
				}
			})
		}
	}
}

func TestCooldownAndMergedDelivery(t *testing.T) {
	now := time.Now()
	last := make(map[string]time.Time)
	a := model.Event{Rule: "SQLI", TargetIP: "192.0.2.5", Severity: model.P0, Message: "first"}
	b := model.Event{Rule: "RCE", TargetIP: a.TargetIP, Severity: model.P0, Message: "second"}
	c := model.Event{Rule: a.Rule, TargetIP: "192.0.2.6", Severity: model.P0, Message: "third"}
	selected := Filter([]model.Event{a, a, b, c}, last, time.Minute, now)
	if len(selected) != 3 || len(Filter([]model.Event{a}, last, time.Minute, now.Add(time.Second))) != 0 ||
		len(Filter([]model.Event{a}, last, time.Minute, now.Add(time.Minute))) != 1 {
		t.Fatal("cooldown keys or expiry are incorrect")
	}
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var got struct{ Events []model.Event }
		if r.Method != "POST" || json.NewDecoder(r.Body).Decode(&got) != nil || len(got.Events) != 3 {
			t.Errorf("expected one combined POST with three events")
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	if err := Send(context.Background(), []config.Channel{{Type: "webhook", URL: server.URL}}, selected, now); err != nil || calls.Load() != 1 {
		t.Fatalf("merged delivery calls=%d err=%v", calls.Load(), err)
	}
}

type transportFunc func(*http.Request) (*http.Response, error)

func (f transportFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestChannelFormatsAndRedirects(t *testing.T) {
	at := time.Unix(1800000000, 0)
	e := model.Event{Rule: "TEST", Severity: model.P2, Message: "quoted \"example\""}
	events := []model.Event{e}
	var leaked atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/external", http.StatusTemporaryRedirect)
			return
		}
		var payload map[string]any
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("invalid %s JSON: %v", r.URL.Path, err)
			return
		}
		switch r.URL.Path {
		case "/feishu":
			const secret = "synthetic-test-value"
			timestamp := strconv.FormatInt(at.Unix(), 10)
			algorithm := hmac.New(sha256.New, []byte(timestamp+"\n"+secret))
			want := base64.StdEncoding.EncodeToString(algorithm.Sum(nil))
			card, ok := payload["card"].(map[string]any)
			if payload["timestamp"] != timestamp || payload["sign"] != want || payload["msg_type"] != "interactive" || !ok || card["schema"] != "2.0" {
				t.Errorf("invalid Feishu interactive card signature or body: %#v", payload)
			}
			fmt.Fprint(w, `{"code":0}`)
		case "/sms":
			if !strings.Contains(r.URL.Query().Get("body"), e.Message) || !strings.Contains(r.Header.Get("X-Message"), e.Message) ||
				!strings.Contains(fmt.Sprint(payload["text"]), e.Message) {
				t.Error("SMS URL, header or JSON expansion failed")
			}
			w.WriteHeader(http.StatusNoContent)
		case "/botexample/sendMessage":
			if payload["chat_id"] != "example-room" || !strings.Contains(fmt.Sprint(payload["text"]), e.Message) {
				t.Error("invalid Telegram payload")
			}
			fmt.Fprint(w, `{"ok":true}`)
		case "/slack":
			if payload["text"] == nil {
				t.Error("missing Slack text")
			}
		case "/ding", "/wecom":
			if payload["msgtype"] != "text" || payload["text"] == nil {
				t.Error("missing channel text")
			}
			fmt.Fprint(w, `{"errcode":0}`)
		case "/external":
			leaked.Add(1)
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
		}
	}))
	defer server.Close()
	client := Client()
	client.Transport = transportFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == "api.telegram.org" {
			rewrite, err := http.NewRequestWithContext(r.Context(), r.Method, server.URL+r.URL.Path, r.Body)
			if err != nil {
				return nil, err
			}
			rewrite.Header = r.Header.Clone()
			r = rewrite
		}
		return http.DefaultTransport.RoundTrip(r)
	})
	for _, channel := range []config.Channel{
		{Type: "feishu", URL: server.URL + "/feishu", Secret: "synthetic-test-value"},
		{Type: "sms", URL: server.URL + "/sms?body={{message}}", Headers: map[string]string{"X-Message": "{{message}}"}, Body: `{"text":"{{message}}"}`},
		{Type: "telegram", Token: "example", ChatID: "example-room"},
		{Type: "webhook", URL: server.URL + "/ding", Format: "dingtalk"},
		{Type: "webhook", URL: server.URL + "/wecom", Format: "wecom"},
		{Type: "webhook", URL: server.URL + "/slack", Format: "slack"},
	} {
		if err := send(context.Background(), client, channel, events, at); err != nil {
			t.Errorf("%s/%s: %v", channel.Type, channel.Format, err)
		}
	}
	if err := send(context.Background(), client, config.Channel{Type: "webhook", URL: server.URL + "/redirect"}, events, at); err == nil || leaked.Load() != 0 {
		t.Fatalf("redirect protection failure: %v", err)
	}
}

func TestSMSEmptyBodyUsesDefaultForFormAndRaw(t *testing.T) {
	event := model.Event{Rule: "TEST", Severity: model.P2, Message: "A+B & C"}
	events := []model.Event{event}
	want := strings.Join(strings.Fields(summary(events)), " ")
	for _, tc := range []struct {
		format, contentType string
	}{
		{"form", "application/x-www-form-urlencoded"},
		{"raw", "text/plain; charset=utf-8"},
	} {
		t.Run(tc.format, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, err := io.ReadAll(r.Body)
				if err != nil {
					t.Errorf("read SMS body: %v", err)
				}
				if got := r.Header.Get("Content-Type"); got != tc.contentType {
					t.Errorf("content type = %q, want %q", got, tc.contentType)
				}
				got := string(body)
				if tc.format == "form" {
					values, err := url.ParseQuery(got)
					if err != nil || len(values) != 1 {
						t.Errorf("invalid default form body: %q (%v)", got, err)
					}
					got = values.Get("message")
				}
				if got != want {
					t.Errorf("message = %q, want %q", got, want)
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			defer server.Close()

			channel := config.Channel{Type: "sms", Format: tc.format, URL: server.URL}
			if err := Send(t.Context(), []config.Channel{channel}, events, time.Now()); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestHMACSMSCanonicalAndDelivery(t *testing.T) {
	at := time.Unix(1800000000, 0)
	var mu sync.Mutex
	var received []map[string]any
	reply := `{"success":false,"huge":1e9999}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		dec := json.NewDecoder(r.Body)
		dec.UseNumber()
		var p map[string]any
		if err := dec.Decode(&p); err != nil {
			t.Error(err)
		}
		mu.Lock()
		received = append(received, p)
		response := reply
		mu.Unlock()
		_, _ = w.Write([]byte(response))
	}))
	defer srv.Close()
	ch := config.Channel{Type: "sms", Format: "hmac-json", URL: srv.URL, Secret: "demo-" + "secret", Body: `{"signature":"stale","timestamp":1,"nonce":"fixed","requestId":"fixed-id","nested":{"b":9007199254740993,"a":"{{node}}","quoted":"{{rule}}"}}`}
	ev := []model.Event{{NodeID: "<>&中文", Rule: "line\"one\ntwo"}}
	for range 2 {
		if err := send(context.Background(), srv.Client(), ch, ev, at); err == nil {
			t.Fatal("success:false accepted")
		}
	}
	mu.Lock()
	reply = `{"ok":false,"huge":1e9999}`
	mu.Unlock()
	if err := send(context.Background(), srv.Client(), ch, ev, at); err == nil {
		t.Fatal("ok:false accepted")
	}
	mu.Lock()
	reply = "accepted"
	mu.Unlock()
	if err := send(context.Background(), srv.Client(), ch, ev, at); err != nil {
		t.Fatalf("non-JSON 2xx response: %v", err)
	}
	mu.Lock()
	collected := append([]map[string]any(nil), received...)
	mu.Unlock()
	if len(collected) != 4 {
		t.Fatal("missing requests")
	}
	first, second := collected[0], collected[1]
	if first["nonce"] == second["nonce"] || first["requestId"] == second["requestId"] || first["nonce"] == "fixed" || first["requestId"] == "fixed-id" || first["signature"] == "stale" || first["timestamp"] != json.Number("1800000000") {
		t.Fatal("dynamic fields not regenerated")
	}
	for _, p := range collected {
		sig := p["signature"].(string)
		delete(p, "signature")
		var raw bytes.Buffer
		encoder := json.NewEncoder(&raw)
		encoder.SetEscapeHTML(false)
		if err := encoder.Encode(p); err != nil {
			t.Fatal(err)
		}
		canonical := bytes.TrimSuffix(raw.Bytes(), []byte("\n"))
		mac := hmac.New(sha256.New, []byte("demo-secret"))
		mac.Write(canonical)
		if sig != fmt.Sprintf("%x", mac.Sum(nil)) || !bytes.Contains(canonical, []byte(`<>&中文`)) || !bytes.Contains(canonical, []byte(`9007199254740993`)) || !bytes.Contains(canonical, []byte(`line\"one\ntwo`)) {
			t.Fatalf("incorrect signed payload: %s", canonical)
		}
	}
}

func TestHMACSMSRejectsURLTemplateAndDuplicateJSON(t *testing.T) {
	ch := config.Channel{Type: "sms", Format: "hmac-json", URL: "https://sms.example.com/{{node}}", Secret: "demo-" + "secret", Body: `{}`}
	if err := SendChannelSafe(context.Background(), ch, []model.Event{{NodeID: "example"}}, time.Now(), nil); err == nil {
		t.Fatal("accepted URL template")
	}
	ch.URL = "https://sms.example.com/api/v1/messages/send"
	ch.Body = `{"x":1,"x":2}`
	if err := send(context.Background(), Client(), ch, []model.Event{{}}, time.Now()); err == nil {
		t.Fatal("accepted duplicate keys")
	}
}

func TestSMSURLUsesRenderedAllowlist(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer srv.Close()
	ch := config.Channel{Type: "sms", Format: "json", URL: srv.URL + "/{{node}}"}
	err := SendChannelSafe(context.Background(), ch, []model.Event{{NodeID: "outside"}}, time.Now(), []string{srv.URL + "/node1"})
	if err == nil || hits.Load() != 0 {
		t.Fatal("rendered endpoint bypassed allowlist")
	}
	ch.URL = srv.URL + "/{{node}}"
	err = SendChannelSafe(context.Background(), ch, []model.Event{{NodeID: "node1"}}, time.Now(), []string{srv.URL + "/node1"})
	if err != nil || hits.Load() != 1 {
		t.Fatalf("valid rendered endpoint: %v", err)
	}
}

func TestHMACSMSExactResponseKeys(t *testing.T) {
	for _, reply := range []string{`{"success":false,"SUCCESS":true}`, `{"ok":false,"OK":true}`} {
		t.Run(reply, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(reply)) }))
			defer srv.Close()
			ch := config.Channel{Type: "sms", Format: "hmac-json", URL: srv.URL, Secret: "demo-" + "secret", Body: `{}`}
			if err := send(context.Background(), srv.Client(), ch, []model.Event{{}}, time.Now()); err == nil {
				t.Fatal("explicit rejection accepted")
			}
		})
	}
}

func TestFeishuCardSchemaSemanticsAndAppDelivery(t *testing.T) {
	at := time.Unix(1800000000, 0).UTC()

	// 1. Header semantic color mapping
	p0Card := buildFeishuCard([]model.Event{{Severity: model.P0, Rule: "SQLI", NodeID: "node-1", TargetIP: "198.51.100.1", Message: "bad `sql` *drop*", Evidence: &model.EventEvidence{Method: "POST", Status: 200, Path: "/manage/report/goods", UniformFallback: true}}}, at, "https://hub.example.com")
	if p0Card["schema"] != "2.0" {
		t.Fatalf("expected schema 2.0, got %#v", p0Card["schema"])
	}
	header := p0Card["header"].(map[string]any)
	if header["template"] != "red" {
		t.Fatalf("P0 template = %v, want red", header["template"])
	}
	body := p0Card["body"].(map[string]any)
	elems := body["elements"].([]map[string]any)
	// Must include metrics + hr + event + hr + button column_set
	if len(elems) != 5 || elems[4]["tag"] != "column_set" {
		t.Fatalf("expected 5 elements ending with column_set button, got %d (%#v)", len(elems), elems)
	}
	eventMD := elems[2]["content"].(string)
	if strings.Contains(eventMD, "`sql`") || !strings.Contains(eventMD, "SQL 注入") || !strings.Contains(eventMD, "/manage/report/goods") || !strings.Contains(eventMD, "统一回退响应") {
		t.Fatalf("unexpected event markdown: %q", eventMD)
	}

	depCard := buildFeishuCard([]model.Event{{Severity: model.P0, Rule: "WEBSHELL_DROP", NodeID: "node-3", Message: "changed", Evidence: &model.EventEvidence{Path: "app/pay.php", FileOwner: "root", DeployVerified: true, GitCommit: "40395d26"}}}, at, "")
	depMD := depCard["body"].(map[string]any)["elements"].([]map[string]any)[2]["content"].(string)
	if !strings.Contains(depMD, "已验 git 干净 (40395d26 · root)") {
		t.Fatalf("expected verified git deploy metadata in card: %q", depMD)
	}

	p1Card := buildFeishuCard([]model.Event{{Severity: model.P1, Rule: "ADMIN_BRUTE", NodeID: "node-2"}}, at, "http://insecure.example.com")
	if p1Card["header"].(map[string]any)["template"] != "orange" {
		t.Fatalf("P1 template want orange")
	}
	// Non-https dashboardURL must NOT produce a button.
	p1Elems := p1Card["body"].(map[string]any)["elements"].([]map[string]any)
	for _, el := range p1Elems {
		if el["tag"] == "column_set" {
			t.Fatal("non-https dashboard URL must not render open_url button")
		}
	}

	testCard := buildFeishuCard([]model.Event{{Severity: model.P2, Rule: "TEST_NOTIFY", NodeID: "hub", Message: "ok"}}, at, "")
	if testCard["header"].(map[string]any)["template"] != "green" {
		t.Fatalf("TEST_NOTIFY template want green")
	}

	// 2. Overflow folding (>8 events)
	many := make([]model.Event, 12)
	for i := range many {
		many[i] = model.Event{Severity: model.P0, Rule: "SQLI", NodeID: fmt.Sprintf("node-%d", i%5+1), Message: "alert"}
	}
	manyCard := buildFeishuCard(many, at, "")
	manyJSON, _ := json.Marshal(manyCard)
	if !strings.Contains(string(manyJSON), "其余 **4** 条事件已折叠") {
		t.Fatalf("expected overflow summary for 12 events: %s", manyJSON)
	}

	// 3. End-to-end Feishu App interactive card delivery
	var gotMsg map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/open-apis/auth/v3/tenant_access_token/internal":
			_, _ = w.Write([]byte(`{"code":0,"tenant_access_token":"t-demo"}`))
		case "/open-apis/im/v1/messages":
			if r.URL.Query().Get("receive_id_type") != "chat_id" || r.Header.Get("Authorization") != "Bearer t-demo" {
				http.Error(w, "bad auth", http.StatusUnauthorized)
				return
			}
			_ = json.NewDecoder(r.Body).Decode(&gotMsg)
			_, _ = w.Write([]byte(`{"code":0}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	ch := config.Channel{Type: "feishu", Format: "app", Token: "fake-app-id", Secret: "fake-app-secret", ChatID: "oc_testroom"}
	if err := sendWithBase(context.Background(), srv.Client(), srv.URL, ch, []model.Event{{Severity: model.P0, Rule: "RCE", NodeID: "node-1", Message: "shell probe"}}, at, "https://hub.example.com"); err != nil {
		t.Fatalf("feishu app interactive send failed: %v", err)
	}
	if gotMsg["msg_type"] != "interactive" || gotMsg["receive_id"] != "oc_testroom" {
		t.Fatalf("unexpected feishu app message envelope: %#v", gotMsg)
	}
	var parsedCard map[string]any
	if err := json.Unmarshal([]byte(gotMsg["content"]), &parsedCard); err != nil || parsedCard["schema"] != "2.0" {
		t.Fatalf("invalid interactive card JSON in content: %v %s", err, gotMsg["content"])
	}
}

func TestFeishuCardSecurityOrderingAndLargeAppReply(t *testing.T) {
	at := time.Unix(1800000000, 0).UTC()

	// 1. Mixed severities: 8 leading P2 events must NOT crowd out a trailing P0 event.
	mixed := make([]model.Event, 0, 9)
	for i := 0; i < 8; i++ {
		mixed = append(mixed, model.Event{Severity: model.P2, Rule: "SCAN_404", NodeID: fmt.Sprintf("node-%d", i+1), Message: "noise"})
	}
	mixed = append(mixed, model.Event{
		Severity: model.P0,
		Rule:     "RCE",
		NodeID:   "node-critical",
		TargetIP: "203.0.113.9",
		Message:  "<at id=\"all\">everyone</at> shell probe",
		Evidence: &model.EventEvidence{
			Method: "GET",
			Status: 200,
			Path:   "/api/v1/login;jsessionid=SECRET123?user=alice&session=abc#frag",
		},
	})
	card := buildFeishuCard(mixed, at, "https://hub.example.com")
	if card["header"].(map[string]any)["template"] != "red" {
		t.Fatalf("mixed P2+P0 card template = %v, want red", card["header"].(map[string]any)["template"])
	}
	elems := card["body"].(map[string]any)["elements"].([]map[string]any)
	firstEventMD := elems[2]["content"].(string)
	if !strings.Contains(firstEventMD, "node-critical") || !strings.Contains(firstEventMD, "203.0.113.9") {
		t.Fatalf("P0 event was not prioritized first: %q", firstEventMD)
	}
	// Path query, fragment, and matrix params must be stripped; <at> tags must be neutralized.
	for _, leaked := range []string{"SECRET123", "user=alice", "session=abc", "#frag", "<at"} {
		if strings.Contains(firstEventMD, leaked) {
			t.Fatalf("sensitive or unsafe token %q leaked into card markdown: %q", leaked, firstEventMD)
		}
	}
	if !strings.Contains(firstEventMD, "路径：`/api/v1/login`（含查询参数，详情见看台）") {
		t.Fatalf("sanitized base path with query hint missing: %q", firstEventMD)
	}
	// Plain path without query string must not carry the query hint.
	plainCard := buildFeishuCard([]model.Event{{
		At: at, NodeID: "node-1", Rule: "RCE", Severity: model.P0,
		Message:  "Code execution signature in HTTP request",
		Evidence: &model.EventEvidence{Method: "GET", Status: 200, Path: "/"},
	}}, at, "")
	plainMD := plainCard["body"].(map[string]any)["elements"].([]map[string]any)[2]["content"].(string)
	if !strings.Contains(plainMD, "路径：`/`") || strings.Contains(plainMD, "含查询参数") {
		t.Fatalf("plain path should not carry query hint: %q", plainMD)
	}
	if feishuPathHasQuery("/#frag?notquery") || feishuPathHasQuery("/?") || !feishuPathHasQuery("/?p=/&s=1") {
		t.Fatalf("feishuPathHasQuery edge cases failed")
	}

	// 2. feishuSanitizePath strips URL userinfo/host, query, percent-encoded credentials, and JWT segments.
	fullURL := (&url.URL{Scheme: "https", User: url.UserPassword("u", "p"), Host: "example.com", Path: "/admin/eyJaaa.bbb.ccc", RawQuery: "k=v"}).String()
	if got := feishuSanitizePath(fullURL, 96); got != "/admin/[redacted]" {
		t.Fatalf("feishuSanitizePath(full url+jwt) = %q, want /admin/[redacted]", got)
	}
	fullURLEncoded := "https://" + "example.com/a%3Fb/c%23d/e%3Bf"
	if got := feishuSanitizePath(fullURLEncoded, 96); got != "/[redacted]/[redacted]/[redacted]" {
		t.Fatalf("feishuSanitizePath(full url encoded delimiters) = %q, want /[redacted]/[redacted]/[redacted]", got)
	}
	malformedURL := "https://" + "u" + ":" + "p@[bad/secret@tail"
	if got := feishuSanitizePath(malformedURL, 96); got != "[redacted]" {
		t.Fatalf("feishuSanitizePath(malformed url) = %q, want [redacted]", got)
	}
	if got := feishuSanitizePath("https:///secret/path", 96); got != "[redacted]" {
		t.Fatalf("feishuSanitizePath(hostless url) = %q, want [redacted]", got)
	}
	if got := feishuSanitizePath("https:opaque/secret", 96); got != "[redacted]" {
		t.Fatalf("feishuSanitizePath(opaque url) = %q, want [redacted]", got)
	}
	if got := feishuSanitizePath("data:text/plain,secret", 96); got != "[redacted]" {
		t.Fatalf("feishuSanitizePath(data scheme) = %q, want [redacted]", got)
	}
	schemeRel := (&url.URL{User: url.UserPassword("u", "p"), Host: "example.com", Path: "/reset/token=xyz/ok"}).String()
	if got := feishuSanitizePath(schemeRel, 96); got != "/reset/[redacted]/ok" {
		t.Fatalf("feishuSanitizePath(scheme-relative) = %q, want /reset/[redacted]/ok", got)
	}
	for _, tc := range []struct {
		in   string
		want string
	}{
		{"/api/v1/auth/password=fake-path-pass/next", "/api/v1/auth/[redacted]/next"},
		{"/api/v1/auth/password%3Dfake-path-pass/next", "/api/v1/auth/[redacted]/next"},
		{"/api/v1/u%40example.com/profile", "/api/v1/[redacted]/profile"},
		{"/api/v1/reset/eyJaaa%2Ebbb%2Eccc", "/api/v1/reset/[redacted]"},
		{"/api/v1/reset/eyJtruncatedpayload...", "/api/v1/reset/[redacted]"},
		{"/api/v1/reset/eyJaaa%2Ebbb%ZZ", "/api/v1/reset/[redacted]"},
		{"/api/v1/reset/%65yJaaa%2Ebbb%ZZ", "/api/v1/reset/[redacted]"},
		{"/api/v1/login%3Fnext", "/api/v1/[redacted]"},
		{"/api/v1/login%23anchor", "/api/v1/[redacted]"},
		{"/api/v1/bad%ZZpassword%3D123/next", "/api/v1/[redacted]/next"},
		{"/manage/report/goods", "/manage/report/goods"},
	} {
		if got := feishuSanitizePath(tc.in, 96); got != tc.want {
			t.Fatalf("feishuSanitizePath(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	// 2b. Actual detector/engine/firewall rules have localized labels.
	for _, tc := range []struct {
		rule string
		want string
	}{
		{"SSH_KEY_ADDED", "SSH 公钥新增"},
		{"SSH_UNKNOWN_KEY", "SSH 未知公钥登录"},
		{"SSH_PASSWORD_LOGIN", "SSH 密码登录"},
		{"BAN_FUSE", "封禁熔断触发"},
		{"HUB_ALLOWLIST_INVALID", "白名单同步异常"},
		{"EVENT_LIMIT", "单轮事件超限"},
		{"MANUAL_BAN", "手动封禁"},
	} {
		if got := feishuRuleLabel(tc.rule); got != tc.want {
			t.Fatalf("feishuRuleLabel(%q) = %q, want %q", tc.rule, got, tc.want)
		}
	}

	// 3. truncate() must strictly respect maximum byte length and valid UTF-8 (including invalid input bytes).
	for _, tc := range []struct {
		in  string
		max int
	}{
		{"abcdef", 5},
		{"abcdef", 3},
		{"abcdef", 2},
		{"你好世界测试字符串", 10},
		{"你好世界测试字符串", 5},
		{"你好世界测试字符串", 2},
		{strings.Repeat("汉", 100), 260},
		{"\xff\xfeabc", 16},
		{"abc\xff\xfe" + strings.Repeat("x", 20), 8},
	} {
		out := truncate(tc.in, tc.max)
		if len(out) > tc.max {
			t.Fatalf("truncate(%q, %d) returned %d bytes (%q), exceeds max", tc.in, tc.max, len(out), out)
		}
		if !utf8.ValidString(out) {
			t.Fatalf("truncate(%q, %d) returned invalid UTF-8: %q", tc.in, tc.max, out)
		}
	}

	// 4. Feishu App API large (>12 KiB) echoed card response must still succeed.
	eight := make([]model.Event, 8)
	for i := range eight {
		eight[i] = model.Event{
			Severity: model.P0,
			Rule:     "SQLI",
			NodeID:   fmt.Sprintf("node-%d", i+1),
			TargetIP: fmt.Sprintf("203.0.113.%d", i+10),
			Message:  strings.Repeat("sql-injection-attempt-", 10),
		}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/open-apis/auth/v3/tenant_access_token/internal":
			_, _ = w.Write([]byte(`{"code":0,"tenant_access_token":"t-large"}`))
		case "/open-apis/im/v1/messages":
			var req map[string]string
			_ = json.NewDecoder(r.Body).Decode(&req)
			// Simulate Feishu echoing the card content plus padding (>12 KiB total, above old 8 KiB cap).
			echo := map[string]any{
				"code": 0,
				"msg":  "success",
				"data": map[string]any{
					"message_id": "om_large_reply",
					"body": map[string]any{
						"content": req["content"] + strings.Repeat(" ", 12*1024),
					},
				},
			}
			_ = json.NewEncoder(w).Encode(echo)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	ch := config.Channel{Type: "feishu", Format: "app", Token: "fake-app-id", Secret: "fake-app-secret", ChatID: "oc_testroom"}
	if err := sendWithBase(context.Background(), srv.Client(), srv.URL, ch, eight, at, "https://hub.example.com"); err != nil {
		t.Fatalf("feishu app send failed on large (>12 KiB) echo response: %v", err)
	}
}

func TestFeishuCardIncludesTargetGeoAndEscapesMarkdown(t *testing.T) {
	ev := model.Event{
		At:        time.Date(2026, 12, 9, 19, 44, 46, 0, time.UTC),
		Rule:      "SQLI",
		Severity:  model.P0,
		NodeID:    "节点A (node-1)",
		TargetIP:  "203.0.113.9",
		TargetGeo: "中国香港 · 中国电信 *Corp*",
		Message:   "SQL injection signature in HTTP request",
	}
	card := buildFeishuCard([]model.Event{ev}, ev.At, "")
	raw, err := json.Marshal(card)
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	if !strings.Contains(s, "来源：`203.0.113.9`（中国香港 · 中国电信 \\\\*Corp\\\\*）") {
		t.Fatalf("expected sanitized target geo in Feishu card, got: %s", s)
	}
	// TargetGeo must NOT serialize over JSON wire format (json:"-").
	evJSON, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(evJSON), "中国电信") {
		t.Fatalf("TargetGeo must not serialize into wire JSON: %s", string(evJSON))
	}
}

func TestFeishuCardLocalizedSecurityMessages(t *testing.T) {
	for _, tc := range []struct {
		rule, message, want string
		severity            model.Severity
		status              int
	}{
		{"SQLI", "SQL injection signature in HTTP request", "返回了 200，无法确认请求已被拦截", model.P0, 200},
		{"RCE", "Code execution signature in HTTP request", "请立即核查", model.P0, 500},
		{"BAN_FUSE", "Automatic and manual bans paused after reaching a rate or active-record limit", "暂停新增自动和手动封禁。请立即检查是否出现集中扫描或规则误封", model.P0, 0},
		{"HUB_ALLOWLIST_INVALID", "Hub allowlist missing or invalid: live bans suspended until a verified sync", "已暂停新增实际封禁", model.P0, 0},
		{model.ScanSwarm, "Blocked and live-banned scan wave: fixture", "尚未确认全部拦截并封禁", model.P0, 0},
		{"WEBSHELL_DROP", `Recently changed executable script contains a dangerous function: "fixtures/check.php"`, "发现可能是木马的脚本", model.P0, 0},
		{"SSH_UNKNOWN_KEY", "SSH accepted a public key without a matching allowlisted fingerprint", "SSH 已接受未列入白名单的公钥", model.P0, 0},
		{"SSH_BRUTE", "Repeated SSH authentication failures", "SSH 多次登录失败", model.P1, 0},
		{"ADMIN_BRUTE", "Repeated POST requests to an administrative login", "同一来源多次向后台登录页提交请求", model.P1, 403},
		{"SENSITIVE_PROBE", "Repeated requests for sensitive files", "同一来源反复探测敏感文件", model.P1, 302},
		{"SCAN_404", "Repeated HTTP 403/404 responses", "同一来源反复扫描网站路径", model.P1, 404},
		{"NODE_OFFLINE", "No heartbeat received within the configured interval", "节点已超过心跳时限未上报", model.P1, 0},
		{"SSH_PASSWORD_LOGIN", "SSH accepted a password while key-only access is expected", "SSH 已接受密码登录", model.P0, 0},
		{"SSH_KEY_ADDED", "Unallowlisted authorized_keys addition: fixture", "发现未列入白名单的 SSH 授权公钥", model.P0, 0},
		{"EVENT_LIMIT", "Findings exceeded the per-round event limit", "本轮发现的事件超过记录上限", model.P0, 0},
		{"WEB_SCAN_LIMIT", "Web scan incomplete: 1 root(s) exceeded the entry cap; configure narrower web_roots", "部分目录达到文件扫描上限", model.P2, 0},
		{model.StaticQuarantine, "record=fixture action=observe_only result=observe_only count=1", "在看板查看处置记录", model.P0, 0},
		{"MANUAL_BAN", "manual ban fixture", "探针收到人工封禁操作", model.P2, 0},
		{"TEST_NOTIFY", "VPSGuard notification test", "飞书通知通道可用", model.P2, 0},
	} {
		t.Run(tc.rule, func(t *testing.T) {
			ev := model.Event{Rule: tc.rule, Severity: tc.severity, Message: tc.message, Evidence: &model.EventEvidence{Status: tc.status}}
			card := buildFeishuCard([]model.Event{ev}, time.Now(), "")
			event := card["body"].(map[string]any)["elements"].([]map[string]any)[2]["content"].(string)
			if !strings.Contains(event, tc.want) || strings.Contains(event, tc.message) {
				t.Errorf("unexpected event text: %s", event)
			}
			if tc.severity == model.P0 && card["header"].(map[string]any)["template"] != "red" {
				t.Errorf("P0 card lost its red header: %v", card["header"])
			}
		})
	}
}

func TestFeishuBlockedWaveCannotCrowdOutP0(t *testing.T) {
	wave := model.Event{
		Rule: model.ScanSwarm, Severity: model.P0,
		Swarm: &model.ScanSwarmSummary{
			BlockedAndBanned: true, Window: 90 * time.Minute, SourceCount: 2,
			Rules: []string{"RCE", "SQLI"}, Statuses: []string{"403", "444"},
			Paths: []string{"/fixture/example%3Dplaceholder/check?fixture=omitted"}, PathCount: 1,
		},
	}
	events := make([]model.Event, 9)
	for i := range events[:8] {
		events[i] = wave
	}
	events[8] = model.Event{Rule: "BAN_FUSE", Severity: model.P0}
	card := buildFeishuCard(events, time.Now(), "")
	if card["header"].(map[string]any)["template"] != "red" {
		t.Fatalf("verified wave changed the mixed P0 card color: %v", card["header"])
	}
	elements := card["body"].(map[string]any)["elements"].([]map[string]any)
	if first := elements[2]["content"].(string); !strings.Contains(first, "[P0] 封禁熔断触发") {
		t.Fatalf("the P0 event should appear before verified waves: %s", first)
	}
	waveMD := elements[3]["content"].(string)
	for _, want := range []string{"[P2]", "1 小时 30 分钟", "403、444", "/fixture/[redacted]/check"} {
		if !strings.Contains(waveMD, want) {
			t.Errorf("missing %q in %s", want, waveMD)
		}
	}
	if strings.Contains(waveMD, "placeholder") || strings.Contains(waveMD, "fixture=omitted") {
		t.Errorf("path was not redacted: %s", waveMD)
	}
}

func TestFeishuFusedBlockedWave(t *testing.T) {
	ev := model.Event{Rule: model.ScanSwarm, Severity: model.P0, Swarm: &model.ScanSwarmSummary{
		BlockedDuringFuse: true, Window: time.Hour, SourceCount: 2, Rules: []string{"SQLI"}, Statuses: []string{"403", "444"},
	}}
	card := buildFeishuCard([]model.Event{ev}, time.Now(), "")
	if card["header"].(map[string]any)["template"] != "blue" {
		t.Fatalf("expected a blue fuse digest: %v", card["header"])
	}
	event := card["body"].(map[string]any)["elements"].([]map[string]any)[2]["content"].(string)
	for _, want := range []string{"[P2] 熔断期拦截汇总", "403、444 拦截", "未自动拉黑", "请关注封禁恢复"} {
		if !strings.Contains(event, want) {
			t.Errorf("missing %q in %s", want, event)
		}
	}
	if strings.Contains(event, "已实时封禁") || strings.Contains(event, "暂无需处理") {
		t.Errorf("fuse digest falsely implies bans were applied: %s", event)
	}
}

func TestRootTraversal400CooldownAndFeishuMessage(t *testing.T) {
	now := time.Now().UTC()
	blocked403 := model.Event{
		Rule: "RCE", Severity: model.P0, TargetIP: "198.51.100.42",
		Evidence: &model.EventEvidence{Method: "GET", Path: "/index.php?s=invokefunction", Status: 403, Bytes: 146},
	}
	confirmed400 := model.Event{
		Rule: "RCE", Severity: model.P0, TargetIP: "198.51.100.42",
		Evidence: &model.EventEvidence{Method: "GET", Path: "/static/..%2F..%2F..%2F..%2F..%2F..%2Fetc%2Fpasswd", Status: 400, Bytes: 150},
	}
	generic400 := model.Event{
		Rule: "RCE", Severity: model.P0, TargetIP: "198.51.100.42",
		Evidence: &model.EventEvidence{Method: "GET", Path: "/index.php?s=invokefunction", Status: 400, Bytes: 150},
	}
	if got := Key(blocked403); got != "RCE|blocked|198.51.100.42" {
		t.Fatalf("403 Key = %q, want RCE|blocked|198.51.100.42", got)
	}
	if got := Key(confirmed400); got != "RCE|blocked_400|198.51.100.42" {
		t.Fatalf("confirmed 400 Key = %q, want RCE|blocked_400|198.51.100.42", got)
	}
	if got := Key(generic400); got != "RCE|unconfirmed|198.51.100.42" {
		t.Fatalf("generic 400 Key = %q, want RCE|unconfirmed|198.51.100.42", got)
	}
	// Verify 403, confirmed 400, and generic 400 do not cool down one another for the same IP.
	last := map[string]time.Time{}
	selected := Filter([]model.Event{blocked403, confirmed400, generic400}, last, 5*time.Minute, now)
	if len(selected) != 3 {
		t.Fatalf("expected all 3 distinct RCE cooldown buckets to pass Filter, got %d", len(selected))
	}
	if got := feishuRequestOutcome(confirmed400); got != "服务器返回 400，已拒绝该请求。" {
		t.Fatalf("confirmed 400 feishuRequestOutcome = %q", got)
	}
	if got := feishuRequestOutcome(generic400); got != "服务器返回了 400，无法确认请求已被拦截。" {
		t.Fatalf("generic 400 feishuRequestOutcome = %q", got)
	}
}
