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

	"vpsguard/internal/config"
	"vpsguard/internal/model"
)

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
			if payload["timestamp"] != timestamp || payload["sign"] != want || payload["msg_type"] != "text" {
				t.Errorf("invalid Feishu signature or body")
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
