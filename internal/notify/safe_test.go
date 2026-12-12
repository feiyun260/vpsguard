package notify

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"vpsguard/internal/config"
	"vpsguard/internal/model"
)

func TestValidateTargetURLBlocksSSRFAndAllowsExplicitLocal(t *testing.T) {
	blocked := []string{
		"http://hooks.example.com/notify",
		"https://127.0.0.1/hook",
		"https://[::1]/hook",
		"https://10.0.0.5/hook",
		"https://192.168.1.10/hook",
		"https://169.254.169.254/latest/meta-data/",
		"https://localhost/hook",
		"https://100.64.0.1/hook",
	}
	for _, u := range blocked {
		if err := ValidateTargetURL(u, nil); err == nil {
			t.Fatalf("expected SSRF guard to block %q", u)
		}
	}
	if err := ValidateTargetURL("https://hooks.example.com/notify/test-id", nil); err != nil {
		t.Fatalf("public HTTPS webhook should pass: %v", err)
	}
	allow := []string{"http://127.0.0.1:3000/send", "http://169.254.169.254/"}
	if err := ValidateTargetURL("http://127.0.0.1:3000/send", allow); err != nil {
		t.Fatalf("allowlisted local SMS relay should pass: %v", err)
	}
	if err := ValidateTargetURL("http://127.0.0.1:3000/other", allow); err == nil {
		t.Fatal("non-matching local path must be blocked")
	}
	if err := ValidateTargetURL("http://169.254.169.254/latest/meta-data", allow); err == nil {
		t.Fatal("metadata link-local IP must stay blocked even if allowlisted")
	}
	if err := ValidateTargetURL("http://rebind.example:3000/send", []string{"http://rebind.example:3000/"}); err == nil {
		t.Fatal("hostname-based local allowlist must be rejected to prevent DNS rebinding")
	}
	if err := ValidateTargetURL("http://239.255.255.250/upnp", []string{"http://239.255.255.250/"}); err == nil {
		t.Fatal("multicast address must be rejected even if allowlisted")
	}
	if err := ValidateTargetURL("https://255.255.255.255/hook", nil); err == nil {
		t.Fatal("limited broadcast address must be rejected")
	}
	if err := ValidateTargetURL("http://93.184.216.34/hook", []string{"http://93.184.216.34/"}); err == nil {
		t.Fatal("public HTTP IP must not be allowlisted via allow_local_notify_urls")
	}
}

func TestSendChannelSafeAndSMSPlaceholders(t *testing.T) {
	var gotBody, gotKey string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotKey = r.Header.Get("X-Api-Key")
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		w.WriteHeader(200)
	}))
	defer srv.Close()

	ch := config.Channel{
		Type:    "sms",
		Format:  "json",
		URL:     srv.URL + "/sms",
		Headers: map[string]string{"X-Api-Key": "fake-header-key"},
		Body:    `{"node":"{{node}}","sev":"{{severity}}","rule":"{{rule}}","msg":"{{message}}"}`,
	}
	ev := model.Event{At: time.Now(), NodeID: "edge-1", Rule: "SQLI", Severity: model.P0, TargetIP: "198.51.100.7", Message: "union probe"}

	// Without allowlist, local httptest server must be rejected.
	if err := SendChannelSafe(context.Background(), ch, []model.Event{ev}, time.Now(), nil); err == nil {
		t.Fatal("expected un-allowlisted loopback target to fail")
	}
	// With explicit prefix allowlist, delivery succeeds with placeholders substituted.
	if err := SendChannelSafe(context.Background(), ch, []model.Event{ev}, time.Now(), []string{srv.URL + "/"}); err != nil {
		t.Fatalf("allowlisted local delivery failed: %v", err)
	}
	if gotKey != "fake-header-key" || !strings.Contains(gotBody, `"node":"edge-1"`) || !strings.Contains(gotBody, `"sev":"P0"`) || !strings.Contains(gotBody, `"rule":"SQLI"`) {
		t.Fatalf("unexpected payload key=%q body=%s", gotKey, gotBody)
	}
}

func TestSendFeishuAppTwoStepDelivery(t *testing.T) {
	var gotAuth, gotReceiveType, gotMsgBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/open-apis/auth/v3/tenant_access_token/internal":
			_, _ = w.Write([]byte(`{"code":0,"tenant_access_token":"t-demo-tok"}`))
		case "/open-apis/im/v1/messages":
			gotAuth = r.Header.Get("Authorization")
			gotReceiveType = r.URL.Query().Get("receive_id_type")
			b, _ := io.ReadAll(r.Body)
			gotMsgBody = string(b)
			_, _ = w.Write([]byte(`{"code":0}`))
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()

	origBase := feishuAPIBase
	feishuAPIBase = srv.URL
	defer func() { feishuAPIBase = origBase }()

	ch := config.Channel{
		Type:   "feishu",
		Format: "app",
		Token:  "fake-app-id",
		Secret: "fake-app-secret",
		ChatID: "oc_demo_chat_1",
	}
	ev := model.Event{At: time.Now(), NodeID: "edge-1", Rule: "SQLI", Severity: model.P0, TargetIP: "198.51.100.7", Message: "probe"}
	if err := SendChannelSafe(context.Background(), ch, []model.Event{ev}, time.Now(), []string{srv.URL + "/"}); err != nil {
		t.Fatalf("feishu app delivery failed: %v", err)
	}
	if gotAuth != "Bearer t-demo-tok" || gotReceiveType != "chat_id" || !strings.Contains(gotMsgBody, `"receive_id":"oc_demo_chat_1"`) {
		t.Fatalf("unexpected feishu app call auth=%q type=%q body=%s", gotAuth, gotReceiveType, gotMsgBody)
	}
}
