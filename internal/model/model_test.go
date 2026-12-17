package model

import "testing"

func TestEventHasConfirmedHTTPBlock(t *testing.T) {
	cases := []struct {
		name string
		ev   Event
		want bool
	}{
		{
			name: "nil evidence",
			ev:   Event{Rule: "RCE"},
			want: false,
		},
		{
			name: "403 SQLI",
			ev:   Event{Rule: "SQLI", Evidence: &EventEvidence{Method: "POST", Path: "/api/search?q=1", Status: 403}},
			want: true,
		},
		{
			name: "444 RCE",
			ev:   Event{Rule: "RCE", Evidence: &EventEvidence{Method: "GET", Path: "/index.php?s=invokefunction", Status: 444}},
			want: true,
		},
		{
			name: "400 RCE single-encoded root-escaping static passwd",
			ev:   Event{Rule: "RCE", Evidence: &EventEvidence{Method: "GET", Path: "/static/..%2F..%2F..%2F..%2F..%2F..%2Fetc%2Fpasswd", Status: 400, Bytes: 150}},
			want: true,
		},
		{
			name: "400 RCE single-encoded root-escaping bare passwd",
			ev:   Event{Rule: "RCE", Evidence: &EventEvidence{Method: "GET", Path: "/..%2F..%2F..%2F..%2Fetc%2Fpasswd", Status: 400, Bytes: 150}},
			want: true,
		},
		{
			name: "400 RCE lowercase percent-encoded shadow GET 1 byte",
			ev:   Event{Rule: "RCE", Evidence: &EventEvidence{Method: "GET", Path: "/..%2f..%2fetc%2fshadow", Status: 400, Bytes: 1}},
			want: true,
		},
		{
			name: "400 RCE HEAD rejected",
			ev:   Event{Rule: "RCE", Evidence: &EventEvidence{Method: "HEAD", Path: "/..%2f..%2fetc%2fshadow", Status: 400, Bytes: 150}},
			want: false,
		},
		{
			name: "400 RCE zero or missing bytes rejected",
			ev:   Event{Rule: "RCE", Evidence: &EventEvidence{Method: "GET", Path: "/..%2F..%2Fetc%2Fpasswd", Status: 400, Bytes: 0}},
			want: false,
		},
		{
			name: "400 RCE percent-encoded dots escaping root at byte cap",
			ev:   Event{Rule: "RCE", Evidence: &EventEvidence{Method: "GET", Path: "/%2e%2e/%2e%2e/etc/passwd", Status: 400, Bytes: 1024}},
			want: true,
		},
		{
			name: "400 RCE plain root-escaping traversal",
			ev:   Event{Rule: "RCE", Evidence: &EventEvidence{Method: "GET", Path: "/a/../../etc/passwd", Status: 400, Bytes: 150}},
			want: true,
		},
		{
			name: "400 RCE oversized body rejected",
			ev:   Event{Rule: "RCE", Evidence: &EventEvidence{Method: "GET", Path: "/..%2F..%2Fetc%2Fpasswd", Status: 400, Bytes: 1025}},
			want: false,
		},
		{
			name: "400 RCE negative bytes rejected",
			ev:   Event{Rule: "RCE", Evidence: &EventEvidence{Method: "GET", Path: "/..%2F..%2Fetc%2Fpasswd", Status: 400, Bytes: -1}},
			want: false,
		},
		{
			name: "400 RCE dot segment rejected",
			ev:   Event{Rule: "RCE", Evidence: &EventEvidence{Method: "GET", Path: "/./../../etc/passwd", Status: 400, Bytes: 150}},
			want: false,
		},
		{
			name: "400 RCE prefix containing embedded dotdot a..b rejected",
			ev:   Event{Rule: "RCE", Evidence: &EventEvidence{Method: "GET", Path: "/a..b/../../etc/passwd", Status: 400, Bytes: 150}},
			want: false,
		},
		{
			name: "400 RCE prefix containing leading dotdot ..foo rejected",
			ev:   Event{Rule: "RCE", Evidence: &EventEvidence{Method: "GET", Path: "/..foo/../../etc/passwd", Status: 400, Bytes: 150}},
			want: false,
		},
		{
			name: "400 RCE interleaved directory after dotdot rejected",
			ev:   Event{Rule: "RCE", Evidence: &EventEvidence{Method: "GET", Path: "/../../a/b/../etc/passwd", Status: 400, Bytes: 150}},
			want: false,
		},
		{
			name: "400 RCE uppercase target ETC/PASSWD rejected",
			ev:   Event{Rule: "RCE", Evidence: &EventEvidence{Method: "GET", Path: "/..%2F..%2FETC%2FPASSWD", Status: 400, Bytes: 150}},
			want: false,
		},
		{
			name: "400 RCE encoded ellipsis truncation rejected",
			ev:   Event{Rule: "RCE", Evidence: &EventEvidence{Method: "GET", Path: "/static/..%2F..%2F..%2Fetc%2Fpasswd%2e%2e%2e", Status: 400, Bytes: 150}},
			want: false,
		},
		{
			name: "400 SQLI never suppressed",
			ev:   Event{Rule: "SQLI", Evidence: &EventEvidence{Method: "GET", Path: "/..%2F..%2Fetc%2Fpasswd", Status: 400, Bytes: 150}},
			want: false,
		},
		{
			name: "400 RCE non-traversal path",
			ev:   Event{Rule: "RCE", Evidence: &EventEvidence{Method: "GET", Path: "/index.php", Status: 400, Bytes: 150}},
			want: false,
		},
		{
			name: "400 RCE POST rejected",
			ev:   Event{Rule: "RCE", Evidence: &EventEvidence{Method: "POST", Path: "/..%2F..%2Fetc%2Fpasswd", Status: 400, Bytes: 150}},
			want: false,
		},
		{
			name: "400 RCE empty method rejected",
			ev:   Event{Rule: "RCE", Evidence: &EventEvidence{Path: "/..%2F..%2Fetc%2Fpasswd", Status: 400, Bytes: 150}},
			want: false,
		},
		{
			name: "400 RCE double-encoded traversal rejected",
			ev:   Event{Rule: "RCE", Evidence: &EventEvidence{Method: "GET", Path: "/download/%252e%252e%252f%252e%252e%252fetc%252fpasswd", Status: 400, Bytes: 150}},
			want: false,
		},
		{
			name: "400 RCE mixed double-encoding in prefix rejected",
			ev:   Event{Rule: "RCE", Evidence: &EventEvidence{Method: "GET", Path: "/%253c%253fphp/..%2F..%2Fetc%2Fpasswd", Status: 400, Bytes: 150}},
			want: false,
		},
		{
			name: "400 RCE query string rejected",
			ev:   Event{Rule: "RCE", Evidence: &EventEvidence{Method: "GET", Path: "/..%2F..%2Fetc%2Fpasswd?s=invokefunction", Status: 400, Bytes: 150}},
			want: false,
		},
		{
			name: "400 RCE encoded question mark rejected",
			ev:   Event{Rule: "RCE", Evidence: &EventEvidence{Method: "GET", Path: "/..%2F..%2Fetc%2Fpasswd%3Fa=1", Status: 400, Bytes: 150}},
			want: false,
		},
		{
			name: "400 RCE fragment rejected",
			ev:   Event{Rule: "RCE", Evidence: &EventEvidence{Method: "GET", Path: "/..%2F..%2Fetc%2Fpasswd#x", Status: 400, Bytes: 150}},
			want: false,
		},
		{
			name: "400 RCE backslash rejected",
			ev:   Event{Rule: "RCE", Evidence: &EventEvidence{Method: "GET", Path: "/..%5c..%5cetc/passwd", Status: 400, Bytes: 150}},
			want: false,
		},
		{
			name: "400 RCE null byte rejected",
			ev:   Event{Rule: "RCE", Evidence: &EventEvidence{Method: "GET", Path: "/..%2F..%2Fetc%2Fpasswd%00", Status: 400, Bytes: 150}},
			want: false,
		},
		{
			name: "400 RCE non-escaping traversal rejected",
			ev:   Event{Rule: "RCE", Evidence: &EventEvidence{Method: "GET", Path: "/static/..%2Fetc%2Fpasswd", Status: 400, Bytes: 150}},
			want: false,
		},
		{
			name: "400 RCE double slash rejected for merge_slashes invariance",
			ev:   Event{Rule: "RCE", Evidence: &EventEvidence{Method: "GET", Path: "/static//..%2F..%2Fetc%2Fpasswd", Status: 400, Bytes: 150}},
			want: false,
		},
		{
			name: "400 RCE truncated evidence path rejected",
			ev:   Event{Rule: "RCE", Evidence: &EventEvidence{Method: "GET", Path: "/static/..%2F..%2F..%2Fetc%2Fpasswd...", Status: 400, Bytes: 150}},
			want: false,
		},
		{
			name: "400 RCE invokefunction segment rejected",
			ev:   Event{Rule: "RCE", Evidence: &EventEvidence{Method: "GET", Path: "/invokefunction/..%2F..%2Fetc%2Fpasswd", Status: 400, Bytes: 150}},
			want: false,
		},
		{
			name: "400 RCE pearcmd segment rejected",
			ev:   Event{Rule: "RCE", Evidence: &EventEvidence{Method: "GET", Path: "/my-pearcmd/..%2F..%2Fetc%2Fpasswd", Status: 400, Bytes: 150}},
			want: false,
		},
		{
			name: "400 RCE invalid percent encoding rejected",
			ev:   Event{Rule: "RCE", Evidence: &EventEvidence{Method: "GET", Path: "/%ZZ/..%2F..%2Fetc%2Fpasswd", Status: 400, Bytes: 150}},
			want: false,
		},
		{
			name: "400 RCE missing leading slash rejected",
			ev:   Event{Rule: "RCE", Evidence: &EventEvidence{Method: "GET", Path: "..%2F..%2Fetc%2Fpasswd", Status: 400, Bytes: 150}},
			want: false,
		},
		{
			name: "400 RCE non-passwd target rejected",
			ev:   Event{Rule: "RCE", Evidence: &EventEvidence{Method: "GET", Path: "/..%2F..%2Fetc%2Fhosts", Status: 400, Bytes: 150}},
			want: false,
		},
		{
			name: "404 RCE root-escaping traversal NOT suppressed",
			ev:   Event{Rule: "RCE", Evidence: &EventEvidence{Method: "GET", Path: "/..%2F..%2Fetc%2Fpasswd", Status: 404, Bytes: 150}},
			want: false,
		},
		{
			name: "200 RCE root-escaping traversal NOT suppressed",
			ev:   Event{Rule: "RCE", Evidence: &EventEvidence{Method: "GET", Path: "/..%2F..%2Fetc%2Fpasswd", Status: 200, Bytes: 150}},
			want: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.ev.HasConfirmedHTTPBlock(); got != tc.want {
				t.Fatalf("HasConfirmedHTTPBlock() = %v, want %v (ev=%+v)", got, tc.want, tc.ev)
			}
		})
	}
}
