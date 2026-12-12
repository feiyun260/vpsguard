package hub

import (
	"strings"
	"testing"
	"vpsguard/internal/config"
	"vpsguard/internal/model"
)

func TestQuarantineObservationWire(t *testing.T) {
	ev := &model.EventEvidence{ObservationID: "1234567890abcdef1234567890abcdef", Action: "inspect", RecordID: "-", Result: "observe_only", Count: 1}
	if !validEventEvidence(model.StaticQuarantine, ev) || validEventEvidence("SCAN_404", ev) {
		t.Fatal("incorrect action scope")
	}
	ev.Action, ev.RecordID, ev.Result, ev.Count = "alert_only", "", "", 0
	if !validEventEvidence("WEBSHELL_DROP", ev) {
		t.Fatal("private file rejected")
	}
	ev.ObservationID = "/private/name"
	if validEventEvidence("WEBSHELL_DROP", ev) {
		t.Fatal("accepted invalid observation ID")
	}
}

func TestQuarantineEvidenceBounds(t *testing.T) {
	base := model.EventEvidence{Action: "inspect", RecordID: strings.Repeat("a", 32), Result: "recurrence_moved", Count: 1}
	if !validEventEvidence(model.StaticQuarantine, &base) || validEventEvidence(model.StaticQuarantine, nil) {
		t.Fatal("隔离证据必须存在且接受合法记录")
	}
	for _, change := range []func(*model.EventEvidence){
		func(e *model.EventEvidence) { e.RecordID = strings.Repeat("A", 32) },
		func(e *model.EventEvidence) { e.RecordID = "" },
		func(e *model.EventEvidence) { e.Result = strings.Repeat("a", 33) },
		func(e *model.EventEvidence) { e.Result = "moved\n" },
		func(e *model.EventEvidence) { e.Result = "" },
		func(e *model.EventEvidence) { e.Count = -1 },
		func(e *model.EventEvidence) { e.Count = 1001 },
	} {
		ev := base
		change(&ev)
		if validEventEvidence(model.StaticQuarantine, &ev) {
			t.Fatalf("接受了非法隔离证据：%+v", ev)
		}
	}
	for _, ev := range []model.EventEvidence{{RecordID: "-"}, {Result: "moved"}, {Count: 1}} {
		if validEventEvidence("SCAN_404", &ev) {
			t.Fatal("普通告警夹带隔离字段")
		}
	}
}

func TestQuarantineFailureIndependentCooldown(t *testing.T) {
	h := new(Hub)
	_, _, duration, _ := h.notificationCooldownLocked(config.Channel{}, model.Event{Rule: "STATIC_QUARANTINE", Severity: model.P0})
	if duration != 0 {
		t.Fatal("quarantine escalation muted")
	}
}
