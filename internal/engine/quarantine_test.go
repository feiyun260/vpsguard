package engine

import (
	"testing"
	"time"
	"vpsguard/internal/model"
	"vpsguard/internal/notify"
)

func TestQuarantineCooldown(t *testing.T) {
	now := time.Now()
	last := map[string]time.Time{}
	for _, ev := range []model.Event{qEvent(now, "-", "inspect", "config_present", 1, model.P1), qEvent(now, "-", "stop", "manual_review", 1, model.P0), qEvent(now, "first", "inspect", "moved", 1, model.P1), qEvent(now, "second", "inspect", "moved", 1, model.P1)} {
		if len(notify.Filter([]model.Event{ev, ev}, last, time.Hour, now)) != 1 || len(notify.Filter([]model.Event{ev}, last, time.Hour, now.Add(time.Minute))) != 0 {
			t.Fatal(ev)
		}
	}
	if len(notify.Filter([]model.Event{qEvent(now, "-", "inspect", "config_present", 1, model.P1)}, last, time.Hour, now.Add(time.Hour))) != 1 {
		t.Fatal("observation suppressed after cooldown")
	}
}
func TestQuarantineBudget(t *testing.T) {
	now := time.Unix(1000, 0)
	s := qState{Schema: 1, Last: now.UnixNano(), Records: map[string]qRecord{}, Pins: map[string]qPin{}}
	for i := 0; i < 10; i++ {
		if e := s.reserve(now, 0, 1024); e != nil {
			t.Fatal(e)
		}
	}
	if s.reserve(now, 0, 1) == nil || s.reserve(now.Add(2*time.Hour), 5, 1) == nil || s.reserve(now.Add(-time.Second), 0, 1) == nil {
		t.Fatal("missing limit")
	}
	if e := s.reserve(now.Add(2*time.Hour), 0, 1); e != nil {
		t.Fatal(e)
	}
}
