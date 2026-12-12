package engine

import (
	"context"
	"errors"
	"fmt"
	"time"
	"vpsguard/internal/config"
	"vpsguard/internal/detector"
	"vpsguard/internal/model"
)

const qMaxFile = 16 << 20
const qCapacity = 256 << 20

var qStop = errors.New("static quarantine stopped; inspect private local audit before continuing")

type qPin struct {
	Generation uint64
	Digest     string
}
type qRecord struct {
	Vault, Tree, Path, SHA, Phase      string
	Dev, Ino                           uint64
	UID, GID, Mode                     uint32
	Size, Mtime, Ctime, Atime, Created int64
}
type qState struct {
	Schema  int
	Node    string
	Last    int64
	Frozen  bool
	Window  []int64
	Bytes   int64
	Records map[string]qRecord
	Pins    map[string]qPin
}

func (s *qState) reserve(now time.Time, round int, size int64) error {
	n := now.UnixNano()
	if s.Last > n || round >= 5 || size < 0 || size > qMaxFile || s.Bytes > qCapacity-2*size || len(s.Records) >= 4096 {
		return qStop
	}
	w := s.Window[:0]
	for _, at := range s.Window {
		if at > now.Add(-time.Hour).UnixNano() {
			w = append(w, at)
		}
	}
	if len(w) >= 10 {
		return qStop
	}
	s.Window = append(w, n)
	s.Last = n
	s.Bytes += 2 * size
	return nil
}
func qEvent(now time.Time, id, action, result string, count int, sev model.Severity) model.Event {
	ev := detector.Event(now, model.StaticQuarantine, sev, "", fmt.Sprintf("record=%s action=%s result=%s count=%d", id, action, result, count))
	ev.Evidence = &model.EventEvidence{RecordID: id, Action: action, Result: result, Count: count}
	return ev
}
func QuarantineAdmin(cfg config.Config, cmd, id string) error {
	if len(cfg.QuarantineTargets) == 0 || !cfg.QuarantinePaused {
		return errors.New("configure and pause quarantine before local administration")
	}
	l, e := agentLock(cfg)
	if e != nil {
		return e
	}
	defer l.Close()
	return qAdmin(cfg, cmd, id, time.Now())
}
func quarantineRound(ctx context.Context, cfg config.Config, dry bool, now time.Time) ([]model.Event, error) {
	if len(cfg.QuarantineTargets) == 0 || cfg.QuarantinePaused {
		return nil, nil
	}
	events, e := qRun(ctx, cfg, dry, now)
	if e != nil {
		events = append(events, qEvent(now, "-", "stop", "manual_review", 1, model.P0))
		return events, qStop
	}
	return events, nil
}
