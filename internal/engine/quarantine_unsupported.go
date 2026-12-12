//go:build !linux || (!amd64 && !arm64)

package engine

import (
	"context"
	"time"
	"vpsguard/internal/config"
	"vpsguard/internal/model"
)

func qTrustState(config.Config) error                                             { return qStop }
func qRun(context.Context, config.Config, bool, time.Time) ([]model.Event, error) { return nil, qStop }
func qAdmin(config.Config, string, string, time.Time) error                       { return qStop }
