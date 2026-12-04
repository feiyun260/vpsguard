package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"vpsguard/internal/config"
	"vpsguard/internal/detector"
	"vpsguard/internal/firewall"
	"vpsguard/internal/model"
	"vpsguard/internal/notify"
)

func Deliver(ctx context.Context, cfg config.Config, report Report, now time.Time) error {
	channel := make(chan error, 1)
	go func() { channel <- notify.Send(ctx, cfg.Notifications, report.Events, now) }()
	var hubErr error
	if cfg.Hub.URL != "" {
		client := notify.Client()
		hubErr = post(ctx, client, cfg.Hub, "/api/v1/heartbeat", model.Heartbeat{
			NodeID: cfg.NodeID, Alias: cfg.NodeAlias(), Group: strings.TrimSpace(cfg.Group), Bans: report.Bans,
		})
		if len(report.Events) != 0 {
			hubErr = errors.Join(hubErr, post(ctx, client, cfg.Hub, "/api/v1/events", model.EventBatch{
				NodeID: cfg.NodeID, Events: report.Events,
			}))
		}
	}
	return errors.Join(hubErr, <-channel)
}

func post(ctx context.Context, client *http.Client, hub config.Hub, path string, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(hub.URL, "/")+path, bytes.NewReader(data))
	if err != nil {
		return errors.New("cannot construct hub request")
	}
	request.Header.Set("Authorization", "Bearer "+hub.WriteToken)
	request.Header.Set("Content-Type", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return fmt.Errorf("hub %s transport failed", path)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		return fmt.Errorf("hub %s returned HTTP %d", path, response.StatusCode)
	}
	return nil
}

func Doctor(ctx context.Context, cfg config.Config) ([]string, error) {
	sources, err := logSources(cfg)
	if err != nil {
		return nil, err
	}
	lines := []string{"configuration: valid"}
	var result error
	for _, src := range sources {
		_, _, err := detector.ReadLog(src.path, detector.Offset{}, 0, true, func(string) {})
		if err != nil {
			result = errors.Join(result, fmt.Errorf("log %s: %w", src.path, err))
			continue
		}
		lines = append(lines, "readable log: "+src.path)
	}
	for _, path := range cfg.WebRoots {
		dir, err := os.OpenRoot(path)
		if err != nil {
			result = errors.Join(result, fmt.Errorf("web root %s: %w", path, err))
		} else {
			dir.Close()
			lines = append(lines, "readable web root: "+path)
		}
	}
	if len(sources) == 0 {
		lines = append(lines, "warning: no configured log patterns matched")
	}
	guard, err := firewall.NewGuard(cfg.Firewall.AllowIPs)
	if err != nil {
		return lines, errors.Join(err, result)
	}
	lines = append(lines, fmt.Sprintf("allowlist: %d valid static entries plus built-in protections", len(cfg.Firewall.AllowIPs)))
	dry := cfg.Firewall.DryRun || cfg.Firewall.Backend == "noop"
	backend, backendErr := firewall.Select(ctx, cfg.Firewall.Backend)
	if backendErr == nil {
		lines = append(lines, fmt.Sprintf("firewall: %s (dry_run=%t)", backend.Name(), dry))
	} else if dry {
		lines = append(lines, "firewall: no live backend detected (dry-run available)")
	} else {
		result = errors.Join(result, backendErr)
	}
	if !dry {
		if _, err := guard.Peers(ctx); err != nil {
			result = errors.Join(result, fmt.Errorf("active SSH inspection: %w", err))
		} else {
			lines = append(lines, "active SSH inspection: available")
		}
	}
	lines = append(lines, fmt.Sprintf("notification configuration: %d valid channel(s)", len(cfg.Notifications)))
	return lines, result
}

// ConfigPermissionWarning treats webhook URLs and custom headers as potentially credential-bearing.
func ConfigPermissionWarning(path string, cfg config.Config) (string, error) {
	hasSecrets := cfg.Hub.WriteToken != "" || cfg.Hub.ReadToken != "" || len(cfg.Hub.NodeTokens) != 0 || len(cfg.Hub.UIUsers) > 0
	for _, channel := range cfg.Notifications {
		hasSecrets = hasSecrets || channel.Token != "" || channel.Secret != "" || channel.URL != "" || len(channel.Headers) != 0
	}
	if !hasSecrets {
		return "", nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if info.Mode().Perm()&0077 != 0 {
		return "warning: configuration may expose credentials to group or other users; restrict it with chmod 600", nil
	}
	return "", nil
}
