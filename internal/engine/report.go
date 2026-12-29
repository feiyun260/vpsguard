package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"vpsguard/internal/config"
	"vpsguard/internal/detector"
	"vpsguard/internal/firewall"
	"vpsguard/internal/model"
	"vpsguard/internal/notify"
)

const heartbeatTimeout = 12 * time.Second

// 心跳和其他 Hub 请求各自复用连接池，共享失败边缘记录。
var (
	heartbeatClient = newHeartbeatClient(heartbeatTimeout)
	hubReportClient = hubDialer.client(notify.Client().Timeout)
)

func Deliver(ctx context.Context, cfg config.Config, report Report, now time.Time) error {
	channel := make(chan error, 1)
	go func() {
		channel <- notify.SendWithDashboard(ctx, cfg.Notifications, report.Events, now, cfg.Hub.PublicURL)
	}()
	var hubErr error
	if cfg.Hub.URL != "" {
		client := hubReportClient
		hbResp, fuseEvidence, syncErr := heartbeatAndSyncAllowlist(ctx, cfg, report.Bans, report.DryRun)
		hubErr = errors.Join(hubErr, syncErr)
		// 普通检测与只读巡检同轮累加时仍遵守 Hub 每批上限。
		events := make([]model.Event, 0, len(report.Events))
		for _, ev := range report.Events {
			if ev.Rule == "BAN_FUSE" {
				events = append(events, ev)
			}
		}
		for _, ev := range report.Events {
			if ev.Rule != "BAN_FUSE" {
				events = append(events, ev)
			}
		}
		for batch := range slices.Chunk(events, 128) {
			payload := model.EventBatch{NodeID: cfg.NodeID, Events: batch}
			if fuseEvidence {
				status, supportsFuse, err := post(ctx, client, cfg.Hub, "/api/v1/events", payload)
				if status != http.StatusBadRequest || supportsFuse || !slices.ContainsFunc(batch, func(ev model.Event) bool {
					return ev.Evidence != nil && (!ev.Evidence.BanFuseUntil.IsZero() || !ev.Evidence.BanFuseSkippedAt.IsZero())
				}) {
					hubErr = errors.Join(hubErr, err)
					continue
				}
				// Legacy Hub without capability header may have replaced the Hub since heartbeat. Retry this batch once and downgrade the rest of this round.
				fuseEvidence = false
			}
			for i, ev := range batch {
				batch[i] = ev.WithoutBanFuseEvidence()
			}
			_, _, err := post(ctx, client, cfg.Hub, "/api/v1/events", payload)
			hubErr = errors.Join(hubErr, err)
		}
		if len(hbResp.Commands) > 0 && ctx.Err() == nil {
			hubErr = errors.Join(hubErr, handleRemoteCommands(ctx, client, cfg, report.DryRun || syncErr != nil, hbResp.Commands, now))
		}
	}
	return errors.Join(hubErr, <-channel)
}

// SyncInitialHubAllowlist attempts recovery before the first round in live mode.
func SyncInitialHubAllowlist(ctx context.Context, cfg config.Config, forceDry bool) error {
	if ctx.Err() != nil || cfg.Hub.URL == "" || forceDry || cfg.Firewall.DryRun || cfg.Firewall.Backend == "noop" {
		return nil
	}
	lock, err := agentLock(cfg)
	if err != nil {
		return err
	}
	_, allowErr := readHubAllowlist(cfg)
	if allowErr == nil {
		return lock.Close()
	}
	manager, err := firewall.Open(cfg.StateDir, effectiveFirewallConfig(cfg, nil), forceDry, selfHosts(cfg))
	if err != nil {
		return errors.Join(err, lock.Close())
	}
	// Finish local safety removals before waiting on the Hub. Suspension
	// prevents both new bans and reconciliation of missing rules.
	manager.Suspend(allowErr)
	reapErr := manager.Reap(ctx, time.Now())
	bans := manager.Active()
	if err := lock.Close(); err != nil {
		return errors.Join(reapErr, err)
	}

	// Advertise suspended mode until the first round. Commands received
	// here remain pending for normal delivery.
	if _, _, err := heartbeatAndSyncAllowlist(ctx, cfg, bans, true); err != nil {
		return errors.Join(reapErr, err)
	}
	_, err = readHubAllowlist(cfg)
	return errors.Join(reapErr, err)
}

func heartbeatAndSyncAllowlist(ctx context.Context, cfg config.Config, bans []model.Ban, dry bool) (model.HeartbeatResponse, bool, error) {
	cached, cacheErr := readHubAllowlist(cfg)
	allowVer := cached.Version
	// An invalid cache must force replacement even when the hub has an empty list.
	if cacheErr != nil || cached.Entries == nil {
		allowVer = "resync"
	}
	// Allocate a strictly-increasing request sequence under the agent lock so
	// concurrent or restarted heartbeats never reuse a number. The sequence is
	// agent-local only: no new field is ever sent to the Hub.
	var reqSeq uint64
	var seqErr error
	if lock, lerr := agentLock(cfg); lerr == nil {
		reqSeq, seqErr = allocateSyncSeq(cfg.StateDir)
		seqErr = errors.Join(seqErr, lock.Close())
	} else {
		seqErr = lerr
	}
	hbResp, fuseEvidence, err := postHeartbeat(ctx, heartbeatClient, cfg.Hub, model.Heartbeat{
		NodeID:           cfg.NodeID,
		Alias:            cfg.NodeAlias(),
		Group:            strings.TrimSpace(cfg.Group),
		Bans:             bans,
		DryRun:           &dry,
		SupportsCommands: true,
		AllowlistVersion: allowVer,
	})
	var syncErr error = seqErr
	if err == nil && seqErr == nil {
		if lock, lerr := agentLock(cfg); lerr == nil {
			if hbResp.SyncAllowlist {
				syncErr = errors.Join(applyHubAllowlistSync(cfg.StateDir, hbResp.AllowlistVersion, hbResp.Allowlist, reqSeq), lock.Close())
			} else {
				// A 204 confirms the cache is up-to-date; advance the applied
				// generation so a late stale SyncAllowlist=true response with a
				// lower sequence is discarded. Only advance if the on-disk version
				// still matches the one this heartbeat carried.
				syncErr = errors.Join(advanceAppliedSeq(cfg.StateDir, allowVer, reqSeq), lock.Close())
			}
		} else {
			syncErr = lerr
		}
	}
	return hbResp, fuseEvidence, errors.Join(err, syncErr)
}

func postHeartbeat(ctx context.Context, client *http.Client, hub config.Hub, hb model.Heartbeat) (model.HeartbeatResponse, bool, error) {
	data, err := json.Marshal(hb)
	if err != nil {
		return model.HeartbeatResponse{}, false, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(hub.URL, "/")+"/api/v1/heartbeat", bytes.NewReader(data))
	if err != nil {
		return model.HeartbeatResponse{}, false, errors.New("cannot construct hub request")
	}
	request.Header.Set("Authorization", "Bearer "+hub.WriteToken)
	request.Header.Set("Content-Type", "application/json")
	request, discard := traceHubConn(request, client)
	response, err := client.Do(request)
	if err != nil {
		discard(err)
		return model.HeartbeatResponse{}, false, errors.New("hub /api/v1/heartbeat transport failed")
	}
	resetPool := false
	defer func() {
		response.Body.Close()
		if resetPool {
			client.CloseIdleConnections()
		}
	}()
	fuseEvidence := response.Header.Get(model.BanFuseEvidenceHeader) == "1"
	if response.StatusCode == http.StatusNoContent {
		return model.HeartbeatResponse{}, fuseEvidence, nil
	}
	if response.StatusCode != http.StatusOK {
		if response.StatusCode >= 500 || response.StatusCode == http.StatusRequestTimeout {
			resetPool = true
		}
		return model.HeartbeatResponse{}, false, fmt.Errorf("hub /api/v1/heartbeat returned HTTP %d", response.StatusCode)
	}
	const maxBody = 256 << 10
	body, err := io.ReadAll(io.LimitReader(response.Body, maxBody+1))
	if err != nil {
		discard(err)
		return model.HeartbeatResponse{}, false, errors.New("hub /api/v1/heartbeat response read failed")
	}
	if len(body) > maxBody {
		resetPool = true
		return model.HeartbeatResponse{}, false, errors.New("hub /api/v1/heartbeat response exceeds 256 KiB")
	}
	var resp model.HeartbeatResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		resetPool = true
		return model.HeartbeatResponse{}, false, errors.New("hub /api/v1/heartbeat returned invalid JSON")
	}
	return resp, fuseEvidence, nil
}

func handleRemoteCommands(ctx context.Context, client *http.Client, cfg config.Config, forceDry bool, cmds []model.NodeCommand, now time.Time) error {
	var acks []model.CommandAck
	var execErr error
	lock, err := agentLock(cfg)
	if err != nil {
		return err
	}
	hubAllow, allowErr := readHubAllowlist(cfg)
	manager, openErr := firewall.Open(cfg.StateDir, effectiveFirewallConfig(cfg, hubAllow.Entries), forceDry, selfHosts(cfg))
	if openErr != nil {
		_ = lock.Close()
		return openErr
	}
	if allowErr != nil {
		manager.Suspend(allowErr)
	}
	for _, cmd := range cmds {
		if ctx.Err() != nil {
			break
		}
		if cmd.ID == "" || cmd.TargetIP == "" {
			continue
		}
		ack := model.CommandAck{NodeID: cfg.NodeID, CommandID: cmd.ID}
		switch cmd.Action {
		case "ban":
			ttl := config.Duration(cfg.Firewall.TTL)
			if strings.EqualFold(strings.TrimSpace(cmd.TTL), "permanent") {
				ttl = firewall.PermanentTTL
			} else if cmd.TTL != "" {
				if parsed, perr := time.ParseDuration(cmd.TTL); perr == nil && parsed >= 5*time.Minute && parsed <= 720*time.Hour {
					ttl = parsed
				}
			}
			reason := strings.TrimSpace(cmd.Reason)
			if reason == "" {
				reason = "Remote ban from Hub console"
			}
			ban, _, berr := manager.Ban(ctx, cmd.TargetIP, "REMOTE_BAN", reason, ttl, now)
			switch {
			case errors.Is(berr, firewall.ErrProtected):
				ack.Status = "failed"
				ack.Message = "IP is protected by node allowlist or active SSH session"
			case errors.Is(berr, firewall.ErrAlreadyBanned):
				// The requested end state already holds; report the truth (existing
				// TTL or dry-run simulation) instead of a misleading fuse/back-end
				// failure.
				if manager.Dry() {
					ack.Status = "dry_run"
				} else {
					ack.Status = "applied"
				}
				ack.Message = berr.Error()
			case berr != nil:
				ack.Status = "failed"
				ack.Message = berr.Error()
				execErr = errors.Join(execErr, berr)
			case ban != nil && ban.DryRun:
				ack.Status = "dry_run"
				ack.Message = "node is in dry-run mode; not written to system firewall"
			case ban != nil:
				ack.Status = "applied"
				ack.Message = "banned via " + ban.Backend
			default:
				ack.Status = "failed"
				ack.Message = "ban skipped (rate fuse or backend unavailable)"
			}
		case "unban":
			if uerr := manager.Unban(ctx, cmd.TargetIP); uerr != nil {
				ack.Status = "failed"
				ack.Message = uerr.Error()
				execErr = errors.Join(execErr, uerr)
			} else if cfg.Firewall.DryRun || forceDry || cfg.Firewall.Backend == "noop" {
				ack.Status = "dry_run"
				ack.Message = "node is in dry-run mode; cleared local record only"
			} else {
				ack.Status = "applied"
				ack.Message = "unbanned"
			}
		default:
			ack.Status = "failed"
			ack.Message = "unsupported remote action"
		}
		ack.Bans = manager.Active()
		acks = append(acks, ack)
	}
	execErr = errors.Join(execErr, lock.Close())
	for _, ack := range acks {
		_, _, err := post(ctx, client, cfg.Hub, "/api/v1/commands/ack", ack)
		execErr = errors.Join(execErr, err)
	}
	return execErr
}

func post(ctx context.Context, client *http.Client, hub config.Hub, path string, value any) (int, bool, error) {
	data, err := json.Marshal(value)
	if err != nil {
		return 0, false, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(hub.URL, "/")+path, bytes.NewReader(data))
	if err != nil {
		return 0, false, errors.New("cannot construct hub request")
	}
	request.Header.Set("Authorization", "Bearer "+hub.WriteToken)
	request.Header.Set("Content-Type", "application/json")
	request, discard := traceHubConn(request, client)
	response, err := client.Do(request)
	if err != nil {
		discard(err)
		return 0, false, fmt.Errorf("hub %s transport failed", path)
	}
	defer response.Body.Close()
	supportsFuse := response.Header.Get(model.BanFuseEvidenceHeader) == "1"
	if response.StatusCode != http.StatusNoContent {
		return response.StatusCode, supportsFuse, fmt.Errorf("hub %s returned HTTP %d", path, response.StatusCode)
	}
	return response.StatusCode, supportsFuse, nil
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
	if len(cfg.AuthorizedKeys) == 0 && (len(cfg.SSHLogs) > 0 || len(cfg.SSHKeyAllow) > 0) {
		lines = append(lines, "warning: 未配置 authorized_keys，无法监控 SSH 授权文件中新增的公钥。ssh_key_allow 只用于识别已知指纹，不授予登录权限。")
	}
	guard, err := firewall.NewGuard(cfg.Firewall.AllowIPs, selfHosts(cfg))
	if err != nil {
		return lines, errors.Join(err, result)
	}
	lines = append(lines, fmt.Sprintf("allowlist: %d valid static entries plus built-in protections", len(cfg.Firewall.AllowIPs)))
	dry := cfg.Firewall.DryRun || cfg.Firewall.Backend == "noop"
	if ports, err := firewall.Listeners(ctx); err != nil {
		lines = append(lines, "listener inventory unavailable; live mode requires ss")
		if !dry {
			result = errors.Join(result, err)
		}
	} else {
		lines = append(lines, "listeners (inventory only): "+strings.Join(ports, ", "))
	}
	if _, err := readHubAllowlist(cfg); err != nil {
		result = errors.Join(result, err)
	}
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
