package main

import (
	"context"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"vpsguard/internal/config"
	"vpsguard/internal/engine"
	"vpsguard/internal/firewall"
	"vpsguard/internal/hub"
	"vpsguard/internal/model"
	"vpsguard/internal/notify"
	"vpsguard/internal/store"
)

const version = model.Version

const usage = "usage: vpsguard <agent|hub|init|quarantine-init|quarantine-restore|quarantine-verify|quarantine-resume|doctor|ban|unban|cleanup|enter-dry-run|resume-live|confirm|rollback-batch|status|test-notify|hash-password|version> [options]"

func hashPassword(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("hash-password", flag.ContinueOnError)
	stdin := flags.Bool("stdin", false, "read one password line from stdin")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("hash-password accepts no positional arguments")
	}
	if !*stdin {
		if fi, err := os.Stdin.Stat(); err != nil || fi.Mode()&os.ModeCharDevice == 0 {
			return errors.New("stdin is not a terminal; use --stdin")
		}
		fmt.Fprint(os.Stderr, "Password: ")
		cmd := exec.Command("stty", "-echo")
		cmd.Stdin = os.Stdin
		cmd.Stdout = io.Discard
		cmd.Stderr = io.Discard
		err := cmd.Run()
		if err != nil {
			return errors.New("cannot disable terminal echo; use --stdin")
		}
		defer exec.Command("stty", "echo").Run()
		defer fmt.Fprintln(os.Stderr)
	}
	line, err := io.ReadAll(io.LimitReader(os.Stdin, 258))
	if err != nil {
		return err
	}
	passwordInput := strings.TrimSuffix(strings.TrimSuffix(string(line), "\n"), "\r")
	if len(passwordInput) < 8 || len(passwordInput) > 256 {
		return errors.New("password must be 8..256 bytes")
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	key, err := pbkdf2.Key(sha256.New, passwordInput, salt, 600000, 32)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "pbkdf2-sha256$600000$%s$%s\n", hex.EncodeToString(salt), hex.EncodeToString(key))
	return err
}

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := run(ctx, os.Args[1:], os.Stdout, os.Stderr); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, out, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	command := args[0]
	args = args[1:]
	if command == "--help" || command == "-h" {
		fmt.Fprintln(out, usage)
		return nil
	}
	if command == "hash-password" {
		return hashPassword(args, out)
	}
	if command == "version" {
		if len(args) != 0 {
			return errors.New("version takes no arguments")
		}
		fmt.Fprintln(out, "vpsguard "+version)
		return nil
	}
	flags := flag.NewFlagSet("vpsguard "+command, flag.ContinueOnError)
	flags.SetOutput(stderr)
	path := flags.String("config", "vpsguard.json", "JSON configuration path")
	var once, dry bool
	var mode, ttlText, reason, ip, rollbackDir string
	switch command {
	case "rollback-batch":
		flags.StringVar(&rollbackDir, "state-dir", "", "absolute path to the agent state")
	case "agent":
		flags.BoolVar(&once, "once", false, "run one poll and exit")
		flags.BoolVar(&dry, "dry-run", false, "do not modify firewall rules or move files")
	case "init", "doctor":
		flags.StringVar(&mode, "mode", "agent", "agent or hub")
	case "ban", "unban":
		if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
			ip, args = args[0], args[1:]
		}
		if command == "ban" {
			flags.StringVar(&ttlText, "ttl", "", "duration, defaults to firewall.ttl")
			flags.StringVar(&reason, "reason", "Operator-requested ban", "audit reason")
		}
	case "enter-dry-run", "resume-live", "confirm", "hub", "status", "cleanup", "test-notify", "quarantine-init", "quarantine-restore", "quarantine-verify", "quarantine-resume":
	default:
		return errors.New(usage)
	}
	if err := flags.Parse(args); err != nil {
		return err
	}
	if command == "rollback-batch" || command == "confirm" {
		if flags.NArg() != 1 {
			return errors.New("exactly one batch ID is required")
		}
		if command == "rollback-batch" {
			return firewall.RollbackBatch(ctx, rollbackDir, flags.Arg(0))
		}
	} else if command == "ban" || command == "unban" {
		if ip == "" && flags.NArg() == 1 {
			ip = flags.Arg(0)
		} else if ip == "" || flags.NArg() != 0 {
			return errors.New("exactly one IP address is required")
		}
	} else if flags.NArg() != 0 {
		if (command != "quarantine-restore" && command != "quarantine-verify") || flags.NArg() != 1 {
			return errors.New("unexpected positional arguments")
		}
	}
	if (command == "quarantine-restore" || command == "quarantine-verify") && flags.NArg() != 1 {
		return errors.New("exactly one record ID is required")
	}
	if command == "init" {
		if err := config.Init(*path, mode); err != nil {
			return err
		}
		fmt.Fprintln(out, "created "+*path)
		return nil
	}
	cfg, err := config.Load(*path)
	if err != nil {
		return err
	}
	switch command {
	case "agent":
		return agent(ctx, cfg, once, dry, out, stderr)
	case "quarantine-init", "quarantine-restore", "quarantine-verify", "quarantine-resume":
		return engine.QuarantineAdmin(cfg, command, flags.Arg(0))
	case "hub":
		lock, err := store.Lock(cfg.StateDir, "hub")
		if err != nil {
			return err
		}
		defer lock.Close()
		h, err := hub.Open(cfg)
		if err != nil {
			return err
		}
		return h.Run(ctx, func(err error) { fmt.Fprintln(stderr, err) })
	case "doctor":
		warning, err := engine.ConfigPermissionWarning(*path, cfg)
		if err != nil {
			return err
		}
		if warning != "" {
			fmt.Fprintln(out, warning)
		}
		if mode == "hub" {
			if err := cfg.Hub.ValidateServer(); err != nil {
				return err
			}
			fmt.Fprintln(out, "hub configuration: valid")
			fmt.Fprintf(out, "notification configuration: %d valid channel(s)\n", len(cfg.Notifications))
			return nil
		}
		if mode != "agent" {
			return errors.New("doctor mode must be agent or hub")
		}
		lines, err := engine.Doctor(ctx, cfg)
		for _, line := range lines {
			fmt.Fprintln(out, line)
		}
		return err
	case "enter-dry-run", "resume-live", "confirm":
		err := engine.ChangeMode(ctx, cfg, command, flags.Arg(0))
		result := "success"
		if err != nil {
			result = "failed"
		}
		auditErr := appendCLIAudit(cfg, map[string]any{"at": time.Now().UTC(), "level": "security", "action": "CLI_" + strings.ToUpper(strings.ReplaceAll(command, "-", "_")), "actor": "cli", "result": result})
		if err == nil {
			fmt.Fprintln(out, "completed; inspect local status for effective mode and pending batches")
		}
		return errors.Join(err, auditErr)
	case "ban", "unban", "cleanup":
		if ttlText == "" {
			ttlText = cfg.Firewall.TTL
		}
		banTTL := config.Duration(ttlText)
		if strings.EqualFold(strings.TrimSpace(ttlText), "permanent") {
			banTTL = firewall.PermanentTTL
		}
		ban, err := engine.Manage(ctx, cfg, command, ip, reason, banTTL)
		action := map[string]string{"ban": "CLI_BAN", "unban": "CLI_UNBAN", "cleanup": "CLI_CLEANUP"}[command]
		entry := map[string]any{"at": time.Now().UTC(), "level": "security", "action": action, "actor": "cli", "result": "success", "target_ip": ip}
		if err != nil {
			entry["result"] = "failure"
		}
		if command == "ban" {
			entry["detail"] = sanitizeCLI(reason)
		}
		if e := appendCLIAudit(cfg, entry); e != nil {
			fmt.Fprintln(stderr, e)
		}
		if ban != nil {
			err = errors.Join(err, json.NewEncoder(out).Encode(ban))
		} else if err == nil && command == "ban" {
			fmt.Fprintln(out, "ban not applied; check the rate limit and tracked bans with vpsguard status")
		} else if err == nil {
			fmt.Fprintln(out, "completed; use vpsguard status to inspect tracked bans")
		}
		return err
	case "status":
		report, err := engine.Status(cfg)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(report)
	case "test-notify":
		if len(cfg.Notifications) == 0 {
			return errors.New("no notification channels are configured")
		}
		now := time.Now()
		return notify.SendWithDashboard(ctx, cfg.Notifications, []model.Event{{
			At: now, NodeID: cfg.NodeID, Rule: "TEST_NOTIFY", Severity: model.P2, Message: "VPSGuard notification test",
		}}, now, cfg.Hub.PublicURL)
	}
	return errors.New(usage)
}

func agent(ctx context.Context, cfg config.Config, once, dry bool, out, stderr io.Writer) error {
	logger := log.New(stderr, "", log.LstdFlags)
	syncErr := engine.SyncInitialHubAllowlist(ctx, cfg, dry)
	if syncErr != nil {
		syncErr = fmt.Errorf("initial Hub allowlist sync: %w", syncErr)
		if !once {
			logger.Print(syncErr)
		}
	}
	for ctx.Err() == nil {
		var (
			report engine.Report
			err    error
		)
		if once {
			report, err = engine.RoundOnce(ctx, cfg, dry, time.Now())
		} else {
			report, err = engine.Round(ctx, cfg, dry, time.Now())
		}
		if once || len(report.Events) != 0 {
			err = errors.Join(err, json.NewEncoder(out).Encode(report))
		}
		if once {
			return errors.Join(syncErr, err)
		}
		if err != nil && ctx.Err() == nil {
			logger.Print(err)
		}
		timer := time.NewTimer(config.Duration(cfg.PollInterval))
		select {
		case <-ctx.Done():
			timer.Stop()
		case <-timer.C:
		}
	}
	if once {
		return errors.Join(syncErr, ctx.Err())
	}
	return nil
}
