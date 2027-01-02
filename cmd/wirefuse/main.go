package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/1vk3y/wirefuse/internal/audit"
	"github.com/1vk3y/wirefuse/internal/ca"
	"github.com/1vk3y/wirefuse/internal/demo"
	"github.com/1vk3y/wirefuse/internal/hitl"
	"github.com/1vk3y/wirefuse/internal/metrics"
	"github.com/1vk3y/wirefuse/internal/policy"
	"github.com/1vk3y/wirefuse/internal/proxy"
	"github.com/1vk3y/wirefuse/internal/secrets"
)

var (
	version   = "0.1.0-dev"
	commit    = "none"
	buildDate = "unknown"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}
	cmd := os.Args[1]
	args := os.Args[2:]

	var err error
	switch cmd {
	case "serve":
		err = runServe(args)
	case "demo":
		err = demo.Run(os.Stdout)
	case "ca":
		err = runCA(args)
	case "policy":
		err = runPolicy(args)
	case "audit":
		err = runAudit(args)
	case "approve":
		err = runApprovalAction("approve", args)
	case "deny":
		err = runApprovalAction("deny", args)
	case "approvals":
		err = runListApprovals(args)
	case "version", "-v", "--version":
		if commit != "none" {
			fmt.Printf("wirefuse %s (commit=%s, built=%s)\n", version, commit, buildDate)
		} else {
			fmt.Printf("wirefuse %s\n", version)
		}
		return
	case "-h", "--help", "help":
		printUsage()
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", cmd)
		printUsage()
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Print(`wirefuse — single-binary transparent HTTPS proxy firewall for AI agent payments

Usage:
  wirefuse serve -c <policy.yaml> [flags]    Start transparent MITM proxy + approval admin server
  wirefuse demo                              Run live 7-case adversarial Bank + Stripe demo
  wirefuse ca init [--ca-dir .wirefuse/ca] [--export-cert ca.crt]  Generate local Root CA
  wirefuse policy check -c <policy.yaml>     Strictly validate YAML policy rules
  wirefuse policy reload [flags]             Zero-downtime hot-reload via Admin API (or send SIGHUP on Unix)
  wirefuse approvals [flags]                 List pending per-intent approval tickets
  wirefuse approve <id> [flags]              Approve one exact intent (single-use grant)
  wirefuse deny <id> [flags]                 Deny a pending approval ticket
  wirefuse audit verify <audit.jsonl>        Verify tamper-evident SHA-256 audit chain
  wirefuse version                           Print version
`)
}

type serveHooks struct {
	// Optional pre-bound listeners for deterministic tests.
	proxyListener net.Listener
	adminListener net.Listener
	// Optional hook invoked only in deterministic readiness tests while adminSrv
	// is serving and proxyReady is still false (before proxy listener binds).
	beforeProxyReady func(adminAddr string)
	// Optional hook invoked once both proxy and admin listeners are bound and
	// serving with proxyReady == true.
	onReady func(proxyAddr, adminAddr string)
}

func runServe(args []string) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return runServeContext(ctx, args)
}

func runServeContext(runCtx context.Context, args []string) error {
	return runServeWithHooks(runCtx, args, serveHooks{})
}

func runServeWithHooks(runCtx context.Context, args []string, hooks serveHooks) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	cfgPath := fs.String("c", "", "path to policy.yaml (required)")
	listenAddr := fs.String("listen", "127.0.0.1:8080", "proxy listen address")
	adminAddr := fs.String("admin", "127.0.0.1:8081", "loopback approval admin API address")
	adminToken := fs.String("admin-token", os.Getenv("WIREFUSE_ADMIN_TOKEN"), "bearer token for admin API (auto-generated if empty)")
	caDir := fs.String("ca-dir", ".wirefuse/ca", "directory for Root CA cert and key")
	auditPath := fs.String("audit", ".wirefuse/audit.jsonl", "tamper-evident JSONL audit log path")
	statePath := fs.String("state", ".wirefuse/state.json", "rolling spend state file path")
	webhookURL := fs.String("webhook-url", os.Getenv("WIREFUSE_WEBHOOK_URL"), "optional webhook URL for approval notifications")
	webhookSecret := fs.String("webhook-secret", os.Getenv("WIREFUSE_WEBHOOK_SECRET"), "optional HMAC-SHA256 signing secret for webhook")
	tgToken := fs.String("telegram-token", os.Getenv("WIREFUSE_TELEGRAM_BOT_TOKEN"), "optional Telegram Bot token for long-polling remote approval (no public IP required)")
	tgChatIDsRaw := fs.String("telegram-chat-ids", os.Getenv("WIREFUSE_TELEGRAM_CHAT_IDS"), "comma-separated authorized Telegram chat IDs (required when --telegram-token is set)")
	tgUserIDsRaw := fs.String("telegram-user-ids", os.Getenv("WIREFUSE_TELEGRAM_USER_IDS"), "optional comma-separated authorized Telegram user IDs (recommended for group chats)")
	tgProxyURL := fs.String("telegram-proxy", os.Getenv("WIREFUSE_TELEGRAM_PROXY"), "optional HTTP/HTTPS proxy URL for Telegram Bot API calls")
	slackBotToken := fs.String("slack-bot-token", os.Getenv("WIREFUSE_SLACK_BOT_TOKEN"), "optional Slack Bot OAuth token (xoxb-...) for Block Kit approval cards")
	slackAppToken := fs.String("slack-app-token", os.Getenv("WIREFUSE_SLACK_APP_TOKEN"), "optional Slack App-Level token (xapp-...) for outbound Socket Mode (no public IP required)")
	slackSigningSecret := fs.String("slack-signing-secret", os.Getenv("WIREFUSE_SLACK_SIGNING_SECRET"), "optional Slack Signing Secret for HTTP interactivity callback (/v1/slack/interactions)")
	slackChannelIDsRaw := fs.String("slack-channel-ids", os.Getenv("WIREFUSE_SLACK_CHANNEL_IDS"), "comma-separated authorized Slack channel IDs (required when Slack is enabled)")
	slackUserIDsRaw := fs.String("slack-user-ids", os.Getenv("WIREFUSE_SLACK_USER_IDS"), "optional comma-separated authorized Slack user IDs")
	slackProxyURL := fs.String("slack-proxy", os.Getenv("WIREFUSE_SLACK_PROXY"), "optional HTTP/HTTPS proxy URL for Slack API & Socket Mode")
	allowPrivate := fs.Bool("allow-private-upstream", false, "allow dialing private/loopback upstreams (testing only)")
	migrateLegacyUnits := fs.Bool("migrate-legacy-state-units", false, "explicitly stamp current policy accounting units onto active untagged v0.1.x state.json entries on startup")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *cfgPath == "" {
		return errors.New("serve requires -c <policy.yaml>")
	}

	cfg, err := policy.LoadFile(*cfgPath)
	if err != nil {
		return err
	}
	secStore, err := secrets.Load(cfg.Secrets)
	if err != nil {
		return err
	}
	// Pre-validate agent authentication and per-service mTLS transports BEFORE
	// opening state/audit handles or starting any background workers (V030-P2-06).
	agentAuth, err := proxy.NewAgentAuthenticator(cfg, secStore)
	if err != nil {
		return err
	}
	closeTransports := func(m map[string]*http.Transport) {
		for _, tr := range m {
			if tr != nil {
				tr.CloseIdleConnections()
			}
		}
	}
	serviceTransports, err := proxy.BuildServiceTransports(cfg, nil, *allowPrivate)
	if err != nil {
		return err
	}
	transportsOwnedByProxy := false
	defer func() {
		if !transportsOwnedByProxy {
			closeTransports(serviceTransports)
		}
	}()

	rootCA, err := ca.LoadOrCreate(*caDir)
	if err != nil {
		return err
	}
	auditLog, err := audit.Open(*auditPath)
	if err != nil {
		return err
	}
	defer func() { _ = auditLog.Close() }()

	stateStore, err := policy.OpenState(*statePath)
	if err != nil {
		return err
	}
	defer func() { _ = stateStore.Close() }()

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	// Enforce ledger accounting unit & schema consistency on startup
	// (V020-P0-02-B, V020-P1-FINAL-01, V030-P0-01, V030-P1-02, V030-P1-04):
	//  1. Recover any crash-interrupted legacy migration (reconciling its
	//     STATE_LEGACY_UNITS_MIGRATED audit event idempotently before clearing).
	//  2. If --migrate-legacy-state-units is explicitly set, run a complete
	//     side-effect-free preflight against enforcedSpecs before atomically
	//     stamping attested units + PendingMigration, auditing, and clearing.
	//  3. Globally verify ZERO active untagged legacy entries remain anywhere in
	//     state.json (including shadow, removed, or no-daily-limit services).
	//  4. Validate and bind authoritative enforced service specs in StateStore.
	completePendingMigration := func(pm *policy.PendingMigration) error {
		if pm == nil {
			return nil
		}
		if !auditLog.HasMigrationAudit(pm.ID) {
			if _, aerr := auditLog.Record(audit.Event{
				RequestID: pm.ID,
				EventType: "STATE_LEGACY_UNITS_MIGRATED",
				Decision:  "ALLOW",
				Reason:    "EXPLICIT_UNIT_MIGRATION",
				Note:      fmt.Sprintf("migration_id=%s migrated=%d", pm.ID, pm.Migrated),
			}); aerr != nil {
				return fmt.Errorf("audit legacy state unit migration %s: %w", pm.ID, aerr)
			}
			logger.Info("recorded legacy ledger unit migration audit", "migration_id", pm.ID, "entries", pm.Migrated)
		}
		if cerr := stateStore.ClearPendingMigration(pm.ID); cerr != nil {
			return fmt.Errorf("clear pending legacy migration %s: %w", pm.ID, cerr)
		}
		return nil
	}
	if err := completePendingMigration(stateStore.PendingMigration()); err != nil {
		return err
	}

	enforcedSpecs := policy.EnforcedLedgerSpecs(cfg)
	if *migrateLegacyUnits {
		pm, merr := stateStore.MigrateLegacyUnitsWithSpecs(enforcedSpecs)
		if merr != nil {
			return merr
		}
		if err := completePendingMigration(pm); err != nil {
			return err
		}
	}
	if err := stateStore.ValidateNoActiveLegacyUnits(); err != nil {
		return err
	}
	if err := stateStore.BindEnforcedSpecs(enforcedSpecs); err != nil {
		return err
	}
	token := strings.TrimSpace(*adminToken)
	if token == "" {
		token = randomHex(16)
	}

	gate := hitl.NewGate(cfg.ApprovalTTLDuration(), cfg.Defaults.ApprovalMode, nil)
	defer gate.Close() // Idempotent guard prevents worker leaks on any early startup error (V030-P2-06).
	gate.SetAdminToken(token)
	gate.SetAuditSink(func(eventType string, t hitl.Ticket) error {
		_, err := auditLog.Record(audit.Event{
			RequestID:         t.RequestID,
			AgentID:           t.AgentID,
			EventType:         eventType,
			Service:           t.Service,
			Method:            t.Method,
			Host:              t.Host,
			Path:              t.Path,
			IntentHash:        t.IntentHash,
			AmountMinor:       t.AmountMinor,
			Payee:             t.Payee,
			Currency:          t.Currency,
			LedgerAmountMinor: t.LedgerAmountMinor,
			LedgerCurrency:    t.LedgerCurrency,
			FXRate:            t.FXRate,
			Decision:          strings.ToUpper(string(t.Status)),
			Reason:            t.Reason,
			ApprovalID:        t.ID,
			Note:              t.DecisionNote,
		})
		if err != nil {
			logger.Error("hitl audit log write failed", "event", eventType, "ticket_id", t.ID, "err", err)
		}
		return err
	})
	gate.SetNotifyDropHandler(func(t hitl.Ticket, err error) {
		logger.Error("approval notification dropped after queue grace window", "ticket_id", t.ID, "service", t.Service, "err", err)
	})
	gate.EnableAsyncNotify(4, 256)

	notifiers := []hitl.Notifier{
		hitl.NotifierFunc(func(_ context.Context, t hitl.Ticket) error {
			intentPreview := t.IntentHash
			if len(intentPreview) > 19 {
				intentPreview = intentPreview[:19]
			}
			amtDisplay := hitl.FormatAmountWithCurrency(t.AmountDisplay, t.Currency)
			agentPart := ""
			if t.AgentID != "" {
				agentPart = " agent=" + t.AgentID
			}
			fmt.Fprintf(os.Stderr, "\n[APPROVAL REQUIRED] id=%s%s service=%s %s %s%s amount=%s payee=%s intent=%s\n  -> Run: wirefuse approve %s --token %s\n\n",
				t.ID, agentPart, t.Service, t.Method, t.Host, t.Path, amtDisplay, t.Payee, intentPreview, t.ID, token)
			return nil
		}),
	}
	if *webhookURL != "" {
		webhook := &hitl.WebhookNotifier{URL: *webhookURL, Secret: *webhookSecret}
		notifiers = append(notifiers, hitl.NotifierFunc(func(ctx context.Context, t hitl.Ticket) error {
			if werr := webhook.Notify(ctx, t); werr != nil {
				logger.Warn("approval webhook notification failed", "err", werr)
			}
			return nil
		}))
	}

	var (
		tgBot               *hitl.TelegramBot
		slackBot            *hitl.SlackBot
		channels            []hitl.ApprovalChannel
		botsOwnedByShutdown bool
	)
	// Ensure any already-constructed ApprovalChannel background loops (e.g.
	// Telegram cardSyncLoop / deferredFlushLoop or Slack workers) are cleanly
	// shut down on partial startup failures before shutdownAll takes ownership
	// (fixes V030-P2-06).
	defer func() {
		if !botsOwnedByShutdown {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			for i := len(channels) - 1; i >= 0; i-- {
				_ = channels[i].Shutdown(ctx)
			}
		}
	}()

	hasTGToken := strings.TrimSpace(*tgToken) != ""
	hasTGChats := strings.TrimSpace(*tgChatIDsRaw) != ""
	if hasTGToken || hasTGChats {
		if !hasTGToken {
			return errors.New("serve: --telegram-chat-ids set without --telegram-token / WIREFUSE_TELEGRAM_BOT_TOKEN")
		}
		chatIDs, err := hitl.ParseIDList(*tgChatIDsRaw)
		if err != nil {
			return fmt.Errorf("serve: parse --telegram-chat-ids: %w", err)
		}
		userIDs, err := hitl.ParseIDList(*tgUserIDsRaw)
		if err != nil {
			return fmt.Errorf("serve: parse --telegram-user-ids: %w", err)
		}
		tgBot, err = hitl.NewTelegramBot(gate, hitl.TelegramConfig{
			Token:                  *tgToken,
			AllowedChatIDs:         chatIDs,
			AllowedUserIDs:         userIDs,
			ProxyURL:               *tgProxyURL,
			DrainOldUpdatesOnStart: true,
			Logger:                 logger,
		})
		if err != nil {
			return fmt.Errorf("serve: init telegram bot: %w", err)
		}
		channels = append(channels, tgBot)
		notifiers = append(notifiers, hitl.NotifierFunc(func(ctx context.Context, t hitl.Ticket) error {
			if terr := tgBot.Notify(ctx, t); terr != nil {
				logger.Warn("telegram approval notification failed", "ticket_id", t.ID, "err", terr)
			}
			return nil
		}))
	}

	hasSlackAny := strings.TrimSpace(*slackBotToken) != "" ||
		strings.TrimSpace(*slackAppToken) != "" ||
		strings.TrimSpace(*slackSigningSecret) != "" ||
		strings.TrimSpace(*slackChannelIDsRaw) != ""
	if hasSlackAny {
		slackBot, err = hitl.NewSlackBot(gate, hitl.SlackConfig{
			BotToken:          *slackBotToken,
			AppToken:          *slackAppToken,
			SigningSecret:     *slackSigningSecret,
			AllowedChannelIDs: hitl.ParseStringList(*slackChannelIDsRaw),
			AllowedUserIDs:    hitl.ParseStringList(*slackUserIDsRaw),
			ProxyURL:          *slackProxyURL,
			Logger:            logger,
		})
		if err != nil {
			return fmt.Errorf("serve: init slack bot: %w", err)
		}
		channels = append(channels, slackBot)
		notifiers = append(notifiers, hitl.NotifierFunc(func(ctx context.Context, t hitl.Ticket) error {
			if serr := slackBot.Notify(ctx, t); serr != nil {
				logger.Warn("slack approval notification failed", "ticket_id", t.ID, "err", serr)
			}
			return nil
		}))
	}
	gate.SetNotifier(&hitl.MultiNotifier{Notifiers: notifiers})

	metricsReg := metrics.NewRegistry(version)
	gate.AddDecisionListener(func(t hitl.Ticket) {
		metricsReg.IncApprovalDecision(string(t.Status))
	})

	engine := policy.NewEngine(cfg, stateStore)
	proxySrv := proxy.New(*listenAddr, proxy.Options{
		CA:                   rootCA,
		Engine:               engine,
		Secrets:              secStore,
		AgentAuth:            agentAuth,
		ServiceTransports:    serviceTransports,
		Gate:                 gate,
		Audit:                auditLog,
		Metrics:              metricsReg,
		Logger:               logger,
		AllowPrivateUpstream: *allowPrivate,
	})
	transportsOwnedByProxy = true

	var (
		reloadMu     sync.Mutex
		proxyReady   atomic.Bool
		shuttingDown atomic.Bool
	)
	type reloadReport struct {
		Status         string `json:"status"`
		Trigger        string `json:"trigger"`
		Services       int    `json:"services"`
		ShadowServices int    `json:"shadow_services"`
		Agents         int    `json:"agents,omitempty"`
		Secrets        int    `json:"secrets"`
		ApprovalMode   string `json:"approval_mode"`
		ApprovalTTL    string `json:"approval_ttl"`
	}
	reloadPolicy := func(trigger string) (reloadReport, int, error) {
		reloadMu.Lock()
		defer reloadMu.Unlock()

		if shuttingDown.Load() || proxySrv.IsClosing() {
			metricsReg.IncPolicyReload(false)
			return reloadReport{}, http.StatusServiceUnavailable, errors.New("wirefuse is shutting down; policy reload rejected")
		}

		newCfg, loadErr := policy.LoadFile(*cfgPath)
		if loadErr != nil {
			metricsReg.IncPolicyReload(false)
			_, _ = auditLog.Record(audit.Event{
				EventType: "POLICY_RELOAD_FAILED",
				Decision:  "ERROR",
				Reason:    "POLICY_INVALID",
				Note:      fmt.Sprintf("trigger=%s err=%v", trigger, loadErr),
			})
			return reloadReport{}, http.StatusBadRequest, loadErr
		}
		newSecStore, secErr := secrets.Load(newCfg.Secrets)
		if secErr != nil {
			metricsReg.IncPolicyReload(false)
			_, _ = auditLog.Record(audit.Event{
				EventType: "POLICY_RELOAD_FAILED",
				Decision:  "ERROR",
				Reason:    "SECRET_LOAD_FAILED",
				Note:      fmt.Sprintf("trigger=%s err=%v", trigger, secErr),
			})
			return reloadReport{}, http.StatusBadRequest, secErr
		}
		newAgentAuth, authErr := proxy.NewAgentAuthenticator(newCfg, newSecStore)
		if authErr != nil {
			metricsReg.IncPolicyReload(false)
			_, _ = auditLog.Record(audit.Event{
				EventType: "POLICY_RELOAD_FAILED",
				Decision:  "ERROR",
				Reason:    "AGENT_AUTH_INVALID",
				Note:      fmt.Sprintf("trigger=%s err=%v", trigger, authErr),
			})
			return reloadReport{}, http.StatusBadRequest, authErr
		}
		newServiceTransports, mtlsErr := proxy.BuildServiceTransports(newCfg, nil, *allowPrivate)
		if mtlsErr != nil {
			metricsReg.IncPolicyReload(false)
			_, _ = auditLog.Record(audit.Event{
				EventType: "POLICY_RELOAD_FAILED",
				Decision:  "ERROR",
				Reason:    "MTLS_CONFIG_ERROR",
				Note:      fmt.Sprintf("trigger=%s err=%v", trigger, mtlsErr),
			})
			return reloadReport{}, http.StatusBadRequest, mtlsErr
		}

		prevEngine := proxySrv.Engine()
		var prevCfg *policy.Config
		if prevEngine != nil {
			prevCfg = prevEngine.Config()
		}
		if compatErr := policy.CheckReloadLedgerCompatibility(prevCfg, newCfg, stateStore); compatErr != nil {
			closeTransports(newServiceTransports)
			metricsReg.IncPolicyReload(false)
			_, _ = auditLog.Record(audit.Event{
				EventType: "POLICY_RELOAD_FAILED",
				Decision:  "ERROR",
				Reason:    "INCOMPATIBLE_LEDGER_UNIT",
				Note:      fmt.Sprintf("trigger=%s err=%v", trigger, compatErr),
			})
			return reloadReport{}, http.StatusBadRequest, compatErr
		}

		shadowCount := 0
		for i := range newCfg.Services {
			if newCfg.Services[i].IsShadow() {
				shadowCount++
			}
		}

		// Re-check shutdown right before auditing & publishing reload so a slow
		// LoadFile started just before shutdown cannot commit after closing began.
		if shuttingDown.Load() || proxySrv.IsClosing() {
			closeTransports(newServiceTransports)
			metricsReg.IncPolicyReload(false)
			return reloadReport{}, http.StatusServiceUnavailable, errors.New("wirefuse is shutting down; policy reload rejected")
		}

		// Atomically validate and bind the new authoritative enforced ledger specs
		// inside StateStore BEFORE auditing and swapping runtime snapshots
		// (closes in-flight TOCTOU splits across mode & unit switches, V030-P0-01).
		oldEnforcedSpecs := policy.EnforcedLedgerSpecs(prevCfg)
		newEnforcedSpecs := policy.EnforcedLedgerSpecs(newCfg)
		if bindErr := stateStore.BindEnforcedSpecs(newEnforcedSpecs); bindErr != nil {
			closeTransports(newServiceTransports)
			metricsReg.IncPolicyReload(false)
			_, _ = auditLog.Record(audit.Event{
				EventType: "POLICY_RELOAD_FAILED",
				Decision:  "ERROR",
				Reason:    "INCOMPATIBLE_LEDGER_UNIT",
				Note:      fmt.Sprintf("trigger=%s err=%v", trigger, bindErr),
			})
			return reloadReport{}, http.StatusBadRequest, bindErr
		}

		// Persist POLICY_RELOADED audit BEFORE swapping active runtime state (fail-closed).
		if _, aerr := auditLog.Record(audit.Event{
			EventType: "POLICY_RELOADED",
			Decision:  "ALLOW",
			Reason:    "HOT_RELOAD",
			Note:      fmt.Sprintf("trigger=%s services=%d shadow=%d agents=%d secrets=%d", trigger, len(newCfg.Services), shadowCount, len(newCfg.Agents), len(newCfg.Secrets)),
		}); aerr != nil {
			// Restore previous active ledger specs and release new transports on rollback!
			closeTransports(newServiceTransports)
			_ = stateStore.BindEnforcedSpecs(oldEnforcedSpecs)
			metricsReg.IncPolicyReload(false)
			return reloadReport{}, http.StatusServiceUnavailable, fmt.Errorf("audit policy reload failed (keeping previous policy): %w", aerr)
		}

		newEngine := policy.NewEngineWithCarryover(newCfg, stateStore, prevEngine)
		proxySrv.ReloadRuntime(newEngine, newSecStore, newAgentAuth, newServiceTransports)
		gate.UpdateDefaults(newCfg.ApprovalTTLDuration(), newCfg.Defaults.ApprovalMode)
		metricsReg.IncPolicyReload(true)

		rep := reloadReport{
			Status:         "reloaded",
			Trigger:        trigger,
			Services:       len(newCfg.Services),
			ShadowServices: shadowCount,
			Agents:         len(newCfg.Agents),
			Secrets:        len(newCfg.Secrets),
			ApprovalMode:   newCfg.Defaults.ApprovalMode,
			ApprovalTTL:    newCfg.Defaults.ApprovalTTL,
		}
		logger.Info("policy reloaded cleanly", "trigger", trigger, "services", rep.Services, "shadow_services", rep.ShadowServices, "agents", rep.Agents, "secrets", rep.Secrets)
		return rep, http.StatusOK, nil
	}

	writeMethodNotAllowed := func(w http.ResponseWriter, r *http.Request, allow string, jsonBody bool) {
		w.Header().Set("Allow", allow)
		if jsonBody {
			w.Header().Set("Content-Type", "application/json")
		} else {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		}
		w.WriteHeader(http.StatusMethodNotAllowed)
		if r.Method == http.MethodHead {
			return
		}
		if jsonBody {
			_, _ = io.WriteString(w, "{\"error\":\"method not allowed\"}\n")
		} else {
			_, _ = io.WriteString(w, "method not allowed\n")
		}
	}

	adminMux := http.NewServeMux()
	adminMux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeMethodNotAllowed(w, r, "GET, HEAD", false)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":  "ok",
				"version": version,
			})
		}
	})
	adminMux.HandleFunc("/readyz", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeMethodNotAllowed(w, r, "GET, HEAD", false)
			return
		}
		var errs []string
		ledgerOK := stateStore.BrokenErr() == nil
		if !ledgerOK {
			errs = append(errs, "ledger: "+stateStore.BrokenErr().Error())
		}
		auditOK := auditLog.BrokenErr() == nil
		if !auditOK {
			errs = append(errs, "audit: "+auditLog.BrokenErr().Error())
		}
		closing := shuttingDown.Load() || proxySrv.IsClosing()
		if closing {
			errs = append(errs, "proxy: shutting down")
		}
		proxyOK := proxyReady.Load() && !closing
		if !closing && !proxyOK {
			errs = append(errs, "proxy: listener not ready")
		}
		w.Header().Set("Content-Type", "application/json")
		if len(errs) > 0 {
			w.WriteHeader(http.StatusServiceUnavailable)
			if r.Method == http.MethodGet {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"status":    "not_ready",
					"ledger_ok": ledgerOK,
					"audit_ok":  auditOK,
					"proxy_ok":  proxyOK,
					"closing":   closing,
					"errors":    errs,
				})
			}
			return
		}
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":    "ready",
				"ledger_ok": true,
				"audit_ok":  true,
				"proxy_ok":  true,
			})
		}
	})
	adminMux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeMethodNotAllowed(w, r, "GET, HEAD", false)
			return
		}
		pending, active, dropped := gate.Stats()
		auditCount, _ := auditLog.Head()
		activeSpends := stateStore.ActiveSpendSnapshots()
		// Aggregate single-currency spend per service across agents using
		// arbitrary-precision big.Int so cross-agent sums exceeding MaxInt64
		// never wrap around to negative values (fixes V030-P2-08). Per-currency
		// buckets (cur != "") are never summed across currencies.
		svcTotalSpend := make(map[string]*big.Int)
		var agentSpends []metrics.AgentSpendSnapshot
		for key, spend := range activeSpends {
			svcName, agentID, cur := policy.ParseLedgerKey(key)
			if cur == "" {
				sum := svcTotalSpend[svcName]
				if sum == nil {
					sum = new(big.Int)
					svcTotalSpend[svcName] = sum
				}
				sum.Add(sum, big.NewInt(spend))
			}
			if agentID != "" || cur != "" {
				agentSpends = append(agentSpends, metrics.AgentSpendSnapshot{
					Agent:      agentID,
					Service:    svcName,
					Currency:   cur,
					SpendMinor: spend,
				})
			}
		}

		var svcSpends []metrics.ServiceSpendSnapshot
		var curLimits []metrics.CurrencyLimitSnapshot
		if curEng := proxySrv.Engine(); curEng != nil && curEng.Config() != nil {
			for i := range curEng.Config().Services {
				svc := &curEng.Config().Services[i]
				if len(svc.Rules.CurrencyLimits) > 0 {
					for cur, cl := range svc.Rules.CurrencyLimits {
						if cl.DailyLimit != nil {
							curLimits = append(curLimits, metrics.CurrencyLimitSnapshot{
								Service:    svc.Name,
								Currency:   cur,
								LimitMinor: *cl.DailyLimit,
							})
						}
					}
					continue
				}
				if svc.Rules.DailyLimit != nil || svc.Rules.HasAmountRules() {
					totalBig := svcTotalSpend[svc.Name]
					if totalBig == nil {
						totalBig = new(big.Int)
					}
					svcSpends = append(svcSpends, metrics.ServiceSpendSnapshot{
						Service:       svc.Name,
						SpendMinorBig: totalBig,
						LimitMinor:    svc.Rules.DailyLimit,
					})
				}
			}
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			metricsReg.WritePrometheus(w, metrics.RuntimeSnapshot{
				ActiveTunnels:     proxySrv.ActiveTunnels(),
				ApprovalsPending:  pending,
				ApprovalsActive:   active,
				NotificationsDrop: dropped,
				LedgerBroken:      stateStore.BrokenErr() != nil,
				AuditBroken:       auditLog.BrokenErr() != nil,
				AuditRecordsTotal: auditCount,
				ServiceSpends:     svcSpends,
				AgentSpends:       agentSpends,
				CurrencyLimits:    curLimits,
			})
		}
	})
	adminMux.HandleFunc("/v1/policy/reload", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeMethodNotAllowed(w, r, "POST", true)
			return
		}
		expected := "Bearer " + token
		got := r.Header.Get("Authorization")
		if len(got) != len(expected) || subtle.ConstantTimeCompare([]byte(got), []byte(expected)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		rep, status, rerr := reloadPolicy("admin_api")
		if rerr != nil {
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error":   "POLICY_RELOAD_FAILED",
				"message": rerr.Error(),
			})
			return
		}
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(rep)
	})
	if slackBot != nil && slackBot.HasInteractivityCallback() {
		adminMux.Handle("/v1/slack/interactions", slackBot.InteractionHandler())
	}
	adminMux.Handle("/", gate.AdminHandler())

	adminSrv := &http.Server{
		Addr:              *adminAddr,
		Handler:           adminMux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	botCtx, botCancel := context.WithCancel(runCtx)
	var botWG sync.WaitGroup
	tgReadyStatus := "ready"

	// Start all event-loop channels concurrently first so one channel's
	// readiness wait cannot delay launching another channel (fixes V040-P2-04).
	for _, ch := range channels {
		ch := ch
		if runnable, ok := ch.(hitl.RunnableApprovalChannel); ok && runnable.HasEventLoop() {
			botWG.Add(1)
			go func() {
				defer botWG.Done()
				if err := runnable.Run(botCtx); err != nil && !errors.Is(err, context.Canceled) {
					logger.Warn("approval channel loop exited", "channel", ch.Name(), "err", err)
				}
			}()
		}
	}

	shutdownChannelsAndStores := func(ctx context.Context) []error {
		var errs []error
		botCancel()
		for i := len(channels) - 1; i >= 0; i-- {
			ch := channels[i]
			if err := ch.Shutdown(ctx); err != nil {
				errs = append(errs, fmt.Errorf("%s shutdown: %w", ch.Name(), err))
			}
		}
		botsDone := make(chan struct{})
		go func() {
			botWG.Wait()
			close(botsDone)
		}()
		select {
		case <-botsDone:
		case <-ctx.Done():
			errs = append(errs, fmt.Errorf("bot shutdown timed out: %w", ctx.Err()))
		}
		gate.Close()
		if err := stateStore.Close(); err != nil {
			errs = append(errs, fmt.Errorf("state close: %w", err))
		}
		if err := auditLog.Close(); err != nil {
			errs = append(errs, fmt.Errorf("audit close: %w", err))
		}
		return errs
	}

	// Share one 10s startup readiness budget across all ReadyApprovalChannels
	// while honoring runCtx cancellation immediately (fixes V040-P2-04).
	readyTimer := time.NewTimer(10 * time.Second)
	readyTimedOut := false
	for _, ch := range channels {
		readyCh, ok := ch.(hitl.ReadyApprovalChannel)
		if !ok {
			continue
		}
		if readyTimedOut {
			select {
			case <-readyCh.Ready():
				if ch.Name() == "telegram" {
					tgReadyStatus = "ready"
				}
			default:
				if ch.Name() == "telegram" {
					tgReadyStatus = "initializing (retrying startup sync in background)"
				}
				logger.Warn("approval channel did not finish startup sync within 10s; continuing in background", "channel", ch.Name())
			}
			continue
		}
		select {
		case <-readyCh.Ready():
			if ch.Name() == "telegram" {
				tgReadyStatus = "ready"
			}
		case <-runCtx.Done():
			readyTimer.Stop()
			botsOwnedByShutdown = true
			shuttingDown.Store(true)
			logger.Info("shutting down during startup readiness wait", "reason", runCtx.Err().Error())
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			return errors.Join(shutdownChannelsAndStores(ctx)...)
		case <-readyTimer.C:
			readyTimedOut = true
			if ch.Name() == "telegram" {
				tgReadyStatus = "initializing (retrying startup sync in background)"
			}
			logger.Warn("approval channel did not finish startup sync within 10s; continuing in background", "channel", ch.Name())
		}
	}
	readyTimer.Stop()

	errCh := make(chan error, 2)
	cleanupBeforeServe := func(lns ...net.Listener) []error {
		botsOwnedByShutdown = true
		proxyReady.Store(false)
		shuttingDown.Store(true)
		var errs []error
		for _, ln := range lns {
			if ln != nil {
				_ = ln.Close()
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		errs = append(errs, shutdownChannelsAndStores(ctx)...)
		return errs
	}

	var (
		proxyLn net.Listener
		adminLn net.Listener
		lerr    error
	)
	if hooks.beforeProxyReady != nil {
		// Deterministic test hook path: bind and serve adminSrv first while
		// proxyReady is still false so tests can assert /readyz returns 503
		// before proxy listener binds, then bind proxy and flip proxyReady.
		if hooks.adminListener != nil {
			adminLn = hooks.adminListener
		} else {
			adminLn, lerr = net.Listen("tcp", *adminAddr)
			if lerr != nil {
				cleanupErrs := cleanupBeforeServe(hooks.proxyListener)
				return errors.Join(append([]error{fmt.Errorf("admin server listen %s: %w", *adminAddr, lerr)}, cleanupErrs...)...)
			}
		}
		go func() {
			if err := adminSrv.Serve(adminLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- fmt.Errorf("admin server: %w", err)
			}
		}()
		hooks.beforeProxyReady(adminLn.Addr().String())
		if hooks.proxyListener != nil {
			proxyLn = hooks.proxyListener
		} else {
			proxyLn, lerr = net.Listen("tcp", *listenAddr)
			if lerr != nil {
				botsOwnedByShutdown = true
				proxyReady.Store(false)
				shuttingDown.Store(true)
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				_ = adminSrv.Shutdown(ctx)
				cleanupErrs := shutdownChannelsAndStores(ctx)
				return errors.Join(append([]error{fmt.Errorf("proxy server listen %s: %w", *listenAddr, lerr)}, cleanupErrs...)...)
			}
		}
		go func() {
			if err := proxySrv.Serve(proxyLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- fmt.Errorf("proxy server: %w", err)
			}
		}()
		proxyReady.Store(true)
	} else {
		// Production startup order (fixes R4-P2-01): synchronously bind BOTH
		// listeners (proxy first, then admin) BEFORE starting adminSrv or
		// reporting ready, guaranteeing /readyz never returns 200 before the
		// proxy TCP listen socket is accepting connections.
		if hooks.proxyListener != nil {
			proxyLn = hooks.proxyListener
		} else {
			proxyLn, lerr = net.Listen("tcp", *listenAddr)
			if lerr != nil {
				cleanupErrs := cleanupBeforeServe(hooks.adminListener)
				return errors.Join(append([]error{fmt.Errorf("proxy server listen %s: %w", *listenAddr, lerr)}, cleanupErrs...)...)
			}
		}
		if hooks.adminListener != nil {
			adminLn = hooks.adminListener
		} else {
			adminLn, lerr = net.Listen("tcp", *adminAddr)
			if lerr != nil {
				cleanupErrs := cleanupBeforeServe(proxyLn)
				return errors.Join(append([]error{fmt.Errorf("admin server listen %s: %w", *adminAddr, lerr)}, cleanupErrs...)...)
			}
		}
		if runCtx.Err() != nil {
			logger.Info("shutting down before serving listeners", "reason", runCtx.Err().Error())
			return errors.Join(cleanupBeforeServe(proxyLn, adminLn)...)
		}
		proxyReady.Store(true)
		go func() {
			if err := proxySrv.Serve(proxyLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- fmt.Errorf("proxy server: %w", err)
			}
		}()
		go func() {
			if err := adminSrv.Serve(adminLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- fmt.Errorf("admin server: %w", err)
			}
		}()
	}

	shutdownAll := func() error {
		botsOwnedByShutdown = true
		proxyReady.Store(false)
		shuttingDown.Store(true)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		var errs []error
		if err := proxySrv.Shutdown(ctx); err != nil {
			errs = append(errs, fmt.Errorf("proxy shutdown: %w", err))
		}
		if err := adminSrv.Shutdown(ctx); err != nil {
			errs = append(errs, fmt.Errorf("admin shutdown: %w", err))
		}
		// Ensure any in-flight reloadPolicy finishes before closing state/audit stores (V020-P3-02).
		reloadMu.Lock()
		reloadMu.Unlock()
		errs = append(errs, shutdownChannelsAndStores(ctx)...)
		return errors.Join(errs...)
	}

	actualProxyAddr := proxyLn.Addr().String()
	actualAdminAddr := adminLn.Addr().String()
	absCA, _ := filepath.Abs(filepath.Join(*caDir, "ca.crt"))
	fmt.Fprintf(os.Stderr, "WireFuse %s listening on http://%s (admin: http://%s)\n", version, actualProxyAddr, actualAdminAddr)
	fmt.Fprintf(os.Stderr, "Approval UI   : http://%s/ui\n", actualAdminAddr)
	fmt.Fprintf(os.Stderr, "Observability : http://%s/metrics | /healthz | /readyz\n", actualAdminAddr)
	fmt.Fprintf(os.Stderr, "Admin token   : %s\n", token)
	fmt.Fprintf(os.Stderr, "Audit chain   : %s\n", *auditPath)
	if slackBot != nil {
		var modes []string
		if slackBot.HasSocketMode() {
			modes = append(modes, "Socket Mode (outbound-only, no public IP)")
		}
		if slackBot.HasInteractivityCallback() {
			modes = append(modes, "HTTP callback /v1/slack/interactions")
		}
		fmt.Fprintf(os.Stderr, "Slack HITL    : enabled (%s)\n", strings.Join(modes, " + "))
	}
	if tgBot != nil {
		fmt.Fprintf(os.Stderr, "Telegram HITL : enabled (long-polling, %s)\n", tgReadyStatus)
	}
	fmt.Fprintf(os.Stderr, "Agent exports :\n  export HTTPS_PROXY=http://%s\n  export HTTP_PROXY=http://%s\n  export SSL_CERT_FILE=%s\n  export NODE_EXTRA_CA_CERTS=%s\n", actualProxyAddr, actualProxyAddr, absCA, absCA)
	if hooks.onReady != nil {
		hooks.onReady(actualProxyAddr, actualAdminAddr)
	}

	reloadSigCh, stopReloadSig := watchReloadSignal()
	defer stopReloadSig()

	for {
		select {
		case err := <-errCh:
			if serr := shutdownAll(); serr != nil {
				logger.Warn("shutdown completed with errors", "err", serr)
			}
			return err
		case <-reloadSigCh:
			if _, _, rerr := reloadPolicy("sighup"); rerr != nil {
				logger.Error("SIGHUP policy reload failed (keeping previous policy)", "err", rerr)
			}
		case <-runCtx.Done():
			logger.Info("shutting down", "reason", runCtx.Err().Error())
			return shutdownAll()
		}
	}
}

func runCA(args []string) error {
	if len(args) == 0 || args[0] != "init" {
		return errors.New("usage: wirefuse ca init [--ca-dir .wirefuse/ca] [--export-cert /path/to/ca.crt]")
	}
	fs := flag.NewFlagSet("ca init", flag.ContinueOnError)
	caDir := fs.String("ca-dir", ".wirefuse/ca", "directory for Root CA cert and key")
	exportCert := fs.String("export-cert", "", "optional path to export ONLY the public Root CA certificate (never ca.key)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if _, err := ca.LoadOrCreate(*caDir); err != nil {
		return err
	}
	srcCert := filepath.Join(*caDir, "ca.crt")
	if dest := strings.TrimSpace(*exportCert); dest != "" {
		certPEM, err := os.ReadFile(srcCert)
		if err != nil {
			return fmt.Errorf("read generated ca cert: %w", err)
		}
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			return fmt.Errorf("create export-cert dir: %w", err)
		}
		tmp, err := os.CreateTemp(filepath.Dir(dest), ".ca-export-*")
		if err != nil {
			return fmt.Errorf("create temp export-cert: %w", err)
		}
		tmpName := tmp.Name()
		if _, err := tmp.Write(certPEM); err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
			return fmt.Errorf("write export-cert: %w", err)
		}
		if err := tmp.Chmod(0o644); err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
			return fmt.Errorf("chmod export-cert: %w", err)
		}
		if err := tmp.Sync(); err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
			return fmt.Errorf("sync export-cert: %w", err)
		}
		if err := tmp.Close(); err != nil {
			_ = os.Remove(tmpName)
			return fmt.Errorf("close export-cert: %w", err)
		}
		if err := os.Rename(tmpName, dest); err != nil {
			_ = os.Remove(tmpName)
			return fmt.Errorf("rename export-cert: %w", err)
		}
	}
	absCert, _ := filepath.Abs(srcCert)
	fmt.Printf("Root CA ready at %s\n", absCert)
	if dest := strings.TrimSpace(*exportCert); dest != "" {
		absExport, _ := filepath.Abs(dest)
		fmt.Printf("Exported public CA cert only to %s\n", absExport)
		absCert = absExport
	}
	fmt.Printf("Export in agent environment:\n  export SSL_CERT_FILE=%s\n  export REQUESTS_CA_BUNDLE=%s\n  export NODE_EXTRA_CA_CERTS=%s\n", absCert, absCert, absCert)
	return nil
}

func runPolicy(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: wirefuse policy <check|reload> [flags]")
	}
	switch args[0] {
	case "check":
		fs := flag.NewFlagSet("policy check", flag.ContinueOnError)
		cfgPath := fs.String("c", "", "path to policy.yaml")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *cfgPath == "" {
			return errors.New("policy check requires -c <policy.yaml>")
		}
		cfg, err := policy.LoadFile(*cfgPath)
		if err != nil {
			return err
		}
		fmt.Printf("Policy OK: %s (version=%d, unmatched_host=%s, enforcement=%s, approval_mode=%s, services=%d, secrets=%d)\n",
			*cfgPath, cfg.Version, cfg.Defaults.UnmatchedHost, cfg.Defaults.Enforcement, cfg.Defaults.ApprovalMode, len(cfg.Services), len(cfg.Secrets))
		for _, s := range cfg.Services {
			modeTag := ""
			if s.IsShadow() {
				modeTag = " [shadow]"
			}
			fmt.Printf("  - %s: %s%s methods=%v%s\n", s.Name, s.Host, s.PathPrefix, s.Methods, modeTag)
		}
		return nil
	case "reload":
		return runPolicyReload(args[1:])
	default:
		return errors.New("usage: wirefuse policy <check|reload> [flags]")
	}
}

func runPolicyReload(args []string) error {
	fs := flag.NewFlagSet("policy reload", flag.ContinueOnError)
	adminURL := fs.String("admin", "http://127.0.0.1:8081", "admin API base URL")
	token := fs.String("token", os.Getenv("WIREFUSE_ADMIN_TOKEN"), "admin bearer token")
	if err := fs.Parse(args); err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, strings.TrimRight(*adminURL, "/")+"/v1/policy/reload", nil)
	if err != nil {
		return err
	}
	if *token != "" {
		req.Header.Set("Authorization", "Bearer "+*token)
	}
	cliClient := newCLIHTTPClient()
	resp, err := cliClient.Do(req)
	if err != nil {
		return err
	}
	defer func() {
		_ = resp.Body.Close()
		cliClient.CloseIdleConnections()
	}()
	body, err := readBoundedCLIResponse(resp.Body, 4<<20)
	if err != nil {
		return fmt.Errorf("read response: %w", err)
	}
	if resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	fmt.Println(strings.TrimSpace(string(body)))
	return nil
}

func runAudit(args []string) error {
	if len(args) < 2 || args[0] != "verify" {
		return errors.New("usage: wirefuse audit verify <audit.jsonl>")
	}
	rep, err := audit.VerifyFile(args[1])
	if err != nil {
		return err
	}
	fmt.Printf("Audit chain OK: %d records verified (head=%s)\n", rep.Count, rep.HeadHash)
	return nil
}

func runListApprovals(args []string) error {
	fs := flag.NewFlagSet("approvals", flag.ContinueOnError)
	adminURL := fs.String("admin", "http://127.0.0.1:8081", "admin API base URL")
	token := fs.String("token", os.Getenv("WIREFUSE_ADMIN_TOKEN"), "admin bearer token")
	if err := fs.Parse(args); err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodGet, strings.TrimRight(*adminURL, "/")+"/v1/approvals", nil)
	if err != nil {
		return err
	}
	if *token != "" {
		req.Header.Set("Authorization", "Bearer "+*token)
	}
	cliClient := newCLIHTTPClient()
	resp, err := cliClient.Do(req)
	if err != nil {
		return err
	}
	defer func() {
		_ = resp.Body.Close()
		cliClient.CloseIdleConnections()
	}()
	body, err := readBoundedCLIResponse(resp.Body, 4<<20)
	if err != nil {
		return fmt.Errorf("read response: %w", err)
	}
	if resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	fmt.Println(string(body))
	return nil
}

func runApprovalAction(action string, args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: wirefuse %s <approval-id> [--admin http://127.0.0.1:8081] [--token ...] [--note ...]", action)
	}
	id := args[0]
	fs := flag.NewFlagSet(action, flag.ContinueOnError)
	adminURL := fs.String("admin", "http://127.0.0.1:8081", "admin API base URL")
	token := fs.String("token", os.Getenv("WIREFUSE_ADMIN_TOKEN"), "admin bearer token")
	note := fs.String("note", "", "operator audit note")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}

	payload, err := json.Marshal(map[string]string{"note": *note})
	if err != nil {
		return err
	}
	endpoint := fmt.Sprintf("%s/v1/approvals/%s/%s", strings.TrimRight(*adminURL, "/"), id, action)
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if *token != "" {
		req.Header.Set("Authorization", "Bearer "+*token)
	}
	cliClient := newCLIHTTPClient()
	resp, err := cliClient.Do(req)
	if err != nil {
		return err
	}
	defer func() {
		_ = resp.Body.Close()
		cliClient.CloseIdleConnections()
	}()
	body, err := readBoundedCLIResponse(resp.Body, 4<<20)
	if err != nil {
		return fmt.Errorf("read response: %w", err)
	}
	if resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	fmt.Println(strings.TrimSpace(string(body)))
	return nil
}

func readBoundedCLIResponse(r io.Reader, maxBytes int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("admin API response exceeded %d bytes", maxBytes)
	}
	return data, nil
}

func newCLIHTTPClient() *http.Client {
	return &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{DisableKeepAlives: true},
	}
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
