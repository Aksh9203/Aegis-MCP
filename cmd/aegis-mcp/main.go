package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/Aksh9203/aegis-mcp/internal/approval"
	"github.com/Aksh9203/aegis-mcp/internal/inspector"
	"github.com/Aksh9203/aegis-mcp/internal/policy"
	"github.com/Aksh9203/aegis-mcp/internal/protocol"
	"github.com/Aksh9203/aegis-mcp/internal/redactor"
	"github.com/Aksh9203/aegis-mcp/internal/server"
	"github.com/Aksh9203/aegis-mcp/internal/transport"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	code := run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}

	switch args[0] {
	case "proxy":
		return runProxy(ctx, args[1:], stdin, stdout, stderr)
	case "pin":
		return runPin(ctx, args[1:], stderr)
	case "-h", "--help", "help":
		printUsage(stderr)
		return 0
	default:
		fmt.Fprintf(stderr, "aegis-mcp: unknown command %q\n\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func runProxy(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("proxy", flag.ContinueOnError)
	fs.SetOutput(stderr)

	configPath := fs.String("config", "", "path to declarative YAML policy config")
	role := fs.String("role", "developer", "caller role exposed to CEL rules as session.role")
	serverName := fs.String("server", "", "logical upstream server name exposed to CEL rules and lockfile (defaults to upstream command basename)")
	sessionID := fs.String("session-id", "", "optional session identifier (auto-generated if omitted)")
	lockfilePath := fs.String("lockfile", "", "path to SHA-256 tool pinning lockfile (e.g. tools.lock.json)")
	trustOnFirstUse := fs.Bool("trust-on-first-use", false, "enable trust-on-first-use (TOFU) pinning when using --lockfile")
	poisoningModeFlag := fs.String("poisoning-mode", "", "tool-poisoning mode override (block or sanitize)")
	uiAddr := fs.String("ui-addr", server.DefaultAddr, "listen address for embedded HITL dashboard & API (set --no-ui to disable)")
	uiToken := fs.String("ui-token", "", "optional bearer token for control-plane API/WS auth (or AEGIS_UI_TOKEN env)")
	noUI := fs.Bool("no-ui", false, "disable the embedded HTTP/WebSocket control-plane dashboard")
	logLevelStr := fs.String("log-level", "info", "log level (debug, info, warn, error)")
	maxFrameSize := fs.Int("max-frame-size", protocol.DefaultMaxFrameSize, "maximum JSON-RPC frame size in bytes")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	upstreamArgs := fs.Args()
	if len(upstreamArgs) == 0 {
		fmt.Fprintln(stderr, "aegis-mcp proxy: missing upstream command (usage: aegis-mcp proxy [flags] -- <command> [args...])")
		return 2
	}

	level, err := parseLogLevel(*logLevelStr)
	if err != nil {
		fmt.Fprintf(stderr, "aegis-mcp proxy: %v\n", err)
		return 2
	}

	// INVARIANT: All logs MUST go strictly to stderr, never stdout.
	logger := slog.New(slog.NewJSONHandler(stderr, &slog.HandlerOptions{
		Level: level,
	}))

	srvName := strings.TrimSpace(*serverName)
	if srvName == "" {
		srvName = filepath.Base(upstreamArgs[0])
	}

	var (
		middlewares     []transport.Middleware
		loadedCfg       *policy.PolicyConfig
		activePinner    *inspector.Pinner
		approvalTimeout = approval.DefaultApprovalTimeout
		toolGuard       = policy.ToolGuardConfig{
			PoisoningMode:        policy.PoisoningModeBlock,
			MaxDescriptionLength: policy.DefaultMaxDescriptionLength,
			PinningMode:          policy.PinningModeStrict,
		}
		redactorCfg redactor.Config
		policyEngine *policy.Engine
	)

	if strings.TrimSpace(*configPath) != "" {
		cfg, err := policy.LoadConfig(*configPath)
		if err != nil {
			logger.Error("failed to load policy config (fail-closed startup)", "config", *configPath, "error", err)
			return 1
		}
		engine, err := policy.NewEngine(cfg)
		if err != nil {
			logger.Error("failed to compile policy engine (fail-closed startup)", "config", *configPath, "error", err)
			return 1
		}

		loadedCfg = cfg
		policyEngine = engine
		toolGuard = cfg.ToolGuard
		if cfg.SessionLimits.ApprovalTimeoutSeconds > 0 {
			approvalTimeout = time.Duration(cfg.SessionLimits.ApprovalTimeoutSeconds) * time.Second
		}
		redactorCfg = redactor.Config{
			Enabled:          cfg.Redactor.Enabled,
			EntropyEnabled:   cfg.Redactor.EntropyEnabled,
			EntropyThreshold: cfg.Redactor.EntropyThreshold,
			EntropyMinLength: cfg.Redactor.EntropyMinLength,
			Allowlist:        cfg.Redactor.Allowlist,
		}
	}

	// Apply CLI flag overrides on top of policy.ToolGuard defaults.
	if lf := strings.TrimSpace(*lockfilePath); lf != "" {
		toolGuard.Lockfile = lf
	}
	if *trustOnFirstUse {
		toolGuard.PinningMode = policy.PinningModeTOFU
	}
	if pm := strings.TrimSpace(*poisoningModeFlag); pm != "" {
		mode := policy.ToolPoisoningMode(strings.ToLower(pm))
		if !mode.IsValid() {
			logger.Error("invalid --poisoning-mode flag (fail-closed startup)", "poisoning_mode", pm)
			return 2
		}
		toolGuard.PoisoningMode = mode
	}

	// Control plane event hub & HITL approval broker.
	hub := approval.NewEventHub(approval.DefaultTrafficBufferSize)
	var broker *approval.Broker
	var controlPlane *server.Server

	if !*noUI && strings.TrimSpace(*uiAddr) != "" {
		broker = approval.NewBroker(approvalTimeout, hub)
	}

	if toolGuard.IsEnabled() {
		scanner, err := inspector.NewPoisoningScanner(inspector.PoisoningScannerConfig{
			Mode:                 toolGuard.PoisoningMode,
			MaxDescriptionLength: toolGuard.MaxDescriptionLength,
		})
		if err != nil {
			logger.Error("failed to initialize poisoning scanner (fail-closed startup)", "error", err)
			return 1
		}
		pinner, err := inspector.NewPinner(inspector.PinnerConfig{
			LockfilePath: toolGuard.Lockfile,
			ServerName:   srvName,
			Mode:         toolGuard.PinningMode,
		})
		if err != nil {
			logger.Error("failed to initialize tool pinner (fail-closed startup)", "error", err)
			return 1
		}
		activePinner = pinner
		inspectorMW, err := inspector.NewMiddleware(scanner, pinner, inspector.MiddlewareOptions{
			ServerName: srvName,
			Logger:     logger,
			OnSecurityEvent: func(ev inspector.SecurityEvent) {
				hub.RecordTraffic(approval.TrafficEvent{
					Server:   ev.Server,
					Method:   protocol.MethodToolsList,
					ToolName: ev.ToolName,
					Status:   "POISON_BLOCKED",
					RuleID:   ev.Type,
					Reason:   ev.Reason,
					Metadata: map[string]any{
						"severity":      ev.Severity,
						"action":        ev.Action,
						"expected_hash": ev.ExpectedHash,
						"actual_hash":   ev.ActualHash,
						"findings":      len(ev.Findings),
					},
				})
			},
		})
		if err != nil {
			logger.Error("failed to initialize tool inspector middleware", "error", err)
			return 1
		}
		middlewares = append(middlewares, inspectorMW)
	}

	if policyEngine != nil {
		var approvalFn policy.ApprovalFunc
		if broker != nil {
			approvalFn = approval.NewPolicyApprovalFunc(broker)
		}

		pmw, err := policy.NewMiddleware(policyEngine, nil, policy.MiddlewareOptions{
			SessionID:    strings.TrimSpace(*sessionID),
			Role:         strings.TrimSpace(*role),
			ServerName:   srvName,
			Logger:       logger,
			SQLGuard:     inspector.NewSQLGuardFunc(inspector.NewSQLInspector()),
			ApprovalFunc: approvalFn,
			OnDecision: func(ev policy.DecisionEvent) {
				hub.RecordTraffic(approval.TrafficEvent{
					SessionID: ev.SessionID,
					Server:    ev.Server,
					Method:    protocol.MethodToolsCall,
					ToolName:  ev.ToolName,
					Status:    ev.Status,
					RuleID:    ev.RuleID,
					Reason:    ev.Reason,
					LatencyMS: float64(ev.Latency.Microseconds()) / 1000.0,
					Metadata:  ev.Metadata,
				})
			},
		})
		if err != nil {
			logger.Error("failed to initialize policy middleware", "error", err)
			return 1
		}
		middlewares = append(middlewares, pmw)

		logger.Info("policy engine loaded",
			"config", *configPath,
			"rules", len(loadedCfg.Rules),
			"default_action", string(loadedCfg.DefaultAction),
			"role", strings.TrimSpace(*role),
			"server", srvName,
			"session_id", pmw.SessionID(),
		)
	}

	if redactorCfg.IsEnabled() {
		red, err := redactor.New(redactorCfg)
		if err != nil {
			logger.Error("failed to initialize response redactor (fail-closed startup)", "error", err)
			return 1
		}
		redMW, err := redactor.NewMiddleware(red, redactor.MiddlewareOptions{
			Logger: logger,
			OnRedaction: func(toolName string, summary redactor.RedactionSummary) {
				hub.RecordTraffic(approval.TrafficEvent{
					Server:              srvName,
					Method:              protocol.MethodToolsCall,
					ToolName:            toolName,
					Status:              "ALLOW",
					RuleID:              "response-redactor",
					Reason:              fmt.Sprintf("redacted %d sensitive value(s) from response", summary.TotalRedactions),
					RedactionCount:      summary.TotalRedactions,
					RedactionCategories: summary.Counts,
				})
			},
		})
		if err != nil {
			logger.Error("failed to initialize response redactor middleware", "error", err)
			return 1
		}
		middlewares = append(middlewares, redMW)
	}

	if broker != nil {
		token := strings.TrimSpace(*uiToken)
		if token == "" {
			token = strings.TrimSpace(os.Getenv("AEGIS_UI_TOKEN"))
		}
		cp, err := server.New(server.Config{
			Addr:      strings.TrimSpace(*uiAddr),
			AuthToken: token,
			Broker:    broker,
			Hub:       hub,
			PolicySnapshot: func() *policy.PolicyConfig {
				return loadedCfg
			},
			PinnedTools: func() []inspector.PinnedToolView {
				if activePinner == nil {
					return nil
				}
				return activePinner.Snapshot()
			},
			Logger: logger,
		})
		if err != nil {
			logger.Error("failed to initialize control plane server", "error", err)
			return 1
		}
		if _, err := cp.Start(); err != nil {
			logger.Error("failed to start control plane server", "addr", *uiAddr, "error", err)
			return 1
		}
		controlPlane = cp
		defer func() {
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = controlPlane.Shutdown(shutdownCtx)
		}()
	}

	proxy, err := transport.NewStdioProxy(transport.StdioConfig{
		Command:      upstreamArgs[0],
		Args:         upstreamArgs[1:],
		ClientIn:     stdin,
		ClientOut:    stdout,
		Stderr:       stderr,
		MaxFrameSize: *maxFrameSize,
		Logger:       logger,
		Middlewares:  middlewares,
	})
	if err != nil {
		logger.Error("failed to initialize stdio proxy", "error", err)
		return 1
	}

	if err := proxy.Run(ctx); err != nil {
		if errors.Is(err, context.Canceled) {
			logger.Info("aegis-mcp proxy stopped gracefully")
			return 0
		}
		logger.Error("aegis-mcp proxy exited with error", "error", err)
		return 1
	}
	return 0
}

func runPin(ctx context.Context, args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("pin", flag.ContinueOnError)
	fs.SetOutput(stderr)

	lockfilePath := fs.String("lockfile", "tools.lock.json", "path to write canonical tool SHA-256 lockfile")
	serverName := fs.String("server", "", "logical upstream server name (defaults to upstream command basename)")
	maxDescLen := fs.Int("max-description-length", policy.DefaultMaxDescriptionLength, "maximum allowed tool description length")
	timeout := fs.Duration("timeout", 15*time.Second, "timeout for upstream MCP handshake and tools/list")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	upstreamArgs := fs.Args()
	if len(upstreamArgs) == 0 {
		fmt.Fprintln(stderr, "aegis-mcp pin: missing upstream command (usage: aegis-mcp pin [--lockfile tools.lock.json] -- <command> [args...])")
		return 2
	}

	logger := slog.New(slog.NewJSONHandler(stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	scanner, err := inspector.NewPoisoningScanner(inspector.PoisoningScannerConfig{
		Mode:                 policy.PoisoningModeBlock,
		MaxDescriptionLength: *maxDescLen,
	})
	if err != nil {
		logger.Error("invalid scanner configuration", "error", err)
		return 2
	}

	srvName := strings.TrimSpace(*serverName)
	if srvName == "" {
		srvName = filepath.Base(upstreamArgs[0])
	}

	pinCtx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()

	tools, err := fetchUpstreamTools(pinCtx, upstreamArgs[0], upstreamArgs[1:], stderr)
	if err != nil {
		logger.Error("failed to fetch tools/list from upstream server", "error", err)
		return 1
	}

	// Refuse to pin any poisoned tool (fail-closed).
	for _, tool := range tools {
		scan := scanner.Inspect(tool)
		if scan.Poisoned {
			logger.Error("refusing to pin poisoned tool manifest (fail-closed)",
				"tool", tool.Name,
				"findings", len(scan.Findings),
				"first_rule", scan.Findings[0].Rule,
				"detail", scan.Findings[0].Detail,
			)
			return 1
		}
	}

	if _, err := inspector.PinAll(*lockfilePath, srvName, tools); err != nil {
		logger.Error("failed to write lockfile", "lockfile", *lockfilePath, "error", err)
		return 1
	}

	logger.Info("pinned MCP tool manifest successfully",
		"lockfile", *lockfilePath,
		"server", srvName,
		"tools_pinned", len(tools),
	)
	return 0
}

func fetchUpstreamTools(ctx context.Context, command string, args []string, stderr io.Writer) ([]protocol.ToolDefinition, error) {
	cmd := exec.CommandContext(ctx, command, args...)
	cmd.Stderr = stderr
	cmd.WaitDelay = 3 * time.Second

	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("open stdin pipe: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		return nil, fmt.Errorf("open stdout pipe: %w", err)
	}

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start upstream %q: %w", command, err)
	}
	defer func() {
		_ = stdin.Close()
		_ = cmd.Wait()
	}()

	fw := protocol.NewFrameWriter(stdin, protocol.DefaultMaxFrameSize)
	fr := protocol.NewFrameReader(stdout, protocol.DefaultMaxFrameSize)

	// 1. initialize
	if err := fw.WriteMessage(&protocol.Message{
		JSONRPC: protocol.JSONRPCVersion,
		ID:      json.RawMessage(`1`),
		Method:  protocol.MethodInitialize,
		Params:  json.RawMessage(`{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"aegis-mcp-pin","version":"0.1.0"}}`),
	}); err != nil {
		return nil, fmt.Errorf("send initialize: %w", err)
	}
	initResp, err := readMatchingResponse(fr, "1")
	if err != nil {
		return nil, fmt.Errorf("read initialize response: %w", err)
	}
	if initResp.Error != nil {
		return nil, fmt.Errorf("initialize failed: %s", initResp.Error.Error())
	}

	// 2. notifications/initialized
	if err := fw.WriteMessage(&protocol.Message{
		JSONRPC: protocol.JSONRPCVersion,
		Method:  protocol.MethodInitialized,
	}); err != nil {
		return nil, fmt.Errorf("send initialized notification: %w", err)
	}

	// 3. tools/list (follow nextCursor if paginated)
	var allTools []protocol.ToolDefinition
	cursor := ""
	reqNum := 2
	for {
		reqID := fmt.Sprintf("%d", reqNum)
		reqNum++

		msg := &protocol.Message{
			JSONRPC: protocol.JSONRPCVersion,
			ID:      json.RawMessage(reqID),
			Method:  protocol.MethodToolsList,
		}
		if cursor != "" {
			paramsBytes, _ := json.Marshal(map[string]string{"cursor": cursor})
			msg.Params = paramsBytes
		}

		if err := fw.WriteMessage(msg); err != nil {
			return nil, fmt.Errorf("send tools/list: %w", err)
		}
		resp, err := readMatchingResponse(fr, reqID)
		if err != nil {
			return nil, fmt.Errorf("read tools/list response: %w", err)
		}
		if resp.Error != nil {
			return nil, fmt.Errorf("tools/list failed: %s", resp.Error.Error())
		}
		listRes, err := resp.ParseToolsListResult()
		if err != nil {
			return nil, err
		}
		allTools = append(allTools, listRes.Tools...)

		if listRes.NextCursor == "" {
			break
		}
		cursor = listRes.NextCursor
	}

	_ = stdin.Close()
	return allTools, nil
}

func readMatchingResponse(fr *protocol.FrameReader, wantID string) (*protocol.Message, error) {
	for {
		msg, err := fr.ReadMessage()
		if err != nil {
			return nil, err
		}
		if msg.IsResponse() {
			if id, ok := msg.NormalizedID(); ok && id == wantID {
				return msg, nil
			}
		}
	}
}

func parseLogLevel(raw string) (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "debug":
		return slog.LevelDebug, nil
	case "info", "":
		return slog.LevelInfo, nil
	case "warn", "warning":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return slog.LevelInfo, fmt.Errorf("invalid --log-level %q (expected debug, info, warn, or error)", raw)
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  aegis-mcp proxy [--config policy.yaml] [--role developer] [--lockfile tools.lock.json] [--ui-addr 127.0.0.1:8787] [--ui-token secret] [--no-ui] -- <upstream-cmd> [args...]")
	fmt.Fprintln(w, "  aegis-mcp pin   [--lockfile tools.lock.json] [--server name] -- <upstream-cmd> [args...]")
}
