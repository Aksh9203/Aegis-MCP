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
	"github.com/Aksh9203/aegis-mcp/internal/audit"
	"github.com/Aksh9203/aegis-mcp/internal/inspector"
	"github.com/Aksh9203/aegis-mcp/internal/policy"
	"github.com/Aksh9203/aegis-mcp/internal/protocol"
	"github.com/Aksh9203/aegis-mcp/internal/redactor"
	"github.com/Aksh9203/aegis-mcp/internal/server"
	"github.com/Aksh9203/aegis-mcp/internal/telemetry"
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
	case "serve-http":
		return runServeHTTP(ctx, args[1:], stderr)
	case "pin":
		return runPin(ctx, args[1:], stderr)
	case "audit-verify":
		return runAuditVerify(ctx, args[1:], stdout, stderr)
	case "-h", "--help", "help":
		printUsage(stderr)
		return 0
	default:
		fmt.Fprintf(stderr, "aegis-mcp: unknown command %q\n\n", args[0])
		printUsage(stderr)
		return 2
	}
}

type pipelineOptions struct {
	configPath      string
	role            string
	serverName      string
	sessionID       string
	lockfilePath    string
	trustOnFirstUse bool
	poisoningMode   string
	uiAddr          string
	uiToken         string
	noUI            bool
	auditDBPath     string
	otlpEndpoint    string
	logger          *slog.Logger
}

type builtPipeline struct {
	middleware   transport.Middleware
	metrics      *telemetry.Metrics
	controlPlane *server.Server
	cleanup      func()
}

// buildSecurityPipeline constructs the single shared security, HITL, audit,
// and OpenTelemetry middleware stack used identically by both `proxy` (stdio)
// and `serve-http` (Streamable HTTP) modes — zero duplicated security logic.
func buildSecurityPipeline(ctx context.Context, opts pipelineOptions) (*builtPipeline, int) {
	logger := opts.logger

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
		responseGuard = policy.ResponseGuardConfig{
			Mode: policy.ResponseInjectionBlock,
		}
		taintGuardCfg policy.TaintGuardConfig
		argGuardCfg   policy.ArgumentGuardConfig
		redactorCfg   redactor.Config
		policyEngine  *policy.Engine
		cleanups      []func()
	)

	runCleanups := func() {
		for i := len(cleanups) - 1; i >= 0; i-- {
			cleanups[i]()
		}
	}

	if strings.TrimSpace(opts.configPath) != "" {
		cfg, err := policy.LoadConfig(opts.configPath)
		if err != nil {
			logger.Error("failed to load policy config (fail-closed startup)", "config", opts.configPath, "error", err)
			return nil, 1
		}
		engine, err := policy.NewEngine(cfg)
		if err != nil {
			logger.Error("failed to compile policy engine (fail-closed startup)", "config", opts.configPath, "error", err)
			return nil, 1
		}

		loadedCfg = cfg
		policyEngine = engine
		toolGuard = cfg.ToolGuard
		responseGuard = cfg.ResponseGuard
		taintGuardCfg = cfg.TaintGuard
		argGuardCfg = cfg.ArgumentGuard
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

	if lf := strings.TrimSpace(opts.lockfilePath); lf != "" {
		toolGuard.Lockfile = lf
	}
	if opts.trustOnFirstUse {
		toolGuard.PinningMode = policy.PinningModeTOFU
	}
	if pm := strings.TrimSpace(opts.poisoningMode); pm != "" {
		mode := policy.ToolPoisoningMode(strings.ToLower(pm))
		if !mode.IsValid() {
			logger.Error("invalid --poisoning-mode flag (fail-closed startup)", "poisoning_mode", pm)
			return nil, 2
		}
		toolGuard.PoisoningMode = mode
	}

	// Open optional tamper-evident SQLite audit store.
	var auditStore *audit.Store
	if dbPath := strings.TrimSpace(opts.auditDBPath); dbPath != "" {
		store, err := audit.Open(dbPath)
		if err != nil {
			logger.Error("failed to open audit SQLite store (fail-closed startup)", "db", dbPath, "error", err)
			return nil, 1
		}
		auditStore = store
		cleanups = append(cleanups, func() { _ = store.Close() })
	}

	// Initialize OpenTelemetry tracer (OTLP when --otlp-endpoint set, local otherwise).
	tp, tpShutdown, err := telemetry.InitTracer(ctx, telemetry.TracerConfig{
		ServiceName:  "aegis-mcp",
		OTLPEndpoint: strings.TrimSpace(opts.otlpEndpoint),
	})
	if err != nil {
		runCleanups()
		logger.Error("failed to initialize OpenTelemetry tracer", "error", err)
		return nil, 1
	}
	cleanups = append(cleanups, func() {
		sCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = tpShutdown(sCtx)
	})

	hub := approval.NewEventHub(approval.DefaultTrafficBufferSize)
	var broker *approval.Broker
	if !opts.noUI && strings.TrimSpace(opts.uiAddr) != "" {
		broker = approval.NewBroker(approvalTimeout, hub)
	}

	var pendingFn func() int
	if broker != nil {
		pendingFn = broker.PendingCount
	}
	metrics := telemetry.NewMetrics(pendingFn)

	taintTracker := inspector.NewTaintTracker(taintGuardCfg)
	argGuard := inspector.NewArgumentSchemaGuard(argGuardCfg)

	activeSessionID := strings.TrimSpace(opts.sessionID)
	var policyMW *policy.Middleware
	if policyEngine != nil {
		var approvalFn policy.ApprovalFunc
		if broker != nil {
			approvalFn = approval.NewPolicyApprovalFunc(broker)
		}

		pmw, err := policy.NewMiddleware(policyEngine, nil, policy.MiddlewareOptions{
			SessionID:    activeSessionID,
			Role:         strings.TrimSpace(opts.role),
			ServerName:   opts.serverName,
			Logger:       logger,
			SQLGuard:     inspector.NewSQLGuardFunc(inspector.NewSQLInspector()),
			PathGuard:    inspector.NewPathGuardFunc(inspector.NewPathInspector()),
			URLGuard:     inspector.NewURLGuardFunc(inspector.NewURLInspector(nil)),
			TaintCheck:   inspector.NewTaintCheckFunc(taintTracker),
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
			runCleanups()
			logger.Error("failed to initialize policy middleware", "error", err)
			return nil, 1
		}
		policyMW = pmw
		activeSessionID = pmw.SessionID()

		logger.Info("policy engine loaded",
			"config", opts.configPath,
			"rules", len(loadedCfg.Rules),
			"default_action", string(loadedCfg.DefaultAction),
			"role", strings.TrimSpace(opts.role),
			"server", opts.serverName,
			"session_id", activeSessionID,
		)
	}

	if toolGuard.IsEnabled() || responseGuard.IsEnabled() || taintGuardCfg.Enabled || argGuardCfg.Enabled {
		scanner, err := inspector.NewPoisoningScanner(inspector.PoisoningScannerConfig{
			Mode:                 toolGuard.PoisoningMode,
			MaxDescriptionLength: toolGuard.MaxDescriptionLength,
		})
		if err != nil {
			runCleanups()
			logger.Error("failed to initialize poisoning scanner (fail-closed startup)", "error", err)
			return nil, 1
		}
		var pinner *inspector.Pinner
		if toolGuard.IsEnabled() {
			p, err := inspector.NewPinner(inspector.PinnerConfig{
				LockfilePath: toolGuard.Lockfile,
				ServerName:   opts.serverName,
				Mode:         toolGuard.PinningMode,
			})
			if err != nil {
				runCleanups()
				logger.Error("failed to initialize tool pinner (fail-closed startup)", "error", err)
				return nil, 1
			}
			pinner = p
			activePinner = p
		}
		inspectorMW, err := inspector.NewMiddleware(scanner, pinner, inspector.MiddlewareOptions{
			ServerName:       opts.serverName,
			DefaultSessionID: activeSessionID,
			DisableToolGuard: !toolGuard.IsEnabled(),
			ArgumentGuard:    argGuard,
			ResponseGuard:    responseGuard,
			TaintTracker:     taintTracker,
			Logger:           logger,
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
			runCleanups()
			logger.Error("failed to initialize tool inspector middleware", "error", err)
			return nil, 1
		}
		middlewares = append(middlewares, inspectorMW)
	}

	if policyMW != nil {
		middlewares = append(middlewares, policyMW)
	}

	if redactorCfg.IsEnabled() {
		red, err := redactor.New(redactorCfg)
		if err != nil {
			runCleanups()
			logger.Error("failed to initialize response redactor (fail-closed startup)", "error", err)
			return nil, 1
		}
		redMW, err := redactor.NewMiddleware(red, redactor.MiddlewareOptions{
			Logger: logger,
			OnRedactionWithContext: func(rCtx context.Context, toolName string, summary redactor.RedactionSummary) {
				sid := activeSessionID
				if ident, ok := transport.RequestIdentityFromContext(rCtx); ok && ident.SessionID != "" {
					sid = ident.SessionID
				}
				if taintTracker.Enabled() && taintTracker.Config().ShouldTaintOnRedaction() {
					taintTracker.MarkTainted(sid, toolName, "response_secret_redacted")
				}
				hub.RecordTraffic(approval.TrafficEvent{
					SessionID:           sid,
					Server:              opts.serverName,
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
			runCleanups()
			logger.Error("failed to initialize response redactor middleware", "error", err)
			return nil, 1
		}
		middlewares = append(middlewares, redMW)
	}

	var controlPlane *server.Server
	if broker != nil {
		token := strings.TrimSpace(opts.uiToken)
		if token == "" {
			token = strings.TrimSpace(os.Getenv("AEGIS_UI_TOKEN"))
		}
		cp, err := server.New(server.Config{
			Addr:           strings.TrimSpace(opts.uiAddr),
			AuthToken:      token,
			Broker:         broker,
			Hub:            hub,
			AuditStore:     auditStore,
			MetricsHandler: metrics.Handler(),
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
			runCleanups()
			logger.Error("failed to initialize control plane server", "error", err)
			return nil, 1
		}
		if _, err := cp.Start(); err != nil {
			runCleanups()
			logger.Error("failed to start control plane server", "addr", opts.uiAddr, "error", err)
			return nil, 1
		}
		controlPlane = cp
		cleanups = append(cleanups, func() {
			sCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = cp.Shutdown(sCtx)
		})
	}

	instrumented := telemetry.WrapMiddleware(transport.Chain(middlewares...), telemetry.MiddlewareOptions{
		TracerProvider: tp,
		Metrics:        metrics,
		AuditStore:     auditStore,
		ServerName:     opts.serverName,
		SessionID:      activeSessionID,
	})

	return &builtPipeline{
		middleware:   instrumented,
		metrics:      metrics,
		controlPlane: controlPlane,
		cleanup:      runCleanups,
	}, 0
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
	auditDB := fs.String("audit-db", "", "optional SQLite path for tamper-evident hash-chained audit log")
	otlpEndpoint := fs.String("otlp-endpoint", "", "optional OpenTelemetry OTLP/HTTP trace exporter endpoint (e.g. http://127.0.0.1:4318)")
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

	pipe, exitCode := buildSecurityPipeline(ctx, pipelineOptions{
		configPath:      *configPath,
		role:            *role,
		serverName:      srvName,
		sessionID:       *sessionID,
		lockfilePath:    *lockfilePath,
		trustOnFirstUse: *trustOnFirstUse,
		poisoningMode:   *poisoningModeFlag,
		uiAddr:          *uiAddr,
		uiToken:         *uiToken,
		noUI:            *noUI,
		auditDBPath:     *auditDB,
		otlpEndpoint:    *otlpEndpoint,
		logger:          logger,
	})
	if exitCode != 0 {
		return exitCode
	}
	defer pipe.cleanup()

	proxy, err := transport.NewStdioProxy(transport.StdioConfig{
		Command:      upstreamArgs[0],
		Args:         upstreamArgs[1:],
		ClientIn:     stdin,
		ClientOut:    stdout,
		Stderr:       stderr,
		MaxFrameSize: *maxFrameSize,
		Logger:       logger,
		Middleware:   pipe.middleware,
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

func runServeHTTP(ctx context.Context, args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("serve-http", flag.ContinueOnError)
	fs.SetOutput(stderr)

	listenAddr := fs.String("listen", ":8090", "HTTP listen address for Streamable HTTP MCP proxy")
	upstreamURL := fs.String("upstream", "", "upstream remote MCP Streamable HTTP URL (required)")
	endpointPath := fs.String("path", "/mcp", "HTTP endpoint path for Streamable HTTP requests")
	configPath := fs.String("config", "", "path to declarative YAML policy config")
	role := fs.String("role", "developer", "default caller role when JWT does not override session.role")
	serverName := fs.String("server", "remote-http", "logical upstream server name for CEL rules and lockfile")
	lockfilePath := fs.String("lockfile", "", "path to SHA-256 tool pinning lockfile")
	trustOnFirstUse := fs.Bool("trust-on-first-use", false, "enable TOFU pinning when using --lockfile")
	poisoningModeFlag := fs.String("poisoning-mode", "", "tool-poisoning mode override (block or sanitize)")
	jwtSecret := fs.String("jwt-secret", "", "optional HS256 JWT secret for inbound bearer verification (or AEGIS_JWT_SECRET env)")
	uiAddr := fs.String("ui-addr", server.DefaultAddr, "listen address for embedded HITL dashboard & API (set --no-ui to disable)")
	uiToken := fs.String("ui-token", "", "optional bearer token for control-plane API/WS auth (or AEGIS_UI_TOKEN env)")
	noUI := fs.Bool("no-ui", false, "disable the embedded HTTP/WebSocket control-plane dashboard")
	auditDB := fs.String("audit-db", "", "optional SQLite path for tamper-evident hash-chained audit log")
	otlpEndpoint := fs.String("otlp-endpoint", "", "optional OpenTelemetry OTLP/HTTP trace exporter endpoint")
	logLevelStr := fs.String("log-level", "info", "log level (debug, info, warn, error)")
	maxFrameSize := fs.Int("max-frame-size", protocol.DefaultMaxFrameSize, "maximum JSON-RPC frame size in bytes")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	if strings.TrimSpace(*upstreamURL) == "" {
		fmt.Fprintln(stderr, "aegis-mcp serve-http: --upstream URL is required")
		return 2
	}

	level, err := parseLogLevel(*logLevelStr)
	if err != nil {
		fmt.Fprintf(stderr, "aegis-mcp serve-http: %v\n", err)
		return 2
	}

	logger := slog.New(slog.NewJSONHandler(stderr, &slog.HandlerOptions{
		Level: level,
	}))

	pipe, exitCode := buildSecurityPipeline(ctx, pipelineOptions{
		configPath:      *configPath,
		role:            *role,
		serverName:      strings.TrimSpace(*serverName),
		lockfilePath:    *lockfilePath,
		trustOnFirstUse: *trustOnFirstUse,
		poisoningMode:   *poisoningModeFlag,
		uiAddr:          *uiAddr,
		uiToken:         *uiToken,
		noUI:            *noUI,
		auditDBPath:     *auditDB,
		otlpEndpoint:    *otlpEndpoint,
		logger:          logger,
	})
	if exitCode != 0 {
		return exitCode
	}
	defer pipe.cleanup()

	secret := strings.TrimSpace(*jwtSecret)
	if secret == "" {
		secret = strings.TrimSpace(os.Getenv("AEGIS_JWT_SECRET"))
	}

	httpProxy, err := transport.NewStreamableHTTPProxy(transport.StreamableHTTPConfig{
		ListenAddr:       strings.TrimSpace(*listenAddr),
		UpstreamURL:      strings.TrimSpace(*upstreamURL),
		EndpointPath:     strings.TrimSpace(*endpointPath),
		MaxFrameSize:     *maxFrameSize,
		Auth:             transport.HTTPAuthConfig{JWTSecret: secret},
		Middleware:       pipe.middleware,
		MetricsHandler:   pipe.metrics.Handler(),
		Logger:           logger,
		ExtractTraceHTTP: telemetry.ExtractContextFromHTTP,
		InjectTraceHTTP:  telemetry.InjectContextIntoHTTP,
	})
	if err != nil {
		logger.Error("failed to initialize Streamable HTTP proxy", "error", err)
		return 1
	}

	if _, err := httpProxy.Start(); err != nil {
		logger.Error("failed to start Streamable HTTP proxy", "error", err)
		return 1
	}

	<-ctx.Done()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpProxy.Shutdown(shutdownCtx)
	logger.Info("aegis-mcp serve-http stopped gracefully")
	return 0
}

func runAuditVerify(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("audit-verify", flag.ContinueOnError)
	fs.SetOutput(stderr)

	dbPath := fs.String("db", "", "path to SQLite audit database (required)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if strings.TrimSpace(*dbPath) == "" {
		fmt.Fprintln(stderr, "aegis-mcp audit-verify: --db <path> is required")
		return 2
	}

	store, err := audit.Open(strings.TrimSpace(*dbPath))
	if err != nil {
		fmt.Fprintf(stderr, "aegis-mcp audit-verify: open db failed: %v\n", err)
		return 1
	}
	defer store.Close()

	res, err := store.Verify(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "aegis-mcp audit-verify: verification error: %v\n", err)
		return 1
	}

	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(res)

	if !res.Valid {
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

	if err := fw.WriteMessage(&protocol.Message{
		JSONRPC: protocol.JSONRPCVersion,
		Method:  protocol.MethodInitialized,
	}); err != nil {
		return nil, fmt.Errorf("send initialized notification: %w", err)
	}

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
	fmt.Fprintln(w, "  aegis-mcp proxy        [--config policy.yaml] [--audit-db audit.db] [--otlp-endpoint http://127.0.0.1:4318] [--ui-addr 127.0.0.1:8787] -- <upstream-cmd> [args...]")
	fmt.Fprintln(w, "  aegis-mcp serve-http   --listen :8090 --upstream http://... [--config policy.yaml] [--jwt-secret ...] [--audit-db audit.db] [--otlp-endpoint ...]")
	fmt.Fprintln(w, "  aegis-mcp pin          [--lockfile tools.lock.json] [--server name] -- <upstream-cmd> [args...]")
	fmt.Fprintln(w, "  aegis-mcp audit-verify --db audit.db")
}
