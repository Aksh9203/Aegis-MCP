package policy

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/Aksh9203/aegis-mcp/internal/protocol"
	"github.com/Aksh9203/aegis-mcp/internal/transport"
)

// SQLGuardFunc evaluates a tool call's arguments against a rule's SQLGuardConfig.
// Injected by callers (e.g. inspector.NewSQLGuardFunc) to avoid circular imports.
type SQLGuardFunc func(args map[string]any, cfg SQLGuardConfig) (allowed bool, violations []string, err error)

// PathGuardFunc evaluates a tool call's filesystem arguments against a rule's PathGuardConfig.
type PathGuardFunc func(args map[string]any, cfg PathGuardConfig) (allowed bool, violations []string, err error)

// URLGuardFunc evaluates a tool call's outbound URL arguments against a rule's URLGuardConfig.
type URLGuardFunc func(ctx context.Context, args map[string]any, cfg URLGuardConfig) (allowed bool, violations []string, err error)

// TaintCheckFunc checks whether an outbound sink tool call in a tainted session
// must be denied or escalated to require_approval.
type TaintCheckFunc func(sessionID, toolName string) (action Action, tainted bool, reason string)

// ApprovalRequest carries the context needed by a Human-in-the-Loop approval gate.
type ApprovalRequest struct {
	SessionID string
	Server    string
	ToolName  string
	RuleID    string
	Reason    string
	Role      string
	Arguments map[string]any
	SQL       string
	Timeout   time.Duration
}

// ApprovalOutcome represents the result of a Human-in-the-Loop approval gate.
type ApprovalOutcome struct {
	Approved   bool
	TimedOut   bool
	ApprovalID string
	Scope      string
	Reason     string
	Operator   string
}

// ApprovalFunc pauses an in-flight request for operator approval.
type ApprovalFunc func(ctx context.Context, req ApprovalRequest) (ApprovalOutcome, error)

// DecisionEvent summarizes a policy decision for telemetry / live traffic feeds.
type DecisionEvent struct {
	SessionID string
	Server    string
	ToolName  string
	Status    string
	RuleID    string
	Reason    string
	Latency   time.Duration
	Metadata  map[string]any
}

// MiddlewareOptions configures the policy enforcement transport.Middleware.
type MiddlewareOptions struct {
	SessionID    string
	Role         string
	ServerName   string
	Logger       *slog.Logger
	SQLGuard     SQLGuardFunc
	PathGuard    PathGuardFunc
	URLGuard     URLGuardFunc
	TaintCheck   TaintCheckFunc
	ApprovalFunc ApprovalFunc
	OnDecision   func(DecisionEvent)
}

// Middleware adapts a compiled policy.Engine and policy.Limiter to the
// transport.Middleware interface for fail-closed JSON-RPC enforcement.
type Middleware struct {
	engine       *Engine
	limiter      *Limiter
	sqlGuard     SQLGuardFunc
	pathGuard    PathGuardFunc
	urlGuard     URLGuardFunc
	taintCheck   TaintCheckFunc
	approvalFunc ApprovalFunc
	onDecision   func(DecisionEvent)
	sessionID    string
	role         string
	serverName   string
	logger       *slog.Logger
}

// NewMiddleware constructs a policy enforcement Middleware.
// If limiter is nil, one is initialized from engine.Config().SessionLimits.
func NewMiddleware(engine *Engine, limiter *Limiter, opts MiddlewareOptions) (*Middleware, error) {
	if engine == nil {
		return nil, fmt.Errorf("policy: non-nil engine is required")
	}
	if limiter == nil {
		limiter = NewLimiter(engine.Config().SessionLimits.MaxCallsPerSession)
	}
	sessionID := opts.SessionID
	if sessionID == "" {
		sessionID = generateSessionID()
	}
	return &Middleware{
		engine:       engine,
		limiter:      limiter,
		sqlGuard:     opts.SQLGuard,
		pathGuard:    opts.PathGuard,
		urlGuard:     opts.URLGuard,
		taintCheck:   opts.TaintCheck,
		approvalFunc: opts.ApprovalFunc,
		onDecision:   opts.OnDecision,
		sessionID:    sessionID,
		role:         opts.Role,
		serverName:   opts.ServerName,
		logger:       opts.Logger,
	}, nil
}

// SessionID returns the active session identifier used for budgeting and CEL context.
func (m *Middleware) SessionID() string {
	return m.sessionID
}

// OnClientMessage enforces session call budgets, zero-trust CEL policy rules,
// SQL AST guardrails, HITL approvals, and per-rule token-bucket rate limits on
// every MCP `tools/call` request.
func (m *Middleware) OnClientMessage(ctx context.Context, msg *protocol.Message) (transport.Decision, *protocol.Message, error) {
	if msg == nil {
		return transport.DecisionDeny, nil, fmt.Errorf("policy: nil client message")
	}

	// Only enforce tool-call policy rules on tools/call; protocol handshake & discovery pass through.
	if msg.Method != protocol.MethodToolsCall {
		return transport.DecisionAllow, msg, nil
	}

	start := time.Now()
	params, err := msg.ParseToolCallParams()
	if err != nil {
		m.emitDecision("", "DENY", "invalid-params", err.Error(), time.Since(start), nil)
		return transport.DecisionDeny, protocol.NewPolicyDeniedError(msg.ID, fmt.Sprintf("invalid tools/call params (fail-closed): %v", err), map[string]any{
			"rule_id": "invalid-params",
		}), nil
	}

	args, err := params.ParseArguments()
	if err != nil {
		m.emitDecision(params.Name, "DENY", "invalid-arguments", err.Error(), time.Since(start), nil)
		return transport.DecisionDeny, protocol.NewPolicyDeniedError(msg.ID, fmt.Sprintf("invalid tools/call arguments (fail-closed): %v", err), map[string]any{
			"rule_id": "invalid-arguments",
			"tool":    params.Name,
		}), nil
	}

	sessionID := m.sessionID
	role := m.role
	if ident, ok := transport.RequestIdentityFromContext(ctx); ok {
		if ident.SessionID != "" {
			sessionID = ident.SessionID
		}
		if ident.Role != "" {
			role = ident.Role
		}
	}

	// 1. Enforce atomic session call budget first to stop runaway loops immediately.
	callCount, budgetErr := m.limiter.RecordSessionCall(sessionID)
	if budgetErr != nil {
		m.logDecision("rate_limited", params.Name, "session-budget", budgetErr.Error())
		m.emitDecision(params.Name, "RATE_LIMITED", "session-budget", budgetErr.Error(), time.Since(start), nil)
		return transport.DecisionDeny, protocol.NewRateLimitedError(msg.ID, budgetErr.Error(), map[string]any{
			"rule_id":    "session-budget",
			"tool":       params.Name,
			"session_id": sessionID,
			"call_count": callCount,
		}), nil
	}

	// 2. Evaluate zero-trust CEL policy engine.
	res := m.engine.Evaluate(EvalInput{
		Server:   m.serverName,
		ToolName: params.Name,
		Args:     args,
		Session: SessionContext{
			ID:        sessionID,
			Role:      role,
			CallCount: callCount,
		},
	})

	// 2b. Stateful cross-tool taint guard: if the session is tainted and this
	// tool is an outbound sink, escalate ALLOW -> DENY/REQUIRE_APPROVAL and
	// escalate REQUIRE_APPROVAL -> DENY when on_tainted_sink is deny.
	if (res.Action == ActionAllow || res.Action == ActionRequireApproval) && m.taintCheck != nil {
		if taintAction, tainted, taintReason := m.taintCheck(sessionID, params.Name); tainted {
			if res.Action == ActionAllow || taintAction == ActionDeny {
				res.Action = taintAction
				res.RuleID = "taint-guard"
				res.Reason = taintReason
			}
		}
	}

	switch res.Action {
	case ActionAllow:
		// 3. Enforce deep content guardrails (SQL AST, Path-Traversal Jail, SSRF URL Guard).
		if denyResp := m.enforceDeepGuards(ctx, msg.ID, params.Name, args, res); denyResp != nil {
			m.emitDecision(params.Name, "DENY", res.RuleID, denyResp.Error.Message, time.Since(start), nil)
			return transport.DecisionDeny, denyResp, nil
		}

		// 4. Enforce per-rule token-bucket rate limit if configured on the matched rule.
		if rlResp := m.enforceRuleRateLimit(msg.ID, sessionID, params.Name, res); rlResp != nil {
			m.emitDecision(params.Name, "RATE_LIMITED", res.RuleID, rlResp.Error.Message, time.Since(start), nil)
			return transport.DecisionDeny, rlResp, nil
		}

		m.logDecision("allow", params.Name, res.RuleID, res.Reason)
		m.emitDecision(params.Name, "ALLOW", res.RuleID, res.Reason, time.Since(start), nil)
		return transport.DecisionAllow, msg, nil

	case ActionRequireApproval:
		// Still enforce deep guardrails before approval so forbidden SQL/paths/SSRF are hard-denied immediately.
		if denyResp := m.enforceDeepGuards(ctx, msg.ID, params.Name, args, res); denyResp != nil {
			m.emitDecision(params.Name, "DENY", res.RuleID, denyResp.Error.Message, time.Since(start), nil)
			return transport.DecisionDeny, denyResp, nil
		}

		if m.approvalFunc == nil {
			reason := fmt.Sprintf("tool %q requires human approval by rule %q (fail-closed: approval gateway not active)", params.Name, res.RuleID)
			m.logDecision("require_approval_denied", params.Name, res.RuleID, reason)
			m.emitDecision(params.Name, "DENY", res.RuleID, reason, time.Since(start), nil)
			return transport.DecisionDeny, protocol.NewPolicyDeniedError(msg.ID, reason, map[string]any{
				"rule_id": res.RuleID,
				"tool":    params.Name,
				"action":  string(res.Action),
			}), nil
		}

		timeout := time.Duration(m.engine.Config().SessionLimits.ApprovalTimeoutSeconds) * time.Second
		outcome, apErr := m.approvalFunc(ctx, ApprovalRequest{
			SessionID: sessionID,
			Server:    m.serverName,
			ToolName:  params.Name,
			RuleID:    res.RuleID,
			Reason:    res.Reason,
			Role:      role,
			Arguments: args,
			SQL:       extractSQLPreview(args),
			Timeout:   timeout,
		})

		if outcome.TimedOut {
			reason := outcome.Reason
			if reason == "" {
				reason = fmt.Sprintf("approval timed out for tool %q on rule %q (fail-closed)", params.Name, res.RuleID)
			}
			m.logDecision("approval_timeout", params.Name, res.RuleID, reason)
			m.emitDecision(params.Name, "TIMED_OUT", res.RuleID, reason, time.Since(start), map[string]any{
				"approval_id": outcome.ApprovalID,
			})
			return transport.DecisionDeny, protocol.NewApprovalTimeoutError(msg.ID, reason, map[string]any{
				"rule_id":     res.RuleID,
				"tool":        params.Name,
				"approval_id": outcome.ApprovalID,
			}), nil
		}

		if apErr != nil || !outcome.Approved {
			reason := outcome.Reason
			if reason == "" {
				if apErr != nil {
					reason = fmt.Sprintf("approval failed (fail-closed): %v", apErr)
				} else {
					reason = fmt.Sprintf("operator denied tool %q on rule %q", params.Name, res.RuleID)
				}
			}
			m.logDecision("approval_denied", params.Name, res.RuleID, reason)
			m.emitDecision(params.Name, "DENY", res.RuleID, reason, time.Since(start), map[string]any{
				"approval_id": outcome.ApprovalID,
				"operator":    outcome.Operator,
			})
			return transport.DecisionDeny, protocol.NewPolicyDeniedError(msg.ID, reason, map[string]any{
				"rule_id":     res.RuleID,
				"tool":        params.Name,
				"approval_id": outcome.ApprovalID,
				"operator":    outcome.Operator,
			}), nil
		}

		// Operator approved: enforce per-rule rate limit before forwarding upstream.
		if rlResp := m.enforceRuleRateLimit(msg.ID, sessionID, params.Name, res); rlResp != nil {
			m.emitDecision(params.Name, "RATE_LIMITED", res.RuleID, rlResp.Error.Message, time.Since(start), nil)
			return transport.DecisionDeny, rlResp, nil
		}

		m.logDecision("approved", params.Name, res.RuleID, outcome.Scope)
		m.emitDecision(params.Name, "APPROVED", res.RuleID, outcome.Reason, time.Since(start), map[string]any{
			"approval_id": outcome.ApprovalID,
			"scope":       outcome.Scope,
			"operator":    outcome.Operator,
		})
		return transport.DecisionAllow, msg, nil

	case ActionDeny:
		m.logDecision("deny", params.Name, res.RuleID, res.Reason)
		m.emitDecision(params.Name, "DENY", res.RuleID, res.Reason, time.Since(start), nil)
		return transport.DecisionDeny, protocol.NewPolicyDeniedError(msg.ID, res.Reason, map[string]any{
			"rule_id": res.RuleID,
			"tool":    params.Name,
			"action":  string(res.Action),
		}), nil

	default:
		// Defensive fail-closed catch-all for any unrecognized action.
		reason := fmt.Sprintf("unknown policy action %q (fail-closed)", res.Action)
		m.logDecision("deny", params.Name, res.RuleID, reason)
		m.emitDecision(params.Name, "DENY", res.RuleID, reason, time.Since(start), nil)
		return transport.DecisionDeny, protocol.NewPolicyDeniedError(msg.ID, reason, map[string]any{
			"rule_id": res.RuleID,
			"tool":    params.Name,
		}), nil
	}
}

// OnServerMessage passes upstream messages through unchanged in Phase 2.
func (m *Middleware) OnServerMessage(_ context.Context, _ *protocol.Message, msg *protocol.Message) (*protocol.Message, error) {
	return msg, nil
}

func (m *Middleware) enforceDeepGuards(ctx context.Context, id []byte, toolName string, args map[string]any, res EvalResult) *protocol.Message {
	if resp := m.enforceSQLGuard(id, toolName, args, res); resp != nil {
		return resp
	}
	if resp := m.enforcePathGuard(id, toolName, args, res); resp != nil {
		return resp
	}
	if resp := m.enforceURLGuard(ctx, id, toolName, args, res); resp != nil {
		return resp
	}
	return nil
}

func (m *Middleware) enforcePathGuard(id []byte, toolName string, args map[string]any, res EvalResult) *protocol.Message {
	if res.MatchedRule == nil || res.MatchedRule.PathGuard == nil || !res.MatchedRule.PathGuard.Enabled {
		return nil
	}
	if m.pathGuard == nil {
		reason := fmt.Sprintf("path_guard enabled on rule %q but no path inspector configured (fail-closed)", res.RuleID)
		m.logDecision("path_guard_denied", toolName, res.RuleID, reason)
		return protocol.NewPolicyDeniedError(id, reason, map[string]any{
			"rule_id": res.RuleID,
			"tool":    toolName,
		})
	}
	allowed, violations, err := m.pathGuard(args, *res.MatchedRule.PathGuard)
	if err != nil {
		reason := fmt.Sprintf("path_guard evaluation error (fail-closed): %v", err)
		m.logDecision("path_guard_denied", toolName, res.RuleID, reason)
		return protocol.NewPolicyDeniedError(id, reason, map[string]any{
			"rule_id": res.RuleID,
			"tool":    toolName,
		})
	}
	if !allowed {
		reason := fmt.Sprintf("path traversal guardrail denied access on rule %q: %s", res.RuleID, strings.Join(violations, "; "))
		m.logDecision("path_guard_denied", toolName, res.RuleID, reason)
		return protocol.NewPolicyDeniedError(id, reason, map[string]any{
			"rule_id":         res.RuleID,
			"tool":            toolName,
			"path_violations": violations,
		})
	}
	return nil
}

func (m *Middleware) enforceURLGuard(ctx context.Context, id []byte, toolName string, args map[string]any, res EvalResult) *protocol.Message {
	if res.MatchedRule == nil || res.MatchedRule.URLGuard == nil || !res.MatchedRule.URLGuard.Enabled {
		return nil
	}
	if m.urlGuard == nil {
		reason := fmt.Sprintf("url_guard enabled on rule %q but no URL/SSRF inspector configured (fail-closed)", res.RuleID)
		m.logDecision("url_guard_denied", toolName, res.RuleID, reason)
		return protocol.NewPolicyDeniedError(id, reason, map[string]any{
			"rule_id": res.RuleID,
			"tool":    toolName,
		})
	}
	allowed, violations, err := m.urlGuard(ctx, args, *res.MatchedRule.URLGuard)
	if err != nil {
		reason := fmt.Sprintf("url_guard evaluation error (fail-closed): %v", err)
		m.logDecision("url_guard_denied", toolName, res.RuleID, reason)
		return protocol.NewPolicyDeniedError(id, reason, map[string]any{
			"rule_id": res.RuleID,
			"tool":    toolName,
		})
	}
	if !allowed {
		reason := fmt.Sprintf("SSRF/URL guardrail denied request on rule %q: %s", res.RuleID, strings.Join(violations, "; "))
		m.logDecision("url_guard_denied", toolName, res.RuleID, reason)
		return protocol.NewPolicyDeniedError(id, reason, map[string]any{
			"rule_id":        res.RuleID,
			"tool":           toolName,
			"url_violations": violations,
		})
	}
	return nil
}

func (m *Middleware) enforceSQLGuard(id []byte, toolName string, args map[string]any, res EvalResult) *protocol.Message {
	if res.MatchedRule == nil || res.MatchedRule.SQLGuard == nil || !res.MatchedRule.SQLGuard.Enabled {
		return nil
	}
	if m.sqlGuard == nil {
		reason := fmt.Sprintf("sql_guard enabled on rule %q but no SQL inspector configured (fail-closed)", res.RuleID)
		m.logDecision("sql_guard_denied", toolName, res.RuleID, reason)
		return protocol.NewPolicyDeniedError(id, reason, map[string]any{
			"rule_id": res.RuleID,
			"tool":    toolName,
		})
	}
	allowed, violations, err := m.sqlGuard(args, *res.MatchedRule.SQLGuard)
	if err != nil {
		reason := fmt.Sprintf("sql_guard evaluation error (fail-closed): %v", err)
		m.logDecision("sql_guard_denied", toolName, res.RuleID, reason)
		return protocol.NewPolicyDeniedError(id, reason, map[string]any{
			"rule_id": res.RuleID,
			"tool":    toolName,
		})
	}
	if !allowed {
		reason := fmt.Sprintf("SQL AST guardrail denied query on rule %q: %s", res.RuleID, strings.Join(violations, "; "))
		m.logDecision("sql_guard_denied", toolName, res.RuleID, reason)
		return protocol.NewPolicyDeniedError(id, reason, map[string]any{
			"rule_id":        res.RuleID,
			"tool":           toolName,
			"sql_violations": violations,
		})
	}
	return nil
}

func (m *Middleware) enforceRuleRateLimit(id []byte, sessionID, toolName string, res EvalResult) *protocol.Message {
	if res.MatchedRule == nil || res.MatchedRule.RateLimit == nil {
		return nil
	}
	scopeKey := res.RuleID
	if scopeKey == "" {
		scopeKey = toolName
	}
	if rlErr := m.limiter.AllowRule(sessionID, scopeKey, *res.MatchedRule.RateLimit); rlErr != nil {
		m.logDecision("rate_limited", toolName, res.RuleID, rlErr.Error())
		return protocol.NewRateLimitedError(id, rlErr.Error(), map[string]any{
			"rule_id":    res.RuleID,
			"tool":       toolName,
			"session_id": sessionID,
		})
	}
	return nil
}

func (m *Middleware) emitDecision(tool, status, ruleID, reason string, latency time.Duration, meta map[string]any) {
	if m.onDecision == nil {
		return
	}
	m.onDecision(DecisionEvent{
		SessionID: m.sessionID,
		Server:    m.serverName,
		ToolName:  tool,
		Status:    status,
		RuleID:    ruleID,
		Reason:    reason,
		Latency:   latency,
		Metadata:  meta,
	})
}

func extractSQLPreview(args map[string]any) string {
	for _, k := range []string{"sql", "query", "statement"} {
		if s, ok := args[k].(string); ok && strings.TrimSpace(s) != "" {
			return s
		}
	}
	return ""
}

func (m *Middleware) logDecision(outcome, tool, ruleID, reason string) {
	if m.logger == nil {
		return
	}
	m.logger.Info("policy decision",
		"outcome", outcome,
		"tool", tool,
		"rule_id", ruleID,
		"reason", reason,
		"session_id", m.sessionID,
		"role", m.role,
		"server", m.serverName,
	)
}

func generateSessionID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "sess-fallback"
	}
	return "sess-" + hex.EncodeToString(b[:])
}
