package policy

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log/slog"
	"strings"

	"github.com/Aksh9203/aegis-mcp/internal/protocol"
	"github.com/Aksh9203/aegis-mcp/internal/transport"
)

// SQLGuardFunc evaluates a tool call's arguments against a rule's SQLGuardConfig.
// Injected by callers (e.g. inspector.NewSQLGuardFunc) to avoid circular imports.
type SQLGuardFunc func(args map[string]any, cfg SQLGuardConfig) (allowed bool, violations []string, err error)

// MiddlewareOptions configures the policy enforcement transport.Middleware.
type MiddlewareOptions struct {
	SessionID  string
	Role       string
	ServerName string
	Logger     *slog.Logger
	SQLGuard   SQLGuardFunc
}

// Middleware adapts a compiled policy.Engine and policy.Limiter to the
// transport.Middleware interface for fail-closed JSON-RPC enforcement.
type Middleware struct {
	engine     *Engine
	limiter    *Limiter
	sqlGuard   SQLGuardFunc
	sessionID  string
	role       string
	serverName string
	logger     *slog.Logger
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
		engine:     engine,
		limiter:    limiter,
		sqlGuard:   opts.SQLGuard,
		sessionID:  sessionID,
		role:       opts.Role,
		serverName: opts.ServerName,
		logger:     opts.Logger,
	}, nil
}

// SessionID returns the active session identifier used for budgeting and CEL context.
func (m *Middleware) SessionID() string {
	return m.sessionID
}

// OnClientMessage enforces session call budgets, zero-trust CEL policy rules,
// and per-rule token-bucket rate limits on every MCP `tools/call` request.
func (m *Middleware) OnClientMessage(_ context.Context, msg *protocol.Message) (transport.Decision, *protocol.Message, error) {
	if msg == nil {
		return transport.DecisionDeny, nil, fmt.Errorf("policy: nil client message")
	}

	// Only enforce tool-call policy rules on tools/call; protocol handshake & discovery pass through.
	if msg.Method != protocol.MethodToolsCall {
		return transport.DecisionAllow, msg, nil
	}

	params, err := msg.ParseToolCallParams()
	if err != nil {
		return transport.DecisionDeny, protocol.NewPolicyDeniedError(msg.ID, fmt.Sprintf("invalid tools/call params (fail-closed): %v", err), map[string]any{
			"rule_id": "invalid-params",
		}), nil
	}

	args, err := params.ParseArguments()
	if err != nil {
		return transport.DecisionDeny, protocol.NewPolicyDeniedError(msg.ID, fmt.Sprintf("invalid tools/call arguments (fail-closed): %v", err), map[string]any{
			"rule_id": "invalid-arguments",
			"tool":    params.Name,
		}), nil
	}

	// 1. Enforce atomic session call budget first to stop runaway loops immediately.
	callCount, budgetErr := m.limiter.RecordSessionCall(m.sessionID)
	if budgetErr != nil {
		m.logDecision("rate_limited", params.Name, "session-budget", budgetErr.Error())
		return transport.DecisionDeny, protocol.NewRateLimitedError(msg.ID, budgetErr.Error(), map[string]any{
			"rule_id":    "session-budget",
			"tool":       params.Name,
			"session_id": m.sessionID,
			"call_count": callCount,
		}), nil
	}

	// 2. Evaluate zero-trust CEL policy engine.
	res := m.engine.Evaluate(EvalInput{
		Server:   m.serverName,
		ToolName: params.Name,
		Args:     args,
		Session: SessionContext{
			ID:        m.sessionID,
			Role:      m.role,
			CallCount: callCount,
		},
	})

	switch res.Action {
	case ActionAllow:
		// 3. Enforce deep SQL AST guardrails if enabled on the matched rule.
		if denyResp := m.enforceSQLGuard(msg.ID, params.Name, args, res); denyResp != nil {
			return transport.DecisionDeny, denyResp, nil
		}

		// 4. Enforce per-rule token-bucket rate limit if configured on the matched rule.
		if res.MatchedRule != nil && res.MatchedRule.RateLimit != nil {
			scopeKey := res.RuleID
			if scopeKey == "" {
				scopeKey = params.Name
			}
			if rlErr := m.limiter.AllowRule(m.sessionID, scopeKey, *res.MatchedRule.RateLimit); rlErr != nil {
				m.logDecision("rate_limited", params.Name, res.RuleID, rlErr.Error())
				return transport.DecisionDeny, protocol.NewRateLimitedError(msg.ID, rlErr.Error(), map[string]any{
					"rule_id":    res.RuleID,
					"tool":       params.Name,
					"session_id": m.sessionID,
				}), nil
			}
		}
		m.logDecision("allow", params.Name, res.RuleID, res.Reason)
		return transport.DecisionAllow, msg, nil

	case ActionRequireApproval:
		// Still enforce SQL guardrails before approval so forbidden SQL is hard-denied immediately.
		if denyResp := m.enforceSQLGuard(msg.ID, params.Name, args, res); denyResp != nil {
			return transport.DecisionDeny, denyResp, nil
		}
		// Fail closed until Phase 5 Human-in-the-Loop approval gateway is wired.
		reason := fmt.Sprintf("tool %q requires human approval by rule %q (fail-closed: approval gateway not active)", params.Name, res.RuleID)
		m.logDecision("require_approval_denied", params.Name, res.RuleID, reason)
		return transport.DecisionDeny, protocol.NewPolicyDeniedError(msg.ID, reason, map[string]any{
			"rule_id": res.RuleID,
			"tool":    params.Name,
			"action":  string(res.Action),
		}), nil

	case ActionDeny:
		m.logDecision("deny", params.Name, res.RuleID, res.Reason)
		return transport.DecisionDeny, protocol.NewPolicyDeniedError(msg.ID, res.Reason, map[string]any{
			"rule_id": res.RuleID,
			"tool":    params.Name,
			"action":  string(res.Action),
		}), nil

	default:
		// Defensive fail-closed catch-all for any unrecognized action.
		reason := fmt.Sprintf("unknown policy action %q (fail-closed)", res.Action)
		m.logDecision("deny", params.Name, res.RuleID, reason)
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
