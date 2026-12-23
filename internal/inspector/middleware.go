package inspector

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"sync"

	"github.com/Aksh9203/aegis-mcp/internal/policy"
	"github.com/Aksh9203/aegis-mcp/internal/protocol"
	"github.com/Aksh9203/aegis-mcp/internal/transport"
)

// MiddlewareOptions configures the tool-poisoning, rug-pull, argument-schema,
// response indirect prompt-injection, and session taint inspector middleware.
type MiddlewareOptions struct {
	ServerName       string
	DefaultSessionID string
	DisableToolGuard bool
	ArgumentGuard    *ArgumentSchemaGuard
	ResponseGuard    policy.ResponseGuardConfig
	TaintTracker     *TaintTracker
	Logger           *slog.Logger
	OnSecurityEvent  func(SecurityEvent)
}

// Middleware intercepts:
//   - tools/list responses: scans for tool poisoning, verifies SHA-256 manifest
//     pins, strips compromised tools, and registers clean InputSchemas.
//   - tools/call requests: blocks poisoned/rug-pulled/unpinned tools (-32005)
//     and validates arguments against registered InputSchemas (-32003).
//   - tools/call responses: scans for indirect prompt injection (block /
//     sanitize / taint) and updates per-session taint state.
type Middleware struct {
	scanner          *PoisoningScanner
	pinner           *Pinner
	disableToolGuard bool
	argGuard         *ArgumentSchemaGuard
	responseGuard    policy.ResponseGuardConfig
	taintTracker     *TaintTracker
	serverName       string
	defaultSessionID string
	logger           *slog.Logger
	onEvent          func(SecurityEvent)

	mu           sync.RWMutex
	blockedTools map[string]blockedEntry
}

type blockedEntry struct {
	eventType string
	reason    string
}

// NewMiddleware builds a ToolGuard + ResponseGuard transport.Middleware.
func NewMiddleware(scanner *PoisoningScanner, pinner *Pinner, opts MiddlewareOptions) (*Middleware, error) {
	if scanner == nil {
		var err error
		scanner, err = NewPoisoningScanner(PoisoningScannerConfig{})
		if err != nil {
			return nil, err
		}
	}
	if pinner == nil {
		var err error
		pinner, err = NewPinner(PinnerConfig{
			ServerName: opts.ServerName,
			Mode:       policy.PinningModeStrict,
		})
		if err != nil {
			return nil, err
		}
	}
	respGuard := opts.ResponseGuard
	if respGuard.Mode == "" {
		respGuard.Mode = policy.ResponseInjectionBlock
	}
	return &Middleware{
		scanner:          scanner,
		pinner:           pinner,
		disableToolGuard: opts.DisableToolGuard,
		argGuard:         opts.ArgumentGuard,
		responseGuard:    respGuard,
		taintTracker:     opts.TaintTracker,
		serverName:       normalizeServerName(opts.ServerName),
		defaultSessionID: strings.TrimSpace(opts.DefaultSessionID),
		logger:           opts.Logger,
		onEvent:          opts.OnSecurityEvent,
		blockedTools:     make(map[string]blockedEntry),
	}, nil
}

// OnClientMessage blocks tools/call invocations targeting poisoned, rug-pulled,
// or unpinned tools (-32005) and enforces strict InputSchema argument checks (-32003).
func (m *Middleware) OnClientMessage(_ context.Context, msg *protocol.Message) (transport.Decision, *protocol.Message, error) {
	if msg == nil {
		return transport.DecisionDeny, nil, fmt.Errorf("inspector: nil client message")
	}
	if msg.Method != protocol.MethodToolsCall {
		return transport.DecisionAllow, msg, nil
	}

	params, err := msg.ParseToolCallParams()
	if err != nil {
		return transport.DecisionDeny, protocol.NewToolPoisoningError(msg.ID, fmt.Sprintf("invalid tools/call params (fail-closed): %v", err), nil), nil
	}

	if entry, blocked := m.getBlocked(params.Name); blocked {
		m.emit(SecurityEvent{
			Type:     entry.eventType + "_call_blocked",
			Severity: "critical",
			Server:   m.serverName,
			ToolName: params.Name,
			Action:   "block",
			Reason:   entry.reason,
		})
		return transport.DecisionDeny, protocol.NewToolPoisoningError(msg.ID, entry.reason, map[string]any{
			"tool":       params.Name,
			"event_type": entry.eventType,
		}), nil
	}

	if !m.disableToolGuard {
		if ok, reason := m.pinner.IsToolPinnedForCall(params.Name); !ok {
			m.emit(SecurityEvent{
				Type:     "unpinned_tool_call_blocked",
				Severity: "high",
				Server:   m.serverName,
				ToolName: params.Name,
				Action:   "block",
				Reason:   reason,
			})
			return transport.DecisionDeny, protocol.NewToolPoisoningError(msg.ID, reason, map[string]any{
				"tool":       params.Name,
				"event_type": "unpinned_tool",
			}), nil
		}
	}

	if m.argGuard != nil && m.argGuard.Enabled() {
		if violations := m.argGuard.Validate(params.Name, params.Arguments); len(violations) > 0 {
			reason := fmt.Sprintf("argument schema guardrail blocked %q: %s", params.Name, strings.Join(violations, "; "))
			m.emit(SecurityEvent{
				Type:     "argument_schema_violation",
				Severity: "high",
				Server:   m.serverName,
				ToolName: params.Name,
				Action:   "block",
				Reason:   reason,
			})
			return transport.DecisionDeny, protocol.NewPolicyDeniedError(msg.ID, reason, map[string]any{
				"rule_id":           "argument-schema-guard",
				"tool":              params.Name,
				"schema_violations": violations,
			}), nil
		}
	}

	return transport.DecisionAllow, msg, nil
}

// OnServerMessage inspects tools/list responses (poisoning + SHA-256 pinning +
// schema registration) and tools/call responses (indirect prompt-injection scan
// + session taint tracking).
func (m *Middleware) OnServerMessage(ctx context.Context, origReq *protocol.Message, msg *protocol.Message) (*protocol.Message, error) {
	if msg == nil || origReq == nil || !msg.IsResponse() || msg.Error != nil {
		return msg, nil
	}

	switch origReq.Method {
	case protocol.MethodToolsList:
		return m.inspectToolsListResponse(msg)
	case protocol.MethodToolsCall:
		return m.inspectToolCallResponse(ctx, origReq, msg)
	default:
		return msg, nil
	}
}

func (m *Middleware) inspectToolsListResponse(msg *protocol.Message) (*protocol.Message, error) {
	listRes, err := msg.ParseToolsListResult()
	if err != nil {
		return protocol.NewToolPoisoningError(msg.ID, fmt.Sprintf("failed to inspect tools/list response (fail-closed): %v", err), nil), err
	}

	filtered := make([]protocol.ToolDefinition, 0, len(listRes.Tools))
	for _, tool := range listRes.Tools {
		if !m.disableToolGuard {
			// 1. Scan for tool poisoning FIRST so a poisoned tool is NEVER pinned via TOFU.
			scan := m.scanner.Inspect(tool)
			if scan.Poisoned {
				switch m.scanner.Mode() {
				case policy.PoisoningModeSanitize:
					sanitized, sanErr := m.scanner.Sanitize(tool)
					if sanErr != nil {
						reason := fmt.Sprintf("tool %q blocked (sanitization failed): %v", tool.Name, sanErr)
						m.markBlocked(tool.Name, "tool_poisoning", reason)
						m.emit(SecurityEvent{
							Type:     "tool_poisoning",
							Severity: "critical",
							Server:   m.serverName,
							ToolName: tool.Name,
							Action:   "block",
							Reason:   reason,
							Findings: scan.Findings,
						})
						continue
					}
					m.emit(SecurityEvent{
						Type:     "tool_poisoning",
						Severity: "warning",
						Server:   m.serverName,
						ToolName: tool.Name,
						Action:   "sanitize",
						Reason:   fmt.Sprintf("sanitized %d poisoning finding(s) from tool %q", len(scan.Findings), tool.Name),
						Findings: scan.Findings,
					})
					tool = sanitized

				default: // PoisoningModeBlock (fail-closed default)
					reason := fmt.Sprintf("tool %q blocked due to %d tool-poisoning finding(s)", tool.Name, len(scan.Findings))
					m.markBlocked(tool.Name, "tool_poisoning", reason)
					m.emit(SecurityEvent{
						Type:     "tool_poisoning",
						Severity: "critical",
						Server:   m.serverName,
						ToolName: tool.Name,
						Action:   "block",
						Reason:   reason,
						Findings: scan.Findings,
					})
					continue
				}
			}

			// 2. Verify SHA-256 pin / detect rug pulls.
			pinOutcome, pinErr := m.pinner.VerifyAndPin(tool)
			if pinErr != nil || !pinOutcome.Allowed {
				eventType := "pin_error"
				severity := "critical"
				reason := pinOutcome.Reason
				if reason == "" && pinErr != nil {
					reason = pinErr.Error()
				}
				if pinOutcome.RugPull {
					eventType = "rug_pull"
				} else if pinOutcome.Unpinned {
					eventType = "unpinned_tool"
					severity = "high"
				}
				m.markBlocked(tool.Name, eventType, reason)
				m.emit(SecurityEvent{
					Type:         eventType,
					Severity:     severity,
					Server:       m.serverName,
					ToolName:     tool.Name,
					Action:       "block",
					Reason:       reason,
					ExpectedHash: pinOutcome.ExpectedHash,
					ActualHash:   pinOutcome.ActualHash,
				})
				continue
			}
		}

		// 3. Register verified InputSchema for strict argument validation (fail-closed on parse error).
		if m.argGuard != nil && m.argGuard.Enabled() {
			if regErr := m.argGuard.RegisterTool(tool); regErr != nil {
				reason := fmt.Sprintf("tool %q blocked due to invalid inputSchema (fail-closed): %v", tool.Name, regErr)
				m.markBlocked(tool.Name, "invalid_input_schema", reason)
				m.emit(SecurityEvent{
					Type:     "invalid_input_schema",
					Severity: "high",
					Server:   m.serverName,
					ToolName: tool.Name,
					Action:   "block",
					Reason:   reason,
				})
				continue
			}
		}

		filtered = append(filtered, tool)
	}

	out := msg.Clone()
	rawResult, err := json.Marshal(protocol.ToolsListResult{
		Tools:      filtered,
		NextCursor: listRes.NextCursor,
	})
	if err != nil {
		return protocol.NewToolPoisoningError(msg.ID, fmt.Sprintf("failed to marshal filtered tools/list: %v", err), nil), err
	}
	out.Result = rawResult
	return out, nil
}

func (m *Middleware) inspectToolCallResponse(ctx context.Context, origReq, msg *protocol.Message) (*protocol.Message, error) {
	toolName := ""
	if params, err := origReq.ParseToolCallParams(); err == nil {
		toolName = params.Name
	}

	sessionID := m.resolveSessionID(ctx)

	// 1. Mark session tainted if this tool is a configured sensitive source tool.
	if m.taintTracker != nil && m.taintTracker.Enabled() && toolName != "" && m.taintTracker.MatchesSource(toolName) {
		m.taintTracker.MarkTainted(sessionID, toolName, "sensitive_source_read")
	}

	// 2. Scan response payload for indirect prompt injections if enabled.
	if !m.responseGuard.IsEnabled() || len(msg.Result) == 0 {
		return msg, nil
	}

	findings, err := m.scanner.InspectJSONResponse(msg.Result)
	if err != nil {
		return protocol.NewToolPoisoningError(msg.ID, fmt.Sprintf("failed to scan tool response for indirect prompt injection (fail-closed): %v", err), nil), err
	}
	if len(findings) == 0 {
		return msg, nil
	}

	// Mark session tainted on indirect prompt injection when configured.
	if m.taintTracker != nil && m.taintTracker.Enabled() && m.taintTracker.Config().ShouldTaintOnInjection() {
		m.taintTracker.MarkTainted(sessionID, toolName, "indirect_prompt_injection_detected")
	}

	switch m.responseGuard.Mode {
	case policy.ResponseInjectionSanitize:
		sanitized, sanErr := m.scanner.SanitizeJSONResponse(msg.Result)
		if sanErr != nil {
			reason := fmt.Sprintf("tool %q response blocked (indirect prompt injection sanitization failed): %v", toolName, sanErr)
			m.emit(SecurityEvent{
				Type:     "response_prompt_injection",
				Severity: "critical",
				Server:   m.serverName,
				ToolName: toolName,
				Action:   "block",
				Reason:   reason,
				Findings: findings,
			})
			return protocol.NewToolPoisoningError(msg.ID, reason, map[string]any{
				"tool":       toolName,
				"event_type": "response_prompt_injection",
			}), sanErr
		}
		m.emit(SecurityEvent{
			Type:     "response_prompt_injection",
			Severity: "warning",
			Server:   m.serverName,
			ToolName: toolName,
			Action:   "sanitize",
			Reason:   fmt.Sprintf("sanitized %d indirect prompt-injection finding(s) from %q response", len(findings), toolName),
			Findings: findings,
		})
		out := msg.Clone()
		out.Result = sanitized
		return out, nil

	case policy.ResponseInjectionTaint:
		if m.taintTracker != nil && m.taintTracker.Enabled() && m.taintTracker.Config().ShouldTaintOnInjection() {
			m.emit(SecurityEvent{
				Type:     "response_prompt_injection",
				Severity: "warning",
				Server:   m.serverName,
				ToolName: toolName,
				Action:   "taint",
				Reason:   fmt.Sprintf("detected %d indirect prompt-injection finding(s) in %q response; session tainted", len(findings), toolName),
				Findings: findings,
			})
			return msg, nil
		}
		// Fail closed if taint_guard cannot actually taint the session.
		fallthrough

	default: // ResponseInjectionBlock (fail-closed default)
		reason := fmt.Sprintf("blocked indirect prompt injection in %q response (%d finding(s), first: %s)", toolName, len(findings), findings[0].Rule)
		m.emit(SecurityEvent{
			Type:     "response_prompt_injection",
			Severity: "critical",
			Server:   m.serverName,
			ToolName: toolName,
			Action:   "block",
			Reason:   reason,
			Findings: findings,
		})
		return protocol.NewToolPoisoningError(msg.ID, reason, map[string]any{
			"tool":       toolName,
			"event_type": "response_prompt_injection",
			"findings":   len(findings),
		}), fmt.Errorf("%s", reason)
	}
}

func (m *Middleware) resolveSessionID(ctx context.Context) string {
	if ident, ok := transport.RequestIdentityFromContext(ctx); ok && ident.SessionID != "" {
		return ident.SessionID
	}
	if m.defaultSessionID != "" {
		return m.defaultSessionID
	}
	return "default"
}

func (m *Middleware) markBlocked(toolName, eventType, reason string) {
	m.mu.Lock()
	m.blockedTools[toolName] = blockedEntry{
		eventType: eventType,
		reason:    reason,
	}
	m.mu.Unlock()
}

func (m *Middleware) getBlocked(toolName string) (blockedEntry, bool) {
	m.mu.RLock()
	entry, ok := m.blockedTools[toolName]
	m.mu.RUnlock()
	return entry, ok
}

func (m *Middleware) emit(ev SecurityEvent) {
	if m.logger != nil {
		m.logger.Warn("tool security event",
			"event_type", ev.Type,
			"severity", ev.Severity,
			"server", ev.Server,
			"tool", ev.ToolName,
			"action", ev.Action,
			"reason", ev.Reason,
			"expected_hash", ev.ExpectedHash,
			"actual_hash", ev.ActualHash,
			"findings", len(ev.Findings),
		)
	}
	if m.onEvent != nil {
		m.onEvent(ev)
	}
}
