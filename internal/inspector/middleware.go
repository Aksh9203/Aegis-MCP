package inspector

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"sync"

	"github.com/Aksh9203/aegis-mcp/internal/policy"
	"github.com/Aksh9203/aegis-mcp/internal/protocol"
	"github.com/Aksh9203/aegis-mcp/internal/transport"
)

// MiddlewareOptions configures the tool-poisoning and rug-pull inspector middleware.
type MiddlewareOptions struct {
	ServerName      string
	Logger          *slog.Logger
	OnSecurityEvent func(SecurityEvent)
}

// Middleware intercepts tools/list responses to scan for tool poisoning and
// verify SHA-256 manifest pins, and intercepts tools/call requests to block
// poisoned, rug-pulled, or unpinned tools with JSON-RPC -32005 (ErrToolPoisoning).
type Middleware struct {
	scanner    *PoisoningScanner
	pinner     *Pinner
	serverName string
	logger     *slog.Logger
	onEvent    func(SecurityEvent)

	mu           sync.RWMutex
	blockedTools map[string]blockedEntry
}

type blockedEntry struct {
	eventType string
	reason    string
}

// NewMiddleware builds a ToolGuard transport.Middleware.
// At least one of scanner or pinner should be non-nil; nil components default safely.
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
	return &Middleware{
		scanner:      scanner,
		pinner:       pinner,
		serverName:   normalizeServerName(opts.ServerName),
		logger:       opts.Logger,
		onEvent:      opts.OnSecurityEvent,
		blockedTools: make(map[string]blockedEntry),
	}, nil
}

// OnClientMessage blocks tools/call invocations targeting any tool previously
// flagged as poisoned, rug-pulled, or unpinned in strict mode with -32005.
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

	return transport.DecisionAllow, msg, nil
}

// OnServerMessage intercepts tools/list responses, runs the Tool Manifest Scanner
// and SHA-256 Pinner on every tool definition, strips blocked tools, and returns
// a sanitized/filtered tools/list response to the MCP client.
func (m *Middleware) OnServerMessage(_ context.Context, origReq *protocol.Message, msg *protocol.Message) (*protocol.Message, error) {
	if msg == nil {
		return nil, nil
	}
	if origReq == nil || origReq.Method != protocol.MethodToolsList || !msg.IsResponse() || msg.Error != nil {
		return msg, nil
	}

	listRes, err := msg.ParseToolsListResult()
	if err != nil {
		// Fail closed: never pass an unparseable tools/list response to the LLM.
		return protocol.NewToolPoisoningError(msg.ID, fmt.Sprintf("failed to inspect tools/list response (fail-closed): %v", err), nil), err
	}

	filtered := make([]protocol.ToolDefinition, 0, len(listRes.Tools))
	for _, tool := range listRes.Tools {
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

		// If the tool was previously blocked only as unpinned and is now pinned, keep rug-pull/poison blocks sticky!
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
