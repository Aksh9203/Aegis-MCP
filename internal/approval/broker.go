package approval

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// DefaultApprovalTimeout is the fail-closed timeout applied when a request omits Timeout.
const DefaultApprovalTimeout = 60 * time.Second

// DecisionType represents the outcome of a Human-in-the-Loop approval gate.
type DecisionType string

const (
	DecisionApproveOnce    DecisionType = "APPROVE_ONCE"
	DecisionApproveSession DecisionType = "APPROVE_SESSION"
	DecisionDeny           DecisionType = "DENY"
	DecisionExpired        DecisionType = "EXPIRED"
)

// ParseDecisionType parses operator decision strings from HTTP API payloads.
func ParseDecisionType(raw string) (DecisionType, error) {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "APPROVE_ONCE":
		return DecisionApproveOnce, nil
	case "APPROVE_SESSION":
		return DecisionApproveSession, nil
	case "DENY":
		return DecisionDeny, nil
	default:
		return "", fmt.Errorf("invalid approval decision %q (expected approve_once, approve_session, or deny)", raw)
	}
}

// Status represents the lifecycle state of an approval entry.
type Status string

const (
	StatusPending  Status = "PENDING"
	StatusApproved Status = "APPROVED"
	StatusDenied   Status = "DENIED"
	StatusExpired  Status = "EXPIRED"
)

var (
	// ErrApprovalTimeout indicates an approval request expired without human action (fail-closed -> -32004).
	ErrApprovalTimeout = errors.New("approval: request timed out (fail-closed)")
	// ErrApprovalNotFound indicates no in-flight approval exists with the supplied ID.
	ErrApprovalNotFound = errors.New("approval: request not found")
	// ErrAlreadyResolved indicates a double-resolution attempt on an already-settled approval.
	ErrAlreadyResolved = errors.New("approval: request already resolved")
)

// ApprovalRequest describes an in-flight MCP tool call requiring operator approval.
type ApprovalRequest struct {
	SessionID string         `json:"session_id"`
	Server    string         `json:"server"`
	ToolName  string         `json:"tool_name"`
	RuleID    string         `json:"rule_id"`
	Reason    string         `json:"reason"`
	Role      string         `json:"role,omitempty"`
	RiskScore int            `json:"risk_score"`
	Arguments map[string]any `json:"arguments,omitempty"`
	SQL       string         `json:"sql,omitempty"`
	Timeout   time.Duration  `json:"-"`
}

// PendingApproval is the public snapshot of a paused call exposed via REST & WebSocket.
type PendingApproval struct {
	ApprovalID  string         `json:"approval_id"`
	SessionID   string         `json:"session_id"`
	Server      string         `json:"server"`
	ToolName    string         `json:"tool_name"`
	RuleID      string         `json:"rule_id"`
	Reason      string         `json:"reason"`
	Role        string         `json:"role,omitempty"`
	RiskScore   int            `json:"risk_score"`
	Arguments   map[string]any `json:"arguments,omitempty"`
	SQL         string         `json:"sql,omitempty"`
	Status      Status         `json:"status"`
	CreatedAt   time.Time      `json:"created_at"`
	ExpiresAt   time.Time      `json:"expires_at"`
	RemainingMS int64          `json:"remaining_ms"`
}

// Decision represents the final resolution of an approval request.
type Decision struct {
	ApprovalID string       `json:"approval_id"`
	Type       DecisionType `json:"decision"`
	Status     Status       `json:"status"`
	Reason     string       `json:"reason,omitempty"`
	Operator   string       `json:"operator,omitempty"`
	ToolName   string       `json:"tool_name,omitempty"`
	SessionID  string       `json:"session_id,omitempty"`
	ResolvedAt time.Time    `json:"resolved_at"`
}

// Approved reports whether the operator allowed the tool call to proceed.
func (d Decision) Approved() bool {
	return d.Type == DecisionApproveOnce || d.Type == DecisionApproveSession
}

type inflightEntry struct {
	meta     PendingApproval
	ch       chan Decision
	resolved bool
}

// Broker manages in-flight Human-in-the-Loop approval gates with strict
// one-shot resolution, fail-closed timeouts, and session-scoped approval caching.
type Broker struct {
	defaultTimeout time.Duration
	hub            *EventHub

	mu               sync.Mutex
	pending          map[string]*inflightEntry
	resolvedHistory  map[string]Decision
	sessionApprovals map[string]bool
}

// NewBroker constructs a HITL approval Broker.
func NewBroker(defaultTimeout time.Duration, hub *EventHub) *Broker {
	if defaultTimeout <= 0 {
		defaultTimeout = DefaultApprovalTimeout
	}
	if hub == nil {
		hub = NewEventHub(DefaultTrafficBufferSize)
	}
	return &Broker{
		defaultTimeout:   defaultTimeout,
		hub:              hub,
		pending:          make(map[string]*inflightEntry),
		resolvedHistory:  make(map[string]Decision),
		sessionApprovals: make(map[string]bool),
	}
}

// Hub returns the EventHub associated with this Broker.
func (b *Broker) Hub() *EventHub {
	return b.hub
}

// RequestApproval pauses the caller until an operator approves/denies the call
// or the fail-closed timeout expires.
//
// If (req.SessionID, req.ToolName) was previously granted APPROVE_SESSION, this
// returns immediately without blocking.
func (b *Broker) RequestApproval(ctx context.Context, req ApprovalRequest) (Decision, error) {
	if b == nil {
		return Decision{
			Type:       DecisionDeny,
			Status:     StatusDenied,
			Reason:     "approval broker is nil (fail-closed)",
			ResolvedAt: time.Now().UTC(),
		}, errors.New("approval: nil broker")
	}

	sKey := sessionToolKey(req.SessionID, req.ToolName)

	b.mu.Lock()
	if req.SessionID != "" && b.sessionApprovals[sKey] {
		b.mu.Unlock()
		return Decision{
			Type:       DecisionApproveSession,
			Status:     StatusApproved,
			Reason:     "cached session approval",
			ToolName:   req.ToolName,
			SessionID:  req.SessionID,
			ResolvedAt: time.Now().UTC(),
		}, nil
	}

	timeout := req.Timeout
	if timeout <= 0 {
		timeout = b.defaultTimeout
	}

	now := time.Now().UTC()
	approvalID := newRandomID("apr")
	risk := req.RiskScore
	if risk <= 0 {
		risk = computeRiskScore(req)
	}

	entry := &inflightEntry{
		meta: PendingApproval{
			ApprovalID:  approvalID,
			SessionID:   req.SessionID,
			Server:      req.Server,
			ToolName:    req.ToolName,
			RuleID:      req.RuleID,
			Reason:      req.Reason,
			Role:        req.Role,
			RiskScore:   risk,
			Arguments:   cloneMap(req.Arguments),
			SQL:         req.SQL,
			Status:      StatusPending,
			CreatedAt:   now,
			ExpiresAt:   now.Add(timeout),
			RemainingMS: timeout.Milliseconds(),
		},
		ch: make(chan Decision, 1),
	}
	b.pending[approvalID] = entry
	metaCopy := entry.meta
	b.mu.Unlock()

	b.hub.Publish(Event{
		Type:      EventApprovalRequested,
		Timestamp: now,
		Payload:   metaCopy,
	})

	timeoutCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	select {
	case d := <-entry.ch:
		return d, nil

	case <-timeoutCtx.Done():
		// One-shot transition under lock prevents double-resolution races with Resolve().
		b.mu.Lock()
		if entry.resolved {
			b.mu.Unlock()
			// Resolve won the race and already pushed the decision onto buffered entry.ch.
			d := <-entry.ch
			return d, nil
		}
		entry.resolved = true
		entry.meta.Status = StatusExpired
		delete(b.pending, approvalID)

		resolvedAt := time.Now().UTC()
		reason := "approval request timed out (fail-closed)"
		if errors.Is(ctx.Err(), context.Canceled) {
			reason = "approval request canceled (fail-closed)"
		}
		expired := Decision{
			ApprovalID: approvalID,
			Type:       DecisionExpired,
			Status:     StatusExpired,
			Reason:     reason,
			ToolName:   entry.meta.ToolName,
			SessionID:  entry.meta.SessionID,
			ResolvedAt: resolvedAt,
		}
		b.resolvedHistory[approvalID] = expired
		b.mu.Unlock()

		b.hub.Publish(Event{
			Type:      EventApprovalExpired,
			Timestamp: resolvedAt,
			Payload:   expired,
		})
		return expired, ErrApprovalTimeout
	}
}

// Resolve settles a pending approval request with a one-shot state transition.
// Calling Resolve more than once for the same approvalID returns ErrAlreadyResolved.
func (b *Broker) Resolve(approvalID string, decisionType DecisionType, reason, operator string) (Decision, error) {
	switch decisionType {
	case DecisionApproveOnce, DecisionApproveSession, DecisionDeny:
	default:
		return Decision{}, fmt.Errorf("approval: unsupported resolution decision %q", decisionType)
	}

	b.mu.Lock()
	entry, ok := b.pending[approvalID]
	if !ok {
		if _, wasResolved := b.resolvedHistory[approvalID]; wasResolved {
			b.mu.Unlock()
			return Decision{}, ErrAlreadyResolved
		}
		b.mu.Unlock()
		return Decision{}, ErrApprovalNotFound
	}
	if entry.resolved {
		b.mu.Unlock()
		return Decision{}, ErrAlreadyResolved
	}

	entry.resolved = true
	delete(b.pending, approvalID)

	status := StatusApproved
	if decisionType == DecisionDeny {
		status = StatusDenied
	}
	entry.meta.Status = status

	if decisionType == DecisionApproveSession && entry.meta.SessionID != "" {
		b.sessionApprovals[sessionToolKey(entry.meta.SessionID, entry.meta.ToolName)] = true
	}

	resolvedAt := time.Now().UTC()
	d := Decision{
		ApprovalID: approvalID,
		Type:       decisionType,
		Status:     status,
		Reason:     strings.TrimSpace(reason),
		Operator:   strings.TrimSpace(operator),
		ToolName:   entry.meta.ToolName,
		SessionID:  entry.meta.SessionID,
		ResolvedAt: resolvedAt,
	}
	b.resolvedHistory[approvalID] = d
	entry.ch <- d
	b.mu.Unlock()

	b.hub.Publish(Event{
		Type:      EventApprovalResolved,
		Timestamp: resolvedAt,
		Payload:   d,
	})
	return d, nil
}

// ListPending returns a snapshot of all currently paused approval requests with
// dynamically calculated remaining TTL in milliseconds.
func (b *Broker) ListPending() []PendingApproval {
	b.mu.Lock()
	defer b.mu.Unlock()

	now := time.Now().UTC()
	out := make([]PendingApproval, 0, len(b.pending))
	for _, entry := range b.pending {
		snap := entry.meta
		rem := entry.meta.ExpiresAt.Sub(now).Milliseconds()
		if rem < 0 {
			rem = 0
		}
		snap.RemainingMS = rem
		out = append(out, snap)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out
}

// PendingCount returns the number of currently in-flight approval requests.
func (b *Broker) PendingCount() int {
	b.mu.Lock()
	n := len(b.pending)
	b.mu.Unlock()
	return n
}

func sessionToolKey(sessionID, toolName string) string {
	return sessionID + "\x00" + toolName
}

func computeRiskScore(req ApprovalRequest) int {
	score := 60
	lowerTool := strings.ToLower(req.ToolName)
	switch {
	case strings.Contains(lowerTool, "delete") || strings.Contains(lowerTool, "drop") || strings.Contains(lowerTool, "destroy"):
		score = 90
	case strings.Contains(lowerTool, "write") || strings.Contains(lowerTool, "update") || strings.Contains(lowerTool, "push") || strings.Contains(lowerTool, "refund"):
		score = 75
	}
	if envVal, ok := req.Arguments["env"].(string); ok && strings.EqualFold(envVal, "prod") {
		score += 10
	}
	if score > 100 {
		score = 100
	}
	return score
}

func cloneMap(in map[string]any) map[string]any {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}
