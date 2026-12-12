package inspector

import (
	"path"
	"strings"
	"sync"
	"time"

	"github.com/Aksh9203/aegis-mcp/internal/policy"
)

// TaintState captures why a session has been marked tainted for cross-tool
// exfiltration defense ("Lethal Trifecta" guardrail).
type TaintState struct {
	SessionID string    `json:"session_id"`
	Tainted   bool      `json:"tainted"`
	Sources   []string  `json:"sources,omitempty"`
	Reasons   []string  `json:"reasons,omitempty"`
	TaintedAt time.Time `json:"tainted_at,omitempty"`
}

// TaintTracker maintains concurrency-safe per-session taint state.
// Once a session reads a configured sensitive source tool, triggers a response
// secret/PII redaction, or encounters a response indirect prompt injection,
// subsequent outbound sink tool calls in that session are automatically blocked
// or escalated to REQUIRE_APPROVAL.
type TaintTracker struct {
	cfg      policy.TaintGuardConfig
	mu       sync.RWMutex
	sessions map[string]*TaintState
}

// NewTaintTracker constructs a TaintTracker from cfg.
func NewTaintTracker(cfg policy.TaintGuardConfig) *TaintTracker {
	if cfg.OnTaintedSink == "" {
		cfg.OnTaintedSink = policy.ActionDeny
	}
	return &TaintTracker{
		cfg:      cfg,
		sessions: make(map[string]*TaintState),
	}
}

// Enabled reports whether stateful taint tracking is active.
func (t *TaintTracker) Enabled() bool {
	return t != nil && t.cfg.Enabled
}

// Config returns the active TaintGuardConfig.
func (t *TaintTracker) Config() policy.TaintGuardConfig {
	if t == nil {
		return policy.TaintGuardConfig{}
	}
	return t.cfg
}

// MarkTainted records that sessionID has been exposed to sensitive or untrusted data.
func (t *TaintTracker) MarkTainted(sessionID, source, reason string) {
	if t == nil || !t.cfg.Enabled {
		return
	}
	sid := normalizeSessionKey(sessionID)

	t.mu.Lock()
	defer t.mu.Unlock()

	st, ok := t.sessions[sid]
	if !ok {
		st = &TaintState{
			SessionID: sid,
			Tainted:   true,
			TaintedAt: time.Now().UTC(),
		}
		t.sessions[sid] = st
	}
	st.Tainted = true
	if source != "" && !sliceContains(st.Sources, source) {
		st.Sources = append(st.Sources, source)
	}
	if reason != "" && !sliceContains(st.Reasons, reason) {
		st.Reasons = append(st.Reasons, reason)
	}
}

// IsTainted returns a copy of the session's taint state if tainted.
func (t *TaintTracker) IsTainted(sessionID string) (TaintState, bool) {
	if t == nil || !t.cfg.Enabled {
		return TaintState{}, false
	}
	sid := normalizeSessionKey(sessionID)

	t.mu.RLock()
	defer t.mu.RUnlock()

	st, ok := t.sessions[sid]
	if !ok || !st.Tainted {
		return TaintState{}, false
	}
	cp := *st
	cp.Sources = append([]string(nil), st.Sources...)
	cp.Reasons = append([]string(nil), st.Reasons...)
	return cp, true
}

// MatchesSource reports whether toolName matches any configured source_tools glob.
func (t *TaintTracker) MatchesSource(toolName string) bool {
	if t == nil || !t.cfg.Enabled {
		return false
	}
	return matchAnyGlob(toolName, t.cfg.SourceTools)
}

// MatchesSink reports whether toolName matches any configured sink_tools glob.
func (t *TaintTracker) MatchesSink(toolName string) bool {
	if t == nil || !t.cfg.Enabled {
		return false
	}
	return matchAnyGlob(toolName, t.cfg.SinkTools)
}

// CheckSink checks whether toolName in sessionID must be blocked or escalated
// because the session is tainted and toolName is an outbound sink.
func (t *TaintTracker) CheckSink(sessionID, toolName string) (action policy.Action, tainted bool, reason string) {
	if t == nil || !t.cfg.Enabled || !t.MatchesSink(toolName) {
		return "", false, ""
	}
	st, ok := t.IsTainted(sessionID)
	if !ok {
		return "", false, ""
	}
	act := t.cfg.OnTaintedSink
	if act != policy.ActionRequireApproval {
		act = policy.ActionDeny
	}
	return act, true, "tainted session blocked/escalated on outbound sink " + toolName + " (sources: " + strings.Join(st.Sources, ", ") + "; reasons: " + strings.Join(st.Reasons, "; ") + ")"
}

// NewTaintCheckFunc adapts TaintTracker into policy.TaintCheckFunc.
func NewTaintCheckFunc(tracker *TaintTracker) policy.TaintCheckFunc {
	if tracker == nil || !tracker.Enabled() {
		return nil
	}
	return func(sessionID, toolName string) (policy.Action, bool, string) {
		return tracker.CheckSink(sessionID, toolName)
	}
}

func matchAnyGlob(name string, patterns []string) bool {
	for _, pat := range patterns {
		if ok, err := path.Match(pat, name); err == nil && ok {
			return true
		}
	}
	return false
}

func normalizeSessionKey(sessionID string) string {
	s := strings.TrimSpace(sessionID)
	if s == "" {
		return "default"
	}
	return s
}

func sliceContains(items []string, target string) bool {
	for _, it := range items {
		if it == target {
			return true
		}
	}
	return false
}
