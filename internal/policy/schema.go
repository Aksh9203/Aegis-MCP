package policy

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strings"

	"gopkg.in/yaml.v3"
)

// SupportedSchemaVersion is the current declarative policy YAML schema version.
const SupportedSchemaVersion = "1"

// DefaultApprovalTimeoutSeconds is applied when approval_timeout_seconds is omitted.
const DefaultApprovalTimeoutSeconds = 60

// DefaultMaxDescriptionLength is the default maximum allowed tool description length in runes.
const DefaultMaxDescriptionLength = 2000

// ToolPoisoningMode controls how the Tool Manifest Scanner responds to detected injections.
type ToolPoisoningMode string

const (
	PoisoningModeBlock    ToolPoisoningMode = "block"
	PoisoningModeSanitize ToolPoisoningMode = "sanitize"
)

// IsValid reports whether m is a recognized ToolPoisoningMode.
func (m ToolPoisoningMode) IsValid() bool {
	switch m {
	case PoisoningModeBlock, PoisoningModeSanitize:
		return true
	default:
		return false
	}
}

// ToolPinningMode controls how unpinned tools are handled when a lockfile is configured.
type ToolPinningMode string

const (
	PinningModeStrict ToolPinningMode = "strict"
	PinningModeTOFU   ToolPinningMode = "tofu"
)

// IsValid reports whether m is a recognized ToolPinningMode.
func (m ToolPinningMode) IsValid() bool {
	switch m {
	case PinningModeStrict, PinningModeTOFU:
		return true
	default:
		return false
	}
}

// ToolGuardConfig configures tool-poisoning scanning and SHA-256 tools/list pinning.
type ToolGuardConfig struct {
	Enabled              *bool             `yaml:"enabled,omitempty"`
	PoisoningMode        ToolPoisoningMode `yaml:"poisoning_mode,omitempty"`
	MaxDescriptionLength int               `yaml:"max_description_length,omitempty"`
	Lockfile             string            `yaml:"lockfile,omitempty"`
	PinningMode          ToolPinningMode   `yaml:"pinning_mode,omitempty"`
}

// IsEnabled reports whether ToolGuard is active (defaults to true when omitted).
func (t ToolGuardConfig) IsEnabled() bool {
	if t.Enabled == nil {
		return true
	}
	return *t.Enabled
}

// Action defines the decision taken when a policy rule matches (or as default_action).
type Action string

const (
	ActionAllow           Action = "allow"
	ActionDeny            Action = "deny"
	ActionRequireApproval Action = "require_approval"
)

// IsValid reports whether a is a recognized policy Action.
func (a Action) IsValid() bool {
	switch a {
	case ActionAllow, ActionDeny, ActionRequireApproval:
		return true
	default:
		return false
	}
}

// RedactorConfig configures response-side PII and secret redaction.
type RedactorConfig struct {
	Enabled          *bool    `yaml:"enabled,omitempty"`
	EntropyEnabled   *bool    `yaml:"entropy_enabled,omitempty"`
	EntropyThreshold float64  `yaml:"entropy_threshold,omitempty"`
	EntropyMinLength int      `yaml:"entropy_min_length,omitempty"`
	Allowlist        []string `yaml:"allowlist,omitempty"`
}

// PolicyConfig represents the top-level declarative YAML policy file.
type PolicyConfig struct {
	Version       string          `yaml:"version"`
	DefaultAction Action          `yaml:"default_action"`
	SessionLimits SessionLimits   `yaml:"session_limits"`
	ToolGuard     ToolGuardConfig `yaml:"tool_guard,omitempty"`
	Redactor      RedactorConfig  `yaml:"redactor,omitempty"`
	Rules         []Rule          `yaml:"rules"`
}

// SessionLimits configures per-session guardrails and fail-closed timeouts.
type SessionLimits struct {
	MaxCallsPerSession     int `yaml:"max_calls_per_session"`
	ApprovalTimeoutSeconds int `yaml:"approval_timeout_seconds"`
}

// Rule defines a single ordered zero-trust firewall policy rule.
type Rule struct {
	ID          string           `yaml:"id"`
	Description string           `yaml:"description"`
	Server      string           `yaml:"server"`
	Tool        string           `yaml:"tool"`
	When        string           `yaml:"when"`
	Action      Action           `yaml:"action"`
	RateLimit   *RateLimitConfig `yaml:"rate_limit,omitempty"`
	SQLGuard    *SQLGuardConfig  `yaml:"sql_guard,omitempty"`
}

// RateLimitConfig defines a per-(session, rule) token-bucket rate limit.
type RateLimitConfig struct {
	RequestsPerMinute int `yaml:"requests_per_minute"`
	Burst             int `yaml:"burst"`
}

// SQLGuardConfig configures deep SQL AST inspection for SQL-accepting tools (Phase 3).
type SQLGuardConfig struct {
	Enabled       bool     `yaml:"enabled"`
	AllowWrites   bool     `yaml:"allow_writes"`
	RequireWhere  bool     `yaml:"require_where"`
	RequireLimit  bool     `yaml:"require_limit"`
	MaxLimit      int      `yaml:"max_limit"`
	BlockedTables []string `yaml:"blocked_tables"`
}

// LoadConfig reads, strictly parses, and validates a YAML policy file from disk.
func LoadConfig(filePath string) (*PolicyConfig, error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return nil, fmt.Errorf("policy: read config %q: %w", filePath, err)
	}
	cfg, err := ParseConfig(data)
	if err != nil {
		return nil, fmt.Errorf("policy: invalid config %q: %w", filePath, err)
	}
	return cfg, nil
}

// ParseConfig strictly decodes YAML bytes into a validated PolicyConfig.
// Unknown YAML fields, duplicate rule IDs, invalid glob patterns, and malformed
// CEL expressions are rejected immediately (fail-closed).
func ParseConfig(data []byte) (*PolicyConfig, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, errors.New("policy: empty YAML configuration")
	}

	var cfg PolicyConfig
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("policy: decode YAML: %w", err)
	}

	// Reject multi-document or trailing non-empty YAML payloads.
	var extra any
	if err := dec.Decode(&extra); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("policy: unexpected trailing YAML content: %w", err)
	} else if err == nil {
		return nil, errors.New("policy: multiple YAML documents are not supported")
	}

	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	// Compile-check all CEL expressions at load time so malformed CEL fails immediately.
	env, err := newCELEnv()
	if err != nil {
		return nil, err
	}
	for _, r := range cfg.Rules {
		if strings.TrimSpace(r.When) == "" {
			continue
		}
		if _, err := compileCELProgram(env, r.ID, r.When); err != nil {
			return nil, err
		}
	}

	return &cfg, nil
}

// Validate normalizes fail-closed defaults and verifies all schema constraints.
func (c *PolicyConfig) Validate() error {
	if c == nil {
		return errors.New("policy: nil configuration")
	}

	if strings.TrimSpace(c.Version) != SupportedSchemaVersion {
		return fmt.Errorf("policy: unsupported or missing version %q (expected %q)", c.Version, SupportedSchemaVersion)
	}

	// Fail-closed default if default_action is omitted.
	if strings.TrimSpace(string(c.DefaultAction)) == "" {
		c.DefaultAction = ActionDeny
	}
	if !c.DefaultAction.IsValid() {
		return fmt.Errorf("policy: invalid default_action %q (expected allow, deny, or require_approval)", c.DefaultAction)
	}

	if c.SessionLimits.MaxCallsPerSession < 0 {
		return fmt.Errorf("policy: session_limits.max_calls_per_session must be >= 0, got %d", c.SessionLimits.MaxCallsPerSession)
	}
	if c.SessionLimits.ApprovalTimeoutSeconds < 0 {
		return fmt.Errorf("policy: session_limits.approval_timeout_seconds must be >= 0, got %d", c.SessionLimits.ApprovalTimeoutSeconds)
	}
	if c.SessionLimits.ApprovalTimeoutSeconds == 0 {
		c.SessionLimits.ApprovalTimeoutSeconds = DefaultApprovalTimeoutSeconds
	}

	if strings.TrimSpace(string(c.ToolGuard.PoisoningMode)) == "" {
		c.ToolGuard.PoisoningMode = PoisoningModeBlock
	}
	if !c.ToolGuard.PoisoningMode.IsValid() {
		return fmt.Errorf("policy: invalid tool_guard.poisoning_mode %q (expected block or sanitize)", c.ToolGuard.PoisoningMode)
	}
	if c.ToolGuard.MaxDescriptionLength < 0 {
		return fmt.Errorf("policy: tool_guard.max_description_length must be >= 0, got %d", c.ToolGuard.MaxDescriptionLength)
	}
	if c.ToolGuard.MaxDescriptionLength == 0 {
		c.ToolGuard.MaxDescriptionLength = DefaultMaxDescriptionLength
	}
	if strings.TrimSpace(string(c.ToolGuard.PinningMode)) == "" {
		c.ToolGuard.PinningMode = PinningModeStrict
	}
	if !c.ToolGuard.PinningMode.IsValid() {
		return fmt.Errorf("policy: invalid tool_guard.pinning_mode %q (expected strict or tofu)", c.ToolGuard.PinningMode)
	}
	if c.Redactor.EntropyThreshold < 0 {
		return fmt.Errorf("policy: redactor.entropy_threshold must be >= 0, got %v", c.Redactor.EntropyThreshold)
	}
	if c.Redactor.EntropyMinLength < 0 {
		return fmt.Errorf("policy: redactor.entropy_min_length must be >= 0, got %d", c.Redactor.EntropyMinLength)
	}

	seenIDs := make(map[string]struct{}, len(c.Rules))
	for i, r := range c.Rules {
		if strings.TrimSpace(r.ID) == "" {
			return fmt.Errorf("policy: rule[%d] missing required id", i)
		}
		if _, dup := seenIDs[r.ID]; dup {
			return fmt.Errorf("policy: duplicate rule id %q", r.ID)
		}
		seenIDs[r.ID] = struct{}{}

		if strings.TrimSpace(r.Tool) == "" {
			return fmt.Errorf("policy: rule %q missing required tool pattern", r.ID)
		}
		if _, err := path.Match(r.Tool, "probe"); err != nil {
			return fmt.Errorf("policy: rule %q has invalid tool glob %q: %w", r.ID, r.Tool, err)
		}
		if r.Server != "" {
			if _, err := path.Match(r.Server, "probe"); err != nil {
				return fmt.Errorf("policy: rule %q has invalid server glob %q: %w", r.ID, r.Server, err)
			}
		}

		if !r.Action.IsValid() {
			return fmt.Errorf("policy: rule %q has invalid action %q (expected allow, deny, or require_approval)", r.ID, r.Action)
		}

		if r.RateLimit != nil {
			if r.RateLimit.RequestsPerMinute <= 0 {
				return fmt.Errorf("policy: rule %q rate_limit.requests_per_minute must be > 0, got %d", r.ID, r.RateLimit.RequestsPerMinute)
			}
			if r.RateLimit.Burst <= 0 {
				return fmt.Errorf("policy: rule %q rate_limit.burst must be > 0, got %d", r.ID, r.RateLimit.Burst)
			}
		}

		if r.SQLGuard != nil {
			if r.SQLGuard.MaxLimit < 0 {
				return fmt.Errorf("policy: rule %q sql_guard.max_limit must be >= 0, got %d", r.ID, r.SQLGuard.MaxLimit)
			}
		}
	}

	return nil
}
