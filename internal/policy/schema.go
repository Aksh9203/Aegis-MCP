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

// Default argument schema guard limits.
const (
	DefaultMaxArgumentBytes = 64 * 1024
	DefaultMaxStringLength  = 16 * 1024
)

// ResponseInjectionMode controls how indirect prompt injections inside tools/call responses are handled.
type ResponseInjectionMode string

const (
	ResponseInjectionBlock    ResponseInjectionMode = "block"
	ResponseInjectionSanitize ResponseInjectionMode = "sanitize"
	ResponseInjectionTaint    ResponseInjectionMode = "taint"
)

// IsValid reports whether m is a recognized ResponseInjectionMode.
func (m ResponseInjectionMode) IsValid() bool {
	switch m {
	case ResponseInjectionBlock, ResponseInjectionSanitize, ResponseInjectionTaint:
		return true
	default:
		return false
	}
}

// ResponseGuardConfig configures indirect prompt-injection scanning on tools/call responses.
type ResponseGuardConfig struct {
	Enabled *bool                 `yaml:"enabled,omitempty"`
	Mode    ResponseInjectionMode `yaml:"mode,omitempty"`
}

// IsEnabled reports whether response indirect prompt-injection scanning is active (defaults to true).
func (r ResponseGuardConfig) IsEnabled() bool {
	if r.Enabled == nil {
		return true
	}
	return *r.Enabled
}

// TaintGuardConfig configures stateful cross-tool taint tracking ("Lethal Trifecta" defense).
type TaintGuardConfig struct {
	Enabled          bool     `yaml:"enabled,omitempty"`
	TaintOnRedaction *bool    `yaml:"taint_on_redaction,omitempty"`
	TaintOnInjection *bool    `yaml:"taint_on_injection,omitempty"`
	SourceTools      []string `yaml:"source_tools,omitempty"`
	SinkTools        []string `yaml:"sink_tools,omitempty"`
	OnTaintedSink    Action   `yaml:"on_tainted_sink,omitempty"`
}

// ShouldTaintOnRedaction reports whether secret redaction marks a session tainted (defaults to true).
func (t TaintGuardConfig) ShouldTaintOnRedaction() bool {
	if t.TaintOnRedaction == nil {
		return true
	}
	return *t.TaintOnRedaction
}

// ShouldTaintOnInjection reports whether response prompt-injection marks a session tainted (defaults to true).
func (t TaintGuardConfig) ShouldTaintOnInjection() bool {
	if t.TaintOnInjection == nil {
		return true
	}
	return *t.TaintOnInjection
}

// ArgumentGuardConfig configures strict tools/call argument validation against pinned inputSchemas.
type ArgumentGuardConfig struct {
	Enabled                 bool  `yaml:"enabled,omitempty"`
	RejectUnknownProperties *bool `yaml:"reject_unknown_properties,omitempty"`
	MaxArgumentBytes        int   `yaml:"max_argument_bytes,omitempty"`
	MaxStringLength         int   `yaml:"max_string_length,omitempty"`
}

// ShouldRejectUnknownProperties defaults to true when ArgumentGuard is enabled.
func (a ArgumentGuardConfig) ShouldRejectUnknownProperties() bool {
	if a.RejectUnknownProperties == nil {
		return true
	}
	return *a.RejectUnknownProperties
}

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
	Version       string              `yaml:"version"`
	DefaultAction Action              `yaml:"default_action"`
	SessionLimits SessionLimits       `yaml:"session_limits"`
	ToolGuard     ToolGuardConfig     `yaml:"tool_guard,omitempty"`
	ResponseGuard ResponseGuardConfig `yaml:"response_guard,omitempty"`
	TaintGuard    TaintGuardConfig    `yaml:"taint_guard,omitempty"`
	ArgumentGuard ArgumentGuardConfig `yaml:"argument_guard,omitempty"`
	Redactor      RedactorConfig      `yaml:"redactor,omitempty"`
	Rules         []Rule              `yaml:"rules"`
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
	PathGuard   *PathGuardConfig `yaml:"path_guard,omitempty"`
	URLGuard    *URLGuardConfig  `yaml:"url_guard,omitempty"`
}

// RateLimitConfig defines a per-(session, rule) token-bucket rate limit.
type RateLimitConfig struct {
	RequestsPerMinute int `yaml:"requests_per_minute"`
	Burst             int `yaml:"burst"`
}

// SQLGuardConfig configures deep SQL AST inspection for SQL-accepting tools.
type SQLGuardConfig struct {
	Enabled          bool     `yaml:"enabled"`
	AllowWrites      bool     `yaml:"allow_writes"`
	RequireWhere     bool     `yaml:"require_where"`
	RequireLimit     bool     `yaml:"require_limit"`
	MaxLimit         int      `yaml:"max_limit"`
	BlockedTables    []string `yaml:"blocked_tables"`
	BlockedFunctions []string `yaml:"blocked_functions,omitempty"`
}

// PathGuardConfig configures canonical filesystem path-traversal jail enforcement.
type PathGuardConfig struct {
	Enabled      bool     `yaml:"enabled"`
	AllowedRoots []string `yaml:"allowed_roots"`
	BlockedGlobs []string `yaml:"blocked_globs,omitempty"`
	AllowHidden  bool     `yaml:"allow_hidden,omitempty"`
	ArgKeys      []string `yaml:"arg_keys,omitempty"`
}

// URLGuardConfig configures SSRF and outbound URL allowlist enforcement.
type URLGuardConfig struct {
	Enabled         bool     `yaml:"enabled"`
	AllowedSchemes  []string `yaml:"allowed_schemes,omitempty"`
	AllowedDomains  []string `yaml:"allowed_domains,omitempty"`
	BlockedDomains  []string `yaml:"blocked_domains,omitempty"`
	BlockPrivateIPs *bool    `yaml:"block_private_ips,omitempty"`
	ResolveDNS      bool     `yaml:"resolve_dns,omitempty"`
	ArgKeys         []string `yaml:"arg_keys,omitempty"`
}

// ShouldBlockPrivateIPs defaults to true (fail-closed SSRF defense).
func (u URLGuardConfig) ShouldBlockPrivateIPs() bool {
	if u.BlockPrivateIPs == nil {
		return true
	}
	return *u.BlockPrivateIPs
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
	if strings.TrimSpace(string(c.ResponseGuard.Mode)) == "" {
		c.ResponseGuard.Mode = ResponseInjectionBlock
	}
	if !c.ResponseGuard.Mode.IsValid() {
		return fmt.Errorf("policy: invalid response_guard.mode %q (expected block, sanitize, or taint)", c.ResponseGuard.Mode)
	}
	if c.ResponseGuard.IsEnabled() && c.ResponseGuard.Mode == ResponseInjectionTaint {
		if !c.TaintGuard.Enabled || !c.TaintGuard.ShouldTaintOnInjection() {
			return fmt.Errorf("policy: response_guard.mode=taint requires taint_guard.enabled=true and taint_guard.taint_on_injection=true")
		}
	}
	if strings.TrimSpace(string(c.TaintGuard.OnTaintedSink)) == "" {
		c.TaintGuard.OnTaintedSink = ActionDeny
	}
	if c.TaintGuard.OnTaintedSink != ActionDeny && c.TaintGuard.OnTaintedSink != ActionRequireApproval {
		return fmt.Errorf("policy: invalid taint_guard.on_tainted_sink %q (expected deny or require_approval)", c.TaintGuard.OnTaintedSink)
	}
	for _, pat := range c.TaintGuard.SourceTools {
		if _, err := path.Match(pat, "probe"); err != nil {
			return fmt.Errorf("policy: invalid taint_guard.source_tools glob %q: %w", pat, err)
		}
	}
	for _, pat := range c.TaintGuard.SinkTools {
		if _, err := path.Match(pat, "probe"); err != nil {
			return fmt.Errorf("policy: invalid taint_guard.sink_tools glob %q: %w", pat, err)
		}
	}
	if c.ArgumentGuard.MaxArgumentBytes < 0 {
		return fmt.Errorf("policy: argument_guard.max_argument_bytes must be >= 0, got %d", c.ArgumentGuard.MaxArgumentBytes)
	}
	if c.ArgumentGuard.MaxArgumentBytes == 0 {
		c.ArgumentGuard.MaxArgumentBytes = DefaultMaxArgumentBytes
	}
	if c.ArgumentGuard.MaxStringLength < 0 {
		return fmt.Errorf("policy: argument_guard.max_string_length must be >= 0, got %d", c.ArgumentGuard.MaxStringLength)
	}
	if c.ArgumentGuard.MaxStringLength == 0 {
		c.ArgumentGuard.MaxStringLength = DefaultMaxStringLength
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
			for _, fnPat := range r.SQLGuard.BlockedFunctions {
				if _, err := path.Match(fnPat, "probe"); err != nil {
					return fmt.Errorf("policy: rule %q sql_guard invalid blocked_functions glob %q: %w", r.ID, fnPat, err)
				}
			}
		}

		if r.PathGuard != nil && r.PathGuard.Enabled {
			if len(r.PathGuard.AllowedRoots) == 0 {
				return fmt.Errorf("policy: rule %q path_guard enabled requires at least one allowed_roots entry", r.ID)
			}
			for _, root := range r.PathGuard.AllowedRoots {
				if strings.TrimSpace(root) == "" {
					return fmt.Errorf("policy: rule %q path_guard allowed_roots contains empty entry", r.ID)
				}
			}
			for _, g := range r.PathGuard.BlockedGlobs {
				if _, err := path.Match(strings.TrimPrefix(g, "**/"), "probe"); err != nil {
					return fmt.Errorf("policy: rule %q path_guard invalid blocked_globs pattern %q: %w", r.ID, g, err)
				}
			}
		}

		if r.URLGuard != nil && r.URLGuard.Enabled {
			for _, scheme := range r.URLGuard.AllowedSchemes {
				s := strings.ToLower(strings.TrimSpace(scheme))
				if s != "https" && s != "http" {
					return fmt.Errorf("policy: rule %q url_guard unsupported scheme %q (only http or https permitted)", r.ID, scheme)
				}
			}
		}
	}

	return nil
}
