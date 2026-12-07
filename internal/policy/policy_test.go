package policy

import (
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestParseConfigValidation(t *testing.T) {
	tests := []struct {
		name      string
		yaml      string
		wantErr   string
		checkFunc func(t *testing.T, cfg *PolicyConfig)
	}{
		{
			name: "omitted default_action enforces fail-closed deny",
			yaml: `
version: "1"
rules:
  - id: allow-read
    tool: "read_*"
    action: allow
`,
			checkFunc: func(t *testing.T, cfg *PolicyConfig) {
				if cfg.DefaultAction != ActionDeny {
					t.Fatalf("expected omitted default_action to default to deny, got %q", cfg.DefaultAction)
				}
				if cfg.SessionLimits.ApprovalTimeoutSeconds != DefaultApprovalTimeoutSeconds {
					t.Fatalf("expected default approval timeout %d, got %d", DefaultApprovalTimeoutSeconds, cfg.SessionLimits.ApprovalTimeoutSeconds)
				}
			},
		},
		{
			name: "unknown top-level YAML field rejected",
			yaml: `
version: "1"
default_action: deny
mystery_field: true
rules: []
`,
			wantErr: "not found",
		},
		{
			name: "unknown rule field rejected",
			yaml: `
version: "1"
rules:
  - id: r1
    tool: "query_db"
    action: allow
    bogus: 123
`,
			wantErr: "not found",
		},
		{
			name: "duplicate rule IDs rejected",
			yaml: `
version: "1"
rules:
  - id: dup-rule
    tool: "query_db"
    action: allow
  - id: dup-rule
    tool: "read_file"
    action: deny
`,
			wantErr: "duplicate rule id",
		},
		{
			name: "malformed CEL expression rejected at load time",
			yaml: `
version: "1"
rules:
  - id: bad-cel
    tool: "query_db"
    when: 'args.env == "prod" && ('
    action: deny
`,
			wantErr: "invalid CEL",
		},
		{
			name: "non-boolean CEL expression rejected at load time",
			yaml: `
version: "1"
rules:
  - id: non-bool-cel
    tool: "query_db"
    when: '"just-a-string"'
    action: allow
`,
			wantErr: "must evaluate to bool",
		},
		{
			name: "undeclared CEL variable rejected at load time",
			yaml: `
version: "1"
rules:
  - id: unknown-var
    tool: "query_db"
    when: 'mystery.flag == true'
    action: allow
`,
			wantErr: "undeclared reference",
		},
		{
			name: "invalid tool glob rejected",
			yaml: `
version: "1"
rules:
  - id: bad-glob
    tool: "[unclosed"
    action: allow
`,
			wantErr: "invalid tool glob",
		},
		{
			name: "invalid rate_limit rejected",
			yaml: `
version: "1"
rules:
  - id: bad-rl
    tool: "query_db"
    action: allow
    rate_limit:
      requests_per_minute: 0
      burst: 5
`,
			wantErr: "requests_per_minute must be > 0",
		},
		{
			name: "unsupported schema version rejected",
			yaml: `
version: "2"
rules: []
`,
			wantErr: "unsupported or missing version",
		},
		{
			name: "invalid tool_guard poisoning_mode rejected",
			yaml: `
version: "1"
tool_guard:
  poisoning_mode: ignore_all
rules: []
`,
			wantErr: "invalid tool_guard.poisoning_mode",
		},
		{
			name: "invalid tool_guard pinning_mode rejected",
			yaml: `
version: "1"
tool_guard:
  pinning_mode: permissive
rules: []
`,
			wantErr: "invalid tool_guard.pinning_mode",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := ParseConfig([]byte(tc.yaml))
			if tc.wantErr != "" {
				if err == nil {
					t.Fatalf("expected error containing %q, got nil", tc.wantErr)
				}
				if !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("expected error containing %q, got %q", tc.wantErr, err.Error())
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tc.checkFunc != nil {
				tc.checkFunc(t, cfg)
			}
		})
	}
}

func TestEngineEvaluateTableDriven(t *testing.T) {
	cfgYAML := `
version: "1"
default_action: deny
session_limits:
  max_calls_per_session: 50
rules:
  - id: deny-prod-env
    description: Block production environment arguments
    tool: "*"
    when: '"env" in args && args.env == "prod"'
    action: deny

  - id: deny-prod-server-non-admin
    description: Only admins may call tools on prod-* servers
    server: "prod-*"
    tool: "*"
    when: 'session.role != "admin"'
    action: deny

  - id: allow-postgres-reads
    description: Allow postgres_* tools for analysts and developers
    tool: "postgres_*"
    when: 'session.role == "developer" || session.role == "admin"'
    action: allow

  - id: runtime-div-zero
    description: Rule that triggers a runtime CEL division-by-zero error
    tool: "div_zero_tool"
    when: 'int(args.n) / 0 == 1'
    action: allow

  - id: runtime-missing-key
    description: Rule accessing missing map key without existence guard
    tool: "missing_key_tool"
    when: 'args.required_flag == true'
    action: allow

  - id: runtime-non-bool-dyn
    description: Rule whose dyn field returns a non-boolean at runtime
    tool: "non_bool_tool"
    when: 'args.payload'
    action: allow

  - id: approve-delete
    description: Delete requires approval
    tool: "delete_*"
    action: require_approval

  - id: allow-query-db
    description: Allow query_db with exact match
    tool: "query_db"
    when: 'tool.name == "query_db" && server != "forbidden-db"'
    action: allow
`

	cfg, err := ParseConfig([]byte(cfgYAML))
	if err != nil {
		t.Fatalf("ParseConfig failed: %v", err)
	}
	engine, err := NewEngine(cfg)
	if err != nil {
		t.Fatalf("NewEngine failed: %v", err)
	}

	tests := []struct {
		name       string
		input      EvalInput
		wantAction Action
		wantRuleID string
	}{
		{
			name: "default deny on unmatched tool",
			input: EvalInput{
				Server:   "dev-db",
				ToolName: "unlisted_tool",
				Session:  SessionContext{ID: "s1", Role: "developer"},
			},
			wantAction: ActionDeny,
			wantRuleID: "default",
		},
		{
			name: "CEL arg matching denies args.env == prod",
			input: EvalInput{
				Server:   "dev-db",
				ToolName: "query_db",
				Args:     map[string]any{"env": "prod", "sql": "SELECT 1"},
				Session:  SessionContext{ID: "s1", Role: "admin"},
			},
			wantAction: ActionDeny,
			wantRuleID: "deny-prod-env",
		},
		{
			name: "server glob denies non-admin on prod-*",
			input: EvalInput{
				Server:   "prod-billing",
				ToolName: "postgres_select",
				Session:  SessionContext{ID: "s1", Role: "developer"},
			},
			wantAction: ActionDeny,
			wantRuleID: "deny-prod-server-non-admin",
		},
		{
			name: "server glob allows admin on prod-* matching postgres_*",
			input: EvalInput{
				Server:   "prod-billing",
				ToolName: "postgres_select",
				Session:  SessionContext{ID: "s1", Role: "admin"},
			},
			wantAction: ActionAllow,
			wantRuleID: "allow-postgres-reads",
		},
		{
			name: "glob matching allows postgres_query for developer",
			input: EvalInput{
				Server:   "staging-db",
				ToolName: "postgres_query",
				Session:  SessionContext{ID: "s1", Role: "developer"},
			},
			wantAction: ActionAllow,
			wantRuleID: "allow-postgres-reads",
		},
		{
			name: "glob matching requires approval for delete_record",
			input: EvalInput{
				Server:   "dev-db",
				ToolName: "delete_record",
				Args:     map[string]any{"env": "dev"},
				Session:  SessionContext{ID: "s1", Role: "developer"},
			},
			wantAction: ActionRequireApproval,
			wantRuleID: "approve-delete",
		},
		{
			name: "exact tool match allows query_db",
			input: EvalInput{
				Server:   "local-db",
				ToolName: "query_db",
				Args:     map[string]any{"sql": "SELECT 1"},
				Session:  SessionContext{ID: "s1", Role: "developer"},
			},
			wantAction: ActionAllow,
			wantRuleID: "allow-query-db",
		},
		{
			name: "CEL runtime division by zero fails closed",
			input: EvalInput{
				Server:   "local-db",
				ToolName: "div_zero_tool",
				Args:     map[string]any{"n": 42},
				Session:  SessionContext{ID: "s1", Role: "admin"},
			},
			wantAction: ActionDeny,
			wantRuleID: "runtime-div-zero",
		},
		{
			name: "CEL runtime missing key fails closed",
			input: EvalInput{
				Server:   "local-db",
				ToolName: "missing_key_tool",
				Args:     map[string]any{},
				Session:  SessionContext{ID: "s1", Role: "admin"},
			},
			wantAction: ActionDeny,
			wantRuleID: "runtime-missing-key",
		},
		{
			name: "CEL runtime non-boolean dyn result fails closed",
			input: EvalInput{
				Server:   "local-db",
				ToolName: "non_bool_tool",
				Args:     map[string]any{"payload": "not-a-bool"},
				Session:  SessionContext{ID: "s1", Role: "admin"},
			},
			wantAction: ActionDeny,
			wantRuleID: "runtime-non-bool-dyn",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res := engine.Evaluate(tc.input)
			if res.Action != tc.wantAction {
				t.Fatalf("Evaluate() action = %q, want %q (rule=%q, reason=%q)", res.Action, tc.wantAction, res.RuleID, res.Reason)
			}
			if res.RuleID != tc.wantRuleID {
				t.Fatalf("Evaluate() ruleID = %q, want %q (reason=%q)", res.RuleID, tc.wantRuleID, res.Reason)
			}
		})
	}
}

func TestLimiterBurstExhaustionAndSessionBudget(t *testing.T) {
	t.Run("token bucket burst and exhaustion", func(t *testing.T) {
		lim := NewLimiter(0)
		cfg := RateLimitConfig{RequestsPerMinute: 6, Burst: 3}

		for i := 0; i < 3; i++ {
			if err := lim.AllowRule("sess-1", "rule-a", cfg); err != nil {
				t.Fatalf("burst call %d should succeed, got %v", i+1, err)
			}
		}

		// 4th immediate call exceeds burst.
		if err := lim.AllowRule("sess-1", "rule-a", cfg); !errors.Is(err, ErrRateLimited) {
			t.Fatalf("expected ErrRateLimited after burst exhaustion, got %v", err)
		}

		// Independent session still has its own bucket.
		if err := lim.AllowRule("sess-2", "rule-a", cfg); err != nil {
			t.Fatalf("separate session should not be throttled, got %v", err)
		}

		// Independent rule in same session has its own bucket.
		if err := lim.AllowRule("sess-1", "rule-b", cfg); err != nil {
			t.Fatalf("separate rule should not be throttled, got %v", err)
		}
	})

	t.Run("atomic session call budget cap under concurrency", func(t *testing.T) {
		const maxCalls = 10
		const totalAttempts = 40
		lim := NewLimiter(maxCalls)

		var (
			allowed atomic.Int64
			denied  atomic.Int64
			wg      sync.WaitGroup
		)
		wg.Add(totalAttempts)
		for i := 0; i < totalAttempts; i++ {
			go func() {
				defer wg.Done()
				_, err := lim.RecordSessionCall("sess-concurrent")
				if err == nil {
					allowed.Add(1)
				} else if errors.Is(err, ErrRateLimited) {
					denied.Add(1)
				} else {
					t.Errorf("unexpected error type: %v", err)
				}
			}()
		}
		wg.Wait()

		if allowed.Load() != maxCalls {
			t.Fatalf("expected exactly %d allowed calls, got %d", maxCalls, allowed.Load())
		}
		if denied.Load() != totalAttempts-maxCalls {
			t.Fatalf("expected exactly %d denied calls, got %d", totalAttempts-maxCalls, denied.Load())
		}
		if lim.SessionCallCount("sess-concurrent") != totalAttempts {
			t.Fatalf("expected total recorded count %d, got %d", totalAttempts, lim.SessionCallCount("sess-concurrent"))
		}
	})
}

func TestSampleConfigsLoadAndCompile(t *testing.T) {
	files := []string{
		filepath.Join("..", "..", "configs", "postgres-strict.yaml"),
		filepath.Join("..", "..", "configs", "dev-default.yaml"),
	}
	for _, f := range files {
		t.Run(filepath.Base(f), func(t *testing.T) {
			cfg, err := LoadConfig(f)
			if err != nil {
				t.Fatalf("LoadConfig(%s) failed: %v", f, err)
			}
			if cfg.DefaultAction != ActionDeny {
				t.Fatalf("%s must use default_action: deny", f)
			}
			eng, err := NewEngine(cfg)
			if err != nil {
				t.Fatalf("NewEngine(%s) failed: %v", f, err)
			}
			// Verify unknown tool defaults to DENY in both shipped configs.
			res := eng.Evaluate(EvalInput{
				Server:   "mockserver",
				ToolName: "unknown_dangerous_tool",
				Session:  SessionContext{ID: "test", Role: "developer"},
			})
			if res.Action != ActionDeny {
				t.Fatalf("%s: expected default deny for unknown tool, got %+v", f, res)
			}
		})
	}
}
