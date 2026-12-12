package inspector

import (
	"context"
	"fmt"
	"log/slog"
	"path"
	"strconv"
	"strings"

	"github.com/blastrain/vitess-sqlparser/sqlparser"

	"github.com/Aksh9203/aegis-mcp/internal/policy"
	"github.com/Aksh9203/aegis-mcp/internal/protocol"
	"github.com/Aksh9203/aegis-mcp/internal/transport"
)

// DefaultSQLArgKeys are inspected in order when extracting SQL queries from tool arguments.
var DefaultSQLArgKeys = []string{"sql", "query", "statement"}

// DefaultBlockedSQLFunctions lists high-risk database functions (file I/O, OS
// command execution, SSRF/dblink, and sleep/DoS) that are ALWAYS blocked when
// sql_guard is enabled, even inside bounded read-only SELECT queries.
var DefaultBlockedSQLFunctions = []string{
	// PostgreSQL file I/O, large-object, SSRF, config & DoS functions
	"pg_read_file",
	"pg_read_binary_file",
	"pg_ls_dir",
	"pg_stat_file",
	"lo_import",
	"lo_export",
	"lo_get",
	"lo_put",
	"dblink",
	"dblink_exec",
	"dblink_connect",
	"dblink_connect_u",
	"pg_execute_server_program",
	"pg_sleep",
	"pg_terminate_backend",
	"pg_cancel_backend",
	"query_to_xml",
	"set_config",
	// MySQL / MariaDB file I/O, OS exec & DoS functions
	"load_file",
	"sleep",
	"benchmark",
	"sys_exec",
	"sys_eval",
	// MSSQL / SQLite dangerous extensions
	"xp_cmdshell",
	"load_extension",
}

// SQLReport contains the structured AST analysis result from SQLInspector.Inspect.
type SQLReport struct {
	Allowed       bool     `json:"allowed"`
	StatementType string   `json:"statement_type"`
	Tables        []string `json:"tables,omitempty"`
	Functions     []string `json:"functions,omitempty"`
	HasWhere      bool     `json:"has_where"`
	HasLimit      bool     `json:"has_limit"`
	LimitValue    int      `json:"limit_value,omitempty"`
	HasSelectStar bool     `json:"has_select_star"`
	Violations    []string `json:"violations,omitempty"`
}

// SQLInspector inspects SQL queries using a parsed AST behind a clean interface
// so parser implementations can be swapped without changing policy callers.
type SQLInspector interface {
	Inspect(sql string, cfg policy.SQLGuardConfig) SQLReport
}

// VitessSQLInspector is a pure-Go (zero CGO) AST-based SQL inspector powered
// by github.com/blastrain/vitess-sqlparser/sqlparser.
type VitessSQLInspector struct{}

// NewSQLInspector creates the default pure-Go AST SQLInspector.
func NewSQLInspector() SQLInspector {
	return &VitessSQLInspector{}
}

// ExtractSQL locates a SQL query string from tool arguments using keys
// (defaulting to DefaultSQLArgKeys: sql, query, statement).
func ExtractSQL(args map[string]any, keys []string) (sqlText string, argKey string, ok bool) {
	if len(keys) == 0 {
		keys = DefaultSQLArgKeys
	}
	for _, k := range keys {
		raw, exists := args[k]
		if !exists {
			continue
		}
		if s, isStr := raw.(string); isStr && strings.TrimSpace(s) != "" {
			return s, k, true
		}
	}
	return "", "", false
}

// Inspect parses sql into an AST and evaluates every guardrail in cfg.
// Any parse error, multi-statement query, unknown AST statement, or panic
// fails closed (Allowed == false).
func (v *VitessSQLInspector) Inspect(rawSQL string, cfg policy.SQLGuardConfig) (report SQLReport) {
	defer func() {
		if r := recover(); r != nil {
			report = SQLReport{
				Allowed:       false,
				StatementType: "INTERNAL_ERROR",
				Violations:    []string{fmt.Sprintf("SQL AST inspector panic (fail-closed): %v", r)},
			}
		}
	}()

	trimmed := strings.TrimSpace(rawSQL)
	if trimmed == "" {
		return SQLReport{
			Allowed:       false,
			StatementType: "EMPTY",
			Violations:    []string{"empty SQL query denied (fail-closed)"},
		}
	}

	// 1. Lexer-based multi-statement check (respects quoted strings and comments).
	cleanedSQL, multiStmt, lexErr := checkSingleStatement(trimmed)
	if lexErr != nil {
		return SQLReport{
			Allowed:       false,
			StatementType: "PARSE_ERROR",
			Violations:    []string{fmt.Sprintf("SQL lex error (fail-closed): %v", lexErr)},
		}
	}
	if multiStmt {
		return SQLReport{
			Allowed:       false,
			StatementType: "MULTI_STATEMENT",
			Violations:    []string{"multi-statement / stacked SQL queries are blocked"},
		}
	}

	// 2. Parse into a full SQL AST. Fail closed on any syntax/obfuscation/unsupported error.
	stmt, err := sqlparser.Parse(cleanedSQL)
	if err != nil {
		return SQLReport{
			Allowed:       false,
			StatementType: "PARSE_ERROR",
			Violations:    []string{fmt.Sprintf("SQL parse error (fail-closed): %v", err)},
		}
	}

	report.Allowed = true

	// 3. Collect all referenced tables across FROM, JOIN, subqueries, targets, etc.
	tables := collectTables(stmt)
	report.Tables = tables

	if len(cfg.BlockedTables) > 0 {
		for _, tbl := range tables {
			if matchedPattern, blocked := matchBlockedTable(tbl, cfg.BlockedTables); blocked {
				report.Violations = append(report.Violations,
					fmt.Sprintf("access to blocked table %q (matched %q) is forbidden", tbl, matchedPattern))
			}
		}
	}

	// 3b. Collect all SQL function calls across the entire AST (SELECT, WHERE, subqueries, JOIN)
	// and block dangerous built-in or user-configured functions (e.g. pg_read_file, load_file, pg_sleep).
	funcs := collectFunctions(stmt)
	report.Functions = funcs
	if len(funcs) > 0 {
		blockedFns := make([]string, 0, len(DefaultBlockedSQLFunctions)+len(cfg.BlockedFunctions))
		blockedFns = append(blockedFns, DefaultBlockedSQLFunctions...)
		blockedFns = append(blockedFns, cfg.BlockedFunctions...)
		for _, fn := range funcs {
			if matchedPattern, blocked := matchBlockedTable(fn, blockedFns); blocked {
				report.Violations = append(report.Violations,
					fmt.Sprintf("dangerous SQL function %q (matched %q) is forbidden", fn, matchedPattern))
			}
		}
	}

	// 4. Inspect statement AST node type against strict allowlist + guardrails.
	switch node := stmt.(type) {
	case *sqlparser.Select:
		report.StatementType = "SELECT"
		inspectSelect(node, cfg, &report)

	case *sqlparser.Union:
		report.StatementType = "UNION"
		inspectUnion(node, cfg, &report)

	case *sqlparser.ParenSelect:
		report.StatementType = "SELECT"
		inspectSelectStatement(node.Select, cfg, &report)

	case *sqlparser.Insert:
		report.StatementType = "INSERT"
		if !cfg.AllowWrites {
			report.Violations = append(report.Violations, "INSERT write statements are blocked (allow_writes=false)")
		}

	case *sqlparser.Update:
		report.StatementType = "UPDATE"
		report.HasWhere = node.Where != nil
		if !cfg.AllowWrites {
			report.Violations = append(report.Violations, "UPDATE write statements are blocked (allow_writes=false)")
		}
		if cfg.RequireWhere {
			if node.Where == nil || node.Where.Expr == nil {
				report.Violations = append(report.Violations, "UPDATE missing required WHERE clause")
			} else if isTautologicalExpr(node.Where.Expr) {
				report.Violations = append(report.Violations, "UPDATE has tautological WHERE clause (e.g. WHERE 1=1)")
			}
		}

	case *sqlparser.Delete:
		report.StatementType = "DELETE"
		report.HasWhere = node.Where != nil
		if !cfg.AllowWrites {
			report.Violations = append(report.Violations, "DELETE write statements are blocked (allow_writes=false)")
		}
		if cfg.RequireWhere {
			if node.Where == nil || node.Where.Expr == nil {
				report.Violations = append(report.Violations, "DELETE missing required WHERE clause")
			} else if isTautologicalExpr(node.Where.Expr) {
				report.Violations = append(report.Violations, "DELETE has tautological WHERE clause (e.g. WHERE 1=1)")
			}
		}

	case *sqlparser.DDL:
		report.StatementType = strings.ToUpper(node.Action)
		if report.StatementType == "" {
			report.StatementType = "DDL"
		}
		report.Violations = append(report.Violations,
			fmt.Sprintf("DDL statement (%s) is blocked by sql_guard", report.StatementType))

	case *sqlparser.CreateTable:
		report.StatementType = "CREATE"
		report.Violations = append(report.Violations, "DDL statement (CREATE TABLE) is blocked by sql_guard")

	case *sqlparser.OtherAdmin:
		report.StatementType = "ADMIN"
		report.Violations = append(report.Violations, "administrative/DDL SQL statement is blocked by sql_guard")

	case *sqlparser.OtherRead:
		report.StatementType = "OTHER_READ"
		report.Violations = append(report.Violations, "unverified administrative read SQL statement is blocked (fail-closed)")

	default:
		report.StatementType = fmt.Sprintf("%T", stmt)
		report.Violations = append(report.Violations,
			fmt.Sprintf("disallowed SQL statement type %T (fail-closed)", stmt))
	}

	if len(report.Violations) > 0 {
		report.Allowed = false
	}
	return report
}

func inspectSelectStatement(stmt sqlparser.SelectStatement, cfg policy.SQLGuardConfig, report *SQLReport) {
	switch s := stmt.(type) {
	case *sqlparser.Select:
		inspectSelect(s, cfg, report)
	case *sqlparser.Union:
		inspectUnion(s, cfg, report)
	case *sqlparser.ParenSelect:
		inspectSelectStatement(s.Select, cfg, report)
	default:
		report.Violations = append(report.Violations, fmt.Sprintf("unsupported SELECT node %T (fail-closed)", stmt))
	}
}

func inspectSelect(sel *sqlparser.Select, cfg policy.SQLGuardConfig, report *SQLReport) {
	report.HasWhere = sel.Where != nil

	for _, expr := range sel.SelectExprs {
		if _, isStar := expr.(*sqlparser.StarExpr); isStar {
			report.HasSelectStar = true
			break
		}
	}

	if !cfg.AllowWrites && strings.TrimSpace(sel.Lock) != "" {
		report.Violations = append(report.Violations, fmt.Sprintf("SELECT with lock clause (%s) blocked when allow_writes=false", strings.TrimSpace(sel.Lock)))
	}

	inspectLimit(sel.Limit, cfg, report)
}

func inspectUnion(u *sqlparser.Union, cfg policy.SQLGuardConfig, report *SQLReport) {
	// Walk union branches for SELECT * and lock clauses.
	_ = sqlparser.Walk(func(node sqlparser.SQLNode) (bool, error) {
		switch n := node.(type) {
		case *sqlparser.StarExpr:
			report.HasSelectStar = true
		case *sqlparser.Select:
			if !cfg.AllowWrites && strings.TrimSpace(n.Lock) != "" {
				report.Violations = append(report.Violations, fmt.Sprintf("SELECT with lock clause (%s) blocked when allow_writes=false", strings.TrimSpace(n.Lock)))
			}
		}
		return true, nil
	}, u)

	if !cfg.AllowWrites && strings.TrimSpace(u.Lock) != "" {
		report.Violations = append(report.Violations, fmt.Sprintf("UNION with lock clause (%s) blocked when allow_writes=false", strings.TrimSpace(u.Lock)))
	}

	inspectLimit(u.Limit, cfg, report)
}

func inspectLimit(limit *sqlparser.Limit, cfg policy.SQLGuardConfig, report *SQLReport) {
	if limit == nil || limit.Rowcount == nil {
		if cfg.RequireLimit {
			if report.HasSelectStar {
				report.Violations = append(report.Violations, "unbounded SELECT * query missing required LIMIT clause")
			} else {
				report.Violations = append(report.Violations, "SELECT query missing required LIMIT clause")
			}
		}
		return
	}

	report.HasLimit = true
	val, ok := extractNonNegativeInt(limit.Rowcount)
	if !ok {
		if cfg.RequireLimit || cfg.MaxLimit > 0 {
			report.Violations = append(report.Violations, "LIMIT must be a non-negative integer literal (fail-closed)")
		}
		return
	}
	report.LimitValue = val
	if cfg.MaxLimit > 0 && val > cfg.MaxLimit {
		report.Violations = append(report.Violations,
			fmt.Sprintf("LIMIT %d exceeds configured max_limit %d", val, cfg.MaxLimit))
	}
}

// checkSingleStatement uses vitess-sqlparser's real SQL tokenizer to reject
// stacked multi-statement queries (while ignoring semicolons inside quotes/comments)
// and strips a single optional trailing semicolon.
func checkSingleStatement(sql string) (cleaned string, multiStmt bool, err error) {
	tkn := sqlparser.NewStringTokenizer(sql)
	sawSemicolon := false
	semiPos := -1

	for {
		typ, _ := tkn.Scan()
		if typ == 0 {
			break
		}
		if typ == sqlparser.LEX_ERROR {
			return "", false, fmt.Errorf("invalid SQL token near position %d", tkn.Position)
		}
		if sawSemicolon {
			// Another token appeared after a semicolon -> stacked / multi-statement SQL!
			return "", true, nil
		}
		if typ == ';' {
			sawSemicolon = true
			semiPos = tkn.Position
		}
	}

	if sawSemicolon && semiPos > 0 && semiPos <= len(sql) {
		// Trim the single trailing semicolon and any trailing whitespace/comments after it.
		prefix := strings.TrimSpace(sql[:semiPos-1])
		return prefix, false, nil
	}
	return sql, false, nil
}

func collectTables(stmt sqlparser.Statement) []string {
	seen := make(map[string]struct{})
	var tables []string

	addTable := func(tn sqlparser.TableName) {
		name := strings.TrimSpace(tn.Name.String())
		if name == "" {
			return
		}
		full := strings.ToLower(name)
		if qual := strings.TrimSpace(tn.Qualifier.String()); qual != "" {
			full = strings.ToLower(qual) + "." + full
		}
		if _, ok := seen[full]; !ok {
			seen[full] = struct{}{}
			tables = append(tables, full)
		}
	}

	_ = sqlparser.Walk(func(node sqlparser.SQLNode) (bool, error) {
		switch n := node.(type) {
		case sqlparser.TableName:
			addTable(n)
		case *sqlparser.AliasedTableExpr:
			if tn, ok := n.Expr.(sqlparser.TableName); ok {
				addTable(tn)
			}
		case *sqlparser.Insert:
			addTable(n.Table)
		case *sqlparser.DDL:
			addTable(n.Table)
			addTable(n.NewName)
		}
		return true, nil
	}, stmt)

	return tables
}

func collectFunctions(stmt sqlparser.Statement) []string {
	seen := make(map[string]struct{})
	var funcs []string

	_ = sqlparser.Walk(func(node sqlparser.SQLNode) (bool, error) {
		fn, ok := node.(*sqlparser.FuncExpr)
		if !ok {
			return true, nil
		}
		name := strings.TrimSpace(fn.Name.Lowered())
		if name == "" {
			return true, nil
		}
		full := name
		if qual := strings.ToLower(strings.TrimSpace(fn.Qualifier.String())); qual != "" {
			full = qual + "." + name
		}
		if _, exists := seen[full]; !exists {
			seen[full] = struct{}{}
			funcs = append(funcs, full)
		}
		return true, nil
	}, stmt)

	return funcs
}

func matchBlockedTable(table string, blocked []string) (string, bool) {
	tblLower := strings.ToLower(strings.TrimSpace(table))
	baseName := tblLower
	if idx := strings.LastIndex(tblLower, "."); idx >= 0 {
		baseName = tblLower[idx+1:]
	}

	for _, pattern := range blocked {
		p := strings.ToLower(strings.TrimSpace(pattern))
		if p == "" {
			continue
		}
		if p == tblLower || p == baseName {
			return pattern, true
		}
		if strings.ContainsAny(p, "*?[") {
			if ok, _ := path.Match(p, tblLower); ok {
				return pattern, true
			}
			if ok, _ := path.Match(p, baseName); ok {
				return pattern, true
			}
		}
	}
	return "", false
}

// isTautologicalExpr detects always-true WHERE predicates (e.g., 1=1, TRUE,
// 'a'='a', id=id, id=5 OR 1=1, NOT (1=2), (1=1)).
func isTautologicalExpr(expr sqlparser.Expr) bool {
	if expr == nil {
		return true
	}
	switch e := expr.(type) {
	case *sqlparser.ParenExpr:
		return isTautologicalExpr(e.Expr)

	case sqlparser.BoolVal:
		return bool(e)

	case *sqlparser.SQLVal:
		if e.Type == sqlparser.IntVal {
			n, err := strconv.ParseInt(string(e.Val), 10, 64)
			return err == nil && n != 0
		}
		return false

	case *sqlparser.OrExpr:
		// If either side of an OR is always true, the whole predicate is always true.
		return isTautologicalExpr(e.Left) || isTautologicalExpr(e.Right)

	case *sqlparser.AndExpr:
		return isTautologicalExpr(e.Left) && isTautologicalExpr(e.Right)

	case *sqlparser.NotExpr:
		return isContradictionExpr(e.Expr)

	case *sqlparser.ComparisonExpr:
		return evalComparisonTautology(e)

	default:
		return false
	}
}

func isContradictionExpr(expr sqlparser.Expr) bool {
	if expr == nil {
		return false
	}
	switch e := expr.(type) {
	case *sqlparser.ParenExpr:
		return isContradictionExpr(e.Expr)
	case sqlparser.BoolVal:
		return !bool(e)
	case *sqlparser.SQLVal:
		if e.Type == sqlparser.IntVal {
			n, err := strconv.ParseInt(string(e.Val), 10, 64)
			return err == nil && n == 0
		}
		return false
	case *sqlparser.ComparisonExpr:
		return evalComparisonContradiction(e)
	default:
		return false
	}
}

func evalComparisonTautology(c *sqlparser.ComparisonExpr) bool {
	op := strings.ToLower(strings.TrimSpace(c.Operator))
	left := unwrapParen(c.Left)
	right := unwrapParen(c.Right)

	// Identical expressions on both sides (e.g., 1=1, 'a'='a', col=col).
	if exprsIdentical(left, right) {
		switch op {
		case "=", "<=>", ">=", "<=", "like":
			return true
		}
	}

	// Constant numeric comparison (e.g., 1 < 2, 2 > 1, 1 != 2).
	if lv, okL := evalIntLiteral(left); okL {
		if rv, okR := evalIntLiteral(right); okR {
			switch op {
			case "=", "<=>":
				return lv == rv
			case "!=", "<>":
				return lv != rv
			case "<":
				return lv < rv
			case "<=":
				return lv <= rv
			case ">":
				return lv > rv
			case ">=":
				return lv >= rv
			}
		}
	}

	// Constant string comparison (e.g., 'a' = 'a', 'a' != 'b').
	if ls, okL := evalStrLiteral(left); okL {
		if rs, okR := evalStrLiteral(right); okR {
			switch op {
			case "=", "<=>":
				return ls == rs
			case "!=", "<>":
				return ls != rs
			}
		}
	}

	return false
}

func evalComparisonContradiction(c *sqlparser.ComparisonExpr) bool {
	op := strings.ToLower(strings.TrimSpace(c.Operator))
	left := unwrapParen(c.Left)
	right := unwrapParen(c.Right)

	if lv, okL := evalIntLiteral(left); okL {
		if rv, okR := evalIntLiteral(right); okR {
			switch op {
			case "=", "<=>":
				return lv != rv
			case "!=", "<>":
				return lv == rv
			case "<":
				return lv >= rv
			case "<=":
				return lv > rv
			case ">":
				return lv <= rv
			case ">=":
				return lv < rv
			}
		}
	}
	if ls, okL := evalStrLiteral(left); okL {
		if rs, okR := evalStrLiteral(right); okR {
			switch op {
			case "=", "<=>":
				return ls != rs
			case "!=", "<>":
				return ls == rs
			}
		}
	}
	return false
}

func unwrapParen(expr sqlparser.Expr) sqlparser.Expr {
	for {
		p, ok := expr.(*sqlparser.ParenExpr)
		if !ok {
			return expr
		}
		expr = p.Expr
	}
}

func exprsIdentical(a, b sqlparser.Expr) bool {
	if a == nil || b == nil {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(sqlparser.String(a)), strings.TrimSpace(sqlparser.String(b)))
}

func evalIntLiteral(expr sqlparser.Expr) (int64, bool) {
	v, ok := expr.(*sqlparser.SQLVal)
	if !ok || v.Type != sqlparser.IntVal {
		return 0, false
	}
	n, err := strconv.ParseInt(string(v.Val), 10, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}

func evalStrLiteral(expr sqlparser.Expr) (string, bool) {
	v, ok := expr.(*sqlparser.SQLVal)
	if !ok || v.Type != sqlparser.StrVal {
		return "", false
	}
	return string(v.Val), true
}

func extractNonNegativeInt(expr sqlparser.Expr) (int, bool) {
	v, ok := unwrapParen(expr).(*sqlparser.SQLVal)
	if !ok || v.Type != sqlparser.IntVal {
		return 0, false
	}
	n, err := strconv.Atoi(string(v.Val))
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

// NewSQLGuardFunc adapts a SQLInspector into a policy.SQLGuardFunc for wiring
// per-rule sql_guard checks directly into policy.Middleware.
func NewSQLGuardFunc(insp SQLInspector) policy.SQLGuardFunc {
	if insp == nil {
		insp = NewSQLInspector()
	}
	return func(args map[string]any, cfg policy.SQLGuardConfig) (bool, []string, error) {
		sqlText, _, ok := ExtractSQL(args, DefaultSQLArgKeys)
		if !ok {
			return false, []string{
				fmt.Sprintf("sql_guard enabled but no non-empty SQL argument found in keys %v (fail-closed)", DefaultSQLArgKeys),
			}, nil
		}
		report := insp.Inspect(sqlText, cfg)
		return report.Allowed, report.Violations, nil
	}
}

// SQLMiddlewareOptions configures standalone SQLMiddleware.
type SQLMiddlewareOptions struct {
	ToolPattern string // optional glob; empty or "*" inspects all tools/call containing SQL args
	ArgKeys     []string
	Logger      *slog.Logger
}

// SQLMiddleware is a standalone transport.Middleware that runs SQLInspector on
// matching tools/call requests directly inside StdioProxy's pipeline.
type SQLMiddleware struct {
	insp   SQLInspector
	cfg    policy.SQLGuardConfig
	opts   SQLMiddlewareOptions
	logger *slog.Logger
}

// NewSQLMiddleware constructs a standalone SQL AST guardrail middleware.
func NewSQLMiddleware(insp SQLInspector, cfg policy.SQLGuardConfig, opts SQLMiddlewareOptions) *SQLMiddleware {
	if insp == nil {
		insp = NewSQLInspector()
	}
	if len(opts.ArgKeys) == 0 {
		opts.ArgKeys = DefaultSQLArgKeys
	}
	return &SQLMiddleware{
		insp:   insp,
		cfg:    cfg,
		opts:   opts,
		logger: opts.Logger,
	}
}

// OnClientMessage inspects SQL tool calls and fails closed (-32003) on any violation.
func (m *SQLMiddleware) OnClientMessage(_ context.Context, msg *protocol.Message) (transport.Decision, *protocol.Message, error) {
	if !m.cfg.Enabled || msg == nil || msg.Method != protocol.MethodToolsCall {
		return transport.DecisionAllow, msg, nil
	}
	params, err := msg.ParseToolCallParams()
	if err != nil {
		return transport.DecisionDeny, protocol.NewPolicyDeniedError(msg.ID, fmt.Sprintf("invalid tools/call params (fail-closed): %v", err), nil), nil
	}
	if m.opts.ToolPattern != "" && m.opts.ToolPattern != "*" {
		matched, matchErr := path.Match(m.opts.ToolPattern, params.Name)
		if matchErr != nil {
			return transport.DecisionDeny, protocol.NewPolicyDeniedError(msg.ID, fmt.Sprintf("sql_guard tool glob error (fail-closed): %v", matchErr), nil), nil
		}
		if !matched {
			return transport.DecisionAllow, msg, nil
		}
	}

	args, err := params.ParseArguments()
	if err != nil {
		return transport.DecisionDeny, protocol.NewPolicyDeniedError(msg.ID, fmt.Sprintf("invalid tools/call arguments (fail-closed): %v", err), nil), nil
	}

	sqlText, _, ok := ExtractSQL(args, m.opts.ArgKeys)
	if !ok {
		if m.opts.ToolPattern != "" && m.opts.ToolPattern != "*" {
			return transport.DecisionDeny, protocol.NewPolicyDeniedError(msg.ID, fmt.Sprintf("sql_guard enabled for %q but no SQL argument found (fail-closed)", params.Name), nil), nil
		}
		return transport.DecisionAllow, msg, nil
	}

	report := m.insp.Inspect(sqlText, m.cfg)
	if !report.Allowed {
		reason := fmt.Sprintf("SQL AST guardrail blocked query: %s", strings.Join(report.Violations, "; "))
		if m.logger != nil {
			m.logger.Warn("sql_guard blocked query",
				"tool", params.Name,
				"statement_type", report.StatementType,
				"tables", report.Tables,
				"violations", report.Violations,
			)
		}
		return transport.DecisionDeny, protocol.NewPolicyDeniedError(msg.ID, reason, map[string]any{
			"rule_id":        "sql-guard",
			"tool":           params.Name,
			"statement_type": report.StatementType,
			"violations":     report.Violations,
		}), nil
	}
	return transport.DecisionAllow, msg, nil
}

// OnServerMessage passes upstream messages through unchanged.
func (m *SQLMiddleware) OnServerMessage(_ context.Context, _ *protocol.Message, msg *protocol.Message) (*protocol.Message, error) {
	return msg, nil
}
