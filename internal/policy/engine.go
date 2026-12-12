package policy

import (
	"fmt"
	"path"
	"strings"

	"github.com/google/cel-go/cel"
)

// SessionContext carries caller/session metadata exposed to CEL rules via `session`.
type SessionContext struct {
	ID        string
	Role      string
	CallCount int64
}

// EvalInput contains all request attributes supplied to Engine.Evaluate.
type EvalInput struct {
	Server   string
	ToolName string
	Args     map[string]any
	Session  SessionContext
}

// EvalResult describes the outcome of evaluating a tool call against the policy.
type EvalResult struct {
	Action      Action
	RuleID      string
	Reason      string
	MatchedRule *Rule
}

type compiledRule struct {
	rule Rule
	prog cel.Program
}

// Engine evaluates MCP tool calls against a precompiled set of declarative YAML
// and CEL rules.
//
// Evaluation semantics:
//   - Ordered top-down first-match evaluation (like firewall ACLs): rules are
//     checked in the exact order declared in PolicyConfig.Rules, and the first
//     rule whose `server`, `tool`, and `when` predicates all match determines
//     the EvalResult.
//   - Place explicit `deny` rules above broader `allow` rules to enforce
//     deny-before-allow ordering.
//   - If no rule matches, PolicyConfig.DefaultAction is applied (default: "deny").
//   - Fail-closed invariant: any runtime CEL evaluation error, non-boolean CEL
//     result, glob match error, or panic immediately returns ActionDeny.
type Engine struct {
	cfg   PolicyConfig
	rules []compiledRule
}

// NewEngine validates cfg and compiles every CEL expression ONCE at startup.
// Never compiles CEL on the hot request path.
func NewEngine(cfg *PolicyConfig) (*Engine, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	env, err := newCELEnv()
	if err != nil {
		return nil, err
	}

	compiled := make([]compiledRule, 0, len(cfg.Rules))
	for _, r := range cfg.Rules {
		var prog cel.Program
		if strings.TrimSpace(r.When) != "" {
			p, err := compileCELProgram(env, r.ID, r.When)
			if err != nil {
				return nil, err
			}
			prog = p
		}
		// Copy slice fields defensively so later mutations to cfg do not affect the engine.
		ruleCopy := r
		if r.RateLimit != nil {
			rl := *r.RateLimit
			ruleCopy.RateLimit = &rl
		}
		if r.SQLGuard != nil {
			sg := *r.SQLGuard
			if len(r.SQLGuard.BlockedTables) > 0 {
				sg.BlockedTables = append([]string(nil), r.SQLGuard.BlockedTables...)
			}
			if len(r.SQLGuard.BlockedFunctions) > 0 {
				sg.BlockedFunctions = append([]string(nil), r.SQLGuard.BlockedFunctions...)
			}
			ruleCopy.SQLGuard = &sg
		}
		if r.PathGuard != nil {
			pg := *r.PathGuard
			if len(r.PathGuard.AllowedRoots) > 0 {
				pg.AllowedRoots = append([]string(nil), r.PathGuard.AllowedRoots...)
			}
			if len(r.PathGuard.BlockedGlobs) > 0 {
				pg.BlockedGlobs = append([]string(nil), r.PathGuard.BlockedGlobs...)
			}
			if len(r.PathGuard.ArgKeys) > 0 {
				pg.ArgKeys = append([]string(nil), r.PathGuard.ArgKeys...)
			}
			ruleCopy.PathGuard = &pg
		}
		if r.URLGuard != nil {
			ug := *r.URLGuard
			if len(r.URLGuard.AllowedSchemes) > 0 {
				ug.AllowedSchemes = append([]string(nil), r.URLGuard.AllowedSchemes...)
			}
			if len(r.URLGuard.AllowedDomains) > 0 {
				ug.AllowedDomains = append([]string(nil), r.URLGuard.AllowedDomains...)
			}
			if len(r.URLGuard.BlockedDomains) > 0 {
				ug.BlockedDomains = append([]string(nil), r.URLGuard.BlockedDomains...)
			}
			if len(r.URLGuard.ArgKeys) > 0 {
				ug.ArgKeys = append([]string(nil), r.URLGuard.ArgKeys...)
			}
			ruleCopy.URLGuard = &ug
		}
		compiled = append(compiled, compiledRule{
			rule: ruleCopy,
			prog: prog,
		})
	}

	cfgCopy := *cfg
	cfgCopy.Rules = make([]Rule, len(compiled))
	for i, cr := range compiled {
		cfgCopy.Rules[i] = cr.rule
	}

	return &Engine{
		cfg:   cfgCopy,
		rules: compiled,
	}, nil
}

// Config returns a copy of the validated PolicyConfig backing this Engine.
func (e *Engine) Config() PolicyConfig {
	return e.cfg
}

// Evaluate runs ordered top-down first-match policy evaluation for input.
// Any unexpected panic or runtime CEL error fails closed with ActionDeny.
func (e *Engine) Evaluate(input EvalInput) (result EvalResult) {
	defer func() {
		if r := recover(); r != nil {
			result = EvalResult{
				Action: ActionDeny,
				RuleID: "internal-panic",
				Reason: fmt.Sprintf("policy evaluation panic (fail-closed): %v", r),
			}
		}
	}()

	if e == nil {
		return EvalResult{
			Action: ActionDeny,
			RuleID: "nil-engine",
			Reason: "policy engine is nil (fail-closed)",
		}
	}

	args := input.Args
	if args == nil {
		args = map[string]any{}
	}

	vars := map[string]any{
		"tool": map[string]any{
			"name": input.ToolName,
		},
		"args": args,
		"session": map[string]any{
			"id":         input.Session.ID,
			"role":       input.Session.Role,
			"call_count": input.Session.CallCount,
		},
		"server": input.Server,
	}

	for i := range e.rules {
		cr := &e.rules[i]

		if cr.rule.Server != "" && cr.rule.Server != "*" {
			matched, err := path.Match(cr.rule.Server, input.Server)
			if err != nil {
				return EvalResult{
					Action:      ActionDeny,
					RuleID:      cr.rule.ID,
					Reason:      fmt.Sprintf("server glob match error (fail-closed): %v", err),
					MatchedRule: &cr.rule,
				}
			}
			if !matched {
				continue
			}
		}

		matched, err := path.Match(cr.rule.Tool, input.ToolName)
		if err != nil {
			return EvalResult{
				Action:      ActionDeny,
				RuleID:      cr.rule.ID,
				Reason:      fmt.Sprintf("tool glob match error (fail-closed): %v", err),
				MatchedRule: &cr.rule,
			}
		}
		if !matched {
			continue
		}

		if cr.prog != nil {
			out, _, err := cr.prog.Eval(vars)
			if err != nil {
				// Fail-closed invariant: any runtime CEL error denies the request.
				return EvalResult{
					Action:      ActionDeny,
					RuleID:      cr.rule.ID,
					Reason:      fmt.Sprintf("CEL runtime error in rule %q (fail-closed): %v", cr.rule.ID, err),
					MatchedRule: &cr.rule,
				}
			}
			cond, ok := out.Value().(bool)
			if !ok {
				return EvalResult{
					Action:      ActionDeny,
					RuleID:      cr.rule.ID,
					Reason:      fmt.Sprintf("CEL expression in rule %q returned non-boolean value %T (fail-closed)", cr.rule.ID, out.Value()),
					MatchedRule: &cr.rule,
				}
			}
			if !cond {
				continue
			}
		}

		reason := cr.rule.Description
		if reason == "" {
			reason = fmt.Sprintf("matched rule %q (%s)", cr.rule.ID, cr.rule.Action)
		}
		ruleCopy := cr.rule
		return EvalResult{
			Action:      cr.rule.Action,
			RuleID:      cr.rule.ID,
			Reason:      reason,
			MatchedRule: &ruleCopy,
		}
	}

	defaultAction := e.cfg.DefaultAction
	if !defaultAction.IsValid() {
		defaultAction = ActionDeny
	}
	return EvalResult{
		Action: defaultAction,
		RuleID: "default",
		Reason: fmt.Sprintf("no policy rule matched tool %q; applying default_action %q", input.ToolName, defaultAction),
	}
}

func newCELEnv() (*cel.Env, error) {
	env, err := cel.NewEnv(
		cel.Variable("tool", cel.MapType(cel.StringType, cel.DynType)),
		cel.Variable("args", cel.MapType(cel.StringType, cel.DynType)),
		cel.Variable("session", cel.MapType(cel.StringType, cel.DynType)),
		cel.Variable("server", cel.StringType),
	)
	if err != nil {
		return nil, fmt.Errorf("policy: initialize CEL environment: %w", err)
	}
	return env, nil
}

func compileCELProgram(env *cel.Env, ruleID, expr string) (cel.Program, error) {
	ast, iss := env.Compile(expr)
	if iss != nil && iss.Err() != nil {
		return nil, fmt.Errorf("policy: rule %q invalid CEL expression %q: %w", ruleID, expr, iss.Err())
	}
	if ast.OutputType() != cel.BoolType && ast.OutputType() != cel.DynType {
		return nil, fmt.Errorf("policy: rule %q CEL expression %q must evaluate to bool, got %s", ruleID, expr, ast.OutputType())
	}
	prog, err := env.Program(ast)
	if err != nil {
		return nil, fmt.Errorf("policy: rule %q compile CEL program: %w", ruleID, err)
	}
	return prog, nil
}
