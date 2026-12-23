package inspector

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/Aksh9203/aegis-mcp/internal/policy"
	"github.com/Aksh9203/aegis-mcp/internal/protocol"
)

type schemaTypeList []string

func (s *schemaTypeList) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*s = nil
		return nil
	}
	var single string
	if err := json.Unmarshal(trimmed, &single); err == nil {
		*s = schemaTypeList{single}
		return nil
	}
	var many []string
	if err := json.Unmarshal(trimmed, &many); err == nil {
		*s = schemaTypeList(many)
		return nil
	}
	return fmt.Errorf("schema type must be string or []string")
}

type additionalPropsRule struct {
	allow  *bool
	schema *parsedJSONSchema
}

func (a *additionalPropsRule) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var b bool
	if err := json.Unmarshal(trimmed, &b); err == nil {
		a.allow = &b
		return nil
	}
	var sub parsedJSONSchema
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&sub); err != nil {
		return fmt.Errorf("additionalProperties must be bool or schema object: %w", err)
	}
	a.schema = &sub
	return nil
}

type parsedJSONSchema struct {
	Type                 schemaTypeList               `json:"type"`
	Properties           map[string]*parsedJSONSchema `json:"properties"`
	Required             []string                     `json:"required"`
	AdditionalProperties *additionalPropsRule         `json:"additionalProperties"`
	Items                *parsedJSONSchema            `json:"items"`
	Enum                 []any                        `json:"enum"`
	MinLength            *int                         `json:"minLength"`
	MaxLength            *int                         `json:"maxLength"`
	Minimum              *float64                     `json:"minimum"`
	Maximum              *float64                     `json:"maximum"`
}

// ArgumentSchemaGuard validates incoming tools/call arguments against each
// tool's registered/pinned JSON InputSchema, blocking parameter smuggling,
// type confusion, and oversized argument payloads (fail-closed).
type ArgumentSchemaGuard struct {
	cfg     policy.ArgumentGuardConfig
	mu      sync.RWMutex
	schemas map[string]*parsedJSONSchema
}

// NewArgumentSchemaGuard creates an ArgumentSchemaGuard with fail-closed defaults.
func NewArgumentSchemaGuard(cfg policy.ArgumentGuardConfig) *ArgumentSchemaGuard {
	if cfg.MaxArgumentBytes <= 0 {
		cfg.MaxArgumentBytes = policy.DefaultMaxArgumentBytes
	}
	if cfg.MaxStringLength <= 0 {
		cfg.MaxStringLength = policy.DefaultMaxStringLength
	}
	return &ArgumentSchemaGuard{
		cfg:     cfg,
		schemas: make(map[string]*parsedJSONSchema),
	}
}

// Enabled reports whether strict argument schema enforcement is active.
func (g *ArgumentSchemaGuard) Enabled() bool {
	return g != nil && g.cfg.Enabled
}

// RegisterTool records a tool's InputSchema (e.g., from a verified tools/list
// response) for subsequent tools/call validation.
func (g *ArgumentSchemaGuard) RegisterTool(tool protocol.ToolDefinition) error {
	if g == nil || strings.TrimSpace(tool.Name) == "" {
		return nil
	}
	trimmed := bytes.TrimSpace(tool.InputSchema)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		g.mu.Lock()
		g.schemas[tool.Name] = &parsedJSONSchema{Type: schemaTypeList{"object"}}
		g.mu.Unlock()
		return nil
	}
	var schema parsedJSONSchema
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&schema); err != nil {
		return fmt.Errorf("inspector: parse inputSchema for tool %q: %w", tool.Name, err)
	}
	g.mu.Lock()
	g.schemas[tool.Name] = &schema
	g.mu.Unlock()
	return nil
}

// Validate checks rawArgs for toolName against size limits and the registered
// JSON Schema (if known). Returns violations; non-empty slice means DENY.
func (g *ArgumentSchemaGuard) Validate(toolName string, rawArgs json.RawMessage) []string {
	if g == nil || !g.cfg.Enabled {
		return nil
	}

	trimmed := bytes.TrimSpace(rawArgs)
	if len(trimmed) > g.cfg.MaxArgumentBytes {
		return []string{fmt.Sprintf("arguments payload size %d exceeds max_argument_bytes %d", len(trimmed), g.cfg.MaxArgumentBytes)}
	}

	argsMap := map[string]any{}
	if len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.UseNumber()
		if err := dec.Decode(&argsMap); err != nil {
			return []string{fmt.Sprintf("arguments must be a valid JSON object (fail-closed): %v", err)}
		}
		if argsMap == nil {
			argsMap = map[string]any{}
		}
	}

	var violations []string
	g.checkStringLengths("arguments", argsMap, &violations)

	g.mu.RLock()
	schema, hasSchema := g.schemas[toolName]
	g.mu.RUnlock()

	if !hasSchema || schema == nil {
		violations = append(violations, fmt.Sprintf("tool %q has no registered inputSchema (fail-closed: tools/list registration required)", toolName))
		return violations
	}
	g.validateValue("arguments", argsMap, schema, &violations)
	return violations
}

func (g *ArgumentSchemaGuard) checkStringLengths(path string, v any, violations *[]string) {
	switch val := v.(type) {
	case string:
		if n := utf8.RuneCountInString(val); n > g.cfg.MaxStringLength {
			*violations = append(*violations, fmt.Sprintf("%s length %d exceeds max_string_length %d", path, n, g.cfg.MaxStringLength))
		}
	case map[string]any:
		for k, child := range val {
			g.checkStringLengths(path+"."+k, child, violations)
		}
	case []any:
		for i, child := range val {
			g.checkStringLengths(fmt.Sprintf("%s[%d]", path, i), child, violations)
		}
	}
}

func (g *ArgumentSchemaGuard) validateValue(path string, val any, schema *parsedJSONSchema, violations *[]string) {
	if schema == nil {
		return
	}

	if len(schema.Type) > 0 {
		matched := false
		for _, want := range schema.Type {
			if matchesJSONType(val, want) {
				matched = true
				break
			}
		}
		if !matched {
			*violations = append(*violations, fmt.Sprintf("%s: expected type %v, got %T", path, []string(schema.Type), val))
			return
		}
	}

	if len(schema.Enum) > 0 && !matchesEnum(val, schema.Enum) {
		*violations = append(*violations, fmt.Sprintf("%s: value %v is not in allowed enum", path, val))
	}

	switch typed := val.(type) {
	case string:
		n := utf8.RuneCountInString(typed)
		if schema.MinLength != nil && n < *schema.MinLength {
			*violations = append(*violations, fmt.Sprintf("%s: string length %d < minLength %d", path, n, *schema.MinLength))
		}
		if schema.MaxLength != nil && n > *schema.MaxLength {
			*violations = append(*violations, fmt.Sprintf("%s: string length %d > maxLength %d", path, n, *schema.MaxLength))
		}

	case json.Number:
		if f, err := typed.Float64(); err == nil {
			if schema.Minimum != nil && f < *schema.Minimum {
				*violations = append(*violations, fmt.Sprintf("%s: value %v < minimum %v", path, f, *schema.Minimum))
			}
			if schema.Maximum != nil && f > *schema.Maximum {
				*violations = append(*violations, fmt.Sprintf("%s: value %v > maximum %v", path, f, *schema.Maximum))
			}
		}

	case map[string]any:
		for _, req := range schema.Required {
			v, exists := typed[req]
			if !exists {
				*violations = append(*violations, fmt.Sprintf("%s.%s: missing required argument", path, req))
				continue
			}
			if v == nil {
				prop := schema.Properties[req]
				if prop == nil || !prop.allowsNull() {
					*violations = append(*violations, fmt.Sprintf("%s.%s: missing required argument", path, req))
				}
			}
		}

		rejectUnknown := g.cfg.ShouldRejectUnknownProperties()
		var addlSchema *parsedJSONSchema
		if schema.AdditionalProperties != nil {
			if schema.AdditionalProperties.allow != nil {
				rejectUnknown = !*schema.AdditionalProperties.allow
			} else if schema.AdditionalProperties.schema != nil {
				rejectUnknown = false
				addlSchema = schema.AdditionalProperties.schema
			}
		}

		for k, child := range typed {
			propSchema, declared := schema.Properties[k]
			if !declared {
				if addlSchema != nil {
					g.validateValue(path+"."+k, child, addlSchema, violations)
					continue
				}
				if rejectUnknown {
					*violations = append(*violations, fmt.Sprintf("%s.%s: unexpected undeclared argument (parameter smuggling blocked)", path, k))
				}
				continue
			}
			g.validateValue(path+"."+k, child, propSchema, violations)
		}

	case []any:
		if schema.Items != nil {
			for i, item := range typed {
				g.validateValue(fmt.Sprintf("%s[%d]", path, i), item, schema.Items, violations)
			}
		}
	}
}

func (s *parsedJSONSchema) allowsNull() bool {
	if s == nil {
		return false
	}
	for _, t := range s.Type {
		if strings.EqualFold(strings.TrimSpace(t), "null") {
			return true
		}
	}
	return false
}

func matchesJSONType(val any, want string) bool {
	switch strings.ToLower(strings.TrimSpace(want)) {
	case "string":
		_, ok := val.(string)
		return ok
	case "boolean":
		_, ok := val.(bool)
		return ok
	case "object":
		_, ok := val.(map[string]any)
		return ok
	case "array":
		_, ok := val.([]any)
		return ok
	case "null":
		return val == nil
	case "number":
		switch val.(type) {
		case json.Number, float64, int, int64:
			return true
		default:
			return false
		}
	case "integer":
		switch n := val.(type) {
		case json.Number:
			if _, err := strconv.ParseInt(n.String(), 10, 64); err == nil {
				return true
			}
			if f, err := n.Float64(); err == nil && math.Trunc(f) == f {
				return true
			}
			return false
		case float64:
			return math.Trunc(n) == n
		case int, int64:
			return true
		default:
			return false
		}
	default:
		return true
	}
}

func matchesEnum(val any, allowed []any) bool {
	valJSON, err := json.Marshal(val)
	if err != nil {
		return false
	}
	for _, candidate := range allowed {
		candJSON, err := json.Marshal(candidate)
		if err == nil && bytes.Equal(valJSON, candJSON) {
			return true
		}
	}
	return false
}
