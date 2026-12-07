package protocol

import (
	"bytes"
	"encoding/json"
	"fmt"
)

// Standard MCP JSON-RPC method names.
const (
	MethodInitialize  = "initialize"
	MethodInitialized = "notifications/initialized"
	MethodToolsList   = "tools/list"
	MethodToolsCall   = "tools/call"
	MethodPing        = "ping"
)

// ToolDefinition represents an MCP tool entry returned by tools/list.
// Unknown fields (e.g., annotations, title) are preserved in Extra.
type ToolDefinition struct {
	Name        string                     `json:"name"`
	Description string                     `json:"description,omitempty"`
	InputSchema json.RawMessage            `json:"inputSchema,omitempty"`
	Extra       map[string]json.RawMessage `json:"-"`
}

type toolDefinitionAlias struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	InputSchema json.RawMessage `json:"inputSchema,omitempty"`
}

// UnmarshalJSON parses a ToolDefinition while preserving unknown fields.
func (t *ToolDefinition) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return fmt.Errorf("protocol: invalid tool definition")
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	var out ToolDefinition
	for k, v := range raw {
		switch k {
		case "name":
			if err := json.Unmarshal(v, &out.Name); err != nil {
				return err
			}
		case "description":
			if err := json.Unmarshal(v, &out.Description); err != nil {
				return err
			}
		case "inputSchema":
			out.InputSchema = cloneRaw(v)
		default:
			if out.Extra == nil {
				out.Extra = make(map[string]json.RawMessage)
			}
			out.Extra[k] = cloneRaw(v)
		}
	}
	*t = out
	return nil
}

// MarshalJSON serializes a ToolDefinition while preserving unknown fields.
func (t ToolDefinition) MarshalJSON() ([]byte, error) {
	if len(t.Extra) == 0 {
		return json.Marshal(toolDefinitionAlias{
			Name:        t.Name,
			Description: t.Description,
			InputSchema: t.InputSchema,
		})
	}
	fields := make(map[string]json.RawMessage, len(t.Extra)+3)
	for k, v := range t.Extra {
		fields[k] = v
	}
	nameBytes, err := json.Marshal(t.Name)
	if err != nil {
		return nil, err
	}
	fields["name"] = nameBytes
	if t.Description != "" {
		descBytes, err := json.Marshal(t.Description)
		if err != nil {
			return nil, err
		}
		fields["description"] = descBytes
	}
	if len(t.InputSchema) > 0 {
		fields["inputSchema"] = t.InputSchema
	}
	return json.Marshal(fields)
}

// ToolsListResult represents the result payload of a tools/list response.
type ToolsListResult struct {
	Tools      []ToolDefinition `json:"tools"`
	NextCursor string           `json:"nextCursor,omitempty"`
}

// ToolCallParams represents the params payload of a tools/call request.
type ToolCallParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
	Meta      json.RawMessage `json:"_meta,omitempty"`
}

// ParseArguments decodes ToolCallParams.Arguments into a map[string]any.
// If Arguments is empty or null, an empty map is returned.
func (p *ToolCallParams) ParseArguments() (map[string]any, error) {
	if p == nil || len(bytes.TrimSpace(p.Arguments)) == 0 || bytes.Equal(bytes.TrimSpace(p.Arguments), []byte("null")) {
		return map[string]any{}, nil
	}
	var args map[string]any
	if err := json.Unmarshal(p.Arguments, &args); err != nil {
		return nil, fmt.Errorf("protocol: parse tool arguments: %w", err)
	}
	if args == nil {
		args = map[string]any{}
	}
	return args, nil
}

// Traceparent extracts the W3C traceparent value from _meta if present.
func (p *ToolCallParams) Traceparent() string {
	if p == nil || len(bytes.TrimSpace(p.Meta)) == 0 {
		return ""
	}
	var meta struct {
		Traceparent string `json:"traceparent"`
	}
	if err := json.Unmarshal(p.Meta, &meta); err != nil {
		return ""
	}
	return meta.Traceparent
}

// ContentBlock represents an MCP content item inside a tools/call response.
type ContentBlock struct {
	Type string `json:"type"`
	Text string `json:"text,omitempty"`
}

// ToolCallResult represents the result payload of a tools/call response.
type ToolCallResult struct {
	Content []ContentBlock `json:"content"`
	IsError bool           `json:"isError,omitempty"`
}

// ParseToolCallParams parses the params of a tools/call request message.
func (m *Message) ParseToolCallParams() (*ToolCallParams, error) {
	if m == nil {
		return nil, fmt.Errorf("protocol: nil message")
	}
	if m.Method != MethodToolsCall {
		return nil, fmt.Errorf("protocol: expected method %q, got %q", MethodToolsCall, m.Method)
	}
	if len(bytes.TrimSpace(m.Params)) == 0 {
		return nil, fmt.Errorf("protocol: missing tools/call params")
	}
	var params ToolCallParams
	if err := json.Unmarshal(m.Params, &params); err != nil {
		return nil, fmt.Errorf("protocol: invalid tools/call params: %w", err)
	}
	if params.Name == "" {
		return nil, fmt.Errorf("protocol: tools/call missing tool name")
	}
	return &params, nil
}

// ParseToolsListResult parses the result of a tools/list response message.
func (m *Message) ParseToolsListResult() (*ToolsListResult, error) {
	if m == nil {
		return nil, fmt.Errorf("protocol: nil message")
	}
	if len(bytes.TrimSpace(m.Result)) == 0 {
		return nil, fmt.Errorf("protocol: missing tools/list result")
	}
	var res ToolsListResult
	if err := json.Unmarshal(m.Result, &res); err != nil {
		return nil, fmt.Errorf("protocol: invalid tools/list result: %w", err)
	}
	return &res, nil
}
