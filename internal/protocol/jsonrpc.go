package protocol

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
)

// JSONRPCVersion is the required JSON-RPC protocol version string.
const JSONRPCVersion = "2.0"

// ErrInvalidMessage indicates a JSON payload that is not a valid JSON-RPC 2.0 object.
var ErrInvalidMessage = errors.New("protocol: invalid JSON-RPC 2.0 message")

// Message is the canonical JSON-RPC 2.0 wire envelope used by the proxy.
// Raw JSON fields (ID, Params, Result) and unknown top-level fields (Extra)
// are preserved losslessly when forwarding.
type Message struct {
	JSONRPC string                     `json:"jsonrpc"`
	ID      json.RawMessage            `json:"id,omitempty"`
	Method  string                     `json:"method,omitempty"`
	Params  json.RawMessage            `json:"params,omitempty"`
	Result  json.RawMessage            `json:"result,omitempty"`
	Error   *RPCError                  `json:"error,omitempty"`
	Extra   map[string]json.RawMessage `json:"-"`
}

// Request represents a JSON-RPC 2.0 request (has Method and non-empty ID).
type Request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

// Response represents a JSON-RPC 2.0 response (has ID and either Result or Error).
type Response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *RPCError       `json:"error,omitempty"`
}

// Notification represents a JSON-RPC 2.0 notification (has Method, no ID).
type Notification struct {
	JSONRPC string          `json:"jsonrpc"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

// RPCError represents a JSON-RPC 2.0 error object.
type RPCError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

// Error implements the standard error interface.
func (e *RPCError) Error() string {
	if e == nil {
		return "<nil>"
	}
	return fmt.Sprintf("jsonrpc error %d: %s", e.Code, e.Message)
}

// messageAlias is used for fast-path marshaling when Extra is empty.
type messageAlias struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *RPCError       `json:"error,omitempty"`
}

// UnmarshalJSON parses a JSON-RPC 2.0 object while preserving raw fields and unknown keys.
func (m *Message) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return fmt.Errorf("%w: expected JSON object", ErrInvalidMessage)
	}

	var raw map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidMessage, err)
	}
	if raw == nil {
		return fmt.Errorf("%w: null object", ErrInvalidMessage)
	}

	var out Message
	for k, v := range raw {
		switch k {
		case "jsonrpc":
			if err := json.Unmarshal(v, &out.JSONRPC); err != nil {
				return fmt.Errorf("%w: invalid jsonrpc field: %v", ErrInvalidMessage, err)
			}
		case "id":
			out.ID = cloneRaw(v)
		case "method":
			if err := json.Unmarshal(v, &out.Method); err != nil {
				return fmt.Errorf("%w: invalid method field: %v", ErrInvalidMessage, err)
			}
		case "params":
			out.Params = cloneRaw(v)
		case "result":
			out.Result = cloneRaw(v)
		case "error":
			if !bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
				var rpcErr RPCError
				if err := json.Unmarshal(v, &rpcErr); err != nil {
					return fmt.Errorf("%w: invalid error field: %v", ErrInvalidMessage, err)
				}
				out.Error = &rpcErr
			}
		default:
			if out.Extra == nil {
				out.Extra = make(map[string]json.RawMessage)
			}
			out.Extra[k] = cloneRaw(v)
		}
	}

	*m = out
	return nil
}

// MarshalJSON serializes the Message while preserving unknown top-level fields.
func (m Message) MarshalJSON() ([]byte, error) {
	version := m.JSONRPC
	if version == "" {
		version = JSONRPCVersion
	}

	if len(m.Extra) == 0 {
		return json.Marshal(messageAlias{
			JSONRPC: version,
			ID:      m.ID,
			Method:  m.Method,
			Params:  m.Params,
			Result:  m.Result,
			Error:   m.Error,
		})
	}

	fields := make(map[string]json.RawMessage, len(m.Extra)+6)
	for k, v := range m.Extra {
		fields[k] = v
	}

	verBytes, err := json.Marshal(version)
	if err != nil {
		return nil, err
	}
	fields["jsonrpc"] = verBytes

	if len(m.ID) > 0 {
		fields["id"] = m.ID
	}
	if m.Method != "" {
		methodBytes, err := json.Marshal(m.Method)
		if err != nil {
			return nil, err
		}
		fields["method"] = methodBytes
	}
	if len(m.Params) > 0 {
		fields["params"] = m.Params
	}
	if len(m.Result) > 0 {
		fields["result"] = m.Result
	}
	if m.Error != nil {
		errBytes, err := json.Marshal(m.Error)
		if err != nil {
			return nil, err
		}
		fields["error"] = errBytes
	}

	return json.Marshal(fields)
}

// IsRequest reports whether the message is a JSON-RPC request expecting a response.
func (m *Message) IsRequest() bool {
	if m == nil || m.Method == "" {
		return false
	}
	_, ok := m.NormalizedID()
	return ok
}

// IsNotification reports whether the message is a JSON-RPC notification (method without ID).
func (m *Message) IsNotification() bool {
	if m == nil || m.Method == "" {
		return false
	}
	return len(bytes.TrimSpace(m.ID)) == 0
}

// IsResponse reports whether the message is a JSON-RPC response (result or error, no method).
func (m *Message) IsResponse() bool {
	if m == nil || m.Method != "" {
		return false
	}
	return len(m.Result) > 0 || m.Error != nil
}

// NormalizeID canonicalizes a raw JSON-RPC ID into a deterministic map key.
// String IDs and numeric IDs remain distinct (e.g. `"1"` vs `1`).
// Missing or null IDs return ("", false).
func NormalizeID(raw json.RawMessage) (string, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return "", false
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, trimmed); err != nil {
		return string(trimmed), true
	}
	s := compact.String()
	if s == "" || s == "null" {
		return "", false
	}
	return s, true
}

// NormalizedID returns the canonical map key for this message's ID.
func (m *Message) NormalizedID() (string, bool) {
	if m == nil {
		return "", false
	}
	return NormalizeID(m.ID)
}

// Clone returns a deep copy of the Message so middleware can safely mutate it.
func (m *Message) Clone() *Message {
	if m == nil {
		return nil
	}
	cp := &Message{
		JSONRPC: m.JSONRPC,
		ID:      cloneRaw(m.ID),
		Method:  m.Method,
		Params:  cloneRaw(m.Params),
		Result:  cloneRaw(m.Result),
	}
	if m.Error != nil {
		cp.Error = &RPCError{
			Code:    m.Error.Code,
			Message: m.Error.Message,
			Data:    cloneRaw(m.Error.Data),
		}
	}
	if len(m.Extra) > 0 {
		cp.Extra = make(map[string]json.RawMessage, len(m.Extra))
		for k, v := range m.Extra {
			cp.Extra[k] = cloneRaw(v)
		}
	}
	return cp
}

// AsRequest converts the Message into a typed Request if it is a request.
func (m *Message) AsRequest() (*Request, bool) {
	if !m.IsRequest() {
		return nil, false
	}
	return &Request{
		JSONRPC: m.JSONRPC,
		ID:      cloneRaw(m.ID),
		Method:  m.Method,
		Params:  cloneRaw(m.Params),
	}, true
}

// AsResponse converts the Message into a typed Response if it is a response.
func (m *Message) AsResponse() (*Response, bool) {
	if !m.IsResponse() {
		return nil, false
	}
	resp := &Response{
		JSONRPC: m.JSONRPC,
		ID:      cloneRaw(m.ID),
		Result:  cloneRaw(m.Result),
	}
	if m.Error != nil {
		resp.Error = &RPCError{
			Code:    m.Error.Code,
			Message: m.Error.Message,
			Data:    cloneRaw(m.Error.Data),
		}
	}
	return resp, true
}

// AsNotification converts the Message into a typed Notification if it is a notification.
func (m *Message) AsNotification() (*Notification, bool) {
	if !m.IsNotification() {
		return nil, false
	}
	return &Notification{
		JSONRPC: m.JSONRPC,
		Method:  m.Method,
		Params:  cloneRaw(m.Params),
	}, true
}

// FromRequest wraps a Request into a Message envelope.
func FromRequest(req Request) *Message {
	version := req.JSONRPC
	if version == "" {
		version = JSONRPCVersion
	}
	return &Message{
		JSONRPC: version,
		ID:      cloneRaw(req.ID),
		Method:  req.Method,
		Params:  cloneRaw(req.Params),
	}
}

// FromResponse wraps a Response into a Message envelope.
func FromResponse(resp Response) *Message {
	version := resp.JSONRPC
	if version == "" {
		version = JSONRPCVersion
	}
	msg := &Message{
		JSONRPC: version,
		ID:      cloneRaw(resp.ID),
		Result:  cloneRaw(resp.Result),
	}
	if resp.Error != nil {
		msg.Error = &RPCError{
			Code:    resp.Error.Code,
			Message: resp.Error.Message,
			Data:    cloneRaw(resp.Error.Data),
		}
	}
	return msg
}

// FromNotification wraps a Notification into a Message envelope.
func FromNotification(n Notification) *Message {
	version := n.JSONRPC
	if version == "" {
		version = JSONRPCVersion
	}
	return &Message{
		JSONRPC: version,
		Method:  n.Method,
		Params:  cloneRaw(n.Params),
	}
}

// NewResultResponse constructs a JSON-RPC 2.0 success response Message.
func NewResultResponse(id json.RawMessage, result any) (*Message, error) {
	rawResult, err := json.Marshal(result)
	if err != nil {
		return nil, fmt.Errorf("protocol: marshal result: %w", err)
	}
	return &Message{
		JSONRPC: JSONRPCVersion,
		ID:      normalizeResponseID(id),
		Result:  rawResult,
	}, nil
}

func cloneRaw(raw json.RawMessage) json.RawMessage {
	if len(raw) == 0 {
		return nil
	}
	cp := make(json.RawMessage, len(raw))
	copy(cp, raw)
	return cp
}

func normalizeResponseID(id json.RawMessage) json.RawMessage {
	trimmed := bytes.TrimSpace(id)
	if len(trimmed) == 0 {
		return json.RawMessage("null")
	}
	return cloneRaw(trimmed)
}
