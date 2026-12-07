package protocol

import "encoding/json"

// Standard JSON-RPC 2.0 error codes.
const (
	ErrParse          = -32700
	ErrInvalidRequest = -32600
	ErrMethodNotFound = -32601
	ErrInvalidParams  = -32602
	ErrInternal       = -32603
)

// AegisMCP firewall-specific JSON-RPC 2.0 error codes.
const (
	ErrPolicyDenied    = -32003
	ErrApprovalTimeout = -32004
	ErrToolPoisoning   = -32005
	ErrRateLimited     = -32006
)

// NewErrorResponse builds a JSON-RPC 2.0 error response Message.
// If data is non-nil and marshals cleanly to JSON, it is attached to error.data.
func NewErrorResponse(id json.RawMessage, code int, message string, data any) *Message {
	var rawData json.RawMessage
	if data != nil {
		if b, err := json.Marshal(data); err == nil {
			rawData = b
		}
	}
	return &Message{
		JSONRPC: JSONRPCVersion,
		ID:      normalizeResponseID(id),
		Error: &RPCError{
			Code:    code,
			Message: message,
			Data:    rawData,
		},
	}
}

// NewPolicyDeniedError constructs a -32003 Policy Denied JSON-RPC error response.
func NewPolicyDeniedError(id json.RawMessage, reason string, data any) *Message {
	if reason == "" {
		reason = "request denied by AegisMCP policy"
	}
	return NewErrorResponse(id, ErrPolicyDenied, reason, data)
}

// NewApprovalTimeoutError constructs a -32004 Approval Timeout JSON-RPC error response.
func NewApprovalTimeoutError(id json.RawMessage, reason string, data any) *Message {
	if reason == "" {
		reason = "approval request timed out (fail-closed)"
	}
	return NewErrorResponse(id, ErrApprovalTimeout, reason, data)
}

// NewToolPoisoningError constructs a -32005 Tool Poisoning Detected JSON-RPC error response.
func NewToolPoisoningError(id json.RawMessage, reason string, data any) *Message {
	if reason == "" {
		reason = "tool poisoning or schema drift detected"
	}
	return NewErrorResponse(id, ErrToolPoisoning, reason, data)
}

// NewRateLimitedError constructs a -32006 Rate Limited JSON-RPC error response.
func NewRateLimitedError(id json.RawMessage, reason string, data any) *Message {
	if reason == "" {
		reason = "tool call rate limit or session budget exceeded"
	}
	return NewErrorResponse(id, ErrRateLimited, reason, data)
}
