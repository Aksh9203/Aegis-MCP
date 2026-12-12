package redactor

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/Aksh9203/aegis-mcp/internal/protocol"
	"github.com/Aksh9203/aegis-mcp/internal/transport"
)

// MiddlewareOptions configures the response-side Redactor transport.Middleware.
type MiddlewareOptions struct {
	Logger                 *slog.Logger
	OnRedaction            func(toolName string, summary RedactionSummary)
	OnRedactionWithContext func(ctx context.Context, toolName string, summary RedactionSummary)
}

// Middleware intercepts upstream MCP tools/call responses and redacts secrets
// and PII before any response bytes are delivered to the LLM client.
type Middleware struct {
	redactor        *Redactor
	logger          *slog.Logger
	onRedaction     func(toolName string, summary RedactionSummary)
	onRedactionCtx  func(ctx context.Context, toolName string, summary RedactionSummary)
}

// NewMiddleware creates a response-redaction transport.Middleware.
func NewMiddleware(r *Redactor, opts MiddlewareOptions) (*Middleware, error) {
	if r == nil {
		var err error
		r, err = New(Config{})
		if err != nil {
			return nil, err
		}
	}
	return &Middleware{
		redactor:       r,
		logger:         opts.Logger,
		onRedaction:    opts.OnRedaction,
		onRedactionCtx: opts.OnRedactionWithContext,
	}, nil
}

// OnClientMessage passes client requests through unchanged.
func (m *Middleware) OnClientMessage(_ context.Context, msg *protocol.Message) (transport.Decision, *protocol.Message, error) {
	return transport.DecisionAllow, msg, nil
}

// OnServerMessage redacts all string fields inside MCP tools/call responses
// (including result.content[].text). If redaction fails on malformed JSON, it
// fails closed and prevents unredacted upstream bytes from reaching the client.
func (m *Middleware) OnServerMessage(ctx context.Context, origReq *protocol.Message, msg *protocol.Message) (*protocol.Message, error) {
	if msg == nil || !msg.IsResponse() || msg.Error != nil {
		return msg, nil
	}
	if origReq == nil || origReq.Method != protocol.MethodToolsCall {
		return msg, nil
	}

	redactedResult, summary, err := m.redactor.RedactJSON(msg.Result)
	if err != nil {
		return nil, fmt.Errorf("redactor: failed to redact upstream tools/call response (fail-closed): %w", err)
	}

	if summary.TotalRedactions == 0 {
		return msg, nil
	}

	toolName := ""
	if params, err := origReq.ParseToolCallParams(); err == nil {
		toolName = params.Name
	}

	if m.logger != nil {
		m.logger.Warn("redacted sensitive data from upstream tool response",
			"tool", toolName,
			"total_redactions", summary.TotalRedactions,
			"counts", summary.Counts,
		)
	}
	if m.onRedaction != nil {
		m.onRedaction(toolName, summary)
	}
	if m.onRedactionCtx != nil {
		m.onRedactionCtx(ctx, toolName, summary)
	}

	out := msg.Clone()
	out.Result = redactedResult
	return out, nil
}
