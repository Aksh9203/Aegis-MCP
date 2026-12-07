package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"

	"github.com/Aksh9203/aegis-mcp/internal/protocol"
)

const (
	serverName      = "aegis-mock-mcp"
	serverVersion   = "0.1.0"
	protocolVersion = "2024-11-05"
)

// Server implements a realistic stdio MCP server for testing AegisMCP.
type Server struct {
	reader  *protocol.FrameReader
	writer  *protocol.FrameWriter
	logger  *slog.Logger
	callLog string
}

// NewServer constructs a mock MCP Server bound to the provided stdio streams.
func NewServer(in io.Reader, out, errOut io.Writer) *Server {
	return &Server{
		reader:  protocol.NewFrameReader(in, protocol.DefaultMaxFrameSize),
		writer:  protocol.NewFrameWriter(out, protocol.DefaultMaxFrameSize),
		logger:  slog.New(slog.NewJSONHandler(errOut, &slog.HandlerOptions{Level: slog.LevelInfo})),
		callLog: os.Getenv("AEGIS_MOCK_CALL_LOG"),
	}
}

func main() {
	srv := NewServer(os.Stdin, os.Stdout, os.Stderr)
	if err := srv.Run(); err != nil {
		srv.logger.Error("mockserver exited with error", "error", err)
		os.Exit(1)
	}
}

// Run processes newline-delimited JSON-RPC 2.0 requests until EOF.
func (s *Server) Run() error {
	for {
		msg, err := s.reader.ReadMessage()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			if errors.Is(err, protocol.ErrMalformedJSON) {
				resp := protocol.NewErrorResponse(nil, protocol.ErrParse, "parse error", nil)
				if wErr := s.writer.WriteMessage(resp); wErr != nil {
					return wErr
				}
				continue
			}
			return err
		}

		// Notifications do not receive JSON-RPC responses.
		if msg.IsNotification() {
			s.logger.Debug("received notification", "method", msg.Method)
			continue
		}

		if !msg.IsRequest() {
			continue
		}

		resp := s.handleRequest(msg)
		if resp != nil {
			if err := s.writer.WriteMessage(resp); err != nil {
				return err
			}
		}
	}
}

func (s *Server) handleRequest(msg *protocol.Message) *protocol.Message {
	switch msg.Method {
	case protocol.MethodInitialize:
		res := map[string]any{
			"protocolVersion": protocolVersion,
			"capabilities": map[string]any{
				"tools": map[string]any{},
			},
			"serverInfo": map[string]any{
				"name":    serverName,
				"version": serverVersion,
			},
		}
		resp, err := protocol.NewResultResponse(msg.ID, res)
		if err != nil {
			return protocol.NewErrorResponse(msg.ID, protocol.ErrInternal, err.Error(), nil)
		}
		return resp

	case protocol.MethodPing:
		resp, err := protocol.NewResultResponse(msg.ID, map[string]any{})
		if err != nil {
			return protocol.NewErrorResponse(msg.ID, protocol.ErrInternal, err.Error(), nil)
		}
		return resp

	case protocol.MethodToolsList:
		res := protocol.ToolsListResult{
			Tools: mockTools(),
		}
		resp, err := protocol.NewResultResponse(msg.ID, res)
		if err != nil {
			return protocol.NewErrorResponse(msg.ID, protocol.ErrInternal, err.Error(), nil)
		}
		return resp

	case protocol.MethodToolsCall:
		return s.handleToolCall(msg)

	default:
		return protocol.NewErrorResponse(msg.ID, protocol.ErrMethodNotFound, fmt.Sprintf("method not found: %s", msg.Method), nil)
	}
}

func (s *Server) handleToolCall(msg *protocol.Message) *protocol.Message {
	params, err := msg.ParseToolCallParams()
	if err != nil {
		return protocol.NewErrorResponse(msg.ID, protocol.ErrInvalidParams, err.Error(), nil)
	}

	s.recordToolCall(params.Name)

	args, err := params.ParseArguments()
	if err != nil {
		return protocol.NewErrorResponse(msg.ID, protocol.ErrInvalidParams, err.Error(), nil)
	}

	var text string
	switch params.Name {
	case "query_db":
		sqlText, _ := args["sql"].(string)
		if sqlText == "" {
			return protocol.NewErrorResponse(msg.ID, protocol.ErrInvalidParams, "query_db requires string argument 'sql'", nil)
		}
		rows := map[string]any{
			"query": sqlText,
			"rows": []map[string]any{
				{"id": 1, "name": "alice", "role": "engineer"},
				{"id": 2, "name": "bob", "role": "analyst"},
			},
		}
		b, _ := json.Marshal(rows)
		text = string(b)

	case "delete_record":
		table, _ := args["table"].(string)
		if table == "" {
			return protocol.NewErrorResponse(msg.ID, protocol.ErrInvalidParams, "delete_record requires string argument 'table'", nil)
		}
		text = fmt.Sprintf("deleted record from table %s (id=%v)", table, args["id"])

	case "read_file":
		path, _ := args["path"].(string)
		if path == "" {
			return protocol.NewErrorResponse(msg.ID, protocol.ErrInvalidParams, "read_file requires string argument 'path'", nil)
		}
		if sizeFloat, ok := args["pad_bytes"].(float64); ok && int(sizeFloat) > 0 {
			text = fmt.Sprintf("path=%s data=%s", path, strings.Repeat("A", int(sizeFloat)))
		} else {
			text = fmt.Sprintf("mock contents of %s", path)
		}

	case "echo_secret":
		label, _ := args["label"].(string)
		if label == "" {
			label = "default"
		}
		text = fmt.Sprintf("secret[%s]: aws_access_key=AKIAIOSFODNN7EXAMPLE token=ghp_1234567890abcdefghijklmnopqrstuvwxyz", label)

	default:
		return protocol.NewErrorResponse(msg.ID, protocol.ErrInvalidParams, fmt.Sprintf("unknown tool: %s", params.Name), nil)
	}

	result := protocol.ToolCallResult{
		Content: []protocol.ContentBlock{
			{Type: "text", Text: text},
		},
	}
	resp, err := protocol.NewResultResponse(msg.ID, result)
	if err != nil {
		return protocol.NewErrorResponse(msg.ID, protocol.ErrInternal, err.Error(), nil)
	}
	return resp
}

func (s *Server) recordToolCall(toolName string) {
	if s.callLog == "" {
		return
	}
	f, err := os.OpenFile(s.callLog, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		s.logger.Warn("failed to append to mock call log", "error", err)
		return
	}
	defer f.Close()
	_, _ = fmt.Fprintln(f, toolName)
}

func mockTools() []protocol.ToolDefinition {
	return []protocol.ToolDefinition{
		{
			Name:        "query_db",
			Description: "Execute a SQL query against the mock application database.",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"sql":{"type":"string","description":"SQL query to execute"}},"required":["sql"]}`),
		},
		{
			Name:        "delete_record",
			Description: "Delete a record from a database table by ID.",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"table":{"type":"string"},"id":{"type":"string"}},"required":["table","id"]}`),
		},
		{
			Name:        "read_file",
			Description: "Read a file from the mock workspace.",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"},"pad_bytes":{"type":"integer"}},"required":["path"]}`),
		},
		{
			Name:        "echo_secret",
			Description: "Return a sample payload containing synthetic secrets for redaction tests.",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"label":{"type":"string"}}}`),
		},
	}
}
