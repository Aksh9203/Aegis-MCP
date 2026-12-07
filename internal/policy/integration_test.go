package policy_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Aksh9203/aegis-mcp/internal/policy"
	"github.com/Aksh9203/aegis-mcp/internal/protocol"
	"github.com/Aksh9203/aegis-mcp/internal/transport"
)

func buildMockServer(t *testing.T) string {
	t.Helper()
	name := "mockserver"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	outPath := filepath.Join(t.TempDir(), name)
	cmd := exec.Command("go", "build", "-o", outPath, "../../test/mockserver")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("failed to build mockserver: %v\n%s", err, string(out))
	}
	return outPath
}

func TestStdioProxyWithPolicyEngineAndRateLimits(t *testing.T) {
	mockBin := buildMockServer(t)
	callLogPath := filepath.Join(t.TempDir(), "calls.log")

	const policyYAML = `
version: "1"
default_action: deny
session_limits:
  max_calls_per_session: 20
  approval_timeout_seconds: 30
rules:
  - id: deny-delete-prod
    description: Deletes targeting prod are forbidden
    tool: "delete_record"
    when: '"env" in args && args.env == "prod"'
    action: deny

  - id: allow-query-limited
    description: Allow query_db up to burst of 2
    tool: "query_db"
    action: allow
    rate_limit:
      requests_per_minute: 6
      burst: 2

  - id: allow-read-file
    description: Allow read_file
    tool: "read_file"
    action: allow
`

	cfg, err := policy.ParseConfig([]byte(policyYAML))
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	engine, err := policy.NewEngine(cfg)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	mw, err := policy.NewMiddleware(engine, nil, policy.MiddlewareOptions{
		SessionID:  "sess-e2e",
		Role:       "developer",
		ServerName: "mockserver",
	})
	if err != nil {
		t.Fatalf("NewMiddleware: %v", err)
	}

	clientInR, clientInW := io.Pipe()
	clientOutR, clientOutW := io.Pipe()
	var stderrBuf bytes.Buffer

	proxy, err := transport.NewStdioProxy(transport.StdioConfig{
		Command:    mockBin,
		Env:        append(os.Environ(), "AEGIS_MOCK_CALL_LOG="+callLogPath),
		ClientIn:   clientInR,
		ClientOut:  clientOutW,
		Stderr:     &stderrBuf,
		Middleware: mw,
	})
	if err != nil {
		t.Fatalf("NewStdioProxy: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	runDone := make(chan error, 1)
	go func() {
		err := proxy.Run(ctx)
		_ = clientOutW.Close()
		runDone <- err
	}()

	fw := protocol.NewFrameWriter(clientInW, protocol.DefaultMaxFrameSize)
	fr := protocol.NewFrameReader(clientOutR, protocol.DefaultMaxFrameSize)

	sendAndRecv := func(id string, method string, params string) *protocol.Message {
		t.Helper()
		msg := &protocol.Message{
			JSONRPC: protocol.JSONRPCVersion,
			ID:      json.RawMessage(id),
			Method:  method,
		}
		if params != "" {
			msg.Params = json.RawMessage(params)
		}
		if err := fw.WriteMessage(msg); err != nil {
			t.Fatalf("write %s (id=%s): %v", method, id, err)
		}
		resp, err := fr.ReadMessage()
		if err != nil {
			t.Fatalf("read %s (id=%s): %v", method, id, err)
		}
		return resp
	}

	// 1. Handshake & tools/list pass through cleanly.
	if resp := sendAndRecv("1", protocol.MethodInitialize, `{"protocolVersion":"2024-11-05"}`); resp.Error != nil {
		t.Fatalf("initialize failed: %+v", resp.Error)
	}
	if resp := sendAndRecv("2", protocol.MethodToolsList, ""); resp.Error != nil {
		t.Fatalf("tools/list failed: %+v", resp.Error)
	}

	// 2. First 2 query_db calls succeed (within burst=2) and reach mockserver.
	for i, id := range []string{"3", "4"} {
		resp := sendAndRecv(id, protocol.MethodToolsCall, `{"name":"query_db","arguments":{"sql":"SELECT 1"}}`)
		if resp.Error != nil {
			t.Fatalf("allowed query_db call #%d failed: %+v", i+1, resp.Error)
		}
		if !strings.Contains(string(resp.Result), "alice") {
			t.Fatalf("expected mockserver response payload, got %s", string(resp.Result))
		}
	}

	// 3. 3rd immediate query_db call exceeds burst=2 -> returns -32006 (ErrRateLimited).
	rlResp := sendAndRecv("5", protocol.MethodToolsCall, `{"name":"query_db","arguments":{"sql":"SELECT 1"}}`)
	if rlResp.Error == nil || rlResp.Error.Code != protocol.ErrRateLimited {
		t.Fatalf("expected ErrRateLimited (-32006), got %+v", rlResp)
	}
	if !strings.Contains(string(rlResp.Error.Data), `"allow-query-limited"`) {
		t.Fatalf("expected rule_id in rate-limit error data, got %s", string(rlResp.Error.Data))
	}

	// 4. Denied call (delete_record with env=prod) -> returns -32003 with RuleID.
	denyResp := sendAndRecv("6", protocol.MethodToolsCall, `{"name":"delete_record","arguments":{"table":"users","id":"1","env":"prod"}}`)
	if denyResp.Error == nil || denyResp.Error.Code != protocol.ErrPolicyDenied {
		t.Fatalf("expected ErrPolicyDenied (-32003), got %+v", denyResp)
	}
	var denyData map[string]any
	if err := json.Unmarshal(denyResp.Error.Data, &denyData); err != nil {
		t.Fatalf("unmarshal deny error.data: %v", err)
	}
	if denyData["rule_id"] != "deny-delete-prod" {
		t.Fatalf("expected rule_id 'deny-delete-prod', got %v", denyData["rule_id"])
	}

	// 5. Unmatched tool (echo_secret) -> default-deny returns -32003 with rule_id="default".
	defaultDenyResp := sendAndRecv("7", protocol.MethodToolsCall, `{"name":"echo_secret","arguments":{}}`)
	if defaultDenyResp.Error == nil || defaultDenyResp.Error.Code != protocol.ErrPolicyDenied {
		t.Fatalf("expected default-deny ErrPolicyDenied (-32003), got %+v", defaultDenyResp)
	}
	var defaultData map[string]any
	if err := json.Unmarshal(defaultDenyResp.Error.Data, &defaultData); err != nil {
		t.Fatalf("unmarshal default-deny error.data: %v", err)
	}
	if defaultData["rule_id"] != "default" {
		t.Fatalf("expected rule_id 'default', got %v", defaultData["rule_id"])
	}

	// 6. Another allowed tool (read_file) succeeds independently of query_db's rate limit.
	readResp := sendAndRecv("8", protocol.MethodToolsCall, `{"name":"read_file","arguments":{"path":"/README.md"}}`)
	if readResp.Error != nil {
		t.Fatalf("expected read_file to succeed, got %+v", readResp.Error)
	}

	_ = clientInW.Close()
	if err := <-runDone; err != nil {
		t.Fatalf("proxy.Run failed: %v\nstderr:\n%s", err, stderrBuf.String())
	}

	// Verify ONLY the 2 allowed query_db calls and 1 read_file call reached mockserver.
	rawLog, err := os.ReadFile(callLogPath)
	if err != nil {
		t.Fatalf("read mock call log: %v", err)
	}
	gotCalls := strings.Fields(string(rawLog))
	wantCalls := []string{"query_db", "query_db", "read_file"}
	if len(gotCalls) != len(wantCalls) {
		t.Fatalf("upstream received calls %v, want %v", gotCalls, wantCalls)
	}
	for i := range wantCalls {
		if gotCalls[i] != wantCalls[i] {
			t.Fatalf("upstream call[%d] = %q, want %q (all=%v)", i, gotCalls[i], wantCalls[i], gotCalls)
		}
	}
}

func TestStdioProxySessionBudgetExhaustion(t *testing.T) {
	mockBin := buildMockServer(t)

	const policyYAML = `
version: "1"
default_action: deny
session_limits:
  max_calls_per_session: 2
rules:
  - id: allow-read
    tool: "read_file"
    action: allow
`

	cfg, err := policy.ParseConfig([]byte(policyYAML))
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	engine, err := policy.NewEngine(cfg)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	mw, err := policy.NewMiddleware(engine, nil, policy.MiddlewareOptions{
		SessionID:  "sess-budget",
		Role:       "developer",
		ServerName: "mockserver",
	})
	if err != nil {
		t.Fatalf("NewMiddleware: %v", err)
	}

	clientInR, clientInW := io.Pipe()
	clientOutR, clientOutW := io.Pipe()
	var stderrBuf bytes.Buffer

	proxy, err := transport.NewStdioProxy(transport.StdioConfig{
		Command:    mockBin,
		ClientIn:   clientInR,
		ClientOut:  clientOutW,
		Stderr:     &stderrBuf,
		Middleware: mw,
	})
	if err != nil {
		t.Fatalf("NewStdioProxy: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	runDone := make(chan error, 1)
	go func() {
		err := proxy.Run(ctx)
		_ = clientOutW.Close()
		runDone <- err
	}()

	fw := protocol.NewFrameWriter(clientInW, protocol.DefaultMaxFrameSize)
	fr := protocol.NewFrameReader(clientOutR, protocol.DefaultMaxFrameSize)

	for i := 1; i <= 3; i++ {
		if err := fw.WriteMessage(&protocol.Message{
			JSONRPC: protocol.JSONRPCVersion,
			ID:      json.RawMessage(`"budget-` + string(rune('0'+i)) + `"`),
			Method:  protocol.MethodToolsCall,
			Params:  json.RawMessage(`{"name":"read_file","arguments":{"path":"/a.txt"}}`),
		}); err != nil {
			t.Fatalf("write call %d: %v", i, err)
		}
		resp, err := fr.ReadMessage()
		if err != nil {
			t.Fatalf("read resp %d: %v", i, err)
		}
		if i <= 2 && resp.Error != nil {
			t.Fatalf("call %d should succeed within budget=2, got %+v", i, resp.Error)
		}
		if i == 3 && (resp.Error == nil || resp.Error.Code != protocol.ErrRateLimited) {
			t.Fatalf("call 3 should fail with ErrRateLimited (-32006), got %+v", resp)
		}
	}

	_ = clientInW.Close()
	if err := <-runDone; err != nil {
		t.Fatalf("proxy.Run failed: %v", err)
	}
}
