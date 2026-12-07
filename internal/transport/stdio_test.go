package transport

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Aksh9203/aegis-mcp/internal/protocol"
)

func buildMockServer(t *testing.T) string {
	t.Helper()
	binName := "mockserver"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	outPath := filepath.Join(t.TempDir(), binName)
	cmd := exec.Command("go", "build", "-o", outPath, "../../test/mockserver")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("failed to build mockserver: %v\n%s", err, string(output))
	}
	return outPath
}

func TestStdioProxyEndToEndTransparentAndLargePayload(t *testing.T) {
	mockBin := buildMockServer(t)

	clientInR, clientInW := io.Pipe()
	clientOutR, clientOutW := io.Pipe()
	var stderrBuf bytes.Buffer

	var (
		mu              sync.Mutex
		correlatedCalls []string
	)

	proxy, err := NewStdioProxy(StdioConfig{
		Command:   mockBin,
		ClientIn:  clientInR,
		ClientOut: clientOutW,
		Stderr:    &stderrBuf,
		Middleware: Hooks{
			Server: func(ctx context.Context, origReq *protocol.Message, msg *protocol.Message) (*protocol.Message, error) {
				if origReq != nil {
					mu.Lock()
					correlatedCalls = append(correlatedCalls, origReq.Method)
					mu.Unlock()
				}
				return msg, nil
			},
		},
	})
	if err != nil {
		t.Fatalf("NewStdioProxy failed: %v", err)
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

	// 1. initialize
	if err := fw.WriteMessage(&protocol.Message{
		JSONRPC: protocol.JSONRPCVersion,
		ID:      json.RawMessage(`1`),
		Method:  protocol.MethodInitialize,
		Params:  json.RawMessage(`{"protocolVersion":"2024-11-05","clientInfo":{"name":"test-client","version":"1.0"}}`),
	}); err != nil {
		t.Fatalf("write initialize: %v", err)
	}
	initResp, err := fr.ReadMessage()
	if err != nil {
		t.Fatalf("read initialize resp: %v", err)
	}
	if initResp.Error != nil || string(initResp.ID) != "1" {
		t.Fatalf("unexpected initialize resp: %+v", initResp)
	}

	// 2. notifications/initialized (no ID, no response expected)
	if err := fw.WriteMessage(&protocol.Message{
		JSONRPC: protocol.JSONRPCVersion,
		Method:  protocol.MethodInitialized,
	}); err != nil {
		t.Fatalf("write initialized notification: %v", err)
	}

	// 3. tools/list
	if err := fw.WriteMessage(&protocol.Message{
		JSONRPC: protocol.JSONRPCVersion,
		ID:      json.RawMessage(`2`),
		Method:  protocol.MethodToolsList,
	}); err != nil {
		t.Fatalf("write tools/list: %v", err)
	}
	listResp, err := fr.ReadMessage()
	if err != nil {
		t.Fatalf("read tools/list resp: %v", err)
	}
	listResult, err := listResp.ParseToolsListResult()
	if err != nil {
		t.Fatalf("ParseToolsListResult: %v", err)
	}
	if len(listResult.Tools) != 4 {
		t.Fatalf("expected 4 mock tools, got %d", len(listResult.Tools))
	}

	// 4. tools/call (query_db)
	if err := fw.WriteMessage(&protocol.Message{
		JSONRPC: protocol.JSONRPCVersion,
		ID:      json.RawMessage(`"call-1"`),
		Method:  protocol.MethodToolsCall,
		Params:  json.RawMessage(`{"name":"query_db","arguments":{"sql":"SELECT id, name FROM users LIMIT 2"}}`),
	}); err != nil {
		t.Fatalf("write tools/call query_db: %v", err)
	}
	callResp, err := fr.ReadMessage()
	if err != nil {
		t.Fatalf("read query_db resp: %v", err)
	}
	if callResp.Error != nil || string(callResp.ID) != `"call-1"` {
		t.Fatalf("unexpected query_db resp: %+v", callResp)
	}
	if !strings.Contains(string(callResp.Result), "alice") {
		t.Fatalf("expected query_db result to contain alice, got %s", string(callResp.Result))
	}

	// 5. tools/call (read_file with >200KB response to confirm zero 64KB truncation end-to-end)
	if err := fw.WriteMessage(&protocol.Message{
		JSONRPC: protocol.JSONRPCVersion,
		ID:      json.RawMessage(`4`),
		Method:  protocol.MethodToolsCall,
		Params:  json.RawMessage(`{"name":"read_file","arguments":{"path":"/big.log","pad_bytes":220000}}`),
	}); err != nil {
		t.Fatalf("write large read_file call: %v", err)
	}
	largeResp, err := fr.ReadMessage()
	if err != nil {
		t.Fatalf("read large read_file resp: %v", err)
	}
	if len(largeResp.Result) <= 200*1024 {
		t.Fatalf("expected >200KB response payload, got %d bytes", len(largeResp.Result))
	}

	// Close client stdin to trigger graceful shutdown.
	_ = clientInW.Close()

	if err := <-runDone; err != nil {
		t.Fatalf("proxy.Run returned error on clean EOF: %v\nstderr:\n%s", err, stderrBuf.String())
	}

	if got := proxy.Pending().Len(); got != 0 {
		t.Fatalf("expected 0 pending calls after completion, got %d", got)
	}

	mu.Lock()
	defer mu.Unlock()
	wantMethods := []string{protocol.MethodInitialize, protocol.MethodToolsList, protocol.MethodToolsCall, protocol.MethodToolsCall}
	if len(correlatedCalls) != len(wantMethods) {
		t.Fatalf("expected %d correlated responses, got %d (%v)", len(wantMethods), len(correlatedCalls), correlatedCalls)
	}
	for i, want := range wantMethods {
		if correlatedCalls[i] != want {
			t.Fatalf("correlated method[%d]: got %q, want %q", i, correlatedCalls[i], want)
		}
	}
}

func TestStdioProxyDenyAndFailClosedBehavior(t *testing.T) {
	mockBin := buildMockServer(t)
	callLogPath := filepath.Join(t.TempDir(), "mock_calls.log")

	clientInR, clientInW := io.Pipe()
	clientOutR, clientOutW := io.Pipe()
	var stderrBuf bytes.Buffer

	env := append(os.Environ(), "AEGIS_MOCK_CALL_LOG="+callLogPath)

	proxy, err := NewStdioProxy(StdioConfig{
		Command:   mockBin,
		Env:       env,
		ClientIn:  clientInR,
		ClientOut: clientOutW,
		Stderr:    &stderrBuf,
		Middleware: Hooks{
			Client: func(ctx context.Context, msg *protocol.Message) (Decision, *protocol.Message, error) {
				if msg.Method == protocol.MethodToolsCall {
					params, err := msg.ParseToolCallParams()
					if err != nil {
						return DecisionDeny, nil, err
					}
					switch params.Name {
					case "delete_record":
						return DecisionDeny, protocol.NewPolicyDeniedError(msg.ID, "delete_record blocked by zero-trust policy", nil), nil
					case "panic_tool":
						panic("simulated policy engine panic")
					case "error_tool":
						return DecisionAllow, nil, errors.New("simulated CEL evaluation failure")
					}
				}
				return DecisionAllow, msg, nil
			},
			Server: func(ctx context.Context, origReq *protocol.Message, msg *protocol.Message) (*protocol.Message, error) {
				if origReq != nil && origReq.Method == protocol.MethodToolsCall {
					if params, err := origReq.ParseToolCallParams(); err == nil && params.Name == "echo_secret" {
						return nil, errors.New("redactor failure must fail closed")
					}
				}
				return msg, nil
			},
		},
	})
	if err != nil {
		t.Fatalf("NewStdioProxy failed: %v", err)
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

	// 1. Explicit DENY -> -32003 and never reaches upstream.
	if err := fw.WriteMessage(&protocol.Message{
		JSONRPC: protocol.JSONRPCVersion,
		ID:      json.RawMessage(`10`),
		Method:  protocol.MethodToolsCall,
		Params:  json.RawMessage(`{"name":"delete_record","arguments":{"table":"users","id":"42"}}`),
	}); err != nil {
		t.Fatalf("write delete_record: %v", err)
	}
	resp, err := fr.ReadMessage()
	if err != nil {
		t.Fatalf("read deny resp: %v", err)
	}
	if resp.Error == nil || resp.Error.Code != protocol.ErrPolicyDenied {
		t.Fatalf("expected ErrPolicyDenied (-32003), got %+v", resp)
	}
	if string(resp.ID) != "10" {
		t.Fatalf("expected ID 10, got %s", string(resp.ID))
	}

	// 2. Panic in OnClientMessage -> recovered, fail-closed -32003, proxy stays healthy.
	if err := fw.WriteMessage(&protocol.Message{
		JSONRPC: protocol.JSONRPCVersion,
		ID:      json.RawMessage(`11`),
		Method:  protocol.MethodToolsCall,
		Params:  json.RawMessage(`{"name":"panic_tool","arguments":{}}`),
	}); err != nil {
		t.Fatalf("write panic_tool: %v", err)
	}
	resp, err = fr.ReadMessage()
	if err != nil {
		t.Fatalf("read panic resp: %v", err)
	}
	if resp.Error == nil || resp.Error.Code != protocol.ErrPolicyDenied {
		t.Fatalf("expected fail-closed ErrPolicyDenied (-32003) on panic, got %+v", resp)
	}

	// 3. Error from OnClientMessage even with DecisionAllow -> fail-closed -32003.
	if err := fw.WriteMessage(&protocol.Message{
		JSONRPC: protocol.JSONRPCVersion,
		ID:      json.RawMessage(`12`),
		Method:  protocol.MethodToolsCall,
		Params:  json.RawMessage(`{"name":"error_tool","arguments":{}}`),
	}); err != nil {
		t.Fatalf("write error_tool: %v", err)
	}
	resp, err = fr.ReadMessage()
	if err != nil {
		t.Fatalf("read error_tool resp: %v", err)
	}
	if resp.Error == nil || resp.Error.Code != protocol.ErrPolicyDenied {
		t.Fatalf("expected fail-closed ErrPolicyDenied (-32003) on middleware error, got %+v", resp)
	}

	// 4. Malformed JSON from client -> -32700 parse error, never forwarded.
	if _, err := io.WriteString(clientInW, "{broken json\n"); err != nil {
		t.Fatalf("write malformed json: %v", err)
	}
	resp, err = fr.ReadMessage()
	if err != nil {
		t.Fatalf("read parse error resp: %v", err)
	}
	if resp.Error == nil || resp.Error.Code != protocol.ErrParse {
		t.Fatalf("expected ErrParse (-32700), got %+v", resp)
	}

	// 5. Response middleware failure on echo_secret -> fail-closed -32003 (no secret leaked).
	if err := fw.WriteMessage(&protocol.Message{
		JSONRPC: protocol.JSONRPCVersion,
		ID:      json.RawMessage(`13`),
		Method:  protocol.MethodToolsCall,
		Params:  json.RawMessage(`{"name":"echo_secret","arguments":{"label":"prod"}}`),
	}); err != nil {
		t.Fatalf("write echo_secret: %v", err)
	}
	resp, err = fr.ReadMessage()
	if err != nil {
		t.Fatalf("read echo_secret fail-closed resp: %v", err)
	}
	if resp.Error == nil || resp.Error.Code != protocol.ErrPolicyDenied {
		t.Fatalf("expected fail-closed ErrPolicyDenied (-32003) on response error, got %+v", resp)
	}
	if strings.Contains(string(resp.Result), "AKIA") {
		t.Fatalf("secret leaked despite OnServerMessage error!")
	}

	// 6. Allowed call still succeeds right after errors/denies.
	if err := fw.WriteMessage(&protocol.Message{
		JSONRPC: protocol.JSONRPCVersion,
		ID:      json.RawMessage(`14`),
		Method:  protocol.MethodToolsCall,
		Params:  json.RawMessage(`{"name":"query_db","arguments":{"sql":"SELECT 1"}}`),
	}); err != nil {
		t.Fatalf("write allowed query_db: %v", err)
	}
	resp, err = fr.ReadMessage()
	if err != nil {
		t.Fatalf("read allowed query_db resp: %v", err)
	}
	if resp.Error != nil {
		t.Fatalf("expected allowed query_db to succeed, got error: %+v", resp.Error)
	}

	_ = clientInW.Close()
	if err := <-runDone; err != nil {
		t.Fatalf("proxy.Run failed: %v", err)
	}

	// Verify upstream mockserver ONLY received echo_secret and query_db — NEVER delete_record, panic_tool, or error_tool.
	logBytes, err := os.ReadFile(callLogPath)
	if err != nil {
		t.Fatalf("read mock call log: %v", err)
	}
	calls := strings.Fields(string(logBytes))
	for _, c := range calls {
		if c == "delete_record" || c == "panic_tool" || c == "error_tool" {
			t.Fatalf("blocked tool %q was forwarded to upstream mockserver! log=%v", c, calls)
		}
	}
	if len(calls) != 2 || calls[0] != "echo_secret" || calls[1] != "query_db" {
		t.Fatalf("unexpected upstream calls: got %v, want [echo_secret query_db]", calls)
	}
}

func TestStdioProxyGracefulShutdownOnCancel(t *testing.T) {
	mockBin := buildMockServer(t)

	clientInR, clientInW := io.Pipe()
	defer clientInW.Close()
	clientOutR, clientOutW := io.Pipe()
	defer clientOutR.Close()
	var stderrBuf bytes.Buffer

	proxy, err := NewStdioProxy(StdioConfig{
		Command:         mockBin,
		ClientIn:        clientInR,
		ClientOut:       clientOutW,
		Stderr:          &stderrBuf,
		ShutdownTimeout: 3 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewStdioProxy failed: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan error, 1)
	go func() {
		err := proxy.Run(ctx)
		_ = clientOutW.Close()
		runDone <- err
	}()

	fw := protocol.NewFrameWriter(clientInW, protocol.DefaultMaxFrameSize)
	fr := protocol.NewFrameReader(clientOutR, protocol.DefaultMaxFrameSize)

	if err := fw.WriteMessage(&protocol.Message{
		JSONRPC: protocol.JSONRPCVersion,
		ID:      json.RawMessage(`1`),
		Method:  protocol.MethodPing,
	}); err != nil {
		t.Fatalf("write ping: %v", err)
	}
	if _, err := fr.ReadMessage(); err != nil {
		t.Fatalf("read ping: %v", err)
	}

	// Cancel context while client stdin is still open (simulating SIGINT/SIGTERM).
	cancel()

	select {
	case err := <-runDone:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("proxy.Run did not shut down promptly on context cancel")
	}
}
