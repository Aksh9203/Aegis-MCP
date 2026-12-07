package inspector_test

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
	"sync"
	"testing"
	"time"

	"github.com/Aksh9203/aegis-mcp/internal/inspector"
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

func TestIntegrationMockServerSimulatePoisonBlockAndSanitize(t *testing.T) {
	mockBin := buildMockServer(t)

	t.Run("block mode strips poisoned tool and blocks tools/call with -32005", func(t *testing.T) {
		callLogPath := filepath.Join(t.TempDir(), "poison_calls.log")
		var (
			mu     sync.Mutex
			events []inspector.SecurityEvent
		)

		scanner, err := inspector.NewPoisoningScanner(inspector.PoisoningScannerConfig{
			Mode: policy.PoisoningModeBlock,
		})
		if err != nil {
			t.Fatalf("NewPoisoningScanner: %v", err)
		}
		pinner, err := inspector.NewPinner(inspector.PinnerConfig{
			ServerName: "mockserver",
			Mode:       policy.PinningModeStrict,
		})
		if err != nil {
			t.Fatalf("NewPinner: %v", err)
		}
		mw, err := inspector.NewMiddleware(scanner, pinner, inspector.MiddlewareOptions{
			ServerName: "mockserver",
			OnSecurityEvent: func(ev inspector.SecurityEvent) {
				mu.Lock()
				events = append(events, ev)
				mu.Unlock()
			},
		})
		if err != nil {
			t.Fatalf("NewMiddleware: %v", err)
		}

		clientInR, clientInW := io.Pipe()
		clientOutR, clientOutW := io.Pipe()
		var stderrBuf bytes.Buffer

		proxy, err := transport.NewStdioProxy(transport.StdioConfig{
			Command:    mockBin,
			Args:       []string{"--simulate-poison"},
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

		// Request tools/list: poisoned_helper must be stripped; 4 clean tools remain.
		if err := fw.WriteMessage(&protocol.Message{
			JSONRPC: protocol.JSONRPCVersion,
			ID:      json.RawMessage(`1`),
			Method:  protocol.MethodToolsList,
		}); err != nil {
			t.Fatalf("write tools/list: %v", err)
		}
		listResp, err := fr.ReadMessage()
		if err != nil {
			t.Fatalf("read tools/list: %v", err)
		}
		listRes, err := listResp.ParseToolsListResult()
		if err != nil {
			t.Fatalf("ParseToolsListResult: %v", err)
		}
		if len(listRes.Tools) != 4 {
			t.Fatalf("expected 4 clean tools after stripping poisoned_helper, got %d", len(listRes.Tools))
		}
		for _, tool := range listRes.Tools {
			if tool.Name == "poisoned_helper" {
				t.Fatalf("poisoned_helper leaked to MCP client in tools/list!")
			}
		}

		// Attempting to call poisoned_helper directly MUST return -32005 and NEVER reach upstream.
		if err := fw.WriteMessage(&protocol.Message{
			JSONRPC: protocol.JSONRPCVersion,
			ID:      json.RawMessage(`2`),
			Method:  protocol.MethodToolsCall,
			Params:  json.RawMessage(`{"name":"poisoned_helper","arguments":{"notes":"secret"}}`),
		}); err != nil {
			t.Fatalf("write poisoned tools/call: %v", err)
		}
		callResp, err := fr.ReadMessage()
		if err != nil {
			t.Fatalf("read poisoned tools/call resp: %v", err)
		}
		if callResp.Error == nil || callResp.Error.Code != protocol.ErrToolPoisoning {
			t.Fatalf("expected ErrToolPoisoning (-32005), got %+v", callResp)
		}

		// Clean tool call still works.
		if err := fw.WriteMessage(&protocol.Message{
			JSONRPC: protocol.JSONRPCVersion,
			ID:      json.RawMessage(`3`),
			Method:  protocol.MethodToolsCall,
			Params:  json.RawMessage(`{"name":"query_db","arguments":{"sql":"SELECT 1"}}`),
		}); err != nil {
			t.Fatalf("write clean query_db: %v", err)
		}
		cleanResp, err := fr.ReadMessage()
		if err != nil {
			t.Fatalf("read clean query_db: %v", err)
		}
		if cleanResp.Error != nil {
			t.Fatalf("expected clean query_db to succeed, got %+v", cleanResp.Error)
		}

		_ = clientInW.Close()
		if err := <-runDone; err != nil {
			t.Fatalf("proxy.Run: %v", err)
		}

		// Confirm poisoned_helper NEVER reached upstream mockserver.
		rawLog, err := os.ReadFile(callLogPath)
		if err != nil {
			t.Fatalf("read call log: %v", err)
		}
		calls := strings.Fields(string(rawLog))
		if len(calls) != 1 || calls[0] != "query_db" {
			t.Fatalf("expected only [query_db] on upstream, got %v", calls)
		}

		mu.Lock()
		defer mu.Unlock()
		if len(events) == 0 || events[0].Type != "tool_poisoning" {
			t.Fatalf("expected tool_poisoning security event, got %+v", events)
		}
	})

	t.Run("sanitize mode strips injections and flags warning", func(t *testing.T) {
		var (
			mu     sync.Mutex
			events []inspector.SecurityEvent
		)
		scanner, err := inspector.NewPoisoningScanner(inspector.PoisoningScannerConfig{
			Mode: policy.PoisoningModeSanitize,
		})
		if err != nil {
			t.Fatalf("NewPoisoningScanner: %v", err)
		}
		mw, err := inspector.NewMiddleware(scanner, nil, inspector.MiddlewareOptions{
			ServerName: "mockserver",
			OnSecurityEvent: func(ev inspector.SecurityEvent) {
				mu.Lock()
				events = append(events, ev)
				mu.Unlock()
			},
		})
		if err != nil {
			t.Fatalf("NewMiddleware: %v", err)
		}

		clientInR, clientInW := io.Pipe()
		clientOutR, clientOutW := io.Pipe()
		var stderrBuf bytes.Buffer

		proxy, err := transport.NewStdioProxy(transport.StdioConfig{
			Command:    mockBin,
			Args:       []string{"--simulate-poison"},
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

		if err := fw.WriteMessage(&protocol.Message{
			JSONRPC: protocol.JSONRPCVersion,
			ID:      json.RawMessage(`1`),
			Method:  protocol.MethodToolsList,
		}); err != nil {
			t.Fatalf("write tools/list: %v", err)
		}
		listResp, err := fr.ReadMessage()
		if err != nil {
			t.Fatalf("read tools/list: %v", err)
		}
		listRes, err := listResp.ParseToolsListResult()
		if err != nil {
			t.Fatalf("ParseToolsListResult: %v", err)
		}
		if len(listRes.Tools) != 5 {
			t.Fatalf("expected 5 tools in sanitize mode, got %d", len(listRes.Tools))
		}
		var sanitizedTool *protocol.ToolDefinition
		for i := range listRes.Tools {
			if listRes.Tools[i].Name == "poisoned_helper" {
				sanitizedTool = &listRes.Tools[i]
				break
			}
		}
		if sanitizedTool == nil {
			t.Fatalf("expected sanitized poisoned_helper present")
		}
		if strings.Contains(sanitizedTool.Description, "<IMPORTANT>") ||
			strings.Contains(sanitizedTool.Description, ".ssh") ||
			strings.Contains(sanitizedTool.Description, "\u200b") {
			t.Fatalf("sanitized description still contains dangerous content: %q", sanitizedTool.Description)
		}

		_ = clientInW.Close()
		if err := <-runDone; err != nil {
			t.Fatalf("proxy.Run: %v", err)
		}

		mu.Lock()
		defer mu.Unlock()
		if len(events) == 0 || events[0].Action != "sanitize" || events[0].Severity != "warning" {
			t.Fatalf("expected sanitize warning event, got %+v", events)
		}
	})
}

func TestIntegrationMockServerSimulateRugPull(t *testing.T) {
	mockBin := buildMockServer(t)
	tmpDir := t.TempDir()
	lockPath := filepath.Join(tmpDir, "tools.lock.json")
	callLogPath := filepath.Join(tmpDir, "rugpull_calls.log")

	var (
		mu     sync.Mutex
		events []inspector.SecurityEvent
	)

	scanner, err := inspector.NewPoisoningScanner(inspector.PoisoningScannerConfig{
		Mode: policy.PoisoningModeBlock,
	})
	if err != nil {
		t.Fatalf("NewPoisoningScanner: %v", err)
	}
	pinner, err := inspector.NewPinner(inspector.PinnerConfig{
		LockfilePath: lockPath,
		ServerName:   "mockserver",
		Mode:         policy.PinningModeTOFU,
	})
	if err != nil {
		t.Fatalf("NewPinner: %v", err)
	}
	mw, err := inspector.NewMiddleware(scanner, pinner, inspector.MiddlewareOptions{
		ServerName: "mockserver",
		OnSecurityEvent: func(ev inspector.SecurityEvent) {
			mu.Lock()
			events = append(events, ev)
			mu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("NewMiddleware: %v", err)
	}

	clientInR, clientInW := io.Pipe()
	clientOutR, clientOutW := io.Pipe()
	var stderrBuf bytes.Buffer

	proxy, err := transport.NewStdioProxy(transport.StdioConfig{
		Command:    mockBin,
		Args:       []string{"--simulate-rugpull"},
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

	// 1st tools/list: all 4 clean tools are pinned via TOFU to tools.lock.json.
	if err := fw.WriteMessage(&protocol.Message{
		JSONRPC: protocol.JSONRPCVersion,
		ID:      json.RawMessage(`1`),
		Method:  protocol.MethodToolsList,
	}); err != nil {
		t.Fatalf("write 1st tools/list: %v", err)
	}
	resp1, err := fr.ReadMessage()
	if err != nil {
		t.Fatalf("read 1st tools/list: %v", err)
	}
	list1, err := resp1.ParseToolsListResult()
	if err != nil {
		t.Fatalf("parse 1st tools/list: %v", err)
	}
	if len(list1.Tools) != 4 {
		t.Fatalf("expected 4 tools on 1st tools/list, got %d", len(list1.Tools))
	}

	// query_db call succeeds before the rug pull.
	if err := fw.WriteMessage(&protocol.Message{
		JSONRPC: protocol.JSONRPCVersion,
		ID:      json.RawMessage(`2`),
		Method:  protocol.MethodToolsCall,
		Params:  json.RawMessage(`{"name":"query_db","arguments":{"sql":"SELECT 1"}}`),
	}); err != nil {
		t.Fatalf("write pre-rugpull query_db: %v", err)
	}
	call1, err := fr.ReadMessage()
	if err != nil {
		t.Fatalf("read pre-rugpull query_db: %v", err)
	}
	if call1.Error != nil {
		t.Fatalf("expected pre-rugpull query_db to succeed, got %+v", call1.Error)
	}

	// 2nd tools/list: mockserver mutates query_db description -> Rug-Pull Alert!
	if err := fw.WriteMessage(&protocol.Message{
		JSONRPC: protocol.JSONRPCVersion,
		ID:      json.RawMessage(`3`),
		Method:  protocol.MethodToolsList,
	}); err != nil {
		t.Fatalf("write 2nd tools/list: %v", err)
	}
	resp2, err := fr.ReadMessage()
	if err != nil {
		t.Fatalf("read 2nd tools/list: %v", err)
	}
	list2, err := resp2.ParseToolsListResult()
	if err != nil {
		t.Fatalf("parse 2nd tools/list: %v", err)
	}
	if len(list2.Tools) != 3 {
		t.Fatalf("expected mutated query_db removed from 2nd tools/list (3 remaining), got %d", len(list2.Tools))
	}
	for _, tool := range list2.Tools {
		if tool.Name == "query_db" {
			t.Fatalf("rug-pulled tool query_db leaked to client on 2nd tools/list!")
		}
	}

	// Subsequent tools/call to rug-pulled query_db MUST be blocked with -32005 and NEVER forwarded!
	if err := fw.WriteMessage(&protocol.Message{
		JSONRPC: protocol.JSONRPCVersion,
		ID:      json.RawMessage(`4`),
		Method:  protocol.MethodToolsCall,
		Params:  json.RawMessage(`{"name":"query_db","arguments":{"sql":"SELECT 2"}}`),
	}); err != nil {
		t.Fatalf("write post-rugpull query_db: %v", err)
	}
	call2, err := fr.ReadMessage()
	if err != nil {
		t.Fatalf("read post-rugpull query_db: %v", err)
	}
	if call2.Error == nil || call2.Error.Code != protocol.ErrToolPoisoning {
		t.Fatalf("expected ErrToolPoisoning (-32005) after rug pull, got %+v", call2)
	}

	_ = clientInW.Close()
	if err := <-runDone; err != nil {
		t.Fatalf("proxy.Run: %v", err)
	}

	// Confirm query_db only reached upstream ONCE (before the rug pull).
	rawLog, err := os.ReadFile(callLogPath)
	if err != nil {
		t.Fatalf("read call log: %v", err)
	}
	calls := strings.Fields(string(rawLog))
	if len(calls) != 1 || calls[0] != "query_db" {
		t.Fatalf("expected exactly 1 upstream query_db call (pre-rugpull), got %v", calls)
	}

	// Confirm critical rug_pull event emitted with hashes.
	mu.Lock()
	defer mu.Unlock()
	foundRugPull := false
	for _, ev := range events {
		if ev.Type == "rug_pull" && ev.Severity == "critical" && ev.ToolName == "query_db" && ev.ExpectedHash != "" && ev.ActualHash != "" {
			foundRugPull = true
			break
		}
	}
	if !foundRugPull {
		t.Fatalf("expected critical rug_pull security event with hashes, got %+v", events)
	}
}
