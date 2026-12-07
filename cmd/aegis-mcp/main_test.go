package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Aksh9203/aegis-mcp/internal/protocol"
)

func buildBinary(t *testing.T, pkg, name string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	outPath := filepath.Join(t.TempDir(), name)
	cmd := exec.Command("go", "build", "-o", outPath, pkg)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("failed to build %s: %v\n%s", pkg, err, string(output))
	}
	return outPath
}

func TestCLIProxyEndToEndAndStdoutPurity(t *testing.T) {
	aegisBin := buildBinary(t, ".", "aegis-mcp")
	mockBin := buildBinary(t, "../../test/mockserver", "mockserver")

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, aegisBin, "proxy", "--log-level", "debug", "--", mockBin)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("stdin pipe: %v", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("stdout pipe: %v", err)
	}
	var stderrBuf bytes.Buffer
	cmd.Stderr = &stderrBuf

	if err := cmd.Start(); err != nil {
		t.Fatalf("start aegis-mcp: %v", err)
	}

	fw := protocol.NewFrameWriter(stdin, protocol.DefaultMaxFrameSize)
	fr := protocol.NewFrameReader(stdout, protocol.DefaultMaxFrameSize)

	// Send initialize, tools/list, and tools/call through the actual CLI binary.
	requests := []*protocol.Message{
		{
			JSONRPC: protocol.JSONRPCVersion,
			ID:      json.RawMessage(`1`),
			Method:  protocol.MethodInitialize,
			Params:  json.RawMessage(`{"protocolVersion":"2024-11-05"}`),
		},
		{
			JSONRPC: protocol.JSONRPCVersion,
			ID:      json.RawMessage(`2`),
			Method:  protocol.MethodToolsList,
		},
		{
			JSONRPC: protocol.JSONRPCVersion,
			ID:      json.RawMessage(`3`),
			Method:  protocol.MethodToolsCall,
			Params:  json.RawMessage(`{"name":"query_db","arguments":{"sql":"SELECT 1"}}`),
		},
	}

	for _, req := range requests {
		if err := fw.WriteMessage(req); err != nil {
			t.Fatalf("write request %s: %v", req.Method, err)
		}
		resp, err := fr.ReadMessage()
		if err != nil {
			t.Fatalf("read response for %s (stdout must contain ONLY valid JSON-RPC frames): %v\nstderr:\n%s", req.Method, err, stderrBuf.String())
		}
		if resp.Error != nil {
			t.Fatalf("unexpected error response for %s: %+v", req.Method, resp.Error)
		}
		if string(resp.ID) != string(req.ID) {
			t.Fatalf("response ID mismatch: got %s, want %s", string(resp.ID), string(req.ID))
		}
	}

	_ = stdin.Close()
	if err := cmd.Wait(); err != nil {
		t.Fatalf("aegis-mcp exited with error: %v\nstderr:\n%s", err, stderrBuf.String())
	}

	// Verify structured JSON logs were written to stderr.
	stderrStr := stderrBuf.String()
	if !strings.Contains(stderrStr, `"msg":"upstream MCP server started"`) {
		t.Fatalf("expected structured JSON slog output on stderr, got:\n%s", stderrStr)
	}
}

func TestCLIUsageAndErrorsWriteOnlyToStderr(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"proxy", "--"}, strings.NewReader(""), &stdout, &stderr)
	if code != 2 {
		t.Fatalf("expected exit code 2, got %d", code)
	}
	if stdout.Len() != 0 {
		t.Fatalf("expected empty stdout on CLI error, got %q", stdout.String())
	}
	if !strings.Contains(stderr.String(), "missing upstream command") {
		t.Fatalf("expected usage error on stderr, got %q", stderr.String())
	}

	// Test running via io.Pipe directly through run() as well.
	mockBin := buildBinary(t, "../../test/mockserver", "mockserver")
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	var errBuf bytes.Buffer

	done := make(chan int, 1)
	go func() {
		c := run(context.Background(), []string{"proxy", "--", mockBin}, inR, outW, &errBuf)
		_ = outW.Close()
		done <- c
	}()

	fw := protocol.NewFrameWriter(inW, protocol.DefaultMaxFrameSize)
	fr := protocol.NewFrameReader(outR, protocol.DefaultMaxFrameSize)

	if err := fw.WriteMessage(&protocol.Message{
		JSONRPC: protocol.JSONRPCVersion,
		ID:      json.RawMessage(`1`),
		Method:  protocol.MethodPing,
	}); err != nil {
		t.Fatalf("write ping: %v", err)
	}
	resp, err := fr.ReadMessage()
	if err != nil {
		t.Fatalf("read ping resp: %v", err)
	}
	if resp.Error != nil || string(resp.ID) != "1" {
		t.Fatalf("unexpected ping resp: %+v", resp)
	}

	_ = inW.Close()
	if code := <-done; code != 0 {
		t.Fatalf("expected exit code 0, got %d; stderr:\n%s", code, errBuf.String())
	}
}

func TestCLIProxyWithPolicyConfigAndFailClosedStartup(t *testing.T) {
	mockBin := buildBinary(t, "../../test/mockserver", "mockserver")
	devConfig := filepath.Join("..", "..", "configs", "dev-default.yaml")

	// 1. Valid config enforces policy via --config and --role flags.
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	var errBuf bytes.Buffer

	done := make(chan int, 1)
	go func() {
		c := run(context.Background(), []string{
			"proxy", "--config", devConfig, "--role", "developer", "--", mockBin,
		}, inR, outW, &errBuf)
		_ = outW.Close()
		done <- c
	}()

	fw := protocol.NewFrameWriter(inW, protocol.DefaultMaxFrameSize)
	fr := protocol.NewFrameReader(outR, protocol.DefaultMaxFrameSize)

	// Allowed tool: query_db.
	if err := fw.WriteMessage(&protocol.Message{
		JSONRPC: protocol.JSONRPCVersion,
		ID:      json.RawMessage(`1`),
		Method:  protocol.MethodToolsCall,
		Params:  json.RawMessage(`{"name":"query_db","arguments":{"sql":"SELECT 1"}}`),
	}); err != nil {
		t.Fatalf("write query_db: %v", err)
	}
	resp, err := fr.ReadMessage()
	if err != nil {
		t.Fatalf("read query_db resp: %v", err)
	}
	if resp.Error != nil {
		t.Fatalf("expected query_db allowed, got %+v", resp.Error)
	}

	// Denied tool: read_file targeting ~/.ssh/id_rsa blocked by deny-ssh-or-env-reads.
	if err := fw.WriteMessage(&protocol.Message{
		JSONRPC: protocol.JSONRPCVersion,
		ID:      json.RawMessage(`2`),
		Method:  protocol.MethodToolsCall,
		Params:  json.RawMessage(`{"name":"read_file","arguments":{"path":"/home/user/.ssh/id_rsa"}}`),
	}); err != nil {
		t.Fatalf("write ssh read_file: %v", err)
	}
	resp, err = fr.ReadMessage()
	if err != nil {
		t.Fatalf("read ssh deny resp: %v", err)
	}
	if resp.Error == nil || resp.Error.Code != protocol.ErrPolicyDenied {
		t.Fatalf("expected ErrPolicyDenied (-32003), got %+v", resp)
	}

	_ = inW.Close()
	if code := <-done; code != 0 {
		t.Fatalf("expected exit code 0, got %d; stderr:\n%s", code, errBuf.String())
	}

	// 2. Invalid config path fails closed immediately with non-zero exit and zero stdout output.
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{
		"proxy", "--config", filepath.Join(t.TempDir(), "missing.yaml"), "--", mockBin,
	}, strings.NewReader(""), &stdout, &stderr)
	if code == 0 {
		t.Fatalf("expected non-zero exit code for missing config")
	}
	if stdout.Len() != 0 {
		t.Fatalf("expected empty stdout on startup error, got %q", stdout.String())
	}
}
