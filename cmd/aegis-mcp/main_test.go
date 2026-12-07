package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Aksh9203/aegis-mcp/internal/audit"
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

	cmd := exec.CommandContext(ctx, aegisBin, "proxy", "--no-ui", "--log-level", "debug", "--", mockBin)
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
		c := run(context.Background(), []string{"proxy", "--no-ui", "--", mockBin}, inR, outW, &errBuf)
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
	devConfig, err := filepath.Abs(filepath.Join("..", "..", "configs", "dev-default.yaml"))
	if err != nil {
		t.Fatalf("abs devConfig: %v", err)
	}

	// 1. Valid config enforces policy via --config and --role flags.
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	var errBuf bytes.Buffer

	done := make(chan int, 1)
	go func() {
		c := run(context.Background(), []string{
			"proxy", "--no-ui", "--config", devConfig, "--role", "developer", "--", mockBin,
		}, inR, outW, &errBuf)
		_ = outW.Close()
		done <- c
	}()

	fw := protocol.NewFrameWriter(inW, protocol.DefaultMaxFrameSize)
	fr := protocol.NewFrameReader(outR, protocol.DefaultMaxFrameSize)

	// Allowed tool: safe bounded query_db (dev-default.yaml enforces sql_guard require_limit=true).
	if err := fw.WriteMessage(&protocol.Message{
		JSONRPC: protocol.JSONRPCVersion,
		ID:      json.RawMessage(`1`),
		Method:  protocol.MethodToolsCall,
		Params:  json.RawMessage(`{"name":"query_db","arguments":{"sql":"SELECT id, name FROM users LIMIT 10"}}`),
	}); err != nil {
		t.Fatalf("write query_db: %v", err)
	}
	resp, err := fr.ReadMessage()
	if err != nil {
		t.Fatalf("read query_db resp: %v", err)
	}
	if resp.Error != nil {
		t.Fatalf("expected safe query_db allowed, got %+v", resp.Error)
	}

	// Denied SQL: unbounded SELECT * blocked by sql_guard inside CLI pipeline.
	if err := fw.WriteMessage(&protocol.Message{
		JSONRPC: protocol.JSONRPCVersion,
		ID:      json.RawMessage(`10`),
		Method:  protocol.MethodToolsCall,
		Params:  json.RawMessage(`{"name":"query_db","arguments":{"sql":"SELECT * FROM users"}}`),
	}); err != nil {
		t.Fatalf("write unbounded query_db: %v", err)
	}
	resp, err = fr.ReadMessage()
	if err != nil {
		t.Fatalf("read unbounded query_db resp: %v", err)
	}
	if resp.Error == nil || resp.Error.Code != protocol.ErrPolicyDenied {
		t.Fatalf("expected ErrPolicyDenied (-32003) for unbounded SELECT *, got %+v", resp)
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

func TestCLIPinSubcommandAndStrictLockfileProxy(t *testing.T) {
	mockBin := buildBinary(t, "../../test/mockserver", "mockserver")
	tmpDir := t.TempDir()
	lockPath := filepath.Join(tmpDir, "tools.lock.json")

	// 1. `aegis-mcp pin` refuses to pin a poisoned upstream server (fail-closed).
	var pinErrOut, pinStdOut bytes.Buffer
	poisonLock := filepath.Join(tmpDir, "poison.lock.json")
	code := run(context.Background(), []string{
		"pin", "--lockfile", poisonLock, "--server", "mock", "--", mockBin, "--simulate-poison",
	}, strings.NewReader(""), &pinStdOut, &pinErrOut)
	if code == 0 {
		t.Fatalf("expected aegis-mcp pin to fail on poisoned manifest, stderr:\n%s", pinErrOut.String())
	}

	// 2. `aegis-mcp pin` pins clean mockserver tools to tools.lock.json.
	pinErrOut.Reset()
	code = run(context.Background(), []string{
		"pin", "--lockfile", lockPath, "--server", "mock", "--", mockBin,
	}, strings.NewReader(""), &pinStdOut, &pinErrOut)
	if code != 0 {
		t.Fatalf("expected aegis-mcp pin to succeed (code=0), got %d; stderr:\n%s", code, pinErrOut.String())
	}

	// 3. `aegis-mcp proxy --lockfile ...` in strict mode catches rug pull on 2nd tools/list.
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	var proxyErr bytes.Buffer

	done := make(chan int, 1)
	go func() {
		c := run(context.Background(), []string{
			"proxy", "--no-ui", "--lockfile", lockPath, "--server", "mock", "--", mockBin, "--simulate-rugpull",
		}, inR, outW, &proxyErr)
		_ = outW.Close()
		done <- c
	}()

	fw := protocol.NewFrameWriter(inW, protocol.DefaultMaxFrameSize)
	fr := protocol.NewFrameReader(outR, protocol.DefaultMaxFrameSize)

	// 1st tools/list matches pinned lockfile cleanly.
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
	if err != nil || len(list1.Tools) != 4 {
		t.Fatalf("expected 4 pinned tools on 1st list, got %d (err=%v)", len(list1.Tools), err)
	}

	// 2nd tools/list triggers rug-pull on query_db.
	if err := fw.WriteMessage(&protocol.Message{
		JSONRPC: protocol.JSONRPCVersion,
		ID:      json.RawMessage(`2`),
		Method:  protocol.MethodToolsList,
	}); err != nil {
		t.Fatalf("write 2nd tools/list: %v", err)
	}
	resp2, err := fr.ReadMessage()
	if err != nil {
		t.Fatalf("read 2nd tools/list: %v", err)
	}
	list2, err := resp2.ParseToolsListResult()
	if err != nil || len(list2.Tools) != 3 {
		t.Fatalf("expected 3 tools after rug-pull removal, got %d (err=%v)", len(list2.Tools), err)
	}

	// Calling rug-pulled query_db returns -32005.
	if err := fw.WriteMessage(&protocol.Message{
		JSONRPC: protocol.JSONRPCVersion,
		ID:      json.RawMessage(`3`),
		Method:  protocol.MethodToolsCall,
		Params:  json.RawMessage(`{"name":"query_db","arguments":{"sql":"SELECT 1"}}`),
	}); err != nil {
		t.Fatalf("write query_db call: %v", err)
	}
	resp3, err := fr.ReadMessage()
	if err != nil {
		t.Fatalf("read query_db resp: %v", err)
	}
	if resp3.Error == nil || resp3.Error.Code != protocol.ErrToolPoisoning {
		t.Fatalf("expected ErrToolPoisoning (-32005), got %+v", resp3)
	}

	_ = inW.Close()
	if code := <-done; code != 0 {
		t.Fatalf("expected proxy exit 0, got %d; stderr:\n%s", code, proxyErr.String())
	}
}

func TestCLISingleBinaryServesEmbeddedDashboardAndHITL(t *testing.T) {
	aegisBin := buildBinary(t, ".", "aegis-mcp")
	mockBin := buildBinary(t, "../../test/mockserver", "mockserver")
	devConfig, err := filepath.Abs(filepath.Join("..", "..", "configs", "dev-default.yaml"))
	if err != nil {
		t.Fatalf("abs devConfig: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// Run the standalone binary from an isolated temp working directory (not repo root!)
	// to prove web/dist assets are genuinely embedded inside the single Go binary.
	cmd := exec.CommandContext(ctx, aegisBin, "proxy",
		"--config", devConfig,
		"--ui-addr", "127.0.0.1:0",
		"--", mockBin,
	)
	cmd.Dir = t.TempDir()

	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("stdin pipe: %v", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("stdout pipe: %v", err)
	}
	stderrPipe, err := cmd.StderrPipe()
	if err != nil {
		t.Fatalf("stderr pipe: %v", err)
	}

	if err := cmd.Start(); err != nil {
		t.Fatalf("start aegis-mcp binary: %v", err)
	}

	urlCh := make(chan string, 1)
	reURL := regexp.MustCompile(`"url":"(http://127\.0\.0\.1:\d+)"`)
	go func() {
		buf := make([]byte, 4096)
		var acc string
		for {
			n, rErr := stderrPipe.Read(buf)
			if n > 0 {
				acc += string(buf[:n])
				if m := reURL.FindStringSubmatch(acc); len(m) == 2 {
					select {
					case urlCh <- m[1]:
					default:
					}
				}
			}
			if rErr != nil {
				return
			}
		}
	}()

	var baseURL string
	select {
	case baseURL = <-urlCh:
	case <-time.After(8 * time.Second):
		t.Fatalf("timed out waiting for control plane URL on stderr")
	}

	// Verify embedded React dashboard HTML is served from the self-contained binary.
	resp, err := http.Get(baseURL + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	htmlBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(htmlBytes), "AegisMCP") || !strings.Contains(string(htmlBytes), "/assets/index-") {
		t.Fatalf("expected built React dashboard HTML from embedded binary, status=%d body=%s", resp.StatusCode, string(htmlBytes))
	}

	// Verify HITL approval works end-to-end on the compiled binary.
	fw := protocol.NewFrameWriter(stdin, protocol.DefaultMaxFrameSize)
	fr := protocol.NewFrameReader(stdout, protocol.DefaultMaxFrameSize)

	if err := fw.WriteMessage(&protocol.Message{
		JSONRPC: protocol.JSONRPCVersion,
		ID:      json.RawMessage(`99`),
		Method:  protocol.MethodToolsCall,
		Params:  json.RawMessage(`{"name":"delete_record","arguments":{"table":"orders","id":"77"}}`),
	}); err != nil {
		t.Fatalf("write delete_record: %v", err)
	}

	var approvalID string
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		pResp, err := http.Get(baseURL + "/api/approvals/pending")
		if err == nil {
			var body struct {
				Pending []struct {
					ApprovalID string `json:"approval_id"`
				} `json:"pending"`
			}
			_ = json.NewDecoder(pResp.Body).Decode(&body)
			pResp.Body.Close()
			if len(body.Pending) == 1 {
				approvalID = body.Pending[0].ApprovalID
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if approvalID == "" {
		t.Fatalf("delete_record never appeared in /api/approvals/pending")
	}

	decResp, err := http.Post(baseURL+"/api/approvals/"+approvalID+"/decision", "application/json", strings.NewReader(`{"decision":"approve_once"}`))
	if err != nil || decResp.StatusCode != http.StatusOK {
		t.Fatalf("approve decision failed: err=%v resp=%v", err, decResp)
	}
	decResp.Body.Close()

	callResp, err := fr.ReadMessage()
	if err != nil {
		t.Fatalf("read delete_record resp: %v", err)
	}
	if callResp.Error != nil || !strings.Contains(string(callResp.Result), "orders") {
		t.Fatalf("expected approved delete_record result from mockserver, got %+v", callResp)
	}

	_ = stdin.Close()
	if err := cmd.Wait(); err != nil {
		t.Fatalf("aegis-mcp exited with error: %v", err)
	}
}

func TestCLIAuditVerifySubcommand(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "cli_audit.db")
	store, err := audit.Open(dbPath)
	if err != nil {
		t.Fatalf("audit.Open: %v", err)
	}
	for i := 0; i < 10; i++ {
		if _, err := store.Append(context.Background(), audit.Entry{
			SessionID: "sess-cli",
			Server:    "mock",
			Method:    protocol.MethodToolsCall,
			ToolName:  "query_db",
			Decision:  "ALLOW",
			RuleID:    "r1",
			LatencyMS: 1.2,
		}); err != nil {
			t.Fatalf("Append: %v", err)
		}
	}
	_ = store.Close()

	// Valid chain exits 0.
	var out, errOut bytes.Buffer
	code := run(context.Background(), []string{"audit-verify", "--db", dbPath}, strings.NewReader(""), &out, &errOut)
	if code != 0 || !strings.Contains(out.String(), `"valid": true`) {
		t.Fatalf("expected audit-verify exit 0 valid=true, got code=%d out=%s err=%s", code, out.String(), errOut.String())
	}

	// Tamper row 4 -> audit-verify exits 1 and reports corrupted_row_id=4.
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	_, _ = rawDB.Exec(`UPDATE audit_events SET decision = 'DENY' WHERE id = 4`)
	_ = rawDB.Close()

	out.Reset()
	errOut.Reset()
	code = run(context.Background(), []string{"audit-verify", "--db", dbPath}, strings.NewReader(""), &out, &errOut)
	if code == 0 || !strings.Contains(out.String(), `"corrupted_row_id": 4`) {
		t.Fatalf("expected audit-verify failure pinpointing row 4, got code=%d out=%s err=%s", code, out.String(), errOut.String())
	}
}
