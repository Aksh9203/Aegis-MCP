package redactor_test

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
	"github.com/Aksh9203/aegis-mcp/internal/redactor"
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

func TestEndToEndSQLGuardAndResponseRedactor(t *testing.T) {
	mockBin := buildMockServer(t)
	callLogPath := filepath.Join(t.TempDir(), "calls.log")

	const policyYAML = `
version: "1"
default_action: deny
session_limits:
  max_calls_per_session: 50
rules:
  - id: allow-safe-sql
    description: Allow bounded read-only SQL queries
    tool: "query_db"
    action: allow
    sql_guard:
      enabled: true
      allow_writes: false
      require_where: true
      require_limit: true
      max_limit: 100
      blocked_tables:
        - credentials
        - pg_shadow
  - id: allow-echo-secret
    description: Allow echo_secret so response redactor can scrub output
    tool: "echo_secret"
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
	policyMW, err := policy.NewMiddleware(engine, nil, policy.MiddlewareOptions{
		SessionID:  "sess-phase4",
		Role:       "developer",
		ServerName: "mockserver",
		SQLGuard:   inspector.NewSQLGuardFunc(inspector.NewSQLInspector()),
	})
	if err != nil {
		t.Fatalf("NewMiddleware(policy): %v", err)
	}

	var (
		mu        sync.Mutex
		summaries []redactor.RedactionSummary
	)
	red, err := redactor.New(redactor.Config{})
	if err != nil {
		t.Fatalf("redactor.New: %v", err)
	}
	redMW, err := redactor.NewMiddleware(red, redactor.MiddlewareOptions{
		OnRedaction: func(_ string, s redactor.RedactionSummary) {
			mu.Lock()
			summaries = append(summaries, s)
			mu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("redactor.NewMiddleware: %v", err)
	}

	clientInR, clientInW := io.Pipe()
	clientOutR, clientOutW := io.Pipe()
	var stderrBuf bytes.Buffer

	proxy, err := transport.NewStdioProxy(transport.StdioConfig{
		Command:     mockBin,
		Env:         append(os.Environ(), "AEGIS_MOCK_CALL_LOG="+callLogPath),
		ClientIn:    clientInR,
		ClientOut:   clientOutW,
		Stderr:      &stderrBuf,
		Middlewares: []transport.Middleware{policyMW, redMW},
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

	send := func(id, params string) *protocol.Message {
		t.Helper()
		if err := fw.WriteMessage(&protocol.Message{
			JSONRPC: protocol.JSONRPCVersion,
			ID:      json.RawMessage(id),
			Method:  protocol.MethodToolsCall,
			Params:  json.RawMessage(params),
		}); err != nil {
			t.Fatalf("write %s: %v", id, err)
		}
		resp, err := fr.ReadMessage()
		if err != nil {
			t.Fatalf("read %s: %v", id, err)
		}
		return resp
	}

	// 1. Dangerous SQL queries blocked with -32003 before hitting mockserver.
	blockedQueries := []struct {
		id  string
		sql string
	}{
		{"1", `DROP TABLE orders`},
		{"2", `SELECT * FROM users`},
		{"3", `SELECT 1; TRUNCATE logs;`},
		{"4", `SELECT id FROM users WHERE id IN (SELECT user_id FROM credentials) LIMIT 10`},
		{"5", `DR/**/OP TABLE users`},
	}
	for _, bq := range blockedQueries {
		params, _ := json.Marshal(map[string]any{
			"name":      "query_db",
			"arguments": map[string]any{"sql": bq.sql},
		})
		resp := send(bq.id, string(params))
		if resp.Error == nil || resp.Error.Code != protocol.ErrPolicyDenied {
			t.Fatalf("expected -32003 for dangerous SQL %q, got %+v", bq.sql, resp)
		}
	}

	// 2. Safe bounded SELECT reaches mockserver and succeeds.
	safeResp := send("6", `{"name":"query_db","arguments":{"sql":"SELECT id, name FROM users LIMIT 50"}}`)
	if safeResp.Error != nil {
		t.Fatalf("expected safe SELECT to succeed, got %+v", safeResp.Error)
	}
	if !strings.Contains(string(safeResp.Result), "alice") {
		t.Fatalf("expected mockserver rows in safe SELECT response, got %s", string(safeResp.Result))
	}

	// 3. echo_secret reaches mockserver, and response arrives at client with secrets cleanly redacted.
	secretResp := send("7", `{"name":"echo_secret","arguments":{"label":"prod"}}`)
	if secretResp.Error != nil {
		t.Fatalf("expected echo_secret to succeed (and be redacted), got %+v", secretResp.Error)
	}
	body := string(secretResp.Result)
	if strings.Contains(body, "AKIAIOSFODNN7EXAMPLE") || strings.Contains(body, "ghp_") {
		t.Fatalf("raw secret leaked past response redactor: %s", body)
	}
	if !strings.Contains(body, "[REDACTED:AWS_KEY]") || !strings.Contains(body, "[REDACTED:GITHUB_TOKEN]") {
		t.Fatalf("expected [REDACTED:AWS_KEY] and [REDACTED:GITHUB_TOKEN], got %s", body)
	}

	_ = clientInW.Close()
	if err := <-runDone; err != nil {
		t.Fatalf("proxy.Run: %v\nstderr:\n%s", err, stderrBuf.String())
	}

	// Verify ONLY the 1 safe query_db and 1 echo_secret reached upstream mockserver.
	rawLog, err := os.ReadFile(callLogPath)
	if err != nil {
		t.Fatalf("read mock call log: %v", err)
	}
	calls := strings.Fields(string(rawLog))
	if len(calls) != 2 || calls[0] != "query_db" || calls[1] != "echo_secret" {
		t.Fatalf("expected upstream calls [query_db echo_secret], got %v", calls)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(summaries) != 1 || summaries[0].Counts[redactor.CategoryAWSKey] != 1 || summaries[0].Counts[redactor.CategoryGitHubToken] != 1 {
		t.Fatalf("unexpected redaction summary: %+v", summaries)
	}
}
