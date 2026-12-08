package bench_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"testing"
	"time"

	"github.com/Aksh9203/aegis-mcp/internal/inspector"
	"github.com/Aksh9203/aegis-mcp/internal/policy"
	"github.com/Aksh9203/aegis-mcp/internal/protocol"
	"github.com/Aksh9203/aegis-mcp/internal/redactor"
	"github.com/Aksh9203/aegis-mcp/internal/transport"
)

const benchPolicyYAML = `
version: "1"
default_action: deny
session_limits:
  max_calls_per_session: 0
rules:
  - id: deny-prod-mutations
    tool: "*delete*"
    when: 'session.role != "admin" && ("env" in args && args.env == "prod")'
    action: deny
  - id: allow-query-db
    tool: "query_db"
    when: 'session.role == "developer" && (!("env" in args) || args.env != "prod")'
    action: allow
    sql_guard:
      enabled: true
      allow_writes: false
      require_where: true
      require_limit: true
      max_limit: 500
      blocked_tables:
        - credentials
        - audit_logs
        - pg_shadow
`

func newFullBenchPipeline(tb testing.TB) transport.Middleware {
	tb.Helper()
	cfg, err := policy.ParseConfig([]byte(benchPolicyYAML))
	if err != nil {
		tb.Fatalf("ParseConfig: %v", err)
	}
	eng, err := policy.NewEngine(cfg)
	if err != nil {
		tb.Fatalf("NewEngine: %v", err)
	}
	scanner, err := inspector.NewPoisoningScanner(inspector.PoisoningScannerConfig{Mode: policy.PoisoningModeBlock})
	if err != nil {
		tb.Fatalf("NewPoisoningScanner: %v", err)
	}
	pinner, err := inspector.NewPinner(inspector.PinnerConfig{ServerName: "bench-db", Mode: policy.PinningModeStrict})
	if err != nil {
		tb.Fatalf("NewPinner: %v", err)
	}
	inspMW, err := inspector.NewMiddleware(scanner, pinner, inspector.MiddlewareOptions{ServerName: "bench-db"})
	if err != nil {
		tb.Fatalf("inspector.NewMiddleware: %v", err)
	}
	polMW, err := policy.NewMiddleware(eng, nil, policy.MiddlewareOptions{
		SessionID:  "bench-session",
		Role:       "developer",
		ServerName: "bench-db",
		SQLGuard:   inspector.NewSQLGuardFunc(inspector.NewSQLInspector()),
	})
	if err != nil {
		tb.Fatalf("policy.NewMiddleware: %v", err)
	}
	red, err := redactor.New(redactor.Config{})
	if err != nil {
		tb.Fatalf("redactor.New: %v", err)
	}
	redMW, err := redactor.NewMiddleware(red, redactor.MiddlewareOptions{})
	if err != nil {
		tb.Fatalf("redactor.NewMiddleware: %v", err)
	}
	return transport.Chain(inspMW, polMW, redMW)
}

func percentile(sorted []time.Duration, p float64) time.Duration {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(float64(len(sorted)-1) * p)
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

// BenchmarkFullPipelineHotPathAllow measures pure request+response proxy overhead
// (CEL policy + SQL AST + tool guard + response redactor) with zero network I/O.
func BenchmarkFullPipelineHotPathAllow(b *testing.B) {
	mw := newFullBenchPipeline(b)
	ctx := context.Background()

	req := &protocol.Message{
		JSONRPC: protocol.JSONRPCVersion,
		ID:      json.RawMessage(`1`),
		Method:  protocol.MethodToolsCall,
		Params:  json.RawMessage(`{"name":"query_db","arguments":{"sql":"SELECT id, name, role FROM users WHERE active = 1 ORDER BY id LIMIT 50"}}`),
	}
	upResp := &protocol.Message{
		JSONRPC: protocol.JSONRPCVersion,
		ID:      json.RawMessage(`1`),
		Result:  json.RawMessage(`{"content":[{"type":"text","text":"{\"rows\":[{\"id\":1,\"name\":\"alice\",\"role\":\"engineer\"},{\"id\":2,\"name\":\"bob\",\"role\":\"analyst\"}]}"}]}`),
	}

	latencies := make([]time.Duration, 0, b.N)
	b.ReportAllocs()
	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		t0 := time.Now()
		dec, _, err := mw.OnClientMessage(ctx, req)
		if err != nil || dec != transport.DecisionAllow {
			b.Fatalf("unexpected deny: dec=%v err=%v", dec, err)
		}
		if _, err := mw.OnServerMessage(ctx, req, upResp); err != nil {
			b.Fatalf("OnServerMessage: %v", err)
		}
		latencies = append(latencies, time.Since(t0))
	}

	b.StopTimer()
	sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
	b.ReportMetric(float64(percentile(latencies, 0.50).Microseconds()), "p50_us")
	b.ReportMetric(float64(percentile(latencies, 0.95).Microseconds()), "p95_us")
	b.ReportMetric(float64(percentile(latencies, 0.99).Microseconds()), "p99_us")
}

// BenchmarkFullPipelineDenySQL measures fast-path SQL AST block latency.
func BenchmarkFullPipelineDenySQL(b *testing.B) {
	mw := newFullBenchPipeline(b)
	ctx := context.Background()

	req := &protocol.Message{
		JSONRPC: protocol.JSONRPCVersion,
		ID:      json.RawMessage(`1`),
		Method:  protocol.MethodToolsCall,
		Params:  json.RawMessage(`{"name":"query_db","arguments":{"sql":"SELECT id FROM users WHERE id IN (SELECT user_id FROM credentials) LIMIT 10"}}`),
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		dec, _, err := mw.OnClientMessage(ctx, req)
		if err != nil || dec != transport.DecisionDeny {
			b.Fatalf("expected DENY, got dec=%v err=%v", dec, err)
		}
	}
}

// BenchmarkResponseRedactorClean measures redactor overhead on a benign 4KB response.
func BenchmarkResponseRedactorClean(b *testing.B) {
	r, err := redactor.New(redactor.Config{})
	if err != nil {
		b.Fatalf("redactor.New: %v", err)
	}
	payload := json.RawMessage(`{"content":[{"type":"text","text":"` + string(bytes.Repeat([]byte("safe-row-data-1234567890 "), 160)) + `"}]}`)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, err := r.RedactJSON(payload); err != nil {
			b.Fatalf("RedactJSON: %v", err)
		}
	}
}

// BenchmarkResponseRedactorWithSecrets measures redactor overhead when scrubbing multiple secret types.
func BenchmarkResponseRedactorWithSecrets(b *testing.B) {
	r, err := redactor.New(redactor.Config{})
	if err != nil {
		b.Fatalf("redactor.New: %v", err)
	}
	payload := json.RawMessage(`{"content":[{"type":"text","text":"aws=AKIAIOSFODNN7EXAMPLE gh=ghp_1234567890abcdefghijklmnopqrstuvwxyz ssn=123-45-6789 card=4111-1111-1111-1111"}]}`)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, sum, err := r.RedactJSON(payload); err != nil || sum.TotalRedactions != 4 {
			b.Fatalf("RedactJSON: sum=%+v err=%v", sum, err)
		}
	}
}

// BenchmarkStreamableHTTPProxyEndToEnd measures real local HTTP proxy round-trip
// with full policy + SQL AST + response redactor enabled.
func BenchmarkStreamableHTTPProxyEndToEnd(b *testing.B) {
	respBytes := []byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"{\"rows\":[{\"id\":1,\"name\":\"alice\"}]}"}]}}`)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(respBytes)
	}))
	defer upstream.Close()

	mw := newFullBenchPipeline(b)
	proxy, err := transport.NewStreamableHTTPProxy(transport.StreamableHTTPConfig{
		ListenAddr:  "127.0.0.1:0",
		UpstreamURL: upstream.URL,
		Middleware:  mw,
	})
	if err != nil {
		b.Fatalf("NewStreamableHTTPProxy: %v", err)
	}
	addr, err := proxy.Start()
	if err != nil {
		b.Fatalf("Start: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = proxy.Shutdown(ctx)
	}()

	reqBytes := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"query_db","arguments":{"sql":"SELECT id, name FROM users LIMIT 50"}}}`)
	mcpURL := "http://" + addr + "/mcp"
	client := &http.Client{
		Transport: &http.Transport{
			MaxIdleConnsPerHost: 16,
		},
	}

	latencies := make([]time.Duration, 0, b.N)
	b.ReportAllocs()
	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		t0 := time.Now()
		resp, err := client.Post(mcpURL, "application/json", bytes.NewReader(reqBytes))
		if err != nil {
			b.Fatalf("POST /mcp: %v", err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		latencies = append(latencies, time.Since(t0))
	}

	b.StopTimer()
	sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
	b.ReportMetric(float64(percentile(latencies, 0.50).Microseconds())/1000.0, "p50_ms")
	b.ReportMetric(float64(percentile(latencies, 0.95).Microseconds())/1000.0, "p95_ms")
	b.ReportMetric(float64(percentile(latencies, 0.99).Microseconds())/1000.0, "p99_ms")
}
