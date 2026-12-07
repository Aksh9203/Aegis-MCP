package telemetry_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/Aksh9203/aegis-mcp/internal/audit"
	"github.com/Aksh9203/aegis-mcp/internal/inspector"
	"github.com/Aksh9203/aegis-mcp/internal/policy"
	"github.com/Aksh9203/aegis-mcp/internal/protocol"
	"github.com/Aksh9203/aegis-mcp/internal/redactor"
	"github.com/Aksh9203/aegis-mcp/internal/telemetry"
	"github.com/Aksh9203/aegis-mcp/internal/transport"
)

func TestOpenTelemetrySpansTraceparentPropagationAndPrometheusMetrics(t *testing.T) {
	ctx := context.Background()
	exporter := tracetest.NewInMemoryExporter()

	tp, shutdown, err := telemetry.InitTracer(ctx, telemetry.TracerConfig{
		ServiceName:  "aegis-mcp-test",
		SpanExporter: exporter,
	})
	if err != nil {
		t.Fatalf("InitTracer: %v", err)
	}
	defer func() { _ = shutdown(ctx) }()

	auditStore, err := audit.Open(filepath.Join(t.TempDir(), "otel_audit.db"))
	if err != nil {
		t.Fatalf("audit.Open: %v", err)
	}
	defer auditStore.Close()

	const yamlCfg = `
version: "1"
default_action: deny
rules:
  - id: allow-query-db
    tool: "query_db"
    action: allow
    sql_guard:
      enabled: true
      allow_writes: false
      require_limit: true
      max_limit: 100
`
	cfg, err := policy.ParseConfig([]byte(yamlCfg))
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	eng, err := policy.NewEngine(cfg)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	pmw, err := policy.NewMiddleware(eng, nil, policy.MiddlewareOptions{
		SessionID:  "sess-otel",
		Role:       "developer",
		ServerName: "prod-db",
		SQLGuard:   inspector.NewSQLGuardFunc(inspector.NewSQLInspector()),
	})
	if err != nil {
		t.Fatalf("policy.NewMiddleware: %v", err)
	}
	red, err := redactor.New(redactor.Config{})
	if err != nil {
		t.Fatalf("redactor.New: %v", err)
	}
	rmw, err := redactor.NewMiddleware(red, redactor.MiddlewareOptions{})
	if err != nil {
		t.Fatalf("redactor.NewMiddleware: %v", err)
	}

	pendingCount := 3
	metrics := telemetry.NewMetrics(func() int { return pendingCount })

	inst := telemetry.WrapMiddleware(transport.Chain(pmw, rmw), telemetry.MiddlewareOptions{
		TracerProvider: tp,
		Metrics:        metrics,
		AuditStore:     auditStore,
		ServerName:     "prod-db",
		SessionID:      "sess-otel",
	})

	// 1. Allowed call carrying W3C params._meta.traceparent + redacted response.
	const parentTraceID = "4bf92f3577b34da6a3ce929d0e0e4736"
	const parentSpanID = "00f067aa0ba902b7"
	req1 := &protocol.Message{
		JSONRPC: protocol.JSONRPCVersion,
		ID:      json.RawMessage(`1`),
		Method:  protocol.MethodToolsCall,
		Params: json.RawMessage(`{
			"name": "query_db",
			"arguments": {"sql": "SELECT id FROM users LIMIT 5"},
			"_meta": {"traceparent": "00-` + parentTraceID + `-` + parentSpanID + `-01"}
		}`),
	}

	dec, forwarded, err := inst.OnClientMessage(ctx, req1)
	if err != nil || dec != transport.DecisionAllow {
		t.Fatalf("expected ALLOW for safe query_db, got dec=%v err=%v", dec, err)
	}

	// Verify traceparent was injected/updated into forwarded _meta with same TraceID and new child SpanID.
	fwdParams, err := forwarded.ParseToolCallParams()
	if err != nil {
		t.Fatalf("ParseToolCallParams: %v", err)
	}
	fwdTP := fwdParams.Traceparent()
	if !strings.Contains(fwdTP, parentTraceID) || strings.Contains(fwdTP, parentSpanID) {
		t.Fatalf("expected forwarded _meta.traceparent with same traceID %s and new child spanID, got %q", parentTraceID, fwdTP)
	}

	// Upstream returns a secret -> redactor masks it and span captures firewall.redactions.total=1.
	upResp := &protocol.Message{
		JSONRPC: protocol.JSONRPCVersion,
		ID:      json.RawMessage(`1`),
		Result:  json.RawMessage(`{"content":[{"type":"text","text":"key=AKIAIOSFODNN7EXAMPLE"}]}`),
	}
	clientResp, err := inst.OnServerMessage(ctx, forwarded, upResp)
	if err != nil {
		t.Fatalf("OnServerMessage: %v", err)
	}
	if !strings.Contains(string(clientResp.Result), "[REDACTED:AWS_KEY]") {
		t.Fatalf("expected redacted AWS_KEY, got %s", string(clientResp.Result))
	}

	// 2. Blocked SQL call -> span records firewall.decision=DENY and firewall.sql.blocked=true.
	req2 := &protocol.Message{
		JSONRPC: protocol.JSONRPCVersion,
		ID:      json.RawMessage(`2`),
		Method:  protocol.MethodToolsCall,
		Params:  json.RawMessage(`{"name":"query_db","arguments":{"sql":"DROP TABLE users"}}`),
	}
	dec2, _, err := inst.OnClientMessage(ctx, req2)
	if err != nil || dec2 != transport.DecisionDeny {
		t.Fatalf("expected DENY for DROP TABLE, got dec=%v err=%v", dec2, err)
	}

	spans := exporter.GetSpans()
	if len(spans) != 2 {
		t.Fatalf("expected 2 exported OTel spans, got %d", len(spans))
	}

	// Verify span 1 hierarchy and attributes.
	s1 := spans[0]
	if s1.SpanContext.TraceID().String() != parentTraceID {
		t.Fatalf("span 1 TraceID = %s, want %s", s1.SpanContext.TraceID(), parentTraceID)
	}
	if s1.Parent.SpanID().String() != parentSpanID {
		t.Fatalf("span 1 ParentSpanID = %s, want %s", s1.Parent.SpanID(), parentSpanID)
	}
	attrs1 := attrMap(s1.Attributes)
	if attrs1[telemetry.AttrMCPMethodName] != "tools/call" ||
		attrs1[telemetry.AttrMCPToolName] != "query_db" ||
		attrs1[telemetry.AttrMCPSessionID] != "sess-otel" ||
		attrs1[telemetry.AttrFirewallDecision] != "ALLOW" ||
		attrs1[telemetry.AttrFirewallRedacts] != int64(1) {
		t.Fatalf("unexpected span 1 attributes: %+v", attrs1)
	}

	// Verify span 2 SQL block attributes.
	attrs2 := attrMap(spans[1].Attributes)
	if attrs2[telemetry.AttrFirewallDecision] != "DENY" ||
		attrs2[telemetry.AttrFirewallRuleID] != "allow-query-db" ||
		attrs2[telemetry.AttrFirewallSQLBlock] != true {
		t.Fatalf("unexpected span 2 attributes: %+v", attrs2)
	}

	// Verify Prometheus /metrics exports all 4 required metric families.
	rec := httptest.NewRecorder()
	metrics.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := rec.Body.String()
	for _, metricName := range []string{
		"aegis_requests_total",
		"aegis_proxy_overhead_seconds_bucket",
		"aegis_redactions_total",
		"aegis_approvals_pending 3",
	} {
		if !strings.Contains(body, metricName) {
			t.Fatalf("expected Prometheus output to contain %q, got:\n%s", metricName, body)
		}
	}

	// Verify audit rows recorded with valid trace_id and intact hash chain.
	vRes, err := auditStore.Verify(ctx)
	if err != nil || !vRes.Valid || vRes.TotalRows != 2 {
		t.Fatalf("expected valid 2-row audit chain, got %+v err=%v", vRes, err)
	}
	page, err := auditStore.Query(ctx, audit.QueryFilter{Limit: 10})
	if err != nil || len(page.Entries) != 2 {
		t.Fatalf("audit Query failed: %+v err=%v", page, err)
	}
	if page.Entries[1].TraceID != parentTraceID {
		t.Fatalf("expected audit row 1 trace_id=%s, got %s", parentTraceID, page.Entries[1].TraceID)
	}
}

func attrMap(attrs []attribute.KeyValue) map[string]any {
	out := make(map[string]any, len(attrs))
	for _, kv := range attrs {
		out[string(kv.Key)] = kv.Value.AsInterface()
	}
	return out
}
