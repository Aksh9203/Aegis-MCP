package telemetry

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.26.0"
	"go.opentelemetry.io/otel/trace"

	"github.com/Aksh9203/aegis-mcp/internal/audit"
	"github.com/Aksh9203/aegis-mcp/internal/protocol"
	"github.com/Aksh9203/aegis-mcp/internal/transport"
)

const tracerName = "github.com/Aksh9203/aegis-mcp"

// OTel GenAI / MCP & AegisMCP firewall semantic span attribute keys.
const (
	AttrMCPMethodName    = "mcp.method.name"
	AttrMCPToolName      = "mcp.tool.name"
	AttrMCPSessionID     = "mcp.session.id"
	AttrFirewallDecision = "firewall.decision"
	AttrFirewallRuleID   = "firewall.rule_id"
	AttrFirewallRedacts  = "firewall.redactions.total"
	AttrFirewallSQLBlock = "firewall.sql.blocked"
)

// TracerConfig configures OpenTelemetry tracing initialization.
type TracerConfig struct {
	ServiceName    string
	ServiceVersion string
	OTLPEndpoint   string
	// SpanExporter overrides OTLPEndpoint (useful for tracetest.InMemoryExporter in tests).
	SpanExporter sdktrace.SpanExporter
}

// InitTracer configures an OpenTelemetry TracerProvider. When neither OTLPEndpoint
// nor SpanExporter is provided, a local TracerProvider without a network exporter
// is returned so trace IDs still propagate cleanly with zero network I/O.
func InitTracer(ctx context.Context, cfg TracerConfig) (*sdktrace.TracerProvider, func(context.Context) error, error) {
	serviceName := strings.TrimSpace(cfg.ServiceName)
	if serviceName == "" {
		serviceName = "aegis-mcp"
	}
	serviceVersion := strings.TrimSpace(cfg.ServiceVersion)
	if serviceVersion == "" {
		serviceVersion = "0.6.0"
	}

	res, err := resource.New(ctx,
		resource.WithAttributes(
			semconv.ServiceName(serviceName),
			semconv.ServiceVersion(serviceVersion),
		),
	)
	if err != nil {
		return nil, nil, fmt.Errorf("telemetry: create otel resource: %w", err)
	}

	opts := []sdktrace.TracerProviderOption{
		sdktrace.WithResource(res),
		sdktrace.WithSampler(sdktrace.AlwaysSample()),
	}

	switch {
	case cfg.SpanExporter != nil:
		opts = append(opts, sdktrace.WithSyncer(cfg.SpanExporter))

	case strings.TrimSpace(cfg.OTLPEndpoint) != "":
		exp, err := newOTLPHTTPExporter(ctx, strings.TrimSpace(cfg.OTLPEndpoint))
		if err != nil {
			return nil, nil, err
		}
		opts = append(opts, sdktrace.WithBatcher(exp))
	}

	tp := sdktrace.NewTracerProvider(opts...)
	return tp, tp.Shutdown, nil
}

func newOTLPHTTPExporter(ctx context.Context, rawEndpoint string) (sdktrace.SpanExporter, error) {
	var expOpts []otlptracehttp.Option
	if strings.HasPrefix(rawEndpoint, "http://") || strings.HasPrefix(rawEndpoint, "https://") {
		u, err := url.Parse(rawEndpoint)
		if err != nil {
			return nil, fmt.Errorf("telemetry: invalid otlp endpoint %q: %w", rawEndpoint, err)
		}
		expOpts = append(expOpts, otlptracehttp.WithEndpoint(u.Host))
		if u.Path != "" && u.Path != "/" {
			expOpts = append(expOpts, otlptracehttp.WithURLPath(u.Path))
		}
		if u.Scheme == "http" {
			expOpts = append(expOpts, otlptracehttp.WithInsecure())
		}
	} else {
		expOpts = append(expOpts, otlptracehttp.WithEndpoint(rawEndpoint), otlptracehttp.WithInsecure())
	}

	exp, err := otlptracehttp.New(ctx, expOpts...)
	if err != nil {
		return nil, fmt.Errorf("telemetry: init OTLP HTTP exporter: %w", err)
	}
	return exp, nil
}

// Metrics holds all Prometheus metrics exported at /metrics.
type Metrics struct {
	registry         *prometheus.Registry
	requestsTotal    *prometheus.CounterVec
	proxyOverheadSec *prometheus.HistogramVec
	redactionsTotal  *prometheus.CounterVec
	approvalsPending prometheus.Gauge
}

// NewMetrics constructs an isolated Prometheus registry with AegisMCP metrics.
func NewMetrics(pendingApprovalsFn func() int) *Metrics {
	reg := prometheus.NewRegistry()

	requestsTotal := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "aegis_requests_total",
		Help: "Total MCP requests processed by AegisMCP.",
	}, []string{"method", "tool", "decision", "rule_id"})

	proxyOverheadSec := prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "aegis_proxy_overhead_seconds",
		Help:    "Proxy policy/inspection overhead duration in seconds.",
		Buckets: []float64{0.00025, 0.0005, 0.001, 0.002, 0.004, 0.008, 0.015, 0.05, 0.1, 0.5, 1.0},
	}, []string{"method", "decision"})

	redactionsTotal := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "aegis_redactions_total",
		Help: "Total secrets and PII values redacted from upstream MCP tool responses.",
	}, []string{"category"})

	reg.MustRegister(requestsTotal, proxyOverheadSec, redactionsTotal)

	m := &Metrics{
		registry:         reg,
		requestsTotal:    requestsTotal,
		proxyOverheadSec: proxyOverheadSec,
		redactionsTotal:  redactionsTotal,
	}

	if pendingApprovalsFn != nil {
		reg.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Name: "aegis_approvals_pending",
			Help: "Number of MCP tool calls currently paused awaiting human approval.",
		}, func() float64 {
			return float64(pendingApprovalsFn())
		}))
	} else {
		g := prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "aegis_approvals_pending",
			Help: "Number of MCP tool calls currently paused awaiting human approval.",
		})
		reg.MustRegister(g)
		m.approvalsPending = g
	}

	return m
}

// Handler returns the HTTP handler serving Prometheus metrics at /metrics.
func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.registry, promhttp.HandlerOpts{})
}

// RecordRequest increments aegis_requests_total and observes overhead latency.
func (m *Metrics) RecordRequest(method, tool, decision, ruleID string, overhead time.Duration) {
	if m == nil {
		return
	}
	if ruleID == "" {
		ruleID = "none"
	}
	m.requestsTotal.WithLabelValues(method, tool, decision, ruleID).Inc()
	m.proxyOverheadSec.WithLabelValues(method, decision).Observe(overhead.Seconds())
}

// RecordRedactions increments aegis_redactions_total per category.
func (m *Metrics) RecordRedactions(counts map[string]int) {
	if m == nil {
		return
	}
	for cat, n := range counts {
		if n > 0 {
			m.redactionsTotal.WithLabelValues(cat).Add(float64(n))
		}
	}
}

// SetPendingApprovals updates the pending gauge when not backed by a GaugeFunc.
func (m *Metrics) SetPendingApprovals(n int) {
	if m == nil || m.approvalsPending == nil {
		return
	}
	m.approvalsPending.Set(float64(n))
}

var w3cPropagator = propagation.TraceContext{}

// ExtractContextFromHTTP extracts W3C traceparent/tracestate headers into ctx.
func ExtractContextFromHTTP(ctx context.Context, h http.Header) context.Context {
	if len(h) == 0 {
		return ctx
	}
	return w3cPropagator.Extract(ctx, propagation.HeaderCarrier(h))
}

// InjectContextIntoHTTP injects W3C traceparent/tracestate headers from ctx.
func InjectContextIntoHTTP(ctx context.Context, h http.Header) {
	if h == nil {
		return
	}
	w3cPropagator.Inject(ctx, propagation.HeaderCarrier(h))
}

// ExtractContextFromMessage extracts W3C traceparent/tracestate from MCP
// params._meta into ctx if present.
func ExtractContextFromMessage(ctx context.Context, msg *protocol.Message) context.Context {
	if msg == nil || len(bytes.TrimSpace(msg.Params)) == 0 {
		return ctx
	}
	var paramsObj struct {
		Meta map[string]any `json:"_meta"`
	}
	if err := json.Unmarshal(msg.Params, &paramsObj); err != nil || len(paramsObj.Meta) == 0 {
		return ctx
	}
	carrier := propagation.MapCarrier{}
	if tp, ok := paramsObj.Meta["traceparent"].(string); ok && strings.TrimSpace(tp) != "" {
		carrier["traceparent"] = strings.TrimSpace(tp)
	}
	if ts, ok := paramsObj.Meta["tracestate"].(string); ok && strings.TrimSpace(ts) != "" {
		carrier["tracestate"] = strings.TrimSpace(ts)
	}
	if len(carrier) == 0 {
		return ctx
	}
	return w3cPropagator.Extract(ctx, carrier)
}

// InjectContextIntoMessage injects the active span's W3C traceparent into
// msg.Params._meta (preserving all existing params and _meta fields).
func InjectContextIntoMessage(ctx context.Context, msg *protocol.Message) *protocol.Message {
	if msg == nil || !msg.IsRequest() {
		return msg
	}
	sc := trace.SpanContextFromContext(ctx)
	if !sc.IsValid() {
		return msg
	}

	carrier := propagation.MapCarrier{}
	w3cPropagator.Inject(ctx, carrier)
	if len(carrier) == 0 {
		return msg
	}

	var paramsMap map[string]any
	if len(bytes.TrimSpace(msg.Params)) > 0 {
		dec := json.NewDecoder(bytes.NewReader(msg.Params))
		dec.UseNumber()
		if err := dec.Decode(&paramsMap); err != nil || paramsMap == nil {
			// Leave non-object params untouched.
			return msg
		}
	} else {
		paramsMap = make(map[string]any)
	}

	meta, ok := paramsMap["_meta"].(map[string]any)
	if !ok || meta == nil {
		meta = make(map[string]any)
	}
	for k, v := range carrier {
		meta[k] = v
	}
	paramsMap["_meta"] = meta

	rawParams, err := json.Marshal(paramsMap)
	if err != nil {
		return msg
	}
	cp := msg.Clone()
	cp.Params = rawParams
	return cp
}

// MiddlewareOptions configures the unified OpenTelemetry + Prometheus + Audit decorator.
type MiddlewareOptions struct {
	TracerProvider *sdktrace.TracerProvider
	Metrics        *Metrics
	AuditStore     *audit.Store
	ServerName     string
	SessionID      string
}

type inflightSpan struct {
	span            trace.Span
	traceID         string
	sessionID       string
	method          string
	toolName        string
	argsSHA256      string
	requestOverhead time.Duration
	startedAt       time.Time
}

// InstrumentedMiddleware wraps any transport.Middleware pipeline to emit OTel
// spans, W3C traceparent propagation, Prometheus metrics, and hash-chained
// SQLite audit rows uniformly across both stdio and Streamable HTTP transports.
type InstrumentedMiddleware struct {
	next       transport.Middleware
	tracer     trace.Tracer
	metrics    *Metrics
	auditStore *audit.Store
	serverName string
	sessionID  string

	mu       sync.Mutex
	inflight map[string]*inflightSpan
	redacts  map[string]map[string]int
}

// WrapMiddleware wraps next with OTel tracing, Prometheus metrics, and SQLite audit logging.
func WrapMiddleware(next transport.Middleware, opts MiddlewareOptions) *InstrumentedMiddleware {
	if next == nil {
		next = transport.Hooks{}
	}
	var tr trace.Tracer
	if opts.TracerProvider != nil {
		tr = opts.TracerProvider.Tracer(tracerName)
	} else {
		tr = trace.NewNoopTracerProvider().Tracer(tracerName)
	}
	return &InstrumentedMiddleware{
		next:       next,
		tracer:     tr,
		metrics:    opts.Metrics,
		auditStore: opts.AuditStore,
		serverName: opts.ServerName,
		sessionID:  opts.SessionID,
		inflight:   make(map[string]*inflightSpan),
		redacts:    make(map[string]map[string]int),
	}
}

// RecordResponseRedactions attaches per-category redaction counts for an
// in-flight request ID (invoked by redactor.MiddlewareOptions.OnRedaction).
func (m *InstrumentedMiddleware) RecordResponseRedactions(reqID string, counts map[string]int) {
	if m == nil || len(counts) == 0 {
		return
	}
	m.metrics.RecordRedactions(counts)
	if reqID == "" {
		return
	}
	m.mu.Lock()
	existing := m.redacts[reqID]
	if existing == nil {
		existing = make(map[string]int, len(counts))
		m.redacts[reqID] = existing
	}
	for k, v := range counts {
		existing[k] += v
	}
	m.mu.Unlock()
}

// OnClientMessage starts the request span (extracting params._meta.traceparent),
// runs the wrapped security pipeline, records metrics & audit entries for blocked
// calls, and injects traceparent into forwarded requests.
func (m *InstrumentedMiddleware) OnClientMessage(ctx context.Context, msg *protocol.Message) (transport.Decision, *protocol.Message, error) {
	if msg == nil {
		return m.next.OnClientMessage(ctx, msg)
	}

	reqStart := time.Now()
	// Extract W3C traceparent from params._meta when present (falls back to HTTP parent ctx).
	parentCtx := ExtractContextFromMessage(ctx, msg)

	sessionID := m.sessionID
	if id, ok := transport.RequestIdentityFromContext(ctx); ok && id.SessionID != "" {
		sessionID = id.SessionID
	}

	toolName := ""
	argsHash := ""
	if msg.Method == protocol.MethodToolsCall {
		if params, err := msg.ParseToolCallParams(); err == nil {
			toolName = params.Name
			argsHash = audit.HashRawArgs(params.Arguments)
		}
	}

	spanName := "mcp." + msg.Method
	if msg.Method == "" {
		spanName = "mcp.message"
	}
	spanCtx, span := m.tracer.Start(parentCtx, spanName,
		trace.WithSpanKind(trace.SpanKindServer),
		trace.WithAttributes(
			attribute.String(AttrMCPMethodName, msg.Method),
			attribute.String(AttrMCPToolName, toolName),
			attribute.String(AttrMCPSessionID, sessionID),
		),
	)

	traceID := ""
	if sc := span.SpanContext(); sc.IsValid() {
		traceID = sc.TraceID().String()
	}

	decision, respMsg, err := m.next.OnClientMessage(spanCtx, msg)
	overhead := time.Since(reqStart)

	if err != nil || decision != transport.DecisionAllow {
		decisionLabel, ruleID, sqlBlocked := classifyBlock(respMsg, err)
		span.SetAttributes(
			attribute.String(AttrFirewallDecision, decisionLabel),
			attribute.String(AttrFirewallRuleID, ruleID),
			attribute.Int(AttrFirewallRedacts, 0),
			attribute.Bool(AttrFirewallSQLBlock, sqlBlocked),
		)
		span.SetStatus(codes.Error, decisionLabel)
		span.End()

		m.metrics.RecordRequest(msg.Method, toolName, decisionLabel, ruleID, overhead)
		m.appendAudit(spanCtx, audit.Entry{
			SessionID:  sessionID,
			TraceID:    traceID,
			Server:     m.serverName,
			Method:     msg.Method,
			ToolName:   toolName,
			Decision:   decisionLabel,
			RuleID:     ruleID,
			LatencyMS:  float64(overhead.Microseconds()) / 1000.0,
			ArgsSHA256: argsHash,
		})
		return decision, respMsg, err
	}

	outMsg := msg
	if respMsg != nil {
		outMsg = respMsg
	}
	// Inject W3C traceparent into forwarded request _meta.
	outMsg = InjectContextIntoMessage(spanCtx, outMsg)

	if key, ok := outMsg.NormalizedID(); ok && outMsg.IsRequest() {
		m.mu.Lock()
		m.inflight[key] = &inflightSpan{
			span:            span,
			traceID:         traceID,
			sessionID:       sessionID,
			method:          msg.Method,
			toolName:        toolName,
			argsSHA256:      argsHash,
			requestOverhead: overhead,
			startedAt:       reqStart,
		}
		m.mu.Unlock()
	} else {
		// Notifications have no response; close span & record now.
		span.SetAttributes(
			attribute.String(AttrFirewallDecision, "ALLOW"),
			attribute.Int(AttrFirewallRedacts, 0),
			attribute.Bool(AttrFirewallSQLBlock, false),
		)
		span.End()
		m.metrics.RecordRequest(msg.Method, toolName, "ALLOW", "", overhead)
	}

	return transport.DecisionAllow, outMsg, nil
}

// OnServerMessage runs the wrapped response pipeline (poisoning/pinning +
// redaction), finalizes the correlated span, records Prometheus metrics, and
// writes the hash-chained audit entry.
func (m *InstrumentedMiddleware) OnServerMessage(ctx context.Context, origReq *protocol.Message, msg *protocol.Message) (*protocol.Message, error) {
	respStart := time.Now()

	var (
		key  string
		inFl *inflightSpan
	)
	if msg != nil && msg.IsResponse() {
		if k, ok := msg.NormalizedID(); ok {
			key = k
			m.mu.Lock()
			inFl = m.inflight[key]
			delete(m.inflight, key)
			m.mu.Unlock()
		}
	}

	callCtx := ctx
	if inFl != nil {
		callCtx = trace.ContextWithSpan(ctx, inFl.span)
	}

	outMsg, err := m.next.OnServerMessage(callCtx, origReq, msg)
	respOverhead := time.Since(respStart)

	var redactCounts map[string]int
	if key != "" {
		m.mu.Lock()
		redactCounts = m.redacts[key]
		delete(m.redacts, key)
		m.mu.Unlock()
	}
	// Also inspect response text for deterministic [REDACTED:...] markers when
	// redactor ran inside the chain without explicit per-ID hook.
	if len(redactCounts) == 0 && outMsg != nil && len(outMsg.Result) > 0 && bytes.Contains(outMsg.Result, []byte("[REDACTED:")) {
		redactCounts = countRedactionPlaceholders(outMsg.Result)
		if len(redactCounts) > 0 {
			m.metrics.RecordRedactions(redactCounts)
		}
	}

	totalRedacts := 0
	for _, n := range redactCounts {
		totalRedacts += n
	}

	if inFl != nil {
		decisionLabel := "ALLOW"
		ruleID := ""
		if err != nil {
			decisionLabel = "DENY"
			ruleID = "response-blocked"
			inFl.span.SetStatus(codes.Error, err.Error())
		}
		totalOverhead := inFl.requestOverhead + respOverhead
		inFl.span.SetAttributes(
			attribute.String(AttrFirewallDecision, decisionLabel),
			attribute.String(AttrFirewallRuleID, ruleID),
			attribute.Int(AttrFirewallRedacts, totalRedacts),
			attribute.Bool(AttrFirewallSQLBlock, false),
		)
		inFl.span.End()

		m.metrics.RecordRequest(inFl.method, inFl.toolName, decisionLabel, ruleID, totalOverhead)
		m.appendAudit(callCtx, audit.Entry{
			SessionID:       inFl.sessionID,
			TraceID:         inFl.traceID,
			Server:          m.serverName,
			Method:          inFl.method,
			ToolName:        inFl.toolName,
			Decision:        decisionLabel,
			RuleID:          ruleID,
			RedactionCounts: redactCounts,
			LatencyMS:       float64(time.Since(inFl.startedAt).Microseconds()) / 1000.0,
			ArgsSHA256:      inFl.argsSHA256,
		})
	}

	return outMsg, err
}

func (m *InstrumentedMiddleware) appendAudit(ctx context.Context, entry audit.Entry) {
	if m.auditStore == nil {
		return
	}
	_, _ = m.auditStore.Append(ctx, entry)
}

func classifyBlock(resp *protocol.Message, err error) (decision string, ruleID string, sqlBlocked bool) {
	decision = "DENY"
	if resp == nil || resp.Error == nil {
		if err != nil {
			return "DENY", "internal-error", false
		}
		return decision, "", false
	}

	switch resp.Error.Code {
	case protocol.ErrApprovalTimeout:
		decision = "TIMED_OUT"
	case protocol.ErrRateLimited:
		decision = "RATE_LIMITED"
	case protocol.ErrToolPoisoning:
		decision = "POISON_BLOCKED"
	default:
		decision = "DENY"
	}

	if len(resp.Error.Data) > 0 {
		var data map[string]any
		if uErr := json.Unmarshal(resp.Error.Data, &data); uErr == nil {
			if r, ok := data["rule_id"].(string); ok {
				ruleID = r
			}
			if v, ok := data["sql_violations"]; ok && v != nil {
				sqlBlocked = true
			}
		}
	}
	if !sqlBlocked && strings.Contains(strings.ToLower(resp.Error.Message), "sql") {
		sqlBlocked = true
	}
	return decision, ruleID, sqlBlocked
}

func countRedactionPlaceholders(raw []byte) map[string]int {
	const prefix = "[REDACTED:"
	s := string(raw)
	counts := make(map[string]int)
	for {
		idx := strings.Index(s, prefix)
		if idx < 0 {
			break
		}
		s = s[idx+len(prefix):]
		end := strings.IndexByte(s, ']')
		if end <= 0 || end > 32 {
			continue
		}
		cat := s[:end]
		counts[cat]++
		s = s[end+1:]
	}
	if len(counts) == 0 {
		return nil
	}
	return counts
}
