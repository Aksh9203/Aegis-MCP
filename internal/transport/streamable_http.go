package transport

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Aksh9203/aegis-mcp/internal/protocol"
)

// HeaderMCPSessionID is the standard MCP Streamable HTTP session header.
const HeaderMCPSessionID = "Mcp-Session-Id"

// RequestIdentity carries authenticated subject/role and session ID extracted
// from inbound HTTP requests (e.g., JWT/Bearer auth + Mcp-Session-Id) into the
// shared middleware pipeline so CEL policies can evaluate session.role.
type RequestIdentity struct {
	Subject   string
	Role      string
	SessionID string
}

type identityContextKey struct{}

// WithRequestIdentity attaches RequestIdentity to ctx.
func WithRequestIdentity(ctx context.Context, id RequestIdentity) context.Context {
	return context.WithValue(ctx, identityContextKey{}, id)
}

// RequestIdentityFromContext retrieves RequestIdentity from ctx if present.
func RequestIdentityFromContext(ctx context.Context) (RequestIdentity, bool) {
	if ctx == nil {
		return RequestIdentity{}, false
	}
	id, ok := ctx.Value(identityContextKey{}).(RequestIdentity)
	return id, ok
}

// HTTPAuthConfig configures optional inbound JWT (HS256) or static Bearer
// authentication on the Streamable HTTP proxy.
type HTTPAuthConfig struct {
	JWTSecret    string
	StaticTokens map[string]RequestIdentity
}

// Enabled reports whether inbound authentication is enforced.
func (a HTTPAuthConfig) Enabled() bool {
	return strings.TrimSpace(a.JWTSecret) != "" || len(a.StaticTokens) > 0
}

// StreamableHTTPConfig configures StreamableHTTPProxy.
type StreamableHTTPConfig struct {
	ListenAddr       string
	UpstreamURL      string
	EndpointPath     string
	MaxFrameSize     int
	Auth             HTTPAuthConfig
	Middleware       Middleware
	Middlewares      []Middleware
	MetricsHandler   http.Handler
	HTTPClient       *http.Client
	Logger           *slog.Logger
	ExtractTraceHTTP func(ctx context.Context, h http.Header) context.Context
	InjectTraceHTTP  func(ctx context.Context, h http.Header)
}

// StreamableHTTPProxy reverse-proxies MCP Streamable HTTP traffic (POST/GET/DELETE /mcp)
// through the exact same Middleware pipeline used by StdioProxy, supporting both
// application/json and text/event-stream (SSE) upstream responses.
type StreamableHTTPProxy struct {
	cfg         StreamableHTTPConfig
	upstreamURL *url.URL
	mw          Middleware
	client      *http.Client
	logger      *slog.Logger
	handler     http.Handler
	httpSrv     *http.Server

	mu       sync.Mutex
	listener net.Listener
	addr     string
}

// NewStreamableHTTPProxy validates cfg and constructs a StreamableHTTPProxy.
func NewStreamableHTTPProxy(cfg StreamableHTTPConfig) (*StreamableHTTPProxy, error) {
	if strings.TrimSpace(cfg.UpstreamURL) == "" {
		return nil, errors.New("transport: upstream URL is required for serve-http")
	}
	parsedUpstream, err := url.Parse(strings.TrimSpace(cfg.UpstreamURL))
	if err != nil || (parsedUpstream.Scheme != "http" && parsedUpstream.Scheme != "https") || parsedUpstream.Host == "" {
		return nil, fmt.Errorf("transport: invalid upstream URL %q (expected http:// or https://)", cfg.UpstreamURL)
	}
	if strings.TrimSpace(cfg.ListenAddr) == "" {
		cfg.ListenAddr = ":8090"
	}
	if strings.TrimSpace(cfg.EndpointPath) == "" {
		cfg.EndpointPath = "/mcp"
	}
	if cfg.MaxFrameSize <= 0 {
		cfg.MaxFrameSize = protocol.DefaultMaxFrameSize
	}

	var chain []Middleware
	if cfg.Middleware != nil {
		chain = append(chain, cfg.Middleware)
	}
	chain = append(chain, cfg.Middlewares...)
	mw := Chain(chain...)

	client := cfg.HTTPClient
	if client == nil {
		// No global request timeout so long-lived SSE streams are never truncated prematurely.
		client = &http.Client{
			Transport: &http.Transport{
				Proxy:                 http.ProxyFromEnvironment,
				DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
				ResponseHeaderTimeout: 30 * time.Second,
			},
		}
	}

	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}

	p := &StreamableHTTPProxy{
		cfg:         cfg,
		upstreamURL: parsedUpstream,
		mw:          mw,
		client:      client,
		logger:      logger,
	}

	mux := http.NewServeMux()
	mux.HandleFunc(cfg.EndpointPath, p.handleMCP)
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok","transport":"streamable-http"}` + "\n"))
	})
	if cfg.MetricsHandler != nil {
		mux.Handle("GET /metrics", cfg.MetricsHandler)
	}

	p.handler = mux
	p.httpSrv = &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}

	return p, nil
}

// Handler returns the HTTP handler (useful for httptest.NewServer).
func (p *StreamableHTTPProxy) Handler() http.Handler {
	return p.handler
}

// Start binds the TCP listener and begins serving Streamable HTTP requests.
func (p *StreamableHTTPProxy) Start() (string, error) {
	ln, err := net.Listen("tcp", p.cfg.ListenAddr)
	if err != nil {
		return "", fmt.Errorf("transport: listen on %s: %w", p.cfg.ListenAddr, err)
	}
	p.mu.Lock()
	p.listener = ln
	p.addr = ln.Addr().String()
	p.mu.Unlock()

	go func() {
		if err := p.httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			p.logger.Error("streamable HTTP proxy exited unexpectedly", "error", err)
		}
	}()

	p.logger.Info("streamable HTTP proxy listening",
		"addr", p.addr,
		"endpoint", p.cfg.EndpointPath,
		"upstream", p.upstreamURL.String(),
		"auth_enabled", p.cfg.Auth.Enabled(),
	)
	return p.addr, nil
}

// Addr returns the bound address once Start has succeeded.
func (p *StreamableHTTPProxy) Addr() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.addr
}

// Shutdown gracefully stops the HTTP proxy server.
func (p *StreamableHTTPProxy) Shutdown(ctx context.Context) error {
	return p.httpSrv.Shutdown(ctx)
}

func (p *StreamableHTTPProxy) handleMCP(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if p.cfg.ExtractTraceHTTP != nil {
		ctx = p.cfg.ExtractTraceHTTP(ctx, r.Header)
	}

	// Authenticate inbound request if JWT/Bearer auth is configured (fail-closed).
	var ident RequestIdentity
	if p.cfg.Auth.Enabled() {
		authID, err := p.authenticateRequest(r)
		if err != nil {
			p.logger.Warn("rejected unauthenticated Streamable HTTP request", "error", err)
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
			return
		}
		ident = authID
	}

	if sessID := strings.TrimSpace(r.Header.Get(HeaderMCPSessionID)); sessID != "" {
		ident.SessionID = sessID
	}
	if ident.SessionID != "" || ident.Role != "" || ident.Subject != "" {
		ctx = WithRequestIdentity(ctx, ident)
	}

	switch r.Method {
	case http.MethodPost:
		p.handlePostMCP(ctx, w, r)
	case http.MethodGet:
		p.handleGetMCP(ctx, w, r)
	case http.MethodDelete:
		p.handleDeleteMCP(ctx, w, r)
	default:
		w.Header().Set("Allow", "POST, GET, DELETE")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (p *StreamableHTTPProxy) handlePostMCP(ctx context.Context, w http.ResponseWriter, r *http.Request) {
	// Enforce MaxFrameSize to prevent unbounded request body memory consumption.
	limited := io.LimitReader(r.Body, int64(p.cfg.MaxFrameSize)+1)
	body, err := io.ReadAll(limited)
	if err != nil {
		writeRPCJSON(w, http.StatusBadRequest, protocol.NewErrorResponse(nil, protocol.ErrParse, "failed to read request body", nil))
		return
	}
	if len(body) > p.cfg.MaxFrameSize {
		writeRPCJSON(w, http.StatusRequestEntityTooLarge, protocol.NewErrorResponse(nil, protocol.ErrInvalidRequest, "JSON-RPC frame exceeds maximum allowed size", nil))
		return
	}

	var msg protocol.Message
	if err := json.Unmarshal(body, &msg); err != nil || msg.JSONRPC != protocol.JSONRPCVersion {
		writeRPCJSON(w, http.StatusBadRequest, protocol.NewErrorResponse(nil, protocol.ErrParse, "parse error: malformed JSON-RPC 2.0 frame", nil))
		return
	}

	// Run shared request middleware pipeline with panic recovery (fail-closed).
	decision, modMsg, mwErr := p.invokeClientHook(ctx, &msg)
	if mwErr != nil || decision != DecisionAllow {
		reason := "request denied by AegisMCP policy"
		if mwErr != nil {
			reason = fmt.Sprintf("policy evaluation failed (fail-closed): %v", mwErr)
		}
		if msg.IsNotification() {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		denyResp := modMsg
		if denyResp == nil || !denyResp.IsResponse() {
			denyResp = protocol.NewPolicyDeniedError(msg.ID, reason, nil)
		}
		writeRPCJSON(w, http.StatusOK, denyResp)
		return
	}

	forwardMsg := &msg
	if modMsg != nil {
		forwardMsg = modMsg
	}
	origReq := forwardMsg.Clone()

	forwardBytes, err := json.Marshal(forwardMsg)
	if err != nil {
		writeRPCJSON(w, http.StatusInternalServerError, protocol.NewErrorResponse(msg.ID, protocol.ErrInternal, "failed to marshal forwarded request", nil))
		return
	}

	upReq, err := http.NewRequestWithContext(ctx, http.MethodPost, p.upstreamURL.String(), bytes.NewReader(forwardBytes))
	if err != nil {
		writeRPCJSON(w, http.StatusBadGateway, protocol.NewErrorResponse(msg.ID, protocol.ErrInternal, "failed to construct upstream request", nil))
		return
	}
	upReq.Header.Set("Content-Type", "application/json")
	if accept := r.Header.Get("Accept"); accept != "" {
		upReq.Header.Set("Accept", accept)
	} else {
		upReq.Header.Set("Accept", "application/json, text/event-stream")
	}
	copyMCPHeaders(r.Header, upReq.Header)
	if p.cfg.InjectTraceHTTP != nil {
		p.cfg.InjectTraceHTTP(ctx, upReq.Header)
	}

	upResp, err := p.client.Do(upReq)
	if err != nil {
		p.logger.Warn("upstream POST failed", "error", err)
		writeRPCJSON(w, http.StatusBadGateway, protocol.NewErrorResponse(msg.ID, protocol.ErrInternal, fmt.Sprintf("upstream MCP server error: %v", err), nil))
		return
	}
	defer upResp.Body.Close()

	if sessID := upResp.Header.Get(HeaderMCPSessionID); sessID != "" {
		w.Header().Set(HeaderMCPSessionID, sessID)
	}

	// Notification / empty 202 Accepted response.
	if upResp.StatusCode == http.StatusAccepted || upResp.StatusCode == http.StatusNoContent {
		w.WriteHeader(upResp.StatusCode)
		return
	}

	contentType := strings.ToLower(upResp.Header.Get("Content-Type"))
	if strings.Contains(contentType, "text/event-stream") {
		p.streamSSE(ctx, w, upResp.Body, origReq)
		return
	}

	// Standard application/json response.
	respLimited := io.LimitReader(upResp.Body, int64(p.cfg.MaxFrameSize)+1)
	respBody, err := io.ReadAll(respLimited)
	if err != nil {
		writeRPCJSON(w, http.StatusBadGateway, protocol.NewPolicyDeniedError(msg.ID, "failed to read upstream response (fail-closed)", nil))
		return
	}
	if len(respBody) > p.cfg.MaxFrameSize {
		writeRPCJSON(w, http.StatusBadGateway, protocol.NewPolicyDeniedError(msg.ID, "upstream response exceeds max frame size (fail-closed)", nil))
		return
	}
	if len(bytes.TrimSpace(respBody)) == 0 {
		w.WriteHeader(upResp.StatusCode)
		return
	}

	var respMsg protocol.Message
	if err := json.Unmarshal(respBody, &respMsg); err != nil {
		// Fail closed: never forward unparseable upstream response bytes.
		writeRPCJSON(w, http.StatusBadGateway, protocol.NewPolicyDeniedError(msg.ID, "invalid JSON-RPC response from upstream (fail-closed)", nil))
		return
	}

	outMsg, srvErr := p.invokeServerHook(ctx, origReq, &respMsg)
	if srvErr != nil {
		errResp := outMsg
		if errResp == nil || !errResp.IsResponse() || errResp.Error == nil {
			errResp = protocol.NewPolicyDeniedError(msg.ID, fmt.Sprintf("upstream response blocked (fail-closed): %v", srvErr), nil)
		}
		writeRPCJSON(w, http.StatusOK, errResp)
		return
	}
	if outMsg == nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}

	writeRPCJSON(w, upResp.StatusCode, outMsg)
}

func (p *StreamableHTTPProxy) handleGetMCP(ctx context.Context, w http.ResponseWriter, r *http.Request) {
	upReq, err := http.NewRequestWithContext(ctx, http.MethodGet, p.upstreamURL.String(), nil)
	if err != nil {
		http.Error(w, "failed to build upstream GET request", http.StatusBadGateway)
		return
	}
	upReq.Header.Set("Accept", "text/event-stream")
	copyMCPHeaders(r.Header, upReq.Header)
	if p.cfg.InjectTraceHTTP != nil {
		p.cfg.InjectTraceHTTP(ctx, upReq.Header)
	}

	upResp, err := p.client.Do(upReq)
	if err != nil {
		http.Error(w, fmt.Sprintf("upstream GET failed: %v", err), http.StatusBadGateway)
		return
	}
	defer upResp.Body.Close()

	if sessID := upResp.Header.Get(HeaderMCPSessionID); sessID != "" {
		w.Header().Set(HeaderMCPSessionID, sessID)
	}
	if upResp.StatusCode != http.StatusOK {
		w.WriteHeader(upResp.StatusCode)
		_, _ = io.Copy(w, io.LimitReader(upResp.Body, int64(p.cfg.MaxFrameSize)))
		return
	}

	p.streamSSE(ctx, w, upResp.Body, nil)
}

func (p *StreamableHTTPProxy) handleDeleteMCP(ctx context.Context, w http.ResponseWriter, r *http.Request) {
	upReq, err := http.NewRequestWithContext(ctx, http.MethodDelete, p.upstreamURL.String(), nil)
	if err != nil {
		http.Error(w, "failed to build upstream DELETE request", http.StatusBadGateway)
		return
	}
	copyMCPHeaders(r.Header, upReq.Header)
	if p.cfg.InjectTraceHTTP != nil {
		p.cfg.InjectTraceHTTP(ctx, upReq.Header)
	}

	upResp, err := p.client.Do(upReq)
	if err != nil {
		http.Error(w, fmt.Sprintf("upstream DELETE failed: %v", err), http.StatusBadGateway)
		return
	}
	defer upResp.Body.Close()

	if sessID := upResp.Header.Get(HeaderMCPSessionID); sessID != "" {
		w.Header().Set(HeaderMCPSessionID, sessID)
	}
	w.WriteHeader(upResp.StatusCode)
	_, _ = io.Copy(w, io.LimitReader(upResp.Body, int64(p.cfg.MaxFrameSize)))
}

// streamSSE reads an upstream text/event-stream using bufio.Reader (no 64KB
// bufio.Scanner truncation), passes every JSON-RPC data payload through the
// shared OnServerMessage middleware pipeline (poisoning/pinning + redactor),
// and flushes sanitized SSE frames immediately to the client.
func (p *StreamableHTTPProxy) streamSSE(ctx context.Context, w http.ResponseWriter, body io.Reader, origReq *protocol.Message) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)

	flusher, _ := w.(http.Flusher)
	if flusher != nil {
		flusher.Flush()
	}

	br := bufio.NewReaderSize(body, 64*1024)

	var (
		eventType string
		eventID   string
		dataLines []string
		dataSize  int
	)

	flushEvent := func() {
		if len(dataLines) == 0 {
			eventType = ""
			eventID = ""
			dataSize = 0
			return
		}

		payload := strings.Join(dataLines, "\n")
		curEvent := eventType
		curID := eventID
		eventType = ""
		eventID = ""
		dataLines = nil
		dataSize = 0

		trimmed := strings.TrimSpace(payload)
		if trimmed == "" {
			return
		}

		var sseMsg protocol.Message
		if err := json.Unmarshal([]byte(trimmed), &sseMsg); err == nil && sseMsg.JSONRPC == protocol.JSONRPCVersion {
			outMsg, srvErr := p.invokeServerHook(ctx, origReq, &sseMsg)
			if srvErr != nil {
				// Fail closed: replace blocked SSE payload with a JSON-RPC error frame.
				errResp := outMsg
				if errResp == nil || !errResp.IsResponse() || errResp.Error == nil {
					errResp = protocol.NewPolicyDeniedError(sseMsg.ID, fmt.Sprintf("upstream SSE response blocked (fail-closed): %v", srvErr), nil)
				}
				if b, mErr := json.Marshal(errResp); mErr == nil {
					writeSSEEvent(w, curEvent, curID, string(b))
					if flusher != nil {
						flusher.Flush()
					}
				}
				return
			}
			if outMsg == nil {
				return
			}
			outBytes, mErr := json.Marshal(outMsg)
			if mErr != nil {
				return
			}
			writeSSEEvent(w, curEvent, curID, string(outBytes))
			if flusher != nil {
				flusher.Flush()
			}
			return
		}

		// Non-JSON-RPC SSE heartbeat/keepalive event: only forward if safe (no JSON-RPC payload).
		// Fail closed if it looks like malformed JSON.
		if strings.HasPrefix(trimmed, "{") {
			p.logger.Warn("dropped malformed JSON SSE event from upstream (fail-closed)")
			return
		}
		writeSSEEvent(w, curEvent, curID, payload)
		if flusher != nil {
			flusher.Flush()
		}
	}

	for {
		if ctx.Err() != nil {
			return
		}
		line, err := br.ReadBytes('\n')
		if len(line) > 0 {
			s := strings.TrimRight(string(line), "\r\n")
			switch {
			case s == "":
				flushEvent()
			case strings.HasPrefix(s, ":"):
				// SSE comment / keepalive; ignore.
			case strings.HasPrefix(s, "event:"):
				eventType = strings.TrimSpace(strings.TrimPrefix(s, "event:"))
			case strings.HasPrefix(s, "id:"):
				eventID = strings.TrimSpace(strings.TrimPrefix(s, "id:"))
			case strings.HasPrefix(s, "data:"):
				chunk := strings.TrimPrefix(s, "data:")
				if strings.HasPrefix(chunk, " ") {
					chunk = chunk[1:]
				}
				dataSize += len(chunk)
				if dataSize > p.cfg.MaxFrameSize {
					p.logger.Error("dropped oversized SSE event from upstream (fail-closed)", "limit", p.cfg.MaxFrameSize)
					dataLines = nil
					dataSize = 0
					continue
				}
				dataLines = append(dataLines, chunk)
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				flushEvent()
			}
			return
		}
	}
}

func (p *StreamableHTTPProxy) invokeClientHook(ctx context.Context, msg *protocol.Message) (decision Decision, resp *protocol.Message, err error) {
	defer func() {
		if r := recover(); r != nil {
			decision = DecisionDeny
			resp = nil
			err = fmt.Errorf("panic in OnClientMessage: %v", r)
		}
	}()
	return p.mw.OnClientMessage(ctx, msg)
}

func (p *StreamableHTTPProxy) invokeServerHook(ctx context.Context, origReq *protocol.Message, msg *protocol.Message) (out *protocol.Message, err error) {
	defer func() {
		if r := recover(); r != nil {
			out = nil
			err = fmt.Errorf("panic in OnServerMessage: %v", r)
		}
	}()
	return p.mw.OnServerMessage(ctx, origReq, msg)
}

func (p *StreamableHTTPProxy) authenticateRequest(r *http.Request) (RequestIdentity, error) {
	authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
	if !strings.HasPrefix(strings.ToLower(authHeader), "bearer ") {
		return RequestIdentity{}, errors.New("missing Authorization: Bearer token")
	}
	token := strings.TrimSpace(authHeader[7:])
	if token == "" {
		return RequestIdentity{}, errors.New("empty bearer token")
	}

	// 1. Check static bearer tokens if configured.
	for staticTok, ident := range p.cfg.Auth.StaticTokens {
		if subtle.ConstantTimeCompare([]byte(token), []byte(staticTok)) == 1 {
			return ident, nil
		}
	}

	// 2. Verify HS256 JWT if JWTSecret is configured.
	if secret := strings.TrimSpace(p.cfg.Auth.JWTSecret); secret != "" {
		return VerifyHS256JWT(token, []byte(secret), time.Now())
	}

	return RequestIdentity{}, errors.New("invalid bearer token")
}

// VerifyHS256JWT validates a compact HS256 JWT using pure Go crypto/hmac + sha256,
// verifies exp/nbf timestamps, and extracts sub and role claims.
func VerifyHS256JWT(token string, secret []byte, now time.Time) (RequestIdentity, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return RequestIdentity{}, errors.New("malformed JWT")
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return RequestIdentity{}, errors.New("invalid JWT header encoding")
	}
	var header struct {
		Alg string `json:"alg"`
	}
	if err := json.Unmarshal(headerBytes, &header); err != nil || header.Alg != "HS256" {
		return RequestIdentity{}, errors.New("unsupported JWT algorithm (expected HS256)")
	}

	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(parts[0] + "." + parts[1]))
	expectedSig := mac.Sum(nil)

	providedSig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || subtle.ConstantTimeCompare(providedSig, expectedSig) != 1 {
		return RequestIdentity{}, errors.New("invalid JWT signature")
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return RequestIdentity{}, errors.New("invalid JWT payload encoding")
	}

	var claims struct {
		Sub   string   `json:"sub"`
		Role  string   `json:"role"`
		Roles []string `json:"roles"`
		Exp   *int64   `json:"exp"`
		Nbf   *int64   `json:"nbf"`
	}
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return RequestIdentity{}, errors.New("invalid JWT claims JSON")
	}

	unixNow := now.Unix()
	if claims.Exp != nil && unixNow >= *claims.Exp {
		return RequestIdentity{}, errors.New("JWT expired")
	}
	if claims.Nbf != nil && unixNow < *claims.Nbf {
		return RequestIdentity{}, errors.New("JWT not yet valid")
	}

	role := strings.TrimSpace(claims.Role)
	if role == "" && len(claims.Roles) > 0 {
		role = strings.TrimSpace(claims.Roles[0])
	}
	return RequestIdentity{
		Subject: strings.TrimSpace(claims.Sub),
		Role:    role,
	}, nil
}

func copyMCPHeaders(src, dst http.Header) {
	for _, key := range []string{HeaderMCPSessionID, "Last-Event-ID", "traceparent", "tracestate"} {
		if v := src.Get(key); v != "" {
			dst.Set(key, v)
		}
	}
}

func writeSSEEvent(w io.Writer, eventType, eventID, data string) {
	if eventType != "" {
		_, _ = fmt.Fprintf(w, "event: %s\n", eventType)
	}
	if eventID != "" {
		_, _ = fmt.Fprintf(w, "id: %s\n", eventID)
	}
	for _, line := range strings.Split(data, "\n") {
		_, _ = fmt.Fprintf(w, "data: %s\n", line)
	}
	_, _ = io.WriteString(w, "\n")
}

func writeRPCJSON(w http.ResponseWriter, status int, msg *protocol.Message) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(msg)
}
