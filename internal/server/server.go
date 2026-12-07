package server

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"github.com/Aksh9203/aegis-mcp/internal/approval"
	"github.com/Aksh9203/aegis-mcp/internal/audit"
	"github.com/Aksh9203/aegis-mcp/internal/inspector"
	"github.com/Aksh9203/aegis-mcp/internal/policy"
	"github.com/Aksh9203/aegis-mcp/web"
)

// DefaultAddr binds the control plane strictly to localhost for security.
const DefaultAddr = "127.0.0.1:8787"

// Version reported by GET /api/health.
const Version = "0.6.0"

// Config configures the embedded HTTP + WebSocket control-plane server.
type Config struct {
	Addr           string
	AuthToken      string
	Broker         *approval.Broker
	Hub            *approval.EventHub
	AuditStore     *audit.Store
	MetricsHandler http.Handler
	PolicySnapshot func() *policy.PolicyConfig
	PinnedTools    func() []inspector.PinnedToolView
	StaticFS       fs.FS
	Logger         *slog.Logger
}

// Server serves the HITL approval REST API, live WebSocket event stream, and
// embedded React dashboard SPA from a single Go binary.
type Server struct {
	cfg       Config
	logger    *slog.Logger
	startedAt time.Time
	httpSrv   *http.Server
	staticFS  fs.FS

	mu       sync.Mutex
	listener net.Listener
	addr     string

	stopCh   chan struct{}
	stopOnce sync.Once
	wsWG     sync.WaitGroup
}

// New creates a control-plane Server configured from cfg.
func New(cfg Config) (*Server, error) {
	if cfg.Addr == "" {
		cfg.Addr = DefaultAddr
	}
	if cfg.Hub == nil {
		if cfg.Broker != nil {
			cfg.Hub = cfg.Broker.Hub()
		} else {
			cfg.Hub = approval.NewEventHub(approval.DefaultTrafficBufferSize)
		}
	}
	if cfg.Broker == nil {
		cfg.Broker = approval.NewBroker(approval.DefaultApprovalTimeout, cfg.Hub)
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}

	staticFS := cfg.StaticFS
	if staticFS == nil {
		sub, err := fs.Sub(web.DistFS, "dist")
		if err != nil {
			return nil, fmt.Errorf("server: open embedded web/dist: %w", err)
		}
		staticFS = sub
	}

	s := &Server{
		cfg:       cfg,
		logger:    logger,
		startedAt: time.Now().UTC(),
		staticFS:  staticFS,
		stopCh:    make(chan struct{}),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/health", s.handleHealth)
	mux.HandleFunc("GET /api/approvals/pending", s.withAuth(s.handleListPending))
	mux.HandleFunc("POST /api/approvals/{id}/decision", s.withAuth(s.handleDecision))
	mux.HandleFunc("GET /api/events", s.withAuth(s.handleEvents))
	mux.HandleFunc("GET /api/audit", s.withAuth(s.handleAudit))
	mux.HandleFunc("GET /api/audit/verify", s.withAuth(s.handleAuditVerify))
	mux.HandleFunc("GET /api/policy", s.withAuth(s.handlePolicy))
	mux.HandleFunc("GET /ws", s.withAuth(s.handleWS))
	if cfg.MetricsHandler != nil {
		mux.Handle("GET /metrics", cfg.MetricsHandler)
	}
	mux.Handle("/", s.spaHandler())

	s.httpSrv = &http.Server{
		Addr:              cfg.Addr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}

	return s, nil
}

// Start binds the TCP listener synchronously and begins serving HTTP/WS in a
// background goroutine. Returns the actual bound address (useful for :0 tests).
func (s *Server) Start() (string, error) {
	ln, err := net.Listen("tcp", s.cfg.Addr)
	if err != nil {
		return "", fmt.Errorf("server: listen on %s: %w", s.cfg.Addr, err)
	}

	s.mu.Lock()
	s.listener = ln
	s.addr = ln.Addr().String()
	s.mu.Unlock()

	go func() {
		if err := s.httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.logger.Error("control plane HTTP server exited unexpectedly", "error", err)
		}
	}()

	s.logger.Info("control plane listening",
		"addr", s.addr,
		"url", "http://"+s.addr,
		"auth_enabled", s.cfg.AuthToken != "",
	)
	return s.addr, nil
}

// Addr returns the bound listen address once Start has succeeded.
func (s *Server) Addr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.addr
}

// Shutdown gracefully closes active WebSockets and stops the HTTP server.
func (s *Server) Shutdown(ctx context.Context) error {
	s.stopOnce.Do(func() {
		close(s.stopCh)
	})
	err := s.httpSrv.Shutdown(ctx)
	s.wsWG.Wait()
	return err
}

func (s *Server) withAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.cfg.AuthToken != "" && !s.isAuthorized(r) {
			writeJSON(w, http.StatusUnauthorized, map[string]any{
				"error": "unauthorized: valid bearer token required",
			})
			return
		}
		next(w, r)
	}
}

func (s *Server) isAuthorized(r *http.Request) bool {
	expected := []byte(s.cfg.AuthToken)
	authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
	if strings.HasPrefix(strings.ToLower(authHeader), "bearer ") {
		provided := []byte(strings.TrimSpace(authHeader[7:]))
		if subtle.ConstantTimeCompare(provided, expected) == 1 {
			return true
		}
	}
	// Allow ?token= query parameter for browser WebSocket upgrades.
	if qToken := strings.TrimSpace(r.URL.Query().Get("token")); qToken != "" {
		if subtle.ConstantTimeCompare([]byte(qToken), expected) == 1 {
			return true
		}
	}
	return false
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	var (
		policyLoaded  bool
		defaultAction string
		ruleCount     int
	)
	if s.cfg.PolicySnapshot != nil {
		if cfg := s.cfg.PolicySnapshot(); cfg != nil {
			policyLoaded = true
			defaultAction = string(cfg.DefaultAction)
			ruleCount = len(cfg.Rules)
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"status":            "ok",
		"version":           Version,
		"uptime_seconds":    int64(time.Since(s.startedAt).Seconds()),
		"pending_approvals": s.cfg.Broker.PendingCount(),
		"auth_required":     s.cfg.AuthToken != "",
		"policy_loaded":     policyLoaded,
		"default_action":    defaultAction,
		"rule_count":        ruleCount,
		"audit_enabled":     s.cfg.AuditStore != nil,
	})
}

func (s *Server) handleListPending(w http.ResponseWriter, _ *http.Request) {
	pending := s.cfg.Broker.ListPending()
	if pending == nil {
		pending = []approval.PendingApproval{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"pending": pending,
	})
}

type decisionPayload struct {
	Decision string `json:"decision"`
	Reason   string `json:"reason"`
	Operator string `json:"operator"`
}

func (s *Server) handleDecision(w http.ResponseWriter, r *http.Request) {
	approvalID := strings.TrimSpace(r.PathValue("id"))
	if approvalID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "missing approval id"})
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, 64*1024))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "failed to read request body"})
		return
	}
	var payload decisionPayload
	if err := json.Unmarshal(body, &payload); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": fmt.Sprintf("invalid JSON body: %v", err)})
		return
	}

	decType, err := approval.ParseDecisionType(payload.Decision)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}

	operator := strings.TrimSpace(payload.Operator)
	if operator == "" {
		operator = "local-operator"
	}

	decision, err := s.cfg.Broker.Resolve(approvalID, decType, payload.Reason, operator)
	if err != nil {
		switch {
		case errors.Is(err, approval.ErrApprovalNotFound):
			writeJSON(w, http.StatusNotFound, map[string]any{"error": err.Error()})
		case errors.Is(err, approval.ErrAlreadyResolved):
			writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		default:
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		}
		return
	}

	writeJSON(w, http.StatusOK, decision)
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	limit := 200
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 {
			if parsed > 1000 {
				parsed = 1000
			}
			limit = parsed
		}
	}
	events := s.cfg.Hub.RecentTraffic(limit)
	if events == nil {
		events = []approval.TrafficEvent{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"events": events,
	})
}

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	if s.cfg.AuditStore == nil {
		writeJSON(w, http.StatusOK, audit.QueryPage{
			Entries: []audit.Entry{},
			Total:   0,
			Limit:   50,
			Offset:  0,
		})
		return
	}

	q := r.URL.Query()
	limit, _ := strconv.Atoi(strings.TrimSpace(q.Get("limit")))
	offset, _ := strconv.Atoi(strings.TrimSpace(q.Get("offset")))

	page, err := s.cfg.AuditStore.Query(r.Context(), audit.QueryFilter{
		SessionID: q.Get("session_id"),
		ToolName:  q.Get("tool"),
		Decision:  q.Get("decision"),
		RuleID:    q.Get("rule_id"),
		Search:    q.Get("q"),
		Limit:     limit,
		Offset:    offset,
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	if page.Entries == nil {
		page.Entries = []audit.Entry{}
	}
	writeJSON(w, http.StatusOK, page)
}

func (s *Server) handleAuditVerify(w http.ResponseWriter, r *http.Request) {
	if s.cfg.AuditStore == nil {
		writeJSON(w, http.StatusOK, audit.VerifyResult{
			Valid:     true,
			TotalRows: 0,
			Reason:    "audit store not enabled",
		})
		return
	}
	res, err := s.cfg.AuditStore.Verify(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	status := http.StatusOK
	if !res.Valid {
		status = http.StatusConflict
	}
	writeJSON(w, status, res)
}

func (s *Server) handlePolicy(w http.ResponseWriter, _ *http.Request) {
	var cfg *policy.PolicyConfig
	if s.cfg.PolicySnapshot != nil {
		cfg = s.cfg.PolicySnapshot()
	}
	var pinned []inspector.PinnedToolView
	if s.cfg.PinnedTools != nil {
		pinned = s.cfg.PinnedTools()
	}
	if pinned == nil {
		pinned = []inspector.PinnedToolView{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"policy":       cfg,
		"pinned_tools": pinned,
	})
}

var wsUpgrader = websocket.Upgrader{
	ReadBufferSize:  1024,
	WriteBufferSize: 4096,
	CheckOrigin: func(r *http.Request) bool {
		origin := strings.TrimSpace(r.Header.Get("Origin"))
		if origin == "" {
			return true
		}
		u, err := url.Parse(origin)
		if err != nil {
			return false
		}
		host := strings.ToLower(u.Hostname())
		return host == "localhost" || host == "127.0.0.1" || host == "::1"
	},
}

func (s *Server) handleWS(w http.ResponseWriter, r *http.Request) {
	conn, err := wsUpgrader.Upgrade(w, r, nil)
	if err != nil {
		s.logger.Warn("websocket upgrade failed", "error", err)
		return
	}

	s.wsWG.Add(1)
	defer s.wsWG.Done()
	defer conn.Close()

	evCh, unsubscribe := s.cfg.Hub.Subscribe()
	defer unsubscribe()

	// Drain client frames/close signals in a dedicated reader goroutine so
	// client disconnects promptly tear down the writer loop.
	clientClosed := make(chan struct{})
	go func() {
		defer close(clientClosed)
		conn.SetReadLimit(4096)
		for {
			if _, _, err := conn.ReadMessage(); err != nil {
				return
			}
		}
	}()

	pingTicker := time.NewTicker(25 * time.Second)
	defer pingTicker.Stop()

	for {
		select {
		case <-s.stopCh:
			_ = conn.WriteControl(websocket.CloseMessage,
				websocket.FormatCloseMessage(websocket.CloseGoingAway, "server shutting down"),
				time.Now().Add(time.Second))
			return

		case <-clientClosed:
			return

		case <-pingTicker.C:
			_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if err := conn.WriteMessage(websocket.PingMessage, nil); err != nil {
				return
			}

		case ev, ok := <-evCh:
			if !ok {
				return
			}
			_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if err := conn.WriteJSON(ev); err != nil {
				return
			}
		}
	}
}

func (s *Server) spaHandler() http.Handler {
	fileServer := http.FileServer(http.FS(s.staticFS))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") || r.URL.Path == "/ws" {
			http.NotFound(w, r)
			return
		}

		cleanPath := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
		if cleanPath == "" || cleanPath == "." {
			cleanPath = "index.html"
		}

		// Serve static asset directly if it exists in web/dist; otherwise fall back to index.html for SPA routing.
		if f, err := s.staticFS.Open(cleanPath); err == nil {
			info, statErr := f.Stat()
			_ = f.Close()
			if statErr == nil && !info.IsDir() {
				fileServer.ServeHTTP(w, r)
				return
			}
		}

		indexBytes, err := fs.ReadFile(s.staticFS, "index.html")
		if err != nil {
			http.Error(w, "dashboard assets unavailable", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(indexBytes)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
