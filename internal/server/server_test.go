package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/Aksh9203/aegis-mcp/internal/approval"
	"github.com/Aksh9203/aegis-mcp/internal/policy"
	"github.com/Aksh9203/aegis-mcp/internal/protocol"
	"github.com/Aksh9203/aegis-mcp/internal/server"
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

func TestServerAuthWebSocketAndSPA(t *testing.T) {
	hub := approval.NewEventHub(64)
	broker := approval.NewBroker(5*time.Second, hub)

	srv, err := server.New(server.Config{
		Addr:      "127.0.0.1:0",
		AuthToken: "super-secret-token",
		Broker:    broker,
		Hub:       hub,
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	addr, err := srv.Start()
	if err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()

	baseURL := "http://" + addr

	// 1. Health endpoint accessible and reports auth_required=true.
	resp, err := http.Get(baseURL + "/api/health")
	if err != nil {
		t.Fatalf("GET /api/health: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /api/health, got %d", resp.StatusCode)
	}

	// 2. Protected API rejects missing bearer token with 401.
	resp, err = http.Get(baseURL + "/api/approvals/pending")
	if err != nil {
		t.Fatalf("GET /api/approvals/pending: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without bearer token, got %d", resp.StatusCode)
	}

	// 3. Embedded SPA index.html served on root and SPA fallback routes.
	for _, route := range []string{"/", "/traffic", "/approvals/abc"} {
		resp, err := http.Get(baseURL + route)
		if err != nil {
			t.Fatalf("GET %s: %v", route, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `<div id="root">`) {
			t.Fatalf("expected embedded SPA HTML on %s, status=%d body=%q", route, resp.StatusCode, string(body))
		}
	}

	// 4. WebSocket receives live traffic.event when authenticated via ?token=.
	wsURL := "ws://" + addr + "/ws?token=super-secret-token"
	conn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("WS dial failed: %v", err)
	}
	defer conn.Close()

	hub.RecordTraffic(approval.TrafficEvent{
		ToolName: "query_db",
		Method:   protocol.MethodToolsCall,
		Status:   "ALLOW",
		RuleID:   "allow-query",
	})

	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	var env approval.Event
	if err := conn.ReadJSON(&env); err != nil {
		t.Fatalf("WS ReadJSON: %v", err)
	}
	if env.Type != approval.EventTraffic {
		t.Fatalf("expected traffic.event on WS, got %+v", env)
	}
}

func TestEndToEndHITLApprovalOverStdioProxyAndREST(t *testing.T) {
	mockBin := buildMockServer(t)
	callLogPath := filepath.Join(t.TempDir(), "hitl_calls.log")

	const policyYAML = `
version: "1"
default_action: deny
session_limits:
  max_calls_per_session: 50
  approval_timeout_seconds: 10
rules:
  - id: approve-delete-record
    description: Require operator approval before deleting records
    tool: "delete_record"
    action: require_approval
`

	cfg, err := policy.ParseConfig([]byte(policyYAML))
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	engine, err := policy.NewEngine(cfg)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	hub := approval.NewEventHub(128)
	broker := approval.NewBroker(10*time.Second, hub)
	srv, err := server.New(server.Config{
		Addr:   "127.0.0.1:0",
		Broker: broker,
		Hub:    hub,
		PolicySnapshot: func() *policy.PolicyConfig {
			return cfg
		},
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	addr, err := srv.Start()
	if err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()

	policyMW, err := policy.NewMiddleware(engine, nil, policy.MiddlewareOptions{
		SessionID:    "sess-hitl-e2e",
		Role:         "developer",
		ServerName:   "mockserver",
		ApprovalFunc: approval.NewPolicyApprovalFunc(broker),
		OnDecision: func(ev policy.DecisionEvent) {
			hub.RecordTraffic(approval.TrafficEvent{
				SessionID: ev.SessionID,
				Server:    ev.Server,
				Method:    protocol.MethodToolsCall,
				ToolName:  ev.ToolName,
				Status:    ev.Status,
				RuleID:    ev.RuleID,
				Reason:    ev.Reason,
			})
		},
	})
	if err != nil {
		t.Fatalf("NewMiddleware: %v", err)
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
		Middlewares: []transport.Middleware{policyMW},
	})
	if err != nil {
		t.Fatalf("NewStdioProxy: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	runDone := make(chan error, 1)
	go func() {
		err := proxy.Run(ctx)
		_ = clientOutW.Close()
		runDone <- err
	}()

	fw := protocol.NewFrameWriter(clientInW, protocol.DefaultMaxFrameSize)
	fr := protocol.NewFrameReader(clientOutR, protocol.DefaultMaxFrameSize)

	// Send delete_record -> pauses in-flight awaiting operator decision.
	if err := fw.WriteMessage(&protocol.Message{
		JSONRPC: protocol.JSONRPCVersion,
		ID:      json.RawMessage(`"hitl-1"`),
		Method:  protocol.MethodToolsCall,
		Params:  json.RawMessage(`{"name":"delete_record","arguments":{"table":"users","id":"42"}}`),
	}); err != nil {
		t.Fatalf("write delete_record: %v", err)
	}

	// Poll GET /api/approvals/pending until the paused call appears.
	baseURL := "http://" + addr
	var approvalID string
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		res, err := http.Get(baseURL + "/api/approvals/pending")
		if err == nil {
			var payload struct {
				Pending []approval.PendingApproval `json:"pending"`
			}
			_ = json.NewDecoder(res.Body).Decode(&payload)
			res.Body.Close()
			if len(payload.Pending) == 1 {
				approvalID = payload.Pending[0].ApprovalID
				if payload.Pending[0].ToolName != "delete_record" || payload.Pending[0].RemainingMS <= 0 {
					t.Fatalf("unexpected pending item: %+v", payload.Pending[0])
				}
				break
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	if approvalID == "" {
		t.Fatalf("paused delete_record never appeared on /api/approvals/pending")
	}

	// Approve via POST /api/approvals/{id}/decision.
	postResp, err := http.Post(
		baseURL+"/api/approvals/"+approvalID+"/decision",
		"application/json",
		strings.NewReader(`{"decision":"approve_once","reason":"verified change ticket","operator":"oncall"}`),
	)
	if err != nil {
		t.Fatalf("POST decision: %v", err)
	}
	postResp.Body.Close()
	if postResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK from decision endpoint, got %d", postResp.StatusCode)
	}

	// Client receives the real upstream mockserver response!
	msg, err := fr.ReadMessage()
	if err != nil {
		t.Fatalf("read approved response: %v", err)
	}
	if msg.Error != nil {
		t.Fatalf("expected approved delete_record to succeed, got error: %+v", msg.Error)
	}
	if !strings.Contains(string(msg.Result), "deleted record from table users (id=42)") {
		t.Fatalf("unexpected upstream result: %s", string(msg.Result))
	}

	// Confirm traffic event recorded on GET /api/events.
	evResp, err := http.Get(baseURL + "/api/events")
	if err != nil {
		t.Fatalf("GET /api/events: %v", err)
	}
	var evPayload struct {
		Events []approval.TrafficEvent `json:"events"`
	}
	_ = json.NewDecoder(evResp.Body).Decode(&evPayload)
	evResp.Body.Close()
	if len(evPayload.Events) == 0 || evPayload.Events[0].Status != "APPROVED" {
		t.Fatalf("expected APPROVED traffic event in /api/events, got %+v", evPayload.Events)
	}

	_ = clientInW.Close()
	if err := <-runDone; err != nil {
		t.Fatalf("proxy.Run: %v", err)
	}

	rawLog, err := os.ReadFile(callLogPath)
	if err != nil {
		t.Fatalf("read call log: %v", err)
	}
	if strings.TrimSpace(string(rawLog)) != "delete_record" {
		t.Fatalf("expected upstream mockserver to receive delete_record once, got %q", string(rawLog))
	}
}

func TestEndToEndTwentySimultaneousHITLRequestsOverStdio(t *testing.T) {
	const total = 20
	mockBin := buildMockServer(t)
	callLogPath := filepath.Join(t.TempDir(), "concurrent_hitl.log")

	const policyYAML = `
version: "1"
default_action: deny
session_limits:
  max_calls_per_session: 100
  approval_timeout_seconds: 1
rules:
  - id: approve-delete
    tool: "delete_record"
    action: require_approval
`

	cfg, err := policy.ParseConfig([]byte(policyYAML))
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	engine, err := policy.NewEngine(cfg)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	hub := approval.NewEventHub(128)
	broker := approval.NewBroker(700*time.Millisecond, hub)
	srv, err := server.New(server.Config{
		Addr:   "127.0.0.1:0",
		Broker: broker,
		Hub:    hub,
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	addr, err := srv.Start()
	if err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()

	policyMW, err := policy.NewMiddleware(engine, nil, policy.MiddlewareOptions{
		SessionID:    "sess-concurrent-20",
		Role:         "developer",
		ServerName:   "mockserver",
		ApprovalFunc: approval.NewPolicyApprovalFunc(broker),
	})
	if err != nil {
		t.Fatalf("NewMiddleware: %v", err)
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
		Middlewares: []transport.Middleware{policyMW},
	})
	if err != nil {
		t.Fatalf("NewStdioProxy: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	runDone := make(chan error, 1)
	go func() {
		err := proxy.Run(ctx)
		_ = clientOutW.Close()
		runDone <- err
	}()

	fw := protocol.NewFrameWriter(clientInW, protocol.DefaultMaxFrameSize)
	fr := protocol.NewFrameReader(clientOutR, protocol.DefaultMaxFrameSize)

	// Read all 20 responses asynchronously.
	var (
		respMu sync.Mutex
		resps  = make(map[string]*protocol.Message, total)
		readWG sync.WaitGroup
	)
	readWG.Add(1)
	go func() {
		defer readWG.Done()
		for i := 0; i < total; i++ {
			msg, err := fr.ReadMessage()
			if err != nil {
				t.Errorf("read response %d: %v", i, err)
				return
			}
			idKey, _ := msg.NormalizedID()
			respMu.Lock()
			resps[idKey] = msg
			respMu.Unlock()
		}
	}()

	// Pipeline 20 simultaneous delete_record calls!
	for i := 0; i < total; i++ {
		if err := fw.WriteMessage(&protocol.Message{
			JSONRPC: protocol.JSONRPCVersion,
			ID:      json.RawMessage(fmt.Sprintf("%d", i)),
			Method:  protocol.MethodToolsCall,
			Params:  json.RawMessage(fmt.Sprintf(`{"name":"delete_record","arguments":{"table":"items","id":"%d"}}`, i)),
		}); err != nil {
			t.Fatalf("write call %d: %v", i, err)
		}
	}

	// Wait until all 20 are pending on the broker.
	deadline := time.Now().Add(5 * time.Second)
	var pending []approval.PendingApproval
	for time.Now().Before(deadline) {
		pending = broker.ListPending()
		if len(pending) == total {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(pending) != total {
		t.Fatalf("expected %d pending approvals over stdio, got %d", total, len(pending))
	}

	idByItemID := make(map[string]string, total)
	for _, p := range pending {
		if idStr, ok := p.Arguments["id"].(string); ok {
			idByItemID[idStr] = p.ApprovalID
		}
	}

	baseURL := "http://" + addr
	// Approve ONLY #7 via REST API.
	r7, err := http.Post(baseURL+"/api/approvals/"+idByItemID["7"]+"/decision", "application/json", strings.NewReader(`{"decision":"approve_once"}`))
	if err != nil || r7.StatusCode != http.StatusOK {
		t.Fatalf("approve #7 failed: err=%v resp=%v", err, r7)
	}
	r7.Body.Close()

	// Deny ONLY #12 via REST API.
	r12, err := http.Post(baseURL+"/api/approvals/"+idByItemID["12"]+"/decision", "application/json", strings.NewReader(`{"decision":"deny","reason":"blocked by operator"}`))
	if err != nil || r12.StatusCode != http.StatusOK {
		t.Fatalf("deny #12 failed: err=%v resp=%v", err, r12)
	}
	r12.Body.Close()

	// Wait for all 20 responses (remaining 18 time out at 1s with -32004).
	readWG.Wait()

	respMu.Lock()
	defer respMu.Unlock()
	for i := 0; i < total; i++ {
		key := fmt.Sprintf("%d", i)
		msg := resps[key]
		if msg == nil {
			t.Fatalf("missing response for request #%d", i)
		}
		switch i {
		case 7:
			if msg.Error != nil || !strings.Contains(string(msg.Result), "id=7") {
				t.Fatalf("#7 should succeed from upstream, got %+v", msg)
			}
		case 12:
			if msg.Error == nil || msg.Error.Code != protocol.ErrPolicyDenied {
				t.Fatalf("#12 should return -32003 ErrPolicyDenied, got %+v", msg)
			}
		default:
			if msg.Error == nil || msg.Error.Code != protocol.ErrApprovalTimeout {
				t.Fatalf("#%d should return -32004 ErrApprovalTimeout, got %+v", i, msg)
			}
		}
	}

	_ = clientInW.Close()
	if err := <-runDone; err != nil {
		t.Fatalf("proxy.Run: %v", err)
	}

	// Verify ONLY #7 reached upstream mockserver.
	rawLog, err := os.ReadFile(callLogPath)
	if err != nil {
		t.Fatalf("read call log: %v", err)
	}
	calls := strings.Fields(string(rawLog))
	if len(calls) != 1 || calls[0] != "delete_record" {
		t.Fatalf("expected ONLY 1 upstream delete_record call (#7), got %v", calls)
	}
}
