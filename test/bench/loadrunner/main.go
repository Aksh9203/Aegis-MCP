package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"time"

	"github.com/Aksh9203/aegis-mcp/internal/inspector"
	"github.com/Aksh9203/aegis-mcp/internal/policy"
	"github.com/Aksh9203/aegis-mcp/internal/protocol"
	"github.com/Aksh9203/aegis-mcp/internal/redactor"
	"github.com/Aksh9203/aegis-mcp/internal/transport"
)

const loadPolicyYAML = `
version: "1"
default_action: deny
session_limits:
  max_calls_per_session: 0
rules:
  - id: allow-query-db
    tool: "query_db"
    when: 'session.role == "developer"'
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

func main() {
	n := flag.Int("n", 1000, "number of measured requests per benchmark scenario")
	flag.Parse()

	mw := buildPipeline()
	fmt.Printf("AegisMCP Latency Benchmark Load Runner (N=%d, %s/%s, %s)\n", *n, runtime.GOOS, runtime.GOARCH, runtime.Version())
	fmt.Println("------------------------------------------------------------------------")

	// 1. Hot-path middleware pipeline overhead (CEL + SQL AST + ToolGuard + Redactor)
	pipeLat := measureHotPath(mw, *n)
	printStats("Middleware Hot Path (CEL + SQL AST + Redactor)", pipeLat)

	// 2. End-to-end stdio proxy vs direct mockserver
	tmpDir, err := os.MkdirTemp("", "aegis-bench-*")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(tmpDir)

	mockName := "mockserver"
	if runtime.GOOS == "windows" {
		mockName += ".exe"
	}
	mockBin := filepath.Join(tmpDir, mockName)
	buildCmd := exec.Command("go", "build", "-o", mockBin, "./test/mockserver")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "failed to build mockserver: %v\n%s\n", err, string(out))
		os.Exit(1)
	}

	directStdio := measureDirectStdio(mockBin, *n)
	proxiedStdio := measureProxiedStdio(mockBin, mw, *n)
	printStats("Direct mockserver (stdio baseline)", directStdio)
	printStats("AegisMCP StdioProxy (full security pipeline)", proxiedStdio)
	printDelta("Net Stdio Proxy Overhead", directStdio, proxiedStdio)

	// 3. End-to-end Streamable HTTP proxy vs direct upstream
	directHTTP, proxiedHTTP := measureStreamableHTTP(mw, *n)
	printStats("Direct Upstream HTTP (baseline)", directHTTP)
	printStats("AegisMCP Streamable HTTP (full security pipeline)", proxiedHTTP)
	printDelta("Net Streamable HTTP Overhead", directHTTP, proxiedHTTP)
}

func buildPipeline() transport.Middleware {
	cfg, err := policy.ParseConfig([]byte(loadPolicyYAML))
	if err != nil {
		panic(err)
	}
	eng, err := policy.NewEngine(cfg)
	if err != nil {
		panic(err)
	}
	scanner, _ := inspector.NewPoisoningScanner(inspector.PoisoningScannerConfig{Mode: policy.PoisoningModeBlock})
	pinner, _ := inspector.NewPinner(inspector.PinnerConfig{ServerName: "bench", Mode: policy.PinningModeStrict})
	inspMW, _ := inspector.NewMiddleware(scanner, pinner, inspector.MiddlewareOptions{ServerName: "bench"})
	polMW, _ := policy.NewMiddleware(eng, nil, policy.MiddlewareOptions{
		SessionID:  "bench-sess",
		Role:       "developer",
		ServerName: "bench",
		SQLGuard:   inspector.NewSQLGuardFunc(inspector.NewSQLInspector()),
	})
	red, _ := redactor.New(redactor.Config{})
	redMW, _ := redactor.NewMiddleware(red, redactor.MiddlewareOptions{})
	return transport.Chain(inspMW, polMW, redMW)
}

func measureHotPath(mw transport.Middleware, n int) []time.Duration {
	ctx := context.Background()
	req := &protocol.Message{
		JSONRPC: protocol.JSONRPCVersion,
		ID:      json.RawMessage(`1`),
		Method:  protocol.MethodToolsCall,
		Params:  json.RawMessage(`{"name":"query_db","arguments":{"sql":"SELECT id, name FROM users WHERE active = 1 LIMIT 50"}}`),
	}
	resp := &protocol.Message{
		JSONRPC: protocol.JSONRPCVersion,
		ID:      json.RawMessage(`1`),
		Result:  json.RawMessage(`{"content":[{"type":"text","text":"{\"rows\":[{\"id\":1,\"name\":\"alice\"}]}"}]}`),
	}

	// Warmup
	for i := 0; i < 50; i++ {
		_, _, _ = mw.OnClientMessage(ctx, req)
		_, _ = mw.OnServerMessage(ctx, req, resp)
	}

	lat := make([]time.Duration, n)
	for i := 0; i < n; i++ {
		t0 := time.Now()
		dec, _, err := mw.OnClientMessage(ctx, req)
		if err != nil || dec != transport.DecisionAllow {
			panic(fmt.Sprintf("unexpected deny: %v %v", dec, err))
		}
		if _, err := mw.OnServerMessage(ctx, req, resp); err != nil {
			panic(err)
		}
		lat[i] = time.Since(t0)
	}
	return lat
}

func measureDirectStdio(mockBin string, n int) []time.Duration {
	cmd := exec.Command(mockBin)
	stdin, _ := cmd.StdinPipe()
	stdout, _ := cmd.StdoutPipe()
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		panic(err)
	}
	defer func() {
		_ = stdin.Close()
		_ = cmd.Wait()
	}()

	fw := protocol.NewFrameWriter(stdin, protocol.DefaultMaxFrameSize)
	fr := protocol.NewFrameReader(stdout, protocol.DefaultMaxFrameSize)
	return runStdioLoop(fw, fr, n)
}

func measureProxiedStdio(mockBin string, mw transport.Middleware, n int) []time.Duration {
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()

	proxy, err := transport.NewStdioProxy(transport.StdioConfig{
		Command:    mockBin,
		ClientIn:   inR,
		ClientOut:  outW,
		Stderr:     io.Discard,
		Middleware: mw,
	})
	if err != nil {
		panic(err)
	}

	done := make(chan error, 1)
	go func() {
		err := proxy.Run(context.Background())
		_ = outW.Close()
		done <- err
	}()

	fw := protocol.NewFrameWriter(inW, protocol.DefaultMaxFrameSize)
	fr := protocol.NewFrameReader(outR, protocol.DefaultMaxFrameSize)
	lat := runStdioLoop(fw, fr, n)
	_ = inW.Close()
	<-done
	return lat
}

func runStdioLoop(fw *protocol.FrameWriter, fr *protocol.FrameReader, n int) []time.Duration {
	req := &protocol.Message{
		JSONRPC: protocol.JSONRPCVersion,
		ID:      json.RawMessage(`1`),
		Method:  protocol.MethodToolsCall,
		Params:  json.RawMessage(`{"name":"query_db","arguments":{"sql":"SELECT id, name FROM users LIMIT 50"}}`),
	}

	for i := 0; i < 20; i++ {
		_ = fw.WriteMessage(req)
		if _, err := fr.ReadMessage(); err != nil {
			panic(err)
		}
	}

	lat := make([]time.Duration, n)
	for i := 0; i < n; i++ {
		t0 := time.Now()
		if err := fw.WriteMessage(req); err != nil {
			panic(err)
		}
		resp, err := fr.ReadMessage()
		if err != nil || resp.Error != nil {
			panic(fmt.Sprintf("call %d failed: resp=%+v err=%v", i, resp, err))
		}
		lat[i] = time.Since(t0)
	}
	return lat
}

func measureStreamableHTTP(mw transport.Middleware, n int) (direct []time.Duration, proxied []time.Duration) {
	respBytes := []byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"{\"rows\":[{\"id\":1,\"name\":\"alice\"}]}"}]}}`)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(respBytes)
	}))
	defer upstream.Close()

	proxy, err := transport.NewStreamableHTTPProxy(transport.StreamableHTTPConfig{
		ListenAddr:  "127.0.0.1:0",
		UpstreamURL: upstream.URL,
		Middleware:  mw,
	})
	if err != nil {
		panic(err)
	}
	addr, err := proxy.Start()
	if err != nil {
		panic(err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = proxy.Shutdown(ctx)
	}()

	reqBytes := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"query_db","arguments":{"sql":"SELECT id, name FROM users LIMIT 50"}}}`)
	client := &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: 16}}

	runHTTP := func(target string) []time.Duration {
		for i := 0; i < 20; i++ {
			resp, err := client.Post(target, "application/json", bytes.NewReader(reqBytes))
			if err != nil {
				panic(err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}
		lat := make([]time.Duration, n)
		for i := 0; i < n; i++ {
			t0 := time.Now()
			resp, err := client.Post(target, "application/json", bytes.NewReader(reqBytes))
			if err != nil {
				panic(err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			lat[i] = time.Since(t0)
		}
		return lat
	}

	return runHTTP(upstream.URL), runHTTP("http://" + addr + "/mcp")
}

func pct(sorted []time.Duration, p float64) time.Duration {
	idx := int(float64(len(sorted)-1) * p)
	return sorted[idx]
}

func printStats(label string, samples []time.Duration) {
	cp := append([]time.Duration(nil), samples...)
	sort.Slice(cp, func(i, j int) bool { return cp[i] < cp[j] })
	var sum time.Duration
	for _, d := range cp {
		sum += d
	}
	mean := sum / time.Duration(len(cp))
	fmt.Printf("%-50s p50=%7.3fms  p95=%7.3fms  p99=%7.3fms  mean=%7.3fms\n",
		label,
		float64(pct(cp, 0.50).Microseconds())/1000.0,
		float64(pct(cp, 0.95).Microseconds())/1000.0,
		float64(pct(cp, 0.99).Microseconds())/1000.0,
		float64(mean.Microseconds())/1000.0,
	)
}

func printDelta(label string, base, proxied []time.Duration) {
	b := append([]time.Duration(nil), base...)
	p := append([]time.Duration(nil), proxied...)
	sort.Slice(b, func(i, j int) bool { return b[i] < b[j] })
	sort.Slice(p, func(i, j int) bool { return p[i] < p[j] })
	fmt.Printf("%-50s p50=%+7.3fms  p95=%+7.3fms  p99=%+7.3fms\n\n",
		label,
		float64((pct(p, 0.50)-pct(b, 0.50)).Microseconds())/1000.0,
		float64((pct(p, 0.95)-pct(b, 0.95)).Microseconds())/1000.0,
		float64((pct(p, 0.99)-pct(b, 0.99)).Microseconds())/1000.0,
	)
}
