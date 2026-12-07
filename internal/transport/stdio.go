package transport

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"sync"
	"time"

	"github.com/Aksh9203/aegis-mcp/internal/protocol"
)

// Decision is the policy verdict returned by OnClientMessage middleware.
// Any value other than DecisionAllow MUST fail closed (DENY).
type Decision string

const (
	DecisionAllow           Decision = "ALLOW"
	DecisionDeny            Decision = "DENY"
	DecisionRequireApproval Decision = "REQUIRE_APPROVAL"
)

// DefaultShutdownTimeout is the grace period given to an upstream process to
// exit after its stdin is closed before force-terminating it.
const DefaultShutdownTimeout = 5 * time.Second

// PendingCall tracks an in-flight JSON-RPC request forwarded to the upstream server.
type PendingCall struct {
	ID         string
	RawID      json.RawMessage
	Method     string
	Request    *protocol.Message
	ReceivedAt time.Time
}

// PendingTracker is a concurrency-safe registry mapping normalized JSON-RPC IDs
// to their originating requests so responses can be correlated with method context.
type PendingTracker struct {
	mu    sync.Mutex
	calls map[string]PendingCall
}

// NewPendingTracker creates an empty PendingTracker.
func NewPendingTracker() *PendingTracker {
	return &PendingTracker{
		calls: make(map[string]PendingCall),
	}
}

// Track registers a JSON-RPC request and returns its normalized ID key.
// Non-request messages (e.g., notifications without an ID) are ignored.
func (t *PendingTracker) Track(msg *protocol.Message) (string, bool) {
	if msg == nil || !msg.IsRequest() {
		return "", false
	}
	key, ok := msg.NormalizedID()
	if !ok {
		return "", false
	}
	reqCopy := msg.Clone()
	t.mu.Lock()
	t.calls[key] = PendingCall{
		ID:         key,
		RawID:      reqCopy.ID,
		Method:     reqCopy.Method,
		Request:    reqCopy,
		ReceivedAt: time.Now(),
	}
	t.mu.Unlock()
	return key, true
}

// Resolve atomically retrieves and deletes the PendingCall matching rawID.
func (t *PendingTracker) Resolve(rawID json.RawMessage) (PendingCall, bool) {
	key, ok := protocol.NormalizeID(rawID)
	if !ok {
		return PendingCall{}, false
	}
	t.mu.Lock()
	call, found := t.calls[key]
	if found {
		delete(t.calls, key)
	}
	t.mu.Unlock()
	return call, found
}

// Delete removes a pending call by normalized ID key.
func (t *PendingTracker) Delete(key string) {
	if key == "" {
		return
	}
	t.mu.Lock()
	delete(t.calls, key)
	t.mu.Unlock()
}

// Len returns the number of currently tracked in-flight requests.
func (t *PendingTracker) Len() int {
	t.mu.Lock()
	n := len(t.calls)
	t.mu.Unlock()
	return n
}

// Middleware defines the bidirectional inspection hooks invoked by StdioProxy.
type Middleware interface {
	// OnClientMessage inspects a JSON-RPC message sent by the MCP client before
	// it is forwarded upstream. Returning any Decision other than DecisionAllow,
	// or returning a non-nil error, blocks the message (fail-closed). If a custom
	// JSON-RPC response message is returned alongside DENY, it is sent back to the
	// client; otherwise a standard -32003 Policy Denied response is synthesized.
	OnClientMessage(ctx context.Context, msg *protocol.Message) (Decision, *protocol.Message, error)

	// OnServerMessage inspects a JSON-RPC message returned by the upstream MCP
	// server before it is delivered to the client. origReq is the correlated
	// originating client request (or nil for server-initiated notifications or
	// unmatched responses). Returning a non-nil error fails closed and blocks
	// delivery of the upstream payload. Returning (nil, nil) drops the message.
	OnServerMessage(ctx context.Context, origReq *protocol.Message, msg *protocol.Message) (*protocol.Message, error)
}

// Hooks adapts plain functions to the Middleware interface.
// Nil hooks default to transparent passthrough.
type Hooks struct {
	Client func(ctx context.Context, msg *protocol.Message) (Decision, *protocol.Message, error)
	Server func(ctx context.Context, origReq *protocol.Message, msg *protocol.Message) (*protocol.Message, error)
}

// OnClientMessage invokes h.Client if non-nil, otherwise allows the message through.
func (h Hooks) OnClientMessage(ctx context.Context, msg *protocol.Message) (Decision, *protocol.Message, error) {
	if h.Client == nil {
		return DecisionAllow, msg, nil
	}
	return h.Client(ctx, msg)
}

// OnServerMessage invokes h.Server if non-nil, otherwise returns msg unchanged.
func (h Hooks) OnServerMessage(ctx context.Context, origReq *protocol.Message, msg *protocol.Message) (*protocol.Message, error) {
	if h.Server == nil {
		return msg, nil
	}
	return h.Server(ctx, origReq, msg)
}

// StdioConfig configures a StdioProxy instance.
type StdioConfig struct {
	Command         string
	Args            []string
	Dir             string
	Env             []string
	ClientIn        io.Reader
	ClientOut       io.Writer
	Stderr          io.Writer
	MaxFrameSize    int
	ShutdownTimeout time.Duration
	Logger          *slog.Logger
	Middleware      Middleware
	Middlewares     []Middleware
}

// StdioProxy transparently bridges an MCP client and a spawned upstream MCP
// server subprocess over newline-delimited JSON-RPC 2.0 stdio streams.
type StdioProxy struct {
	cfg     StdioConfig
	stderr  *syncWriter
	logger  *slog.Logger
	pending *PendingTracker
	mw      Middleware
}

// NewStdioProxy validates cfg and constructs a StdioProxy.
func NewStdioProxy(cfg StdioConfig) (*StdioProxy, error) {
	if cfg.Command == "" {
		return nil, errors.New("transport: upstream command is required")
	}
	if cfg.ClientIn == nil {
		cfg.ClientIn = os.Stdin
	}
	if cfg.ClientOut == nil {
		cfg.ClientOut = os.Stdout
	}
	if cfg.Stderr == nil {
		cfg.Stderr = os.Stderr
	}
	if cfg.MaxFrameSize <= 0 {
		cfg.MaxFrameSize = protocol.DefaultMaxFrameSize
	}
	if cfg.ShutdownTimeout <= 0 {
		cfg.ShutdownTimeout = DefaultShutdownTimeout
	}

	sw := &syncWriter{w: cfg.Stderr}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(sw, &slog.HandlerOptions{Level: slog.LevelInfo}))
	}

	var chain []Middleware
	if cfg.Middleware != nil {
		chain = append(chain, cfg.Middleware)
	}
	chain = append(chain, cfg.Middlewares...)
	mw := Chain(chain...)

	return &StdioProxy{
		cfg:     cfg,
		stderr:  sw,
		logger:  logger,
		pending: NewPendingTracker(),
		mw:      mw,
	}, nil
}

// Pending returns the proxy's pending request tracker (primarily for inspection/testing).
func (p *StdioProxy) Pending() *PendingTracker {
	return p.pending
}

// Run spawns the upstream MCP server and proxies JSON-RPC frames bidirectionally
// until the client closes stdin, the upstream server exits, or ctx is canceled.
func (p *StdioProxy) Run(ctx context.Context) error {
	killCtx, killCancel := context.WithCancel(context.Background())
	defer killCancel()

	cmd := exec.CommandContext(killCtx, p.cfg.Command, p.cfg.Args...)
	cmd.Dir = p.cfg.Dir
	if len(p.cfg.Env) > 0 {
		cmd.Env = p.cfg.Env
	}
	cmd.Stderr = p.stderr
	cmd.WaitDelay = p.cfg.ShutdownTimeout

	upstreamStdin, err := cmd.StdinPipe()
	if err != nil {
		return fmt.Errorf("transport: open upstream stdin pipe: %w", err)
	}
	upstreamStdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = upstreamStdin.Close()
		return fmt.Errorf("transport: open upstream stdout pipe: %w", err)
	}

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("transport: start upstream command %q: %w", p.cfg.Command, err)
	}

	p.logger.Info("upstream MCP server started",
		"command", p.cfg.Command,
		"pid", cmd.Process.Pid,
	)

	var closeStdinOnce sync.Once
	closeUpstreamStdin := func() {
		closeStdinOnce.Do(func() {
			_ = upstreamStdin.Close()
		})
	}

	proxyCtx, proxyCancel := context.WithCancel(ctx)
	defer proxyCancel()

	clientReader := protocol.NewFrameReader(p.cfg.ClientIn, p.cfg.MaxFrameSize)
	clientWriter := protocol.NewFrameWriter(p.cfg.ClientOut, p.cfg.MaxFrameSize)
	upstreamReader := protocol.NewFrameReader(upstreamStdout, p.cfg.MaxFrameSize)
	upstreamWriter := protocol.NewFrameWriter(upstreamStdin, p.cfg.MaxFrameSize)

	clientDone := make(chan error, 1)
	serverDone := make(chan error, 1)

	go func() {
		defer closeUpstreamStdin()
		clientDone <- p.runClientLoop(proxyCtx, clientReader, clientWriter, upstreamWriter)
	}()

	go func() {
		serverDone <- p.runServerLoop(proxyCtx, upstreamReader, clientWriter)
	}()

	var (
		clientErr     error
		serverErr     error
		clientStopped bool
		serverStopped bool
		canceled      bool
	)

	select {
	case <-ctx.Done():
		canceled = true
		p.logger.Info("shutdown signal received; terminating upstream cleanly")
	case clientErr = <-clientDone:
		clientStopped = true
		if clientErr != nil {
			p.logger.Warn("client stream ended with error", "error", clientErr)
		} else {
			p.logger.Info("client stdin closed; shutting down upstream")
		}
	case serverErr = <-serverDone:
		serverStopped = true
		if serverErr != nil {
			p.logger.Warn("upstream stream ended with error", "error", serverErr)
		} else {
			p.logger.Info("upstream stdout closed")
		}
	}

	// Signal upstream to shut down cleanly via stdin EOF.
	closeUpstreamStdin()

	// Wait for upstream stdout reader to finish draining before calling cmd.Wait
	// (required by os/exec.Cmd.StdoutPipe contract).
	if !serverStopped {
		timer := time.NewTimer(p.cfg.ShutdownTimeout)
		select {
		case serverErr = <-serverDone:
			serverStopped = true
		case <-timer.C:
			p.logger.Warn("upstream did not exit within shutdown timeout; killing process",
				"timeout", p.cfg.ShutdownTimeout.String(),
			)
			killCancel()
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
			serverErr = <-serverDone
			serverStopped = true
		}
		timer.Stop()
	}

	// Cancel proxy context after server drain completes so any in-flight hooks unwind.
	proxyCancel()

	// Ensure upstream process exits within ShutdownTimeout.
	waitDone := make(chan error, 1)
	go func() {
		waitDone <- cmd.Wait()
	}()

	var waitErr error
	waitTimer := time.NewTimer(p.cfg.ShutdownTimeout)
	select {
	case waitErr = <-waitDone:
	case <-waitTimer.C:
		p.logger.Warn("upstream wait timed out; killing process", "timeout", p.cfg.ShutdownTimeout.String())
		killCancel()
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		waitErr = <-waitDone
	}
	waitTimer.Stop()

	if canceled {
		return ctx.Err()
	}
	if clientStopped && clientErr == nil {
		// Client closed stdin gracefully; treat clean upstream exit (or expected EOF exit) as success.
		if waitErr != nil {
			p.logger.Debug("upstream exited after client EOF", "error", waitErr)
		}
		return nil
	}
	if clientErr != nil {
		return clientErr
	}
	if serverErr != nil {
		return serverErr
	}
	return waitErr
}

func (p *StdioProxy) runClientLoop(
	ctx context.Context,
	clientReader *protocol.FrameReader,
	clientWriter *protocol.FrameWriter,
	upstreamWriter *protocol.FrameWriter,
) error {
	var inFlightWG sync.WaitGroup
	defer inFlightWG.Wait()

	for {
		msg, err := clientReader.ReadMessage()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			if errors.Is(err, protocol.ErrMalformedJSON) {
				p.logger.Warn("rejected malformed JSON-RPC frame from client", "error", err)
				resp := protocol.NewErrorResponse(nil, protocol.ErrParse, "parse error: malformed JSON-RPC 2.0 frame", nil)
				if wErr := clientWriter.WriteMessage(resp); wErr != nil {
					return fmt.Errorf("transport: write parse error to client: %w", wErr)
				}
				continue
			}
			if errors.Is(err, protocol.ErrFrameTooLarge) {
				p.logger.Warn("rejected oversized frame from client", "error", err)
				resp := protocol.NewErrorResponse(nil, protocol.ErrInvalidRequest, "JSON-RPC frame exceeds maximum allowed size", nil)
				if wErr := clientWriter.WriteMessage(resp); wErr != nil {
					return fmt.Errorf("transport: write frame-too-large error to client: %w", wErr)
				}
				continue
			}
			return fmt.Errorf("transport: read from client: %w", err)
		}

		if ctx.Err() != nil {
			return nil
		}

		// Dispatch tools/call requests concurrently so a call paused in the
		// Human-in-the-Loop approval gate never head-of-line blocks other calls.
		if msg.Method == protocol.MethodToolsCall && msg.IsRequest() {
			inFlightWG.Add(1)
			go func(reqMsg *protocol.Message) {
				defer inFlightWG.Done()
				if hErr := p.processClientMessage(ctx, reqMsg, clientWriter, upstreamWriter); hErr != nil {
					p.logger.Warn("in-flight tools/call handling failed", "error", hErr)
				}
			}(msg)
			continue
		}

		if err := p.processClientMessage(ctx, msg, clientWriter, upstreamWriter); err != nil {
			return err
		}
	}
}

func (p *StdioProxy) processClientMessage(
	ctx context.Context,
	msg *protocol.Message,
	clientWriter *protocol.FrameWriter,
	upstreamWriter *protocol.FrameWriter,
) error {
	decision, modMsg, mwErr := p.invokeClientHook(ctx, msg)
	if mwErr != nil || decision != DecisionAllow {
		reason := "request denied by AegisMCP policy"
		if mwErr != nil {
			reason = fmt.Sprintf("policy evaluation failed (fail-closed): %v", mwErr)
		}
		p.logger.Info("client message blocked",
			"method", msg.Method,
			"decision", string(decision),
			"error", mwErr,
		)
		if msg.IsRequest() {
			denyResp := modMsg
			if denyResp == nil || !denyResp.IsResponse() {
				denyResp = protocol.NewPolicyDeniedError(msg.ID, reason, nil)
			}
			if wErr := clientWriter.WriteMessage(denyResp); wErr != nil {
				return fmt.Errorf("transport: write deny response to client: %w", wErr)
			}
		}
		return nil
	}

	forwardMsg := msg
	if modMsg != nil {
		forwardMsg = modMsg
	}

	trackedKey, tracked := p.pending.Track(forwardMsg)
	if err := upstreamWriter.WriteMessage(forwardMsg); err != nil {
		if tracked {
			p.pending.Delete(trackedKey)
		}
		return fmt.Errorf("transport: forward to upstream: %w", err)
	}
	return nil
}

func (p *StdioProxy) runServerLoop(
	ctx context.Context,
	upstreamReader *protocol.FrameReader,
	clientWriter *protocol.FrameWriter,
) error {
	for {
		msg, err := upstreamReader.ReadMessage()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			if errors.Is(err, protocol.ErrMalformedJSON) || errors.Is(err, protocol.ErrFrameTooLarge) {
				// Fail closed: never forward corrupt or oversized upstream frames to the client.
				p.logger.Error("dropped invalid frame from upstream (fail-closed)", "error", err)
				continue
			}
			return fmt.Errorf("transport: read from upstream: %w", err)
		}

		var origReq *protocol.Message
		if msg.IsResponse() {
			if call, ok := p.pending.Resolve(msg.ID); ok {
				origReq = call.Request
			}
		}

		outMsg, mwErr := p.invokeServerHook(ctx, origReq, msg)
		if mwErr != nil {
			p.logger.Warn("upstream message blocked by response middleware (fail-closed)",
				"orig_method", origMethod(origReq),
				"error", mwErr,
			)
			if msg.IsResponse() {
				errResp := outMsg
				if errResp == nil || !errResp.IsResponse() || errResp.Error == nil {
					errResp = protocol.NewPolicyDeniedError(msg.ID, fmt.Sprintf("upstream response blocked (fail-closed): %v", mwErr), nil)
				}
				if wErr := clientWriter.WriteMessage(errResp); wErr != nil {
					return fmt.Errorf("transport: write response-block error to client: %w", wErr)
				}
			}
			continue
		}

		if outMsg == nil {
			continue
		}

		if err := clientWriter.WriteMessage(outMsg); err != nil {
			return fmt.Errorf("transport: write to client: %w", err)
		}
	}
}

func (p *StdioProxy) invokeClientHook(ctx context.Context, msg *protocol.Message) (decision Decision, resp *protocol.Message, err error) {
	defer func() {
		if r := recover(); r != nil {
			decision = DecisionDeny
			resp = nil
			err = fmt.Errorf("panic in OnClientMessage: %v", r)
		}
	}()
	return p.mw.OnClientMessage(ctx, msg)
}

func (p *StdioProxy) invokeServerHook(ctx context.Context, origReq *protocol.Message, msg *protocol.Message) (out *protocol.Message, err error) {
	defer func() {
		if r := recover(); r != nil {
			out = nil
			err = fmt.Errorf("panic in OnServerMessage: %v", r)
		}
	}()
	return p.mw.OnServerMessage(ctx, origReq, msg)
}

func origMethod(origReq *protocol.Message) string {
	if origReq == nil {
		return ""
	}
	return origReq.Method
}

// syncWriter serializes concurrent writes to a shared stderr io.Writer (e.g.,
// slog handler + upstream child stderr forwarding).
type syncWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (s *syncWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(p)
}
