package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/Aksh9203/aegis-mcp/internal/protocol"
	"github.com/Aksh9203/aegis-mcp/internal/transport"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	code := run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}

	switch args[0] {
	case "proxy":
		return runProxy(ctx, args[1:], stdin, stdout, stderr)
	case "-h", "--help", "help":
		printUsage(stderr)
		return 0
	default:
		fmt.Fprintf(stderr, "aegis-mcp: unknown command %q\n\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func runProxy(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("proxy", flag.ContinueOnError)
	fs.SetOutput(stderr)

	logLevelStr := fs.String("log-level", "info", "log level (debug, info, warn, error)")
	maxFrameSize := fs.Int("max-frame-size", protocol.DefaultMaxFrameSize, "maximum JSON-RPC frame size in bytes")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	upstreamArgs := fs.Args()
	if len(upstreamArgs) == 0 {
		fmt.Fprintln(stderr, "aegis-mcp proxy: missing upstream command (usage: aegis-mcp proxy [flags] -- <command> [args...])")
		return 2
	}

	level, err := parseLogLevel(*logLevelStr)
	if err != nil {
		fmt.Fprintf(stderr, "aegis-mcp proxy: %v\n", err)
		return 2
	}

	// INVARIANT: All logs MUST go strictly to stderr, never stdout.
	logger := slog.New(slog.NewJSONHandler(stderr, &slog.HandlerOptions{
		Level: level,
	}))

	proxy, err := transport.NewStdioProxy(transport.StdioConfig{
		Command:      upstreamArgs[0],
		Args:         upstreamArgs[1:],
		ClientIn:     stdin,
		ClientOut:    stdout,
		Stderr:       stderr,
		MaxFrameSize: *maxFrameSize,
		Logger:       logger,
	})
	if err != nil {
		logger.Error("failed to initialize stdio proxy", "error", err)
		return 1
	}

	if err := proxy.Run(ctx); err != nil {
		if errors.Is(err, context.Canceled) {
			logger.Info("aegis-mcp proxy stopped gracefully")
			return 0
		}
		logger.Error("aegis-mcp proxy exited with error", "error", err)
		return 1
	}
	return 0
}

func parseLogLevel(raw string) (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "debug":
		return slog.LevelDebug, nil
	case "info", "":
		return slog.LevelInfo, nil
	case "warn", "warning":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return slog.LevelInfo, fmt.Errorf("invalid --log-level %q (expected debug, info, warn, or error)", raw)
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  aegis-mcp proxy [--log-level info] [--max-frame-size 10485760] -- <upstream-cmd> [args...]")
}
