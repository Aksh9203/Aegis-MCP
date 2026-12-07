# AGENTS.md — AegisMCP Engineering Rules

## Architecture & Security Invariants (NEVER VIOLATE)
1. **Fail-Closed Always:** Any policy compilation error, SQL parse failure, invalid YAML, approval timeout, or unexpected panic MUST result in `DENY`—never silently allow.
2. **Stdio Framing Purity:** In `stdio` proxy mode, `os.Stdout` is EXCLUSIVELY for newline-delimited JSON-RPC 2.0 frames. NEVER write logs, debug prints, or banners to stdout. All logs go to `os.Stderr` using `log/slog`.
3. **No Large-Line Truncation:** Never use `bufio.Scanner` with its default 64KB limit for JSON-RPC streams (MCP tool responses easily exceed 64KB). Use `bufio.Reader` (`ReadBytes('\n')`) or configure a generous configurable max frame limit (e.g., 10MB).
4. **Windows-Native Pure Go:** Keep all core Go packages free of CGO so `go test ./...` runs cleanly on Windows, macOS, and Linux. Use `modernc.org/sqlite` (pure Go) for SQLite and a pure-Go SQL parser behind an interface.
5. **Minimalist Dependencies:** Prefer Go standard library first. Do not introduce heavy frameworks or speculative abstractions.
6. **Hot-Path Performance:** Compile all CEL programs and regular expressions once at startup / config load—never per request.

## Testing & Verification Standard
- Every phase must include unit tests (`go test -race ./...`) and integration tests against `test/mockserver`.
- Never claim a phase is complete until `go test -race ./...` and `go vet ./...` pass with zero errors.
- Keep commits and PRs scoped strictly to the active phase.
