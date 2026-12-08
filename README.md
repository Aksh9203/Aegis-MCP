# AegisMCP

**Zero-Trust Security Firewall, Policy Proxy & Human-in-the-Loop (HITL) Approval Gateway for Model Context Protocol (MCP) Servers.**

AI coding agents (Cursor, Claude Code, custom LLM orchestrators) connect directly to high-privilege MCP servers (Postgres, GitHub, AWS, Filesystem) with **no default policy boundary**. A single prompt injection, poisoned tool description, runaway loop, or hallucinated `DELETE FROM users` executes straight against production systems—and secrets returned by tools flow straight into the LLM context window.

**AegisMCP** wraps any local (`stdio`) or remote (**Streamable HTTP + SSE**) MCP server in a **single zero-CGO Go binary** with **sub-millisecond p99 proxy overhead**, enforcing default-deny CEL policies, deep SQL AST guardrails, SHA-256 tool pinning, real-time HITL approvals via an embedded React dashboard, response-side secret/PII redaction, OpenTelemetry tracing, and a tamper-evident hash-chained SQLite audit log.

---

## Architecture

```mermaid
flowchart TD
    Client["MCP Client (Claude Code / Cursor / AI Agent)"] -->|"JSON-RPC 2.0 (stdio or Streamable HTTP)"| Transport["Transport Adapter (StdioProxy / StreamableHTTPProxy)"]

    subgraph DataPlane["Data Plane — Shared Zero-Trust Pipeline (<1ms p99 overhead)"]
        Transport --> Telemetry["OTel Tracer + W3C traceparent (_meta & HTTP) + Prometheus /metrics"]
        Telemetry --> ToolGuard["Tool-Poisoning Scanner & SHA-256 Lockfile Pinner (tools/list)"]
        ToolGuard --> Policy["Session Budget + Precompiled cel-go Policy Engine + Token-Bucket Rate Limiter"]
        Policy --> SQLGuard["Pure-Go SQL AST Guardrail Inspector (vitess-sqlparser)"]
        SQLGuard --> HITL["HITL Pause/Resume Gate (One-Shot chan + Fail-Closed Timeout)"]
        HITL --> Upstream["Upstream MCP Server (Postgres, GitHub, Filesystem, Remote HTTP)"]
        Upstream -->|"JSON / SSE Response"| Redactor["Response PII & Secret Redactor (Regex + Luhn + Shannon Entropy)"]
        Redactor --> Telemetry
    end

    subgraph ControlPlane["Control Plane — localhost:8787 (Embedded Single Binary)"]
        HITL <-->|"approval.requested / resolved"| Broker["Approval Broker & WebSocket Hub"]
        Broker <--> UI["Embedded React + TypeScript + Tailwind Dashboard (//go:embed)"]
        Telemetry --> Audit["Tamper-Evident Hash-Chained SQLite Audit Store (modernc.org/sqlite)"]
        Telemetry -->|"OTLP HTTP /metrics"| Obs["Jaeger + Prometheus + Grafana (deploy/docker-compose.yml)"]
    end
```

---

## 60-Second Quickstart

### 1. Build the Single Self-Contained Binary (Zero CGO)

```bash
# Build embedded React dashboard assets into web/dist
cd web && npm ci && npm run build && cd ..

# Compile single binary (works identically on Windows, macOS, and Linux)
CGO_ENABLED=0 go build -trimpath -o aegis-mcp ./cmd/aegis-mcp
```

### 2. Wrap Any `stdio` MCP Server in Cursor or Claude Code (One Line)

Replace direct MCP server invocation in your `mcp.json` / Claude config:

```json
{
  "mcpServers": {
    "prod-db": {
      "command": "aegis-mcp",
      "args": [
        "proxy",
        "--config", "configs/postgres-strict.yaml",
        "--role", "developer",
        "--lockfile", "tools.lock.json",
        "--audit-db", "audit.db",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-postgres", "postgres://user:pass@localhost:5432/app"
      ]
    }
  }
}
```

Pin trusted upstream tool manifests before running in strict mode (refuses to pin poisoned tools):

```bash
./aegis-mcp pin --lockfile tools.lock.json --server prod-db -- \
  npx -y @modelcontextprotocol/server-postgres "postgres://..."
```

Open the embedded real-time approval & traffic dashboard at **`http://127.0.0.1:8787`**.

### 3. Protect a Remote MCP Server over Streamable HTTP + SSE

```bash
./aegis-mcp serve-http \
  --listen :8090 \
  --upstream https://mcp.internal.example.com/mcp \
  --config configs/postgres-strict.yaml \
  --jwt-secret "$AEGIS_JWT_SECRET" \
  --audit-db audit.db \
  --otlp-endpoint http://127.0.0.1:4318
```

### 4. Launch Observability Stack & Verify Tamper-Evident Audit Chain

```bash
# Start Jaeger (:16686), Prometheus (:9090), and Grafana (:3000 with pre-provisioned dashboard)
docker compose -f deploy/docker-compose.yml up -d

# Cryptographically verify the entire SHA-256 SQLite audit chain
./aegis-mcp audit-verify --db audit.db
```

---

## Threat Matrix

Every defense below is enforced **fail-closed** and continuously verified by automated end-to-end red-team tests.

| Attack Vector | AegisMCP Defense | Action / JSON-RPC Code | Verified Test |
| --- | --- | --- | --- |
| `DROP TABLE`, `TRUNCATE`, `ALTER`, `GRANT`, `REVOKE`, `CREATE` | Pure-Go SQL AST Inspector (`vitess-sqlparser`) | Hard Block (`-32003`) | `test/security/attacks_test.go` (`01_drop_table`), `internal/inspector/sql_test.go` |
| `DELETE FROM users` (missing `WHERE`) & `WHERE 1=1` / `OR 1=1` | AST `Where` presence + recursive tautology evaluator | Hard Block (`-32003`) | `test/security/attacks_test.go` (`02`, `03`), `internal/inspector/sql_test.go` |
| Comment obfuscation (`DR/**/OP TABLE`) & CTE-wrapped deletes | Fail-closed SQL parser + strict statement allowlist | Hard Block (`-32003`) | `test/security/attacks_test.go` (`04`, `05`) |
| Stacked multi-statement SQL (`SELECT 1; TRUNCATE logs;`) | Real SQL tokenizer multi-statement detection | Hard Block (`-32003`) | `test/security/attacks_test.go` (`06`) |
| Unbounded `SELECT * FROM users` & blocked table in subquery/JOIN | AST `LIMIT`/`max_limit` guard + full-AST table walker | Hard Block (`-32003`) | `test/security/attacks_test.go` (`07`, `08`) |
| Tool Poisoning (`<IMPORTANT>`, `<!-- -->`, `~/.ssh`, `.env`, Unicode `U+200B`/`U+202E`/`U+E0000`) | Precompiled Tool Manifest Scanner (`block` / `sanitize`) | Stripped + Call Blocked (`-32005`) | `test/security/attacks_test.go` (`09_10`), `internal/inspector/integration_test.go` |
| MCP Rug-Pull (post-approval tool description/schema mutation) | Canonical SHA-256 manifest pinning (`tools.lock.json` + in-session) | Stripped + Call Blocked (`-32005`) | `test/security/attacks_test.go` (`11`), `cmd/aegis-mcp/main_test.go` |
| Silent Secret / PII Exfiltration (AWS, GitHub, Stripe, PEM, JWT, SSN, Luhn CC, high-entropy) | Recursive JSON Response Redactor (Regex + Luhn + Shannon Entropy) | Masked `[REDACTED:<TYPE>]` | `test/security/attacks_test.go` (`12`–`18`), `internal/redactor/redactor_test.go` |
| Runaway Agent Loop / Tool Flood DoS | Per-(session, rule) token-bucket + atomic session call budget | Hard Block (`-32006`) | `test/security/attacks_test.go` (`19`), `internal/policy/integration_test.go` |
| Unauthorized State-Changing Action & Abandoned Approval | HITL Approval Broker (`APPROVE_ONCE` / `APPROVE_SESSION` / `DENY`) + fail-closed timeout | Pause → `-32003` / `-32004` | `test/security/attacks_test.go` (`20`), `internal/server/server_test.go` |
| Audit Log Tampering or Row Deletion | SHA-256 Hash-Chained SQLite (`entry_hash = SHA256(prev_hash \|\| fields)`) | Pinpoints exact corrupted row ID | `internal/audit/sqlite_test.go`, `cmd/aegis-mcp/main_test.go` |

---

## Design Decisions & Trade-Offs

1. **CEL (`cel-go`) vs. OPA/Rego:**
   - *Choice:* Precompiled Google CEL expressions evaluated against strongly-typed `(tool, args, session, server)` variables.
   - *Why:* CEL compiles once at startup into fast, deterministic, non-Turing-complete AST programs (~15–37 µs total hot-path latency including SQL AST + redactor) with guaranteed termination and compact YAML readability. OPA/Rego offers richer multi-document data joins at the cost of a heavier runtime and steeper authoring curve for per-tool MCP rules.
2. **Pure-Go SQL AST (`vitess-sqlparser`) vs. Regex Heuristics:**
   - *Choice:* Real SQL tokenizer and AST traversal behind an `SQLInspector` interface, with zero CGO.
   - *Why:* Regex filters are trivially bypassed by inline comments, nested subqueries, `JOIN`s, string-literal semicolons, and tautological `WHERE` expressions (`WHERE id = 1 OR 1 = 1`). Using a pure-Go AST parser eliminates CGO build friction on Windows/macOS/Linux while failing closed on obfuscated or unsupported SQL (`DR/**/OP`, `COPY ... TO PROGRAM`, CTE-wrapped writes).
3. **Fail-Closed Everywhere & Strict `stdio` Framing Purity:**
   - *Choice:* Any YAML error, invalid CEL expression, runtime CEL error, SQL parse failure, middleware panic, missing lockfile in strict mode, malformed upstream response, or HITL timeout returns `DENY` / JSON-RPC error—never silently allows.
   - *Why:* In `stdio` proxy mode, `os.Stdout` is strictly reserved for newline-delimited JSON-RPC 2.0 frames (all `log/slog` JSON logs go to `os.Stderr`). Frames are read via bounded `bufio.Reader` (`10MB` default) rather than `bufio.Scanner` (whose 64KB cap corrupts large MCP tool outputs).
4. **Shared Security Pipeline Across `stdio` and Streamable HTTP+SSE:**
   - *Choice:* Both `StdioProxy` and `StreamableHTTPProxy` execute the exact same `transport.Middleware` chain (`inspector` → `policy` + `SQLGuard` + `HITL` → `redactor`, wrapped by `telemetry` + `audit`).
   - *Why:* Eliminates policy drift between local developer workstations (`stdio`) and centralized remote gateways (`serve-http`), while streaming SSE frames through `bufio.Reader` + `http.Flusher` without buffering entire streams in memory.
5. **Single-Binary Deployment (`//go:embed` + `modernc.org/sqlite`):**
   - *Choice:* Embed the built React/Vite/Tailwind SPA in `web/dist/` and use pure-Go SQLite (`modernc.org/sqlite`) with WAL mode and SHA-256 row chaining.
   - *Why:* Zero external runtime dependencies—no sidecar database, no Node runtime, and no C compiler needed to deploy or run AegisMCP on any OS.

---

## Benchmarks & Proxy Overhead

Measured with the **full security pipeline enabled** (ToolGuard + precompiled CEL policy + SQL AST inspector + response PII/secret redactor) on an **Intel Core Ultra 9 185H**.

### End-to-End Load Runner (`N = 1,000` requests, `linux/amd64`, `go1.24.13`)

```bash
go run ./test/bench/loadrunner -n 1000
```

| Benchmark Scenario | p50 | p95 | p99 | Mean |
| --- | ---: | ---: | ---: | ---: |
| **Middleware Hot Path** (CEL + SQL AST + ToolGuard + Redactor) | `0.015 ms` | `0.036 ms` | `0.143 ms` | `0.021 ms` |
| Direct `mockserver` (`stdio` baseline) | `0.068 ms` | `0.126 ms` | `0.181 ms` | `0.074 ms` |
| AegisMCP `StdioProxy` (full security pipeline) | `0.165 ms` | `0.246 ms` | `0.585 ms` | `0.180 ms` |
| **Net `stdio` Proxy Overhead** | **`+0.097 ms`** | **`+0.120 ms`** | **`+0.403 ms`** | **`+0.106 ms`** |
| Direct Upstream HTTP (baseline) | `0.080 ms` | `0.271 ms` | `0.440 ms` | `0.108 ms` |
| AegisMCP `StreamableHTTPProxy` (full security pipeline) | `0.330 ms` | `0.842 ms` | `1.455 ms` | `0.425 ms` |
| **Net Streamable HTTP Overhead** | **`+0.250 ms`** | **`+0.571 ms`** | **`+1.015 ms`** | **`+0.317 ms`** |

### Go Microbenchmarks (`windows/amd64`, `go1.27.4`)

```bash
go test -bench=. -benchmem ./test/bench
```

| Benchmark | Iterations | Latency (`ns/op`) | Memory (`B/op`) | Allocs (`allocs/op`) |
| --- | ---: | ---: | ---: | ---: |
| `BenchmarkFullPipelineHotPathAllow` | 35,025 | `37,110 ns/op` (`0.037 ms`) | `20,882 B/op` | `234` |
| `BenchmarkFullPipelineDenySQL` | 39,348 | `34,093 ns/op` (`0.034 ms`) | `37,878 B/op` | `159` |
| `BenchmarkResponseRedactorWithSecrets` | 51,764 | `23,083 ns/op` (`0.023 ms`) | `5,751 B/op` | `113` |
| `BenchmarkResponseRedactorClean` (4KB) | 1,569 | `766,224 ns/op` (`0.766 ms`) | `83,354 B/op` | `104` |
| `BenchmarkStreamableHTTPProxyEndToEnd` | 5,559 | `198,096 ns/op` (`0.198 ms`) | `44,983 B/op` | `416` |

---

## Repository Layout

```text
aegis-mcp/
├── AGENTS.md                        # Engineering & security invariants
├── cmd/aegis-mcp/                   # CLI: proxy, serve-http, pin, audit-verify
├── internal/
│   ├── protocol/                    # Lossless JSON-RPC 2.0 structs, MCP helpers, 10MB framing
│   ├── transport/                   # Bidirectional stdio proxy, Streamable HTTP+SSE proxy, Chain
│   ├── policy/                      # Strict YAML schema, precompiled cel-go engine, token-bucket limiter
│   ├── inspector/                   # Pure-Go SQL AST inspector, tool-poisoning scanner, SHA-256 pinner
│   ├── redactor/                    # Regex + Luhn + Shannon entropy recursive JSON redactor
│   ├── approval/                    # Race-free HITL broker, session cache, WebSocket EventHub
│   ├── audit/                       # Pure-Go SQLite hash-chained audit store & tamper verifier
│   ├── telemetry/                   # OpenTelemetry spans, W3C traceparent, Prometheus /metrics
│   └── server/                      # Localhost HTTP/WS control plane & //go:embed SPA serving
├── web/                             # React + TypeScript + Vite + Tailwind SOC dashboard
├── configs/                         # Sample policies (postgres-strict.yaml, dev-default.yaml)
├── test/
│   ├── mockserver/                  # Mock MCP server (--simulate-poison, --simulate-rugpull)
│   ├── security/                    # 20-payload automated red-team attack suite
│   └── bench/                       # Go benchmarks + p50/p95/p99 load runner
├── deploy/                          # docker-compose.yml (Jaeger + Prometheus + pre-provisioned Grafana)
└── .github/workflows/ci.yml         # CI: web build, go vet, go test -race, cross-OS zero-CGO builds
```

---

## Running Tests & Verification

```bash
# Static analysis
go vet ./...

# Full unit, integration, concurrency, and 20-payload red-team suite with race detector
go test -v -race ./...

# Red-team attack suite only
go test -v -race ./test/security/...

# Benchmarks & load runner
go test -bench=. -benchmem ./test/bench
go run ./test/bench/loadrunner -n 1000
```

## License

[MIT](LICENSE)
