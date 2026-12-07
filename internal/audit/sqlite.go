package audit

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

// GenesisHash is the 64-zero-hex prev_hash for the first entry in a fresh audit chain.
const GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

const schemaSQL = `
CREATE TABLE IF NOT EXISTS audit_events (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	timestamp TEXT NOT NULL,
	session_id TEXT NOT NULL,
	trace_id TEXT NOT NULL,
	server TEXT NOT NULL,
	method TEXT NOT NULL,
	tool_name TEXT NOT NULL,
	decision TEXT NOT NULL,
	rule_id TEXT NOT NULL,
	redaction_counts TEXT NOT NULL,
	latency_ms REAL NOT NULL,
	args_sha256 TEXT NOT NULL,
	prev_hash TEXT NOT NULL,
	entry_hash TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_events(timestamp);
CREATE INDEX IF NOT EXISTS idx_audit_decision ON audit_events(decision);
CREATE INDEX IF NOT EXISTS idx_audit_tool_name ON audit_events(tool_name);
CREATE INDEX IF NOT EXISTS idx_audit_session_id ON audit_events(session_id);
`

// Entry represents a single immutable, hash-chained security audit row.
type Entry struct {
	ID              int64          `json:"id"`
	Timestamp       string         `json:"timestamp"`
	SessionID       string         `json:"session_id"`
	TraceID         string         `json:"trace_id"`
	Server          string         `json:"server"`
	Method          string         `json:"method"`
	ToolName        string         `json:"tool_name"`
	Decision        string         `json:"decision"`
	RuleID          string         `json:"rule_id"`
	RedactionCounts map[string]int `json:"redaction_counts,omitempty"`
	LatencyMS       float64        `json:"latency_ms"`
	ArgsSHA256      string         `json:"args_sha256"`
	PrevHash        string         `json:"prev_hash"`
	EntryHash       string         `json:"entry_hash"`
}

// QueryFilter specifies pagination and search criteria for GET /api/audit.
type QueryFilter struct {
	SessionID string
	ToolName  string
	Decision  string
	RuleID    string
	Search    string
	Limit     int
	Offset    int
}

// QueryPage is a paginated audit query response.
type QueryPage struct {
	Entries []Entry `json:"entries"`
	Total   int     `json:"total"`
	Limit   int     `json:"limit"`
	Offset  int     `json:"offset"`
}

// VerifyResult reports the cryptographic integrity status of the audit hash chain.
type VerifyResult struct {
	Valid          bool   `json:"valid"`
	TotalRows      int    `json:"total_rows"`
	CorruptedRowID int64  `json:"corrupted_row_id,omitempty"`
	Reason         string `json:"reason,omitempty"`
}

// Store is a concurrency-safe, pure-Go SQLite audit log with SHA-256 hash chaining.
type Store struct {
	mu sync.Mutex
	db *sql.DB
}

// Open opens (or creates) a SQLite audit database at dbPath and ensures the
// hash-chained schema and WAL durability pragmas are configured.
func Open(dbPath string) (*Store, error) {
	if strings.TrimSpace(dbPath) == "" {
		return nil, errors.New("audit: db path is required")
	}
	if dbPath != ":memory:" && !strings.HasPrefix(dbPath, "file:") {
		dir := filepath.Dir(dbPath)
		if dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return nil, fmt.Errorf("audit: create db directory %q: %w", dir, err)
			}
		}
	}

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("audit: open sqlite %q: %w", dbPath, err)
	}
	// SQLite works best with a single writer connection in pure-Go mode.
	db.SetMaxOpenConns(1)

	pragmas := []string{
		"PRAGMA journal_mode=WAL;",
		"PRAGMA synchronous=FULL;",
		"PRAGMA busy_timeout=5000;",
	}
	for _, p := range pragmas {
		if _, err := db.Exec(p); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("audit: apply pragma %q: %w", p, err)
		}
	}

	if _, err := db.Exec(schemaSQL); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("audit: init schema: %w", err)
	}

	return &Store{db: db}, nil
}

// Close closes the underlying SQLite database connection.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.db.Close()
}

// Append writes a new audit entry linked cryptographically to the previous row.
// Writes are serialized with a mutex and SQLite transaction to guarantee a strict
// linear hash chain under concurrency.
func (s *Store) Append(ctx context.Context, entry Entry) (Entry, error) {
	if s == nil || s.db == nil {
		return Entry{}, errors.New("audit: store is nil")
	}

	if entry.Timestamp == "" {
		entry.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	}
	// Normalize latency to microsecond precision so SQLite REAL round-trips deterministically.
	entry.LatencyMS = math.Round(entry.LatencyMS*1000.0) / 1000.0

	redactionJSON, err := marshalRedactionCounts(entry.RedactionCounts)
	if err != nil {
		return Entry{}, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Entry{}, fmt.Errorf("audit: begin tx: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	prevHash := GenesisHash
	var lastHash string
	err = tx.QueryRowContext(ctx, `SELECT entry_hash FROM audit_events ORDER BY id DESC LIMIT 1`).Scan(&lastHash)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return Entry{}, fmt.Errorf("audit: read previous hash: %w", err)
	}
	if err == nil && lastHash != "" {
		prevHash = lastHash
	}

	entry.PrevHash = prevHash
	entry.EntryHash = ComputeEntryHash(prevHash, entry, redactionJSON)

	res, err := tx.ExecContext(ctx, `
		INSERT INTO audit_events (
			timestamp, session_id, trace_id, server, method, tool_name,
			decision, rule_id, redaction_counts, latency_ms, args_sha256,
			prev_hash, entry_hash
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		entry.Timestamp,
		entry.SessionID,
		entry.TraceID,
		entry.Server,
		entry.Method,
		entry.ToolName,
		entry.Decision,
		entry.RuleID,
		redactionJSON,
		entry.LatencyMS,
		entry.ArgsSHA256,
		entry.PrevHash,
		entry.EntryHash,
	)
	if err != nil {
		return Entry{}, fmt.Errorf("audit: insert event: %w", err)
	}

	id, err := res.LastInsertId()
	if err != nil {
		return Entry{}, fmt.Errorf("audit: read inserted id: %w", err)
	}
	entry.ID = id

	if err := tx.Commit(); err != nil {
		return Entry{}, fmt.Errorf("audit: commit tx: %w", err)
	}
	return entry, nil
}

// Verify scans the entire audit_events table in ascending ID order and verifies
// every prev_hash link and recomputed SHA-256 entry_hash. Any modified, forged,
// or deleted row causes Valid=false and pinpoints the exact corrupted row ID.
func (s *Store) Verify(ctx context.Context) (VerifyResult, error) {
	if s == nil || s.db == nil {
		return VerifyResult{}, errors.New("audit: store is nil")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	rows, err := s.db.QueryContext(ctx, `
		SELECT id, timestamp, session_id, trace_id, server, method, tool_name,
		       decision, rule_id, redaction_counts, latency_ms, args_sha256,
		       prev_hash, entry_hash
		FROM audit_events
		ORDER BY id ASC`)
	if err != nil {
		return VerifyResult{}, fmt.Errorf("audit: query chain: %w", err)
	}
	defer rows.Close()

	expectedPrev := GenesisHash
	count := 0

	for rows.Next() {
		var (
			e             Entry
			redactionJSON string
		)
		if err := rows.Scan(
			&e.ID,
			&e.Timestamp,
			&e.SessionID,
			&e.TraceID,
			&e.Server,
			&e.Method,
			&e.ToolName,
			&e.Decision,
			&e.RuleID,
			&redactionJSON,
			&e.LatencyMS,
			&e.ArgsSHA256,
			&e.PrevHash,
			&e.EntryHash,
		); err != nil {
			return VerifyResult{}, fmt.Errorf("audit: scan row: %w", err)
		}
		count++

		if e.PrevHash != expectedPrev {
			return VerifyResult{
				Valid:          false,
				TotalRows:      count,
				CorruptedRowID: e.ID,
				Reason: fmt.Sprintf("hash chain broken at row id=%d: prev_hash mismatch (expected %s, got %s; possible row deletion or tampering)",
					e.ID, expectedPrev, e.PrevHash),
			}, nil
		}

		expectedHash := ComputeEntryHash(e.PrevHash, e, redactionJSON)
		if e.EntryHash != expectedHash {
			return VerifyResult{
				Valid:          false,
				TotalRows:      count,
				CorruptedRowID: e.ID,
				Reason: fmt.Sprintf("tampering detected at row id=%d: entry_hash mismatch (expected %s, got %s)",
					e.ID, expectedHash, e.EntryHash),
			}, nil
		}

		expectedPrev = e.EntryHash
	}

	if err := rows.Err(); err != nil {
		return VerifyResult{}, fmt.Errorf("audit: iterate rows: %w", err)
	}

	return VerifyResult{
		Valid:     true,
		TotalRows: count,
	}, nil
}

// Query returns a paginated, newest-first slice of audit entries matching filter.
func (s *Store) Query(ctx context.Context, filter QueryFilter) (QueryPage, error) {
	if s == nil || s.db == nil {
		return QueryPage{}, errors.New("audit: store is nil")
	}

	limit := filter.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	offset := filter.Offset
	if offset < 0 {
		offset = 0
	}

	var (
		clauses []string
		args    []any
	)
	if v := strings.TrimSpace(filter.SessionID); v != "" {
		clauses = append(clauses, "session_id = ?")
		args = append(args, v)
	}
	if v := strings.TrimSpace(filter.ToolName); v != "" {
		clauses = append(clauses, "tool_name = ?")
		args = append(args, v)
	}
	if v := strings.TrimSpace(filter.Decision); v != "" {
		clauses = append(clauses, "UPPER(decision) = UPPER(?)")
		args = append(args, v)
	}
	if v := strings.TrimSpace(filter.RuleID); v != "" {
		clauses = append(clauses, "rule_id = ?")
		args = append(args, v)
	}
	if v := strings.TrimSpace(filter.Search); v != "" {
		like := "%" + v + "%"
		clauses = append(clauses, "(tool_name LIKE ? OR rule_id LIKE ? OR session_id LIKE ? OR method LIKE ? OR trace_id LIKE ?)")
		args = append(args, like, like, like, like, like)
	}

	whereSQL := ""
	if len(clauses) > 0 {
		whereSQL = " WHERE " + strings.Join(clauses, " AND ")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	var total int
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM audit_events"+whereSQL, args...).Scan(&total); err != nil {
		return QueryPage{}, fmt.Errorf("audit: count rows: %w", err)
	}

	queryArgs := append(append([]any{}, args...), limit, offset)
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, timestamp, session_id, trace_id, server, method, tool_name,
		       decision, rule_id, redaction_counts, latency_ms, args_sha256,
		       prev_hash, entry_hash
		FROM audit_events`+whereSQL+` ORDER BY id DESC LIMIT ? OFFSET ?`, queryArgs...)
	if err != nil {
		return QueryPage{}, fmt.Errorf("audit: query entries: %w", err)
	}
	defer rows.Close()

	entries := make([]Entry, 0, limit)
	for rows.Next() {
		var (
			e             Entry
			redactionJSON string
		)
		if err := rows.Scan(
			&e.ID,
			&e.Timestamp,
			&e.SessionID,
			&e.TraceID,
			&e.Server,
			&e.Method,
			&e.ToolName,
			&e.Decision,
			&e.RuleID,
			&redactionJSON,
			&e.LatencyMS,
			&e.ArgsSHA256,
			&e.PrevHash,
			&e.EntryHash,
		); err != nil {
			return QueryPage{}, fmt.Errorf("audit: scan entry: %w", err)
		}
		if redactionJSON != "" && redactionJSON != "{}" {
			_ = json.Unmarshal([]byte(redactionJSON), &e.RedactionCounts)
		}
		entries = append(entries, e)
	}
	if err := rows.Err(); err != nil {
		return QueryPage{}, fmt.Errorf("audit: iterate entries: %w", err)
	}

	return QueryPage{
		Entries: entries,
		Total:   total,
		Limit:   limit,
		Offset:  offset,
	}, nil
}

// ComputeEntryHash computes SHA256(prevHash || canonicalFields) as lowercase hex.
func ComputeEntryHash(prevHash string, e Entry, redactionCountsJSON string) string {
	const sep = "\x1f"
	canonical := strings.Join([]string{
		prevHash,
		e.Timestamp,
		e.SessionID,
		e.TraceID,
		e.Server,
		e.Method,
		e.ToolName,
		e.Decision,
		e.RuleID,
		redactionCountsJSON,
		fmt.Sprintf("%.3f", e.LatencyMS),
		e.ArgsSHA256,
	}, sep)
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:])
}

// HashRawArgs computes a deterministic SHA-256 digest of raw tool arguments so
// audit rows prove payload identity without storing raw sensitive inputs.
func HashRawArgs(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func marshalRedactionCounts(counts map[string]int) (string, error) {
	if len(counts) == 0 {
		return "{}", nil
	}
	// Go's encoding/json sorts map keys lexicographically for canonical serialization.
	b, err := json.Marshal(counts)
	if err != nil {
		return "", fmt.Errorf("audit: marshal redaction_counts: %w", err)
	}
	return string(b), nil
}
