package audit

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"testing"
)

func TestAuditHashChainVerifyAndTamperDetection(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "audit.db")

	store, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer store.Close()

	// Insert 50 chained audit events.
	for i := 1; i <= 50; i++ {
		decision := "ALLOW"
		ruleID := "allow-query"
		if i%5 == 0 {
			decision = "DENY"
			ruleID = "deny-drop"
		}
		_, err := store.Append(ctx, Entry{
			SessionID:       fmt.Sprintf("sess-%d", i%3),
			TraceID:         fmt.Sprintf("4bf92f3577b34da6a3ce929d0e0e%04d", i),
			Server:          "prod-db",
			Method:          "tools/call",
			ToolName:        "query_db",
			Decision:        decision,
			RuleID:          ruleID,
			RedactionCounts: map[string]int{"AWS_KEY": i % 2},
			LatencyMS:       float64(i) * 0.25,
			ArgsSHA256:      HashRawArgs([]byte(fmt.Sprintf(`{"sql":"SELECT %d LIMIT 1"}`, i))),
		})
		if err != nil {
			t.Fatalf("Append(%d): %v", i, err)
		}
	}

	// 1. Fresh chain passes verification across all 50 rows.
	res, err := store.Verify(ctx)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if !res.Valid || res.TotalRows != 50 {
		t.Fatalf("expected valid 50-row chain, got %+v", res)
	}

	// 2. Paginated query & filtering work properly.
	page, err := store.Query(ctx, QueryFilter{Decision: "DENY", Limit: 5, Offset: 0})
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if page.Total != 10 || len(page.Entries) != 5 {
		t.Fatalf("expected total=10 len=5 DENY rows, got total=%d len=%d", page.Total, len(page.Entries))
	}

	// 3. Manually tamper with row #27 directly in SQLite via UPDATE.
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("raw sql.Open: %v", err)
	}
	defer rawDB.Close()

	if _, err := rawDB.ExecContext(ctx, `UPDATE audit_events SET decision = 'ALLOW', rule_id = 'forged' WHERE id = 27`); err != nil {
		t.Fatalf("tamper UPDATE: %v", err)
	}

	tampered, err := store.Verify(ctx)
	if err != nil {
		t.Fatalf("Verify after tamper: %v", err)
	}
	if tampered.Valid {
		t.Fatalf("expected Verify to FAIL after tampering row 27, got %+v", tampered)
	}
	if tampered.CorruptedRowID != 27 {
		t.Fatalf("expected CorruptedRowID=27, got %+v", tampered)
	}
}

func TestAuditDetectsRowDeletion(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "audit_delete.db")

	store, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer store.Close()

	for i := 1; i <= 15; i++ {
		if _, err := store.Append(ctx, Entry{
			SessionID: "sess-del",
			Server:    "mock",
			Method:    "tools/call",
			ToolName:  "read_file",
			Decision:  "ALLOW",
			RuleID:    "allow-read",
			LatencyMS: 1.5,
		}); err != nil {
			t.Fatalf("Append(%d): %v", i, err)
		}
	}

	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("raw sql.Open: %v", err)
	}
	defer rawDB.Close()

	// Delete row #8 -> row #9's prev_hash no longer matches row #7's entry_hash!
	if _, err := rawDB.ExecContext(ctx, `DELETE FROM audit_events WHERE id = 8`); err != nil {
		t.Fatalf("tamper DELETE: %v", err)
	}

	res, err := store.Verify(ctx)
	if err != nil {
		t.Fatalf("Verify after delete: %v", err)
	}
	if res.Valid || res.CorruptedRowID != 9 {
		t.Fatalf("expected chain break pinpointing row 9 after deleting row 8, got %+v", res)
	}
}
