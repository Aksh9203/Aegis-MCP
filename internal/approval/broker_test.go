package approval

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestBrokerTwentySimultaneousApprovalsAndIsolation(t *testing.T) {
	const total = 20
	baselineGoroutines := runtime.NumGoroutine()

	hub := NewEventHub(128)
	evCh, unsub := hub.Subscribe()
	defer unsub()

	broker := NewBroker(400*time.Millisecond, hub)

	type outcome struct {
		idx int
		dec Decision
		err error
	}

	results := make([]outcome, total)
	doneCh := make(chan int, total)

	var wg sync.WaitGroup
	wg.Add(total)
	for i := 0; i < total; i++ {
		idx := i
		go func() {
			defer wg.Done()
			dec, err := broker.RequestApproval(context.Background(), ApprovalRequest{
				SessionID: fmt.Sprintf("sess-%d", idx),
				Server:    "prod-db",
				ToolName:  "delete_record",
				RuleID:    "approve-delete",
				Reason:    fmt.Sprintf("delete #%d", idx),
				Arguments: map[string]any{"idx": idx},
				Timeout:   450 * time.Millisecond,
			})
			results[idx] = outcome{idx: idx, dec: dec, err: err}
			doneCh <- idx
		}()
	}

	// Wait until all 20 requests are registered as pending.
	deadline := time.Now().Add(3 * time.Second)
	var pending []PendingApproval
	for time.Now().Before(deadline) {
		pending = broker.ListPending()
		if len(pending) == total {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if len(pending) != total {
		t.Fatalf("expected %d pending approvals, got %d", total, len(pending))
	}

	// Map idx -> approvalID.
	idByIdx := make(map[int]string, total)
	for _, p := range pending {
		idxVal, ok := p.Arguments["idx"].(int)
		if !ok {
			t.Fatalf("missing idx in arguments: %+v", p.Arguments)
		}
		idByIdx[idxVal] = p.ApprovalID
	}

	// Approve ONLY #7.
	if _, err := broker.Resolve(idByIdx[7], DecisionApproveOnce, "approved #7", "alice"); err != nil {
		t.Fatalf("Resolve(#7): %v", err)
	}
	select {
	case gotIdx := <-doneCh:
		if gotIdx != 7 {
			t.Fatalf("expected ONLY #7 to unblock first, got #%d", gotIdx)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for #7 to unblock")
	}
	if broker.PendingCount() != total-1 {
		t.Fatalf("expected %d remaining pending after approving #7, got %d", total-1, broker.PendingCount())
	}

	// Deny ONLY #12.
	if _, err := broker.Resolve(idByIdx[12], DecisionDeny, "denied #12", "bob"); err != nil {
		t.Fatalf("Resolve(#12): %v", err)
	}
	select {
	case gotIdx := <-doneCh:
		if gotIdx != 12 {
			t.Fatalf("expected ONLY #12 to unblock next, got #%d", gotIdx)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for #12 to unblock")
	}
	if broker.PendingCount() != total-2 {
		t.Fatalf("expected %d remaining pending after denying #12, got %d", total-2, broker.PendingCount())
	}

	// Let remaining 18 expire fail-closed.
	wg.Wait()

	for i := 0; i < total; i++ {
		r := results[i]
		switch i {
		case 7:
			if r.err != nil || !r.dec.Approved() || r.dec.Type != DecisionApproveOnce {
				t.Fatalf("#7 expected APPROVE_ONCE, got dec=%+v err=%v", r.dec, r.err)
			}
		case 12:
			if r.err != nil || r.dec.Approved() || r.dec.Type != DecisionDeny {
				t.Fatalf("#12 expected DENY, got dec=%+v err=%v", r.dec, r.err)
			}
		default:
			if !errors.Is(r.err, ErrApprovalTimeout) || r.dec.Type != DecisionExpired {
				t.Fatalf("#%d expected ErrApprovalTimeout / EXPIRED, got dec=%+v err=%v", i, r.dec, r.err)
			}
		}
	}

	if broker.PendingCount() != 0 {
		t.Fatalf("expected 0 pending after all settled, got %d", broker.PendingCount())
	}

	// Verify events arrived on the hub without blocking.
	drainCount := 0
	for {
		select {
		case <-evCh:
			drainCount++
		default:
			goto drained
		}
	}
drained:
	if drainCount == 0 {
		t.Fatalf("expected approval events on EventHub")
	}

	// Allow runtime scheduler to reclaim finished goroutines and verify no leak.
	runtime.GC()
	time.Sleep(30 * time.Millisecond)
	afterGoroutines := runtime.NumGoroutine()
	if afterGoroutines > baselineGoroutines+5 {
		t.Fatalf("potential goroutine leak: before=%d, after=%d", baselineGoroutines, afterGoroutines)
	}
}

func TestBrokerDoubleResolutionRaceAndSessionApprovalCache(t *testing.T) {
	broker := NewBroker(5*time.Second, nil)

	t.Run("double resolution prevented under high concurrency", func(t *testing.T) {
		done := make(chan Decision, 1)
		go func() {
			dec, _ := broker.RequestApproval(context.Background(), ApprovalRequest{
				SessionID: "sess-race",
				Server:    "prod-db",
				ToolName:  "delete_record",
				RuleID:    "r1",
				Timeout:   5 * time.Second,
			})
			done <- dec
		}()

		var approvalID string
		for i := 0; i < 100; i++ {
			if p := broker.ListPending(); len(p) == 1 {
				approvalID = p[0].ApprovalID
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		if approvalID == "" {
			t.Fatalf("approval never became pending")
		}

		const racers = 50
		var (
			wins   atomic.Int64
			losses atomic.Int64
			wg     sync.WaitGroup
		)
		wg.Add(racers)
		for i := 0; i < racers; i++ {
			go func(n int) {
				defer wg.Done()
				decType := DecisionApproveOnce
				if n%2 == 1 {
					decType = DecisionDeny
				}
				_, err := broker.Resolve(approvalID, decType, "race", "op")
				if err == nil {
					wins.Add(1)
				} else if errors.Is(err, ErrAlreadyResolved) {
					losses.Add(1)
				} else {
					t.Errorf("unexpected error: %v", err)
				}
			}(i)
		}
		wg.Wait()
		<-done

		if wins.Load() != 1 || losses.Load() != racers-1 {
			t.Fatalf("expected exactly 1 win and %d ErrAlreadyResolved, got wins=%d losses=%d", racers-1, wins.Load(), losses.Load())
		}
	})

	t.Run("APPROVE_SESSION caches approval per (sessionID, toolName)", func(t *testing.T) {
		done := make(chan Decision, 1)
		go func() {
			dec, err := broker.RequestApproval(context.Background(), ApprovalRequest{
				SessionID: "sess-cache",
				Server:    "prod-db",
				ToolName:  "update_row",
				RuleID:    "r-update",
				Timeout:   5 * time.Second,
			})
			if err != nil {
				t.Errorf("unexpected error: %v", err)
			}
			done <- dec
		}()

		var approvalID string
		for i := 0; i < 100; i++ {
			if p := broker.ListPending(); len(p) == 1 {
				approvalID = p[0].ApprovalID
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		if _, err := broker.Resolve(approvalID, DecisionApproveSession, "session ok", "admin"); err != nil {
			t.Fatalf("Resolve: %v", err)
		}
		first := <-done
		if first.Type != DecisionApproveSession || !first.Approved() {
			t.Fatalf("expected APPROVE_SESSION, got %+v", first)
		}

		// Second call for SAME (sessionID, toolName) returns immediately without blocking!
		start := time.Now()
		second, err := broker.RequestApproval(context.Background(), ApprovalRequest{
			SessionID: "sess-cache",
			Server:    "prod-db",
			ToolName:  "update_row",
			RuleID:    "r-update",
			Timeout:   50 * time.Millisecond,
		})
		if err != nil || !second.Approved() || second.Type != DecisionApproveSession {
			t.Fatalf("expected cached APPROVE_SESSION, got dec=%+v err=%v", second, err)
		}
		if time.Since(start) > 100*time.Millisecond {
			t.Fatalf("cached session approval unexpectedly blocked for %v", time.Since(start))
		}

		// Different tool in same session MUST NOT reuse approval (times out cleanly).
		_, err = broker.RequestApproval(context.Background(), ApprovalRequest{
			SessionID: "sess-cache",
			Server:    "prod-db",
			ToolName:  "other_tool",
			RuleID:    "r-other",
			Timeout:   40 * time.Millisecond,
		})
		if !errors.Is(err, ErrApprovalTimeout) {
			t.Fatalf("different tool should not inherit session approval, got err=%v", err)
		}
	})
}
