package approval

import (
	"crypto/rand"
	"encoding/hex"
	"sync"
	"time"
)

// EventType identifies the kind of real-time control-plane event sent over WebSocket.
type EventType string

const (
	EventApprovalRequested EventType = "approval.requested"
	EventApprovalResolved  EventType = "approval.resolved"
	EventApprovalExpired   EventType = "approval.expired"
	EventTraffic           EventType = "traffic.event"
)

// Event is the JSON envelope broadcast to WebSocket subscribers.
type Event struct {
	Type      EventType `json:"type"`
	Timestamp time.Time `json:"timestamp"`
	Payload   any       `json:"payload"`
}

// TrafficEvent captures a single observed MCP request/response for the live dashboard feed.
// Raw secrets MUST NEVER be placed in TrafficEvent.
type TrafficEvent struct {
	ID                  string         `json:"id"`
	Timestamp           time.Time      `json:"timestamp"`
	SessionID           string         `json:"session_id,omitempty"`
	Server              string         `json:"server,omitempty"`
	Method              string         `json:"method"`
	ToolName            string         `json:"tool_name,omitempty"`
	Status              string         `json:"status"`
	RuleID              string         `json:"rule_id,omitempty"`
	Reason              string         `json:"reason,omitempty"`
	LatencyMS           float64        `json:"latency_ms"`
	RedactionCount      int            `json:"redaction_count"`
	RedactionCategories map[string]int `json:"redaction_categories,omitempty"`
	Metadata            map[string]any `json:"metadata,omitempty"`
}

// DefaultTrafficBufferSize is the default ring buffer capacity for GET /api/events.
const DefaultTrafficBufferSize = 500

// EventHub broadcasts approval and traffic events to WebSocket subscribers
// without ever blocking the data plane, and retains a bounded ring buffer of
// recent TrafficEvents.
type EventHub struct {
	mu          sync.RWMutex
	subscribers map[chan Event]struct{}
	ring        []TrafficEvent
	ringCap     int
	ringHead    int
	ringCount   int
}

// NewEventHub creates an EventHub with a traffic ring buffer of bufferSize events.
func NewEventHub(bufferSize int) *EventHub {
	if bufferSize <= 0 {
		bufferSize = DefaultTrafficBufferSize
	}
	return &EventHub{
		subscribers: make(map[chan Event]struct{}),
		ring:        make([]TrafficEvent, bufferSize),
		ringCap:     bufferSize,
	}
}

// Subscribe registers a new event listener and returns its receive channel
// alongside an idempotent unsubscribe function.
func (h *EventHub) Subscribe() (<-chan Event, func()) {
	ch := make(chan Event, 64)
	h.mu.Lock()
	h.subscribers[ch] = struct{}{}
	h.mu.Unlock()

	var once sync.Once
	unsubscribe := func() {
		once.Do(func() {
			h.mu.Lock()
			if _, ok := h.subscribers[ch]; ok {
				delete(h.subscribers, ch)
				close(ch)
			}
			h.mu.Unlock()
		})
	}
	return ch, unsubscribe
}

// Publish broadcasts ev to all active subscribers (non-blocking) and stores
// traffic events in the ring buffer.
func (h *EventHub) Publish(ev Event) {
	if h == nil {
		return
	}
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}

	h.mu.Lock()
	if ev.Type == EventTraffic {
		if te, ok := ev.Payload.(TrafficEvent); ok {
			if te.ID == "" {
				te.ID = newRandomID("evt")
			}
			if te.Timestamp.IsZero() {
				te.Timestamp = ev.Timestamp
			}
			ev.Payload = te
			h.appendTrafficLocked(te)
		}
	}
	for ch := range h.subscribers {
		select {
		case ch <- ev:
		default:
			// Drop for slow consumers so the MCP data plane never stalls.
		}
	}
	h.mu.Unlock()
}

// RecordTraffic is a convenience wrapper that publishes a TrafficEvent.
func (h *EventHub) RecordTraffic(ev TrafficEvent) {
	if h == nil {
		return
	}
	if ev.ID == "" {
		ev.ID = newRandomID("evt")
	}
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
	h.Publish(Event{
		Type:      EventTraffic,
		Timestamp: ev.Timestamp,
		Payload:   ev,
	})
}

// RecentTraffic returns up to limit most recent traffic events, newest first.
func (h *EventHub) RecentTraffic(limit int) []TrafficEvent {
	if h == nil {
		return nil
	}
	h.mu.RLock()
	defer h.mu.RUnlock()

	n := h.ringCount
	if limit > 0 && limit < n {
		n = limit
	}
	out := make([]TrafficEvent, 0, n)
	for i := 0; i < n; i++ {
		idx := (h.ringHead - 1 - i + h.ringCap) % h.ringCap
		out = append(out, h.ring[idx])
	}
	return out
}

func (h *EventHub) appendTrafficLocked(ev TrafficEvent) {
	h.ring[h.ringHead] = ev
	h.ringHead = (h.ringHead + 1) % h.ringCap
	if h.ringCount < h.ringCap {
		h.ringCount++
	}
}

func newRandomID(prefix string) string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return prefix + "_fallback"
	}
	return prefix + "_" + hex.EncodeToString(b[:])
}
