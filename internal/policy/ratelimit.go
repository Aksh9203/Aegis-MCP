package policy

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"

	"golang.org/x/time/rate"
)

var (
	// ErrRateLimited is returned whenever a per-rule token bucket or session call budget is exceeded.
	ErrRateLimited = errors.New("policy: rate limit exceeded")
	// ErrSessionBudgetExceeded indicates a session has exhausted its max_calls_per_session cap.
	ErrSessionBudgetExceeded = fmt.Errorf("%w: session call budget exceeded", ErrRateLimited)
	// ErrToolRateLimitExceeded indicates a rule/tool token bucket has no remaining tokens.
	ErrToolRateLimitExceeded = fmt.Errorf("%w: tool rate limit exceeded", ErrRateLimited)
)

// Limiter enforces thread-safe per-(session, rule/tool) token-bucket rate limits
// and atomic per-session call budgets.
type Limiter struct {
	maxCallsPerSession int64

	mu       sync.Mutex
	buckets  map[string]*rate.Limiter
	sessions map[string]*atomic.Int64
}

// NewLimiter creates a Limiter with the specified per-session call budget.
// A maxCallsPerSession <= 0 disables the session call cap while still allowing
// per-rule token-bucket rate limits.
func NewLimiter(maxCallsPerSession int) *Limiter {
	return &Limiter{
		maxCallsPerSession: int64(maxCallsPerSession),
		buckets:            make(map[string]*rate.Limiter),
		sessions:           make(map[string]*atomic.Int64),
	}
}

// RecordSessionCall atomically increments the call counter for sessionID and
// returns the new count. If max_calls_per_session is configured and exceeded,
// ErrSessionBudgetExceeded (wrapping ErrRateLimited) is returned.
func (l *Limiter) RecordSessionCall(sessionID string) (int64, error) {
	if l == nil {
		return 0, fmt.Errorf("%w: nil limiter (fail-closed)", ErrRateLimited)
	}
	counter := l.getSessionCounter(sessionID)
	count := counter.Add(1)
	if l.maxCallsPerSession > 0 && count > l.maxCallsPerSession {
		return count, fmt.Errorf("%w (%d/%d calls)", ErrSessionBudgetExceeded, count, l.maxCallsPerSession)
	}
	return count, nil
}

// SessionCallCount returns the current atomic call count for sessionID.
func (l *Limiter) SessionCallCount(sessionID string) int64 {
	if l == nil {
		return 0
	}
	return l.getSessionCounter(sessionID).Load()
}

// AllowRule consumes one token from the per-(sessionID, key) token bucket
// configured by cfg. Returns ErrToolRateLimitExceeded (wrapping ErrRateLimited)
// when no token is available or if cfg is invalid (fail-closed).
func (l *Limiter) AllowRule(sessionID, key string, cfg RateLimitConfig) error {
	if l == nil {
		return fmt.Errorf("%w: nil limiter (fail-closed)", ErrRateLimited)
	}
	if cfg.RequestsPerMinute <= 0 || cfg.Burst <= 0 {
		return fmt.Errorf("%w: invalid rate_limit config (fail-closed)", ErrToolRateLimitExceeded)
	}

	bucketKey := sessionID + "\x00" + key
	lim := l.getOrCreateBucket(bucketKey, cfg)
	if !lim.Allow() {
		return fmt.Errorf("%w for %q (limit %d req/min, burst %d)",
			ErrToolRateLimitExceeded, key, cfg.RequestsPerMinute, cfg.Burst)
	}
	return nil
}

func (l *Limiter) getSessionCounter(sessionID string) *atomic.Int64 {
	l.mu.Lock()
	defer l.mu.Unlock()

	c, ok := l.sessions[sessionID]
	if !ok {
		c = &atomic.Int64{}
		l.sessions[sessionID] = c
	}
	return c
}

func (l *Limiter) getOrCreateBucket(bucketKey string, cfg RateLimitConfig) *rate.Limiter {
	l.mu.Lock()
	defer l.mu.Unlock()

	lim, ok := l.buckets[bucketKey]
	if !ok {
		perSec := rate.Limit(float64(cfg.RequestsPerMinute) / 60.0)
		lim = rate.NewLimiter(perSec, cfg.Burst)
		l.buckets[bucketKey] = lim
	}
	return lim
}
