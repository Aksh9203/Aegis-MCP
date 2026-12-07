package transport

import (
	"context"

	"github.com/Aksh9203/aegis-mcp/internal/protocol"
)

// Chain composes multiple Middleware instances into a single ordered pipeline.
// Nil entries are skipped. OnClientMessage short-circuits immediately on the
// first non-ALLOW decision or error (fail-closed). OnServerMessage runs in
// order and short-circuits on the first error or dropped (nil) message.
func Chain(middlewares ...Middleware) Middleware {
	filtered := make([]Middleware, 0, len(middlewares))
	for _, mw := range middlewares {
		if mw != nil {
			filtered = append(filtered, mw)
		}
	}
	if len(filtered) == 0 {
		return Hooks{}
	}
	if len(filtered) == 1 {
		return filtered[0]
	}
	return &middlewareChain{items: filtered}
}

type middlewareChain struct {
	items []Middleware
}

func (c *middlewareChain) OnClientMessage(ctx context.Context, msg *protocol.Message) (Decision, *protocol.Message, error) {
	cur := msg
	for _, mw := range c.items {
		decision, next, err := mw.OnClientMessage(ctx, cur)
		if err != nil || decision != DecisionAllow {
			return decision, next, err
		}
		if next != nil {
			cur = next
		}
	}
	return DecisionAllow, cur, nil
}

func (c *middlewareChain) OnServerMessage(ctx context.Context, origReq *protocol.Message, msg *protocol.Message) (*protocol.Message, error) {
	cur := msg
	for _, mw := range c.items {
		next, err := mw.OnServerMessage(ctx, origReq, cur)
		if err != nil || next == nil {
			return next, err
		}
		cur = next
	}
	return cur, nil
}
