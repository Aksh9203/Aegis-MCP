package approval

import (
	"context"
	"errors"

	"github.com/Aksh9203/aegis-mcp/internal/policy"
)

// NewPolicyApprovalFunc adapts a Broker into policy.ApprovalFunc so
// policy.Middleware can pause REQUIRE_APPROVAL calls without importing approval.
func NewPolicyApprovalFunc(broker *Broker) policy.ApprovalFunc {
	return func(ctx context.Context, req policy.ApprovalRequest) (policy.ApprovalOutcome, error) {
		if broker == nil {
			return policy.ApprovalOutcome{
				Approved: false,
				Reason:   "approval broker unavailable (fail-closed)",
			}, errors.New("approval: nil broker")
		}
		decision, err := broker.RequestApproval(ctx, ApprovalRequest{
			SessionID: req.SessionID,
			Server:    req.Server,
			ToolName:  req.ToolName,
			RuleID:    req.RuleID,
			Reason:    req.Reason,
			Role:      req.Role,
			Arguments: req.Arguments,
			SQL:       req.SQL,
			Timeout:   req.Timeout,
		})
		if errors.Is(err, ErrApprovalTimeout) || decision.Type == DecisionExpired {
			return policy.ApprovalOutcome{
				Approved:   false,
				TimedOut:   true,
				ApprovalID: decision.ApprovalID,
				Scope:      string(DecisionExpired),
				Reason:     decision.Reason,
			}, err
		}
		if err != nil {
			return policy.ApprovalOutcome{
				Approved:   false,
				ApprovalID: decision.ApprovalID,
				Reason:     err.Error(),
			}, err
		}
		return policy.ApprovalOutcome{
			Approved:   decision.Approved(),
			ApprovalID: decision.ApprovalID,
			Scope:      string(decision.Type),
			Reason:     decision.Reason,
			Operator:   decision.Operator,
		}, nil
	}
}
