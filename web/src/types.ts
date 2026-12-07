export interface PendingApproval {
  approval_id: string;
  session_id: string;
  server: string;
  tool_name: string;
  rule_id: string;
  reason: string;
  role?: string;
  risk_score: number;
  arguments?: Record<string, unknown>;
  sql?: string;
  status: 'PENDING' | 'APPROVED' | 'DENIED' | 'EXPIRED';
  created_at: string;
  expires_at: string;
  remaining_ms: number;
}

export interface TrafficEvent {
  id: string;
  timestamp: string;
  session_id?: string;
  server?: string;
  method: string;
  tool_name?: string;
  status: string;
  rule_id?: string;
  reason?: string;
  latency_ms: number;
  redaction_count: number;
  redaction_categories?: Record<string, number>;
  metadata?: Record<string, unknown>;
}

export interface HealthResponse {
  status: string;
  version: string;
  uptime_seconds: number;
  pending_approvals: number;
  auth_required: boolean;
  policy_loaded: boolean;
  default_action: string;
  rule_count: number;
  audit_enabled?: boolean;
}

export interface AuditEntry {
  id: number;
  timestamp: string;
  session_id: string;
  trace_id: string;
  server: string;
  method: string;
  tool_name: string;
  decision: string;
  rule_id: string;
  redaction_counts?: Record<string, number>;
  latency_ms: number;
  args_sha256: string;
  prev_hash: string;
  entry_hash: string;
}

export interface AuditPage {
  entries: AuditEntry[];
  total: number;
  limit: number;
  offset: number;
}

export interface AuditVerifyResult {
  valid: boolean;
  total_rows: number;
  corrupted_row_id?: number;
  reason?: string;
}

export interface RateLimitConfig {
  RequestsPerMinute: number;
  Burst: number;
}

export interface SQLGuardConfig {
  Enabled: boolean;
  AllowWrites: boolean;
  RequireWhere: boolean;
  RequireLimit: boolean;
  MaxLimit: number;
  BlockedTables?: string[];
}

export interface PolicyRule {
  ID: string;
  Description: string;
  Server: string;
  Tool: string;
  When: string;
  Action: 'allow' | 'deny' | 'require_approval';
  RateLimit?: RateLimitConfig;
  SQLGuard?: SQLGuardConfig;
}

export interface PolicyConfig {
  Version: string;
  DefaultAction: string;
  SessionLimits: {
    MaxCallsPerSession: number;
    ApprovalTimeoutSeconds: number;
  };
  ToolGuard: {
    PoisoningMode: string;
    MaxDescriptionLength: number;
    Lockfile: string;
    PinningMode: string;
  };
  Rules: PolicyRule[];
}

export interface PinnedToolView {
  server: string;
  tool_name: string;
  sha256: string;
  description?: string;
  pinned_at?: string;
  source: 'lockfile' | 'session';
}

export interface PolicyResponse {
  policy: PolicyConfig | null;
  pinned_tools: PinnedToolView[];
}

export interface WSEventEnvelope {
  type: 'approval.requested' | 'approval.resolved' | 'approval.expired' | 'traffic.event';
  timestamp: string;
  payload: unknown;
}
