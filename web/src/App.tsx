import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Activity, EyeOff, Lock, ShieldCheck, ShieldOff, Wifi, WifiOff } from 'lucide-react';
import {
  HealthResponse,
  PendingApproval,
  PinnedToolView,
  PolicyConfig,
  PolicyResponse,
  TrafficEvent,
  WSEventEnvelope,
} from './types';
import { PendingApprovalsTab } from './components/PendingApprovalsTab';
import { LiveTrafficTab } from './components/LiveTrafficTab';
import { PolicyAndPinsTab } from './components/PolicyAndPinsTab';
import { AuditLogTab } from './components/AuditLogTab';

type Tab = 'approvals' | 'traffic' | 'policy' | 'audit';

export const App: React.FC = () => {
  const [activeTab, setActiveTab] = useState<Tab>('approvals');
  const [wsConnected, setWsConnected] = useState(false);
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [pending, setPending] = useState<PendingApproval[]>([]);
  const [events, setEvents] = useState<TrafficEvent[]>([]);
  const [policyCfg, setPolicyCfg] = useState<PolicyConfig | null>(null);
  const [pinnedTools, setPinnedTools] = useState<PinnedToolView[]>([]);
  const [token, setToken] = useState<string>(() => window.localStorage.getItem('aegis_ui_token') ?? '');
  const [authError, setAuthError] = useState(false);
  const [errorBanner, setErrorBanner] = useState<string | null>(null);
  const wsRef = useRef<WebSocket | null>(null);

  const authHeaders = useCallback((): HeadersInit => {
    const h: Record<string, string> = { 'Content-Type': 'application/json' };
    if (token.trim()) {
      h['Authorization'] = `Bearer ${token.trim()}`;
    }
    return h;
  }, [token]);

  const hydrate = useCallback(async () => {
    try {
      const healthRes = await fetch('/api/health');
      if (healthRes.ok) {
        setHealth((await healthRes.json()) as HealthResponse);
      }

      const [pendingRes, eventsRes, policyRes] = await Promise.all([
        fetch('/api/approvals/pending', { headers: authHeaders() }),
        fetch('/api/events?limit=200', { headers: authHeaders() }),
        fetch('/api/policy', { headers: authHeaders() }),
      ]);

      if (pendingRes.status === 401 || eventsRes.status === 401 || policyRes.status === 401) {
        setAuthError(true);
        return;
      }

      setAuthError(false);
      setErrorBanner(null);

      if (pendingRes.ok) {
        const data = (await pendingRes.json()) as { pending: PendingApproval[] };
        setPending(data.pending ?? []);
      }
      if (eventsRes.ok) {
        const data = (await eventsRes.json()) as { events: TrafficEvent[] };
        setEvents(data.events ?? []);
      }
      if (policyRes.ok) {
        const data = (await policyRes.json()) as PolicyResponse;
        setPolicyCfg(data.policy ?? null);
        setPinnedTools(data.pinned_tools ?? []);
      }
    } catch {
      setErrorBanner('Unable to reach AegisMCP control plane API.');
    }
  }, [authHeaders]);

  useEffect(() => {
    void hydrate();
  }, [hydrate]);

  useEffect(() => {
    let closedByCleanup = false;
    let reconnectTimer: number | undefined;

    const connect = () => {
      const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      const qs = token.trim() ? `?token=${encodeURIComponent(token.trim())}` : '';
      const ws = new WebSocket(`${proto}//${window.location.host}/ws${qs}`);
      wsRef.current = ws;

      ws.onopen = () => {
        setWsConnected(true);
        void hydrate();
      };

      ws.onmessage = (msg) => {
        try {
          const env = JSON.parse(msg.data) as WSEventEnvelope;
          switch (env.type) {
            case 'approval.requested': {
              const req = env.payload as PendingApproval;
              setPending((prev) => {
                if (prev.some((p) => p.approval_id === req.approval_id)) return prev;
                return [...prev, req];
              });
              break;
            }
            case 'approval.resolved':
            case 'approval.expired': {
              const dec = env.payload as { approval_id: string };
              setPending((prev) => prev.filter((p) => p.approval_id !== dec.approval_id));
              break;
            }
            case 'traffic.event': {
              const te = env.payload as TrafficEvent;
              setEvents((prev) => [te, ...prev].slice(0, 500));
              break;
            }
          }
        } catch {
          // Ignore malformed frames
        }
      };

      ws.onclose = () => {
        setWsConnected(false);
        if (!closedByCleanup) {
          reconnectTimer = window.setTimeout(connect, 2000);
        }
      };

      ws.onerror = () => {
        ws.close();
      };
    };

    connect();
    return () => {
      closedByCleanup = true;
      if (reconnectTimer) window.clearTimeout(reconnectTimer);
      wsRef.current?.close();
    };
  }, [token, hydrate]);

  const handleDecision = async (
    approvalId: string,
    decision: 'approve_once' | 'approve_session' | 'deny',
    reason: string,
  ) => {
    const res = await fetch(`/api/approvals/${encodeURIComponent(approvalId)}/decision`, {
      method: 'POST',
      headers: authHeaders(),
      body: JSON.stringify({ decision, reason, operator: 'dashboard-operator' }),
    });
    if (!res.ok) {
      const body = (await res.json().catch(() => ({}))) as { error?: string };
      setErrorBanner(body.error ?? `Failed to submit decision (HTTP ${res.status})`);
      return;
    }
    setPending((prev) => prev.filter((p) => p.approval_id !== approvalId));
  };

  const stats = useMemo(() => {
    let blocked = 0;
    let redactions = 0;
    for (const ev of events) {
      if (['DENY', 'TIMED_OUT', 'RATE_LIMITED', 'POISON_BLOCKED'].includes(ev.status)) {
        blocked++;
      }
      redactions += ev.redaction_count ?? 0;
    }
    return { total: events.length, blocked, redactions };
  }, [events]);

  const saveToken = (next: string) => {
    setToken(next);
    window.localStorage.setItem('aegis_ui_token', next);
  };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      {/* Header */}
      <header className="sticky top-0 z-20 border-b border-slate-800/80 bg-slate-950/90 backdrop-blur">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-4 px-5 py-3.5">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-cyan-500/30 bg-cyan-500/10 text-cyan-400">
              <ShieldCheck className="h-5 w-5" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-base font-bold tracking-tight text-white">AegisMCP</h1>
                <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
                  v{health?.version ?? '0.5.0'}
                </span>
              </div>
              <p className="text-xs text-slate-400">Zero-Trust MCP Firewall &amp; HITL Approval Gateway</p>
            </div>
          </div>

          <div className="flex items-center gap-3">
            {(authError || health?.auth_required) && (
              <div className="flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1">
                <Lock className="h-3.5 w-3.5 text-amber-400" />
                <input
                  type="password"
                  placeholder="Bearer token..."
                  value={token}
                  onChange={(e) => saveToken(e.target.value)}
                  className="w-36 bg-transparent text-xs text-slate-100 placeholder:text-slate-500 focus:outline-none"
                />
              </div>
            )}

            <div
              className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-medium ${
                wsConnected
                  ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
                  : 'border-amber-500/30 bg-amber-500/10 text-amber-300'
              }`}
            >
              {wsConnected ? <Wifi className="h-3.5 w-3.5" /> : <WifiOff className="h-3.5 w-3.5" />}
              <span>{wsConnected ? 'LIVE' : 'RECONNECTING'}</span>
            </div>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-6xl space-y-6 px-5 py-6">
        {errorBanner && (
          <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-2.5 text-xs text-rose-200">
            {errorBanner}
          </div>
        )}

        {authError && (
          <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 px-4 py-2.5 text-xs text-amber-200">
            Authentication required. Enter your <code className="font-mono">--ui-token</code> in the top bar to connect.
          </div>
        )}

        {/* KPI Cards */}
        <section className="grid grid-cols-2 gap-3 sm:grid-cols-4">
          <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
            <div className="text-[11px] font-medium uppercase tracking-wider text-slate-400">Pending Approvals</div>
            <div className={`mt-1.5 font-mono text-2xl font-bold ${pending.length > 0 ? 'text-amber-400' : 'text-slate-100'}`}>
              {pending.length}
            </div>
          </div>
          <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
            <div className="flex items-center justify-between text-[11px] font-medium uppercase tracking-wider text-slate-400">
              <span>Observed Events</span>
              <Activity className="h-3.5 w-3.5 text-cyan-400" />
            </div>
            <div className="mt-1.5 font-mono text-2xl font-bold text-slate-100">{stats.total}</div>
          </div>
          <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
            <div className="flex items-center justify-between text-[11px] font-medium uppercase tracking-wider text-slate-400">
              <span>Blocked / Denied</span>
              <ShieldOff className="h-3.5 w-3.5 text-rose-400" />
            </div>
            <div className="mt-1.5 font-mono text-2xl font-bold text-rose-300">{stats.blocked}</div>
          </div>
          <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
            <div className="flex items-center justify-between text-[11px] font-medium uppercase tracking-wider text-slate-400">
              <span>Secrets Redacted</span>
              <EyeOff className="h-3.5 w-3.5 text-violet-400" />
            </div>
            <div className="mt-1.5 font-mono text-2xl font-bold text-violet-300">{stats.redactions}</div>
          </div>
        </section>

        {/* Tabs */}
        <nav className="flex flex-wrap gap-2 border-b border-slate-800 pb-3">
          <button
            type="button"
            onClick={() => setActiveTab('approvals')}
            className={`inline-flex items-center gap-2 rounded-lg px-3.5 py-2 text-xs font-semibold transition ${
              activeTab === 'approvals'
                ? 'bg-amber-500/20 text-amber-200 ring-1 ring-amber-500/40'
                : 'text-slate-400 hover:bg-slate-900 hover:text-slate-200'
            }`}
          >
            <span>Pending Approvals</span>
            <span
              className={`rounded-full px-1.5 py-0.5 font-mono text-[10px] ${
                pending.length > 0 ? 'bg-amber-500 text-slate-950' : 'bg-slate-800 text-slate-400'
              }`}
            >
              {pending.length}
            </span>
          </button>

          <button
            type="button"
            onClick={() => setActiveTab('traffic')}
            className={`inline-flex items-center gap-2 rounded-lg px-3.5 py-2 text-xs font-semibold transition ${
              activeTab === 'traffic'
                ? 'bg-cyan-500/20 text-cyan-200 ring-1 ring-cyan-500/40'
                : 'text-slate-400 hover:bg-slate-900 hover:text-slate-200'
            }`}
          >
            <span>Live Traffic Feed</span>
            <span className="rounded-full bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
              {events.length}
            </span>
          </button>

          <button
            type="button"
            onClick={() => setActiveTab('policy')}
            className={`inline-flex items-center gap-2 rounded-lg px-3.5 py-2 text-xs font-semibold transition ${
              activeTab === 'policy'
                ? 'bg-emerald-500/20 text-emerald-200 ring-1 ring-emerald-500/40'
                : 'text-slate-400 hover:bg-slate-900 hover:text-slate-200'
            }`}
          >
            <span>Active Policy &amp; Pinned Tools</span>
          </button>

          <button
            type="button"
            onClick={() => setActiveTab('audit')}
            className={`inline-flex items-center gap-2 rounded-lg px-3.5 py-2 text-xs font-semibold transition ${
              activeTab === 'audit'
                ? 'bg-violet-500/20 text-violet-200 ring-1 ring-violet-500/40'
                : 'text-slate-400 hover:bg-slate-900 hover:text-slate-200'
            }`}
          >
            <span>Hash-Chained Audit Log</span>
          </button>
        </nav>

        {/* Active View */}
        {activeTab === 'approvals' && (
          <PendingApprovalsTab pending={pending} onDecide={handleDecision} />
        )}
        {activeTab === 'traffic' && <LiveTrafficTab events={events} />}
        {activeTab === 'policy' && (
          <PolicyAndPinsTab policy={policyCfg} pinnedTools={pinnedTools} />
        )}
        {activeTab === 'audit' && <AuditLogTab authHeaders={authHeaders} />}
      </main>
    </div>
  );
};
