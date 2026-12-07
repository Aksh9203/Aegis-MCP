import React, { useEffect, useState } from 'react';
import { AlertTriangle, Check, CheckCheck, Clock, Database, ShieldAlert, X } from 'lucide-react';
import { PendingApproval } from '../types';
import { SqlHighlight } from './SqlHighlight';

interface Props {
  pending: PendingApproval[];
  onDecide: (approvalId: string, decision: 'approve_once' | 'approve_session' | 'deny', reason: string) => Promise<void>;
}

export const PendingApprovalsTab: React.FC<Props> = ({ pending, onDecide }) => {
  const [now, setNow] = useState(() => Date.now());
  const [reasons, setReasons] = useState<Record<string, string>>({});
  const [busyId, setBusyId] = useState<string | null>(null);

  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), 250);
    return () => window.clearInterval(timer);
  }, []);

  const submit = async (id: string, decision: 'approve_once' | 'approve_session' | 'deny') => {
    setBusyId(id);
    try {
      await onDecide(id, decision, reasons[id] ?? '');
    } finally {
      setBusyId(null);
    }
  };

  if (pending.length === 0) {
    return (
      <div className="flex flex-col items-center justify-center rounded-xl border border-slate-800 bg-slate-900/50 py-16 text-center">
        <div className="mb-3 flex h-12 w-12 items-center justify-center rounded-full bg-emerald-500/10 text-emerald-400">
          <Check className="h-6 w-6" />
        </div>
        <h3 className="text-base font-medium text-slate-200">No Pending Approvals</h3>
        <p className="mt-1 max-w-md text-sm text-slate-400">
          Calls matching a <code className="rounded bg-slate-800 px-1.5 py-0.5 text-xs text-amber-300">require_approval</code> rule
          will pause in-flight and appear here in real time.
        </p>
      </div>
    );
  }

  return (
    <div className="space-y-4">
      {pending.map((item) => {
        const expiresMs = new Date(item.expires_at).getTime();
        const createdMs = new Date(item.created_at).getTime();
        const totalMs = Math.max(1000, expiresMs - createdMs);
        const remainingMs = Math.max(0, expiresMs - now);
        const remainingSec = Math.ceil(remainingMs / 1000);
        const pct = Math.max(0, Math.min(100, (remainingMs / totalMs) * 100));
        const isUrgent = remainingSec <= 10;
        const isBusy = busyId === item.approval_id;

        const riskBadge =
          item.risk_score >= 85
            ? 'border-rose-500/40 bg-rose-500/15 text-rose-300'
            : item.risk_score >= 65
              ? 'border-amber-500/40 bg-amber-500/15 text-amber-300'
              : 'border-cyan-500/40 bg-cyan-500/15 text-cyan-300';

        return (
          <div
            key={item.approval_id}
            className="overflow-hidden rounded-xl border border-amber-500/30 bg-slate-900/80 shadow-lg shadow-black/30"
          >
            {/* Top progress bar */}
            <div className="h-1 w-full bg-slate-800">
              <div
                className={`h-full transition-all duration-200 ${
                  isUrgent ? 'bg-rose-500' : 'bg-amber-400'
                }`}
                style={{ width: `${pct}%` }}
              />
            </div>

            <div className="p-5">
              <div className="flex flex-wrap items-start justify-between gap-4">
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <ShieldAlert className="h-5 w-5 text-amber-400" />
                    <code className="text-base font-semibold text-white">{item.tool_name}</code>
                    <span className="rounded-md border border-slate-700 bg-slate-800 px-2 py-0.5 text-xs text-slate-300">
                      server: {item.server || 'default'}
                    </span>
                    <span className={`rounded-md border px-2 py-0.5 text-xs font-medium ${riskBadge}`}>
                      Risk {item.risk_score}/100
                    </span>
                    {item.role && (
                      <span className="rounded-md border border-slate-700 bg-slate-800/70 px-2 py-0.5 text-xs text-slate-400">
                        role: {item.role}
                      </span>
                    )}
                  </div>
                  <p className="text-sm text-slate-300">
                    <span className="text-slate-500">Rule</span>{' '}
                    <code className="text-xs text-cyan-300">{item.rule_id}</code>
                    {item.reason ? ` — ${item.reason}` : ''}
                  </p>
                </div>

                <div
                  className={`flex items-center gap-1.5 rounded-lg border px-3 py-1.5 font-mono text-sm font-semibold ${
                    isUrgent
                      ? 'animate-pulse border-rose-500/40 bg-rose-500/15 text-rose-300'
                      : 'border-amber-500/30 bg-amber-500/10 text-amber-300'
                  }`}
                >
                  <Clock className="h-4 w-4" />
                  <span>{remainingSec}s</span>
                </div>
              </div>

              {item.sql && (
                <div className="mt-4">
                  <div className="mb-1.5 flex items-center gap-1.5 text-xs font-medium uppercase tracking-wider text-cyan-400">
                    <Database className="h-3.5 w-3.5" />
                    SQL Payload
                  </div>
                  <SqlHighlight sql={item.sql} />
                </div>
              )}

              <div className="mt-4">
                <div className="mb-1.5 text-xs font-medium uppercase tracking-wider text-slate-400">
                  Tool Arguments (JSON)
                </div>
                <pre className="max-h-52 overflow-auto rounded-lg border border-slate-800 bg-slate-950/90 p-3 text-xs text-slate-200">
                  <code>{JSON.stringify(item.arguments ?? {}, null, 2)}</code>
                </pre>
              </div>

              <div className="mt-4 flex flex-wrap items-center justify-between gap-3 border-t border-slate-800 pt-4">
                <input
                  type="text"
                  placeholder="Optional operator reason (e.g. ticket #1234 or why denied)..."
                  value={reasons[item.approval_id] ?? ''}
                  onChange={(e) =>
                    setReasons((prev) => ({ ...prev, [item.approval_id]: e.target.value }))
                  }
                  disabled={isBusy}
                  className="min-w-[240px] flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
                />

                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    disabled={isBusy}
                    onClick={() => submit(item.approval_id, 'approve_once')}
                    className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3.5 py-2 text-xs font-semibold text-white transition hover:bg-emerald-500 disabled:opacity-50"
                  >
                    <Check className="h-4 w-4" />
                    Approve Once
                  </button>
                  <button
                    type="button"
                    disabled={isBusy}
                    onClick={() => submit(item.approval_id, 'approve_session')}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/40 bg-cyan-500/15 px-3.5 py-2 text-xs font-semibold text-cyan-200 transition hover:bg-cyan-500/25 disabled:opacity-50"
                  >
                    <CheckCheck className="h-4 w-4" />
                    Approve Session
                  </button>
                  <button
                    type="button"
                    disabled={isBusy}
                    onClick={() => submit(item.approval_id, 'deny')}
                    className="inline-flex items-center gap-1.5 rounded-lg bg-rose-600/90 px-3.5 py-2 text-xs font-semibold text-white transition hover:bg-rose-500 disabled:opacity-50"
                  >
                    <X className="h-4 w-4" />
                    Deny
                  </button>
                </div>
              </div>

              <div className="mt-2 flex items-center justify-between text-[11px] text-slate-500">
                <span className="font-mono">id: {item.approval_id}</span>
                <span className="inline-flex items-center gap-1">
                  <AlertTriangle className="h-3 w-3 text-amber-500/70" />
                  Fail-closed on timeout (-32004)
                </span>
              </div>
            </div>
          </div>
        );
      })}
    </div>
  );
};
