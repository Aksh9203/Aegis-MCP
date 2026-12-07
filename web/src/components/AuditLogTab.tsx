import React, { useCallback, useEffect, useState } from 'react';
import { ChevronLeft, ChevronRight, RefreshCw, Search, ShieldAlert, ShieldCheck } from 'lucide-react';
import { AuditEntry, AuditPage, AuditVerifyResult } from '../types';

interface Props {
  authHeaders: () => HeadersInit;
}

const DECISION_BADGES: Record<string, string> = {
  ALLOW: 'border-emerald-500/30 bg-emerald-500/15 text-emerald-300',
  APPROVED: 'border-cyan-500/30 bg-cyan-500/15 text-cyan-300',
  DENY: 'border-rose-500/30 bg-rose-500/15 text-rose-300',
  TIMED_OUT: 'border-amber-500/30 bg-amber-500/15 text-amber-300',
  RATE_LIMITED: 'border-orange-500/30 bg-orange-500/15 text-orange-300',
  POISON_BLOCKED: 'border-fuchsia-500/30 bg-fuchsia-500/15 text-fuchsia-300',
};

export const AuditLogTab: React.FC<Props> = ({ authHeaders }) => {
  const [entries, setEntries] = useState<AuditEntry[]>([]);
  const [total, setTotal] = useState(0);
  const [offset, setOffset] = useState(0);
  const [limit] = useState(25);
  const [decision, setDecision] = useState('');
  const [search, setSearch] = useState('');
  const [verify, setVerify] = useState<AuditVerifyResult | null>(null);
  const [loading, setLoading] = useState(false);

  const loadAudit = useCallback(async () => {
    setLoading(true);
    try {
      const params = new URLSearchParams({
        limit: String(limit),
        offset: String(offset),
      });
      if (decision) params.set('decision', decision);
      if (search.trim()) params.set('q', search.trim());

      const [pageRes, verifyRes] = await Promise.all([
        fetch(`/api/audit?${params.toString()}`, { headers: authHeaders() }),
        fetch('/api/audit/verify', { headers: authHeaders() }),
      ]);
      if (pageRes.ok) {
        const page = (await pageRes.json()) as AuditPage;
        setEntries(page.entries ?? []);
        setTotal(page.total ?? 0);
      }
      if (verifyRes.ok || verifyRes.status === 409) {
        setVerify((await verifyRes.json()) as AuditVerifyResult);
      }
    } finally {
      setLoading(false);
    }
  }, [authHeaders, decision, limit, offset, search]);

  useEffect(() => {
    void loadAudit();
  }, [loadAudit]);

  const totalPages = Math.max(1, Math.ceil(total / limit));
  const currentPage = Math.floor(offset / limit) + 1;

  return (
    <div className="space-y-4">
      {/* Chain integrity banner */}
      <div
        className={`flex flex-wrap items-center justify-between gap-3 rounded-xl border px-4 py-3 ${
          verify && !verify.valid
            ? 'border-rose-500/40 bg-rose-500/10 text-rose-200'
            : 'border-emerald-500/30 bg-emerald-500/10 text-emerald-200'
        }`}
      >
        <div className="flex items-center gap-2.5 text-xs">
          {verify && !verify.valid ? (
            <ShieldAlert className="h-5 w-5 text-rose-400" />
          ) : (
            <ShieldCheck className="h-5 w-5 text-emerald-400" />
          )}
          <div>
            <div className="font-semibold">
              {verify
                ? verify.valid
                  ? `SHA-256 Hash Chain Verified (${verify.total_rows} rows)`
                  : `TAMPER DETECTED at Row #${verify.corrupted_row_id}`
                : 'Audit Chain Verification'}
            </div>
            {verify?.reason && <div className="mt-0.5 text-[11px] opacity-80">{verify.reason}</div>}
          </div>
        </div>

        <button
          type="button"
          onClick={() => void loadAudit()}
          disabled={loading}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-50"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
          Verify Chain
        </button>
      </div>

      {/* Filters */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-1.5">
          {['', 'ALLOW', 'DENY', 'TIMED_OUT', 'RATE_LIMITED', 'POISON_BLOCKED'].map((d) => (
            <button
              key={d || 'ALL'}
              type="button"
              onClick={() => {
                setDecision(d);
                setOffset(0);
              }}
              className={`rounded-lg px-2.5 py-1.5 text-xs font-medium transition ${
                decision === d
                  ? 'bg-cyan-500/20 text-cyan-200 ring-1 ring-cyan-500/40'
                  : 'bg-slate-900 text-slate-400 hover:bg-slate-800 hover:text-slate-200'
              }`}
            >
              {d || 'ALL'}
            </button>
          ))}
        </div>

        <div className="relative min-w-[240px]">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
          <input
            type="text"
            placeholder="Search tool, rule, trace ID..."
            value={search}
            onChange={(e) => {
              setSearch(e.target.value);
              setOffset(0);
            }}
            className="w-full rounded-lg border border-slate-800 bg-slate-900 py-1.5 pl-8 pr-3 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
          />
        </div>
      </div>

      {/* Table */}
      <div className="overflow-hidden rounded-xl border border-slate-800 bg-slate-900/60">
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 bg-slate-900/90 text-[11px] uppercase tracking-wider text-slate-400">
                <th className="px-3 py-3">#ID</th>
                <th className="px-3 py-3">Timestamp</th>
                <th className="px-3 py-3">Decision</th>
                <th className="px-3 py-3">Tool / Method</th>
                <th className="px-3 py-3">Rule</th>
                <th className="px-3 py-3 text-right">Latency</th>
                <th className="px-3 py-3">Trace ID</th>
                <th className="px-3 py-3">Entry Hash</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {entries.length === 0 ? (
                <tr>
                  <td colSpan={8} className="px-4 py-12 text-center text-sm text-slate-500">
                    No SQLite audit rows found. Start AegisMCP with <code className="text-cyan-300">--audit-db audit.db</code>.
                  </td>
                </tr>
              ) : (
                entries.map((row) => {
                  const badge =
                    DECISION_BADGES[row.decision] ?? 'border-slate-700 bg-slate-800 text-slate-300';
                  return (
                    <tr key={row.id} className="hover:bg-slate-800/30">
                      <td className="px-3 py-2.5 font-mono text-slate-500">#{row.id}</td>
                      <td className="whitespace-nowrap px-3 py-2.5 font-mono text-slate-400">
                        {new Date(row.timestamp).toLocaleTimeString()}
                      </td>
                      <td className="whitespace-nowrap px-3 py-2.5">
                        <span className={`rounded border px-2 py-0.5 font-mono text-[11px] font-semibold ${badge}`}>
                          {row.decision}
                        </span>
                      </td>
                      <td className="px-3 py-2.5 font-mono text-slate-100">{row.tool_name || row.method}</td>
                      <td className="px-3 py-2.5 font-mono text-slate-300">{row.rule_id || '—'}</td>
                      <td className="whitespace-nowrap px-3 py-2.5 text-right font-mono text-slate-300">
                        {row.latency_ms.toFixed(2)} ms
                      </td>
                      <td className="px-3 py-2.5 font-mono text-[11px] text-cyan-300">
                        {row.trace_id ? row.trace_id.slice(0, 12) : '—'}
                      </td>
                      <td className="px-3 py-2.5 font-mono text-[11px] text-emerald-300" title={row.entry_hash}>
                        {row.entry_hash.slice(0, 14)}…
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>

        {/* Pagination */}
        <div className="flex items-center justify-between border-t border-slate-800 px-4 py-2.5 text-xs text-slate-400">
          <span>
            Showing {entries.length} of {total} entries (page {currentPage} / {totalPages})
          </span>
          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={offset === 0}
              onClick={() => setOffset(Math.max(0, offset - limit))}
              className="inline-flex items-center gap-1 rounded border border-slate-700 px-2.5 py-1 hover:bg-slate-800 disabled:opacity-40"
            >
              <ChevronLeft className="h-3.5 w-3.5" />
              Prev
            </button>
            <button
              type="button"
              disabled={offset + limit >= total}
              onClick={() => setOffset(offset + limit)}
              className="inline-flex items-center gap-1 rounded border border-slate-700 px-2.5 py-1 hover:bg-slate-800 disabled:opacity-40"
            >
              Next
              <ChevronRight className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
