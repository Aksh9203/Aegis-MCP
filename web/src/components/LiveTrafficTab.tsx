import React, { useMemo, useState } from 'react';
import { ChevronDown, ChevronRight, EyeOff, Search } from 'lucide-react';
import { TrafficEvent } from '../types';

interface Props {
  events: TrafficEvent[];
}

type FilterMode = 'ALL' | 'BLOCKED' | 'REDACTED' | 'APPROVED';

const STATUS_STYLES: Record<string, string> = {
  ALLOW: 'border-emerald-500/30 bg-emerald-500/15 text-emerald-300',
  APPROVED: 'border-cyan-500/30 bg-cyan-500/15 text-cyan-300',
  DENY: 'border-rose-500/30 bg-rose-500/15 text-rose-300',
  TIMED_OUT: 'border-amber-500/30 bg-amber-500/15 text-amber-300',
  RATE_LIMITED: 'border-orange-500/30 bg-orange-500/15 text-orange-300',
  POISON_BLOCKED: 'border-fuchsia-500/30 bg-fuchsia-500/15 text-fuchsia-300',
};

export const LiveTrafficTab: React.FC<Props> = ({ events }) => {
  const [filter, setFilter] = useState<FilterMode>('ALL');
  const [query, setQuery] = useState('');
  const [expandedId, setExpandedId] = useState<string | null>(null);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return events.filter((ev) => {
      if (filter === 'BLOCKED' && !['DENY', 'TIMED_OUT', 'RATE_LIMITED', 'POISON_BLOCKED'].includes(ev.status)) {
        return false;
      }
      if (filter === 'REDACTED' && ev.redaction_count <= 0) {
        return false;
      }
      if (filter === 'APPROVED' && ev.status !== 'APPROVED') {
        return false;
      }
      if (!q) return true;
      return (
        (ev.tool_name ?? '').toLowerCase().includes(q) ||
        (ev.rule_id ?? '').toLowerCase().includes(q) ||
        (ev.reason ?? '').toLowerCase().includes(q) ||
        ev.status.toLowerCase().includes(q)
      );
    });
  }, [events, filter, query]);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-1.5">
          {(['ALL', 'BLOCKED', 'APPROVED', 'REDACTED'] as FilterMode[]).map((mode) => (
            <button
              key={mode}
              type="button"
              onClick={() => setFilter(mode)}
              className={`rounded-lg px-3 py-1.5 text-xs font-medium transition ${
                filter === mode
                  ? 'bg-cyan-500/20 text-cyan-200 ring-1 ring-cyan-500/40'
                  : 'bg-slate-900 text-slate-400 hover:bg-slate-800 hover:text-slate-200'
              }`}
            >
              {mode}
            </button>
          ))}
        </div>

        <div className="relative min-w-[240px]">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
          <input
            type="text"
            placeholder="Filter tool, rule, reason..."
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            className="w-full rounded-lg border border-slate-800 bg-slate-900 py-1.5 pl-8 pr-3 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
          />
        </div>
      </div>

      <div className="overflow-hidden rounded-xl border border-slate-800 bg-slate-900/60">
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 bg-slate-900/90 text-[11px] uppercase tracking-wider text-slate-400">
                <th className="w-8 px-3 py-3" />
                <th className="px-3 py-3">Time</th>
                <th className="px-3 py-3">Status</th>
                <th className="px-3 py-3">Tool / Method</th>
                <th className="px-3 py-3">Rule</th>
                <th className="px-3 py-3 text-right">Latency</th>
                <th className="px-3 py-3 text-right">Redactions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {filtered.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-4 py-12 text-center text-sm text-slate-500">
                    No traffic events recorded yet. MCP tool calls will stream here live.
                  </td>
                </tr>
              ) : (
                filtered.map((ev) => {
                  const isOpen = expandedId === ev.id;
                  const badgeStyle =
                    STATUS_STYLES[ev.status] ?? 'border-slate-700 bg-slate-800 text-slate-300';

                  return (
                    <React.Fragment key={ev.id}>
                      <tr
                        onClick={() => setExpandedId(isOpen ? null : ev.id)}
                        className="cursor-pointer transition hover:bg-slate-800/40"
                      >
                        <td className="px-3 py-2.5 text-slate-500">
                          {isOpen ? <ChevronDown className="h-4 w-4" /> : <ChevronRight className="h-4 w-4" />}
                        </td>
                        <td className="whitespace-nowrap px-3 py-2.5 font-mono text-slate-400">
                          {new Date(ev.timestamp).toLocaleTimeString()}
                        </td>
                        <td className="whitespace-nowrap px-3 py-2.5">
                          <span className={`inline-flex rounded-md border px-2 py-0.5 font-mono text-[11px] font-semibold ${badgeStyle}`}>
                            {ev.status}
                          </span>
                        </td>
                        <td className="px-3 py-2.5">
                          <code className="font-medium text-slate-100">{ev.tool_name || ev.method}</code>
                          {ev.server && (
                            <span className="ml-2 text-[11px] text-slate-500">{ev.server}</span>
                          )}
                        </td>
                        <td className="px-3 py-2.5 font-mono text-slate-300">{ev.rule_id || '—'}</td>
                        <td className="whitespace-nowrap px-3 py-2.5 text-right font-mono text-slate-300">
                          {ev.latency_ms > 0 ? `${ev.latency_ms.toFixed(2)} ms` : '—'}
                        </td>
                        <td className="whitespace-nowrap px-3 py-2.5 text-right">
                          {ev.redaction_count > 0 ? (
                            <span className="inline-flex items-center gap-1 rounded-md border border-violet-500/40 bg-violet-500/15 px-2 py-0.5 font-mono text-[11px] font-semibold text-violet-300">
                              <EyeOff className="h-3 w-3" />
                              {ev.redaction_count}
                            </span>
                          ) : (
                            <span className="font-mono text-slate-600">0</span>
                          )}
                        </td>
                      </tr>

                      {isOpen && (
                        <tr className="bg-slate-950/70">
                          <td colSpan={7} className="px-6 py-4">
                            <div className="grid gap-3 md:grid-cols-2">
                              <div>
                                <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                                  Decision Reason
                                </div>
                                <p className="mt-1 text-xs text-slate-200">{ev.reason || 'Allowed by policy'}</p>
                                {ev.session_id && (
                                  <p className="mt-1 font-mono text-[11px] text-slate-500">
                                    session: {ev.session_id}
                                  </p>
                                )}
                              </div>

                              <div>
                                <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                                  Sanitized Metadata & Redactions
                                </div>
                                <pre className="mt-1 overflow-auto rounded-lg border border-slate-800 bg-slate-950 p-2.5 text-[11px] text-slate-300">
                                  <code>
                                    {JSON.stringify(
                                      {
                                        redaction_categories: ev.redaction_categories ?? {},
                                        metadata: ev.metadata ?? {},
                                      },
                                      null,
                                      2,
                                    )}
                                  </code>
                                </pre>
                              </div>
                            </div>
                          </td>
                        </tr>
                      )}
                    </React.Fragment>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
