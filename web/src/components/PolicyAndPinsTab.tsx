import React, { useState } from 'react';
import { Check, Copy, FileCode2, KeyRound, Shield } from 'lucide-react';
import { PinnedToolView, PolicyConfig } from '../types';

interface Props {
  policy: PolicyConfig | null;
  pinnedTools: PinnedToolView[];
}

export const PolicyAndPinsTab: React.FC<Props> = ({ policy, pinnedTools }) => {
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const copyHash = async (key: string, hash: string) => {
    try {
      await navigator.clipboard.writeText(hash);
      setCopiedKey(key);
      window.setTimeout(() => setCopiedKey(null), 1500);
    } catch {
      // Clipboard unavailable in restricted contexts
    }
  };

  return (
    <div className="space-y-6">
      {/* Active YAML Policy */}
      <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <FileCode2 className="h-5 w-5 text-cyan-400" />
            <h2 className="text-sm font-semibold text-white">Active Zero-Trust Policy Rules</h2>
          </div>
          {policy && (
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <span className="rounded-md border border-rose-500/30 bg-rose-500/10 px-2 py-0.5 font-mono text-rose-300">
                default_action: {policy.DefaultAction}
              </span>
              <span className="rounded-md border border-slate-700 bg-slate-800 px-2 py-0.5 font-mono text-slate-300">
                max_calls: {policy.SessionLimits.MaxCallsPerSession || 'unlimited'}
              </span>
              <span className="rounded-md border border-slate-700 bg-slate-800 px-2 py-0.5 font-mono text-slate-300">
                approval_ttl: {policy.SessionLimits.ApprovalTimeoutSeconds}s
              </span>
            </div>
          )}
        </div>

        {!policy ? (
          <p className="text-sm text-slate-400">
            No YAML policy file loaded (running in transparent proxy mode with ToolGuard & Response Redactor active).
          </p>
        ) : (
          <div className="space-y-2.5">
            {policy.Rules.map((rule, idx) => {
              const actionColor =
                rule.Action === 'allow'
                  ? 'border-emerald-500/30 bg-emerald-500/15 text-emerald-300'
                  : rule.Action === 'require_approval'
                    ? 'border-amber-500/30 bg-amber-500/15 text-amber-300'
                    : 'border-rose-500/30 bg-rose-500/15 text-rose-300';

              return (
                <div
                  key={rule.ID}
                  className="rounded-lg border border-slate-800 bg-slate-950/70 p-3.5"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-[11px] text-slate-500">#{idx + 1}</span>
                      <code className="text-xs font-semibold text-white">{rule.ID}</code>
                      <span className={`rounded border px-2 py-0.5 font-mono text-[11px] font-semibold uppercase ${actionColor}`}>
                        {rule.Action}
                      </span>
                      <code className="rounded bg-slate-800 px-1.5 py-0.5 text-[11px] text-cyan-300">
                        tool: {rule.Tool}
                      </code>
                      {rule.Server && (
                        <code className="rounded bg-slate-800 px-1.5 py-0.5 text-[11px] text-slate-300">
                          server: {rule.Server}
                        </code>
                      )}
                    </div>

                    <div className="flex flex-wrap items-center gap-1.5">
                      {rule.RateLimit && (
                        <span className="rounded border border-slate-700 bg-slate-900 px-2 py-0.5 font-mono text-[11px] text-slate-300">
                          {rule.RateLimit.RequestsPerMinute}/min (burst {rule.RateLimit.Burst})
                        </span>
                      )}
                      {rule.SQLGuard?.Enabled && (
                        <span className="rounded border border-cyan-500/30 bg-cyan-500/10 px-2 py-0.5 font-mono text-[11px] text-cyan-300">
                          SQL AST{rule.SQLGuard.AllowWrites ? ' (RW)' : ' (RO)'}
                          {rule.SQLGuard.RequireLimit ? ` max:${rule.SQLGuard.MaxLimit}` : ''}
                        </span>
                      )}
                    </div>
                  </div>

                  {rule.Description && (
                    <p className="mt-1.5 text-xs text-slate-400">{rule.Description}</p>
                  )}

                  {rule.When && (
                    <div className="mt-2 rounded border border-slate-800 bg-slate-900/90 px-2.5 py-1.5 font-mono text-[11px] text-amber-200">
                      <span className="mr-2 text-slate-500">when:</span>
                      {rule.When}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </section>

      {/* Pinned Tools */}
      <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
        <div className="mb-4 flex items-center gap-2">
          <KeyRound className="h-5 w-5 text-emerald-400" />
          <h2 className="text-sm font-semibold text-white">Pinned Tool Manifests (SHA-256)</h2>
          <span className="rounded-full bg-slate-800 px-2 py-0.5 font-mono text-xs text-slate-300">
            {pinnedTools.length}
          </span>
        </div>

        {pinnedTools.length === 0 ? (
          <div className="flex items-center gap-2 text-sm text-slate-400">
            <Shield className="h-4 w-4 text-slate-500" />
            <span>No tools pinned yet. Run <code className="text-cyan-300">tools/list</code> or <code className="text-cyan-300">aegis-mcp pin</code>.</span>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-[11px] uppercase tracking-wider text-slate-400">
                  <th className="px-3 py-2">Tool</th>
                  <th className="px-3 py-2">Server</th>
                  <th className="px-3 py-2">Source</th>
                  <th className="px-3 py-2">Canonical SHA-256 Digest</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {pinnedTools.map((t) => {
                  const key = `${t.server}:${t.tool_name}`;
                  return (
                    <tr key={key} className="hover:bg-slate-800/30">
                      <td className="px-3 py-2.5 font-mono font-medium text-slate-100">{t.tool_name}</td>
                      <td className="px-3 py-2.5 text-slate-400">{t.server}</td>
                      <td className="px-3 py-2.5">
                        <span className="rounded border border-slate-700 bg-slate-800 px-2 py-0.5 font-mono text-[11px] text-slate-300">
                          {t.source}
                        </span>
                      </td>
                      <td className="px-3 py-2.5">
                        <div className="flex items-center gap-2">
                          <code className="max-w-[340px] truncate text-[11px] text-emerald-300">
                            {t.sha256}
                          </code>
                          <button
                            type="button"
                            onClick={() => copyHash(key, t.sha256)}
                            className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-slate-100"
                            title="Copy SHA-256 digest"
                          >
                            {copiedKey === key ? (
                              <Check className="h-3.5 w-3.5 text-emerald-400" />
                            ) : (
                              <Copy className="h-3.5 w-3.5" />
                            )}
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
};
