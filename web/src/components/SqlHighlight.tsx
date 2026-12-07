import React from 'react';

const SQL_KEYWORDS = new Set([
  'SELECT', 'FROM', 'WHERE', 'INSERT', 'INTO', 'VALUES', 'UPDATE', 'SET',
  'DELETE', 'DROP', 'TRUNCATE', 'ALTER', 'CREATE', 'TABLE', 'JOIN', 'LEFT',
  'RIGHT', 'INNER', 'OUTER', 'ON', 'AND', 'OR', 'NOT', 'IN', 'EXISTS',
  'LIMIT', 'OFFSET', 'ORDER', 'BY', 'GROUP', 'HAVING', 'UNION', 'ALL',
  'WITH', 'AS', 'RETURNING', 'GRANT', 'REVOKE', 'COPY', 'TRUE', 'FALSE', 'NULL',
]);

const DESTRUCTIVE_KEYWORDS = new Set(['DROP', 'TRUNCATE', 'DELETE', 'ALTER', 'GRANT', 'REVOKE', 'COPY']);

const TOKEN_RE = /('(?:''|[^'])*'|--[^\n]*|\/\*[\s\S]*?\*\/|\b\d+(?:\.\d+)?\b|\b[A-Za-z_][A-Za-z0-9_]*\b)/g;

export const SqlHighlight: React.FC<{ sql: string }> = ({ sql }) => {
  const parts: React.ReactNode[] = [];
  let lastIndex = 0;
  let match: RegExpExecArray | null;
  TOKEN_RE.lastIndex = 0;

  while ((match = TOKEN_RE.exec(sql)) !== null) {
    if (match.index > lastIndex) {
      parts.push(sql.slice(lastIndex, match.index));
    }
    const token = match[0];
    const upper = token.toUpperCase();

    if (token.startsWith('--') || token.startsWith('/*')) {
      parts.push(
        <span key={match.index} className="text-slate-500 italic">
          {token}
        </span>,
      );
    } else if (token.startsWith("'")) {
      parts.push(
        <span key={match.index} className="text-emerald-300">
          {token}
        </span>,
      );
    } else if (/^\d/.test(token)) {
      parts.push(
        <span key={match.index} className="text-amber-300">
          {token}
        </span>,
      );
    } else if (DESTRUCTIVE_KEYWORDS.has(upper)) {
      parts.push(
        <span key={match.index} className="font-semibold text-rose-400">
          {token}
        </span>,
      );
    } else if (SQL_KEYWORDS.has(upper)) {
      parts.push(
        <span key={match.index} className="font-semibold text-cyan-300">
          {token}
        </span>,
      );
    } else {
      parts.push(
        <span key={match.index} className="text-slate-200">
          {token}
        </span>,
      );
    }
    lastIndex = match.index + token.length;
  }

  if (lastIndex < sql.length) {
    parts.push(sql.slice(lastIndex));
  }

  return (
    <pre className="overflow-x-auto rounded-lg border border-cyan-500/20 bg-slate-950/90 p-3 text-xs leading-relaxed">
      <code>{parts}</code>
    </pre>
  );
};
