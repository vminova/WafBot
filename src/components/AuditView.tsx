import { useMemo, useState } from 'react';
import { Check, Copy, Search } from 'lucide-react';
import { AUDIT_FINDINGS } from '../data/auditFindings.ts';
import type { SeverityLevel } from '../types/waf.ts';

const SEVERITY_FILTERS: Array<'Todos' | SeverityLevel> = ['Todos', 'Crítico', 'Alto', 'Médio', 'Baixo'];

function severityTextClass(sev: SeverityLevel): string {
  switch (sev) {
    case 'Crítico':
      return 'text-red-700 dark:text-red-400 font-semibold';
    case 'Alto':
      return 'text-amber-700 dark:text-amber-400 font-semibold';
    case 'Médio':
      return 'text-sky-700 dark:text-sky-400 font-medium';
    case 'Baixo':
      return 'text-slate-600 dark:text-slate-400 font-medium';
  }
}

export function AuditView() {
  const [severityFilter, setSeverityFilter] = useState<'Todos' | SeverityLevel>('Todos');
  const [query, setQuery] = useState('');
  const [selectedId, setSelectedId] = useState<string>(AUDIT_FINDINGS[0].id);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return AUDIT_FINDINGS.filter((item) => {
      if (severityFilter !== 'Todos' && item.severity !== severityFilter) return false;
      if (!q) return true;
      return (
        item.title.toLowerCase().includes(q) ||
        item.component.toLowerCase().includes(q) ||
        item.summary.toLowerCase().includes(q)
      );
    });
  }, [severityFilter, query]);

  const activeFinding = useMemo(() => {
    return filtered.find((f) => f.id === selectedId) ?? filtered[0] ?? null;
  }, [filtered, selectedId]);

  const handleCopy = async (text: string, id: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      setTimeout(() => setCopiedId(null), 1500);
    } catch {
      // Clipboard fallback ignored cleanly
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-4 rounded-xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900 lg:flex-row lg:items-center lg:justify-between">
        <div>
          <h1 className="text-xl font-semibold text-slate-900 dark:text-slate-50">
            Auditoria Técnica ao Guia Original (AI-WAF-IIS)
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Análise detalhada ao código do ficheiro anexo com comparação lado a lado das correções implementadas no WafBot by vminova.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <div className="relative">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Filtrar por ficheiro ou falha..."
              className="w-56 rounded-lg border border-slate-200 bg-slate-50 py-1.5 pl-8 pr-3 text-xs text-slate-900 placeholder:text-slate-400 focus:border-slate-400 focus:outline-none dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
            />
          </div>

          <div className="flex items-center gap-1 rounded-lg border border-slate-200 bg-slate-50 p-1 dark:border-slate-700 dark:bg-slate-800">
            {SEVERITY_FILTERS.map((sev) => (
              <button
                key={sev}
                type="button"
                onClick={() => setSeverityFilter(sev)}
                className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                  severityFilter === sev
                    ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-900 dark:text-slate-100'
                    : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100'
                }`}
              >
                {sev}
              </button>
            ))}
          </div>
        </div>
      </div>

      {filtered.length === 0 ? (
        <div className="rounded-xl border border-slate-200 bg-white p-10 text-center dark:border-slate-800 dark:bg-slate-900">
          <p className="text-sm text-slate-600 dark:text-slate-400">
            Nenhum item da auditoria corresponde ao filtro selecionado.
          </p>
          <button
            type="button"
            onClick={() => {
              setSeverityFilter('Todos');
              setQuery('');
            }}
            className="mt-3 rounded-lg border border-slate-200 px-4 py-2 text-xs font-medium text-slate-800 dark:border-slate-700 dark:text-slate-200"
          >
            Limpar Filtros
          </button>
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
          {/* Lista de achados */}
          <div className="rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900 lg:col-span-5">
            <div className="border-b border-slate-200 px-5 py-3.5 text-xs font-medium text-slate-500 dark:border-slate-800 dark:text-slate-400">
              {filtered.length} achados técnicos identificados
            </div>
            <div className="divide-y divide-slate-100 dark:divide-slate-800">
              {filtered.map((item) => {
                const isSelected = activeFinding?.id === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => setSelectedId(item.id)}
                    className={`w-full px-5 py-4 text-left transition-colors ${
                      isSelected
                        ? 'bg-slate-50 dark:bg-slate-800/70'
                        : 'hover:bg-slate-50/70 dark:hover:bg-slate-800/40'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2 text-xs">
                      <span className="font-mono text-slate-500 dark:text-slate-400">
                        {item.number} · {item.component}
                      </span>
                      <span className={severityTextClass(item.severity)}>{item.severity}</span>
                    </div>
                    <div className="mt-1.5 text-sm font-medium text-slate-900 dark:text-slate-100">
                      {item.title}
                    </div>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Detalhe & Comparação */}
          {activeFinding && (
            <div className="rounded-xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900 lg:col-span-7">
              <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
                <span className={severityTextClass(activeFinding.severity)}>
                  {activeFinding.severity}
                </span>
                <span aria-hidden="true">·</span>
                <span className="font-mono">{activeFinding.component}</span>
                <span aria-hidden="true">·</span>
                <span>{activeFinding.mdReference}</span>
              </div>

              <h2 className="mt-2 text-lg font-semibold text-slate-900 dark:text-slate-50">
                {activeFinding.number}. {activeFinding.title}
              </h2>

              <div className="mt-4 space-y-3 text-sm leading-relaxed text-slate-700 dark:text-slate-300">
                <p>{activeFinding.summary}</p>
                <p className="text-slate-600 dark:text-slate-400">
                  <strong className="font-medium text-slate-900 dark:text-slate-200">Impacto operacional: </strong>
                  {activeFinding.impact}
                </p>
              </div>

              <div className="mt-6 space-y-4">
                <div>
                  <div className="mb-1.5 text-xs font-medium text-red-700 dark:text-red-400">
                    Código Original no Documento (.md)
                  </div>
                  <pre className="overflow-x-auto rounded-lg border border-slate-200 bg-slate-50 p-4 font-mono text-xs leading-relaxed text-slate-800 dark:border-slate-800 dark:bg-slate-950 dark:text-slate-300">
                    <code>{activeFinding.originalCode}</code>
                  </pre>
                </div>

                <div>
                  <div className="mb-1.5 flex items-center justify-between">
                    <span className="text-xs font-medium text-emerald-700 dark:text-emerald-400">
                      Implementação Melhorada (Wafbot v2)
                    </span>
                    <button
                      type="button"
                      onClick={() => handleCopy(activeFinding.improvedCode, activeFinding.id)}
                      className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100"
                    >
                      {copiedId === activeFinding.id ? (
                        <>
                          <Check className="h-3.5 w-3.5 text-emerald-600" />
                          Copiado
                        </>
                      ) : (
                        <>
                          <Copy className="h-3.5 w-3.5" />
                          Copiar Correção
                        </>
                      )}
                    </button>
                  </div>
                  <pre className="overflow-x-auto rounded-lg border border-slate-200 bg-slate-900 p-4 font-mono text-xs leading-relaxed text-slate-100 dark:border-slate-800 dark:bg-slate-950">
                    <code>{activeFinding.improvedCode}</code>
                  </pre>
                </div>
              </div>

              <div className="mt-6 border-t border-slate-200 pt-5 dark:border-slate-800">
                <h3 className="text-xs font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">
                  Checklist de Remediação
                </h3>
                <ul className="mt-3 space-y-2 text-xs text-slate-700 dark:text-slate-300">
                  {activeFinding.remediationNotes.map((note, idx) => (
                    <li key={idx} className="flex items-start gap-2">
                      <span className="font-mono text-slate-400">{idx + 1}.</span>
                      <span>{note}</span>
                    </li>
                  ))}
                </ul>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
