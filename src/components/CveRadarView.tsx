import { useMemo, useState } from 'react';
import {
  CheckCircle2,
  ExternalLink,
  FlaskConical,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Zap,
} from 'lucide-react';
import type { AiConfigSnapshot, AiSelection } from '../types/ai.ts';
import type {
  CveAdvisoryItem,
  CveCoverageStatus,
  DynamicPatchRule,
  WafTelemetryState,
} from '../types/waf.ts';

export interface CveMonitorSnapshot {
  items: CveAdvisoryItem[];
  autoMonitorEnabled: boolean;
  autoApplyPatches: boolean;
  lastSync: string | null;
  sourcesOk: { cisa: boolean; nvd: boolean };
  errors: string[];
}

interface CveRadarViewProps {
  cveState: CveMonitorSnapshot;
  aiConfig: AiConfigSnapshot | null;
  wafState: WafTelemetryState;
  busy: boolean;
  analyzingId: string | null;
  onSyncFeeds: () => Promise<void>;
  onUpdateMonitorConfig: (cfg: {
    autoMonitorEnabled?: boolean;
    autoApplyPatches?: boolean;
  }) => Promise<void>;
  onUpdateAiConfig: (selection: AiSelection) => Promise<void>;
  onAnalyzeCve: (cveId: string) => Promise<void>;
  onApplyRule: (rule: DynamicPatchRule) => Promise<void>;
  onToggleRule: (ruleId: string, enabled: boolean) => Promise<void>;
  onTestAttackPayload: (payload: {
    ip: string;
    method: string;
    url: string;
    body: string;
    headers?: Record<string, string>;
  }) => Promise<void>;
}

function coverageLabel(status: CveCoverageStatus): { text: string; cls: string } {
  switch (status) {
    case 'COVERED':
      return { text: 'Coberto pelo Wafbot', cls: 'text-emerald-700 dark:text-emerald-400 font-semibold' };
    case 'PATCH_APPLIED':
      return { text: 'Virtual Patch Ativo', cls: 'text-sky-700 dark:text-sky-400 font-semibold' };
    case 'GAP_PATCHABLE':
      return { text: 'Lacuna Mitigável', cls: 'text-amber-700 dark:text-amber-400 font-semibold' };
    case 'OS_PATCH_REQUIRED':
      return { text: 'Requer Patch OS / IIS', cls: 'text-red-700 dark:text-red-400 font-semibold' };
    default:
      return { text: 'Por Analisar', cls: 'text-slate-500 dark:text-slate-400 font-medium' };
  }
}

export function CveRadarView({
  cveState,
  aiConfig,
  wafState,
  busy,
  analyzingId,
  onSyncFeeds,
  onUpdateMonitorConfig,
  onUpdateAiConfig,
  onAnalyzeCve,
  onApplyRule,
  onToggleRule,
  onTestAttackPayload,
}: CveRadarViewProps) {
  const [customCveId, setCustomCveId] = useState('');
  const [filter, setFilter] = useState<'ALL' | 'UNANALYZED' | 'PATCHED' | 'COVERED'>('ALL');
  const [selectedId, setSelectedId] = useState<string>(cveState.items[0]?.id ?? '');
  const [testOutcome, setTestOutcome] = useState<string | null>(null);
  const selectedProvider = aiConfig?.providers.find(
    (provider) => provider.id === aiConfig.selection.provider
  );

  const filteredItems = useMemo(() => {
    return cveState.items.filter((item) => {
      if (filter === 'UNANALYZED') return item.coverageStatus === 'UNANALYZED';
      if (filter === 'PATCHED')
        return item.coverageStatus === 'PATCH_APPLIED' || item.coverageStatus === 'GAP_PATCHABLE';
      if (filter === 'COVERED') return item.coverageStatus === 'COVERED';
      return true;
    });
  }, [cveState.items, filter]);

  const activeItem = useMemo(() => {
    return (
      filteredItems.find((i) => i.id === selectedId) ??
      cveState.items.find((i) => i.id === selectedId) ??
      filteredItems[0] ??
      null
    );
  }, [filteredItems, cveState.items, selectedId]);

  const handleCustomAnalyze = async (e: React.FormEvent) => {
    e.preventDefault();
    const cleaned = customCveId.trim().toUpperCase();
    if (!cleaned) return;
    setSelectedId(cleaned);
    await onAnalyzeCve(cleaned);
    setCustomCveId('');
  };

  const handleTestRule = async (rule: DynamicPatchRule) => {
    setTestOutcome(null);
    await onTestAttackPayload({
      ip: '45.142.120.99',
      method: rule.testAttackPayload.method || 'GET',
      url: rule.testAttackPayload.url || '/',
      body: rule.testAttackPayload.body || '',
      headers: rule.testAttackPayload.headers,
    });
    setTestOutcome(
      `Payload enviado para o motor ativo (${rule.testAttackPayload.method} ${rule.testAttackPayload.url}). Verifique a decisão no registo.`
    );
  };

  return (
    <div className="space-y-6">
      {/* Painel de Controlo do Radar CVE */}
      <div className="rounded-xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900">
        <div className="flex flex-col gap-4 border-b border-slate-200 pb-5 dark:border-slate-800 lg:flex-row lg:items-center lg:justify-between">
          <div className="max-w-2xl">
            <h1 className="text-xl font-semibold text-slate-900 dark:text-slate-50">
              Radar CVE em Tempo Real & Auto-Patching Seguro
            </h1>
            <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
              Monitoriza os feeds oficiais CISA KEV e NVD NIST para Microsoft IIS / ASP.NET, analisa lacunas com pesquisa web fundamentada e aplica virtual patches validados em sandbox de regressão.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-3 shrink-0">
            <button
              type="button"
              onClick={onSyncFeeds}
              disabled={busy}
              className="inline-flex items-center gap-2 rounded-lg bg-slate-900 px-4 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-50 dark:bg-sky-600 dark:hover:bg-sky-500 whitespace-nowrap"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${busy && !analyzingId ? 'animate-spin' : ''}`} />
              Sincronizar CISA KEV + NVD
            </button>
          </div>
        </div>

        <div className="mt-5 grid grid-cols-1 gap-4 lg:grid-cols-12 lg:items-center">
          <div className="flex flex-wrap items-center gap-6 lg:col-span-7">
            <label className="flex cursor-pointer items-center gap-2.5 text-xs font-medium text-slate-800 dark:text-slate-200">
              <input
                type="checkbox"
                checked={cveState.autoMonitorEnabled}
                onChange={(e) =>
                  void onUpdateMonitorConfig({ autoMonitorEnabled: e.target.checked })
                }
                className="h-4 w-4 rounded border-slate-300"
              />
              <span>Monitorização periódica automática (5 min)</span>
            </label>

            <label className="flex cursor-pointer items-center gap-2.5 text-xs font-medium text-slate-800 dark:text-slate-200">
              <input
                type="checkbox"
                checked={cveState.autoApplyPatches}
                onChange={(e) =>
                  void onUpdateMonitorConfig({ autoApplyPatches: e.target.checked })
                }
                className="h-4 w-4 rounded border-slate-300"
              />
              <span>Auto-implementar regras após passar Sandbox (0 falsos positivos)</span>
            </label>
          </div>

          <form onSubmit={handleCustomAnalyze} className="flex gap-2 lg:col-span-5">
            <div className="relative flex-1">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400" />
              <input
                type="text"
                value={customCveId}
                onChange={(e) => setCustomCveId(e.target.value)}
                placeholder="Analisar CVE específico (ex: CVE-2025-53770)"
                className="w-full rounded-lg border border-slate-200 bg-slate-50 py-2 pl-8 pr-3 font-mono text-xs text-slate-900 placeholder:text-slate-400 focus:border-slate-400 focus:outline-none dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
              />
            </div>
            <button
              type="submit"
              disabled={busy || !customCveId.trim()}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-slate-50 px-3.5 py-2 text-xs font-medium text-slate-900 hover:bg-slate-100 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100 dark:hover:bg-slate-700 whitespace-nowrap shrink-0"
            >
              <Zap className="h-3.5 w-3.5" />
              Analisar
            </button>
          </form>
        </div>

        <div className="mt-5 rounded-lg border border-slate-200 bg-slate-50 p-4 dark:border-slate-800 dark:bg-slate-950">
          <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
            <div>
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Fornecedor e modelo de IA</h2>
              <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">
                A escolha aplica-se às análises manuais e automáticas. As chaves ficam no servidor; o fornecedor pode cobrar pela utilização da API.
              </p>
            </div>
            {selectedProvider && aiConfig ? (
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 sm:min-w-[22rem]">
                <label className="grid gap-1 text-xs font-medium text-slate-700 dark:text-slate-300">
                  Fornecedor
                  <select
                    aria-label="Fornecedor de IA"
                    value={aiConfig.selection.provider}
                    disabled={busy}
                    onChange={(event) => {
                      const provider = aiConfig.providers.find((item) => item.id === event.target.value);
                      if (provider?.models[0]) {
                        void onUpdateAiConfig({ provider: provider.id, model: provider.models[0].id });
                      }
                    }}
                    className="rounded-lg border border-slate-200 bg-white px-3 py-2 text-xs text-slate-900 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
                  >
                    {aiConfig.providers.map((provider) => (
                      <option key={provider.id} value={provider.id}>{provider.label}</option>
                    ))}
                  </select>
                </label>
                <label className="grid gap-1 text-xs font-medium text-slate-700 dark:text-slate-300">
                  Modelo
                  <select
                    aria-label="Modelo de IA"
                    value={aiConfig.selection.model}
                    disabled={busy}
                    onChange={(event) =>
                      void onUpdateAiConfig({
                        provider: aiConfig.selection.provider,
                        model: event.target.value,
                      })
                    }
                    className="rounded-lg border border-slate-200 bg-white px-3 py-2 text-xs text-slate-900 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
                  >
                    {selectedProvider.models.map((model) => (
                      <option key={model.id} value={model.id}>{model.label}</option>
                    ))}
                  </select>
                </label>
              </div>
            ) : (
              <p className="text-xs font-medium text-amber-700 dark:text-amber-400">
                {aiConfig
                  ? 'Nenhuma chave API de IA está configurada no serviço.'
                  : 'A carregar fornecedores disponíveis...'}
              </p>
            )}
          </div>
          {aiConfig && (
            <p className="mt-3 text-[11px] text-slate-500 dark:text-slate-400">
              Limites por tentativas de análise (UTC): hoje {aiConfig.usage.dailyAnalyses}/{aiConfig.usage.dailyLimit ?? 'sem limite'} · mês {aiConfig.usage.monthlyAnalyses}/{aiConfig.usage.monthlyLimit ?? 'sem limite'}. Não representa tokens nem custo faturado.
            </p>
          )}
        </div>

        <div className="mt-4 flex flex-wrap items-center gap-3 border-t border-slate-100 pt-4 text-xs text-slate-500 dark:border-slate-800 dark:text-slate-400 font-mono tabular-nums">
          <span>
            Última sincronização:{' '}
            {cveState.lastSync ? new Date(cveState.lastSync).toLocaleTimeString('pt-PT') : 'Pendente'}
          </span>
          <span aria-hidden="true">·</span>
          <span>CISA KEV: {cveState.sourcesOk.cisa ? 'OK' : 'A aguardar sync'}</span>
          <span aria-hidden="true">·</span>
          <span>NVD NIST: {cveState.sourcesOk.nvd ? 'OK' : 'A aguardar sync'}</span>
          <span aria-hidden="true">·</span>
          <span>Virtual Patches ativos: {wafState.stats.activeDynamicRules}</span>
        </div>

        {cveState.errors.length > 0 && (
          <div className="mt-3 text-xs text-amber-700 dark:text-amber-400">
            Avisos dos feeds: {cveState.errors.join(' · ')}
          </div>
        )}
      </div>

      {/* Lista de CVEs + Detalhe de Análise & Auto-Patch */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <div className="rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900 lg:col-span-5">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 px-5 py-3.5 dark:border-slate-800">
            <span className="text-xs font-medium text-slate-600 dark:text-slate-400">
              {filteredItems.length} vulnerabilidades IIS/ASP.NET
            </span>
            <div className="flex items-center gap-1 rounded-lg border border-slate-200 bg-slate-50 p-1 dark:border-slate-700 dark:bg-slate-800">
              {(
                [
                  ['ALL', 'Todas'],
                  ['UNANALYZED', 'Por Analisar'],
                  ['PATCHED', 'Patches'],
                  ['COVERED', 'Cobertas'],
                ] as const
              ).map(([key, label]) => (
                <button
                  key={key}
                  type="button"
                  onClick={() => setFilter(key)}
                  className={`rounded-md px-2 py-1 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                    filter === key
                      ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-900 dark:text-slate-100'
                      : 'text-slate-600 hover:text-slate-900 dark:text-slate-400'
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>

          {filteredItems.length === 0 ? (
            <div className="p-8 text-center text-xs text-slate-500 dark:text-slate-400">
              Nenhum CVE corresponde ao filtro selecionado.
            </div>
          ) : (
            <div className="max-h-[580px] overflow-y-auto divide-y divide-slate-100 dark:divide-slate-800">
              {filteredItems.map((item) => {
                const cov = coverageLabel(item.coverageStatus);
                const selected = activeItem?.id === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => {
                      setSelectedId(item.id);
                      setTestOutcome(null);
                    }}
                    className={`w-full px-5 py-4 text-left transition-colors ${
                      selected
                        ? 'bg-slate-50 dark:bg-slate-800/70'
                        : 'hover:bg-slate-50/60 dark:hover:bg-slate-800/40'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2 text-xs">
                      <span className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                        {item.id}
                      </span>
                      <span className={cov.cls}>{cov.text}</span>
                    </div>
                    <div className="mt-1 line-clamp-2 text-xs font-medium text-slate-800 dark:text-slate-200">
                      {item.title}
                    </div>
                    <div className="mt-1.5 flex flex-wrap items-center gap-2 font-mono text-xs text-slate-500 dark:text-slate-400">
                      <span>{item.source}</span>
                      {item.published && (
                        <>
                          <span aria-hidden="true">·</span>
                          <span>{item.published}</span>
                        </>
                      )}
                      {item.cvssScore !== undefined && (
                        <>
                          <span aria-hidden="true">·</span>
                          <span>CVSS {item.cvssScore.toFixed(1)}</span>
                        </>
                      )}
                      {item.knownExploited && (
                        <>
                          <span aria-hidden="true">·</span>
                          <span className="text-red-700 dark:text-red-400">Exploração Ativa</span>
                        </>
                      )}
                    </div>
                  </button>
                );
              })}
            </div>
          )}
        </div>

        {/* Painel de Análise & Síntese de Correção */}
        <div className="rounded-xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900 lg:col-span-7">
          {!activeItem ? (
            <div className="py-12 text-center text-xs text-slate-500 dark:text-slate-400">
              Selecione um CVE à esquerda para analisar a cobertura atual do Wafbot.
            </div>
          ) : (
            <div className="space-y-5">
              <div className="flex flex-col gap-3 border-b border-slate-200 pb-5 dark:border-slate-800 sm:flex-row sm:items-start sm:justify-between">
                <div>
                  <div className="flex flex-wrap items-center gap-2 font-mono text-xs text-slate-500 dark:text-slate-400">
                    <span className="font-semibold text-slate-900 dark:text-slate-100">
                      {activeItem.id}
                    </span>
                    <span aria-hidden="true">·</span>
                    <span>{activeItem.severity}</span>
                    {activeItem.knownExploited && (
                      <>
                        <span aria-hidden="true">·</span>
                        <span className="text-red-700 dark:text-red-400">Exploração Ativa</span>
                      </>
                    )}
                    <span aria-hidden="true">·</span>
                    <span className={coverageLabel(activeItem.coverageStatus).cls}>
                      {coverageLabel(activeItem.coverageStatus).text}
                    </span>
                  </div>
                  <h2 className="mt-1.5 text-lg font-semibold text-slate-900 dark:text-slate-50">
                    {activeItem.title}
                  </h2>
                </div>

                <button
                  type="button"
                  onClick={() => void onAnalyzeCve(activeItem.id)}
                  disabled={busy}
                  className="inline-flex items-center gap-2 rounded-lg bg-slate-900 px-4 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-50 dark:bg-sky-600 dark:hover:bg-sky-500 whitespace-nowrap shrink-0"
                >
                  <Zap className="h-3.5 w-3.5" />
                  {analyzingId === activeItem.id
                    ? 'A analisar & testar...'
                    : activeItem.coverageStatus === 'UNANALYZED'
                    ? 'Analisar & Gerar Correção'
                    : 'Reanalisar CVE'}
                </button>
              </div>

              <p className="text-sm leading-relaxed text-slate-700 dark:text-slate-300">
                {activeItem.description}
              </p>

              {activeItem.reasoning && (
                <div className="rounded-lg border border-slate-200 bg-slate-50 p-4 dark:border-slate-800 dark:bg-slate-950">
                  <div className="flex items-center gap-2 text-xs font-semibold text-slate-900 dark:text-slate-100">
                    {activeItem.coverageStatus === 'COVERED' ||
                    activeItem.coverageStatus === 'PATCH_APPLIED' ? (
                      <ShieldCheck className="h-4 w-4 text-emerald-600" />
                    ) : (
                      <ShieldAlert className="h-4 w-4 text-amber-600" />
                    )}
                    <span>Avaliação Técnica Wafbot</span>
                  </div>
                  <p className="mt-2 text-xs leading-relaxed text-slate-700 dark:text-slate-300">
                    {activeItem.reasoning}
                  </p>
                </div>
              )}

              {activeItem.osRemediation && (
                <div className="rounded-lg border border-slate-200 p-4 dark:border-slate-800">
                  <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                    Ação Obrigatória no Servidor Windows / IIS
                  </div>
                  <p className="mt-1.5 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
                    {activeItem.osRemediation}
                  </p>
                </div>
              )}

              {activeItem.proposedRule && (
                <div className="rounded-xl border border-slate-200 p-5 dark:border-slate-800">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <div className="font-mono text-xs font-semibold text-slate-900 dark:text-slate-100">
                        {activeItem.proposedRule.ruleId} · campo: {activeItem.proposedRule.targetField} · peso +
                        {activeItem.proposedRule.weight.toFixed(2)}
                      </div>
                      <div className="mt-0.5 text-xs text-slate-600 dark:text-slate-400">
                        {activeItem.proposedRule.label}
                      </div>
                    </div>

                    <div className="flex items-center gap-2">
                      <button
                        type="button"
                        onClick={() => void handleTestRule(activeItem.proposedRule!)}
                        disabled={busy}
                        className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800 whitespace-nowrap"
                      >
                        <FlaskConical className="h-3.5 w-3.5" />
                        Testar Payload
                      </button>

                      {activeItem.proposedRule.enabled ? (
                        <button
                          type="button"
                          onClick={() =>
                            void onToggleRule(activeItem.proposedRule!.ruleId, false)
                          }
                          disabled={busy}
                          className="rounded-lg border border-slate-200 px-3 py-1.5 text-xs font-medium text-red-700 hover:bg-red-50 dark:border-slate-700 dark:text-red-400 dark:hover:bg-red-950/30 whitespace-nowrap"
                        >
                          Desativar Regra
                        </button>
                      ) : (
                        <button
                          type="button"
                          onClick={() => void onApplyRule(activeItem.proposedRule!)}
                          disabled={busy || !activeItem.proposedRule.regressionPassed}
                          className="inline-flex items-center gap-1.5 rounded-lg bg-slate-900 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-50 dark:bg-sky-600 dark:hover:bg-sky-500 whitespace-nowrap"
                        >
                          <CheckCircle2 className="h-3.5 w-3.5" />
                          Aplicar Virtual Patch
                        </button>
                      )}
                    </div>
                  </div>

                  <pre className="mt-3 overflow-x-auto rounded-lg bg-slate-950 p-3 font-mono text-xs text-slate-100">
                    <code>/{activeItem.proposedRule.pattern}/i</code>
                  </pre>

                  <div className="mt-3 flex flex-wrap items-center gap-4 text-xs font-mono">
                    <span
                      className={
                        activeItem.proposedRule.regressionPassed
                          ? 'text-emerald-700 dark:text-emerald-400'
                          : 'text-red-700 dark:text-red-400'
                      }
                    >
                      Sandbox Regressão IIS:{' '}
                      {activeItem.proposedRule.regressionPassed
                        ? 'PASSOU (0/6 falsos positivos)'
                        : 'FALHOU'}
                    </span>
                    <span
                      className={
                        activeItem.proposedRule.attackCaught
                          ? 'text-emerald-700 dark:text-emerald-400'
                          : 'text-amber-700 dark:text-amber-400'
                      }
                    >
                      Deteção Payload:{' '}
                      {activeItem.proposedRule.attackCaught ? 'CONFIRMADA' : 'NÃO DETETADO'}
                    </span>
                  </div>

                  {testOutcome && (
                    <div className="mt-3 text-xs font-medium text-sky-700 dark:text-sky-400">
                      {testOutcome}
                    </div>
                  )}
                </div>
              )}

              {activeItem.references.length > 0 && (
                <div className="border-t border-slate-200 pt-4 dark:border-slate-800">
                  <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                    Fontes & Referências
                  </div>
                  <div className="mt-2 flex flex-wrap gap-3">
                    {activeItem.references.map((ref) => (
                      <a
                        key={ref.url}
                        href={ref.url}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="inline-flex items-center gap-1 text-xs text-sky-700 hover:underline dark:text-sky-400"
                      >
                        <span>{ref.title}</span>
                        <ExternalLink className="h-3 w-3" />
                      </a>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
