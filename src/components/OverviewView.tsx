import { useEffect, useState } from 'react';
import { apiFetch } from '../lib/apiClient.ts';
import { AlertTriangle, ArrowRight, Play, Terminal, Unlock } from 'lucide-react';
import type { WafTelemetryState } from '../types/waf.ts';

interface OverviewViewProps {
  state: WafTelemetryState;
  busy: boolean;
  onRunSuite: () => void;
  onRunWarmup: () => void;
  onToggleShadowMode: (shadowMode: boolean) => void;
  onUnbanIp: (ip: string, allowlist?: boolean) => Promise<void>;
  onNavigate: (tab: 'simulator' | 'topology' | 'certs') => void;
}

interface MetricsSnapshot {
  source: 'python-redis' | 'node-simulation';
  observedAt: string;
  rangeDays: number;
  bucketSeconds: number;
  points: Array<{
    timestamp: string;
    total: number;
    allowed: number;
    shadow: number;
    blocked: number;
  }>;
  domains: Array<{ domain: string; requests: number }>;
  servers?: Record<'iis1' | 'iis2', { requests: number; allowed: number; shadow: number; blocked: number }>;
}

interface IntegrationSnapshot {
  observedAt: string;
  services: {
    engine: string;
    redis: string;
    openresty: string;
    pfsense: string;
    crowdsec: {
      status: string;
      lapiUrl: string;
      activeDecisions: number;
      localDecisions: number;
      capiDecisions: number;
      lastSyncAt: string | null;
      error: string | null;
    };
    dynamicRules: { configured: boolean; lastSuccessAt: string | null; error: string | null };
    cveFeeds: { cisa: boolean; nvd: boolean; lastSync: string | null };
    certificates?: {
      total: number;
      expired: number;
      expiring15d: number;
      domainsSoon: Array<{ domain: string; daysRemaining: number | null }>;
    };
    ai: { configuredProviders: Array<{ id: string; label: string }>; usage: { dailyAnalyses: number; dailyLimit: number | null; monthlyAnalyses: number; monthlyLimit: number | null } };
  };
}

function integrationLabel(value: string): string {
  const labels: Record<string, string> = {
    ok: 'Ativo', inactive: 'Inativo', unavailable: 'Indisponível', simulation: 'Simulação',
    not_applicable: 'Não aplicável', unknown: 'Desconhecido', missing_credentials: 'Credenciais em falta',
    alias_missing: 'Alias não encontrado', disabled: 'Desativado', initializing: 'A inicializar',
  };
  return labels[value] ?? value;
}

function decisionLabel(decision: string): { text: string; className: string } {
  switch (decision) {
    case 'BLOCK':
      return { text: 'Bloqueado (403)', className: 'text-red-700 dark:text-red-400 font-medium' };
    case 'SHADOW_ALERT':
      return { text: 'Alerta Shadow', className: 'text-amber-700 dark:text-amber-400 font-medium' };
    case 'ALLOWLISTED':
      return { text: 'Allowlist', className: 'text-sky-700 dark:text-sky-400 font-medium' };
    default:
      return { text: 'Permitido (200)', className: 'text-emerald-700 dark:text-emerald-400 font-medium' };
  }
}

export function OverviewView({
  state,
  busy,
  onRunSuite,
  onRunWarmup,
  onToggleShadowMode,
  onUnbanIp,
  onNavigate,
}: OverviewViewProps) {
  const { stats, config, events, traps, bans } = state;
  const [unbanIpInput, setUnbanIpInput] = useState('');
  const [alsoAllowlist, setAlsoAllowlist] = useState(false);
  const [unbanFeedback, setUnbanFeedback] = useState<string | null>(null);
  const [metricsDays, setMetricsDays] = useState<1 | 7 | 30>(1);
  const [metrics, setMetrics] = useState<MetricsSnapshot | null>(null);
  const [metricsError, setMetricsError] = useState<string | null>(null);
  const [integrations, setIntegrations] = useState<IntegrationSnapshot | null>(null);
  const [eventDecisionFilter, setEventDecisionFilter] = useState('ALL');
  const [eventSearch, setEventSearch] = useState('');
  const filteredEvents = events.filter((event) => {
    const decisionMatches = eventDecisionFilter === 'ALL' || event.decision === eventDecisionFilter;
    const search = eventSearch.trim().toLowerCase();
    const searchMatches = !search || `${event.ip} ${event.url} ${event.reason}`.toLowerCase().includes(search);
    return decisionMatches && searchMatches;
  });

  const handleQuickUnban = async (e: React.FormEvent) => {
    e.preventDefault();
    const cleaned = unbanIpInput.trim();
    if (!cleaned) return;
    try {
      await onUnbanIp(cleaned, alsoAllowlist);
      setUnbanFeedback(
        alsoAllowlist
          ? `IP ${cleaned} desbloqueado e adicionado à Allowlist.`
          : `IP ${cleaned} desbloqueado e contadores limpos.`
      );
      setUnbanIpInput('');
    } catch {
      setUnbanFeedback(null);
    }
  };
  const warmupPct = Math.min(
    Math.round((stats.samplesLearned / Math.max(config.minWarmupSamples, 1)) * 100),
    100
  );

  useEffect(() => {
    let active = true;
    const loadIntegrations = async () => {
      try {
        const response = await apiFetch('/api/system/integrations');
        const data = await response.json() as IntegrationSnapshot & { error?: string };
        if (!response.ok) throw new Error(data.error || `HTTP ${response.status}`);
        if (active) setIntegrations(data);
      } catch {
        if (active) setIntegrations(null);
      }
    };
    void loadIntegrations();
    const timer = window.setInterval(() => void loadIntegrations(), 60_000);
    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, [state.runtime?.mode]);

  useEffect(() => {
    let active = true;
    setMetricsError(null);
    void apiFetch(`/api/waf/metrics?days=${metricsDays}`)
      .then(async (response) => {
        const data = (await response.json()) as MetricsSnapshot & { error?: string };
        if (!response.ok) throw new Error(data.error || `HTTP ${response.status}`);
        if (active) setMetrics(data);
      })
      .catch((err) => {
        if (active) setMetricsError(err instanceof Error ? err.message : 'Métricas indisponíveis.');
      });
    return () => {
      active = false;
    };
  }, [metricsDays, state.runtime?.mode]);

  const chartPoints = metrics?.points.filter((_, index) =>
    index % Math.max(1, Math.ceil(metrics.points.length / 96)) === 0
  ) ?? [];
  const chartMax = Math.max(1, ...chartPoints.map((point) => point.total));

  return (
    <div className="space-y-8">
      {/* Banner operacional direto */}
      <div className="rounded-xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900">
        <div className="flex flex-col gap-6 lg:flex-row lg:items-center lg:justify-between">
          <div className="max-w-2xl space-y-2">
            <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
              WafBot by vminova · OpenResty + River ML + pfSense {config.pfsenseApiVersion.toUpperCase()}
            </p>
            {state.runtime && (
              <div className={`inline-flex rounded-full px-2.5 py-1 text-xs font-medium ${
                state.runtime.mode === 'production'
                  ? 'bg-emerald-50 text-emerald-700 dark:bg-emerald-950 dark:text-emerald-300'
                  : 'bg-amber-50 text-amber-700 dark:bg-amber-950 dark:text-amber-300'
              }`}>
                {state.runtime.mode === 'production' ? 'Produção · Python / Redis' : 'Simulação local'}
                {' · dados observados '}{new Date(state.runtime.observedAt).toLocaleTimeString('pt-PT')}
              </div>
            )}
            {state.runtime?.resources && (
              <div className="flex flex-wrap gap-x-4 gap-y-1 text-[11px] font-mono text-slate-500 dark:text-slate-400">
                <span>CPU load 1m: {state.runtime.resources.cpuLoad1m ?? '—'} / {state.runtime.resources.cpuCores} cores</span>
                <span>RAM: {state.runtime.resources.memoryUsedPercent}%</span>
                <span>Disco: {state.runtime.resources.diskUsedPercent}%</span>
              </div>
            )}
            <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-50 text-balance">
              Proteção adaptativa para Windows IIS com bloqueio de perímetro automatizado
            </h1>
            <p className="text-sm leading-relaxed text-slate-600 dark:text-slate-400">
              Desenvolvido para infraestrutura dual-IIS, o WafBot by vminova corrige a dupla contagem no Redis,
              protege redes privadas contra auto-banimento e adiciona pool keepalive no OpenResty e expiração TTL na firewall.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-3 shrink-0">
            <div className="flex items-center rounded-lg border border-slate-200 bg-slate-50 p-1 dark:border-slate-700 dark:bg-slate-800">
              <button
                type="button"
                onClick={() => onToggleShadowMode(true)}
                disabled={busy}
                className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                  config.shadowMode
                    ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-900 dark:text-slate-100'
                    : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100'
                }`}
              >
                Shadow Mode
              </button>
              <button
                type="button"
                onClick={() => onToggleShadowMode(false)}
                disabled={busy}
                className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                  !config.shadowMode
                    ? 'bg-slate-900 text-white shadow-xs dark:bg-sky-600 dark:text-white'
                    : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100'
                }`}
              >
                Bloqueio Ativo
              </button>
            </div>

            <button
              type="button"
              onClick={onRunSuite}
              disabled={busy}
              className="inline-flex items-center gap-2 rounded-lg bg-slate-900 px-4 py-2 text-xs font-medium text-white transition-colors hover:bg-slate-800 disabled:opacity-50 dark:bg-sky-600 dark:hover:bg-sky-500 whitespace-nowrap shrink-0"
            >
              <Play className="h-3.5 w-3.5" />
              Executar Suite de Ataques
            </button>
          </div>
        </div>

        {/* Pipeline horizontal */}
        <div className="mt-6 grid grid-cols-1 gap-4 border-t border-slate-200 pt-6 dark:border-slate-800 md:grid-cols-4">
          <div>
            <div className="text-xs text-slate-500 dark:text-slate-400">01 · Perímetro pfSense</div>
            <div className="mt-1 text-sm font-medium text-slate-900 dark:text-slate-100">
              Alias {config.pfsenseAlias}
            </div>
            <div className="mt-0.5 text-xs text-slate-600 dark:text-slate-400 font-mono">
              API {config.pfsenseApiVersion} · TTL {config.banTtlSeconds}s
            </div>
          </div>

          <div>
            <div className="text-xs text-slate-500 dark:text-slate-400">02 · OpenResty + SNI</div>
            <div className="mt-1 text-sm font-medium text-slate-900 dark:text-slate-100">
              2 VIPs :{config.natPort1} · SSL Dinâmico
            </div>
            <div className="mt-0.5 text-xs text-slate-600 dark:text-slate-400 font-mono">
              {config.wafVip1} / {config.wafVip2}
            </div>
          </div>

          <div>
            <div className="text-xs text-slate-500 dark:text-slate-400">03 · Motor IA & Redis</div>
            <div className="mt-1 text-sm font-medium text-slate-900 dark:text-slate-100">
              HalfSpaceTrees + Evasão IIS
            </div>
            <div className="mt-0.5 text-xs text-slate-600 dark:text-slate-400 font-mono">
              Threshold {config.blockThreshold.toFixed(2)} · Snapshot ID
            </div>
          </div>

          <div>
            <div className="flex items-center justify-between">
              <span className="text-xs text-slate-500 dark:text-slate-400">04 · Origem Windows IIS</span>
              <button
                type="button"
                onClick={() => onNavigate('topology')}
                className="text-[11px] font-medium text-sky-700 hover:underline dark:text-sky-400"
              >
                Ver Esquema NAT
              </button>
            </div>
            <div className="mt-1 text-sm font-medium text-slate-900 dark:text-slate-100">
              2x IIS (~10 DNS cada)
            </div>
            <div className="mt-0.5 text-xs text-slate-600 dark:text-slate-400 font-mono">
              {config.iis1Protocol}://{config.iisIp}:{config.iis1Port} · {config.iis2Protocol}://{config.iis2Ip}:{config.iis2Port}
            </div>
          </div>
        </div>
      </div>

      {integrations && (
        <section className="rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Estado das integrações</h2>
              <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">Verificado {new Date(integrations.observedAt).toLocaleTimeString('pt-PT')} · atualização automática a cada minuto</p>
            </div>
            <div className="flex flex-wrap gap-x-4 gap-y-2 text-xs">
              <span>Motor: <strong>{integrationLabel(integrations.services.engine)}</strong></span>
              <span>Redis: <strong>{integrationLabel(integrations.services.redis)}</strong></span>
              <span>OpenResty: <strong>{integrationLabel(integrations.services.openresty)}</strong></span>
              <span>pfSense: <strong>{integrationLabel(integrations.services.pfsense)}</strong></span>
              <span>
                CrowdSec: <strong>{integrationLabel(integrations.services.crowdsec?.status ?? 'disabled')}</strong>
              </span>
            </div>
          </div>
          <div className="mt-3 flex flex-wrap gap-x-5 gap-y-1 border-t border-slate-100 pt-3 text-[11px] text-slate-500 dark:border-slate-800 dark:text-slate-400">
            <span>
              CrowdSec LAPI/CAPI: {integrations.services.crowdsec?.activeDecisions ?? 0} IPs ({integrations.services.crowdsec?.localDecisions ?? 0} locais · {integrations.services.crowdsec?.capiDecisions ?? 0} CAPI)
              {integrations.services.crowdsec?.lastSyncAt ? ` · sync ${new Date(integrations.services.crowdsec.lastSyncAt).toLocaleTimeString('pt-PT')}` : ''}
            </span>
            <span>Regras CVE: {integrations.services.dynamicRules.configured ? `configuradas${integrations.services.dynamicRules.lastSuccessAt ? ` · última sync ${new Date(integrations.services.dynamicRules.lastSuccessAt).toLocaleTimeString('pt-PT')}` : ' · à espera da primeira sync'}` : 'URL não configurada'}</span>
            <span>Feeds CISA/NVD: {integrations.services.cveFeeds.cisa ? 'CISA OK' : 'CISA indisponível'} / {integrations.services.cveFeeds.nvd ? 'NVD OK' : 'NVD indisponível'}</span>
            <span>Certificados SNI: {integrations.services.certificates?.total ?? 0} instalados</span>
            <span>Chaves IA configuradas: {integrations.services.ai.configuredProviders.map((provider) => provider.label).join(', ') || 'nenhuma'}</span>
            <span>Limites IA: {integrations.services.ai.usage.dailyAnalyses}/{integrations.services.ai.usage.dailyLimit ?? '∞'} hoje · {integrations.services.ai.usage.monthlyAnalyses}/{integrations.services.ai.usage.monthlyLimit ?? '∞'} este mês</span>
          </div>

          {integrations.services.certificates &&
            (integrations.services.certificates.expired > 0 || integrations.services.certificates.expiring15d > 0) && (
              <div className={`mt-4 flex flex-col gap-3 rounded-lg border px-4 py-3 text-xs sm:flex-row sm:items-center sm:justify-between ${
                integrations.services.certificates.expired > 0
                  ? 'border-red-200 bg-red-50 text-red-900 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-200'
                  : 'border-amber-200 bg-amber-50 text-amber-900 dark:border-amber-900/60 dark:bg-amber-950/40 dark:text-amber-200'
              }`}>
                <div className="flex items-start gap-2.5">
                  <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
                  <div>
                    <strong>Alerta Proativo SSL SNI:</strong>{' '}
                    {integrations.services.certificates.expired > 0 && (
                      <span>{integrations.services.certificates.expired} certificado(s) expirado(s). </span>
                    )}
                    {integrations.services.certificates.expiring15d > 0 && (
                      <span>{integrations.services.certificates.expiring15d} certificado(s) expiram em ≤ 15 dias. </span>
                    )}
                    {integrations.services.certificates.domainsSoon.length > 0 && (
                      <span className="font-mono text-[11px]">
                        ({integrations.services.certificates.domainsSoon
                          .map((item) => `${item.domain}: ${item.daysRemaining ?? '?'}d`)
                          .join(', ')})
                      </span>
                    )}
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => onNavigate('certs')}
                  className="shrink-0 rounded-md border border-current/25 bg-white/80 px-3 py-1.5 text-xs font-medium hover:bg-white dark:bg-slate-900/60 dark:hover:bg-slate-900 whitespace-nowrap"
                >
                  Renovar Certificados (.pfx)
                </button>
              </div>
            )}
        </section>
      )}

      {/* Strip de Métricas */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
          <div className="text-xs text-slate-500 dark:text-slate-400">Pedidos Inspecionados</div>
          <div className="mt-2 font-mono text-2xl font-semibold text-slate-900 dark:text-slate-50 tabular-nums">
            {stats.totalRequests}
          </div>
          <div className="mt-2 text-xs text-slate-600 dark:text-slate-400 font-mono tabular-nums">
            {stats.allowedRequests} permitidos · {stats.avgLatencyMs.toFixed(2)} ms média
          </div>
        </div>

        <div className="rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
          <div className="flex items-center justify-between">
            <span className="text-xs text-slate-500 dark:text-slate-400">Aquecimento do Modelo</span>
            <span
              className={`text-xs font-medium ${
                stats.modelReady
                  ? 'text-emerald-700 dark:text-emerald-400'
                  : 'text-amber-700 dark:text-amber-400'
              }`}
            >
              {stats.modelReady ? 'Pronto' : 'Em treino'}
            </span>
          </div>
          <div className="mt-2 font-mono text-2xl font-semibold text-slate-900 dark:text-slate-50 tabular-nums">
            {stats.samplesLearned} / {config.minWarmupSamples}
          </div>
          <div className="mt-3 h-1.5 w-full overflow-hidden rounded-full bg-slate-100 dark:bg-slate-800">
            <div
              className={`h-full transition-all ${
                stats.modelReady ? 'bg-emerald-600 dark:bg-emerald-500' : 'bg-amber-500'
              }`}
              style={{ width: `${warmupPct}%` }}
            />
          </div>
        </div>

        <div className="rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
          <div className="text-xs text-slate-500 dark:text-slate-400">Deteções & Bloqueios</div>
          <div className="mt-2 font-mono text-2xl font-semibold text-slate-900 dark:text-slate-50 tabular-nums">
            {stats.blockedRequests + stats.shadowAlerts}
          </div>
          <div className="mt-2 text-xs text-slate-600 dark:text-slate-400 font-mono tabular-nums">
            {stats.blockedRequests} bloqueados · {stats.shadowAlerts} shadow
          </div>
        </div>

        <div className="rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
          <div className="text-xs text-slate-500 dark:text-slate-400">Banimentos pfSense & SNMP</div>
          <div className="mt-2 font-mono text-2xl font-semibold text-slate-900 dark:text-slate-50 tabular-nums">
            {stats.activeBans}
          </div>
          <div className="mt-2 text-xs text-slate-600 dark:text-slate-400 font-mono tabular-nums">
            {stats.snmpTrapsSent} traps SNMP enviados
          </div>
        </div>
      </div>

      <section className="rounded-xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-50">Tendência de tráfego</h2>
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
              {metrics?.source === 'python-redis' ? 'Dados reais agregados em Redis, intervalos de 5 minutos.' : 'As métricas reais não são misturadas com a simulação.'}
              {metrics?.observedAt && ` Atualizado ${new Date(metrics.observedAt).toLocaleTimeString('pt-PT')}.`}
            </p>
          </div>
          <div className="flex gap-1 rounded-lg border border-slate-200 bg-slate-50 p-1 dark:border-slate-700 dark:bg-slate-800">
            {([1, 7, 30] as const).map((days) => (
              <button
                key={days}
                type="button"
                aria-pressed={metricsDays === days}
                onClick={() => setMetricsDays(days)}
                className={`rounded-md px-3 py-1.5 text-xs font-medium ${metricsDays === days ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-900 dark:text-slate-100' : 'text-slate-600 dark:text-slate-400'}`}
              >
                {days === 1 ? '24 horas' : `${days} dias`}
              </button>
            ))}
          </div>
        </div>
        {metricsError ? (
          <p className="mt-5 text-xs text-amber-700 dark:text-amber-400">Métricas indisponíveis: {metricsError}</p>
        ) : metrics?.points.length ? (
          <div className="mt-5 grid gap-5 lg:grid-cols-[minmax(0,1fr)_16rem]">
            <div>
              <div className="flex h-40 items-end gap-px rounded-lg bg-slate-50 px-2 pt-3 dark:bg-slate-950" role="img" aria-label={`Pedidos por intervalo nos últimos ${metricsDays} dias`}>
                {chartPoints.map((point) => (
                  <div
                    key={point.timestamp}
                    title={`${new Date(point.timestamp).toLocaleString('pt-PT')}: ${point.total} pedidos, ${point.blocked} bloqueados`}
                    className="min-w-0 flex-1 rounded-t-sm bg-sky-500/80 hover:bg-sky-400"
                    style={{ height: `${Math.max(2, point.total / chartMax * 100)}%` }}
                  />
                ))}
              </div>
              <div className="mt-2 flex justify-between text-[10px] text-slate-500 dark:text-slate-400">
                <span>{metrics.points[0] ? new Date(metrics.points[0].timestamp).toLocaleDateString('pt-PT') : ''}</span>
                <span>{metrics.points.at(-1) ? new Date(metrics.points.at(-1)!.timestamp).toLocaleTimeString('pt-PT') : ''}</span>
              </div>
            </div>
            <div className="space-y-3 text-xs">
              <div className="flex justify-between text-slate-600 dark:text-slate-300"><span>Pedidos</span><strong>{metrics.points.reduce((sum, point) => sum + point.total, 0)}</strong></div>
              <div className="flex justify-between text-slate-600 dark:text-slate-300"><span>Bloqueados</span><strong>{metrics.points.reduce((sum, point) => sum + point.blocked, 0)}</strong></div>
              <div className="border-t border-slate-100 pt-2 dark:border-slate-800">
                <div className="mb-2 font-medium text-slate-700 dark:text-slate-200">Domínios com mais tráfego</div>
                {metrics.domains.length ? metrics.domains.slice(0, 5).map((domain) => (
                  <div key={domain.domain} className="flex justify-between gap-2 py-1 text-slate-500 dark:text-slate-400">
                    <span className="truncate font-mono">{domain.domain}</span><span className="tabular-nums">{domain.requests}</span>
                  </div>
                )) : <span className="text-slate-500 dark:text-slate-400">Sem tráfego registado</span>}
              </div>
              {metrics.servers && (
                <div className="border-t border-slate-100 pt-2 dark:border-slate-800">
                  <div className="mb-2 font-medium text-slate-700 dark:text-slate-200">Tráfego por servidor IIS</div>
                  {Object.entries(metrics.servers).map(([server, counts]) => (
                    <div key={server} className="flex justify-between gap-2 py-1 text-slate-500 dark:text-slate-400">
                      <span>{server === 'iis1' ? 'IIS 1' : 'IIS 2'} · {counts.blocked} bloqueados</span>
                      <span className="tabular-nums">{counts.requests} pedidos</span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        ) : (
          <p className="mt-5 text-xs text-slate-500 dark:text-slate-400">
            {metrics?.source === 'node-simulation' ? 'Sem métricas em modo simulação.' : 'À espera de tráfego real do motor Python/Redis.'}
          </p>
        )}
      </section>

      {/* Duas colunas: Fluxo recente & Resumo das Melhorias */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        <div className="rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900 lg:col-span-2">
          <div className="flex items-center justify-between border-b border-slate-200 px-6 py-4 dark:border-slate-800">
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-50">
                Registo de Inspeção em Tempo Real
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Últimos pedidos avaliados pelo motor híbrido (River + Evasão IIS + CrowdSec)
              </p>
            </div>
            <div className="flex items-center gap-2">
              {!stats.modelReady && (
                <button
                  type="button"
                  onClick={onRunWarmup}
                  disabled={busy}
                  className="rounded-lg border border-slate-200 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
                >
                  Treinar +14 Amostras
                </button>
              )}
              <button
                type="button"
                onClick={() => onNavigate('simulator')}
                className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-700 hover:text-slate-900 dark:text-slate-300 dark:hover:text-white whitespace-nowrap shrink-0"
              >
                Abrir Laboratório
                <ArrowRight className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 border-b border-slate-100 px-6 py-3 dark:border-slate-800">
            <input
              aria-label="Pesquisar eventos por IP, URL ou razão"
              value={eventSearch}
              onChange={(event) => setEventSearch(event.target.value)}
              placeholder="Pesquisar IP, URL ou razão"
              className="min-w-48 flex-1 rounded-md border border-slate-200 bg-white px-3 py-1.5 text-xs dark:border-slate-700 dark:bg-slate-950"
            />
            <select
              aria-label="Filtrar eventos por decisão"
              value={eventDecisionFilter}
              onChange={(event) => setEventDecisionFilter(event.target.value)}
              className="rounded-md border border-slate-200 bg-white px-3 py-1.5 text-xs dark:border-slate-700 dark:bg-slate-950"
            >
              <option value="ALL">Todas as decisões</option>
              <option value="BLOCK">Bloqueados</option>
              <option value="SHADOW_ALERT">Shadow</option>
              <option value="ALLOWLISTED">Allowlist</option>
              <option value="ALLOW">Permitidos</option>
            </select>
            <span className="text-[11px] text-slate-500 dark:text-slate-400">{filteredEvents.length} eventos</span>
          </div>

          {filteredEvents.length === 0 ? (
            <div className="p-8 text-center text-sm text-slate-600 dark:text-slate-400">
              {events.length === 0 ? 'Ainda não há inspeções registadas pelo motor.' : 'Nenhum evento corresponde aos filtros.'}
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-200 text-slate-500 dark:border-slate-800 dark:text-slate-400">
                    <th className="px-6 py-3 font-medium">Origem</th>
                    <th className="px-4 py-3 font-medium">Pedido</th>
                    <th className="px-4 py-3 font-medium text-right">Score</th>
                    <th className="px-6 py-3 font-medium">Decisão</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
                  {filteredEvents.slice(0, 25).map((ev) => {
                    const status = decisionLabel(ev.decision);
                    return (
                      <tr key={ev.id} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40">
                        <td className="px-6 py-3 font-mono text-slate-700 dark:text-slate-300 whitespace-nowrap">
                          {ev.ip}
                        </td>
                        <td className="px-4 py-3 max-w-xs truncate">
                          <span className="font-mono font-medium text-slate-900 dark:text-slate-100">
                            {ev.method}
                          </span>{' '}
                          <span className="font-mono text-slate-600 dark:text-slate-400">{ev.url}</span>
                        </td>
                        <td className="px-4 py-3 text-right font-mono tabular-nums text-slate-900 dark:text-slate-100">
                          {ev.finalScore.toFixed(2)}
                        </td>
                        <td className={`px-6 py-3 whitespace-nowrap ${status.className}`}>
                          {status.text}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {/* Coluna lateral: Desbloqueio Rápido & Traps SNMP */}
        <div className="space-y-6">
          <div className="rounded-xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900">
            <div className="flex items-center justify-between">
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-50">
                Desbloqueio Rápido de IP
              </h2>
              <Unlock className="h-4 w-4 text-slate-500" />
            </div>
            <p className="mt-1.5 text-xs text-slate-600 dark:text-slate-400">
              Remove imediatamente o IP do pfSense ({config.pfsenseAlias}) e limpa os contadores de erro.
            </p>

            <form onSubmit={handleQuickUnban} className="mt-4 space-y-3">
              <div className="flex gap-2">
                <input
                  type="text"
                  value={unbanIpInput}
                  onChange={(e) => setUnbanIpInput(e.target.value)}
                  placeholder="Ex: 85.240.10.5"
                  className="flex-1 rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-xs text-slate-900 placeholder:text-slate-400 focus:border-slate-400 focus:outline-none dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
                />
                <button
                  type="submit"
                  disabled={busy || !unbanIpInput.trim()}
                  className="rounded-lg bg-slate-900 px-3.5 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-50 dark:bg-sky-600 dark:hover:bg-sky-500 whitespace-nowrap shrink-0"
                >
                  Desbloquear
                </button>
              </div>
              <label className="flex cursor-pointer items-center gap-2 text-xs text-slate-600 dark:text-slate-400">
                <input
                  type="checkbox"
                  checked={alsoAllowlist}
                  onChange={(e) => setAlsoAllowlist(e.target.checked)}
                  className="h-3.5 w-3.5 rounded border-slate-300"
                />
                <span>Adicionar também à Allowlist (evita novo ban)</span>
              </label>
            </form>

            {unbanFeedback && (
              <div className="mt-3 text-xs font-medium text-emerald-700 dark:text-emerald-400">
                {unbanFeedback}
              </div>
            )}

            {bans.length > 0 && (
              <div className="mt-4 border-t border-slate-200 pt-3 dark:border-slate-800">
                <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
                  Banidos neste momento ({bans.length})
                </div>
                <div className="mt-2 divide-y divide-slate-100 dark:divide-slate-800">
                  {bans.slice(0, 4).map((ban) => (
                    <div key={ban.ip} className="flex items-center justify-between gap-2 py-2 text-xs">
                      <div className="min-w-0">
                        <span className="font-mono font-medium text-slate-900 dark:text-slate-100">
                          {ban.ip}
                        </span>
                        <span className="ml-2 text-[11px] text-slate-500 dark:text-slate-400">
                          {ban.source === 'crowdsec' ? 'CrowdSec' : 'WafBot IA'}
                        </span>
                      </div>
                      <button
                        type="button"
                        onClick={() => void onUnbanIp(ban.ip, false).catch(() => undefined)}
                        disabled={busy}
                        className="rounded-md border border-slate-200 px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
                      >
                        Desbloquear
                      </button>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>

          <div className="rounded-xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900">
            <div className="flex items-center justify-between">
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-50">
                Alertas SNMP ({traps.length})
              </h2>
              <Terminal className="h-4 w-4 text-slate-500" />
            </div>
            {traps.length === 0 ? (
              <p className="mt-3 text-xs text-slate-500 dark:text-slate-400">
                Nenhum trap SNMP disparado até ao momento. Execute a suite de ataques para validar os alertas.
              </p>
            ) : (
              <div className="mt-3 divide-y divide-slate-100 dark:divide-slate-800">
                {traps.slice(0, 4).map((trap) => (
                  <div key={trap.id} className="py-2.5 text-xs">
                    <div className="flex items-center justify-between font-mono">
                      <span className="font-medium text-slate-900 dark:text-slate-100">
                        {trap.attackerIp}
                      </span>
                      <span className="text-red-700 dark:text-red-400">score {trap.score.toFixed(2)}</span>
                    </div>
                    <div className="mt-0.5 truncate text-slate-500 dark:text-slate-400">
                      {trap.reason} · {trap.url}
                    </div>
                  </div>
                ))}
              </div>
            )}
            <div className="mt-4">
              <button
                type="button"
                onClick={() => onNavigate('topology')}
                className="inline-flex items-center justify-center gap-1.5 rounded-lg border border-slate-200 px-3 py-2 text-xs font-medium text-slate-900 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-100 dark:hover:bg-slate-800"
              >
                Esquema NAT
              </button>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
