import { useState } from 'react';
import { ArrowRight, Play, ShieldAlert, ShieldCheck, Terminal, Unlock } from 'lucide-react';
import type { WafTelemetryState } from '../types/waf.ts';

interface OverviewViewProps {
  state: WafTelemetryState;
  busy: boolean;
  onRunSuite: () => void;
  onRunWarmup: () => void;
  onToggleShadowMode: (shadowMode: boolean) => void;
  onUnbanIp: (ip: string, allowlist?: boolean) => Promise<void>;
  onNavigate: (tab: 'audit' | 'simulator' | 'deploy' | 'topology' | 'access') => void;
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

  const handleQuickUnban = async (e: React.FormEvent) => {
    e.preventDefault();
    const cleaned = unbanIpInput.trim();
    if (!cleaned) return;
    await onUnbanIp(cleaned, alsoAllowlist);
    setUnbanFeedback(
      alsoAllowlist
        ? `IP ${cleaned} desbloqueado e adicionado à Allowlist.`
        : `IP ${cleaned} desbloqueado e contadores limpos.`
    );
    setUnbanIpInput('');
  };
  const warmupPct = Math.min(
    Math.round((stats.samplesLearned / Math.max(config.minWarmupSamples, 1)) * 100),
    100
  );

  return (
    <div className="space-y-8">
      {/* Banner operacional direto */}
      <div className="rounded-xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900">
        <div className="flex flex-col gap-6 lg:flex-row lg:items-center lg:justify-between">
          <div className="max-w-2xl space-y-2">
            <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
              WafBot by vminova · OpenResty + River ML + pfSense {config.pfsenseApiVersion.toUpperCase()}
            </p>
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

      {/* Duas colunas: Fluxo recente & Resumo das Melhorias */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        <div className="rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900 lg:col-span-2">
          <div className="flex items-center justify-between border-b border-slate-200 px-6 py-4 dark:border-slate-800">
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-50">
                Registo de Inspeção em Tempo Real
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Últimos pedidos avaliados pelo motor híbrido (River + Evasão IIS)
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

          {events.length === 0 ? (
            <div className="p-8 text-center">
              <p className="text-sm text-slate-600 dark:text-slate-400">
                Ainda não existem pedidos registados nesta sessão.
              </p>
              <button
                type="button"
                onClick={onRunSuite}
                className="mt-3 rounded-lg bg-slate-900 px-4 py-2 text-xs font-medium text-white dark:bg-sky-600"
              >
                Executar Suite de Ataques
              </button>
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
                  {events.slice(0, 8).map((ev) => {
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

        {/* Coluna lateral: Desbloqueio Rápido, Auditoria & Traps SNMP */}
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
                      <span className="font-mono font-medium text-slate-900 dark:text-slate-100">
                        {ban.ip}
                      </span>
                      <button
                        type="button"
                        onClick={() => void onUnbanIp(ban.ip, false)}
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
                Auditoria ao Guia Original
              </h2>
              <ShieldAlert className="h-4 w-4 text-amber-600 dark:text-amber-400" />
            </div>
            <p className="mt-2 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
              Foram identificadas 9 fragilidades técnicas no código do documento anexo — incluindo 3 falhas críticas
              de concorrência, dupla contagem em Redis e risco de auto-bloqueio interno.
            </p>
            <div className="mt-4 space-y-2 border-t border-slate-200 pt-4 text-xs dark:border-slate-800">
              <div className="flex items-center justify-between">
                <span className="text-slate-600 dark:text-slate-400">Severidade Crítica</span>
                <span className="font-mono font-medium text-red-700 dark:text-red-400">3 correções</span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-slate-600 dark:text-slate-400">Severidade Alta</span>
                <span className="font-mono font-medium text-amber-700 dark:text-amber-400">2 correções</span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-slate-600 dark:text-slate-400">Severidade Média / Baixa</span>
                <span className="font-mono font-medium text-slate-700 dark:text-slate-300">4 correções</span>
              </div>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('audit')}
              className="mt-4 inline-flex w-full items-center justify-center gap-2 rounded-lg border border-slate-200 px-4 py-2 text-xs font-medium text-slate-900 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-100 dark:hover:bg-slate-800"
            >
              Ver Relatório & Código Corrigido
              <ArrowRight className="h-3.5 w-3.5" />
            </button>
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
            <div className="mt-4 grid grid-cols-2 gap-2">
              <button
                type="button"
                onClick={() => onNavigate('topology')}
                className="inline-flex items-center justify-center gap-1.5 rounded-lg border border-slate-200 px-3 py-2 text-xs font-medium text-slate-900 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-100 dark:hover:bg-slate-800"
              >
                Esquema NAT
              </button>
              <button
                type="button"
                onClick={() => onNavigate('deploy')}
                className="inline-flex items-center justify-center gap-1.5 rounded-lg border border-slate-200 px-3 py-2 text-xs font-medium text-slate-900 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-100 dark:hover:bg-slate-800"
              >
                <ShieldCheck className="h-3.5 w-3.5" />
                Deploy v2
              </button>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
