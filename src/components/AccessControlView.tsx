import { useEffect, useState } from 'react';
import { GlobeLock, Plus, ShieldCheck, SlidersHorizontal, Trash2, Unlock } from 'lucide-react';
import { apiFetch } from '../lib/apiClient.ts';
import type { DomainPolicyOverride, WafConfig, WafTelemetryState } from '../types/waf.ts';

interface AccessControlViewProps {
  state: WafTelemetryState;
  busy: boolean;
  onUpdateConfig: (partial: Partial<WafConfig>) => Promise<void>;
  onUnbanIp: (ip: string, allowlist?: boolean) => Promise<void>;
}

interface CrowdsecIntegrationStatus {
  status: string;
  lapiUrl: string;
  activeDecisions: number;
  localDecisions: number;
  capiDecisions: number;
  lastSyncAt: string | null;
  error: string | null;
}

function crowdsecStatusLabel(status: string): string {
  const map: Record<string, string> = {
    ok: 'Ativo',
    disabled: 'Desativado',
    missing_credentials: 'Credenciais em falta',
    initializing: 'A sincronizar',
    simulation: 'Simulação',
    unknown: 'Desconhecido',
  };
  return map[status] ?? status;
}

export function AccessControlView({
  state,
  busy,
  onUpdateConfig,
  onUnbanIp,
}: AccessControlViewProps) {
  const { config, bans } = state;
  const [manualUnbanIp, setManualUnbanIp] = useState('');
  const [alsoAllowlist, setAlsoAllowlist] = useState(false);
  const [feedback, setFeedback] = useState<string | null>(null);
  const [newCidr, setNewCidr] = useState('');
  const [crowdsecStatus, setCrowdsecStatus] = useState<CrowdsecIntegrationStatus | null>(null);
  const [maxAliasInput, setMaxAliasInput] = useState<string>(String(config.maxPfsenseAliasIps ?? 1500));
  const [policyDomain, setPolicyDomain] = useState('');
  const [policyPath, setPolicyPath] = useState('/');
  const [policyMode, setPolicyMode] = useState<DomainPolicyOverride['mode']>('shadow');
  const [policyThreshold, setPolicyThreshold] = useState('');

  useEffect(() => {
    setMaxAliasInput(String(config.maxPfsenseAliasIps ?? 1500));
  }, [config.maxPfsenseAliasIps]);

  useEffect(() => {
    let active = true;
    const loadCrowdsec = async () => {
      try {
        const res = await apiFetch('/api/system/integrations');
        if (!res.ok) return;
        const data = (await res.json()) as { services?: { crowdsec?: CrowdsecIntegrationStatus } };
        if (active && data.services?.crowdsec) {
          setCrowdsecStatus(data.services.crowdsec);
        }
      } catch {
      }
    };
    void loadCrowdsec();
    const timer = window.setInterval(() => void loadCrowdsec(), 30_000);
    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, [config.crowdsecEnabled, config.crowdsecBlockOnCapi, config.crowdsecSyncSeconds, state.runtime?.mode]);

  const handleManualUnban = async (e: React.FormEvent) => {
    e.preventDefault();
    const cleaned = manualUnbanIp.trim();
    if (!cleaned) return;
    try {
      await onUnbanIp(cleaned, alsoAllowlist);
      setFeedback(
        alsoAllowlist
          ? `IP ${cleaned} desbloqueado no pfSense, Redis e CrowdSec LAPI e adicionado à Allowlist permanente.`
          : `IP ${cleaned} removido da blocklist (pfSense, Redis e CrowdSec LAPI) e contadores limpos.`
      );
      setManualUnbanIp('');
    } catch {
      setFeedback(null);
    }
  };

  const handleAddCidr = async (e: React.FormEvent) => {
    e.preventDefault();
    const cleaned = newCidr.trim();
    if (!cleaned || config.allowlistCidrs.includes(cleaned)) return;
    await onUpdateConfig({ allowlistCidrs: [...config.allowlistCidrs, cleaned] });
    setNewCidr('');
  };

  const handleRemoveCidr = async (cidr: string) => {
    await onUpdateConfig({
      allowlistCidrs: config.allowlistCidrs.filter((c) => c !== cidr),
    });
  };

  const handleSaveMaxAlias = async (e: React.FormEvent) => {
    e.preventDefault();
    const parsed = Math.round(Number(maxAliasInput));
    if (!Number.isFinite(parsed) || parsed < 100 || parsed > 20000) return;
    await onUpdateConfig({ maxPfsenseAliasIps: parsed });
  };

  const handleAddDomainPolicy = async (e: React.FormEvent) => {
    e.preventDefault();
    const domainPattern = policyDomain.trim().toLowerCase();
    const pathPrefix = policyPath.trim() || '/';
    if (!domainPattern || !pathPrefix.startsWith('/')) return;
    const thresholdRaw = policyThreshold.trim();
    const parsedThreshold = thresholdRaw ? Number(thresholdRaw) : undefined;
    if (
      parsedThreshold !== undefined &&
      (!Number.isFinite(parsedThreshold) || parsedThreshold < 0.4 || parsedThreshold > 0.98)
    ) {
      return;
    }

    const nextPolicy: DomainPolicyOverride = {
      id: `pol_${Date.now().toString(36)}`,
      domainPattern,
      pathPrefix,
      mode: policyMode,
      ...(parsedThreshold !== undefined ? { blockThreshold: parsedThreshold } : {}),
      enabled: true,
    };

    await onUpdateConfig({
      domainPolicies: [...(config.domainPolicies ?? []), nextPolicy],
    });
    setPolicyDomain('');
    setPolicyPath('/');
    setPolicyThreshold('');
  };

  const handleToggleDomainPolicy = async (id: string) => {
    await onUpdateConfig({
      domainPolicies: (config.domainPolicies ?? []).map((pol) =>
        pol.id === id ? { ...pol, enabled: !pol.enabled } : pol
      ),
    });
  };

  const handleDeleteDomainPolicy = async (id: string) => {
    await onUpdateConfig({
      domainPolicies: (config.domainPolicies ?? []).filter((pol) => pol.id !== id),
    });
  };

  return (
    <div className="space-y-6">
      <div className="rounded-xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900">
        <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h1 className="text-lg font-semibold text-slate-900 dark:text-slate-50">
              Desbloqueios Rápidos & Proteção de Acesso
            </h1>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              Gere os IPs bloqueados no alias <span className="font-mono">{config.pfsenseAlias}</span> do
              pfSense e no bouncer unificado CrowdSec, protegendo sub-redes internas ou VPNs contra bloqueios acidentais.
            </p>
          </div>
          <span className="font-mono text-xs text-slate-500 dark:text-slate-400 whitespace-nowrap">
            CLI LXC: ./unban.sh &lt;IP&gt;
          </span>
        </div>
      </div>

      {/* CrowdSec Unificado (LAPI + CAPI) */}
      <div className="rounded-xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900">
        <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <GlobeLock className="h-4 w-4 text-sky-700 dark:text-sky-400" />
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-50">
                CrowdSec Unificado (LAPI + Community Blocklist)
              </h2>
            </div>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              O motor WafBot atua como bouncer nativo para o CrowdSec LAPI (<span className="font-mono">{crowdsecStatus?.lapiUrl ?? config.crowdsecLapiUrl}</span>):
              bloqueia IPs da Community Blocklist e cenários HTTP/IIS no OpenResty e propaga deteções locais ao pfSense sem bouncers duplicados.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-4 text-xs">
            <div>
              <span className="text-slate-500 dark:text-slate-400">Estado: </span>
              <strong className="text-slate-900 dark:text-slate-100">
                {crowdsecStatusLabel(crowdsecStatus?.status ?? (config.crowdsecEnabled ? 'initializing' : 'disabled'))}
              </strong>
            </div>
            <div className="font-mono text-slate-600 dark:text-slate-300 tabular-nums">
              {crowdsecStatus?.activeDecisions ?? 0} decisões ({crowdsecStatus?.localDecisions ?? 0} locais · {crowdsecStatus?.capiDecisions ?? 0} CAPI)
            </div>
          </div>
        </div>

        <div className="mt-4 flex flex-wrap items-center gap-6 border-t border-slate-100 pt-4 text-xs dark:border-slate-800">
          <label className="flex cursor-pointer items-center gap-2 font-medium text-slate-700 dark:text-slate-300">
            <input
              type="checkbox"
              checked={config.crowdsecEnabled}
              disabled={busy}
              onChange={(e) => void onUpdateConfig({ crowdsecEnabled: e.target.checked })}
              className="h-4 w-4 rounded border-slate-300"
            />
            <span>Ativar CrowdSec LAPI no motor</span>
          </label>

          <label className="flex cursor-pointer items-center gap-2 font-medium text-slate-700 dark:text-slate-300">
            <input
              type="checkbox"
              checked={config.crowdsecBlockOnCapi}
              disabled={busy || !config.crowdsecEnabled}
              onChange={(e) => void onUpdateConfig({ crowdsecBlockOnCapi: e.target.checked })}
              className="h-4 w-4 rounded border-slate-300"
            />
            <span>Bloquear Community Blocklist (CAPI)</span>
          </label>

          <label className="flex items-center gap-2 text-slate-600 dark:text-slate-400">
            <span>Sincronização LAPI:</span>
            <select
              aria-label="Intervalo de sincronização CrowdSec LAPI"
              value={config.crowdsecSyncSeconds}
              disabled={busy || !config.crowdsecEnabled}
              onChange={(e) => void onUpdateConfig({ crowdsecSyncSeconds: Number(e.target.value) })}
              className="rounded-md border border-slate-200 bg-slate-50 px-2.5 py-1 font-mono text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
            >
              <option value={10}>10s</option>
              <option value={15}>15s</option>
              <option value={30}>30s</option>
              <option value={60}>60s</option>
            </select>
          </label>

          {crowdsecStatus?.lastSyncAt && (
            <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
              Última sync: {new Date(crowdsecStatus.lastSyncAt).toLocaleTimeString('pt-PT')}
            </span>
          )}
        </div>

        {(crowdsecStatus?.status === 'missing_credentials' || (!config.crowdsecEnabled && crowdsecStatus?.status === 'disabled')) && (
          <div className="mt-3 rounded-lg border border-slate-200 bg-slate-50 px-4 py-2.5 text-[11px] text-slate-600 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-400">
            Para instalar/provisionar o serviço CrowdSec e gerar automaticamente a chave do bouncer na LXC, execute:{' '}
            <code className="font-mono font-semibold text-slate-900 dark:text-slate-200">
              cd /opt/wafbot && ./setup.sh --with-crowdsec
            </code>
          </div>
        )}
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        {/* Desbloqueio e Blocklist Ativa */}
        <div className="rounded-xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Unlock className="h-4 w-4 text-slate-600 dark:text-slate-300" />
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-50">
                Alias pfSense ({config.pfsenseAlias})
              </h2>
            </div>
            <span className="font-mono text-xs font-semibold text-slate-700 dark:text-slate-300 tabular-nums">
              {bans.length} ativos
            </span>
          </div>

          <form onSubmit={handleManualUnban} className="mt-4 space-y-3">
            <div className="flex gap-2">
              <input
                type="text"
                value={manualUnbanIp}
                onChange={(e) => setManualUnbanIp(e.target.value)}
                placeholder="Desbloquear qualquer IP (ex: 85.240.10.5)"
                className="flex-1 rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-xs text-slate-900 placeholder:text-slate-400 focus:border-slate-400 focus:outline-none dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
              />
              <button
                type="submit"
                disabled={busy || !manualUnbanIp.trim()}
                className="rounded-lg bg-slate-900 px-4 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-50 dark:bg-sky-600 dark:hover:bg-sky-500 whitespace-nowrap shrink-0"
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
              <span>Adicionar também à Allowlist após desbloquear (remove também da LAPI CrowdSec)</span>
            </label>
          </form>

          {feedback && (
            <div className="mt-3 text-xs font-medium text-emerald-700 dark:text-emerald-400">
              {feedback}
            </div>
          )}

          {bans.length === 0 ? (
            <div className="mt-5 rounded-lg border border-dashed border-slate-200 p-6 text-center text-xs text-slate-500 dark:border-slate-800 dark:text-slate-400">
              Nenhum IP banido neste momento. A expiração automática TTL está definida para{' '}
              <span className="font-mono font-semibold">{config.banTtlSeconds}s</span>.
            </div>
          ) : (
            <div className="mt-5 divide-y divide-slate-100 dark:divide-slate-800">
              {bans.map((ban) => (
                <div key={ban.ip} className="flex items-center justify-between gap-3 py-3 text-xs">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                        {ban.ip}
                      </span>
                      <span className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                        [{ban.source === 'crowdsec' ? 'CrowdSec' : 'WafBot IA'}]
                      </span>
                    </div>
                    <div className="mt-0.5 truncate font-mono text-slate-500 dark:text-slate-400 tabular-nums">
                      {ban.reason} · expira em {ban.remainingSeconds}s
                    </div>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <button
                      type="button"
                      onClick={() => void onUnbanIp(ban.ip, false).catch(() => undefined)}
                      disabled={busy}
                      className="rounded-lg border border-slate-200 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800 whitespace-nowrap"
                    >
                      Desbloquear
                    </button>
                    <button
                      type="button"
                      onClick={() => void onUnbanIp(ban.ip, true).catch(() => undefined)}
                      disabled={busy}
                      className="rounded-lg border border-slate-200 px-3 py-1.5 text-xs font-medium text-sky-700 hover:bg-sky-50 dark:border-slate-700 dark:text-sky-400 dark:hover:bg-slate-800 whitespace-nowrap"
                    >
                      + Allowlist
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Allowlist CIDR + Proteção RFC1918 */}
        <div className="rounded-xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <ShieldCheck className="h-4 w-4 text-emerald-700 dark:text-emerald-400" />
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-50">
                Allowlist CIDR & Redes Protegidas
              </h2>
            </div>
            <label className="flex cursor-pointer items-center gap-2 text-xs font-medium text-slate-700 dark:text-slate-300">
              <input
                type="checkbox"
                checked={config.protectPrivateIps}
                onChange={(e) => onUpdateConfig({ protectPrivateIps: e.target.checked })}
                className="h-4 w-4 rounded border-slate-300"
              />
              Proteger RFC1918
            </label>
          </div>
          <p className="mt-1.5 text-xs text-slate-500 dark:text-slate-400">
            IPs nestas gamas recebem score 0.00 imediato e nunca são enviados para a API do pfSense nem bloqueados pelo CrowdSec.
          </p>

          <form onSubmit={handleAddCidr} className="mt-4 flex gap-2">
            <input
              type="text"
              value={newCidr}
              onChange={(e) => setNewCidr(e.target.value)}
              placeholder="Ex: 193.136.12.0/24 ou 85.240.10.5/32"
              className="flex-1 rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-xs text-slate-900 placeholder:text-slate-400 focus:border-slate-400 focus:outline-none dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
            />
            <button
              type="submit"
              disabled={busy || !newCidr.trim()}
              className="inline-flex items-center gap-1.5 rounded-lg bg-slate-900 px-3.5 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-50 dark:bg-sky-600 dark:hover:bg-sky-500 whitespace-nowrap shrink-0"
            >
              <Plus className="h-3.5 w-3.5" />
              Adicionar
            </button>
          </form>

          <div className="mt-4 divide-y divide-slate-100 dark:divide-slate-800">
            {config.allowlistCidrs.map((cidr) => (
              <div key={cidr} className="flex items-center justify-between py-2.5 text-xs">
                <span className="font-mono text-slate-800 dark:text-slate-200">{cidr}</span>
                <button
                  type="button"
                  onClick={() => handleRemoveCidr(cidr)}
                  aria-label={`Remover ${cidr}`}
                  className="text-slate-400 hover:text-red-600 dark:hover:text-red-400"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                </button>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Resiliência & Políticas por Domínio / Rota */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <div className="rounded-xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900">
          <div className="flex items-center gap-2">
            <SlidersHorizontal className="h-4 w-4 text-slate-700 dark:text-slate-300" />
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-50">
              Resiliência do Proxy & Capacidade pfSense
            </h2>
          </div>
          <p className="mt-1.5 text-xs text-slate-500 dark:text-slate-400">
            Define o comportamento do OpenResty caso o motor Python exceda o timeout e o teto máximo de IPs sincronizados para o alias da firewall pfSense.
          </p>

          <div className="mt-4 space-y-4 border-t border-slate-100 pt-4 text-xs dark:border-slate-800">
            <label className="flex cursor-pointer items-start gap-2.5">
              <input
                type="checkbox"
                checked={config.failOpenOnTimeout ?? false}
                disabled={busy}
                onChange={(e) => void onUpdateConfig({ failOpenOnTimeout: e.target.checked })}
                className="mt-0.5 h-4 w-4 rounded border-slate-300"
              />
              <span>
                <strong className="block text-slate-900 dark:text-slate-100">
                  Fail-Open se o motor Python/IA exceder timeout
                </strong>
                <span className="text-slate-500 dark:text-slate-400">
                  Por omissão (desativado), o OpenResty aplica <strong>Fail-Closed (HTTP 503)</strong> para segurança máxima. Ative se priorizar disponibilidade contínua caso o motor esteja em reinício ou sobrecarga.
                </span>
              </span>
            </label>

            <form onSubmit={handleSaveMaxAlias} className="flex flex-col gap-2 sm:flex-row sm:items-end">
              <div className="flex-1">
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Limite Máximo de IPs no Alias pfSense (LRU, 100–20000)
                </label>
                <input
                  type="number"
                  min={100}
                  max={20000}
                  value={maxAliasInput}
                  onChange={(e) => setMaxAliasInput(e.target.value)}
                  className="mt-1.5 w-full rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
                />
              </div>
              <button
                type="submit"
                disabled={busy}
                className="rounded-lg border border-slate-200 px-3.5 py-2 text-xs font-medium text-slate-800 hover:bg-slate-50 disabled:opacity-50 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800 whitespace-nowrap"
              >
                Guardar Limite
              </button>
            </form>
            <p className="text-[11px] text-slate-500 dark:text-slate-400">
              Se o alias <span className="font-mono">{config.pfsenseAlias}</span> atingir este teto, os IPs mais antigos são removidos da pfSense, mantendo o bloqueio imediato L7 via Redis no OpenResty.
            </p>
          </div>
        </div>

        <div className="rounded-xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900">
          <div className="flex items-center justify-between">
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-50">
              Políticas por Domínio & Rota
            </h2>
            <span className="font-mono text-xs text-slate-500 dark:text-slate-400">
              {(config.domainPolicies ?? []).filter((p) => p.enabled).length} ativas
            </span>
          </div>
          <p className="mt-1.5 text-xs text-slate-500 dark:text-slate-400">
            Sobreponha o modo global (<span className="font-mono">Shadow</span>, <span className="font-mono">Block</span> ou <span className="font-mono">Bypass ML</span>) e o threshold por domínio (<span className="font-mono">*.empresa.pt</span>) ou prefixo de URL (<span className="font-mono">/api/</span>).
          </p>

          <form onSubmit={handleAddDomainPolicy} className="mt-4 grid grid-cols-1 gap-2 sm:grid-cols-12">
            <input
              type="text"
              value={policyDomain}
              onChange={(e) => setPolicyDomain(e.target.value)}
              placeholder="portal.empresa.pt ou *.empresa.pt"
              className="rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100 sm:col-span-4"
            />
            <input
              type="text"
              value={policyPath}
              onChange={(e) => setPolicyPath(e.target.value)}
              placeholder="/api/"
              className="rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100 sm:col-span-3"
            />
            <select
              aria-label="Modo da política por domínio"
              value={policyMode}
              onChange={(e) => setPolicyMode(e.target.value as DomainPolicyOverride['mode'])}
              className="rounded-lg border border-slate-200 bg-slate-50 px-2 py-2 text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100 sm:col-span-3"
            >
              <option value="shadow">Shadow Mode</option>
              <option value="block">Bloqueio Ativo</option>
              <option value="bypass_ml">Bypass ML (Só Assinaturas)</option>
              <option value="inherit">Herdar Global</option>
            </select>
            <input
              type="number"
              step="0.01"
              min="0.4"
              max="0.98"
              value={policyThreshold}
              onChange={(e) => setPolicyThreshold(e.target.value)}
              placeholder="Thr"
              title="Threshold opcional (0.40 - 0.98)"
              className="rounded-lg border border-slate-200 bg-slate-50 px-2 py-2 font-mono text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100 sm:col-span-2"
            />
            <button
              type="submit"
              disabled={busy || !policyDomain.trim()}
              className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-slate-900 px-3 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-50 dark:bg-sky-600 dark:hover:bg-sky-500 sm:col-span-12"
            >
              <Plus className="h-3.5 w-3.5" />
              Adicionar Exceção / Política
            </button>
          </form>

          {(config.domainPolicies ?? []).length === 0 ? (
            <div className="mt-4 rounded-lg border border-dashed border-slate-200 p-4 text-center text-xs text-slate-500 dark:border-slate-800 dark:text-slate-400">
              Nenhuma política por domínio configurada (todos os domínios seguem o modo global).
            </div>
          ) : (
            <div className="mt-4 divide-y divide-slate-100 dark:divide-slate-800">
              {(config.domainPolicies ?? []).map((pol) => (
                <div key={pol.id} className="flex items-center justify-between gap-2 py-2.5 text-xs">
                  <div className="min-w-0">
                    <div className="font-mono font-semibold text-slate-900 dark:text-slate-100 truncate">
                      {pol.domainPattern} <span className="text-slate-500">{pol.pathPrefix}</span>
                    </div>
                    <div className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
                      Modo: <span className="font-mono">{pol.mode}</span>
                      {pol.blockThreshold !== undefined ? ` · Threshold ${pol.blockThreshold.toFixed(2)}` : ''}
                    </div>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <button
                      type="button"
                      onClick={() => void handleToggleDomainPolicy(pol.id)}
                      disabled={busy}
                      className={`rounded-md border px-2.5 py-1 text-[11px] font-medium ${
                        pol.enabled
                          ? 'border-emerald-200 bg-emerald-50 text-emerald-800 dark:border-emerald-900/60 dark:bg-emerald-950/40 dark:text-emerald-300'
                          : 'border-slate-200 text-slate-500 dark:border-slate-700 dark:text-slate-400'
                      }`}
                    >
                      {pol.enabled ? 'Ativa' : 'Inativa'}
                    </button>
                    <button
                      type="button"
                      onClick={() => void handleDeleteDomainPolicy(pol.id)}
                      disabled={busy}
                      aria-label={`Remover política ${pol.domainPattern}`}
                      className="text-slate-400 hover:text-red-600 dark:hover:text-red-400"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
