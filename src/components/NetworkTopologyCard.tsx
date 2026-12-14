import { useEffect, useState } from 'react';
import { apiFetch } from '../lib/apiClient.ts';
import { isIpInCidr } from '../lib/wafEngine.ts';
import { AlertTriangle, ArrowRight, CheckCircle2, Globe, Lock, RotateCcw, Server, Shield, ShieldCheck } from 'lucide-react';
import type { WafConfig } from '../types/waf.ts';

interface NetworkTopologyCardProps {
  config: WafConfig;
  busy: boolean;
  onSaveDraft: (draft: Partial<WafConfig>) => Promise<void>;
  onApplyDraft: () => Promise<WafConfig>;
  onCancelDraft: () => Promise<void>;
  onRestorePrevious: () => Promise<WafConfig>;
}

export function NetworkTopologyCard({
  config: appliedConfig,
  busy,
  onSaveDraft,
  onApplyDraft,
  onCancelDraft,
  onRestorePrevious,
}: NetworkTopologyCardProps) {
  const [config, setConfig] = useState(appliedConfig);
  const [hasSavedDraft, setHasSavedDraft] = useState(false);
  const [hasUnsavedChanges, setHasUnsavedChanges] = useState(false);
  const [previousAvailable, setPreviousAvailable] = useState(false);
  const [topologyFeedback, setTopologyFeedback] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    void apiFetch('/api/waf/topology/draft')
      .then(async (response) => {
        const data = await response.json() as { draft?: Partial<WafConfig>; previousAvailable?: boolean };
        if (!response.ok || !active) return;
        const draft = data.draft ?? {};
        if (Object.keys(draft).length > 0) {
          setConfig({ ...appliedConfig, ...draft });
          setHasSavedDraft(true);
        }
        setPreviousAvailable(data.previousAvailable === true);
      })
      .catch(() => undefined);
    return () => { active = false; };
  }, []);

  useEffect(() => {
    if (!hasSavedDraft && !hasUnsavedChanges) setConfig(appliedConfig);
  }, [appliedConfig, hasSavedDraft, hasUnsavedChanges]);

  const updateDraft = (partial: Partial<WafConfig>) => {
    setConfig((current) => ({ ...current, ...partial }));
    setHasUnsavedChanges(true);
  };

  const saveDraft = async () => {
    try {
      await onSaveDraft(config);
      setHasSavedDraft(true);
      setHasUnsavedChanges(false);
      setTopologyFeedback('Rascunho guardado; ainda não aplicado ao OpenResty.');
    } catch (error) {
      setTopologyFeedback(error instanceof Error ? error.message : 'Falha ao guardar o rascunho.');
    }
  };

  const applyDraft = async () => {
    try {
      const applied = await onApplyDraft();
      setConfig(applied);
      setHasSavedDraft(false);
      setHasUnsavedChanges(false);
      setTopologyFeedback('Topologia validada e aplicada.');
      setPreviousAvailable(true);
    } catch (error) {
      setTopologyFeedback(error instanceof Error ? error.message : 'Falha ao aplicar a topologia.');
    }
  };

  const cancelDraft = async () => {
    try {
      await onCancelDraft();
      setConfig(appliedConfig);
      setHasSavedDraft(false);
      setHasUnsavedChanges(false);
      setTopologyFeedback('Rascunho cancelado.');
    } catch (error) {
      setTopologyFeedback(error instanceof Error ? error.message : 'Falha ao cancelar o rascunho.');
    }
  };

  const restorePrevious = async () => {
    try {
      const restored = await onRestorePrevious();
      setConfig(restored);
      setHasSavedDraft(false);
      setHasUnsavedChanges(false);
      setTopologyFeedback('Configuração anterior restaurada e aplicada.');
      setPreviousAvailable(true);
    } catch (error) {
      setTopologyFeedback(error instanceof Error ? error.message : 'Falha ao restaurar a topologia.');
    }
  };

  const onUpdateConfig = updateDraft;
  const overlappingAdminTargets = [
    { label: 'VIP 1', ip: config.wafVip1 },
    { label: 'VIP 2', ip: config.wafVip2 },
    { label: 'IIS 1', ip: config.iisIp },
    { label: 'IIS 2', ip: config.iis2Ip },
  ].filter((entry) => isIpInCidr(entry.ip, config.adminLanCidr));

  const natRules = [
    {
      label: 'NAT 1 → IIS 1 (~10 DNS)',
      source: `${config.wanIp1} :${config.natPort1} (exceto ${config.pfsenseAlias})`,
      natTarget: `${config.wafVip1}:${config.natPort1}`,
      upstream: `${config.iis1Protocol}://${config.iisIp}:${config.iis1Port}`,
    },
    {
      label: 'NAT 2 → IIS 2 (~10 DNS)',
      source: `${config.wanIp2} :${config.natPort2} (exceto ${config.pfsenseAlias})`,
      natTarget: `${config.wafVip2}:${config.natPort2}`,
      upstream: `${config.iis2Protocol}://${config.iis2Ip}:${config.iis2Port}`,
    },
  ];

  return (
    <div className="space-y-6">
      {/* Confirmação de Isolamento da Interface */}
      <div className="rounded-xl border border-emerald-200 bg-emerald-50/70 p-5 dark:border-emerald-900/60 dark:bg-emerald-950/30">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
          <div className="flex items-start gap-3">
            <div className="mt-0.5 rounded-lg border border-emerald-200 bg-white p-2 text-emerald-700 dark:border-emerald-800 dark:bg-slate-900 dark:text-emerald-400">
              <Lock className="h-4 w-4" />
            </div>
            <div>
              <h1 className="text-sm font-semibold text-slate-900 dark:text-slate-50">
                2 IPs Públicos na Porta 443 · ~20 Domínios com SNI + UI Interna Isolada
              </h1>
              <p className="mt-1 text-xs leading-relaxed text-slate-700 dark:text-slate-300">
                Como ambos os servidores usam a porta <span className="font-mono font-semibold">443</span>, a
                LXC Wafbot recebe <strong>2 VIPs internos</strong> (<span className="font-mono">{config.wafVip1}</span>{' '}
                e <span className="font-mono">{config.wafVip2}</span>) e mantém a divisão exata dos ~10 DNS por IP
                público. O módulo <span className="font-mono">ssl_sni.lua</span> carrega os ~20 certificados
                exportados dos IIS por SNI, enquanto a interface Web (<span className="font-mono">:3443</span> /{' '}
                <span className="font-mono">:3000</span>) fica isolada apenas para{' '}
                <span className="font-mono font-semibold">{config.adminLanCidr}</span>.
              </p>
            </div>
          </div>
          <div className="shrink-0 font-mono text-xs font-semibold text-emerald-800 dark:text-emerald-300 whitespace-nowrap">
            WAN ✗ :3000 / :3443 / :8000
          </div>
        </div>
      </div>

      {/* Editor Rápido dos 2 IPs Públicos, 2 VIPs LXC & 2 IIS */}
      {onUpdateConfig && (
        <div className="rounded-xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900">
          <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-50">
                Mapeamento Drop-in-Place (2 IPs Públicos :443 ➔ 2 VIPs Wafbot ➔ 2 IIS :443)
              </h2>
              <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                Define os 2 VIPs locais na mesma LXC para escutar ambos os NATs na porta 443 sem colisões.
              </p>
            </div>
          </div>

          <div className="mt-5 flex flex-col gap-3 rounded-lg border border-slate-200 bg-slate-50 p-4 dark:border-slate-700 dark:bg-slate-950 sm:flex-row sm:items-center sm:justify-between">
            <div className="text-xs text-slate-600 dark:text-slate-300">
              {hasSavedDraft ? 'Rascunho guardado, ainda não ativo.' : hasUnsavedChanges ? 'Alterações locais por guardar.' : 'A configuração aplicada mantém-se ativa até aplicar um rascunho.'}
              {topologyFeedback && <p className="mt-1 font-medium">{topologyFeedback}</p>}
            </div>
            <div className="flex flex-wrap gap-2">
              <button type="button" onClick={() => void cancelDraft()} disabled={busy || (!hasSavedDraft && !hasUnsavedChanges)} className="rounded-md border border-slate-300 px-3 py-1.5 text-xs font-medium disabled:opacity-50 dark:border-slate-700">Cancelar</button>
              <button type="button" onClick={() => void saveDraft()} disabled={busy || !hasUnsavedChanges} className="rounded-md border border-slate-300 px-3 py-1.5 text-xs font-medium disabled:opacity-50 dark:border-slate-700">Guardar</button>
              <button type="button" onClick={() => void applyDraft()} disabled={busy || !hasSavedDraft || hasUnsavedChanges} className="rounded-md bg-slate-900 px-3 py-1.5 text-xs font-medium text-white disabled:opacity-50 dark:bg-sky-600">Aplicar</button>
              <button type="button" onClick={() => void restorePrevious()} disabled={busy || !previousAvailable} className="rounded-md border border-amber-300 px-3 py-1.5 text-xs font-medium text-amber-800 disabled:opacity-50 dark:border-amber-800 dark:text-amber-300">Restaurar anterior</button>
            </div>
          </div>

          <div className="mt-5 grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <div>
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                IP Público 1 (Label / IP WAN)
              </label>
              <input
                type="text"
                value={config.wanIp1}
                onChange={(e) => onUpdateConfig({ wanIp1: e.target.value })}
                className="mt-1.5 w-full rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Wafbot VIP 1 (Destino NAT 1)
              </label>
              <input
                type="text"
                value={config.wafVip1}
                onChange={(e) => onUpdateConfig({ wafVip1: e.target.value })}
                className="mt-1.5 w-full rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                IP IIS Servidor 1
              </label>
              <input
                type="text"
                value={config.iisIp}
                onChange={(e) => onUpdateConfig({ iisIp: e.target.value })}
                className="mt-1.5 w-full rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
              />
            </div>

            <div className="grid grid-cols-3 gap-2">
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  NAT 1
                </label>
                <input
                  type="number"
                  min="1"
                  max="65535"
                  value={config.natPort1}
                  onChange={(e) => onUpdateConfig({ natPort1: Number(e.target.value) || 443 })}
                  className="mt-1.5 w-full rounded-lg border border-slate-200 bg-slate-50 px-2 py-2 font-mono text-xs text-slate-900 tabular-nums dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Proto 1
                </label>
                <select
                  value={config.iis1Protocol}
                  onChange={(e) =>
                    onUpdateConfig({ iis1Protocol: e.target.value as 'http' | 'https' })
                  }
                  className="mt-1.5 w-full rounded-lg border border-slate-200 bg-slate-50 px-1.5 py-2 font-mono text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
                >
                  <option value="https">HTTPS</option>
                  <option value="http">HTTP</option>
                </select>
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  IIS 1
                </label>
                <input
                  type="number"
                  min="1"
                  max="65535"
                  value={config.iis1Port}
                  onChange={(e) => onUpdateConfig({ iis1Port: Number(e.target.value) || 443 })}
                  className="mt-1.5 w-full rounded-lg border border-slate-200 bg-slate-50 px-2 py-2 font-mono text-xs text-slate-900 tabular-nums dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
                />
              </div>
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                IP Público 2 (Label / IP WAN)
              </label>
              <input
                type="text"
                value={config.wanIp2}
                onChange={(e) => onUpdateConfig({ wanIp2: e.target.value })}
                className="mt-1.5 w-full rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Wafbot VIP 2 (Destino NAT 2)
              </label>
              <input
                type="text"
                value={config.wafVip2}
                onChange={(e) => onUpdateConfig({ wafVip2: e.target.value })}
                className="mt-1.5 w-full rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                IP IIS Servidor 2
              </label>
              <input
                type="text"
                value={config.iis2Ip}
                onChange={(e) => onUpdateConfig({ iis2Ip: e.target.value })}
                className="mt-1.5 w-full rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
              />
            </div>

            <div className="grid grid-cols-3 gap-2">
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  NAT 2
                </label>
                <input
                  type="number"
                  min="1"
                  max="65535"
                  value={config.natPort2}
                  onChange={(e) => onUpdateConfig({ natPort2: Number(e.target.value) || 443 })}
                  className="mt-1.5 w-full rounded-lg border border-slate-200 bg-slate-50 px-2 py-2 font-mono text-xs text-slate-900 tabular-nums dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Proto 2
                </label>
                <select
                  value={config.iis2Protocol}
                  onChange={(e) =>
                    onUpdateConfig({ iis2Protocol: e.target.value as 'http' | 'https' })
                  }
                  className="mt-1.5 w-full rounded-lg border border-slate-200 bg-slate-50 px-1.5 py-2 font-mono text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
                >
                  <option value="https">HTTPS</option>
                  <option value="http">HTTP</option>
                </select>
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  IIS 2
                </label>
                <input
                  type="number"
                  min="1"
                  max="65535"
                  value={config.iis2Port}
                  onChange={(e) => onUpdateConfig({ iis2Port: Number(e.target.value) || 443 })}
                  className="mt-1.5 w-full rounded-lg border border-slate-200 bg-slate-50 px-2 py-2 font-mono text-xs text-slate-900 tabular-nums dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
                />
              </div>
            </div>

            <div className="sm:col-span-2">
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                IP Principal de Gestão da LXC (UI :3443 / API pfSense)
              </label>
              <input
                type="text"
                value={config.wafLxcIp}
                onChange={(e) => onUpdateConfig({ wafLxcIp: e.target.value })}
                className="mt-1.5 w-full rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
              />
            </div>

            <div className="sm:col-span-2">
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Rede Interna Admin / VPN (Única com acesso à UI)
              </label>
              <input
                type="text"
                value={config.adminLanCidr}
                onChange={(e) => onUpdateConfig({ adminLanCidr: e.target.value })}
                className="mt-1.5 w-full rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Timeout Lua → Motor IA (ms)
              </label>
              <input
                type="number"
                min={100}
                max={2000}
                value={config.engineTimeoutMs ?? 350}
                onChange={(e) => onUpdateConfig({ engineTimeoutMs: Number(e.target.value) || 350 })}
                className="mt-1.5 w-full rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-xs text-slate-900 tabular-nums dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
              />
            </div>

            <div className="sm:col-span-2">
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                CA Interna PEM para IIS (quando verificação TLS ativa)
              </label>
              <input
                type="text"
                value={config.internalCaPath ?? '/etc/ssl/certs/ca-certificates.crt'}
                onChange={(e) => onUpdateConfig({ internalCaPath: e.target.value })}
                className="mt-1.5 w-full rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
              />
            </div>

            <div className="flex items-end">
              <label className="flex w-full cursor-pointer items-center gap-2 rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 text-xs font-medium text-slate-700 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200">
                <input
                  type="checkbox"
                  checked={config.internalProxyVerifyTls ?? true}
                  disabled
                  onChange={(e) => onUpdateConfig({ internalProxyVerifyTls: e.target.checked })}
                  className="h-4 w-4 rounded border-slate-300"
                />
                <span>Verificar TLS dos IIS (proxy_ssl_verify)</span>
              </label>
            </div>
          </div>

          {overlappingAdminTargets.length > 0 && (
            <div className="mt-4 flex items-start gap-2.5 rounded-lg border border-amber-200 bg-amber-50/80 px-4 py-3 text-xs text-amber-900 dark:border-amber-900/60 dark:bg-amber-950/30 dark:text-amber-200">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
              <div>
                <strong>Aviso de Segmentação Admin CIDR:</strong> A sub-rede{' '}
                <span className="font-mono">{config.adminLanCidr}</span> inclui também{' '}
                <span className="font-mono">
                  {overlappingAdminTargets.map((item) => `${item.label} (${item.ip})`).join(', ')}
                </span>
                . Em produção, recomenda-se restringir o acesso da interface <span className="font-mono">:3443</span> apenas à sub-rede de gestão/VPN (ex: <span className="font-mono">10.0.200.0/24</span> ou IP fixo admin <span className="font-mono">/32</span>).
              </div>
            </div>
          )}
        </div>
      )}

      {/* Esquema Visual de Ligações: 2 IPs Públicos -> 2 VIPs Wafbot -> 2 IIS */}
      <div className="rounded-xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900">
        <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-50">
              Esquema de Ligações · ~20 DNS em 2 IPs Públicos (:443) ➔ Wafbot ➔ 2 IIS
            </h2>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              Cada IP público mantém os seus ~10 domínios isolados via VIP próprio na LXC, com certificados SNI e HTTPS fim-a-fim.
            </p>
          </div>
          <span className="font-mono text-xs text-slate-500 dark:text-slate-400 whitespace-nowrap">
            Gestão LXC: {config.wafLxcIp}
          </span>
        </div>

        {/* Diagrama em 3 Colunas */}
        <div className="mt-6 grid grid-cols-1 gap-4 lg:grid-cols-11 lg:items-stretch">
          {/* Coluna 1: DNS + 2 IPs Públicos + pfSense */}
          <div className="rounded-xl border border-slate-200 bg-slate-50/70 p-4 dark:border-slate-800 dark:bg-slate-950/60 lg:col-span-4">
            <div className="flex items-center justify-between border-b border-slate-200 pb-3 dark:border-slate-800">
              <div className="flex items-center gap-2">
                <Globe className="h-4 w-4 text-slate-700 dark:text-slate-300" />
                <span className="text-xs font-semibold uppercase tracking-wide text-slate-800 dark:text-slate-100">
                  1. ~20 DNS ➔ pfSense WAN
                </span>
              </div>
              <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                {config.pfsenseUrl.replace(/^https?:\/\//, '')}
              </span>
            </div>

            <div className="mt-3 space-y-2.5 text-xs">
              <div className="rounded-lg border border-red-200 bg-red-50/70 p-2.5 dark:border-red-900/50 dark:bg-red-950/30">
                <div className="font-semibold text-red-900 dark:text-red-300">
                  Regra #0 Topo WAN: Block
                </div>
                <div className="mt-0.5 font-mono text-[11px] text-red-800 dark:text-red-400">
                  Source: {config.pfsenseAlias} → DROP
                </div>
              </div>

              <div className="rounded-lg border border-slate-200 bg-white p-2.5 dark:border-slate-800 dark:bg-slate-900">
                <div className="flex items-center justify-between">
                  <span className="font-medium text-slate-900 dark:text-slate-100">NAT 1 (~10 DNS)</span>
                  <span className="font-mono text-[10px] text-slate-500">:{config.natPort1}</span>
                </div>
                <div className="mt-1 flex items-center justify-between font-mono text-[11px] text-slate-600 dark:text-slate-300 tabular-nums">
                  <span>{config.wanIp1}:{config.natPort1}</span>
                  <ArrowRight className="h-3 w-3 text-slate-400" />
                  <span className="font-semibold text-sky-700 dark:text-sky-400">
                    {config.wafVip1}:{config.natPort1}
                  </span>
                </div>
              </div>

              <div className="rounded-lg border border-slate-200 bg-white p-2.5 dark:border-slate-800 dark:bg-slate-900">
                <div className="flex items-center justify-between">
                  <span className="font-medium text-slate-900 dark:text-slate-100">NAT 2 (~10 DNS)</span>
                  <span className="font-mono text-[10px] text-slate-500">:{config.natPort2}</span>
                </div>
                <div className="mt-1 flex items-center justify-between font-mono text-[11px] text-slate-600 dark:text-slate-300 tabular-nums">
                  <span>{config.wanIp2}:{config.natPort2}</span>
                  <ArrowRight className="h-3 w-3 text-slate-400" />
                  <span className="font-semibold text-sky-700 dark:text-sky-400">
                    {config.wafVip2}:{config.natPort2}
                  </span>
                </div>
              </div>

              <div className="rounded-lg border border-dashed border-slate-300 px-2.5 py-2 text-[11px] text-slate-600 dark:border-slate-700 dark:text-slate-400">
                <strong>Gestão (:3000 / :3443 / :8000):</strong> sem NAT na pfSense.
              </div>
            </div>
          </div>

          {/* Seta 1 */}
          <div className="hidden items-center justify-center lg:flex lg:col-span-1">
            <div className="flex flex-col items-center gap-1 text-slate-400">
              <ArrowRight className="h-5 w-5" />
              <span className="font-mono text-[10px]">SNI</span>
            </div>
          </div>

          {/* Coluna 2: Wafbot LXC Dual-VIP */}
          <div className="rounded-xl border border-slate-900/20 bg-slate-50/70 p-4 dark:border-sky-800/60 dark:bg-slate-950/60 lg:col-span-3">
            <div className="flex items-center justify-between border-b border-slate-200 pb-3 dark:border-slate-800">
              <div className="flex items-center gap-2">
                <Shield className="h-4 w-4 text-sky-700 dark:text-sky-400" />
                <span className="text-xs font-semibold uppercase tracking-wide text-slate-900 dark:text-slate-100">
                  2. Wafbot LXC
                </span>
              </div>
              <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                2 VIPs + SNI
              </span>
            </div>

            <div className="mt-3 space-y-2.5 text-xs">
              <div className="rounded-lg border border-slate-200 bg-white p-2.5 dark:border-slate-800 dark:bg-slate-900">
                <div className="font-medium text-slate-900 dark:text-slate-100">
                  OpenResty + ssl_sni.lua + waf.lua
                </div>
                <div className="mt-1 space-y-1 font-mono text-[11px] text-slate-600 dark:text-slate-300 tabular-nums">
                  <div>VIP 1: {config.wafVip1}:{config.natPort1}</div>
                  <div>VIP 2: {config.wafVip2}:{config.natPort2}</div>
                </div>
                <div className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
                  Serve os ~20 certs por SNI em memória
                </div>
              </div>

              <div className="rounded-lg border border-slate-200 bg-white p-2.5 dark:border-slate-800 dark:bg-slate-900">
                <div className="font-medium text-slate-900 dark:text-slate-100">
                  Motor IA + Redis (Loopback)
                </div>
                <div className="mt-1 font-mono text-[11px] text-slate-600 dark:text-slate-300">
                  127.0.0.1:8000 (X-WAF-Secret)
                </div>
                <div className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
                  Bane na pfSense API ({config.pfsenseApiVersion}) & SNMP
                </div>
              </div>

              <div className="rounded-lg border border-emerald-200 bg-emerald-50/70 p-2.5 dark:border-emerald-900/50 dark:bg-emerald-950/30">
                <div className="font-medium text-emerald-900 dark:text-emerald-300">
                  Painel Web (Só Interno)
                </div>
                <div className="mt-0.5 font-mono text-[11px] text-emerald-800 dark:text-emerald-400">
                  {config.wafLxcIp}:3443 · allow {config.adminLanCidr}
                </div>
              </div>
            </div>
          </div>

          {/* Seta 2 */}
          <div className="hidden items-center justify-center lg:flex lg:col-span-1">
            <div className="flex flex-col items-center gap-1 text-slate-400">
              <ArrowRight className="h-5 w-5" />
              <span className="font-mono text-[10px]">TLS</span>
            </div>
          </div>

          {/* Coluna 3: 2 Servidores Windows IIS */}
          <div className="rounded-xl border border-slate-200 bg-slate-50/70 p-4 dark:border-slate-800 dark:bg-slate-950/60 lg:col-span-2">
            <div className="flex items-center gap-2 border-b border-slate-200 pb-3 dark:border-slate-800">
              <Server className="h-4 w-4 text-slate-700 dark:text-slate-300" />
              <span className="text-xs font-semibold uppercase tracking-wide text-slate-800 dark:text-slate-100">
                3. 2x IIS
              </span>
            </div>

            <div className="mt-3 space-y-2.5 text-xs">
              <div className="rounded-lg border border-slate-200 bg-white p-2.5 dark:border-slate-800 dark:bg-slate-900">
                <div className="font-semibold text-slate-900 dark:text-slate-100">
                  IIS Servidor 1
                </div>
                <div className="mt-1 font-mono text-[11px] text-sky-700 dark:text-sky-400 tabular-nums">
                  {config.iis1Protocol}://{config.iisIp}:{config.iis1Port}
                </div>
                <div className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
                  ~10 domínios do VIP 1
                </div>
              </div>

              <div className="rounded-lg border border-slate-200 bg-white p-2.5 dark:border-slate-800 dark:bg-slate-900">
                <div className="font-semibold text-slate-900 dark:text-slate-100">
                  IIS Servidor 2
                </div>
                <div className="mt-1 font-mono text-[11px] text-sky-700 dark:text-sky-400 tabular-nums">
                  {config.iis2Protocol}://{config.iis2Ip}:{config.iis2Port}
                </div>
                <div className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
                  ~10 domínios do VIP 2
                </div>
              </div>

              <div className="rounded-lg border border-slate-200 bg-white px-2.5 py-2 text-[11px] text-slate-600 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-400">
                Win Firewall: aceitar {config.iis1Port} apenas da LXC
              </div>
            </div>
          </div>
        </div>

        {/* Faixa Inferior: Acesso Exclusivo de Gestão Interna */}
        <div className="mt-4 flex flex-col gap-3 rounded-xl border border-slate-200 bg-slate-50 p-4 dark:border-slate-800 dark:bg-slate-950/60 md:flex-row md:items-center md:justify-between">
          <div className="flex items-start gap-2.5">
            <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-emerald-700 dark:text-emerald-400" />
            <div className="text-xs text-slate-700 dark:text-slate-300">
              <strong>Administração Interna / VPN ({config.adminLanCidr}):</strong>{' '}
              <span className="font-mono">https://{config.wafLxcIp}:3443</span> · Desbloqueio rápido CLI:{' '}
              <span className="font-mono">./unban.sh &lt;IP&gt;</span> · Importar certs IIS:{' '}
              <span className="font-mono">./import_iis_certs.sh /pasta/pfx/</span>
            </div>
          </div>
          <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400 whitespace-nowrap">
            Host $http_host + SNI preservados
          </span>
        </div>

        {/* Tabela Resumo de Regras na Firewall pfSense */}
        <div className="mt-5 overflow-x-auto rounded-lg border border-slate-200 dark:border-slate-800">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-200 bg-slate-50 text-[11px] uppercase tracking-wide text-slate-500 dark:border-slate-800 dark:bg-slate-950 dark:text-slate-400">
              <tr>
                <th className="px-4 py-2.5 font-medium">Regra / Fluxo</th>
                <th className="px-4 py-2.5 font-medium">Origem / WAN</th>
                <th className="px-4 py-2.5 font-medium">Destino NAT (pfSense)</th>
                <th className="px-4 py-2.5 font-medium">Proxy OpenResty ➔ IIS</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 font-mono text-xs dark:divide-slate-800">
              {natRules.map((r) => (
                <tr key={r.label}>
                  <td className="px-4 py-2.5 font-sans font-medium text-slate-900 dark:text-slate-100">
                    {r.label}
                  </td>
                  <td className="px-4 py-2.5 text-slate-600 dark:text-slate-300">{r.source}</td>
                  <td className="px-4 py-2.5 text-sky-700 dark:text-sky-400">{r.natTarget}</td>
                  <td className="px-4 py-2.5 text-slate-800 dark:text-slate-200">{r.upstream}</td>
                </tr>
              ))}
              <tr>
                <td className="px-4 py-2.5 font-sans font-medium text-slate-900 dark:text-slate-100">
                  Interface Web Wafbot
                </td>
                <td className="px-4 py-2.5 text-emerald-700 dark:text-emerald-400">
                  {config.adminLanCidr} (LAN / VPN)
                </td>
                <td className="px-4 py-2.5 text-slate-500 dark:text-slate-400">
                  SEM NAT (Interno apenas)
                </td>
                <td className="px-4 py-2.5 text-slate-800 dark:text-slate-200">
                  {config.wafLxcIp}:3443 → 127.0.0.1:3000
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      {/* Checklist Drop-in-Place (Alterar Só o NAT na Firewall) */}
      <div className="rounded-xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900">
        <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-50">
              Procedimento Drop-in-Place · ~20 Domínios na Porta 443 (Só Mudar os 2 NATs)
            </h2>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              Zero alterações de DNS nem nos bindings/sites dos IIS. Em caso de rollback, basta repor os 2 NATs para os IIS.
            </p>
          </div>
          <div className="inline-flex items-center gap-1.5 font-mono text-xs text-slate-600 dark:text-slate-400 whitespace-nowrap">
            <RotateCcw className="h-3.5 w-3.5" />
            Rollback em 10s
          </div>
        </div>

        <div className="mt-5 grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-4">
          <div className="rounded-lg border border-slate-200 bg-slate-50/70 p-4 dark:border-slate-800 dark:bg-slate-950/60">
            <div className="flex items-center gap-2 text-xs font-semibold text-slate-900 dark:text-slate-100">
              <CheckCircle2 className="h-4 w-4 text-sky-600 dark:text-sky-400" />
              1. 2 VIPs na LXC + Certs IIS
            </div>
            <p className="mt-2 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
              Adicionar os IPs <span className="font-mono">{config.wafVip1}</span> e <span className="font-mono">{config.wafVip2}</span> na LXC, correr <span className="font-mono">./setup.sh</span> e importar os <span className="font-mono">.pfx</span> dos ~20 domínios com <span className="font-mono">./import_iis_certs.sh /pasta/pfx/</span>.
            </p>
          </div>

          <div className="rounded-lg border border-slate-200 bg-slate-50/70 p-4 dark:border-slate-800 dark:bg-slate-950/60">
            <div className="flex items-center gap-2 text-xs font-semibold text-slate-900 dark:text-slate-100">
              <CheckCircle2 className="h-4 w-4 text-sky-600 dark:text-sky-400" />
              2. Testar SNI Antes do NAT
            </div>
            <p className="mt-2 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
              Na LXC validar com <span className="font-mono">curl --resolve site1.pt:443:{config.wafVip1} https://site1.pt</span> e para o VIP 2 antes de tocar na firewall.
            </p>
          </div>

          <div className="rounded-lg border border-slate-200 bg-slate-50/70 p-4 dark:border-slate-800 dark:bg-slate-950/60">
            <div className="flex items-center gap-2 text-xs font-semibold text-slate-900 dark:text-slate-100">
              <CheckCircle2 className="h-4 w-4 text-sky-600 dark:text-sky-400" />
              3. Trocar Só os 2 NATs
            </div>
            <p className="mt-2 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
              Na pfSense apontar <strong>NAT 1</strong> (<span className="font-mono">{config.wanIp1}:443</span>) para <span className="font-mono">{config.wafVip1}</span> e <strong>NAT 2</strong> (<span className="font-mono">{config.wanIp2}:443</span>) para <span className="font-mono">{config.wafVip2}</span> (em Shadow Mode).
            </p>
          </div>

          <div className="rounded-lg border border-slate-200 bg-slate-50/70 p-4 dark:border-slate-800 dark:bg-slate-950/60">
            <div className="flex items-center gap-2 text-xs font-semibold text-slate-900 dark:text-slate-100">
              <CheckCircle2 className="h-4 w-4 text-emerald-600 dark:text-emerald-400" />
              4. Ativar & Fechar IIS
            </div>
            <p className="mt-2 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
              Confirmado o tráfego dos 20 sites, passar a <strong>Bloqueio Ativo</strong> e restringir a porta 443 dos 2 IIS apenas aos IPs da LXC Wafbot.
            </p>
          </div>
        </div>
      </div>
    </div>
  );
}
