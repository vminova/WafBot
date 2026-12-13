import { useState } from 'react';
import { Plus, ShieldCheck, Trash2, Unlock } from 'lucide-react';
import type { WafConfig, WafTelemetryState } from '../types/waf.ts';

interface AccessControlViewProps {
  state: WafTelemetryState;
  busy: boolean;
  onUpdateConfig: (partial: Partial<WafConfig>) => Promise<void>;
  onUnbanIp: (ip: string, allowlist?: boolean) => Promise<void>;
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

  const handleManualUnban = async (e: React.FormEvent) => {
    e.preventDefault();
    const cleaned = manualUnbanIp.trim();
    if (!cleaned) return;
    try {
      await onUnbanIp(cleaned, alsoAllowlist);
      setFeedback(
        alsoAllowlist
          ? `IP ${cleaned} desbloqueado e adicionado à Allowlist permanente.`
          : `IP ${cleaned} removido da blocklist e contadores limpos.`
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
              pfSense e protege sub-redes internas ou VPNs contra bloqueios acidentais.
            </p>
          </div>
          <span className="font-mono text-xs text-slate-500 dark:text-slate-400 whitespace-nowrap">
            CLI LXC: ./unban.sh &lt;IP&gt;
          </span>
        </div>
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
              <span>Adicionar também à Allowlist após desbloquear</span>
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
                  <div>
                    <div className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                      {ban.ip}
                    </div>
                    <div className="mt-0.5 font-mono text-slate-500 dark:text-slate-400 tabular-nums">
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
            IPs nestas gamas recebem score 0.00 imediato e nunca são enviados para a API do pfSense.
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
    </div>
  );
}
