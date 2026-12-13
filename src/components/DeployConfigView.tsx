import { useMemo, useState } from 'react';
import { Check, Copy, Download, Package } from 'lucide-react';
import { generatePackInstallerScript, generateWafbotBundle } from '../lib/bundleGenerator.ts';
import type { WafConfig, WafTelemetryState } from '../types/waf.ts';

interface DeployConfigViewProps {
  state: WafTelemetryState;
  onUpdateConfig: (partial: Partial<WafConfig>) => Promise<void>;
}

export function DeployConfigView({ state, onUpdateConfig }: DeployConfigViewProps) {
  const { config } = state;
  const [selectedFileIndex, setSelectedFileIndex] = useState(0);
  const [copiedPath, setCopiedPath] = useState<string | null>(null);

  const bundleFiles = useMemo(
    () => generateWafbotBundle(config, state.dynamicRules),
    [config, state.dynamicRules]
  );
  const activeFile = bundleFiles[selectedFileIndex] ?? bundleFiles[0];

  const handleCopyFile = async (content: string, path: string) => {
    try {
      await navigator.clipboard.writeText(content);
      setCopiedPath(path);
      setTimeout(() => setCopiedPath(null), 1500);
    } catch {
      // Ignore clipboard failures
    }
  };

  const handleDownloadFile = (filename: string, content: string) => {
    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = filename.split('/').pop() ?? filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      {/* Configurador de parâmetros de produção */}
      <div className="rounded-xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900">
        <h1 className="text-base font-semibold text-slate-900 dark:text-slate-50">
          Parâmetros de Hardening & Integração (.env / OpenResty / pfSense)
        </h1>
        <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
          Todas as alterações atualizam em direto o motor em execução e o pacote de produção abaixo.
        </p>

        <div className="mt-5 grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <div>
            <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              Domínio Público
            </label>
            <input
              type="text"
              value={config.domain}
              onChange={(e) => onUpdateConfig({ domain: e.target.value })}
              className="mt-1.5 w-full rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
            />
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              Email Alertas / ACME
            </label>
            <input
              type="email"
              value={config.email}
              onChange={(e) => onUpdateConfig({ email: e.target.value })}
              className="mt-1.5 w-full rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
            />
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              Threshold de Bloqueio
            </label>
            <input
              type="number"
              step="0.02"
              min="0.4"
              max="0.98"
              value={config.blockThreshold}
              onChange={(e) => onUpdateConfig({ blockThreshold: Number(e.target.value) || 0.78 })}
              className="mt-1.5 w-full rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-xs text-slate-900 tabular-nums dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
            />
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              Amostras Mín. Warm-up
            </label>
            <input
              type="number"
              min="0"
              max="5000"
              value={config.minWarmupSamples}
              onChange={(e) => onUpdateConfig({ minWarmupSamples: Number(e.target.value) || 0 })}
              className="mt-1.5 w-full rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-xs text-slate-900 tabular-nums dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
            />
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              URL da API pfSense
            </label>
            <input
              type="text"
              value={config.pfsenseUrl}
              onChange={(e) => onUpdateConfig({ pfsenseUrl: e.target.value })}
              className="mt-1.5 w-full rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
            />
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              Versão API pfSense
            </label>
            <select
              value={config.pfsenseApiVersion}
              onChange={(e) =>
                onUpdateConfig({ pfsenseApiVersion: e.target.value as 'v1' | 'v2' })
              }
              className="mt-1.5 w-full rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
            >
              <option value="v2">RESTAPI v2 (X-API-Key)</option>
              <option value="v1">API v1 Legada (Client ID/Token)</option>
            </select>
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              TTL do Banimento (segundos)
            </label>
            <input
              type="number"
              min="60"
              step="60"
              value={config.banTtlSeconds}
              onChange={(e) => onUpdateConfig({ banTtlSeconds: Number(e.target.value) || 600 })}
              className="mt-1.5 w-full rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-xs text-slate-900 tabular-nums dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
            />
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              Rate Limit Nginx (req/s)
            </label>
            <input
              type="number"
              min="5"
              max="500"
              value={config.nginxRateLimitRps}
              onChange={(e) => onUpdateConfig({ nginxRateLimitRps: Number(e.target.value) || 30 })}
              className="mt-1.5 w-full rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-xs text-slate-900 tabular-nums dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
            />
          </div>
        </div>
      </div>

      {/* Gerador de Código Wafbot v2 */}
      <div className="rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
        <div className="flex flex-col gap-4 border-b border-slate-200 px-6 py-4 dark:border-slate-800 lg:flex-row lg:items-center lg:justify-between">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-50">
              Pacote de Produção WafBot by vminova (Pronto para Proxmox LXC &amp; Git)
            </h2>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              {activeFile.summary}
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => handleCopyFile(activeFile.content, activeFile.path)}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800 whitespace-nowrap"
            >
              {copiedPath === activeFile.path ? (
                <>
                  <Check className="h-3.5 w-3.5 text-emerald-600" />
                  Copiado
                </>
              ) : (
                <>
                  <Copy className="h-3.5 w-3.5" />
                  Copiar Ficheiro
                </>
              )}
            </button>
            <button
              type="button"
              onClick={() => handleDownloadFile(activeFile.path, activeFile.content)}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800 whitespace-nowrap"
            >
              <Download className="h-3.5 w-3.5" />
              Descarregar Ficheiro
            </button>
            <button
              type="button"
              onClick={() =>
                handleDownloadFile('wafbot-pack.sh', generatePackInstallerScript(bundleFiles))
              }
              className="inline-flex items-center gap-1.5 rounded-lg bg-slate-900 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-slate-800 dark:bg-sky-600 dark:hover:bg-sky-500 whitespace-nowrap"
            >
              <Package className="h-3.5 w-3.5" />
              Descarregar Pacote Único (.sh)
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-12">
          <div className="border-b border-slate-200 divide-y divide-slate-100 dark:border-slate-800 dark:divide-slate-800 lg:col-span-3 lg:border-b-0 lg:border-r">
            {bundleFiles.map((file, idx) => (
              <button
                key={file.path}
                type="button"
                onClick={() => setSelectedFileIndex(idx)}
                className={`w-full px-5 py-3 text-left font-mono text-xs transition-colors ${
                  idx === selectedFileIndex
                    ? 'bg-slate-50 font-semibold text-slate-900 dark:bg-slate-800 dark:text-slate-50'
                    : 'text-slate-600 hover:bg-slate-50/70 dark:text-slate-400 dark:hover:bg-slate-800/40'
                }`}
              >
                {file.path}
              </button>
            ))}
          </div>

          <div className="lg:col-span-9">
            <pre className="max-h-[540px] overflow-auto bg-slate-950 p-5 font-mono text-xs leading-relaxed text-slate-100">
              <code>{activeFile.content}</code>
            </pre>
          </div>
        </div>
      </div>
    </div>
  );
}
