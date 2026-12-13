import { useCallback, useEffect, useRef, useState } from 'react';
import { apiFetch } from '../lib/apiClient.ts';
import {
  Check,
  CheckCircle2,
  Copy,
  KeyRound,
  RefreshCw,
  ShieldAlert,
  Trash2,
  Upload,
} from 'lucide-react';

interface InstalledCertInfo {
  sniKey: string;
  domain: string;
  subject: string;
  issuer: string;
  validTo: string | null;
  daysRemaining: number | null;
  hasPrivateKey: boolean;
  fingerprint: string | null;
}

interface CertInventoryResponse {
  certsDir: string;
  isProductionDir: boolean;
  openrestyInstalled: boolean;
  certificates: InstalledCertInfo[];
}

interface UploadSummary {
  importedFiles: number;
  importedDomains: string[];
  errors: Array<{ filename: string; error: string }>;
  openrestyReloaded: boolean;
  openrestyMessage?: string;
}

function arrayBufferToBase64(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer);
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return btoa(binary);
}

export function CertificatesView() {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [inventory, setInventory] = useState<CertInventoryResponse | null>(null);
  const [selectedFiles, setSelectedFiles] = useState<File[]>([]);
  const [pfxPassword, setPfxPassword] = useState('');
  const [uploading, setUploading] = useState(false);
  const [loading, setLoading] = useState(true);
  const [dragActive, setDragActive] = useState(false);
  const [result, setResult] = useState<UploadSummary | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [copiedPs, setCopiedPs] = useState(false);
  const duplicateFingerprints = new Set(
    (inventory?.certificates ?? [])
      .map((certificate) => certificate.fingerprint)
      .filter((fingerprint): fingerprint is string => Boolean(fingerprint))
      .filter((fingerprint, _index, fingerprints) => fingerprints.indexOf(fingerprint) !== fingerprints.lastIndexOf(fingerprint))
  );
  const expiringCertificates = (inventory?.certificates ?? []).filter(
    (certificate) => certificate.daysRemaining !== null && certificate.daysRemaining <= 30
  );

  const psExportSnippet = `mkdir C:\\pfx_export
$pw = ConvertTo-SecureString "SenhaTemp123!" -Force -AsPlainText
Get-ChildItem Cert:\\LocalMachine\\My | Where-Object { $_.HasPrivateKey } | ForEach-Object {
  $name = ($_.FriendlyName -replace '[^a-zA-Z0-9.-]', '_')
  if (-not $name) { $name = $_.Thumbprint }
  Export-PfxCertificate -Cert $_ -FilePath "C:\\pfx_export\\$name.pfx" -Password $pw
}`;

  const fetchInventory = useCallback(async () => {
    try {
      const res = await apiFetch('/api/certs');
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = (await res.json()) as CertInventoryResponse;
      setInventory(data);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Falha ao carregar certificados.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void fetchInventory();
  }, [fetchInventory]);

  const handleFilesSelected = (incoming: FileList | null) => {
    if (!incoming) return;
    const valid = Array.from(incoming).filter((f) => /\.pfx$/i.test(f.name));
    if (valid.length === 0) {
      setError('Seleciona um ou mais ficheiros .pfx exportados do Windows IIS.');
      return;
    }
    setError(null);
    setSelectedFiles((prev) => {
      const map = new Map(prev.map((f) => [f.name, f]));
      for (const f of valid) map.set(f.name, f);
      return Array.from(map.values());
    });
  };

  const handleUpload = async (e: React.FormEvent) => {
    e.preventDefault();
    if (selectedFiles.length === 0) return;
    setUploading(true);
    setError(null);
    setResult(null);

    try {
      const filesPayload = await Promise.all(
        selectedFiles.map(async (file) => ({
          filename: file.name,
          contentBase64: arrayBufferToBase64(await file.arrayBuffer()),
        }))
      );

      const res = await apiFetch('/api/certs/upload', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          files: filesPayload,
          password: pfxPassword,
        }),
      });
      const data = (await res.json()) as UploadSummary & {
        inventory?: CertInventoryResponse;
        error?: string;
      };
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      if (data.inventory) setInventory(data.inventory);
      setResult({
        importedFiles: data.importedFiles,
        importedDomains: data.importedDomains,
        errors: data.errors,
        openrestyReloaded: data.openrestyReloaded,
        openrestyMessage: data.openrestyMessage,
      });
      if (data.errors.length === 0) {
        setSelectedFiles([]);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Erro ao importar ficheiros .pfx.');
    } finally {
      setUploading(false);
    }
  };

  const handleDeleteDomain = async (sniKey: string) => {
    try {
      const res = await apiFetch('/api/certs/delete', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ sniKey }),
      });
      const data = (await res.json()) as { inventory?: CertInventoryResponse; error?: string };
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      if (data.inventory) setInventory(data.inventory);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Erro ao remover domínio.');
    }
  };

  const handleCopyPowerShell = async () => {
    try {
      await navigator.clipboard.writeText(psExportSnippet);
      setCopiedPs(true);
      setTimeout(() => setCopiedPs(false), 1500);
    } catch {
      // Ignore clipboard failure
    }
  };

  return (
    <div className="space-y-6">
      {/* Cabeçalho */}
      <div className="rounded-xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h1 className="text-lg font-semibold text-slate-900 dark:text-slate-50">
              Certificados SSL Multi-Domínio (.pfx do Windows IIS)
            </h1>
            <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">
              Carrega aqui os ficheiros <span className="font-mono">.pfx</span> exportados do IIS 1 e IIS 2. O WafBot extrai automaticamente todos os domínios SAN/wildcards, grava o mapa SNI e recarrega o OpenResty sem reiniciar.
            </p>
          </div>
          {inventory && (
            <div className="text-right font-mono text-[11px] text-slate-500 dark:text-slate-400 shrink-0">
              <div>{inventory.certsDir}</div>
              <div className="mt-0.5 text-slate-700 dark:text-slate-300">
                {inventory.isProductionDir ? 'LXC Produção (OpenResty SNI)' : 'Sandbox Local'}
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Upload + Export PowerShell lado a lado */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        {/* Formulário Upload .pfx */}
        <form
          onSubmit={handleUpload}
          className="rounded-xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900 lg:col-span-7"
        >
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-50">
            Upload em Lote de Certificados (.pfx)
          </h2>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            Suporta seleção múltipla (ex.: os ~20 domínios de ambos os IIS de uma só vez) e encriptação Windows Server legada.
          </p>

          <div
            onDragOver={(e) => {
              e.preventDefault();
              setDragActive(true);
            }}
            onDragLeave={() => setDragActive(false)}
            onDrop={(e) => {
              e.preventDefault();
              setDragActive(false);
              handleFilesSelected(e.dataTransfer.files);
            }}
            onClick={() => fileInputRef.current?.click()}
            className={`mt-4 flex cursor-pointer flex-col items-center justify-center rounded-xl border-2 border-dashed px-6 py-8 text-center transition-colors ${
              dragActive
                ? 'border-sky-500 bg-sky-50/70 dark:bg-sky-950/30'
                : 'border-slate-300 bg-slate-50/60 hover:border-slate-400 dark:border-slate-700 dark:bg-slate-950/50 dark:hover:border-slate-600'
            }`}
          >
            <Upload className="h-6 w-6 text-slate-500 dark:text-slate-400" />
            <p className="mt-2 text-xs font-medium text-slate-800 dark:text-slate-200">
              Arrasta os ficheiros <span className="font-mono">.pfx</span> para aqui ou clica para escolher
            </p>
            <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
              Podes selecionar vários ficheiros em simultâneo
            </p>
            <input
              ref={fileInputRef}
              type="file"
              accept=".pfx,.PFX"
              multiple
              onChange={(e) => handleFilesSelected(e.target.files)}
              className="hidden"
            />
          </div>

          {selectedFiles.length > 0 && (
            <div className="mt-4 rounded-lg border border-slate-200 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-950/60">
              <div className="flex items-center justify-between text-xs font-medium text-slate-700 dark:text-slate-300">
                <span>{selectedFiles.length} ficheiro(s) selecionado(s)</span>
                <button
                  type="button"
                  onClick={() => setSelectedFiles([])}
                  className="text-[11px] text-slate-500 hover:text-slate-800 dark:hover:text-slate-200"
                >
                  Limpar
                </button>
              </div>
              <div className="mt-2 flex flex-wrap gap-1.5 font-mono text-[11px] text-slate-600 dark:text-slate-400">
                {selectedFiles.map((f) => (
                  <span
                    key={f.name}
                    className="rounded border border-slate-200 bg-white px-2 py-0.5 dark:border-slate-700 dark:bg-slate-900"
                  >
                    {f.name}
                  </span>
                ))}
              </div>
            </div>
          )}

          <div className="mt-4 flex flex-col gap-3 sm:flex-row sm:items-end">
            <div className="flex-1">
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Password dos .pfx (se definida na exportação)
              </label>
              <input
                type="password"
                value={pfxPassword}
                onChange={(e) => setPfxPassword(e.target.value)}
                placeholder="Ex: SenhaTemp123! (ou vazio se sem password)"
                className="mt-1.5 w-full rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-xs text-slate-900 placeholder:text-slate-400 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
              />
            </div>

            <button
              type="submit"
              disabled={uploading || selectedFiles.length === 0}
              className="inline-flex items-center justify-center gap-2 rounded-lg bg-slate-900 px-4 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-50 dark:bg-sky-600 dark:hover:bg-sky-500 whitespace-nowrap"
            >
              <KeyRound className="h-3.5 w-3.5" />
              {uploading ? 'A importar...' : 'Importar & Ativar SNI'}
            </button>
          </div>

          {error && (
            <div className="mt-4 rounded-lg border border-red-200 bg-red-50 px-3.5 py-2.5 text-xs text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-300">
              {error}
            </div>
          )}

          {result && (
            <div className="mt-4 space-y-2 rounded-lg border border-slate-200 bg-slate-50 p-3.5 text-xs dark:border-slate-800 dark:bg-slate-950/60">
              {result.importedDomains.length > 0 && (
                <div className="flex items-start gap-2 text-emerald-700 dark:text-emerald-400">
                  <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" />
                  <div>
                    <div className="font-medium">
                      {result.importedFiles} ficheiro(s) importado(s) — {result.importedDomains.length} domínio(s) SNI ativos:
                    </div>
                    <div className="mt-1 font-mono text-[11px] text-slate-700 dark:text-slate-300">
                      {result.importedDomains.join(', ')}
                    </div>
                    {result.openrestyMessage && (
                      <div className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
                        {result.openrestyMessage}
                      </div>
                    )}
                  </div>
                </div>
              )}

              {result.errors.map((errItem) => (
                <div
                  key={errItem.filename}
                  className="flex items-start gap-2 text-red-700 dark:text-red-400"
                >
                  <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" />
                  <span>
                    <span className="font-mono font-semibold">{errItem.filename}:</span>{' '}
                    {errItem.error}
                  </span>
                </div>
              ))}
            </div>
          )}
        </form>

        {/* Snippet PowerShell para extrair do Windows IIS */}
        <div className="rounded-xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900 lg:col-span-5">
          <div className="flex items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-50">
              Como Extrair do Windows (IIS 1 e IIS 2)
            </h2>
            <button
              type="button"
              onClick={handleCopyPowerShell}
              className="inline-flex items-center gap-1 rounded-md border border-slate-200 px-2.5 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
            >
              {copiedPs ? (
                <>
                  <Check className="h-3 w-3 text-emerald-600" />
                  Copiado
                </>
              ) : (
                <>
                  <Copy className="h-3 w-3" />
                  Copiar
                </>
              )}
            </button>
          </div>
          <p className="mt-1 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
            Corre este bloco no <strong>PowerShell (Administrador)</strong> no IIS 1 e no IIS 2 para exportar todos os certificados para <span className="font-mono">C:\pfx_export\</span> e depois carrega-os ao lado.
          </p>
          <pre className="mt-3 overflow-x-auto rounded-lg bg-slate-950 p-3.5 font-mono text-[11px] leading-relaxed text-slate-100">
            <code>{psExportSnippet}</code>
          </pre>
        </div>
      </div>

      {/* Lista de Certificados SNI Ativos */}
      <div className="rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
        <div className="flex items-center justify-between border-b border-slate-200 px-6 py-4 dark:border-slate-800">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-50">
              Domínios &amp; Certificados SNI Carregados ({inventory?.certificates.length ?? 0})
            </h2>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              Servidos em memória pelo <span className="font-mono">nginx/ssl_sni.lua</span> nos dois VIPs na porta 443.
            </p>
          </div>
          <button
            type="button"
            onClick={() => void fetchInventory()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Atualizar
          </button>
        </div>

        {expiringCertificates.length > 0 && (
          <div className="mx-6 mt-4 rounded-lg border border-amber-200 bg-amber-50 p-3 text-xs text-amber-900 dark:border-amber-900/60 dark:bg-amber-950/30 dark:text-amber-200">
            {expiringCertificates.length} certificado(s) expiram ou já expiraram nos próximos 30 dias.
            {' '}Verifica os prazos de 30, 15 e 7 dias na tabela.
          </div>
        )}
        {duplicateFingerprints.size > 0 && (
          <div className="mx-6 mt-3 rounded-lg border border-sky-200 bg-sky-50 p-3 text-xs text-sky-900 dark:border-sky-900/60 dark:bg-sky-950/30 dark:text-sky-200">
            Foram detetados certificados com o mesmo fingerprint SHA-256 em vários domínios.
          </div>
        )}

        {loading ? (
          <div className="p-8 text-center text-xs text-slate-500">A ler certificados...</div>
        ) : !inventory || inventory.certificates.length === 0 ? (
          <div className="p-10 text-center text-xs text-slate-500 dark:text-slate-400">
            Ainda não há certificados importados em <span className="font-mono">{inventory?.certsDir}</span>. Carrega os <span className="font-mono">.pfx</span> acima antes de alterar os NATs na pfSense.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-200 bg-slate-50 text-[11px] uppercase tracking-wider text-slate-500 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-400">
                <tr>
                  <th className="px-6 py-3 font-medium">Domínio SNI</th>
                  <th className="px-6 py-3 font-medium">Emissor</th>
                  <th className="px-6 py-3 font-medium">Validade</th>
                  <th className="px-6 py-3 font-medium">Chave Privada</th>
                  <th className="px-6 py-3 text-right font-medium">Ação</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                {inventory.certificates.map((cert) => (
                  <tr key={cert.sniKey} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40">
                    <td className="px-6 py-3 font-mono font-medium text-slate-900 dark:text-slate-100">
                      <div>{cert.domain}</div>
                      {cert.fingerprint && duplicateFingerprints.has(cert.fingerprint) && (
                        <span className="mt-1 inline-flex rounded bg-sky-100 px-1.5 py-0.5 text-[10px] font-sans text-sky-800 dark:bg-sky-950 dark:text-sky-300">
                          Duplicado
                        </span>
                      )}
                    </td>
                    <td className="px-6 py-3 text-slate-600 dark:text-slate-400 max-w-xs truncate">
                      {cert.issuer}
                    </td>
                    <td className="px-6 py-3 font-mono tabular-nums text-slate-700 dark:text-slate-300">
                      {cert.validTo ? (
                        <span
                          className={
                            cert.daysRemaining !== null && cert.daysRemaining <= 7
                              ? 'text-red-700 dark:text-red-400 font-semibold'
                              : cert.daysRemaining !== null && cert.daysRemaining <= 15
                                ? 'text-orange-700 dark:text-orange-400 font-semibold'
                                : cert.daysRemaining !== null && cert.daysRemaining <= 30
                                  ? 'text-amber-700 dark:text-amber-400 font-semibold'
                                  : ''
                          }
                        >
                          {cert.validTo.slice(0, 10)} ({cert.daysRemaining}d)
                        </span>
                      ) : (
                        '—'
                      )}
                    </td>
                    <td className="px-6 py-3">
                      {cert.hasPrivateKey ? (
                        <span className="font-medium text-emerald-700 dark:text-emerald-400">
                          Presente
                        </span>
                      ) : (
                        <span className="font-medium text-red-600 dark:text-red-400">
                          Em falta
                        </span>
                      )}
                    </td>
                    <td className="px-6 py-3 text-right">
                      <button
                        type="button"
                        onClick={() => void handleDeleteDomain(cert.sniKey)}
                        className="inline-flex items-center gap-1 rounded-md border border-slate-200 px-2.5 py-1 text-[11px] font-medium text-slate-600 hover:border-red-300 hover:text-red-700 dark:border-slate-700 dark:text-slate-400 dark:hover:border-red-800 dark:hover:text-red-400"
                      >
                        <Trash2 className="h-3 w-3" />
                        Remover
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
