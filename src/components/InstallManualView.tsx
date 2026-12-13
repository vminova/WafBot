import { useState } from 'react';
import { ArrowRight, Check, Copy, RotateCcw, Terminal } from 'lucide-react';
import type { WafConfig } from '../types/waf.ts';

interface InstallManualViewProps {
  config: WafConfig;
  onNavigate: (tab: 'topology' | 'deploy' | 'access') => void;
}

function CopyBlock({
  id,
  label,
  code,
  copiedId,
  onCopy,
}: {
  id: string;
  label: string;
  code: string;
  copiedId: string | null;
  onCopy: (id: string, text: string) => void;
}) {
  return (
    <div className="mt-3 overflow-hidden rounded-lg border border-slate-200 dark:border-slate-800">
      <div className="flex items-center justify-between border-b border-slate-200 bg-slate-50 px-3.5 py-2 dark:border-slate-800 dark:bg-slate-950">
        <span className="font-mono text-[11px] font-medium text-slate-600 dark:text-slate-400">
          {label}
        </span>
        <button
          type="button"
          onClick={() => onCopy(id, code)}
          className="inline-flex items-center gap-1 text-[11px] font-medium text-slate-700 hover:text-slate-900 dark:text-slate-300 dark:hover:text-white"
        >
          {copiedId === id ? (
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
      <pre className="overflow-x-auto bg-slate-950 p-3.5 font-mono text-xs leading-relaxed text-slate-100">
        <code>{code}</code>
      </pre>
    </div>
  );
}

export function InstallManualView({ config, onNavigate }: InstallManualViewProps) {
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const handleCopy = async (id: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      setTimeout(() => setCopiedId(null), 1500);
    } catch {
      // Ignore clipboard failures
    }
  };

  const netplanYaml = `network:
  version: 2
  ethernets:
    eth0:
      addresses:
        - ${config.wafLxcIp}/24
        - ${config.wafVip1}/24
        - ${config.wafVip2}/24
      routes:
        - to: default
          via: 10.0.100.254
      nameservers:
        addresses: [10.0.100.254, 1.1.1.1]`;

  const gitPushCmd = `mkdir -p ai-waf-iis && cd ai-waf-iis
bash ~/Downloads/wafbot-pack.sh   # descarregado em "Pacote Deploy v2" -> "Pacote Único (.sh)"
git init -b main
git add .
git commit -m "Wafbot v2: configuracao inicial (2 IIS :443)"
git remote add origin https://SEU-GIT/ai-waf-iis.git
git push -u origin main`;

  const lxcGitInstallCmd = `apt-get update && apt-get install -y git
git clone https://SEU-GIT/ai-waf-iis.git /opt/ai-waf-iis
cd /opt/ai-waf-iis
chmod +x setup.sh import_iis_certs.sh unban.sh
./setup.sh            # instala OpenResty, Redis, Python e gera .env inicial
nano .env             # preencher PFSENSE_TOKEN e confirmar PFSENSE_VERIFY_TLS=false
./setup.sh            # aplica configuracao completa e inicia ai-waf + openresty`;

  const gitCronCmd = `(crontab -l 2>/dev/null; echo '*/2 * * * * cd /opt/ai-waf-iis && git fetch origin main && [ "$(git rev-parse HEAD)" != "$(git rev-parse @{u})" ] && ./setup.sh >> /var/log/ai-waf-deploy.log 2>&1') | crontab -`;

  const psExportCmd = `mkdir C:\\pfx_export
$pw = ConvertTo-SecureString "SenhaTemp123!" -Force -AsPlainText
Get-ChildItem Cert:\\LocalMachine\\My | Where-Object { $_.HasPrivateKey } | ForEach-Object {
  $name = ($_.FriendlyName -replace '[^a-zA-Z0-9.-]', '_')
  if (-not $name) { $name = $_.Thumbprint }
  Export-PfxCertificate -Cert $_ -FilePath "C:\\pfx_export\\$name.pfx" -Password $pw
}`;

  const importCertsCmd = `cd /opt/ai-waf-iis
./import_iis_certs.sh /tmp/pfx/
rm -rf /tmp/pfx`;

  const preNatTestCmd = `curl -Ik --resolve dominio-iis1.pt:${config.natPort1}:${config.wafVip1} https://dominio-iis1.pt:${config.natPort1}/
curl -Ik --resolve dominio-iis2.pt:${config.natPort2}:${config.wafVip2} https://dominio-iis2.pt:${config.natPort2}/`;

  const activateCmd = `# 1. Acompanhar logs em Shadow Mode até atingir ${config.minWarmupSamples} amostras normais
journalctl -u ai-waf -f

# 2. Passar para Bloqueio Ativo
sed -i 's/^SHADOW_MODE=true/SHADOW_MODE=false/' /opt/ai-waf-iis/.env
systemctl restart ai-waf`;

  const winFwCmd = `# Executar no IIS 1 (${config.iisIp}) e IIS 2 (${config.iis2Ip}) após validar o tráfego
New-NetFirewallRule -DisplayName "Permitir HTTPS apenas Wafbot LXC" \`
  -Direction Inbound -Protocol TCP -LocalPort ${config.iis1Port} \`
  -RemoteAddress ${config.wafLxcIp} -Action Allow`;

  const dailyCmd = `# Listar IPs bloqueados
./unban.sh --list

# Desbloquear um IP imediatamente (e opcionalmente colocar em Allowlist)
./unban.sh 85.240.10.5
./unban.sh 85.240.10.5 --allow`;

  return (
    <div className="space-y-6">
      {/* Cabeçalho e Resumo da Rede Real */}
      <div className="rounded-xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900">
        <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
          <div>
            <h1 className="text-lg font-semibold text-slate-900 dark:text-slate-50">
              Manual de Instalação · Drop-in-Place (2 IIS :443)
            </h1>
            <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">
              Guia prático adaptado aos teus IPs reais na rede <span className="font-mono">10.0.100.0/24</span>:
              pfSense <span className="font-mono">10.0.100.254</span>, IIS 1{' '}
              <span className="font-mono">{config.iisIp}</span> e IIS 2{' '}
              <span className="font-mono">{config.iis2Ip}</span>.
            </p>
          </div>
          <div className="flex flex-wrap gap-2 shrink-0">
            <button
              type="button"
              onClick={() => onNavigate('topology')}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800 whitespace-nowrap"
            >
              Ajustar IPs / VIPs
            </button>
            <button
              type="button"
              onClick={() => onNavigate('deploy')}
              className="inline-flex items-center gap-1.5 rounded-lg bg-slate-900 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-slate-800 dark:bg-sky-600 dark:hover:bg-sky-500 whitespace-nowrap"
            >
              Descarregar Ficheiros
              <ArrowRight className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>
      </div>

      {/* Passos 1 a 7 */}
      <div className="space-y-4">
        <div className="rounded-xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-50">
            Passo 1 · Criar Container LXC no Proxmox com os 3 IPs
          </h2>
          <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">
            Cria um container <strong>Ubuntu 24.04 LTS</strong> (2 vCPU, 2 GB RAM, 16 GB disco) na mesma bridge/VLAN dos IIS (<span className="font-mono">10.0.100.0/24</span>) com 1 IP de gestão (<span className="font-mono">{config.wafLxcIp}</span>) e 2 VIPs (<span className="font-mono">{config.wafVip1}</span> e <span className="font-mono">{config.wafVip2}</span>). Depois aplica <span className="font-mono">netplan apply</span>.
          </p>
          <CopyBlock
            id="netplan"
            label="/etc/netplan/50-cloud-init.yaml"
            code={netplanYaml}
            copiedId={copiedId}
            onCopy={handleCopy}
          />
        </div>

        <div className="rounded-xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-50">
            Passo 2 · Publicar no Git &amp; Instalar na LXC via Git
          </h2>
          <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">
            Descarrega o <strong>Pacote Único (.sh)</strong> em <em>Pacote Deploy v2</em> (já inclui <span className="font-mono">.gitignore</span> para proteger o <span className="font-mono">.env</span> e <span className="font-mono">venv/</span>), envia para o teu repositório Git e clona na LXC. O próprio <span className="font-mono">./setup.sh</span> executa <span className="font-mono">git pull --ff-only origin main</span> nas atualizações.
          </p>
          <CopyBlock
            id="git-push"
            label="A) No teu PC / Workstation — Extrair & Enviar para o Git"
            code={gitPushCmd}
            copiedId={copiedId}
            onCopy={handleCopy}
          />
          <CopyBlock
            id="setup"
            label="B) Na LXC Proxmox — Clonar do Git & Instalar Tudo"
            code={lxcGitInstallCmd}
            copiedId={copiedId}
            onCopy={handleCopy}
          />
          <CopyBlock
            id="git-cron"
            label="C) Opcional na LXC — Auto-Deploy Contínuo via Git (a cada 2 min)"
            code={gitCronCmd}
            copiedId={copiedId}
            onCopy={handleCopy}
          />
        </div>

        <div className="rounded-xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-50">
            Passo 3 · Exportar Certificados (.pfx) dos 2 IIS e Importar para SNI
          </h2>
          <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">
            Executa no PowerShell de cada Windows IIS para exportar os certificados dos ~20 domínios, copia os <span className="font-mono">.pfx</span> para <span className="font-mono">/tmp/pfx/</span> na LXC e regista tudo no OpenResty.
          </p>
          <CopyBlock
            id="ps-export"
            label="PowerShell (IIS 1 e IIS 2 como Administrador)"
            code={psExportCmd}
            copiedId={copiedId}
            onCopy={handleCopy}
          />
          <CopyBlock
            id="import-pfx"
            label="Bash (LXC Wafbot)"
            code={importCertsCmd}
            copiedId={copiedId}
            onCopy={handleCopy}
          />
        </div>

        <div className="rounded-xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-50">
            Passo 4 · Pré-Validar na LXC Antes de Tocar na Firewall
          </h2>
          <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">
            Substitui pelos teus domínios reais e confirma que cada VIP responde com o certificado SSL certo e HTTP 200/302 do IIS correspondente.
          </p>
          <CopyBlock
            id="prenat"
            label="Bash (Teste local pré-NAT)"
            code={preNatTestCmd}
            copiedId={copiedId}
            onCopy={handleCopy}
          />
        </div>

        <div className="rounded-xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-50">
            Passo 5 · Configurar pfSense ({config.pfsenseUrl.replace(/^https?:\/\//, '')}) & Alterar os 2 NATs
          </h2>
          <ul className="mt-2.5 list-disc space-y-1.5 pl-5 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
            <li>
              <strong>Firewall ➔ Aliases:</strong> Criar Alias <span className="font-mono">{config.pfsenseAlias}</span> (tipo <em>Host(s)</em>).
            </li>
            <li>
              <strong>Firewall ➔ Rules ➔ WAN (Topo):</strong> Criar regra <strong>Block</strong> com Source <span className="font-mono">{config.pfsenseAlias}</span>.
            </li>
            <li>
              <strong>System ➔ REST API ➔ Keys:</strong> Criar chave API ({config.pfsenseApiVersion}) e colocar em <span className="font-mono">PFSENSE_TOKEN</span> no <span className="font-mono">.env</span>.
            </li>
            <li>
              <strong>Firewall ➔ NAT ➔ Port Forward (Drop-in):</strong>
              <ul className="mt-1 list-disc pl-5 font-mono text-[11px] text-slate-800 dark:text-slate-200">
                <li>NAT 1 ({config.wanIp1}:{config.natPort1}): mudar destino de {config.iisIp} para {config.wafVip1}</li>
                <li>NAT 2 ({config.wanIp2}:{config.natPort2}): mudar destino de {config.iis2Ip} para {config.wafVip2}</li>
              </ul>
            </li>
            <li>
              <strong>Segurança UI:</strong> Nunca criar NAT para <span className="font-mono">:3000</span>, <span className="font-mono">:3443</span> ou <span className="font-mono">:8000</span>.
            </li>
          </ul>
        </div>

        <div className="rounded-xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-50">
            Passo 6 · Ativar Bloqueio Real & Fechar Acesso Direto nos 2 IIS
          </h2>
          <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">
            Depois de confirmar que os ~20 sites funcionam em Shadow Mode e o modelo aqueceu, ativa o bloqueio e fecha a porta {config.iis1Port} nos 2 IIS para aceitar apenas tráfego vindo da LXC Wafbot.
          </p>
          <CopyBlock
            id="activate"
            label="Bash (LXC Wafbot)"
            code={activateCmd}
            copiedId={copiedId}
            onCopy={handleCopy}
          />
          <CopyBlock
            id="winfw"
            label="PowerShell (Opcional após validação — Windows Firewall IIS 1 e 2)"
            code={winFwCmd}
            copiedId={copiedId}
            onCopy={handleCopy}
          />
        </div>

        <div className="rounded-xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900">
          <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
            <div className="flex items-center gap-2">
              <Terminal className="h-4 w-4 text-slate-600 dark:text-slate-300" />
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-50">
                Passo 7 · Operação Diária & Rollback Imediato (10 segundos)
              </h2>
            </div>
            <span className="inline-flex items-center gap-1.5 font-mono text-xs text-slate-500 dark:text-slate-400">
              <RotateCcw className="h-3.5 w-3.5" />
              Rollback = repor {config.iisIp} / {config.iis2Ip} nos 2 NATs
            </span>
          </div>
          <CopyBlock
            id="daily"
            label="Bash (Desbloqueio Rápido na LXC)"
            code={dailyCmd}
            copiedId={copiedId}
            onCopy={handleCopy}
          />
        </div>
      </div>
    </div>
  );
}
