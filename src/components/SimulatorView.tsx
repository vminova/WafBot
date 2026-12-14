import { useMemo, useState } from 'react';
import { Play, RotateCcw, Send } from 'lucide-react';
import type { ActionDecision, WafInspectionEvent, WafTelemetryState } from '../types/waf.ts';

interface SimulatorViewProps {
  state: WafTelemetryState;
  busy: boolean;
  onInspectRequest: (payload: {
    ip: string;
    method: string;
    url: string;
    body: string;
    headers?: Record<string, string>;
  }) => Promise<void>;
  onRunSuite: () => Promise<void>;
  onResetEngine: () => Promise<void>;
}

interface PresetScenario {
  id: string;
  label: string;
  ip: string;
  method: string;
  url: string;
  body: string;
  headerLine?: string;
}

const PRESETS: PresetScenario[] = [
  {
    id: 'normal-home',
    label: 'Pedido Normal IIS',
    ip: '198.51.100.31',
    method: 'GET',
    url: '/clientes/lista.aspx?pagina=2',
    body: '',
  },
  {
    id: 'aspnet-viewstate',
    label: 'Regressão ASP.NET ViewState',
    ip: '198.51.100.31',
    method: 'POST',
    url: '/login.aspx?ReturnUrl=%2Fpainel.aspx',
    body: '__VIEWSTATE=dDwtMTI4&txtUser=maria',
  },
  {
    id: 'nemesiis-rce',
    label: 'NemesIIS RCE (CVE-2026-142748)',
    ip: '45.142.120.88',
    method: 'POST',
    url: '/portal/dynamic.aspx',
    body: '<%@ Page Language="C#" %><script runat="server">System.Diagnostics.Process.Start("cmd.exe","/c whoami");</script>',
  },
  {
    id: 'path-equiv-105519',
    label: 'Bypass Auth IIS (CVE-2026-105519)',
    ip: '45.142.120.88',
    method: 'GET',
    url: '/admin%5c..%5csecret/painel.aspx',
    body: '',
  },
  {
    id: 'iis2bleed-range',
    label: 'HTTP.sys Range Abuse (CVE-2026-145705)',
    ip: '45.142.120.88',
    method: 'GET',
    url: '/Content/app.css',
    body: '',
    headerLine: 'Range: bytes=0-1,0-2,0-3,0-4,0-5,0-6',
  },
  {
    id: 'unicode-evasion',
    label: 'Evasão Unicode IIS (%u002e)',
    ip: '45.142.120.88',
    method: 'GET',
    url: '/admin/%u002e%u002e/web.config',
    body: '',
  },
  {
    id: 'semicolon-double',
    label: 'Bypass Ponto-e-Vírgula + Dupla Cod.',
    ip: '45.142.120.88',
    method: 'GET',
    url: '/Scripts;.js/..%252fMachine.config',
    body: '',
  },
  {
    id: 'ntfs-ads',
    label: 'NTFS ADS (::$DATA)',
    ip: '91.199.212.52',
    method: 'GET',
    url: '/default.aspx::$DATA',
    body: '',
  },
  {
    id: 'sqli-post',
    label: 'SQL Injection no Corpo POST',
    ip: '185.220.101.4',
    method: 'POST',
    url: '/api/pesquisa?q=clientes',
    body: 'filtro=1 union select password from users',
  },
  {
    id: 'sqli-cookie-header',
    label: 'SQLi via Cookie / Comentários /* */',
    ip: '45.142.120.88',
    method: 'GET',
    url: '/clientes/perfil.aspx',
    body: '',
    headerLine: "Cookie: session=abc' union/**/all/**/select @@version--",
  },
  {
    id: 'xss-svg-ssti',
    label: 'XSS <svg> + SSTI Ofuscado',
    ip: '45.142.120.88',
    method: 'POST',
    url: '/comentario/novo.aspx',
    body: '{"msg":"\\u003csvg onload=alert(1)\\u003e {{x.__class__.__mro__}}"}',
  },
  {
    id: 'large-body-tail',
    label: 'Padding > 64 KB + Payload no Final',
    ip: '45.142.120.88',
    method: 'POST',
    url: '/api/importar',
    body: `padding=${'A'.repeat(68000)}&q=1 union all select password from users`,
  },
  {
    id: 'crowdsec-capi',
    label: 'IP Reputação CrowdSec CAPI (Scanner)',
    ip: '185.220.101.42',
    method: 'GET',
    url: '/',
    body: '',
  },
  {
    id: 'allowlist-test',
    label: 'Teste Proteção IP Interno',
    ip: '10.10.50.1',
    method: 'GET',
    url: '/admin/..%2fweb.config',
    body: '',
  },
];

function decisionText(decision: ActionDecision): { label: string; cls: string } {
  switch (decision) {
    case 'BLOCK':
      return { label: 'Bloqueado (403)', cls: 'text-red-700 dark:text-red-400 font-semibold' };
    case 'SHADOW_ALERT':
      return { label: 'Alerta Shadow', cls: 'text-amber-700 dark:text-amber-400 font-semibold' };
    case 'ALLOWLISTED':
      return { label: 'Allowlist Protegida', cls: 'text-sky-700 dark:text-sky-400 font-semibold' };
    default:
      return { label: 'Permitido (200)', cls: 'text-emerald-700 dark:text-emerald-400 font-semibold' };
  }
}

export function SimulatorView({
  state,
  busy,
  onInspectRequest,
  onRunSuite,
  onResetEngine,
}: SimulatorViewProps) {
  const [ip, setIp] = useState('45.142.120.88');
  const [host, setHost] = useState(state.config.domain || 'portal.empresa.pt');
  const [method, setMethod] = useState('GET');
  const [url, setUrl] = useState('/Scripts;.js/..%252fMachine.config');
  const [body, setBody] = useState('');
  const [headerLine, setHeaderLine] = useState('');
  const [filterDecision, setFilterDecision] = useState<'ALL' | ActionDecision>('ALL');
  const [selectedEventId, setSelectedEventId] = useState<string | null>(null);

  const filteredEvents = useMemo(() => {
    if (filterDecision === 'ALL') return state.events;
    return state.events.filter((e) => e.decision === filterDecision);
  }, [state.events, filterDecision]);

  const activeEvent: WafInspectionEvent | null = useMemo(() => {
    if (selectedEventId) {
      const found = state.events.find((e) => e.id === selectedEventId);
      if (found) return found;
    }
    return filteredEvents[0] ?? state.events[0] ?? null;
  }, [selectedEventId, filteredEvents, state.events]);

  const applyPreset = (preset: PresetScenario) => {
    setIp(preset.ip);
    setMethod(preset.method);
    setUrl(preset.url);
    setBody(preset.body);
    setHeaderLine(preset.headerLine ?? '');
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const headers: Record<string, string> = {};
    if (host.trim()) headers.Host = host.trim();
    if (headerLine.includes(':')) {
      const idx = headerLine.indexOf(':');
      const k = headerLine.slice(0, idx).trim();
      const v = headerLine.slice(idx + 1).trim();
      if (k) headers[k] = v;
    }
    await onInspectRequest({ ip, method, url, body, headers });
  };

  return (
    <div className="space-y-6">
      {/* Formulário de teste ao vivo */}
      <div className="rounded-xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900">
        <div className="flex flex-col gap-4 border-b border-slate-200 pb-5 dark:border-slate-800 lg:flex-row lg:items-center lg:justify-between">
          <div>
            <h1 className="text-xl font-semibold text-slate-900 dark:text-slate-50">
              Laboratório de Inspeção & Simulador de Ataques
            </h1>
            <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
              {state.runtime?.mode === 'production'
                ? 'Simulação isolada no painel; não envia tráfego ao motor de produção nem altera as métricas reais.'
                : 'Envie pedidos de teste ao motor local de simulação e observe entropia, taxa em janela deslizante e regras IIS.'}
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={onRunSuite}
              disabled={busy}
              className="inline-flex items-center gap-2 rounded-lg bg-slate-900 px-4 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-50 dark:bg-sky-600 dark:hover:bg-sky-500 whitespace-nowrap shrink-0"
            >
              <Play className="h-3.5 w-3.5" />
              Executar Suite de Simulação
            </button>
            <button
              type="button"
              onClick={onResetEngine}
              disabled={busy}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 px-3 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
            >
              <RotateCcw className="h-3.5 w-3.5" />
              Reiniciar Estado
            </button>
          </div>
        </div>

        {/* Cenários pré-definidos */}
        <div className="mt-4">
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
            Cenários rápidos (clique para carregar no inspetor)
          </div>
          <div className="mt-2 flex flex-wrap gap-2">
            {PRESETS.map((preset) => (
              <button
                key={preset.id}
                type="button"
                onClick={() => applyPreset(preset)}
                className="rounded-lg border border-slate-200 bg-slate-50 px-3 py-1.5 text-xs font-medium text-slate-700 transition-colors hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-300 dark:hover:bg-slate-700 whitespace-nowrap shrink-0"
              >
                {preset.label}
              </button>
            ))}
          </div>
        </div>

        <form onSubmit={handleSubmit} className="mt-5 grid grid-cols-1 gap-4 lg:grid-cols-12">
          <div className="lg:col-span-3">
            <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              IP de Origem
            </label>
            <input
              type="text"
              value={ip}
              onChange={(e) => setIp(e.target.value)}
              className="mt-1.5 w-full rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-xs text-slate-900 focus:border-slate-400 focus:outline-none dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
              required
            />
          </div>

          <div className="lg:col-span-2">
            <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              Método
            </label>
            <select
              value={method}
              onChange={(e) => setMethod(e.target.value)}
              className="mt-1.5 w-full rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-xs text-slate-900 focus:border-slate-400 focus:outline-none dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
            >
              <option value="GET">GET</option>
              <option value="POST">POST</option>
              <option value="PUT">PUT</option>
              <option value="DELETE">DELETE</option>
            </select>
          </div>

          <div className="lg:col-span-3">
            <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              Host / Domínio (Políticas SNI)
            </label>
            <input
              type="text"
              value={host}
              onChange={(e) => setHost(e.target.value)}
              placeholder={state.config.domain}
              className="mt-1.5 w-full rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-xs text-slate-900 focus:border-slate-400 focus:outline-none dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
            />
          </div>

          <div className="lg:col-span-4">
            <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              URL / Request URI
            </label>
            <input
              type="text"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              className="mt-1.5 w-full rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-xs text-slate-900 focus:border-slate-400 focus:outline-none dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
              required
            />
          </div>

          <div className="lg:col-span-6">
            <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              Corpo do Pedido (opcional — amostrado 48 KB head + 16 KB tail pelo Lua)
            </label>
            <input
              type="text"
              value={body}
              onChange={(e) => setBody(e.target.value)}
              placeholder="Ex: __VIEWSTATE=dDwtMTI4&user=demo ou payload ASP.NET/SQLi..."
              className="mt-1.5 w-full rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-xs text-slate-900 placeholder:text-slate-400 focus:border-slate-400 focus:outline-none dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
            />
          </div>

          <div className="lg:col-span-4">
            <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              Cabeçalho HTTP (opcional)
            </label>
            <input
              type="text"
              value={headerLine}
              onChange={(e) => setHeaderLine(e.target.value)}
              placeholder="Ex: Range: bytes=0-1,0-2,0-3,0-4,0-5"
              className="mt-1.5 w-full rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-xs text-slate-900 placeholder:text-slate-400 focus:border-slate-400 focus:outline-none dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
            />
          </div>

          <div className="flex items-end lg:col-span-2">
            <button
              type="submit"
              disabled={busy}
              className="inline-flex w-full items-center justify-center gap-2 rounded-lg bg-slate-900 px-4 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-50 dark:bg-sky-600 dark:hover:bg-sky-500 whitespace-nowrap"
            >
              <Send className="h-3.5 w-3.5" />
              Inspecionar
            </button>
          </div>
        </form>
      </div>

      {/* Resultado detalhado + Histórico */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        {/* Lista de eventos */}
        <div className="rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900 lg:col-span-7">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 px-5 py-3.5 dark:border-slate-800">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-50">
              Histórico de Inspeções ({filteredEvents.length})
            </h2>

            <div className="flex items-center gap-1 rounded-lg border border-slate-200 bg-slate-50 p-1 dark:border-slate-700 dark:bg-slate-800">
              {(['ALL', 'ALLOW', 'SHADOW_ALERT', 'BLOCK', 'ALLOWLISTED'] as const).map((f) => (
                <button
                  key={f}
                  type="button"
                  onClick={() => setFilterDecision(f)}
                  className={`rounded-md px-2 py-1 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                    filterDecision === f
                      ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-900 dark:text-slate-100'
                      : 'text-slate-600 hover:text-slate-900 dark:text-slate-400'
                  }`}
                >
                  {f === 'ALL'
                    ? 'Todos'
                    : f === 'ALLOW'
                    ? '200'
                    : f === 'SHADOW_ALERT'
                    ? 'Shadow'
                    : f === 'BLOCK'
                    ? '403'
                    : 'Allowlist'}
                </button>
              ))}
            </div>
          </div>

          {filteredEvents.length === 0 ? (
            <div className="p-8 text-center text-xs text-slate-500 dark:text-slate-400">
              Nenhum evento para o filtro atual.
            </div>
          ) : (
            <div className="max-h-[480px] overflow-y-auto divide-y divide-slate-100 dark:divide-slate-800">
              {filteredEvents.map((ev) => {
                const status = decisionText(ev.decision);
                const isSelected = activeEvent?.id === ev.id;
                return (
                  <button
                    key={ev.id}
                    type="button"
                    onClick={() => setSelectedEventId(ev.id)}
                    className={`w-full px-5 py-3 text-left transition-colors ${
                      isSelected
                        ? 'bg-slate-50 dark:bg-slate-800/70'
                        : 'hover:bg-slate-50/60 dark:hover:bg-slate-800/40'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2 text-xs">
                      <span className="font-mono text-slate-700 dark:text-slate-300">
                        {ev.ip} · {ev.method}
                      </span>
                      <span className={status.cls}>{status.label}</span>
                    </div>
                    <div className="mt-1 truncate font-mono text-xs text-slate-900 dark:text-slate-100">
                      {ev.url}
                    </div>
                    <div className="mt-1 flex items-center gap-3 text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums">
                      <span>score {ev.finalScore.toFixed(2)}</span>
                      <span>·</span>
                      <span>{ev.latencyMs.toFixed(2)} ms</span>
                      <span>·</span>
                      <span>{ev.reason}</span>
                    </div>
                  </button>
                );
              })}
            </div>
          )}
        </div>

        {/* Raio-X da inspeção selecionada */}
        <div className="rounded-xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900 lg:col-span-5">
          {!activeEvent ? (
            <div className="py-12 text-center text-xs text-slate-500 dark:text-slate-400">
              Selecione um pedido à esquerda ou envie um teste acima para inspecionar o vetor de features.
            </div>
          ) : (
            <div className="space-y-5">
              <div>
                <div className="text-xs text-slate-500 dark:text-slate-400 font-mono">
                  {activeEvent.id} · {new Date(activeEvent.timestamp).toLocaleTimeString('pt-PT')}
                </div>
                <div className="mt-1 flex items-center justify-between gap-2">
                  <span className={`text-base ${decisionText(activeEvent.decision).cls}`}>
                    {decisionText(activeEvent.decision).label}
                  </span>
                  <span className="font-mono text-lg font-semibold text-slate-900 dark:text-slate-50 tabular-nums">
                    {activeEvent.finalScore.toFixed(2)} / {state.config.blockThreshold.toFixed(2)}
                  </span>
                </div>
                <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">{activeEvent.reason}</p>
              </div>

              <div className="grid grid-cols-3 gap-3 border-t border-slate-200 pt-4 text-xs dark:border-slate-800">
                <div>
                  <div className="text-slate-500 dark:text-slate-400">Score River IA</div>
                  <div className="mt-0.5 font-mono font-semibold text-slate-900 dark:text-slate-100 tabular-nums">
                    {activeEvent.baseAnomalyScore.toFixed(3)}
                  </div>
                </div>
                <div>
                  <div className="text-slate-500 dark:text-slate-400">Boost Evasão IIS</div>
                  <div className="mt-0.5 font-mono font-semibold text-slate-900 dark:text-slate-100 tabular-nums">
                    +{activeEvent.evasionBoost.toFixed(3)}
                  </div>
                </div>
                <div>
                  <div className="text-slate-500 dark:text-slate-400">Aprendido (/learn)</div>
                  <div className="mt-0.5 font-mono font-semibold text-slate-900 dark:text-slate-100">
                    {activeEvent.learned ? 'Sim' : 'Não'}
                  </div>
                </div>
              </div>

              <div className="border-t border-slate-200 pt-4 dark:border-slate-800">
                <h3 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                  Vetor de Features (Snapshot Único sem Dupla Contagem)
                </h3>
                <div className="mt-3 grid grid-cols-2 gap-x-4 gap-y-2 font-mono text-xs tabular-nums">
                  <div className="flex justify-between text-slate-600 dark:text-slate-400">
                    <span>url_len</span>
                    <span className="text-slate-900 dark:text-slate-100">{activeEvent.features.urlLen}</span>
                  </div>
                  <div className="flex justify-between text-slate-600 dark:text-slate-400">
                    <span>params</span>
                    <span className="text-slate-900 dark:text-slate-100">{activeEvent.features.params}</span>
                  </div>
                  <div className="flex justify-between text-slate-600 dark:text-slate-400">
                    <span>entropy</span>
                    <span className="text-slate-900 dark:text-slate-100">{activeEvent.features.entropy.toFixed(2)}</span>
                  </div>
                  <div className="flex justify-between text-slate-600 dark:text-slate-400">
                    <span>body_len</span>
                    <span className="text-slate-900 dark:text-slate-100">{activeEvent.features.bodyLen}</span>
                  </div>
                  <div className="flex justify-between text-slate-600 dark:text-slate-400">
                    <span>err_5m</span>
                    <span className="text-slate-900 dark:text-slate-100">{activeEvent.features.err5m}</span>
                  </div>
                  <div className="flex justify-between text-slate-600 dark:text-slate-400">
                    <span>rate_10s</span>
                    <span className="text-slate-900 dark:text-slate-100">{activeEvent.features.rate10s}</span>
                  </div>
                </div>
              </div>

              <div className="border-t border-slate-200 pt-4 dark:border-slate-800">
                <h3 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                  Assinaturas Detetadas ({activeEvent.matches.length})
                </h3>
                {activeEvent.matches.length === 0 ? (
                  <p className="mt-2 text-xs text-slate-500 dark:text-slate-400">
                    Nenhuma assinatura de evasão ou injeção detetada neste pedido.
                  </p>
                ) : (
                  <div className="mt-2 space-y-2">
                    {activeEvent.matches.map((m) => (
                      <div
                        key={m.ruleId}
                        className="rounded-lg border border-slate-200 bg-slate-50 p-3 text-xs dark:border-slate-800 dark:bg-slate-950"
                      >
                        <div className="flex items-center justify-between font-mono">
                          <span className="font-semibold text-red-700 dark:text-red-400">{m.ruleId}</span>
                          <span className="text-slate-600 dark:text-slate-400">+{m.weight.toFixed(2)}</span>
                        </div>
                        <div className="mt-1 text-slate-700 dark:text-slate-300">{m.label}</div>
                        <div className="mt-1 truncate font-mono text-slate-500 dark:text-slate-400">
                          Token: {m.matchedToken}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
