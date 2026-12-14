import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  FlaskConical,
  KeyRound,
  Lock,
  LogOut,
  Menu,
  Moon,
  Network,
  Play,
  Radar,
  Shield,
  Sun,
  Unlock,
  X,
} from 'lucide-react';
import { AccessControlView } from './components/AccessControlView.tsx';
import { CertificatesView } from './components/CertificatesView.tsx';
import { CveRadarView, type CveMonitorSnapshot } from './components/CveRadarView.tsx';
import { NetworkTopologyCard } from './components/NetworkTopologyCard.tsx';
import { OverviewView } from './components/OverviewView.tsx';
import { SimulatorView } from './components/SimulatorView.tsx';
import { LoginView } from './components/LoginView.tsx';
import { apiFetch, clearCsrfToken, setCsrfToken } from './lib/apiClient.ts';
import type { AiConfigSnapshot, AiSelection } from './types/ai.ts';
import type { DynamicPatchRule, WafConfig, WafTelemetryState } from './types/waf.ts';

type NavTab =
  | 'overview'
  | 'access'
  | 'cve'
  | 'simulator'
  | 'topology'
  | 'certs';

interface NavGroup {
  section: string;
  items: Array<{ id: NavTab; label: string; icon: typeof Activity }>;
}

const NAV_GROUPS: NavGroup[] = [
  {
    section: 'Operação',
    items: [
      { id: 'overview', label: 'Visão Geral', icon: Activity },
      { id: 'access', label: 'Desbloqueios & Allowlist', icon: Unlock },
    ],
  },
  {
    section: 'Proteção & Testes',
    items: [
      { id: 'cve', label: 'Radar CVE & Auto-Patch', icon: Radar },
      { id: 'simulator', label: 'Laboratório de Ataques', icon: FlaskConical },
    ],
  },
  {
    section: 'Infraestrutura',
    items: [
      { id: 'topology', label: 'Topologia NAT & Drop-in', icon: Network },
      { id: 'certs', label: 'Certificados SSL (.pfx)', icon: KeyRound },
    ],
  },
];

const TOPOLOGY_FIELDS: Array<keyof WafConfig> = [
  'wanIp1', 'wanIp2', 'wafVip1', 'wafVip2', 'iisIp', 'iis2Ip', 'iis1Port', 'iis2Port',
  'iis1Protocol', 'iis2Protocol', 'natPort1', 'natPort2', 'wafLxcIp', 'adminLanCidr',
  'engineTimeoutMs', 'internalProxyVerifyTls', 'internalCaPath',
];

function pickTopologyConfig(config: Partial<WafConfig>): Partial<WafConfig> {
  return Object.fromEntries(TOPOLOGY_FIELDS.filter((field) => config[field] !== undefined).map((field) => [field, config[field]])) as Partial<WafConfig>;
}

export default function App() {
  const [activeTab, setActiveTab] = useState<NavTab>('overview');
  const [state, setState] = useState<WafTelemetryState | null>(null);
  const [simulationState, setSimulationState] = useState<WafTelemetryState | null>(null);
  const [cveState, setCveState] = useState<CveMonitorSnapshot | null>(null);
  const [aiConfig, setAiConfig] = useState<AiConfigSnapshot | null>(null);
  const [analyzingCveId, setAnalyzingCveId] = useState<string | null>(null);
  const [authenticated, setAuthenticated] = useState(false);
  const [authReady, setAuthReady] = useState(false);
  const [authConfigured, setAuthConfigured] = useState(true);
  const [authUsername, setAuthUsername] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [darkMode, setDarkMode] = useState<boolean>(() => {
    if (typeof window !== 'undefined') {
      return localStorage.getItem('wafbot_theme') === 'dark';
    }
    return false;
  });

  useEffect(() => {
    document.documentElement.classList.toggle('dark', darkMode);
    localStorage.setItem('wafbot_theme', darkMode ? 'dark' : 'light');
  }, [darkMode]);

  const fetchState = useCallback(async () => {
    try {
      const [wafRes, cveRes, aiRes, simulationRes] = await Promise.all([
        apiFetch('/api/waf/state'),
        apiFetch('/api/cve/state'),
        apiFetch('/api/ai/config'),
        apiFetch('/api/waf/simulation/state'),
      ]);
      if (!wafRes.ok) throw new Error(`HTTP ${wafRes.status}`);
      const data = (await wafRes.json()) as WafTelemetryState;
      setState(data);
      if (cveRes.ok) {
        setCveState((await cveRes.json()) as CveMonitorSnapshot);
      }
      if (simulationRes.ok) {
        setSimulationState((await simulationRes.json()) as WafTelemetryState);
      }
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Falha ao ligar ao motor WafBot by vminova');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    let active = true;
    void fetch('/api/auth/session', { credentials: 'same-origin' })
      .then(async (response) => {
        const data = (await response.json()) as {
          configured?: boolean;
          authenticated?: boolean;
          username?: string;
          csrfToken?: string;
        };
        if (!active) return;
        setAuthConfigured(response.ok && data.configured !== false);
        if (response.ok && data.authenticated && data.csrfToken) {
          setAuthenticated(true);
          setAuthUsername(data.username ?? '');
          setCsrfToken(data.csrfToken);
        }
      })
      .catch(() => {
        if (active) setAuthConfigured(false);
      })
      .finally(() => {
        if (active) setAuthReady(true);
      });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    if (!authenticated) return;
    void fetchState();
    const timer = setInterval(() => {
      void fetchState();
    }, 5000);
    return () => clearInterval(timer);
  }, [fetchState, authenticated]);

  useEffect(() => {
    const handleSessionExpired = () => {
      clearCsrfToken();
      setAuthenticated(false);
      setAuthUsername('');
      setState(null);
      setSimulationState(null);
      setCveState(null);
      setAiConfig(null);
      setError('A sessão expirou. Inicie sessão novamente.');
    };
    window.addEventListener('wafbot:session-expired', handleSessionExpired);
    return () => window.removeEventListener('wafbot:session-expired', handleSessionExpired);
  }, []);

  const runAction = async (url: string, body?: unknown, propagateError = false) => {
    setBusy(true);
    try {
      const res = await apiFetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: body !== undefined ? JSON.stringify(body) : undefined,
      });
      const data = (await res.json().catch(() => ({}))) as { state?: WafTelemetryState; error?: string };
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      if (data.state) {
        if (data.state.runtime?.mode === 'simulation') setSimulationState(data.state);
        else setState(data.state);
      } else {
        await fetchState();
      }
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Erro na operação');
      if (propagateError) throw err;
    } finally {
      setBusy(false);
    }
  };

  const handleLogout = async () => {
    try {
      await apiFetch('/api/auth/logout', { method: 'POST' });
    } catch {
      clearCsrfToken();
    } finally {
      clearCsrfToken();
      setAuthenticated(false);
      setAuthUsername('');
      setState(null);
      setSimulationState(null);
      setCveState(null);
      setAiConfig(null);
      setError(null);
    }
  };

  const handleInspectRequest = async (payload: {
    ip: string;
    method: string;
    url: string;
    body: string;
    headers?: Record<string, string>;
  }) => {
    await runAction('/api/waf/analyze', payload);
  };

  const handleRunSuite = async () => {
    await runAction('/api/waf/simulate-suite', { attackerIp: '45.142.120.88' });
  };

  const handleRunWarmup = async () => {
    await runAction('/api/waf/warmup-burst');
  };

  const handleReset = async () => {
    await runAction('/api/waf/reset');
  };

  const handleUpdateConfig = async (partial: Partial<WafConfig>) => {
    await runAction('/api/waf/config', partial);
  };

  const handleSaveTopologyDraft = async (draft: Partial<WafConfig>) => {
    setBusy(true);
    try {
      const response = await apiFetch('/api/waf/topology/draft', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(pickTopologyConfig(draft)),
      });
      const data = await response.json() as { error?: string };
      if (!response.ok) throw new Error(data.error || `HTTP ${response.status}`);
    } finally {
      setBusy(false);
    }
  };

  const handleApplyTopologyDraft = async (): Promise<WafConfig> => {
    setBusy(true);
    try {
      const response = await apiFetch('/api/waf/topology/apply', { method: 'POST' });
      const data = await response.json() as { state?: WafTelemetryState; error?: string };
      if (!response.ok || !data.state) throw new Error(data.error || `HTTP ${response.status}`);
      setState(data.state);
      return data.state.config;
    } finally {
      setBusy(false);
    }
  };

  const handleCancelTopologyDraft = async () => {
    setBusy(true);
    try {
      const response = await apiFetch('/api/waf/topology/cancel', { method: 'POST' });
      const data = await response.json() as { error?: string };
      if (!response.ok) throw new Error(data.error || `HTTP ${response.status}`);
    } finally {
      setBusy(false);
    }
  };

  const handleRestoreTopology = async (): Promise<WafConfig> => {
    setBusy(true);
    try {
      const response = await apiFetch('/api/waf/topology/restore', { method: 'POST' });
      const data = await response.json() as { state?: WafTelemetryState; error?: string };
      if (!response.ok || !data.state) throw new Error(data.error || `HTTP ${response.status}`);
      setState(data.state);
      return data.state.config;
    } finally {
      setBusy(false);
    }
  };

  const handleUnbanIp = async (ip: string, allowlist = false) => {
    await runAction('/api/waf/unban', { ip, allowlist }, true);
  };

  const handleSyncCveFeeds = async () => {
    setBusy(true);
    try {
      const res = await apiFetch('/api/cve/sync', { method: 'POST' });
      const data = (await res.json()) as {
        cveState?: CveMonitorSnapshot;
        state?: WafTelemetryState;
        error?: string;
      };
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      if (data.cveState) setCveState(data.cveState);
      if (data.state) setState(data.state);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Erro ao sincronizar feeds CVE');
    } finally {
      setBusy(false);
    }
  };

  const handleUpdateMonitorConfig = async (cfg: {
    autoMonitorEnabled?: boolean;
    autoApplyPatches?: boolean;
  }) => {
    setBusy(true);
    try {
      const res = await apiFetch('/api/cve/config', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(cfg),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      setCveState((await res.json()) as CveMonitorSnapshot);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Erro ao atualizar monitorização CVE');
    } finally {
      setBusy(false);
    }
  };

  const handleUpdateAiConfig = async (selection: AiSelection) => {
    setBusy(true);
    try {
      const res = await apiFetch('/api/ai/config', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(selection),
      });
      const data = (await res.json()) as AiConfigSnapshot & { error?: string };
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      setAiConfig(data);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Erro ao guardar fornecedor/modelo de IA');
    } finally {
      setBusy(false);
    }
  };

  const handleAnalyzeCve = async (cveId: string) => {
    setBusy(true);
    setAnalyzingCveId(cveId);
    try {
      const res = await apiFetch('/api/cve/analyze', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ cveId }),
      });
      const data = (await res.json()) as {
        cveState?: CveMonitorSnapshot;
        state?: WafTelemetryState;
        error?: string;
      };
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      if (data.cveState) setCveState(data.cveState);
      if (data.state) setState(data.state);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Falha na análise CVE');
    } finally {
      setBusy(false);
      setAnalyzingCveId(null);
    }
  };

  const handleApplyDynamicRule = async (rule: DynamicPatchRule) => {
    setBusy(true);
    try {
      const res = await apiFetch('/api/waf/rules/apply', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ rule }),
      });
      const data = (await res.json()) as {
        state?: WafTelemetryState;
        cveState?: CveMonitorSnapshot;
        error?: string;
      };
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      if (data.state) setState(data.state);
      if (data.cveState) setCveState(data.cveState);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Erro ao aplicar virtual patch');
    } finally {
      setBusy(false);
    }
  };

  const handleToggleDynamicRule = async (ruleId: string, enabled: boolean) => {
    setBusy(true);
    try {
      const res = await apiFetch('/api/waf/rules/toggle', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ruleId, enabled }),
      });
      const data = (await res.json()) as {
        state?: WafTelemetryState;
        cveState?: CveMonitorSnapshot;
        error?: string;
      };
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      if (data.state) setState(data.state);
      if (data.cveState) setCveState(data.cveState);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Erro ao alternar regra');
    } finally {
      setBusy(false);
    }
  };

  const activeNavMeta = (() => {
    for (const group of NAV_GROUPS) {
      const found = group.items.find((item) => item.id === activeTab);
      if (found) return { section: group.section, label: found.label };
    }
    return { section: 'Operação', label: 'Visão Geral' };
  })();

  const renderSidebarNav = (onSelect?: () => void) => (
    <nav className="flex-1 space-y-6 overflow-y-auto p-4">
      {NAV_GROUPS.map((group) => (
        <div key={group.section}>
          <div className="px-3 text-[11px] font-semibold uppercase tracking-wider text-slate-400 dark:text-slate-500">
            {group.section}
          </div>
          <div className="mt-2 space-y-1">
            {group.items.map((item) => {
              const Icon = item.icon;
              const active = activeTab === item.id;
              const banBadge =
                item.id === 'access' && state && state.bans.length > 0 ? state.bans.length : null;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => {
                    setActiveTab(item.id);
                    onSelect?.();
                  }}
                  className={`flex w-full items-center justify-between gap-2 rounded-lg px-3 py-2 text-left text-sm font-medium transition-colors whitespace-nowrap ${
                    active
                      ? 'bg-slate-900 text-white dark:bg-sky-600 dark:text-white'
                      : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-slate-800 dark:hover:text-slate-100'
                  }`}
                >
                  <span className="flex items-center gap-2.5 min-w-0">
                    <Icon className="h-4 w-4 shrink-0" />
                    <span className="truncate">{item.label}</span>
                  </span>
                  {banBadge !== null && (
                    <span
                      className={`font-mono text-[11px] tabular-nums ${
                        active ? 'text-white/90' : 'text-red-600 dark:text-red-400'
                      }`}
                    >
                      {banBadge}
                    </span>
                  )}
                </button>
              );
            })}
          </div>
        </div>
      ))}
    </nav>
  );

  if (!authReady) {
    return <div className="min-h-screen bg-slate-50 dark:bg-slate-950" />;
  }

  if (!authenticated) {
    return (
      <LoginView
        configured={authConfigured}
        onAuthenticated={(username) => {
          setAuthUsername(username);
          setAuthenticated(true);
          setError(null);
        }}
      />
    );
  }

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900 dark:bg-slate-950 dark:text-slate-100 lg:flex">
      {/* Sidebar Desktop */}
      <aside className="hidden w-64 shrink-0 flex-col border-r border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900 lg:flex">
        <div className="flex h-16 items-center justify-between border-b border-slate-200 px-6 dark:border-slate-800">
          <div className="flex items-center gap-2.5 min-w-0">
            <Shield className="h-5 w-5 shrink-0 text-slate-900 dark:text-sky-400" />
            <div className="leading-tight min-w-0">
              <div className="font-display text-base font-bold tracking-tight text-slate-900 dark:text-slate-50 whitespace-nowrap">
                WafBot
              </div>
              <div className="text-[10px] font-medium tracking-wide text-slate-500 dark:text-slate-400 whitespace-nowrap">
                by vminova
              </div>
            </div>
          </div>
          <span
            title="Interface apenas para rede interna / VPN"
            className="inline-flex items-center gap-1 text-[11px] font-medium text-emerald-700 dark:text-emerald-400"
          >
            <Lock className="h-3 w-3" />
            Interna
          </span>
        </div>

        {renderSidebarNav()}

        <div className="space-y-3 border-t border-slate-200 p-4 dark:border-slate-800">
          {state && (
            <div className="rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 text-[11px] text-slate-600 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-400">
              <div className="font-medium text-slate-800 dark:text-slate-200">
                WafBot by vminova · :{state.config.natPort1} SNI
              </div>
              <div className="mt-0.5 font-mono truncate">
                {state.config.wafVip1} / {state.config.wafVip2}
              </div>
            </div>
          )}
          <button
            type="button"
            onClick={() => setDarkMode((prev) => !prev)}
            className="flex w-full items-center justify-between rounded-lg border border-slate-200 px-3.5 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
          >
            <span>{darkMode ? 'Modo Claro' : 'Modo Escuro'}</span>
            {darkMode ? <Sun className="h-3.5 w-3.5" /> : <Moon className="h-3.5 w-3.5" />}
          </button>
        </div>
      </aside>

      {/* Drawer Mobile */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-50 flex lg:hidden">
          <div
            className="fixed inset-0 bg-slate-950/50"
            onClick={() => setMobileMenuOpen(false)}
          />
          <div className="relative z-10 flex w-72 flex-col bg-white dark:bg-slate-900">
            <div className="flex h-16 items-center justify-between border-b border-slate-200 px-5 dark:border-slate-800">
              <div className="flex items-center gap-2.5">
                <Shield className="h-5 w-5 shrink-0 text-slate-900 dark:text-sky-400" />
                <div className="leading-tight">
                  <div className="font-display text-base font-bold">WafBot</div>
                  <div className="text-[10px] font-medium text-slate-500 dark:text-slate-400">
                    by vminova
                  </div>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setMobileMenuOpen(false)}
                aria-label="Fechar menu"
                className="p-1.5 text-slate-500"
              >
                <X className="h-5 w-5" />
              </button>
            </div>
            {renderSidebarNav(() => setMobileMenuOpen(false))}
            <div className="border-t border-slate-200 p-4 dark:border-slate-800">
              <button
                type="button"
                onClick={() => setDarkMode((prev) => !prev)}
                className="flex w-full items-center justify-between rounded-lg border border-slate-200 px-3.5 py-2 text-xs font-medium dark:border-slate-700"
              >
                <span>{darkMode ? 'Modo Claro' : 'Modo Escuro'}</span>
                {darkMode ? <Sun className="h-3.5 w-3.5" /> : <Moon className="h-3.5 w-3.5" />}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Área Principal */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex h-16 items-center justify-between gap-4 border-b border-slate-200 bg-white px-4 dark:border-slate-800 dark:bg-slate-900 sm:px-8">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              aria-label="Abrir navegação"
              className="rounded-lg p-2 text-slate-600 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800 lg:hidden"
            >
              <Menu className="h-5 w-5" />
            </button>
            <div className="flex items-center gap-2 text-sm truncate">
              <span className="hidden font-medium text-slate-500 dark:text-slate-400 sm:inline whitespace-nowrap">
                {activeNavMeta.section}
              </span>
              <span className="hidden text-slate-400 sm:inline" aria-hidden="true">
                /
              </span>
              <span className="font-semibold text-slate-900 dark:text-slate-50 truncate">
                {activeNavMeta.label}
              </span>
            </div>
          </div>

          <div className="flex items-center gap-3 shrink-0">
            {state && (
              <button
                type="button"
                onClick={() => handleUpdateConfig({ shadowMode: !state.config.shadowMode })}
                disabled={busy}
                className="hidden rounded-lg border border-slate-200 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800 sm:inline-flex whitespace-nowrap"
              >
                Modo: {state.config.shadowMode ? 'Shadow' : 'Bloqueio Ativo'}
              </button>
            )}
            <button
              type="button"
              onClick={handleRunSuite}
              disabled={busy || loading}
              className="inline-flex items-center gap-2 rounded-lg bg-slate-900 px-4 py-2 text-xs font-medium text-white transition-colors hover:bg-slate-800 disabled:opacity-50 dark:bg-sky-600 dark:hover:bg-sky-500 whitespace-nowrap shrink-0"
            >
              <Play className="h-3.5 w-3.5" />
              Testar Ataques
            </button>
            <button
              type="button"
              onClick={() => void handleLogout()}
              title={`Terminar sessão de ${authUsername}`}
              className="inline-flex items-center gap-2 rounded-lg border border-slate-200 px-3 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
            >
              <LogOut className="h-3.5 w-3.5" />
              Sair
            </button>
          </div>
        </header>

        <main className="mx-auto w-full max-w-7xl flex-1 p-4 sm:p-8">
          {error && (
            <div className="mb-6 rounded-xl border border-red-200 bg-red-50 px-5 py-3 text-xs text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-300">
              Erro de comunicação com o motor WafBot by vminova: {error}
            </div>
          )}

          {loading || !state ? (
            <div className="space-y-6">
              <div className="h-44 animate-pulse rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900" />
              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
                {[0, 1, 2, 3].map((i) => (
                  <div
                    key={i}
                    className="h-28 animate-pulse rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900"
                  />
                ))}
              </div>
            </div>
          ) : (
            <>
              {activeTab === 'overview' && (
                <OverviewView
                  state={state}
                  busy={busy}
                  onRunSuite={handleRunSuite}
                  onRunWarmup={handleRunWarmup}
                  onToggleShadowMode={(shadowMode) => handleUpdateConfig({ shadowMode })}
                  onUnbanIp={handleUnbanIp}
                  onNavigate={setActiveTab}
                />
              )}
              {activeTab === 'access' && (
                <AccessControlView
                  state={state}
                  busy={busy}
                  onUpdateConfig={handleUpdateConfig}
                  onUnbanIp={handleUnbanIp}
                />
              )}
              {activeTab === 'cve' && cveState && (
                <CveRadarView
                  cveState={cveState}
                  aiConfig={aiConfig}
                  wafState={state}
                  busy={busy}
                  analyzingId={analyzingCveId}
                  onSyncFeeds={handleSyncCveFeeds}
                  onUpdateMonitorConfig={handleUpdateMonitorConfig}
                  onUpdateAiConfig={handleUpdateAiConfig}
                  onAnalyzeCve={handleAnalyzeCve}
                  onApplyRule={handleApplyDynamicRule}
                  onToggleRule={handleToggleDynamicRule}
                  onTestAttackPayload={handleInspectRequest}
                />
              )}
              {activeTab === 'simulator' && (
                <SimulatorView
                  state={state}
                  busy={busy}
                  onInspectRequest={handleInspectRequest}
                  onRunSuite={handleRunSuite}
                  onResetEngine={handleReset}
                />
              )}
              {activeTab === 'topology' && (
                <NetworkTopologyCard
                  config={state.config}
                  busy={busy}
                  onSaveDraft={handleSaveTopologyDraft}
                  onApplyDraft={handleApplyTopologyDraft}
                  onCancelDraft={handleCancelTopologyDraft}
                  onRestorePrevious={handleRestoreTopology}
                />
              )}
              {activeTab === 'certs' && <CertificatesView />}
            </>
          )}
        </main>
      </div>
    </div>
  );
}
