import { timingSafeEqual } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { parse } from 'dotenv';
import type { DynamicPatchRule, WafConfig, WafInspectionEvent } from '../types/waf.ts';

export interface ProductionEngineState {
  status: 'ok';
  observed_at: string;
  shadow_mode: boolean;
  samples_seen: number;
  model_ready: boolean;
  config: Partial<WafConfig>;
  stats: {
    totalRequests: number;
    allowedRequests: number;
    shadowAlerts: number;
    blockedRequests: number;
    samplesLearned: number;
    activeBans: number;
    snmpTrapsSent: number;
    avgLatencyMs: number;
    modelReady: boolean;
    activeDynamicRules: number;
    crowdsecDecisions?: number;
  };
  bans: Array<{
    ip: string;
    remaining_seconds: number;
    reason?: string;
    source?: 'wafbot' | 'crowdsec';
    score?: number;
  }>;
  events: WafInspectionEvent[];
  dynamic_rules: DynamicPatchRule[];
  system: {
    cpuLoad1m: number | null;
    cpuCores: number;
    memoryUsedPercent: number;
    diskUsedPercent: number;
    observedAt: string;
  };
}

export interface ProductionIntegrations {
  engine: string;
  redis: string;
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
  dynamicRules: {
    configured: boolean;
    lastSuccessAt: string | null;
    error: string | null;
  };
}

export interface ProductionMetrics {
  source: 'python-redis';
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
  servers: Record<'iis1' | 'iis2', { requests: number; allowed: number; shadow: number; blocked: number }>;
}

const engineUrl = (process.env.WAFBOT_ENGINE_URL || 'http://127.0.0.1:8000').replace(/\/$/, '');
const wafDirectory = process.env.WAFBOT_WAF_DIR || '/opt/wafbot';

function getInternalSecret(): string {
  const configured = process.env.WAFBOT_ENGINE_SECRET || process.env.INTERNAL_SECRET;
  if (configured) return configured;
  try {
    const environment = parse(fs.readFileSync(path.join(wafDirectory, '.env')));
    return environment.INTERNAL_SECRET || '';
  } catch {
    return '';
  }
}

export function isInternalEngineSecret(candidate: string): boolean {
  const secret = getInternalSecret();
  if (!secret) return false;
  const expected = Buffer.from(secret);
  const supplied = Buffer.from(candidate);
  return expected.length === supplied.length && timingSafeEqual(expected, supplied);
}

export function isProductionEngineRequired(): boolean {
  return process.env.WAFBOT_ENGINE_MODE === 'production' ||
    (process.env.WAFBOT_ENGINE_MODE !== 'simulation' && process.env.NODE_ENV === 'production');
}

export async function engineRequest<T>(endpoint: string, init: RequestInit = {}): Promise<T> {
  const secret = getInternalSecret();
  if (!secret) throw new Error('Segredo de integração do motor não configurado.');

  const response = await fetch(`${engineUrl}${endpoint}`, {
    ...init,
    signal: AbortSignal.timeout(4000),
    headers: {
      'Content-Type': 'application/json',
      'X-WAF-Secret': secret,
      ...init.headers,
    },
  });
  const payload = await response.json().catch(() => ({})) as { detail?: string; error?: string };
  if (!response.ok) {
    throw new Error(payload.detail || payload.error || `Motor de produção respondeu HTTP ${response.status}.`);
  }
  return payload as T;
}

export async function fetchProductionState(): Promise<ProductionEngineState> {
  return engineRequest<ProductionEngineState>('/admin/state');
}

export async function fetchProductionIntegrations(): Promise<ProductionIntegrations> {
  return engineRequest<ProductionIntegrations>('/admin/integrations');
}

export async function fetchProductionMetrics(days: number): Promise<ProductionMetrics> {
  return engineRequest<ProductionMetrics>(`/admin/metrics?days=${encodeURIComponent(days)}`);
}

export async function applyProductionConfig(config: Partial<WafConfig>): Promise<void> {
  const payload = await engineRequest<{ applied: boolean }>('/admin/config', {
    method: 'POST',
    body: JSON.stringify({
      shadowMode: config.shadowMode,
      blockThreshold: config.blockThreshold,
      minWarmupSamples: config.minWarmupSamples,
      banTtlSeconds: config.banTtlSeconds,
      protectPrivateIps: config.protectPrivateIps,
      allowlistCidrs: config.allowlistCidrs,
      snmpEnabled: config.snmpEnabled,
      snmpHost: config.snmpHost,
      snmpPort: config.snmpPort,
      crowdsecEnabled: config.crowdsecEnabled,
      crowdsecSyncSeconds: config.crowdsecSyncSeconds,
      crowdsecBlockOnCapi: config.crowdsecBlockOnCapi,
      maxPfsenseAliasIps: config.maxPfsenseAliasIps,
      failOpenOnTimeout: config.failOpenOnTimeout,
      domainPolicies: config.domainPolicies,
    }),
  });
  if (!payload.applied) throw new Error('O motor não confirmou a aplicação da configuração.');
}

export async function applyProductionRules(rules: DynamicPatchRule[]): Promise<void> {
  const payload = await engineRequest<{ applied: boolean }>('/admin/rules', {
    method: 'POST',
    body: JSON.stringify({ rules }),
  });
  if (!payload.applied) throw new Error('O motor não confirmou as regras CVE.');
}

export async function unbanProductionIp(ip: string, allowlist: boolean): Promise<{
  unbanned: string;
  removed: boolean;
  allowlisted: boolean;
  firewall_synced: boolean;
  crowdsec_synced?: boolean;
}> {
  return engineRequest('/unban', {
    method: 'POST',
    body: JSON.stringify({ ip, allowlist }),
  });
}
