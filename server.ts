import 'dotenv/config';
import express from 'express';
import { parse } from 'dotenv';
import path from 'node:path';
import fs from 'node:fs';
import { isIP } from 'node:net';
import { execFileSync } from 'node:child_process';
import { createHmac, randomBytes, scrypt as scryptCallback, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { createServer as createViteServer } from 'vite';
import { DEFAULT_WAF_CONFIG, WafbotEngine, validateRuleAgainstSandbox } from './src/lib/wafEngine.ts';
import { generateWafbotBundle } from './src/lib/bundleGenerator.ts';
import { readRecord, recordHistory, writeRecord, deleteRecord } from './src/lib/persistence.ts';
import {
  applyProductionConfig,
  applyProductionRules,
  fetchProductionState,
  fetchProductionIntegrations,
  fetchProductionMetrics,
  isProductionEngineRequired,
  isInternalEngineSecret,
  unbanProductionIp,
} from './src/lib/productionEngine.ts';
import {
  analyzeCveAndSynthesizePatch,
  fetchLiveCveFeeds,
  lookupSingleCve,
} from './src/lib/cveService.ts';
import {
  deleteCertificate,
  importPfxBatch,
  listCertificates,
  type PfxUploadItem,
} from './src/lib/certManager.ts';
import {
  getAiProvidersWithKeys,
  getDefaultAiSelection,
  isAiSelectionConfigured,
  isValidAiSelection,
} from './src/lib/aiProvider.ts';
import type { AiSelection } from './src/types/ai.ts';
import type {
  CveAdvisoryItem,
  DynamicPatchRule,
  WafConfig,
  WafTelemetryState,
} from './src/types/waf.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const persistedWafConfigRecord = readRecord<Partial<WafConfig> | null>('waf.config', null);
function loadExportedWafConfig(): Partial<WafConfig> {
  try {
    const exportedPath = path.join(process.env.WAFBOT_WAF_DIR || '/opt/wafbot', 'wafbot.config.json');
    const parsedConfig = JSON.parse(fs.readFileSync(exportedPath, 'utf8')) as unknown;
    if (!parsedConfig || typeof parsedConfig !== 'object' || Array.isArray(parsedConfig)) return {};
    return Object.fromEntries(
      Object.entries(parsedConfig as Record<string, unknown>).filter(([key]) =>
        Object.hasOwn(DEFAULT_WAF_CONFIG, key) && key !== 'internalSecretToken' && key !== 'snmpCommunity'
      )
    ) as Partial<WafConfig>;
  } catch {
    return {};
  }
}
const persistedWafConfig = persistedWafConfigRecord ?? loadExportedWafConfig();
const engine = new WafbotEngine({ ...DEFAULT_WAF_CONFIG, ...persistedWafConfig });
const persistedDynamicRulesRecord = readRecord<DynamicPatchRule[] | null>('waf.dynamic_rules', null);
const persistedDynamicRules = persistedDynamicRulesRecord ?? [];
for (const rule of persistedDynamicRules) engine.upsertDynamicRule(rule);

const cveMonitorState: {
  items: CveAdvisoryItem[];
  autoMonitorEnabled: boolean;
  autoApplyPatches: boolean;
  lastSync: string | null;
  sourcesOk: { cisa: boolean; nvd: boolean };
  errors: string[];
} = {
  items: [],
  autoMonitorEnabled: false,
  autoApplyPatches: false,
  lastSync: null,
  sourcesOk: { cisa: false, nvd: false },
  errors: [],
};

const DEMONSTRATION_CVE_IDS = new Set(['CVE-2026-142748', 'CVE-2026-145705', 'CVE-2026-105519']);
const savedCveItems = readRecord<CveAdvisoryItem[]>('cve.items', []);
cveMonitorState.items = savedCveItems.filter((item) => !DEMONSTRATION_CVE_IDS.has(item.id));
const savedCveConfig = readRecord<Pick<typeof cveMonitorState, 'autoMonitorEnabled' | 'autoApplyPatches'> & { schemaVersion?: number }>(
  'cve.config',
  { autoMonitorEnabled: false, autoApplyPatches: false, schemaVersion: 2 }
);
cveMonitorState.autoMonitorEnabled = savedCveConfig.autoMonitorEnabled === true;
cveMonitorState.autoApplyPatches = savedCveConfig.schemaVersion === 2 && savedCveConfig.autoApplyPatches === true;
if (savedCveConfig.schemaVersion !== 2) {
  void writeRecord('cve.config', {
    autoMonitorEnabled: cveMonitorState.autoMonitorEnabled,
    autoApplyPatches: false,
    schemaVersion: 2,
  }).catch((error) => console.error('[CVE Config Migration]', error));
}
const savedCveSync = readRecord<Pick<typeof cveMonitorState, 'lastSync' | 'sourcesOk' | 'errors'>>(
  'cve.sync',
  { lastSync: null, sourcesOk: { cisa: false, nvd: false }, errors: [] }
);
Object.assign(cveMonitorState, savedCveSync);

const AI_SELECTION_PATH =
  process.env.WAFBOT_AI_SELECTION_PATH?.trim() || '/var/lib/wafbot-ui/ai-selection.json';

function loadAiSelection(): AiSelection {
  try {
    const stored = JSON.parse(fs.readFileSync(AI_SELECTION_PATH, 'utf8')) as unknown;
    if (isValidAiSelection(stored) && isAiSelectionConfigured(stored)) return stored;
  } catch {
  }

  const configuredProvider = getAiProvidersWithKeys()[0];
  if (configuredProvider?.models[0]) {
    return { provider: configuredProvider.id, model: configuredProvider.models[0].id };
  }
  return getDefaultAiSelection();
}

function saveAiSelection(selection: AiSelection): void {
  const directory = path.dirname(AI_SELECTION_PATH);
  fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
  const temporaryPath = `${AI_SELECTION_PATH}.${process.pid}.${randomBytes(6).toString('hex')}.tmp`;
  try {
    fs.writeFileSync(temporaryPath, JSON.stringify(selection), {
      encoding: 'utf8',
      flag: 'wx',
      mode: 0o600,
    });
    fs.renameSync(temporaryPath, AI_SELECTION_PATH);
  } catch (error) {
    try {
      fs.unlinkSync(temporaryPath);
    } catch {
    }
    throw error;
  }
}

let selectedAi = loadAiSelection();

type AiUsageWindow = { day: string; month: string; dailyAnalyses: number; monthlyAnalyses: number };
const aiUsage = readRecord<AiUsageWindow>('ai.usage', {
  day: new Date().toISOString().slice(0, 10),
  month: new Date().toISOString().slice(0, 7),
  dailyAnalyses: 0,
  monthlyAnalyses: 0,
});
const aiDailyLimit = Number.parseInt(process.env.WAFBOT_AI_DAILY_LIMIT || '100', 10);
const aiMonthlyLimit = Number.parseInt(process.env.WAFBOT_AI_MONTHLY_LIMIT || '1000', 10);

function aiUsageSnapshot() {
  const day = new Date().toISOString().slice(0, 10);
  const month = day.slice(0, 7);
  return {
    day,
    month,
    dailyAnalyses: aiUsage.day === day ? aiUsage.dailyAnalyses : 0,
    monthlyAnalyses: aiUsage.month === month ? aiUsage.monthlyAnalyses : 0,
    dailyLimit: Number.isFinite(aiDailyLimit) && aiDailyLimit > 0 ? aiDailyLimit : null,
    monthlyLimit: Number.isFinite(aiMonthlyLimit) && aiMonthlyLimit > 0 ? aiMonthlyLimit : null,
  };
}

async function reserveAiAnalysis(): Promise<void> {
  if (!isAiSelectionConfigured(selectedAi)) {
    throw new Error('A chave API do fornecedor selecionado não está configurada no servidor.');
  }
  const now = new Date();
  const day = now.toISOString().slice(0, 10);
  const month = now.toISOString().slice(0, 7);
  if (aiUsage.day !== day) {
    aiUsage.day = day;
    aiUsage.dailyAnalyses = 0;
  }
  if (aiUsage.month !== month) {
    aiUsage.month = month;
    aiUsage.monthlyAnalyses = 0;
  }
  if ((aiDailyLimit > 0 && aiUsage.dailyAnalyses >= aiDailyLimit) ||
      (aiMonthlyLimit > 0 && aiUsage.monthlyAnalyses >= aiMonthlyLimit)) {
    throw new Error('Limite diário ou mensal de análises IA atingido; a tentativa foi bloqueada antes da chamada ao fornecedor.');
  }
  aiUsage.dailyAnalyses += 1;
  aiUsage.monthlyAnalyses += 1;
  await writeRecord('ai.usage', aiUsage);
}

let productionStateInitialized = false;

function persistedConfig(config: WafConfig): Partial<WafConfig> {
  const { internalSecretToken: _internalSecretToken, snmpCommunity: _snmpCommunity, ...safeConfig } = config;
  return safeConfig;
}

function simulationTelemetryState(): WafTelemetryState {
  return {
    ...engine.getState(),
    runtime: {
      mode: 'simulation',
      source: 'node-simulation',
      observedAt: new Date().toISOString(),
    },
  };
}

async function getWafTelemetryState(): Promise<WafTelemetryState> {
  const state = engine.getState();
  if (!isProductionEngineRequired()) {
    return simulationTelemetryState();
  }

  if (!productionStateInitialized) {
    const initialProduction = await fetchProductionState();
    if (persistedWafConfigRecord) {
      await applyProductionConfig(persistedWafConfig);
    } else {
      engine.updateConfig(initialProduction.config);
    }
    if (persistedDynamicRulesRecord) {
      await applyProductionRules(persistedDynamicRules);
    } else {
      for (const rule of initialProduction.dynamic_rules) engine.upsertDynamicRule(rule);
    }
    productionStateInitialized = true;
  }
  const production = await fetchProductionState();
  engine.updateConfig(production.config);
  const config = { ...state.config, ...production.config } as WafConfig;
  config.shadowMode = production.shadow_mode;
  const observedAt = production.observed_at || new Date().toISOString();
  const bans = production.bans.map((ban) => ({
    ip: ban.ip,
    reason: ban.reason || 'Bloqueio confirmado no motor Python/Redis',
    score: ban.score ?? 0,
    bannedAt: observedAt,
    expiresAt: new Date(Date.parse(observedAt) + ban.remaining_seconds * 1000).toISOString(),
    remainingSeconds: ban.remaining_seconds,
    pfsenseAlias: config.pfsenseAlias,
    apiVersion: config.pfsenseApiVersion,
    source: ban.source ?? 'wafbot',
  }));
  return {
    ...state,
    config,
    stats: production.stats,
    events: production.events,
    traps: [],
    bans,
    dynamicRules: production.dynamic_rules,
    runtime: {
      mode: 'production',
      source: 'python-redis',
      observedAt,
      redisConnected: true,
      resources: production.system,
    },
  };
}

async function commitDynamicRules(nextRules: DynamicPatchRule[]): Promise<void> {
  const previousRules = engine.getDynamicRules().map((rule) => ({ ...rule }));
  if (isProductionEngineRequired()) await applyProductionRules(nextRules);
  try {
    await writeRecord('waf.dynamic_rules', nextRules);
  } catch (error) {
    if (isProductionEngineRequired()) {
      try {
        await applyProductionRules(previousRules);
      } catch (rollbackError) {
        console.error('[Dynamic Rules Rollback]', rollbackError);
      }
    }
    throw error;
  }
  engine.replaceDynamicRules(nextRules);
}

async function persistWafState(action: string, details: unknown): Promise<void> {
  await recordHistory('waf', action, details);
}

function isValidCidr(value: string): boolean {
  const parts = value.split('/');
  if (parts.length > 2 || isIP(parts[0] ?? '') === 0) return false;
  if (parts.length === 1) return true;
  const version = isIP(parts[0] ?? '');
  const prefix = Number(parts[1]);
  return /^\d+$/.test(parts[1] ?? '') && prefix >= 0 && prefix <= (version === 4 ? 32 : 128);
}

const TOPOLOGY_CONFIG_FIELDS = new Set<keyof WafConfig>([
  'wanIp1', 'wanIp2', 'wafVip1', 'wafVip2', 'iisIp', 'iis2Ip', 'iis1Port', 'iis2Port',
  'iis1Protocol', 'iis2Protocol', 'natPort1', 'natPort2', 'wafLxcIp', 'adminLanCidr',
  'engineTimeoutMs', 'internalProxyVerifyTls', 'internalCaPath',
]);

const PRODUCTION_LIVE_CONFIG_FIELDS = new Set<keyof WafConfig>([
  'blockThreshold',
  'shadowMode',
  'minWarmupSamples',
  'banTtlSeconds',
  'protectPrivateIps',
  'allowlistCidrs',
  'snmpEnabled',
  'snmpHost',
  'snmpPort',
  'crowdsecEnabled',
  'crowdsecSyncSeconds',
  'crowdsecBlockOnCapi',
  'maxPfsenseAliasIps',
  'failOpenOnTimeout',
  'domainPolicies',
]);

function sanitizeConfigPatch(input: unknown): Partial<WafConfig> | null {
  if (!input || typeof input !== 'object' || Array.isArray(input)) return null;
  const source = input as Record<string, unknown>;
  const safe = Object.fromEntries(
    Object.entries(source).filter(([key]) =>
      Object.hasOwn(DEFAULT_WAF_CONFIG, key) && key !== 'internalSecretToken' && key !== 'snmpCommunity'
    )
  ) as Partial<WafConfig>;
  for (const [key, value] of Object.entries(safe)) {
    const defaultValue = DEFAULT_WAF_CONFIG[key as keyof WafConfig];
    if (typeof value !== typeof defaultValue) return null;
    if (typeof value === 'number' && !Number.isFinite(value)) return null;
  }
  if (safe.blockThreshold !== undefined && (safe.blockThreshold < 0.4 || safe.blockThreshold > 0.98)) return null;
  if (safe.minWarmupSamples !== undefined && (safe.minWarmupSamples < 0 || safe.minWarmupSamples > 5000)) return null;
  if (safe.banTtlSeconds !== undefined && (safe.banTtlSeconds < 60 || safe.banTtlSeconds > 604800)) return null;
  if (safe.snmpPort !== undefined && (safe.snmpPort < 1 || safe.snmpPort > 65535)) return null;
  if (safe.maxPfsenseAliasIps !== undefined && (!Number.isInteger(safe.maxPfsenseAliasIps) || safe.maxPfsenseAliasIps < 100 || safe.maxPfsenseAliasIps > 20000)) return null;
  if (safe.engineTimeoutMs !== undefined && (!Number.isInteger(safe.engineTimeoutMs) || safe.engineTimeoutMs < 100 || safe.engineTimeoutMs > 2000)) return null;
  if (safe.internalCaPath !== undefined && (safe.internalCaPath.length > 256 || !/^\/[a-zA-Z0-9._/-]+$/.test(safe.internalCaPath))) return null;
  if (safe.domainPolicies !== undefined) {
    if (!Array.isArray(safe.domainPolicies) || safe.domainPolicies.length > 64) return null;
    const validModes = new Set(['inherit', 'shadow', 'block', 'bypass_ml']);
    const normalizedPolicies = [];
    for (const item of safe.domainPolicies) {
      if (!item || typeof item !== 'object') return null;
      const pattern = typeof item.domainPattern === 'string' ? item.domainPattern.trim().toLowerCase() : '';
      const prefix = typeof item.pathPrefix === 'string' ? item.pathPrefix.trim() || '/' : '/';
      const mode = typeof item.mode === 'string' ? item.mode : 'inherit';
      if (!pattern || pattern.length > 253 || !/^(\*|\*\.[a-z0-9.-]+|[a-z0-9.-]+)$/.test(pattern)) return null;
      if (!prefix.startsWith('/') || prefix.length > 256) return null;
      if (!validModes.has(mode)) return null;
      let blockThreshold: number | undefined = undefined;
      if (item.blockThreshold !== undefined && item.blockThreshold !== null) {
        if (typeof item.blockThreshold !== 'number' || !Number.isFinite(item.blockThreshold) || item.blockThreshold < 0.4 || item.blockThreshold > 0.98) {
          return null;
        }
        blockThreshold = item.blockThreshold;
      }
      normalizedPolicies.push({
        id: typeof item.id === 'string' && item.id.trim() ? item.id.trim().slice(0, 64) : randomBytes(4).toString('hex'),
        domainPattern: pattern,
        pathPrefix: prefix,
        mode: mode as 'inherit' | 'shadow' | 'block' | 'bypass_ml',
        ...(blockThreshold !== undefined ? { blockThreshold } : {}),
        enabled: item.enabled !== false,
      });
    }
    safe.domainPolicies = normalizedPolicies;
  }
  if (safe.crowdsecSyncSeconds !== undefined && (!Number.isInteger(safe.crowdsecSyncSeconds) || safe.crowdsecSyncSeconds < 5 || safe.crowdsecSyncSeconds > 300)) return null;
  if (safe.crowdsecLapiUrl !== undefined) {
    try {
      const parsed = new URL(safe.crowdsecLapiUrl);
      if (!['http:', 'https:'].includes(parsed.protocol)) return null;
    } catch {
      return null;
    }
  }
  for (const key of ['natPort1', 'natPort2', 'iis1Port', 'iis2Port'] as const) {
    const value = safe[key];
    if (value !== undefined && (!Number.isInteger(value) || value < 1 || value > 65535)) return null;
  }
  if (safe.nginxRateLimitRps !== undefined && (safe.nginxRateLimitRps < 1 || safe.nginxRateLimitRps > 100000)) return null;
  if (safe.nginxMaxBodyMb !== undefined && (safe.nginxMaxBodyMb < 1 || safe.nginxMaxBodyMb > 1024)) return null;
  for (const key of ['wafLxcIp', 'wafVip1', 'wafVip2', 'wanIp1', 'wanIp2', 'iisIp', 'iis2Ip'] as const) {
    const value = safe[key];
    if (value !== undefined && isIP(value) === 0) return null;
  }
  if (safe.adminLanCidr !== undefined && !isValidCidr(safe.adminLanCidr)) return null;
  if (safe.iis1Protocol !== undefined && !['http', 'https'].includes(safe.iis1Protocol)) return null;
  if (safe.iis2Protocol !== undefined && !['http', 'https'].includes(safe.iis2Protocol)) return null;
  if (safe.pfsenseApiVersion !== undefined && !['v1', 'v2'].includes(safe.pfsenseApiVersion)) return null;
  if (safe.allowlistCidrs !== undefined && (!Array.isArray(safe.allowlistCidrs) || safe.allowlistCidrs.some((cidr) =>
    typeof cidr !== 'string' || !isValidCidr(cidr)
  ))) return null;
  return safe;
}

function topologyOnly(config: Partial<WafConfig>): Partial<WafConfig> {
  return Object.fromEntries(
    Array.from(TOPOLOGY_CONFIG_FIELDS)
      .filter((key) => config[key] !== undefined)
      .map((key) => [key, config[key]])
  ) as Partial<WafConfig>;
}

function writeFileAtomic(filePath: string, content: string, mode = 0o644): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o755 });
  const temporaryPath = `${filePath}.${process.pid}.${randomBytes(6).toString('hex')}.tmp`;
  fs.writeFileSync(temporaryPath, content, { encoding: 'utf8', mode });
  fs.renameSync(temporaryPath, filePath);
}

function restoreFile(filePath: string, content: string | null): void {
  if (content === null) {
    fs.rmSync(filePath, { force: true });
    return;
  }
  writeFileAtomic(filePath, content);
}

function applyTopologyBundle(config: WafConfig): void {
  const wafDir = process.env.WAFBOT_WAF_DIR || '/opt/wafbot';
  const envPath = path.join(wafDir, '.env');
  const environment = parse(fs.readFileSync(envPath, 'utf8'));
  const internalSecret = environment.INTERNAL_SECRET || process.env.INTERNAL_SECRET || '';
  if (Buffer.byteLength(internalSecret) < 32) {
    throw new Error('INTERNAL_SECRET ausente ou inferior a 32 bytes; OpenResty não foi alterado.');
  }

  const bundleConfig = {
    ...config,
    internalSecretToken: internalSecret,
    snmpCommunity: environment.SNMP_COMMUNITY || config.snmpCommunity,
  };
  const bundleFiles = generateWafbotBundle(bundleConfig, engine.getDynamicRules());
  const nginxConfig = bundleFiles.find((file) => file.path === 'nginx/nginx.conf')?.content;
  const wafLua = bundleFiles.find((file) => file.path === 'nginx/waf.lua')?.content;
  if (!nginxConfig || !wafLua) throw new Error('Não foi possível gerar a configuração do OpenResty.');

  const bundleConfigPath = path.join(wafDir, 'nginx/nginx.conf');
  const wafLuaPath = path.join(wafDir, 'nginx/waf.lua');
  const savedConfigPath = path.join(wafDir, 'wafbot.config.json');
  const activeConfigPath = process.env.WAFBOT_OPENRESTY_CONFIG || '/usr/local/openresty/nginx/conf/nginx.conf';
  const paths = [bundleConfigPath, wafLuaPath, activeConfigPath, savedConfigPath];
  const previousContents = paths.map((filePath) => fs.existsSync(filePath) ? fs.readFileSync(filePath, 'utf8') : null);
  const backupRoot = process.env.WAFBOT_BACKUP_DIR || '/var/backups/wafbot-updates';
  const backupDirectory = path.join(backupRoot, `topology-${new Date().toISOString().replace(/[:.]/g, '-')}`);
  fs.mkdirSync(backupDirectory, { recursive: true, mode: 0o700 });
  paths.forEach((filePath, index) => {
    if (previousContents[index] !== null) {
      fs.writeFileSync(path.join(backupDirectory, `${index}.conf`), previousContents[index]!, { mode: 0o600 });
    }
  });

  try {
    writeFileAtomic(bundleConfigPath, nginxConfig);
    writeFileAtomic(wafLuaPath, wafLua);
    writeFileAtomic(activeConfigPath, nginxConfig);
    const { internalSecretToken: _internalSecretToken, snmpCommunity: _snmpCommunity, ...savedConfig } = bundleConfig;
    writeFileAtomic(savedConfigPath, `${JSON.stringify(savedConfig, null, 2)}\n`, 0o600);
    execFileSync('openresty', ['-t'], { stdio: 'pipe', timeout: 15_000 });
    execFileSync('systemctl', ['reload', 'openresty'], { stdio: 'pipe', timeout: 15_000 });
  } catch (error) {
    paths.forEach((filePath, index) => restoreFile(filePath, previousContents[index]));
    try {
      execFileSync('systemctl', ['reload', 'openresty'], { stdio: 'pipe', timeout: 15_000 });
    } catch {
    }
    throw new Error(`Aplicação da topologia falhou; configuração anterior restaurada. ${error instanceof Error ? error.message : ''}`);
  }
}

async function commitTopologyConfig(nextConfig: WafConfig, action: string): Promise<WafTelemetryState> {
  const currentConfig = engine.getState().config;
  const safeCurrent = persistedConfig(currentConfig);
  const safeNext = persistedConfig(nextConfig);
  const production = isProductionEngineRequired();
  if (production) applyTopologyBundle(nextConfig);
  try {
    await writeRecord('waf.topology.previous', safeCurrent);
    await writeRecord('waf.config', safeNext);
  } catch (error) {
    if (production) {
      try {
        applyTopologyBundle(currentConfig);
      } catch (rollbackError) {
        console.error('[Topology Rollback]', rollbackError);
      }
    }
    throw error;
  }
  engine.updateConfig(nextConfig);
  productionStateInitialized = productionStateInitialized || production;
  await persistWafState(action, { fields: Array.from(TOPOLOGY_CONFIG_FIELDS) }).catch((error) =>
    console.error('[Topology History]', error)
  );
  return redactWafSecrets(await getWafTelemetryState());
}

function redactWafSecrets(state: WafTelemetryState): WafTelemetryState {
  return {
    ...state,
    config: { ...state.config, internalSecretToken: '', snmpCommunity: '' },
  };
}

async function syncCveCatalog() {
  const feed = await fetchLiveCveFeeds();
  const existingMap = new Map(cveMonitorState.items.map((item) => [item.id, item]));
  for (const fresh of feed.items) {
    const prev = existingMap.get(fresh.id);
    if (prev && prev.coverageStatus !== 'UNANALYZED') {
      existingMap.set(fresh.id, {
        ...fresh,
        coverageStatus: prev.coverageStatus,
        canMitigateAtWaf: prev.canMitigateAtWaf,
        reasoning: prev.reasoning,
        osRemediation: prev.osRemediation,
        proposedRule: prev.proposedRule,
        analyzedAt: prev.analyzedAt,
      });
    } else {
      existingMap.set(fresh.id, fresh);
    }
  }
  cveMonitorState.items = Array.from(existingMap.values()).sort((a, b) =>
    (b.published || '').localeCompare(a.published || '')
  );
  cveMonitorState.lastSync = new Date().toISOString();
  cveMonitorState.sourcesOk = feed.sourcesOk;
  cveMonitorState.errors = feed.errors;
  await writeRecord('cve.items', cveMonitorState.items);
  await writeRecord('cve.sync', {
    lastSync: cveMonitorState.lastSync,
    sourcesOk: cveMonitorState.sourcesOk,
    errors: cveMonitorState.errors,
  });
  await recordHistory('cve', 'feed_sync', {
    count: feed.items.length,
    sourcesOk: feed.sourcesOk,
    errors: feed.errors,
  });
}

const cveRetryState = readRecord<Record<string, { failures: number; nextAttemptAt: string; error: string }>>('cve.retry', {});
let cveMonitorRunning = false;

setInterval(() => {
  if (!cveMonitorState.autoMonitorEnabled || cveMonitorRunning) return;
  cveMonitorRunning = true;
  void (async () => {
    let attemptedCveId: string | null = null;
    let aiAttemptStarted = false;
    try {
      await syncCveCatalog();
      const now = Date.now();
      const firstUnanalyzed = cveMonitorState.items.find((item) => {
        if (item.coverageStatus !== 'UNANALYZED') return false;
        const retry = cveRetryState[item.id];
        return !retry || Date.parse(retry.nextAttemptAt) <= now;
      });
      if (!firstUnanalyzed || !isAiSelectionConfigured(selectedAi)) return;
      attemptedCveId = firstUnanalyzed.id;
      await reserveAiAnalysis();
      aiAttemptStarted = true;
      const { analyzedCve, appliedRule } = await analyzeCveAndSynthesizePatch({
        cve: firstUnanalyzed,
        activeRules: engine.getActiveRuleIds(),
        autoApply: cveMonitorState.autoApplyPatches,
        selection: selectedAi,
      });
      cveMonitorState.items = cveMonitorState.items.map((item) =>
        item.id === analyzedCve.id ? analyzedCve : item
      );
      if (appliedRule) {
        const updatedRules = engine.getDynamicRules().filter((rule) => rule.ruleId !== appliedRule.ruleId && rule.cveId !== appliedRule.cveId);
        updatedRules.unshift(appliedRule);
        await commitDynamicRules(updatedRules);
        await recordHistory('cve', 'automatic_rule_applied', {
          cveId: appliedRule.cveId,
          ruleId: appliedRule.ruleId,
        });
      }
      delete cveRetryState[analyzedCve.id];
      await Promise.all([
        writeRecord('cve.items', cveMonitorState.items),
        writeRecord('cve.retry', cveRetryState),
      ]);
    } catch (err) {
      console.error('[CVE Auto-Monitor]', err);
      if (attemptedCveId && aiAttemptStarted) {
        const previous = cveRetryState[attemptedCveId];
        const failures = Math.min((previous?.failures ?? 0) + 1, 16);
        const delayMs = Math.min(5 * 60_000 * 2 ** (failures - 1), 6 * 60 * 60_000);
        cveRetryState[attemptedCveId] = {
          failures,
          nextAttemptAt: new Date(Date.now() + delayMs).toISOString(),
          error: err instanceof Error ? err.message.slice(0, 300) : 'Falha desconhecida na análise.',
        };
        await writeRecord('cve.retry', cveRetryState).catch((writeError) =>
          console.error('[CVE Retry State]', writeError)
        );
      }
    } finally {
      cveMonitorRunning = false;
    }
  })();
}, 300_000);

const scrypt = promisify(scryptCallback);
const AUTH_SESSION_COOKIE = 'wafbot_session';
const AUTH_SESSION_TTL_MS = 12 * 60 * 60 * 1000;
const LOGIN_WINDOW_MS = 15 * 60 * 1000;
const LOGIN_MAX_ATTEMPTS = 5;
const sessions = new Map<string, { expiresAt: number; csrfToken: string }>();
const loginAttempts = new Map<string, { count: number; resetAt: number }>();
const adminUsername = process.env.WAFBOT_ADMIN_USERNAME ?? '';
const adminPasswordHash = process.env.WAFBOT_ADMIN_PASSWORD_HASH ?? '';
const sessionSecret = process.env.WAFBOT_SESSION_SECRET ?? '';

function safeEqual(left: string, right: string): boolean {
  const leftBuffer = Buffer.from(left);
  const rightBuffer = Buffer.from(right);
  return leftBuffer.length === rightBuffer.length && timingSafeEqual(leftBuffer, rightBuffer);
}

async function verifyPassword(password: string, encodedHash: string): Promise<boolean> {
  const parts = encodedHash.split(':');
  if (parts.length !== 3 || parts[0] !== 'scrypt') return false;
  try {
    const salt = Buffer.from(parts[1], 'base64url');
    const expected = Buffer.from(parts[2], 'base64url');
    if (salt.length < 16 || expected.length !== 64) return false;
    const actual = (await scrypt(password, salt, expected.length)) as Buffer;
    return timingSafeEqual(actual, expected);
  } catch {
    return false;
  }
}

function createCsrfToken(sessionId: string): string {
  return createHmac('sha256', sessionSecret).update(sessionId).digest('base64url');
}

function sessionIdFromRequest(req: express.Request): string | null {
  const cookieHeader = req.headers.cookie ?? '';
  for (const cookie of cookieHeader.split(';')) {
    const [name, ...valueParts] = cookie.trim().split('=');
    if (name === AUTH_SESSION_COOKIE) {
      try {
        return decodeURIComponent(valueParts.join('='));
      } catch {
        return null;
      }
    }
  }
  return null;
}

function requestHasValidOrigin(req: express.Request): boolean {
  const origin = req.get('origin');
  if (!origin) return false;
  try {
    return new URL(origin).origin === `${req.protocol}://${req.get('host')}`;
  } catch {
    return false;
  }
}

function setSessionCookie(res: express.Response, req: express.Request, sessionId: string, maxAge: number) {
  const secure = req.secure ? '; Secure' : '';
  res.append(
    'Set-Cookie',
    `${AUTH_SESSION_COOKIE}=${encodeURIComponent(sessionId)}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${maxAge}${secure}`
  );
}

function authConfigurationIsValid(): boolean {
  return Boolean(
    adminUsername &&
      adminPasswordHash.startsWith('scrypt:') &&
      Buffer.byteLength(sessionSecret) >= 32
  );
}

function pruneAuthState(now: number): void {
  for (const [id, session] of sessions) {
    if (session.expiresAt <= now) sessions.delete(id);
  }
  for (const [ip, attempt] of loginAttempts) {
    if (attempt.resetAt <= now) loginAttempts.delete(ip);
  }
}

async function startServer() {
  const app = express();
  app.set('trust proxy', 'loopback');
  app.use('/api/auth/login', express.json({ limit: '8kb' }));

  app.get('/api/auth/session', (req, res) => {
    if (!authConfigurationIsValid()) {
      res.status(503).json({ configured: false, authenticated: false });
      return;
    }
    const sessionId = sessionIdFromRequest(req);
    const session = sessionId ? sessions.get(sessionId) : undefined;
    if (!session || session.expiresAt <= Date.now()) {
      if (sessionId) sessions.delete(sessionId);
      res.json({ configured: true, authenticated: false });
      return;
    }
    res.setHeader('Cache-Control', 'no-store');
    res.json({ configured: true, authenticated: true, username: adminUsername, csrfToken: session.csrfToken });
  });

  app.post('/api/auth/login', async (req, res) => {
    if (!requestHasValidOrigin(req)) {
      res.status(403).json({ error: 'Origem da requisição inválida.' });
      return;
    }
    if (!authConfigurationIsValid()) {
      res.status(503).json({ error: 'Autenticação não configurada no serviço.' });
      return;
    }

    const now = Date.now();
    pruneAuthState(now);
    const clientIp = req.ip || 'unknown';
    const attempts = loginAttempts.get(clientIp);
    if (attempts && attempts.count >= LOGIN_MAX_ATTEMPTS && attempts.resetAt > now) {
      res.setHeader('Retry-After', String(Math.ceil((attempts.resetAt - now) / 1000)));
      res.status(429).json({ error: 'Muitas tentativas. Tente novamente mais tarde.' });
      return;
    }

    const submittedUsername = typeof req.body?.username === 'string' ? req.body.username : '';
    const submittedPassword = typeof req.body?.password === 'string' ? req.body.password : '';
    const passwordMatches = await verifyPassword(submittedPassword, adminPasswordHash);
    if (!safeEqual(submittedUsername, adminUsername) || !passwordMatches) {
      const current = attempts && attempts.resetAt > now ? attempts : { count: 0, resetAt: now + LOGIN_WINDOW_MS };
      current.count += 1;
      loginAttempts.set(clientIp, current);
      res.status(401).json({ error: 'Utilizador ou palavra-passe inválidos.' });
      return;
    }

    loginAttempts.delete(clientIp);
    const sessionId = randomBytes(32).toString('base64url');
    const csrfToken = createCsrfToken(sessionId);
    sessions.set(sessionId, { expiresAt: now + AUTH_SESSION_TTL_MS, csrfToken });
    setSessionCookie(res, req, sessionId, Math.floor(AUTH_SESSION_TTL_MS / 1000));
    res.setHeader('Cache-Control', 'no-store');
    res.json({ authenticated: true, username: adminUsername, csrfToken });
  });

  app.use('/api', (req, res, next) => {
    const pathname = req.originalUrl.split('?')[0];
    if (
      pathname === '/api/health' ||
      pathname === '/api/auth/login' ||
      pathname === '/api/auth/session' ||
      (pathname === '/api/waf/rules.json' && isInternalEngineSecret(req.get('x-waf-secret') ?? ''))
    ) {
      next();
      return;
    }

    if (!authConfigurationIsValid()) {
      res.status(503).json({ error: 'Autenticação não configurada no serviço.' });
      return;
    }

    const sessionId = sessionIdFromRequest(req);
    const session = sessionId ? sessions.get(sessionId) : undefined;
    if (!session || session.expiresAt <= Date.now()) {
      if (sessionId) sessions.delete(sessionId);
      res.status(401).json({ error: 'Autenticação necessária.' });
      return;
    }

    if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) {
      const csrfToken = req.get('x-csrf-token') ?? '';
      if (!requestHasValidOrigin(req) || !safeEqual(csrfToken, session.csrfToken)) {
        res.status(403).json({ error: 'Validação de origem ou CSRF inválida.' });
        return;
      }
    }

    if (pathname === '/api/auth/logout' && req.method === 'POST') {
      sessions.delete(sessionId!);
      setSessionCookie(res, req, '', 0);
      res.status(204).end();
      return;
    }

    next();
  });

  app.use(express.json({ limit: '25mb' }));

  app.get('/api/health', (_req, res) => {
    res.json({ ok: true, service: 'wafbot-engine' });
  });

  app.get('/api/waf/state', async (_req, res) => {
    try {
      res.json(redactWafSecrets(await getWafTelemetryState()));
    } catch (err) {
      res.status(503).json({
        error: err instanceof Error ? err.message : 'Motor de produção indisponível.',
        runtime: { mode: 'production', source: 'python-redis', observedAt: new Date().toISOString() },
      });
    }
  });

  app.get('/api/waf/simulation/state', (_req, res) => {
    res.json(redactWafSecrets(simulationTelemetryState()));
  });

  app.get('/api/waf/metrics', async (req, res) => {
    const days = Number(req.query.days ?? 1);
    if (![1, 7, 30].includes(days)) {
      res.status(400).json({ error: 'O intervalo deve ser 1, 7 ou 30 dias.' });
      return;
    }
    if (!isProductionEngineRequired()) {
      res.json({
        source: 'node-simulation',
        observedAt: new Date().toISOString(),
        rangeDays: days,
        bucketSeconds: 300,
        points: [],
        domains: [],
      });
      return;
    }
    try {
      res.setHeader('Cache-Control', 'no-store');
      res.json(await fetchProductionMetrics(days));
    } catch (err) {
      res.status(503).json({
        error: err instanceof Error ? err.message : 'Métricas de produção indisponíveis.',
        source: 'python-redis',
      });
    }
  });

  app.get('/api/system/integrations', async (_req, res) => {
    const unitStatus = (unit: string): string => {
      try {
        return execFileSync('systemctl', ['is-active', unit], {
          encoding: 'utf8',
          stdio: ['ignore', 'pipe', 'ignore'],
          timeout: 3000,
        }).trim();
      } catch {
        return 'inactive';
      }
    };

    const currentConfig = engine.getState().config;
    let engineIntegrations = {
      engine: isProductionEngineRequired() ? 'unavailable' : 'simulation',
      redis: isProductionEngineRequired() ? 'unknown' : 'not_applicable',
      pfsense: isProductionEngineRequired() ? 'unknown' : 'not_applicable',
      crowdsec: isProductionEngineRequired()
        ? {
            status: 'unknown',
            lapiUrl: currentConfig.crowdsecLapiUrl,
            activeDecisions: 0,
            localDecisions: 0,
            capiDecisions: 0,
            lastSyncAt: null as string | null,
            error: null as string | null,
          }
        : {
            status: currentConfig.crowdsecEnabled ? 'simulation' : 'disabled',
            lapiUrl: currentConfig.crowdsecLapiUrl,
            activeDecisions: currentConfig.crowdsecEnabled ? 2 : 0,
            localDecisions: currentConfig.crowdsecEnabled ? 1 : 0,
            capiDecisions: currentConfig.crowdsecEnabled ? 1 : 0,
            lastSyncAt: null as string | null,
            error: null as string | null,
          },
      dynamicRules: { configured: false, lastSuccessAt: null as string | null, error: null as string | null },
    };
    if (isProductionEngineRequired()) {
      try {
        engineIntegrations = await fetchProductionIntegrations();
      } catch {
      }
    }

    let certList: ReturnType<typeof listCertificates>['certificates'] = [];
    try {
      certList = listCertificates().certificates;
    } catch {
      certList = [];
    }
    const expiredCerts = certList.filter((cert) => cert.daysRemaining !== null && cert.daysRemaining <= 0);
    const expiring15dCerts = certList.filter(
      (cert) => cert.daysRemaining !== null && cert.daysRemaining > 0 && cert.daysRemaining <= 15
    );

    res.setHeader('Cache-Control', 'no-store');
    res.json({
      observedAt: new Date().toISOString(),
      services: {
        engine: engineIntegrations.engine,
        redis: engineIntegrations.redis,
        openresty: isProductionEngineRequired() ? unitStatus('openresty') : 'not_applicable',
        pfsense: engineIntegrations.pfsense,
        crowdsec: engineIntegrations.crowdsec,
        dynamicRules: engineIntegrations.dynamicRules,
        cveFeeds: {
          cisa: cveMonitorState.sourcesOk.cisa,
          nvd: cveMonitorState.sourcesOk.nvd,
          lastSync: cveMonitorState.lastSync,
        },
        certificates: {
          total: certList.length,
          expired: expiredCerts.length,
          expiring15d: expiring15dCerts.length,
          domainsSoon: [...expiredCerts, ...expiring15dCerts]
            .slice(0, 5)
            .map((cert) => ({ domain: cert.domain, daysRemaining: cert.daysRemaining })),
        },
        ai: {
          selected: selectedAi,
          configuredProviders: getAiProvidersWithKeys().map(({ id, label }) => ({ id, label })),
          usage: aiUsageSnapshot(),
        },
      },
    });
  });

  app.post('/api/waf/analyze', (req, res) => {
    const body = req.body ?? {};
    if (typeof body.url !== 'string' || typeof body.ip !== 'string') {
      res.status(400).json({ error: 'Campos obrigatórios: ip, url' });
      return;
    }

    const headers: Record<string, string> = {};
    if (body.headers && typeof body.headers === 'object') {
      for (const [k, v] of Object.entries(body.headers as Record<string, unknown>)) {
        if (typeof v === 'string') headers[k] = v;
      }
    }

    const result = engine.inspectAndLearn({
      ip: body.ip,
      method: typeof body.method === 'string' ? body.method : 'GET',
      url: body.url,
      body: typeof body.body === 'string' ? body.body : '',
      headers,
      statusCode: typeof body.statusCode === 'number' ? body.statusCode : undefined,
    });

    res.json({
      result,
      state: redactWafSecrets(simulationTelemetryState()),
    });
  });

  app.post('/api/waf/simulate-suite', (req, res) => {
    const attackerIp =
      typeof req.body?.attackerIp === 'string' && req.body.attackerIp.trim()
        ? req.body.attackerIp.trim()
        : '45.142.120.88';

    const suite = [
      { ip: '198.51.100.31', method: 'GET', url: '/', body: '', statusCode: 200 },
      { ip: '198.51.100.31', method: 'GET', url: '/login.aspx', body: '', statusCode: 200 },
      {
        ip: '198.51.100.31',
        method: 'POST',
        url: '/login.aspx?ReturnUrl=%2Fpainel.aspx',
        body: '__VIEWSTATE=dDwtMTI4&txtUser=maria',
        statusCode: 200,
      },
      { ip: attackerIp, method: 'GET', url: '/admin/..%2fweb.config', body: '', statusCode: 404 },
      { ip: attackerIp, method: 'GET', url: '/admin/%u002e%u002e/web.config', body: '', statusCode: 403 },
      { ip: attackerIp, method: 'GET', url: '/Scripts;.js/..%252fMachine.config', body: '', statusCode: 403 },
      { ip: attackerIp, method: 'GET', url: '/admin%5c..%5csecret/painel.aspx', body: '', statusCode: 403 },
      {
        ip: attackerIp,
        method: 'POST',
        url: '/portal/dynamic.aspx',
        body: '<%@ Page Language="C#" %><script runat="server">System.Diagnostics.Process.Start("cmd.exe","/c whoami");</script>',
        statusCode: 403,
      },
      {
        ip: attackerIp,
        method: 'GET',
        url: '/Content/app.css',
        headers: { Range: 'bytes=0-1,0-2,0-3,0-4,0-5,0-6' },
        body: '',
        statusCode: 403,
      },
      { ip: attackerIp, method: 'GET', url: '/default.aspx::$DATA', body: '', statusCode: 403 },
      {
        ip: attackerIp,
        method: 'POST',
        url: '/api/pesquisa?q=1%20union%20select%20password%20from%20users',
        body: 'query=or 1=1',
        statusCode: 403,
      },
    ];

    const results = suite.map((item) => engine.inspectAndLearn(item));
    res.json({
      results,
      state: redactWafSecrets(simulationTelemetryState()),
    });
  });

  app.post('/api/waf/warmup-burst', (_req, res) => {
    const normalPaths = [
      '/',
      '/login.aspx',
      '/clientes/lista.aspx?pagina=2',
      '/Content/bootstrap.min.css',
      '/api/v1/produtos?categoria=redes',
      '/faturas/emitir.aspx',
      '/sobre.aspx',
    ];
    for (let i = 0; i < 14; i++) {
      const url = normalPaths[i % normalPaths.length];
      engine.inspectAndLearn({
        ip: `198.51.100.${50 + (i % 6)}`,
        method: 'GET',
        url,
        statusCode: 200,
      });
    }
    res.json({ state: redactWafSecrets(simulationTelemetryState()) });
  });

  app.get('/api/waf/topology/draft', (_req, res) => {
    res.json({
      draft: topologyOnly(readRecord<Partial<WafConfig> | null>('waf.topology.draft', null) ?? {}),
      previousAvailable: readRecord<Partial<WafConfig> | null>('waf.topology.previous', null) !== null,
    });
  });

  app.post('/api/waf/topology/draft', async (req, res) => {
    const patch = sanitizeConfigPatch(req.body);
    if (!patch || Object.keys(patch).length === 0 || Object.keys(patch).some((key) => !TOPOLOGY_CONFIG_FIELDS.has(key as keyof WafConfig))) {
      res.status(400).json({ error: 'Rascunho de topologia inválido.' });
      return;
    }
    const currentConfig = engine.getState().config;
    const savedDraft = readRecord<Partial<WafConfig> | null>('waf.topology.draft', null) ?? {};
    const candidate = { ...currentConfig, ...topologyOnly(savedDraft), ...patch };
    const validatedCandidate = sanitizeConfigPatch(candidate);
    if (!validatedCandidate || candidate.wafVip1 === candidate.wafVip2 && candidate.natPort1 === candidate.natPort2) {
      res.status(400).json({ error: 'A topologia contém IP, CIDR, porta ou listener duplicado inválido.' });
      return;
    }
    try {
      await writeRecord('waf.topology.draft', topologyOnly(validatedCandidate));
      await recordHistory('topology', 'draft_saved', { fields: Object.keys(patch) });
      res.json({ draft: topologyOnly(validatedCandidate), previousAvailable: readRecord('waf.topology.previous', null) !== null });
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Não foi possível guardar o rascunho.' });
    }
  });

  app.post('/api/waf/topology/cancel', async (_req, res) => {
    try {
      await deleteRecord('waf.topology.draft');
      res.json({ draft: null, config: persistedConfig(engine.getState().config) });
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Não foi possível cancelar o rascunho.' });
    }
  });

  app.post('/api/waf/topology/apply', async (_req, res) => {
    const draft = readRecord<Partial<WafConfig> | null>('waf.topology.draft', null);
    if (!draft) {
      res.status(400).json({ error: 'Não existe um rascunho de topologia para aplicar.' });
      return;
    }
    const candidate = sanitizeConfigPatch(draft);
    if (!candidate || Object.keys(candidate).some((key) => !TOPOLOGY_CONFIG_FIELDS.has(key as keyof WafConfig))) {
      res.status(400).json({ error: 'Rascunho inválido; reveja IPs, CIDR e portas.' });
      return;
    }
    const validatedConfig = sanitizeConfigPatch({ ...engine.getState().config, ...candidate });
    if (!validatedConfig || validatedConfig.wafVip1 === validatedConfig.wafVip2 && validatedConfig.natPort1 === validatedConfig.natPort2) {
      res.status(400).json({ error: 'Rascunho inválido; verifique os campos e listeners duplicados.' });
      return;
    }
    const nextConfig = { ...engine.getState().config, ...validatedConfig };
    try {
      const state = await commitTopologyConfig(nextConfig, 'topology_applied');
      await deleteRecord('waf.topology.draft');
      res.json({ state, draft: null, previousAvailable: true });
    } catch (error) {
      res.status(503).json({ error: error instanceof Error ? error.message : 'Falha ao aplicar a topologia.' });
    }
  });

  app.post('/api/waf/topology/restore', async (_req, res) => {
    const previous = readRecord<Partial<WafConfig> | null>('waf.topology.previous', null);
    if (!previous) {
      res.status(404).json({ error: 'Não existe uma cópia anterior para restaurar.' });
      return;
    }
    const candidate = sanitizeConfigPatch(topologyOnly(previous));
    if (!candidate) {
      res.status(500).json({ error: 'A cópia anterior é inválida e não foi aplicada.' });
      return;
    }
    const validatedConfig = sanitizeConfigPatch({ ...engine.getState().config, ...candidate });
    if (!validatedConfig || validatedConfig.wafVip1 === validatedConfig.wafVip2 && validatedConfig.natPort1 === validatedConfig.natPort2) {
      res.status(500).json({ error: 'A cópia anterior tem uma topologia inválida e não foi aplicada.' });
      return;
    }
    try {
      const state = await commitTopologyConfig({ ...engine.getState().config, ...validatedConfig }, 'topology_restored');
      await deleteRecord('waf.topology.draft');
      res.json({ state, draft: null, previousAvailable: true });
    } catch (error) {
      res.status(503).json({ error: error instanceof Error ? error.message : 'Falha ao restaurar a topologia anterior.' });
    }
  });

  app.post('/api/waf/config', async (req, res) => {
    const partial = sanitizeConfigPatch(req.body);
    if (!partial) {
      res.status(400).json({ error: 'Configuração inválida; verifique tipos, limites e redes CIDR.' });
      return;
    }
    if (isProductionEngineRequired()) {
      const unsupportedFields = Object.keys(partial).filter(
        (field) => !PRODUCTION_LIVE_CONFIG_FIELDS.has(field as keyof WafConfig)
      );
      if (unsupportedFields.length > 0) {
        res.status(409).json({
          error: `Campos de topologia (${unsupportedFields.join(', ')}) não são aplicados em tempo real. Atualize a configuração do OpenResty e reinicie os serviços antes de confirmar esta alteração.`,
        });
        return;
      }
    }
    const currentConfig = engine.getState().config;
    const updatedConfig = { ...currentConfig, ...partial };
    try {
      if (isProductionEngineRequired()) {
        await applyProductionConfig(partial);
      }
      await writeRecord('waf.config', persistedConfig(updatedConfig));
      engine.updateConfig(partial);
      productionStateInitialized = productionStateInitialized || isProductionEngineRequired();
      await persistWafState('config_updated', { fields: Object.keys(partial) });
      res.json({
        config: { ...updatedConfig, internalSecretToken: '', snmpCommunity: '' },
        state: redactWafSecrets(await getWafTelemetryState()),
      });
    } catch (err) {
      if (isProductionEngineRequired()) {
        try {
          await applyProductionConfig(persistedConfig(currentConfig));
        } catch {
          productionStateInitialized = false;
        }
      }
      res.status(503).json({ error: err instanceof Error ? err.message : 'Não foi possível aplicar a configuração.' });
    }
  });

  app.post('/api/waf/unban', async (req, res) => {
    const ip = typeof req.body?.ip === 'string' ? req.body.ip.trim() : '';
    const allowlist = req.body?.allowlist === true;
    if (!ip || isIP(ip) === 0) {
      res.status(400).json({ error: 'Indique um endereço IP válido (ex: 85.240.10.5).' });
      return;
    }
    try {
      let result: { removed: boolean; allowlisted: boolean };
      if (isProductionEngineRequired()) {
        const response = await unbanProductionIp(ip, allowlist);
        if (response.unbanned !== ip || !response.firewall_synced || (allowlist && !response.allowlisted)) {
          throw new Error('O motor ou pfSense não confirmou o desbloqueio solicitado.');
        }
        result = { removed: response.removed, allowlisted: response.allowlisted };
        if (allowlist) {
          const config = engine.getState().config;
          const cidr = `${ip}/${ip.includes(':') ? 128 : 32}`;
          const allowlistCidrs = Array.from(new Set([...config.allowlistCidrs, cidr]));
          await writeRecord('waf.config', persistedConfig({ ...config, allowlistCidrs }));
          engine.updateConfig({ allowlistCidrs });
        }
      } else {
        result = engine.unbanIp(ip, allowlist);
        if (allowlist) {
          await writeRecord('waf.config', persistedConfig(engine.getState().config));
        }
      }
      await persistWafState('ip_unblocked', { ip, allowlist, confirmed: true });
      res.json({ ...result, ip, state: redactWafSecrets(await getWafTelemetryState()) });
    } catch (err) {
      res.status(503).json({ error: err instanceof Error ? err.message : 'Falha no desbloqueio; nenhuma confirmação foi emitida.' });
    }
  });

  app.post('/api/waf/reset', (_req, res) => {
    engine.reset();
    res.json({ state: redactWafSecrets(simulationTelemetryState()) });
  });

  app.get('/api/waf/rules.json', (req, res) => {
    if (!isInternalEngineSecret(req.get('x-waf-secret') ?? '')) {
      res.status(401).json({ error: 'Acesso interno não autorizado.' });
      return;
    }
    res.setHeader('Cache-Control', 'no-store');
    res.json({
      updatedAt: new Date().toISOString(),
      rules: engine.getDynamicRules().filter((r) => r.enabled),
    });
  });

  app.post('/api/waf/rules/apply', async (req, res) => {
    const rule = req.body?.rule as DynamicPatchRule | undefined;
    if (!rule || !rule.pattern || !rule.cveId) {
      res.status(400).json({ error: 'Regra virtual patch inválida.' });
      return;
    }
    const sandbox = await validateRuleAgainstSandbox({
      pattern: rule.pattern,
      flags: rule.flags || 'i',
      targetField: rule.targetField,
      testAttackPayload: rule.testAttackPayload,
    });
    if (!sandbox.valid || !sandbox.regressionPassed || !sandbox.attackCaught) {
      res.status(422).json({
        error: sandbox.error ?? 'Regra reprovada na sandbox de regressão ou sem deteção do ataque.',
        sandbox,
      });
      return;
    }
    const saved: DynamicPatchRule = {
      ...rule,
      enabled: true,
      regressionPassed: sandbox.regressionPassed,
      attackCaught: sandbox.attackCaught,
    };
    const updatedRules = engine.getDynamicRules().filter((item) => item.ruleId !== saved.ruleId && item.cveId !== saved.cveId);
    updatedRules.unshift(saved);
    try {
      await commitDynamicRules(updatedRules);
    } catch (err) {
      res.status(503).json({ error: err instanceof Error ? err.message : 'Motor de produção não confirmou a regra.' });
      return;
    }
    cveMonitorState.items = cveMonitorState.items.map((item) =>
      item.id === saved.cveId
        ? { ...item, coverageStatus: 'PATCH_APPLIED', proposedRule: saved }
        : item
    );
    await writeRecord('cve.items', cveMonitorState.items);
    await persistWafState('dynamic_rule_applied', { cveId: saved.cveId, ruleId: saved.ruleId });
    res.json({
      rule: saved,
      state: redactWafSecrets(await getWafTelemetryState()),
      cveState: cveMonitorState,
    });
  });

  app.post('/api/waf/rules/toggle', async (req, res) => {
    const ruleId = typeof req.body?.ruleId === 'string' ? req.body.ruleId : '';
    const enabled = req.body?.enabled === true;
    const current = engine.getDynamicRules().find((rule) => rule.ruleId === ruleId);
    if (!current) {
      res.status(404).json({ error: 'Regra não encontrada.' });
      return;
    }
    const prospectiveRules = engine.getDynamicRules().map((rule) =>
      rule.ruleId === ruleId ? { ...rule, enabled } : rule
    );
    try {
      await commitDynamicRules(prospectiveRules);
    } catch (err) {
      res.status(503).json({ error: err instanceof Error ? err.message : 'Motor de produção não confirmou a alteração.' });
      return;
    }
    const updated = prospectiveRules.find((rule) => rule.ruleId === ruleId)!;
    cveMonitorState.items = cveMonitorState.items.map((item) =>
      item.id === updated.cveId
        ? {
            ...item,
            coverageStatus: enabled ? 'PATCH_APPLIED' : 'GAP_PATCHABLE',
            proposedRule: updated,
          }
        : item
    );
    await writeRecord('cve.items', cveMonitorState.items);
    await persistWafState('dynamic_rule_toggled', { ruleId, enabled });
    res.json({ state: redactWafSecrets(await getWafTelemetryState()), cveState: cveMonitorState });
  });

  app.post('/api/waf/rules/delete', async (req, res) => {
    const ruleId = typeof req.body?.ruleId === 'string' ? req.body.ruleId : '';
    const existing = engine.getDynamicRules().find((rule) => rule.ruleId === ruleId);
    if (!existing) {
      res.status(404).json({ error: 'Regra não encontrada.' });
      return;
    }
    const prospectiveRules = engine.getDynamicRules().filter((rule) => rule.ruleId !== ruleId);
    try {
      await commitDynamicRules(prospectiveRules);
    } catch (err) {
      res.status(503).json({ error: err instanceof Error ? err.message : 'Motor de produção não confirmou a remoção.' });
      return;
    }
    await persistWafState('dynamic_rule_deleted', { ruleId });
    res.json({ removed: true, state: redactWafSecrets(await getWafTelemetryState()) });
  });

  app.get('/api/ai/config', (_req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    res.json({ selection: selectedAi, providers: getAiProvidersWithKeys(), usage: aiUsageSnapshot() });
  });

  app.post('/api/ai/config', (req, res) => {
    if (!isValidAiSelection(req.body)) {
      res.status(400).json({ error: 'Fornecedor ou modelo de IA inválido.' });
      return;
    }
    if (!isAiSelectionConfigured(req.body)) {
      res.status(400).json({ error: 'A chave API deste fornecedor não está configurada no servidor.' });
      return;
    }

    try {
      saveAiSelection(req.body);
      selectedAi = { provider: req.body.provider, model: req.body.model };
      res.setHeader('Cache-Control', 'no-store');
      res.json({ selection: selectedAi, providers: getAiProvidersWithKeys(), usage: aiUsageSnapshot() });
    } catch {
      res.status(500).json({ error: 'Não foi possível guardar a configuração do fornecedor de IA.' });
    }
  });

  app.get('/api/cve/state', (_req, res) => {
    res.json(cveMonitorState);
  });

  app.post('/api/cve/config', async (req, res) => {
    if (typeof req.body?.autoMonitorEnabled === 'boolean') {
      cveMonitorState.autoMonitorEnabled = req.body.autoMonitorEnabled;
    }
    if (typeof req.body?.autoApplyPatches === 'boolean') {
      cveMonitorState.autoApplyPatches = req.body.autoApplyPatches;
    }
    try {
      await writeRecord('cve.config', {
        autoMonitorEnabled: cveMonitorState.autoMonitorEnabled,
        autoApplyPatches: cveMonitorState.autoApplyPatches,
        schemaVersion: 2,
      });
      await persistWafState('cve_config_updated', {
        autoMonitorEnabled: cveMonitorState.autoMonitorEnabled,
        autoApplyPatches: cveMonitorState.autoApplyPatches,
      });
      res.json(cveMonitorState);
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Falha ao guardar configuração CVE.' });
    }
  });

  app.post('/api/cve/sync', async (_req, res) => {
    try {
      await syncCveCatalog();
      res.json({ cveState: cveMonitorState, state: redactWafSecrets(await getWafTelemetryState()) });
    } catch (err) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'Falha ao sincronizar feeds CVE.',
      });
    }
  });

  app.post('/api/cve/analyze', async (req, res) => {
    const cveIdRaw = typeof req.body?.cveId === 'string' ? req.body.cveId.trim().toUpperCase() : '';
    if (!cveIdRaw || !/^CVE-\d{4}-\d{4,}$/.test(cveIdRaw)) {
      res.status(400).json({ error: 'Indique um identificador CVE válido (ex: CVE-2026-142748).' });
      return;
    }

    try {
      let target = cveMonitorState.items.find((i) => i.id === cveIdRaw);
      if (!target) {
        target = await lookupSingleCve(cveIdRaw);
      }

      await reserveAiAnalysis();
      const { analyzedCve, appliedRule } = await analyzeCveAndSynthesizePatch({
        cve: target,
        activeRules: engine.getActiveRuleIds(),
        autoApply: cveMonitorState.autoApplyPatches,
        selection: selectedAi,
      });

      if (appliedRule) {
        const prospectiveRules = engine.getDynamicRules().filter((rule) => rule.ruleId !== appliedRule.ruleId && rule.cveId !== appliedRule.cveId);
        prospectiveRules.unshift(appliedRule);
        await commitDynamicRules(prospectiveRules);
      }

      const exists = cveMonitorState.items.some((i) => i.id === analyzedCve.id);
      cveMonitorState.items = exists
        ? cveMonitorState.items.map((i) => (i.id === analyzedCve.id ? analyzedCve : i))
        : [analyzedCve, ...cveMonitorState.items];
      await writeRecord('cve.items', cveMonitorState.items);
      await recordHistory('cve', 'manual_analysis', {
        cveId: analyzedCve.id,
        provider: selectedAi.provider,
        model: selectedAi.model,
        ruleApplied: Boolean(appliedRule),
      });

      res.json({
        analyzedCve,
        appliedRule: appliedRule ?? null,
        cveState: cveMonitorState,
        state: redactWafSecrets(await getWafTelemetryState()),
      });
    } catch (err) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'Falha na análise CVE com o fornecedor de IA configurado.',
      });
    }
  });

  app.get('/api/certs', (_req, res) => {
    try {
      res.json(listCertificates());
    } catch (err) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'Erro ao listar certificados.',
      });
    }
  });

  app.post('/api/certs/upload', (req, res) => {
    const rawFiles = Array.isArray(req.body?.files) ? (req.body.files as PfxUploadItem[]) : [];
    const password = typeof req.body?.password === 'string' ? req.body.password : '';
    if (rawFiles.length === 0) {
      res.status(400).json({ error: 'Selecione pelo menos um ficheiro .pfx para importar.' });
      return;
    }
    try {
      const result = importPfxBatch(rawFiles, password);
      res.json(result);
    } catch (err) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'Falha ao processar ficheiros .pfx.',
      });
    }
  });

  app.post('/api/certs/delete', (req, res) => {
    const sniKey = typeof req.body?.sniKey === 'string' ? req.body.sniKey.trim() : '';
    if (!sniKey) {
      res.status(400).json({ error: 'Domínio SNI em falta.' });
      return;
    }
    try {
      res.json(deleteCertificate(sniKey));
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Falha ao remover certificado.',
      });
    }
  });

  const isProd = process.env.NODE_ENV === 'production' && fs.existsSync(path.join(__dirname, 'dist'));

  if (isProd) {
    const distDir = path.join(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  } else {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  const port = Number(process.env.PORT) || 3000;
  const host = process.env.HOST || (process.env.NODE_ENV === 'production' ? '127.0.0.1' : '0.0.0.0');
  app.listen(port, host, () => {
    console.log(`Wafbot server listening on http://${host}:${port}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start Wafbot server:', err);
  process.exit(1);
});
