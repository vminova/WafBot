import fs from 'node:fs';
import path from 'node:path';
import { randomBytes } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { isIP } from 'node:net';
import { parse } from 'dotenv';
import { generateWafbotBundle } from '../src/lib/bundleGenerator.ts';
import { DEFAULT_WAF_CONFIG, normalizeDomainPolicyPath } from '../src/lib/wafEngine.ts';
import { deleteCertificate, importPfxBatch, listCertificates, type PfxUploadItem } from '../src/lib/certManager.ts';
import type { WafConfig, DynamicPatchRule } from '../src/types/waf.ts';

const WAF_DIR = process.env.WAFBOT_WAF_DIR || '/opt/wafbot';
const action = process.argv[2];
function validCidr(value: string): boolean {
  const [address, prefix, ...extra] = value.split('/');
  if (extra.length || isIP(address || '') === 0) return false;
  if (prefix === undefined) return true;
  const version = isIP(address || '');
  const bits = Number(prefix);
  return /^\d+$/.test(prefix) && Number.isInteger(bits) && bits >= 0 && bits <= (version === 4 ? 32 : 128);
}

function validateConfig(input: unknown): Partial<WafConfig> {
  if (!input || typeof input !== 'object' || Array.isArray(input)) throw new Error('Configuração inválida.');
  const source = input as Record<string, unknown>;
  const patch: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(source)) {
    if (!Object.hasOwn(DEFAULT_WAF_CONFIG, key) || key === 'internalSecretToken' || key === 'snmpCommunity') throw new Error('Campo não permitido na configuração privilegiada.');
    const defaultValue = DEFAULT_WAF_CONFIG[key as keyof WafConfig];
    if (typeof value !== typeof defaultValue) throw new Error(`Tipo inválido para ${key}.`);
    if (typeof value === 'number' && !Number.isFinite(value)) throw new Error(`Número inválido para ${key}.`);
    if (typeof value === 'string' && (value.length > 512 || /[\u0000-\u001f\u007f]/.test(value))) throw new Error(`Texto inválido para ${key}.`);
    patch[key] = value;
  }
  for (const key of ['wanIp1', 'wanIp2', 'wafVip1', 'wafVip2', 'iisIp', 'iis2Ip', 'wafLxcIp'] as const) {
    const value = patch[key];
    if (value !== undefined && (typeof value !== 'string' || isIP(value) === 0)) throw new Error(`IP inválido: ${key}.`);
  }
  for (const key of ['iis1Port', 'iis2Port', 'natPort1', 'natPort2', 'snmpPort'] as const) {
    const value = patch[key];
    if (value !== undefined && (!Number.isInteger(value) || Number(value) < 1 || Number(value) > 65535)) throw new Error(`Porta inválida: ${key}.`);
  }
  for (const key of ['iis1Protocol', 'iis2Protocol'] as const) {
    const value = patch[key];
    if (value !== undefined && value !== 'http' && value !== 'https') throw new Error(`Protocolo inválido: ${key}.`);
  }
  if (patch.adminLanCidr !== undefined && (typeof patch.adminLanCidr !== 'string' || !validCidr(patch.adminLanCidr))) throw new Error('CIDR administrativo inválido.');
  if (patch.engineTimeoutMs !== undefined && (!Number.isInteger(patch.engineTimeoutMs) || Number(patch.engineTimeoutMs) < 100 || Number(patch.engineTimeoutMs) > 2000)) throw new Error('Timeout inválido.');
  if (patch.internalProxyVerifyTls === false) throw new Error('A validação TLS não pode ser desativada.');
  if (patch.internalCaPath !== undefined && (typeof patch.internalCaPath !== 'string' || !/^\/[a-zA-Z0-9._/-]+$/.test(patch.internalCaPath))) throw new Error('Caminho de CA inválido.');
  if (patch.domain !== undefined && (typeof patch.domain !== 'string' || !/^[a-z0-9.-]{1,253}$/i.test(patch.domain))) throw new Error('Domínio inválido.');
  if (patch.email !== undefined && (typeof patch.email !== 'string' || patch.email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(patch.email))) throw new Error('Email inválido.');
  if (patch.pfsenseAlias !== undefined && (typeof patch.pfsenseAlias !== 'string' || !/^[a-z0-9_.-]{1,64}$/i.test(patch.pfsenseAlias))) throw new Error('Alias inválido.');
  for (const key of ['pfsenseUrl', 'crowdsecLapiUrl'] as const) {
    const value = patch[key];
    if (value !== undefined) {
      let parsed: URL;
      try {
        parsed = new URL(String(value));
      } catch {
        throw new Error(`URL inválido: ${key}.`);
      }
      if (!['http:', 'https:'].includes(parsed.protocol) || parsed.username || parsed.password || /[\'"`]/.test(String(value))) throw new Error(`URL inválido: ${key}.`);
    }
  }
  for (const key of ['blockThreshold', 'crowdsecSyncSeconds', 'nginxRateLimitRps', 'nginxMaxBodyMb', 'maxPfsenseAliasIps', 'minWarmupSamples', 'banTtlSeconds'] as const) {
    const value = patch[key];
    if (value !== undefined && (!Number.isFinite(value) || Number(value) < 0)) throw new Error(`Valor fora dos limites: ${key}.`);
  }
  if (patch.domainPolicies !== undefined) {
    if (!Array.isArray(patch.domainPolicies) || patch.domainPolicies.length > 64) throw new Error('Políticas de domínio fora dos limites.');
    const validModes = new Set(['inherit', 'shadow', 'block', 'bypass_ml']);
    patch.domainPolicies = patch.domainPolicies.map((item) => {
      if (!item || typeof item !== 'object' || Array.isArray(item)) throw new Error('Política de domínio inválida.');
      const policy = item as Record<string, unknown>;
      const pattern = typeof policy.domainPattern === 'string' ? policy.domainPattern.trim().toLowerCase() : '';
      const pathPrefix = typeof policy.pathPrefix === 'string' ? policy.pathPrefix.trim() || '/' : '/';
      const mode = policy.mode;
      const normalizedPrefix = normalizeDomainPolicyPath(pathPrefix);
      if (!/^(\*|\*\.[a-z0-9.-]+|[a-z0-9.-]+)$/.test(pattern) || pattern.length > 253 ||
        !normalizedPrefix || pathPrefix.length > 256 || !validModes.has(String(mode)) ||
        (policy.blockThreshold !== undefined && (typeof policy.blockThreshold !== 'number' || policy.blockThreshold < 0.4 || policy.blockThreshold > 0.98))) {
        throw new Error('Política de domínio inválida.');
      }
      return { id: String(policy.id || '').slice(0, 64), domainPattern: pattern, pathPrefix: normalizedPrefix, mode, blockThreshold: policy.blockThreshold, enabled: policy.enabled !== false };
    });
  }
  if (patch.allowlistCidrs !== undefined && (!Array.isArray(patch.allowlistCidrs) || patch.allowlistCidrs.length > 2000 || patch.allowlistCidrs.some((value) => typeof value !== 'string' || !validCidr(value)))) {
    throw new Error('Allowlist inválida.');
  }
  return patch as Partial<WafConfig>;
}


function validateRules(input: unknown): DynamicPatchRule[] {
  if (!Array.isArray(input) || input.length > 500) throw new Error('Lista de regras fora dos limites.');
  return input.map((value) => {
    if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('Regra dinâmica inválida.');
    const rule = value as Record<string, unknown>;
    if (typeof rule.ruleId !== 'string' || rule.ruleId.length > 128 || typeof rule.cveId !== 'string' || rule.cveId.length > 64 ||
      typeof rule.label !== 'string' || rule.label.length > 256 || typeof rule.pattern !== 'string' || rule.pattern.length < 4 || rule.pattern.length > 512 ||
      typeof rule.flags !== 'string' || !/^[imsu]*$/.test(rule.flags) || !['url', 'body', 'headers', 'all'].includes(String(rule.targetField)) ||
      typeof rule.weight !== 'number' || !Number.isFinite(rule.weight) || rule.weight < 0 || rule.weight > 1 || typeof rule.enabled !== 'boolean') {
      throw new Error('Campos de regra dinâmica inválidos.');
    }
    if (!rule.testAttackPayload || typeof rule.testAttackPayload !== 'object' || Array.isArray(rule.testAttackPayload)) throw new Error('Payload de validação da regra inválido.');
    return rule as unknown as DynamicPatchRule;
  });
}

async function readPayload(): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of process.stdin) {
    const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    size += buffer.length;
    if (size > 32 * 1024 * 1024) throw new Error('Payload excede o limite permitido.');
    chunks.push(buffer);
  }
  if (chunks.length === 0) return {};
  const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8')) as unknown;
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('Payload inválido.');
  return parsed as Record<string, unknown>;
}

function writeAtomic(filePath: string, content: string, mode: number): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o755 });
  const temporaryPath = `${filePath}.${process.pid}.${randomBytes(6).toString('hex')}.tmp`;
  try {
    fs.writeFileSync(temporaryPath, content, { encoding: 'utf8', flag: 'wx', mode });
    fs.renameSync(temporaryPath, filePath);
  } catch (error) {
    try {
      fs.unlinkSync(temporaryPath);
    } catch {
    }
    throw error;
  }
}

function applyTopology(payload: Record<string, unknown>) {
  const configPatch = validateConfig(payload.config);
  const savedConfigPath = path.join(WAF_DIR, 'wafbot.config.json');
  const secretEnvironment = parse(fs.readFileSync(path.join(WAF_DIR, '.internal-secret.env'), 'utf8'));
  const environment = parse(fs.readFileSync(path.join(WAF_DIR, '.env'), 'utf8'));
  const secret = secretEnvironment.INTERNAL_SECRET || '';
  if (Buffer.byteLength(secret) < 32) throw new Error('Segredo interno não configurado.');
  const config = {
    ...DEFAULT_WAF_CONFIG,
    ...configPatch,
    internalSecretToken: secret,
    snmpCommunity: environment.SNMP_COMMUNITY || DEFAULT_WAF_CONFIG.snmpCommunity,
    internalProxyVerifyTls: true,
  } as WafConfig;
  const rules = validateRules(payload.rules);
  const files = generateWafbotBundle(config, rules);
  const nginxConfig = files.find((file) => file.path === 'nginx/nginx.conf')?.content;
  const wafLua = files.find((file) => file.path === 'nginx/waf.lua')?.content;
  if (!nginxConfig || !wafLua) throw new Error('Bundle OpenResty inválido.');
  const bundleConfigPath = path.join(WAF_DIR, 'nginx/nginx.conf');
  const wafLuaPath = path.join(WAF_DIR, 'nginx/waf.lua');
  const activeConfigPath = '/usr/local/openresty/nginx/conf/nginx.conf';
  const paths = [bundleConfigPath, wafLuaPath, activeConfigPath, savedConfigPath];
  const oldContents = paths.map((filePath) => fs.existsSync(filePath) ? fs.readFileSync(filePath, 'utf8') : null);
  const { internalSecretToken: _internalSecretToken, snmpCommunity: _snmpCommunity, ...safeConfig } = config;
  const newContents = [nginxConfig, wafLua, nginxConfig, `${JSON.stringify(safeConfig, null, 2)}\n`];
  const backupDirectory = path.join('/var/backups/wafbot-updates', `topology-${Date.now()}-${randomBytes(4).toString('hex')}`);
  fs.mkdirSync(backupDirectory, { recursive: true, mode: 0o700 });
  paths.forEach((filePath, index) => {
    if (oldContents[index] !== null) fs.writeFileSync(path.join(backupDirectory, `${index}.conf`), oldContents[index]!, { mode: 0o600 });
  });
  try {
    paths.forEach((filePath, index) => writeAtomic(filePath, newContents[index]!, filePath === savedConfigPath ? 0o640 : 0o644));
    execFileSync('chown', ['root:wafbot-ui', savedConfigPath], { stdio: 'pipe' });
    execFileSync('chown', ['-R', 'root:wafbot-openresty', '/etc/ai-waf/certs'], { stdio: 'pipe' });
    execFileSync('find', ['/etc/ai-waf/certs', '-type', 'd', '-exec', 'chmod', '0750', '{}', '+'], { stdio: 'pipe' });
    execFileSync('find', ['/etc/ai-waf/certs', '-type', 'f', '-name', 'privkey.pem', '-exec', 'chmod', '0640', '{}', '+'], { stdio: 'pipe' });
    execFileSync('openresty', ['-t'], { stdio: 'pipe', timeout: 15_000 });
    execFileSync('systemctl', ['reload', 'openresty'], { stdio: 'pipe', timeout: 15_000 });
  } catch (error) {
    paths.forEach((filePath, index) => {
      if (oldContents[index] === null) fs.rmSync(filePath, { force: true });
      else writeAtomic(filePath, oldContents[index]!, filePath === savedConfigPath ? 0o640 : 0o644);
    });
    try {
      execFileSync('chown', ['root:wafbot-ui', savedConfigPath], { stdio: 'pipe' });
      execFileSync('systemctl', ['reload', 'openresty'], { stdio: 'pipe', timeout: 15_000 });
    } catch {
    }
    throw new Error(`Aplicação falhou; configuração anterior restaurada: ${error instanceof Error ? error.message : 'erro desconhecido'}`);
  }
  return { applied: true };
}


async function main() {
  const payload = await readPayload();
  let result: unknown;
  if (action === 'topology-apply') {
    result = applyTopology(payload);
  } else if (action === 'cert-list') {
    result = listCertificates();
  } else if (action === 'cert-import') {
    if (!Array.isArray(payload.files) || payload.files.length < 1 || payload.files.length > 50 || typeof payload.password !== 'string') {
      throw new Error('Pedido de importação de certificados inválido.');
    }
    const files = payload.files as PfxUploadItem[];
    if (files.some((file) => typeof file.filename !== 'string' || typeof file.contentBase64 !== 'string' || file.contentBase64.length > 16 * 1024 * 1024)) {
      throw new Error('Ficheiro de certificado excede os limites permitidos.');
    }
    result = importPfxBatch(files, payload.password);
  } else if (action === 'cert-delete') {
    if (typeof payload.sniKey !== 'string') throw new Error('Domínio SNI inválido.');
    result = deleteCertificate(payload.sniKey);
  } else {
    throw new Error('Operação privilegiada não permitida.');
  }
  process.stdout.write(`${JSON.stringify(result)}\n`);
}

main().catch((error) => {
  process.stderr.write(`${error instanceof Error ? error.message : 'Falha na operação privilegiada.'}\n`);
  process.exitCode = 1;
});
