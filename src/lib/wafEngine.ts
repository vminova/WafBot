import { Worker } from 'node:worker_threads';
import type {
  ActionDecision,
  BannedIpEntry,
  DomainPolicyOverride,
  DynamicPatchRule,
  EvasionMatch,
  SnmpTrapEntry,
  WafConfig,
  WafFeatures,
  WafInspectionEvent,
  WafTelemetryState,
} from '../types/waf.ts';

export const DEFAULT_WAF_CONFIG: WafConfig = {
  wafLxcIp: '10.0.100.10',
  wafVip1: '10.0.100.11',
  wafVip2: '10.0.100.12',
  wanIp1: '198.51.100.10',
  wanIp2: '203.0.113.10',
  adminLanCidr: '10.0.100.0/24',
  natPort1: 443,
  iisIp: '10.0.100.15',
  iis1Port: 443,
  iis1Protocol: 'https',
  natPort2: 443,
  iis2Ip: '10.0.100.16',
  iis2Port: 443,
  iis2Protocol: 'https',
  domain: 'portal.empresa.pt',
  email: 'secops@empresa.pt',
  blockThreshold: 0.78,
  shadowMode: true,
  minWarmupSamples: 25,
  banTtlSeconds: 1800,
  protectPrivateIps: true,
  allowlistCidrs: ['127.0.0.1/32', '10.0.100.254/32', '10.0.100.0/24'],
  snmpEnabled: true,
  snmpHost: '10.0.100.50',
  snmpPort: 162,
  snmpCommunity: 'ai-waf-alerts',
  pfsenseEnabled: true,
  pfsenseUrl: 'https://10.0.100.254',
  pfsenseApiVersion: 'v2',
  pfsenseAlias: 'AI_WAF_BLOCKLIST',
  pfsenseVerifyTls: true,
  maxPfsenseAliasIps: 1500,
  failOpenOnTimeout: false,
  engineTimeoutMs: 350,
  internalProxyVerifyTls: true,
  internalCaPath: '/etc/ssl/certs/ca-certificates.crt',
  domainPolicies: [],
  nginxRateLimitRps: 30,
  nginxMaxBodyMb: 16,
  internalSecretToken: '',
  crowdsecEnabled: false,
  crowdsecLapiUrl: 'http://127.0.0.1:8080',
  crowdsecSyncSeconds: 15,
  crowdsecBlockOnCapi: true,
};

export function calcEntropy(text: string): number {
  if (!text) return 0;
  const len = text.length;
  const counts = new Map<string, number>();
  for (let i = 0; i < len; i++) {
    const ch = text[i];
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return Number(entropy.toFixed(4));
}

function safeDecode(value: string, rounds = 2): string {
  let current = value;
  for (let i = 0; i < rounds; i++) {
    try {
      const next = decodeURIComponent(current);
      if (next === current) break;
      current = next;
    } catch {
      break;
    }
  }
  return current;
}

const HTML_NAMED_ENTITIES: Record<string, string> = {
  lt: '<',
  gt: '>',
  amp: '&',
  quot: '"',
  apos: "'",
};

function decodeHtmlEntities(value: string): string {
  return value
    .replace(/&#x([0-9a-fA-F]+);?/g, (_, hex) => {
      const code = Number.parseInt(hex, 16);
      return Number.isFinite(code) && code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : '';
    })
    .replace(/&#([0-9]+);?/g, (_, dec) => {
      const code = Number.parseInt(dec, 10);
      return Number.isFinite(code) && code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : '';
    })
    .replace(/&(lt|gt|amp|quot|apos);/gi, (full, name) => HTML_NAMED_ENTITIES[name.toLowerCase()] ?? full);
}

function normalizeForInspection(value: string, rounds = 3): string {
  if (!value) return '';
  let current = safeDecode(value.slice(0, 70_000), rounds);
  current = decodeHtmlEntities(current);
  current = current.replace(/\\u00([0-9a-fA-F]{2})/g, (_, hex) =>
    String.fromCharCode(Number.parseInt(hex, 16))
  );
  current = current.replace(/\\x([0-9a-fA-F]{2})/g, (_, hex) =>
    String.fromCharCode(Number.parseInt(hex, 16))
  );
  current = current.replace(/\/\*!(?:\d+)?([\s\S]*?)\*\//g, ' $1 ');
  current = current.replace(/\/\*[\s\S]*?\*\//g, ' ');
  return current;
}

const BODY_HEAD_LIMIT = 49_152;
const BODY_TAIL_LIMIT = 16_384;
const BODY_FULL_LIMIT = BODY_HEAD_LIMIT + BODY_TAIL_LIMIT;

function sampleBody64k(body: string): string {
  if (!body || body.length <= BODY_FULL_LIMIT) return body;
  return `${body.slice(0, BODY_HEAD_LIMIT)}\n...WAF_TRUNCATED...\n${body.slice(-BODY_TAIL_LIMIT)}`;
}

const AUTH_PATH_REGEX = /\/(?:login|signin|sign-in|logon|auth|account\/login|token|oauth|admin)(?:\.[a-z0-9]+)?(?:$|[/?])/i;

interface EvasionRule {
  id: string;
  label: string;
  weight: number;
  category: EvasionMatch['category'];
  test: (rawUrl: string, decodedUrl: string, body: string, headersText: string) => string | null;
}

const EVASION_RULES: EvasionRule[] = [
  {
    id: 'IIS-UNICODE-U00',
    label: 'IIS Overlong Unicode (%u00XX)',
    weight: 0.45,
    category: 'IIS_EVASION',
    test: (rawUrl) => {
      const m = rawUrl.match(/%u00[0-9a-f]{2}/i);
      return m ? m[0] : null;
    },
  },
  {
    id: 'IIS-DOUBLE-ENCODE',
    label: 'Dupla Codificação (%25XX)',
    weight: 0.42,
    category: 'IIS_EVASION',
    test: (rawUrl) => {
      const m = rawUrl.match(/%25(?:2e|2f|5c|00|3b)/i);
      return m ? m[0] : null;
    },
  },
  {
    id: 'IIS-SEMICOLON-BYPASS',
    label: 'Bypass Ponto-e-Vírgula IIS (;.)',
    weight: 0.45,
    category: 'IIS_EVASION',
    test: (rawUrl) => {
      const m = rawUrl.match(/;\.(?:js|css|png|jpg|gif|ico|svg)\//i);
      return m ? m[0] : null;
    },
  },
  {
    id: 'IIS-PATH-EQUIV-BYPASS',
    label: 'Equivalência de Caminho / Bypass Auth IIS (CVE-2026-105519)',
    weight: 0.52,
    category: 'IIS_EVASION',
    test: (rawUrl, decodedUrl, _body, headersText) => {
      const pathOnly = rawUrl.split('?')[0] ?? rawUrl;
      const decodedPath = decodedUrl.split('?')[0] ?? decodedUrl;
      const m =
        pathOnly.match(/(?:%5c|\\|\/\.\.?\/|\/[^/]+\.\s*\/|;\/)/i) ||
        decodedPath.match(/(?:\\|\/\.\.?\/|\/[^/]+\.\s*\/|;\/)/i) ||
        headersText.match(/(?:x-original-url|x-rewrite-url)\s*:/i);
      return m ? m[0] : null;
    },
  },
  {
    id: 'ASPNET-DYNAMIC-COMPILE-RCE',
    label: 'Injeção ASP.NET / NemesIIS RCE (CVE-2026-142748)',
    weight: 0.65,
    category: 'INJECTION',
    test: (rawUrl, decodedUrl, body, headersText) => {
      const target = `${rawUrl} ${decodedUrl} ${body} ${headersText}`;
      const m = target.match(
        /(?:<%@?\s*(?:page|assembly|import)|runat\s*=\s*["']?server|compileroptions\s*=|system\.diagnostics\.process|assembly\.load|objectdataprovider|typeconfusedelegate|binaryformatter|cmd\.exe\s*\/c)/i
      );
      return m ? m[0] : null;
    },
  },
  {
    id: 'HTTP-RANGE-ABUSE',
    label: 'Cabeçalho Range Anómalo / HTTP.sys Leak (CVE-2026-145705)',
    weight: 0.55,
    category: 'IIS_EVASION',
    test: (_rawUrl, _decodedUrl, _body, headersText) => {
      const rangeMatch = headersText.match(/range\s*:\s*bytes=([^\n]+)/i);
      if (!rangeMatch) return null;
      const spec = rangeMatch[1];
      const commaCount = (spec.match(/,/g) ?? []).length;
      if (commaCount >= 4 || /-\d+-\d+|\d{10,}/.test(spec)) {
        return `Range: bytes=${spec.slice(0, 40)}`;
      }
      return null;
    },
  },
  {
    id: 'IIS-NTFS-ADS',
    label: 'NTFS Alternate Data Stream (::$DATA)',
    weight: 0.55,
    category: 'IIS_EVASION',
    test: (rawUrl, decodedUrl) => {
      const m = (rawUrl + ' ' + decodedUrl).match(/::\$data/i);
      return m ? m[0] : null;
    },
  },
  {
    id: 'IIS-SHORTNAME-TILDE',
    label: 'Enumeração IIS 8.3 Shortname (~1)',
    weight: 0.35,
    category: 'IIS_EVASION',
    test: (rawUrl) => {
      const m = rawUrl.match(/~[1-4](?:\*|\.|\/|$)/i);
      return m ? m[0] : null;
    },
  },
  {
    id: 'IIS-PATH-TRAVERSAL',
    label: 'Path Traversal (../ ou ..\\)',
    weight: 0.42,
    category: 'PATH_TRAVERSAL',
    test: (rawUrl, decodedUrl) => {
      const m = (rawUrl + ' ' + decodedUrl).match(/(?:\.\.[/\\]|%2e%2e[%2f%5c])/i);
      return m ? m[0] : null;
    },
  },
  {
    id: 'IIS-SENSITIVE-FILES',
    label: 'Acesso a Ficheiros Críticos IIS (.config/.asax/axd)',
    weight: 0.52,
    category: 'CONFIG_EXPOSURE',
    test: (rawUrl, decodedUrl) => {
      const m = (rawUrl + ' ' + decodedUrl).match(
        /(?:web\.config|machine\.config|global\.asax|trace\.axd|elmah\.axd|aspnet_client\/system_web)/i
      );
      return m ? m[0] : null;
    },
  },
  {
    id: 'WEB-INJECTION-SQLI',
    label: 'Injeção SQL / Stacked / Time-Based',
    weight: 0.48,
    category: 'INJECTION',
    test: (rawUrl, decodedUrl, body, headersText) => {
      const target = `${rawUrl} ${decodedUrl} ${body} ${headersText}`;
      const m = target.match(
        /(?:union\s+(?:all\s+)?select|waitfor\s+delay|pg_sleep\s*\(|sleep\s*\(\s*\d+|benchmark\s*\(|xp_cmdshell|sp_executesql|;\s*(?:exec|execute|drop\s+table|alter\s+table|shutdown)\b|information_schema\.(?:tables|columns)|convert\s*\(\s*int\s*,|(?:'|\b)or\s+['"]?\d+['"]?\s*=\s*['"]?\d+|\bor\s+1\s*=\s*1\b)/i
      );
      return m ? m[0] : null;
    },
  },
  {
    id: 'WEB-INJECTION-XSS',
    label: 'XSS (<script>/<svg>/Event Handler/URI)',
    weight: 0.48,
    category: 'INJECTION',
    test: (rawUrl, decodedUrl, body, headersText) => {
      const target = `${rawUrl} ${decodedUrl} ${body} ${headersText}`;
      const m = target.match(
        /(?:<(?:script|svg|iframe|object|embed)[\s>/]|\bon(?:error|load|mouseover|focus|click|pointerenter)\s*=|(?:javascript|vbscript):|data:text\/html)/i
      );
      return m ? m[0] : null;
    },
  },
  {
    id: 'WEB-XXE-SSRF-SSTI-RCE',
    label: 'XXE / SSRF Metadata / SSTI / JNDI / PowerShell',
    weight: 0.55,
    category: 'INJECTION',
    test: (rawUrl, decodedUrl, body, headersText) => {
      const target = `${rawUrl} ${decodedUrl} ${body} ${headersText}`;
      const m = target.match(
        /(?:<!(?:doctype|entity)[^>]*(?:system|public)\b|(?:file|php|gopher|dict):\/\/|169\.254\.169\.254|\{\{[^}]{1,120}(?:__class__|__mro__|cycler|joiner|lipsum|config\.items)[^}]{0,120}\}\}|\$\{jndi:|powershell\s+-e)/i
      );
      return m ? m[0] : null;
    },
  },
  {
    id: 'IIS-VIEWSTATE-UNPROTECTED',
    label: 'Desserialização Suspeita em __VIEWSTATE',
    weight: 0.48,
    category: 'INJECTION',
    test: (_rawUrl, decodedUrl, body) => {
      const target = `${decodedUrl} ${body}`;
      const m = target.match(/__VIEWSTATE=(?:\/wEPDwULLTE|AAEAAAD\/\/\/\/\/)/i);
      return m ? m[0] : null;
    },
  },
];

export function detectIisEvasion(
  url: string,
  body = '',
  headers: Record<string, string> = {},
  dynamicRules: DynamicPatchRule[] = []
): { boost: number; matches: EvasionMatch[] } {
  const decodedUrl = safeDecode(url, 3);
  const normUrl = normalizeForInspection(url, 3);
  const sampledBody = sampleBody64k(body);
  const normBody = normalizeForInspection(sampledBody, 2);
  const headersText = Object.entries(headers)
    .map(([k, v]) => `${k}: ${v}`)
    .join('\n');
  const normHeaders = normalizeForInspection(headersText, 2);
  const combinedUrl = `${url} ${normUrl}`;
  const combinedBody = `${sampledBody} ${normBody}`;
  const combinedHeaders = `${headersText} ${normHeaders}`;

  const matches: EvasionMatch[] = [];
  let sumWeight = 0;

  for (const rule of EVASION_RULES) {
    const token = rule.test(combinedUrl, decodedUrl, combinedBody, combinedHeaders);
    if (token) {
      matches.push({
        ruleId: rule.id,
        label: rule.label,
        weight: rule.weight,
        matchedToken: token,
        category: rule.category,
      });
      sumWeight += rule.weight;
    }
  }

  for (const dyn of dynamicRules) {
    if (!dyn.enabled) continue;
    try {
      const rx = new RegExp(dyn.pattern, dyn.flags || 'i');
      const target =
        dyn.targetField === 'url'
          ? `${url} ${decodedUrl} ${normUrl}`
          : dyn.targetField === 'body'
          ? combinedBody
          : dyn.targetField === 'headers'
          ? combinedHeaders
          : `${url} ${decodedUrl} ${normUrl} ${combinedBody} ${combinedHeaders}`;
      const m = target.match(rx);
      if (m) {
        matches.push({
          ruleId: dyn.ruleId,
          label: `${dyn.label} (${dyn.cveId})`,
          weight: dyn.weight,
          matchedToken: m[0],
          category: 'IIS_EVASION',
        });
        sumWeight += dyn.weight;
      }
    } catch {
      // Ignore malformed dynamic regex safely
    }
  }

  return {
    boost: Number(Math.min(sumWeight, 0.85).toFixed(4)),
    matches,
  };
}

const LEGITIMATE_REGRESSION_SAMPLES: Array<{
  url: string;
  body: string;
  headers: Record<string, string>;
}> = [
  { url: '/', body: '', headers: {} },
  { url: '/login.aspx', body: '', headers: {} },
  {
    url: '/login.aspx?ReturnUrl=%2Fpainel.aspx',
    body: '__VIEWSTATE=dDwtMTI4&txtUser=maria',
    headers: { 'User-Agent': 'Mozilla/5.0' },
  },
  { url: '/Content/site.css', body: '', headers: { Range: 'bytes=0-1023' } },
  { url: '/api/v1/clientes?pagina=1&ordem=asc', body: '', headers: {} },
  { url: '/faturas/consultar.aspx?ano=2026', body: 'id=42', headers: {} },
];

export async function validateRuleAgainstSandbox(rule: {
  pattern: string;
  flags?: string;
  targetField: DynamicPatchRule['targetField'];
  testAttackPayload: DynamicPatchRule['testAttackPayload'];
}): Promise<{ valid: boolean; regressionPassed: boolean; attackCaught: boolean; error?: string }> {
  const cleaned = rule.pattern.trim();
  const flags = rule.flags || 'i';
  if (cleaned.length < 4 || cleaned.length > 512 || !/^[imsu]*$/.test(flags)) {
    return {
      valid: false,
      regressionPassed: false,
      attackCaught: false,
      error: 'Padrão regex ou flags fora dos limites permitidos.',
    };
  }

  const source = `
    const { parentPort, workerData } = require('node:worker_threads');
    try {
      const regex = new RegExp(workerData.pattern, workerData.flags);
      if (regex.test('')) {
        parentPort.postMessage({ valid: false, regressionPassed: false, attackCaught: false, error: 'Regex faz match com string vazia.' });
      } else {
        const pickTarget = (sample) => {
          let decoded = sample.url;
          for (let index = 0; index < 3; index += 1) {
            try {
              const next = decodeURIComponent(decoded);
              if (next === decoded) break;
              decoded = next;
            } catch {
              break;
            }
          }
          const headers = Object.entries(sample.headers).map(([key, value]) => key + ': ' + value).join('\\n');
          if (workerData.targetField === 'url') return sample.url + ' ' + decoded;
          if (workerData.targetField === 'body') return sample.body;
          if (workerData.targetField === 'headers') return headers;
          return sample.url + ' ' + decoded + ' ' + sample.body + ' ' + headers;
        };
        const regressionPassed = workerData.samples.every((sample) => !regex.test(pickTarget(sample)));
        const attackCaught = regex.test(pickTarget(workerData.attack));
        parentPort.postMessage({
          valid: true,
          regressionPassed,
          attackCaught,
          error: !regressionPassed ? 'A regra disparou um falso positivo na suite legítima ASP.NET/IIS.' : !attackCaught ? 'A regra não detetou o payload de ataque de validação.' : undefined,
        });
      }
    } catch (error) {
      parentPort.postMessage({ valid: false, regressionPassed: false, attackCaught: false, error: error instanceof Error ? error.message : 'Regex inválida' });
    }
  `;

  const worker = new Worker(source, {
    eval: true,
    workerData: {
      pattern: cleaned,
      flags,
      targetField: rule.targetField,
      samples: LEGITIMATE_REGRESSION_SAMPLES,
      attack: {
        url: rule.testAttackPayload.url || '/',
        body: rule.testAttackPayload.body || '',
        headers: rule.testAttackPayload.headers || {},
      },
    },
  });

  return new Promise((resolve) => {
    let finished = false;
    const finish = (result: { valid: boolean; regressionPassed: boolean; attackCaught: boolean; error?: string }) => {
      if (finished) return;
      finished = true;
      clearTimeout(timeout);
      void worker.terminate();
      resolve(result);
    };
    const timeout = setTimeout(() => finish({
      valid: false,
      regressionPassed: false,
      attackCaught: false,
      error: 'A regex excedeu o limite de execução da sandbox.',
    }), 100);
    worker.once('message', finish);
    worker.once('error', () => finish({
      valid: false,
      regressionPassed: false,
      attackCaught: false,
      error: 'Falha ao executar a regex isolada.',
    }));
    worker.once('exit', (code) => {
      if (code !== 0 && !finished) finish({
        valid: false,
        regressionPassed: false,
        attackCaught: false,
        error: 'A sandbox de regex terminou inesperadamente.',
      });
    });
  });
}

function ipToUint32(ip: string): number | null {
  const parts = ip.trim().split('.');
  if (parts.length !== 4) return null;
  let result = 0;
  for (const part of parts) {
    if (!/^\d+$/.test(part)) return null;
    const num = Number(part);
    if (num < 0 || num > 255) return null;
    result = (result << 8) | num;
  }
  return result >>> 0;
}

export function isIpInCidr(ip: string, cidr: string): boolean {
  const ipNum = ipToUint32(ip);
  if (ipNum === null) return false;
  const [netStr, prefixStr] = cidr.trim().split('/');
  const netNum = ipToUint32(netStr);
  if (netNum === null) return false;
  const prefix = prefixStr !== undefined ? Number(prefixStr) : 32;
  if (Number.isNaN(prefix) || prefix < 0 || prefix > 32) return false;
  const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
  return (ipNum & mask) === (netNum & mask);
}

export function isPrivateOrReservedIp(ip: string): boolean {
  const reserved = [
    '127.0.0.0/8',
    '10.0.0.0/8',
    '172.16.0.0/12',
    '192.168.0.0/16',
    '169.254.0.0/16',
  ];
  return reserved.some((cidr) => isIpInCidr(ip, cidr));
}

export function normalizeDomainPolicyPath(url: string): string | null {
  const rawPath = (url || '/').split('?', 1)[0] || '/';
  if (!rawPath.startsWith('/') || rawPath.length > 4096 || /%(?:2f|5c)/i.test(rawPath)) return null;
  if (/%(?![0-9a-f]{2})/i.test(rawPath)) return null;
  try {
    const decodedPath = decodeURIComponent(rawPath);
    if (decodedPath.includes('%') || /[\\?#\u0000-\u001f\u007f]/.test(decodedPath)) return null;
    if (decodedPath.includes('//') || decodedPath.split('/').some((segment) => segment === '.' || segment === '..')) return null;
    return decodedPath.toLowerCase();
  } catch {
    return null;
  }
}

export function matchDomainPolicy(
  host: string,
  url: string,
  policies: DomainPolicyOverride[] = []
): DomainPolicyOverride | null {
  const hostname = (host || '').trim().toLowerCase().split(':')[0] ?? '';
  const reqPath = normalizeDomainPolicyPath(url);
  if (!reqPath) return null;
  let bestPolicy: DomainPolicyOverride | null = null;
  let bestDomainScore = -1;
  let bestPrefixLen = -1;

  for (const policy of policies) {
    if (!policy.enabled) continue;
    const pattern = (policy.domainPattern || '').trim().toLowerCase();
    if (!pattern) continue;

    let domainScore = -1;
    if (pattern === '*') {
      domainScore = 1;
    } else if (pattern.startsWith('*.')) {
      const suffix = pattern.slice(2);
      if (suffix && (hostname === suffix || hostname.endsWith(`.${suffix}`))) {
        domainScore = 2 + suffix.length;
      }
    } else if (hostname === pattern) {
      domainScore = 1000 + pattern.length;
    }
    if (domainScore < 0) continue;

    const prefix = normalizeDomainPolicyPath(policy.pathPrefix.trim() || '/');
    if (!prefix) continue;
    const pathMatches =
      prefix === '/' ||
      reqPath === prefix ||
      reqPath.startsWith(prefix.endsWith('/') ? prefix : `${prefix}/`);
    if (!pathMatches) continue;

    if (
      domainScore > bestDomainScore ||
      (domainScore === bestDomainScore && prefix.length > bestPrefixLen)
    ) {
      bestPolicy = policy;
      bestDomainScore = domainScore;
      bestPrefixLen = prefix.length;
    }
  }

  return bestPolicy;
}

export function isAllowlistedIp(ip: string, config: WafConfig): boolean {
  if (config.allowlistCidrs.some((cidr) => isIpInCidr(ip, cidr))) {
    return true;
  }
  if (config.protectPrivateIps && isPrivateOrReservedIp(ip)) {
    return true;
  }
  return false;
}

interface FeatureStats {
  min: number;
  max: number;
  mean: number;
  m2: number;
}

/**
 * Deterministic online anomaly scorer inspired by River's MinMaxScaler + HalfSpaceTrees.
 * Maintains online feature statistics and scores deviations across multi-dimensional feature bounds.
 */
class OnlineAnomalyScorer {
  private samples = 0;
  private stats: Record<keyof WafFeatures, FeatureStats> = {
    urlLen: { min: 1, max: 40, mean: 14, m2: 120 },
    params: { min: 0, max: 2, mean: 0.4, m2: 2 },
    entropy: { min: 0, max: 4.1, mean: 2.9, m2: 4 },
    bodyLen: { min: 0, max: 512, mean: 40, m2: 5000 },
    err5m: { min: 0, max: 2, mean: 0.2, m2: 1 },
    rate10s: { min: 1, max: 8, mean: 2.5, m2: 12 },
  };

  getSamplesLearned(): number {
    return this.samples;
  }

  scoreOne(features: WafFeatures): number {
    const keys: (keyof WafFeatures)[] = ['urlLen', 'params', 'entropy', 'bodyLen', 'err5m', 'rate10s'];
    let deviationSum = 0;
    const weights: Record<keyof WafFeatures, number> = {
      urlLen: 0.18,
      params: 0.12,
      entropy: 0.22,
      bodyLen: 0.10,
      err5m: 0.20,
      rate10s: 0.18,
    };

    for (const k of keys) {
      const s = this.stats[k];
      const val = features[k];
      const range = Math.max(s.max - s.min, 1);
      const n = Math.max(this.samples, 5);
      const std = Math.sqrt(s.m2 / n) || range * 0.25;

      // Combine MinMax out-of-bounds distance + Z-score saturation
      let normDist = 0;
      if (val > s.max) {
        normDist = Math.min((val - s.max) / range + 0.35, 1.0);
      } else if (val < s.min) {
        normDist = Math.min((s.min - val) / range + 0.15, 0.7);
      } else {
        const z = Math.abs(val - s.mean) / Math.max(std, 0.5);
        normDist = Math.min(z / 4.5, 0.75);
      }
      deviationSum += normDist * weights[k];
    }

    // Cold-start dampening when very few samples have been seen
    const coldPenalty = this.samples < 5 ? 0.12 : 0;
    return Number(Math.min(Math.max(deviationSum + coldPenalty, 0.04), 0.96).toFixed(4));
  }

  learnOne(features: WafFeatures): void {
    this.samples += 1;
    const keys: (keyof WafFeatures)[] = ['urlLen', 'params', 'entropy', 'bodyLen', 'err5m', 'rate10s'];
    for (const k of keys) {
      const s = this.stats[k];
      const val = features[k];
      if (val < s.min) s.min = val;
      if (val > s.max) s.max = val;
      const delta = val - s.mean;
      s.mean += delta / this.samples;
      const delta2 = val - s.mean;
      s.m2 += delta * delta2;
    }
  }

  reset(): void {
    this.samples = 0;
    this.stats = {
      urlLen: { min: 1, max: 40, mean: 14, m2: 120 },
      params: { min: 0, max: 2, mean: 0.4, m2: 2 },
      entropy: { min: 0, max: 4.1, mean: 2.9, m2: 4 },
      bodyLen: { min: 0, max: 512, mean: 40, m2: 5000 },
      err5m: { min: 0, max: 2, mean: 0.2, m2: 1 },
      rate10s: { min: 1, max: 8, mean: 2.5, m2: 12 },
    };
  }
}

export class WafbotEngine {
  private config: WafConfig;
  private scorer = new OnlineAnomalyScorer();
  private rateTimestamps = new Map<string, number[]>();
  private authTimestamps = new Map<string, number[]>();
  private learnTimestamps = new Map<string, number[]>();
  private errorTimestamps = new Map<string, number[]>();
  private featureSnapshotCache = new Map<string, { features: WafFeatures; score: number; authRate60s: number }>();
  private bans = new Map<string, { reason: string; score: number; bannedAt: number; expiresAt: number; source: 'wafbot' | 'crowdsec' }>();
  private crowdsecSuppressed = new Set<string>();
  private events: WafInspectionEvent[] = [];
  private traps: SnmpTrapEntry[] = [];
  private dynamicRules: DynamicPatchRule[] = [];
  private totals = {
    total: 0,
    allowed: 0,
    shadow: 0,
    blocked: 0,
    latencySum: 0,
  };

  constructor(initialConfig: WafConfig = DEFAULT_WAF_CONFIG) {
    this.config = {
      ...initialConfig,
      allowlistCidrs: [...initialConfig.allowlistCidrs],
      domainPolicies: (initialConfig.domainPolicies ?? []).map((p) => ({ ...p })),
    };
    this.seedInitialBaseline();
  }

  private seedInitialBaseline(): void {
    // Seed a realistic initial baseline of 18 normal IIS requests so the workbench opens populated
    const normalSamples: Array<{ ip: string; method: string; url: string; statusCode: number }> = [
      { ip: '198.51.100.14', method: 'GET', url: '/', statusCode: 200 },
      { ip: '198.51.100.14', method: 'GET', url: '/login.aspx', statusCode: 200 },
      { ip: '198.51.100.22', method: 'GET', url: '/Content/site.css', statusCode: 200 },
      { ip: '198.51.100.22', method: 'POST', url: '/login.aspx?ReturnUrl=%2Fdashboard.aspx', statusCode: 200 },
      { ip: '203.0.113.45', method: 'GET', url: '/api/v1/clientes?pagina=1', statusCode: 200 },
      { ip: '203.0.113.45', method: 'GET', url: '/faturas/consultar.aspx?ano=2026', statusCode: 200 },
    ];
    for (let round = 0; round < 3; round++) {
      for (const sample of normalSamples) {
        this.inspectAndLearn({
          ip: sample.ip,
          method: sample.method,
          url: sample.url,
          body: '',
          statusCode: sample.statusCode,
        });
      }
    }
  }

  private pruneExpiredBans(now = Date.now()): void {
    for (const [ip, ban] of this.bans.entries()) {
      if (ban.expiresAt <= now) {
        this.bans.delete(ip);
      }
    }
  }

  private computeFeatures(ip: string, url: string, body: string, now = Date.now()): WafFeatures {
    // Sliding window 10s rate (fixes simple fixed-bucket jitter)
    const rateList = (this.rateTimestamps.get(ip) ?? []).filter((ts) => now - ts <= 10_000);
    rateList.push(now);
    this.rateTimestamps.set(ip, rateList);

    // Sliding window 5m error counter
    const errList = (this.errorTimestamps.get(ip) ?? []).filter((ts) => now - ts <= 300_000);
    this.errorTimestamps.set(ip, errList);

    const queryPart = url.includes('?') ? url.split('?')[1] : '';
    const params = queryPart ? queryPart.split('&').filter(Boolean).length : 0;

    return {
      urlLen: url.length,
      params,
      entropy: calcEntropy(url),
      bodyLen: body.length,
      err5m: errList.length,
      rate10s: rateList.length,
    };
  }

  analyze(input: {
    ip: string;
    method: string;
    url: string;
    body?: string;
    headers?: Record<string, string>;
  }): {
    requestId: string;
    action: ActionDecision;
    score: number;
    baseAnomalyScore: number;
    evasionBoost: number;
    reason: string;
    matches: EvasionMatch[];
    features: WafFeatures;
    warmupBlocked: boolean;
  } {
    const start = performance.now();
    const now = Date.now();
    this.pruneExpiredBans(now);

    const ip = input.ip.trim() || '203.0.113.10';
    const method = (input.method || 'GET').toUpperCase();
    const url = input.url || '/';
    const body = input.body || '';
    const headers = input.headers ?? {};

    const isAuthPost = method === 'POST' && AUTH_PATH_REGEX.test(url);
    let authRate60s = 0;
    if (isAuthPost) {
      const authList = (this.authTimestamps.get(ip) ?? []).filter((ts) => now - ts <= 60_000);
      authList.push(now);
      this.authTimestamps.set(ip, authList);
      authRate60s = authList.length;
    }

    const features = this.computeFeatures(ip, url, body, now);
    const rawHost = headers.Host ?? headers.host ?? this.config.domain;
    const matchedPolicy = matchDomainPolicy(rawHost, url, this.config.domainPolicies);
    const rawBaseAnomalyScore = this.scorer.scoreOne(features);
    const baseAnomalyScore = matchedPolicy?.mode === 'bypass_ml' ? 0 : rawBaseAnomalyScore;
    const effectiveThreshold = matchedPolicy?.blockThreshold ?? this.config.blockThreshold;
    const effectiveShadowMode =
      matchedPolicy?.mode === 'shadow'
        ? true
        : matchedPolicy?.mode === 'block'
        ? false
        : this.config.shadowMode;
    const detected = detectIisEvasion(url, body, headers, this.dynamicRules);
    let evasionBoost = detected.boost;
    const matches = [...detected.matches];
    if (authRate60s > 12) {
      evasionBoost = Number(Math.min(evasionBoost + 0.55, 1.0).toFixed(4));
      matches.push({
        ruleId: 'AUTH-BRUTEFORCE-RATE',
        label: 'Brute-force em endpoint de autenticação (>12 POST/min)',
        weight: 0.55,
        matchedToken: `${authRate60s} POSTs/60s`,
        category: 'ANOMALY',
      });
    }
    const finalScore = Number(Math.min(baseAnomalyScore + evasionBoost, 1.0).toFixed(4));

    const requestId = `req_${now}_${Math.random().toString(36).slice(2, 7)}`;
    this.featureSnapshotCache.set(requestId, { features, score: finalScore, authRate60s });
    if (this.featureSnapshotCache.size > 400) {
      const oldestKey = this.featureSnapshotCache.keys().next().value;
      if (oldestKey) this.featureSnapshotCache.delete(oldestKey);
    }

    const allowlisted = isAllowlistedIp(ip, this.config);
    const existingBan = this.bans.get(ip);
    const modelReady = this.scorer.getSamplesLearned() >= this.config.minWarmupSamples;
    const simulatedCrowdsecFeed: Record<string, { origin: 'CAPI' | 'crowdsec'; scenario: string }> = {
      '185.220.101.42': { origin: 'CAPI', scenario: 'crowdsecurity/http-bad-user-agent' },
      '91.240.118.172': { origin: 'CAPI', scenario: 'crowdsecurity/http-probing' },
    };
    const crowdsecHit =
      this.config.crowdsecEnabled && !this.crowdsecSuppressed.has(ip)
        ? simulatedCrowdsecFeed[ip]
        : undefined;
    const crowdsecActiveHit =
      crowdsecHit && (crowdsecHit.origin !== 'CAPI' || this.config.crowdsecBlockOnCapi)
        ? crowdsecHit
        : undefined;

    let action: ActionDecision = 'ALLOW';
    let reason = 'Tráfego Nominal';
    let warmupBlocked = false;

    if (allowlisted) {
      action = 'ALLOWLISTED';
      reason = matches.length > 0 ? 'Allowlist Protegida (Alerta Registado)' : 'IP em Allowlist / Rede Interna';
    } else if (existingBan && !effectiveShadowMode) {
      action = 'BLOCK';
      reason = existingBan.source === 'crowdsec'
        ? existingBan.reason
        : `IP Banido no pfSense (${this.config.pfsenseAlias})`;
    } else if (crowdsecActiveHit) {
      reason = `CrowdSec:${crowdsecActiveHit.origin}:${crowdsecActiveHit.scenario}`;
      if (effectiveShadowMode) {
        action = 'SHADOW_ALERT';
      } else {
        action = 'BLOCK';
        if (this.config.pfsenseEnabled) {
          this.bans.set(ip, {
            reason,
            score: 1.0,
            bannedAt: now,
            expiresAt: now + this.config.banTtlSeconds * 1000,
            source: 'crowdsec',
          });
        }
      }
    } else if (finalScore >= effectiveThreshold) {
      reason =
        matches.length > 0
          ? matches.map((m) => m.ruleId).slice(0, 2).join(' + ')
          : 'Anomalia Comportamental River';

      if (this.config.snmpEnabled) {
        this.traps.unshift({
          id: `trap_${now}_${Math.random().toString(36).slice(2, 6)}`,
          timestamp: new Date(now).toISOString(),
          oid: '1.3.6.1.4.1.99999.0.1',
          targetHost: this.config.snmpHost,
          targetPort: this.config.snmpPort,
          attackerIp: ip,
          score: finalScore,
          reason,
          url: url.slice(0, 150),
        });
        if (this.traps.length > 80) this.traps.pop();
      }

      if (effectiveShadowMode) {
        action = 'SHADOW_ALERT';
      } else if (!modelReady && evasionBoost === 0) {
        // Cold-start guard: never auto-ban purely on behavioral score before warm-up completes
        action = 'SHADOW_ALERT';
        warmupBlocked = true;
        reason = `Guarda Cold-Start (${this.scorer.getSamplesLearned()}/${this.config.minWarmupSamples} amostras)`;
      } else {
        action = 'BLOCK';
        if (this.config.pfsenseEnabled) {
          this.bans.set(ip, {
            reason,
            score: finalScore,
            bannedAt: now,
            expiresAt: now + this.config.banTtlSeconds * 1000,
            source: 'wafbot',
          });
        }
      }
    }

    const latencyMs = Number(Math.max(performance.now() - start, 0.18).toFixed(2));
    this.totals.total += 1;
    this.totals.latencySum += latencyMs;
    if (action === 'BLOCK') this.totals.blocked += 1;
    else if (action === 'SHADOW_ALERT') this.totals.shadow += 1;
    else this.totals.allowed += 1;

    const event: WafInspectionEvent = {
      id: requestId,
      timestamp: new Date(now).toISOString(),
      ip,
      method,
      url,
      headers,
      bodySize: body.length,
      statusCode: action === 'BLOCK' ? 403 : 200,
      features,
      baseAnomalyScore,
      evasionBoost,
      finalScore,
      decision: action,
      reason,
      matches,
      learned: false,
      warmupBlocked,
      latencyMs,
      host: rawHost,
    };

    this.events.unshift(event);
    if (this.events.length > 120) this.events.pop();

    return {
      requestId,
      action,
      score: finalScore,
      baseAnomalyScore,
      evasionBoost,
      reason,
      matches,
      features,
      warmupBlocked,
    };
  }

  /**
   * Improved /learn endpoint: reuses cached features from /analyze via requestId
   * so rate_10s is NEVER double-incremented!
   */
  learn(input: { requestId: string; ip: string; statusCode: number }): { learned: boolean } {
    const now = Date.now();
    const cached = this.featureSnapshotCache.get(input.requestId);
    const event = this.events.find((e) => e.id === input.requestId);
    if (event) {
      event.statusCode = input.statusCode;
    }

    if ([400, 403, 404, 500].includes(input.statusCode)) {
      const errList = (this.errorTimestamps.get(input.ip) ?? []).filter((ts) => now - ts <= 300_000);
      errList.push(now);
      this.errorTimestamps.set(input.ip, errList);
      return { learned: false };
    }

    if (input.statusCode === 200 && cached && cached.score < 0.35) {
      if (cached.features.bodyLen > 16_384 || cached.authRate60s > 3) {
        return { learned: false };
      }
      const learnList = (this.learnTimestamps.get(input.ip) ?? []).filter((ts) => now - ts <= 60_000);
      if (learnList.length >= 5) {
        return { learned: false };
      }
      learnList.push(now);
      this.learnTimestamps.set(input.ip, learnList);

      this.scorer.learnOne(cached.features);
      if (event) event.learned = true;
      return { learned: true };
    }

    return { learned: false };
  }

  inspectAndLearn(input: {
    ip: string;
    method: string;
    url: string;
    body?: string;
    headers?: Record<string, string>;
    statusCode?: number;
  }) {
    const analysis = this.analyze(input);
    const finalStatus = analysis.action === 'BLOCK' ? 403 : input.statusCode ?? 200;
    const fb = this.learn({
      requestId: analysis.requestId,
      ip: input.ip,
      statusCode: finalStatus,
    });
    return { ...analysis, statusCode: finalStatus, learned: fb.learned };
  }

  updateConfig(partial: Partial<WafConfig>): WafConfig {
    this.config = {
      ...this.config,
      ...partial,
      allowlistCidrs: partial.allowlistCidrs ? [...partial.allowlistCidrs] : this.config.allowlistCidrs,
      domainPolicies: partial.domainPolicies
        ? partial.domainPolicies.map((p) => ({ ...p }))
        : this.config.domainPolicies,
    };
    return this.config;
  }

  unbanIp(ip: string, addToAllowlist = false): { removed: boolean; allowlisted: boolean } {
    const cleaned = ip.trim();
    const removed = this.bans.delete(cleaned);
    this.errorTimestamps.delete(cleaned);
    this.rateTimestamps.delete(cleaned);
    this.authTimestamps.delete(cleaned);
    this.learnTimestamps.delete(cleaned);
    if (cleaned) {
      this.crowdsecSuppressed.add(cleaned);
    }

    let allowlisted = false;
    if (addToAllowlist && cleaned) {
      const cidr = cleaned.includes('/') ? cleaned : `${cleaned}/32`;
      if (!this.config.allowlistCidrs.includes(cidr)) {
        this.config.allowlistCidrs = [...this.config.allowlistCidrs, cidr];
      }
      allowlisted = true;
    }

    return { removed, allowlisted };
  }

  reset(): void {
    this.scorer.reset();
    this.rateTimestamps.clear();
    this.authTimestamps.clear();
    this.learnTimestamps.clear();
    this.errorTimestamps.clear();
    this.featureSnapshotCache.clear();
    this.bans.clear();
    this.crowdsecSuppressed.clear();
    this.events = [];
    this.traps = [];
    this.totals = { total: 0, allowed: 0, shadow: 0, blocked: 0, latencySum: 0 };
  }

  getActiveRuleIds(): string[] {
    return [
      ...EVASION_RULES.map((r) => `${r.id}: ${r.label}`),
      ...this.dynamicRules.filter((r) => r.enabled).map((r) => `${r.ruleId} (${r.cveId}): ${r.label}`),
    ];
  }

  getDynamicRules(): DynamicPatchRule[] {
    return this.dynamicRules;
  }

  replaceDynamicRules(rules: DynamicPatchRule[]): void {
    this.dynamicRules = rules.map((rule) => ({ ...rule }));
  }

  upsertDynamicRule(rule: DynamicPatchRule): DynamicPatchRule {
    const idx = this.dynamicRules.findIndex((r) => r.ruleId === rule.ruleId || r.cveId === rule.cveId);
    if (idx >= 0) {
      this.dynamicRules[idx] = rule;
    } else {
      this.dynamicRules.unshift(rule);
    }
    return rule;
  }

  toggleDynamicRule(ruleId: string, enabled: boolean): DynamicPatchRule | null {
    const found = this.dynamicRules.find((r) => r.ruleId === ruleId);
    if (!found) return null;
    found.enabled = enabled;
    return found;
  }

  removeDynamicRule(ruleId: string): boolean {
    const before = this.dynamicRules.length;
    this.dynamicRules = this.dynamicRules.filter((r) => r.ruleId !== ruleId);
    return this.dynamicRules.length < before;
  }

  getState(): WafTelemetryState {
    const now = Date.now();
    this.pruneExpiredBans(now);

    const bans: BannedIpEntry[] = Array.from(this.bans.entries()).map(([ip, info]) => ({
      ip,
      reason: info.reason,
      score: info.score,
      bannedAt: new Date(info.bannedAt).toISOString(),
      expiresAt: new Date(info.expiresAt).toISOString(),
      remainingSeconds: Math.max(0, Math.round((info.expiresAt - now) / 1000)),
      pfsenseAlias: this.config.pfsenseAlias,
      apiVersion: this.config.pfsenseApiVersion,
      source: info.source,
    }));

    return {
      config: this.config,
      stats: {
        totalRequests: this.totals.total,
        allowedRequests: this.totals.allowed,
        shadowAlerts: this.totals.shadow,
        blockedRequests: this.totals.blocked,
        samplesLearned: this.scorer.getSamplesLearned(),
        activeBans: bans.length,
        snmpTrapsSent: this.traps.length,
        avgLatencyMs:
          this.totals.total > 0 ? Number((this.totals.latencySum / this.totals.total).toFixed(2)) : 0,
        modelReady: this.scorer.getSamplesLearned() >= this.config.minWarmupSamples,
        activeDynamicRules: this.dynamicRules.filter((r) => r.enabled).length,
      },
      events: this.events,
      bans,
      traps: this.traps,
      dynamicRules: this.dynamicRules,
    };
  }
}
