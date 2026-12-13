import { Type } from '@google/genai';
import type { CveAdvisoryItem, DynamicPatchRule, RuleTargetField } from '../types/waf.ts';
import {
  generateStructuredWithAi,
  researchWithAi,
  type AiSelection,
} from './aiProvider.ts';
import { validateRuleAgainstSandbox } from './wafEngine.ts';

interface CisaKevCatalog {
  vulnerabilities?: Array<{
    cveID: string;
    vendorProject: string;
    product: string;
    vulnerabilityName: string;
    dateAdded: string;
    shortDescription: string;
    requiredAction: string;
    notes?: string;
  }>;
}

interface NvdApiResponse {
  vulnerabilities?: Array<{
    cve: {
      id: string;
      published: string;
      descriptions?: Array<{ lang: string; value: string }>;
      metrics?: {
        cvssMetricV31?: Array<{ cvssData?: { baseScore?: number; baseSeverity?: string } }>;
        cvssMetricV30?: Array<{ cvssData?: { baseScore?: number; baseSeverity?: string } }>;
      };
      references?: Array<{ url: string }>;
    };
  }>;
}

const IIS_KEYWORDS = /\b(iis|asp\.net|http\.sys|\.net framework|internet information services|viewstate|sharepoint|exchange)\b/i;

export async function fetchLiveCveFeeds(): Promise<{
  items: CveAdvisoryItem[];
  sourcesOk: { cisa: boolean; nvd: boolean };
  errors: string[];
}> {
  const itemsById = new Map<string, CveAdvisoryItem>();
  const errors: string[] = [];
  let cisaOk = false;
  let nvdOk = false;

  const endDate = new Date();
  const startDate = new Date(endDate.getTime() - 90 * 24 * 60 * 60 * 1000);
  const nvdQuery = new URLSearchParams({
    keywordSearch: 'Microsoft IIS',
    resultsPerPage: '50',
    pubStartDate: startDate.toISOString(),
    pubEndDate: endDate.toISOString(),
  });
  const nvdUrl = `https://services.nvd.nist.gov/rest/json/cves/2.0?${nvdQuery}`;
  const [cisaRes, nvdRes] = await Promise.allSettled([
    fetch('https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json', {
      signal: AbortSignal.timeout(9000),
      headers: { 'User-Agent': 'Wafbot-Security-Radar/2.0' },
    }),
    fetch(nvdUrl, {
      signal: AbortSignal.timeout(9000),
      headers: { 'User-Agent': 'Wafbot-Security-Radar/2.0' },
    }),
  ]);

  if (cisaRes.status === 'fulfilled' && cisaRes.value.ok) {
    try {
      const data = (await cisaRes.value.json()) as CisaKevCatalog;
      const vulns = (data.vulnerabilities ?? [])
        .filter((v) => {
          const text = `${v.vendorProject} ${v.product} ${v.vulnerabilityName} ${v.shortDescription}`;
          return /microsoft/i.test(v.vendorProject) && IIS_KEYWORDS.test(text);
        })
        .sort((a, b) => (b.dateAdded || '').localeCompare(a.dateAdded || ''))
        .slice(0, 10);

      for (const v of vulns) {
        itemsById.set(v.cveID, {
          id: v.cveID,
          source: 'CISA_KEV',
          title: `${v.product}: ${v.vulnerabilityName}`,
          published: v.dateAdded,
          severity: 'HIGH',
          knownExploited: true,
          description: v.shortDescription,
          osRemediation: v.requiredAction,
          references: [
            {
              title: 'CISA KEV Catalog',
              url: `https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=${encodeURIComponent(v.cveID)}`,
            },
            {
              title: 'NVD Detail',
              url: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(v.cveID)}`,
            },
          ],
          coverageStatus: 'UNANALYZED',
          canMitigateAtWaf: false,
        });
      }
      cisaOk = true;
    } catch (err) {
      errors.push(`Erro ao processar CISA KEV: ${err instanceof Error ? err.message : String(err)}`);
    }
  } else {
    errors.push('Feed CISA KEV indisponível ou em timeout.');
  }

  if (nvdRes.status === 'fulfilled' && nvdRes.value.ok) {
    try {
      const data = (await nvdRes.value.json()) as NvdApiResponse;
      for (const entry of data.vulnerabilities ?? []) {
        const cve = entry.cve;
        const enDesc = cve.descriptions?.find((d) => d.lang === 'en')?.value ?? '';
        const cvss =
          cve.metrics?.cvssMetricV31?.[0]?.cvssData ?? cve.metrics?.cvssMetricV30?.[0]?.cvssData;
        const existing = itemsById.get(cve.id);
        if (existing) {
          existing.cvssScore = cvss?.baseScore;
          if (cvss?.baseSeverity) existing.severity = cvss.baseSeverity;
          continue;
        }
        itemsById.set(cve.id, {
          id: cve.id,
          source: 'NVD_NIST',
          title: enDesc.slice(0, 110) + (enDesc.length > 110 ? '...' : ''),
          published: (cve.published || '').slice(0, 10),
          severity: cvss?.baseSeverity ?? 'MEDIUM',
          cvssScore: cvss?.baseScore,
          knownExploited: false,
          description: enDesc,
          references: [
            {
              title: 'NVD Detail',
              url: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cve.id)}`,
            },
            ...(cve.references ?? []).slice(0, 2).map((r) => ({ title: 'Advisory', url: r.url })),
          ],
          coverageStatus: 'UNANALYZED',
          canMitigateAtWaf: false,
        });
      }
      nvdOk = true;
    } catch (err) {
      errors.push(`Erro ao processar NVD API: ${err instanceof Error ? err.message : String(err)}`);
    }
  } else {
    errors.push('NVD NIST API v2.0 indisponível ou em rate-limit.');
  }

  const items = Array.from(itemsById.values()).sort((a, b) =>
    (b.published || '').localeCompare(a.published || '')
  );

  return {
    items,
    sourcesOk: { cisa: cisaOk, nvd: nvdOk },
    errors,
  };
}

export async function lookupSingleCve(cveId: string): Promise<CveAdvisoryItem> {
  const normalized = cveId.trim().toUpperCase();
  try {
    const res = await fetch(
      `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${encodeURIComponent(normalized)}`,
      {
        signal: AbortSignal.timeout(7000),
        headers: { 'User-Agent': 'Wafbot-Security-Radar/2.0' },
      }
    );
    if (res.ok) {
      const data = (await res.json()) as NvdApiResponse;
      const entry = data.vulnerabilities?.[0]?.cve;
      if (entry) {
        const enDesc = entry.descriptions?.find((d) => d.lang === 'en')?.value ?? '';
        const cvss =
          entry.metrics?.cvssMetricV31?.[0]?.cvssData ??
          entry.metrics?.cvssMetricV30?.[0]?.cvssData;
        return {
          id: entry.id,
          source: 'NVD_NIST',
          title: enDesc.slice(0, 110) + (enDesc.length > 110 ? '...' : ''),
          published: (entry.published || '').slice(0, 10),
          severity: cvss?.baseSeverity ?? 'HIGH',
          cvssScore: cvss?.baseScore,
          knownExploited: false,
          description: enDesc,
          references: [
            { title: 'NVD Detail', url: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(entry.id)}` },
            ...(entry.references ?? []).slice(0, 2).map((r) => ({ title: 'Referência', url: r.url })),
          ],
          coverageStatus: 'UNANALYZED',
          canMitigateAtWaf: false,
        };
      }
    }
  } catch {
    // Fall through to manual advisory shell that the selected AI provider will enrich
  }

  return {
    id: normalized,
    source: 'MANUAL',
    title: `Análise em tempo real: ${normalized}`,
    published: new Date().toISOString().slice(0, 10),
    severity: 'UNKNOWN',
    knownExploited: false,
    description: `Pesquisa em tempo real via fontes públicas para ${normalized}.`,
    references: [
      { title: 'NVD Detail', url: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(normalized)}` },
    ],
    coverageStatus: 'UNANALYZED',
    canMitigateAtWaf: false,
  };
}

interface CveRuleSynthesis {
  title: string;
  severity: string;
  knownExploited: boolean;
  summaryPt: string;
  coverageStatus: 'COVERED' | 'GAP_PATCHABLE' | 'OS_PATCH_REQUIRED';
  canMitigateAtWaf: boolean;
  reasoningPt: string;
  osRemediationPt: string;
  hasProposedRule: boolean;
  ruleId: string;
  ruleLabel: string;
  regexPattern: string;
  targetField: RuleTargetField;
  weight: number;
  testMethod: string;
  testUrl: string;
  testBody: string;
  testHeaderName: string;
  testHeaderValue: string;
}

export async function analyzeCveAndSynthesizePatch(params: {
  cve: CveAdvisoryItem;
  activeRules: string[];
  autoApply: boolean;
  selection: AiSelection;
}): Promise<{
  analyzedCve: CveAdvisoryItem;
  appliedRule?: DynamicPatchRule;
}> {
  const researchResponse = await researchWithAi(
    params.selection,
    `Pesquisa detalhes técnicos atuais sobre a vulnerabilidade ${params.cve.id} (${params.cve.title}).
Descrição inicial: ${params.cve.description}
Identifica:
1) Componentes afetados (IIS, HTTP.sys, ASP.NET, SharePoint, Exchange, etc.) e gravidade/exploração ativa.
2) Se existe vetor de ataque observável na camada HTTP (URL, query string, body POST, cabeçalhos HTTP, bypass de path).
3) Que remediação obrigatória é necessária no servidor Windows/IIS (patches, rotação de machineKey, etc.).`
  );

  const groundedSummary = researchResponse.text || params.cve.description;
  const groundedRefs = researchResponse.references;

  // Passo 2: Avaliação estruturada contra as regras atuais do Wafbot + síntese segura de Virtual Patch
  const structuredPrompt = `És o engenheiro de segurança do Wafbot (WAF para Windows IIS com OpenResty HTTP/1.1 proxy + motor de assinaturas Regex).

Analisa este CVE com base na investigação:
CVE: ${params.cve.id}
Resumo investigado:
${groundedSummary}

Regras atualmente ativas no Wafbot:
${params.activeRules.map((r) => `- ${r}`).join('\n')}

Classifica o estado de cobertura:
- "COVERED": As regras atuais do Wafbot ou a terminação HTTP/2->HTTP/1.1 do OpenResty já bloqueiam este vetor na camada HTTP.
- "GAP_PATCHABLE": Existe um padrão HTTP (URI, query, body ou cabeçalho) detetável por Regex que falta nas regras atuais e pode ser mitigado com um virtual patch seguro sem bloquear tráfego normal ASP.NET (/, /login.aspx, __VIEWSTATE normal).
- "OS_PATCH_REQUIRED": A vulnerabilidade ocorre após autenticação válida, envolve segredos criptográficos já comprometidos (ex: machineKey roubada), ou não tem assinatura fiável na camada HTTP.

Se coverageStatus for "GAP_PATCHABLE", define hasProposedRule=true com:
- regexPattern: expressão regular JavaScript/Python compatível (sem delimitadores /.../), específica para o ataque, nunca genérica demais.
- targetField: "url" | "body" | "headers" | "all"
- weight: número entre 0.45 e 0.72
- testUrl / testBody / testHeaderName / testHeaderValue: um exemplo realista de payload de ataque que a regex deve apanhar.
Se não for GAP_PATCHABLE, define hasProposedRule=false e strings vazias nos campos da regra.
Responde em Português (PT-PT).`;

  const responseSchemas = {
    standard: {
      type: 'object',
      additionalProperties: false,
      properties: {
        title: { type: 'string' },
        severity: { type: 'string' },
        knownExploited: { type: 'boolean' },
        summaryPt: { type: 'string' },
        coverageStatus: {
          type: 'string',
          enum: ['COVERED', 'GAP_PATCHABLE', 'OS_PATCH_REQUIRED'],
        },
        canMitigateAtWaf: { type: 'boolean' },
        reasoningPt: { type: 'string' },
        osRemediationPt: { type: 'string' },
        hasProposedRule: { type: 'boolean' },
        ruleId: { type: 'string' },
        ruleLabel: { type: 'string' },
        regexPattern: { type: 'string' },
        targetField: { type: 'string', enum: ['url', 'body', 'headers', 'all'] },
        weight: { type: 'number' },
        testMethod: { type: 'string' },
        testUrl: { type: 'string' },
        testBody: { type: 'string' },
        testHeaderName: { type: 'string' },
        testHeaderValue: { type: 'string' },
      },
      required: [
        'title',
        'severity',
        'knownExploited',
        'summaryPt',
        'coverageStatus',
        'canMitigateAtWaf',
        'reasoningPt',
        'osRemediationPt',
        'hasProposedRule',
        'ruleId',
        'ruleLabel',
        'regexPattern',
        'targetField',
        'weight',
        'testMethod',
        'testUrl',
        'testBody',
        'testHeaderName',
        'testHeaderValue',
      ],
    },
    gemini: {
      type: Type.OBJECT,
      properties: {
        title: { type: Type.STRING },
        severity: { type: Type.STRING },
        knownExploited: { type: Type.BOOLEAN },
        summaryPt: { type: Type.STRING },
        coverageStatus: { type: Type.STRING },
        canMitigateAtWaf: { type: Type.BOOLEAN },
        reasoningPt: { type: Type.STRING },
        osRemediationPt: { type: Type.STRING },
        hasProposedRule: { type: Type.BOOLEAN },
        ruleId: { type: Type.STRING },
        ruleLabel: { type: Type.STRING },
        regexPattern: { type: Type.STRING },
        targetField: { type: Type.STRING },
        weight: { type: Type.NUMBER },
        testMethod: { type: Type.STRING },
        testUrl: { type: Type.STRING },
        testBody: { type: Type.STRING },
        testHeaderName: { type: Type.STRING },
        testHeaderValue: { type: Type.STRING },
      },
      required: [
        'title',
        'severity',
        'knownExploited',
        'summaryPt',
        'coverageStatus',
        'canMitigateAtWaf',
        'reasoningPt',
        'osRemediationPt',
        'hasProposedRule',
        'ruleId',
        'ruleLabel',
        'regexPattern',
        'targetField',
        'weight',
        'testMethod',
        'testUrl',
        'testBody',
        'testHeaderName',
        'testHeaderValue',
      ],
    },
  };

  const synthText = await generateStructuredWithAi(params.selection, structuredPrompt, responseSchemas);
  const parsed = JSON.parse(synthText.trim()) as CveRuleSynthesis;
  const targetField: RuleTargetField =
    parsed.targetField === 'url' ||
    parsed.targetField === 'body' ||
    parsed.targetField === 'headers' ||
    parsed.targetField === 'all'
      ? parsed.targetField
      : 'all';

  let proposedRule: DynamicPatchRule | undefined;
  let appliedRule: DynamicPatchRule | undefined;
  let finalStatus: CveAdvisoryItem['coverageStatus'] =
    parsed.coverageStatus === 'COVERED' ||
    parsed.coverageStatus === 'GAP_PATCHABLE' ||
    parsed.coverageStatus === 'OS_PATCH_REQUIRED'
      ? parsed.coverageStatus
      : 'OS_PATCH_REQUIRED';

  if (parsed.hasProposedRule && parsed.regexPattern.trim()) {
    const testHeaders: Record<string, string> = {};
    if (parsed.testHeaderName.trim() && parsed.testHeaderValue.trim()) {
      testHeaders[parsed.testHeaderName.trim()] = parsed.testHeaderValue.trim();
    }
    const testPayload = {
      method: (parsed.testMethod || 'GET').toUpperCase(),
      url: parsed.testUrl || '/',
      body: parsed.testBody || '',
      headers: testHeaders,
    };

    const sandbox = await validateRuleAgainstSandbox({
      pattern: parsed.regexPattern,
      flags: 'i',
      targetField,
      testAttackPayload: testPayload,
    });

    const canAutoEnable = Boolean(
      params.autoApply && sandbox.valid && sandbox.regressionPassed && sandbox.attackCaught
    );

    proposedRule = {
      ruleId: (parsed.ruleId || `VP-${params.cve.id}`).toUpperCase().replace(/[^A-Z0-9_-]/g, '-'),
      cveId: params.cve.id,
      label: parsed.ruleLabel || `Virtual Patch ${params.cve.id}`,
      pattern: parsed.regexPattern,
      flags: 'i',
      targetField,
      weight: Math.min(Math.max(Number(parsed.weight) || 0.55, 0.35), 0.78),
      enabled: canAutoEnable,
      autoApplied: canAutoEnable,
      regressionPassed: sandbox.regressionPassed,
      attackCaught: sandbox.attackCaught,
      testAttackPayload: testPayload,
      createdAt: new Date().toISOString(),
    };

    if (canAutoEnable) {
      appliedRule = proposedRule;
      finalStatus = 'PATCH_APPLIED';
    }
  }

  const mergedRefs = [...params.cve.references];
  for (const ref of groundedRefs) {
    if (!mergedRefs.some((r) => r.url === ref.url)) {
      mergedRefs.push(ref);
    }
  }

  const analyzedCve: CveAdvisoryItem = {
    ...params.cve,
    title: parsed.title || params.cve.title,
    severity: parsed.severity || params.cve.severity,
    knownExploited: params.cve.knownExploited || Boolean(parsed.knownExploited),
    description: parsed.summaryPt || params.cve.description,
    references: mergedRefs.slice(0, 6),
    coverageStatus: finalStatus,
    canMitigateAtWaf: Boolean(parsed.canMitigateAtWaf),
    reasoning: parsed.reasoningPt,
    osRemediation: parsed.osRemediationPt || params.cve.osRemediation,
    proposedRule,
    analyzedAt: new Date().toISOString(),
  };

  return { analyzedCve, appliedRule };
}
