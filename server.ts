import express from 'express';
import path from 'node:path';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import { createServer as createViteServer } from 'vite';
import { WafbotEngine, validateRuleAgainstSandbox } from './src/lib/wafEngine.ts';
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
import type { CveAdvisoryItem, DynamicPatchRule, WafConfig } from './src/types/waf.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const engine = new WafbotEngine();

const cveMonitorState: {
  items: CveAdvisoryItem[];
  autoMonitorEnabled: boolean;
  autoApplyPatches: boolean;
  lastSync: string | null;
  sourcesOk: { cisa: boolean; nvd: boolean };
  errors: string[];
} = {
  items: [
    {
      id: 'CVE-2026-142748',
      source: 'MANUAL',
      title: 'NemesIIS — RCE na compilação dinâmica ASP.NET / IIS',
      published: '2026-12-09',
      severity: 'CRITICAL',
      cvssScore: 9.8,
      knownExploited: true,
      description:
        'Execução remota de código pré-autenticação no pipeline de compilação dinâmica do ASP.NET (.NET Framework 3.5, 4.6.2–4.8.1) sob Microsoft IIS.',
      references: [
        { title: 'NVD Detail', url: 'https://nvd.nist.gov/vuln/detail/CVE-2026-142748' },
      ],
      coverageStatus: 'UNANALYZED',
      canMitigateAtWaf: true,
    },
    {
      id: 'CVE-2026-145705',
      source: 'MANUAL',
      title: 'iis2bleed — Leak de memória HTTP.sys (HTTP/2 e HTTP/3)',
      published: '2026-12-09',
      severity: 'HIGH',
      cvssScore: 7.5,
      knownExploited: true,
      description:
        'Leitura fora dos limites no driver kernel Windows HTTP.sys através de frames HTTP/2 ou HTTP/3 e pedidos Range multipart, podendo expor machineKeys do web.config.',
      references: [
        { title: 'NVD Detail', url: 'https://nvd.nist.gov/vuln/detail/CVE-2026-145705' },
      ],
      coverageStatus: 'UNANALYZED',
      canMitigateAtWaf: true,
    },
    {
      id: 'CVE-2026-105519',
      source: 'MANUAL',
      title: 'IIS / ASP.NET Forms Auth — Bypass por equivalência de caminho',
      published: '2026-12-08',
      severity: 'HIGH',
      cvssScore: 8.1,
      knownExploited: true,
      description:
        'Bypass de restrições de acesso e autenticação Forms devido a discrepâncias de normalização de caminhos entre o IIS e o ASP.NET.',
      references: [
        { title: 'NVD Detail', url: 'https://nvd.nist.gov/vuln/detail/CVE-2026-105519' },
      ],
      coverageStatus: 'UNANALYZED',
      canMitigateAtWaf: true,
    },
  ],
  autoMonitorEnabled: false,
  autoApplyPatches: true,
  lastSync: null,
  sourcesOk: { cisa: false, nvd: false },
  errors: [],
};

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
}

setInterval(() => {
  if (!cveMonitorState.autoMonitorEnabled) return;
  void (async () => {
    try {
      await syncCveCatalog();
      const firstUnanalyzed = cveMonitorState.items.find((i) => i.coverageStatus === 'UNANALYZED');
      if (firstUnanalyzed && process.env.GEMINI_API_KEY) {
        const { analyzedCve, appliedRule } = await analyzeCveAndSynthesizePatch({
          cve: firstUnanalyzed,
          activeRules: engine.getActiveRuleIds(),
          autoApply: cveMonitorState.autoApplyPatches,
        });
        cveMonitorState.items = cveMonitorState.items.map((i) =>
          i.id === analyzedCve.id ? analyzedCve : i
        );
        if (appliedRule) {
          engine.upsertDynamicRule(appliedRule);
        }
      }
    } catch (err) {
      console.error('[CVE Auto-Monitor]', err);
    }
  })();
}, 300_000);

async function startServer() {
  const app = express();
  app.use(express.json({ limit: '25mb' }));

  app.get('/api/health', (_req, res) => {
    res.json({ ok: true, service: 'wafbot-engine' });
  });

  app.get('/api/waf/state', (_req, res) => {
    res.json(engine.getState());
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
      state: engine.getState(),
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
      state: engine.getState(),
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
    res.json({ state: engine.getState() });
  });

  app.post('/api/waf/config', (req, res) => {
    const partial = (req.body ?? {}) as Partial<WafConfig>;
    const updated = engine.updateConfig(partial);
    res.json({
      config: updated,
      state: engine.getState(),
    });
  });

  app.post('/api/waf/unban', (req, res) => {
    const ip = typeof req.body?.ip === 'string' ? req.body.ip.trim() : '';
    const allowlist = Boolean(req.body?.allowlist);
    if (!ip || !/^(?:\d{1,3}\.){3}\d{1,3}$|^[0-9a-fA-F:]+$/.test(ip)) {
      res.status(400).json({ error: 'Indique um endereço IP válido (ex: 85.240.10.5).' });
      return;
    }
    const result = engine.unbanIp(ip, allowlist);
    res.json({ ...result, ip, state: engine.getState() });
  });

  app.post('/api/waf/reset', (_req, res) => {
    engine.reset();
    res.json({ state: engine.getState() });
  });

  app.get('/api/waf/rules.json', (_req, res) => {
    res.json({
      updatedAt: new Date().toISOString(),
      rules: engine.getDynamicRules().filter((r) => r.enabled),
    });
  });

  app.post('/api/waf/rules/apply', (req, res) => {
    const rule = req.body?.rule as DynamicPatchRule | undefined;
    if (!rule || !rule.pattern || !rule.cveId) {
      res.status(400).json({ error: 'Regra virtual patch inválida.' });
      return;
    }
    const sandbox = validateRuleAgainstSandbox({
      pattern: rule.pattern,
      flags: rule.flags || 'i',
      targetField: rule.targetField,
      testAttackPayload: rule.testAttackPayload,
    });
    if (!sandbox.valid || !sandbox.regressionPassed) {
      res.status(422).json({
        error: sandbox.error ?? 'Regra reprovada na sandbox de regressão.',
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
    engine.upsertDynamicRule(saved);
    cveMonitorState.items = cveMonitorState.items.map((item) =>
      item.id === saved.cveId
        ? { ...item, coverageStatus: 'PATCH_APPLIED', proposedRule: saved }
        : item
    );
    res.json({
      rule: saved,
      state: engine.getState(),
      cveState: cveMonitorState,
    });
  });

  app.post('/api/waf/rules/toggle', (req, res) => {
    const ruleId = typeof req.body?.ruleId === 'string' ? req.body.ruleId : '';
    const enabled = Boolean(req.body?.enabled);
    const updated = engine.toggleDynamicRule(ruleId, enabled);
    if (!updated) {
      res.status(404).json({ error: 'Regra não encontrada.' });
      return;
    }
    cveMonitorState.items = cveMonitorState.items.map((item) =>
      item.id === updated.cveId
        ? {
            ...item,
            coverageStatus: enabled ? 'PATCH_APPLIED' : 'GAP_PATCHABLE',
            proposedRule: updated,
          }
        : item
    );
    res.json({ state: engine.getState(), cveState: cveMonitorState });
  });

  app.post('/api/waf/rules/delete', (req, res) => {
    const ruleId = typeof req.body?.ruleId === 'string' ? req.body.ruleId : '';
    const removed = engine.removeDynamicRule(ruleId);
    res.json({ removed, state: engine.getState() });
  });

  app.get('/api/cve/state', (_req, res) => {
    res.json(cveMonitorState);
  });

  app.post('/api/cve/config', (req, res) => {
    if (typeof req.body?.autoMonitorEnabled === 'boolean') {
      cveMonitorState.autoMonitorEnabled = req.body.autoMonitorEnabled;
    }
    if (typeof req.body?.autoApplyPatches === 'boolean') {
      cveMonitorState.autoApplyPatches = req.body.autoApplyPatches;
    }
    res.json(cveMonitorState);
  });

  app.post('/api/cve/sync', async (_req, res) => {
    try {
      await syncCveCatalog();
      res.json({ cveState: cveMonitorState, state: engine.getState() });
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

      const { analyzedCve, appliedRule } = await analyzeCveAndSynthesizePatch({
        cve: target,
        activeRules: engine.getActiveRuleIds(),
        autoApply: cveMonitorState.autoApplyPatches,
      });

      if (appliedRule) {
        engine.upsertDynamicRule(appliedRule);
      }

      const exists = cveMonitorState.items.some((i) => i.id === analyzedCve.id);
      cveMonitorState.items = exists
        ? cveMonitorState.items.map((i) => (i.id === analyzedCve.id ? analyzedCve : i))
        : [analyzedCve, ...cveMonitorState.items];

      res.json({
        analyzedCve,
        appliedRule: appliedRule ?? null,
        cveState: cveMonitorState,
        state: engine.getState(),
      });
    } catch (err) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'Falha na análise CVE com Gemini.',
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
  app.listen(port, '0.0.0.0', () => {
    console.log(`Wafbot server listening on http://0.0.0.0:${port}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start Wafbot server:', err);
  process.exit(1);
});
