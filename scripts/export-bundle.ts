import fs from 'node:fs';
import path from 'node:path';
import { generateWafbotBundle } from '../src/lib/bundleGenerator.ts';
import { DEFAULT_WAF_CONFIG } from '../src/lib/wafEngine.ts';
import type { WafConfig } from '../src/types/waf.ts';

const targetDir = path.resolve(process.argv[2] || '/opt/wafbot');
const overrideConfigPath = path.join(targetDir, 'wafbot.config.json');

let config: WafConfig = { ...DEFAULT_WAF_CONFIG };
if (fs.existsSync(overrideConfigPath)) {
  try {
    const raw = fs.readFileSync(overrideConfigPath, 'utf-8');
    const overrides = JSON.parse(raw) as Partial<WafConfig>;
    config = { ...config, ...overrides };
    console.log(`==> Configuração personalizada carregada de ${overrideConfigPath}`);
  } catch (err) {
    console.warn(`==> Aviso: falha ao ler ${overrideConfigPath}, a usar predefinições.`, err);
  }
}

const files = generateWafbotBundle(config);
const executables = new Set([
  'setup.sh',
  'import_iis_certs.sh',
  'unban.sh',
  'update-from-git.sh',
]);

for (const file of files) {
  const dest = path.join(targetDir, file.path);
  fs.mkdirSync(path.dirname(dest), { recursive: true });
  fs.writeFileSync(dest, file.content, 'utf-8');
  if (executables.has(file.path)) {
    fs.chmodSync(dest, 0o755);
  }
}

console.log(`==> [WafBot by vminova] ${files.length} ficheiros exportados para ${targetDir} (.env preservado).`);
