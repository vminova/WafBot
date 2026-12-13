import fs from 'node:fs';
import path from 'node:path';
import { randomBytes } from 'node:crypto';
import { parse } from 'dotenv';
import { generateWafbotBundle } from '../src/lib/bundleGenerator.ts';
import { DEFAULT_WAF_CONFIG } from '../src/lib/wafEngine.ts';
import type { WafConfig } from '../src/types/waf.ts';

const targetDir = path.resolve(process.argv[2] || '/opt/wafbot');
const overrideConfigPath = path.join(targetDir, 'wafbot.config.json');
const environmentPath = path.join(targetDir, '.env');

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
if (fs.existsSync(environmentPath)) {
  try {
    const contents = fs.readFileSync(environmentPath, 'utf8');
    const environment = parse(contents);
    const internalSecret = environment.INTERNAL_SECRET?.trim();
    if (!internalSecret || internalSecret === DEFAULT_WAF_CONFIG.internalSecretToken) {
      const replacement = randomBytes(32).toString('hex');
      const updatedContents = /^INTERNAL_SECRET=.*$/m.test(contents)
        ? contents.replace(/^INTERNAL_SECRET=.*$/gm, `INTERNAL_SECRET=${replacement}`)
        : `${contents.trimEnd()}\nINTERNAL_SECRET=${replacement}\n`;
      const temporaryPath = `${environmentPath}.${process.pid}.${randomBytes(4).toString('hex')}.tmp`;
      try {
        fs.writeFileSync(temporaryPath, updatedContents, { encoding: 'utf8', flag: 'wx', mode: 0o600 });
        fs.renameSync(temporaryPath, environmentPath);
      } catch (error) {
        try {
          fs.unlinkSync(temporaryPath);
        } catch {
        }
        throw error;
      }
      config.internalSecretToken = replacement;
    } else {
      config.internalSecretToken = internalSecret;
    }
    fs.chmodSync(environmentPath, 0o600);
  } catch {
    throw new Error(`Não foi possível preservar INTERNAL_SECRET de ${environmentPath}.`);
  }
} else {
  config.internalSecretToken = randomBytes(32).toString('hex');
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
  if (file.path === '.env.example') {
    fs.chmodSync(dest, 0o600);
  }
  if (executables.has(file.path)) {
    fs.chmodSync(dest, 0o755);
  }
}

const { internalSecretToken: _internalSecretToken, snmpCommunity: _snmpCommunity, ...savedConfig } = config;
const configTemporaryPath = `${overrideConfigPath}.${process.pid}.${randomBytes(4).toString('hex')}.tmp`;
try {
  fs.writeFileSync(configTemporaryPath, `${JSON.stringify(savedConfig, null, 2)}\n`, { encoding: 'utf8', flag: 'wx', mode: 0o600 });
  fs.renameSync(configTemporaryPath, overrideConfigPath);
} catch (error) {
  try {
    fs.unlinkSync(configTemporaryPath);
  } catch {
  }
  throw error;
}
console.log(`==> [WafBot by vminova] ${files.length} ficheiros exportados para ${targetDir} (.env preservado).`);
