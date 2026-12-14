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
const internalSecretPath = path.join(targetDir, '.internal-secret.env');
fs.mkdirSync(targetDir, { recursive: true, mode: 0o750 });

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
let internalSecret = randomBytes(32).toString('hex');
let secretFromFile = false;
if (fs.existsSync(internalSecretPath)) {
  try {
    internalSecret = parse(fs.readFileSync(internalSecretPath, 'utf8')).INTERNAL_SECRET?.trim() || internalSecret;
    secretFromFile = true;
  } catch {
    throw new Error(`Não foi possível ler o segredo interno existente em ${internalSecretPath}.`);
  }
}
if (fs.existsSync(environmentPath)) {
  try {
    const contents = fs.readFileSync(environmentPath, 'utf8');
    const environment = parse(contents);
    if (!secretFromFile) internalSecret = environment.INTERNAL_SECRET?.trim() || internalSecret;
    const withoutSecret = contents.replace(/^INTERNAL_SECRET=.*(?:\r?\n|$)/gm, '');
    if (withoutSecret !== contents) {
      const temporaryPath = `${environmentPath}.${process.pid}.${randomBytes(4).toString('hex')}.tmp`;
      fs.writeFileSync(temporaryPath, withoutSecret, { encoding: 'utf8', flag: 'wx', mode: 0o600 });
      fs.renameSync(temporaryPath, environmentPath);
    }
    fs.chmodSync(environmentPath, 0o600);
  } catch {
    throw new Error(`Não foi possível migrar INTERNAL_SECRET de ${environmentPath}.`);
  }
}
config.internalSecretToken = internalSecret;
const secretTemporaryPath = `${internalSecretPath}.${process.pid}.${randomBytes(4).toString('hex')}.tmp`;
fs.writeFileSync(secretTemporaryPath, `INTERNAL_SECRET=${internalSecret}\n`, { encoding: 'utf8', flag: 'wx', mode: 0o600 });
fs.renameSync(secretTemporaryPath, internalSecretPath);
fs.chmodSync(internalSecretPath, 0o600);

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
