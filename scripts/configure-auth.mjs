import { randomBytes, scryptSync } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { createInterface } from 'node:readline/promises';
import { stdin, stdout } from 'node:process';

const args = process.argv.slice(2);
const targetPath = args.find((argument) => argument !== '--force') || '/etc/wafbot-ui.env';
const resolvedPath = path.resolve(targetPath);
const allowOverwrite = args.includes('--force');

if (
  typeof process.getuid === 'function' &&
  process.getuid() !== 0 &&
  resolvedPath === '/etc/wafbot-ui.env'
) {
  throw new Error('Execute como root para gravar /etc/wafbot-ui.env; um caminho de teste pode ser passado como argumento.');
}
if (fs.existsSync(resolvedPath) && !allowOverwrite) {
  throw new Error(`O ficheiro ${resolvedPath} já existe. Use --force apenas se pretende substituir a conta atual.`);
}
if (!stdin.isTTY || !stdout.isTTY) {
  throw new Error('Execute o configurador num terminal interativo para ocultar a palavra-passe.');
}

const userPrompt = createInterface({ input: stdin, output: stdout });
const username = (await userPrompt.question('Utilizador administrador: ')).trim();
userPrompt.close();
if (!/^[A-Za-z0-9._-]{1,64}$/.test(username)) {
  throw new Error('Utilizador inválido. Use 1 a 64 letras, números, ponto, hífen ou underscore.');
}

function askHidden(question) {
  execFileSync('stty', ['-echo'], { stdio: 'inherit' });
  const passwordPrompt = createInterface({ input: stdin, output: stdout, terminal: false });
  return passwordPrompt
    .question(question)
    .finally(() => {
      passwordPrompt.close();
      execFileSync('stty', ['echo'], { stdio: 'inherit' });
      stdout.write('\n');
    });
}

const password = await askHidden('Palavra-passe (mínimo 9 caracteres): ');
const confirmation = await askHidden('Confirme a palavra-passe: ');
if (password.length < 9 || password.length > 1024) {
  throw new Error('A palavra-passe deve ter entre 9 e 1024 caracteres.');
}
if (password !== confirmation) {
  throw new Error('As palavras-passe não coincidem.');
}

const salt = randomBytes(16);
const hash = scryptSync(password, salt, 64).toString('base64url');
const passwordHash = `scrypt:${salt.toString('base64url')}:${hash}`;
const sessionSecret = randomBytes(48).toString('base64url');
const authVariableNames = new Set([
  'WAFBOT_ADMIN_USERNAME',
  'WAFBOT_ADMIN_PASSWORD_HASH',
  'WAFBOT_SESSION_SECRET',
]);
const existingContents = fs.existsSync(resolvedPath) ? fs.readFileSync(resolvedPath, 'utf8') : '';
const preservedLines = existingContents
  .split(/\r?\n/)
  .filter((line) => {
    const assignment = line.match(/^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=/);
    return !assignment || !authVariableNames.has(assignment[1]);
  });
while (preservedLines.length > 0 && preservedLines.at(-1) === '') preservedLines.pop();
const contents = [
  ...preservedLines,
  `WAFBOT_ADMIN_USERNAME=${JSON.stringify(username)}`,
  `WAFBOT_ADMIN_PASSWORD_HASH=${JSON.stringify(passwordHash)}`,
  `WAFBOT_SESSION_SECRET=${JSON.stringify(sessionSecret)}`,
  '',
].join('\n');

fs.mkdirSync(path.dirname(resolvedPath), { recursive: true, mode: 0o700 });
const temporaryPath = path.join(path.dirname(resolvedPath), `.wafbot-auth-${process.pid}-${randomBytes(6).toString('hex')}`);
try {
  fs.writeFileSync(temporaryPath, contents, { encoding: 'utf8', mode: 0o600, flag: 'wx' });
  fs.renameSync(temporaryPath, resolvedPath);
  fs.chmodSync(resolvedPath, 0o600);
} finally {
  fs.rmSync(temporaryPath, { force: true });
}

stdout.write(`Credenciais configuradas em ${resolvedPath} com permissões restritas.\n`);
