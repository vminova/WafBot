import { randomBytes } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export interface InstalledCertInfo {
  sniKey: string;
  domain: string;
  subject: string;
  issuer: string;
  validTo: string | null;
  daysRemaining: number | null;
  hasPrivateKey: boolean;
  fingerprint: string | null;
}

export interface CertInventoryResponse {
  certsDir: string;
  isProductionDir: boolean;
  openrestyInstalled: boolean;
  certificates: InstalledCertInfo[];
}

export interface PfxUploadItem {
  filename: string;
  contentBase64: string;
}

export interface PfxImportResult {
  importedFiles: number;
  importedDomains: string[];
  errors: Array<{ filename: string; error: string }>;
  openrestyReloaded: boolean;
  openrestyMessage?: string;
  inventory: CertInventoryResponse;
}

const PROD_CERTS_ROOT = '/etc/ai-waf/certs';
const PREVIEW_CERTS_ROOT = path.join(os.tmpdir(), 'wafbot-certs-preview');

function usePrivilegedOperation<T>(action: string, payload: unknown = {}): T | null {
  if (process.env.NODE_ENV !== 'production' || typeof process.getuid !== 'function' || process.getuid() === 0) return null;
  try {
    const output = execFileSync('sudo', ['-n', '/usr/local/sbin/wafbot-privileged', action], {
      input: JSON.stringify(payload),
      encoding: 'utf8',
      maxBuffer: 32 * 1024 * 1024,
      timeout: 120_000,
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    return JSON.parse(output) as T;
  } catch {
    throw new Error('A operação privilegiada foi recusada ou falhou.');
  }
}

function resolveCertsPaths(): {
  rootDir: string;
  domainsDir: string;
  isProductionDir: boolean;
} {
  try {
    if (fs.existsSync('/etc/ai-waf')) {
      fs.mkdirSync(path.join(PROD_CERTS_ROOT, 'domains'), { recursive: true });
      fs.accessSync(path.join(PROD_CERTS_ROOT, 'domains'), fs.constants.W_OK);
      return {
        rootDir: PROD_CERTS_ROOT,
        domainsDir: path.join(PROD_CERTS_ROOT, 'domains'),
        isProductionDir: true,
      };
    }
  } catch {
    // Fall back to local preview certs directory when not running as root on LXC
  }

  const domainsDir = path.join(PREVIEW_CERTS_ROOT, 'domains');
  fs.mkdirSync(domainsDir, { recursive: true });
  return {
    rootDir: PREVIEW_CERTS_ROOT,
    domainsDir,
    isProductionDir: false,
  };
}

function isOpenrestyInstalled(): boolean {
  try {
    execFileSync('which', ['openresty'], { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
}

function reloadOpenresty(): { reloaded: boolean; message?: string } {
  if (!isOpenrestyInstalled()) {
    return { reloaded: false, message: 'OpenResty não instalado neste ambiente (modo preview).' };
  }
  try {
    execFileSync('openresty', ['-t'], { stdio: 'pipe' });
    execFileSync('systemctl', ['reload', 'openresty'], { stdio: 'pipe' });
    execFileSync('systemctl', ['is-active', '--quiet', 'openresty'], { stdio: 'pipe' });
    return { reloaded: true, message: 'OpenResty validado, recarregado e ativo com os certificados SNI.' };
  } catch (err) {
    return {
      reloaded: false,
      message: err instanceof Error ? err.message : 'Falha ao recarregar OpenResty.',
    };
  }
}

function backupCertificatePath(rootDir: string, targetPath: string): string | null {
  if (!fs.existsSync(targetPath)) return null;
  const backupDirectory = path.join(rootDir, 'backups');
  fs.mkdirSync(backupDirectory, { recursive: true, mode: 0o700 });
  fs.chmodSync(backupDirectory, 0o700);
  const backupPath = path.join(
    backupDirectory,
    `${path.basename(targetPath)}-${Date.now()}-${randomBytes(4).toString('hex')}`
  );
  fs.cpSync(targetPath, backupPath, { recursive: true, preserveTimestamps: true });
  if (fs.statSync(backupPath).isDirectory()) {
    const privateKeyPath = path.join(backupPath, 'privkey.pem');
    if (fs.existsSync(privateKeyPath)) fs.chmodSync(privateKeyPath, 0o600);
  } else if (path.basename(targetPath) === 'privkey.pem') {
    fs.chmodSync(backupPath, 0o600);
  }
  return backupPath;
}

function restoreCertificatePath(targetPath: string, backupPath: string | null): void {
  fs.rmSync(targetPath, { recursive: true, force: true });
  if (backupPath) fs.cpSync(backupPath, targetPath, { recursive: true, preserveTimestamps: true });
}

function captureCertificateChange(
  rootDir: string,
  changes: Array<{ targetPath: string; backupPath: string | null }>,
  targetPath: string
): void {
  if (!changes.some((change) => change.targetPath === targetPath)) {
    changes.push({ targetPath, backupPath: backupCertificatePath(rootDir, targetPath) });
  }
}

function parseX509Metadata(pemPath: string): {
  subject: string;
  issuer: string;
  validTo: string | null;
  daysRemaining: number | null;
  hosts: string[];
  fingerprint: string | null;
} {
  const subjectOut = execFileSync('openssl', ['x509', '-in', pemPath, '-noout', '-subject'], {
    encoding: 'utf-8',
  }).trim();
  const issuerOut = execFileSync('openssl', ['x509', '-in', pemPath, '-noout', '-issuer'], {
    encoding: 'utf-8',
  }).trim();
  const endDateOut = execFileSync('openssl', ['x509', '-in', pemPath, '-noout', '-enddate'], {
    encoding: 'utf-8',
  }).trim();

  let sanOut = '';
  try {
    sanOut = execFileSync(
      'openssl',
      ['x509', '-in', pemPath, '-noout', '-ext', 'subjectAltName'],
      { encoding: 'utf-8' }
    );
  } catch {
    sanOut = '';
  }

  const hostsSet = new Set<string>();
  const dnsMatches = sanOut.matchAll(/DNS:([^,\s\n]+)/gi);
  for (const m of dnsMatches) {
    const h = m[1]?.trim().toLowerCase();
    if (h) hostsSet.add(h);
  }

  const cnMatch = subjectOut.match(/CN\s*=\s*([^,/\n]+)/i);
  const cn = cnMatch?.[1]?.trim().toLowerCase() ?? '';
  if (hostsSet.size === 0 && cn) {
    hostsSet.add(cn);
  }

  const notAfterStr = endDateOut.replace(/^notAfter=/i, '').trim();
  const parsedDate = notAfterStr ? new Date(notAfterStr) : null;
  const validTo =
    parsedDate && !Number.isNaN(parsedDate.getTime()) ? parsedDate.toISOString() : null;
  const daysRemaining =
    validTo && parsedDate
      ? Math.ceil((parsedDate.getTime() - Date.now()) / (1000 * 60 * 60 * 24))
      : null;
  let fingerprint: string | null = null;
  try {
    fingerprint = execFileSync('openssl', ['x509', '-in', pemPath, '-noout', '-fingerprint', '-sha256'], {
      encoding: 'utf-8',
    }).trim().split('=').at(-1)?.replaceAll(':', '').toLowerCase() ?? null;
  } catch {
    fingerprint = null;
  }

  return {
    subject: subjectOut.replace(/^subject=/i, '').trim(),
    issuer: issuerOut.replace(/^issuer=/i, '').trim(),
    validTo,
    daysRemaining,
    hosts: Array.from(hostsSet),
    fingerprint,
  };
}

function runPkcs12(args: string[], password: string): void {
  const env = { ...process.env, PFX_PASS: password };
  try {
    execFileSync('openssl', ['pkcs12', ...args], { env, stdio: 'pipe' });
  } catch (err) {
    // Windows Server 2016/2019/2022 PFX exports often use RC2/3DES requiring -legacy in OpenSSL 3
    try {
      execFileSync('openssl', ['pkcs12', '-legacy', ...args], { env, stdio: 'pipe' });
    } catch {
      throw err;
    }
  }
}

export function listCertificates(): CertInventoryResponse {
  const privileged = usePrivilegedOperation<CertInventoryResponse>('cert-list');
  if (privileged) return privileged;
  const { domainsDir, isProductionDir } = resolveCertsPaths();
  const entries = fs.existsSync(domainsDir)
    ? fs.readdirSync(domainsDir, { withFileTypes: true }).filter((d) => d.isDirectory())
    : [];

  const certificates: InstalledCertInfo[] = [];

  for (const entry of entries) {
    const sniKey = entry.name;
    const certPath = path.join(domainsDir, sniKey, 'fullchain.pem');
    const keyPath = path.join(domainsDir, sniKey, 'privkey.pem');
    if (!fs.existsSync(certPath)) continue;

    try {
      const meta = parseX509Metadata(certPath);
      certificates.push({
        sniKey,
        domain: sniKey.startsWith('wildcard.') ? `*.${sniKey.slice('wildcard.'.length)}` : sniKey,
        subject: meta.subject,
        issuer: meta.issuer,
        validTo: meta.validTo,
        daysRemaining: meta.daysRemaining,
        hasPrivateKey: fs.existsSync(keyPath),
        fingerprint: meta.fingerprint,
      });
    } catch {
      certificates.push({
        sniKey,
        domain: sniKey.startsWith('wildcard.') ? `*.${sniKey.slice('wildcard.'.length)}` : sniKey,
        subject: sniKey,
        issuer: 'Desconhecido',
        validTo: null,
        daysRemaining: null,
        hasPrivateKey: fs.existsSync(keyPath),
        fingerprint: null,
      });
    }
  }

  certificates.sort((a, b) => a.domain.localeCompare(b.domain));

  return {
    certsDir: domainsDir,
    isProductionDir,
    openrestyInstalled: isOpenrestyInstalled(),
    certificates,
  };
}

export function importPfxBatch(files: PfxUploadItem[], password = ''): PfxImportResult {
  const privileged = usePrivilegedOperation<PfxImportResult>('cert-import', { files, password });
  if (privileged) return privileged;
  const { rootDir, domainsDir, isProductionDir } = resolveCertsPaths();
  const importedDomains = new Set<string>();
  const errors: Array<{ filename: string; error: string }> = [];
  const modifiedPaths: Array<{ targetPath: string; backupPath: string | null }> = [];
  let importedFiles = 0;

  for (const item of files) {
    const safeName = path.basename(item.filename || 'cert.pfx');
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'wafbot-pfx-'));

    try {
      const buf = Buffer.from(item.contentBase64, 'base64');
      if (buf.length === 0) {
        throw new Error('Ficheiro vazio.');
      }

      const pfxPath = path.join(tmpDir, 'input.pfx');
      const certPem = path.join(tmpDir, 'cert.pem');
      const chainPem = path.join(tmpDir, 'chain.pem');
      const keyPem = path.join(tmpDir, 'privkey.pem');

      fs.writeFileSync(pfxPath, buf);

      runPkcs12(
        ['-in', pfxPath, '-clcerts', '-nokeys', '-passin', 'env:PFX_PASS', '-out', certPem],
        password
      );
      try {
        runPkcs12(
          ['-in', pfxPath, '-cacerts', '-nokeys', '-chain', '-passin', 'env:PFX_PASS', '-out', chainPem],
          password
        );
      } catch {
        // Optional intermediate chain
      }
      runPkcs12(
        ['-in', pfxPath, '-nocerts', '-nodes', '-passin', 'env:PFX_PASS', '-out', keyPem],
        password
      );

      const certContent = fs.readFileSync(certPem, 'utf-8');
      const chainContent = fs.existsSync(chainPem) ? fs.readFileSync(chainPem, 'utf-8') : '';
      const fullchainContent = `${certContent.trim()}\n${chainContent.trim()}\n`.trim() + '\n';
      const keyContent = fs.readFileSync(keyPem, 'utf-8');

      if (!keyContent.includes('PRIVATE KEY')) {
        throw new Error('O ficheiro .pfx não contém chave privada (HasPrivateKey).');
      }

      const meta = parseX509Metadata(certPem);
      if (meta.hosts.length === 0) {
        throw new Error('Não foi possível detetar SAN DNS nem CN no certificado.');
      }

      for (const host of meta.hosts) {
        if (!/^[a-z0-9.*-]+$/i.test(host) || host.includes('..')) {
          continue;
        }
        const sniKey = host.startsWith('*.') ? `wildcard.${host.slice(2)}` : host;
        const targetDomainDir = path.join(domainsDir, sniKey);
        captureCertificateChange(rootDir, modifiedPaths, targetDomainDir);
        fs.mkdirSync(targetDomainDir, { recursive: true });
        fs.writeFileSync(path.join(targetDomainDir, 'fullchain.pem'), fullchainContent, 'utf-8');
        fs.writeFileSync(path.join(targetDomainDir, 'privkey.pem'), keyContent, {
          encoding: 'utf-8',
          mode: isProductionDir ? 0o640 : 0o600,
        });
        importedDomains.add(host);
      }

      // Ensure fallback certificate exists on first import
      const fallbackCert = path.join(rootDir, 'fullchain.pem');
      const fallbackKey = path.join(rootDir, 'privkey.pem');
      if (!fs.existsSync(fallbackCert) || !fs.existsSync(fallbackKey)) {
        captureCertificateChange(rootDir, modifiedPaths, fallbackCert);
        captureCertificateChange(rootDir, modifiedPaths, fallbackKey);
        fs.writeFileSync(fallbackCert, fullchainContent, 'utf-8');
        fs.writeFileSync(fallbackKey, keyContent, { encoding: 'utf-8', mode: isProductionDir ? 0o640 : 0o600 });
      }

      importedFiles += 1;
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Falha ao processar .pfx.';
      errors.push({
        filename: safeName,
        error: msg.includes('mac verify error')
          ? 'Password do .pfx incorreta.'
          : msg,
      });
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  }

  const reload =
    isProductionDir && importedDomains.size > 0
      ? (() => {
          execFileSync('chown', ['-R', 'root:wafbot-openresty', rootDir], { stdio: 'pipe' });
          execFileSync('find', [rootDir, '-type', 'd', '-exec', 'chmod', '0750', '{}', '+'], { stdio: 'pipe' });
          execFileSync('find', [rootDir, '-type', 'f', '-name', 'privkey.pem', '-exec', 'chmod', '0640', '{}', '+'], { stdio: 'pipe' });
          return reloadOpenresty();
        })()
      : { reloaded: false, message: undefined };
  if (isProductionDir && importedDomains.size > 0 && !reload.reloaded) {
    for (const change of modifiedPaths.reverse()) {
      restoreCertificatePath(change.targetPath, change.backupPath);
    }
    importedDomains.clear();
    importedFiles = 0;
    errors.push({ filename: 'OpenResty', error: reload.message ?? 'O novo certificado não foi ativado.' });
  }

  return {
    importedFiles,
    importedDomains: Array.from(importedDomains).sort(),
    errors,
    openrestyReloaded: reload.reloaded,
    openrestyMessage: reload.message,
    inventory: listCertificates(),
  };
}

export function deleteCertificate(sniKey: string): {
  deleted: boolean;
  openrestyReloaded: boolean;
  inventory: CertInventoryResponse;
} {
  if (!/^[a-z0-9._-]+$/i.test(sniKey) || sniKey.includes('..')) {
    throw new Error('Identificador de domínio inválido.');
  }
  const privileged = usePrivilegedOperation<{
    deleted: boolean;
    openrestyReloaded: boolean;
    inventory: CertInventoryResponse;
  }>('cert-delete', { sniKey });
  if (privileged) return privileged;
  const { rootDir, domainsDir, isProductionDir } = resolveCertsPaths();
  const targetDir = path.join(domainsDir, sniKey);
  if (!fs.existsSync(targetDir)) {
    return {
      deleted: false,
      openrestyReloaded: false,
      inventory: listCertificates(),
    };
  }
  const backupPath = backupCertificatePath(rootDir, targetDir);
  fs.rmSync(targetDir, { recursive: true, force: true });
  const reload = isProductionDir ? reloadOpenresty() : { reloaded: false };
  if (isProductionDir && !reload.reloaded) {
    restoreCertificatePath(targetDir, backupPath);
    const restored = reloadOpenresty();
    throw new Error(restored.reloaded ? 'O novo estado de certificados foi recusado; certificado anterior restaurado.' : 'O novo estado de certificados falhou e a reativação do certificado anterior também falhou.');
  }
  return {
    deleted: true,
    openrestyReloaded: reload.reloaded,
    inventory: listCertificates(),
  };
}
