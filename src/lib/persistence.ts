import { randomBytes } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { backup, DatabaseSync } from 'node:sqlite';

const configuredPath = process.env.WAFBOT_DB_PATH?.trim() ||
  (process.env.NODE_ENV === 'production'
    ? '/var/lib/wafbot-ui/wafbot.sqlite'
    : path.resolve('.wafbot-data/wafbot.sqlite'));
const databasePath = configuredPath === ':memory:' ? configuredPath : path.resolve(configuredPath);

if (databasePath !== ':memory:') {
  fs.mkdirSync(path.dirname(databasePath), { recursive: true, mode: 0o700 });
}

const database = new DatabaseSync(databasePath);
database.exec(`
  PRAGMA journal_mode = WAL;
  PRAGMA foreign_keys = ON;
  CREATE TABLE IF NOT EXISTS state_records (
    record_key TEXT PRIMARY KEY,
    record_value TEXT NOT NULL,
    updated_at TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS operation_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    category TEXT NOT NULL,
    action TEXT NOT NULL,
    occurred_at TEXT NOT NULL,
    details TEXT NOT NULL
  );
  CREATE INDEX IF NOT EXISTS operation_history_time_idx ON operation_history(occurred_at DESC);
`);

if (databasePath !== ':memory:') {
  fs.chmodSync(databasePath, 0o600);
}

function pruneBackups(): void {
  if (databasePath === ':memory:') return;
  const directory = path.dirname(databasePath);
  const base = path.basename(databasePath);
  const backups = fs.readdirSync(directory)
    .filter((name) => name.startsWith(`${base}.backup-`))
    .map((name) => ({ name, modifiedAt: fs.statSync(path.join(directory, name)).mtimeMs }))
    .sort((left, right) => right.modifiedAt - left.modifiedAt);
  const backupGroups = [
    { files: backups.filter(({ name }) => name.includes('.backup-daily-')), keep: 35 },
    { files: backups.filter(({ name }) => name.includes('.backup-config-')), keep: 30 },
    { files: backups.filter(({ name }) => !name.includes('.backup-daily-') && !name.includes('.backup-config-')), keep: 5 },
  ];
  for (const { files, keep } of backupGroups) {
    for (const { name } of files.slice(keep)) fs.rmSync(path.join(directory, name), { force: true });
  }
}

async function createBackup(reason: 'daily' | 'config'): Promise<void> {
  if (databasePath === ':memory:') return;
  const date = new Date().toISOString().slice(0, 10);
  if (reason === 'daily') {
    const directory = path.dirname(databasePath);
    const base = path.basename(databasePath);
    if (fs.readdirSync(directory).some((name) => name.startsWith(`${base}.backup-daily-${date}-`))) return;
  }
  const backupPath = `${databasePath}.backup-${reason}-${date}-${randomBytes(4).toString('hex')}`;
  await backup(database, backupPath);
  fs.chmodSync(backupPath, 0o600);
  pruneBackups();
}

let writeQueue = Promise.resolve();

function withWriteLock(write: () => void, backupReason: 'daily' | 'config' = 'daily'): Promise<void> {
  const operation = writeQueue.then(async () => {
    await createBackup(backupReason);
    database.exec('BEGIN IMMEDIATE');
    try {
      write();
      database.exec('COMMIT');
    } catch (error) {
      database.exec('ROLLBACK');
      throw error;
    }
  });
  writeQueue = operation.catch(() => undefined);
  return operation;
}

export function readRecord<T>(key: string, fallback: T): T {
  const row = database.prepare('SELECT record_value FROM state_records WHERE record_key = ?').get(key) as
    | { record_value: string }
    | undefined;
  if (!row) return fallback;
  try {
    return JSON.parse(row.record_value) as T;
  } catch {
    return fallback;
  }
}

export async function writeRecord(key: string, value: unknown): Promise<void> {
  await withWriteLock(() => {
    database.prepare(`
      INSERT INTO state_records(record_key, record_value, updated_at)
      VALUES(?, ?, ?)
      ON CONFLICT(record_key) DO UPDATE SET
        record_value = excluded.record_value,
        updated_at = excluded.updated_at
    `).run(key, JSON.stringify(value), new Date().toISOString());
  }, key === 'waf.config' ? 'config' : 'daily');
}

export async function deleteRecord(key: string): Promise<void> {
  await withWriteLock(() => {
    database.prepare('DELETE FROM state_records WHERE record_key = ?').run(key);
  }, key === 'waf.config' ? 'config' : 'daily');
}

export async function recordHistory(category: string, action: string, details: unknown): Promise<void> {
  await withWriteLock(() => {
    database.prepare(`
      INSERT INTO operation_history(category, action, occurred_at, details)
      VALUES(?, ?, ?, ?)
    `).run(category, action, new Date().toISOString(), JSON.stringify(details));
    database.prepare(`
      DELETE FROM operation_history
      WHERE id NOT IN (SELECT id FROM operation_history ORDER BY id DESC LIMIT 2000)
    `).run();
  });
}

export function readHistory(category?: string, limit = 100): Array<{
  id: number;
  category: string;
  action: string;
  occurredAt: string;
  details: unknown;
}> {
  const safeLimit = Math.max(1, Math.min(500, Math.floor(limit)));
  const rows = (category
    ? database.prepare(`
        SELECT id, category, action, occurred_at, details
        FROM operation_history WHERE category = ? ORDER BY id DESC LIMIT ?
      `).all(category, safeLimit)
    : database.prepare(`
        SELECT id, category, action, occurred_at, details
        FROM operation_history ORDER BY id DESC LIMIT ?
      `).all(safeLimit)) as Array<{
        id: number;
        category: string;
        action: string;
        occurred_at: string;
        details: string;
      }>;
  return rows.map((row) => ({
    id: row.id,
    category: row.category,
    action: row.action,
    occurredAt: row.occurred_at,
    details: JSON.parse(row.details) as unknown,
  }));
}
