import type { DatabaseSync } from 'node:sqlite';

export function recordBaselineMigration(db: DatabaseSync): void {
  db.exec(`
    CREATE TABLE IF NOT EXISTS schema_migrations (
      id TEXT PRIMARY KEY,
      applied_at TEXT NOT NULL
    );
  `);
  db.prepare(
    `INSERT OR IGNORE INTO schema_migrations (id, applied_at) VALUES (?, ?)`
  ).run('001_initial_schema', new Date().toISOString());
}
