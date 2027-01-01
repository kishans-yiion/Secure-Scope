-- 001_initial_schema.sql
-- Baseline tracking record for Secure Scope SQLite schema
CREATE TABLE IF NOT EXISTS schema_migrations (
  id TEXT PRIMARY KEY,
  applied_at TEXT NOT NULL
);
