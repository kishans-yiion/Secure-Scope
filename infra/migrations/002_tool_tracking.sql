-- 002_tool_tracking.sql: Individual tool execution tracking and catalog (SQLite)
CREATE TABLE IF NOT EXISTS tool_executions (
  id TEXT PRIMARY KEY,
  company_id TEXT NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
  audit_id TEXT NOT NULL REFERENCES audits(id) ON DELETE CASCADE,
  scan_job_id TEXT NOT NULL REFERENCES scan_jobs(id) ON DELETE CASCADE,
  tool_name TEXT NOT NULL,
  tool_version TEXT,
  execution_order INTEGER DEFAULT 0,
  mode TEXT NOT NULL,
  status TEXT NOT NULL,
  attempt_number INTEGER NOT NULL DEFAULT 1,
  started_at TEXT,
  finished_at TEXT,
  duration_ms INTEGER DEFAULT 0,
  exit_code INTEGER,
  error_message TEXT,
  findings_count INTEGER DEFAULT 0,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tool_execution_attempts (
  id TEXT PRIMARY KEY,
  tool_execution_id TEXT NOT NULL REFERENCES tool_executions(id) ON DELETE CASCADE,
  attempt_number INTEGER NOT NULL,
  status TEXT NOT NULL,
  started_at TEXT NOT NULL,
  finished_at TEXT,
  duration_ms INTEGER DEFAULT 0,
  exit_code INTEGER,
  error_message TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tool_catalog (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  version TEXT,
  supported_modes TEXT NOT NULL,
  requires_active_approval INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
);
