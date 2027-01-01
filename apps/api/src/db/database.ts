import { DatabaseSync } from 'node:sqlite';
import crypto from 'node:crypto';
import fs from 'node:fs';
import { recordBaselineMigration } from './migrations/index.js';
import path from 'node:path';

const DATA_DIR = path.resolve(process.cwd(), 'data');
fs.mkdirSync(DATA_DIR, { recursive: true });

export const DB_PATH = process.env.SECURESCOPE_DB_PATH || path.join(DATA_DIR, 'securescope.db');
export const db = new DatabaseSync(DB_PATH);

db.exec('PRAGMA busy_timeout = 5000;');
db.exec('PRAGMA foreign_keys = ON;');
try {
  db.exec('PRAGMA journal_mode = WAL;');
} catch {
  // Ignore transient lock on WAL pragma during hot-reload
}

export function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

export function verifyPassword(password: string, stored: string): boolean {
  const [salt, hash] = stored.split(':');
  if (!salt || !hash) return false;
  const derived = crypto.scryptSync(password, salt, 64);
  const hashBuf = Buffer.from(hash, 'hex');
  if (derived.length !== hashBuf.length) return false;
  return crypto.timingSafeEqual(derived, hashBuf);
}

export function initSchema(): void {
  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      email TEXT NOT NULL UNIQUE,
      full_name TEXT NOT NULL,
      job_title TEXT DEFAULT 'Security Engineer',
      password_hash TEXT NOT NULL,
      is_platform_admin INTEGER NOT NULL DEFAULT 0,
      mfa_enabled INTEGER NOT NULL DEFAULT 0,
      email_verified INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS password_resets (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      token TEXT NOT NULL UNIQUE,
      expires_at TEXT NOT NULL,
      used INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS sessions (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      active_company_id TEXT,
      csrf_token TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS companies (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      slug TEXT NOT NULL UNIQUE,
      industry TEXT,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS company_memberships (
      id TEXT PRIMARY KEY,
      company_id TEXT NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      role TEXT NOT NULL CHECK (role IN ('company_owner', 'security_auditor', 'developer', 'viewer')),
      status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
      created_at TEXT NOT NULL,
      UNIQUE (company_id, user_id)
    );

    CREATE TABLE IF NOT EXISTS websites (
      id TEXT PRIMARY KEY,
      company_id TEXT NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
      name TEXT NOT NULL,
      base_url TEXT NOT NULL,
      canonical_host TEXT NOT NULL,
      environment TEXT NOT NULL DEFAULT 'production',
      criticality TEXT NOT NULL DEFAULT 'medium',
      archived INTEGER NOT NULL DEFAULT 0,
      last_info_json TEXT,
      created_by TEXT NOT NULL REFERENCES users(id),
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS authorizations (
      id TEXT PRIMARY KEY,
      company_id TEXT NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
      website_id TEXT NOT NULL REFERENCES websites(id) ON DELETE CASCADE,
      representative_name TEXT NOT NULL,
      representative_email TEXT NOT NULL,
      evidence_note TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'revoked', 'expired')),
      valid_from TEXT NOT NULL,
      valid_until TEXT NOT NULL,
      approved_by TEXT REFERENCES users(id),
      approved_at TEXT,
      dns_verification_token TEXT,
      dns_verified INTEGER NOT NULL DEFAULT 0,
      version INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS audit_scopes (
      id TEXT PRIMARY KEY,
      company_id TEXT NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
      authorization_id TEXT NOT NULL REFERENCES authorizations(id) ON DELETE CASCADE,
      allowed_hosts_json TEXT NOT NULL,
      allowed_paths_json TEXT NOT NULL DEFAULT '["/"]',
      excluded_paths_json TEXT NOT NULL DEFAULT '[]',
      allowed_profiles_json TEXT NOT NULL DEFAULT '["basic","standard","advanced"]',
      allow_http INTEGER NOT NULL DEFAULT 0,
      max_requests_per_min INTEGER NOT NULL DEFAULT 30,
      version INTEGER NOT NULL DEFAULT 1,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS audits (
      id TEXT PRIMARY KEY,
      company_id TEXT NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
      website_id TEXT NOT NULL REFERENCES websites(id) ON DELETE CASCADE,
      authorization_id TEXT NOT NULL REFERENCES authorizations(id),
      title TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'draft',
      scan_profile TEXT NOT NULL DEFAULT 'standard',
      parent_audit_id TEXT REFERENCES audits(id),
      risk_score INTEGER DEFAULT 0,
      risk_category TEXT DEFAULT 'Low',
      coverage_percent INTEGER DEFAULT 0,
      ai_executive_summary TEXT,
      overall_review_notes TEXT,
      overall_rating TEXT,
      created_by TEXT NOT NULL REFERENCES users(id),
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS scan_jobs (
      id TEXT PRIMARY KEY,
      company_id TEXT NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
      audit_id TEXT NOT NULL REFERENCES audits(id) ON DELETE CASCADE,
      website_id TEXT NOT NULL REFERENCES websites(id),
      authorization_id TEXT NOT NULL REFERENCES authorizations(id),
      target_url TEXT NOT NULL,
      profile TEXT NOT NULL DEFAULT 'standard',
      status TEXT NOT NULL DEFAULT 'pending_validation',
      idempotency_key TEXT,
      requested_by TEXT NOT NULL REFERENCES users(id),
      blocked_reason TEXT,
      coverage_json TEXT,
      info_json TEXT,
      tools_json TEXT,
      logs_text TEXT,
      started_at TEXT,
      finished_at TEXT,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS findings (
      id TEXT PRIMARY KEY,
      finding_code TEXT,
      company_id TEXT NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
      audit_id TEXT NOT NULL REFERENCES audits(id) ON DELETE CASCADE,
      scan_job_id TEXT NOT NULL REFERENCES scan_jobs(id) ON DELETE CASCADE,
      affected_url TEXT NOT NULL,
      title TEXT NOT NULL,
      description TEXT NOT NULL,
      category TEXT NOT NULL,
      cwe_id TEXT,
      severity TEXT NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
      cvss_score REAL,
      cvss_vector TEXT,
      posture_rank INTEGER DEFAULT 1,
      confidence TEXT NOT NULL CHECK (confidence IN ('high', 'medium', 'low')),
      status TEXT NOT NULL DEFAULT 'open',
      retest_result TEXT NOT NULL DEFAULT 'Not Retested',
      assigned_developer TEXT DEFAULT 'Security Reviewer',
      scanner_name TEXT NOT NULL,
      scanner_version TEXT NOT NULL,
      rule_id TEXT NOT NULL,
      root_cause TEXT,
      potential_impact TEXT,
      remediation_guidance TEXT NOT NULL,
      reviewer_notes TEXT,
      assigned_to TEXT REFERENCES users(id),
      first_seen_at TEXT NOT NULL,
      last_seen_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS raw_scan_outputs (
      id TEXT PRIMARY KEY,
      company_id TEXT NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
      scan_job_id TEXT NOT NULL REFERENCES scan_jobs(id) ON DELETE CASCADE,
      scanner_name TEXT NOT NULL,
      scanner_version TEXT NOT NULL,
      raw_json TEXT NOT NULL,
      sha256_hash TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS evidence_artifacts (
      id TEXT PRIMARY KEY,
      company_id TEXT NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
      finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
      scan_job_id TEXT NOT NULL REFERENCES scan_jobs(id) ON DELETE CASCADE,
      artifact_type TEXT NOT NULL,
      sanitized_content TEXT NOT NULL,
      sha256_hash TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS remediation_tasks (
      id TEXT PRIMARY KEY,
      company_id TEXT NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
      finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
      updated_by TEXT NOT NULL REFERENCES users(id),
      notes TEXT NOT NULL,
      retest_requested INTEGER NOT NULL DEFAULT 0,
      retest_outcome TEXT,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS reports (
      id TEXT PRIMARY KEY,
      company_id TEXT NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
      audit_id TEXT NOT NULL REFERENCES audits(id) ON DELETE CASCADE,
      title TEXT NOT NULL,
      version INTEGER NOT NULL DEFAULT 1,
      generated_by TEXT NOT NULL REFERENCES users(id),
      attestation_text TEXT NOT NULL,
      report_json TEXT NOT NULL,
      sha256_hash TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS activity_logs (
      id TEXT PRIMARY KEY,
      company_id TEXT,
      actor_user_id TEXT REFERENCES users(id),
      action TEXT NOT NULL,
      resource_type TEXT NOT NULL,
      resource_id TEXT,
      outcome TEXT NOT NULL,
      details_json TEXT,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS notifications (
      id TEXT PRIMARY KEY,
      company_id TEXT NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
      user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
      title TEXT NOT NULL,
      message TEXT NOT NULL,
      severity TEXT NOT NULL DEFAULT 'info',
      is_read INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS data_retention_policies (
      company_id TEXT PRIMARY KEY REFERENCES companies(id) ON DELETE CASCADE,
      classification_default TEXT NOT NULL DEFAULT 'Confidential',
      evidence_retention_days INTEGER NOT NULL DEFAULT 365,
      scan_logs_retention_days INTEGER NOT NULL DEFAULT 90,
      reports_retention_days INTEGER NOT NULL DEFAULT 1095,
      activity_logs_retention_days INTEGER NOT NULL DEFAULT 730,
      updated_by TEXT REFERENCES users(id),
      updated_at TEXT NOT NULL
    );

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
  `);
  db.exec(`PRAGMA foreign_keys = ON;`);
  recordBaselineMigration(db);
  const userCols = db.prepare(`PRAGMA table_info(users)`).all() as Array<{ name: string }>;
  if (!userCols.some((c) => c.name === 'totp_secret')) {
    db.exec(`ALTER TABLE users ADD COLUMN totp_secret TEXT;`);
  }
  // Safe additive column migrations for existing local SQLite DB
  const findingCols = db.prepare(`PRAGMA table_info(findings)`).all() as Array<{ name: string }>;
  const colNames = new Set(findingCols.map((c) => c.name));
  const addCols: Array<[string, string]> = [
    ['finding_code', 'TEXT'],
    ['cvss_vector', 'TEXT'],
    ['posture_rank', 'INTEGER DEFAULT 1'],
    ['retest_result', "TEXT NOT NULL DEFAULT 'Not Retested'"],
    ['assigned_developer', "TEXT DEFAULT 'Security Reviewer'"],
    ['root_cause', 'TEXT'],
  ];
  for (const [col, def] of addCols) {
    if (!colNames.has(col)) {
      db.exec(`ALTER TABLE findings ADD COLUMN ${col} ${def};`);
    }
  }
}

export function seedIfEmpty(): void {
  const soloExists = db.prepare("SELECT id FROM users WHERE id = 'u-solo'").get();
  if (soloExists) return;

  const now = new Date().toISOString();
  const nextYear = new Date(Date.now() + 365 * 24 * 60 * 60 * 1000).toISOString();
  const demoPass = hashPassword('SecureScope!2026');

  db.prepare(
    'INSERT OR IGNORE INTO users (id, email, full_name, job_title, password_hash, is_platform_admin, mfa_enabled, email_verified, created_at) VALUES (?, ?, ?, ?, ?, 1, 1, 1, ?)'
  ).run('u-solo', 'reviewer@securescope.local', 'Security Reviewer', 'Lead Security Reviewer', demoPass, now);

  // Reassign any existing records from legacy demo users to u-solo before removing them
  const legacyIds = "('u-admin', 'u-owner', 'u-auditor', 'u-dev', 'u-viewer')";
  db.exec(`
    DELETE FROM sessions;
    DELETE FROM company_memberships;
    UPDATE websites SET created_by = 'u-solo' WHERE created_by IN ${legacyIds};
    UPDATE authorizations SET approved_by = 'u-solo' WHERE approved_by IN ${legacyIds};
    UPDATE audits SET created_by = 'u-solo' WHERE created_by IN ${legacyIds};
    UPDATE scan_jobs SET requested_by = 'u-solo' WHERE requested_by IN ${legacyIds};
    UPDATE findings SET assigned_to = 'u-solo' WHERE assigned_to IN ${legacyIds};
    UPDATE remediation_tasks SET updated_by = 'u-solo' WHERE updated_by IN ${legacyIds};
    UPDATE reports SET generated_by = 'u-solo' WHERE generated_by IN ${legacyIds};
    UPDATE activity_logs SET actor_user_id = 'u-solo' WHERE actor_user_id IN ${legacyIds};
    UPDATE notifications SET user_id = 'u-solo' WHERE user_id IN ${legacyIds};
    UPDATE data_retention_policies SET updated_by = 'u-solo' WHERE updated_by IN ${legacyIds};
    DELETE FROM users WHERE id IN ${legacyIds};
  `);

  const compCount = (db.prepare('SELECT COUNT(*) as c FROM companies').get() as { c: number }).c;
  if (compCount === 0) {
    db.prepare('INSERT INTO companies (id, name, slug, industry, created_at) VALUES (?, ?, ?, ?, ?)').run(
      'c-acme',
      'Secure Scope Workspace',
      'securescope-workspace',
      'Security Assessment',
      now
    );
  }

  const firstComp = db.prepare('SELECT id FROM companies ORDER BY created_at ASC LIMIT 1').get() as { id: string };
  db.prepare(
    'INSERT OR IGNORE INTO company_memberships (id, company_id, user_id, role, status, created_at) VALUES (?, ?, ?, ?, ?, ?)'
  ).run('m-solo', firstComp.id, 'u-solo', 'company_owner', 'active', now);

  const siteCount = (db.prepare('SELECT COUNT(*) as c FROM websites').get() as { c: number }).c;
  if (siteCount === 0) {
    db.prepare(
      'INSERT INTO websites (id, company_id, name, base_url, canonical_host, environment, criticality, archived, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?)'
    ).run('w-example', firstComp.id, 'Example Public Portal', 'https://example.com', 'example.com', 'production', 'high', 'u-solo', now);

    db.prepare(
      `INSERT INTO authorizations (id, company_id, website_id, representative_name, representative_email, evidence_note, status, valid_from, valid_until, approved_by, approved_at, dns_verification_token, dns_verified, version, created_at)
       VALUES (?, ?, ?, ?, ?, ?, 'approved', ?, ?, 'u-solo', ?, ?, 1, 1, ?)`
    ).run(
      'auth-example',
      firstComp.id,
      'w-example',
      'Security Reviewer',
      'reviewer@securescope.local',
      'Authorized Assessment Scope #AUTH-2026-001',
      now,
      nextYear,
      now,
      'securescope-verify=solo-2026-9a8f1b',
      now
    );

    db.prepare(
      `INSERT INTO audit_scopes (id, company_id, authorization_id, allowed_hosts_json, allowed_paths_json, excluded_paths_json, allowed_profiles_json, allow_http, max_requests_per_min, version, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, 0, 30, 1, ?)`
    ).run(
      'scope-example',
      firstComp.id,
      'auth-example',
      JSON.stringify(['example.com']),
      JSON.stringify(['/']),
      JSON.stringify(['/admin', '/logout']),
      JSON.stringify(['basic', 'standard', 'advanced']),
      now
    );

    db.prepare(
      `INSERT INTO audits (id, company_id, website_id, authorization_id, title, status, scan_profile, risk_score, risk_category, coverage_percent, overall_review_notes, overall_rating, created_by, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, 'ready', 'standard', 0, 'Low', 0, ?, ?, 'u-solo', ?, ?)`
    ).run(
      'aud-example',
      firstComp.id,
      'w-example',
      'auth-example',
      'Phase 1 Security Assessment — example.com',
      'Initial onboarding completed. Ready for authorized scan execution and review.',
      'Pending Scan',
      now,
      now
    );
  }

  const catalogCount = (db.prepare('SELECT COUNT(*) as c FROM tool_catalog').get() as { c: number }).c;
  if (catalogCount === 0) {
    const now = new Date().toISOString();
    const insertTool = db.prepare(
      `INSERT OR IGNORE INTO tool_catalog (id, name, version, supported_modes, requires_active_approval, updated_at) VALUES (?, ?, ?, ?, ?, ?)`
    );
    const defaults: Array<[string, string, string, string, number]> = [
      ['python-dns-http', 'Python 3 Passive Engine', '2.1.0', '["passive"]', 0],
      ['dnspython', 'dnspython DNS Resolver', '2.6+', '["passive"]', 0],
      ['curl', 'cURL', 'system', '["passive"]', 0],
      ['httpx', 'httpx HTTP Prober', '0.29+', '["passive"]', 0],
      ['dnsx', 'dnsx', 'latest', '["passive"]', 0],
      ['subfinder', 'Subfinder', 'latest', '["passive"]', 0],
      ['amass', 'OWASP Amass', 'latest', '["passive"]', 0],
      ['whatweb', 'WhatWeb', 'git', '["passive"]', 0],
      ['testssl.sh', 'testssl.sh', 'git', '["passive"]', 0],
      ['lighthouse', 'Google Lighthouse (Passive Rubric)', '1.0', '["passive"]', 0],
      ['nuclei', 'Nuclei', 'latest', '["active"]', 1],
      ['wapiti', 'Wapiti', '3.3.8', '["active"]', 1],
      ['owasp-zap', 'OWASP ZAP', '2.17+', '["active"]', 1],
      ['nmap', 'Nmap', '7.80+', '["active"]', 1],
    ];
    for (const [id, name, version, modes, reqActive] of defaults) {
      insertTool.run(id, name, version, modes, reqActive, now);
    }
  }
}
