import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import path from 'node:path';
import { promisify } from 'node:util';
import { db } from '../db/database.js';
import { validateTargetAndScope, type ScopeConfig } from './scopePolicy.js';
import { writeProtectedEvidence } from './fileStorage.js';
import { createNotification, logActivity } from '../middleware/auth.js';

const execFileAsync = promisify(execFile);
const SCANNER_PATH = path.resolve(process.cwd(), '..', 'scanner', 'scanner.py');

interface RawFinding {
  title: string;
  description: string;
  category: string;
  cwe_id: string | null;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  cvss_score: number | null;
  cvss_vector?: string | null;
  root_cause?: string | null;
  confidence: 'high' | 'medium' | 'low';
  rule_id: string;
  affected_url?: string;
  potential_impact?: string;
  remediation_guidance: string;
  evidence: string;
}

interface ScannerOutput {
  status: 'completed' | 'blocked' | 'failed';
  blocked_reason?: string;
  scanner_name: string;
  scanner_version: string;
  http_status?: number;
  resolved_ips?: string[];
  dns_records?: Record<string, unknown>;
  tls?: Record<string, unknown>;
  technologies?: string[];
  crawled_pages?: Array<{ url: string; status: number; title?: string }>;
  findings: RawFinding[];
  risk_score: number;
  risk_category: string;
  coverage_percent: number;
  coverage: { completed: string[]; failed: string[]; blocked: string[]; skipped: string[] };
  tool_execution_log?: Array<{ tool: string; mode: string; status: string; detail?: string }>;
  tools: Array<{ id: string; name: string; version: string; status: string }>;
}

let cachedInventory: { tools: any[]; expiresAt: number } | null = null;

export async function getScannerInventory() {
  if (cachedInventory && Date.now() < cachedInventory.expiresAt) {
    return cachedInventory.tools;
  }
  try {
    const { stdout } = await execFileAsync('python', [SCANNER_PATH, '--url', 'https://example.com', '--allowed-hosts', '["example.com"]', '--inventory-only'], {
      timeout: 5000,
    });
    const tools = JSON.parse(stdout).tools;
    cachedInventory = { tools, expiresAt: Date.now() + 60_000 };
    return tools;
  } catch {
    return cachedInventory?.tools ?? [];
  }
}

export async function executeScanJob(
  jobId: string,
  opts: { enableNmap?: boolean; enableWapitiFull?: boolean } = {}
): Promise<void> {
  const job = db
    .prepare(
      `SELECT j.*, a.status as auth_status, a.valid_from, a.valid_until,
              s.allowed_hosts_json, s.allowed_paths_json, s.excluded_paths_json,
              s.allowed_profiles_json, s.allow_http
       FROM scan_jobs j
       JOIN authorizations a ON a.id = j.authorization_id
       JOIN audit_scopes s ON s.authorization_id = a.id
       WHERE j.id = ?`
    )
    .get(jobId) as
    | {
        id: string;
        company_id: string;
        audit_id: string;
        website_id: string;
        target_url: string;
        profile: string;
        status: string;
        requested_by: string;
        auth_status: string;
        valid_from: string;
        valid_until: string;
        allowed_hosts_json: string;
        allowed_paths_json: string;
        excluded_paths_json: string;
        allowed_profiles_json: string;
        allow_http: number;
      }
    | undefined;

  if (!job || job.status === 'cancel_requested' || job.status === 'cancelled') return;

  const scope: ScopeConfig = {
    allowedHosts: JSON.parse(job.allowed_hosts_json),
    allowedPaths: JSON.parse(job.allowed_paths_json),
    excludedPaths: JSON.parse(job.excluded_paths_json),
    allowedProfiles: JSON.parse(job.allowed_profiles_json),
    allowHttp: job.allow_http === 1,
  };

  const validation = await validateTargetAndScope(
    job.target_url,
    { id: job.id, status: job.auth_status, valid_from: job.valid_from, valid_until: job.valid_until },
    scope,
    job.profile
  );

  if (!validation.valid) {
    const now = new Date().toISOString();
    db.prepare(`UPDATE scan_jobs SET status = 'blocked', blocked_reason = ?, finished_at = ?, logs_text = ? WHERE id = ?`).run(
      validation.reason ?? 'Scope validation failed',
      now,
      `[BLOCKED] ${validation.reason}`,
      job.id
    );
    createNotification({
      companyId: job.company_id,
      userId: job.requested_by,
      title: 'Scan Job Blocked',
      message: validation.reason ?? 'Scope validation failed.',
      severity: 'warning',
    });
    return;
  }

  const startedAt = new Date().toISOString();
  db.prepare(`UPDATE scan_jobs SET status = 'running', started_at = ? WHERE id = ?`).run(startedAt, job.id);
  db.prepare(`UPDATE audits SET status = 'in_progress', updated_at = ? WHERE id = ?`).run(startedAt, job.audit_id);

  try {
    const args = [
      SCANNER_PATH,
      '--url',
      validation.canonicalUrl!,
      '--allowed-hosts',
      JSON.stringify(scope.allowedHosts),
      '--profile',
      ['basic', 'standard', 'advanced'].includes(job.profile) ? job.profile : 'standard',
    ];
    if (scope.allowHttp) args.push('--allow-http');
    if (opts.enableNmap) args.push('--enable-nmap');
    if (opts.enableWapitiFull) args.push('--enable-wapiti-full');

    const { stdout } = await execFileAsync('python', args, { timeout: 360000, maxBuffer: 4 * 1024 * 1024 });
    const parsed = JSON.parse(stdout) as ScannerOutput;
    const finishedAt = new Date().toISOString();

    const fresh = db.prepare('SELECT status FROM scan_jobs WHERE id = ?').get(job.id) as { status: string };
    if (fresh.status === 'cancel_requested' || fresh.status === 'cancelled') {
      db.prepare(`UPDATE scan_jobs SET status = 'cancelled', finished_at = ? WHERE id = ?`).run(finishedAt, job.id);
      return;
    }

    if (parsed.status === 'blocked' || parsed.status === 'failed') {
      const reasonText = parsed.blocked_reason ?? 'Execution did not complete';
      db.prepare(
        `UPDATE scan_jobs SET status = ?, blocked_reason = ?, logs_text = ?, coverage_json = ?, tools_json = ?, finished_at = ? WHERE id = ?`
      ).run(
        parsed.status,
        reasonText,
        `[${parsed.status.toUpperCase()}] ${reasonText}`,
        JSON.stringify(parsed.coverage),
        JSON.stringify(parsed.tools),
        finishedAt,
        job.id
      );
      db.prepare(`UPDATE audits SET status = 'failed', updated_at = ? WHERE id = ?`).run(finishedAt, job.audit_id);
      createNotification({
        companyId: job.company_id,
        userId: job.requested_by,
        title: 'Scanner Failure',
        message: parsed.blocked_reason ?? 'Scan failed.',
        severity: 'error',
      });
      return;
    }

    // Layer 1: Preserve Raw Scanner Output (never deleted) with SHA-256 integrity hash
    const rawHash = crypto.createHash('sha256').update(stdout).digest('hex');
    db.prepare(
      `INSERT INTO raw_scan_outputs (id, company_id, scan_job_id, scanner_name, scanner_version, raw_json, sha256_hash, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(crypto.randomUUID(), job.company_id, job.id, parsed.scanner_name, parsed.scanner_version, stdout, rawHash, finishedAt);
    try {
      writeProtectedEvidence(job.audit_id, 'scanner-outputs', `${job.id}.json`, stdout);
    } catch {
      // Non-fatal in read-only test environments
    }

    // Record per-tool execution history in tool_executions & tool_execution_attempts
    const durationMs = Math.max(0, Date.parse(finishedAt) - Date.parse(startedAt));
    const toolEntries = Array.isArray(parsed.tool_execution_log) ? parsed.tool_execution_log : [];
    const insertToolExec = db.prepare(
      `INSERT INTO tool_executions (id, company_id, audit_id, scan_job_id, tool_name, tool_version, execution_order, mode, status, attempt_number, started_at, finished_at, duration_ms, exit_code, error_message, findings_count, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, 0, ?)`
    );
    const insertToolAttempt = db.prepare(
      `INSERT INTO tool_execution_attempts (id, tool_execution_id, attempt_number, status, started_at, finished_at, duration_ms, exit_code, error_message, created_at)
       VALUES (?, ?, 1, ?, ?, ?, ?, ?, ?, ?)`
    );
    toolEntries.forEach((te: any, orderIdx: number) => {
      const execId = crypto.randomUUID();
      const detailStr = String(te.detail || '');
      let tStatus = String(te.status || 'completed');
      if (tStatus === 'skipped' && detailStr.toLowerCase().includes('timed out')) {
        tStatus = 'timed_out';
      }
      const isOk = tStatus === 'completed' || tStatus === 'completed_with_findings' || tStatus === 'completed_no_findings';
      const errMsg = isOk ? null : detailStr;
      const exitCode = typeof te.exit_code === 'number' ? te.exit_code : (isOk ? 0 : 1);
      const tDuration = typeof te.duration_ms === 'number' ? te.duration_ms : durationMs;
      const tFindings = typeof te.findings_count === 'number' ? te.findings_count : 0;
      insertToolExec.run(execId, job.company_id, job.audit_id, job.id, te.tool, parsed.scanner_version, orderIdx + 1, te.mode || 'passive', tStatus, startedAt, finishedAt, tDuration, exitCode, errMsg, finishedAt);
      db.prepare('UPDATE tool_executions SET findings_count = ? WHERE id = ?').run(tFindings, execId);
      insertToolAttempt.run(crypto.randomUUID(), execId, tStatus, startedAt, finishedAt, tDuration, exitCode, errMsg, finishedAt);
    });

    // Store website info snapshot
    const infoSnapshot = {
      http_status: parsed.http_status,
      resolved_ips: parsed.resolved_ips,
      dns_records: parsed.dns_records,
      tls: parsed.tls,
      technologies: parsed.technologies,
      crawled_pages: parsed.crawled_pages ?? [],
      collected_at: finishedAt,
    };
    db.prepare('UPDATE websites SET last_info_json = ? WHERE id = ? AND company_id = ?').run(
      JSON.stringify(infoSnapshot),
      job.website_id,
      job.company_id
    );

    const insertFinding = db.prepare(
      `INSERT INTO findings (
         id, finding_code, company_id, audit_id, scan_job_id, affected_url, title, description, category, cwe_id,
         severity, cvss_score, cvss_vector, posture_rank, confidence, status, retest_result, assigned_developer,
         scanner_name, scanner_version, rule_id, root_cause, potential_impact, remediation_guidance,
         first_seen_at, last_seen_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', 'Not Retested', 'Security Reviewer', ?, ?, ?, ?, ?, ?, ?, ?)`
    );

    const insertEvidence = db.prepare(
      `INSERT INTO evidence_artifacts (id, company_id, finding_id, scan_job_id, artifact_type, sanitized_content, sha256_hash, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
    );

    const existingCount = (db.prepare('SELECT COUNT(*) as c FROM findings WHERE company_id = ?').get(job.company_id) as { c: number }).c;
    const sevOrder: Record<string, number> = { critical: 1, high: 2, medium: 3, low: 4, info: 5 };
    const sortedFindings = [...parsed.findings].sort((a, b) => (sevOrder[a.severity] ?? 9) - (sevOrder[b.severity] ?? 9));

    let insertedCount = 0;
    for (let idx = 0; idx < sortedFindings.length; idx++) {
      const f = sortedFindings[idx];
      const targetAffectedUrl = f.affected_url || validation.canonicalUrl!;
      const existing = db
        .prepare('SELECT id FROM findings WHERE audit_id = ? AND rule_id = ? AND affected_url = ?')
        .get(job.audit_id, f.rule_id, targetAffectedUrl) as { id: string } | undefined;
      if (existing) {
        db.prepare('UPDATE findings SET last_seen_at = ? WHERE id = ?').run(finishedAt, existing.id);
        continue;
      }

      const findingId = crypto.randomUUID();
      const findingCode = `FIND-${String(existingCount + insertedCount + 1).padStart(4, '0')}`;
      const postureRank = idx + 1;
      insertFinding.run(
        findingId,
        findingCode,
        job.company_id,
        job.audit_id,
        job.id,
        targetAffectedUrl,
        f.title,
        f.description,
        f.category,
        f.cwe_id,
        f.severity,
        f.cvss_score ?? null,
        f.cvss_vector ?? null,
        postureRank,
        f.confidence,
        parsed.scanner_name,
        parsed.scanner_version,
        f.rule_id,
        f.root_cause ?? `Missing or misconfigured ${f.category.toLowerCase()} control.`,
        f.potential_impact ?? null,
        f.remediation_guidance,
        finishedAt,
        finishedAt
      );
      insertedCount++;

      const evHash = crypto.createHash('sha256').update(f.evidence).digest('hex');
      insertEvidence.run(crypto.randomUUID(), job.company_id, findingId, job.id, 'scanner_observation', f.evidence, evHash, finishedAt);
    }

    const logText = `[COMPLETED] ${parsed.scanner_name}@${parsed.scanner_version} | HTTP ${parsed.http_status ?? 'N/A'} | Risk: ${parsed.risk_score}/100 (${parsed.risk_category}) | Coverage: ${parsed.coverage_percent}% | New Findings: ${insertedCount}`;
    db.prepare(
      `UPDATE scan_jobs SET status = 'completed', coverage_json = ?, info_json = ?, tools_json = ?, logs_text = ?, finished_at = ? WHERE id = ?`
    ).run(
      JSON.stringify(parsed.coverage),
      JSON.stringify(infoSnapshot),
      JSON.stringify(parsed.tool_execution_log ?? parsed.tools),
      logText,
      finishedAt,
      job.id
    );

    db.prepare(
      `UPDATE audits SET status = 'review_required', risk_score = ?, risk_category = ?, coverage_percent = ?, updated_at = ? WHERE id = ?`
    ).run(parsed.risk_score, parsed.risk_category, parsed.coverage_percent, finishedAt, job.audit_id);

    logActivity({
      companyId: job.company_id,
      actorUserId: job.requested_by,
      action: 'scan_job_completed',
      resourceType: 'scan_job',
      resourceId: job.id,
      outcome: 'success',
      details: { findingsCount: insertedCount, riskScore: parsed.risk_score },
    });

    createNotification({
      companyId: job.company_id,
      userId: job.requested_by,
      title: 'Assessment Completed',
      message: `Scan on ${validation.canonicalUrl} completed (${parsed.risk_category} Risk: ${parsed.risk_score}/100, Coverage: ${parsed.coverage_percent}%).`,
      severity: parsed.risk_category === 'Critical' || parsed.risk_category === 'High' ? 'warning' : 'success',
    });
  } catch (err) {
    const finishedAt = new Date().toISOString();
    const message = err instanceof Error ? err.message : 'Unknown scanner error';
    db.prepare(`UPDATE scan_jobs SET status = 'failed', blocked_reason = ?, logs_text = ?, finished_at = ? WHERE id = ?`).run(
      message,
      `[ERROR] ${message}`,
      finishedAt,
      job.id
    );
    db.prepare(`UPDATE audits SET status = 'failed', updated_at = ? WHERE id = ?`).run(finishedAt, job.audit_id);
    createNotification({
      companyId: job.company_id,
      userId: job.requested_by,
      title: 'Scanner Failure',
      message,
      severity: 'error',
    });
  }
}

export async function retrySingleTool(jobId: string, toolName: string): Promise<void> {
  const job = db
    .prepare(
      `SELECT j.*, a.status as auth_status, a.valid_from, a.valid_until,
              s.allowed_hosts_json, s.allowed_paths_json, s.excluded_paths_json,
              s.allowed_profiles_json, s.allow_http
       FROM scan_jobs j
       JOIN authorizations a ON a.id = j.authorization_id
       JOIN audit_scopes s ON s.authorization_id = a.id
       WHERE j.id = ?`
    )
    .get(jobId) as any;

  if (!job) return;

  const scope: ScopeConfig = {
    allowedHosts: JSON.parse(job.allowed_hosts_json),
    allowedPaths: JSON.parse(job.allowed_paths_json),
    excludedPaths: JSON.parse(job.excluded_paths_json),
    allowedProfiles: JSON.parse(job.allowed_profiles_json),
    allowHttp: Boolean(job.allow_http),
  };

  const validation = await validateTargetAndScope(
    job.target_url,
    { id: job.authorization_id, status: job.auth_status, valid_from: job.valid_from, valid_until: job.valid_until },
    scope,
    job.profile
  );
  if (!validation.valid) return;

  const startedAt = new Date().toISOString();
  const args = [
    SCANNER_PATH,
    '--url',
    validation.canonicalUrl!,
    '--allowed-hosts',
    JSON.stringify(scope.allowedHosts),
    '--profile',
    job.profile,
    '--only-tool',
    toolName,
  ];
  if (scope.allowHttp) args.push('--allow-http');
  if (toolName.toLowerCase().includes('nmap')) args.push('--enable-nmap');
  if (toolName.toLowerCase().includes('wapiti')) args.push('--enable-wapiti-full');

  try {
    const { stdout } = await execFileAsync('python', args, { timeout: 240000, maxBuffer: 4 * 1024 * 1024 });
    const parsed = JSON.parse(stdout) as ScannerOutput;
    const finishedAt = new Date().toISOString();

    const existingTools: Array<{ tool: string; mode: string; status: string; detail?: string }> = job.tools_json
      ? (() => { try { return JSON.parse(job.tools_json); } catch { return []; } })()
      : [];
    const updatedEntry = (parsed.tool_execution_log || []).find((t) => t.tool.toLowerCase() === toolName.toLowerCase());

    if (updatedEntry) {
      const idx = existingTools.findIndex((t) => t.tool.toLowerCase() === toolName.toLowerCase());
      if (idx >= 0) existingTools[idx] = updatedEntry;
      else existingTools.push(updatedEntry);

      db.prepare('UPDATE scan_jobs SET tools_json = ?, finished_at = ? WHERE id = ?').run(
        JSON.stringify(existingTools),
        finishedAt,
        job.id
      );

      const execRow = db
        .prepare('SELECT id, attempt_number FROM tool_executions WHERE scan_job_id = ? AND LOWER(tool_name) = LOWER(?)')
        .get(job.id, toolName) as { id: string; attempt_number: number } | undefined;

      const retryDurationMs = Math.max(0, Date.parse(finishedAt) - Date.parse(startedAt));
      const isOk = updatedEntry.status === 'completed' || updatedEntry.status === 'completed_with_findings' || updatedEntry.status === 'completed_no_findings';
      const exitCode = isOk ? 0 : 1;
      const errMsg = isOk ? null : (updatedEntry.detail || '');
      if (execRow) {
        const nextAttempt = (execRow.attempt_number || 1) + 1;
        db.prepare(
          'UPDATE tool_executions SET status = ?, attempt_number = ?, started_at = ?, finished_at = ?, duration_ms = ?, exit_code = ?, error_message = ? WHERE id = ?'
        ).run(updatedEntry.status, nextAttempt, startedAt, finishedAt, retryDurationMs, exitCode, errMsg, execRow.id);
        db.prepare(
          'INSERT INTO tool_execution_attempts (id, tool_execution_id, attempt_number, status, started_at, finished_at, duration_ms, exit_code, error_message, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'
        ).run(crypto.randomUUID(), execRow.id, nextAttempt, updatedEntry.status, startedAt, finishedAt, retryDurationMs, exitCode, errMsg, finishedAt);
      }
    }

    createNotification({
      companyId: job.company_id,
      userId: job.requested_by,
      title: `Tool Re-test Completed: ${toolName}`,
      message: `${toolName} re-tested on ${validation.canonicalUrl} (${updatedEntry?.status ?? 'updated'}).`,
      severity: updatedEntry?.status === 'completed' ? 'success' : 'warning',
    });
  } catch (err) {
    createNotification({
      companyId: job.company_id,
      userId: job.requested_by,
      title: `Tool Re-test Failed: ${toolName}`,
      message: err instanceof Error ? err.message : 'Tool re-test failed.',
      severity: 'error',
    });
  }
}
