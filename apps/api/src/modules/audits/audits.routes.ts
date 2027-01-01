import { Router } from 'express';
import crypto from 'node:crypto';
import { z } from 'zod';
import { db } from '../../db/database.js';
import { createNotification, logActivity, requireAuth, requirePermission } from '../../middleware/auth.js';
import { paramStr } from '../../shared/utils/params.js';

export const auditsRouter = Router();
auditsRouter.use(requireAuth);

auditsRouter.get('/dashboard', requirePermission('audit:read'), (req, res) => {
  const cid = req.auth!.activeCompanyId!;
  const websitesCount = (db.prepare('SELECT COUNT(*) as c FROM websites WHERE company_id = ? AND archived = 0').get(cid) as { c: number }).c;
  const approvedAuthCount = (db.prepare("SELECT COUNT(*) as c FROM authorizations WHERE company_id = ? AND status = 'approved'").get(cid) as { c: number }).c;
  const auditsCount = (db.prepare('SELECT COUNT(*) as c FROM audits WHERE company_id = ?').get(cid) as { c: number }).c;
  const completedAudits = (db.prepare("SELECT COUNT(*) as c FROM audits WHERE company_id = ? AND status IN ('completed','review_required')").get(cid) as { c: number }).c;
  const failedAudits = (db.prepare("SELECT COUNT(*) as c FROM audits WHERE company_id = ? AND status IN ('failed','blocked')").get(cid) as { c: number }).c;
  const totalFindings = (db.prepare('SELECT COUNT(*) as c FROM findings WHERE company_id = ?').get(cid) as { c: number }).c;
  const criticalFindings = (db.prepare("SELECT COUNT(*) as c FROM findings WHERE company_id = ? AND severity = 'critical'").get(cid) as { c: number }).c;
  const latestAudit = db
    .prepare('SELECT id, title, website_id, risk_score, risk_category, coverage_percent, status FROM audits WHERE company_id = ? ORDER BY updated_at DESC LIMIT 1')
    .get(cid) as { id: string; website_id: string; [k: string]: unknown } | undefined;

  const latestWebsite = latestAudit
    ? db.prepare('SELECT id, name, base_url, canonical_host, last_info_json FROM websites WHERE id = ? AND company_id = ?').get(latestAudit.website_id, cid)
    : db.prepare('SELECT id, name, base_url, canonical_host, last_info_json FROM websites WHERE company_id = ? AND archived = 0 ORDER BY created_at DESC LIMIT 1').get(cid);

  const topFindings = db
    .prepare(
      `SELECT id, finding_code, posture_rank, title, severity, cvss_score, cvss_vector, category, cwe_id, status, retest_result, affected_url, root_cause, potential_impact, remediation_guidance
       FROM findings WHERE company_id = ?
       ORDER BY CASE severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 WHEN 'low' THEN 4 ELSE 5 END, first_seen_at DESC
       LIMIT 25`
    )
    .all(cid);

  const latestFindings = latestAudit
    ? db
        .prepare(
          `SELECT id, finding_code, posture_rank, title, severity, cvss_score, status, retest_result, affected_url, remediation_guidance
           FROM findings WHERE company_id = ? AND audit_id = ?
           ORDER BY posture_rank ASC LIMIT 15`
        )
        .all(cid, latestAudit.id as string)
    : [];

  const findingsBySeverity = db.prepare('SELECT severity, COUNT(*) as count FROM findings WHERE company_id = ? GROUP BY severity').all(cid);
  const findingsByStatus = db.prepare('SELECT status, COUNT(*) as count FROM findings WHERE company_id = ? GROUP BY status').all(cid);
  const recentJobs = db
    .prepare(
      `SELECT j.id, j.target_url, j.profile, j.status, j.blocked_reason, j.logs_text, j.coverage_json, j.info_json, j.tools_json, j.started_at, j.created_at, j.finished_at, a.title as audit_title
       FROM scan_jobs j
       JOIN audits a ON a.id = j.audit_id
       WHERE j.company_id = ?
       ORDER BY j.created_at DESC LIMIT 15`
    )
    .all(cid);

  res.json({
    counts: {
      websites: websitesCount,
      approvedAuthorizations: approvedAuthCount,
      audits: auditsCount,
      completedAudits,
      failedAudits,
      totalFindings,
      criticalFindings,
    },
    latestAudit,
    latestWebsite,
    latestFindings,
    topFindings,
    findingsBySeverity,
    findingsByStatus,
    recentJobs,
  });
});

auditsRouter.post('/dashboard/reset', requirePermission('company:manage'), (req, res) => {
  const cid = req.auth!.activeCompanyId!;
  db.prepare('DELETE FROM evidence_artifacts WHERE company_id = ?').run(cid);
  db.prepare('DELETE FROM remediation_tasks WHERE company_id = ?').run(cid);
  db.prepare('DELETE FROM findings WHERE company_id = ?').run(cid);
  db.prepare('DELETE FROM raw_scan_outputs WHERE company_id = ?').run(cid);
  db.prepare('DELETE FROM reports WHERE company_id = ?').run(cid);
  db.prepare('DELETE FROM scan_jobs WHERE company_id = ?').run(cid);
  db.prepare('DELETE FROM audits WHERE company_id = ?').run(cid);
  db.prepare('DELETE FROM audit_scopes WHERE company_id = ?').run(cid);
  db.prepare('DELETE FROM authorizations WHERE company_id = ?').run(cid);
  db.prepare('DELETE FROM websites WHERE company_id = ?').run(cid);
  db.prepare('DELETE FROM notifications WHERE company_id = ?').run(cid);

  logActivity({ companyId: cid, actorUserId: req.auth!.userId, action: 'workspace_data_reset', resourceType: 'dashboard', outcome: 'success' });
  createNotification({
    companyId: cid,
    userId: req.auth!.userId,
    title: 'Workspace Data Reset',
    message: 'All websites, audits, scan jobs, findings, and reports were cleared.',
    severity: 'info',
  });
  res.json({ ok: true });
});

auditsRouter.post('/clear-last', requirePermission('company:manage'), (req, res) => {
  const cid = req.auth!.activeCompanyId!;
  const scope = req.body?.scope as string;

  if (scope === 'website') {
    const last = db.prepare('SELECT id, canonical_host FROM websites WHERE company_id = ? ORDER BY created_at DESC LIMIT 1').get(cid) as { id: string; canonical_host: string } | undefined;
    if (!last) return void res.json({ ok: true, deleted: 0 });
    db.prepare('DELETE FROM evidence_artifacts WHERE scan_job_id IN (SELECT id FROM scan_jobs WHERE website_id = ? AND company_id = ?)').run(last.id, cid);
    db.prepare('DELETE FROM raw_scan_outputs WHERE scan_job_id IN (SELECT id FROM scan_jobs WHERE website_id = ? AND company_id = ?)').run(last.id, cid);
    db.prepare('DELETE FROM remediation_tasks WHERE finding_id IN (SELECT id FROM findings WHERE audit_id IN (SELECT id FROM audits WHERE website_id = ? AND company_id = ?))').run(last.id, cid);
    db.prepare('DELETE FROM findings WHERE audit_id IN (SELECT id FROM audits WHERE website_id = ? AND company_id = ?)').run(last.id, cid);
    db.prepare('DELETE FROM reports WHERE audit_id IN (SELECT id FROM audits WHERE website_id = ? AND company_id = ?)').run(last.id, cid);
    db.prepare('DELETE FROM scan_jobs WHERE website_id = ? AND company_id = ?').run(last.id, cid);
    db.prepare('DELETE FROM audits WHERE website_id = ? AND company_id = ?').run(last.id, cid);
    db.prepare('DELETE FROM websites WHERE id = ? AND company_id = ?').run(last.id, cid);
    return void res.json({ ok: true, deleted: 1, scope, label: last.canonical_host });
  }

  if (scope === 'audit' || scope === 'dashboard') {
    const last = db.prepare('SELECT id, title FROM audits WHERE company_id = ? ORDER BY created_at DESC LIMIT 1').get(cid) as { id: string; title: string } | undefined;
    if (!last) return void res.json({ ok: true, deleted: 0 });
    db.prepare('DELETE FROM evidence_artifacts WHERE scan_job_id IN (SELECT id FROM scan_jobs WHERE audit_id = ? AND company_id = ?)').run(last.id, cid);
    db.prepare('DELETE FROM raw_scan_outputs WHERE scan_job_id IN (SELECT id FROM scan_jobs WHERE audit_id = ? AND company_id = ?)').run(last.id, cid);
    db.prepare('DELETE FROM remediation_tasks WHERE finding_id IN (SELECT id FROM findings WHERE audit_id = ? AND company_id = ?)').run(last.id, cid);
    db.prepare('DELETE FROM findings WHERE audit_id = ? AND company_id = ?').run(last.id, cid);
    db.prepare('DELETE FROM reports WHERE audit_id = ? AND company_id = ?').run(last.id, cid);
    db.prepare('DELETE FROM scan_jobs WHERE audit_id = ? AND company_id = ?').run(last.id, cid);
    db.prepare('DELETE FROM audits WHERE id = ? AND company_id = ?').run(last.id, cid);
    return void res.json({ ok: true, deleted: 1, scope, label: last.title });
  }

  if (scope === 'finding') {
    const last = db.prepare('SELECT id, title FROM findings WHERE company_id = ? ORDER BY first_seen_at DESC LIMIT 1').get(cid) as { id: string; title: string } | undefined;
    if (!last) return void res.json({ ok: true, deleted: 0 });
    db.prepare('DELETE FROM findings WHERE id = ? AND company_id = ?').run(last.id, cid);
    return void res.json({ ok: true, deleted: 1, scope, label: last.title });
  }

  if (scope === 'report') {
    const last = db.prepare('SELECT id, title FROM reports WHERE company_id = ? ORDER BY created_at DESC LIMIT 1').get(cid) as { id: string; title: string } | undefined;
    if (!last) return void res.json({ ok: true, deleted: 0 });
    db.prepare('DELETE FROM reports WHERE id = ? AND company_id = ?').run(last.id, cid);
    return void res.json({ ok: true, deleted: 1, scope, label: last.title });
  }

  if (scope === 'notification') {
    const last = db.prepare('SELECT id, title FROM notifications WHERE company_id = ? ORDER BY created_at DESC LIMIT 1').get(cid) as { id: string; title: string } | undefined;
    if (!last) return void res.json({ ok: true, deleted: 0 });
    db.prepare('DELETE FROM notifications WHERE id = ? AND company_id = ?').run(last.id, cid);
    return void res.json({ ok: true, deleted: 1, scope, label: last.title });
  }

  if (scope === 'activity_log') {
    const last = db.prepare('SELECT id, action FROM activity_logs WHERE company_id = ? ORDER BY created_at DESC LIMIT 1').get(cid) as { id: string; action: string } | undefined;
    if (!last) return void res.json({ ok: true, deleted: 0 });
    db.prepare('DELETE FROM activity_logs WHERE id = ? AND company_id = ?').run(last.id, cid);
    return void res.json({ ok: true, deleted: 1, scope, label: last.action });
  }

  res.status(400).json({ error: { code: 'INVALID_SCOPE', message: 'Unsupported clear-last scope.' } });
});

auditsRouter.get('/audits', requirePermission('audit:read'), (req, res) => {
  const cid = req.auth!.activeCompanyId!;
  const audits = db
    .prepare(
      `SELECT a.*, w.name as website_name, w.base_url, auth.status as auth_status,
              (SELECT COUNT(*) FROM scan_jobs j WHERE j.audit_id = a.id) as scan_jobs_count,
              (SELECT COUNT(*) FROM findings f WHERE f.audit_id = a.id) as findings_count
       FROM audits a
       JOIN websites w ON w.id = a.website_id
       JOIN authorizations auth ON auth.id = a.authorization_id
       WHERE a.company_id = ?
       ORDER BY a.created_at DESC`
    )
    .all(cid);
  res.json({ audits });
});

auditsRouter.post('/audits', requirePermission('audit:create'), (req, res) => {
  const cid = req.auth!.activeCompanyId!;
  const schema = z.object({
    websiteId: z.string().min(1),
    authorizationId: z.string().min(1),
    title: z.string().min(3).max(160),
    scanProfile: z.enum(['basic', 'standard', 'advanced']).default('standard'),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: { code: 'VALIDATION_ERROR', message: 'Invalid audit payload.' } });
    return;
  }

  const authRow = db
    .prepare('SELECT id, status, website_id FROM authorizations WHERE id = ? AND company_id = ?')
    .get(parsed.data.authorizationId, cid) as { id: string; status: string; website_id: string } | undefined;
  if (!authRow || authRow.website_id !== parsed.data.websiteId) {
    res.status(404).json({ error: { code: 'RESOURCE_NOT_FOUND', message: 'Website or authorization not found.' } });
    return;
  }

  const id = crypto.randomUUID();
  const now = new Date().toISOString();
  const status = authRow.status === 'approved' ? 'ready' : 'pending_authorization';

  db.prepare(
    `INSERT INTO audits (id, company_id, website_id, authorization_id, title, status, scan_profile, created_by, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(id, cid, parsed.data.websiteId, parsed.data.authorizationId, parsed.data.title.trim(), status, parsed.data.scanProfile, req.auth!.userId, now, now);

  createNotification({ companyId: cid, userId: req.auth!.userId, title: 'Audit Created', message: `Audit "${parsed.data.title.trim()}" created.`, severity: 'info' });
  res.status(201).json({ id, status });
});

auditsRouter.get('/audits/:auditId/compare', requirePermission('audit:read'), (req, res) => {
  const cid = req.auth!.activeCompanyId!;
  const auditId = paramStr(req.params.auditId);
  const audit = db.prepare('SELECT id, parent_audit_id, title FROM audits WHERE id = ? AND company_id = ?').get(auditId, cid) as
    | { id: string; parent_audit_id: string | null; title: string }
    | undefined;
  if (!audit) {
    res.status(404).json({ error: { code: 'RESOURCE_NOT_FOUND', message: 'The requested resource is unavailable.' } });
    return;
  }
  if (!audit.parent_audit_id) {
    res.json({ hasParent: false, resolved: [], recurring: [], newFindings: [] });
    return;
  }
  const prev = db.prepare('SELECT id, title, rule_id, severity, affected_url FROM findings WHERE audit_id = ? AND company_id = ?').all(audit.parent_audit_id, cid) as Array<{
    id: string;
    title: string;
    rule_id: string;
    severity: string;
    affected_url: string;
  }>;
  const curr = db.prepare('SELECT id, title, rule_id, severity, affected_url FROM findings WHERE audit_id = ? AND company_id = ?').all(audit.id, cid) as Array<{
    id: string;
    title: string;
    rule_id: string;
    severity: string;
    affected_url: string;
  }>;

  const prevKeys = new Set(prev.map((f) => `${f.rule_id}::${f.affected_url}`));
  const currKeys = new Set(curr.map((f) => `${f.rule_id}::${f.affected_url}`));

  const resolved = prev.filter((f) => !currKeys.has(`${f.rule_id}::${f.affected_url}`));
  const recurring = curr.filter((f) => prevKeys.has(`${f.rule_id}::${f.affected_url}`));
  const newFindings = curr.filter((f) => !prevKeys.has(`${f.rule_id}::${f.affected_url}`));

  res.json({ hasParent: true, parentAuditId: audit.parent_audit_id, resolved, recurring, newFindings });
});

auditsRouter.patch('/audits/:auditId/review', requirePermission('audit:review'), (req, res) => {
  const cid = req.auth!.activeCompanyId!;
  const auditId = paramStr(req.params.auditId);
  const schema = z.object({
    overallReviewNotes: z.string().min(3).max(4000),
    overallRating: z.enum(['Strong Posture', 'Moderate Risk', 'Elevated Risk', 'Critical Attention Required', 'Pending Scan']),
    status: z.enum(['in_progress', 'review_required', 'completed']).optional(),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: { code: 'VALIDATION_ERROR', message: 'Invalid site review payload.' } });
    return;
  }
  const audit = db.prepare('SELECT id FROM audits WHERE id = ? AND company_id = ?').get(auditId, cid);
  if (!audit) {
    res.status(404).json({ error: { code: 'RESOURCE_NOT_FOUND', message: 'The requested resource is unavailable.' } });
    return;
  }
  db.prepare(
    `UPDATE audits SET overall_review_notes = ?, overall_rating = ?, status = COALESCE(?, status), updated_at = ? WHERE id = ? AND company_id = ?`
  ).run(parsed.data.overallReviewNotes.trim(), parsed.data.overallRating, parsed.data.status ?? null, new Date().toISOString(), auditId, cid);
  createNotification({ companyId: cid, userId: req.auth!.userId, title: 'Site Review Saved', message: `Overall rating "${parsed.data.overallRating}" recorded for audit.`, severity: 'success' });
  res.json({ ok: true });
});

auditsRouter.get('/analytics', requirePermission('audit:read'), (req, res) => {
  const cid = req.auth!.activeCompanyId!;
  const bySeverity = db.prepare('SELECT severity, COUNT(*) as count FROM findings WHERE company_id = ? GROUP BY severity').all(cid);
  const byCategory = db.prepare('SELECT category, COUNT(*) as count FROM findings WHERE company_id = ? GROUP BY category ORDER BY count DESC').all(cid);
  const byStatus = db.prepare('SELECT status, COUNT(*) as count FROM findings WHERE company_id = ? GROUP BY status').all(cid);
  const totalFindings = (db.prepare('SELECT COUNT(*) as c FROM findings WHERE company_id = ?').get(cid) as { c: number }).c;
  const history = db
    .prepare('SELECT id, title, risk_score, risk_category, coverage_percent, status, created_at FROM audits WHERE company_id = ? ORDER BY created_at DESC LIMIT 12')
    .all(cid);

  const latestJob = db
    .prepare('SELECT id, target_url, profile, status, coverage_json, finished_at FROM scan_jobs WHERE company_id = ? ORDER BY created_at DESC LIMIT 1')
    .get(cid) as { id: string; target_url: string; profile: string; status: string; coverage_json: string | null; finished_at: string | null } | undefined;

  const covObj = latestJob?.coverage_json ? JSON.parse(latestJob.coverage_json) : { completed: [], failed: [], blocked: [], skipped: [] };
  const coverageCounts = {
    completed: (covObj.completed || []).length,
    failed: (covObj.failed || []).length,
    skipped: (covObj.skipped || []).length,
    excluded: (covObj.blocked || []).length,
  };

  const criticalOpen = db
    .prepare("SELECT finding_code, title, severity, affected_url, remediation_guidance FROM findings WHERE company_id = ? AND severity IN ('critical','high') AND status != 'closed-verified' ORDER BY posture_rank ASC LIMIT 10")
    .all(cid);

  const whatsMissing = {
    criticalGaps: criticalOpen,
    completedChecks: covObj.completed || [],
    failedChecks: covObj.failed || [],
    coverageHoles: (covObj.skipped || []).map((s: string) => ({
      check: s,
      status: 'not assessed',
      note: 'Unscanned area — reported as not assessed, never secure (C-07).',
    })),
    remediationPriorities: db
      .prepare(
        `SELECT finding_code, title, severity, posture_rank, cvss_score, status, category, affected_url, root_cause, potential_impact, remediation_guidance
         FROM findings
         WHERE company_id = ? AND status != 'closed-verified'
         ORDER BY CASE severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 WHEN 'low' THEN 4 ELSE 5 END,
                  COALESCE(cvss_score, 0) DESC,
                  posture_rank ASC
         LIMIT 25`
      )
      .all(cid),
  };

  res.json({
    totalFindings,
    bySeverity,
    byCategory,
    byStatus,
    history,
    latestJob,
    coverageCounts,
    whatsMissing,
  });
});
