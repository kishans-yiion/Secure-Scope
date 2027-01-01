import { Router } from 'express';
import crypto from 'node:crypto';
import { z } from 'zod';
import { db } from '../../db/database.js';
import { createNotification, logActivity, requireAuth, requirePermission } from '../../middleware/auth.js';
import { canonicalizeUrl, validateTargetAndScope } from '../../services/scopePolicy.js';
import { executeScanJob, getScannerInventory } from '../../services/scannerRunner.js';
import { paramStr } from '../../shared/utils/params.js';
import { ScanJobsService } from './scan-jobs.service.js';

export const scanJobsRouter = Router();
scanJobsRouter.use(requireAuth);
const scanJobsService = new ScanJobsService();

scanJobsRouter.post('/quick-scan', requirePermission('scan:execute'), async (req, res) => {
  const cid = req.auth!.activeCompanyId!;
  const schema = z.object({
    url: z.string().url(),
    profile: z.enum(['basic', 'standard', 'advanced']).default('basic'),
    authorizedConfirmed: z.boolean().refine((v) => v === true, 'You must be authorized to assess this target.'),
    includeWapitiFull: z.boolean().default(false),
    enableNmap: z.boolean().default(false),
    activeScanApproved: z.boolean().default(false),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: { code: 'VALIDATION_ERROR', message: parsed.error.issues[0]?.message || 'Invalid URL or authorization.' } });
    return;
  }
  const wantsActive = parsed.data.includeWapitiFull || parsed.data.enableNmap || parsed.data.profile !== 'basic';
  if (wantsActive && !parsed.data.activeScanApproved) {
    res.status(403).json({
      error: {
        code: 'ACTIVE_APPROVAL_REQUIRED',
        message: 'Active tools (Wapiti full scan / Nmap) require explicit active-scan approval (C-03).',
      },
    });
    return;
  }

  const canon = canonicalizeUrl(parsed.data.url, false);
  if (!canon.ok) {
    res.status(400).json({ error: { code: 'INVALID_TARGET_URL', message: canon.reason } });
    return;
  }

  const now = new Date();
  const nowIso = now.toISOString();
  const nextYear = new Date(now.getTime() + 365 * 86400000).toISOString();
  const sessionId = `SS-${nowIso.slice(0, 10).replace(/-/g, '')}-${crypto.randomBytes(2).toString('hex').toUpperCase()}`;

  const website = db
    .prepare('SELECT id FROM websites WHERE company_id = ? AND canonical_host = ? AND archived = 0 LIMIT 1')
    .get(cid, canon.canonicalHost) as { id: string } | undefined;

  let websiteId: string;
  if (website) {
    websiteId = website.id;
  } else {
    websiteId = crypto.randomUUID();
    db.prepare(
      `INSERT INTO websites (id, company_id, name, base_url, canonical_host, environment, criticality, archived, created_by, created_at)
       VALUES (?, ?, ?, ?, ?, 'production', 'high', 0, ?, ?)`
    ).run(websiteId, cid, canon.canonicalHost, canon.url.origin, canon.canonicalHost, req.auth!.userId, nowIso);
  }

  const authId = crypto.randomUUID();
  const scopeId = crypto.randomUUID();
  const dnsToken = `securescope-verify=${crypto.randomBytes(8).toString('hex')}`;
  db.prepare(
    `INSERT INTO authorizations (id, company_id, website_id, representative_name, representative_email, evidence_note, status, valid_from, valid_until, approved_by, approved_at, dns_verification_token, dns_verified, version, created_at)
     VALUES (?, ?, ?, ?, ?, ?, 'approved', ?, ?, ?, ?, ?, 1, 1, ?)`
  ).run(authId, cid, websiteId, req.auth!.fullName, req.auth!.email, `Session ${sessionId} confirmed authorization`, nowIso, nextYear, req.auth!.userId, nowIso, dnsToken, nowIso);

  db.prepare(
    `INSERT INTO audit_scopes (id, company_id, authorization_id, allowed_hosts_json, allowed_paths_json, excluded_paths_json, allowed_profiles_json, allow_http, max_requests_per_min, version, updated_at)
     VALUES (?, ?, ?, ?, '["/"]', '[]', '["basic","standard","advanced"]', 0, 30, 1, ?)`
  ).run(scopeId, cid, authId, JSON.stringify([canon.canonicalHost]), nowIso);

  const validation = await validateTargetAndScope(
    canon.url.toString(),
    { id: authId, status: 'approved', valid_from: nowIso, valid_until: nextYear },
    { allowedHosts: [canon.canonicalHost], allowedPaths: ['/'], excludedPaths: [], allowedProfiles: ['basic', 'standard', 'advanced'], allowHttp: false },
    parsed.data.profile
  );

  if (!validation.valid) {
    res.status(403).json({ error: { code: 'SCOPE_OR_AUTH_BLOCKED', message: validation.reason ?? 'Target validation failed.' } });
    return;
  }

  const auditId = crypto.randomUUID();
  db.prepare(
    `INSERT INTO audits (id, company_id, website_id, authorization_id, title, status, scan_profile, created_by, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, 'ready', ?, ?, ?, ?)`
  ).run(auditId, cid, websiteId, authId, `${sessionId} — ${canon.canonicalHost}`, parsed.data.profile, req.auth!.userId, nowIso, nowIso);

  const jobId = crypto.randomUUID();
  db.prepare(
    `INSERT INTO scan_jobs (id, company_id, audit_id, website_id, authorization_id, target_url, profile, status, requested_by, logs_text, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, 'queued', ?, ?, ?)`
  ).run(jobId, cid, auditId, websiteId, authId, validation.canonicalUrl!, parsed.data.profile, req.auth!.userId, `[${sessionId}] Scope & DNS verified (${(validation.resolvedIps ?? []).join(', ')})`, nowIso);

  createNotification({ companyId: cid, userId: req.auth!.userId, title: 'Assessment Started', message: `Session ${sessionId} scanning ${validation.canonicalUrl}`, severity: 'info' });
  logActivity({ companyId: cid, actorUserId: req.auth!.userId, action: 'quick_scan_started', resourceType: 'scan_job', resourceId: jobId, outcome: 'success', details: { sessionId, url: validation.canonicalUrl, profile: parsed.data.profile } });
  setImmediate(() => {
    void executeScanJob(jobId, { enableNmap: parsed.data.enableNmap, enableWapitiFull: parsed.data.includeWapitiFull });
  });

  res.status(202).json({ sessionId, jobId, auditId, websiteId, status: 'queued', targetUrl: validation.canonicalUrl });
});

scanJobsRouter.get('/scanners/status', requirePermission('audit:read'), async (_req, res) => {
  const tools = await getScannerInventory();
  res.json({ tools });
});

scanJobsRouter.get('/tools/catalog', requirePermission('audit:read'), (_req, res) => {
  const catalog = scanJobsService.listToolCatalog();
  res.json({ catalog });
});

scanJobsRouter.get('/scan-jobs/:jobId/tools', requirePermission('audit:read'), (req, res) => {
  const cid = req.auth!.activeCompanyId!;
  const jobId = paramStr(req.params.jobId);
  const tools = scanJobsService.listJobTools(jobId, cid);
  res.json({ tools });
});

scanJobsRouter.get('/scan-jobs', requirePermission('audit:read'), (req, res) => {
  const cid = req.auth!.activeCompanyId!;
  const jobs = db
    .prepare(
      `SELECT j.*, a.title as audit_title, w.name as website_name
       FROM scan_jobs j
       JOIN audits a ON a.id = j.audit_id
       JOIN websites w ON w.id = j.website_id
       WHERE j.company_id = ?
       ORDER BY j.created_at DESC`
    )
    .all(cid);
  res.json({ scanJobs: jobs });
});

scanJobsRouter.post('/audits/:auditId/scan-jobs', requirePermission('scan:execute'), async (req, res) => {
  const cid = req.auth!.activeCompanyId!;
  const auditId = paramStr(req.params.auditId);
  const schema = z.object({
    targetUrl: z.string().url(),
    profile: z.enum(['basic', 'standard', 'advanced']).default('standard'),
    idempotencyKey: z.string().max(120).optional(),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: { code: 'VALIDATION_ERROR', message: 'Invalid scan job payload.' } });
    return;
  }

  const audit = db
    .prepare(
      `SELECT a.id, a.website_id, a.authorization_id,
              auth.status as auth_status, auth.valid_from, auth.valid_until,
              s.allowed_hosts_json, s.allowed_paths_json, s.excluded_paths_json, s.allowed_profiles_json, s.allow_http
       FROM audits a
       JOIN authorizations auth ON auth.id = a.authorization_id
       JOIN audit_scopes s ON s.authorization_id = auth.id
       WHERE a.id = ? AND a.company_id = ?`
    )
    .get(auditId, cid) as any;

  if (!audit) {
    res.status(404).json({ error: { code: 'RESOURCE_NOT_FOUND', message: 'The requested resource is unavailable.' } });
    return;
  }

  const validation = await validateTargetAndScope(
    parsed.data.targetUrl,
    { id: audit.authorization_id, status: audit.auth_status, valid_from: audit.valid_from, valid_until: audit.valid_until },
    {
      allowedHosts: JSON.parse(audit.allowed_hosts_json),
      allowedPaths: JSON.parse(audit.allowed_paths_json),
      excludedPaths: JSON.parse(audit.excluded_paths_json),
      allowedProfiles: JSON.parse(audit.allowed_profiles_json),
      allowHttp: audit.allow_http === 1,
    },
    parsed.data.profile
  );

  const jobId = crypto.randomUUID();
  const now = new Date().toISOString();

  if (!validation.valid) {
    db.prepare(
      `INSERT INTO scan_jobs (id, company_id, audit_id, website_id, authorization_id, target_url, profile, status, idempotency_key, requested_by, blocked_reason, logs_text, finished_at, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, 'blocked', ?, ?, ?, ?, ?, ?)`
    ).run(jobId, cid, audit.id, audit.website_id, audit.authorization_id, parsed.data.targetUrl, parsed.data.profile, parsed.data.idempotencyKey ?? null, req.auth!.userId, validation.reason ?? 'Scope validation failed', `[BLOCKED AT API] ${validation.reason ?? 'Scope validation failed'}`, now, now);
    res.status(403).json({ error: { code: 'SCOPE_OR_AUTH_BLOCKED', message: validation.reason, jobId } });
    return;
  }

  db.prepare(
    `INSERT INTO scan_jobs (id, company_id, audit_id, website_id, authorization_id, target_url, profile, status, idempotency_key, requested_by, logs_text, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, 'queued', ?, ?, ?, ?)`
  ).run(jobId, cid, audit.id, audit.website_id, audit.authorization_id, validation.canonicalUrl!, parsed.data.profile, parsed.data.idempotencyKey ?? null, req.auth!.userId, `[QUEUED] Scope & DNS verified (${(validation.resolvedIps ?? []).join(', ')})`, now);

  createNotification({ companyId: cid, userId: req.auth!.userId, title: 'Assessment Started', message: `Scan job queued for ${validation.canonicalUrl}`, severity: 'info' });

  setImmediate(() => {
    void executeScanJob(jobId);
  });
  res.status(202).json({ id: jobId, status: 'queued', targetUrl: validation.canonicalUrl });
});

scanJobsRouter.post('/scan-jobs/:jobId/cancel', requirePermission('scan:cancel'), (req, res) => {
  const cid = req.auth!.activeCompanyId!;
  const jobId = paramStr(req.params.jobId);
  const job = db.prepare('SELECT id, status FROM scan_jobs WHERE id = ? AND company_id = ?').get(jobId, cid) as { id: string; status: string } | undefined;
  if (!job) {
    res.status(404).json({ error: { code: 'RESOURCE_NOT_FOUND', message: 'The requested resource is unavailable.' } });
    return;
  }
  const nextStatus = job.status === 'running' ? 'cancel_requested' : ['completed', 'cancelled', 'blocked', 'failed'].includes(job.status) ? job.status : 'cancelled';
  db.prepare('UPDATE scan_jobs SET status = ? WHERE id = ? AND company_id = ?').run(nextStatus, job.id, cid);
  res.json({ id: job.id, status: nextStatus });
});

scanJobsRouter.get('/scan-jobs/:jobId/raw', requirePermission('audit:read'), (req, res) => {
  const cid = req.auth!.activeCompanyId!;
  const jobId = paramStr(req.params.jobId);
  const row = db
    .prepare('SELECT id, scan_job_id, scanner_name, scanner_version, raw_json, sha256_hash, created_at FROM raw_scan_outputs WHERE scan_job_id = ? AND company_id = ?')
    .get(jobId, cid);
  if (!row) {
    res.status(404).json({ error: { code: 'RESOURCE_NOT_FOUND', message: 'Raw output not available for this job.' } });
    return;
  }
  res.json({ rawOutput: row });
});
