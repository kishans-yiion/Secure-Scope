import { Router } from 'express';
import crypto from 'node:crypto';
import { z } from 'zod';
import { db } from '../../db/database.js';
import { logActivity, requireAuth, requirePermission } from '../../middleware/auth.js';
import { canonicalizeUrl } from '../../services/scopePolicy.js';
import { paramStr } from '../../shared/utils/params.js';

export const websitesRouter = Router();
websitesRouter.use(requireAuth);

websitesRouter.get('/websites', requirePermission('website:read'), (req, res) => {
  const cid = req.auth!.activeCompanyId!;
  const includeArchived = req.query.includeArchived === 'true';
  const rows = db
    .prepare(
      `SELECT w.*,
        (SELECT status FROM authorizations a WHERE a.website_id = w.id AND a.company_id = w.company_id ORDER BY a.created_at DESC LIMIT 1) as latest_auth_status,
        (SELECT id FROM authorizations a WHERE a.website_id = w.id AND a.company_id = w.company_id ORDER BY a.created_at DESC LIMIT 1) as latest_auth_id,
        (SELECT COUNT(*) FROM audits au WHERE au.website_id = w.id) as audits_count
       FROM websites w
       WHERE w.company_id = ? ${includeArchived ? '' : 'AND w.archived = 0'}
       ORDER BY w.created_at DESC`
    )
    .all(cid);
  res.json({ websites: rows });
});

websitesRouter.post('/websites', requirePermission('website:create'), (req, res) => {
  const schema = z.object({
    name: z.string().min(2).max(120),
    baseUrl: z.string().url(),
    environment: z.enum(['production', 'staging', 'uat']).default('production'),
    criticality: z.enum(['critical', 'high', 'medium', 'low']).default('high'),
    allowHttp: z.boolean().default(false),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: { code: 'VALIDATION_ERROR', message: 'Invalid website data.' } });
    return;
  }
  const canon = canonicalizeUrl(parsed.data.baseUrl, parsed.data.allowHttp);
  if (!canon.ok) {
    res.status(400).json({ error: { code: 'INVALID_TARGET_URL', message: canon.reason } });
    return;
  }
  const cid = req.auth!.activeCompanyId!;
  const id = crypto.randomUUID();
  const now = new Date().toISOString();

  db.prepare(
    `INSERT INTO websites (id, company_id, name, base_url, canonical_host, environment, criticality, archived, created_by, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?)`
  ).run(id, cid, parsed.data.name.trim(), canon.url.origin, canon.canonicalHost, parsed.data.environment, parsed.data.criticality, req.auth!.userId, now);

  logActivity({ companyId: cid, actorUserId: req.auth!.userId, action: 'website_registered', resourceType: 'website', resourceId: id, outcome: 'success' });
  res.status(201).json({ id, baseUrl: canon.url.origin, canonicalHost: canon.canonicalHost });
});

websitesRouter.patch('/websites/:id', requirePermission('website:create'), (req, res) => {
  const cid = req.auth!.activeCompanyId!;
  const schema = z.object({
    name: z.string().min(2).max(120).optional(),
    environment: z.enum(['production', 'staging', 'uat']).optional(),
    criticality: z.enum(['critical', 'high', 'medium', 'low']).optional(),
    archived: z.boolean().optional(),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: { code: 'VALIDATION_ERROR', message: 'Invalid website update.' } });
    return;
  }
  const id = paramStr(req.params.id);
  const existing = db.prepare('SELECT id FROM websites WHERE id = ? AND company_id = ?').get(id, cid);
  if (!existing) {
    res.status(404).json({ error: { code: 'RESOURCE_NOT_FOUND', message: 'The requested resource is unavailable.' } });
    return;
  }
  db.prepare(
    `UPDATE websites SET name = COALESCE(?, name), environment = COALESCE(?, environment), criticality = COALESCE(?, criticality), archived = COALESCE(?, archived) WHERE id = ? AND company_id = ?`
  ).run(
    parsed.data.name ?? null,
    parsed.data.environment ?? null,
    parsed.data.criticality ?? null,
    parsed.data.archived !== undefined ? (parsed.data.archived ? 1 : 0) : null,
    id,
    cid
  );
  res.json({ ok: true });
});

websitesRouter.delete('/websites/:id', requirePermission('website:create'), (req, res) => {
  const cid = req.auth!.activeCompanyId!;
  const id = paramStr(req.params.id);
  const existing = db.prepare('SELECT id, canonical_host FROM websites WHERE id = ? AND company_id = ?').get(id, cid) as
    | { id: string; canonical_host: string }
    | undefined;
  if (!existing) {
    res.status(404).json({ error: { code: 'RESOURCE_NOT_FOUND', message: 'The requested resource is unavailable.' } });
    return;
  }
  db.prepare('DELETE FROM evidence_artifacts WHERE scan_job_id IN (SELECT id FROM scan_jobs WHERE website_id = ? AND company_id = ?)').run(id, cid);
  db.prepare('DELETE FROM raw_scan_outputs WHERE scan_job_id IN (SELECT id FROM scan_jobs WHERE website_id = ? AND company_id = ?)').run(id, cid);
  db.prepare('DELETE FROM remediation_tasks WHERE finding_id IN (SELECT id FROM findings WHERE audit_id IN (SELECT id FROM audits WHERE website_id = ? AND company_id = ?))').run(id, cid);
  db.prepare('DELETE FROM findings WHERE audit_id IN (SELECT id FROM audits WHERE website_id = ? AND company_id = ?)').run(id, cid);
  db.prepare('DELETE FROM reports WHERE audit_id IN (SELECT id FROM audits WHERE website_id = ? AND company_id = ?)').run(id, cid);
  db.prepare('DELETE FROM scan_jobs WHERE website_id = ? AND company_id = ?').run(id, cid);
  db.prepare('DELETE FROM audits WHERE website_id = ? AND company_id = ?').run(id, cid);
  db.prepare('DELETE FROM authorizations WHERE website_id = ? AND company_id = ?').run(id, cid);
  db.prepare('DELETE FROM websites WHERE id = ? AND company_id = ?').run(id, cid);
  logActivity({ companyId: cid, actorUserId: req.auth!.userId, action: 'website_deleted', resourceType: 'website', resourceId: id, outcome: 'success', details: { host: existing.canonical_host } });
  res.json({ ok: true, id });
});
