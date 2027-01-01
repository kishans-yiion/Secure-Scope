import { Router } from 'express';
import crypto from 'node:crypto';
import { z } from 'zod';
import { db } from '../../db/database.js';
import { createNotification, requireAuth, requirePermission } from '../../middleware/auth.js';
import { paramStr } from '../../shared/utils/params.js';

export const companiesRouter = Router();
companiesRouter.use(requireAuth);

companiesRouter.get('/companies/current/members', requirePermission('audit:read'), (req, res) => {
  const cid = req.auth!.activeCompanyId!;
  const company = db.prepare('SELECT id, name, slug, industry, created_at FROM companies WHERE id = ?').get(cid);
  const members = db
    .prepare(`SELECT m.id, m.user_id, m.role, m.status, m.created_at, u.email, u.full_name FROM company_memberships m JOIN users u ON u.id = m.user_id WHERE m.company_id = ? ORDER BY m.created_at ASC`)
    .all(cid);
  res.json({ company, members });
});

companiesRouter.post('/companies/current/members', requirePermission('members:manage'), (req, res) => {
  const cid = req.auth!.activeCompanyId!;
  const schema = z.object({ email: z.string().email(), role: z.enum(['company_owner', 'security_auditor', 'developer', 'viewer']) });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: { code: 'VALIDATION_ERROR', message: 'Invalid member invitation.' } });
    return;
  }
  const user = db.prepare('SELECT id FROM users WHERE email = ?').get(parsed.data.email.toLowerCase().trim()) as { id: string } | undefined;
  if (!user) {
    res.status(404).json({ error: { code: 'USER_NOT_FOUND', message: 'No registered user found with that email.' } });
    return;
  }
  const existing = db.prepare('SELECT id FROM company_memberships WHERE company_id = ? AND user_id = ?').get(cid, user.id) as { id: string } | undefined;
  if (existing) {
    db.prepare("UPDATE company_memberships SET role = ?, status = 'active' WHERE id = ?").run(parsed.data.role, existing.id);
    res.json({ id: existing.id, role: parsed.data.role, status: 'active' });
    return;
  }
  const memId = crypto.randomUUID();
  db.prepare(`INSERT INTO company_memberships (id, company_id, user_id, role, status, created_at) VALUES (?, ?, ?, ?, 'active', ?)`).run(memId, cid, user.id, parsed.data.role, new Date().toISOString());
  res.status(201).json({ id: memId, role: parsed.data.role, status: 'active' });
});

companiesRouter.patch('/companies/current/members/:membershipId', requirePermission('members:manage'), (req, res) => {
  const cid = req.auth!.activeCompanyId!;
  const membershipId = paramStr(req.params.membershipId);
  const status = req.body?.status;
  if (!['active', 'revoked'].includes(status)) {
    res.status(400).json({ error: { code: 'VALIDATION_ERROR', message: 'Invalid status.' } });
    return;
  }
  const mem = db.prepare('SELECT id, user_id FROM company_memberships WHERE id = ? AND company_id = ?').get(membershipId, cid) as { id: string; user_id: string } | undefined;
  if (!mem) {
    res.status(404).json({ error: { code: 'RESOURCE_NOT_FOUND', message: 'The requested resource is unavailable.' } });
    return;
  }
  db.prepare('UPDATE company_memberships SET status = ? WHERE id = ? AND company_id = ?').run(status, mem.id, cid);
  if (status === 'revoked') {
    db.prepare('DELETE FROM sessions WHERE user_id = ? AND active_company_id = ?').run(mem.user_id, cid);
  }
  res.json({ ok: true });
});

companiesRouter.get('/retention', requirePermission('audit:read'), (req, res) => {
  const cid = req.auth!.activeCompanyId!;
  let policy = db.prepare('SELECT * FROM data_retention_policies WHERE company_id = ?').get(cid);
  if (!policy) {
    db.prepare(`INSERT INTO data_retention_policies (company_id, classification_default, evidence_retention_days, scan_logs_retention_days, reports_retention_days, activity_logs_retention_days, updated_at) VALUES (?, 'Confidential', 365, 90, 1095, 730, ?)`).run(cid, new Date().toISOString());
    policy = db.prepare('SELECT * FROM data_retention_policies WHERE company_id = ?').get(cid);
  }
  res.json({ policy });
});

companiesRouter.put('/retention', requirePermission('company:manage'), (req, res) => {
  const cid = req.auth!.activeCompanyId!;
  const schema = z.object({
    classificationDefault: z.enum(['Public', 'Internal', 'Confidential', 'Restricted']),
    evidenceRetentionDays: z.number().int().min(7).max(3650),
    scanLogsRetentionDays: z.number().int().min(7).max(3650),
    reportsRetentionDays: z.number().int().min(30).max(3650),
    activityLogsRetentionDays: z.number().int().min(30).max(3650),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: { code: 'VALIDATION_ERROR', message: 'Invalid retention policy.' } });
    return;
  }
  db.prepare(
    `INSERT INTO data_retention_policies (company_id, classification_default, evidence_retention_days, scan_logs_retention_days, reports_retention_days, activity_logs_retention_days, updated_by, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)
     ON CONFLICT(company_id) DO UPDATE SET classification_default=excluded.classification_default, evidence_retention_days=excluded.evidence_retention_days, scan_logs_retention_days=excluded.scan_logs_retention_days, reports_retention_days=excluded.reports_retention_days, activity_logs_retention_days=excluded.activity_logs_retention_days, updated_by=excluded.updated_by, updated_at=excluded.updated_at`
  ).run(cid, parsed.data.classificationDefault, parsed.data.evidenceRetentionDays, parsed.data.scanLogsRetentionDays, parsed.data.reportsRetentionDays, parsed.data.activityLogsRetentionDays, req.auth!.userId, new Date().toISOString());
  res.json({ ok: true });
});

companiesRouter.post('/retention/purge', requirePermission('company:manage'), (req, res) => {
  const cid = req.auth!.activeCompanyId!;
  const policy = db.prepare('SELECT evidence_retention_days FROM data_retention_policies WHERE company_id = ?').get(cid) as { evidence_retention_days: number } | undefined;
  const cutoff = new Date(Date.now() - (policy?.evidence_retention_days ?? 365) * 86400000).toISOString();
  const del = db.prepare('DELETE FROM evidence_artifacts WHERE company_id = ? AND created_at < ?').run(cid, cutoff);
  createNotification({ companyId: cid, userId: req.auth!.userId, title: 'Retention Purge Done', message: `Purged ${del.changes} expired evidence artifact(s).`, severity: 'info' });
  res.json({ purgedEvidenceArtifacts: del.changes });
});
