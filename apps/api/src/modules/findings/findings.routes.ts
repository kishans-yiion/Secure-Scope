import { Router } from 'express';
import { z } from 'zod';
import { db } from '../../db/database.js';
import { createNotification, logActivity, requireAuth, requirePermission } from '../../middleware/auth.js';
import { paramStr } from '../../shared/utils/params.js';

export const findingsRouter = Router();
findingsRouter.use(requireAuth);

findingsRouter.get('/findings', requirePermission('finding:read'), (req, res) => {
  const cid = req.auth!.activeCompanyId!;
  const auditId = typeof req.query.auditId === 'string' ? req.query.auditId : null;
  const rows = auditId
    ? db.prepare(`SELECT f.*, a.title as audit_title FROM findings f JOIN audits a ON a.id = f.audit_id WHERE f.company_id = ? AND f.audit_id = ? ORDER BY f.first_seen_at DESC`).all(cid, auditId)
    : db.prepare(`SELECT f.*, a.title as audit_title FROM findings f JOIN audits a ON a.id = f.audit_id WHERE f.company_id = ? ORDER BY f.first_seen_at DESC`).all(cid);
  res.json({ findings: rows });
});

findingsRouter.get('/findings/:findingId', requirePermission('finding:read'), (req, res) => {
  const cid = req.auth!.activeCompanyId!;
  const findingId = paramStr(req.params.findingId);
  const finding = db.prepare('SELECT * FROM findings WHERE id = ? AND company_id = ?').get(findingId, cid);
  if (!finding) {
    res.status(404).json({ error: { code: 'RESOURCE_NOT_FOUND', message: 'The requested resource is unavailable.' } });
    return;
  }
  const evidence = db.prepare('SELECT * FROM evidence_artifacts WHERE finding_id = ? AND company_id = ? ORDER BY created_at DESC').all(findingId, cid);
  const remediation = db
    .prepare(`SELECT r.*, u.full_name as author_name FROM remediation_tasks r JOIN users u ON u.id = r.updated_by WHERE r.finding_id = ? AND r.company_id = ? ORDER BY r.created_at DESC`)
    .all(findingId, cid);
  res.json({ finding, evidence, remediation });
});

findingsRouter.patch('/findings/:findingId', requirePermission('finding:review'), (req, res) => {
  const cid = req.auth!.activeCompanyId!;
  const findingId = paramStr(req.params.findingId);
  const schema = z.object({
    status: z.enum(['open', 'in-progress', 'fixed-pending-verification', 'closed-verified', 'confirmed', 'needs_review', 'info', 'false_positive', 'unverified', 'fixed']),
    severity: z.enum(['critical', 'high', 'medium', 'low', 'info']).optional(),
    retestResult: z.enum(['Not Retested', 'Passed', 'Failed']).optional(),
    assignedDeveloper: z.string().max(120).optional(),
    reviewerNotes: z.string().max(2000).optional(),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: { code: 'VALIDATION_ERROR', message: 'Invalid finding review update.' } });
    return;
  }
  const existing = db.prepare('SELECT id FROM findings WHERE id = ? AND company_id = ?').get(findingId, cid);
  if (!existing) {
    res.status(404).json({ error: { code: 'RESOURCE_NOT_FOUND', message: 'The requested resource is unavailable.' } });
    return;
  }
  db.prepare(
    `UPDATE findings
     SET status = ?, severity = COALESCE(?, severity), retest_result = COALESCE(?, retest_result),
         assigned_developer = COALESCE(?, assigned_developer), reviewer_notes = COALESCE(?, reviewer_notes), last_seen_at = ?
     WHERE id = ? AND company_id = ?`
  ).run(
    parsed.data.status,
    parsed.data.severity ?? null,
    parsed.data.retestResult ?? null,
    parsed.data.assignedDeveloper ?? null,
    parsed.data.reviewerNotes ?? null,
    new Date().toISOString(),
    findingId,
    cid
  );
  logActivity({ companyId: cid, actorUserId: req.auth!.userId, action: 'finding_updated', resourceType: 'finding', resourceId: findingId, outcome: 'success', details: { status: parsed.data.status, retestResult: parsed.data.retestResult } });
  createNotification({ companyId: cid, userId: req.auth!.userId, title: 'Finding Review Done', message: `Finding status updated to "${parsed.data.status}"${parsed.data.retestResult ? ` (Retest: ${parsed.data.retestResult})` : ''}.`, severity: 'info' });
  res.json({ ok: true });
});
