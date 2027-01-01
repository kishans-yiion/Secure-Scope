import { Router } from 'express';
import crypto from 'node:crypto';
import { z } from 'zod';
import { db } from '../../db/database.js';
import { createNotification, logActivity, requireAuth, requirePermission } from '../../middleware/auth.js';
import { paramStr } from '../../shared/utils/params.js';

export const remediationRouter = Router();
remediationRouter.use(requireAuth);

remediationRouter.post('/findings/:findingId/remediation', requirePermission('finding:remediate'), (req, res) => {
  const cid = req.auth!.activeCompanyId!;
  const findingId = paramStr(req.params.findingId);
  const schema = z.object({ notes: z.string().min(3).max(2000), requestRetest: z.boolean().default(false) });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: { code: 'VALIDATION_ERROR', message: 'Invalid remediation update.' } });
    return;
  }
  const finding = db.prepare('SELECT id FROM findings WHERE id = ? AND company_id = ?').get(findingId, cid);
  if (!finding) {
    res.status(404).json({ error: { code: 'RESOURCE_NOT_FOUND', message: 'The requested resource is unavailable.' } });
    return;
  }
  const now = new Date().toISOString();
  const remId = crypto.randomUUID();
  db.prepare(`INSERT INTO remediation_tasks (id, company_id, finding_id, updated_by, notes, retest_requested, retest_outcome, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`).run(
    remId,
    cid,
    findingId,
    req.auth!.userId,
    parsed.data.notes.trim(),
    parsed.data.requestRetest ? 1 : 0,
    parsed.data.requestRetest ? 'pending' : null,
    now
  );
  createNotification({ companyId: cid, userId: req.auth!.userId, title: 'Remediation Recorded', message: `Remediation notes saved${parsed.data.requestRetest ? ' (Retest requested)' : ''}.`, severity: 'success' });
  logActivity({ companyId: cid, actorUserId: req.auth!.userId, action: 'remediation_recorded', resourceType: 'finding', resourceId: findingId, outcome: 'success', details: { requestRetest: parsed.data.requestRetest } });
  res.status(201).json({ id: remId });
});
