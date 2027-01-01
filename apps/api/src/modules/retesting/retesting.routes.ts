import { Router } from 'express';
import crypto from 'node:crypto';
import { db } from '../../db/database.js';
import { logActivity, requireAuth, requirePermission } from '../../middleware/auth.js';
import { retrySingleTool } from '../../services/scannerRunner.js';
import { paramStr } from '../../shared/utils/params.js';

export const retestingRouter = Router();
retestingRouter.use(requireAuth);

retestingRouter.post('/audits/:auditId/retest', requirePermission('audit:create'), (req, res) => {
  const cid = req.auth!.activeCompanyId!;
  const auditId = paramStr(req.params.auditId);
  const orig = db
    .prepare('SELECT * FROM audits WHERE id = ? AND company_id = ?')
    .get(auditId, cid) as { id: string; website_id: string; authorization_id: string; title: string; scan_profile: string } | undefined;
  if (!orig) {
    res.status(404).json({ error: { code: 'RESOURCE_NOT_FOUND', message: 'The requested resource is unavailable.' } });
    return;
  }
  const id = crypto.randomUUID();
  const now = new Date().toISOString();
  const title = `Retest: ${orig.title}`;
  db.prepare(
    `INSERT INTO audits (id, company_id, website_id, authorization_id, title, status, scan_profile, parent_audit_id, created_by, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, 'ready', ?, ?, ?, ?, ?)`
  ).run(id, cid, orig.website_id, orig.authorization_id, title, orig.scan_profile || 'standard', orig.id, req.auth!.userId, now, now);

  res.status(201).json({ id, parentAuditId: orig.id, title });
});

retestingRouter.post('/scan-jobs/:jobId/retry-tool', requirePermission('scan:execute'), (req, res) => {
  const cid = req.auth!.activeCompanyId!;
  const jobId = paramStr(req.params.jobId);
  const toolName = typeof req.body?.tool === 'string' ? req.body.tool.trim() : '';
  const job = db.prepare('SELECT id, target_url, profile FROM scan_jobs WHERE id = ? AND company_id = ?').get(jobId, cid) as
    | { id: string; target_url: string; profile: string }
    | undefined;
  if (!job || !toolName) {
    res.status(404).json({ error: { code: 'RESOURCE_NOT_FOUND', message: 'Scan job or tool not found.' } });
    return;
  }
  logActivity({
    companyId: cid,
    actorUserId: req.auth!.userId,
    action: 'tool_retest_triggered',
    resourceType: 'scan_job',
    resourceId: job.id,
    outcome: 'success',
    details: { tool: toolName, targetUrl: job.target_url },
  });
  setImmediate(() => {
    void retrySingleTool(job.id, toolName);
  });
  res.status(202).json({ ok: true, jobId: job.id, tool: toolName });
});
