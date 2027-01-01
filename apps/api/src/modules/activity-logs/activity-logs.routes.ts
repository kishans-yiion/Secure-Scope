import { Router } from 'express';
import { requireAuth, requirePermission } from '../../middleware/auth.js';
import { ActivityLogsService } from './activity-logs.service.js';

export const activityLogsRouter = Router();
activityLogsRouter.use(requireAuth);
const activityLogsService = new ActivityLogsService();

activityLogsRouter.get('/activity-logs', requirePermission('logs:read'), (req, res) => {
  const cid = req.auth!.activeCompanyId!;
  res.json({ logs: activityLogsService.listLogs(cid) });
});

activityLogsRouter.delete('/activity-logs', requirePermission('company:manage'), (req, res) => {
  const check = activityLogsService.canClearLogs(req.auth!);
  if (!check.allowed) {
    res.status(403).json({ error: { code: 'AUDIT_LOG_PROTECTED', message: check.reason } });
    return;
  }
  const cid = req.auth!.activeCompanyId!;
  const cleared = activityLogsService.clearLogs(cid);
  res.json({ ok: true, cleared });
});
