import { Router } from 'express';
import { db } from '../../db/database.js';
import { logActivity, requireAuth, requirePermission } from '../../middleware/auth.js';
import { paramStr } from '../../shared/utils/params.js';

export const notificationsRouter = Router();
notificationsRouter.use(requireAuth);

notificationsRouter.get('/notifications', requirePermission('audit:read'), (req, res) => {
  const cid = req.auth!.activeCompanyId!;
  const items = db.prepare(`SELECT * FROM notifications WHERE company_id = ? AND (user_id IS NULL OR user_id = ?) ORDER BY created_at DESC LIMIT 50`).all(cid, req.auth!.userId);
  res.json({ notifications: items });
});

notificationsRouter.post('/notifications/:id/read', requirePermission('audit:read'), (req, res) => {
  db.prepare('UPDATE notifications SET is_read = 1 WHERE id = ? AND company_id = ?').run(paramStr(req.params.id), req.auth!.activeCompanyId!);
  res.json({ ok: true });
});

notificationsRouter.post('/notifications/read-all', requirePermission('audit:read'), (req, res) => {
  db.prepare('UPDATE notifications SET is_read = 1 WHERE company_id = ?').run(req.auth!.activeCompanyId!);
  res.json({ ok: true });
});

notificationsRouter.delete('/notifications', requirePermission('audit:read'), (req, res) => {
  const cid = req.auth!.activeCompanyId!;
  const result = db.prepare('DELETE FROM notifications WHERE company_id = ?').run(cid);
  logActivity({
    companyId: cid,
    actorUserId: req.auth!.userId,
    action: 'notifications_cleared',
    resourceType: 'notification',
    outcome: 'success',
    details: { clearedCount: result.changes },
  });
  res.json({ ok: true, cleared: result.changes });
});
