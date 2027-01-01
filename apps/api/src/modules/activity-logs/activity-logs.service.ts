import { db } from '../../db/database.js';
import type { AuthContext } from '../../middleware/auth.js';

export class ActivityLogsService {
  listLogs(companyId: string, limit = 100) {
    return db
      .prepare(
        `SELECT l.*, u.email as actor_email
         FROM activity_logs l
         LEFT JOIN users u ON u.id = l.actor_user_id
         WHERE l.company_id = ?
         ORDER BY l.created_at DESC
         LIMIT ?`
      )
      .all(companyId, limit);
  }

  canClearLogs(auth: AuthContext): { allowed: boolean; reason?: string } {
    if (process.env.NODE_ENV === 'production') {
      return { allowed: false, reason: 'Activity logs are immutable in production.' };
    }
    if (!auth.isPlatformAdmin && auth.activeRole !== 'company_owner') {
      return { allowed: false, reason: 'Only workspace owners or platform admins can clear non-production logs.' };
    }
    return { allowed: true };
  }

  clearLogs(companyId: string): number {
    const result = db.prepare('DELETE FROM activity_logs WHERE company_id = ?').run(companyId);
    return Number(result.changes);
  }
}
