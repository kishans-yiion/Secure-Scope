import type { NextFunction, Request, Response } from 'express';
import crypto from 'node:crypto';
import { db } from '../db/database.js';

export type CompanyRole = 'company_owner' | 'security_auditor' | 'developer' | 'viewer';

export type Permission =
  | 'company:manage'
  | 'members:manage'
  | 'website:create'
  | 'website:read'
  | 'authorization:manage'
  | 'audit:create'
  | 'audit:read'
  | 'audit:review'
  | 'scan:execute'
  | 'scan:cancel'
  | 'finding:read'
  | 'finding:review'
  | 'finding:remediate'
  | 'report:generate'
  | 'report:read'
  | 'logs:read';

const ROLE_PERMISSIONS: Record<CompanyRole, Set<Permission>> = {
  company_owner: new Set([
    'company:manage',
    'members:manage',
    'website:create',
    'website:read',
    'authorization:manage',
    'audit:create',
    'audit:read',
    'audit:review',
    'scan:execute',
    'scan:cancel',
    'finding:read',
    'finding:review',
    'finding:remediate',
    'report:generate',
    'report:read',
    'logs:read',
  ]),
  security_auditor: new Set([
    'website:create',
    'website:read',
    'authorization:manage',
    'audit:create',
    'audit:read',
    'audit:review',
    'scan:execute',
    'scan:cancel',
    'finding:read',
    'finding:review',
    'report:generate',
    'report:read',
    'logs:read',
  ]),
  developer: new Set(['website:read', 'audit:read', 'finding:read', 'finding:remediate', 'report:read']),
  viewer: new Set(['website:read', 'audit:read', 'finding:read', 'report:read']),
};

export interface AuthContext {
  userId: string;
  email: string;
  fullName: string;
  isPlatformAdmin: boolean;
  sessionId: string;
  csrfToken: string;
  activeCompanyId: string | null;
  activeRole: CompanyRole | null;
}

declare global {
  namespace Express {
    interface Request {
      auth?: AuthContext;
      correlationId?: string;
    }
  }
}

export function logActivity(params: {
  companyId?: string | null;
  actorUserId?: string | null;
  action: string;
  resourceType: string;
  resourceId?: string | null;
  outcome: 'success' | 'denied' | 'error';
  details?: Record<string, unknown>;
}): void {
  db.prepare(
    `INSERT INTO activity_logs (id, company_id, actor_user_id, action, resource_type, resource_id, outcome, details_json, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    crypto.randomUUID(),
    params.companyId ?? null,
    params.actorUserId ?? null,
    params.action,
    params.resourceType,
    params.resourceId ?? null,
    params.outcome,
    params.details ? JSON.stringify(params.details) : null,
    new Date().toISOString()
  );
}

export function createNotification(params: {
  companyId: string;
  userId?: string | null;
  title: string;
  message: string;
  severity?: 'info' | 'warning' | 'error' | 'success';
}): void {
  db.prepare(
    `INSERT INTO notifications (id, company_id, user_id, title, message, severity, is_read, created_at)
     VALUES (?, ?, ?, ?, ?, ?, 0, ?)`
  ).run(
    crypto.randomUUID(),
    params.companyId,
    params.userId ?? null,
    params.title,
    params.message,
    params.severity ?? 'info',
    new Date().toISOString()
  );
}

export function correlationMiddleware(req: Request, res: Response, next: NextFunction): void {
  const cid = (req.headers['x-correlation-id'] as string) || crypto.randomUUID();
  req.correlationId = cid;
  res.setHeader('X-Correlation-Id', cid);
  next();
}

export function requireAuth(req: Request, res: Response, next: NextFunction): void {
  const cookieToken = req.cookies?.securescope_session as string | undefined;
  const authHeader = req.headers.authorization;
  const bearerToken = authHeader?.startsWith('Bearer ') ? authHeader.slice(7).trim() : undefined;
  const sessionId = cookieToken || bearerToken;

  if (!sessionId) {
    const allowLocalSingleUser = process.env.NODE_ENV !== 'production' || process.env.SECURESCOPE_SINGLE_USER_DEV === 'true';
    if (allowLocalSingleUser) {
      // Local development single-user mode: attach the sole workspace reviewer
      const solo = db
        .prepare('SELECT id, email, full_name FROM users WHERE id = ?')
        .get('u-solo') as { id: string; email: string; full_name: string } | undefined;
      const comp = db.prepare('SELECT id FROM companies ORDER BY created_at ASC LIMIT 1').get() as { id: string } | undefined;
      if (solo && comp) {
        req.auth = {
          userId: solo.id,
          email: solo.email,
          fullName: solo.full_name,
          isPlatformAdmin: true,
          sessionId: 'solo-session',
          csrfToken: 'solo-csrf',
          activeCompanyId: (req.headers['x-company-id'] as string | undefined) || comp.id,
          activeRole: 'company_owner',
        };
        next();
        return;
      }
    }
    res.status(401).json({
      error: { code: 'UNAUTHORIZED', message: 'Authentication required.', correlationId: req.correlationId },
    });
    return;
  }

  const session = db
    .prepare(
      `SELECT s.id, s.user_id, s.active_company_id, s.csrf_token, s.expires_at,
              u.email, u.full_name, u.is_platform_admin
       FROM sessions s
       JOIN users u ON u.id = s.user_id
       WHERE s.id = ?`
    )
    .get(sessionId) as
    | {
        id: string;
        user_id: string;
        active_company_id: string | null;
        csrf_token: string;
        expires_at: string;
        email: string;
        full_name: string;
        is_platform_admin: number;
      }
    | undefined;

  if (!session || Date.parse(session.expires_at) < Date.now()) {
    res.status(401).json({
      error: { code: 'SESSION_EXPIRED', message: 'Session is invalid or expired.', correlationId: req.correlationId },
    });
    return;
  }

  const isMutation = !['GET', 'HEAD', 'OPTIONS'].includes(req.method);
  if (cookieToken && !bearerToken && isMutation) {
    const csrfHeader = req.headers['x-csrf-token'] as string | undefined;
    if (!csrfHeader || csrfHeader !== session.csrf_token) {
      res.status(403).json({
        error: { code: 'CSRF_INVALID', message: 'Invalid CSRF token.', correlationId: req.correlationId },
      });
      return;
    }
  }

  const requestedCompanyId = (req.headers['x-company-id'] as string | undefined) || session.active_company_id;
  let activeRole: CompanyRole | null = null;
  let verifiedCompanyId: string | null = null;

  if (requestedCompanyId) {
    const membership = db
      .prepare(`SELECT role, status FROM company_memberships WHERE company_id = ? AND user_id = ?`)
      .get(requestedCompanyId, session.user_id) as { role: CompanyRole; status: string } | undefined;

    if (membership && membership.status === 'active') {
      verifiedCompanyId = requestedCompanyId;
      activeRole = membership.role;
    } else if (session.is_platform_admin === 1) {
      verifiedCompanyId = requestedCompanyId;
      activeRole = null;
    }
  }

  req.auth = {
    userId: session.user_id,
    email: session.email,
    fullName: session.full_name,
    isPlatformAdmin: session.is_platform_admin === 1,
    sessionId: session.id,
    csrfToken: session.csrf_token,
    activeCompanyId: verifiedCompanyId,
    activeRole,
  };

  next();
}

export function requirePermission(permission: Permission) {
  return (req: Request, res: Response, next: NextFunction): void => {
    const auth = req.auth;
    if (!auth) {
      res.status(401).json({
        error: { code: 'UNAUTHORIZED', message: 'Authentication required.', correlationId: req.correlationId },
      });
      return;
    }

    if (!auth.activeCompanyId) {
      res.status(403).json({
        error: { code: 'NO_ACTIVE_COMPANY', message: 'No authorized active company context.', correlationId: req.correlationId },
      });
      return;
    }

    if (auth.isPlatformAdmin) {
      next();
      return;
    }

    if (!auth.activeRole || !ROLE_PERMISSIONS[auth.activeRole]?.has(permission)) {
      logActivity({
        companyId: auth.activeCompanyId,
        actorUserId: auth.userId,
        action: `permission_denied:${permission}`,
        resourceType: 'rbac',
        outcome: 'denied',
        details: { role: auth.activeRole, path: req.path },
      });
      res.status(403).json({
        error: { code: 'FORBIDDEN', message: 'You do not have permission for this action.', correlationId: req.correlationId },
      });
      return;
    }

    next();
  };
}
