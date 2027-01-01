import { Router } from 'express';
import crypto from 'node:crypto';
import { z } from 'zod';
import { db, hashPassword, verifyPassword } from '../../db/database.js';
import { logActivity, requireAuth } from '../../middleware/auth.js';

export const authRouter = Router();

const loginSchema = z.object({
  email: z.string().email(),
  password: z.string().min(6),
});

const registerSchema = z.object({
  email: z.string().email(),
  fullName: z.string().min(2).max(120),
  password: z.string().min(8).max(128),
  companyName: z.string().min(2).max(120),
});

function getUserCompanies(userId: string, isPlatformAdmin: boolean) {
  if (isPlatformAdmin) {
    return db
      .prepare(
        `SELECT c.id, c.name, c.slug, c.industry, COALESCE(m.role, 'platform_admin') as role
         FROM companies c
         LEFT JOIN company_memberships m ON m.company_id = c.id AND m.user_id = ? AND m.status = 'active'
         ORDER BY c.name`
      )
      .all(userId);
  }
  return db
    .prepare(
      `SELECT c.id, c.name, c.slug, c.industry, m.role
       FROM company_memberships m
       JOIN companies c ON c.id = m.company_id
       WHERE m.user_id = ? AND m.status = 'active'
       ORDER BY c.name`
    )
    .all(userId);
}

authRouter.post('/login', (req, res) => {
  const parsed = loginSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: { code: 'VALIDATION_ERROR', message: 'Invalid login payload.' } });
    return;
  }

  const email = parsed.data.email.toLowerCase().trim();
  const user = db
    .prepare('SELECT id, email, full_name, job_title, password_hash, is_platform_admin FROM users WHERE email = ?')
    .get(email) as
    | { id: string; email: string; full_name: string; job_title: string; password_hash: string; is_platform_admin: number }
    | undefined;

  if (!user || !verifyPassword(parsed.data.password, user.password_hash)) {
    logActivity({ action: 'user_login_failed', resourceType: 'auth', outcome: 'denied', details: { email } });
    res.status(401).json({ error: { code: 'INVALID_CREDENTIALS', message: 'Invalid email or password.' } });
    return;
  }

  const companies = getUserCompanies(user.id, user.is_platform_admin === 1) as Array<{
    id: string;
    name: string;
    slug: string;
    role: string;
  }>;
  const defaultCompanyId = companies[0]?.id ?? null;

  const sessionId = crypto.randomBytes(32).toString('hex');
  const csrfToken = crypto.randomBytes(24).toString('hex');
  const now = new Date().toISOString();
  const expiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString();

  db.prepare(
    `INSERT INTO sessions (id, user_id, active_company_id, csrf_token, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?)`
  ).run(sessionId, user.id, defaultCompanyId, csrfToken, expiresAt, now);

  res.cookie('securescope_session', sessionId, {
    httpOnly: true,
    sameSite: 'lax',
    secure: process.env.NODE_ENV === 'production',
    maxAge: 24 * 60 * 60 * 1000,
  });

  logActivity({
    companyId: defaultCompanyId,
    actorUserId: user.id,
    action: 'user_login',
    resourceType: 'auth',
    outcome: 'success',
  });

  res.json({
    user: {
      id: user.id,
      email: user.email,
      fullName: user.full_name,
      jobTitle: user.job_title,
      isPlatformAdmin: user.is_platform_admin === 1,
    },
    companies,
    activeCompanyId: defaultCompanyId,
    activeRole: companies[0]?.role ?? null,
    csrfToken,
  });
});

authRouter.post('/register', (req, res) => {
  const parsed = registerSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: { code: 'VALIDATION_ERROR', message: 'Invalid registration details.' } });
    return;
  }

  const email = parsed.data.email.toLowerCase().trim();
  if (db.prepare('SELECT id FROM users WHERE email = ?').get(email)) {
    res.status(409).json({ error: { code: 'EMAIL_EXISTS', message: 'An account with this email already exists.' } });
    return;
  }

  const now = new Date().toISOString();
  const userId = crypto.randomUUID();
  const companyId = crypto.randomUUID();
  const slugBase = parsed.data.companyName.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/(^-|-$)/g, '');
  const slug = `${slugBase || 'company'}-${crypto.randomBytes(3).toString('hex')}`;

  db.prepare(
    'INSERT INTO users (id, email, full_name, job_title, password_hash, is_platform_admin, mfa_enabled, email_verified, created_at) VALUES (?, ?, ?, ?, ?, 0, 0, 1, ?)'
  ).run(userId, email, parsed.data.fullName.trim(), 'Company Owner', hashPassword(parsed.data.password), now);

  db.prepare('INSERT INTO companies (id, name, slug, industry, created_at) VALUES (?, ?, ?, ?, ?)').run(
    companyId,
    parsed.data.companyName.trim(),
    slug,
    'Technology',
    now
  );

  db.prepare(
    `INSERT INTO company_memberships (id, company_id, user_id, role, status, created_at) VALUES (?, ?, ?, 'company_owner', 'active', ?)`
  ).run(crypto.randomUUID(), companyId, userId, now);

  const sessionId = crypto.randomBytes(32).toString('hex');
  const csrfToken = crypto.randomBytes(24).toString('hex');
  const expiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString();

  db.prepare(
    `INSERT INTO sessions (id, user_id, active_company_id, csrf_token, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?)`
  ).run(sessionId, userId, companyId, csrfToken, expiresAt, now);

  res.cookie('securescope_session', sessionId, {
    httpOnly: true,
    sameSite: 'lax',
    secure: process.env.NODE_ENV === 'production',
    maxAge: 24 * 60 * 60 * 1000,
  });

  res.status(201).json({
    user: { id: userId, email, fullName: parsed.data.fullName.trim(), jobTitle: 'Company Owner', isPlatformAdmin: false },
    companies: [{ id: companyId, name: parsed.data.companyName.trim(), slug, role: 'company_owner' }],
    activeCompanyId: companyId,
    activeRole: 'company_owner',
    csrfToken,
  });
});

authRouter.post('/logout', requireAuth, (req, res) => {
  db.prepare('DELETE FROM sessions WHERE id = ?').run(req.auth!.sessionId);
  res.clearCookie('securescope_session');
  res.json({ ok: true });
});

const resetAttempts = new Map<string, number>();

function verifyTotp(secretHex: string, code: string): boolean {
  const secret = Buffer.from(secretHex, 'hex');
  const step = Math.floor(Date.now() / 30000);
  for (const offset of [-1, 0, 1]) {
    const counter = Buffer.alloc(8);
    counter.writeBigUInt64BE(BigInt(step + offset));
    const hmac = crypto.createHmac('sha1', secret).update(counter).digest();
    const pos = hmac[hmac.length - 1] & 0x0f;
    const otp = ((hmac[pos] & 0x7f) << 24) | ((hmac[pos + 1] & 0xff) << 16) | ((hmac[pos + 2] & 0xff) << 8) | (hmac[pos + 3] & 0xff);
    if (String(otp % 1_000_000).padStart(6, '0') === code) return true;
  }
  return false;
}

authRouter.post('/forgot-password', (req, res) => {
  const email = typeof req.body?.email === 'string' ? req.body.email.toLowerCase().trim() : '';
  const last = resetAttempts.get(email) || 0;
  if (Date.now() - last < 30_000) {
    res.status(429).json({ error: { code: 'RATE_LIMITED', message: 'Please wait before requesting another reset.' } });
    return;
  }
  resetAttempts.set(email, Date.now());
  const user = db.prepare('SELECT id FROM users WHERE email = ?').get(email) as { id: string } | undefined;
  if (user) {
    const rawToken = crypto.randomBytes(24).toString('hex');
    const tokenHash = crypto.createHash('sha256').update(rawToken).digest('hex');
    const now = new Date().toISOString();
    const expiresAt = new Date(Date.now() + 3600 * 1000).toISOString();
    db.prepare('INSERT INTO password_resets (id, user_id, token, expires_at, used, created_at) VALUES (?, ?, ?, ?, 0, ?)').run(
      crypto.randomUUID(),
      user.id,
      tokenHash,
      expiresAt,
      now
    );
  }
  res.json({ ok: true, message: 'If that account exists, password reset instructions have been issued.' });
});

authRouter.post('/reset-password', (req, res) => {
  const token = typeof req.body?.token === 'string' ? req.body.token.trim() : '';
  const newPassword = typeof req.body?.newPassword === 'string' ? req.body.newPassword : '';
  if (!token || newPassword.length < 8) {
    res.status(400).json({ error: { code: 'VALIDATION_ERROR', message: 'Valid token and password (min 8 chars) required.' } });
    return;
  }
  const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
  const row = db
    .prepare('SELECT id, user_id, expires_at, used FROM password_resets WHERE token = ?')
    .get(tokenHash) as { id: string; user_id: string; expires_at: string; used: number } | undefined;
  if (!row || row.used === 1 || Date.parse(row.expires_at) < Date.now()) {
    res.status(400).json({ error: { code: 'INVALID_TOKEN', message: 'Reset token is invalid or expired.' } });
    return;
  }
  db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(hashPassword(newPassword), row.user_id);
  db.prepare('UPDATE password_resets SET used = 1 WHERE id = ?').run(row.id);
  db.prepare('DELETE FROM sessions WHERE user_id = ?').run(row.user_id);
  res.json({ ok: true });
});

authRouter.post('/mfa/enroll', requireAuth, (req, res) => {
  const secretHex = crypto.randomBytes(20).toString('hex');
  db.prepare('UPDATE users SET totp_secret = ? WHERE id = ?').run(secretHex, req.auth!.userId);
  res.json({ ok: true, secretHex });
});

authRouter.post('/mfa/verify', requireAuth, (req, res) => {
  const code = typeof req.body?.code === 'string' ? req.body.code.trim() : '';
  if (!/^\d{6}$/.test(code)) {
    res.status(400).json({ error: { code: 'INVALID_MFA_CODE', message: 'Enter a valid 6-digit MFA code.' } });
    return;
  }
  const row = db.prepare('SELECT totp_secret FROM users WHERE id = ?').get(req.auth!.userId) as { totp_secret?: string | null } | undefined;
  if (!row?.totp_secret || !verifyTotp(row.totp_secret, code)) {
    res.status(401).json({ error: { code: 'INVALID_MFA_CODE', message: 'Invalid or expired TOTP verification code.' } });
    return;
  }
  db.prepare('UPDATE users SET mfa_enabled = 1 WHERE id = ?').run(req.auth!.userId);
  logActivity({
    companyId: req.auth!.activeCompanyId,
    actorUserId: req.auth!.userId,
    action: 'mfa_verified',
    resourceType: 'auth',
    outcome: 'success',
  });
  res.json({ verified: true, mfaEnabled: true });
});

authRouter.get('/me', requireAuth, (req, res) => {
  const companies = getUserCompanies(req.auth!.userId, req.auth!.isPlatformAdmin);
  const profile = db
    .prepare('SELECT id, email, full_name, job_title, is_platform_admin, mfa_enabled, email_verified, created_at FROM users WHERE id = ?')
    .get(req.auth!.userId);
  res.json({
    user: {
      id: req.auth!.userId,
      email: req.auth!.email,
      fullName: req.auth!.fullName,
      isPlatformAdmin: req.auth!.isPlatformAdmin,
    },
    profile,
    companies,
    activeCompanyId: req.auth!.activeCompanyId,
    activeRole: req.auth!.isPlatformAdmin ? 'platform_admin' : req.auth!.activeRole,
    csrfToken: req.auth!.csrfToken,
  });
});

authRouter.patch('/profile', requireAuth, (req, res) => {
  const fullName = typeof req.body?.fullName === 'string' ? req.body.fullName.trim() : '';
  const jobTitle = typeof req.body?.jobTitle === 'string' ? req.body.jobTitle.trim() : '';
  if (fullName.length < 2) {
    res.status(400).json({ error: { code: 'VALIDATION_ERROR', message: 'Full name must be at least 2 characters.' } });
    return;
  }
  db.prepare('UPDATE users SET full_name = ?, job_title = ? WHERE id = ?').run(fullName, jobTitle || 'Security Engineer', req.auth!.userId);
  res.json({ ok: true });
});

authRouter.post('/change-password', requireAuth, (req, res) => {
  const currentPassword = typeof req.body?.currentPassword === 'string' ? req.body.currentPassword : '';
  const newPassword = typeof req.body?.newPassword === 'string' ? req.body.newPassword : '';
  if (newPassword.length < 8) {
    res.status(400).json({ error: { code: 'VALIDATION_ERROR', message: 'New password must be at least 8 characters.' } });
    return;
  }
  const user = db.prepare('SELECT password_hash FROM users WHERE id = ?').get(req.auth!.userId) as { password_hash: string };
  if (!verifyPassword(currentPassword, user.password_hash)) {
    res.status(403).json({ error: { code: 'INVALID_CREDENTIALS', message: 'Current password is incorrect.' } });
    return;
  }
  db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(hashPassword(newPassword), req.auth!.userId);
  res.json({ ok: true });
});

authRouter.post('/switch-company', requireAuth, (req, res) => {
  const companyId = typeof req.body?.companyId === 'string' ? req.body.companyId : '';
  if (!companyId) {
    res.status(400).json({ error: { code: 'INVALID_COMPANY', message: 'companyId is required.' } });
    return;
  }
  const company = db.prepare('SELECT id FROM companies WHERE id = ?').get(companyId);
  if (!company) {
    res.status(404).json({ error: { code: 'RESOURCE_NOT_FOUND', message: 'The requested resource is unavailable.' } });
    return;
  }
  const membership = db
    .prepare(`SELECT role, status FROM company_memberships WHERE company_id = ? AND user_id = ?`)
    .get(companyId, req.auth!.userId) as { role: string; status: string } | undefined;

  if (!req.auth!.isPlatformAdmin && (!membership || membership.status !== 'active')) {
    res.status(403).json({ error: { code: 'FORBIDDEN', message: 'Not an active member of this company.' } });
    return;
  }

  db.prepare('UPDATE sessions SET active_company_id = ? WHERE id = ?').run(companyId, req.auth!.sessionId);
  res.json({
    activeCompanyId: companyId,
    activeRole: req.auth!.isPlatformAdmin ? 'platform_admin' : membership?.role ?? null,
  });
});
