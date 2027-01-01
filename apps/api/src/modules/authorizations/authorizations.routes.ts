import { Router } from 'express';
import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import { z } from 'zod';
import { db } from '../../db/database.js';
import { createNotification, requireAuth, requirePermission } from '../../middleware/auth.js';
import { paramStr } from '../../shared/utils/params.js';

export const authorizationsRouter = Router();
authorizationsRouter.use(requireAuth);

authorizationsRouter.get('/authorizations', requirePermission('website:read'), (req, res) => {
  const cid = req.auth!.activeCompanyId!;
  const rows = db
    .prepare(
      `SELECT a.*, w.name as website_name, w.base_url, w.canonical_host,
              s.allowed_hosts_json, s.allowed_paths_json, s.excluded_paths_json, s.allowed_profiles_json, s.allow_http, s.max_requests_per_min
       FROM authorizations a
       JOIN websites w ON w.id = a.website_id
       LEFT JOIN audit_scopes s ON s.authorization_id = a.id
       WHERE a.company_id = ?
       ORDER BY a.created_at DESC`
    )
    .all(cid);
  res.json({ authorizations: rows });
});

authorizationsRouter.post('/websites/:websiteId/authorizations', requirePermission('authorization:manage'), (req, res) => {
  const cid = req.auth!.activeCompanyId!;
  const websiteId = paramStr(req.params.websiteId);
  const website = db
    .prepare('SELECT id, canonical_host FROM websites WHERE id = ? AND company_id = ?')
    .get(websiteId, cid) as { id: string; canonical_host: string } | undefined;
  if (!website) {
    res.status(404).json({ error: { code: 'RESOURCE_NOT_FOUND', message: 'The requested resource is unavailable.' } });
    return;
  }
  const schema = z.object({
    representativeName: z.string().min(2).max(120),
    representativeEmail: z.string().email(),
    evidenceNote: z.string().min(5).max(500),
    validDays: z.number().int().min(1).max(365).default(90),
    allowedHosts: z.array(z.string().min(1)).min(1),
    allowedPaths: z.array(z.string()).default(['/']),
    excludedPaths: z.array(z.string()).default([]),
    allowHttp: z.boolean().default(false),
    approveImmediately: z.boolean().default(false),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: { code: 'VALIDATION_ERROR', message: 'Invalid authorization payload.' } });
    return;
  }

  const now = new Date();
  const validFrom = now.toISOString();
  const validUntil = new Date(now.getTime() + parsed.data.validDays * 86400000).toISOString();
  const authId = crypto.randomUUID();
  const scopeId = crypto.randomUUID();
  const status = parsed.data.approveImmediately ? 'approved' : 'pending';
  const dnsToken = `securescope-verify=${crypto.randomBytes(10).toString('hex')}`;

  db.prepare(
    `INSERT INTO authorizations (id, company_id, website_id, representative_name, representative_email, evidence_note, status, valid_from, valid_until, approved_by, approved_at, dns_verification_token, dns_verified, version, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 1, ?)`
  ).run(
    authId,
    cid,
    website.id,
    parsed.data.representativeName.trim(),
    parsed.data.representativeEmail.trim(),
    parsed.data.evidenceNote.trim(),
    status,
    validFrom,
    validUntil,
    parsed.data.approveImmediately ? req.auth!.userId : null,
    parsed.data.approveImmediately ? validFrom : null,
    dnsToken,
    validFrom
  );

  db.prepare(
    `INSERT INTO audit_scopes (id, company_id, authorization_id, allowed_hosts_json, allowed_paths_json, excluded_paths_json, allowed_profiles_json, allow_http, max_requests_per_min, version, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, 30, 1, ?)`
  ).run(
    scopeId,
    cid,
    authId,
    JSON.stringify(parsed.data.allowedHosts),
    JSON.stringify(parsed.data.allowedPaths),
    JSON.stringify(parsed.data.excludedPaths),
    JSON.stringify(['basic', 'standard', 'advanced']),
    parsed.data.allowHttp ? 1 : 0,
    validFrom
  );

  createNotification({
    companyId: cid,
    userId: req.auth!.userId,
    title: status === 'approved' ? 'Authorization Approved' : 'Authorization Pending',
    message: `Authorization for ${website.canonical_host} is ${status}.`,
    severity: status === 'approved' ? 'success' : 'info',
  });

  res.status(201).json({ id: authId, scopeId, status, dnsVerificationToken: dnsToken });
});

authorizationsRouter.post('/authorizations/:id/verify-dns', requirePermission('authorization:manage'), async (req, res) => {
  const cid = req.auth!.activeCompanyId!;
  const id = paramStr(req.params.id);
  const row = db
    .prepare(
      `SELECT a.id, a.dns_verification_token, w.canonical_host
       FROM authorizations a JOIN websites w ON w.id = a.website_id
       WHERE a.id = ? AND a.company_id = ?`
    )
    .get(id, cid) as { id: string; dns_verification_token: string; canonical_host: string } | undefined;

  if (!row) {
    res.status(404).json({ error: { code: 'RESOURCE_NOT_FOUND', message: 'The requested resource is unavailable.' } });
    return;
  }

  let verified = false;
  let txtValues: string[] = [];
  try {
    const records = await dns.resolveTxt(row.canonical_host);
    txtValues = records.flat();
    verified = txtValues.some((v) => v.includes(row.dns_verification_token));
  } catch {
    verified = false;
  }

  if (verified) {
    db.prepare('UPDATE authorizations SET dns_verified = 1 WHERE id = ? AND company_id = ?').run(row.id, cid);
  }
  res.json({ verified, expectedToken: row.dns_verification_token, observedTxt: txtValues });
});

authorizationsRouter.post('/authorizations/:id/decision', requirePermission('authorization:manage'), (req, res) => {
  const cid = req.auth!.activeCompanyId!;
  const id = paramStr(req.params.id);
  const decision = req.body?.decision;
  if (!['approved', 'revoked'].includes(decision)) {
    res.status(400).json({ error: { code: 'VALIDATION_ERROR', message: 'Decision must be approved or revoked.' } });
    return;
  }
  const existing = db.prepare('SELECT id FROM authorizations WHERE id = ? AND company_id = ?').get(id, cid);
  if (!existing) {
    res.status(404).json({ error: { code: 'RESOURCE_NOT_FOUND', message: 'The requested resource is unavailable.' } });
    return;
  }
  const now = new Date().toISOString();
  db.prepare(`UPDATE authorizations SET status = ?, approved_by = ?, approved_at = ?, version = version + 1 WHERE id = ? AND company_id = ?`).run(
    decision,
    req.auth!.userId,
    now,
    id,
    cid
  );
  createNotification({
    companyId: cid,
    userId: req.auth!.userId,
    title: decision === 'approved' ? 'Authorization Approved' : 'Authorization Rejected/Revoked',
    message: `Authorization ${id.slice(0, 8)} was ${decision}.`,
    severity: decision === 'approved' ? 'success' : 'warning',
  });
  res.json({ id, status: decision });
});
