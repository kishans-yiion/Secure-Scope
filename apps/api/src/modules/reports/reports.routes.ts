import { Router } from 'express';
import crypto from 'node:crypto';
import { db } from '../../db/database.js';
import { createNotification, logActivity, requireAuth, requirePermission } from '../../middleware/auth.js';
import { writeProtectedReportBundle } from '../../services/fileStorage.js';
import { paramStr } from '../../shared/utils/params.js';
import { ReportsService } from './reports.service.js';
import { AttestationService } from '../attestation/attestation.service.js';

export const reportsRouter = Router();
reportsRouter.use(requireAuth);
const reportsService = new ReportsService();
const attestationService = new AttestationService();

reportsRouter.get('/reports', requirePermission('report:read'), (req, res) => {
  const cid = req.auth!.activeCompanyId!;
  res.json({ reports: reportsService.listReports(cid) });
});

reportsRouter.post('/audits/:auditId/reports', requirePermission('report:generate'), (req, res) => {
  const cid = req.auth!.activeCompanyId!;
  const auditId = paramStr(req.params.auditId);
  const audit = db
    .prepare(
      `SELECT a.*, w.name as website_name, w.base_url, c.name as company_name,
              auth.representative_name, auth.valid_from, auth.valid_until, auth.evidence_note
       FROM audits a
       JOIN websites w ON w.id = a.website_id
       JOIN companies c ON c.id = a.company_id
       JOIN authorizations auth ON auth.id = a.authorization_id
       WHERE a.id = ? AND a.company_id = ?`
    )
    .get(auditId, cid) as Record<string, any> | undefined;

  if (!audit) {
    res.status(404).json({ error: { code: 'RESOURCE_NOT_FOUND', message: 'The requested resource is unavailable.' } });
    return;
  }

  const jobs = db.prepare('SELECT id, target_url, profile, status, coverage_json, info_json, tools_json, started_at, finished_at FROM scan_jobs WHERE audit_id = ? AND company_id = ? ORDER BY created_at DESC').all(audit.id, cid) as any[];
  const findings = db
    .prepare('SELECT id, finding_code, posture_rank, title, description, category, cwe_id, severity, cvss_score, cvss_vector, root_cause, status, retest_result, affected_url, potential_impact, remediation_guidance, reviewer_notes FROM findings WHERE audit_id = ? AND company_id = ? ORDER BY posture_rank ASC, first_seen_at DESC')
    .all(audit.id, cid) as Array<{ severity?: string; [k: string]: unknown }>;
  const latestTools = jobs[0]?.tools_json ? (() => { try { return JSON.parse(jobs[0].tools_json); } catch { return []; } })() : [];
  const latestTargetInfo = jobs[0]?.info_json ? (() => { try { return JSON.parse(jobs[0].info_json); } catch { return null; } })() : null;
  const scopeRow = db.prepare('SELECT allowed_hosts_json, allowed_paths_json, excluded_paths_json FROM audit_scopes WHERE authorization_id = ? AND company_id = ?').get(audit.authorization_id, cid) as
    | { allowed_hosts_json: string; allowed_paths_json: string; excluded_paths_json: string }
    | undefined;

  const sevCounts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) {
    const s = String(f.severity || 'info').toLowerCase();
    if (s in sevCounts) sevCounts[s as keyof typeof sevCounts] += 1;
  }
  const findingsSummaryText = `Total: ${findings.length} (Critical: ${sevCounts.critical}, High: ${sevCounts.high}, Medium: ${sevCounts.medium}, Low: ${sevCounts.low}, Info: ${sevCounts.info})`;
  const scanDate = jobs[0]?.finished_at || jobs[0]?.started_at || audit.updated_at || new Date().toISOString();

  const countRow = db.prepare('SELECT COALESCE(MAX(version), 0) as max_v FROM reports WHERE audit_id = ? AND company_id = ?').get(audit.id, cid) as { max_v: number };
  const version = countRow.max_v + 1;
  const now = new Date().toISOString();
  const reportId = crypto.randomUUID();
  const attestationText =
    'Security Assessment Report – Phase 1: This document records the activities and results of the stated assessment within the documented scope and time period. It does not certify complete security.';

  const reportPayload = {
    reportId,
    title: 'Security Assessment Report – Phase 1',
    subtitle: `${audit.title} (v${version})`,
    version,
    issueDate: now,
    scanDate,
    targetUrl: audit.base_url,
    overallStatus: `${audit.overall_rating || audit.status || 'Assessed'} (${audit.risk_category ?? 'Low'} Risk, ${audit.risk_score ?? 0}/100)`,
    authorizedScope: {
      reference: audit.authorization_id,
      representative: audit.representative_name,
      validFrom: audit.valid_from,
      validUntil: audit.valid_until,
      allowedHosts: scopeRow ? JSON.parse(scopeRow.allowed_hosts_json) : [audit.website_name],
      allowedPaths: scopeRow ? JSON.parse(scopeRow.allowed_paths_json) : ['/'],
      excludedPaths: scopeRow ? JSON.parse(scopeRow.excluded_paths_json) : [],
    },
    findingsSummary: {
      total: findings.length,
      ...sevCounts,
      summaryText: findingsSummaryText,
    },
    companyName: audit.company_name,
    auditorIdentity: req.auth!.fullName,
    website: { name: audit.website_name, baseUrl: audit.base_url },
    authorization: {
      reference: audit.authorization_id,
      representative: audit.representative_name,
      validFrom: audit.valid_from,
      validUntil: audit.valid_until,
      evidence: audit.evidence_note,
    },
    riskScore: audit.risk_score ?? 0,
    riskCategory: audit.risk_category ?? 'Low',
    riskMethodology: 'Weighted severity aggregation (Critical=30, High=18, Medium=9, Low=4, Info=1, capped at 100).',
    coveragePercent: audit.coverage_percent ?? 0,
    aiExecutiveSummary: audit.ai_executive_summary ?? null,
    overallReview: { rating: audit.overall_rating ?? 'Not Rated', notes: audit.overall_review_notes ?? '' },
    limitations: [
      'Phase 1 authorized URL-based assessment only; no source-code, internal-network, OS, or autonomous exploitation testing.',
    ],
    attestation: attestationText,
    targetInfo: latestTargetInfo,
    toolsExecuted: latestTools,
    scanJobs: jobs,
    findings,
  };

  const reportJson = JSON.stringify(reportPayload, null, 2);
  const sha256Hash = crypto.createHash('sha256').update(reportJson).digest('hex');

  db.prepare(
    `INSERT INTO reports (id, company_id, audit_id, title, version, generated_by, attestation_text, report_json, sha256_hash, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(reportId, cid, audit.id, `${reportPayload.title} — ${audit.website_name}`, version, req.auth!.userId, attestationText, reportJson, sha256Hash, now);

  createNotification({ companyId: cid, userId: req.auth!.userId, title: 'PDF/Report Generated', message: `Report v${version} generated (SHA-256: ${sha256Hash.slice(0, 12)}...).`, severity: 'success' });
  logActivity({ companyId: cid, actorUserId: req.auth!.userId, action: 'report_generated', resourceType: 'report', resourceId: reportId, outcome: 'success', details: { version, sha256Hash } });
  res.status(201).json({ id: reportId, version, sha256Hash, report: reportPayload });
});

reportsRouter.get('/reports/:reportId', requirePermission('report:read'), (req, res) => {
  const cid = req.auth!.activeCompanyId!;
  const reportId = paramStr(req.params.reportId);
  const row = db.prepare('SELECT * FROM reports WHERE id = ? AND company_id = ?').get(reportId, cid) as { report_json: string; sha256_hash: string; title: string } | undefined;
  if (!row) {
    res.status(404).json({ error: { code: 'RESOURCE_NOT_FOUND', message: 'The requested resource is unavailable.' } });
    return;
  }
  res.json({ ...row, report: JSON.parse(row.report_json) });
});

reportsRouter.get('/reports/:reportId/pdf', requirePermission('report:read'), (req, res) => {
  const cid = req.auth!.activeCompanyId!;
  const reportId = paramStr(req.params.reportId);
  const generated = reportsService.generatePdf(reportId, cid);
  if (!generated) {
    res.status(404).json({ error: { code: 'RESOURCE_NOT_FOUND', message: 'The requested resource is unavailable.' } });
    return;
  }
  try { writeProtectedReportBundle(cid, generated.auditId, reportId, generated.report, generated.pdfBuffer, generated.reportSha256); } catch {}
  res.setHeader('Content-Type', 'application/pdf');
  res.setHeader('Content-Disposition', `attachment; filename="securescope-report-${reportId.slice(0, 8)}.pdf"`);
  res.setHeader('X-Report-SHA256', generated.reportSha256);
  res.setHeader('X-PDF-SHA256', generated.pdfSha256);
  res.send(generated.pdfBuffer);
});

reportsRouter.post('/reports/verify', requirePermission('report:read'), (req, res) => {
  const cid = req.auth!.activeCompanyId!;
  const result = attestationService.verifyIntegrity(cid, {
    sha256Hash: typeof req.body?.sha256Hash === 'string' ? req.body.sha256Hash : undefined,
    rawContent: typeof req.body?.rawContent === 'string' ? req.body.rawContent : undefined,
  });

  if (!result.ok) {
    res.status(400).json({ error: { code: 'VALIDATION_ERROR', message: result.error } });
    return;
  }

  res.json({
    verified: result.verified,
    computedHash: result.computedHash,
    status: result.status,
    matchedReport: result.matchedReport,
  });
});
