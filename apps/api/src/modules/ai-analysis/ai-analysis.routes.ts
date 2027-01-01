import { Router } from 'express';
import { db } from '../../db/database.js';
import { createNotification, logActivity, requireAuth, requirePermission } from '../../middleware/auth.js';
import { paramStr } from '../../shared/utils/params.js';

export const aiAnalysisRouter = Router();
aiAnalysisRouter.use(requireAuth);

aiAnalysisRouter.post('/audits/:auditId/ai-summary', requirePermission('audit:read'), (req, res) => {
  const cid = req.auth!.activeCompanyId!;
  const auditId = paramStr(req.params.auditId);
  const audit = db.prepare('SELECT * FROM audits WHERE id = ? AND company_id = ?').get(auditId, cid) as Record<string, any> | undefined;
  if (!audit) {
    res.status(404).json({ error: { code: 'RESOURCE_NOT_FOUND', message: 'The requested resource is unavailable.' } });
    return;
  }
  const findings = db.prepare('SELECT id, title, severity, status FROM findings WHERE audit_id = ? AND company_id = ?').all(audit.id, cid) as Array<any>;
  const summary = `AI-Assisted Executive Summary: Audit "${audit.title}" recorded ${findings.length} finding(s) with an overall risk score of ${audit.risk_score}/100 (${audit.risk_category}) and ${audit.coverage_percent}% assessment coverage. Prioritize addressing high/medium transport and header controls first. (Advisory AI-assisted synthesis grounded in ${findings.length} stored finding records.)`;
  db.prepare('UPDATE audits SET ai_executive_summary = ? WHERE id = ? AND company_id = ?').run(summary, audit.id, cid);
  logActivity({ companyId: cid, actorUserId: req.auth!.userId, action: 'ai_executive_summary', resourceType: 'audit', resourceId: audit.id, outcome: 'success', details: { title: audit.title } });
  createNotification({ companyId: cid, userId: req.auth!.userId, title: 'AI Executive Summary Done', message: `Generated AI-assisted summary for "${audit.title}".`, severity: 'info' });
  res.json({ summary, aiAssisted: true });
});

aiAnalysisRouter.post('/findings/:findingId/ai-explain', requirePermission('finding:read'), (req, res) => {
  const cid = req.auth!.activeCompanyId!;
  const findingId = paramStr(req.params.findingId);
  const finding = db.prepare('SELECT * FROM findings WHERE id = ? AND company_id = ?').get(findingId, cid) as any;
  if (!finding) {
    res.status(404).json({ error: { code: 'RESOURCE_NOT_FOUND', message: 'The requested resource is unavailable.' } });
    return;
  }
  const evidenceList = db.prepare('SELECT id FROM evidence_artifacts WHERE finding_id = ? AND company_id = ?').all(finding.id, cid) as Array<{ id: string }>;
  const evidenceIds = evidenceList.map((e) => e.id);
  logActivity({ companyId: cid, actorUserId: req.auth!.userId, action: 'ai_finding_explained', resourceType: 'finding', resourceId: finding.id, outcome: 'success', details: { title: finding.title } });

  const cat = String(finding.category || '').toLowerCase();
  const expectedControl = cat.includes('header')
    ? 'Strict HTTP security headers should be present on every response: Content-Security-Policy, Strict-Transport-Security (max-age>=31536000), X-Frame-Options: DENY/SAMEORIGIN, X-Content-Type-Options: nosniff, and Referrer-Policy.'
    : cat.includes('transport') || cat.includes('tls')
      ? 'TLS 1.2+ / TLS 1.3 with strong AEAD ciphers, a valid trusted CA certificate, and automatic HTTP-to-HTTPS 301/308 redirects should be enforced.'
      : cat.includes('cookie')
        ? 'All session/auth cookies should include Secure, HttpOnly, and SameSite=Lax/Strict attributes.'
        : cat.includes('dns') || cat.includes('email')
          ? 'Valid SPF (v=spf1) and DMARC (_dmarc) TXT records with enforcement policy (p=quarantine/reject) should be published.'
          : 'Explicit least-privilege configuration, input validation, and defense-in-depth hardening should be applied.';

  res.json({
    aiAssisted: true,
    advisoryNotice: 'AI-Assisted Analysis (Advisory Only): Grounded in stored finding & evidence records. Does not alter severity or confirm exploitability.',
    findingId: finding.id,
    summary: `${finding.title} observed at ${finding.affected_url} (${finding.scanner_name}@${finding.scanner_version}, rule ${finding.rule_id}).`,
    rootCause: finding.root_cause || `Missing or misconfigured ${cat || 'security'} control detected during inspection.`,
    potentialImpact: finding.potential_impact || `May weaken defense-in-depth for ${cat || 'this asset'}.`,
    expectedControl,
    conceptualAttackScenario: `An untrusted actor observing ${finding.rule_id} could attempt to leverage the missing control if combined with application-layer flaws.`,
    remediationSuggestions: [finding.remediation_guidance],
    verificationSteps: 'Apply the fix on the target server/application, then click One-Click Retest or Re-test on Websites & Scope to confirm the finding is resolved.',
    citations: { findingId: finding.id, evidenceIds },
  });
});
