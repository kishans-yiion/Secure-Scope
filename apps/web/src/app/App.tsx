import React, { useEffect, useRef, useState } from 'react';
import {
  Shield,
  Globe,
  FileCheck2,
  AlertTriangle,
  FileText,
  Activity,
  Sparkles,
  CheckCircle2,
  XCircle,
  Download,
  Lock,
  Bell,
  UserCircle,
  RefreshCw,
  Archive,
  BarChart3,
} from 'lucide-react';
import { api, setApiContext } from '../api';
import { RiskGauge, SeverityDonut } from '../shared/components/charts/SecurityCharts';
import { SEVERITY_LEGEND, TOOL_USAGE_INFO } from '../shared/constants/severity';
import { WebsiteCrawling, TechnologyTable } from '../features/websites';
import type { Tab, AuthSession } from '../shared/types';

export function App() {
  const [session, setSession] = useState<AuthSession | null>(null);
  const [loadingAuth, setLoadingAuth] = useState(true);
  const [tab, setTab] = useState<Tab>('websites');
  const [error, setError] = useState('');
  const [info, setInfo] = useState('');

  // Workspace data
  const [dashboard, setDashboard] = useState<any>(null);
  const [websites, setWebsites] = useState<any[]>([]);
  const [authorizations, setAuthorizations] = useState<any[]>([]);
  const [audits, setAudits] = useState<any[]>([]);
  const [scanJobs, setScanJobs] = useState<any[]>([]);
  const [scanners, setScanners] = useState<any[]>([]);
  const [findings, setFindings] = useState<any[]>([]);
  const [reports, setReports] = useState<any[]>([]);
  const [logs, setLogs] = useState<any[]>([]);
  const [notifications, setNotifications] = useState<any[]>([]);
  const [analytics, setAnalytics] = useState<any>(null);

  // Selections / filters
  const [sevFilter, setSevFilter] = useState<string>('all');
  const [findingQuery, setFindingQuery] = useState('');
  const [selectedFinding, setSelectedFinding] = useState<any>(null);
  const [aiExplanation, setAiExplanation] = useState<any>(null);
  const [selectedReport, setSelectedReport] = useState<any>(null);
  const [retestDiff, setRetestDiff] = useState<any>(null);
  const [verifyHashInput, setVerifyHashInput] = useState('');
  const [verifyResult, setVerifyResult] = useState<any>(null);
  const [rawLayer1, setRawLayer1] = useState<any>(null);
  const [selectedNotif, setSelectedNotif] = useState<any>(null);
  const [statusFilter, setStatusFilter] = useState<string>('all');
  const [reportAiExplain, setReportAiExplain] = useState<string>('');
  const [retestStatuses, setRetestStatuses] = useState<Record<string, { status: 'in_progress' | 'done' | 'error'; text: string }>>({});
  const [toasts, setToasts] = useState<Array<{ id: string; kind: 'info' | 'error'; text: string; exiting?: boolean; requiresApproval?: boolean; skipArchive?: boolean }>>([]);
  const [infoExiting, setInfoExiting] = useState(false);
  const [errorExiting, setErrorExiting] = useState(false);
  const toastTimersRef = useRef<Record<string, { exit?: ReturnType<typeof setTimeout>; remove?: ReturnType<typeof setTimeout> }>>({});
  const [confirmResetOpen, setConfirmResetOpen] = useState(false);
  const [confirmResetExiting, setConfirmResetExiting] = useState(false);
  const [toolFilter, setToolFilter] = useState<'all' | 'worked' | 'skipped' | 'denied' | 'failed'>('all');
  const topVulnScrollRef = useRef<HTMLDivElement>(null);
  const topVulnTableRef = useRef<HTMLDivElement>(null);

  function archiveToNotifications(kind: 'info' | 'error', text: string) {
    const clean = text.trim();
    if (!clean) return;
    if (/^(All notifications cleared\.|No notification data to clear\.|Cleared last notification:|All dashboard & scan data has been reset\.)/i.test(clean)) {
      return;
    }
    setNotifications((prev) => {
      const sessionMatch = clean.match(/Session\s+(SS-[A-Z0-9-]+)/i);
      const alreadyExists = prev.some((n) => {
        const msg = String(n.message || '');
        if (msg === clean) return true;
        if (sessionMatch && msg.includes(sessionMatch[1])) return true;
        return false;
      });
      if (alreadyExists) return prev;
      return [
        {
          id: `local-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
          title: kind === 'error' ? 'Security Alert' : 'System Notification',
          message: clean,
          is_read: 0,
          created_at: new Date().toISOString(),
        },
        ...prev,
      ];
    });
  }

  function dismissToast(tid: string, kind?: 'info' | 'error', text?: string, skipArchive = false) {
    const timers = toastTimersRef.current[tid];
    if (timers?.exit) clearTimeout(timers.exit);
    if (timers?.remove) clearTimeout(timers.remove);
    delete toastTimersRef.current[tid];
    setToasts((prev) => prev.map((t) => (t.id === tid ? { ...t, exiting: true } : t)));
    setTimeout(() => {
      setToasts((prev) => prev.filter((x) => x.id !== tid));
      if (!skipArchive && kind && text) archiveToNotifications(kind, text);
    }, 350);
  }

  function closeResetModal(onAfterClose?: () => void) {
    setConfirmResetExiting(true);
    setTimeout(() => {
      setConfirmResetOpen(false);
      setConfirmResetExiting(false);
      if (onAfterClose) onAfterClose();
    }, 280);
  }

  function pushToast(kind: 'info' | 'error', text: string, id?: string, requiresApproval = false, skipArchive = false) {
    const tid = id || `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
    const existingTimers = toastTimersRef.current[tid];
    if (existingTimers?.exit) clearTimeout(existingTimers.exit);
    if (existingTimers?.remove) clearTimeout(existingTimers.remove);

    setToasts((prev) => {
      const filtered = id ? prev.filter((t) => t.id !== id) : prev;
      return [...filtered.slice(-5), { id: tid, kind, text, exiting: false, requiresApproval, skipArchive }];
    });

    if (requiresApproval) return;

    const exitTimer = setTimeout(() => {
      setToasts((prev) => prev.map((t) => (t.id === tid ? { ...t, exiting: true } : t)));
    }, 9650);
    const removeTimer = setTimeout(() => {
      delete toastTimersRef.current[tid];
      setToasts((prev) => prev.filter((x) => x.id !== tid));
      if (!skipArchive) archiveToNotifications(kind, text);
    }, 10000);
    toastTimersRef.current[tid] = { exit: exitTimer, remove: removeTimer };
  }

  useEffect(() => {
    if (!info) {
      setInfoExiting(false);
      return;
    }
    setInfoExiting(false);
    const exitTimer = setTimeout(() => setInfoExiting(true), 9650);
    const clearTimer = setTimeout(() => {
      archiveToNotifications('info', info);
      setInfo('');
      setInfoExiting(false);
    }, 10000);
    return () => {
      clearTimeout(exitTimer);
      clearTimeout(clearTimer);
    };
  }, [info]);

  useEffect(() => {
    if (!error) {
      setErrorExiting(false);
      return;
    }
    setErrorExiting(false);
    const exitTimer = setTimeout(() => setErrorExiting(true), 9650);
    const clearTimer = setTimeout(() => {
      archiveToNotifications('error', error);
      setError('');
      setErrorExiting(false);
    }, 10000);
    return () => {
      clearTimeout(exitTimer);
      clearTimeout(clearTimer);
    };
  }, [error]);

  // Forms
  const [quickUrl, setQuickUrl] = useState('https://');
  const [quickProfile, setQuickProfile] = useState<'basic' | 'standard' | 'advanced'>('standard');
  const [quickAuthorized, setQuickAuthorized] = useState(true);
  const [includeWapitiFull, setIncludeWapitiFull] = useState(false);
  const [enableNmap, setEnableNmap] = useState(false);
  const [activeScanApproved, setActiveScanApproved] = useState(false);
  const [scanningNow, setScanningNow] = useState(false);
  const [liveStage, setLiveStage] = useState<string>('');
  const [activeSessionId, setActiveSessionId] = useState<string>('');
  const [activeSessionAuditId, setActiveSessionAuditId] = useState<string>('');
  const [activeSessionTarget, setActiveSessionTarget] = useState<string>('');

  const [auditSiteId, setAuditSiteId] = useState('');
  const [auditAuthId, setAuditAuthId] = useState('');
  const [auditTitle, setAuditTitle] = useState('');
  const [auditProfile, setAuditProfile] = useState<'basic' | 'standard' | 'advanced'>('standard');

  const [scanAuditId, setScanAuditId] = useState('');
  const [scanTargetUrl, setScanTargetUrl] = useState('');
  const [scanProfile, setScanProfile] = useState<'basic' | 'standard' | 'advanced'>('standard');

  const [reviewAuditId, setReviewAuditId] = useState('');
  const [reviewRating, setReviewRating] = useState('Moderate Risk');
  const [reviewNotes, setReviewNotes] = useState('');

  const [findingStatus, setFindingStatus] = useState('open');
  const [findingRetestResult, setFindingRetestResult] = useState('Not Retested');
  const [findingDev, setFindingDev] = useState('Security Reviewer');
  const [findingReviewerNotes, setFindingReviewerNotes] = useState('');
  const [remediationNotes, setRemediationNotes] = useState('');
  const [retestRequested, setRetestRequested] = useState(true);

  const [profileName, setProfileName] = useState('');
  const [profileTitle, setProfileTitle] = useState('');
  const [currPwd, setCurrPwd] = useState('');
  const [nextPwd, setNextPwd] = useState('');

  const refreshInFlight = useRef(false);

  async function refreshAll(currentSession?: AuthSession) {
    const s = currentSession || session;
    if (!s?.activeCompanyId) return;
    if (refreshInFlight.current && !currentSession) return;
    refreshInFlight.current = true;
    setApiContext(s.csrfToken, s.activeCompanyId);
    try {
      const [d, w, auths, au, jobs, f] = await Promise.all([
        api<any>('/dashboard'),
        api<{ websites: any[] }>('/websites'),
        api<{ authorizations: any[] }>('/authorizations'),
        api<{ audits: any[] }>('/audits'),
        api<{ scanJobs: any[] }>('/scan-jobs'),
        api<{ findings: any[] }>('/findings'),
      ]);
      const [r, notif, sc, an] = await Promise.all([
        api<{ reports: any[] }>('/reports'),
        api<{ notifications: any[] }>('/notifications').catch(() => ({ notifications: [] })),
        api<{ tools: any[] }>('/scanners/status').catch(() => ({ tools: [] })),
        api<any>('/analytics').catch(() => null),
      ]);
      setDashboard(d);
      setWebsites(w.websites);
      setAuthorizations(auths.authorizations);
      setAudits(au.audits);
      setScanJobs(jobs.scanJobs);
      setFindings(f.findings);
      setReports(r.reports);
      setNotifications(notif.notifications);
      setScanners(sc.tools);
      setAnalytics(an);

      if (au.audits.length && !scanAuditId) {
        setScanAuditId(au.audits[0].id);
        setScanTargetUrl(au.audits[0].base_url);
        setReviewAuditId(au.audits[0].id);
        setReviewNotes(au.audits[0].overall_review_notes || '');
      }

      try {
        const l = await api<{ logs: any[] }>('/activity-logs');
        setLogs(l.logs);
      } catch {
        setLogs([]);
      }
    } catch (err: any) {
      setError(err.message);
    } finally {
      refreshInFlight.current = false;
    }
  }

  useEffect(() => {
    api<AuthSession>('/auth/me')
      .then((s) => {
        setSession(s);
        setProfileName(s.profile?.full_name || s.user.fullName);
        setProfileTitle(s.profile?.job_title || 'Security Engineer');
        if (s.activeCompanyId) setApiContext(s.csrfToken, s.activeCompanyId);
        return refreshAll(s);
      })
      .catch((err: any) => setError(err.message))
      .finally(() => setLoadingAuth(false));
  }, []);

  function downloadJson(filename: string, data: unknown) {
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  }

  function downloadVulnerabilityListReport(filename: string, report: any, sha256: string) {
    const esc = (s: unknown) => String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
    const rows = (report.findings || [])
      .map(
        (f: any, i: number) =>
          `<tr><td>${i + 1}</td><td>${esc(f.finding_code || 'FIND')}</td><td><b>${esc(f.severity?.toUpperCase())}</b></td><td>${esc(f.title)}</td><td>${esc(f.affected_url)}</td><td>${esc(f.status)}</td></tr>`
      )
      .join('');
    const html = `<!doctype html><html><head><meta charset="utf-8"/><title>Vulnerability List Report — ${esc(report.website?.baseUrl)}</title>
<style>body{font-family:system-ui,sans-serif;max-width:860px;margin:28px auto;padding:0 16px;color:#0f172a;line-height:1.45}
table{width:100%;border-collapse:collapse;margin-top:12px}th,td{border:1px solid #cbd5e1;padding:8px;text-align:left;font-size:13px}th{background:#f1f5f9}</style></head>
<body><h1>Vulnerability List Report</h1>
<p><b>Target:</b> ${esc(report.website?.baseUrl)} | <b>Report ID:</b> ${esc(report.reportId)} | <b>Date:</b> ${esc(report.issueDate)} | <b>SHA-256:</b> <code>${esc(sha256)}</code></p>
<table><thead><tr><th>#</th><th>ID</th><th>Severity</th><th>Vulnerability</th><th>Affected URL</th><th>Status</th></tr></thead><tbody>${rows || '<tr><td colspan="6">No vulnerabilities found.</td></tr>'}</tbody></table>
</body></html>`;
    const blob = new Blob([html], { type: 'text/html' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  }

  function downloadCertificateHtml(filename: string, report: any, sha256: string) {
    const esc = (s: unknown) => String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
    const findingsList = report.findings || [];
    const counts = {
      critical: findingsList.filter((f: any) => f.severity === 'critical').length,
      high: findingsList.filter((f: any) => f.severity === 'high').length,
      medium: findingsList.filter((f: any) => f.severity === 'medium').length,
      low: findingsList.filter((f: any) => f.severity === 'low').length,
      info: findingsList.filter((f: any) => f.severity === 'info').length,
    };
    const overallStatus = counts.critical > 0 || counts.high > 0 ? 'Needs Immediate Improvement' : counts.medium > 0 ? 'Needs Improvement' : 'Pass (No High/Critical Observed)';
    const topActions = findingsList
      .slice(0, 5)
      .map((f: any, i: number) => `<li><b>#${i + 1} [${esc(f.severity?.toUpperCase())}]</b> ${esc(f.title)} — ${esc(f.remediation_guidance)}</li>`)
      .join('');
    const html = `<!doctype html><html><head><meta charset="utf-8"/><title>Assessment Certificate — ${esc(report.website?.baseUrl)}</title>
<style>body{font-family:system-ui,sans-serif;max-width:780px;margin:24px auto;padding:24px;border:2px solid #0f172a;border-radius:12px;color:#0f172a;line-height:1.45}
.hdr{display:flex;justify-content:space-between;align-items:center;border-bottom:2px solid #10b981;padding-bottom:12px;margin-bottom:16px}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:10px;font-size:13px;margin-bottom:14px}
.box{background:#f8fafc;border:1px solid #cbd5e1;padding:12px;border-radius:8px;margin:12px 0;font-size:13px}</style></head>
<body>
<div class="hdr"><div><h1 style="margin:0;font-size:20px">Security Assessment Certificate</h1><div style="color:#475569;font-size:13px">Secure Scope — Phase 1</div></div>
<div style="text-align:right;font-size:12px"><b>Test ID:</b> ${esc(report.reportId)}<br/><b>Scan Date:</b> ${esc(report.issueDate)}</div></div>
<div class="grid">
  <div><b>Target URL:</b> ${esc(report.website?.baseUrl)}</div>
  <div><b>Overall Status:</b> ${esc(overallStatus)}</div>
  <div><b>Authorized Scope:</b> ${esc(report.authorization?.reference)} (${esc(report.website?.baseUrl)})</div>
  <div><b>Coverage:</b> ${esc(report.coveragePercent)}% of applicable checks completed</div>
</div>
<div class="box"><b>Findings Summary:</b> Critical: ${counts.critical} | High: ${counts.high} | Medium: ${counts.medium} | Low: ${counts.low} | Info: ${counts.info}</div>
<div class="box"><b>Required Actions (Top Priorities):</b><ul style="margin:6px 0 0 18px;padding:0">${topActions || '<li>No open issues recorded.</li>'}</ul></div>
<div class="box"><b>SHA-256 Attestation Hash:</b> <code>${esc(sha256)}</code><br/><small>A generated PDF and attestation do not automatically constitute an independent certification or guarantee that a website is secure.</small></div>
</body></html>`;
    const blob = new Blob([html], { type: 'text/html' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  }

  function downloadConcisePdfHtml(filename: string, report: any, sha256: string) {
    const esc = (s: unknown) => String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
    const sorted = [...(report.findings || [])].sort((a: any, b: any) => (a.posture_rank ?? 99) - (b.posture_rank ?? 99));
    const rows = sorted
      .slice(0, 15)
      .map(
        (f: any, i: number) =>
          `<tr><td>#${esc(f.posture_rank ?? i + 1)}</td><td><b>${esc(f.severity?.toUpperCase())}</b></td><td>${esc(f.title)}</td><td>${esc(f.remediation_guidance)}</td></tr>`
      )
      .join('');
    const html = `<!doctype html><html><head><meta charset="utf-8"/><title>${esc(report.title)} — Concise</title>
<style>body{font-family:system-ui,sans-serif;max-width:820px;margin:28px auto;padding:0 16px;color:#0f172a;line-height:1.45}
.hdr{background:#0f172a;color:#fff;padding:20px;border-radius:10px;margin-bottom:16px}
.box{background:#f8fafc;border:1px solid #cbd5e1;padding:12px;border-radius:8px;margin:12px 0;font-size:13px}
table{width:100%;border-collapse:collapse;margin-top:10px}th,td{border:1px solid #cbd5e1;padding:7px;text-align:left;font-size:12px}th{background:#f1f5f9}</style></head>
<body>
<div class="hdr"><h1 style="margin:0;font-size:20px">${esc(report.title)} (Concise Executive Brief)</h1>
<p style="margin:6px 0 0;color:#94a3b8;font-size:13px">Report ID: ${esc(report.reportId)} | Date: ${esc(report.issueDate)} | Coverage: ${esc(report.coveragePercent)}%</p></div>
<div class="box"><b>Scope & Attestation:</b> ${esc(report.website?.baseUrl)} — ${esc(report.attestation)}<br/><b>SHA-256:</b> <code>${esc(sha256)}</code></div>
<h3>Prioritized Remediation Plan (Ranked separately from CVSS per C-06)</h3>
<table><thead><tr><th>Rank</th><th>Severity</th><th>Issue</th><th>Short Fix</th></tr></thead><tbody>${rows}</tbody></table>
<p style="font-size:12px;color:#475569;margin-top:14px"><b>Limitations:</b> ${(report.limitations || []).map(esc).join(' ')}</p>
</body></html>`;
    const blob = new Blob([html], { type: 'text/html' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  }

  function downloadHtmlReport(filename: string, report: any, sha256: string) {
    const esc = (s: unknown) => String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
    const rows = (report.findings || [])
      .map(
        (f: any) =>
          `<tr><td><b>${esc(f.severity?.toUpperCase())}</b></td><td>${esc(f.cvss_score ?? '—')}</td><td>${esc(f.title)}</td><td>${esc(f.status)}</td><td>${esc(f.remediation_guidance)}</td></tr>`
      )
      .join('');
    const html = `<!doctype html><html><head><meta charset="utf-8"/><title>${esc(report.title)}</title>
<style>body{font-family:system-ui,sans-serif;max-width:960px;margin:32px auto;padding:0 16px;color:#0f172a;line-height:1.5}
.cert{background:#0f172a;color:#fff;padding:24px;border-radius:10px;margin-bottom:20px}
.box{background:#f8fafc;border:1px solid #cbd5e1;padding:14px;border-radius:8px;margin:16px 0}
table{width:100%;border-collapse:collapse;margin-top:12px}th,td{border:1px solid #cbd5e1;padding:8px;text-align:left;font-size:13px}th{background:#f1f5f9}</style></head>
<body>
<div class="cert"><h1 style="margin:0">${esc(report.title)}</h1><p style="margin:6px 0 0;color:#94a3b8">${esc(report.subtitle)}</p>
<p style="margin:10px 0 0;font-size:13px"><b>Report ID:</b> ${esc(report.reportId)} | <b>Issue Date:</b> ${esc(report.issueDate)} | <b>Risk Score:</b> ${esc(report.riskScore)}/100 (${esc(report.riskCategory)}) | <b>Coverage:</b> ${esc(report.coveragePercent)}%</p></div>
<div class="box"><b>Attestation & Integrity:</b> ${esc(report.attestation)}<br/><small><b>SHA-256 Hash:</b> <code>${esc(sha256)}</code></small></div>
<p><b>Company:</b> ${esc(report.companyName)} | <b>Website:</b> ${esc(report.website?.baseUrl)} | <b>Auditor:</b> ${esc(report.auditorIdentity)} | <b>Auth Ref:</b> ${esc(report.authorization?.reference)}</p>
<h2>Overall Site Review & Methodology</h2><p><b>Rating:</b> ${esc(report.overallReview?.rating)}</p><p>${esc(report.overallReview?.notes)}</p><p><small><b>Methodology:</b> ${esc(report.riskMethodology)}</small></p>
${report.aiExecutiveSummary ? `<div class="box"><b>AI-Assisted Executive Summary:</b><br/>${esc(report.aiExecutiveSummary)}</div>` : ''}
<h2>Findings (${(report.findings || []).length})</h2>
<table><thead><tr><th>Severity</th><th>CVSS</th><th>Title</th><th>Status</th><th>Remediation</th></tr></thead><tbody>${rows}</tbody></table>
<h2>Limitations</h2><ul>${(report.limitations || []).map((l: string) => `<li>${esc(l)}</li>`).join('')}</ul>
</body></html>`;
    const blob = new Blob([html], { type: 'text/html' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  }

  async function handleClearLast(scope: 'dashboard' | 'website' | 'audit' | 'finding' | 'report' | 'notification' | 'activity_log') {
    setError('');
    try {
      const res = await api<{ deleted: number; label?: string }>('/clear-last', {
        method: 'POST',
        body: JSON.stringify({ scope }),
      });
      if (scope === 'finding') setSelectedFinding(null);
      if (scope === 'report') setSelectedReport(null);
      if (scope === 'website' || scope === 'audit') {
        setActiveSessionId('');
        setActiveSessionAuditId('');
      }
      const msg = res.deleted ? `Cleared last ${scope}: ${res.label || 'done'}.` : `No ${scope} data to clear.`;
      if (scope === 'notification') {
        pushToast('info', msg, 'notif-clear', false, true);
      } else {
        setInfo(msg);
      }
      await refreshAll();
    } catch (err: any) {
      setError(err.message);
    } finally {
      refreshInFlight.current = false;
    }
  }

  if (loadingAuth || !session) {
    return (
      <div className="auth-screen">
        <div className="loader-shell">
          <div className="brand-logo" aria-hidden="true">
            <svg viewBox="0 0 64 64" width="56" height="56">
              <defs>
                <linearGradient id="loadShieldGrad" x1="0%" y1="0%" x2="100%" y2="100%">
                  <stop offset="0%" stopColor="#38bdf8" />
                  <stop offset="100%" stopColor="#2563eb" />
                </linearGradient>
              </defs>
              <circle className="brand-orbit" style={{ transformOrigin: '32px 32px' }} cx="32" cy="32" r="28" fill="none" stroke="#38bdf8" strokeOpacity="0.65" strokeWidth="2" strokeDasharray="14 8" />
              <path d="M32 10 L50 17 V31 C50 43 42 51 32 55 C22 51 14 43 14 31 V17 Z" fill="rgba(7, 20, 43, 0.9)" stroke="url(#loadShieldGrad)" strokeWidth="2.5" />
              <rect x="24" y="30" width="16" height="12" rx="3" fill="url(#loadShieldGrad)" />
              <path d="M27 30 V26 A5 5 0 0 1 37 26 V30" fill="none" stroke="#bae6fd" strokeWidth="2.5" strokeLinecap="round" />
              <circle cx="32" cy="36" r="1.8" fill="#030816" />
            </svg>
          </div>
          <strong style={{ fontSize: '1.05rem', color: '#f8fafc' }}>Loading Secure Scope Workspace...</strong>
          <div className="scan-shimmer" style={{ width: 220 }} />
        </div>
      </div>
    );
  }

  const filteredFindings = findings.filter((f) => {
    if (sevFilter !== 'all' && f.severity !== sevFilter) return false;
    if (statusFilter !== 'all' && f.status !== statusFilter) return false;
    if (findingQuery && !`${f.finding_code ?? ''} ${f.title} ${f.affected_url} ${f.cwe_id ?? ''}`.toLowerCase().includes(findingQuery.toLowerCase())) return false;
    return true;
  });

  return (
    <div className="layout">
      {(error || info || toasts.length > 0) && (
        <div className="floating-toast-stack" role="status" aria-live="polite">
          {error && (
            <div
              key={`error-${error}`}
              className={`floating-toast${errorExiting ? ' exiting' : ''}`}
              style={{
                background: 'rgba(30, 18, 24, 0.94)',
                border: '1px solid rgba(239, 68, 68, 0.45)',
                borderLeft: '4px solid #ef4444',
                color: '#fecaca',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                <AlertTriangle size={17} color="#ef4444" style={{ flexShrink: 0 }} />
                <span style={{ fontSize: '0.9rem' }}>{error}</span>
              </div>
              <button
                type="button"
                className="btn"
                style={{ padding: '2px 8px', fontSize: '0.78rem' }}
                onClick={() => {
                  archiveToNotifications('error', error);
                  setError('');
                }}
              >
                ×
              </button>
              <div key={`err-prog-${error}`} className="floating-toast-progress" style={{ background: '#ef4444' }} />
            </div>
          )}
          {info && (
            <div
              key={`info-${info}`}
              className={`floating-toast${infoExiting ? ' exiting' : ''}`}
              style={{
                background: 'rgba(15, 28, 46, 0.94)',
                border: '1px solid rgba(16, 185, 129, 0.45)',
                borderLeft: '4px solid #10b981',
                color: '#d1fae5',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                <CheckCircle2 size={17} color="#10b981" style={{ flexShrink: 0 }} />
                <span style={{ fontSize: '0.9rem' }}>{info}</span>
              </div>
              <button
                type="button"
                className="btn"
                style={{ padding: '2px 8px', fontSize: '0.78rem' }}
                onClick={() => {
                  archiveToNotifications('info', info);
                  setInfo('');
                }}
              >
                ×
              </button>
              <div key={`info-prog-${info}`} className="floating-toast-progress" style={{ background: '#10b981' }} />
            </div>
          )}
          {toasts.map((t) => (
            <div
              key={t.id}
              className={`floating-toast${t.exiting ? ' exiting' : ''}`}
              style={{
                background: t.kind === 'error' ? 'rgba(30, 18, 24, 0.94)' : 'rgba(15, 28, 46, 0.94)',
                border: t.kind === 'error' ? '1px solid rgba(239, 68, 68, 0.45)' : '1px solid rgba(56, 189, 248, 0.45)',
                borderLeft: t.kind === 'error' ? '4px solid #ef4444' : '4px solid #38bdf8',
                color: t.kind === 'error' ? '#fecaca' : '#e0f2fe',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                {t.kind === 'error'
                  ? <AlertTriangle size={17} color="#ef4444" style={{ flexShrink: 0 }} />
                  : <RefreshCw size={16} color="#38bdf8" style={{ flexShrink: 0 }} />}
                <span style={{ fontSize: '0.9rem' }}>{t.text}</span>
              </div>
              <button
                type="button"
                className="btn"
                style={{ padding: '2px 8px', fontSize: '0.78rem' }}
                onClick={() => dismissToast(t.id, t.kind, t.text, Boolean(t.skipArchive))}
              >
                ×
              </button>
              {!t.requiresApproval && (
                <div
                  key={`toast-prog-${t.id}-${t.text}`}
                  className="floating-toast-progress"
                  style={{ background: t.kind === 'error' ? '#ef4444' : '#38bdf8' }}
                />
              )}
            </div>
          ))}
        </div>
      )}
      {confirmResetOpen && (
        <div className={`modal-backdrop${confirmResetExiting ? ' exiting' : ''}`} role="dialog" aria-modal="true">
          <div className="card modal-dialog">
            <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 8 }}>
              <AlertTriangle size={20} color="#ef4444" />
              <h3 style={{ margin: 0 }}>Reset All Workspace Data?</h3>
            </div>
            <p className="muted" style={{ marginTop: 0 }}>
              This will permanently delete all registered websites, audits, scan jobs, findings, notifications, and generated reports.
            </p>
            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 10, marginTop: 16 }}>
              <button type="button" className="btn" onClick={() => closeResetModal()}>
                Cancel
              </button>
              <button
                type="button"
                className="btn btn-danger"
                onClick={() => {
                  closeResetModal(() => {
                    void api('/dashboard/reset', { method: 'POST' }).then(() => {
                      setSelectedFinding(null);
                      setSelectedReport(null);
                      setActiveSessionId('');
                      setActiveSessionAuditId('');
                      setRetestStatuses({});
                      setInfo('All dashboard & scan data has been reset.');
                      return refreshAll();
                    });
                  });
                }}
              >
                Yes, Reset All Data
              </button>
            </div>
          </div>
        </div>
      )}
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-logo" aria-hidden="true">
            <svg viewBox="0 0 48 48" width="32" height="32">
              <defs>
                <linearGradient id="brandShieldGrad" x1="0%" y1="0%" x2="100%" y2="100%">
                  <stop offset="0%" stopColor="#38bdf8" />
                  <stop offset="100%" stopColor="#2563eb" />
                </linearGradient>
              </defs>
              <circle className="brand-orbit" cx="24" cy="24" r="21" fill="none" stroke="#38bdf8" strokeOpacity="0.55" strokeWidth="1.5" strokeDasharray="10 6" />
              <path d="M24 7 L38 12.5 V23 C38 32 32 38.5 24 41.5 C16 38.5 10 32 10 23 V12.5 Z" fill="rgba(7, 20, 43, 0.9)" stroke="url(#brandShieldGrad)" strokeWidth="2" />
              <rect x="18" y="22.5" width="12" height="9.5" rx="2.5" fill="url(#brandShieldGrad)" />
              <path d="M20.5 22.5 V19.5 A3.5 3.5 0 0 1 27.5 19.5 V22.5" fill="none" stroke="#bae6fd" strokeWidth="2" strokeLinecap="round" />
              <circle cx="24" cy="27" r="1.4" fill="#030816" />
            </svg>
          </div>
          <span>Secure Scope</span>
          <span className="badge">Phase 1</span>
        </div>

        <button className={`nav-btn ${tab === 'websites' ? 'active' : ''}`} onClick={() => setTab('websites')}>
          <Globe size={17} /> Websites & Scope
        </button>
        <button className={`nav-btn ${tab === 'overview' ? 'active' : ''}`} onClick={() => setTab('overview')}>
          <Activity size={17} /> Security Dashboard
        </button>
        <button className={`nav-btn ${tab === 'analytics' ? 'active' : ''}`} onClick={() => setTab('analytics')}>
          <BarChart3 size={17} /> Analytics & Remediation
        </button>
        <button className={`nav-btn ${tab === 'findings' ? 'active' : ''}`} onClick={() => setTab('findings')}>
          <AlertTriangle size={17} /> Findings & AI Analysis
        </button>
        <button className={`nav-btn ${tab === 'reports' ? 'active' : ''}`} onClick={() => setTab('reports')}>
          <FileText size={17} /> Reports & Attestation
        </button>
        <button className={`nav-btn ${tab === 'governance' ? 'active' : ''}`} onClick={() => setTab('governance')}>
          <Bell size={17} /> Notifications
        </button>
        <button className={`nav-btn ${tab === 'logs' ? 'active' : ''}`} onClick={() => setTab('logs')}>
          <FileCheck2 size={17} /> Activity Logs
        </button>
        <button className={`nav-btn ${tab === 'profile' ? 'active' : ''}`} onClick={() => setTab('profile')}>
          <UserCircle size={17} /> User Profile
        </button>
      </aside>

      <div className="main-area">
        <header className="topbar" style={{ justifyContent: scanningNow ? 'space-between' : 'flex-end' }}>
          {scanningNow && (
            <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <RefreshCw size={14} color="#38bdf8" />
              <span className="muted" style={{ fontSize: '0.85rem' }}>{liveStage || 'Scan in progress...'}</span>
            </div>
          )}

          <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
            <button className="btn" onClick={() => setTab('governance')} title="Notifications">
              <Bell size={14} /> {notifications.filter((n) => !n.is_read).length} unread
            </button>
          </div>
        </header>

        <main className="content">
          {scanningNow && <div className="scan-shimmer" style={{ marginBottom: 12 }} />}
          <div key={tab} className="page-transition">

          {tab === 'overview' && dashboard && (
            <>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 16, flexWrap: 'wrap', gap: 12 }}>
                <div>
                  <h2 style={{ margin: 0 }}>Security Dashboard</h2>
                  <div className="muted" style={{ fontSize: '0.86rem', marginTop: 2 }}>
                    Live posture summary, target telemetry, prioritized findings, and tool execution status.
                  </div>
                </div>
                <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                  <button className="btn btn-primary" type="button" onClick={() => setTab('websites')}>
                    <Globe size={14} /> New Scan
                  </button>
                  <button className="btn" type="button" onClick={() => void refreshAll()}>
                    <RefreshCw size={14} /> Refresh
                  </button>
                  <button className="btn btn-danger" type="button" onClick={() => void handleClearLast('dashboard')}>
                    Clear Last Data
                  </button>
                  <button
                    className="btn btn-danger"
                    type="button"
                    onClick={() => setConfirmResetOpen(true)}
                  >
                    Reset All Data
                  </button>
                </div>
              </div>

              <div className="grid-4">
                <div className="card" style={{ borderTop: '3px solid #38bdf8' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <span className="muted">Registered Websites</span>
                    <Globe size={16} color="#38bdf8" />
                  </div>
                  <div className="stat-value">{dashboard.counts.websites}</div>
                  <div className="muted" style={{ fontSize: '0.8rem', marginTop: 4 }}>
                    Approved scopes: <strong>{dashboard.counts.approvedAuthorizations}</strong>
                  </div>
                </div>
                <div className="card" style={{ borderTop: '3px solid #10b981' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <span className="muted">Total / Completed Audits</span>
                    <Shield size={16} color="#10b981" />
                  </div>
                  <div className="stat-value">{dashboard.counts.audits} <span className="muted" style={{ fontSize: '1rem' }}>/ {dashboard.counts.completedAudits} done</span></div>
                  <div className="muted" style={{ fontSize: '0.8rem', marginTop: 4 }}>
                    Failed / Blocked: <strong>{dashboard.counts.failedAudits}</strong>
                  </div>
                </div>
                <div className="card" style={{ borderTop: '3px solid #f97316' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <span className="muted">Total / Critical Findings</span>
                    <AlertTriangle size={16} color="#f97316" />
                  </div>
                  <div className="stat-value">{dashboard.counts.totalFindings} <span style={{ color: '#ef4444', fontSize: '1rem' }}>({dashboard.counts.criticalFindings} crit)</span></div>
                  <div className="muted" style={{ fontSize: '0.8rem', marginTop: 4 }}>
                    Across active workspace assessments
                  </div>
                </div>
                <div className="card" style={{ borderTop: '3px solid #a78bfa' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <span className="muted">Latest Assessment Coverage</span>
                    <Activity size={16} color="#a78bfa" />
                  </div>
                  <div className="stat-value">{dashboard.latestAudit?.coverage_percent ?? 0}%</div>
                  <div className="muted" style={{ fontSize: '0.8rem', marginTop: 4 }}>
                    {dashboard.latestAudit ? dashboard.latestAudit.status : 'No scans yet'}
                  </div>
                </div>
              </div>

              <div className="grid-2" style={{ alignItems: 'stretch' }}>
                {(() => {
                  const sevRows: Array<{ severity: string; count: number }> = dashboard.findingsBySeverity || [];
                  const cntOf = (k: string) => sevRows.find((r) => r.severity === k)?.count ?? 0;
                  const critCnt = cntOf('critical');
                  const highCnt = cntOf('high');
                  const medCnt = cntOf('medium');
                  const lowCnt = cntOf('low');
                  const infoCnt = cntOf('info');
                  const totalSev = Math.max(1, critCnt + highCnt + medCnt + lowCnt + infoCnt);
                  const rawWeighted = critCnt * 30 + highCnt * 18 + medCnt * 9 + lowCnt * 4 + infoCnt * 1;
                  const score = sevRows.length > 0 ? Math.min(100, rawWeighted) : (dashboard.latestAudit?.risk_score ?? 0);
                  const category =
                    score >= 70 || critCnt > 0
                      ? 'Critical'
                      : score >= 35 || highCnt > 0
                        ? 'High'
                        : score >= 15
                          ? 'Medium'
                          : 'Low';
                  const riskWhy =
                    critCnt > 0
                      ? `Critical exposure (${critCnt} critical): Direct exploitation or severe data compromise risk — remediate immediately.`
                      : highCnt > 0
                        ? `High exposure (${highCnt} high): Significant weakness attackers can leverage — prioritize fixes now.`
                        : score >= 70
                          ? `Critical cumulative score (${medCnt} medium, ${lowCnt} low): Multiple defense-in-depth gaps can chain together.`
                          : score >= 35
                            ? `High cumulative exposure (${medCnt} medium, ${lowCnt} low): Multiple defense-in-depth gaps (e.g., missing HSTS/CSP, mixed content) weaken browser & transport security.`
                            : score >= 15
                              ? `Moderate exposure (${medCnt} medium, ${lowCnt} low): Harden headers, TLS, and cookies to reduce attack surface.`
                              : `Low baseline risk: No critical/high gaps detected; maintain periodic scans.`;
                  const accentColor =
                    category === 'Critical' ? '#f43f5e' : category === 'High' ? '#fb923c' : category === 'Medium' ? '#fbbf24' : '#34d399';
                  const sevMeta = [
                    { key: 'critical', label: 'Critical (×30 pts)', color: '#f43f5e' },
                    { key: 'high', label: 'High (×18 pts)', color: '#fb923c' },
                    { key: 'medium', label: 'Medium (×9 pts)', color: '#fbbf24' },
                    { key: 'low', label: 'Low (×4 pts)', color: '#38bdf8' },
                    { key: 'info', label: 'Informational (×1 pt)', color: '#94a3b8' },
                  ];

                  return (
                    <div className="card" style={{ display: 'flex', flexDirection: 'column', justifyContent: 'space-between', minWidth: 0, height: '100%' }}>
                      <div>
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 6 }}>
                          <h3 style={{ margin: 0 }}>Risk Level &amp; Severity Meters</h3>
                          <span className="pill" style={{ background: `${accentColor}1f`, color: accentColor, borderColor: `${accentColor}4d` }}>
                            {category} ({score}/100)
                          </span>
                        </div>
                        <RiskGauge score={score} category={category} />
                        <p className="muted" style={{ textAlign: 'center', marginBottom: 12, fontSize: '0.84rem', wordBreak: 'break-word' }}>
                          {dashboard.latestAudit ? dashboard.latestAudit.title : 'No audits yet'}
                        </p>
                      </div>
                      <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                        <div style={{ padding: '10px 12px', borderRadius: 8, background: 'rgba(11, 17, 32, 0.72)', border: '1px solid rgba(148, 163, 184, 0.16)', borderLeft: `3px solid ${accentColor}`, fontSize: '0.82rem' }}>
                          <strong style={{ color: '#f8fafc' }}>Why this can be risky:</strong>{' '}
                          <span className="muted" style={{ fontSize: '0.82rem' }}>{riskWhy}</span>
                          <div className="muted" style={{ fontSize: '0.77rem', marginTop: 4 }}>
                            Weighted Score: {critCnt}×30 + {highCnt}×18 + {medCnt}×9 + {lowCnt}×4 + {infoCnt}×1 = <strong style={{ color: '#f8fafc' }}>{rawWeighted}</strong>{rawWeighted > 100 ? ' (capped at 100)' : '/100'}
                          </div>
                        </div>
                        <div>
                          <div style={{ display: 'flex', justifyContent: 'space-between', gap: 8, fontSize: '0.78rem', marginBottom: 4, flexWrap: 'wrap' }}>
                            <span className="muted">Posture Scale (Low 0-14 • Med 15-34 • High 35-69 • Crit 70+)</span>
                            <strong style={{ color: accentColor }}>{score}/100</strong>
                          </div>
                          <div style={{ height: 8, background: 'linear-gradient(90deg, #34d399 0%, #fbbf24 35%, #fb923c 68%, #f43f5e 100%)', borderRadius: 999, position: 'relative' }}>
                            <div style={{ position: 'absolute', left: `calc(${Math.min(100, Math.max(0, score))}% - 5px)`, top: -2, width: 10, height: 12, borderRadius: 3, background: '#f8fafc', border: '2px solid #0b1120' }} />
                          </div>
                        </div>
                        {sevMeta.map((sm) => {
                          const cnt = cntOf(sm.key);
                          const pct = Math.round((cnt / totalSev) * 100);
                          return (
                            <div key={sm.key}>
                              <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.82rem', marginBottom: 3 }}>
                                <span>{sm.label}</span>
                                <strong>{cnt} ({sevRows.length ? pct : 0}%)</strong>
                              </div>
                              <div style={{ height: 7, background: '#1e293b', borderRadius: 999, overflow: 'hidden' }}>
                                <div style={{ width: `${sevRows.length ? pct : 0}%`, height: '100%', background: sm.color, borderRadius: 999 }} />
                              </div>
                            </div>
                          );
                        })}
                      </div>
                    </div>
                  );
                })()}

                <div className="card" style={{ display: 'flex', flexDirection: 'column', justifyContent: 'space-between', minWidth: 0, height: '100%' }}>
                  {(() => {
                    const covPct = dashboard.latestAudit?.coverage_percent ?? 0;
                    const latestCov = dashboard.recentJobs?.[0]?.coverage_json
                      ? (() => { try { return JSON.parse(dashboard.recentJobs[0].coverage_json); } catch { return {}; } })()
                      : {};
                    const latestToolsList: Array<{ status: string }> = dashboard.recentJobs?.[0]?.tools_json
                      ? (() => { try { return JSON.parse(dashboard.recentJobs[0].tools_json); } catch { return []; } })()
                      : [];
                    const tTotal = Math.max(1, latestToolsList.length);
                    const tWorked = latestToolsList.filter((t) => ['completed', 'completed_with_findings', 'completed_no_findings'].includes(t.status)).length;
                    const tSkipped = latestToolsList.filter((t) => ['skipped', 'not_installed'].includes(t.status)).length;
                    const tDenied = latestToolsList.filter((t) => ['approval_required', 'skipped_approval_required', 'blocked'].includes(t.status)).length;
                    const tFailed = latestToolsList.filter((t) => ['failed', 'timed_out', 'parse_failed'].includes(t.status)).length;
                    return (
                      <>
                        <div>
                          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 14 }}>
                            <h3 style={{ margin: 0 }}>Assessment Coverage &amp; Tool Execution</h3>
                            <span className="pill" style={{ background: 'rgba(56, 189, 248, 0.14)', color: '#38bdf8', borderColor: 'rgba(56, 189, 248, 0.35)' }}>
                              {covPct}% Coverage
                            </span>
                          </div>

                          <div style={{ padding: '12px 14px', borderRadius: 8, background: 'rgba(11, 17, 32, 0.72)', border: '1px solid rgba(148, 163, 184, 0.16)', borderLeft: '3px solid #38bdf8', marginBottom: 14 }}>
                            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'baseline', marginBottom: 6 }}>
                              <strong style={{ color: '#f8fafc', fontSize: '0.88rem' }}>Checks Completed</strong>
                              <span style={{ color: '#38bdf8', fontSize: '1.25rem', fontWeight: 700 }}>{covPct}%</span>
                            </div>
                            <div style={{ height: 9, background: '#1e293b', borderRadius: 999, overflow: 'hidden', marginBottom: 8 }}>
                              <div style={{ width: `${covPct}%`, height: '100%', background: 'linear-gradient(90deg, #38bdf8 0%, #34d399 100%)', borderRadius: 999 }} />
                            </div>
                            <div className="muted" style={{ fontSize: '0.79rem' }}>
                              Coverage ≠ Security Score — skipped or timed-out checks are marked <em>Not Assessed</em>, never secure.
                            </div>
                          </div>

                          <div style={{ padding: '12px 14px', borderRadius: 8, background: 'rgba(11, 17, 32, 0.72)', border: '1px solid rgba(148, 163, 184, 0.16)', marginBottom: 14 }}>
                            <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.84rem', marginBottom: 8 }}>
                              <strong style={{ color: '#f8fafc' }}>Tool Execution Mix</strong>
                              <span className="muted" style={{ fontSize: '0.8rem' }}>{latestToolsList.length} tools</span>
                            </div>
                            <div style={{ height: 8, background: '#1e293b', borderRadius: 999, overflow: 'hidden', display: 'flex', marginBottom: 10 }}>
                              <div style={{ width: `${(tWorked / tTotal) * 100}%`, background: '#34d399' }} />
                              <div style={{ width: `${(tSkipped / tTotal) * 100}%`, background: '#fbbf24' }} />
                              <div style={{ width: `${(tDenied / tTotal) * 100}%`, background: '#fb923c' }} />
                              <div style={{ width: `${(tFailed / tTotal) * 100}%`, background: '#f43f5e' }} />
                            </div>
                            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, minmax(0, 1fr))', gap: 8, textAlign: 'center', fontSize: '0.78rem' }}>
                              <div style={{ padding: '6px 4px', borderRadius: 6, background: 'rgba(52, 211, 153, 0.1)' }}>
                                <div style={{ color: '#34d399', fontWeight: 700, fontSize: '1rem' }}>{tWorked}</div>
                                <div className="muted" style={{ fontSize: '0.74rem' }}>Worked</div>
                              </div>
                              <div style={{ padding: '6px 4px', borderRadius: 6, background: 'rgba(251, 191, 36, 0.1)' }}>
                                <div style={{ color: '#fbbf24', fontWeight: 700, fontSize: '1rem' }}>{tSkipped}</div>
                                <div className="muted" style={{ fontSize: '0.74rem' }}>Skipped</div>
                              </div>
                              <div style={{ padding: '6px 4px', borderRadius: 6, background: 'rgba(251, 146, 60, 0.1)' }}>
                                <div style={{ color: '#fb923c', fontWeight: 700, fontSize: '1rem' }}>{tDenied}</div>
                                <div className="muted" style={{ fontSize: '0.74rem' }}>Denied</div>
                              </div>
                              <div style={{ padding: '6px 4px', borderRadius: 6, background: 'rgba(244, 63, 94, 0.1)' }}>
                                <div style={{ color: '#f43f5e', fontWeight: 700, fontSize: '1rem' }}>{tFailed}</div>
                                <div className="muted" style={{ fontSize: '0.74rem' }}>Failed</div>
                              </div>
                            </div>
                          </div>
                        </div>

                        <table style={{ width: '100%', tableLayout: 'fixed' }}>
                          <tbody>
                            <tr>
                              <td className="label-col" style={{ width: '155px' }}>Tools Ready</td>
                              <td><span className="pill status-completed">{scanners.filter((t) => t.status === 'available').length} / {scanners.length}</span> installed locally</td>
                            </tr>
                            <tr>
                              <td className="label-col">Checks Breakdown</td>
                              <td>
                                <span style={{ color: '#34d399', fontWeight: 600 }}>Completed: {(latestCov.completed || []).length}</span> •{' '}
                                <span style={{ color: '#f43f5e', fontWeight: 600 }}>Failed: {(latestCov.failed || []).length}</span> •{' '}
                                <span style={{ color: '#fbbf24', fontWeight: 600 }}>Skipped: {(latestCov.skipped || []).length}</span>
                              </td>
                            </tr>
                            <tr>
                              <td className="label-col">Completed Audits</td>
                              <td><strong>{dashboard.counts.completedAudits}</strong> of {dashboard.counts.audits} (Failed/Blocked: {dashboard.counts.failedAudits})</td>
                            </tr>
                            <tr>
                              <td className="label-col">Latest Scan</td>
                              <td style={{ wordBreak: 'break-word' }}>{dashboard.recentJobs?.[0]?.finished_at ? new Date(dashboard.recentJobs[0].finished_at).toLocaleString() : 'In progress / none'} ({dashboard.recentJobs?.[0]?.profile || '—'})</td>
                            </tr>
                          </tbody>
                        </table>
                      </>
                    );
                  })()}
                </div>
              </div>

              <div className="card" style={{ marginBottom: 20 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 10, marginBottom: 12 }}>
                  <h3 style={{ margin: 0 }}>Latest Target &amp; Remediation Summary</h3>
                  {dashboard.latestWebsite?.last_info_json && (() => {
                    const si = JSON.parse(dashboard.latestWebsite.last_info_json);
                    return (
                      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                        <span className="pill status-completed">HTTP {si.http_status ?? 'N/A'}</span>
                        <span className="pill sev-info">{si.tls?.protocol || 'TLS N/A'}</span>
                      </div>
                    );
                  })()}
                </div>
                {dashboard.latestWebsite?.last_info_json ? (() => {
                  const siteInfo = JSON.parse(dashboard.latestWebsite.last_info_json);
                  return (
                    <table>
                      <tbody>
                        <tr><td className="label-col">Target</td><td><strong>{dashboard.latestWebsite.canonical_host}</strong> <span className="muted">(HTTP {siteInfo.http_status ?? 'N/A'})</span></td></tr>
                        <tr><td className="label-col">TLS</td><td>{siteInfo.tls?.protocol || 'N/A'} • {siteInfo.tls?.cipher || '—'} ({siteInfo.tls?.days_until_expiry ?? '?'}d left)</td></tr>
                        <tr><td className="label-col">Resolved IPs</td><td><code>{(siteInfo.resolved_ips || []).join(', ') || 'None'}</code></td></tr>
                        <tr>
                          <td className="label-col">Technologies</td>
                          <td><TechnologyTable technologies={siteInfo.technologies || []} /></td>
                        </tr>
                      </tbody>
                    </table>
                  );
                })() : (
                  <p className="muted">No target info collected yet.</p>
                )}
              </div>

              <div className="card" style={{ marginBottom: 20 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 10, marginBottom: 10 }}>
                  <h3 style={{ margin: 0 }}>Top System Vulnerabilities &amp; Improvements Needed ({(dashboard.topFindings || []).length})</h3>
                  <button className="btn" type="button" onClick={() => setTab('findings')}>
                    View All in Findings →
                  </button>
                </div>
                {(!dashboard.topFindings || dashboard.topFindings.length === 0) ? (
                  <p className="muted">No vulnerabilities recorded yet. Go to <b>Websites & Scope</b> to enter a URL and run a scan.</p>
                ) : (
                  <>
                    <div
                      ref={topVulnScrollRef}
                      onScroll={() => {
                        if (topVulnScrollRef.current && topVulnTableRef.current) {
                          topVulnTableRef.current.scrollLeft = topVulnScrollRef.current.scrollLeft;
                        }
                      }}
                      style={{ overflowX: 'auto', marginBottom: 6 }}
                    >
                      <div style={{ width: 960, height: 1 }} />
                    </div>
                    <div
                      ref={topVulnTableRef}
                      onScroll={() => {
                        if (topVulnScrollRef.current && topVulnTableRef.current) {
                          topVulnScrollRef.current.scrollLeft = topVulnTableRef.current.scrollLeft;
                        }
                      }}
                      className="table-wrap"
                      style={{ maxHeight: 540, overflowY: 'auto' }}
                    >
                      <table style={{ minWidth: 960 }}>
                        <thead style={{ position: 'sticky', top: 0, background: 'var(--bg-card)', zIndex: 1 }}>
                          <tr>
                            <th style={{ width: 95 }}>ID / Rank</th>
                            <th style={{ width: 120 }}>Severity / CVSS</th>
                            <th style={{ minWidth: 240 }}>Real Problem & Root Cause</th>
                            <th style={{ minWidth: 220 }}>Potential Impact & Attack Possibility</th>
                            <th style={{ minWidth: 220 }}>How to Fix (All Possible Improvements)</th>
                            <th style={{ width: 130 }}>Status / Retest</th>
                          </tr>
                        </thead>
                        <tbody>
                          {dashboard.topFindings.map((f: any) => {
                            const statusDetail =
                              f.status === 'closed-verified'
                                ? 'Verified fixed via retest.'
                                : f.status === 'fixed-pending-verification'
                                  ? 'Fix claimed; awaiting retest verification.'
                                  : f.status === 'in-progress'
                                    ? 'Developer remediation in progress.'
                                    : 'Open — unpatched; fix & retest needed.';
                            return (
                              <tr key={f.id}>
                                <td><code>{f.finding_code || 'FIND'}</code><div className="muted">Rank #{f.posture_rank ?? 1}</div></td>
                                <td><span className={`pill sev-${f.severity}`}>{f.severity.toUpperCase()}</span><div className="muted">CVSS {f.cvss_score ?? '—'}</div><div className="muted" style={{ fontSize: '0.72rem' }}>{f.cvss_vector || ''}</div></td>
                                <td>
                                  <strong>{f.title}</strong>
                                  <div className="muted"><b>Problem / Data Issue:</b> {f.description || f.root_cause || 'Missing or misconfigured security control.'}</div>
                                  <div className="muted" style={{ fontSize: '0.78rem' }}><b>Root Cause:</b> {f.root_cause || 'Control absent or misconfigured.'} • {f.cwe_id || f.category}</div>
                                  <div className="muted" style={{ fontSize: '0.76rem', wordBreak: 'break-all' }}>{f.affected_url}</div>
                                </td>
                                <td className="muted">
                                  <div>{f.potential_impact || 'May weaken defense-in-depth depending on application context.'}</div>
                                  <div style={{ fontSize: '0.76rem', marginTop: 4 }}><b>Other Risks:</b> Can combine with XSS, session theft, or transport downgrade if unmitigated.</div>
                                </td>
                                <td>{f.remediation_guidance}</td>
                                <td>
                                  <span className={`pill status-${f.status}`}>{f.status}</span>
                                  <div className="muted" style={{ fontSize: '0.76rem', marginTop: 4 }}>{statusDetail}</div>
                                  <div className="muted" style={{ fontSize: '0.75rem' }}>Retest: {f.retest_result || 'Not Retested'}</div>
                                  <div className="muted" style={{ fontSize: '0.74rem' }}>Owner: {f.assigned_developer || 'Security Reviewer'}</div>
                                </td>
                              </tr>
                            );
                          })}
                        </tbody>
                      </table>
                    </div>
                  </>
                )}
              </div>

              <div className="card" style={{ marginBottom: 20 }}>
                {(() => {
                  const latestTools: Array<{ tool: string; mode: string; status: string; detail?: string }> = dashboard.recentJobs?.[0]?.tools_json
                    ? (() => { try { return JSON.parse(dashboard.recentJobs[0].tools_json); } catch { return []; } })()
                    : [];
                  const classified = latestTools.length > 0
                    ? latestTools.map((t, idx) => {
                        const bucket =
                          ['completed', 'completed_with_findings', 'completed_no_findings'].includes(t.status) ? 'worked'
                          : ['approval_required', 'skipped_approval_required', 'blocked'].includes(t.status) ? 'denied'
                          : ['failed', 'timed_out', 'parse_failed'].includes(t.status) ? 'failed'
                          : 'skipped';
                        return { seq: idx + 1, name: t.tool, status: t.status, bucket, detail: t.detail || '' };
                      })
                    : scanners.map((t, idx) => ({
                        seq: idx + 1,
                        name: t.name,
                        status: t.status === 'available' ? 'completed' : 'failed',
                        bucket: t.status === 'available' ? 'worked' : 'failed',
                        detail: `Version: ${t.version}`,
                      }));
                  const counts = {
                    all: classified.length,
                    worked: classified.filter((x) => x.bucket === 'worked').length,
                    skipped: classified.filter((x) => x.bucket === 'skipped').length,
                    denied: classified.filter((x) => x.bucket === 'denied').length,
                    failed: classified.filter((x) => x.bucket === 'failed').length,
                  };
                  const visible = toolFilter === 'all' ? classified : classified.filter((x) => x.bucket === toolFilter);
                  return (
                    <>
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 10, marginBottom: 12 }}>
                        <h3 style={{ margin: 0 }}>Integrated Testing Tools ({classified.length})</h3>
                        <button className="btn" type="button" onClick={() => setTab('websites')}>
                          <RefreshCw size={13} /> Manage / Re-test Tools
                        </button>
                      </div>
                      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, marginBottom: 12 }}>
                        <button type="button" className={`btn ${toolFilter === 'all' ? 'btn-primary' : ''}`} onClick={() => setToolFilter('all')}>
                          All ({counts.all})
                        </button>
                        <button type="button" className="btn" style={{ borderColor: '#10b981', color: toolFilter === 'worked' ? '#052e16' : '#6ee7b7', background: toolFilter === 'worked' ? '#10b981' : 'rgba(16,185,129,0.12)' }} onClick={() => setToolFilter('worked')}>
                          Worked ({counts.worked})
                        </button>
                        <button type="button" className="btn" style={{ borderColor: '#f59e0b', color: toolFilter === 'skipped' ? '#1e1b4b' : '#fcd34d', background: toolFilter === 'skipped' ? '#f59e0b' : 'rgba(245,158,11,0.12)' }} onClick={() => setToolFilter('skipped')}>
                          Skipped ({counts.skipped})
                        </button>
                        <button type="button" className="btn" style={{ borderColor: '#f97316', color: toolFilter === 'denied' ? '#1e1b4b' : '#fdba74', background: toolFilter === 'denied' ? '#f97316' : 'rgba(249,115,22,0.12)' }} onClick={() => setToolFilter('denied')}>
                          Denied / Approval Req ({counts.denied})
                        </button>
                        <button type="button" className="btn" style={{ borderColor: '#ef4444', color: toolFilter === 'failed' ? '#fff' : '#fca5a5', background: toolFilter === 'failed' ? '#ef4444' : 'rgba(239,68,68,0.12)' }} onClick={() => setToolFilter('failed')}>
                          Not Worked / Failed ({counts.failed})
                        </button>
                      </div>
                      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
                        {visible.map((t, idx) => (
                          <span
                            key={`${t.name}-${idx}`}
                            className={`pill ${t.bucket === 'worked' ? 'status-completed' : t.bucket === 'skipped' ? 'status-pending' : t.bucket === 'denied' ? 'sev-high' : 'status-failed'}`}
                            title={t.detail}
                          >
                            #{t.seq} {t.name}: {t.bucket === 'worked' ? 'Worked' : t.bucket === 'denied' ? 'Denied (Approval Req)' : t.bucket === 'failed' ? 'Not Worked' : 'Skipped'}
                          </span>
                        ))}
                      </div>
                    </>
                  );
                })()}
              </div>

              <div className="card">
                <h3>Scan Jobs ({dashboard.recentJobs.length})</h3>
                {dashboard.recentJobs.length === 0 ? (
                  <p className="muted">No scan jobs yet.</p>
                ) : (
                  <div className="table-wrap">
                    <table style={{ minWidth: 760 }}>
                      <thead>
                        <tr>
                          <th>Job ID</th>
                          <th>Target URL</th>
                          <th>Profile</th>
                          <th>Status</th>
                          <th>Completed At</th>
                          <th>Result Summary</th>
                        </tr>
                      </thead>
                      <tbody>
                        {dashboard.recentJobs.map((j: any) => (
                          <tr key={j.id}>
                            <td><code>{j.id.slice(0, 8)}</code></td>
                            <td style={{ maxWidth: 260, wordBreak: 'break-all' }}>{j.target_url}</td>
                            <td><code>{j.profile}</code></td>
                            <td><span className={`pill status-${j.status}`}>{j.status}</span></td>
                            <td className="muted">{j.finished_at ? new Date(j.finished_at).toLocaleString() : 'Running...'}</td>
                            <td className="muted" style={{ maxWidth: 360 }}>
                              {(() => {
                                const raw = j.blocked_reason || j.logs_text || '';
                                if (!raw) return '—';
                                const parts = String(raw).split('|').map((s) => s.trim()).filter(Boolean);
                                if (parts.length <= 1) {
                                  return <span>{raw}</span>;
                                }
                                return (
                                  <table style={{ width: '100%', fontSize: '11px', margin: 0 }}>
                                    <tbody>
                                      {parts.map((part, pIdx) => {
                                        const colonIdx = part.indexOf(':');
                                        const label = colonIdx > 0 && colonIdx < 20 ? part.slice(0, colonIdx).trim() : (pIdx === 0 ? 'Engine' : `Info ${pIdx + 1}`);
                                        const val = colonIdx > 0 && colonIdx < 20 ? part.slice(colonIdx + 1).trim() : part;
                                        return (
                                          <tr key={pIdx}>
                                            <td style={{ padding: '2px 6px', fontWeight: 600, width: '95px', borderBottom: '1px solid rgba(148,163,184,0.12)' }}>{label}</td>
                                            <td style={{ padding: '2px 6px', borderBottom: '1px solid rgba(148,163,184,0.12)', wordBreak: 'break-word' }}>{val}</td>
                                          </tr>
                                        );
                                      })}
                                    </tbody>
                                  </table>
                                );
                              })()}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            </>
          )}

          {tab === 'websites' && (
            <div className="grid-2">
              <div className="card" style={{ gridColumn: '1 / -1' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 10 }}>
                  <div>
                    <h3 style={{ marginBottom: 4 }}>New URL Session — Entry, Authorization &amp; Tool Mode</h3>
                    <p className="muted" style={{ marginTop: 0 }}>Every URL entry starts a fresh isolated session. By default, 9 passive tools run automatically; active tools require explicit opt-in.</p>
                  </div>
                  <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                    {activeSessionId && (
                      <span className="pill status-approved">Session: {activeSessionId} ({activeSessionTarget})</span>
                    )}
                    <button className="btn btn-danger" type="button" onClick={() => void handleClearLast('website')}>
                      Clear Last Data
                    </button>
                  </div>
                </div>
                <form
                  onSubmit={async (e) => {
                    e.preventDefault();
                    setError('');
                    setInfo('');
                    if (!quickAuthorized) {
                      setError('You must be authorized to assess this target. Only test websites you own or have written permission to examine.');
                      return;
                    }
                    const needsActive = includeWapitiFull || enableNmap || quickProfile !== 'basic';
                    if (needsActive && !activeScanApproved) {
                      setError('Please confirm Active Scan Approval before enabling active tools (Wapiti full / Nmap).');
                      return;
                    }
                    setScanningNow(true);
                    setActiveSessionId('');
                    setActiveSessionAuditId('');
                    setLiveStage('Validating URL, DNS, IP & Scope Allowlist...');
                    try {
                      const res = await api<{ sessionId: string; jobId: string; auditId: string; targetUrl: string }>('/quick-scan', {
                        method: 'POST',
                        body: JSON.stringify({
                          url: quickUrl,
                          profile: quickProfile,
                          authorizedConfirmed: quickAuthorized,
                          includeWapitiFull,
                          enableNmap,
                          activeScanApproved,
                        }),
                      });
                      setActiveSessionId(res.sessionId);
                      setActiveSessionAuditId(res.auditId);
                      setActiveSessionTarget(res.targetUrl);
                      setLiveStage(`Session ${res.sessionId} started → Running mandatory passive tools...`);
                      const poll = setInterval(async () => {
                        await refreshAll();
                        const jobs = await api<{ scanJobs: any[] }>('/scan-jobs');
                        const mine = jobs.scanJobs.find((j) => j.id === res.jobId);
                        if (mine && ['completed', 'failed', 'blocked', 'cancelled'].includes(mine.status)) {
                          clearInterval(poll);
                          setScanningNow(false);
                          setLiveStage('');
                          setInfo(`Session ${res.sessionId} ${mine.status}: ${mine.logs_text || mine.blocked_reason || ''}`);
                          await refreshAll();
                        }
                      }, 1500);
                    } catch (err: any) {
                      setScanningNow(false);
                      setLiveStage('');
                      setError(err.message);
                    }
                  }}
                  style={{ display: 'grid', gridTemplateColumns: '2fr 1fr auto', gap: 12, alignItems: 'end' }}
                >
                  <div className="form-row" style={{ marginBottom: 0 }}>
                    <label>Target Website URL</label>
                    <input className="input" type="url" value={quickUrl} onChange={(e) => setQuickUrl(e.target.value)} placeholder="https://example.com" required />
                  </div>
                  <div className="form-row" style={{ marginBottom: 0 }}>
                    <label>Scope Profile</label>
                    <select
                      className="select"
                      value={quickProfile}
                      onChange={(e) => {
                        const next = e.target.value as 'basic' | 'standard' | 'advanced';
                        setQuickProfile(next);
                        if (next === 'basic') {
                          setIncludeWapitiFull(false);
                          setEnableNmap(false);
                          setActiveScanApproved(false);
                        } else if (next === 'standard') {
                          setIncludeWapitiFull(true);
                          setEnableNmap(false);
                          setActiveScanApproved(true);
                        } else {
                          setIncludeWapitiFull(true);
                          setEnableNmap(true);
                          setActiveScanApproved(true);
                        }
                      }}
                    >
                      <option value="basic">Option A: Passive Only (Recommended Start)</option>
                      <option value="standard">Option B1: Passive + Standard Checks</option>
                      <option value="advanced">Option B2: Passive + Active Tools</option>
                    </select>
                  </div>
                  <button className="btn btn-primary" type="submit" disabled={scanningNow}>
                    {scanningNow ? 'Scanning...' : 'Start Scan'}
                  </button>
                  <div style={{ gridColumn: '1 / -1', display: 'flex', flexDirection: 'column', gap: 6 }}>
                    <label style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: '0.85rem', color: 'var(--text-muted)' }}>
                      <input type="checkbox" checked={quickAuthorized} onChange={(e) => setQuickAuthorized(e.target.checked)} />
                      Are you authorized for this domain? (Required — stops if unchecked)
                    </label>
                    <label style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: '0.85rem', color: 'var(--text-muted)' }}>
                      <input
                        type="checkbox"
                        checked={includeWapitiFull}
                        onChange={(e) => {
                          const nextWapiti = e.target.checked;
                          setIncludeWapitiFull(nextWapiti);
                          if (!nextWapiti && !enableNmap) {
                            setActiveScanApproved(false);
                            setQuickProfile('basic');
                          } else if (enableNmap || (nextWapiti && activeScanApproved)) {
                            setQuickProfile('advanced');
                          } else {
                            setQuickProfile('standard');
                          }
                        }}
                      />
                      Include Active Vulnerability Scanning (Wapiti full mode)
                    </label>
                    <label style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: '0.85rem', color: 'var(--text-muted)' }}>
                      <input
                        type="checkbox"
                        checked={enableNmap}
                        onChange={(e) => {
                          const nextNmap = e.target.checked;
                          setEnableNmap(nextNmap);
                          if (!nextNmap && !includeWapitiFull) {
                            setActiveScanApproved(false);
                            setQuickProfile('basic');
                          } else if (nextNmap || (includeWapitiFull && activeScanApproved)) {
                            setQuickProfile('advanced');
                          } else {
                            setQuickProfile('standard');
                          }
                        }}
                      />
                      Enable Nmap Port Scanning (top-100 ports only, single approved host)
                    </label>
                    {(includeWapitiFull || enableNmap || quickProfile !== 'basic') && (
                      <label style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: '0.85rem', color: '#fcd34d' }}>
                        <input
                          type="checkbox"
                          checked={activeScanApproved}
                          onChange={(e) => {
                            const nextApproved = e.target.checked;
                            setActiveScanApproved(nextApproved);
                            if (!nextApproved && !includeWapitiFull && !enableNmap) {
                              setQuickProfile('basic');
                            } else if (enableNmap || (nextApproved && includeWapitiFull)) {
                              setQuickProfile('advanced');
                            } else if (nextApproved || includeWapitiFull) {
                              setQuickProfile('standard');
                            } else {
                              setQuickProfile('basic');
                            }
                          }}
                        />
                        Active Scan Approval (C-03): I explicitly approve active probing on this target.
                      </label>
                    )}
                    <div className="muted" style={{ fontSize: '0.82rem', marginTop: 4, padding: '8px 10px', borderRadius: 8, background: 'rgba(15, 23, 42, 0.45)', border: '1px solid var(--border)' }}>
                      <strong>Tools Scheduled ({quickProfile === 'basic' ? 'Option A: Passive Only' : quickProfile === 'standard' ? 'Option B1: Passive + Standard' : 'Option B2: Passive + Active'}):</strong>{' '}
                      Python 3 Passive Engine, dnspython, MDN HTTP Observatory, Lighthouse (Passive), Wappalyzer, SPF/DMARC, robots.txt, HTTP→HTTPS Redirect, httpx, Page Crawler, dnsx, Subfinder, WhatWeb, testssl.sh
                      {quickProfile !== 'basic' && ', OWASP Amass, Nuclei, Wapiti, OWASP ZAP'}
                      {(quickProfile === 'advanced' || enableNmap) && ', Nmap (Top-100 Ports)'}
                    </div>
                    {liveStage && <div className="alert alert-info" style={{ marginBottom: 0 }}>{liveStage}</div>}
                  </div>
                </form>
              </div>

              {(() => {
                const sessionFindings = activeSessionAuditId
                  ? findings.filter((f) => f.audit_id === activeSessionAuditId)
                  : findings;
                const sessionAudit = activeSessionAuditId
                  ? audits.find((a) => a.id === activeSessionAuditId)
                  : dashboard?.latestAudit;
                const sessionJob = activeSessionAuditId
                  ? scanJobs.find((j) => j.audit_id === activeSessionAuditId)
                  : scanJobs[0];
                const sessionInfo = sessionJob?.info_json ? JSON.parse(sessionJob.info_json) : null;
                const sessionTools: Array<{ tool: string; mode: string; status: string; detail?: string }> = sessionJob?.tools_json ? JSON.parse(sessionJob.tools_json) : [];
                return (
                  <>
                    {sessionJob && (
                      <div className="card" style={{ gridColumn: '1 / -1' }}>
                        <h3>URL Details</h3>
                        {sessionInfo ? (
                          <>
                            <table>
                              <tbody>
                                <tr><td className="label-col">Target URL</td><td style={{ wordBreak: 'break-all' }}>{sessionJob.target_url}</td></tr>
                                <tr><td className="label-col">HTTP Status</td><td>{sessionInfo.http_status ?? 'N/A'}</td></tr>
                                <tr><td className="label-col">TLS Protocol</td><td>{sessionInfo.tls?.protocol || 'N/A'} • {sessionInfo.tls?.cipher || '—'} (Expires in {sessionInfo.tls?.days_until_expiry ?? '?'}d)</td></tr>
                                <tr><td className="label-col">Resolved IPs</td><td><code>{(sessionInfo.resolved_ips || []).join(', ') || 'None'}</code></td></tr>
                                <tr>
                                  <td className="label-col">Technologies</td>
                                  <td>
                                    <TechnologyTable technologies={sessionInfo.technologies || []} />
                                  </td>
                                </tr>
                                <tr>
                                  <td className="label-col">Crawled Pages</td>
                                  <td>
                                    <WebsiteCrawling pages={sessionInfo.crawled_pages || []} />
                                  </td>
                                </tr>
                              </tbody>
                            </table>
                            <div style={{ marginTop: 10 }}>
                              <strong style={{ fontSize: '0.84rem' }}>DNS Records</strong>
                              <pre className="code-box" style={{ marginTop: 6 }}>{JSON.stringify(sessionInfo.dns_records || {}, null, 2)}</pre>
                            </div>
                          </>
                        ) : (
                          <p className="muted">Scan status: {sessionJob.status} — {sessionJob.logs_text || 'Collecting URL details...'}</p>
                        )}
                      </div>
                    )}
                    <div className="card" style={{ gridColumn: '1 / -1' }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 12, marginBottom: 14 }}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
                        <h3 style={{ margin: 0 }}>
                          {activeSessionId ? `Session ${activeSessionId} Findings (${sessionFindings.length})` : `System Vulnerabilities & Improvements Needed (${sessionFindings.length})`}
                        </h3>
                        {sessionAudit && (
                          <span className="pill status-approved" title="Coverage is not a security score">
                            {sessionAudit.coverage_percent ?? 0}% of applicable checks completed (Coverage ≠ Security Score)
                          </span>
                        )}
                      </div>
                      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center', justifyContent: 'flex-end' }}>
                        {sessionAudit && (
                          <>
                            <button
                              className="btn btn-primary"
                              type="button"
                              onClick={() =>
                                void api<any>(`/audits/${sessionAudit.id}/reports`, { method: 'POST' }).then((r) => {
                                  window.open(`/api/v1/reports/${r.id}/pdf`, '_blank');
                                  return refreshAll();
                                })
                              }
                            >
                              <Download size={14} /> Download PDF Report
                            </button>
                            <button
                              className="btn"
                              type="button"
                              onClick={() =>
                                void api<any>(`/audits/${sessionAudit.id}/reports`, { method: 'POST' }).then((r) => {
                                  downloadCertificateHtml(`securescope-certificate-${activeSessionId || 'session'}.html`, r.report, r.sha256Hash);
                                  return refreshAll();
                                })
                              }
                            >
                              <Download size={14} /> 1-Page Certificate
                            </button>
                            <button
                              className="btn"
                              type="button"
                              onClick={() => void api(`/audits/${sessionAudit.id}/retest`, { method: 'POST' }).then(() => { setInfo('Retest Audit created.'); return refreshAll(); })}
                            >
                              <RefreshCw size={14} /> Retest
                            </button>
                          </>
                        )}
                        {activeSessionId && (
                          <button
                            className="btn"
                            type="button"
                            onClick={() => {
                              setActiveSessionId('');
                              setActiveSessionAuditId('');
                              setActiveSessionTarget('');
                              setQuickUrl('https://');
                              setIncludeWapitiFull(false);
                              setEnableNmap(false);
                              setActiveScanApproved(false);
                            }}
                          >
                            New Scan
                          </button>
                        )}
                      </div>
                    </div>
                    <div className="grid-4" style={{ marginBottom: 14 }}>
                      <div className="step-box" style={{ marginBottom: 0, textAlign: 'center' }}><strong>Critical</strong><div className="stat-value" style={{ color: '#ef4444' }}>{sessionFindings.filter((f) => f.severity === 'critical').length}</div></div>
                      <div className="step-box" style={{ marginBottom: 0, textAlign: 'center' }}><strong>High</strong><div className="stat-value" style={{ color: '#f97316' }}>{sessionFindings.filter((f) => f.severity === 'high').length}</div></div>
                      <div className="step-box" style={{ marginBottom: 0, textAlign: 'center' }}><strong>Medium</strong><div className="stat-value" style={{ color: '#f59e0b' }}>{sessionFindings.filter((f) => f.severity === 'medium').length}</div></div>
                      <div className="step-box" style={{ marginBottom: 0, textAlign: 'center' }}><strong>Low / Info</strong><div className="stat-value" style={{ color: '#38bdf8' }}>{sessionFindings.filter((f) => f.severity === 'low' || f.severity === 'info').length}</div></div>
                    </div>
                    {sessionFindings.length === 0 ? (
                      <p className="muted">No vulnerabilities detected in this session yet. Enter a URL above and click Start Scan.</p>
                    ) : (
                      <div className="table-wrap">
                        <table>
                          <thead>
                            <tr>
                              <th style={{ width: 56, textAlign: 'center' }}>#</th>
                              <th style={{ width: 120 }}>ID</th>
                              <th style={{ width: 120, textAlign: 'center' }}>Severity</th>
                              <th>Vulnerability</th>
                            </tr>
                          </thead>
                          <tbody>
                            {sessionFindings.map((f, idx) => (
                              <tr key={f.id}>
                                <td style={{ textAlign: 'center', color: '#38bdf8', fontWeight: 600 }}>{idx + 1}</td>
                                <td><code>{f.finding_code || 'FIND'}</code></td>
                                <td style={{ textAlign: 'center' }}><span className={`pill sev-${f.severity}`}>{f.severity.toUpperCase()}</span></td>
                                <td><strong>{f.title}</strong></td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    )}
                  </div>
                  {sessionJob && (
                    <div className="card" style={{ gridColumn: '1 / -1' }}>
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 10 }}>
                        <div>
                          <h3 style={{ margin: 0 }}>Tools Executed on This URL ({sessionTools.length})</h3>
                          {sessionTools.length > 0 && (
                            <div className="muted" style={{ fontSize: '0.8rem', marginTop: 4 }}>
                              Worked: <strong>{sessionTools.filter((t) => ['completed', 'completed_with_findings', 'completed_no_findings'].includes(t.status)).length}</strong> •{' '}
                              Skipped: <strong>{sessionTools.filter((t) => ['skipped', 'not_installed'].includes(t.status)).length}</strong> •{' '}
                              Denied / Approval Req: <strong>{sessionTools.filter((t) => ['approval_required', 'skipped_approval_required', 'blocked'].includes(t.status)).length}</strong> •{' '}
                              Failed: <strong>{sessionTools.filter((t) => ['failed', 'timed_out', 'parse_failed'].includes(t.status)).length}</strong>
                            </div>
                          )}
                        </div>
                        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                          {Object.entries(retestStatuses).map(([toolName, st]) => (
                            <span
                              key={toolName}
                              className={`pill ${st.status === 'error' ? 'sev-high' : st.status === 'in_progress' ? 'status-pending' : 'status-approved'}`}
                            >
                              {st.text}
                            </span>
                          ))}
                        </div>
                      </div>
                      {sessionTools.length === 0 ? (
                        <p className="muted">Running tools...</p>
                      ) : (
                        <div className="table-wrap" style={{ marginTop: 10 }}>
                          <table style={{ minWidth: 820 }}>
                            <thead><tr><th style={{ width: 52 }}>Seq</th><th style={{ width: 190 }}>Tool</th><th style={{ width: 165 }}>Mode / Status</th><th>Purpose, Where Used & Reason (Why Skipped / Denied / Failed)</th><th style={{ width: 140 }}>Action</th></tr></thead>
                            <tbody>
                              {sessionTools.map((t, i) => {
                                const rt = retestStatuses[t.tool];
                                const isRunning = rt?.status === 'in_progress';
                                const isWorked = ['completed', 'completed_with_findings', 'completed_no_findings'].includes(t.status);
                                const isDenied = ['approval_required', 'skipped_approval_required', 'blocked'].includes(t.status);
                                const isFailed = ['failed', 'timed_out', 'parse_failed'].includes(t.status);
                                const isSkipped = !isWorked && !isDenied && !isFailed;
                                const statusLabel = isRunning
                                  ? 'In Progress'
                                  : isWorked
                                    ? 'Worked'
                                    : isDenied
                                      ? 'Denied / Approval Req'
                                      : isFailed
                                        ? (t.status === 'timed_out' ? 'Timed Out' : 'Not Worked / Failed')
                                        : 'Skipped';
                                const pillClass = isRunning
                                  ? 'status-pending'
                                  : isWorked
                                    ? 'status-completed'
                                    : isDenied
                                      ? 'sev-high'
                                      : isFailed
                                        ? 'status-failed'
                                        : 'status-pending';
                                const reasonColor = isDenied ? '#fdba74' : isFailed ? '#fca5a5' : '#fcd34d';
                                const defaultReason = isDenied
                                  ? 'Requires Active Scan / Nmap approval or Standard/Advanced profile. Click Re-test to run with approval.'
                                  : isFailed
                                    ? 'Tool execution failed or timed out. Click Re-test to retry.'
                                    : 'Tool skipped or not installed within scan cap. Click Re-test to retry.';
                                return (
                                  <tr key={i}>
                                    <td style={{ color: '#38bdf8', fontWeight: 700 }}>#{i + 1}</td>
                                    <td><strong>{t.tool}</strong></td>
                                    <td>
                                      <span className="muted">{t.mode}</span><br />
                                      <span className={`pill ${pillClass}`}>{statusLabel}</span>
                                    </td>
                                    <td className="muted" style={{ fontSize: '0.82rem' }}>
                                      <div>{TOOL_USAGE_INFO[t.tool] || t.detail || 'Executed within approved domain scope.'}</div>
                                      {(isDenied || isFailed || isSkipped) && (
                                        <div style={{ color: reasonColor, marginTop: 4 }}>
                                          <b>Reason ({statusLabel}):</b> {t.detail || defaultReason}
                                        </div>
                                      )}
                                    </td>
                                    <td>
                                      {!isWorked && (
                                        <button
                                          className="btn"
                                          type="button"
                                          disabled={isRunning}
                                          style={{ padding: '4px 9px', fontSize: '0.78rem' }}
                                          onClick={() => {
                                            const toastId = `retest-${t.tool}`;
                                            const inProgMsg = `${t.tool}: Test is in progress on ${sessionJob.target_url}...`;
                                            setRetestStatuses((prev) => ({
                                              ...prev,
                                              [t.tool]: { status: 'in_progress', text: `${t.tool}: In Progress` },
                                            }));
                                            pushToast('info', inProgMsg, toastId);
                                            void api(`/scan-jobs/${sessionJob.id}/retry-tool`, {
                                              method: 'POST',
                                              body: JSON.stringify({ tool: t.tool }),
                                            }).then(() => {
                                              setTimeout(() => {
                                                setRetestStatuses((prev) => ({
                                                  ...prev,
                                                  [t.tool]: { status: 'done', text: `${t.tool}: Completed / Updated` },
                                                }));
                                                pushToast('info', `${t.tool}: Re-test finished — results refreshed.`, toastId);
                                                void refreshAll();
                                              }, 3500);
                                              setTimeout(() => void refreshAll(), 7000);
                                            }).catch((err: any) => {
                                              const errMsg = err?.message || `Failed to re-test ${t.tool}`;
                                              setRetestStatuses((prev) => ({
                                                ...prev,
                                                [t.tool]: { status: 'error', text: `${t.tool}: Failed` },
                                              }));
                                              pushToast('error', `${t.tool}: ${errMsg}`, toastId);
                                            });
                                          }}
                                        >
                                          <RefreshCw size={12} /> {isRunning ? 'In Progress...' : 'Re-test'}
                                        </button>
                                      )}
                                    </td>
                                  </tr>
                                );
                              })}
                            </tbody>
                          </table>
                        </div>
                      )}
                    </div>
                  )}
                  </>
                );
              })()}

              <div className="card" style={{ gridColumn: '1 / -1' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 10, marginBottom: 12 }}>
                  <h3 style={{ margin: 0 }}>Scanned Websites &amp; Collected System Details</h3>
                  <button
                    className="btn btn-danger"
                    type="button"
                    disabled={websites.length === 0}
                    onClick={() => setConfirmResetOpen(true)}
                  >
                    <XCircle size={14} /> Clear All Past Data
                  </button>
                </div>
                <div className="table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th style={{ width: 210 }}>Website</th>
                        <th style={{ width: 120 }}>Auth &amp; Scope</th>
                        <th>Collected System Info (IP / TLS / DNS / Tech)</th>
                        <th style={{ width: 260 }}>Actions</th>
                      </tr>
                    </thead>
                    <tbody>
                      {websites.map((w) => {
                        const infoObj = w.last_info_json ? JSON.parse(w.last_info_json) : null;
                        const matchingAudit = audits.find((a) => a.website_id === w.id);
                        const dns = infoObj?.dns_records || {};
                        const dnsSummary = [
                          (dns.A || []).length ? `A: ${(dns.A || []).slice(0, 2).join(', ')}` : null,
                          (dns.AAAA || []).length ? `AAAA: ${(dns.AAAA || []).length}` : null,
                          (dns.MX || []).length ? `MX: ${(dns.MX || []).length}` : null,
                          (dns.NS || []).length ? `NS: ${(dns.NS || []).length}` : null,
                          (dns.TXT || []).length ? `TXT: ${(dns.TXT || []).length}` : null,
                        ].filter(Boolean).join(' • ') || 'None';
                        return (
                          <tr key={w.id}>
                            <td>
                              <strong>{w.name}</strong>
                              <div className="muted" style={{ wordBreak: 'break-all' }}>{w.base_url}</div>
                            </td>
                            <td>
                              <span className={`pill status-${w.latest_auth_status || 'pending'}`}>{w.latest_auth_status || 'approved'}</span>
                            </td>
                            <td>
                              {infoObj ? (
                                <table style={{ width: '100%', fontSize: '0.82rem', margin: 0 }}>
                                  <tbody>
                                    <tr>
                                      <td style={{ padding: '3px 8px', width: 90, fontWeight: 600, color: 'var(--text-muted)', borderBottom: '1px solid rgba(148,163,184,0.12)' }}>HTTP / IP</td>
                                      <td style={{ padding: '3px 8px', borderBottom: '1px solid rgba(148,163,184,0.12)' }}>
                                        HTTP {infoObj.http_status ?? 'N/A'} • <code>{(infoObj.resolved_ips || []).slice(0, 3).join(', ') || 'None'}</code>
                                      </td>
                                    </tr>
                                    <tr>
                                      <td style={{ padding: '3px 8px', fontWeight: 600, color: 'var(--text-muted)', borderBottom: '1px solid rgba(148,163,184,0.12)' }}>TLS</td>
                                      <td style={{ padding: '3px 8px', borderBottom: '1px solid rgba(148,163,184,0.12)' }}>
                                        {infoObj.tls?.protocol || 'N/A'} ({infoObj.tls?.cipher || '—'}) • {infoObj.tls?.days_until_expiry ?? '?'}d left
                                      </td>
                                    </tr>
                                    <tr>
                                      <td style={{ padding: '3px 8px', fontWeight: 600, color: 'var(--text-muted)', borderBottom: '1px solid rgba(148,163,184,0.12)' }}>DNS</td>
                                      <td style={{ padding: '3px 8px', borderBottom: '1px solid rgba(148,163,184,0.12)' }}>{dnsSummary}</td>
                                    </tr>
                                    <tr>
                                      <td style={{ padding: '3px 8px', fontWeight: 600, color: 'var(--text-muted)', borderBottom: 'none' }}>Tech</td>
                                      <td style={{ padding: '3px 8px', borderBottom: 'none' }}>
                                        <TechnologyTable technologies={infoObj.technologies || []} />
                                      </td>
                                    </tr>
                                  </tbody>
                                </table>
                              ) : (
                                <span className="muted">Pending scan</span>
                              )}
                            </td>
                            <td>
                              <div style={{ display: 'grid', gridTemplateColumns: '1fr', gap: 6, width: '170px' }}>
                                <button
                                  className="btn btn-primary"
                                  type="button"
                                  style={{ width: '100%', justifyContent: 'center' }}
                                  onClick={() => {
                                    if (matchingAudit) {
                                      setActiveSessionAuditId(matchingAudit.id);
                                      setActiveSessionId(matchingAudit.title?.split('—')[0]?.trim() || 'Past Result');
                                    } else {
                                      setActiveSessionAuditId('');
                                      setActiveSessionId('');
                                    }
                                    setActiveSessionTarget(w.base_url);
                                    window.scrollTo({ top: 0, behavior: 'smooth' });
                                    setInfo(`Loaded past results for ${w.name}.`);
                                  }}
                                >
                                  <Activity size={13} /> Check Past Result
                                </button>
                                <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 6 }}>
                                  <button
                                    className="btn"
                                    type="button"
                                    style={{ width: '100%', justifyContent: 'center' }}
                                    onClick={() => void api(`/websites/${w.id}`, { method: 'PATCH', body: JSON.stringify({ archived: true }) }).then(() => refreshAll())}
                                  >
                                    <Archive size={13} /> Archive
                                  </button>
                                  <button
                                    className="btn btn-danger"
                                    type="button"
                                    style={{ width: '100%', justifyContent: 'center' }}
                                    onClick={() => void api(`/websites/${w.id}`, { method: 'DELETE' }).then(() => { setInfo(`Deleted ${w.name}.`); return refreshAll(); })}
                                  >
                                    <XCircle size={13} /> Delete
                                  </button>
                                </div>
                              </div>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          )}

          {tab === 'analytics' && (
            <>
              <div className="grid-2">
                <div className="card">
                  <h3>Findings Count by Severity</h3>
                  <SeverityDonut rows={analytics?.bySeverity || dashboard?.findingsBySeverity || []} />
                </div>

                <div className="card">
                  <h3>Severity Levels</h3>
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                    {SEVERITY_LEGEND.map((s) => (
                      <div key={s.level} style={{ display: 'flex', gap: 8, alignItems: 'flex-start', fontSize: '0.82rem' }}>
                        <span style={{ width: 9, height: 9, borderRadius: '50%', background: s.color, marginTop: 6, flexShrink: 0 }} />
                        <div>
                          <strong>{s.level}</strong>
                          <div className="muted" style={{ fontSize: '0.78rem' }}>{s.desc}</div>
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              </div>

              <div className="grid-3">
                <div className="card">
                  <h3>Coverage Breakdown (Absolute Counts)</h3>
                  <p className="muted">Unscanned areas are reported as "not assessed", never "secure" (C-07).</p>
                  <table>
                    <tbody>
                      <tr><td>Completed Checks</td><td><strong>{analytics?.coverageCounts?.completed ?? 0}</strong></td></tr>
                      <tr><td>Failed Checks</td><td><strong>{analytics?.coverageCounts?.failed ?? 0}</strong></td></tr>
                      <tr><td>Skipped (Not Assessed)</td><td><strong>{analytics?.coverageCounts?.skipped ?? 0}</strong></td></tr>
                      <tr><td>Excluded / Blocked</td><td><strong>{analytics?.coverageCounts?.excluded ?? 0}</strong></td></tr>
                    </tbody>
                  </table>
                </div>

                <div className="card">
                  <h3>Vulnerability Categories</h3>
                  {(!analytics?.byCategory || analytics.byCategory.length === 0) ? (
                    <p className="muted">No categories recorded yet. Run a scan in Websites & Scope.</p>
                  ) : (
                    <table>
                      <tbody>
                        {analytics.byCategory.map((c: any) => (
                          <tr key={c.category}><td>{c.category}</td><td><strong>{c.count}</strong></td></tr>
                        ))}
                      </tbody>
                    </table>
                  )}
                </div>

                <div className="card">
                  <h3>Remediation Status</h3>
                  {(!analytics?.byStatus || analytics.byStatus.length === 0) ? (
                    <p className="muted">No remediation statuses recorded yet.</p>
                  ) : (
                    <table>
                      <tbody>
                        {analytics.byStatus.map((s: any) => (
                          <tr key={s.status}><td><span className={`pill status-${s.status}`}>{s.status}</span></td><td><strong>{s.count}</strong></td></tr>
                        ))}
                      </tbody>
                    </table>
                  )}
                </div>
              </div>

              <div className="card" style={{ marginBottom: 20 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <h3 style={{ margin: 0 }}>"What's Missing" Intelligence & Prioritized Fixes</h3>
                  <div style={{ display: 'flex', gap: 8 }}>
                    <button className="btn btn-danger" type="button" onClick={() => void handleClearLast('audit')}>
                      Clear Last Data
                    </button>
                    {audits[0] && (
                      <button
                        className="btn btn-primary"
                        onClick={() => void api(`/audits/${audits[0].id}/retest`, { method: 'POST' }).then(() => { setInfo('One-click Retest Audit created!'); return refreshAll(); })}
                      >
                        <RefreshCw size={14} /> One-Click Retest
                      </button>
                    )}
                  </div>
                </div>
                <div className="grid-2" style={{ marginTop: 14, marginBottom: 0 }}>
                  <div>
                    <h4>What Is Done vs. Coverage Holes (Not Assessed)</h4>
                    {(() => {
                      const checkLabels: Record<string, { name: string; whatItDoes: string }> = {
                        http_headers: { name: 'HTTP Security Headers', whatItDoes: 'Checks HSTS, CSP, X-Frame-Options, nosniff, and Referrer-Policy.' },
                        tls_inspection: { name: 'TLS / SSL Certificate Check', whatItDoes: 'Verifies HTTPS encryption protocol, cipher strength, and certificate expiry.' },
                        dns_records: { name: 'DNS & Email Policy (SPF/DMARC)', whatItDoes: 'Checks A, AAAA, MX, NS, and anti-spoofing SPF/DMARC records.' },
                        website_page_crawler: { name: 'Internal Page Crawler', whatItDoes: 'Inspects up to 10 internal pages for mixed content, errors, and missing headers.' },
                        dnsx_resolution: { name: 'Live DNS Verification (dnsx)', whatItDoes: 'Verifies live DNS resolution across target hostnames.' },
                        subfinder_passive_enum: { name: 'Subdomain Discovery (Subfinder)', whatItDoes: 'Searches passive sources for exposed or forgotten subdomains.' },
                        amass_passive_enum: { name: 'External Asset Mapping (OWASP Amass)', whatItDoes: 'Maps externally visible domain assets (runs on Standard/Advanced profiles).' },
                        whatweb_fingerprint: { name: 'Technology Fingerprinting (WhatWeb)', whatItDoes: 'Identifies web server, CMS, and framework technologies.' },
                        testssl_tls_check: { name: 'Deep TLS Audit (testssl.sh)', whatItDoes: 'Tests for weak TLS ciphers, deprecated protocols, and TLS vulnerabilities.' },
                        nuclei_checks: { name: 'Template Vulnerability Scan (Nuclei)', whatItDoes: 'Runs targeted security templates against the approved URL (requires Standard/Advanced).' },
                        wapiti_scan: { name: 'Web Application Scan (Wapiti)', whatItDoes: 'Probes pages for web application flaws like XSS/misconfigurations (requires Active Approval).' },
                        owasp_zap_scan: { name: 'OWASP ZAP Quick Scan', whatItDoes: 'Scans HTTP responses and endpoints for common web security alerts (requires Active Approval).' },
                        nmap_top_ports: { name: 'TCP Port Scan (Nmap Top-100)', whatItDoes: 'Checks whether non-web ports (SSH, DB, FTP) are exposed (requires Nmap Approval).' },
                      };
                      const doneList: string[] = analytics?.whatsMissing?.completedChecks || [];
                      const holes: any[] = analytics?.whatsMissing?.coverageHoles || [];
                      return (
                        <>
                          <div className="step-box" style={{ borderColor: 'rgba(16, 185, 129, 0.35)' }}>
                            <strong style={{ color: '#6ee7b7' }}>What Was Assessed ({analytics?.coverageCounts?.completed ?? doneList.length} checks completed)</strong>
                            <div className="muted" style={{ marginTop: 4 }}>
                              These security areas were actively tested within your approved scope and turned into verified findings.
                            </div>
                            {doneList.length > 0 && (
                              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6, marginTop: 8 }}>
                                {doneList.map((chk) => (
                                  <span key={chk} className="pill status-completed" title={checkLabels[chk]?.whatItDoes || chk}>
                                    {checkLabels[chk]?.name || chk.replace(/_/g, ' ')}
                                  </span>
                                ))}
                              </div>
                            )}
                          </div>

                          {holes.length === 0 ? (
                            <div className="step-box">
                              <strong>No Coverage Holes</strong>
                              <div className="muted">All planned checks in the latest scan profile were executed.</div>
                            </div>
                          ) : (
                            holes.map((h: any) => {
                              const meta = checkLabels[h.check];
                              const needsApproval = String(h.status).includes('approval') || ['wapiti_scan', 'nmap_top_ports', 'owasp_zap_scan', 'nuclei_checks'].includes(h.check);
                              return (
                                <div key={h.check} className="step-box" style={{ borderColor: 'rgba(245, 158, 11, 0.35)' }}>
                                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                                    <strong>{meta?.name || h.check.replace(/_/g, ' ')}</strong>
                                    <span className="pill status-pending">Not Assessed</span>
                                  </div>
                                  <div className="muted" style={{ marginTop: 4 }}>
                                    <b>What it checks:</b> {meta?.whatItDoes || 'Additional security verification check.'}
                                  </div>
                                  <div className="muted" style={{ marginTop: 3 }}>
                                    <b>Why it wasn't tested:</b> {needsApproval ? 'Requires Standard/Advanced profile or explicit Active Scan Approval.' : 'Timed out or returned no data within the scan time limit (never assumed secure).'}
                                  </div>
                                  <div style={{ fontSize: '0.82rem', marginTop: 4, color: '#7dd3fc' }}>
                                    <b>How to cover it:</b>{' '}
                                    {needsApproval
                                      ? 'Go to Websites & Scope, tick Active Scan Approval (or choose Option B1/B2), and re-scan.'
                                      : 'Go to Websites & Scope and click Re-test on this tool.'}
                                  </div>
                                </div>
                              );
                            })
                          )}
                        </>
                      );
                    })()}
                  </div>
                  <div>
                    <h4>Prioritized Fixes (What to Fix First &amp; Why)</h4>
                    {(!analytics?.whatsMissing?.remediationPriorities || analytics.whatsMissing.remediationPriorities.length === 0) ? (
                      <p className="muted">No open prioritized fixes yet.</p>
                    ) : (
                      analytics.whatsMissing.remediationPriorities.map((p: any, i: number) => {
                        const sev = String(p.severity || 'info').toLowerCase();
                        const whyFirst =
                          sev === 'critical'
                            ? 'Fix First (Critical): High likelihood of direct exploitation or severe data/system compromise.'
                            : sev === 'high'
                              ? 'Fix Immediately (High): Significant security weakness that attackers can actively leverage.'
                              : sev === 'medium'
                                ? 'Fix Next (Medium): Weakens transport or browser defense-in-depth; resolve in current sprint.'
                                : sev === 'low'
                                  ? 'Fix After Higher Risks (Low): Minor hardening gap; low standalone impact.'
                                  : 'Fix Last / Review (Info): Informational attack-surface or hygiene improvement.';
                        return (
                          <div key={p.finding_code || i} className="step-box">
                            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                              <strong>Priority #{i + 1} • {p.finding_code || 'FIND'} — {p.title}</strong>
                              <span className={`pill sev-${sev}`}>{sev.toUpperCase()}</span>
                            </div>
                            <div style={{ fontSize: '0.83rem', marginTop: 5, color: sev === 'critical' || sev === 'high' ? '#fca5a5' : sev === 'medium' ? '#fcd34d' : '#cbd5e1' }}>
                              <b>Why Fix First:</b> {whyFirst} {p.potential_impact ? `(${p.potential_impact})` : ''}
                            </div>
                            <div className="muted" style={{ marginTop: 4 }}>
                              <b>Solution:</b> {p.remediation_guidance}
                            </div>
                            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginTop: 8, flexWrap: 'wrap', gap: 6 }}>
                              <span className="muted" style={{ fontSize: '0.8rem' }}>Status: {p.status} | CVSS: {p.cvss_score ?? 'N/A'}</span>
                              <button className="btn" type="button" style={{ padding: '3px 9px', fontSize: '0.8rem' }} onClick={() => setTab('findings')}>
                                Inspect &amp; AI Explain
                              </button>
                            </div>
                          </div>
                        );
                      })
                    )}
                  </div>
                </div>
              </div>
            </>
          )}

          {tab === 'findings' && (
            <div className="grid-2">
              <div className="card" style={{ gridColumn: '1 / -1' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 10 }}>
                  <h3 style={{ margin: 0 }}>Security Findings ({filteredFindings.length})</h3>
                  <button className="btn btn-danger" type="button" onClick={() => void handleClearLast('finding')}>
                    Clear Last Data
                  </button>
                </div>
                <div className="tab-strip">
                  {['all', 'critical', 'high', 'medium', 'low', 'info'].map((s) => (
                    <button key={s} className={`tab-chip ${sevFilter === s ? 'active' : ''}`} onClick={() => setSevFilter(s)}>
                      {s.toUpperCase()}
                    </button>
                  ))}
                  <select
                    className="select"
                    style={{ maxWidth: 210, padding: '4px 10px' }}
                    value={statusFilter}
                    onChange={(e) => setStatusFilter(e.target.value)}
                  >
                    <option value="all">All Statuses</option>
                    <option value="open">open</option>
                    <option value="in-progress">in-progress</option>
                    <option value="fixed-pending-verification">fixed-pending-verification</option>
                    <option value="closed-verified">closed-verified</option>
                  </select>
                  <input
                    className="input"
                    style={{ maxWidth: 240, padding: '4px 10px' }}
                    placeholder="Search ID, title, URL, CWE..."
                    value={findingQuery}
                    onChange={(e) => setFindingQuery(e.target.value)}
                  />
                </div>
                <div className="table-wrap" style={{ maxHeight: 620, overflowY: 'auto' }}>
                  <table style={{ minWidth: 880 }}>
                    <thead style={{ position: 'sticky', top: 0, background: 'var(--bg-card)', zIndex: 1 }}>
                      <tr>
                        <th style={{ width: 95 }}>ID / Rank</th>
                        <th style={{ width: 110 }}>Severity / CVSS</th>
                        <th style={{ minWidth: 260 }}>Vulnerability, Root Cause & Impact</th>
                        <th style={{ minWidth: 200 }}>How to Fix</th>
                        <th style={{ width: 130 }}>Status / Retest</th>
                        <th style={{ width: 100 }}>Action</th>
                      </tr>
                    </thead>
                    <tbody>
                      {filteredFindings.map((f) => (
                        <tr key={f.id}>
                          <td><code>{f.finding_code || 'FIND'}</code><div className="muted">Rank #{f.posture_rank ?? 1}</div></td>
                          <td><span className={`pill sev-${f.severity}`}>{f.severity.toUpperCase()}</span><div className="muted">CVSS {f.cvss_score ?? '—'}</div></td>
                          <td>
                            <strong>{f.title}</strong>
                            <div className="muted">{f.description}</div>
                            <div className="muted" style={{ fontSize: '0.78rem' }}><b>Root Cause:</b> {f.root_cause || '—'} | <b>Impact:</b> {f.potential_impact || '—'}</div>
                            <div className="muted" style={{ fontSize: '0.78rem', wordBreak: 'break-all' }}>{f.affected_url} • {f.cwe_id || f.category}</div>
                          </td>
                          <td className="muted">{f.remediation_guidance}</td>
                          <td><span className={`pill status-${f.status}`}>{f.status}</span><div className="muted">{f.retest_result || 'Not Retested'}</div></td>
                          <td>
                            <button
                              className="btn"
                              onClick={() => {
                                setAiExplanation(null);
                                setRawLayer1(null);
                                void api<any>(`/findings/${f.id}`).then((d) => {
                                  setSelectedFinding(d);
                                  setFindingStatus(d.finding.status);
                                  setFindingRetestResult(d.finding.retest_result || 'Not Retested');
                                  setFindingDev(d.finding.assigned_developer || 'Security Reviewer');
                                  setFindingReviewerNotes(d.finding.reviewer_notes || '');
                                });
                              }}
                            >
                              Inspect All
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>

              {selectedFinding && (
                <div className="card" style={{ gridColumn: '1 / -1' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'start', gap: 10 }}>
                    <div>
                      <span className={`pill sev-${selectedFinding.finding.severity}`}>{selectedFinding.finding.severity.toUpperCase()}</span>{' '}
                      <span className="muted">CVSS: {selectedFinding.finding.cvss_score ?? 'N/A'}</span>
                      <h3 style={{ marginTop: 8 }}>{selectedFinding.finding.title}</h3>
                    </div>
                    <button
                      className="btn btn-primary"
                      type="button"
                      onClick={() => {
                        if (aiExplanation) {
                          setAiExplanation(null);
                          return;
                        }
                        void api<any>(`/findings/${selectedFinding.finding.id}/ai-explain`, { method: 'POST' }).then(setAiExplanation);
                      }}
                    >
                      <Sparkles size={15} /> {aiExplanation ? 'Hide AI Explanation' : 'AI Explain'}
                    </button>
                  </div>
                  <p>{selectedFinding.finding.description}</p>
                  {selectedFinding.finding.potential_impact && (
                    <p className="muted"><strong>Potential Impact:</strong> {selectedFinding.finding.potential_impact}</p>
                  )}

                  <h4>Evidence Artifacts (Layer 2)</h4>
                  {selectedFinding.evidence.map((ev: any) => (
                    <div key={ev.id} style={{ marginBottom: 10 }}>
                      <div className="muted">SHA-256: <code>{ev.sha256_hash.slice(0, 20)}...</code></div>
                      <pre className="code-box">{ev.sanitized_content}</pre>
                    </div>
                  ))}
                  <div style={{ marginBottom: 12 }}>
                    <button
                      className="btn"
                      type="button"
                      onClick={() => void api<any>(`/scan-jobs/${selectedFinding.finding.scan_job_id}/raw`).then((r) => setRawLayer1(r.rawOutput)).catch((e) => setError(e.message))}
                    >
                      View Layer-1 Raw Scanner Output
                    </button>
                    {rawLayer1 && (
                      <div style={{ marginTop: 8 }}>
                        <div className="muted">Layer-1 SHA-256: <code>{rawLayer1.sha256_hash}</code></div>
                        <pre className="code-box">{rawLayer1.raw_json}</pre>
                      </div>
                    )}
                  </div>

                  <form
                    onSubmit={async (e) => {
                      e.preventDefault();
                      await api(`/findings/${selectedFinding.finding.id}`, {
                        method: 'PATCH',
                        body: JSON.stringify({
                          status: findingStatus,
                          retestResult: findingRetestResult,
                          assignedDeveloper: findingDev,
                          reviewerNotes: findingReviewerNotes,
                        }),
                      });
                      setInfo('Finding validation & retest status updated.');
                      await refreshAll();
                    }}
                  >
                    <h4>Validation Status, Retest & Assignment</h4>
                    <div className="form-row">
                      <label>Validation Status</label>
                      <select className="select" value={findingStatus} onChange={(e) => setFindingStatus(e.target.value)}>
                        <option value="open">Open</option>
                        <option value="in-progress">In Progress</option>
                        <option value="fixed-pending-verification">Fixed - Pending Verification</option>
                        <option value="closed-verified">Closed - Verified</option>
                      </select>
                    </div>
                    <div className="form-row">
                      <label>Retest Result</label>
                      <select className="select" value={findingRetestResult} onChange={(e) => setFindingRetestResult(e.target.value)}>
                        <option value="Not Retested">Not Retested</option>
                        <option value="Passed">Passed</option>
                        <option value="Failed">Failed</option>
                      </select>
                    </div>
                    <div className="form-row">
                      <label>Assigned Developer</label>
                      <input className="input" value={findingDev} onChange={(e) => setFindingDev(e.target.value)} />
                    </div>
                    <div className="form-row">
                      <textarea className="textarea" rows={2} value={findingReviewerNotes} onChange={(e) => setFindingReviewerNotes(e.target.value)} placeholder="Reviewer notes..." />
                    </div>
                    <button className="btn btn-primary" type="submit">Save Validation</button>
                  </form>

                  <form
                    style={{ marginTop: 16 }}
                    onSubmit={async (e) => {
                      e.preventDefault();
                      await api(`/findings/${selectedFinding.finding.id}/remediation`, {
                        method: 'POST',
                        body: JSON.stringify({ notes: remediationNotes, requestRetest: retestRequested }),
                      });
                      setInfo('Remediation recorded.');
                      setRemediationNotes('');
                      await refreshAll();
                    }}
                  >
                    <h4>Remediation Update</h4>
                    <div className="form-row">
                      <textarea className="textarea" rows={2} value={remediationNotes} onChange={(e) => setRemediationNotes(e.target.value)} required />
                    </div>
                    <button className="btn" type="submit">Record Remediation</button>
                  </form>

                  {aiExplanation && (
                    <div className="alert alert-info" style={{ marginTop: 16, marginBottom: 0 }}>
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 6 }}>
                        <strong>AI Explanation — {selectedFinding.finding.title}</strong>
                        <button
                          className="btn"
                          type="button"
                          style={{ padding: '2px 8px', fontSize: '0.78rem' }}
                          onClick={() => void api<any>(`/findings/${selectedFinding.finding.id}/ai-explain`, { method: 'POST' }).then(setAiExplanation)}
                        >
                          <RefreshCw size={12} /> Refresh
                        </button>
                      </div>
                      <p style={{ margin: '6px 0' }}><b>Summary:</b> {aiExplanation.summary}</p>
                      <p style={{ margin: '6px 0' }}><b>Root Cause (Why It Occurred):</b> {aiExplanation.rootCause}</p>
                      <p style={{ margin: '6px 0' }}><b>Potential Impact:</b> {aiExplanation.potentialImpact}</p>
                      {aiExplanation.expectedControl && (
                        <p style={{ margin: '6px 0' }}><b>What Should Be There (Expected Control):</b> {aiExplanation.expectedControl}</p>
                      )}
                      <p style={{ margin: '6px 0' }}><b>Conceptual Attack Scenario:</b> {aiExplanation.conceptualAttackScenario}</p>
                      {Array.isArray(aiExplanation.remediationSuggestions) && aiExplanation.remediationSuggestions.length > 0 && (
                        <p style={{ margin: '6px 0' }}><b>Recommended Fix:</b> {aiExplanation.remediationSuggestions.join(' ')}</p>
                      )}
                      {aiExplanation.verificationSteps && (
                        <p style={{ margin: '6px 0' }}><b>How to Verify:</b> {aiExplanation.verificationSteps}</p>
                      )}
                      <div className="muted" style={{ fontSize: '0.8rem', marginTop: 8 }}>{aiExplanation.advisoryNotice}</div>
                    </div>
                  )}
                </div>
              )}
            </div>
          )}

          {tab === 'reports' && (
            <div className="grid-2">
              <div className="card" style={{ gridColumn: '1 / -1' }}>
                <h3>Generate Security Assessment Report – Phase 1</h3>
                {audits.map((a) => (
                  <div key={a.id} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '10px 0', borderBottom: '1px solid var(--border)' }}>
                    <div>
                      <strong>{a.title}</strong>
                      <div className="muted">{a.website_name} • Risk: {a.risk_score}/100 ({a.risk_category})</div>
                    </div>
                    <button
                      className="btn btn-primary"
                      onClick={() =>
                        void api<any>(`/audits/${a.id}/reports`, { method: 'POST' }).then((r) => {
                          setInfo(`Generated Report v${r.version} (SHA-256: ${r.sha256Hash.slice(0, 12)}...)`);
                          setSelectedReport(r.report);
                          return refreshAll();
                        })
                      }
                    >
                      Generate Report
                    </button>
                  </div>
                ))}
              </div>

              <div className="card" style={{ gridColumn: '1 / -1' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 10 }}>
                  <h3 style={{ margin: 0 }}>Saved Reports & Certificates ({reports.length})</h3>
                  <button className="btn btn-danger" type="button" onClick={() => void handleClearLast('report')}>
                    Clear Last Data
                  </button>
                </div>
                <table>
                  <thead>
                    <tr>
                      <th>Report</th>
                      <th>SHA-256 Integrity Hash</th>
                      <th>Download</th>
                    </tr>
                  </thead>
                  <tbody>
                    {reports.map((r) => (
                      <tr key={r.id}>
                        <td><strong>{r.title}</strong><br /><span className="muted">{new Date(r.created_at).toLocaleString()}</span></td>
                        <td><code>{r.sha256_hash}</code></td>
                        <td style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                          <button className="btn btn-primary" onClick={() => window.open(`/api/v1/reports/${r.id}/pdf`, '_blank')}>
                            <Download size={14} /> PDF (Full Details)
                          </button>
                          <button className="btn" onClick={() => void api<any>(`/reports/${r.id}`).then((full) => downloadVulnerabilityListReport(`securescope-vuln-list-v${r.version}.html`, full.report, r.sha256_hash))}>
                            <Download size={14} /> Report (List Only)
                          </button>
                          <button className="btn" onClick={() => void api<any>(`/reports/${r.id}`).then((full) => downloadCertificateHtml(`securescope-certificate-v${r.version}.html`, full.report, r.sha256_hash))}>
                            <Download size={14} /> Security Certificate
                          </button>
                          <button className="btn" onClick={() => void api<any>(`/reports/${r.id}`).then((full) => downloadJson(`securescope-report-v${r.version}.json`, full.report))}>
                            <Download size={14} /> JSON
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              {selectedReport && (
                <div className="card" style={{ gridColumn: '1 / -1' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 10, marginBottom: 10 }}>
                    <h3 style={{ margin: 0 }}>Report Preview — {selectedReport.title}</h3>
                    <button
                      className="btn btn-primary"
                      type="button"
                      onClick={() => {
                        const target = selectedReport.website?.primary_url || selectedReport.website?.domain || 'the target';
                        const fCount = (selectedReport.findings || []).length;
                        const score = selectedReport.riskScoring?.postureScore ?? selectedReport.audit?.risk_score ?? 0;
                        const cat = selectedReport.riskScoring?.riskCategory || selectedReport.audit?.risk_category || 'low';
                        const cov = selectedReport.coverage?.coveragePercent ?? selectedReport.audit?.coverage_percent ?? 0;
                        const topTitles = (selectedReport.findings || []).slice(0, 3).map((x: any) => x.title).join('; ');
                        setReportAiExplain(
                          `AI-Assisted Advisory Explanation (Grounded in Report ${selectedReport.reportId}): This report assesses ${target} with ${fCount} recorded finding(s), a posture risk score of ${score}/100 (${cat}), and ${cov}% applicable check coverage (coverage reflects executed checks, not a security guarantee). ${topTitles ? `Key observed issues include: ${topTitles}.` : 'No validated findings were recorded in this snapshot.'} Prioritize fixing the highest-ranked open items first and run a Retest afterward to verify remediation.`
                        );
                      }}
                    >
                      <Sparkles size={15} /> AI Explain Report
                    </button>
                  </div>
                  {reportAiExplain && (
                    <div className="alert alert-info" style={{ marginBottom: 10 }}>
                      {reportAiExplain}
                    </div>
                  )}
                  <div className="alert alert-info">{selectedReport.attestation}</div>
                  <pre className="code-box">{JSON.stringify(selectedReport, null, 2)}</pre>
                </div>
              )}
            </div>
          )}

          {tab === 'governance' && (
            <div className="card">
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 8, marginBottom: 12 }}>
                <h3 style={{ margin: 0 }}>Notifications ({notifications.length})</h3>
                {notifications.length > 0 && (
                  <div style={{ display: 'flex', gap: 6 }}>
                    <button
                      className="btn"
                      type="button"
                      onClick={() => void api('/notifications/read-all', { method: 'POST' }).then(() => refreshAll())}
                    >
                      Mark All Read
                    </button>
                    <button className="btn btn-danger" type="button" onClick={() => void handleClearLast('notification')}>
                      Clear Last Data
                    </button>
                    <button
                      className="btn btn-danger"
                      type="button"
                      onClick={() => void api('/notifications', { method: 'DELETE' }).then(() => { pushToast('info', 'All notifications cleared.', 'notif-clear', false, true); return refreshAll(); })}
                    >
                      Clear All Notifications
                    </button>
                  </div>
                )}
              </div>
              {notifications.length === 0 ? (
                <p className="muted">No notifications. Completed processes (scans, reviews, reports, purges) appear here.</p>
              ) : (
                notifications.map((n) => (
                  <div key={n.id} style={{ padding: '10px 0', borderBottom: '1px solid var(--border)', display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10 }}>
                    <div>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                        <strong>{n.title}</strong>
                        <span className={`pill status-${n.is_read ? 'completed' : 'pending'}`}>{n.is_read ? 'Read' : 'New'}</span>
                        <span className={`pill sev-${n.severity === 'error' ? 'critical' : n.severity === 'warning' ? 'medium' : 'info'}`}>{n.severity}</span>
                      </div>
                      <div className="muted">{n.message}</div>
                      <div className="muted" style={{ fontSize: '0.78rem', marginTop: 2 }}>
                        <b>How it was done:</b>{' '}
                        {String(n.title).toLowerCase().includes('scan') || String(n.title).toLowerCase().includes('assessment')
                          ? 'Validated URL/DNS/SSRF -> executed passive & approved active scanners -> normalized Layer-1/Layer-2 findings & coverage.'
                          : String(n.title).toLowerCase().includes('report') || String(n.title).toLowerCase().includes('pdf')
                          ? 'Compiled scope, coverage, findings & SHA-256 integrity hash into report artifacts.'
                          : String(n.title).toLowerCase().includes('retest')
                          ? 'Linked retest audit to previous findings and re-ran authorized checks.'
                          : 'Executed via Secure Scope API with activity logging.'}
                      </div>
                      <div className="muted" style={{ fontSize: '0.76rem' }}>{new Date(n.created_at).toLocaleString()}</div>
                    </div>
                    <div style={{ display: 'flex', gap: 6 }}>
                      <button className="btn" type="button" onClick={() => setSelectedNotif(n)}>Details</button>
                      {!n.is_read && (
                        <button className="btn" onClick={() => void api(`/notifications/${n.id}/read`, { method: 'POST' }).then(() => refreshAll())}>Mark Read</button>
                      )}
                    </div>
                  </div>
                ))
              )}
              {selectedNotif && (
                <div className="alert alert-info" style={{ marginTop: 14 }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <strong>Notification Details — {selectedNotif.title}</strong>
                    <button className="btn" type="button" onClick={() => setSelectedNotif(null)}>Close</button>
                  </div>
                  <p style={{ margin: '6px 0' }}><b>Task / Action:</b> {selectedNotif.title}</p>
                  <p style={{ margin: '6px 0' }}><b>What Happened:</b> {selectedNotif.message}</p>
                  <p style={{ margin: '6px 0' }}>
                    <b>How &amp; Pipeline Details:</b>{' '}
                    {String(selectedNotif.title).toLowerCase().includes('scan') || String(selectedNotif.title).toLowerCase().includes('assessment')
                      ? 'Validated target URL, DNS & SSRF rules -> executed passive & approved active scanners -> crawled internal same-origin pages -> normalized Layer-1 raw output & Layer-2 findings.'
                      : String(selectedNotif.title).toLowerCase().includes('report') || String(selectedNotif.title).toLowerCase().includes('pdf')
                      ? 'Compiled scope, coverage %, findings, root causes & SHA-256 integrity hash into PDF & JSON report artifacts.'
                      : String(selectedNotif.title).toLowerCase().includes('retest')
                      ? 'Created linked retest audit against prior findings and queued authorized verification scan.'
                      : 'Executed action through Secure Scope API and recorded immutable audit trail in Activity Logs.'}
                  </p>
                  <p style={{ margin: '4px 0' }}><b>Severity:</b> {selectedNotif.severity} | <b>Time:</b> {new Date(selectedNotif.created_at).toLocaleString()}</p>
                  {selectedNotif.severity === 'error' && (
                    <p style={{ margin: '4px 0', color: '#fecaca' }}><b>Failure Note:</b> Check Scan Jobs on Security Dashboard or Activity Logs for exact target/timeout details.</p>
                  )}
                </div>
              )}
            </div>
          )}

          {tab === 'profile' && (
            <div className="grid-2">
              <div className="card">
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 10 }}>
                  <h3 style={{ margin: 0 }}>User Profile (Module 2)</h3>
                  <button className="btn btn-danger" type="button" onClick={() => void handleClearLast('activity_log')}>
                    Clear Last Data
                  </button>
                </div>
                <form
                  onSubmit={async (e) => {
                    e.preventDefault();
                    await api('/auth/profile', { method: 'PATCH', body: JSON.stringify({ fullName: profileName, jobTitle: profileTitle }) });
                    setInfo('Profile updated.');
                  }}
                >
                  <div className="form-row">
                    <label>Email</label>
                    <input className="input" value={session.user.email} disabled />
                  </div>
                  <div className="form-row">
                    <label>Full Name</label>
                    <input className="input" value={profileName} onChange={(e) => setProfileName(e.target.value)} required />
                  </div>
                  <div className="form-row">
                    <label>Job Title</label>
                    <input className="input" value={profileTitle} onChange={(e) => setProfileTitle(e.target.value)} />
                  </div>
                  <button className="btn btn-primary" type="submit">Update Profile</button>
                </form>
              </div>

              <div className="card">
                <h3>Change Password</h3>
                <form
                  onSubmit={async (e) => {
                    e.preventDefault();
                    await api('/auth/change-password', { method: 'POST', body: JSON.stringify({ currentPassword: currPwd, newPassword: nextPwd }) });
                    setInfo('Password updated.');
                    setCurrPwd('');
                    setNextPwd('');
                  }}
                >
                  <div className="form-row">
                    <label>Current Password</label>
                    <input className="input" type="password" value={currPwd} onChange={(e) => setCurrPwd(e.target.value)} required />
                  </div>
                  <div className="form-row">
                    <label>New Password (min 8 chars)</label>
                    <input className="input" type="password" value={nextPwd} onChange={(e) => setNextPwd(e.target.value)} required />
                  </div>
                  <button className="btn btn-primary" type="submit">Change Password</button>
                </form>
              </div>
            </div>
          )}

          {tab === 'logs' && (
            <div className="card">
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 10, flexWrap: 'wrap', gap: 8 }}>
                <h3 style={{ margin: 0 }}>Activity & Audit Logs</h3>
                <div style={{ display: 'flex', gap: 8 }}>
                  <button className="btn btn-danger" type="button" onClick={() => void handleClearLast('activity_log')}>
                    Delete Only Latest Activity
                  </button>
                  <button
                    className="btn btn-danger"
                    type="button"
                    onClick={() => void api('/activity-logs', { method: 'DELETE' }).then(() => { setInfo('All activity logs deleted.'); return refreshAll(); })}
                  >
                    Delete All Activity
                  </button>
                </div>
              </div>
              <table>
                <thead><tr><th>Timestamp</th><th>Actor</th><th>Action</th><th>Resource</th><th>Details</th><th>Outcome</th></tr></thead>
                <tbody>
                  {logs.map((l) => (
                    <tr key={l.id}>
                      <td className="muted">{new Date(l.created_at).toLocaleString()}</td>
                      <td>{l.actor_email || 'system'}</td>
                      <td><code>{l.action}</code></td>
                      <td>{l.resource_type}</td>
                      <td className="muted" style={{ fontSize: '0.8rem' }}>{l.details_json || '—'}</td>
                      <td><span className={`pill status-${l.outcome === 'success' ? 'completed' : 'denied'}`}>{l.outcome}</span></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          </div>
        </main>
      </div>
    </div>
  );
}
