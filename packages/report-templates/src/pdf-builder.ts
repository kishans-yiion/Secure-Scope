/**
 * Multi-page PDF 1.4 generator for Secure Scope reports.
 * Includes the 6 required assessment overview fields (Target URL, Overall Status,
 * Authorized Scope, Coverage, Findings Summary, Scan Date), tool execution summary,
 * full vulnerability list, and SHA-256 attestation.
 */
function escapePdfText(input: string): string {
  return input
    .replace(/[^\x20-\x7E]/g, ' ')
    .replace(/\\/g, '\\\\')
    .replace(/\(/g, '\\(')
    .replace(/\)/g, '\\)');
}

function wrapLine(text: string, maxLen = 88): string[] {
  const clean = String(text || '').replace(/\s+/g, ' ').trim();
  if (!clean) return [''];
  const words = clean.split(' ');
  const out: string[] = [];
  let cur = '';
  for (const w of words) {
    if (!cur) {
      cur = w.length > maxLen ? w.slice(0, maxLen) : w;
    } else if (cur.length + 1 + w.length <= maxLen) {
      cur += ' ' + w;
    } else {
      out.push(cur);
      cur = w.length > maxLen ? w.slice(0, maxLen) : w;
    }
  }
  if (cur) out.push(cur);
  return out;
}

function summarizeFindings(findings: any[]): string {
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) {
    const s = String(f?.severity || 'info').toLowerCase();
    if (s in counts) counts[s as keyof typeof counts] += 1;
  }
  return `Total: ${findings.length} (Critical: ${counts.critical}, High: ${counts.high}, Medium: ${counts.medium}, Low: ${counts.low}, Info: ${counts.info})`;
}

export function buildReportPdfBuffer(report: any, sha256Hash: string): Buffer {
  const lines: string[] = [];
  const pushWrapped = (prefix: string, value: string, maxLen = 88) => {
    const wrapped = wrapLine(`${prefix}${value}`, maxLen);
    for (const l of wrapped) lines.push(l);
  };

  const findings = Array.isArray(report.findings) ? report.findings : [];
  const targetUrl = report.targetUrl || report.website?.baseUrl || report.website?.primary_url || report.website?.domain || 'N/A';
  const riskScore = report.riskScore ?? report.riskScoring?.postureScore ?? 0;
  const riskCategory = report.riskCategory || report.riskScoring?.riskCategory || 'Low';
  const overallStatus = report.overallStatus || `${report.overallReview?.rating || 'Assessed'} (${riskCategory} Risk, ${riskScore}/100)`;
  const coveragePct = report.coveragePercent ?? report.coverage?.coveragePercent ?? 0;
  const scanDate = report.scanDate || report.scanJobs?.[0]?.finished_at || report.scanJobs?.[0]?.started_at || report.issueDate || new Date().toISOString();

  const scopeHosts = Array.isArray(report.authorizedScope?.allowedHosts)
    ? report.authorizedScope.allowedHosts.join(', ')
    : (report.website?.domain || targetUrl);
  const authRep = report.authorization?.representative || report.authorizedScope?.representative || 'Reviewer';
  const authRef = report.authorization?.reference || report.authorizedScope?.reference || 'N/A';
  const authorizedScopeStr = `${scopeHosts} (By: ${authRep}, Ref: ${authRef})`;
  const findingsSummaryStr = report.findingsSummary?.summaryText || summarizeFindings(findings);

  lines.push('+--------------------------------------------------------------------------------------+');
  lines.push(`| SECURE SCOPE - ${(report.title || 'SECURITY ASSESSMENT REPORT - PHASE 1').toUpperCase().slice(0, 68).padEnd(68, ' ')} |`);
  lines.push('+--------------------------------------------------------------------------------------+');
  lines.push(`Report ID: ${report.reportId || 'N/A'}   |   Issued At: ${report.issueDate || report.issuedAt || new Date().toISOString()}`);
  lines.push(`Website: ${report.website?.name || report.website?.domain || 'N/A'}   |   Company: ${report.companyName || report.company?.name || 'Single-User Workspace'}`);
  lines.push('');
  lines.push('ASSESSMENT OVERVIEW');
  lines.push('----------------------------------------------------------------------------------------');
  pushWrapped('1. Target URL       : ', targetUrl);
  pushWrapped('2. Overall Status   : ', overallStatus);
  pushWrapped('3. Authorized Scope : ', authorizedScopeStr);
  pushWrapped('4. Coverage         : ', `${coveragePct}%`);
  pushWrapped('5. Findings Summary : ', findingsSummaryStr);
  pushWrapped('6. Scan Date        : ', scanDate);
  if (report.riskMethodology) pushWrapped('Risk Methodology    : ', report.riskMethodology);
  if (report.aiExecutiveSummary) {
    lines.push('');
    lines.push('EXECUTIVE SUMMARY');
    lines.push('----------------------------------------------------------------------------------------');
    pushWrapped('', report.aiExecutiveSummary);
  }
  lines.push('');

  const info = report.targetInfo || null;
  if (info) {
    lines.push('TARGET SYSTEM DETAILS');
    lines.push('----------------------------------------------------------------------------------------');
    lines.push(`HTTP Status: ${info.http_status ?? 'N/A'}   |   TLS: ${info.tls?.protocol || 'N/A'} (${info.tls?.cipher || '-'})`);
    pushWrapped('Resolved IPs: ', (info.resolved_ips || []).join(', ') || 'None');
    pushWrapped('Technologies: ', (info.technologies || []).join(', ') || 'None detected');
    lines.push('');
  }

  let toolLogs: any[] = Array.isArray(report.toolsExecuted) ? report.toolsExecuted : [];
  if (toolLogs.length === 0 && Array.isArray(report.scanJobs) && report.scanJobs[0]?.tools_json) {
    try { toolLogs = JSON.parse(report.scanJobs[0].tools_json); } catch {}
  }
  if (toolLogs.length > 0) {
    lines.push(`TOOLS EXECUTED (${toolLogs.length})`);
    lines.push('----------------------------------------------------------------------------------------');
    for (const t of toolLogs) {
      pushWrapped(`- ${t.tool} [${t.mode || 'passive'} / ${t.status}]: `, t.detail || 'Executed within scope.');
    }
    lines.push('');
  }

  lines.push(`COMPLETE LIST OF VULNERABILITIES & IMPROVEMENTS (${findings.length})`);
  lines.push('========================================================================================');
  if (findings.length === 0) {
    lines.push('No validated vulnerabilities were recorded in this assessment.');
  } else {
    findings.forEach((f: any, idx: number) => {
      lines.push('');
      lines.push(`[${idx + 1}] ${f.finding_code || 'FIND'} | ${String(f.severity || 'info').toUpperCase()} | CVSS: ${f.cvss_score ?? 'N/A'} | Rank #${f.posture_rank ?? idx + 1}`);
      pushWrapped('    Title: ', f.title || 'Security Finding');
      pushWrapped('    Where (Affected URL / CWE): ', `${f.affected_url || 'N/A'} (${f.cwe_id || f.category || 'General'})`);
      pushWrapped('    What Happened: ', f.description || 'Security control gap observed.');
      pushWrapped('    Why It Occurred (Root Cause): ', f.root_cause || 'Missing or misconfigured security header/control.');
      pushWrapped('    Potential Impact / Attack Possibility: ', f.potential_impact || 'May weaken defense-in-depth.');
      pushWrapped('    How to Solve It (Remediation): ', f.remediation_guidance || 'Apply vendor/security best-practice configuration.');
      lines.push(`    Status: ${f.status || 'open'}   |   Retest Result: ${f.retest_result || 'Not Retested'}`);
    });
  }

  lines.push('');
  lines.push('ATTESTATION & INTEGRITY');
  lines.push('========================================================================================');
  lines.push(`SHA-256 Integrity Hash: ${sha256Hash}`);
  const limText = Array.isArray(report.limitations) ? report.limitations.join(' ') : (report.limitations || 'Assessment reflects target state at scan time only; unscanned areas are marked not assessed, never secure.');
  pushWrapped('Limitations: ', limText);
  pushWrapped('Disclaimer: ', report.attestation || 'A generated PDF and attestation do not guarantee a website is secure.');

  const LINES_PER_PAGE = 46;
  const pages: string[][] = [];
  for (let i = 0; i < lines.length; i += LINES_PER_PAGE) {
    pages.push(lines.slice(i, i + LINES_PER_PAGE));
  }
  if (pages.length === 0) pages.push(['Secure Scope Report']);

  const pageCount = pages.length;
  const pageObjNums: number[] = [];
  const objects: string[] = [];

  objects.push('');
  objects.push('');
  objects.push('3 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj');

  let nextObj = 4;
  for (let pIdx = 0; pIdx < pageCount; pIdx++) {
    const pageObjNum = nextObj++;
    const contentObjNum = nextObj++;
    pageObjNums.push(pageObjNum);

    const ops = ['BT', '/F1 9 Tf', '42 758 Td', '13.5 TL'];
    for (const ln of pages[pIdx]) {
      ops.push(`(${escapePdfText(ln)}) Tj T*`);
    }
    ops.push(`(--- Page ${pIdx + 1} of ${pageCount} ---) Tj`);
    ops.push('ET');
    const stream = ops.join('\n');

    objects.push(
      `${pageObjNum} 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents ${contentObjNum} 0 R /Resources << /Font << /F1 3 0 R >> >> >> endobj`
    );
    objects.push(
      `${contentObjNum} 0 obj << /Length ${Buffer.byteLength(stream, 'utf8')} >> stream\n${stream}\nendstream endobj`
    );
  }

  objects[0] = '1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj';
  objects[1] = `2 0 obj << /Type /Pages /Kids [${pageObjNums.map((n) => `${n} 0 R`).join(' ')}] /Count ${pageCount} >> endobj`;

  let pdf = '%PDF-1.4\n';
  const offsets: number[] = [0];
  for (const obj of objects) {
    offsets.push(Buffer.byteLength(pdf, 'utf8'));
    pdf += obj + '\n';
  }
  const xrefPos = Buffer.byteLength(pdf, 'utf8');
  pdf += `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`;
  for (let i = 1; i <= objects.length; i++) {
    pdf += `${String(offsets[i]).padStart(10, '0')} 00000 n \n`;
  }
  pdf += `trailer << /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xrefPos}\n%%EOF\n`;
  return Buffer.from(pdf, 'utf8');
}
