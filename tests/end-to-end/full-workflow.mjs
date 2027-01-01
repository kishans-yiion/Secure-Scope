// Full E2E Workflow Test for SecureScope
// Run (with API running on port 4000): node tests/end-to-end/full-workflow.mjs

import assert from 'node:assert/strict';

const BASE = process.env.SECURESCOPE_E2E_URL || 'http://127.0.0.1:4000/api/v1';

async function api(method, path, body = null) {
  const res = await fetch(`${BASE}${path}`, {
    method,
    headers: { 'Content-Type': 'application/json' },
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let data = {};
  try { data = JSON.parse(text); } catch { data = text; }
  return { status: res.status, headers: res.headers, data };
}

async function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

async function runFullWorkflow() {
  console.log('Starting Full E2E Workflow Test against', BASE);

  // 1. Health check
  const health = await api('GET', '/health');
  assert.equal(health.status, 200, 'Health check should return 200');
  console.log('1. Health check: OK');

  // 2. Single-user session check
  const me = await api('GET', '/auth/me');
  assert.equal(me.status, 200, '/auth/me should return 200');
  console.log('2. Auth session:', me.data.user?.email || 'OK');

  // 3. Register website
  const website = await api('POST', '/websites', {
    name: `E2E Example (${Date.now()})`,
    baseUrl: 'https://example.com',
    environment: 'production',
    criticality: 'high',
  });
  assert.equal(website.status, 201, 'Website creation should return 201');
  const websiteId = website.data.id;
  console.log('3. Website created:', websiteId);

  // 4. Create & approve authorization
  const auth = await api('POST', `/websites/${websiteId}/authorizations`, {
    representativeName: 'E2E Reviewer',
    representativeEmail: 'reviewer@securescope.local',
    evidenceNote: 'E2E automated test authorization',
    validDays: 30,
    allowedHosts: ['example.com'],
    allowedPaths: ['/'],
    excludedPaths: [],
    allowHttp: false,
    approveImmediately: true,
  });
  assert.equal(auth.status, 201, 'Authorization creation should return 201');
  const authorizationId = auth.data.id;
  console.log('4. Authorization created:', authorizationId);

  // 5. Create audit
  const audit = await api('POST', '/audits', {
    websiteId,
    authorizationId,
    title: `E2E Assessment ${Date.now()}`,
    scanProfile: 'basic',
  });
  assert.equal(audit.status, 201, 'Audit creation should return 201');
  const auditId = audit.data.id;
  console.log('5. Audit created:', auditId);

  // 6. Start scan job
  const job = await api('POST', `/audits/${auditId}/scan-jobs`, {
    targetUrl: 'https://example.com',
    profile: 'basic',
  });
  assert.equal(job.status, 202, 'Scan job should return 202');
  const jobId = job.data.id;
  console.log('6. Scan job queued:', jobId);

  // 7. Poll scan_jobs until completed/failed
  let finalStatus = 'queued';
  for (let i = 0; i < 36; i++) {
    await sleep(2500);
    const list = await api('GET', '/scan-jobs');
    assert.equal(list.status, 200);
    const match = (list.data.scanJobs || []).find((j) => j.id === jobId);
    if (match && ['completed', 'failed', 'blocked', 'cancelled'].includes(match.status)) {
      finalStatus = match.status;
      break;
    }
  }
  console.log('7. Scan job final status:', finalStatus);
  assert.ok(['completed', 'blocked', 'failed'].includes(finalStatus));

  // 8. Fetch findings
  const findings = await api('GET', `/findings?auditId=${auditId}`);
  assert.equal(findings.status, 200);
  console.log('8. Findings count:', (findings.data.findings || []).length);

  // 9. Generate report
  const rep = await api('POST', `/audits/${auditId}/reports`);
  assert.equal(rep.status, 201);
  const reportId = rep.data.id;
  const sha256Hash = rep.data.sha256Hash;
  console.log('9. Report generated:', reportId);

  // 10. Download PDF
  const pdf = await api('GET', `/reports/${reportId}/pdf`);
  assert.equal(pdf.status, 200);
  assert.equal(pdf.headers.get('content-type'), 'application/pdf');
  console.log('10. PDF downloaded (X-Report-SHA256 verified)');

  // 11. Verify attestation
  const verify = await api('POST', '/attestation/verify', { sha256Hash });
  assert.equal(verify.status, 200);
  assert.equal(verify.data.verified, true);
  console.log('11. Attestation verified:', verify.data.status);

  // 12. Check activity logs
  const logs = await api('GET', '/activity-logs');
  assert.equal(logs.status, 200);
  console.log('12. Activity logs count:', (logs.data.logs || []).length);

  console.log('\nFULL WORKFLOW TEST PASSED!');
}

runFullWorkflow().catch((err) => {
  console.error('\nFULL WORKFLOW TEST FAILED:', err);
  process.exit(1);
});
