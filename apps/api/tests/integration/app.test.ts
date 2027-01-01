process.env.SECURESCOPE_DB_PATH = ':memory:';
import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { canonicalizeUrl, isBlockedIp } from '../../src/services/scopePolicy.js';

let server: http.Server;
let baseUrl = '';

async function req(path: string, opts: { method?: string; body?: string; headers?: Record<string, string> } = {}) {
  const url = new URL(`${baseUrl}${path}`);
  return new Promise<{ status: number; json: any }>((resolve, reject) => {
    const r = http.request(
      {
        hostname: url.hostname,
        port: Number(url.port),
        path: url.pathname + url.search,
        method: opts.method || 'GET',
        headers: { 'Content-Type': 'application/json', ...(opts.headers || {}) },
      },
      (res) => {
        let data = '';
        res.on('data', (c) => (data += c));
        res.on('end', () => {
          let json = {};
          try { json = JSON.parse(data); } catch {}
          resolve({ status: res.statusCode || 500, json });
        });
      }
    );
    r.on('error', reject);
    if (opts.body) r.write(opts.body);
    r.end();
  });
}

describe('Secure Scope — Single-User Full Review & Security Controls', () => {
  before(async () => {
    const { createApp } = await import('../../src/app.js');
    const app = createApp();
    await new Promise<void>((resolve) => {
      server = app.listen(0, '127.0.0.1', () => {
        const addr = server.address();
        if (typeof addr === 'object' && addr) {
          baseUrl = `http://127.0.0.1:${addr.port}/api/v1`;
        }
        resolve();
      });
    });
  });

  after(() => {
    server?.close();
  });

  it('blocks loopback, private, cloud metadata IPs and embedded credentials', () => {
    assert.equal(isBlockedIp('127.0.0.1'), true);
    assert.equal(isBlockedIp('10.0.0.5'), true);
    assert.equal(isBlockedIp('169.254.169.254'), true);
    assert.equal(isBlockedIp('192.168.1.10'), true);
    assert.equal(isBlockedIp('::1'), true);
    assert.equal(isBlockedIp('8.8.8.8'), false);
    assert.equal(canonicalizeUrl('https://user:pass@example.com').ok, false);
    assert.equal(canonicalizeUrl('http://example.com', false).ok, false);
  });

  it('allows single user direct access to dashboard, websites, audits, and profile', async () => {
    const me = await req('/auth/me');
    assert.equal(me.status, 200);
    assert.equal(me.json.user.id, 'u-solo');

    const dash = await req('/dashboard');
    assert.equal(dash.status, 200);

    const review = await req('/audits/aud-example/review', {
      method: 'PATCH',
      body: JSON.stringify({ overallRating: 'Moderate Risk', overallReviewNotes: 'Single-user full review saved.' }),
    });
    assert.equal(review.status, 200);
  });

  it('blocks out-of-scope scan targets even in single-user mode', async () => {
    const outOfScope = await req('/audits/aud-example/scan-jobs', {
      method: 'POST',
      body: JSON.stringify({ targetUrl: 'https://evil-unrelated.com' }),
    });
    assert.equal(outOfScope.status, 403);
    assert.equal(outOfScope.json.error.code, 'SCOPE_OR_AUTH_BLOCKED');
  });

  it('generates Phase 1 report, verifies SHA-256 hash, and creates linked retest', async () => {
    const rep = await req('/audits/aud-example/reports', { method: 'POST' });
    assert.equal(rep.status, 201);
    assert.equal(rep.json.report.title, 'Security Assessment Report – Phase 1');
    assert.ok(rep.json.report.targetUrl);
    assert.ok(rep.json.report.overallStatus);
    assert.ok(rep.json.report.authorizedScope);
    assert.equal(typeof rep.json.report.coveragePercent, 'number');
    assert.ok(rep.json.report.findingsSummary);
    assert.ok(rep.json.report.scanDate);

    const verify = await req('/reports/verify', {
      method: 'POST',
      body: JSON.stringify({ sha256Hash: rep.json.sha256Hash }),
    });
    assert.equal(verify.status, 200);
    assert.equal(verify.json.verified, true);
    assert.equal(verify.json.status, 'VERIFIED_INTACT');

    const attVerify = await req('/attestation/verify', {
      method: 'POST',
      body: JSON.stringify({ sha256Hash: rep.json.sha256Hash }),
    });
    assert.equal(attVerify.status, 200);
    assert.equal(attVerify.json.verified, true);

    const pdfRes = await new Promise<{ status: number; headers: http.IncomingHttpHeaders; body: string }>((resolve, reject) => {
      const u = new URL(`${baseUrl}/reports/${rep.json.id}/pdf`);
      http.get({ hostname: u.hostname, port: Number(u.port), path: u.pathname }, (res) => {
        let body = '';
        res.on('data', (c) => (body += c));
        res.on('end', () => resolve({ status: res.statusCode || 500, headers: res.headers, body }));
      }).on('error', reject);
    });
    assert.equal(pdfRes.status, 200);
    assert.equal(pdfRes.headers['content-type'], 'application/pdf');
    assert.equal(pdfRes.headers['x-report-sha256'], rep.json.sha256Hash);
    assert.ok(pdfRes.headers['x-pdf-sha256']);
    assert.ok(pdfRes.body.startsWith('%PDF-1.4'));

    const retest = await req('/audits/aud-example/retest', { method: 'POST' });
    assert.equal(retest.status, 201);
    assert.equal(retest.json.parentAuditId, 'aud-example');

    const clearLastAudit = await req('/clear-last', { method: 'POST', body: JSON.stringify({ scope: 'audit' }) });
    assert.equal(clearLastAudit.status, 200);
    assert.equal(clearLastAudit.json.deleted, 1);

    const activeGate = await req('/quick-scan', {
      method: 'POST',
      body: JSON.stringify({ url: 'https://example.com', profile: 'standard', authorizedConfirmed: true, activeScanApproved: false }),
    });
    assert.equal(activeGate.status, 403);
    assert.equal(activeGate.json.error.code, 'ACTIVE_APPROVAL_REQUIRED');

    const analytics = await req('/analytics');
    assert.equal(analytics.status, 200);
    assert.ok(analytics.json.coverageCounts);
    assert.ok(analytics.json.whatsMissing);

    const notifsBefore = await req('/notifications');
    assert.equal(notifsBefore.status, 200);
    assert.ok(notifsBefore.json.notifications.length > 0);

    const cleared = await req('/notifications', { method: 'DELETE' });
    assert.equal(cleared.status, 200);
    assert.equal(cleared.json.ok, true);

    const notifsAfter = await req('/notifications');
    assert.equal(notifsAfter.json.notifications.length, 0);

    const reset = await req('/dashboard/reset', { method: 'POST' });
    assert.equal(reset.status, 200);
    assert.equal(reset.json.ok, true);

    const dashAfter = await req('/dashboard');
    assert.equal(dashAfter.json.counts.websites, 0);
    assert.equal(dashAfter.json.counts.audits, 0);
  });
});
