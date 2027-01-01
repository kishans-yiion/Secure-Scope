import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import crypto from 'node:crypto';

process.env.SECURESCOPE_DB_PATH = ':memory:';

let server: http.Server;
let baseUrl = '';

async function req(path: string, opts: { method?: string; body?: string } = {}) {
  const url = new URL(`${baseUrl}${path}`);
  return new Promise<{ status: number; json: any }>((resolve, reject) => {
    const r = http.request(
      {
        hostname: url.hostname,
        port: Number(url.port),
        path: url.pathname + url.search,
        method: opts.method || 'GET',
        headers: { 'Content-Type': 'application/json' },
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

describe('Phase 2 — Tool Execution Tracking & Tool Catalog', () => {
  before(async () => {
    const { createApp } = await import('../../app.js');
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

  it('returns seeded tool catalog with 14 tools', async () => {
    const res = await req('/tools/catalog');
    assert.equal(res.status, 200);
    assert.ok(Array.isArray(res.json.catalog));
    assert.ok(res.json.catalog.length >= 14);
    assert.ok(res.json.catalog.some((t: any) => t.id === 'nmap' && t.requires_active_approval === 1));
  });

  it('persists and returns tool_executions with attempt history for a scan job', async () => {
    const { db } = await import('../../db/database.js');
    const company = db.prepare('SELECT id FROM companies LIMIT 1').get() as { id: string };
    const jobId = crypto.randomUUID();
    const execId = crypto.randomUUID();
    const now = new Date().toISOString();

    db.prepare(
      `INSERT INTO scan_jobs (id, company_id, audit_id, website_id, authorization_id, target_url, profile, status, requested_by, created_at)
       VALUES (?, ?, 'aud-example', 'w-example', 'auth-example', 'https://example.com', 'basic', 'completed', 'u-solo', ?)`
    ).run(jobId, company.id, now);

    db.prepare(
      `INSERT INTO tool_executions (id, company_id, audit_id, scan_job_id, tool_name, tool_version, execution_order, mode, status, attempt_number, started_at, finished_at, duration_ms, exit_code, created_at)
       VALUES (?, ?, 'aud-example', ?, 'dnspython', '2.6+', 1, 'passive', 'completed', 1, ?, ?, 120, 0, ?)`
    ).run(execId, company.id, jobId, now, now, now);

    db.prepare(
      `INSERT INTO tool_execution_attempts (id, tool_execution_id, attempt_number, status, started_at, finished_at, duration_ms, exit_code, created_at)
       VALUES (?, ?, 1, 'completed', ?, ?, 120, 0, ?)`
    ).run(crypto.randomUUID(), execId, now, now, now);

    const res = await req(`/scan-jobs/${jobId}/tools`);
    assert.equal(res.status, 200);
    assert.equal(res.json.tools.length, 1);
    assert.equal(res.json.tools[0].tool_name, 'dnspython');
    assert.equal(res.json.tools[0].duration_ms, 120);
    assert.equal(res.json.tools[0].attempts.length, 1);
  });
});
