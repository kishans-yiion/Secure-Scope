import assert from 'node:assert/strict';

const BASE = process.env.SECURESCOPE_E2E_URL || 'http://127.0.0.1:4000/api/v1';

async function run() {
  const res = await fetch(`${BASE}/quick-scan`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url: 'http://127.0.0.1:8080/', authorized: true, profile: 'basic' }),
  });
  assert.ok(res.status === 400 || res.status === 403 || res.status === 422, `Expected SSRF block, got ${res.status}`);
  console.log(`Security SSRF enforcement check passed (${res.status})`);
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
