import assert from 'node:assert/strict';

const BASE = process.env.SECURESCOPE_E2E_URL || 'http://127.0.0.1:4000/api/v1';

async function run() {
  const health = await fetch(`${BASE}/health`);
  assert.equal(health.status, 200, 'API /health should return 200');
  const dash = await fetch(`${BASE}/dashboard`);
  assert.equal(dash.status, 200, 'API /dashboard should return 200');
  const scanners = await fetch(`${BASE}/scanners/status`);
  assert.equal(scanners.status, 200, 'API /scanners/status should return 200');
  console.log('E2E smoke check passed against', BASE);
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
