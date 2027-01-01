import assert from 'node:assert/strict';

const BASE = process.env.SECURESCOPE_E2E_URL || 'http://127.0.0.1:4000/api/v1';

async function run() {
  const t0 = Date.now();
  const res = await fetch(`${BASE}/dashboard`);
  const ms = Date.now() - t0;
  assert.equal(res.status, 200);
  assert.ok(ms < 5000, `Expected dashboard response <5000ms, got ${ms}ms`);
  console.log(`Dashboard timing check passed in ${ms}ms`);
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
