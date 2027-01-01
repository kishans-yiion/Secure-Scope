import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { canonicalizeUrl, isBlockedIp } from '../../src/services/scopePolicy.js';

describe('SSRF & Unsafe Target Security Tests', () => {
  it('blocks cloud metadata, loopback, IPv6 ULA, and link-local addresses', () => {
    for (const ip of ['127.0.0.1', '169.254.169.254', '10.1.2.3', '172.16.0.1', '::1', 'fc00::1']) {
      assert.equal(isBlockedIp(ip), true, `Expected ${ip} to be blocked`);
    }
  });

  it('rejects embedded credentials and non-http schemes', () => {
    assert.equal(canonicalizeUrl('https://user:pass@example.com/').ok, false);
    assert.equal(canonicalizeUrl('file:///etc/passwd').ok, false);
    assert.equal(canonicalizeUrl('javascript:alert(1)').ok, false);
  });
});
