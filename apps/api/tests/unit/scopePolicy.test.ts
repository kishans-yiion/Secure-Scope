import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { canonicalizeUrl, isBlockedIp } from '../../src/services/scopePolicy.js';

describe('Scope Policy Unit Tests', () => {
  it('canonicalizes valid https URLs and extracts canonicalHost', () => {
    const res = canonicalizeUrl('https://Example.COM/path#section');
    assert.equal(res.ok, true);
    assert.equal(res.canonicalHost, 'example.com');
    assert.equal(res.url?.pathname, '/path');
  });

  it('flags private and loopback IPs as blocked', () => {
    assert.equal(isBlockedIp('127.0.0.1'), true);
    assert.equal(isBlockedIp('10.0.0.5'), true);
    assert.equal(isBlockedIp('192.168.1.1'), true);
    assert.equal(isBlockedIp('93.184.216.34'), false);
  });
});
