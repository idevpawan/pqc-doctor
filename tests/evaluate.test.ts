import assert from 'node:assert/strict';
import { test } from 'node:test';

import { evaluateTransport } from '../src/evaluate.js';
import type { TokenTransport } from '../src/types.js';

function transport(overrides: Partial<TokenTransport> = {}): TokenTransport {
  return {
    tokenBytes: 400,
    cookiePairBytes: 408,
    setCookieLineBytes: 460,
    cookieLineBytes: 430,
    authorizationLineBytes: 430,
    ...overrides,
  };
}

test('a 5 KB cookie fails the browser limit and stays under the Nginx buffer', () => {
  const findings = evaluateTransport('ES256+ML-DSA-65', transport({
    tokenBytes: 5_000,
    cookiePairBytes: 5_008,
    cookieLineBytes: 5_030,
    authorizationLineBytes: 5_022,
  }));
  assert.equal(findings.some((item) => item.id === 'browser-cookie' && item.severity === 'critical'), true);
  assert.equal(findings.some((item) => item.id === 'nginx-header'), false);
});

test('an Authorization line over 8 KB fails Nginx and stays under the 16 KB block limits', () => {
  const findings = evaluateTransport('fat hybrid', transport({
    tokenBytes: 9_000,
    cookiePairBytes: 9_008,
    cookieLineBytes: 9_030,
    authorizationLineBytes: 9_040,
  }));
  assert.equal(findings.some((item) => item.id === 'browser-cookie' && item.severity === 'critical'), true);
  assert.equal(findings.some((item) => item.id === 'nginx-header' && item.severity === 'critical'), true);
  assert.equal(findings.some((item) => item.id === 'aws-alb' && item.severity === 'critical'), false);
});

test('a classical token under every published limit has no findings', () => {
  assert.deepEqual(evaluateTransport('ES256', transport()), []);
});
