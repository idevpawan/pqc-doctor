import assert from 'node:assert/strict';
import { test } from 'node:test';

import { probeEndpoint } from '../src/probe/runner.js';
import { classifyHost, normalizeTarget } from '../src/probe/target.js';

test('classifies loopback, private, public, and metadata hosts', () => {
  assert.equal(classifyHost('localhost'), 'local');
  assert.equal(classifyHost('127.0.0.1'), 'local');
  assert.equal(classifyHost('10.0.0.8'), 'local');
  assert.equal(classifyHost('192.168.1.9'), 'local');
  assert.equal(classifyHost('172.16.0.4'), 'local');
  assert.equal(classifyHost('::1'), 'local');
  assert.equal(classifyHost('example.com'), 'public');
  assert.equal(classifyHost('169.254.169.254'), 'metadata');
  assert.equal(classifyHost('metadata.google.internal'), 'metadata');
});

test('adds http to a bare local address and refuses credentials', () => {
  assert.equal(normalizeTarget('localhost:3000/api/health').href, 'http://localhost:3000/api/health');
  assert.throws(() => normalizeTarget('http://user:pass@localhost/'), /credentials/);
  assert.throws(() => normalizeTarget('ftp://localhost/'), /http and https/);
});

test('refuses public hosts and metadata addresses before any request', async () => {
  await assert.rejects(() => probeEndpoint('https://example.com/health'), /Refusing public host/);
  await assert.rejects(
    () => probeEndpoint('http://169.254.169.254/latest/meta-data', { allowRemote: true, timeoutMs: 200 }),
    /metadata/,
  );
});
