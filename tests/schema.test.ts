import assert from 'node:assert/strict';
import path from 'node:path';
import { test } from 'node:test';

import { scanSchema } from '../src/schema/scan.js';

const root = path.resolve(import.meta.dirname, '..');

test('flags token and key columns that cannot hold ML-DSA material', async () => {
  const report = await scanSchema(path.join(root, 'examples'));
  const columns = report.findings.map((finding) => `${finding.column}:${finding.severity}:${finding.recommendation}`);
  assert.ok(columns.includes('refresh_token:critical:TEXT'));
  assert.ok(columns.includes('access_token:critical:TEXT'));
  assert.ok(columns.includes('signature:critical:TEXT'));
  assert.ok(columns.includes('public_key:critical:TEXT'));
  assert.ok(columns.includes('cert:critical:TEXT'));
  assert.ok(columns.includes('session_token:warning:VARCHAR(8192)'));
  assert.ok(columns.includes('refreshToken:critical:TEXT'));
  assert.equal(report.findings.some((finding) => finding.column === 'user_agent'), false);
  assert.equal(report.findings.some((finding) => finding.column === 'userAgent'), false);
  assert.equal(report.findings.some((finding) => finding.column === 'session_id'), false);
  assert.equal(report.findings.some((finding) => finding.column === 'legacy_jwt'), false);
  assert.equal(report.findings.some((finding) => finding.column === 'notes'), false);
  assert.equal(report.critical > 0, true);
});

test('reads Drizzle and TypeORM declarations, including multiline columns', async () => {
  const report = await scanSchema(path.join(root, 'tests/fixtures'));
  const names = report.findings.map((finding) => finding.column);
  assert.ok(names.includes('refresh_token'));
  assert.ok(names.includes('signature'));
  assert.ok(names.includes('refreshToken'));
  assert.ok(names.includes('public_key'));
  assert.equal(names.includes('user_agent'), false);
  assert.equal(names.includes('amount'), false);
});
