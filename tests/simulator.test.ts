import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import path from 'node:path';
import { test } from 'node:test';

import { decodeBase64Url } from '../src/crypto/codec.js';
import { parseClaimsInput } from '../src/crypto/jwt.js';
import { simulatePqcTokens } from '../src/crypto/pqc-simulator.js';
import { DSA } from '../src/crypto/sizes.js';
import { BROWSER_COOKIE_BYTES } from '../src/limits.js';
import { SAMPLE_CLAIMS } from '../src/sample.js';

const seed = new Uint8Array(32).fill(7);

test('mints verified ML-DSA signatures at the FIPS 204 sizes', () => {
  assert.equal(DSA['ML-DSA-44'].lengths.signature, 2420);
  assert.equal(DSA['ML-DSA-65'].lengths.signature, 3309);
  assert.equal(DSA['ML-DSA-87'].lengths.signature, 4627);
  assert.equal(DSA['ML-DSA-65'].lengths.publicKey, 1952);

  const report = simulatePqcTokens(JSON.stringify(SAMPLE_CLAIMS), { seed });
  const es256 = required(report, 'es256');
  const pure = required(report, 'ml-dsa-65');
  const hybrid = required(report, 'hybrid-ml-dsa-65');

  assert.equal(es256.parts.signatureRawBytes, 64);
  assert.equal(es256.verified, true);
  assert.equal(pure.parts.signatureRawBytes, 3309);
  assert.equal(pure.parts.publicKeyRawBytes, 1952);
  assert.equal(hybrid.parts.signatureRawBytes, 64 + 3309);
  assert.equal(hybrid.verified, true);
  assert.equal(report.kem.verified, true);
  assert.equal(report.kem.encapsulationKeyBytes, 1184);
  assert.equal(report.kem.ciphertextBytes, 1088);
  assert.equal(report.kem.sharedSecretBytes, 32);

  assert.equal(es256.findings.some((item) => item.severity === 'critical'), false);
  assert.equal(
    hybrid.findings.some((item) => item.id === 'browser-cookie' && item.severity === 'critical'),
    true,
  );
  assert.ok(hybrid.transport.cookiePairBytes > BROWSER_COOKIE_BYTES);
  assert.ok(hybrid.transport.tokenBytes > es256.transport.tokenBytes * 5);
  assert.equal(report.ok, false);
});

test('a fixed seed repeats the ML-DSA signature and keeps hybrid sizes stable', () => {
  const left = simulatePqcTokens(JSON.stringify(SAMPLE_CLAIMS), { seed });
  const right = simulatePqcTokens(JSON.stringify(SAMPLE_CLAIMS), { seed });
  assert.equal(required(left, 'ml-dsa-65').token, required(right, 'ml-dsa-65').token);

  const leftHybrid = required(left, 'hybrid-ml-dsa-65');
  const rightHybrid = required(right, 'hybrid-ml-dsa-65');
  assert.equal(leftHybrid.transport.tokenBytes, rightHybrid.transport.tokenBytes);
  const leftSignature = decodeBase64Url(leftHybrid.token.split('.')[2] ?? '');
  const rightSignature = decodeBase64Url(rightHybrid.token.split('.')[2] ?? '');
  assert.equal(leftSignature.length, 64 + 3309);
  assert.deepEqual(leftSignature.subarray(64), rightSignature.subarray(64));
});

test('preserves claims from a compact JWT and rejects JWE', () => {
  const minted = required(simulatePqcTokens(JSON.stringify({ sub: 'abc' }), { seed }), 'es256');
  const parsed = parseClaimsInput(minted.token);
  assert.equal(parsed.kind, 'jwt');
  assert.equal(parsed.claims.sub, 'abc');
  const again = simulatePqcTokens(minted.token, { seed });
  assert.equal(again.input.originalBytes, minted.transport.tokenBytes);
  assert.throws(() => parseClaimsInput('a.b.c.d.e'), /JWE/);
});

test('the jwt command exits 1 and prints JSON when a hybrid cookie cannot fit', () => {
  const root = path.resolve(import.meta.dirname, '..');
  const result = spawnSync(
    process.execPath,
    ['--import', 'tsx', 'src/cli.ts', 'jwt', 'examples/payload.json', '--json'],
    { cwd: root, encoding: 'utf8' },
  );
  assert.equal(result.status, 1, result.stderr);
  const report = JSON.parse(result.stdout) as { critical: number; command: string; ok: boolean };
  assert.equal(report.command, 'jwt');
  assert.equal(report.ok, false);
  assert.ok(report.critical >= 1);
});

function required(report: ReturnType<typeof simulatePqcTokens>, id: string) {
  const profile = report.profiles.find((item) => item.id === id);
  assert.ok(profile, `missing profile ${id}`);
  return profile;
}
