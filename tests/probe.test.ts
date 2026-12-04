import assert from 'node:assert/strict';
import { createServer, type Server } from 'node:http';
import { test } from 'node:test';

import { probeEndpoint } from '../src/probe/runner.js';

const LIMIT = 1500;

test('reports the exact authorization line where the server returns 431', async () => {
  const server = await listen(LIMIT);
  try {
    const address = server.address();
    if (address === null || typeof address === 'string') throw new Error('Expected a TCP port.');
    const report = await probeEndpoint(`http://127.0.0.1:${address.port}/api/health`, {
      maxBytes: 2048,
      timeoutMs: 2000,
      headers: ['authorization'],
      comparedAgainst: 'test fixtures',
      references: [
        {
          id: 'hybrid-ml-dsa-65',
          label: 'ES256+ML-DSA-65',
          authorizationLineBytes: 1800,
          cookieLineBytes: 1800,
          signatureLineBytes: 1800,
        },
        {
          id: 'es256',
          label: 'ES256',
          authorizationLineBytes: 200,
          cookieLineBytes: 200,
          signatureLineBytes: 200,
        },
      ],
    });

    const authorization = report.headers.find((header) => header.kind === 'authorization');
    assert.ok(authorization);
    assert.equal(authorization.highestPass, LIMIT);
    assert.equal(authorization.lowestFail, LIMIT + 1);
    assert.equal(authorization.failStatus, 431);
    assert.equal(report.baselineStatus, 200);
    assert.equal(report.comparisons.find((item) => item.profileId === 'hybrid-ml-dsa-65')?.verdict, 'break');
    assert.equal(report.comparisons.find((item) => item.profileId === 'es256')?.verdict, 'fit');
    assert.equal(report.ok, false);
  } finally {
    await new Promise<void>((resolve, reject) => server.close((error) => (error ? reject(error) : resolve())));
  }
});

function listen(limit: number): Promise<Server> {
  const server = createServer((request, response) => {
    const authorization = request.headers.authorization ?? '';
    const line = Buffer.byteLength(`authorization: ${authorization}\r\n`);
    if (line > limit) {
      response.writeHead(431, { 'content-type': 'text/plain' });
      response.end('Request Header Fields Too Large');
      return;
    }
    response.writeHead(200, { 'content-type': 'application/json' });
    response.end('{"ok":true}');
  });
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve(server));
  });
}
