import { existsSync, readFileSync, statSync } from 'node:fs';

import { decodeJsonSegment } from './codec.js';
import type { ParsedClaims } from '../types.js';

const MAX_INPUT_BYTES = 1_000_000;

export function readInput(argument: string): string {
  const trimmed = argument.trim();
  if (trimmed.length === 0) {
    throw new Error('Pass a compact JWT, a JSON object of claims, or a path to a file containing either.');
  }

  const looksInline = trimmed.startsWith('{') || trimmed.startsWith('eyJ');
  if (!looksInline && trimmed.length < 1024 && existsSync(trimmed) && statSync(trimmed).isFile()) {
    const text = readFileSync(trimmed, 'utf8');
    if (Buffer.byteLength(text) > MAX_INPUT_BYTES) {
      throw new Error(`Input file exceeds 1 MB: ${trimmed}`);
    }
    return text.trim();
  }

  if (Buffer.byteLength(trimmed) > MAX_INPUT_BYTES) {
    throw new Error('Input exceeds 1 MB.');
  }
  return trimmed;
}

export function parseClaimsInput(raw: string): ParsedClaims {
  const text = raw.trim();
  if (text.startsWith('{')) {
    return {
      kind: 'json',
      algorithm: null,
      header: { typ: 'JWT' },
      claims: parseObject(text, 'JSON payload'),
      originalToken: null,
    };
  }

  const parts = text.split('.');
  if (parts.length === 5) {
    throw new Error('This is a JWE (5 segments). pqc-doctor measures JWS compact tokens. Pass the decrypted claims as JSON.');
  }
  if (parts.length !== 3 || parts.some((part) => part.length === 0)) {
    throw new Error('Expected a compact JWT (header.payload.signature) or a JSON object of claims.');
  }

  const headerSegment = parts[0];
  const payloadSegment = parts[1];
  if (headerSegment === undefined || payloadSegment === undefined) {
    throw new Error('Expected a compact JWT (header.payload.signature) or a JSON object of claims.');
  }

  const header = decodeJsonSegment(headerSegment, 'header');
  const claims = decodeJsonSegment(payloadSegment, 'payload');
  const algorithm = typeof header.alg === 'string' ? header.alg : null;
  return { kind: 'jwt', algorithm, header, claims, originalToken: text };
}

function parseObject(text: string, label: string): Record<string, unknown> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new Error(`${label} is not valid JSON.`);
  }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`${label} must be a JSON object.`);
  }
  return parsed as Record<string, unknown>;
}

export function headerWithAlg(base: Record<string, unknown>, alg: string): Record<string, unknown> {
  const typ = typeof base.typ === 'string' ? base.typ : 'JWT';
  return { ...base, alg, typ };
}
