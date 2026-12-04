import { randomBytes } from '@noble/post-quantum/utils.js';

import { evaluateTransport } from '../evaluate.js';
import { assertCookieName, concatBytes, equalBytes, headerLineBytes, utf8, utf8Length } from '../format.js';
import { VERSION } from '../version.js';
import type { JwtReport, KemMaterial, TokenProfile, TokenTransport } from '../types.js';
import { decodeBase64Url, encodeBase64Url } from './codec.js';
import { ES256_SIGNATURE_BYTES, generateEs256KeyPair, signEs256, verifyEs256, type Es256KeyPair } from './classical.js';
import { headerWithAlg, parseClaimsInput } from './jwt.js';
import { DSA, DSA_ALGORITHMS, DSA_LENGTHS, KEM_768, MEASUREMENT, type DsaAlgorithm } from './sizes.js';

const SET_COOKIE_ATTRIBUTES = 'HttpOnly; Secure; Path=/; SameSite=Lax';

export interface SimulateOptions {
  /** 32-byte ML-DSA seed. Signing uses deterministic ML-DSA (`extraEntropy: false`). */
  seed?: Uint8Array;
  cookieName?: string;
}

interface MintedSignature {
  raw: Uint8Array;
  publicKey: Uint8Array;
}

/**
 * Mint a classical ES256 token, pure ML-DSA tokens, and concatenated hybrid
 * tokens over the same claims. Every token is verified before it is measured.
 * ML-DSA signature length is fixed for a parameter set, so the byte counts do
 * not depend on the random key.
 */
export function simulatePqcTokens(raw: string, options: SimulateOptions = {}): JwtReport {
  const cookieName = assertCookieName(options.cookieName ?? 'session');
  const seed = options.seed ?? randomBytes(32);
  if (seed.length !== 32) {
    throw new Error('Seed must be 32 bytes.');
  }

  const parsed = parseClaimsInput(raw);
  const es256 = generateEs256KeyPair();
  const dsaKeys = new Map<DsaAlgorithm, ReturnType<(typeof DSA)[DsaAlgorithm]['keygen']>>();
  for (const algorithm of DSA_ALGORITHMS) {
    dsaKeys.set(algorithm, DSA[algorithm].keygen(seed));
  }

  const profiles: TokenProfile[] = [];
  if (parsed.originalToken) {
    profiles.push(measureOriginal(parsed.originalToken, parsed.algorithm, cookieName));
  }

  profiles.push(
    mintProfile({
      id: 'es256',
      label: 'ES256',
      algorithm: 'ES256',
      kind: 'classical',
      header: headerWithAlg(parsed.header, 'ES256'),
      claims: parsed.claims,
      cookieName,
      signature: () => signClassical(signingMessage(headerWithAlg(parsed.header, 'ES256'), parsed.claims), es256),
    }),
  );

  for (const algorithm of DSA_ALGORITHMS) {
    const keys = requiredKeys(dsaKeys, algorithm);
    profiles.push(
      mintProfile({
        id: slug(algorithm),
        label: algorithm,
        algorithm,
        kind: 'pqc',
        header: headerWithAlg(parsed.header, algorithm),
        claims: parsed.claims,
        cookieName,
        signature: () => signDsa(algorithm, signingMessage(headerWithAlg(parsed.header, algorithm), parsed.claims), keys),
      }),
    );
  }

  for (const algorithm of DSA_ALGORITHMS) {
    const keys = requiredKeys(dsaKeys, algorithm);
    const hybridAlg = `ES256+${algorithm}`;
    profiles.push(
      mintProfile({
        id: `hybrid-${slug(algorithm)}`,
        label: hybridAlg,
        algorithm: hybridAlg,
        kind: 'hybrid',
        header: headerWithAlg(parsed.header, hybridAlg),
        claims: parsed.claims,
        cookieName,
        signature: () => {
          const message = signingMessage(headerWithAlg(parsed.header, hybridAlg), parsed.claims);
          const classical = signClassical(message, es256);
          const pqc = signDsa(algorithm, message, keys);
          const raw = concatBytes([classical.raw, pqc.raw]);
          const esPart = raw.subarray(0, ES256_SIGNATURE_BYTES);
          const pqcPart = raw.subarray(ES256_SIGNATURE_BYTES);
          const verified =
            verifyEs256(esPart, message, es256) &&
            DSA[algorithm].verify(pqcPart, message, keys.publicKey);
          if (!verified) {
            throw new Error(`${hybridAlg} hybrid self-check failed.`);
          }
          if (raw.length !== ES256_SIGNATURE_BYTES + DSA_LENGTHS[algorithm].signature) {
            throw new Error(`${hybridAlg} signature length did not match FIPS 204.`);
          }
          return { raw, publicKey: pqc.publicKey };
        },
      }),
    );
  }

  const kem = measureKem();
  const findings = profiles.flatMap((profile) => profile.findings);
  const critical = findings.filter((item) => item.severity === 'critical').length;
  const warnings = findings.filter((item) => item.severity === 'warning').length;

  return {
    tool: 'pqc-doctor',
    version: VERSION,
    command: 'jwt',
    ok: critical === 0,
    critical,
    warnings,
    cookieName,
    input: {
      ...parsed,
      originalBytes: parsed.originalToken ? utf8Length(parsed.originalToken) : null,
    },
    baselineId: 'es256',
    profiles,
    kem,
    measurement: MEASUREMENT,
  };
}

function requiredKeys(
  keys: Map<DsaAlgorithm, ReturnType<(typeof DSA)[DsaAlgorithm]['keygen']>>,
  algorithm: DsaAlgorithm,
): ReturnType<(typeof DSA)[DsaAlgorithm]['keygen']> {
  const found = keys.get(algorithm);
  if (!found) throw new Error(`Missing ${algorithm} key pair.`);
  return found;
}

function slug(algorithm: DsaAlgorithm): string {
  return algorithm.toLowerCase();
}

function signingMessage(header: Record<string, unknown>, claims: Record<string, unknown>): Uint8Array {
  const encodedHeader = encodeBase64Url(utf8(JSON.stringify(header)));
  const encodedPayload = encodeBase64Url(utf8(JSON.stringify(claims)));
  return utf8(`${encodedHeader}.${encodedPayload}`);
}

function signClassical(message: Uint8Array, keys: Es256KeyPair): MintedSignature {
  const raw = signEs256(message, keys);
  if (!verifyEs256(raw, message, keys)) {
    throw new Error('ES256 self-check failed.');
  }
  return { raw, publicKey: new Uint8Array() };
}

function signDsa(
  algorithm: DsaAlgorithm,
  message: Uint8Array,
  keys: ReturnType<(typeof DSA)[DsaAlgorithm]['keygen']>,
): MintedSignature {
  const signature = DSA[algorithm].sign(message, keys.secretKey, { extraEntropy: false });
  if (!DSA[algorithm].verify(signature, message, keys.publicKey)) {
    throw new Error(`${algorithm} self-check failed.`);
  }
  if (signature.length !== DSA_LENGTHS[algorithm].signature) {
    throw new Error(
      `${algorithm} signature was ${signature.length} bytes, expected ${DSA_LENGTHS[algorithm].signature}.`,
    );
  }
  return { raw: signature, publicKey: keys.publicKey };
}

interface MintArgs {
  id: string;
  label: string;
  algorithm: string;
  kind: TokenProfile['kind'];
  header: Record<string, unknown>;
  claims: Record<string, unknown>;
  cookieName: string;
  signature: () => MintedSignature;
}

function mintProfile(args: MintArgs): TokenProfile {
  const headerJson = JSON.stringify(args.header);
  const payloadJson = JSON.stringify(args.claims);
  const headerPart = encodeBase64Url(utf8(headerJson));
  const payloadPart = encodeBase64Url(utf8(payloadJson));
  const minted = args.signature();
  const token = `${headerPart}.${payloadPart}.${encodeBase64Url(minted.raw)}`;
  const transport = measureTransport(token, args.cookieName);
  return {
    id: args.id,
    label: args.label,
    algorithm: args.algorithm,
    kind: args.kind,
    token,
    parts: {
      headerJsonBytes: utf8Length(headerJson),
      payloadJsonBytes: utf8Length(payloadJson),
      signatureRawBytes: minted.raw.length,
      signatureEncodedBytes: encodeBase64Url(minted.raw).length,
      publicKeyRawBytes: args.kind === 'classical' ? 65 : minted.publicKey.length,
    },
    transport,
    verified: true,
    findings: evaluateTransport(args.label, transport),
  };
}

function measureOriginal(token: string, algorithm: string | null, cookieName: string): TokenProfile {
  const [headerPart = '', payloadPart = '', signaturePart = ''] = token.split('.');
  const transport = measureTransport(token, cookieName);
  const signatureRawBytes = decodeSignatureLength(signaturePart);
  return {
    id: 'original',
    label: algorithm ? `Your ${algorithm} token` : 'Your token',
    algorithm: algorithm ?? 'unknown',
    kind: 'original',
    token,
    parts: {
      headerJsonBytes: decodeSegmentLength(headerPart),
      payloadJsonBytes: decodeSegmentLength(payloadPart),
      signatureRawBytes,
      signatureEncodedBytes: signaturePart.length,
      publicKeyRawBytes: 0,
    },
    transport,
    verified: null,
    findings: evaluateTransport(algorithm ? `Your ${algorithm} token` : 'Your token', transport),
  };
}

function decodeSegmentLength(segment: string): number {
  try {
    return decodeBase64Url(segment).length;
  } catch {
    return utf8Length(segment);
  }
}

function decodeSignatureLength(segment: string): number {
  return decodeSegmentLength(segment);
}

export function measureTransport(token: string, cookieName: string): TokenTransport {
  const pair = `${cookieName}=${token}`;
  const setCookie = `${cookieName}=${token}; ${SET_COOKIE_ATTRIBUTES}`;
  return {
    tokenBytes: utf8Length(token),
    cookiePairBytes: utf8Length(pair),
    setCookieLineBytes: headerLineBytes('Set-Cookie', setCookie),
    cookieLineBytes: headerLineBytes('Cookie', pair),
    authorizationLineBytes: headerLineBytes('Authorization', `Bearer ${token}`),
  };
}

function measureKem(): KemMaterial {
  const keys = KEM_768.keygen();
  const encapsulated = KEM_768.encapsulate(keys.publicKey);
  const opened = KEM_768.decapsulate(encapsulated.cipherText, keys.secretKey);
  if (!equalBytes(opened, encapsulated.sharedSecret)) {
    throw new Error('ML-KEM-768 self-check failed.');
  }
  return {
    algorithm: 'ML-KEM-768',
    encapsulationKeyBytes: keys.publicKey.length,
    ciphertextBytes: encapsulated.cipherText.length,
    sharedSecretBytes: encapsulated.sharedSecret.length,
    verified: true,
    note: 'ML-KEM is a key-encapsulation mechanism, not a JWT signature. The ciphertext shows up in handshakes and encrypted tokens; the shared secret stays 32 bytes.',
  };
}

export function profileById(report: JwtReport, id: string): TokenProfile {
  const profile = report.profiles.find((item) => item.id === id);
  if (!profile) throw new Error(`Profile "${id}" was not produced.`);
  return profile;
}
