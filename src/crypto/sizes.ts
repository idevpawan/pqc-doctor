import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';

export const DSA = {
  'ML-DSA-44': ml_dsa44,
  'ML-DSA-65': ml_dsa65,
  'ML-DSA-87': ml_dsa87,
} as const;

export type DsaAlgorithm = keyof typeof DSA;

export const DSA_ALGORITHMS = Object.keys(DSA) as DsaAlgorithm[];

function lengthOf(value: number | undefined, label: string): number {
  if (value === undefined) {
    throw new Error(`@noble/post-quantum did not report the ${label} length.`);
  }
  return value;
}

export const DSA_LENGTHS: Record<DsaAlgorithm, { signature: number; publicKey: number }> = {
  'ML-DSA-44': {
    signature: lengthOf(ml_dsa44.lengths.signature, 'ML-DSA-44 signature'),
    publicKey: lengthOf(ml_dsa44.lengths.publicKey, 'ML-DSA-44 public key'),
  },
  'ML-DSA-65': {
    signature: lengthOf(ml_dsa65.lengths.signature, 'ML-DSA-65 signature'),
    publicKey: lengthOf(ml_dsa65.lengths.publicKey, 'ML-DSA-65 public key'),
  },
  'ML-DSA-87': {
    signature: lengthOf(ml_dsa87.lengths.signature, 'ML-DSA-87 signature'),
    publicKey: lengthOf(ml_dsa87.lengths.publicKey, 'ML-DSA-87 public key'),
  },
};

export const KEM_768 = ml_kem768;

export const MEASUREMENT: import('../types.js').MeasurementNotes = {
  cookie: 'Cookie limit counts name=value (for example session=<token>). Chrome rejects a pair longer than 4,096 bytes.',
  headerLine:
    'Header-line limits count name, colon, space, value, and the trailing CRLF. Nginx drops a single line that does not fit in one 8 KB buffer.',
  headerBlock:
    'ALB and Cloudflare limit the whole header block. One line over the budget fails on its own. A line under the budget can still fail once Host, Cookie, and other headers are added.',
  hybrid:
    'A hybrid token is base64url(header).base64url(payload).base64url(es256 || ml-dsa). ES256 is 64-byte IEEE P1363. The ML-DSA signature is the raw FIPS 204 encoding. Concatenation is the lower bound; a JSON composite wrapper is larger.',
};
