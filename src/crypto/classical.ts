import { generateKeyPairSync, sign, verify, type KeyObject } from 'node:crypto';

export interface Es256KeyPair {
  privateKey: KeyObject;
  publicKey: KeyObject;
}

/** P-256 signature in the JWS ES256 form: raw IEEE P1363 r||s, always 64 bytes. */
export const ES256_SIGNATURE_BYTES = 64;

export function generateEs256KeyPair(): Es256KeyPair {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  return { privateKey, publicKey };
}

export function signEs256(message: Uint8Array, keys: Es256KeyPair): Uint8Array {
  const signature = sign('sha256', Buffer.from(message), {
    key: keys.privateKey,
    dsaEncoding: 'ieee-p1363',
  });
  if (signature.length !== ES256_SIGNATURE_BYTES) {
    throw new Error(`ES256 signature was ${signature.length} bytes; JWS requires ${ES256_SIGNATURE_BYTES}.`);
  }
  return new Uint8Array(signature);
}

export function verifyEs256(signature: Uint8Array, message: Uint8Array, keys: Es256KeyPair): boolean {
  return verify(
    'sha256',
    Buffer.from(message),
    { key: keys.publicKey, dsaEncoding: 'ieee-p1363' },
    Buffer.from(signature),
  );
}
