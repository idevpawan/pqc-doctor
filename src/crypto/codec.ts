export function encodeBase64Url(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('base64url');
}

export function decodeBase64Url(value: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]*$/.test(value)) {
    throw new Error('Segment is not base64url.');
  }
  return new Uint8Array(Buffer.from(value, 'base64url'));
}

export function decodeJsonSegment(segment: string, label: string): Record<string, unknown> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(Buffer.from(decodeBase64Url(segment)).toString('utf8'));
  } catch {
    throw new Error(`JWT ${label} is not valid base64url JSON.`);
  }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`JWT ${label} must be a JSON object.`);
  }
  return parsed as Record<string, unknown>;
}
