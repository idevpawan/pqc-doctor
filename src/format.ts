export function formatBytes(bytes: number): string {
  return `${bytes.toLocaleString('en-US')} B`;
}

export function formatGrowth(next: number, baseline: number): string {
  if (baseline <= 0) return '—';
  const ratio = next / baseline;
  return `${ratio.toLocaleString('en-US', { minimumFractionDigits: 1, maximumFractionDigits: 1 })}×`;
}

export function plural(count: number, noun: string): string {
  return `${count} ${noun}${count === 1 ? '' : 's'}`;
}

export function utf8(value: string): Uint8Array {
  return new TextEncoder().encode(value);
}

export function utf8Length(value: string): number {
  return Buffer.byteLength(value);
}

export function concatBytes(parts: Uint8Array[]): Uint8Array {
  const length = parts.reduce((sum, part) => sum + part.length, 0);
  const out = new Uint8Array(length);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

export function equalBytes(left: Uint8Array, right: Uint8Array): boolean {
  if (left.length !== right.length) return false;
  return Buffer.from(left).equals(Buffer.from(right));
}

/** On-wire size of one HTTP/1.1 header line, including the trailing CRLF. */
export function headerLineBytes(name: string, value: string): number {
  return utf8Length(`${name}: ${value}\r\n`);
}

export function base64UrlLength(bytes: number): number {
  const remainder = bytes % 3;
  if (remainder === 0) return (bytes / 3) * 4;
  if (remainder === 1) return Math.floor(bytes / 3) * 4 + 2;
  return Math.floor(bytes / 3) * 4 + 3;
}

export function assertCookieName(name: string): string {
  if (!/^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/.test(name)) {
    throw new Error(
      `Cookie name "${name}" contains characters a browser will not accept. Use a token such as "session".`,
    );
  }
  return name;
}

export function clampInteger(value: string | undefined, fallback: number, min: number, max: number, flag: string): number {
  if (value === undefined) return fallback;
  if (!/^\d+$/.test(value)) {
    throw new Error(`${flag} must be an integer.`);
  }
  const parsed = Number(value);
  if (parsed < min || parsed > max) {
    throw new Error(`${flag} must be between ${min} and ${max}.`);
  }
  return parsed;
}
