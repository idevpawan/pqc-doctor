export type HostClass = 'local' | 'metadata' | 'public';

const METADATA_HOSTS = new Set([
  '169.254.169.254',
  'metadata.google.internal',
  'metadata.internal',
]);

export function normalizeTarget(input: string): URL {
  const trimmed = input.trim();
  if (trimmed.length === 0) {
    throw new Error('Pass a URL, for example http://localhost:3000/api/health.');
  }
  const withProtocol = /^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed) ? trimmed : `http://${trimmed}`;
  let url: URL;
  try {
    url = new URL(withProtocol);
  } catch {
    throw new Error(`Cannot parse URL "${input}".`);
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new Error('Only http and https targets are supported.');
  }
  if (url.username || url.password) {
    throw new Error('Remove credentials from the URL. Send them with the application under test, not on the command line.');
  }
  return url;
}

export function classifyHost(hostname: string): HostClass {
  const host = hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/^::ffff:/, '');
  if (METADATA_HOSTS.has(host)) return 'metadata';
  if (
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host === '::1' ||
    host === '0:0:0:0:0:0:0:1'
  ) {
    return 'local';
  }

  const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (!match) return 'public';
  const octets = match.slice(1).map((part) => Number(part));
  if (octets.some((octet) => octet > 255)) return 'public';
  const a = octets[0] ?? 0;
  const b = octets[1] ?? 0;
  if (a === 127 || a === 10 || a === 0) return 'local';
  if (a === 192 && b === 168) return 'local';
  if (a === 172 && b >= 16 && b <= 31) return 'local';
  if (a === 169 && b === 254) return 'local';
  return 'public';
}

export function assertProbeAllowed(url: URL, allowRemote: boolean): void {
  const kind = classifyHost(url.hostname);
  if (kind === 'metadata') {
    throw new Error(`Refusing ${url.hostname}. pqc-doctor does not send probe traffic to cloud metadata addresses.`);
  }
  if (kind === 'public' && !allowRemote) {
    throw new Error(
      `Refusing public host ${url.hostname}. Probe only an endpoint you control, or pass --allow-remote for a staging host you own.`,
    );
  }
}
