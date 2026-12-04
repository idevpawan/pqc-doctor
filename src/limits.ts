/** Bytes a single browser cookie (`name=value`) must fit inside. Chrome enforces this. */
export const BROWSER_COOKIE_BYTES = 4096;

/**
 * Nginx `large_client_header_buffers` defaults to 8 KB per buffer. One header
 * line larger than a buffer is rejected (usually HTTP 400). Node.js used an
 * 8 KB `--max-http-header-size` before the current 16 KB default.
 */
export const NGINX_HEADER_BYTES = 8192;

/** Current Node.js default for `--max-http-header-size`. */
export const NODE_HEADER_BYTES = 16_384;

/** AWS ALB rejects a request when the combined header block exceeds 16 KB. */
export const AWS_ALB_BYTES = 16_384;

/** Cloudflare's published request-header limit for standard plans. */
export const CLOUDFLARE_BYTES = 32_768;

/** Warn when a value consumes this fraction of a limit it does not yet exceed. */
export const HEADROOM_RATIO = 0.8;

export interface LimitDefinition {
  id: string;
  label: string;
  bytes: number;
  kind: 'cookie' | 'header-line' | 'header-block';
}

export const LIMITS: readonly LimitDefinition[] = [
  {
    id: 'browser-cookie',
    label: 'Browser cookie',
    bytes: BROWSER_COOKIE_BYTES,
    kind: 'cookie',
  },
  {
    id: 'nginx-header',
    label: 'Nginx 8 KB header buffer',
    bytes: NGINX_HEADER_BYTES,
    kind: 'header-line',
  },
  {
    id: 'node-header',
    label: 'Node.js 16 KB header limit',
    bytes: NODE_HEADER_BYTES,
    kind: 'header-block',
  },
  {
    id: 'aws-alb',
    label: 'AWS ALB 16 KB header block',
    bytes: AWS_ALB_BYTES,
    kind: 'header-block',
  },
  {
    id: 'cloudflare',
    label: 'Cloudflare 32 KB header block',
    bytes: CLOUDFLARE_BYTES,
    kind: 'header-block',
  },
];

export function limitById(id: string): LimitDefinition {
  const limit = LIMITS.find((item) => item.id === id);
  if (!limit) throw new Error(`Unknown limit "${id}".`);
  return limit;
}
