import { formatBytes, headerLineBytes } from '../format.js';
import { VERSION } from '../version.js';
import type { Finding, ProbeComparison, ProbeHeaderKind, ProbeHeaderResult, ProbeReport, ProbeSample } from '../types.js';
import { assertProbeAllowed, normalizeTarget } from './target.js';

export interface ProbeReference {
  id: string;
  label: string;
  authorizationLineBytes: number;
  cookieLineBytes: number;
  signatureLineBytes: number;
}

export interface ProbeOptions {
  allowRemote?: boolean;
  maxBytes?: number;
  timeoutMs?: number;
  cookieName?: string;
  headers?: ProbeHeaderKind[];
  references?: ProbeReference[];
  comparedAgainst?: string;
  fetchImpl?: typeof fetch;
}

const HEADER_NAMES: Record<ProbeHeaderKind, string> = {
  authorization: 'Authorization',
  cookie: 'Cookie',
  signature: 'X-Signature',
};

const FAIL_STATUSES = new Set([400, 413, 431, 494, 502, 503, 504]);

/**
 * Binary-search the largest header line a server still accepts.
 * Requests are sequential. Sizes stop at `maxBytes` (default 32 KB, hard cap 64 KB).
 */
export async function probeEndpoint(input: string, options: ProbeOptions = {}): Promise<ProbeReport> {
  const url = normalizeTarget(input);
  assertProbeAllowed(url, options.allowRemote ?? false);
  const maxBytes = options.maxBytes ?? 32_768;
  const timeoutMs = options.timeoutMs ?? 5_000;
  const cookieName = options.cookieName ?? 'session';
  const kinds = options.headers ?? ['authorization', 'cookie', 'signature'];
  const fetchImpl = options.fetchImpl ?? fetch;

  const baseline = await send(fetchImpl, url, {}, timeoutMs);
  if (baseline.error || baseline.status === null) {
    throw new Error(
      `Baseline request to ${url.href} failed before any PQC-sized header was added (${baseline.error ?? 'no status'}). Fix the URL or the server, then probe again.`,
    );
  }
  if (baseline.status === 431 || baseline.status === 413 || baseline.status === 494 || baseline.status >= 500) {
    throw new Error(
      `Baseline request to ${url.href} returned HTTP ${baseline.status} before any PQC-sized header was added.`,
    );
  }

  const material = base64UrlMaterial();
  const headers: ProbeHeaderResult[] = [];
  for (const kind of kinds) {
    headers.push(
      await searchHeader({
        fetchImpl,
        url,
        kind,
        cookieName,
        material,
        maxBytes,
        timeoutMs,
        baselineStatus: baseline.status,
      }),
    );
  }

  const comparisons = compareReferences(options.references ?? [], headers);
  const findings = comparisons
    .filter((item) => item.verdict === 'break')
    .map((item) => comparisonFinding(item));
  const critical = findings.length;

  return {
    tool: 'pqc-doctor',
    version: VERSION,
    command: 'probe',
    ok: critical === 0,
    critical,
    warnings: 0,
    url: url.href,
    comparedAgainst: options.comparedAgainst ?? 'built-in session claims',
    baselineStatus: baseline.status,
    maxBytes,
    headers,
    comparisons,
    findings,
    note: 'The ceiling is the on-wire header line (name, value, and CRLF) that this process actually sent, next to the client default headers. A passing HTTP status, including 401 or 404, means the server accepted the header size.',
  };
}

interface SearchArgs {
  fetchImpl: typeof fetch;
  url: URL;
  kind: ProbeHeaderKind;
  cookieName: string;
  material: string;
  maxBytes: number;
  timeoutMs: number;
  baselineStatus: number;
}

async function searchHeader(args: SearchArgs): Promise<ProbeHeaderResult> {
  const samples: ProbeSample[] = [];
  const minimum = minimumLineBytes(args.kind, args.cookieName);
  const maximum = Math.max(args.maxBytes, minimum);

  const probeAt = async (fieldBytes: number): Promise<ProbeSample> => {
    const value = valueForLine(args.kind, args.cookieName, args.material, fieldBytes);
    const started = performance.now();
    const result = await send(
      args.fetchImpl,
      args.url,
      { [HEADER_NAMES[args.kind]]: value },
      args.timeoutMs,
    );
    const sample: ProbeSample = {
      fieldBytes,
      outcome: classify(result, args.baselineStatus),
      status: result.status,
      error: result.error,
      durationMs: Math.round(performance.now() - started),
      bodySnippet: result.bodySnippet,
    };
    samples.push(sample);
    return sample;
  };

  const top = await probeAt(maximum);
  if (top.outcome === 'pass') {
    return {
      kind: args.kind,
      headerName: HEADER_NAMES[args.kind],
      highestPass: maximum,
      lowestFail: null,
      failStatus: null,
      failError: null,
      samples,
      note: latencyNote(samples),
    };
  }

  const bottom = await probeAt(minimum);
  if (bottom.outcome === 'fail') {
    return {
      kind: args.kind,
      headerName: HEADER_NAMES[args.kind],
      highestPass: null,
      lowestFail: minimum,
      failStatus: bottom.status,
      failError: bottom.error,
      samples,
      note: 'The server rejected the smallest probe. The failure may not be caused by header size.',
    };
  }

  let pass = minimum;
  let fail = maximum;
  while (fail - pass > 1) {
    const mid = Math.floor((pass + fail) / 2);
    const sample = await probeAt(mid);
    if (sample.outcome === 'pass') pass = mid;
    else fail = mid;
  }

  const failSample = samples.find((sample) => sample.fieldBytes === fail);
  return {
    kind: args.kind,
    headerName: HEADER_NAMES[args.kind],
    highestPass: pass,
    lowestFail: fail,
    failStatus: failSample?.status ?? null,
    failError: failSample?.error ?? null,
    samples,
    note: latencyNote(samples),
  };
}

function classify(result: SendResult, baselineStatus: number): 'pass' | 'fail' {
  if (result.error) return 'fail';
  if (result.status === null) return 'fail';
  if (result.status === 431 || result.status === 413 || result.status === 494) return 'fail';
  if (FAIL_STATUSES.has(result.status) && result.status !== baselineStatus) return 'fail';
  return 'pass';
}

interface SendResult {
  outcome: 'pass' | 'fail';
  status: number | null;
  error: string | null;
  bodySnippet: string | null;
}

async function send(
  fetchImpl: typeof fetch,
  url: URL,
  headers: Record<string, string>,
  timeoutMs: number,
): Promise<SendResult> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetchImpl(url, {
      method: 'GET',
      redirect: 'manual',
      headers: {
        'user-agent': `pqc-doctor/${VERSION}`,
        accept: 'application/json, text/plain;q=0.9',
        ...headers,
      },
      signal: controller.signal,
    });
    const bodySnippet = await readSnippet(response);
    const outcome = 'pass' as const;
    return { outcome, status: response.status, error: null, bodySnippet };
  } catch (error) {
    const message = error instanceof Error ? error.name === 'AbortError' ? `Timed out after ${timeoutMs} ms` : error.message : String(error);
    return { outcome: 'fail', status: null, error: message, bodySnippet: null };
  } finally {
    clearTimeout(timer);
  }
}

async function readSnippet(response: Response): Promise<string | null> {
  if (!response.body) return null;
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (total < 180) {
      const { done, value } = await reader.read();
      if (done || !value) break;
      chunks.push(value);
      total += value.length;
    }
  } catch {
    return null;
  } finally {
    await reader.cancel().catch(() => undefined);
  }
  if (chunks.length === 0) return null;
  const merged = new Uint8Array(Math.min(total, 180));
  let offset = 0;
  for (const chunk of chunks) {
    const slice = chunk.subarray(0, merged.length - offset);
    merged.set(slice, offset);
    offset += slice.length;
    if (offset >= merged.length) break;
  }
  return new TextDecoder().decode(merged).replace(/\s+/g, ' ').trim() || null;
}

function minimumLineBytes(kind: ProbeHeaderKind, cookieName: string): number {
  if (kind === 'authorization') return headerLineBytes('Authorization', 'Bearer ');
  if (kind === 'cookie') return headerLineBytes('Cookie', `${cookieName}=`);
  return headerLineBytes('X-Signature', '');
}

function valueForLine(kind: ProbeHeaderKind, cookieName: string, material: string, fieldBytes: number): string {
  const name = HEADER_NAMES[kind];
  const prefix =
    kind === 'authorization' ? 'Bearer ' : kind === 'cookie' ? `${cookieName}=` : '';
  const overhead = headerLineBytes(name, prefix);
  const fill = Math.max(0, fieldBytes - overhead);
  return `${prefix}${repeat(material, fill)}`;
}

function repeat(material: string, length: number): string {
  if (length === 0) return '';
  let out = '';
  while (out.length < length) out += material;
  return out.slice(0, length);
}

function base64UrlMaterial(): string {
  const seed = 'ML-DSA-65.signature.ML-KEM-768.ciphertext.';
  return seed.replace(/[^A-Za-z0-9_-]/g, 'A');
}

function latencyNote(samples: ProbeSample[]): string | null {
  const passes = samples.filter((sample) => sample.outcome === 'pass');
  const fail = samples.find((sample) => sample.outcome === 'fail');
  if (!fail || passes.length === 0) return null;
  const typical = medianOf(passes.map((sample) => sample.durationMs));
  if (typical <= 0 || fail.durationMs < typical * 2) return null;
  return `The failing request took ${fail.durationMs} ms, more than twice the ${typical} ms median of requests the server accepted.`;
}

function medianOf(values: number[]): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  const upper = sorted[mid] ?? 0;
  if (sorted.length % 2 === 1) return upper;
  const lower = sorted[mid - 1] ?? upper;
  return Math.round((lower + upper) / 2);
}

function compareReferences(references: ProbeReference[], headers: ProbeHeaderResult[]): ProbeComparison[] {
  const comparisons: ProbeComparison[] = [];
  for (const reference of references) {
    comparisons.push(compareOne(reference, 'authorization', reference.authorizationLineBytes, headers));
    comparisons.push(compareOne(reference, 'cookie', reference.cookieLineBytes, headers));
    comparisons.push(compareOne(reference, 'signature', reference.signatureLineBytes, headers));
  }
  return comparisons;
}

function compareOne(
  reference: ProbeReference,
  kind: ProbeHeaderKind,
  actualBytes: number,
  headers: ProbeHeaderResult[],
): ProbeComparison {
  const header = headers.find((item) => item.kind === kind);
  if (!header) {
    return {
      profileId: reference.id,
      label: reference.label,
      kind,
      actualBytes,
      verdict: 'untested',
      message: `${reference.label} ${HEADER_NAMES[kind]} was not compared because that header was not probed.`,
    };
  }
  if (header.lowestFail !== null && actualBytes >= header.lowestFail) {
    const status = header.failStatus === null ? header.failError ?? 'a connection error' : `HTTP ${header.failStatus}`;
    return {
      profileId: reference.id,
      label: reference.label,
      kind,
      actualBytes,
      verdict: 'break',
      message: `${reference.label} ${HEADER_NAMES[kind]} line is ${formatBytes(actualBytes)}. This server failed at ${formatBytes(header.lowestFail)} (${status}).`,
    };
  }
  if (header.highestPass !== null && actualBytes <= header.highestPass) {
    return {
      profileId: reference.id,
      label: reference.label,
      kind,
      actualBytes,
      verdict: 'fit',
      message: `${reference.label} ${HEADER_NAMES[kind]} line is ${formatBytes(actualBytes)} and fits under the ${formatBytes(header.highestPass)} ceiling measured here.`,
    };
  }
  return {
    profileId: reference.id,
    label: reference.label,
    kind,
    actualBytes,
    verdict: 'untested',
    message: `${reference.label} ${HEADER_NAMES[kind]} line is ${formatBytes(actualBytes)}, past the ${formatBytes(header.highestPass ?? 0)} size this probe tried.`,
  };
}

function comparisonFinding(comparison: ProbeComparison): Finding {
  return {
    severity: 'critical',
    id: `probe-${comparison.kind}`,
    limitLabel: `${HEADER_NAMES[comparison.kind]} ceiling`,
    limitBytes: 0,
    actualBytes: comparison.actualBytes,
    overBy: 0,
    message: comparison.message,
  };
}
