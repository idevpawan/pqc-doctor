import { formatBytes } from './format.js';
import { HEADROOM_RATIO, LIMITS } from './limits.js';
import type { Finding, TokenTransport } from './types.js';

export interface EvaluatedTransport {
  findings: Finding[];
}

function finding(
  severity: Finding['severity'],
  id: string,
  label: string,
  limitBytes: number,
  actualBytes: number,
  message: string,
): Finding {
  return {
    severity,
    id,
    limitLabel: label,
    limitBytes,
    actualBytes,
    overBy: Math.max(0, actualBytes - limitBytes),
    message,
  };
}

/**
 * Compare one minted token against cookie and header budgets.
 * Header limits use the larger of the Authorization line and the Cookie line,
 * because either header is enough to trip a buffer.
 */
export function evaluateTransport(label: string, transport: TokenTransport): Finding[] {
  const findings: Finding[] = [];
  const largestHeader =
    transport.authorizationLineBytes >= transport.cookieLineBytes
      ? { name: 'Authorization', bytes: transport.authorizationLineBytes }
      : { name: 'Cookie', bytes: transport.cookieLineBytes };

  for (const limit of LIMITS) {
    const actual = limit.kind === 'cookie' ? transport.cookiePairBytes : largestHeader.bytes;
    const subject =
      limit.kind === 'cookie' ? `${label} cookie` : `${label} ${largestHeader.name} header`;

    if (actual >= limit.bytes) {
      findings.push(
        finding(
          'critical',
          limit.id,
          limit.label,
          limit.bytes,
          actual,
          `${subject} is ${formatBytes(actual)}, ${formatBytes(actual - limit.bytes)} over the ${formatBytes(limit.bytes)} ${limit.label} limit.`,
        ),
      );
      continue;
    }

    if (actual >= Math.ceil(limit.bytes * HEADROOM_RATIO)) {
      findings.push(
        finding(
          'warning',
          limit.id,
          limit.label,
          limit.bytes,
          actual,
          `${subject} is ${formatBytes(actual)}, leaving ${formatBytes(limit.bytes - actual)} under the ${formatBytes(limit.bytes)} ${limit.label} limit.`,
        ),
      );
    }
  }

  return findings;
}

export function countSeverities(findings: Finding[]): { critical: number; warnings: number } {
  return {
    critical: findings.filter((item) => item.severity === 'critical').length,
    warnings: findings.filter((item) => item.severity === 'warning').length,
  };
}
