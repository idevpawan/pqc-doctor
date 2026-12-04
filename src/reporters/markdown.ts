import { formatBytes, formatGrowth, plural } from '../format.js';
import type { JwtReport, ProbeReport, SchemaReport, TokenProfile } from '../types.js';
import { markdownTable } from './table.js';

export function renderJwtMarkdown(report: JwtReport): string {
  const baseline = report.profiles.find((profile) => profile.id === report.baselineId);
  const hybrid = report.profiles.find((profile) => profile.id === 'hybrid-ml-dsa-65');
  const intro = hybrid && baseline
    ? `Classical ES256 is **${formatBytes(baseline.transport.tokenBytes)}**. Hybrid ES256+ML-DSA-65 is **${formatBytes(hybrid.transport.tokenBytes)}** (${formatGrowth(hybrid.transport.tokenBytes, baseline.transport.tokenBytes)}).`
    : 'Compared classical ES256 with ML-DSA and hybrid tokens over the same claims.';
  const rows = report.profiles.map((profile) => markdownProfile(profile, baseline));
  const critical = report.profiles.flatMap((profile) => profile.findings).filter((item) => item.severity === 'critical');
  const lines = [
    '## pqc-doctor jwt',
    '',
    intro,
    '',
    markdownTable(['Profile', 'Token', '× ES256', 'Authorization', `Cookie \`${report.cookieName}\``, 'Verdict'], rows),
    '',
  ];
  if (critical.length === 0) {
    lines.push('No critical cookie or header limit exceeded.', '');
  } else {
    lines.push(`**${plural(critical.length, 'critical finding')}**`, '');
    for (const item of critical) lines.push(`- ${item.message}`);
    lines.push('');
  }
  lines.push(
    `${report.kem.algorithm} encapsulation key ${formatBytes(report.kem.encapsulationKeyBytes)}, ciphertext ${formatBytes(report.kem.ciphertextBytes)}.`,
    '',
    report.measurement.hybrid,
    '',
  );
  return lines.join('\n');
}

export function renderProbeMarkdown(report: ProbeReport): string {
  const rows = report.headers.map((header) => [
    header.headerName,
    header.highestPass === null ? '—' : formatBytes(header.highestPass),
    header.lowestFail === null ? '—' : formatBytes(header.lowestFail),
    header.lowestFail === null ? 'no break' : header.failStatus === null ? header.failError ?? 'error' : `HTTP ${header.failStatus}`,
  ]);
  const lines = [
    '## pqc-doctor probe',
    '',
    `Target \`${report.url}\`. Baseline HTTP ${report.baselineStatus}.`,
    '',
    markdownTable(['Header', 'Highest pass', 'First failure', 'Failure'], rows),
    '',
  ];
  const breaks = report.comparisons.filter((item) => item.verdict === 'break');
  if (breaks.length === 0) {
    lines.push('Sampled PQC header lines fit under the measured ceilings.', '');
  } else {
    lines.push(`**${plural(breaks.length, 'breaking header')}**`, '');
    for (const item of breaks) lines.push(`- ${item.message}`);
    lines.push('');
  }
  lines.push(report.note, '');
  return lines.join('\n');
}

export function renderSchemaMarkdown(report: SchemaReport): string {
  const lines = [
    '## pqc-doctor schema',
    '',
    `Scanned ${plural(report.filesScanned, 'file')}.`,
    '',
  ];
  if (report.findings.length === 0) {
    lines.push('No constrained token, signature, or key column needs a migration.', '');
    return lines.join('\n');
  }
  lines.push(
    markdownTable(
      ['Location', 'Column', 'Declared', 'Recommendation', 'Severity'],
      report.findings.map((finding) => [
        `\`${finding.file}:${finding.line}\``,
        `\`${finding.column}\``,
        finding.declared,
        finding.recommendation,
        finding.severity,
      ]),
    ),
    '',
  );
  for (const finding of report.findings) {
    lines.push(`- \`${finding.column}\`: ${finding.reason}`);
  }
  lines.push('');
  return lines.join('\n');
}

function markdownProfile(profile: TokenProfile, baseline: TokenProfile | undefined): string[] {
  const critical = profile.findings.filter((item) => item.severity === 'critical');
  const warnings = profile.findings.filter((item) => item.severity === 'warning');
  let verdict = 'pass';
  if (critical.length > 0) verdict = `**fail** ${critical.map((item) => item.limitLabel).join(', ')}`;
  else if (warnings.length > 0) verdict = `close (${warnings.map((item) => item.limitLabel).join(', ')})`;
  return [
    profile.label,
    formatBytes(profile.transport.tokenBytes),
    baseline ? formatGrowth(profile.transport.tokenBytes, baseline.transport.tokenBytes) : '—',
    formatBytes(profile.transport.authorizationLineBytes),
    formatBytes(profile.transport.cookiePairBytes),
    verdict,
  ];
}
