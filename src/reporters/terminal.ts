import pc from 'picocolors';

import { formatBytes, formatGrowth, plural } from '../format.js';
import type { JwtReport, ProbeReport, SchemaReport, TokenProfile } from '../types.js';
import { renderTable } from './table.js';

export function renderJwtTerminal(report: JwtReport): string {
  const baseline = report.profiles.find((profile) => profile.id === report.baselineId);
  const rows = report.profiles.map((profile) => profileRow(profile, baseline));
  const lines = [
    pc.bold('Token sizes after ML-DSA'),
    renderTable(
      ['Profile', 'Token', '× ES256', 'Auth header', 'Cookie', 'Verdict'],
      rows,
    ),
    '',
    renderFindings(report.profiles.flatMap((profile) => profile.findings)),
    '',
    pc.dim(report.measurement.hybrid),
    '',
    `${pc.bold(report.kem.algorithm)} encapsulation key ${formatBytes(report.kem.encapsulationKeyBytes)} · ciphertext ${formatBytes(report.kem.ciphertextBytes)} · shared secret ${formatBytes(report.kem.sharedSecretBytes)}`,
    pc.dim(report.kem.note),
  ];
  return lines.join('\n');
}

export function renderProbeTerminal(report: ProbeReport): string {
  const rows = report.headers.map((header) => {
    const status = header.failStatus === null ? header.failError ?? 'no break' : `HTTP ${header.failStatus}`;
    return [
      header.headerName,
      header.highestPass === null ? '—' : formatBytes(header.highestPass),
      header.lowestFail === null ? '—' : formatBytes(header.lowestFail),
      header.lowestFail === null ? pc.green(status) : pc.red(status),
    ];
  });
  const breaks = report.comparisons.filter((item) => item.verdict === 'break');
  const lines = [
    pc.bold(`Probe ${report.url}`),
    pc.dim(`Baseline HTTP ${report.baselineStatus}. Searched up to ${formatBytes(report.maxBytes)} per header line.`),
    pc.dim(`Compared with ${report.comparedAgainst}.`),
    '',
    renderTable(['Header', 'Highest pass', 'First failure', 'Failure'], rows),
    '',
  ];
  if (breaks.length === 0) {
    lines.push(pc.green('Sampled PQC header lines fit under the ceilings measured here.'));
  } else {
    lines.push(pc.bold(pc.red('Would break')));
    for (const item of breaks) lines.push(`  ${pc.red('•')} ${item.message}`);
  }
  const notes = report.headers.map((header) => header.note).filter((note): note is string => Boolean(note));
  if (notes.length > 0) {
    lines.push('', ...notes.map((note) => pc.dim(note)));
  }
  lines.push('', pc.dim(report.note));
  return lines.join('\n');
}

export function renderSchemaTerminal(report: SchemaReport): string {
  if (report.findings.length === 0) {
    return [
      pc.bold(`Scanned ${plural(report.filesScanned, 'file')}`),
      pc.green('No constrained token, signature, or key column needs a migration.'),
    ].join('\n');
  }
  const rows = report.findings.map((finding) => [
    `${finding.file}:${finding.line}`,
    finding.column,
    finding.declared,
    finding.recommendation,
    finding.severity === 'critical' ? pc.red('critical') : pc.yellow('warning'),
  ]);
  const lines = [
    pc.bold(`Scanned ${plural(report.filesScanned, 'file')}`),
    '',
    renderTable(['Location', 'Column', 'Declared', 'Use', 'Severity'], rows),
    '',
  ];
  for (const finding of report.findings) {
    const paint = finding.severity === 'critical' ? pc.red : pc.yellow;
    lines.push(`${paint(finding.severity)} ${finding.file}:${finding.line} ${finding.column}`);
    lines.push(`  ${finding.reason}`);
  }
  return lines.join('\n');
}

function profileRow(profile: TokenProfile, baseline: TokenProfile | undefined): string[] {
  const verdict = verdictText(profile);
  return [
    profile.label,
    formatBytes(profile.transport.tokenBytes),
    baseline ? formatGrowth(profile.transport.tokenBytes, baseline.transport.tokenBytes) : '—',
    formatBytes(profile.transport.authorizationLineBytes),
    formatBytes(profile.transport.cookiePairBytes),
    verdict,
  ];
}

function verdictText(profile: TokenProfile): string {
  const critical = profile.findings.filter((item) => item.severity === 'critical');
  const warnings = profile.findings.filter((item) => item.severity === 'warning');
  if (critical.length > 0) {
    return pc.red(`FAIL ${critical.map((item) => shortLimit(item.id)).join(', ')}`);
  }
  if (warnings.length > 0) {
    return pc.yellow(`close ${warnings.map((item) => shortLimit(item.id)).join(', ')}`);
  }
  return pc.green('pass');
}

function shortLimit(id: string): string {
  switch (id) {
    case 'browser-cookie':
      return 'cookie';
    case 'nginx-header':
      return 'nginx';
    case 'node-header':
      return 'node';
    case 'aws-alb':
      return 'alb';
    case 'cloudflare':
      return 'cloudflare';
    default:
      return id;
  }
}

function renderFindings(findings: JwtReport['profiles'][number]['findings']): string {
  const critical = findings.filter((item) => item.severity === 'critical');
  const warnings = findings.filter((item) => item.severity === 'warning');
  const lines: string[] = [];
  if (critical.length > 0) {
    lines.push(pc.bold(pc.red(plural(critical.length, 'critical finding'))));
    for (const item of critical) lines.push(`  ${pc.red('•')} ${item.message}`);
  }
  if (warnings.length > 0) {
    if (lines.length > 0) lines.push('');
    lines.push(pc.bold(pc.yellow(plural(warnings.length, 'warning'))));
    for (const item of warnings) lines.push(`  ${pc.yellow('•')} ${item.message}`);
  }
  if (lines.length === 0) {
    lines.push(pc.green('No cookie or header limit exceeded.'));
  }
  return lines.join('\n');
}
