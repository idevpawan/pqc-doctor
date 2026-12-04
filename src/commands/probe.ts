import * as p from '@clack/prompts';
import pc from 'picocolors';

import { headerLineBytes, assertCookieName, clampInteger } from '../format.js';
import { readInput } from '../crypto/jwt.js';
import { simulatePqcTokens } from '../crypto/pqc-simulator.js';
import { probeEndpoint, type ProbeReference } from '../probe/runner.js';
import { renderJson } from '../reporters/json.js';
import { renderProbeMarkdown } from '../reporters/markdown.js';
import { renderProbeTerminal } from '../reporters/terminal.js';
import { SAMPLE_CLAIMS } from '../sample.js';
import type { ProbeHeaderKind } from '../types.js';
import { finish, outputMode, parseHeaderKinds, type OutputOptions } from './options.js';

export interface ProbeCommandOptions extends OutputOptions {
  allowRemote?: boolean;
  maxBytes?: string;
  timeout?: string;
  cookieName?: string;
  header?: string;
  compare?: string;
}

export async function probeCommand(url: string, options: ProbeCommandOptions): Promise<void> {
  const mode = outputMode(options);
  const rich = mode === 'terminal' && Boolean(process.stdout.isTTY);
  const cookieName = assertCookieName(options.cookieName ?? 'session');
  const maxBytes = clampInteger(options.maxBytes, 32_768, 512, 65_536, '--max-bytes');
  const timeoutMs = clampInteger(options.timeout, 5_000, 100, 30_000, '--timeout');
  const headers = parseHeaderKinds(options.header);
  const comparedAgainst = options.compare ?? 'built-in session claims (sub, email, role)';
  const claimsSource = options.compare ? readInput(options.compare) : JSON.stringify(SAMPLE_CLAIMS);

  if (rich) p.intro(pc.bgCyan(pc.black(' pqc-doctor ')));
  let report;
  try {
    if (rich) {
      const spinner = p.spinner();
      spinner.start('Measuring ML-DSA tokens to compare with the server');
      await new Promise((resolve) => setImmediate(resolve));
      const simulated = simulatePqcTokens(claimsSource, { cookieName });
      spinner.stop('Sending one header size at a time');
      report = await probeEndpoint(url, {
        allowRemote: options.allowRemote ?? false,
        maxBytes,
        timeoutMs,
        cookieName,
        headers,
        references: referencesFrom(simulated.profiles, headers),
        comparedAgainst,
      });
      spinner.stop(`Probed ${report.url}`);
    } else {
      const simulated = simulatePqcTokens(claimsSource, { cookieName });
      report = await probeEndpoint(url, {
        allowRemote: options.allowRemote ?? false,
        maxBytes,
        timeoutMs,
        cookieName,
        headers,
        references: referencesFrom(simulated.profiles, headers),
        comparedAgainst,
      });
    }
  } catch (error) {
    if (rich) p.cancel(error instanceof Error ? error.message : String(error));
    throw error;
  }

  const rendered =
    mode === 'json' ? renderJson(report) : mode === 'markdown' ? renderProbeMarkdown(report) : renderProbeTerminal(report);
  const code = report.critical > 0 ? 1 : 0;
  const outro =
    code === 0
      ? pc.green('Measured ceilings hold the compared tokens')
      : pc.red('A compared token exceeds the measured ceiling');
  finish(rendered, code, rich ? () => p.outro(outro) : undefined);
}

function referencesFrom(
  profiles: ReturnType<typeof simulatePqcTokens>['profiles'],
  headers: ProbeHeaderKind[] | undefined,
): ProbeReference[] {
  const selected = new Set(headers ?? ['authorization', 'cookie', 'signature']);
  return profiles
    .filter((profile) => profile.kind !== 'original')
    .filter((profile) => profile.id === 'es256' || profile.id.includes('65') || profile.id.includes('87') || profile.id.includes('44'))
    .map((profile) => ({
      id: profile.id,
      label: profile.label,
      authorizationLineBytes: selected.has('authorization') ? profile.transport.authorizationLineBytes : 0,
      cookieLineBytes: selected.has('cookie') ? profile.transport.cookieLineBytes : 0,
      signatureLineBytes: selected.has('signature')
        ? headerLineBytes('X-Signature', '') + profile.parts.signatureEncodedBytes
        : 0,
    }));
}
