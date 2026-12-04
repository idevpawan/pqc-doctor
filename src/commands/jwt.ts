import * as p from '@clack/prompts';
import pc from 'picocolors';

import { simulatePqcTokens } from '../crypto/pqc-simulator.js';
import { readInput } from '../crypto/jwt.js';
import { assertCookieName } from '../format.js';
import { renderJson } from '../reporters/json.js';
import { renderJwtMarkdown } from '../reporters/markdown.js';
import { renderJwtTerminal } from '../reporters/terminal.js';
import { finish, outputMode, type OutputOptions } from './options.js';

export interface JwtCommandOptions extends OutputOptions {
  cookieName?: string;
}

export async function jwtCommand(input: string, options: JwtCommandOptions): Promise<void> {
  const mode = outputMode(options);
  const rich = mode === 'terminal' && Boolean(process.stdout.isTTY);
  const cookieName = assertCookieName(options.cookieName ?? 'session');
  if (rich) p.intro(pc.bgCyan(pc.black(' pqc-doctor ')));

  let report;
  try {
    if (rich) {
      const spinner = p.spinner();
      spinner.start('Signing ES256 and ML-DSA tokens');
      await new Promise((resolve) => setImmediate(resolve));
      report = simulatePqcTokens(readInput(input), { cookieName });
      spinner.stop('Verified ES256 and ML-DSA signatures');
    } else {
      report = simulatePqcTokens(readInput(input), { cookieName });
    }
  } catch (error) {
    if (rich) p.cancel(error instanceof Error ? error.message : String(error));
    throw error;
  }

  const rendered =
    mode === 'json' ? renderJson(report) : mode === 'markdown' ? renderJwtMarkdown(report) : renderJwtTerminal(report);
  const code = report.critical > 0 ? 1 : 0;
  const outro = code === 0 ? pc.green('No critical size limit exceeded') : pc.red('Critical size limits exceeded');
  finish(rendered, code, rich ? () => p.outro(outro) : undefined);
}
