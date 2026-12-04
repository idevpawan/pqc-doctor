import * as p from '@clack/prompts';
import pc from 'picocolors';

import { renderJson } from '../reporters/json.js';
import { renderSchemaMarkdown } from '../reporters/markdown.js';
import { renderSchemaTerminal } from '../reporters/terminal.js';
import { scanSchema } from '../schema/scan.js';
import { finish, outputMode, type OutputOptions } from './options.js';

export async function schemaCommand(target: string, options: OutputOptions): Promise<void> {
  const mode = outputMode(options);
  const rich = mode === 'terminal' && Boolean(process.stdout.isTTY);
  if (rich) p.intro(pc.bgCyan(pc.black(' pqc-doctor ')));

  let report;
  try {
    report = await scanSchema(target);
  } catch (error) {
    if (rich) p.cancel(error instanceof Error ? error.message : String(error));
    throw error;
  }

  const rendered =
    mode === 'json'
      ? renderJson(report)
      : mode === 'markdown'
        ? renderSchemaMarkdown(report)
        : renderSchemaTerminal(report);
  const code = report.critical > 0 ? 1 : 0;
  const outro =
    code === 0 ? pc.green('No column truncates a PQC token or key') : pc.red('Columns will truncate PQC material');
  finish(rendered, code, rich ? () => p.outro(outro) : undefined);
}
