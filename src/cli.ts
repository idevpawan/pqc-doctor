#!/usr/bin/env node
import { Command } from 'commander';

import { jwtCommand } from './commands/jwt.js';
import { probeCommand } from './commands/probe.js';
import { schemaCommand } from './commands/schema.js';
import { VERSION } from './version.js';

const program = new Command();

program
  .name('pqc-doctor')
  .description('Measure whether JWTs, cookies, HTTP headers, and database columns survive ML-DSA and ML-KEM.')
  .version(VERSION);

program
  .command('jwt')
  .description('Compare a classical token with real ML-DSA and hybrid ES256+ML-DSA tokens')
  .argument('<token-or-json>', 'compact JWT, JSON claims, or a path to a file containing either')
  .option('--json', 'print a JSON report for CI')
  .option('--ci', 'print a GitHub-flavored Markdown summary')
  .option('--cookie-name <name>', 'cookie name used for the 4,096-byte check', 'session')
  .action(async (input: string, options: { json?: boolean; ci?: boolean; cookieName?: string }) => {
    await jwtCommand(input, options);
  });

program
  .command('probe')
  .description('Find the header size where a local or staging server starts rejecting requests')
  .argument('<url>', 'endpoint you control, for example http://localhost:3000/api/health')
  .option('--json', 'print a JSON report for CI')
  .option('--ci', 'print a GitHub-flavored Markdown summary')
  .option('--allow-remote', 'allow a public hostname you control')
  .option('--max-bytes <bytes>', 'largest header line to send (512–65536)', '32768')
  .option('--timeout <ms>', 'per-request timeout in milliseconds', '5000')
  .option('--cookie-name <name>', 'cookie name used for the Cookie header', 'session')
  .option('--header <kinds>', 'authorization, cookie, signature, or all')
  .option('--compare <token-or-json>', 'JWT, JSON claims, or file to compare against the measured ceiling')
  .addHelpText(
    'after',
    '\nPublic hosts are refused unless you pass --allow-remote. Cloud metadata addresses are always refused.\n',
  )
  .action(async (url: string, options: {
    json?: boolean;
    ci?: boolean;
    allowRemote?: boolean;
    maxBytes?: string;
    timeout?: string;
    cookieName?: string;
    header?: string;
    compare?: string;
  }) => {
    await probeCommand(url, options);
  });

program
  .command('schema')
  .description('Find VARCHAR columns that will truncate PQC tokens, signatures, or keys')
  .argument('<path>', 'SQL, Prisma, Drizzle, or TypeORM file or directory')
  .option('--json', 'print a JSON report for CI')
  .option('--ci', 'print a GitHub-flavored Markdown summary')
  .action(async (target: string, options: { json?: boolean; ci?: boolean }) => {
    await schemaCommand(target, options);
  });

program.parseAsync(process.argv).catch((error: unknown) => {
  const message = error instanceof Error ? error.message : String(error);
  process.stderr.write(`pqc-doctor: ${message}\n`);
  process.exitCode = 2;
});
