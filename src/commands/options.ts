import type { OutputMode, ProbeHeaderKind } from '../types.js';

export interface OutputOptions {
  json?: boolean;
  ci?: boolean;
}

export function outputMode(options: OutputOptions): OutputMode {
  if (options.json && options.ci) {
    throw new Error('Pass either --json or --ci, not both.');
  }
  if (options.json) return 'json';
  if (options.ci) return 'markdown';
  return 'terminal';
}

export function finish(text: string, code: number, trailing?: () => void): void {
  const output = text.endsWith('\n') ? text : `${text}\n`;
  process.stdout.write(output, () => {
    trailing?.();
    process.stdout.write('', () => {
      process.exit(code);
    });
  });
}

export function parseHeaderKinds(value: string | undefined): ProbeHeaderKind[] | undefined {
  if (value === undefined) return undefined;
  const kinds = value.split(',').map((part) => part.trim().toLowerCase());
  const allowed: ProbeHeaderKind[] = ['authorization', 'cookie', 'signature'];
  const parsed: ProbeHeaderKind[] = [];
  for (const kind of kinds) {
    if (kind === 'all') return allowed;
    if (!allowed.includes(kind as ProbeHeaderKind)) {
      throw new Error(`Unknown header "${kind}". Use authorization, cookie, signature, or all.`);
    }
    parsed.push(kind as ProbeHeaderKind);
  }
  if (parsed.length === 0) {
    throw new Error('Pass at least one header kind.');
  }
  return parsed;
}
