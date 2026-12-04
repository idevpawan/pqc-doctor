import { readdir, readFile, stat } from 'node:fs/promises';
import path from 'node:path';

import { base64UrlLength } from '../format.js';
import { VERSION } from '../version.js';
import type { SchemaFinding, SchemaReport, Severity } from '../types.js';
import { DSA_LENGTHS } from '../crypto/sizes.js';

const SKIP_DIRECTORIES = new Set(['node_modules', 'dist', 'coverage', '.git']);
const EXTENSIONS = new Set(['.sql', '.prisma', '.ts', '.js', '.mjs', '.cjs']);
const MAX_FILE_BYTES = 2_000_000;

const NAME_PATTERN =
  /(token|jwt|signature|public[_-]?key|certificate|\bcert\b|secret|session|refresh|id[_-]?token|access[_-]?token|api[_-]?key|webhook)/i;

const ML_DSA_65_SIGNATURE_RAW = DSA_LENGTHS['ML-DSA-65'].signature;
const ML_DSA_87_SIGNATURE_RAW = DSA_LENGTHS['ML-DSA-87'].signature;
const ML_DSA_87_PUBLIC_KEY_RAW = DSA_LENGTHS['ML-DSA-87'].publicKey;
const ML_DSA_65_SIGNATURE = base64UrlLength(ML_DSA_65_SIGNATURE_RAW);
const ML_DSA_87_SIGNATURE = base64UrlLength(ML_DSA_87_SIGNATURE_RAW);
const ML_DSA_87_PUBLIC_KEY = base64UrlLength(ML_DSA_87_PUBLIC_KEY_RAW);

interface ColumnHit {
  name: string;
  length: number;
  line: number;
  dialect: SchemaFinding['dialect'];
  declared: string;
}

export async function scanSchema(target: string): Promise<SchemaReport> {
  const files = await collectFiles(path.resolve(target));
  const findings: SchemaFinding[] = [];
  for (const file of files) {
    const text = await readFile(file, 'utf8');
    if (Buffer.byteLength(text) > MAX_FILE_BYTES) continue;
    const relative = path.relative(process.cwd(), file) || file;
    for (const hit of extractColumns(text)) {
      const recommendation = recommend(hit);
      if (!recommendation) continue;
      findings.push({
        file: relative,
        line: hit.line,
        column: hit.name,
        dialect: hit.dialect,
        declared: hit.declared,
        length: hit.length,
        severity: recommendation.severity,
        recommendation: recommendation.type,
        reason: recommendation.reason,
      });
    }
  }

  findings.sort((a, b) => {
    if (a.severity !== b.severity) return a.severity === 'critical' ? -1 : 1;
    if (a.file !== b.file) return a.file.localeCompare(b.file);
    return a.line - b.line;
  });

  const critical = findings.filter((item) => item.severity === 'critical').length;
  const warnings = findings.filter((item) => item.severity === 'warning').length;
  return {
    tool: 'pqc-doctor',
    version: VERSION,
    command: 'schema',
    ok: critical === 0,
    critical,
    warnings,
    filesScanned: files.length,
    findings,
  };
}

async function collectFiles(target: string): Promise<string[]> {
  let info;
  try {
    info = await stat(target);
  } catch {
    throw new Error(`Cannot read ${target}.`);
  }
  if (info.isFile()) return [target];
  if (!info.isDirectory()) {
    throw new Error(`${target} is not a file or directory.`);
  }

  const found: string[] = [];
  const entries = await readdir(target, { withFileTypes: true });
  for (const entry of entries) {
    if (entry.name.startsWith('.') || SKIP_DIRECTORIES.has(entry.name)) continue;
    const full = path.join(target, entry.name);
    if (entry.isDirectory()) {
      found.push(...(await collectFiles(full)));
    } else if (EXTENSIONS.has(path.extname(entry.name))) {
      found.push(full);
    }
  }
  return found;
}

function extractColumns(source: string): ColumnHit[] {
  const hits = [...scanSql(source), ...scanPrisma(source), ...scanDrizzle(source), ...scanTypeorm(source)];
  const seen = new Set<string>();
  return hits.filter((hit) => {
    const key = `${hit.line}:${hit.name}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

function scanSql(source: string): ColumnHit[] {
  const stripped = source
    .replace(/\/\*[\s\S]*?\*\//g, (block) => block.replace(/[^\n]/g, ' '))
    .replace(/--.*$/gm, (line) => ' '.repeat(line.length));
  const hits: ColumnHit[] = [];
  const pattern =
    /(?:^|[\s,(])(?:"([^"]+)"|'([^']+)'|([A-Za-z_][\w$]*))\s+(n?varchar|nvarchar|character\s+varying|char|character)\s*\(\s*(\d+)\s*\)/gi;
  for (const match of stripped.matchAll(pattern)) {
    const name = match[1] ?? match[2] ?? match[3];
    const sqlType = match[4];
    const lengthText = match[5];
    if (!name || !sqlType || !lengthText || !interesting(name, Number(lengthText))) continue;
    const length = Number(lengthText);
    hits.push({
      name,
      length,
      line: lineOf(stripped, match.index ?? 0),
      dialect: 'sql',
      declared: `${sqlType.toUpperCase().replace(/\s+/g, ' ')}(${length})`,
    });
  }
  return hits;
}

function scanPrisma(source: string): ColumnHit[] {
  if (!source.includes('model ') && !source.includes('@db.')) return [];
  const hits: ColumnHit[] = [];
  const lines = source.split(/\r?\n/);
  for (let index = 0; index < lines.length; index += 1) {
    const window = lines.slice(index, index + 4).join('\n');
    const match =
      /^\s*([A-Za-z_][\w]*)\s+String\b([\s\S]*?)@db\.(N?VarChar|N?Char)\(\s*(\d+)\s*\)/.exec(window);
    if (!match) continue;
    const name = match[1];
    const gap = match[2] ?? '';
    const dbType = match[3];
    const lengthText = match[4];
    if (!name || !dbType || !lengthText) continue;
    if (/\n\s*[A-Za-z_][\w]*\s+/.test(gap)) continue;
    const length = Number(lengthText);
    if (!interesting(name, length)) continue;
    hits.push({
      name,
      length,
      line: index + 1,
      dialect: 'prisma',
      declared: `${dbType}(${length})`,
    });
  }
  return hits;
}

function scanDrizzle(source: string): ColumnHit[] {
  if (!source.includes('varchar(')) return [];
  const hits: ColumnHit[] = [];
  const pattern =
    /([A-Za-z_][\w]*)\s*:\s*varchar\(\s*(?:(['"])([^'"]+)\2\s*,\s*)?\{([\s\S]*?)\}\s*\)/g;
  for (const match of source.matchAll(pattern)) {
    const property = match[1];
    const sqlName = match[3];
    const body = match[4] ?? '';
    const lengthMatch = /\blength\s*:\s*(\d+)/.exec(body);
    if (!property || !lengthMatch?.[1]) continue;
    const length = Number(lengthMatch[1]);
    const name = sqlName ?? property;
    if (!interesting(name, length) && !interesting(property, length)) continue;
    hits.push({
      name: sqlName ?? property,
      length,
      line: lineOf(source, match.index ?? 0),
      dialect: 'drizzle',
      declared: `varchar(${length})`,
    });
  }
  return hits;
}

function scanTypeorm(source: string): ColumnHit[] {
  if (!source.includes('@Column')) return [];
  const hits: ColumnHit[] = [];
  const pattern =
    /@Column\(([\s\S]*?)\)\s*(?:(?:public|private|protected|readonly|declare|override)\s+)*([A-Za-z_][\w]*)/g;
  for (const match of source.matchAll(pattern)) {
    const body = match[1] ?? '';
    const property = match[2];
    const lengthMatch = /\blength\s*:\s*(\d+)/.exec(body);
    if (!property || !lengthMatch?.[1]) continue;
    if (!/varchar|character varying/i.test(body)) continue;
    const length = Number(lengthMatch[1]);
    const mapped = /(?:name)\s*:\s*['"]([^'"]+)['"]/.exec(body)?.[1];
    const name = mapped ?? property;
    if (!interesting(name, length) && !interesting(property, length)) continue;
    hits.push({
      name,
      length,
      line: lineOf(source, match.index ?? 0),
      dialect: 'typeorm',
      declared: `varchar(${length})`,
    });
  }
  return hits;
}

function interesting(name: string, length: number): boolean {
  if (!NAME_PATTERN.test(name)) return false;
  if (length <= 64 && /(?:^id$|_id$|Id$)/.test(name)) return false;
  return true;
}

interface Recommendation {
  severity: Severity;
  type: 'TEXT' | 'VARCHAR(8192)';
  reason: string;
}

function recommend(hit: ColumnHit): Recommendation | null {
  const kind = columnKind(hit.name);
  if (kind === 'skip') return null;

  if (kind === 'cert') {
    if (hit.length >= 16_384) return null;
    return {
      severity: 'critical',
      type: 'TEXT',
      reason: `ML-DSA certificates are PEM documents, not ${hit.declared} strings. Store them in TEXT.`,
    };
  }

  if (kind === 'publicKey') {
    if (hit.length >= 8192) return null;
    const severity: Severity = hit.length < ML_DSA_87_PUBLIC_KEY ? 'critical' : 'warning';
    return {
      severity,
      type: 'TEXT',
      reason: `An ML-DSA-87 public key is ${ML_DSA_87_PUBLIC_KEY_RAW.toLocaleString('en-US')} bytes raw and ${ML_DSA_87_PUBLIC_KEY.toLocaleString('en-US')} bytes base64url. ${hit.declared} ${severity === 'critical' ? 'truncates it' : 'leaves no room for PEM armor'}. Use TEXT.`,
    };
  }

  if (kind === 'signature') {
    if (hit.length >= 8192) return null;
    const severity: Severity = hit.length < ML_DSA_87_SIGNATURE ? 'critical' : 'warning';
    return {
      severity,
      type: 'TEXT',
      reason: `An ML-DSA-87 signature is ${ML_DSA_87_SIGNATURE_RAW.toLocaleString('en-US')} bytes raw and ${ML_DSA_87_SIGNATURE.toLocaleString('en-US')} bytes base64url. Move ${hit.name} to TEXT.`,
    };
  }

  if (kind === 'secret') {
    if (hit.length >= 8192) return null;
    return {
      severity: 'warning',
      type: hit.length < 1024 ? 'TEXT' : 'VARCHAR(8192)',
      reason: `${hit.declared} is short for a PQC private key or signed secret. Keep it only if this column stores a password hash or a short OAuth secret; otherwise use TEXT.`,
    };
  }

  if (hit.length >= 8192) return null;
  const severity: Severity = hit.length < ML_DSA_65_SIGNATURE ? 'critical' : 'warning';
  const type = severity === 'critical' ? 'TEXT' : 'VARCHAR(8192)';
  return {
    severity,
    type,
    reason: `A pure ML-DSA-65 signature segment is already ${ML_DSA_65_SIGNATURE.toLocaleString('en-US')} bytes base64url, before the header and claims. ${hit.declared} ${severity === 'critical' ? 'cannot store the token' : 'still sits under a single 8 KB proxy buffer once the header name is added'}. Use ${type}.`,
  };
}

function columnKind(name: string): 'token' | 'signature' | 'publicKey' | 'cert' | 'secret' | 'skip' {
  if (/cert/i.test(name)) return 'cert';
  if (/public[_-]?key|pubkey/i.test(name)) return 'publicKey';
  if (/signature|(?:^|_)sig(?:$|_)/i.test(name)) return 'signature';
  if (/secret/i.test(name) && !/token|jwt|session|refresh/i.test(name)) return 'secret';
  if (NAME_PATTERN.test(name)) return 'token';
  return 'skip';
}

function lineOf(source: string, index: number): number {
  return source.slice(0, index).split(/\r?\n/).length;
}
