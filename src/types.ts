export type Severity = 'critical' | 'warning';

export interface Finding {
  severity: Severity;
  id: string;
  limitLabel: string;
  limitBytes: number;
  actualBytes: number;
  overBy: number;
  message: string;
}

export interface TokenParts {
  headerJsonBytes: number;
  payloadJsonBytes: number;
  signatureRawBytes: number;
  signatureEncodedBytes: number;
  publicKeyRawBytes: number;
}

export interface TokenTransport {
  /** Compact serialization, UTF-8 bytes. */
  tokenBytes: number;
  /** `name=value`, the quantity Chrome counts toward 4,096. */
  cookiePairBytes: number;
  /** `Set-Cookie` header line including attributes and CRLF. */
  setCookieLineBytes: number;
  /** `Cookie` request header line including CRLF. */
  cookieLineBytes: number;
  /** `Authorization` request header line including CRLF. */
  authorizationLineBytes: number;
}

export interface TokenProfile {
  id: string;
  label: string;
  algorithm: string;
  kind: 'classical' | 'pqc' | 'hybrid' | 'original';
  token: string;
  parts: TokenParts;
  transport: TokenTransport;
  /** True when this process verified the signature. Null for a token the user supplied. */
  verified: boolean | null;
  findings: Finding[];
}

export interface KemMaterial {
  algorithm: 'ML-KEM-768';
  encapsulationKeyBytes: number;
  ciphertextBytes: number;
  sharedSecretBytes: number;
  verified: boolean;
  note: string;
}

export interface ParsedClaims {
  kind: 'jwt' | 'json';
  algorithm: string | null;
  header: Record<string, unknown>;
  claims: Record<string, unknown>;
  originalToken: string | null;
}

export interface JwtReport {
  tool: 'pqc-doctor';
  version: string;
  command: 'jwt';
  ok: boolean;
  critical: number;
  warnings: number;
  cookieName: string;
  input: ParsedClaims & { originalBytes: number | null };
  baselineId: string;
  profiles: TokenProfile[];
  kem: KemMaterial;
  measurement: MeasurementNotes;
}

export interface MeasurementNotes {
  cookie: string;
  headerLine: string;
  headerBlock: string;
  hybrid: string;
}

export interface ProbeSample {
  fieldBytes: number;
  outcome: 'pass' | 'fail';
  status: number | null;
  error: string | null;
  durationMs: number;
  bodySnippet: string | null;
}

export interface ProbeHeaderResult {
  kind: ProbeHeaderKind;
  headerName: string;
  highestPass: number | null;
  lowestFail: number | null;
  failStatus: number | null;
  failError: string | null;
  samples: ProbeSample[];
  note: string | null;
}

export type ProbeHeaderKind = 'authorization' | 'cookie' | 'signature';

export interface ProbeComparison {
  profileId: string;
  label: string;
  kind: ProbeHeaderKind;
  actualBytes: number;
  verdict: 'fit' | 'break' | 'untested';
  message: string;
}

export interface ProbeReport {
  tool: 'pqc-doctor';
  version: string;
  command: 'probe';
  ok: boolean;
  critical: number;
  warnings: number;
  url: string;
  comparedAgainst: string;
  baselineStatus: number;
  maxBytes: number;
  headers: ProbeHeaderResult[];
  comparisons: ProbeComparison[];
  findings: Finding[];
  note: string;
}

export interface SchemaFinding {
  file: string;
  line: number;
  column: string;
  dialect: 'sql' | 'prisma' | 'drizzle' | 'typeorm';
  declared: string;
  length: number;
  severity: Severity;
  recommendation: 'TEXT' | 'VARCHAR(8192)';
  reason: string;
}

export interface SchemaReport {
  tool: 'pqc-doctor';
  version: string;
  command: 'schema';
  ok: boolean;
  critical: number;
  warnings: number;
  filesScanned: number;
  findings: SchemaFinding[];
}

export type OutputMode = 'terminal' | 'json' | 'markdown';
