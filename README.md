# pqc-doctor

`pqc-doctor` tells you whether a web app will break when its tokens, cookies, headers, and database columns move from ECDSA/RSA to ML-DSA and ML-KEM.

An ML-DSA-65 signature is **3,309 bytes**. An ES256 signature is **64 bytes**. Teams paste the new token into a `VARCHAR(255)`, a 4 KB cookie, or an Nginx header buffer and find out in production. This CLI measures the bytes with real FIPS 204 signatures, then asks the server where it actually falls over.

It is zero-config, pure JavaScript (`@noble/post-quantum`, no native build), and exits `1` when a critical limit fails.

The developer guide is a static page in [`docs/`](docs/index.html). GitHub Pages can publish it with no build: in the repository settings, open Pages and set the source to GitHub Actions. Pushes to `main` that touch `docs/` run [`.github/workflows/pages.yml`](.github/workflows/pages.yml).

## Install

Requires Node.js 22 or newer.

```bash
npx pqc-doctor jwt '{"sub":"user_123","role":"admin"}'
```

From a checkout:

```bash
npm install
npm run build
node dist/cli.js jwt examples/payload.json
```

## What a small session token does

`examples/payload.json` is three claims: `sub`, `email`, `role`, plus `iat` and `exp`.

```bash
npx pqc-doctor jwt examples/payload.json
```

```text
Token sizes after ML-DSA
Profile          Token    × ES256  Auth header  Cookie   Verdict
──────────────────────────────────────────────────────────────────
ES256            248 B    1.0×     272 B        256 B    pass
ML-DSA-44        3,395 B  13.7×    3,419 B      3,403 B  close cookie
ML-DSA-65        4,580 B  18.5×    4,604 B      4,588 B  FAIL cookie
ML-DSA-87        6,338 B  25.6×    6,362 B      6,346 B  FAIL cookie
ES256+ML-DSA-44  3,488 B  14.1×    3,512 B      3,496 B  close cookie
ES256+ML-DSA-65  4,674 B  18.8×    4,698 B      4,682 B  FAIL cookie
ES256+ML-DSA-87  6,431 B  25.9×    6,455 B      6,439 B  FAIL cookie

4 critical findings
  • ES256+ML-DSA-65 cookie is 4,682 B, 586 B over the 4,096 B Browser cookie limit.
  • ES256+ML-DSA-87 cookie is 6,439 B, 2,343 B over the 4,096 B Browser cookie limit.
```

The same claims as a browser cookie named `session` survive ES256 and do not survive ML-DSA-65. The Authorization line for that hybrid token is 4,698 bytes, which still fits in Nginx's default 8 KB buffer and then blows up as soon as the claims, a second cookie, or a proxy with a tighter buffer show up.

`--ci` prints the same report as GitHub-flavored Markdown. `--json` prints the tokens, the verified signature lengths, and every finding. Critical findings exit `1`. Warnings do not.

## Catching HTTP 431

`examples/limit-server.mjs` accepts any request whose `Authorization` line is 4,096 bytes or smaller and answers **431 Request Header Fields Too Large** past that. Node's own parser still enforces the 16 KB header limit on every other header.

```bash
node examples/limit-server.mjs
npx pqc-doctor probe http://127.0.0.1:3000/api/health --compare examples/payload.json
```

```text
Probe http://127.0.0.1:3000/api/health
Baseline HTTP 200. Searched up to 32,768 B per header line.
Compared with examples/payload.json.

Header         Highest pass  First failure  Failure
────────────────────────────────────────────────────
Authorization  4,096 B       4,097 B        HTTP 431
Cookie         16,210 B      16,211 B       HTTP 431
X-Signature    16,210 B      16,211 B       HTTP 431

Would break
  • ML-DSA-65 Authorization line is 4,604 B. This server failed at 4,097 B (HTTP 431).
  • ES256+ML-DSA-65 Authorization line is 4,698 B. This server failed at 4,097 B (HTTP 431).
  • ML-DSA-87 Authorization line is 6,362 B. This server failed at 4,097 B (HTTP 431).
  • ES256+ML-DSA-87 Authorization line is 6,455 B. This server failed at 4,097 B (HTTP 431).
```

The probe binary-searches one header at a time. A response of 401 or 404 still counts as "the header fit." A new 400, 431, 502, or a dropped connection counts as the ceiling. ES256 (272-byte Authorization line) fits. Hybrid ML-DSA-65 does not.

Public hostnames are refused unless you pass `--allow-remote`. Cloud metadata addresses are always refused. The default ceiling is 32 KB and the hard stop is 64 KB, so a probe cannot be turned into an open-ended flood.

```bash
npx pqc-doctor probe http://localhost:3000/api/health --max-bytes 16384 --header authorization
```

## Database columns

```bash
npx pqc-doctor schema examples/schema.sql
```

`VARCHAR(255)` and `VARCHAR(512)` on `refresh_token`, `signature`, or `public_key` are critical. The recommendation is `TEXT`, or `VARCHAR(8192)` when the column already holds several kilobytes but still cannot absorb an 8 KB header line. `session_id VARCHAR(36)` is left alone. Commented-out SQL is ignored.

The same scan reads Prisma `@db.VarChar(n)`, Drizzle `varchar('column', { length })`, and TypeORM `@Column({ type: 'varchar', length })`.

## GitHub Action

This check is supposed to fail the job when a migrated token no longer fits. The Markdown still lands in the step summary.

```yaml
name: pqc
on: [pull_request]
jobs:
  size:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 22
      - name: Post-quantum size check
        run: npx --yes pqc-doctor jwt examples/payload.json --ci >> "$GITHUB_STEP_SUMMARY"
```

A schema scan, or a probe against an app the job has already started, uses the same flag:

```yaml
      - run: npx --yes pqc-doctor schema prisma/schema.prisma --ci >> "$GITHUB_STEP_SUMMARY"
      - run: npx --yes pqc-doctor probe http://127.0.0.1:3000/health --ci >> "$GITHUB_STEP_SUMMARY"
```

`--json` is the other machine format. Do not pass `--json` and `--ci` together.

## How the tokens are built

Every reported token is signed and verified in this process before it is measured.

| Profile | Signature |
| --- | --- |
| ES256 | 64-byte IEEE P1363 `r \|\| s`, signed with Node's P-256 |
| ML-DSA-44 / 65 / 87 | Raw FIPS 204 signature from `@noble/post-quantum`, deterministic (`extraEntropy: false`) |
| ES256+ML-DSA-* | `base64url(es256 \|\| ml-dsa)` in the JWS signature segment |

That hybrid layout is the lower bound. A JSON composite wrapper is larger. ML-DSA signature length is fixed for a parameter set, so the byte counts do not move between runs. ML-KEM-768 is reported beside the tokens because it is a key-encapsulation mechanism: the encapsulation key is 1,184 bytes, the ciphertext is 1,088 bytes, and the shared secret stays 32 bytes.

Limits:

| Check | What is counted | Limit |
| --- | --- | ---: |
| Browser cookie | `session=<token>` | 4,096 B |
| Nginx header buffer | one header line, including CRLF | 8,192 B |
| Node.js header limit | one header line, as a lower bound on the block | 16,384 B |
| AWS ALB | one header line against the 16 KB block | 16,384 B |
| Cloudflare | one header line against the 32 KB block | 32,768 B |

A line under the ALB or Cloudflare budget can still fail once `Host`, `Cookie`, and `User-Agent` are added. `probe` measures that combined ceiling on a server you control. A value within 80% of a limit is a warning.

## Commands

```bash
pqc-doctor jwt <jwt-or-json-or-file> [--cookie-name session] [--json] [--ci]
pqc-doctor probe <url> [--compare <jwt-or-json-or-file>] [--allow-remote]
                       [--max-bytes 32768] [--timeout 5000]
                       [--header authorization,cookie,signature] [--json] [--ci]
pqc-doctor schema <file-or-directory> [--json] [--ci]
```

Exit `0` when nothing critical failed, `1` when a cookie, header, probe ceiling, or column would truncate, and `2` when the input itself is wrong.

## Layout

```text
src/
  cli.ts                 commander entry
  commands/              jwt, probe, schema
  crypto/                JWT codec, ES256, ML-DSA / ML-KEM simulator
  probe/                 host guard and binary search
  schema/                SQL, Prisma, Drizzle, TypeORM scan
  reporters/             terminal, Markdown, JSON
tests/                   node:test
examples/                sample claims, schema, and the 431 server
```

`simulatePqcTokens`, `probeEndpoint`, and `scanSchema` are exported from the package for tests and other tools.

## Development

```bash
npm install
npm test
npm run typecheck
npm run build
```

## License

MIT.
