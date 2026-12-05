# WebGuard Security Scanner — Detection Methods Reference

**Generated:** 2026-12-03 | **Scanner Package:** `@webguard/analysis` | **Registered Detectors:** 13 | **Documented Pattern Rules:** 42 (6 shared + 36 detector-specific)

> This report documents the exact detection rules, regular expressions, AST visitors, taint flows, and configuration checks implemented in `@webguard/analysis`. It describes what WebGuard currently checks and its known static-analysis boundaries—no static scanner finds all vulnerabilities.

## Detection Styles Used by WebGuard {#detection-styles}

WebGuard combines three overarching static-analysis styles, executed across five internal `DetectionEngine` stages (`pattern` → `ast` → `dataflow` → `dependency` → `config`):

1. **Pattern / Regex Matching (`pattern`)** — Line and source-text regular expressions, high-entropy string scoring, and vendor token prefixes (e.g. hardcoded secrets, `TODO`/`FIXME` comments, and multi-language fallback rules for Python, PHP, Java, Ruby, Go, C#, and HTML templates).
2. **AST / Structural & Taint Dataflow Checks (`ast`, `dataflow`)** — JavaScript/TypeScript files are parsed with `@babel/parser` into a normalized AST, tagged with source and sink markers (`tagFile()`), and traced intra-procedurally with `traceTaint()` so user input flowing into SQL, NoSQL, SSTI/eval, XSS, or ORM sinks is flagged while sanitized or parameterized flows are ignored.
3. **Dependency, Route-Model & Configuration Checks (`dependency`, `config`)** — Manifest/lockfile parsing against an offline advisory & EOL snapshot (`ADVISORY_SNAPSHOT`, `EOL_RULES`), Express/NestJS route & middleware table analysis (`buildRouteTable()`), and infrastructure/sensitive-file checks (`.env`, `.gitignore`, Dockerfile, Docker Compose, Terraform).

## Table of Contents {#toc}

- [Detection Styles Used by WebGuard](#detection-styles)
- [Summary Table](#summary-table)
- [Shared Detection Foundations](#shared-foundations)
- [`example-todo-comment` — Security TODO left in code](#example-todo-comment)
- [`A1-sql-injection` — SQL injection](#a1-sql-injection)
- [`A2-nosql-injection` — NoSQL injection](#a2-nosql-injection)
- [`A3-ssti` — Server-side template injection / code evaluation](#a3-ssti)
- [`A4-xss` — Cross-site scripting (XSS)](#a4-xss)
- [`A5-hardcoded-secrets` — Hard-coded secret](#a5-hardcoded-secrets)
- [`A6-weak-crypto` — Weak cryptography](#a6-weak-crypto)
- [`A8-broken-access-control` — Broken access control / IDOR (candidate)](#a8-access-control)
- [`A9-mass-assignment` — Mass assignment / over-selection](#a9-mass-assignment)
- [`A10-missing-csrf` — Missing CSRF protection](#a10-missing-csrf)
- [`A7-sensitive-file-exposure` — Sensitive or backup file exposure](#a7-sensitive-file-exposure)
- [`A11-vulnerable-deps` — Vulnerable or typosquatted dependency](#a11-vulnerable-deps)
- [`A12-security-misconfig` — Security misconfiguration](#a12-security-misconfig)
- [How Detection Works End to End](#end-to-end)
- [Glossary of Regex and AST Terms](#glossary)

## Summary Table {#summary-table}

| Rule ID                                                     | Vulnerability Name                               | OWASP Category | CWE                                                                                                                                                                                                                 | Severity                                                                   | Patterns | Implementation File                                                       |
| ----------------------------------------------------------- | ------------------------------------------------ | -------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------- | -------: | ------------------------------------------------------------------------- |
| [`example-todo-comment`](#example-todo-comment)             | Security TODO left in code                       | undefined      | CWE-546 (Suspicious Comment)                                                                                                                                                                                        | `info`                                                                     |        1 | `packages/analysis/src/detection/detectors/example-todo-comment.ts`       |
| [`A1-sql-injection`](#a1-sql-injection)                     | SQL injection                                    | undefined      | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)                                                                                                                                         | `critical` (direct HTTP input to SQL sink) / `high` (indirect/other flows) |        3 | `packages/analysis/src/detection/detectors/a1-sql-injection.ts`           |
| [`A2-nosql-injection`](#a2-nosql-injection)                 | NoSQL injection                                  | undefined      | CWE-943 (Improper Neutralization of Special Elements in Data Query Logic)                                                                                                                                           | `critical` / `high`                                                        |        3 | `packages/analysis/src/detection/detectors/a2-nosql-injection.ts`         |
| [`A3-ssti`](#a3-ssti)                                       | Server-side template injection / code evaluation | undefined      | CWE-94 (Improper Control of Generation of Code)                                                                                                                                                                     | `critical` / `high`                                                        |        3 | `packages/analysis/src/detection/detectors/a3-ssti.ts`                    |
| [`A4-xss`](#a4-xss)                                         | Cross-site scripting (XSS)                       | undefined      | CWE-79 (Improper Neutralization of Input During Web Page Generation)                                                                                                                                                | `high` (DOM XSS, Reflected XSS, Stored XSS)                                |        5 | `packages/analysis/src/detection/detectors/a4-xss.ts`                     |
| [`A5-hardcoded-secrets`](#a5-hardcoded-secrets)             | Hard-coded secret                                | undefined      | CWE-798 (Use of Hard-coded Credentials)                                                                                                                                                                             | `critical` (in client-side/browser code) / `high` (server-side)            |        5 | `packages/analysis/src/detection/detectors/a5-hardcoded-secrets.ts`       |
| [`A6-weak-crypto`](#a6-weak-crypto)                         | Weak cryptography                                | undefined      | CWE-327 (Broken Crypto), CWE-916 (Insufficient Effort Password Hash), CWE-261 (Weak Encoding for Password)                                                                                                          | `high` (password hashing / weak cipher) / `medium` (broken hash) / `low`   |        3 | `packages/analysis/src/detection/detectors/a6-weak-crypto.ts`             |
| [`A8-broken-access-control`](#a8-access-control)            | Broken access control / IDOR (candidate)         | undefined      | CWE-862 (Missing Authorization), CWE-639 (Authorization Bypass Through User-Controlled Key / IDOR)                                                                                                                  | `high`                                                                     |        2 | `packages/analysis/src/detection/detectors/a8-access-control.ts`          |
| [`A9-mass-assignment`](#a9-mass-assignment)                 | Mass assignment / over-selection                 | undefined      | CWE-915 (Improperly Controlled Modification of Dynamically-Determined Object Attributes), CWE-213                                                                                                                   | `high`                                                                     |        2 | `packages/analysis/src/detection/detectors/a9-mass-assignment.ts`         |
| [`A10-missing-csrf`](#a10-missing-csrf)                     | Missing CSRF protection                          | undefined      | CWE-352 (Cross-Site Request Forgery)                                                                                                                                                                                | `medium`                                                                   |        1 | `packages/analysis/src/detection/detectors/a10-missing-csrf.ts`           |
| [`A7-sensitive-file-exposure`](#a7-sensitive-file-exposure) | Sensitive or backup file exposure                | undefined      | CWE-538 (Insertion of Sensitive Info into Externally-Accessible File), CWE-548 (Directory Listing), CWE-22 (Path Traversal), CWE-359 (Exposure of Private Personal Info)                                            | `high` / `medium`                                                          |        2 | `packages/analysis/src/detection/detectors/a7-sensitive-file-exposure.ts` |
| [`A11-vulnerable-deps`](#a11-vulnerable-deps)               | Vulnerable or typosquatted dependency            | undefined      | CWE-1395 (Dependency on Vulnerable Third-Party Component), CWE-1104 (Unmaintained Third-Party Components), CWE-1357 (Reliance on Insufficiently Trustworthy Component)                                              | `critical` / `high` / `medium` / `low`                                     |        2 | `packages/analysis/src/detection/detectors/a11-vulnerable-deps.ts`        |
| [`A12-security-misconfig`](#a12-security-misconfig)         | Security misconfiguration                        | undefined      | CWE-16 (Configuration), CWE-209 (Error Message Info Exposure), CWE-693 (Protection Mechanism Failure), CWE-548 (Directory Listing), CWE-912 (Hidden Functionality), CWE-1059 (Insufficient Technical Documentation) | `high` / `medium` / `low`                                                  |        4 | `packages/analysis/src/detection/detectors/a12-security-misconfig.ts`     |

## Shared Detection Foundations {#shared-foundations}

These shared AST, taint, route-table, and profiler rules run before or alongside individual detectors and supply the tags and models that detectors query.

#### FOUND-1: HTTP Input & User Profile AST Taint Sources (`HTTP_INPUT`, `USER_PROFILE`)

**Source:** [`packages/analysis/src/ast/tagging.ts`](../packages/analysis/src/ast/tagging.ts#L12-L15) (lines 12–15)

```typescript
const HTTP_INPUT =
  /^(req|request|ctx\.request|ctx)\.(body|query|params|headers|cookies|signedCookies|files?|rawBody|url|originalUrl|path|hostname|ip)(\.|$)/;

const USER_PROFILE =
```

**Pattern Breakdown:**

| Piece / Token                                  | What It Matches                                                                                                                                                           |
| ---------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `(^\|\.)(req\|request\|ctx\.request)\.`        | Matches request objects such as `req.`, `request.`, `ctx.request.`, or `this.req.`.                                                                                       |
| `(body\|query\|params\|headers\|cookies)\b`    | Matches the standard Express/Koa/Fastify user-controlled request bags.                                                                                                    |
| `(^\|\.)(req\|request)\.(get\|header\|param)$` | Matches helper accessors like `req.get(...)` or `req.header(...)`.                                                                                                        |
| `(^\|\.)ctx\.(query\|params\|request\.body)\b` | Matches Koa context input properties.                                                                                                                                     |
| `^cookies\.(get\|getAll)$`                     | Matches Next.js `cookies().get(...)` / `cookies().getAll()`.                                                                                                              |
| `USER_PROFILE`                                 | Matches `user.*`, `currentUser.*`, `loggedInUser.*`, `authUser.*`, `profile.*`, `account.*`, `member.*`, `customer.*` profile fields for stored-XSS second-order sources. |

**Why this pattern is used:** Before any dataflow detector runs, `tagFile()` walks every JS/TS AST and tags expressions matching `HTTP_INPUT` as `source:http-input` and `USER_PROFILE` as `source:user-profile`. Detectors query these tags instead of duplicating request-shape logic.

**Detected (vulnerable) example:**

```javascript
const id = req.query.id; // tagged source:http-input
```

**Not flagged (safe) example:**

```javascript
const id = Number(req.params.id); // Number() is treated as a numeric sanitizer by traceTaint
```

**Known limitations:** Only applies to JS/TS files parsed by Babel; custom wrapper functions (e.g. `getInput()`) are not automatically tagged unless they read `req.*` directly.

#### FOUND-2: Dynamically Assembled Client URL Source Pattern (`CLIENT_URL`)

**Source:** [`packages/analysis/src/ast/tagging.ts`](../packages/analysis/src/ast/tagging.ts#L18-L27) (lines 18–27)

```typescript
const CLIENT_URL = new RegExp(
  [
    // location.search / window.location.hash / document.location.href ...
    String.raw`(^|\.)location\.(search|hash|href|pathname)$`,
    String.raw`^(window\.|document\.)?(document\.)?(URL|documentURI|referrer|baseURI)$`,
    String.raw`^window\.name$`,
    // Angular ActivatedRoute: this.route.snapshot.queryParams.q, route.paramMap, ...
    String.raw`(^|\.)(route|activatedRoute|activeRoute)\.(snapshot\.)?(queryParams|params|queryParamMap|paramMap|fragment)(\.|$)`,
  ].join('|'),
);
```

**Dynamic Pattern Assembly:** Assembled by joining `location.(search|hash|href|pathname)`, `window/document.(URL|documentURI|referrer|baseURI)`, `window.name`, and Angular `ActivatedRoute` params with `|`.

Resolved effective regex:

```text
(not found)
```

**Why this pattern is used:** DOM-based XSS depends on browser-controlled URL/navigation inputs. Building `CLIENT_URL` from a list of `String.raw` fragments keeps the member list readable while compiling into one combined regular expression.

**Detected (vulnerable) example:**

```javascript
const q = window.location.search; // tagged source:client-url
```

**Known limitations:** Does not track inputs read through third-party router state hooks outside `location.*`, `document.*`, `window.name`, and Angular `ActivatedRoute`.

#### FOUND-3: AST Sink Tag Rules (`DEFAULT_TAG_RULES`, including `sink:command-exec`)

**Source:** [`packages/analysis/src/ast/tagging.ts`](../packages/analysis/src/ast/tagging.ts#L59-L91) (lines 59–91)

```typescript
    tag: 'sink:dom-html',
    description: 'Writes HTML into the DOM',
    match: (n) =>
      (n.type === 'Assignment' &&
        n.left?.type === 'MemberAccess' &&
        (n.left.property === 'innerHTML' || n.left.property === 'outerHTML')) ||
      (n.type === 'Call' &&
        ['document.write', 'document.writeln', '*.insertAdjacentHTML'].some((p) =>
          matchesName(n.name, p),
        )),
  },
  {
    tag: 'sink:code-exec',
    description: 'Evaluates a string as code',
    match: (n) =>
      n.type === 'Call' &&
      [
        'eval',
        'Function',
        'setTimeout',
        'setInterval',
        'vm.runInContext',
        'vm.runInNewContext',
        'vm.runInThisContext',
      ].some((p) => matchesName(n.name, p)) &&
      // setTimeout/setInterval are only dangerous with a string argument.
      (!/^set(Timeout|Interval)$/.test(n.name ?? '') ||
        n.arguments?.[0]?.type === 'StringLiteral' ||
        n.arguments?.[0]?.type === 'TemplateLiteral' ||
        n.arguments?.[0]?.type === 'Binary'),
  },
  {
    tag: 'sink:command-exec',
```

**Why this pattern is used:** Tags DOM HTML sinks (`dangerouslySetInnerHTML`, `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `document.writeln`), code-execution sinks (`eval`, `Function`, `vm.*`), and child-process command sinks (`exec`, `execSync`, `spawn`, `spawnSync`, `execFile`, `execFileSync`). Note: `sink:command-exec` is tagged in the AST layer, though no standalone command-injection detector is currently registered in `createDefaultDetectorRegistry()`.

**Detected (vulnerable) example:**

```javascript
el.innerHTML = userBio; // tagged sink:dom-html
child_process.exec(cmd); // tagged sink:command-exec
```

**Known limitations:** Tagging alone does not emit a finding; a registered detector must consume the tag (e.g., `A4-xss` consumes `sink:dom-html`, `A3-ssti` consumes `eval`/`Function`/`vm.*`).

#### FOUND-4: Intra-Procedural Taint Sanitizers & Coercions (`traceTaint`)

**Source:** [`packages/analysis/src/ast/taint.ts`](../packages/analysis/src/ast/taint.ts#L62-L104) (lines 62–104)

```typescript
const NUMERIC_SANITIZERS = [
  'Number',
  'parseInt',
  'parseFloat',
  'Boolean',
  'Number.parseInt',
  'Number.parseFloat',
  'Math.abs',
  'Math.floor',
  'Math.ceil',
  'Math.round',
  'Math.max',
  'Math.min',
  'isNaN',
  'Number.isInteger',
  'Array.isArray',
];

const SCALAR_COERCIONS = ['String', '*.toString', 'JSON.stringify'];

/** String methods whose result is derived from the receiver (and, for some, the arguments). */
const STRING_METHODS = new Set([
  'trim', 'trimStart', 'trimEnd', 'substring', 'substr', 'slice', 'toLowerCase', 'toUpperCase',
  'toLocaleLowerCase', 'toLocaleUpperCase', 'normalize', 'padStart', 'padEnd', 'repeat',
  'replace', 'replaceAll', 'concat', 'split', 'join', 'toString', 'valueOf', 'at', 'charAt',
]); // prettier-ignore
/** String methods whose *arguments* also flow into the result. */
const ARG_FLOW_METHODS = new Set(['replace', 'replaceAll', 'concat', 'padStart', 'padEnd', 'join']);

const TRANSPARENT_RAW = new Set([
  'TSAsExpression',
  'TSSatisfiesExpression',
  'TSNonNullExpression',
  'TSTypeAssertion',
  'ParenthesizedExpression',
  'AwaitExpression',
  'SpreadElement',
  'ExpressionStatement',
]);

const CONSTANT_GLOBALS = new Set(['undefined', 'NaN', 'Infinity']);
/** Values configured by the operator, not the attacker. */
const TRUSTED_ROOTS = /^(process\.env|Math|Number|JSON|Date|os|path)(\.|$)/;
```

**Why this pattern is used:** `traceTaint()` tracks taint across local assignments, template literals, `+` concatenation, string methods, and array callbacks within a single function. Calling numeric parsers (`parseInt`, `Number`, `Math.*`), scalar coercions (`String`, `Boolean`, `JSON.stringify`), or `TRUSTED_ROOTS` (`process.env`, `Math`, `Number`, `JSON`, `Date`, `os`, `path`) clears taint so safe coercions do not trigger injection findings.

**Detected (vulnerable) example:**

```javascript
const raw = req.query.name;
const q = "SELECT * FROM users WHERE name = '" + raw + "'"; // tainted
```

**Not flagged (safe) example:**

```javascript
const id = parseInt(req.query.id, 10);
const q = `SELECT * FROM users WHERE id = ${id}`; // taint cleared by parseInt
```

**Known limitations:** Intra-procedural only: taint does not cross function call boundaries into helper modules, except for known callback methods (`map`, `filter`, etc.) and class-field reads on `this.<field>`.

#### FOUND-5: Route Table & Auth/CSRF Middleware Matchers (`route-table.ts`)

**Source:** [`packages/analysis/src/routes/route-table.ts`](../packages/analysis/src/routes/route-table.ts#L57-L68) (lines 57–68)

```typescript
const AUTH_MW =
  /auth|login|logged|verify|jwt|bearer|token|passport|guard|protect|requireUser|ensure|session|isAuthorized|isAdmin|role|permission/i;
const BEARER_MW =
  /jwt|bearer|token|isAuthorized|expressJwt|AuthGuard\(\s*['"`]?jwt|passport\.authenticate\(\s*['"`](jwt|bearer)/i;
const SESSION_MW =
  /session|isAuthenticated|ensureLoggedIn|ensureAuthenticated|requireLogin|loggedIn|cookie|passport\.authenticate\(\s*['"`]local/i;
const ROLE_MW =
  /admin|role|permission|privilege|authoriz(e|ation)(?!d)|hasRole|checkRole|isAccounting|PoliciesGuard|\bcan[A-Z]\w*/i;
/** Session/body-parsing setup: infrastructure, not an authentication check. */
const INFRA_MW =
  /^(express\.\w+|bodyParser\.\w+|cookieParser|helmet|cors|compression|morgan|(express)?[sS]ession|cookieSession|passport\.(initialize|session))\s*\(/;
const CSRF_MW = /csrf|csurf|xsrf|lusca/i;
```

**Why this pattern is used:** Access control (`A8`), mass assignment (`A9`), and CSRF (`A10`) detectors rely on `buildRouteTable()` to inspect Express and NestJS route handlers, extracting HTTP methods, route paths, and middleware/guard names (`auth`, `jwt`, `session`, `csrf`, `helmet`, `rateLimit`, etc.).

**Detected (vulnerable) example:**

```javascript
app.delete('/api/users/:id', deleteUser); // route table records hasAuth: false
```

**Not flagged (safe) example:**

```javascript
app.delete('/api/users/:id', requireAuth, deleteUser); // requireAuth matches AUTH_MW
```

**Known limitations:** Recognizes middleware by identifier name/regex; an auth middleware with an unconventional name like `gatekeeper()` may not be recognized unless it sets `req.user` inline.

#### FOUND-6: Sensitive Path Classification (`sensitiveCategories` in Profiler)

**Source:** [`packages/analysis/src/profiler/profiler.ts`](../packages/analysis/src/profiler/profiler.ts#L107-L133) (lines 107–133)

```typescript
function sensitiveCategories(relPath: string): SensitivePathCategory[] {
  const segments = relPath.split('/');
  const base = segments.at(-1)!;
  const dirs = segments.slice(0, -1);
  const lower = base.toLowerCase();
  const categories: SensitivePathCategory[] = [];

  if (/^\.env(\..+)?$/i.test(base) || lower.endsWith('.env')) categories.push('env');
  if (/^(Dockerfile|Containerfile)(\..+)?$/i.test(base) || lower.endsWith('.dockerfile')) {
    categories.push('dockerfile');
  }
  if (/^(docker-)?compose([.-].+)?\.ya?ml$/i.test(base)) categories.push('compose');
  if (/\.(tf|tfvars|tfstate)$/i.test(base) || lower.endsWith('.tfstate.backup')) {
    categories.push('terraform');
  }
  const inInfraDir =
    dirs.some((d) => INFRA_DIRS.has(d.toLowerCase())) || relPath.startsWith('.github/workflows/');
  if (inInfraDir && /\.ya?ml$/i.test(base)) categories.push('infra-config');
  if (
    /\.(pem|key|p12|pfx|jks|keystore)$/i.test(base) ||
    /^id_(rsa|dsa|ecdsa|ed25519)$/.test(base) ||
    ['.npmrc', '.pypirc', '.htpasswd', '.netrc', 'credentials.json'].includes(lower)
  ) {
    categories.push('key-material');
  }
  if (dirs.some((d) => SERVED_DIRS.has(d.toLowerCase()))) categories.push('static-served');
  return categories;
```

**Why this pattern is used:** During project profiling, every discovered file is classified by filename and directory into `env`, `dockerfile`, `compose`, `terraform`, `infra-config`, `key-material`, and `static-served`. Config detectors (`A7`, `A12`) consume `ctx.configPaths` instead of re-walking the filesystem.

**Detected (vulnerable) example:**

```text
public/.env.production -> categories: ["env", "static-served"]
```

**Not flagged (safe) example:**

```text
src/config/defaults.json -> categories: []
```

**Known limitations:** Only examines path and filename conventions; files inside non-standard static folders not listed in `SERVED_DIRS` are not tagged `static-served`.

---

## example-todo-comment — Security TODO left in code {#example-todo-comment}

- **Rule ID:** `example-todo-comment`
- **OWASP Category:** `undefined`
- **CWE:** CWE-546 (Suspicious Comment)
- **Severity:** `info`
- **Technique Stage:** `pattern`
- **Implementation:** `packages/analysis/src/detection/detectors/example-todo-comment.ts`

### Overview

Flags `TODO SECURITY` (or `TODO: SECURITY`) comments left in source files. Leftover security TODO markers often indicate unfinished validation, temporary auth bypasses, or missing error handling.

### Detection Patterns

#### TODO-1: Security TODO Comment Matcher (`TODO_SECURITY`)

**Source:** [`packages/analysis/src/detection/detectors/example-todo-comment.ts`](../packages/analysis/src/detection/detectors/example-todo-comment.ts#L12-L12) (lines 12–12)

```typescript
const TODO_SECURITY = /(?:\/\/|#|\/\*|^\s*\*|<!--|--)\s*TODO\b[\s:(\-[]*SECURITY\b/i;
```

**Pattern Breakdown:**

| Piece / Token                         | What It Matches                                                                                              |
| ------------------------------------- | ------------------------------------------------------------------------------------------------------------ |
| `(?:\/\/\|#\|\/\*\|^\s*\*\|<!--\|--)` | Matches JS/TS (`//`, `/*`, `*`), Python/Shell (`#`), HTML (`<!--`), or SQL (`--`) comment prefixes.          |
| `\s*TODO\b[\s:(\-[]*SECURITY\b`       | Requires the word `TODO` followed by optional punctuation and the word `SECURITY`, case-insensitively (`i`). |

**Why this pattern is used:** Avoids noisy matches on ordinary feature `TODO` comments by requiring both `TODO` and `SECURITY` inside a comment prefix.

**Detected (vulnerable) example:**

```javascript
// TODO: SECURITY add authentication check before shipping
```

**Not flagged (safe) example:**

```javascript
// TODO: refactor helper name later
```

**Known limitations:** Plain `// TODO:` or `// FIXME:` comments without the word `SECURITY` are intentionally ignored.

### Rule-Level Logic

- Scans all source files (`ctx.sourceFiles`) line-by-line via `ctx.readText(sf.path)`.
- Fixed severity `info`, confidence `0.5`.

### Coverage Gaps

Does not inspect `FIXME` or `HACK` comments unless they contain `TODO` and `SECURITY`.

---

## A1-sql-injection — SQL injection {#a1-sql-injection}

- **Rule ID:** `A1-sql-injection`
- **OWASP Category:** `undefined`
- **CWE:** CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)
- **Severity:** `critical` (direct HTTP input to SQL sink) / `high` (indirect/other flows)
- **Technique Stage:** `dataflow`
- **Implementation:** `packages/analysis/src/detection/detectors/a1-sql-injection.ts`

### Overview

SQL Injection occurs when untrusted user input is concatenated or interpolated directly into a database query string instead of being passed as bound parameters. An attacker can alter the query structure to read unauthorized data, bypass authentication, or modify/delete records.

### Detection Patterns

#### SQLI-1: Explicit SQL Sink Calls (`EXPLICIT_SINKS`)

**Source:** [`packages/analysis/src/detection/detectors/a1-sql-injection.ts`](../packages/analysis/src/detection/detectors/a1-sql-injection.ts#L42-L49) (lines 42–49)

```typescript
const EXPLICIT_SINKS = [
  'sequelize.query',
  '*.sequelize.query',
  'knex.raw',
  '*.knex.raw',
  '*.$queryRawUnsafe',
  '*.$executeRawUnsafe',
];
```

**Why this pattern is used:** Identifies database query methods whose names unambiguously execute raw SQL: Prisma (`$queryRawUnsafe`, `$executeRawUnsafe`), Sequelize (`sequelize.query`), Knex (`knex.raw`), and MySQL/Postgres/SQLite (`mysql.query`, `pool.query`, `db.query`, `db.execute`, `connection.query`, `client.query`).

**Detected (vulnerable) example:**

```typescript
await prisma.$queryRawUnsafe(`SELECT * FROM orders WHERE id = ${req.params.id}`);
```

**Not flagged (safe) example:**

```typescript
await prisma.$queryRaw`SELECT * FROM orders WHERE id = ${req.params.id}`;
```

**Known limitations:** JS/TS AST only. Tagged template calls like `prisma.$queryRaw\`...\`` are safe (parameterized by the driver) and excluded.

#### SQLI-2: Generic Query Sinks & DB Receiver Heuristic (`GENERIC_SINKS`, `DB_RECEIVER`)

**Source:** [`packages/analysis/src/detection/detectors/a1-sql-injection.ts`](../packages/analysis/src/detection/detectors/a1-sql-injection.ts#L51-L53) (lines 51–53)

```typescript
const GENERIC_SINKS = ['*.query', '*.execute', '*.raw'];
const DB_RECEIVER_METHODS = new Set(['run', 'all', 'get', 'each', 'exec']);
const DB_RECEIVER =
```

**Why this pattern is used:** Catches custom database wrappers (`*.query`, `*.execute`, `*.raw`) as well as SQLite-style methods (`run`, `all`, `get`, `each`, `exec`) when called on a receiver matching `DB_RECEIVER` (`db`, `sql`, `pool`, `conn`, `knex`, `prisma`, `sequelize`, `typeorm`, etc.).

**Detected (vulnerable) example:**

```javascript
appDb.all("SELECT * FROM users WHERE name = '" + req.query.name + "'");
```

**Not flagged (safe) example:**

```javascript
appDb.all('SELECT * FROM users WHERE name = ?', [req.query.name]);
```

**Known limitations:** If a database handle has an unrelated variable name (e.g. `store.get(req.query.key)`), `DB_RECEIVER` prevents false positives on Map/cache `.get()`.

#### SQLI-3: SQL Keyword Heuristic & SQL Sanitizers (`SQL_KEYWORDS`, `SQL_SANITIZERS`)

**Source:** [`packages/analysis/src/detection/detectors/a1-sql-injection.ts`](../packages/analysis/src/detection/detectors/a1-sql-injection.ts#L56-L57) (lines 56–57)

```typescript
const SQL_SANITIZERS = ['*.escape', 'escape', 'sqlstring.escape', 'SqlString.escape', '*.escapeId'];
const SQL_KEYWORDS =
```

**Why this pattern is used:** Confirms generic `.query()`/`.execute()` calls actually contain SQL verbs (`SELECT`, `INSERT`, `UPDATE`, `DELETE`, `DROP`, `UNION`, `WHERE`, `FROM`, `INTO`, `VALUES`, `ORDER BY`, `GROUP BY`, `HAVING`) and suppresses findings when `sqlstring.escape` / `*.escape` / `*.escapeId` is applied.

**Detected (vulnerable) example:**

```javascript
pool.query(`DELETE FROM items WHERE id = ${req.query.id}`);
```

**Not flagged (safe) example:**

```javascript
pool.query(`SELECT * FROM items WHERE id = ${sqlstring.escape(req.query.id)}`);
```

**Known limitations:** Applies to JS/TS AST files; non-JS languages (Python, PHP, Java, etc.) do not currently have a SQL injection pattern table in this detector.

### Rule-Level Logic

- Uses Babel AST + `traceTaint()` on the SQL string argument in JS/TS files.
- Requires both tainted user input (`source:http-input`) AND string building (`+` concatenation or template interpolation), so parameterized queries (`db.query("SELECT ... WHERE id = $1", [req.params.id])`) are not flagged.
- Test files (`isTestPath`) are skipped or lowered in confidence.

### Coverage Gaps

Only analyzes JS/TS files parsed by Babel; Python/PHP/Java/Go SQL calls and inter-procedural query builder wrappers across separate files are not traced.

---

## A2-nosql-injection — NoSQL injection {#a2-nosql-injection}

- **Rule ID:** `A2-nosql-injection`
- **OWASP Category:** `undefined`
- **CWE:** CWE-943 (Improper Neutralization of Special Elements in Data Query Logic)
- **Severity:** `critical` / `high`
- **Technique Stage:** `dataflow`
- **Implementation:** `packages/analysis/src/detection/detectors/a2-nosql-injection.ts`

### Overview

NoSQL Injection occurs when untrusted JSON objects or query parameters (such as `{ "$ne": "" }`) are passed directly into MongoDB/Mongoose document queries, or when user input reaches `$where` JavaScript evaluation.

### Detection Patterns

#### NOSQLI-1: MongoDB / Mongoose Query & Update Methods (`NOSQL_METHODS`, `UPDATE_METHODS`)

**Source:** [`packages/analysis/src/detection/detectors/a2-nosql-injection.ts`](../packages/analysis/src/detection/detectors/a2-nosql-injection.ts#L32-L37) (lines 32–37)

```typescript
const NOSQL_METHODS = new Set([
  'find', 'findOne', 'findOneAndUpdate', 'findOneAndDelete', 'findOneAndRemove', 'findOneAndReplace',
  'update', 'updateOne', 'updateMany', 'replaceOne', 'remove', 'deleteOne', 'deleteMany',
  'count', 'countDocuments', 'exists', 'distinct',
]); // prettier-ignore
const UPDATE_METHODS = /^(update|updateOne|updateMany|replaceOne|findOneAnd.*|remove|delete.*)$/;
```

**Why this pattern is used:** Targets Mongoose and native MongoDB filter methods (`find`, `findOne`, `findOneAndUpdate`, `findOneAndDelete`, `findById`, `updateOne`, `deleteOne`, `countDocuments`, `aggregate`, etc.) where an unvalidated `req.body` or `req.query` object lets attackers inject `$ne`/`$gt`/`$regex` operators.

**Detected (vulnerable) example:**

```javascript
User.findOne({ username: req.body.username, password: req.body.password });
```

**Not flagged (safe) example:**

```javascript
User.findOne({ username: String(req.body.username), password: String(req.body.password) });
```

**Known limitations:** JS/TS AST only. If a schema validator (e.g. Zod/Joi) validated `req.body` earlier in middleware, the detector may still flag the route if the coercion/validation is not visible in the same function.

#### NOSQLI-2: Collection / Model Receiver Heuristic (`COLLECTION_RECEIVER`)

**Source:** [`packages/analysis/src/detection/detectors/a2-nosql-injection.ts`](../packages/analysis/src/detection/detectors/a2-nosql-injection.ts#L38-L41) (lines 38–41)

```typescript
const COLLECTION_RECEIVER =
  /(^|\.)db\.|collection|Collection$|Model$|Repository$|^this\.(db|model|collection)\b/;

const CATEGORY = 'A05:2025-Injection' as const;
```

**Why this pattern is used:** Ensures generic method names like `.find()` or `.remove()` only trigger when called on a database/collection-looking receiver (e.g. `db.collection(...)`, `users`, `User`, `model`, `repo`, or Mongoose model imports), avoiding false positives on `Array.prototype.find`.

**Detected (vulnerable) example:**

```javascript
db.collection('users').find(req.query);
```

**Not flagged (safe) example:**

```javascript
items.find((x) => x.id === req.query.id); // Array.find with callback is not a NoSQL query
```

**Known limitations:** Custom collection variable names not matching `COLLECTION_RECEIVER` or `isModelish()` may be missed.

#### NOSQLI-3: Route Param Exclusion (`isRouteParam`)

**Source:** [`packages/analysis/src/detection/detectors/a2-nosql-injection.ts`](../packages/analysis/src/detection/detectors/a2-nosql-injection.ts#L50-L50) (lines 50–50)

```typescript
const isRouteParam = (n: AstNode) => /^(req|request|ctx)\.params(\.|$)/.test(n.name ?? '');
```

**Why this pattern is used:** Express route parameters (`req.params.id`) are always URL path strings rather than parsed JSON objects/operator maps, so passing `req.params.id` to `findById(req.params.id)` is not NoSQL operator injection.

**Detected (vulnerable) example:**

```javascript
User.find({ role: req.query.role }); // req.query can be an object ?role[$ne]=user
```

**Not flagged (safe) example:**

```javascript
User.findById(req.params.id); // Express route param is always a string
```

**Known limitations:** Wildcard route params (`req.params[0]`) are still strings, though format validation (e.g. ObjectId check) is still good practice.

### Rule-Level Logic

- Uses Babel AST + `traceTaint()` in JS/TS, checking whether filter arguments or nested `$where` properties come from `req.body`/`req.query` without scalar coercion (`String()`, `Number()`).

### Coverage Gaps

Only analyzes JS/TS files; cannot see Express-level `express-mongo-sanitize` middleware applied globally in another file.

---

## A3-ssti — Server-side template injection / code evaluation {#a3-ssti}

- **Rule ID:** `A3-ssti`
- **OWASP Category:** `undefined`
- **CWE:** CWE-94 (Improper Control of Generation of Code)
- **Severity:** `critical` / `high`
- **Technique Stage:** `dataflow`
- **Implementation:** `packages/analysis/src/detection/detectors/a3-ssti.ts`

### Overview

Server-Side Template Injection (SSTI) and Server-Side Code Injection happen when untrusted input is compiled as a template string or passed to `eval` / `Function` / `vm.runInNewContext`. Attackers can break out of template syntax or execute arbitrary JavaScript on the server.

### Detection Patterns

#### SSTI-1: Dynamic Code Execution Sinks (`EVAL_SINKS`)

**Source:** [`packages/analysis/src/detection/detectors/a3-ssti.ts`](../packages/analysis/src/detection/detectors/a3-ssti.ts#L28-L36) (lines 28–36)

```typescript
const EVAL_SINKS = [
  'eval',
  'window.eval',
  'global.eval',
  'globalThis.eval',
  'Function',
  'setTimeout',
  'setInterval',
];
```

**Why this pattern is used:** Flags `eval()`, `new Function()`, `setTimeout()`, and `setInterval()` when reached by tainted data (`traceTaint()`), because evaluating untrusted strings executes arbitrary JS.

**Detected (vulnerable) example:**

```javascript
const fn = new Function('return ' + req.body.expr);
```

**Not flagged (safe) example:**

```javascript
const data = JSON.parse(req.body.payload);
```

**Known limitations:** JS/TS AST only. Numeric/boolean coercions clear taint.

#### SSTI-2: Node `vm` Sandbox Sinks (`SANDBOX_SINKS`)

**Source:** [`packages/analysis/src/detection/detectors/a3-ssti.ts`](../packages/analysis/src/detection/detectors/a3-ssti.ts#L37-L43) (lines 37–43)

```typescript
const SANDBOX_SINKS = [
  'vm.runInContext',
  'vm.runInNewContext',
  'vm.runInThisContext',
  'vm.Script',
  'vm.compileFunction',
];
```

**Why this pattern is used:** Flags `vm.runInNewContext`, `vm.runInThisContext`, `vm.runInContext`, `vm.compileFunction`, and `new vm.Script` when fed tainted input, because Node’s `vm` module is not a security sandbox.

**Detected (vulnerable) example:**

```javascript
vm.runInNewContext(req.body.script, { result: 0 });
```

**Known limitations:** Does not flag static constant scripts.

#### SSTI-3: Template Engine Compile & Render Sinks (`TEMPLATE_SINKS`)

**Source:** [`packages/analysis/src/detection/detectors/a3-ssti.ts`](../packages/analysis/src/detection/detectors/a3-ssti.ts#L45-L50) (lines 45–50)

```typescript
const TEMPLATE_SINKS = [
  'pug.compile', 'pug.render', 'jade.compile', 'jade.render', 'ejs.compile', 'ejs.render',
  'handlebars.compile', 'Handlebars.compile', 'hbs.compile', '_.template', 'lodash.template',
  'nunjucks.renderString', 'doT.template', 'dot.template', 'swig.compile', 'swig.render',
  'Mustache.render', 'mustache.render', 'Vue.compile',
]; // prettier-ignore
```

**Why this pattern is used:** Identifies template engines (`ejs.render`, `ejs.compile`, `pug.render`, `pug.compile`, `handlebars.compile`, `Handlebars.compile`, `nunjucks.renderString`, `mustache.render`, `lodash.template`, `_.template`, `dot.template`, `eta.renderString`) where passing user input as the _template source_ allows arbitrary code execution.

**Detected (vulnerable) example:**

```javascript
const html = ejs.render(`<h1>Hello ${req.query.name}</h1>`);
```

**Not flagged (safe) example:**

```javascript
const html = ejs.render('<h1>Hello <%= name %></h1>', { name: req.query.name });
```

**Known limitations:** JS/TS AST only; Python Jinja2/PHP Twig/Ruby ERB are not scanned by this detector.

### Rule-Level Logic

- Uses Babel AST + `traceTaint()` so static constant templates (`ejs.render("<b>Hi</b>", data)`) are not flagged.
- Adjusts confidence via `confidenceFor(trace)` based on taint flow directness.

### Coverage Gaps

Only analyzes JS/TS files; cannot detect templates loaded from a user-editable database field at runtime.

---

## A4-xss — Cross-site scripting (XSS) {#a4-xss}

- **Rule ID:** `A4-xss`
- **OWASP Category:** `undefined`
- **CWE:** CWE-79 (Improper Neutralization of Input During Web Page Generation)
- **Severity:** `high` (DOM XSS, Reflected XSS, Stored XSS)
- **Technique Stage:** `dataflow`
- **Implementation:** `packages/analysis/src/detection/detectors/a4-xss.ts`

### Overview

Cross-Site Scripting (XSS) occurs when untrusted input is rendered into a browser page, DOM sink, or HTML template without proper escaping or sanitization. Attackers can execute arbitrary JavaScript in victims’ browsers to steal session tokens or hijack accounts.

### Detection Patterns

#### XSS-1: HTML Escaping & Sanitization Allowlist (`XSS_SANITIZERS`)

**Source:** [`packages/analysis/src/detection/detectors/a4-xss.ts`](../packages/analysis/src/detection/detectors/a4-xss.ts#L72-L91) (lines 72–91)

```typescript
const XSS_SANITIZERS = [
  'DOMPurify.sanitize',
  'purify.sanitize',
  '*.sanitize',
  'sanitize',
  'sanitizeHtml',
  'xss',
  'filterXSS',
  '*.filterXSS',
  'escape',
  'escapeHtml',
  '*.escape',
  '*.escapeHtml',
  'he.encode',
  'he.escape',
  'encodeURIComponent',
  'encodeURI',
  'xssFilters.inHTMLData',
  'entities.encodeHTML',
];
```

**Why this pattern is used:** Suppresses XSS findings when tainted data passes through recognized sanitizers (`DOMPurify.sanitize`, `sanitizeHtml`, `xss`, `escapeHtml`, `he.encode`, `validator.escape`, `encodeURIComponent`, etc.).

**Detected (vulnerable) example:**

```javascript
element.innerHTML = req.query.bio;
```

**Not flagged (safe) example:**

```javascript
element.innerHTML = DOMPurify.sanitize(req.query.bio);
```

**Known limitations:** Custom escaping functions not named in `XSS_SANITIZERS` will not suppress the finding.

#### XSS-2: DOM HTML Sinks (`sink:dom-html` & Angular `BYPASS`)

**Source:** [`packages/analysis/src/detection/detectors/a4-xss.ts`](../packages/analysis/src/detection/detectors/a4-xss.ts#L114-L116) (lines 114–116)

```typescript
const BYPASS = /^bypassSecurityTrust(Html|Script|Url|ResourceUrl|Style)$/;
const RESPONSE_ROOTS = new Set(['res', 'response', 'reply']);
const WHOLE_REQUEST_OBJECT = /^(req|request)\.(body|query|params|headers|cookies)$/;
```

**Why this pattern is used:** Inspects `sink:dom-html` nodes (`innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `dangerouslySetInnerHTML.__html`) and Angular `bypassSecurityTrustHtml`/`Script`/`Url` calls fed by `source:client-url`, `source:http-input`, or `source:user-profile`.

**Detected (vulnerable) example:**

```jsx
<div dangerouslySetInnerHTML={{ __html: user.bio }} />
```

**Not flagged (safe) example:**

```jsx
<div>{user.bio}</div>
```

**Known limitations:** Normal JSX `{expr}` bindings and `textContent` are auto-escaped and intentionally ignored.

#### XSS-3: Reflected Server Response Sinks (`RESPONSE_ROOTS` + `htmlInLiterals`)

**Source:** [`packages/analysis/src/detection/detectors/a4-xss.ts`](../packages/analysis/src/detection/detectors/a4-xss.ts#L185-L195) (lines 185–195)

```typescript
function htmlInLiterals(expr: AstNode): boolean {
  return stringParts(expr).some(
    (p) =>
      (p.type === 'StringLiteral' && /<\/?[a-z]/i.test(p.value ?? '')) ||
      (p.type === 'TemplateLiteral' &&
        p.children.some(
          (c) =>
            c.rawType === 'TemplateElement' &&
            /<\/?[a-z]/i.test((c.raw as { value: { raw: string } }).value.raw),
        )),
  );
```

**Why this pattern is used:** Flags `res.send(...)` / `reply.send(...)` when tainted HTTP input is embedded inside an HTML-like string (`<tag...>`), preventing false positives on JSON or plain-text APIs.

**Detected (vulnerable) example:**

```javascript
res.send(`<h1>Search: ${req.query.q}</h1>`);
```

**Not flagged (safe) example:**

```javascript
res.json({ query: req.query.q });
```

**Known limitations:** If the HTML tag is built in a separate variable without a literal `<tag>` at the sink, `htmlInLiterals` may not match.

#### XSS-4: Stored XSS Database Write & Renderable Fields (`STORE_METHODS`, `RENDERABLE_FIELDS`)

**Source:** [`packages/analysis/src/detection/detectors/a4-xss.ts`](../packages/analysis/src/detection/detectors/a4-xss.ts#L94-L101) (lines 94–101)

```typescript
const RENDERABLE_FIELDS = new Set([
  'description', 'comment', 'comments', 'message', 'bio', 'about', 'name', 'title', 'email',
  'username', 'content', 'text', 'review', 'address', 'note', 'notes', 'summary', 'caption',
  'html', 'label', 'displayName', 'firstName', 'lastName', 'fullName', 'subject', 'feedback',
  'body', 'signature', 'status', 'nickname',
]); // prettier-ignore

const STORE_METHODS = new Set([
```

**Why this pattern is used:** Correlates database writes (`create`, `update`, `save`, `insert`, etc.) of unescaped HTTP input into renderable profile fields (`bio`, `comment`, `title`, `description`, etc.) with subsequent DOM rendering of `source:user-profile` fields.

**Detected (vulnerable) example:**

```javascript
await Comment.create({ body: req.body.body });
// later: el.innerHTML = comment.body;
```

**Known limitations:** Relies on field names matching `RENDERABLE_FIELDS` or `USER_PROFILE`.

#### XSS-5: Multi-Engine Template Unescaped Output (`TEMPLATE_PATTERNS`: EJS, Handlebars, Blade, Twig, Jinja2)

**Source:** [`packages/analysis/src/detection/detectors/a4-xss.ts`](../packages/analysis/src/detection/detectors/a4-xss.ts#L212-L219) (lines 212–219)

```typescript
const TEMPLATE_PATTERNS: Array<{ kind: string; re: RegExp; unsafe: boolean }> = [
  { kind: '[innerHTML]', re: /\[innerHTML\]\s*=\s*"([^"]*)"/g, unsafe: false },
  { kind: 'v-html', re: /v-html\s*=\s*"([^"]*)"/g, unsafe: true },
  { kind: '{@html}', re: /\{@html\s+([^}]*)\}/g, unsafe: true },
  { kind: '<%- %>', re: /<%-\s*([\s\S]*?)%>/g, unsafe: true },
  { kind: '!{}', re: /!\{([^}]*)\}/g, unsafe: true },
  { kind: '{{{ }}}', re: /\{\{\{\s*([^}]*?)\s*\}\}\}/g, unsafe: true },
];
```

**Why this pattern is used:** Scans `.ejs`, `.hbs`, `.handlebars`, `.blade.php`, `.twig`, `.html`, and `.j2` template files for raw/unescaped output tags (`<%- ... %>`, `{{{ ... }}}`, `{!! ... !!}`, `|raw`, `|safe`, `v-html=`, `[innerHTML]=`) that bypass automatic HTML escaping.

**Detected (vulnerable) example:**

```html
<div class="comment"><%- comment.body %></div>
```

**Not flagged (safe) example:**

```html
<div class="comment"><%= comment.body %></div>
```

**Known limitations:** Flags unescaped template directives even if the backend sanitized the value with DOMPurify beforehand.

### Rule-Level Logic

- Distinguishes **DOM XSS** (`source:client-url`), **Reflected XSS** (`source:http-input`), **Stored XSS** (`source:user-profile` / `STORE_METHODS`), and **Template XSS** (`TEMPLATE_PATTERNS`).
- Checks `XSS_SANITIZERS` in the taint path before emitting a finding.

### Coverage Gaps

Cannot evaluate Content-Security-Policy headers enforced by a reverse proxy or CDN at runtime.

---

## A5-hardcoded-secrets — Hard-coded secret {#a5-hardcoded-secrets}

- **Rule ID:** `A5-hardcoded-secrets`
- **OWASP Category:** `undefined`
- **CWE:** CWE-798 (Use of Hard-coded Credentials)
- **Severity:** `critical` (in client-side/browser code) / `high` (server-side)
- **Technique Stage:** `pattern`
- **Implementation:** `packages/analysis/src/detection/detectors/a5-hardcoded-secrets.ts`

### Overview

Hardcoded secrets are API keys, private keys, database passwords, or signing tokens committed directly into source code or config files. Anyone with repository or client-bundle access can extract them to impersonate the service or access sensitive systems.

### Detection Patterns

#### SEC-1: High-Confidence Provider Token Formats (`KNOWN_FORMATS`)

**Source:** [`packages/analysis/src/detection/detectors/a5-hardcoded-secrets.ts`](../packages/analysis/src/detection/detectors/a5-hardcoded-secrets.ts#L55-L92) (lines 55–92)

```typescript
const KNOWN_FORMATS: KnownFormat[] = [
  { label: 'AWS access key ID', re: /\b((?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16})\b/g, confidence: 0.9 },
  {
    label: 'AWS secret access key',
    re: /aws[\w.-]{0,30}(?:secret|private)[\w.-]{0,30}["']?\s*[:=]\s*["'`]?([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])/gi,
    confidence: 0.85,
  },
  { label: 'Google API key', re: /\b(AIza[0-9A-Za-z_-]{35})(?![0-9A-Za-z_-])/g, confidence: 0.85 },
  { label: 'Slack token', re: /\b(xox[baprs]-[0-9A-Za-z-]{10,})/g, confidence: 0.9 },
  {
    label: 'Slack webhook URL',
    re: /(https:\/\/hooks\.slack\.com\/services\/T[0-9A-Z]+\/B[0-9A-Z]+\/[0-9A-Za-z]{20,})/g,
    confidence: 0.9,
  },
  {
    label: 'GitHub token',
    re: /\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})/g,
    confidence: 0.9,
  },
  { label: 'npm token', re: /\b(npm_[A-Za-z0-9]{36})\b/g, confidence: 0.9 },
  { label: 'Stripe secret key', re: /\b((?:sk|rk)_live_[0-9a-zA-Z]{20,})/g, confidence: 0.9 },
  { label: 'SendGrid API key', re: /\b(SG\.[\w-]{22}\.[\w-]{43})/g, confidence: 0.9 },
  {
    label: 'JSON Web Token',
    re: /\b(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,})/g,
    confidence: 0.75,
  },
  {
    label: 'private key',
    re: /(-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----)/g,
    confidence: 0.95,
  },
  {
    label: 'password in connection URL',
    re: /\b[a-z][a-z0-9+.-]*:\/\/[^\s:@/'"`]+:([^\s@/'"`]{3,})@[^\s'"`]+/gi,
    confidence: 0.7,
  },
];
```

**Why this pattern is used:** Matches unmistakable vendor token prefixes and PEM private key headers: AWS Access Key (`AKIA...`), GitHub PAT (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`), Stripe live/test keys (`sk_live_`, `rk_live_`, `sk_test_`), Slack tokens (`xoxb-`, `xoxp-`, `xoxa-`, `xoxr-`), Google API key (`AIza...`), SendGrid (`SG.`), OpenAI (`sk-`), Anthropic (`sk-ant-`), Private Key PEM headers, JWTs (`eyJ...`), and URLs with embedded credentials (`://user:pass@`).

**Detected (vulnerable) example:**

```javascript
const awsKey = 'AKIA…[redacted, 20 chars]'; // matches AKIA[0-9A-Z]{16}
```

**Not flagged (safe) example:**

```javascript
const awsKey = process.env.AWS_ACCESS_KEY_ID;
```

**Known limitations:** All emitted tokens are redacted via `redact()`. Custom tokens without a vendor prefix fall through to `SECRET_NAME` / entropy checks.

#### SEC-2: Secret Variable/Key Name Matcher (`SECRET_NAME`, `PUBLIC_NAME`)

**Source:** [`packages/analysis/src/detection/detectors/a5-hardcoded-secrets.ts`](../packages/analysis/src/detection/detectors/a5-hardcoded-secrets.ts#L95-L97) (lines 95–97)

```typescript
const SECRET_NAME =
  /(pass(word|wd|phrase)?|pwd|secret|secret(or)?key|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret|auth[_-]?token|access[_-]?token|refresh[_-]?token|bearer[_-]?token|token|credentials?|signing[_-]?key|encryption[_-]?key|session[_-]?secret)$/i;
const PUBLIC_NAME = /^(public|pub)|publishable|client[_-]?id$/i;
```

**Why this pattern is used:** Catches generic credentials lacking a vendor prefix (e.g. `JWT_SECRET = "..."` or `dbPassword = "..."`), while `PUBLIC_NAME` excludes non-secret identifiers like `publicKey`, `publishableKey`, or `clientId`.

**Detected (vulnerable) example:**

```typescript
const jwtSecret = 'su…[redacted, 24 chars]';
```

**Not flagged (safe) example:**

```typescript
const clientId = 'my-oauth-app-id'; // excluded by PUBLIC_NAME
```

**Known limitations:** Requires the value to be a string literal that passes `isPlaceholder()` and `looksNonSecret()` filters.

#### SEC-3: Placeholder & Non-Secret Context Filters (`NON_SECRET_CONTEXT`, `isPlaceholder`, `looksNonSecret`)

**Source:** [`packages/analysis/src/detection/detectors/a5-hardcoded-secrets.ts`](../packages/analysis/src/detection/detectors/a5-hardcoded-secrets.ts#L99-L117) (lines 99–117)

```typescript
const NON_SECRET_CONTEXT =
  /(hash|checksum|integrity|sha\d*|md5|etag|uuid|guid|id|url|uri|href|path|regex|pattern|selector|class(name)?|style|template|query|sql|label|message|text|title|placeholder|description|name|key[_-]?name|type)$/i;

const LOCKFILES = new Set([
  'package-lock.json',
  'npm-shrinkwrap.json',
  'yarn.lock',
  'pnpm-lock.yaml',
  'composer.lock',
  'Gemfile.lock',
  'poetry.lock',
  'Pipfile.lock',
  'go.sum',
]);

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const HASH_SHAPED = /^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}|[0-9a-f]{128})$/i;

export function isPlaceholder(value: string): boolean {
```

**Why this pattern is used:** Reduces false positives on `.env.example` templates, documentation strings (`"your-api-key-here"`, `"changeme"`, `"xxxx"`), UUIDs, hex digests, and non-secret UI labels (`passwordLabel`, `tokenType`).

**Detected (vulnerable) example:**

```javascript
const dbPassword = 'Pr…[redacted, 16 chars]';
```

**Not flagged (safe) example:**

```javascript
const dbPassword = 'your-password-here';
const passwordLabel = 'Enter password';
```

**Known limitations:** A real secret accidentally containing substrings like `example` or `test` could be skipped by `isPlaceholder`.

#### SEC-4: Shannon Entropy High-Randomness Check (`shannonEntropy`, `isHighEntropy`)

**Source:** [`packages/analysis/src/detection/detectors/a5-hardcoded-secrets.ts`](../packages/analysis/src/detection/detectors/a5-hardcoded-secrets.ts#L151-L179) (lines 151–179)

```typescript
export function shannonEntropy(s: string): number {
  const counts = new Map<string, number>();
  for (const ch of s) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  let h = 0;
  for (const n of counts.values()) {
    const p = n / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

function isHighEntropy(s: string, o: Required<SecretsDetectorOptions>): boolean {
  if (s.length < o.minEntropyLength || s.length > 512 || /\s/.test(s)) return false;
  if (UUID.test(s) || HASH_SHAPED.test(s)) return false;
  if (/^[0-9a-f]+$/i.test(s)) return s.length >= 32 && shannonEntropy(s) >= o.hexEntropyThreshold;
  if (!/^[A-Za-z0-9+/=_-]+$/.test(s)) return false;
  if (!(/[a-z]/.test(s) && /[A-Z]/.test(s) && /\d/.test(s))) return false;
  return shannonEntropy(s) >= o.entropyThreshold;
}

interface Hit {
  path: string;
  line: number;
  value: string;
  label: string;
  confidence: number;
}

function lastSegment(name: string | undefined): string {
```

**Why this pattern is used:** Measures character randomness (bits per character) on candidate string literals so low-entropy words (`"localhost"`, `"development"`) are ignored while high-entropy random keys are flagged.

**Detected (vulnerable) example:**

```javascript
const apiKey = '9f…[redacted, 32 chars]'; // high entropy
```

**Not flagged (safe) example:**

```javascript
const apiKey = 'aaaaaaaaaaaaaaaaaaaaaaaa'; // low entropy
```

**Known limitations:** Base64-encoded non-secret data can have high entropy if assigned to a secret-sounding variable.

#### SEC-5: Lockfile Exclusions & Crypto/JWT Key Argument Calls (`LOCKFILES`, `KEY_ARGUMENTS`)

**Source:** [`packages/analysis/src/detection/detectors/a5-hardcoded-secrets.ts`](../packages/analysis/src/detection/detectors/a5-hardcoded-secrets.ts#L102-L112) (lines 102–112)

```typescript
const LOCKFILES = new Set([
  'package-lock.json',
  'npm-shrinkwrap.json',
  'yarn.lock',
  'pnpm-lock.yaml',
  'composer.lock',
  'Gemfile.lock',
  'poetry.lock',
  'Pipfile.lock',
  'go.sum',
]);
```

**Why this pattern is used:** Skips `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, etc. (whose SHA-512 integrity hashes look like high-entropy secrets) and `.env.example`/`.env.template` files. `KEY_ARGUMENTS` also inspects `jwt.sign(..., secret)` and `crypto.createHmac(..., key)`.

**Detected (vulnerable) example:**

```text
.env: STRIPE_KEY=sk…[redacted, 24 chars]
```

**Not flagged (safe) example:**

```text
.env.example: STRIPE_KEY=replace_with_your_key
```

**Known limitations:** Custom template filenames like `.env.dist` are scanned unless their values match `isPlaceholder`.

### Rule-Level Logic

- Every emitted secret snippet and evidence string is passed through `redact()` (keeping only the first 4 characters + `…[redacted, N chars]`).
- Client-side files (`isClientSide()`) elevate severity from `high` to `critical` because secrets ship to every user’s browser.
- Test files (`isTestPath`) get reduced confidence.

### Coverage Gaps

Cannot detect secrets injected only at runtime via CI/CD or cloud secret managers, nor secrets split across concatenated variables.

---

## A6-weak-crypto — Weak cryptography {#a6-weak-crypto}

- **Rule ID:** `A6-weak-crypto`
- **OWASP Category:** `undefined`
- **CWE:** CWE-327 (Broken Crypto), CWE-916 (Insufficient Effort Password Hash), CWE-261 (Weak Encoding for Password)
- **Severity:** `high` (password hashing / weak cipher) / `medium` (broken hash) / `low`
- **Technique Stage:** `ast`
- **Implementation:** `packages/analysis/src/detection/detectors/a6-weak-crypto.ts`

### Overview

Weak Cryptography covers broken hash algorithms (MD5, SHA-1) used for passwords or integrity, fast/unsalted hashes used for password storage instead of `bcrypt`/`argon2`/`scrypt`, weak ciphers (DES, RC4, ECB mode), and Base64/reversible encoding masquerading as encryption.

### Detection Patterns

#### CRYPTO-1: Broken Hash & Weak Cipher Rules (`WEAK_HASHES`, `HASH_LIBRARY_CALLS`, `WEAK_CIPHER`, `CRYPTOJS_WEAK`)

**Source:** [`packages/analysis/src/detection/detectors/a6-weak-crypto.ts`](../packages/analysis/src/detection/detectors/a6-weak-crypto.ts#L40-L59) (lines 40–59)

```typescript
const WEAK_HASHES = new Set(['md5', 'md4', 'md2', 'sha1', 'sha-1', 'ripemd', 'ripemd160']);
const HASH_LIBRARY_CALLS: Array<{ pattern: string; algorithm: string }> = [
  { pattern: 'md5', algorithm: 'md5' },
  { pattern: 'sha1', algorithm: 'sha1' },
  { pattern: 'sha256', algorithm: 'sha256' },
  { pattern: 'CryptoJS.MD5', algorithm: 'md5' },
  { pattern: 'CryptoJS.SHA1', algorithm: 'sha1' },
  { pattern: 'CryptoJS.SHA256', algorithm: 'sha256' },
  { pattern: 'CryptoJS.SHA512', algorithm: 'sha512' },
];
const WEAK_CIPHER =
  /(^|[-_])(des|des3|des-ede3?|3des|rc4|rc2|bf|blowfish|idea|cast5?|seed)([-_]|$)|ecb/i;
const CRYPTOJS_WEAK = [
  'CryptoJS.DES.encrypt',
  'CryptoJS.TripleDES.encrypt',
  'CryptoJS.RC4.encrypt',
  'CryptoJS.Rabbit.encrypt',
];

const CHECKSUM_CONTEXT =
```

**Why this pattern is used:** Flags `crypto.createHash("md5" | "sha1" | ...)`, `md5(...)`/`sha1(...)` library calls, `CryptoJS.MD5`/`SHA1`/`DES`/`RC4`/`ECB`, and Node `createCipheriv` with `des`/`rc4`/`bf`/`ecb` ciphers.

**Detected (vulnerable) example:**

```javascript
crypto.createHash('md5').update(password).digest('hex');
```

**Not flagged (safe) example:**

```javascript
await argon2.hash(password);
```

**Known limitations:** JS/TS AST only. Non-password checksums (`CHECKSUM_CONTEXT` / `FILE_INPUT`) are excluded or downgraded.

#### CRYPTO-2: Password Context Heuristic (`PASSWORDISH`, `SHORT_PASSWORDISH`)

**Source:** [`packages/analysis/src/detection/detectors/a6-weak-crypto.ts`](../packages/analysis/src/detection/detectors/a6-weak-crypto.ts#L32-L33) (lines 32–33)

```typescript
const PASSWORDISH = /(pass(word|wd|phrase)?|pwd|secret|credentials?)$/i;
const SHORT_PASSWORDISH = /(^|[._])(pw|pin|otp)$/i;
```

**Why this pattern is used:** Detects when a fast hash (`sha256`, `sha512`, `md5`, `sha1`) is applied to a password variable (`password`, `passwd`, `pwd`, `pin`, `otp`, `secret`). Even SHA-256 is too fast for passwords (CWE-916) and must be replaced with `argon2`, `bcrypt`, or `scrypt`.

**Detected (vulnerable) example:**

```javascript
const hash = crypto.createHash('sha256').update(userPassword).digest('hex');
```

**Not flagged (safe) example:**

```javascript
const hash = await bcrypt.hash(userPassword, 12);
```

**Known limitations:** Relies on identifier/context naming around the hash call.

#### CRYPTO-3: Base64 / Encoding Used for Passwords or Encryption (`ENCODING_CALLS`, `ENCRYPTION_CONTEXT`)

**Source:** [`packages/analysis/src/detection/detectors/a6-weak-crypto.ts`](../packages/analysis/src/detection/detectors/a6-weak-crypto.ts#L69-L74) (lines 69–74)

```typescript
const ENCODING_CALLS = [
  'btoa', 'atob', 'window.btoa', 'window.atob', 'base64.encode', 'base64.decode', 'Base64.encode',
  'Base64.decode', 'base64url.encode', 'base64url.decode', 'z85.encode', 'z85.decode', 'rot13',
  'str_rot13', 'CryptoJS.enc.Base64.stringify', 'CryptoJS.enc.Base64.parse', 'hex.encode', 'hex.decode',
]; // prettier-ignore
const ENCRYPTION_CONTEXT = /(en|de)crypt|cipher|obfusc|coupon/i;
```

**Why this pattern is used:** Flags `btoa`, `atob`, `Buffer.from(..., "base64")`, or `encodeURIComponent` when used in password storage or encryption contexts (CWE-261), since Base64 is reversible encoding, not encryption.

**Detected (vulnerable) example:**

```javascript
const encryptedPassword = Buffer.from(password).toString('base64');
```

**Not flagged (safe) example:**

```javascript
const iv = crypto.randomBytes(16);
crypto.createCipheriv('aes-256-gcm', keyFromEnv, iv);
```

**Known limitations:** Only triggers when `ENCRYPTION_CONTEXT` or `PASSWORDISH` signals are present.

### Rule-Level Logic

- Elevates `CWE-916` (`high`) when weak or fast hashing is used in a password context.
- Suppresses non-security file checksums via `isChecksumUse()` (`CHECKSUM_CONTEXT`, `FILE_INPUT`).

### Coverage Gaps

Only analyzes JS/TS files; cannot verify key lengths stored in external KMS or TLS cipher suites configured on a load balancer.

---

## A8-broken-access-control — Broken access control / IDOR (candidate) {#a8-access-control}

- **Rule ID:** `A8-broken-access-control`
- **OWASP Category:** `undefined`
- **CWE:** CWE-862 (Missing Authorization), CWE-639 (Authorization Bypass Through User-Controlled Key / IDOR)
- **Severity:** `high`
- **Technique Stage:** `dataflow`
- **Implementation:** `packages/analysis/src/detection/detectors/a8-access-control.ts`

### Overview

Broken Access Control occurs when sensitive routes (mutations, admin paths, or user-scoped lookups) lack authentication middleware or ownership/authorization checks, enabling privilege escalation or IDOR (Insecure Direct Object Reference).

### Detection Patterns

#### BAC-1: DB Lookup & Write Sinks (`KEY_LOOKUPS`, `WHERE_LOOKUPS`, `WRITES`)

**Source:** [`packages/analysis/src/detection/detectors/a8-access-control.ts`](../packages/analysis/src/detection/detectors/a8-access-control.ts#L33-L45) (lines 33–45)

```typescript
const KEY_LOOKUPS = new Set([
  'findByPk',
  'findById',
  'findByIdAndUpdate',
  'findByIdAndDelete',
  'findByIdAndRemove',
]);
const WHERE_LOOKUPS = new Set([
  'findOne', 'findAll', 'findOneBy', 'findBy', 'update', 'destroy', 'delete', 'deleteOne',
  'deleteMany', 'updateOne', 'updateMany', 'findOneAndUpdate', 'findOneAndDelete',
  'findOneAndRemove', 'remove', 'count',
]); // prettier-ignore
const WRITES = new Set([
```

**Why this pattern is used:** Identifies Mongoose, Prisma, Sequelize, and TypeORM record lookups/mutations (`findById`, `findUnique`, `findFirst`, `findOne`, `update`, `delete`, etc.) inside route handlers so ownership/IDOR checks can be verified.

**Detected (vulnerable) example:**

```javascript
app.get('/api/orders/:id', requireAuth, (req, res) => Order.findById(req.params.id));
```

**Not flagged (safe) example:**

```javascript
app.get('/api/orders/:id', requireAuth, (req, res) =>
  Order.findOne({ _id: req.params.id, userId: req.user.id }),
);
```

**Known limitations:** JS/TS Express & NestJS routes only.

#### BAC-2: IDOR Ownership & Identity Matchers (`OWNER_KEY`, `OWNED_FK`, `OWNERSHIP_CHECK`, `SENSITIVE_PATH`)

**Source:** [`packages/analysis/src/detection/detectors/a8-access-control.ts`](../packages/analysis/src/detection/detectors/a8-access-control.ts#L56-L66) (lines 56–66)

```typescript
const CLIENT_INPUT = /^(req|request|ctx)\.(params|query|body)(\.|$)/;
const ID_KEY = /^(id|_id|[A-Za-z]+Id)$/;
const OWNER_KEY =
  /^(UserId|userId|user_id|ownerId|owner|createdBy|AccountId|accountId|CustomerId|customerId)$/;
const OWNED_FK =
  /^(Basket|Order|Card|Address|Wallet|Account|Payment|Cart|Invoice|Profile|Delivery|Document|Message)Id$/i;
const IDENTITY_TEXT =
  /req\.(user|session|auth)\b|res\.locals\.(user|auth)|currentUser|loggedInUser|authenticatedUser|authUser|session\.user|authenticatedUsers/;
const OWNERSHIP_CHECK =
  /(UserId|userId|ownerId|owner|createdBy)\b[^;\n]{0,80}(===|!==|==|!=)[^;\n]{0,80}(req\.(user|session|auth)|loggedInUser|currentUser|authenticatedUser)|(req\.(user|session|auth)|loggedInUser|currentUser|authenticatedUser)[^;\n]{0,80}(===|!==|==|!=)[^;\n]{0,80}(UserId|userId|ownerId|owner)/;
const SENSITIVE_PATH =
```

**Why this pattern is used:** Flags routes taking a client-controlled `id` (`CLIENT_INPUT` + `ID_KEY`) or touching `SENSITIVE_PATH` (`/admin`, `/internal`, `/users`, `/billing`, etc.) without an `OWNERSHIP_CHECK` comparing the record’s `OWNER_KEY`/`OWNED_FK` against `IDENTITY_TEXT` (`req.user`, `currentUser`, etc.).

**Detected (vulnerable) example:**

```javascript
app.delete('/api/users/:id', deleteUser); // missing auth & ownership check
```

**Not flagged (safe) example:**

```javascript
app.delete('/api/users/:id', requireAuth, requireRole('admin'), deleteUser);
```

**Known limitations:** Cannot verify ownership checks hidden inside database row-level security (RLS) policies or separate service layers.

### Rule-Level Logic

- Uses `buildRouteTable()` for Express and NestJS apps, checking router-level `router.use(auth)` as well as route-level middleware and inline `req.user` checks.
- Marks findings with lower confidence when project-wide middleware could not be resolved statically.

### Coverage Gaps

Cannot verify business-logic authorization rules (e.g. "managers can only edit employees in their own department").

---

## A9-mass-assignment — Mass assignment / over-selection {#a9-mass-assignment}

- **Rule ID:** `A9-mass-assignment`
- **OWASP Category:** `undefined`
- **CWE:** CWE-915 (Improperly Controlled Modification of Dynamically-Determined Object Attributes), CWE-213
- **Severity:** `high`
- **Technique Stage:** `dataflow`
- **Implementation:** `packages/analysis/src/detection/detectors/a9-mass-assignment.ts`

### Overview

Mass Assignment occurs when an API handler passes `req.body` (or an unfiltered spread `{ ...req.body }`) directly into an ORM `.create()`, `.update()`, or `Object.assign(user, req.body)`. Attackers can supply extra fields like `role: "admin"` or `isAdmin: true` to escalate privileges.

### Detection Patterns

#### MASS-1: ORM Write & Merge Sinks (`WRITE_METHODS`, `SELECTOR_FIRST`, `MERGE_CALLS`)

**Source:** [`packages/analysis/src/detection/detectors/a9-mass-assignment.ts`](../packages/analysis/src/detection/detectors/a9-mass-assignment.ts#L38-L59) (lines 38–59)

```typescript
const WRITE_METHODS = new Set([
  'create', 'build', 'bulkCreate', 'update', 'upsert', 'insert', 'insertOne', 'insertMany',
  'updateOne', 'updateMany', 'findOneAndUpdate', 'findByIdAndUpdate', 'replaceOne', 'set',
]); // prettier-ignore
const SELECTOR_FIRST = new Set([
  'update',
  'updateOne',
  'updateMany',
  'findOneAndUpdate',
  'findByIdAndUpdate',
  'replaceOne',
]);
const MERGE_CALLS = [
  'Object.assign',
  '_.assign',
  '_.merge',
  '_.extend',
  'lodash.merge',
  'merge',
  'extend',
];
const WHOLE_REQUEST = /^(req|request)\.(body|query)$|^ctx\.request\.body$/;
```

**Why this pattern is used:** Targets Prisma (`create`, `update`, `upsert`), Mongoose/Sequelize (`create`, `update`, `findByIdAndUpdate`, `findOneAndUpdate`), TypeORM (`save`, `insert`), and `Object.assign` / `_.merge` when handed an unfiltered `WHOLE_REQUEST` (`req.body`, `req.query`, `ctx.request.body`).

**Detected (vulnerable) example:**

```javascript
await User.findByIdAndUpdate(req.user.id, req.body);
```

**Not flagged (safe) example:**

```javascript
const { name, bio } = req.body;
await User.findByIdAndUpdate(req.user.id, { name, bio });
```

**Known limitations:** JS/TS AST only.

#### MASS-2: Privileged/Sensitive Fields & Validation Allowlists (`PRIVILEGED`, `SENSITIVE`, `VALIDATION_MW`, `VALIDATION_IN_HANDLER`, `SELECTION_KEYS`)

**Source:** [`packages/analysis/src/detection/detectors/a9-mass-assignment.ts`](../packages/analysis/src/detection/detectors/a9-mass-assignment.ts#L61-L68) (lines 61–68)

```typescript
const PRIVILEGED =
  /^(role|roles|isAdmin|admin|is_admin|isStaff|permissions?|privileges?|accessLevel|UserId|userId|ownerId|price|balance|credit|walletBalance|discount|deluxeToken|totpSecret|isVerified|emailVerified|approved|isActive)$/;
const SENSITIVE =
  /^(password|passwordHash|hash|salt|token|secret|totpSecret|apiKey|deluxeToken|resetToken|refreshToken)$/i;
const VALIDATION_MW = /validat|celebrate|zod|joi|yup|schema|checkSchema|express-validator|body\(/i;
const VALIDATION_IN_HANDLER =
  /\.(parse|safeParse|validate|validateAsync|validateSync|assert)\(\s*req\.body|validationResult\(\s*req\s*\)|matchedData\(\s*req/;
const SELECTION_KEYS = new Set(['attributes', 'select', 'projection', 'fields']);
```

**Why this pattern is used:** Recognizes `role`/`isAdmin`/`permissions` (`PRIVILEGED`) and password/token fields (`SENSITIVE`) on discovered ORM models (`modelFields()`), and suppresses alerts when `req.body` is validated via Zod/Joi/Yup/celebrate/express-validator (`VALIDATION_MW` / `VALIDATION_IN_HANDLER`) or projected via `SELECTION_KEYS`.

**Detected (vulnerable) example:**

```javascript
await prisma.user.create({ data: req.body });
```

**Not flagged (safe) example:**

```javascript
const data = UpdateProfileSchema.parse(req.body);
await prisma.user.update({ where: { id }, data });
```

**Known limitations:** Validation performed in an unrelated helper file not linked in the route middleware chain may not be seen.

### Rule-Level Logic

- Uses Babel AST in JS/TS to inspect ORM calls and spread/merge arguments, respecting `VALIDATION_MW`, `VALIDATION_IN_HANDLER`, and explicit destructuring.

### Coverage Gaps

Only analyzes JS/TS files; cannot inspect database triggers or non-JS ORM models.

---

## A10-missing-csrf — Missing CSRF protection {#a10-missing-csrf}

- **Rule ID:** `A10-missing-csrf`
- **OWASP Category:** `undefined`
- **CWE:** CWE-352 (Cross-Site Request Forgery)
- **Severity:** `medium`
- **Technique Stage:** `config`
- **Implementation:** `packages/analysis/src/detection/detectors/a10-missing-csrf.ts`

### Overview

Cross-Site Request Forgery (CSRF) happens when a server authenticates state-changing requests (`POST`, `PUT`, `PATCH`, `DELETE`) using ambient cookies without validating an anti-CSRF token or enforcing `SameSite=Lax`/`Strict` cookies.

### Detection Patterns

#### CSRF-1: Cookie/Session Auth & Infrastructure Matchers (`SESSION_IN_CHAIN`, `INFRA`, `SESSION_IN_HANDLER`, `COOKIE_TOKEN_IN_HANDLER`)

**Source:** [`packages/analysis/src/detection/detectors/a10-missing-csrf.ts`](../packages/analysis/src/detection/detectors/a10-missing-csrf.ts#L24-L27) (lines 24–27)

```typescript
const SESSION_IN_CHAIN = /session|isAuthenticated|ensureLoggedIn|requireLogin|loggedIn|passport/i;
const INFRA = /^((express)?[sS]ession|cookieSession|passport\.(initialize|session))\s*\(/;
const SESSION_IN_HANDLER = /req\.session\b/;
const COOKIE_TOKEN_IN_HANDLER = /req\.(cookies|signedCookies)\.(\w+)/;
```

**Why this pattern is used:** Identifies cookie/session-authenticated state-changing routes in `buildRouteTable()` (`express-session`, `cookieSession`, `passport.session`, `req.session`, `req.cookies.*`) that lack `CSRF_MW` middleware and do not set `SameSite=Lax` or `SameSite=Strict`.

**Detected (vulnerable) example:**

```javascript
app.use(session({ secret: process.env.S, cookie: { sameSite: 'none' } }));
app.post('/transfer', transferHandler);
```

**Not flagged (safe) example:**

```javascript
app.use(session({ secret: process.env.S, cookie: { sameSite: 'lax', httpOnly: true } }));
app.use(doubleCsrfProtection);
```

**Known limitations:** Pure JSON APIs authenticated exclusively via `Authorization: Bearer ...` headers are exempt.

### Rule-Level Logic

- Correlates `routeTable.sessionSameSite` and per-cookie `res.cookie(..., { sameSite })` calls across JS/TS files with `CSRF_MW` so `SameSite=Lax/Strict` or bearer-token APIs are not falsely flagged.

### Coverage Gaps

Only analyzes JS/TS Express/NestJS routes; cannot verify custom `Origin`/`Referer` checks enforced by an API gateway.

---

## A7-sensitive-file-exposure — Sensitive or backup file exposure {#a7-sensitive-file-exposure}

- **Rule ID:** `A7-sensitive-file-exposure`
- **OWASP Category:** `undefined`
- **CWE:** CWE-538 (Insertion of Sensitive Info into Externally-Accessible File), CWE-548 (Directory Listing), CWE-22 (Path Traversal), CWE-359 (Exposure of Private Personal Info)
- **Severity:** `high` / `medium`
- **Technique Stage:** `config`
- **Implementation:** `packages/analysis/src/detection/detectors/a7-sensitive-file-exposure.ts`

### Overview

Detects secrets/configuration files placed inside web-served folders (`public/`, `static/`), unignored `.env` or private key files committed to the repo, static middleware mounting parent/root directories, and suffix-only path filters on file-download routes (CWE-22).

### Detection Patterns

#### FILE-1: Sensitive Files & Backup Extensions (`SENSITIVE_FILES`)

**Source:** [`packages/analysis/src/detection/detectors/a7-sensitive-file-exposure.ts`](../packages/analysis/src/detection/detectors/a7-sensitive-file-exposure.ts#L38-L95) (lines 38–95)

```typescript
const SENSITIVE_FILES: SensitiveKind[] = [
  {
    label: 'backup file',
    re: /\.(bak|old|orig|backup|bkp|swp|save|tmp)$|~$|\.(bak|old)\.[^/]+$/i,
    severity: 'high',
    confidence: 0.85,
  },
  {
    label: 'database dump',
    re: /\.(sql|sqlite3?|db|dump|mdb)$|(^|\/)dump[^/]*$/i,
    severity: 'high',
    confidence: 0.8,
  },
  {
    label: 'infrastructure-as-code',
    re: /\.(tf|tfvars|tfstate)$|(^|\/)(docker-compose[^/]*|Dockerfile[^/]*)$/i,
    severity: 'high',
    confidence: 0.8,
  },
  {
    label: 'environment/config file',
    re: /(^|\/)\.env[^/]*$|(^|\/)\.(npmrc|htpasswd|htaccess|git-credentials)$|(^|\/)(config|settings|secrets?)\.(json|ya?ml|ini)$/i,
    severity: 'high',
    confidence: 0.85,
  },
  {
    label: 'key or certificate',
    re: /\.(pem|key|p12|pfx|jks|keystore|crt)$|(^|\/)id_(rsa|dsa|ecdsa|ed25519)[^/]*$/i,
    severity: 'high',
    confidence: 0.85,
  },
  {
    label: 'credential store',
    re: /\.(kdbx|kdb|keychain|psafe3)$/i,
    severity: 'high',
    confidence: 0.85,
  },
  {
    label: 'source control metadata',
    re: /(^|\/)\.(git|svn|hg)\//,
    severity: 'high',
    confidence: 0.85,
  },
  {
    label: 'compiled source / log',
    re: /\.(pyc|class|log)$/i,
    severity: 'medium',
    confidence: 0.6,
  },
  {
    label: 'possibly confidential document',
    re: /(confidential|acquisition|internal|secret|private|salar(y|ies)|payroll|password|credential|invoice|contract)[^/]*\.(md|pdf|docx?|xlsx?|txt|csv)$/i,
    severity: 'high',
    confidence: 0.55,
  },
];

const STATIC_CALLS = ['express.static', 'serveStatic', 'serve-static', 'koaStatic', 'serve'];
```

**Why this pattern is used:** Catalogs high-risk files across categories: `.env` files, private keys/keystores (`*.pem`, `*.key`, `id_rsa`), `.npmrc`/`.pypirc`/`.netrc`/`.htpasswd`, `.git/` metadata, SQL/database dumps (`*.sql`, `*.sqlite`, `*.db`), backup files (`*.bak`, `*.old`, `*.orig`, `*.swp`), and source maps (`*.map`) when exposed via static serving or missing `.gitignore` rules.

**Detected (vulnerable) example:**

```text
public/.env.local  (both env and static-served)
```

**Not flagged (safe) example:**

```text
.env.local (outside static-served, listed in .gitignore)
```

**Known limitations:** Relies on `SERVED_DIRS` and `STATIC_CALLS` (`express.static`, `serveStatic`, `koaStatic`, `serve`) to determine web-exposed roots.

#### FILE-2: Suffix-Only Path Traversal Filter (`SUFFIX_FILTER` on `sendFile`/`download`)

**Source:** [`packages/analysis/src/detection/detectors/a7-sensitive-file-exposure.ts`](../packages/analysis/src/detection/detectors/a7-sensitive-file-exposure.ts#L96-L97) (lines 96–97)

```typescript
const SEND_FILE_METHODS = new Set(['sendFile', 'download', 'sendfile']);
const SUFFIX_FILTER =
```

**Why this pattern is used:** Checks for naive suffix-only checks (`endsWith(".pdf")`) on `res.sendFile` / `res.download` / `res.sendfile` without `path.resolve` + `startsWith(baseDir)` containment (CWE-22).

**Detected (vulnerable) example:**

```javascript
if (req.query.file.endsWith('.pdf')) res.sendFile(req.query.file);
```

**Not flagged (safe) example:**

```javascript
const safe = path.resolve(BASE_DIR, path.basename(req.query.file));
if (safe.startsWith(BASE_DIR + path.sep)) res.sendFile(safe);
```

**Known limitations:** Does **not** implement a general `fs.readFile` / `fs.writeFile` path traversal detector across arbitrary file APIs—specifically targets `sendFile` / `download` / `sendfile` suffix-filter patterns.

### Rule-Level Logic

- Consumes `ctx.configPaths` and `ctx.allFiles` from the Profiler plus `.gitignore` and Babel AST checks on Express/Koa static/file-send routes.

### Coverage Gaps

Cannot verify web server (Nginx/S3/Cloudflare) rules hosted outside the repository.

---

## A11-vulnerable-deps — Vulnerable or typosquatted dependency {#a11-vulnerable-deps}

- **Rule ID:** `A11-vulnerable-deps`
- **OWASP Category:** `undefined`
- **CWE:** CWE-1395 (Dependency on Vulnerable Third-Party Component), CWE-1104 (Unmaintained Third-Party Components), CWE-1357 (Reliance on Insufficiently Trustworthy Component)
- **Severity:** `critical` / `high` / `medium` / `low`
- **Technique Stage:** `dependency`
- **Implementation:** `packages/analysis/src/detection/detectors/a11-vulnerable-deps.ts`

### Overview

Vulnerable Dependencies checks project manifests (`package.json`, `requirements.txt`, `composer.json`, `Gemfile`, `go.mod`, `pom.xml`, etc.) and lockfiles against an offline snapshot of known CVEs, End-of-Life (EOL) packages, and potential typosquatting packages.

### Detection Patterns

#### DEPS-1: Offline Advisory & EOL Snapshot Lookup (`ADVISORY_SNAPSHOT` — 8 entries)

**Source:** [`packages/analysis/src/deps/advisory-snapshot.ts`](../packages/analysis/src/deps/advisory-snapshot.ts#L16-L17) (lines 16–17)

```typescript
export const ADVISORY_SNAPSHOT: Advisory[] = [
  {
```

**Why this pattern is used:** Matches installed/declared versions against bundled CVEs and EOL entries (`kind: "eol"`) in `ADVISORY_SNAPSHOT` (covering packages such as `lodash`, `moment`, `axios`, `jsonwebtoken`, `express`, `request`, etc.) using semver range comparisons (`SnapshotAdvisorySource`).

**Detected (vulnerable) example:**

```json
"dependencies": { "lodash": "4.17.15", "jsonwebtoken": "8.5.1" }
```

**Not flagged (safe) example:**

```json
"dependencies": { "lodash": "4.17.21", "jsonwebtoken": "9.0.2" }
```

**Known limitations:** Offline snapshot only: newly published CVEs after the snapshot build date are not included unless the snapshot is updated.

#### DEPS-2: Typosquatting Check (`POPULAR`, `AFFIX`, `typosquatTarget`)

**Source:** [`packages/analysis/src/detection/detectors/a11-vulnerable-deps.ts`](../packages/analysis/src/detection/detectors/a11-vulnerable-deps.ts#L26-L33) (lines 26–33)

```typescript
const POPULAR = new Set(POPULAR_PACKAGES);
const AFFIX = /^(node-|js-)|(-js|\.js|-node|js|-npm)$/;

export interface DependencyDetectorOptions {
  sources?: AdvisorySource[];
}

function typosquatTarget(
```

**Why this pattern is used:** Compares direct dependency names against `POPULAR_PACKAGES` (excluding `TYPOSQUAT_ALLOWLIST`) using edit distance and common prefix/suffix affixes (`node-`, `js-`, `-js`, `.js`, `-node`, `-npm`) to catch malicious look-alike packages (CWE-1357).

**Detected (vulnerable) example:**

```json
"dependencies": { "expres": "^4.18.0" }
```

**Not flagged (safe) example:**

```json
"dependencies": { "express": "^4.18.2" }
```

**Known limitations:** Legitimate niche packages with names 1 character away from a top package can trigger a warning if not in `TYPOSQUAT_ALLOWLIST`.

### Rule-Level Logic

- Prefers resolved versions from lockfiles (`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, etc.) over loose `package.json` ranges.
- Uses `CWE-1104` for `kind === "eol"`, `CWE-1395` for CVEs, and `CWE-1357` for typosquats.

### Coverage Gaps

Does not query live OSV/NVD APIs at scan time (100% offline), and does not perform reachability analysis to prove a vulnerable dependency function is actually called.

---

## A12-security-misconfig — Security misconfiguration {#a12-security-misconfig}

- **Rule ID:** `A12-security-misconfig`
- **OWASP Category:** `undefined`
- **CWE:** CWE-16 (Configuration), CWE-209 (Error Message Info Exposure), CWE-693 (Protection Mechanism Failure), CWE-548 (Directory Listing), CWE-912 (Hidden Functionality), CWE-1059 (Insufficient Technical Documentation)
- **Severity:** `high` / `medium` / `low`
- **Technique Stage:** `config`
- **Implementation:** `packages/analysis/src/detection/detectors/a12-security-misconfig.ts`

### Overview

Security Misconfiguration covers verbose error/stack-trace leakage (`err.stack` or `errorhandler()`), missing `helmet()` security headers (`CSP`, `HSTS`, `X-Content-Type-Options`), directory listing (`serveIndex`), deprecated/legacy XML-upload routes (`noent: true`), and missing `/.well-known/security.txt`.

### Detection Patterns

#### MISC-1: Verbose Error Handler & `err.stack` Leakage (`errorHandlers`, `ENV_GATE`)

**Source:** [`packages/analysis/src/detection/detectors/a12-security-misconfig.ts`](../packages/analysis/src/detection/detectors/a12-security-misconfig.ts#L157-L160) (lines 157–160)

```typescript
const leaksStack = new RegExp(`\\b${err}\\.stack\\b`).test(args);
const leaksRaw = new RegExp(`(^|[^.\\w])${err}($|[^.\\w])`).test(args);
if (!leaksStack && !leaksRaw) continue;
if (envGated(file, call)) continue;
```

**Dynamic Pattern Assembly:** Constructs dynamic `new RegExp` patterns from the error handler’s `(err, req, res, next)` parameter names (`\b${err}\.stack\b`, `(^|[^.\w])${err}($|[^.\w])`, `^${res}\b`).

**Why this pattern is used:** Returning `err.stack` or the raw `err` object to HTTP clients leaks internal file paths, library versions, and query structure (CWE-209), unless gated by `NODE_ENV` (`ENV_GATE`). Also flags `errorhandler()` middleware.

**Detected (vulnerable) example:**

```javascript
app.use((err, req, res, next) => res.status(500).json({ error: err.stack }));
```

**Not flagged (safe) example:**

```javascript
app.use((err, req, res, next) => {
  if (process.env.NODE_ENV !== 'production') return res.status(500).json({ error: err.stack });
  res.status(500).json({ error: 'Internal server error' });
});
```

**Known limitations:** Environment checks performed inside a separate helper function outside the error handler are not seen by `envGated()`.

#### MISC-2: Missing `helmet()` & Security Headers (`Content-Security-Policy`, `HSTS`, `X-Content-Type-Options`)

**Source:** [`packages/analysis/src/detection/detectors/a12-security-misconfig.ts`](../packages/analysis/src/detection/detectors/a12-security-misconfig.ts#L192-L218) (lines 192–218)

```typescript
        // ---- 2. Headers: collect evidence ----
        if (name === 'express' || (matchesName(name, '*.create') && /NestFactory/.test(name)))
          appCreations.push({ file, node: call });
        if (name === 'helmet') helmetFull = true;
        if (/^helmet\.(contentSecurityPolicy|csp)$/.test(name)) headerHints.csp = true;
        if (name === 'helmet.hsts') headerHints.hsts = true;
        if (name === 'helmet.noSniff') headerHints.nosniff = true;
        // ---- 3. Directory listing ----
        if (
          name === 'serveIndex' ||
          matchesName(name, '*.serveIndex') ||
          name === 'express.directory'
        ) {
          push(
            file,
            call,
            'listing',
            'medium',
            0.9,
            `directory listing enabled via ${shorten(textOf(file, call), 60)}`,
            'CWE-548',
          );
        }
      }
      if (/Content-Security-Policy/i.test(text)) headerHints.csp = true;
      if (/Strict-Transport-Security/i.test(text)) headerHints.hsts = true;
      if (/X-Content-Type-Options/i.test(text)) headerHints.nosniff = true;
```

**Why this pattern is used:** Checks Express/NestJS apps for `helmet()` or explicit `Content-Security-Policy`, `Strict-Transport-Security`, and `X-Content-Type-Options` headers (CWE-693).

**Detected (vulnerable) example:**

```javascript
const app = express();
app.get('/api/health', ok); // no helmet() or security headers
```

**Not flagged (safe) example:**

```javascript
const app = express();
app.use(helmet());
```

**Known limitations:** If security headers are added by Nginx/Cloudflare in front of Node, the backend app alone will still show missing `helmet()`.

#### MISC-3: Directory Listing (`serveIndex`, `express.directory`)

**Source:** [`packages/analysis/src/detection/detectors/a12-security-misconfig.ts`](../packages/analysis/src/detection/detectors/a12-security-misconfig.ts#L199-L212) (lines 199–212)

```typescript
        // ---- 3. Directory listing ----
        if (
          name === 'serveIndex' ||
          matchesName(name, '*.serveIndex') ||
          name === 'express.directory'
        ) {
          push(
            file,
            call,
            'listing',
            'medium',
            0.9,
            `directory listing enabled via ${shorten(textOf(file, call), 60)}`,
            'CWE-548',
```

**Why this pattern is used:** Flags `serveIndex(...)` and `express.directory(...)` calls that expose browsable directory listings to visitors (CWE-548).

**Detected (vulnerable) example:**

```javascript
app.use('/uploads', serveIndex('public/uploads'));
```

**Known limitations:** JS/TS AST only.

#### MISC-4: Deprecated Routes, Legacy XML/XXE Uploads & `security.txt` (`DEPRECATED_TEXT`, `XML_PARSING`)

**Source:** [`packages/analysis/src/detection/detectors/a12-security-misconfig.ts`](../packages/analysis/src/detection/detectors/a12-security-misconfig.ts#L30-L32) (lines 30–32)

```typescript
const DEPRECATED_TEXT =
  /deprecat|legacy|obsolete|no longer (used|supported)|to be removed|removed from|do not use/i;
const XML_PARSING = /parseXml|parseXmlString|xml2js|libxmljs|DOMParser|fast-xml-parser|XMLParser/;
```

**Why this pattern is used:** Flags routes marked `@deprecated`/`legacy`/`old` that remain mounted (CWE-912), `/upload` routes parsing XML (especially with `noent: true` XXE risk), and Express/Nest servers missing `/.well-known/security.txt` (CWE-1059).

**Detected (vulnerable) example:**

```javascript
app.post('/api/legacy/upload', (req, res) => libxmljs.parseXml(req.body, { noent: true }));
```

**Known limitations:** Routes with `security.txt` served by an external CDN/proxy still trigger the low-severity hygiene reminder.

### Rule-Level Logic

- Uses Babel AST + `getRouteTable(ctx)` + `ctx.allFiles` across JS/TS web applications.

### Coverage Gaps

Cannot inspect cloud console IAM policies, live TLS certificates, or reverse-proxy headers.

---

## How Detection Works End to End {#end-to-end}

1. **File Discovery & Project Profiling (`ProfilerService`)** — Walks the extracted project directory while skipping `18` ignored directories (e.g. `node_modules`, `.git`, `dist`, `vendor`, `__pycache__`) and `47` binary extensions, detects languages (`javascript`, `typescript`, `python`, `php`, `java`, `ruby`, `go`, `csharp`, etc.), identifies manifests/lockfiles, and tags sensitive paths (`env`, `key-material`, `static-served`, `dockerfile`, `compose`, `terraform`).
2. **Parsing & AST Tagging (`BabelJsTsAdapter` + `tagFile`)** — JS/JSX/TS/TSX files are parsed with `@babel/parser` (`errorRecovery: true`) into a normalized AST (`AstNode`) using an explicit iterative stack. `tagFile()` annotates nodes with `source:http-input`, `source:client-url`, `source:user-profile`, `sink:dom-html`, `sink:code-exec`, and `sink:command-exec`.
3. **Rule Execution (`DetectionEngine`)** — Runs enabled detectors in fixed stage order (`pattern` → `ast` → `dataflow` → `dependency` → `config`) inside a `DetectionContext` that caps file reads (`5 MB`) and resolves project-relative snippets safely.
4. **Finding Normalization & Deduplication (`dedupeFindings`)** — Applies a 2-pass deduplication pipeline: Pass 1 merges findings with the same `(ruleId, filePath, lineStart)` and Pass 2 merges adjacent/overlapping findings of the same CWE/category on the same file, combining confidence via noisy-OR (`1 - Π(1 - c_i)`).
5. **UI Explanation Enrichment (`RemediationService`) & Informational Notes** — Each finding is enriched deterministically with a `templateId`, `why`, `impact`, numbered `steps`, `secureExample` (contextualized to the finding’s own AST code where possible, or optionally drafted by the configured LLM provider when enabled), and OWASP references. Additionally, `3` `INFORMATIONAL_NOTES` entries capture non-vulnerability codebase observations, and `8` offline `ADVISORY_SNAPSHOT` entries (including CVEs and EOL packages) power dependency checks.

## Glossary of Regex and AST Terms {#glossary}

| Term                                                   | Plain-English Meaning                                                                                                                                                                                                                                |
| ------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **AST (Abstract Syntax Tree)**                         | A tree representation of source code structure (functions, calls, assignments, literals) produced by `@babel/parser`. Unlike regex, AST matching ignores comments and whitespace and understands nesting.                                            |
| **Taint Analysis (`traceTaint`)**                      | Tracking whether data from an untrusted **source** (like `req.query.id`) flows through variables or string concatenations into a dangerous **sink** (like `db.query(...)`) without passing through a **sanitizer**.                                  |
| **Source vs. Sink vs. Sanitizer**                      | A **source** is where attacker-controlled input enters (`req.body`, `location.search`); a **sink** is a sensitive API (`db.query`, `innerHTML`, `eval`); a **sanitizer** makes the data safe (`parseInt`, `DOMPurify.sanitize`, `sqlstring.escape`). |
| **Intra-procedural vs. Inter-procedural**              | Intra-procedural analysis traces data within a single function body. Inter-procedural analysis follows values across calls into other functions or files.                                                                                            |
| **Regex Anchor (`^`, `$`, `\b`)**                      | `^` matches the start of a string/line, `$` matches the end, and `\b` matches a word boundary (preventing `md5` from matching `amd50`).                                                                                                              |
| **Non-Capturing Group `(?:...)`**                      | Groups alternatives like `(?:req                                                                                                                                                                                                                     | request)` for matching without allocating a capture group. |
| **Lookahead `(?=...)` / Negative Lookahead `(?!...)`** | Checks what follows the current position without consuming characters.                                                                                                                                                                               |
| **Character Class `[...]` & Negated `[^...]`**         | Matches any one character inside the brackets (or any character _not_ in them when prefixed with `^`, e.g. `[^;\n]*` matches until `;` or newline).                                                                                                  |
| **Shannon Entropy**                                    | A measure of character unpredictability (bits per character). Random API keys have higher entropy (~4.0+ bits/char) than English words (~2.5 bits/char).                                                                                             |
| **Noisy-OR Confidence Combination**                    | Formula `1 - Π(1 - c_i)` used during deduplication so multiple independent signals pointing to the same bug raise overall confidence toward 1.0 without exceeding it.                                                                                |
