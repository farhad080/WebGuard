import { ADVISORY_SNAPSHOT, DEFAULT_TAG_RULES } from '@webguard/analysis';

export interface PatternSpec {
  id: string;
  name: string;
  relPath: string;
  startAnchor: string;
  endAnchor?: string;
  /** Optional dynamically resolved effective form (computed or explained). */
  resolvedNote?: string;
  /** Optional token-by-token breakdown for long or complex regexes. */
  breakdown?: Array<{ token: string; meaning: string }>;
  why: string;
  detectedExample: { lang: string; code: string };
  safeExample?: { lang: string; code: string };
  limitations: string;
}

export interface DetectorSectionSpec {
  detectorId: string;
  anchor: string;
  /** Plain-English 2-3 sentence overview of the vulnerability. */
  overview: string;
  /** CWEs covered by this detector (beyond/including defaultCwe). */
  cwes: string;
  /** Severity values this detector can emit. */
  severities: string;
  /** Implementing file relative to packages/analysis/src. */
  file: string;
  patterns: PatternSpec[];
  ruleLevelLogic: string[];
  coverageGaps: string;
}

/** Resolve dynamic patterns from live exports / expressions. */
export function resolveDynamicPatterns(): Record<string, string> {
  const clientUrlRule = DEFAULT_TAG_RULES.find((r) => r.tag === 'source:client-url');
  const clientUrlResolved =
    clientUrlRule && 'pattern' in clientUrlRule ? String(clientUrlRule.pattern) : '(not found)';

  return {
    clientUrlResolved,
    errStackResolved: String(/\b<err>\.stack\b/),
    errRawResolved: String(/(^|[^.\w])<err>($|[^.\w])/),
    resCallResolved: String(/^<res>\b/),
  };
}

export const SHARED_FOUNDATIONS: PatternSpec[] = [
  {
    id: 'FOUND-1',
    name: 'HTTP Input & User Profile AST Taint Sources (`HTTP_INPUT`, `USER_PROFILE`)',
    relPath: 'ast/tagging.ts',
    startAnchor: 'const HTTP_INPUT =',
    endAnchor: 'const USER_PROFILE =',
    breakdown: [
      {
        token: '(^|\\.)(req|request|ctx\\.request)\\.',
        meaning:
          'Matches request objects such as `req.`, `request.`, `ctx.request.`, or `this.req.`.',
      },
      {
        token: '(body|query|params|headers|cookies)\\b',
        meaning: 'Matches the standard Express/Koa/Fastify user-controlled request bags.',
      },
      {
        token: '(^|\\.)(req|request)\\.(get|header|param)$',
        meaning: 'Matches helper accessors like `req.get(...)` or `req.header(...)`.',
      },
      {
        token: '(^|\\.)ctx\\.(query|params|request\\.body)\\b',
        meaning: 'Matches Koa context input properties.',
      },
      {
        token: '^cookies\\.(get|getAll)$',
        meaning: 'Matches Next.js `cookies().get(...)` / `cookies().getAll()`.',
      },
      {
        token: 'USER_PROFILE',
        meaning:
          'Matches `user.*`, `currentUser.*`, `loggedInUser.*`, `authUser.*`, `profile.*`, `account.*`, `member.*`, `customer.*` profile fields for stored-XSS second-order sources.',
      },
    ],
    why: 'Before any dataflow detector runs, `tagFile()` walks every JS/TS AST and tags expressions matching `HTTP_INPUT` as `source:http-input` and `USER_PROFILE` as `source:user-profile`. Detectors query these tags instead of duplicating request-shape logic.',
    detectedExample: {
      lang: 'javascript',
      code: 'const id = req.query.id; // tagged source:http-input',
    },
    safeExample: {
      lang: 'javascript',
      code: 'const id = Number(req.params.id); // Number() is treated as a numeric sanitizer by traceTaint',
    },
    limitations:
      'Only applies to JS/TS files parsed by Babel; custom wrapper functions (e.g. `getInput()`) are not automatically tagged unless they read `req.*` directly.',
  },
  {
    id: 'FOUND-2',
    name: 'Dynamically Assembled Client URL Source Pattern (`CLIENT_URL`)',
    relPath: 'ast/tagging.ts',
    startAnchor: 'const CLIENT_URL = new RegExp(',
    endAnchor: ');',
    resolvedNote:
      'Assembled by joining `location.(search|hash|href|pathname)`, `window/document.(URL|documentURI|referrer|baseURI)`, `window.name`, and Angular `ActivatedRoute` params with `|`.',
    why: 'DOM-based XSS depends on browser-controlled URL/navigation inputs. Building `CLIENT_URL` from a list of `String.raw` fragments keeps the member list readable while compiling into one combined regular expression.',
    detectedExample: {
      lang: 'javascript',
      code: 'const q = window.location.search; // tagged source:client-url',
    },
    limitations:
      'Does not track inputs read through third-party router state hooks outside `location.*`, `document.*`, `window.name`, and Angular `ActivatedRoute`.',
  },
  {
    id: 'FOUND-3',
    name: 'AST Sink Tag Rules (`DEFAULT_TAG_RULES`, including `sink:command-exec`)',
    relPath: 'ast/tagging.ts',
    startAnchor: "tag: 'sink:dom-html'",
    endAnchor: "tag: 'sink:command-exec'",
    why: 'Tags DOM HTML sinks (`dangerouslySetInnerHTML`, `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `document.writeln`), code-execution sinks (`eval`, `Function`, `vm.*`), and child-process command sinks (`exec`, `execSync`, `spawn`, `spawnSync`, `execFile`, `execFileSync`). Note: `sink:command-exec` is tagged in the AST layer, though no standalone command-injection detector is currently registered in `createDefaultDetectorRegistry()`.',
    detectedExample: {
      lang: 'javascript',
      code: 'el.innerHTML = userBio; // tagged sink:dom-html\nchild_process.exec(cmd); // tagged sink:command-exec',
    },
    limitations:
      'Tagging alone does not emit a finding; a registered detector must consume the tag (e.g., `A4-xss` consumes `sink:dom-html`, `A3-ssti` consumes `eval`/`Function`/`vm.*`).',
  },
  {
    id: 'FOUND-4',
    name: 'Intra-Procedural Taint Sanitizers & Coercions (`traceTaint`)',
    relPath: 'ast/taint.ts',
    startAnchor: 'const NUMERIC_SANITIZERS = [',
    endAnchor: 'const TRUSTED_ROOTS =',
    why: '`traceTaint()` tracks taint across local assignments, template literals, `+` concatenation, string methods, and array callbacks within a single function. Calling numeric parsers (`parseInt`, `Number`, `Math.*`), scalar coercions (`String`, `Boolean`, `JSON.stringify`), or `TRUSTED_ROOTS` (`process.env`, `Math`, `Number`, `JSON`, `Date`, `os`, `path`) clears taint so safe coercions do not trigger injection findings.',
    detectedExample: {
      lang: 'javascript',
      code: 'const raw = req.query.name;\nconst q = "SELECT * FROM users WHERE name = \'" + raw + "\'"; // tainted',
    },
    safeExample: {
      lang: 'javascript',
      code: 'const id = parseInt(req.query.id, 10);\nconst q = `SELECT * FROM users WHERE id = ${id}`; // taint cleared by parseInt',
    },
    limitations:
      'Intra-procedural only: taint does not cross function call boundaries into helper modules, except for known callback methods (`map`, `filter`, etc.) and class-field reads on `this.<field>`.',
  },
  {
    id: 'FOUND-5',
    name: 'Route Table & Auth/CSRF Middleware Matchers (`route-table.ts`)',
    relPath: 'routes/route-table.ts',
    startAnchor: 'const AUTH_MW =',
    endAnchor: 'const CSRF_MW =',
    why: 'Access control (`A8`), mass assignment (`A9`), and CSRF (`A10`) detectors rely on `buildRouteTable()` to inspect Express and NestJS route handlers, extracting HTTP methods, route paths, and middleware/guard names (`auth`, `jwt`, `session`, `csrf`, `helmet`, `rateLimit`, etc.).',
    detectedExample: {
      lang: 'javascript',
      code: 'app.delete("/api/users/:id", deleteUser); // route table records hasAuth: false',
    },
    safeExample: {
      lang: 'javascript',
      code: 'app.delete("/api/users/:id", requireAuth, deleteUser); // requireAuth matches AUTH_MW',
    },
    limitations:
      'Recognizes middleware by identifier name/regex; an auth middleware with an unconventional name like `gatekeeper()` may not be recognized unless it sets `req.user` inline.',
  },
  {
    id: 'FOUND-6',
    name: 'Sensitive Path Classification (`sensitiveCategories` in Profiler)',
    relPath: 'profiler/profiler.ts',
    startAnchor: 'function sensitiveCategories(relPath: string)',
    endAnchor: 'return categories;',
    why: 'During project profiling, every discovered file is classified by filename and directory into `env`, `dockerfile`, `compose`, `terraform`, `infra-config`, `key-material`, and `static-served`. Config detectors (`A7`, `A12`) consume `ctx.configPaths` instead of re-walking the filesystem.',
    detectedExample: {
      lang: 'text',
      code: 'public/.env.production -> categories: ["env", "static-served"]',
    },
    safeExample: {
      lang: 'text',
      code: 'src/config/defaults.json -> categories: []',
    },
    limitations:
      'Only examines path and filename conventions; files inside non-standard static folders not listed in `SERVED_DIRS` are not tagged `static-served`.',
  },
];

export const DETECTOR_SECTIONS: DetectorSectionSpec[] = [
  {
    detectorId: 'example-todo-comment',
    anchor: 'example-todo-comment',
    overview:
      'Flags `TODO SECURITY` (or `TODO: SECURITY`) comments left in source files. Leftover security TODO markers often indicate unfinished validation, temporary auth bypasses, or missing error handling.',
    cwes: 'CWE-546 (Suspicious Comment)',
    severities: '`info`',
    file: 'detection/detectors/example-todo-comment.ts',
    patterns: [
      {
        id: 'TODO-1',
        name: 'Security TODO Comment Matcher (`TODO_SECURITY`)',
        relPath: 'detection/detectors/example-todo-comment.ts',
        startAnchor: 'const TODO_SECURITY =',
        breakdown: [
          {
            token: '(?:\\/\\/|#|\\/\\*|^\\s*\\*|<!--|--)',
            meaning:
              'Matches JS/TS (`//`, `/*`, `*`), Python/Shell (`#`), HTML (`<!--`), or SQL (`--`) comment prefixes.',
          },
          {
            token: '\\s*TODO\\b[\\s:(\\-[]*SECURITY\\b',
            meaning:
              'Requires the word `TODO` followed by optional punctuation and the word `SECURITY`, case-insensitively (`i`).',
          },
        ],
        why: 'Avoids noisy matches on ordinary feature `TODO` comments by requiring both `TODO` and `SECURITY` inside a comment prefix.',
        detectedExample: {
          lang: 'javascript',
          code: '// TODO: SECURITY add authentication check before shipping',
        },
        safeExample: {
          lang: 'javascript',
          code: '// TODO: refactor helper name later',
        },
        limitations:
          'Plain `// TODO:` or `// FIXME:` comments without the word `SECURITY` are intentionally ignored.',
      },
    ],
    ruleLevelLogic: [
      'Scans all source files (`ctx.sourceFiles`) line-by-line via `ctx.readText(sf.path)`.',
      'Fixed severity `info`, confidence `0.5`.',
    ],
    coverageGaps:
      'Does not inspect `FIXME` or `HACK` comments unless they contain `TODO` and `SECURITY`.',
  },
  {
    detectorId: 'A1-sql-injection',
    anchor: 'a1-sql-injection',
    overview:
      'SQL Injection occurs when untrusted user input is concatenated or interpolated directly into a database query string instead of being passed as bound parameters. An attacker can alter the query structure to read unauthorized data, bypass authentication, or modify/delete records.',
    cwes: 'CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)',
    severities: '`critical` (direct HTTP input to SQL sink) / `high` (indirect/other flows)',
    file: 'detection/detectors/a1-sql-injection.ts',
    patterns: [
      {
        id: 'SQLI-1',
        name: 'Explicit SQL Sink Calls (`EXPLICIT_SINKS`)',
        relPath: 'detection/detectors/a1-sql-injection.ts',
        startAnchor: 'const EXPLICIT_SINKS = [',
        endAnchor: '];',
        why: 'Identifies database query methods whose names unambiguously execute raw SQL: Prisma (`$queryRawUnsafe`, `$executeRawUnsafe`), Sequelize (`sequelize.query`), Knex (`knex.raw`), and MySQL/Postgres/SQLite (`mysql.query`, `pool.query`, `db.query`, `db.execute`, `connection.query`, `client.query`).',
        detectedExample: {
          lang: 'typescript',
          code: 'await prisma.$queryRawUnsafe(`SELECT * FROM orders WHERE id = ${req.params.id}`);',
        },
        safeExample: {
          lang: 'typescript',
          code: 'await prisma.$queryRaw`SELECT * FROM orders WHERE id = ${req.params.id}`;',
        },
        limitations:
          'JS/TS AST only. Tagged template calls like `prisma.$queryRaw\\`...\\`` are safe (parameterized by the driver) and excluded.',
      },
      {
        id: 'SQLI-2',
        name: 'Generic Query Sinks & DB Receiver Heuristic (`GENERIC_SINKS`, `DB_RECEIVER`)',
        relPath: 'detection/detectors/a1-sql-injection.ts',
        startAnchor: 'const GENERIC_SINKS =',
        endAnchor: 'const DB_RECEIVER =',
        why: 'Catches custom database wrappers (`*.query`, `*.execute`, `*.raw`) as well as SQLite-style methods (`run`, `all`, `get`, `each`, `exec`) when called on a receiver matching `DB_RECEIVER` (`db`, `sql`, `pool`, `conn`, `knex`, `prisma`, `sequelize`, `typeorm`, etc.).',
        detectedExample: {
          lang: 'javascript',
          code: 'appDb.all("SELECT * FROM users WHERE name = \'" + req.query.name + "\'");',
        },
        safeExample: {
          lang: 'javascript',
          code: 'appDb.all("SELECT * FROM users WHERE name = ?", [req.query.name]);',
        },
        limitations:
          'If a database handle has an unrelated variable name (e.g. `store.get(req.query.key)`), `DB_RECEIVER` prevents false positives on Map/cache `.get()`.',
      },
      {
        id: 'SQLI-3',
        name: 'SQL Keyword Heuristic & SQL Sanitizers (`SQL_KEYWORDS`, `SQL_SANITIZERS`)',
        relPath: 'detection/detectors/a1-sql-injection.ts',
        startAnchor: 'const SQL_SANITIZERS =',
        endAnchor: 'const SQL_KEYWORDS =',
        why: 'Confirms generic `.query()`/`.execute()` calls actually contain SQL verbs (`SELECT`, `INSERT`, `UPDATE`, `DELETE`, `DROP`, `UNION`, `WHERE`, `FROM`, `INTO`, `VALUES`, `ORDER BY`, `GROUP BY`, `HAVING`) and suppresses findings when `sqlstring.escape` / `*.escape` / `*.escapeId` is applied.',
        detectedExample: {
          lang: 'javascript',
          code: 'pool.query(`DELETE FROM items WHERE id = ${req.query.id}`);',
        },
        safeExample: {
          lang: 'javascript',
          code: 'pool.query(`SELECT * FROM items WHERE id = ${sqlstring.escape(req.query.id)}`);',
        },
        limitations:
          'Applies to JS/TS AST files; non-JS languages (Python, PHP, Java, etc.) do not currently have a SQL injection pattern table in this detector.',
      },
    ],
    ruleLevelLogic: [
      'Uses Babel AST + `traceTaint()` on the SQL string argument in JS/TS files.',
      'Requires both tainted user input (`source:http-input`) AND string building (`+` concatenation or template interpolation), so parameterized queries (`db.query("SELECT ... WHERE id = $1", [req.params.id])`) are not flagged.',
      'Test files (`isTestPath`) are skipped or lowered in confidence.',
    ],
    coverageGaps:
      'Only analyzes JS/TS files parsed by Babel; Python/PHP/Java/Go SQL calls and inter-procedural query builder wrappers across separate files are not traced.',
  },
  {
    detectorId: 'A2-nosql-injection',
    anchor: 'a2-nosql-injection',
    overview:
      'NoSQL Injection occurs when untrusted JSON objects or query parameters (such as `{ "$ne": "" }`) are passed directly into MongoDB/Mongoose document queries, or when user input reaches `$where` JavaScript evaluation.',
    cwes: 'CWE-943 (Improper Neutralization of Special Elements in Data Query Logic)',
    severities: '`critical` / `high`',
    file: 'detection/detectors/a2-nosql-injection.ts',
    patterns: [
      {
        id: 'NOSQLI-1',
        name: 'MongoDB / Mongoose Query & Update Methods (`NOSQL_METHODS`, `UPDATE_METHODS`)',
        relPath: 'detection/detectors/a2-nosql-injection.ts',
        startAnchor: 'const NOSQL_METHODS = new Set([',
        endAnchor: 'const UPDATE_METHODS =',
        why: 'Targets Mongoose and native MongoDB filter methods (`find`, `findOne`, `findOneAndUpdate`, `findOneAndDelete`, `findById`, `updateOne`, `deleteOne`, `countDocuments`, `aggregate`, etc.) where an unvalidated `req.body` or `req.query` object lets attackers inject `$ne`/`$gt`/`$regex` operators.',
        detectedExample: {
          lang: 'javascript',
          code: 'User.findOne({ username: req.body.username, password: req.body.password });',
        },
        safeExample: {
          lang: 'javascript',
          code: 'User.findOne({ username: String(req.body.username), password: String(req.body.password) });',
        },
        limitations:
          'JS/TS AST only. If a schema validator (e.g. Zod/Joi) validated `req.body` earlier in middleware, the detector may still flag the route if the coercion/validation is not visible in the same function.',
      },
      {
        id: 'NOSQLI-2',
        name: 'Collection / Model Receiver Heuristic (`COLLECTION_RECEIVER`)',
        relPath: 'detection/detectors/a2-nosql-injection.ts',
        startAnchor: 'const COLLECTION_RECEIVER =',
        endAnchor: 'const CATEGORY =',
        why: 'Ensures generic method names like `.find()` or `.remove()` only trigger when called on a database/collection-looking receiver (e.g. `db.collection(...)`, `users`, `User`, `model`, `repo`, or Mongoose model imports), avoiding false positives on `Array.prototype.find`.',
        detectedExample: {
          lang: 'javascript',
          code: 'db.collection("users").find(req.query);',
        },
        safeExample: {
          lang: 'javascript',
          code: 'items.find((x) => x.id === req.query.id); // Array.find with callback is not a NoSQL query',
        },
        limitations:
          'Custom collection variable names not matching `COLLECTION_RECEIVER` or `isModelish()` may be missed.',
      },
      {
        id: 'NOSQLI-3',
        name: 'Route Param Exclusion (`isRouteParam`)',
        relPath: 'detection/detectors/a2-nosql-injection.ts',
        startAnchor: 'const isRouteParam =',
        why: 'Express route parameters (`req.params.id`) are always URL path strings rather than parsed JSON objects/operator maps, so passing `req.params.id` to `findById(req.params.id)` is not NoSQL operator injection.',
        detectedExample: {
          lang: 'javascript',
          code: 'User.find({ role: req.query.role }); // req.query can be an object ?role[$ne]=user',
        },
        safeExample: {
          lang: 'javascript',
          code: 'User.findById(req.params.id); // Express route param is always a string',
        },
        limitations:
          'Wildcard route params (`req.params[0]`) are still strings, though format validation (e.g. ObjectId check) is still good practice.',
      },
    ],
    ruleLevelLogic: [
      'Uses Babel AST + `traceTaint()` in JS/TS, checking whether filter arguments or nested `$where` properties come from `req.body`/`req.query` without scalar coercion (`String()`, `Number()`).',
    ],
    coverageGaps:
      'Only analyzes JS/TS files; cannot see Express-level `express-mongo-sanitize` middleware applied globally in another file.',
  },
  {
    detectorId: 'A3-ssti',
    anchor: 'a3-ssti',
    overview:
      'Server-Side Template Injection (SSTI) and Server-Side Code Injection happen when untrusted input is compiled as a template string or passed to `eval` / `Function` / `vm.runInNewContext`. Attackers can break out of template syntax or execute arbitrary JavaScript on the server.',
    cwes: 'CWE-94 (Improper Control of Generation of Code)',
    severities: '`critical` / `high`',
    file: 'detection/detectors/a3-ssti.ts',
    patterns: [
      {
        id: 'SSTI-1',
        name: 'Dynamic Code Execution Sinks (`EVAL_SINKS`)',
        relPath: 'detection/detectors/a3-ssti.ts',
        startAnchor: 'const EVAL_SINKS = [',
        endAnchor: '];',
        why: 'Flags `eval()`, `new Function()`, `setTimeout()`, and `setInterval()` when reached by tainted data (`traceTaint()`), because evaluating untrusted strings executes arbitrary JS.',
        detectedExample: {
          lang: 'javascript',
          code: 'const fn = new Function("return " + req.body.expr);',
        },
        safeExample: {
          lang: 'javascript',
          code: 'const data = JSON.parse(req.body.payload);',
        },
        limitations: 'JS/TS AST only. Numeric/boolean coercions clear taint.',
      },
      {
        id: 'SSTI-2',
        name: 'Node `vm` Sandbox Sinks (`SANDBOX_SINKS`)',
        relPath: 'detection/detectors/a3-ssti.ts',
        startAnchor: 'const SANDBOX_SINKS = [',
        endAnchor: '];',
        why: 'Flags `vm.runInNewContext`, `vm.runInThisContext`, `vm.runInContext`, `vm.compileFunction`, and `new vm.Script` when fed tainted input, because Node’s `vm` module is not a security sandbox.',
        detectedExample: {
          lang: 'javascript',
          code: 'vm.runInNewContext(req.body.script, { result: 0 });',
        },
        limitations: 'Does not flag static constant scripts.',
      },
      {
        id: 'SSTI-3',
        name: 'Template Engine Compile & Render Sinks (`TEMPLATE_SINKS`)',
        relPath: 'detection/detectors/a3-ssti.ts',
        startAnchor: 'const TEMPLATE_SINKS = [',
        endAnchor: '];',
        why: 'Identifies template engines (`ejs.render`, `ejs.compile`, `pug.render`, `pug.compile`, `handlebars.compile`, `Handlebars.compile`, `nunjucks.renderString`, `mustache.render`, `lodash.template`, `_.template`, `dot.template`, `eta.renderString`) where passing user input as the *template source* allows arbitrary code execution.',
        detectedExample: {
          lang: 'javascript',
          code: 'const html = ejs.render(`<h1>Hello ${req.query.name}</h1>`);',
        },
        safeExample: {
          lang: 'javascript',
          code: 'const html = ejs.render("<h1>Hello <%= name %></h1>", { name: req.query.name });',
        },
        limitations:
          'JS/TS AST only; Python Jinja2/PHP Twig/Ruby ERB are not scanned by this detector.',
      },
    ],
    ruleLevelLogic: [
      'Uses Babel AST + `traceTaint()` so static constant templates (`ejs.render("<b>Hi</b>", data)`) are not flagged.',
      'Adjusts confidence via `confidenceFor(trace)` based on taint flow directness.',
    ],
    coverageGaps:
      'Only analyzes JS/TS files; cannot detect templates loaded from a user-editable database field at runtime.',
  },
  {
    detectorId: 'A4-xss',
    anchor: 'a4-xss',
    overview:
      'Cross-Site Scripting (XSS) occurs when untrusted input is rendered into a browser page, DOM sink, or HTML template without proper escaping or sanitization. Attackers can execute arbitrary JavaScript in victims’ browsers to steal session tokens or hijack accounts.',
    cwes: 'CWE-79 (Improper Neutralization of Input During Web Page Generation)',
    severities: '`high` (DOM XSS, Reflected XSS, Stored XSS)',
    file: 'detection/detectors/a4-xss.ts',
    patterns: [
      {
        id: 'XSS-1',
        name: 'HTML Escaping & Sanitization Allowlist (`XSS_SANITIZERS`)',
        relPath: 'detection/detectors/a4-xss.ts',
        startAnchor: 'const XSS_SANITIZERS = [',
        endAnchor: '];',
        why: 'Suppresses XSS findings when tainted data passes through recognized sanitizers (`DOMPurify.sanitize`, `sanitizeHtml`, `xss`, `escapeHtml`, `he.encode`, `validator.escape`, `encodeURIComponent`, etc.).',
        detectedExample: {
          lang: 'javascript',
          code: 'element.innerHTML = req.query.bio;',
        },
        safeExample: {
          lang: 'javascript',
          code: 'element.innerHTML = DOMPurify.sanitize(req.query.bio);',
        },
        limitations:
          'Custom escaping functions not named in `XSS_SANITIZERS` will not suppress the finding.',
      },
      {
        id: 'XSS-2',
        name: 'DOM HTML Sinks (`sink:dom-html` & Angular `BYPASS`)',
        relPath: 'detection/detectors/a4-xss.ts',
        startAnchor: 'const BYPASS =',
        endAnchor: 'const WHOLE_REQUEST_OBJECT =',
        why: 'Inspects `sink:dom-html` nodes (`innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `dangerouslySetInnerHTML.__html`) and Angular `bypassSecurityTrustHtml`/`Script`/`Url` calls fed by `source:client-url`, `source:http-input`, or `source:user-profile`.',
        detectedExample: {
          lang: 'jsx',
          code: '<div dangerouslySetInnerHTML={{ __html: user.bio }} />',
        },
        safeExample: {
          lang: 'jsx',
          code: '<div>{user.bio}</div>',
        },
        limitations:
          'Normal JSX `{expr}` bindings and `textContent` are auto-escaped and intentionally ignored.',
      },
      {
        id: 'XSS-3',
        name: 'Reflected Server Response Sinks (`RESPONSE_ROOTS` + `htmlInLiterals`)',
        relPath: 'detection/detectors/a4-xss.ts',
        startAnchor: 'function htmlInLiterals(expr: AstNode)',
        endAnchor: '  );',
        why: 'Flags `res.send(...)` / `reply.send(...)` when tainted HTTP input is embedded inside an HTML-like string (`<tag...>`), preventing false positives on JSON or plain-text APIs.',
        detectedExample: {
          lang: 'javascript',
          code: 'res.send(`<h1>Search: ${req.query.q}</h1>`);',
        },
        safeExample: {
          lang: 'javascript',
          code: 'res.json({ query: req.query.q });',
        },
        limitations:
          'If the HTML tag is built in a separate variable without a literal `<tag>` at the sink, `htmlInLiterals` may not match.',
      },
      {
        id: 'XSS-4',
        name: 'Stored XSS Database Write & Renderable Fields (`STORE_METHODS`, `RENDERABLE_FIELDS`)',
        relPath: 'detection/detectors/a4-xss.ts',
        startAnchor: 'const RENDERABLE_FIELDS = new Set([',
        endAnchor: 'const STORE_METHODS = new Set([',
        why: 'Correlates database writes (`create`, `update`, `save`, `insert`, etc.) of unescaped HTTP input into renderable profile fields (`bio`, `comment`, `title`, `description`, etc.) with subsequent DOM rendering of `source:user-profile` fields.',
        detectedExample: {
          lang: 'javascript',
          code: 'await Comment.create({ body: req.body.body });\n// later: el.innerHTML = comment.body;',
        },
        limitations: 'Relies on field names matching `RENDERABLE_FIELDS` or `USER_PROFILE`.',
      },
      {
        id: 'XSS-5',
        name: 'Multi-Engine Template Unescaped Output (`TEMPLATE_PATTERNS`: EJS, Handlebars, Blade, Twig, Jinja2)',
        relPath: 'detection/detectors/a4-xss.ts',
        startAnchor:
          'const TEMPLATE_PATTERNS: Array<{ kind: string; re: RegExp; unsafe: boolean }> = [',
        endAnchor: '];',
        why: 'Scans `.ejs`, `.hbs`, `.handlebars`, `.blade.php`, `.twig`, `.html`, and `.j2` template files for raw/unescaped output tags (`<%- ... %>`, `{{{ ... }}}`, `{!! ... !!}`, `|raw`, `|safe`, `v-html=`, `[innerHTML]=`) that bypass automatic HTML escaping.',
        detectedExample: {
          lang: 'html',
          code: '<div class="comment"><%- comment.body %></div>',
        },
        safeExample: {
          lang: 'html',
          code: '<div class="comment"><%= comment.body %></div>',
        },
        limitations:
          'Flags unescaped template directives even if the backend sanitized the value with DOMPurify beforehand.',
      },
    ],
    ruleLevelLogic: [
      'Distinguishes **DOM XSS** (`source:client-url`), **Reflected XSS** (`source:http-input`), **Stored XSS** (`source:user-profile` / `STORE_METHODS`), and **Template XSS** (`TEMPLATE_PATTERNS`).',
      'Checks `XSS_SANITIZERS` in the taint path before emitting a finding.',
    ],
    coverageGaps:
      'Cannot evaluate Content-Security-Policy headers enforced by a reverse proxy or CDN at runtime.',
  },
  {
    detectorId: 'A5-hardcoded-secrets',
    anchor: 'a5-hardcoded-secrets',
    overview:
      'Hardcoded secrets are API keys, private keys, database passwords, or signing tokens committed directly into source code or config files. Anyone with repository or client-bundle access can extract them to impersonate the service or access sensitive systems.',
    cwes: 'CWE-798 (Use of Hard-coded Credentials)',
    severities: '`critical` (in client-side/browser code) / `high` (server-side)',
    file: 'detection/detectors/a5-hardcoded-secrets.ts',
    patterns: [
      {
        id: 'SEC-1',
        name: 'High-Confidence Provider Token Formats (`KNOWN_FORMATS`)',
        relPath: 'detection/detectors/a5-hardcoded-secrets.ts',
        startAnchor: 'const KNOWN_FORMATS: KnownFormat[] = [',
        endAnchor: '];',
        why: 'Matches unmistakable vendor token prefixes and PEM private key headers: AWS Access Key (`AKIA...`), GitHub PAT (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`), Stripe live/test keys (`sk_live_`, `rk_live_`, `sk_test_`), Slack tokens (`xoxb-`, `xoxp-`, `xoxa-`, `xoxr-`), Google API key (`AIza...`), SendGrid (`SG.`), OpenAI (`sk-`), Anthropic (`sk-ant-`), Private Key PEM headers, JWTs (`eyJ...`), and URLs with embedded credentials (`://user:pass@`).',
        detectedExample: {
          lang: 'javascript',
          code: 'const awsKey = "AKIA…[redacted, 20 chars]"; // matches AKIA[0-9A-Z]{16}',
        },
        safeExample: {
          lang: 'javascript',
          code: 'const awsKey = process.env.AWS_ACCESS_KEY_ID;',
        },
        limitations:
          'All emitted tokens are redacted via `redact()`. Custom tokens without a vendor prefix fall through to `SECRET_NAME` / entropy checks.',
      },
      {
        id: 'SEC-2',
        name: 'Secret Variable/Key Name Matcher (`SECRET_NAME`, `PUBLIC_NAME`)',
        relPath: 'detection/detectors/a5-hardcoded-secrets.ts',
        startAnchor: 'const SECRET_NAME =',
        endAnchor: 'const PUBLIC_NAME =',
        why: 'Catches generic credentials lacking a vendor prefix (e.g. `JWT_SECRET = "..."` or `dbPassword = "..."`), while `PUBLIC_NAME` excludes non-secret identifiers like `publicKey`, `publishableKey`, or `clientId`.',
        detectedExample: {
          lang: 'typescript',
          code: 'const jwtSecret = "su…[redacted, 24 chars]";',
        },
        safeExample: {
          lang: 'typescript',
          code: 'const clientId = "my-oauth-app-id"; // excluded by PUBLIC_NAME',
        },
        limitations:
          'Requires the value to be a string literal that passes `isPlaceholder()` and `looksNonSecret()` filters.',
      },
      {
        id: 'SEC-3',
        name: 'Placeholder & Non-Secret Context Filters (`NON_SECRET_CONTEXT`, `isPlaceholder`, `looksNonSecret`)',
        relPath: 'detection/detectors/a5-hardcoded-secrets.ts',
        startAnchor: 'const NON_SECRET_CONTEXT =',
        endAnchor: 'export function isPlaceholder(',
        why: 'Reduces false positives on `.env.example` templates, documentation strings (`"your-api-key-here"`, `"changeme"`, `"xxxx"`), UUIDs, hex digests, and non-secret UI labels (`passwordLabel`, `tokenType`).',
        detectedExample: {
          lang: 'javascript',
          code: 'const dbPassword = "Pr…[redacted, 16 chars]";',
        },
        safeExample: {
          lang: 'javascript',
          code: 'const dbPassword = "your-password-here";\nconst passwordLabel = "Enter password";',
        },
        limitations:
          'A real secret accidentally containing substrings like `example` or `test` could be skipped by `isPlaceholder`.',
      },
      {
        id: 'SEC-4',
        name: 'Shannon Entropy High-Randomness Check (`shannonEntropy`, `isHighEntropy`)',
        relPath: 'detection/detectors/a5-hardcoded-secrets.ts',
        startAnchor: 'export function shannonEntropy(',
        endAnchor: 'function lastSegment(',
        why: 'Measures character randomness (bits per character) on candidate string literals so low-entropy words (`"localhost"`, `"development"`) are ignored while high-entropy random keys are flagged.',
        detectedExample: {
          lang: 'javascript',
          code: 'const apiKey = "9f…[redacted, 32 chars]"; // high entropy',
        },
        safeExample: {
          lang: 'javascript',
          code: 'const apiKey = "aaaaaaaaaaaaaaaaaaaaaaaa"; // low entropy',
        },
        limitations:
          'Base64-encoded non-secret data can have high entropy if assigned to a secret-sounding variable.',
      },
      {
        id: 'SEC-5',
        name: 'Lockfile Exclusions & Crypto/JWT Key Argument Calls (`LOCKFILES`, `KEY_ARGUMENTS`)',
        relPath: 'detection/detectors/a5-hardcoded-secrets.ts',
        startAnchor: 'const LOCKFILES = new Set([',
        endAnchor: ']);',
        why: 'Skips `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, etc. (whose SHA-512 integrity hashes look like high-entropy secrets) and `.env.example`/`.env.template` files. `KEY_ARGUMENTS` also inspects `jwt.sign(..., secret)` and `crypto.createHmac(..., key)`.',
        detectedExample: {
          lang: 'text',
          code: '.env: STRIPE_KEY=sk…[redacted, 24 chars]',
        },
        safeExample: {
          lang: 'text',
          code: '.env.example: STRIPE_KEY=replace_with_your_key',
        },
        limitations:
          'Custom template filenames like `.env.dist` are scanned unless their values match `isPlaceholder`.',
      },
    ],
    ruleLevelLogic: [
      'Every emitted secret snippet and evidence string is passed through `redact()` (keeping only the first 4 characters + `…[redacted, N chars]`).',
      'Client-side files (`isClientSide()`) elevate severity from `high` to `critical` because secrets ship to every user’s browser.',
      'Test files (`isTestPath`) get reduced confidence.',
    ],
    coverageGaps:
      'Cannot detect secrets injected only at runtime via CI/CD or cloud secret managers, nor secrets split across concatenated variables.',
  },
  {
    detectorId: 'A6-weak-crypto',
    anchor: 'a6-weak-crypto',
    overview:
      'Weak Cryptography covers broken hash algorithms (MD5, SHA-1) used for passwords or integrity, fast/unsalted hashes used for password storage instead of `bcrypt`/`argon2`/`scrypt`, weak ciphers (DES, RC4, ECB mode), and Base64/reversible encoding masquerading as encryption.',
    cwes: 'CWE-327 (Broken Crypto), CWE-916 (Insufficient Effort Password Hash), CWE-261 (Weak Encoding for Password)',
    severities: '`high` (password hashing / weak cipher) / `medium` (broken hash) / `low`',
    file: 'detection/detectors/a6-weak-crypto.ts',
    patterns: [
      {
        id: 'CRYPTO-1',
        name: 'Broken Hash & Weak Cipher Rules (`WEAK_HASHES`, `HASH_LIBRARY_CALLS`, `WEAK_CIPHER`, `CRYPTOJS_WEAK`)',
        relPath: 'detection/detectors/a6-weak-crypto.ts',
        startAnchor: 'const WEAK_HASHES = new Set([',
        endAnchor: 'const CHECKSUM_CONTEXT =',
        why: 'Flags `crypto.createHash("md5" | "sha1" | ...)`, `md5(...)`/`sha1(...)` library calls, `CryptoJS.MD5`/`SHA1`/`DES`/`RC4`/`ECB`, and Node `createCipheriv` with `des`/`rc4`/`bf`/`ecb` ciphers.',
        detectedExample: {
          lang: 'javascript',
          code: 'crypto.createHash("md5").update(password).digest("hex");',
        },
        safeExample: {
          lang: 'javascript',
          code: 'await argon2.hash(password);',
        },
        limitations:
          'JS/TS AST only. Non-password checksums (`CHECKSUM_CONTEXT` / `FILE_INPUT`) are excluded or downgraded.',
      },
      {
        id: 'CRYPTO-2',
        name: 'Password Context Heuristic (`PASSWORDISH`, `SHORT_PASSWORDISH`)',
        relPath: 'detection/detectors/a6-weak-crypto.ts',
        startAnchor: 'const PASSWORDISH =',
        endAnchor: 'const SHORT_PASSWORDISH =',
        why: 'Detects when a fast hash (`sha256`, `sha512`, `md5`, `sha1`) is applied to a password variable (`password`, `passwd`, `pwd`, `pin`, `otp`, `secret`). Even SHA-256 is too fast for passwords (CWE-916) and must be replaced with `argon2`, `bcrypt`, or `scrypt`.',
        detectedExample: {
          lang: 'javascript',
          code: 'const hash = crypto.createHash("sha256").update(userPassword).digest("hex");',
        },
        safeExample: {
          lang: 'javascript',
          code: 'const hash = await bcrypt.hash(userPassword, 12);',
        },
        limitations: 'Relies on identifier/context naming around the hash call.',
      },
      {
        id: 'CRYPTO-3',
        name: 'Base64 / Encoding Used for Passwords or Encryption (`ENCODING_CALLS`, `ENCRYPTION_CONTEXT`)',
        relPath: 'detection/detectors/a6-weak-crypto.ts',
        startAnchor: 'const ENCODING_CALLS = [',
        endAnchor: 'const ENCRYPTION_CONTEXT =',
        why: 'Flags `btoa`, `atob`, `Buffer.from(..., "base64")`, or `encodeURIComponent` when used in password storage or encryption contexts (CWE-261), since Base64 is reversible encoding, not encryption.',
        detectedExample: {
          lang: 'javascript',
          code: 'const encryptedPassword = Buffer.from(password).toString("base64");',
        },
        safeExample: {
          lang: 'javascript',
          code: 'const iv = crypto.randomBytes(16);\ncrypto.createCipheriv("aes-256-gcm", keyFromEnv, iv);',
        },
        limitations:
          'Only triggers when `ENCRYPTION_CONTEXT` or `PASSWORDISH` signals are present.',
      },
    ],
    ruleLevelLogic: [
      'Elevates `CWE-916` (`high`) when weak or fast hashing is used in a password context.',
      'Suppresses non-security file checksums via `isChecksumUse()` (`CHECKSUM_CONTEXT`, `FILE_INPUT`).',
    ],
    coverageGaps:
      'Only analyzes JS/TS files; cannot verify key lengths stored in external KMS or TLS cipher suites configured on a load balancer.',
  },
  {
    detectorId: 'A7-sensitive-file-exposure',
    anchor: 'a7-sensitive-file-exposure',
    overview:
      'Detects secrets/configuration files placed inside web-served folders (`public/`, `static/`), unignored `.env` or private key files committed to the repo, static middleware mounting parent/root directories, and suffix-only path filters on file-download routes (CWE-22).',
    cwes: 'CWE-538 (Insertion of Sensitive Info into Externally-Accessible File), CWE-548 (Directory Listing), CWE-22 (Path Traversal), CWE-359 (Exposure of Private Personal Info)',
    severities: '`high` / `medium`',
    file: 'detection/detectors/a7-sensitive-file-exposure.ts',
    patterns: [
      {
        id: 'FILE-1',
        name: 'Sensitive Files & Backup Extensions (`SENSITIVE_FILES`)',
        relPath: 'detection/detectors/a7-sensitive-file-exposure.ts',
        startAnchor: 'const SENSITIVE_FILES: SensitiveKind[] = [',
        endAnchor: 'const STATIC_CALLS =',
        why: 'Catalogs high-risk files across categories: `.env` files, private keys/keystores (`*.pem`, `*.key`, `id_rsa`), `.npmrc`/`.pypirc`/`.netrc`/`.htpasswd`, `.git/` metadata, SQL/database dumps (`*.sql`, `*.sqlite`, `*.db`), backup files (`*.bak`, `*.old`, `*.orig`, `*.swp`), and source maps (`*.map`) when exposed via static serving or missing `.gitignore` rules.',
        detectedExample: {
          lang: 'text',
          code: 'public/.env.local  (both env and static-served)',
        },
        safeExample: {
          lang: 'text',
          code: '.env.local (outside static-served, listed in .gitignore)',
        },
        limitations:
          'Relies on `SERVED_DIRS` and `STATIC_CALLS` (`express.static`, `serveStatic`, `koaStatic`, `serve`) to determine web-exposed roots.',
      },
      {
        id: 'FILE-2',
        name: 'Suffix-Only Path Traversal Filter (`SUFFIX_FILTER` on `sendFile`/`download`)',
        relPath: 'detection/detectors/a7-sensitive-file-exposure.ts',
        startAnchor: 'const SEND_FILE_METHODS =',
        endAnchor: 'const SUFFIX_FILTER =',
        why: 'Checks for naive suffix-only checks (`endsWith(".pdf")`) on `res.sendFile` / `res.download` / `res.sendfile` without `path.resolve` + `startsWith(baseDir)` containment (CWE-22).',
        detectedExample: {
          lang: 'javascript',
          code: 'if (req.query.file.endsWith(".pdf")) res.sendFile(req.query.file);',
        },
        safeExample: {
          lang: 'javascript',
          code: 'const safe = path.resolve(BASE_DIR, path.basename(req.query.file));\nif (safe.startsWith(BASE_DIR + path.sep)) res.sendFile(safe);',
        },
        limitations:
          'Does **not** implement a general `fs.readFile` / `fs.writeFile` path traversal detector across arbitrary file APIs—specifically targets `sendFile` / `download` / `sendfile` suffix-filter patterns.',
      },
    ],
    ruleLevelLogic: [
      'Consumes `ctx.configPaths` and `ctx.allFiles` from the Profiler plus `.gitignore` and Babel AST checks on Express/Koa static/file-send routes.',
    ],
    coverageGaps:
      'Cannot verify web server (Nginx/S3/Cloudflare) rules hosted outside the repository.',
  },
  {
    detectorId: 'A8-broken-access-control',
    anchor: 'a8-access-control',
    overview:
      'Broken Access Control occurs when sensitive routes (mutations, admin paths, or user-scoped lookups) lack authentication middleware or ownership/authorization checks, enabling privilege escalation or IDOR (Insecure Direct Object Reference).',
    cwes: 'CWE-862 (Missing Authorization), CWE-639 (Authorization Bypass Through User-Controlled Key / IDOR)',
    severities: '`high`',
    file: 'detection/detectors/a8-access-control.ts',
    patterns: [
      {
        id: 'BAC-1',
        name: 'DB Lookup & Write Sinks (`KEY_LOOKUPS`, `WHERE_LOOKUPS`, `WRITES`)',
        relPath: 'detection/detectors/a8-access-control.ts',
        startAnchor: 'const KEY_LOOKUPS = new Set([',
        endAnchor: 'const WRITES = new Set([',
        why: 'Identifies Mongoose, Prisma, Sequelize, and TypeORM record lookups/mutations (`findById`, `findUnique`, `findFirst`, `findOne`, `update`, `delete`, etc.) inside route handlers so ownership/IDOR checks can be verified.',
        detectedExample: {
          lang: 'javascript',
          code: 'app.get("/api/orders/:id", requireAuth, (req, res) => Order.findById(req.params.id));',
        },
        safeExample: {
          lang: 'javascript',
          code: 'app.get("/api/orders/:id", requireAuth, (req, res) => Order.findOne({ _id: req.params.id, userId: req.user.id }));',
        },
        limitations: 'JS/TS Express & NestJS routes only.',
      },
      {
        id: 'BAC-2',
        name: 'IDOR Ownership & Identity Matchers (`OWNER_KEY`, `OWNED_FK`, `OWNERSHIP_CHECK`, `SENSITIVE_PATH`)',
        relPath: 'detection/detectors/a8-access-control.ts',
        startAnchor: 'const CLIENT_INPUT =',
        endAnchor: 'const SENSITIVE_PATH =',
        why: 'Flags routes taking a client-controlled `id` (`CLIENT_INPUT` + `ID_KEY`) or touching `SENSITIVE_PATH` (`/admin`, `/internal`, `/users`, `/billing`, etc.) without an `OWNERSHIP_CHECK` comparing the record’s `OWNER_KEY`/`OWNED_FK` against `IDENTITY_TEXT` (`req.user`, `currentUser`, etc.).',
        detectedExample: {
          lang: 'javascript',
          code: 'app.delete("/api/users/:id", deleteUser); // missing auth & ownership check',
        },
        safeExample: {
          lang: 'javascript',
          code: 'app.delete("/api/users/:id", requireAuth, requireRole("admin"), deleteUser);',
        },
        limitations:
          'Cannot verify ownership checks hidden inside database row-level security (RLS) policies or separate service layers.',
      },
    ],
    ruleLevelLogic: [
      'Uses `buildRouteTable()` for Express and NestJS apps, checking router-level `router.use(auth)` as well as route-level middleware and inline `req.user` checks.',
      'Marks findings with lower confidence when project-wide middleware could not be resolved statically.',
    ],
    coverageGaps:
      'Cannot verify business-logic authorization rules (e.g. "managers can only edit employees in their own department").',
  },
  {
    detectorId: 'A9-mass-assignment',
    anchor: 'a9-mass-assignment',
    overview:
      'Mass Assignment occurs when an API handler passes `req.body` (or an unfiltered spread `{ ...req.body }`) directly into an ORM `.create()`, `.update()`, or `Object.assign(user, req.body)`. Attackers can supply extra fields like `role: "admin"` or `isAdmin: true` to escalate privileges.',
    cwes: 'CWE-915 (Improperly Controlled Modification of Dynamically-Determined Object Attributes), CWE-213',
    severities: '`high`',
    file: 'detection/detectors/a9-mass-assignment.ts',
    patterns: [
      {
        id: 'MASS-1',
        name: 'ORM Write & Merge Sinks (`WRITE_METHODS`, `SELECTOR_FIRST`, `MERGE_CALLS`)',
        relPath: 'detection/detectors/a9-mass-assignment.ts',
        startAnchor: 'const WRITE_METHODS = new Set([',
        endAnchor: 'const WHOLE_REQUEST =',
        why: 'Targets Prisma (`create`, `update`, `upsert`), Mongoose/Sequelize (`create`, `update`, `findByIdAndUpdate`, `findOneAndUpdate`), TypeORM (`save`, `insert`), and `Object.assign` / `_.merge` when handed an unfiltered `WHOLE_REQUEST` (`req.body`, `req.query`, `ctx.request.body`).',
        detectedExample: {
          lang: 'javascript',
          code: 'await User.findByIdAndUpdate(req.user.id, req.body);',
        },
        safeExample: {
          lang: 'javascript',
          code: 'const { name, bio } = req.body;\nawait User.findByIdAndUpdate(req.user.id, { name, bio });',
        },
        limitations: 'JS/TS AST only.',
      },
      {
        id: 'MASS-2',
        name: 'Privileged/Sensitive Fields & Validation Allowlists (`PRIVILEGED`, `SENSITIVE`, `VALIDATION_MW`, `VALIDATION_IN_HANDLER`, `SELECTION_KEYS`)',
        relPath: 'detection/detectors/a9-mass-assignment.ts',
        startAnchor: 'const PRIVILEGED =',
        endAnchor: 'const SELECTION_KEYS =',
        why: 'Recognizes `role`/`isAdmin`/`permissions` (`PRIVILEGED`) and password/token fields (`SENSITIVE`) on discovered ORM models (`modelFields()`), and suppresses alerts when `req.body` is validated via Zod/Joi/Yup/celebrate/express-validator (`VALIDATION_MW` / `VALIDATION_IN_HANDLER`) or projected via `SELECTION_KEYS`.',
        detectedExample: {
          lang: 'javascript',
          code: 'await prisma.user.create({ data: req.body });',
        },
        safeExample: {
          lang: 'javascript',
          code: 'const data = UpdateProfileSchema.parse(req.body);\nawait prisma.user.update({ where: { id }, data });',
        },
        limitations:
          'Validation performed in an unrelated helper file not linked in the route middleware chain may not be seen.',
      },
    ],
    ruleLevelLogic: [
      'Uses Babel AST in JS/TS to inspect ORM calls and spread/merge arguments, respecting `VALIDATION_MW`, `VALIDATION_IN_HANDLER`, and explicit destructuring.',
    ],
    coverageGaps:
      'Only analyzes JS/TS files; cannot inspect database triggers or non-JS ORM models.',
  },
  {
    detectorId: 'A10-missing-csrf',
    anchor: 'a10-missing-csrf',
    overview:
      'Cross-Site Request Forgery (CSRF) happens when a server authenticates state-changing requests (`POST`, `PUT`, `PATCH`, `DELETE`) using ambient cookies without validating an anti-CSRF token or enforcing `SameSite=Lax`/`Strict` cookies.',
    cwes: 'CWE-352 (Cross-Site Request Forgery)',
    severities: '`medium`',
    file: 'detection/detectors/a10-missing-csrf.ts',
    patterns: [
      {
        id: 'CSRF-1',
        name: 'Cookie/Session Auth & Infrastructure Matchers (`SESSION_IN_CHAIN`, `INFRA`, `SESSION_IN_HANDLER`, `COOKIE_TOKEN_IN_HANDLER`)',
        relPath: 'detection/detectors/a10-missing-csrf.ts',
        startAnchor: 'const SESSION_IN_CHAIN =',
        endAnchor: 'const COOKIE_TOKEN_IN_HANDLER =',
        why: 'Identifies cookie/session-authenticated state-changing routes in `buildRouteTable()` (`express-session`, `cookieSession`, `passport.session`, `req.session`, `req.cookies.*`) that lack `CSRF_MW` middleware and do not set `SameSite=Lax` or `SameSite=Strict`.',
        detectedExample: {
          lang: 'javascript',
          code: 'app.use(session({ secret: process.env.S, cookie: { sameSite: "none" } }));\napp.post("/transfer", transferHandler);',
        },
        safeExample: {
          lang: 'javascript',
          code: 'app.use(session({ secret: process.env.S, cookie: { sameSite: "lax", httpOnly: true } }));\napp.use(doubleCsrfProtection);',
        },
        limitations:
          'Pure JSON APIs authenticated exclusively via `Authorization: Bearer ...` headers are exempt.',
      },
    ],
    ruleLevelLogic: [
      'Correlates `routeTable.sessionSameSite` and per-cookie `res.cookie(..., { sameSite })` calls across JS/TS files with `CSRF_MW` so `SameSite=Lax/Strict` or bearer-token APIs are not falsely flagged.',
    ],
    coverageGaps:
      'Only analyzes JS/TS Express/NestJS routes; cannot verify custom `Origin`/`Referer` checks enforced by an API gateway.',
  },
  {
    detectorId: 'A11-vulnerable-deps',
    anchor: 'a11-vulnerable-deps',
    overview:
      'Vulnerable Dependencies checks project manifests (`package.json`, `requirements.txt`, `composer.json`, `Gemfile`, `go.mod`, `pom.xml`, etc.) and lockfiles against an offline snapshot of known CVEs, End-of-Life (EOL) packages, and potential typosquatting packages.',
    cwes: 'CWE-1395 (Dependency on Vulnerable Third-Party Component), CWE-1104 (Unmaintained Third-Party Components), CWE-1357 (Reliance on Insufficiently Trustworthy Component)',
    severities: '`critical` / `high` / `medium` / `low`',
    file: 'detection/detectors/a11-vulnerable-deps.ts',
    patterns: [
      {
        id: 'DEPS-1',
        name: `Offline Advisory & EOL Snapshot Lookup (\`ADVISORY_SNAPSHOT\` — ${ADVISORY_SNAPSHOT.length} entries)`,
        relPath: 'deps/advisory-snapshot.ts',
        startAnchor: 'export const ADVISORY_SNAPSHOT: Advisory[] = [',
        endAnchor: '  {',
        why: 'Matches installed/declared versions against bundled CVEs and EOL entries (`kind: "eol"`) in `ADVISORY_SNAPSHOT` (covering packages such as `lodash`, `moment`, `axios`, `jsonwebtoken`, `express`, `request`, etc.) using semver range comparisons (`SnapshotAdvisorySource`).',
        detectedExample: {
          lang: 'json',
          code: '"dependencies": { "lodash": "4.17.15", "jsonwebtoken": "8.5.1" }',
        },
        safeExample: {
          lang: 'json',
          code: '"dependencies": { "lodash": "4.17.21", "jsonwebtoken": "9.0.2" }',
        },
        limitations:
          'Offline snapshot only: newly published CVEs after the snapshot build date are not included unless the snapshot is updated.',
      },
      {
        id: 'DEPS-2',
        name: 'Typosquatting Check (`POPULAR`, `AFFIX`, `typosquatTarget`)',
        relPath: 'detection/detectors/a11-vulnerable-deps.ts',
        startAnchor: 'const POPULAR = new Set(POPULAR_PACKAGES);',
        endAnchor: 'function typosquatTarget(',
        why: 'Compares direct dependency names against `POPULAR_PACKAGES` (excluding `TYPOSQUAT_ALLOWLIST`) using edit distance and common prefix/suffix affixes (`node-`, `js-`, `-js`, `.js`, `-node`, `-npm`) to catch malicious look-alike packages (CWE-1357).',
        detectedExample: {
          lang: 'json',
          code: '"dependencies": { "expres": "^4.18.0" }',
        },
        safeExample: {
          lang: 'json',
          code: '"dependencies": { "express": "^4.18.2" }',
        },
        limitations:
          'Legitimate niche packages with names 1 character away from a top package can trigger a warning if not in `TYPOSQUAT_ALLOWLIST`.',
      },
    ],
    ruleLevelLogic: [
      'Prefers resolved versions from lockfiles (`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, etc.) over loose `package.json` ranges.',
      'Uses `CWE-1104` for `kind === "eol"`, `CWE-1395` for CVEs, and `CWE-1357` for typosquats.',
    ],
    coverageGaps:
      'Does not query live OSV/NVD APIs at scan time (100% offline), and does not perform reachability analysis to prove a vulnerable dependency function is actually called.',
  },
  {
    detectorId: 'A12-security-misconfig',
    anchor: 'a12-security-misconfig',
    overview:
      'Security Misconfiguration covers verbose error/stack-trace leakage (`err.stack` or `errorhandler()`), missing `helmet()` security headers (`CSP`, `HSTS`, `X-Content-Type-Options`), directory listing (`serveIndex`), deprecated/legacy XML-upload routes (`noent: true`), and missing `/.well-known/security.txt`.',
    cwes: 'CWE-16 (Configuration), CWE-209 (Error Message Info Exposure), CWE-693 (Protection Mechanism Failure), CWE-548 (Directory Listing), CWE-912 (Hidden Functionality), CWE-1059 (Insufficient Technical Documentation)',
    severities: '`high` / `medium` / `low`',
    file: 'detection/detectors/a12-security-misconfig.ts',
    patterns: [
      {
        id: 'MISC-1',
        name: 'Verbose Error Handler & `err.stack` Leakage (`errorHandlers`, `ENV_GATE`)',
        relPath: 'detection/detectors/a12-security-misconfig.ts',
        startAnchor: 'const leaksStack =',
        endAnchor: 'if (envGated(file, call)) continue;',
        resolvedNote:
          'Constructs dynamic `new RegExp` patterns from the error handler’s `(err, req, res, next)` parameter names (`\\b${err}\\.stack\\b`, `(^|[^.\\w])${err}($|[^.\\w])`, `^${res}\\b`).',
        why: 'Returning `err.stack` or the raw `err` object to HTTP clients leaks internal file paths, library versions, and query structure (CWE-209), unless gated by `NODE_ENV` (`ENV_GATE`). Also flags `errorhandler()` middleware.',
        detectedExample: {
          lang: 'javascript',
          code: 'app.use((err, req, res, next) => res.status(500).json({ error: err.stack }));',
        },
        safeExample: {
          lang: 'javascript',
          code: 'app.use((err, req, res, next) => {\n  if (process.env.NODE_ENV !== "production") return res.status(500).json({ error: err.stack });\n  res.status(500).json({ error: "Internal server error" });\n});',
        },
        limitations:
          'Environment checks performed inside a separate helper function outside the error handler are not seen by `envGated()`.',
      },
      {
        id: 'MISC-2',
        name: 'Missing `helmet()` & Security Headers (`Content-Security-Policy`, `HSTS`, `X-Content-Type-Options`)',
        relPath: 'detection/detectors/a12-security-misconfig.ts',
        startAnchor: '// ---- 2. Headers: collect evidence ----',
        endAnchor: 'if (/X-Content-Type-Options/i.test(text)) headerHints.nosniff = true;',
        why: 'Checks Express/NestJS apps for `helmet()` or explicit `Content-Security-Policy`, `Strict-Transport-Security`, and `X-Content-Type-Options` headers (CWE-693).',
        detectedExample: {
          lang: 'javascript',
          code: 'const app = express();\napp.get("/api/health", ok); // no helmet() or security headers',
        },
        safeExample: {
          lang: 'javascript',
          code: 'const app = express();\napp.use(helmet());',
        },
        limitations:
          'If security headers are added by Nginx/Cloudflare in front of Node, the backend app alone will still show missing `helmet()`.',
      },
      {
        id: 'MISC-3',
        name: 'Directory Listing (`serveIndex`, `express.directory`)',
        relPath: 'detection/detectors/a12-security-misconfig.ts',
        startAnchor: '// ---- 3. Directory listing ----',
        endAnchor: "'CWE-548',",
        why: 'Flags `serveIndex(...)` and `express.directory(...)` calls that expose browsable directory listings to visitors (CWE-548).',
        detectedExample: {
          lang: 'javascript',
          code: 'app.use("/uploads", serveIndex("public/uploads"));',
        },
        limitations: 'JS/TS AST only.',
      },
      {
        id: 'MISC-4',
        name: 'Deprecated Routes, Legacy XML/XXE Uploads & `security.txt` (`DEPRECATED_TEXT`, `XML_PARSING`)',
        relPath: 'detection/detectors/a12-security-misconfig.ts',
        startAnchor: 'const DEPRECATED_TEXT =',
        endAnchor: 'const XML_PARSING =',
        why: 'Flags routes marked `@deprecated`/`legacy`/`old` that remain mounted (CWE-912), `/upload` routes parsing XML (especially with `noent: true` XXE risk), and Express/Nest servers missing `/.well-known/security.txt` (CWE-1059).',
        detectedExample: {
          lang: 'javascript',
          code: 'app.post("/api/legacy/upload", (req, res) => libxmljs.parseXml(req.body, { noent: true }));',
        },
        limitations:
          'Routes with `security.txt` served by an external CDN/proxy still trigger the low-severity hygiene reminder.',
      },
    ],
    ruleLevelLogic: [
      'Uses Babel AST + `getRouteTable(ctx)` + `ctx.allFiles` across JS/TS web applications.',
    ],
    coverageGaps:
      'Cannot inspect cloud console IAM policies, live TLS certificates, or reverse-proxy headers.',
  },
];

export const GLOSSARY_TERMS: Array<{ term: string; definition: string }> = [
  {
    term: 'AST (Abstract Syntax Tree)',
    definition:
      'A tree representation of source code structure (functions, calls, assignments, literals) produced by `@babel/parser`. Unlike regex, AST matching ignores comments and whitespace and understands nesting.',
  },
  {
    term: 'Taint Analysis (`traceTaint`)',
    definition:
      'Tracking whether data from an untrusted **source** (like `req.query.id`) flows through variables or string concatenations into a dangerous **sink** (like `db.query(...)`) without passing through a **sanitizer**.',
  },
  {
    term: 'Source vs. Sink vs. Sanitizer',
    definition:
      'A **source** is where attacker-controlled input enters (`req.body`, `location.search`); a **sink** is a sensitive API (`db.query`, `innerHTML`, `eval`); a **sanitizer** makes the data safe (`parseInt`, `DOMPurify.sanitize`, `sqlstring.escape`).',
  },
  {
    term: 'Intra-procedural vs. Inter-procedural',
    definition:
      'Intra-procedural analysis traces data within a single function body. Inter-procedural analysis follows values across calls into other functions or files.',
  },
  {
    term: 'Regex Anchor (`^`, `$`, `\\b`)',
    definition:
      '`^` matches the start of a string/line, `$` matches the end, and `\\b` matches a word boundary (preventing `md5` from matching `amd50`).',
  },
  {
    term: 'Non-Capturing Group `(?:...)`',
    definition:
      'Groups alternatives like `(?:req|request)` for matching without allocating a capture group.',
  },
  {
    term: 'Lookahead `(?=...)` / Negative Lookahead `(?!...)`',
    definition: 'Checks what follows the current position without consuming characters.',
  },
  {
    term: 'Character Class `[...]` & Negated `[^...]`',
    definition:
      'Matches any one character inside the brackets (or any character *not* in them when prefixed with `^`, e.g. `[^;\\n]*` matches until `;` or newline).',
  },
  {
    term: 'Shannon Entropy',
    definition:
      'A measure of character unpredictability (bits per character). Random API keys have higher entropy (~4.0+ bits/char) than English words (~2.5 bits/char).',
  },
  {
    term: 'Noisy-OR Confidence Combination',
    definition:
      'Formula `1 - Π(1 - c_i)` used during deduplication so multiple independent signals pointing to the same bug raise overall confidence toward 1.0 without exceeding it.',
  },
];
