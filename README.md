# taint-trail

AST-based taint analysis for Node.js/Express applications. Traces user input from HTTP request sources through your code to dangerous sinks.

## What It Does

taint-trail parses your JavaScript files into Abstract Syntax Trees using Babel, then:

1. **Finds route handlers** — Express `router.get()`, `router.post()`, etc.
2. **Identifies sources** — `req.body`, `req.query`, `req.params`, `req.headers`, `req.cookies`
3. **Tracks taint propagation** — Through assignments, destructuring, template literals, function calls
4. **Detects sinks** — Where tainted data reaches dangerous operations
5. **Respects sanitizers** — Joi validation, parseInt, ObjectId, regex escaping, etc.

## Vulnerability Types Detected

| ID | Severity | CWE | Description |
|----|----------|-----|-------------|
| `CODE_INJECTION` | CRITICAL | CWE-94 | User input in `eval()` or `Function()` |
| `COMMAND_INJECTION` | CRITICAL | CWE-78 | User input in `exec()`, `execSync()` |
| `SQL_INJECTION` | CRITICAL | CWE-89 | User input concatenated into SQL queries |
| `NOSQL_INJECTION` | HIGH | CWE-943 | Raw user object as MongoDB query |
| `REDOS` | HIGH | CWE-1333 | User input in `new RegExp()` |
| `XSS_REFLECTED` | HIGH | CWE-79 | User input reflected in HTML response |
| `SSRF` | HIGH | CWE-918 | User input as URL in `fetch()`/`axios()` |
| `PATH_TRAVERSAL` | HIGH | CWE-22 | User input in `fs.readFile()` etc. |
| `PROTOTYPE_POLLUTION` | HIGH | CWE-1321 | User input as dynamic property key |
| `HEADER_INJECTION` | MEDIUM | CWE-113 | User input in response headers/redirects |
| `PATH_TRAVERSAL_JOIN` | MEDIUM | CWE-22 | User input in `path.join()` |
| `LOG_INJECTION` | LOW | CWE-117 | User input in log statements |

## Install

```bash
npm install -g taint-trail
# or
npx taint-trail ./your-project
```

## Usage

```bash
# Scan a directory (console output)
taint-trail ./server

# Only route files
taint-trail ./server --include "routes/**/*.js"

# JSON output for CI/CD
taint-trail ./server --format json

# SARIF for GitHub Code Scanning
taint-trail ./server --format sarif > results.sarif

# Only HIGH and CRITICAL
taint-trail ./server --min-severity HIGH
```

## Exit Codes

| Code | Meaning |
|------|---------|
| 0 | No HIGH or CRITICAL findings |
| 1 | HIGH findings detected |
| 2 | CRITICAL findings detected |
| 3 | Tool error |

## Recognized Sanitizers

taint-trail won't flag tainted data that passes through known sanitizers:

- **Joi validation** — `schema.validate(req.body, { stripUnknown: true })`
- **Type coercion** — `parseInt()`, `Number()`, `Boolean()`
- **MongoDB ObjectId** — `new ObjectId(req.params.id)` (validates hex format)
- **URI encoding** — `encodeURIComponent()`
- **HTML sanitization** — `sanitizeHtml()`, `DOMPurify`, `escape()`
- **Regex escaping** — `.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')`

## Programmatic API

```javascript
const { scan, formatJSON } = require('taint-trail');

const result = await scan('./server', {
    include: 'routes/**/*.js',
    minSeverity: 'MEDIUM',
});

console.log(`Found ${result.findings.length} issues`);
console.log(formatJSON(result.findings, result.stats));
```

## Limitations

- **Intra-procedural only** — Tracks taint within a single function/handler, not across function calls to other files
- **JavaScript only** — No TypeScript support (yet)
- **Express-focused** — Looks for `router.get/post/etc` patterns; other frameworks need adapter work
- **Conservative** — May produce false positives when tainted data flows through custom sanitization functions it doesn't recognize

## License

MIT
