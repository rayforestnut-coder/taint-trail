'use strict';

// ============================================================================
// TAINT ANALYSIS RULES
// ============================================================================
// Defines sources (where user input enters), sinks (where it becomes dangerous),
// and sanitizers (what makes tainted data safe).
// ============================================================================

/**
 * Sources: Express request properties that carry user-controlled input.
 * Each entry is a dot-path prefix. Any variable assigned from these is tainted.
 */
const SOURCES = [
    // Express request objects
    { path: 'req.body',    label: 'Request body' },
    { path: 'req.query',   label: 'Query string' },
    { path: 'req.params',  label: 'URL parameters' },
    { path: 'req.headers', label: 'HTTP headers' },
    { path: 'req.cookies', label: 'Cookies' },
    // Common aliases after destructuring
    { path: 'request.body',    label: 'Request body' },
    { path: 'request.query',   label: 'Query string' },
    { path: 'request.params',  label: 'URL parameters' },
];

/**
 * Sinks: dangerous operations where tainted input creates vulnerabilities.
 * Types:
 *   - 'call': function call where argument is tainted
 *   - 'new':  constructor call where argument is tainted
 *   - 'member_call': method call on an object where argument is tainted
 *   - 'template': template literal or string concat reaching a dangerous function
 */
const SINKS = [
    // ── Code Injection ──────────────────────────────────────────────
    {
        id: 'CODE_INJECTION',
        severity: 'CRITICAL',
        cwe: 'CWE-94',
        type: 'call',
        callee: ['eval', 'Function'],
        description: 'User input passed to eval() or Function() enables arbitrary code execution',
    },

    // ── Command Injection ───────────────────────────────────────────
    {
        id: 'COMMAND_INJECTION',
        severity: 'CRITICAL',
        cwe: 'CWE-78',
        type: 'call',
        // No memberOf constraint — exec/execSync are dangerous as bare identifiers
        // (commonly destructured: const { exec } = require('child_process'))
        callee: ['exec', 'execSync', 'execFile', 'execFileSync'],
        description: 'User input in shell command enables OS command injection',
    },
    {
        id: 'COMMAND_INJECTION',
        severity: 'CRITICAL',
        cwe: 'CWE-78',
        type: 'call',
        callee: ['spawn', 'spawnSync'],
        memberOf: ['child_process', 'cp'],
        description: 'User input in shell command enables OS command injection',
    },

    // ── SQL Injection ───────────────────────────────────────────────
    {
        id: 'SQL_INJECTION',
        severity: 'CRITICAL',
        cwe: 'CWE-89',
        type: 'template_in_call',
        callee: ['query', 'execute', 'raw'],
        description: 'User input concatenated into SQL query string',
    },

    // ── NoSQL Injection ─────────────────────────────────────────────
    {
        id: 'NOSQL_INJECTION',
        severity: 'HIGH',
        cwe: 'CWE-943',
        type: 'member_call',
        method: ['$where'],
        description: 'User input in MongoDB $where enables server-side JS execution',
    },
    {
        id: 'NOSQL_OPERATOR_INJECTION',
        severity: 'HIGH',
        cwe: 'CWE-943',
        type: 'unsanitized_query_object',
        description: 'Unsanitized user object passed directly as MongoDB query (allows $gt, $ne injection)',
    },

    // ── ReDoS ───────────────────────────────────────────────────────
    {
        id: 'REDOS',
        severity: 'HIGH',
        cwe: 'CWE-1333',
        type: 'new',
        callee: ['RegExp'],
        description: 'User input in RegExp constructor enables Regular Expression Denial of Service',
    },

    // ── XSS (Server-Side Reflection) ────────────────────────────────
    {
        id: 'XSS_REFLECTED',
        severity: 'HIGH',
        cwe: 'CWE-79',
        type: 'call',
        callee: ['send', 'write', 'end'],
        memberOf: ['res', 'response'],
        checkHtmlContext: true,
        description: 'User input reflected in HTTP response without encoding (potential XSS)',
    },

    // ── SSRF ────────────────────────────────────────────────────────
    {
        id: 'SSRF',
        severity: 'HIGH',
        cwe: 'CWE-918',
        type: 'call',
        callee: ['fetch', 'get', 'post', 'put', 'request', 'axios'],
        argPosition: 0,
        description: 'User input used as URL in server-side HTTP request (SSRF)',
    },

    // ── Path Traversal ──────────────────────────────────────────────
    {
        id: 'PATH_TRAVERSAL',
        severity: 'HIGH',
        cwe: 'CWE-22',
        type: 'call',
        callee: [
            'readFile', 'readFileSync', 'writeFile', 'writeFileSync',
            'createReadStream', 'createWriteStream', 'access', 'stat',
            'unlink', 'readdir', 'mkdir', 'rename',
        ],
        memberOf: ['fs', 'fsp', 'fsPromises'],
        description: 'User input in file system path enables path traversal',
    },
    {
        id: 'PATH_TRAVERSAL_JOIN',
        severity: 'MEDIUM',
        cwe: 'CWE-22',
        type: 'call',
        callee: ['join', 'resolve'],
        memberOf: ['path'],
        description: 'User input in path.join()/resolve() without validation may enable path traversal',
    },

    // ── Header Injection ────────────────────────────────────────────
    {
        id: 'HEADER_INJECTION',
        severity: 'MEDIUM',
        cwe: 'CWE-113',
        type: 'call',
        callee: ['setHeader', 'writeHead', 'redirect'],
        memberOf: ['res', 'response'],
        description: 'User input in HTTP response headers enables header injection',
    },

    // ── Prototype Pollution ─────────────────────────────────────────
    {
        id: 'PROTOTYPE_POLLUTION',
        severity: 'HIGH',
        cwe: 'CWE-1321',
        type: 'dynamic_property',
        description: 'User input used as object property key enables prototype pollution',
    },

    // ── Log Injection ───────────────────────────────────────────────
    {
        id: 'LOG_INJECTION',
        severity: 'LOW',
        cwe: 'CWE-117',
        type: 'call',
        callee: ['log', 'warn', 'error', 'info', 'debug'],
        memberOf: ['console', 'logger'],
        description: 'User input in log statements may enable log injection/forging',
    },
];

/**
 * Sanitizers: functions/patterns that neutralize taint.
 * When tainted data passes through a sanitizer, the result is considered safe
 * for the specific sink type(s) listed.
 */
const SANITIZERS = [
    // ── Validation ──────────────────────────────────────────────────
    {
        id: 'JOI_VALIDATE',
        type: 'method_call',
        method: 'validate',
        memberPattern: /Schema|schema/,
        cleansFor: 'all',
        description: 'Joi schema validation with stripUnknown',
        note: 'Only fully sanitized if schema uses allowlist (not .unknown(true))',
    },
    {
        id: 'EXPRESS_VALIDATOR',
        type: 'call',
        callee: ['validationResult', 'check', 'body', 'param', 'query'],
        cleansFor: 'all',
        description: 'express-validator validation',
    },

    // ── Type Coercion ───────────────────────────────────────────────
    {
        id: 'PARSE_INT',
        type: 'call',
        callee: ['parseInt', 'parseFloat', 'Number', 'BigInt'],
        cleansFor: 'all',
        description: 'Numeric coercion eliminates string-based attacks',
    },
    {
        id: 'BOOLEAN_COERCE',
        type: 'call',
        callee: ['Boolean'],
        cleansFor: 'all',
        description: 'Boolean coercion eliminates injection',
    },

    // ── MongoDB ObjectId ────────────────────────────────────────────
    {
        id: 'OBJECTID',
        type: 'new',
        callee: ['ObjectId'],
        cleansFor: 'all',
        description: 'MongoDB ObjectId constructor validates hex format, throws on invalid input',
    },

    // ── Encoding ────────────────────────────────────────────────────
    {
        id: 'URI_ENCODE',
        type: 'call',
        callee: ['encodeURIComponent', 'encodeURI'],
        cleansFor: ['XSS_REFLECTED', 'HEADER_INJECTION', 'SSRF'],
        description: 'URI encoding neutralizes injection in URL contexts',
    },

    // ── HTML Sanitization ───────────────────────────────────────────
    {
        id: 'SANITIZE_HTML',
        type: 'call',
        callee: ['sanitize', 'sanitizeHtml', 'escape', 'escapeHtml', 'DOMPurify'],
        cleansFor: ['XSS_REFLECTED'],
        description: 'HTML sanitization/escaping',
    },

    // ── Regex Escaping ──────────────────────────────────────────────
    {
        id: 'REGEX_ESCAPE',
        type: 'method_call',
        method: 'replace',
        argPattern: /\[.*\\\.\*\+\?\^\$.*\]/,
        cleansFor: ['REDOS'],
        description: 'Regex metacharacter escaping prevents ReDoS',
    },

    // ── Slice/Substring (length limiting) ───────────────────────────
    {
        id: 'STRING_LIMIT',
        type: 'method_call',
        method: ['slice', 'substring', 'substr'],
        cleansFor: [],  // Partial — only reduces severity, doesn't eliminate
        description: 'String length limiting (partial sanitizer)',
    },
];

module.exports = { SOURCES, SINKS, SANITIZERS };
