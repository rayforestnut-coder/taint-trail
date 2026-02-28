'use strict';

// ============================================================================
// FILE SCANNER & ROUTE EXTRACTOR
// ============================================================================
// Discovers JS files, parses them into ASTs, extracts Express route handler
// functions, and feeds them into the taint analyzer.
// ============================================================================

const fs = require('fs');
const path = require('path');
const { parse } = require('@babel/parser');
const traverseModule = require('@babel/traverse');
const traverse = traverseModule.default || traverseModule;
const { glob } = require('glob');
const { analyzeFunctionScope } = require('./taint');

// HTTP methods that Express router uses
const HTTP_METHODS = ['get', 'post', 'put', 'patch', 'delete', 'options', 'head', 'all', 'use'];

/**
 * Parse a JavaScript file into a Babel AST.
 * Handles CommonJS, ESM, JSX, optional chaining, etc.
 */
function parseFile(filePath) {
    const code = fs.readFileSync(filePath, 'utf-8');
    try {
        return parse(code, {
            sourceType: 'unambiguous',
            plugins: [
                'jsx',
                'optionalChaining',
                'nullishCoalescingOperator',
                'classProperties',
                'dynamicImport',
                'optionalCatchBinding',
                'objectRestSpread',
                'asyncGenerators',
                'topLevelAwait',
            ],
            allowReturnOutsideFunction: true,
            errorRecovery: true,
        });
    } catch (e) {
        return null;
    }
}

/**
 * Extract the innermost callback function from a route definition.
 * Handles patterns like:
 *   router.get('/path', middleware1, middleware2, async (req, res) => { ... })
 *   router.post('/path', (req, res) => { ... })
 *   app.use('/path', handler)
 */
function extractRouteHandlers(ast, filePath) {
    const handlers = [];

    traverse(ast, {
        CallExpression(nodePath) {
            const node = nodePath.node;
            const callee = node.callee;

            // Match: router.get(), app.post(), etc.
            if (callee.type !== 'MemberExpression') return;
            const method = callee.property?.name;
            if (!method || !HTTP_METHODS.includes(method)) return;

            const objectName = callee.object?.name;
            if (!objectName) return;
            // Common router/app variable names
            if (!['router', 'app', 'route', 'api', 'express'].includes(objectName)) return;

            // Extract the route path (first string argument)
            let routePath = '<unknown>';
            const firstArg = node.arguments[0];
            if (firstArg) {
                if (firstArg.type === 'StringLiteral' || firstArg.type === 'Literal') {
                    routePath = firstArg.value;
                }
            }

            // Extract handler functions (last argument, or all function arguments)
            for (let i = 0; i < node.arguments.length; i++) {
                const arg = node.arguments[i];
                if (arg.type === 'ArrowFunctionExpression' || arg.type === 'FunctionExpression') {
                    // Check if this function has (req, res) params — it's a handler
                    const params = arg.params || [];
                    const paramNames = params.map(p => p.name || p.left?.name || '').filter(Boolean);
                    const isHandler = paramNames.some(n => ['req', 'request'].includes(n));
                    const isMiddleware = paramNames.length >= 3; // (req, res, next)

                    handlers.push({
                        method: method.toUpperCase(),
                        path: routePath,
                        func: arg,
                        file: filePath,
                        line: arg.loc?.start?.line,
                        isMiddleware,
                        isHandler,
                    });
                }
            }
        },
    });

    return handlers;
}

/**
 * Scan a directory for JavaScript files and analyze them.
 * @param {string} targetDir - Directory to scan
 * @param {object} options - Scan options
 * @returns {object} { findings, stats }
 */
async function scan(targetDir, options = {}) {
    const {
        include = '**/*.js',
        exclude = ['**/node_modules/**', '**/test/**', '**/tests/**', '**/*.test.js', '**/*.spec.js', '**/coverage/**', '**/dist/**', '**/build/**'],
        minSeverity = 'LOW',
    } = options;

    const severityOrder = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 };
    const minSev = severityOrder[minSeverity] ?? 3;

    // Discover files
    const files = await glob(include, {
        cwd: targetDir,
        ignore: exclude,
        absolute: true,
        nodir: true,
    });

    const allFindings = [];
    const stats = {
        filesScanned: 0,
        filesFailed: 0,
        routesAnalyzed: 0,
        findingsBySeverity: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 },
    };

    for (const file of files) {
        const relPath = path.relative(targetDir, file);

        // Parse file
        const ast = parseFile(file);
        if (!ast) {
            stats.filesFailed++;
            continue;
        }
        stats.filesScanned++;

        // Extract route handlers
        const handlers = extractRouteHandlers(ast, relPath);
        stats.routesAnalyzed += handlers.length;

        // Analyze each handler
        for (const handler of handlers) {
            const routeInfo = `${handler.method} ${handler.path}`;
            const findings = analyzeFunctionScope(handler.func, relPath, routeInfo);

            for (const finding of findings) {
                const sev = severityOrder[finding.severity] ?? 4;
                if (sev <= minSev) {
                    allFindings.push(finding);
                    stats.findingsBySeverity[finding.severity] = (stats.findingsBySeverity[finding.severity] || 0) + 1;
                }
            }
        }

        // Also analyze top-level middleware functions (module.exports = function)
        traverse(ast, {
            AssignmentExpression(nodePath) {
                const node = nodePath.node;
                // module.exports = async function(req, res) { ... }
                if (node.left?.type === 'MemberExpression') {
                    const objName = node.left.object?.name;
                    const propName = node.left.property?.name;
                    if (objName === 'module' && propName === 'exports') {
                        const right = node.right;
                        if (right.type === 'ArrowFunctionExpression' || right.type === 'FunctionExpression') {
                            const params = right.params?.map(p => p.name || '').filter(Boolean) || [];
                            if (params.some(n => ['req', 'request'].includes(n))) {
                                const findings = analyzeFunctionScope(right, relPath, 'module.exports handler');
                                for (const finding of findings) {
                                    const sev = severityOrder[finding.severity] ?? 4;
                                    if (sev <= minSev) {
                                        allFindings.push(finding);
                                        stats.findingsBySeverity[finding.severity] = (stats.findingsBySeverity[finding.severity] || 0) + 1;
                                    }
                                }
                                stats.routesAnalyzed++;
                            }
                        }
                    }
                }
            },
        });
    }

    // Sort findings by severity
    allFindings.sort((a, b) => (severityOrder[a.severity] || 4) - (severityOrder[b.severity] || 4));

    return { findings: allFindings, stats };
}

module.exports = { scan, parseFile, extractRouteHandlers };
