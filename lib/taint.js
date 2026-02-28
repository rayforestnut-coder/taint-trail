'use strict';

// ============================================================================
// TAINT TRACKING ENGINE
// ============================================================================
// Intra-procedural taint analysis using Babel AST traversal.
// Tracks tainted variables through assignments, destructuring, and property
// access within Express route handler functions.
// ============================================================================

const traverse = require('@babel/traverse').default || require('@babel/traverse');
const { SOURCES, SINKS, SANITIZERS } = require('./rules');

/**
 * Convert an AST node to a dot-path string for matching against sources/sinks.
 * e.g. MemberExpression `req.body.email` → "req.body.email"
 */
function nodeToPath(node) {
    if (!node) return null;
    if (node.type === 'Identifier') return node.name;
    if (node.type === 'MemberExpression') {
        const obj = nodeToPath(node.object);
        const prop = node.computed ? null : (node.property.name || node.property.value);
        if (obj && prop) return `${obj}.${prop}`;
        if (obj) return obj;
    }
    return null;
}

/**
 * Check if a dot-path string starts with any known source prefix.
 * Returns the matching source or null.
 */
function matchesSource(path) {
    if (!path) return null;
    for (const source of SOURCES) {
        if (path === source.path || path.startsWith(source.path + '.')) {
            return source;
        }
    }
    return null;
}

/**
 * Check if a call expression matches a sanitizer pattern.
 * Returns the sanitizer or null.
 */
function matchesSanitizer(callNode) {
    const callee = callNode.callee;
    for (const san of SANITIZERS) {
        if (san.type === 'call' && callee.type === 'Identifier') {
            if (san.callee && san.callee.includes(callee.name)) return san;
        }
        if (san.type === 'new' && callNode.type === 'NewExpression' && callee.type === 'Identifier') {
            if (san.callee && san.callee.includes(callee.name)) return san;
        }
        if (san.type === 'method_call' && callee.type === 'MemberExpression') {
            const methodName = callee.property?.name;
            const methods = Array.isArray(san.method) ? san.method : [san.method];
            if (methods.includes(methodName)) {
                // Check for regex escape pattern specifically
                if (san.id === 'REGEX_ESCAPE' && callNode.arguments?.[0]) {
                    const arg = callNode.arguments[0];
                    if (arg.type === 'Literal' || arg.type === 'StringLiteral') {
                        if (san.argPattern && san.argPattern.test(arg.value)) return san;
                    }
                    if (arg.type === 'RegExpLiteral' || (arg.type === 'Literal' && arg.regex)) {
                        const pattern = arg.regex?.pattern || arg.pattern || '';
                        if (pattern.includes('[.*+?^$')) return san;
                    }
                } else {
                    return san;
                }
            }
        }
    }
    return null;
}

/**
 * Resolve the Joi .validate() pattern:
 *   const { error, value } = schema.validate(req.body, { stripUnknown: true })
 * If we detect this pattern, 'value' is considered sanitized.
 */
function isJoiValidatePattern(node) {
    if (node.type !== 'VariableDeclarator') return false;
    const init = node.init;
    if (!init || init.type !== 'CallExpression') return false;
    const callee = init.callee;
    if (callee?.type !== 'MemberExpression') return false;
    if (callee.property?.name !== 'validate') return false;
    // Check if destructuring pattern includes 'value'
    if (node.id?.type === 'ObjectPattern') {
        return node.id.properties.some(p =>
            (p.key?.name === 'value' || p.value?.name === 'value')
        );
    }
    return false;
}

/**
 * Core taint analysis for a single function scope.
 * Returns an array of findings.
 */
function analyzeFunctionScope(funcNode, filePath, routeInfo) {
    const findings = [];
    // Map of variable name → taint info { source, line, sanitized, sanitizedFor }
    const taintMap = new Map();

    // Helper: mark a variable as tainted
    function markTainted(name, source, line) {
        if (!taintMap.has(name)) {
            taintMap.set(name, { source, line, sanitized: false, sanitizedFor: [] });
        }
    }

    // Helper: check if a name is tainted
    function isTainted(name) {
        const t = taintMap.get(name);
        return t && !t.sanitized;
    }

    // Helper: check if an AST node references anything tainted
    function nodeisTainted(node) {
        if (!node) return false;
        const path = nodeToPath(node);
        if (!path) {
            // Handle template literals
            if (node.type === 'TemplateLiteral') {
                return node.expressions.some(e => nodeisTainted(e));
            }
            // Handle binary expressions (string concatenation)
            if (node.type === 'BinaryExpression' && node.operator === '+') {
                return nodeisTainted(node.left) || nodeisTainted(node.right);
            }
            // Handle call expressions — check if return value carries taint
            if (node.type === 'CallExpression') {
                // If it's a sanitizer, not tainted
                if (matchesSanitizer(node)) return false;
                // If arguments are tainted, conservatively assume return is tainted
                return node.arguments?.some(a => nodeisTainted(a));
            }
            // Handle conditional expressions
            if (node.type === 'ConditionalExpression') {
                return nodeisTainted(node.consequent) || nodeisTainted(node.alternate);
            }
            // Handle logical expressions
            if (node.type === 'LogicalExpression') {
                return nodeisTainted(node.left) || nodeisTainted(node.right);
            }
            // Handle await expressions
            if (node.type === 'AwaitExpression') {
                return nodeisTainted(node.argument);
            }
            return false;
        }
        // Direct taint check
        const parts = path.split('.');
        for (let i = parts.length; i > 0; i--) {
            const prefix = parts.slice(0, i).join('.');
            if (isTainted(prefix)) return true;
        }
        // Check if it's a raw source
        if (matchesSource(path)) return true;
        return false;
    }

    // Helper: get taint source info for reporting
    function getTaintSource(node) {
        const path = nodeToPath(node);
        if (path) {
            const source = matchesSource(path);
            if (source) return source.label;
            const parts = path.split('.');
            for (let i = parts.length; i > 0; i--) {
                const prefix = parts.slice(0, i).join('.');
                const t = taintMap.get(prefix);
                if (t && !t.sanitized) return t.source;
            }
        }
        if (node?.type === 'TemplateLiteral') {
            for (const expr of node.expressions) {
                const src = getTaintSource(expr);
                if (src) return src;
            }
        }
        if (node?.type === 'BinaryExpression') {
            return getTaintSource(node.left) || getTaintSource(node.right);
        }
        if (node?.type === 'CallExpression') {
            for (const arg of (node.arguments || [])) {
                const src = getTaintSource(arg);
                if (src) return src;
            }
        }
        if (node?.type === 'AwaitExpression') {
            return getTaintSource(node.argument);
        }
        return 'user input';
    }

    // Build a mini-AST for the function body to walk
    const body = funcNode.body?.type === 'BlockStatement' ? funcNode.body : funcNode.body;
    if (!body) return findings;

    // Create a wrapper program for traverse
    const fakeAst = {
        type: 'File',
        program: {
            type: 'Program',
            body: body.type === 'BlockStatement' ? body.body : [body],
            sourceType: 'module',
        },
    };

    try {
        traverse(fakeAst, {
            // ── Track variable declarations ─────────────────────────────
            VariableDeclarator(path) {
                const node = path.node;

                // Joi validate pattern — mark 'value' as sanitized
                if (isJoiValidatePattern(node)) {
                    // The 'value' from Joi is sanitized
                    if (node.id.type === 'ObjectPattern') {
                        for (const prop of node.id.properties) {
                            const name = prop.value?.name || prop.key?.name;
                            if (name === 'error') continue;
                            // 'value' is sanitized by Joi
                            taintMap.set(name, {
                                source: 'Joi-validated',
                                line: node.loc?.start?.line,
                                sanitized: true,
                                sanitizedFor: ['all'],
                            });
                        }
                        return;
                    }
                }

                const init = node.init;
                if (!init) return;

                // Simple identifier: const x = req.body.foo
                if (node.id.type === 'Identifier') {
                    const initPath = nodeToPath(init);
                    const source = matchesSource(initPath);
                    if (source) {
                        markTainted(node.id.name, source.label, node.loc?.start?.line);
                        return;
                    }
                    // Taint propagation: const x = taintedVar
                    if (nodeisTainted(init)) {
                        markTainted(node.id.name, getTaintSource(init), node.loc?.start?.line);
                        return;
                    }
                    // Check if init is a sanitizer call
                    if (init.type === 'CallExpression' || init.type === 'NewExpression') {
                        const san = matchesSanitizer(init);
                        if (san && init.arguments?.some(a => nodeisTainted(a))) {
                            taintMap.set(node.id.name, {
                                source: 'sanitized',
                                line: node.loc?.start?.line,
                                sanitized: true,
                                sanitizedFor: san.cleansFor === 'all' ? ['all'] : (san.cleansFor || []),
                            });
                            return;
                        }
                    }
                }

                // Destructuring: const { foo, bar } = req.body
                if (node.id.type === 'ObjectPattern') {
                    const initPath = nodeToPath(init);
                    const source = matchesSource(initPath);
                    if (source || nodeisTainted(init)) {
                        const srcLabel = source ? source.label : getTaintSource(init);
                        for (const prop of node.id.properties) {
                            if (prop.type === 'RestElement') {
                                const name = prop.argument?.name;
                                if (name) markTainted(name, srcLabel, node.loc?.start?.line);
                            } else {
                                const name = prop.value?.name || prop.key?.name;
                                if (name) markTainted(name, srcLabel, node.loc?.start?.line);
                            }
                        }
                    }
                }

                // Array destructuring: const [first, second] = tainted
                if (node.id.type === 'ArrayPattern' && nodeisTainted(init)) {
                    const srcLabel = getTaintSource(init);
                    for (const el of node.id.elements) {
                        if (el?.type === 'Identifier') {
                            markTainted(el.name, srcLabel, node.loc?.start?.line);
                        }
                    }
                }
            },

            // ── Track assignments ───────────────────────────────────────
            AssignmentExpression(path) {
                const node = path.node;
                if (node.left.type === 'Identifier' && nodeisTainted(node.right)) {
                    markTainted(node.left.name, getTaintSource(node.right), node.loc?.start?.line);
                }
            },

            // ── Check call expressions against sinks ────────────────────
            CallExpression(path) {
                checkSink(path.node, findings, filePath, routeInfo, taintMap);
            },

            // ── Check new expressions (new RegExp, etc.) ────────────────
            NewExpression(path) {
                checkSink(path.node, findings, filePath, routeInfo, taintMap);
            },

            // ── Check dynamic property access (prototype pollution) ─────
            MemberExpression(path) {
                const node = path.node;
                if (node.computed && nodeisTainted(node.property)) {
                    // obj[taintedVar] = something
                    const parent = path.parent;
                    if (parent?.type === 'AssignmentExpression' && parent.left === node) {
                        findings.push({
                            id: 'PROTOTYPE_POLLUTION',
                            severity: 'HIGH',
                            cwe: 'CWE-1321',
                            file: filePath,
                            line: node.loc?.start?.line,
                            column: node.loc?.start?.column,
                            route: routeInfo,
                            source: getTaintSource(node.property),
                            description: 'User input used as dynamic property key enables prototype pollution',
                        });
                    }
                }
            },
        });
    } catch (e) {
        // If traverse fails on a scope, log and continue
        findings.push({
            id: 'PARSE_ERROR',
            severity: 'INFO',
            file: filePath,
            line: funcNode.loc?.start?.line,
            route: routeInfo,
            description: `Taint analysis failed in function scope: ${e.message}`,
        });
    }

    // Inner function: check a call/new expression against sink rules
    function checkSink(node, findings, filePath, routeInfo) {
        const callee = node.callee;
        if (!callee) return;

        for (const sink of SINKS) {
            let matched = false;
            let taintedArg = null;

            // ── type: 'new' (e.g. new RegExp(tainted)) ─────────────
            if (sink.type === 'new' && node.type === 'NewExpression') {
                if (callee.type === 'Identifier' && sink.callee?.includes(callee.name)) {
                    for (const arg of (node.arguments || [])) {
                        if (nodeisTainted(arg)) {
                            matched = true;
                            taintedArg = arg;
                            break;
                        }
                    }
                }
            }

            // ── type: 'call' (e.g. eval(tainted)) ──────────────────
            if (sink.type === 'call' && node.type === 'CallExpression') {
                let calleeName = null;
                let objectName = null;

                if (callee.type === 'Identifier') {
                    calleeName = callee.name;
                } else if (callee.type === 'MemberExpression') {
                    calleeName = callee.property?.name;
                    objectName = nodeToPath(callee.object);
                    // Also check just the object's identifier name
                    if (!objectName && callee.object?.type === 'Identifier') {
                        objectName = callee.object.name;
                    }
                }

                if (calleeName && sink.callee?.includes(calleeName)) {
                    // Check member constraint if present
                    if (sink.memberOf) {
                        if (!objectName || !sink.memberOf.some(m =>
                            objectName === m || objectName.endsWith('.' + m)
                        )) {
                            continue;
                        }
                    }

                    const argsToCheck = sink.argPosition !== undefined
                        ? [node.arguments?.[sink.argPosition]]
                        : (node.arguments || []);

                    for (const arg of argsToCheck) {
                        if (arg && nodeisTainted(arg)) {
                            // Special case: XSS check — only flag res.send with string concat/template
                            if (sink.checkHtmlContext) {
                                if (arg.type !== 'TemplateLiteral' &&
                                    !(arg.type === 'BinaryExpression' && arg.operator === '+')) {
                                    // JSON responses (objects) are generally safe
                                    if (arg.type === 'ObjectExpression') continue;
                                    // Calling res.json() is safe
                                    if (calleeName === 'json') continue;
                                }
                            }
                            matched = true;
                            taintedArg = arg;
                            break;
                        }
                    }
                }
            }

            // ── type: 'template_in_call' (SQL concatenation) ────────
            if (sink.type === 'template_in_call' && node.type === 'CallExpression') {
                const calleeName = callee.property?.name || callee.name;
                if (calleeName && sink.callee?.includes(calleeName)) {
                    for (const arg of (node.arguments || [])) {
                        if (arg.type === 'TemplateLiteral' || (arg.type === 'BinaryExpression' && arg.operator === '+')) {
                            if (nodeisTainted(arg)) {
                                matched = true;
                                taintedArg = arg;
                                break;
                            }
                        }
                    }
                }
            }

            // ── type: 'unsanitized_query_object' ────────────────────
            if (sink.type === 'unsanitized_query_object' && node.type === 'CallExpression') {
                const calleeName = callee.property?.name;
                if (['find', 'findOne', 'updateOne', 'updateMany', 'deleteOne', 'deleteMany', 'aggregate']
                    .includes(calleeName)) {
                    const queryArg = node.arguments?.[0];
                    if (queryArg && queryArg.type === 'Identifier' && isTainted(queryArg.name)) {
                        // Passing a raw tainted object as a query
                        matched = true;
                        taintedArg = queryArg;
                    }
                }
            }

            if (matched) {
                // Check if the tainted arg was sanitized for this specific sink
                const taintedName = taintedArg ? nodeToPath(taintedArg) : null;
                if (taintedName) {
                    const taint = taintMap.get(taintedName) || taintMap.get(taintedName.split('.')[0]);
                    if (taint?.sanitized) {
                        if (taint.sanitizedFor.includes('all') || taint.sanitizedFor.includes(sink.id)) {
                            continue; // sanitized for this sink, skip
                        }
                    }
                }

                findings.push({
                    id: sink.id,
                    severity: sink.severity,
                    cwe: sink.cwe,
                    file: filePath,
                    line: node.loc?.start?.line,
                    column: node.loc?.start?.column,
                    route: routeInfo,
                    source: getTaintSource(taintedArg),
                    sink: sink.callee ? (Array.isArray(sink.callee) ? sink.callee[0] : sink.callee) : sink.id,
                    description: sink.description,
                });
            }
        }
    }

    return findings;
}

module.exports = { analyzeFunctionScope, nodeToPath, matchesSource };
