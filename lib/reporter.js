'use strict';

// ============================================================================
// REPORT FORMATTER
// ============================================================================
// Formats taint analysis findings into human-readable and machine-readable output.
// ============================================================================

const SEVERITY_COLORS = {
    CRITICAL: '\x1b[41m\x1b[37m',  // white on red
    HIGH:     '\x1b[31m',           // red
    MEDIUM:   '\x1b[33m',           // yellow
    LOW:      '\x1b[36m',           // cyan
    INFO:     '\x1b[90m',           // gray
};
const RESET = '\x1b[0m';
const BOLD = '\x1b[1m';
const DIM = '\x1b[2m';

/**
 * Format findings as colored terminal output.
 */
function formatConsole(findings, stats, options = {}) {
    const lines = [];
    const { showRoute = true, targetDir = '.' } = options;

    lines.push('');
    lines.push(`${BOLD}taint-trail${RESET} — AST-based taint analysis for Node.js/Express`);
    lines.push(`${'─'.repeat(60)}`);
    lines.push(`${DIM}Target:${RESET} ${targetDir}`);
    lines.push(`${DIM}Files scanned:${RESET} ${stats.filesScanned}  ${DIM}Routes analyzed:${RESET} ${stats.routesAnalyzed}`);
    if (stats.filesFailed > 0) {
        lines.push(`${DIM}Files failed to parse:${RESET} ${stats.filesFailed}`);
    }
    lines.push(`${'─'.repeat(60)}`);

    if (findings.length === 0) {
        lines.push('');
        lines.push(`  ${BOLD}\x1b[32m✓ No taint flow vulnerabilities detected${RESET}`);
        lines.push('');
    } else {
        lines.push('');
        lines.push(`  ${BOLD}${findings.length} finding${findings.length !== 1 ? 's' : ''}:${RESET}  ` +
            `${colorCount('CRITICAL', stats)}  ${colorCount('HIGH', stats)}  ${colorCount('MEDIUM', stats)}  ${colorCount('LOW', stats)}`);
        lines.push('');

        for (let i = 0; i < findings.length; i++) {
            const f = findings[i];
            const color = SEVERITY_COLORS[f.severity] || '';
            const sevLabel = `${color}${f.severity}${RESET}`;

            lines.push(`  ${BOLD}${i + 1}.${RESET} ${sevLabel}  ${f.id} (${f.cwe || 'N/A'})`);
            lines.push(`     ${DIM}File:${RESET}   ${f.file}:${f.line}${f.column ? ':' + f.column : ''}`);
            if (showRoute && f.route) {
                lines.push(`     ${DIM}Route:${RESET}  ${f.route}`);
            }
            lines.push(`     ${DIM}Source:${RESET} ${f.source || 'user input'} → ${f.sink || f.id}`);
            lines.push(`     ${f.description}`);
            lines.push('');
        }
    }

    lines.push(`${'─'.repeat(60)}`);
    const total = findings.length;
    const exitCode = stats.findingsBySeverity.CRITICAL > 0 ? 2 :
                     stats.findingsBySeverity.HIGH > 0 ? 1 : 0;
    lines.push(`${DIM}Exit code: ${exitCode} (${total} finding${total !== 1 ? 's' : ''})${RESET}`);
    lines.push('');

    return lines.join('\n');
}

function colorCount(severity, stats) {
    const count = stats.findingsBySeverity[severity] || 0;
    if (count === 0) return `${DIM}${severity}: 0${RESET}`;
    const color = SEVERITY_COLORS[severity] || '';
    return `${color}${severity}: ${count}${RESET}`;
}

/**
 * Format findings as JSON for CI/CD integration.
 */
function formatJSON(findings, stats) {
    return JSON.stringify({
        tool: 'taint-trail',
        version: '1.0.0',
        stats,
        findings: findings.map(f => ({
            id: f.id,
            severity: f.severity,
            cwe: f.cwe,
            file: f.file,
            line: f.line,
            column: f.column,
            route: f.route,
            source: f.source,
            sink: f.sink,
            description: f.description,
        })),
    }, null, 2);
}

/**
 * Format findings as SARIF (Static Analysis Results Interchange Format).
 * Compatible with GitHub Code Scanning.
 */
function formatSARIF(findings, stats) {
    const sarif = {
        $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
        version: '2.1.0',
        runs: [{
            tool: {
                driver: {
                    name: 'taint-trail',
                    version: '1.0.0',
                    informationUri: 'https://github.com/rayforestnut-coder/taint-trail',
                    rules: [...new Set(findings.map(f => f.id))].map(id => {
                        const f = findings.find(x => x.id === id);
                        return {
                            id,
                            shortDescription: { text: f.description },
                            properties: { severity: f.severity },
                        };
                    }),
                },
            },
            results: findings.map(f => ({
                ruleId: f.id,
                level: f.severity === 'CRITICAL' || f.severity === 'HIGH' ? 'error' :
                       f.severity === 'MEDIUM' ? 'warning' : 'note',
                message: {
                    text: `${f.description} (source: ${f.source || 'user input'})`,
                },
                locations: [{
                    physicalLocation: {
                        artifactLocation: { uri: f.file },
                        region: { startLine: f.line, startColumn: f.column },
                    },
                }],
            })),
        }],
    };
    return JSON.stringify(sarif, null, 2);
}

module.exports = { formatConsole, formatJSON, formatSARIF };
