#!/usr/bin/env node
'use strict';

// ============================================================================
// taint-trail CLI
// ============================================================================
// Usage:
//   taint-trail <directory>                  # Scan directory, console output
//   taint-trail <directory> --format json    # JSON output for CI/CD
//   taint-trail <directory> --format sarif   # SARIF for GitHub Code Scanning
//   taint-trail <directory> --min-severity HIGH  # Only HIGH + CRITICAL
//   taint-trail <directory> --include "routes/**/*.js"
//   taint-trail <directory> --exclude "test/**"
// ============================================================================

const path = require('path');
const { scan } = require('../lib/scanner');
const { formatConsole, formatJSON, formatSARIF } = require('../lib/reporter');

function parseArgs(argv) {
    const args = {
        targetDir: null,
        format: 'console',
        minSeverity: 'LOW',
        include: '**/*.js',
        exclude: [],
    };

    const defaultExclude = [
        '**/node_modules/**', '**/test/**', '**/tests/**',
        '**/*.test.js', '**/*.spec.js', '**/coverage/**',
        '**/dist/**', '**/build/**', '**/.git/**',
    ];

    let i = 2; // skip node + script path
    while (i < argv.length) {
        const arg = argv[i];
        if (arg === '--format' || arg === '-f') {
            args.format = argv[++i] || 'console';
        } else if (arg === '--min-severity' || arg === '-s') {
            args.minSeverity = (argv[++i] || 'LOW').toUpperCase();
        } else if (arg === '--include') {
            args.include = argv[++i] || '**/*.js';
        } else if (arg === '--exclude') {
            args.exclude.push(argv[++i]);
        } else if (arg === '--help' || arg === '-h') {
            printHelp();
            process.exit(0);
        } else if (arg === '--version' || arg === '-v') {
            const pkg = require('../package.json');
            console.log(pkg.version);
            process.exit(0);
        } else if (!arg.startsWith('-')) {
            args.targetDir = arg;
        }
        i++;
    }

    if (!args.targetDir) {
        args.targetDir = process.cwd();
    }

    args.targetDir = path.resolve(args.targetDir);

    if (args.exclude.length === 0) {
        args.exclude = defaultExclude;
    } else {
        args.exclude = [...defaultExclude, ...args.exclude];
    }

    return args;
}

function printHelp() {
    console.log(`
taint-trail — AST-based taint analysis for Node.js/Express

USAGE:
  taint-trail [directory] [options]

OPTIONS:
  --format, -f <format>       Output format: console (default), json, sarif
  --min-severity, -s <level>  Minimum severity: CRITICAL, HIGH, MEDIUM, LOW (default)
  --include <glob>            File glob pattern (default: "**/*.js")
  --exclude <glob>            Additional exclude patterns (repeatable)
  --help, -h                  Show this help
  --version, -v               Show version

EXAMPLES:
  taint-trail ./server                         # Scan server directory
  taint-trail ./src --format json              # JSON output for CI
  taint-trail . --min-severity HIGH            # Only HIGH + CRITICAL
  taint-trail . --include "routes/**/*.js"     # Only route files
  taint-trail . --format sarif > results.sarif # GitHub Code Scanning

EXIT CODES:
  0  No HIGH or CRITICAL findings
  1  HIGH findings detected
  2  CRITICAL findings detected
`);
}

async function main() {
    const args = parseArgs(process.argv);

    try {
        const result = await scan(args.targetDir, {
            include: args.include,
            exclude: args.exclude,
            minSeverity: args.minSeverity,
        });

        switch (args.format) {
            case 'json':
                console.log(formatJSON(result.findings, result.stats));
                break;
            case 'sarif':
                console.log(formatSARIF(result.findings, result.stats));
                break;
            default:
                console.log(formatConsole(result.findings, result.stats, {
                    targetDir: args.targetDir,
                }));
        }

        // Exit code based on severity
        const exitCode = result.stats.findingsBySeverity.CRITICAL > 0 ? 2 :
                         result.stats.findingsBySeverity.HIGH > 0 ? 1 : 0;
        process.exit(exitCode);
    } catch (error) {
        console.error(`Error: ${error.message}`);
        process.exit(3);
    }
}

main();
