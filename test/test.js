#!/usr/bin/env node
'use strict';

// ============================================================================
// TAINT-TRAIL TEST SUITE
// ============================================================================
// Tests the taint analyzer against known vulnerable and safe patterns.
// ============================================================================

const path = require('path');
const { scan } = require('../lib/scanner');
const { formatConsole } = require('../lib/reporter');

const FIXTURES_DIR = path.join(__dirname, 'fixtures');

let passed = 0;
let failed = 0;

function assert(condition, message) {
    if (condition) {
        passed++;
        console.log(`  \x1b[32m✓\x1b[0m ${message}`);
    } else {
        failed++;
        console.log(`  \x1b[31m✗\x1b[0m ${message}`);
    }
}

async function testVulnerableApp() {
    console.log('\n\x1b[1mTest: Vulnerable App Detection\x1b[0m');
    console.log('─'.repeat(50));

    const result = await scan(FIXTURES_DIR, {
        include: 'vulnerable-app.js',
    });

    const ids = result.findings.map(f => f.id);

    // Should detect all these vulnerability types
    assert(ids.includes('REDOS'), 'Detects ReDoS (new RegExp with user input)');
    assert(ids.includes('COMMAND_INJECTION'), 'Detects Command Injection (exec with user input)');
    assert(ids.includes('PATH_TRAVERSAL'), 'Detects Path Traversal (readFile with user input)');
    assert(ids.includes('CODE_INJECTION'), 'Detects Code Injection (eval with user input)');
    assert(ids.includes('XSS_REFLECTED'), 'Detects Reflected XSS (res.send with template literal)');
    assert(ids.includes('SSRF'), 'Detects SSRF (fetch with user-controlled URL)');
    assert(ids.includes('PROTOTYPE_POLLUTION'), 'Detects Prototype Pollution (dynamic property key)');
    assert(ids.includes('NOSQL_OPERATOR_INJECTION'), 'Detects NoSQL Injection (raw body as query)');

    // Stats check
    assert(result.stats.routesAnalyzed >= 8, `Analyzed ${result.stats.routesAnalyzed} routes (expected >= 8)`);
    assert(result.findings.length >= 8, `Found ${result.findings.length} findings (expected >= 8)`);

    return result;
}

async function testSafeApp() {
    console.log('\n\x1b[1mTest: Safe App (False Positive Check)\x1b[0m');
    console.log('─'.repeat(50));

    const result = await scan(FIXTURES_DIR, {
        include: 'safe-app.js',
        minSeverity: 'LOW',
    });

    // Filter out INFO-level findings (parse warnings)
    const realFindings = result.findings.filter(f => f.severity !== 'INFO');

    assert(realFindings.length === 0,
        `No false positives on safe code (got ${realFindings.length} findings)`);

    if (realFindings.length > 0) {
        console.log('    False positives:');
        for (const f of realFindings) {
            console.log(`      - ${f.id} at line ${f.line}: ${f.description}`);
        }
    }

    return result;
}

async function testReportFormats() {
    console.log('\n\x1b[1mTest: Report Formats\x1b[0m');
    console.log('─'.repeat(50));

    const result = await scan(FIXTURES_DIR, { include: 'vulnerable-app.js' });

    // Console format
    const consoleOutput = formatConsole(result.findings, result.stats, { targetDir: FIXTURES_DIR });
    assert(typeof consoleOutput === 'string' && consoleOutput.length > 0, 'Console format produces output');
    assert(consoleOutput.includes('taint-trail'), 'Console output includes tool name');

    // JSON format
    const { formatJSON } = require('../lib/reporter');
    const jsonOutput = formatJSON(result.findings, result.stats);
    const parsed = JSON.parse(jsonOutput);
    assert(parsed.tool === 'taint-trail', 'JSON format has correct tool name');
    assert(Array.isArray(parsed.findings), 'JSON format has findings array');

    // SARIF format
    const { formatSARIF } = require('../lib/reporter');
    const sarifOutput = formatSARIF(result.findings, result.stats);
    const sarif = JSON.parse(sarifOutput);
    assert(sarif.version === '2.1.0', 'SARIF format has correct version');
    assert(sarif.runs?.[0]?.tool?.driver?.name === 'taint-trail', 'SARIF has correct tool name');
}

async function main() {
    console.log('\n\x1b[1m\x1b[34m━━━ taint-trail test suite ━━━\x1b[0m');

    await testVulnerableApp();
    await testSafeApp();
    await testReportFormats();

    console.log('\n' + '─'.repeat(50));
    console.log(`\x1b[1mResults: ${passed} passed, ${failed} failed\x1b[0m`);

    if (failed > 0) {
        console.log('\x1b[31mSome tests failed.\x1b[0m\n');
        process.exit(1);
    } else {
        console.log('\x1b[32mAll tests passed.\x1b[0m\n');
        process.exit(0);
    }
}

main().catch(e => {
    console.error('Test error:', e);
    process.exit(1);
});
