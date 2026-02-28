'use strict';

const { scan } = require('./scanner');
const { formatConsole, formatJSON, formatSARIF } = require('./reporter');
const { SOURCES, SINKS, SANITIZERS } = require('./rules');

module.exports = { scan, formatConsole, formatJSON, formatSARIF, SOURCES, SINKS, SANITIZERS };
