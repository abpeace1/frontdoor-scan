#!/usr/bin/env node

import { analyzeRepo } from '../src/analyze.js';
import { printReport, printJson } from '../src/report.js';

const args = process.argv.slice(2);

function getFlag(name) {
  return args.includes(name);
}

function getOption(name, fallback) {
  const idx = args.indexOf(name);
  if (idx !== -1 && args[idx + 1] && !args[idx + 1].startsWith('-')) {
    return args[idx + 1];
  }
  return fallback;
}

const showHelp = getFlag('--help') || getFlag('-h');
const showVersion = getFlag('--version') || getFlag('-v');
const jsonOut = getFlag('--json');
const failOn = getOption('--fail-on', 'critical');
const keepTemp = getFlag('--no-cleanup');

// First non-flag argument is the target
const target = args.find(a => !a.startsWith('-')) || '.';

if (showVersion) {
  console.log('frontdoor-scan 0.1.0');
  process.exit(0);
}

if (showHelp) {
  console.log(`
frontdoor-scan — zero-install front door for public repos

Usage:
  npx frontdoor-scan <github-url-or-path> [options]

Arguments:
  target                 Public GitHub repo URL or local path
                         (default: current directory)

Options:
  --json                 Machine-readable JSON output
  --fail-on <level>      Exit 1 if findings >= this severity
                         (critical|high|medium|low)  [default: critical]
  --no-cleanup           Keep temporary clone directory
  -h, --help             Show this help
  -v, --version          Show version

Examples:
  npx frontdoor-scan https://github.com/owner/repo
  npx frontdoor-scan .
  npx frontdoor-scan github.com/owner/repo --json
  npx frontdoor-scan . --fail-on high

What it checks:
  • Client-side secrets (service_role, Stripe, OpenAI, AWS, tokens…)
  • RLS policies in SQL migrations (missing enable, USING true…)
  • Web / API footguns (open CORS, XSS sinks, eval, localStorage tokens)
  • Risky dependencies (known bad packages, install scripts…)

Exit codes:
  0  clean (or below --fail-on threshold)
  1  findings at or above threshold
  2  tool error
`);
  process.exit(0);
}

try {
  // Keep status on stderr so --json stays pure
  if (!jsonOut) {
    process.stderr.write('frontdoor-scan — scanning…\n');
  }

  const result = await analyzeRepo(target, { keepTemp });

  if (jsonOut) {
    printJson(result);
  } else {
    printReport(result);
  }

  const severityOrder = { critical: 4, high: 3, medium: 2, low: 1 };
  const failLevel = severityOrder[failOn] || 4;
  const hasFailing = result.findings.some(f => (severityOrder[f.severity] || 0) >= failLevel);

  process.exit(hasFailing ? 1 : 0);
} catch (err) {
  console.error('Error:', err.message);
  if (process.env.DEBUG) console.error(err.stack);
  process.exit(2);
}
