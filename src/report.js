const SEVERITY_ICONS = {
  critical: '🔴',
  high: '🟠',
  medium: '🟡',
  low: '⚪',
};

const CATEGORY_TITLES = {
  'client-side-secrets': 'Client-side secrets',
  'rls-policies': 'RLS policies in migrations',
  'risky-dependencies': 'Risky dependencies',
  'web-security': 'Web / API security',
};

export function printReport(result) {
  const { meta, score, findings, summary } = result;

  console.log();
  console.log('  frontdoor-scan  ·  static security report');
  console.log('  ────────────────────────────────────────');
  console.log(`  Target   : ${meta.source}`);
  console.log(`  Scanned  : ${meta.filesScanned} files · ${meta.scannedAt}`);
  console.log();

  let verdict = 'Looking good';
  let verdictColor = '';
  if (score < 40) {
    verdict = 'Do not ship';
  } else if (score < 70) {
    verdict = 'Needs attention';
  }

  console.log(`  Score: ${score}/100  —  ${verdict}`);
  console.log(
    `  ${summary.critical} critical   ${summary.high} high   ${summary.medium} medium   ${summary.low} low`
  );
  console.log();

  if (findings.length === 0) {
    console.log('  ✓  No high-signal issues found.');
    console.log('     (This is a static heuristic scan, not a guarantee of security.)');
    console.log();
    return;
  }

  const byCategory = {};
  for (const f of findings) {
    byCategory[f.category] = byCategory[f.category] || [];
    byCategory[f.category].push(f);
  }

  // Preferred order
  const order = ['client-side-secrets', 'rls-policies', 'web-security', 'risky-dependencies'];
  const cats = [...order.filter(c => byCategory[c]), ...Object.keys(byCategory).filter(c => !order.includes(c))];

  let idx = 1;
  for (const cat of cats) {
    const items = byCategory[cat];
    console.log(`  ${CATEGORY_TITLES[cat] || cat}`);
    console.log('  ' + '─'.repeat(42));

    for (const f of items) {
      const icon = SEVERITY_ICONS[f.severity] || '•';
      console.log(`  ${idx}. ${icon} [${f.severity.toUpperCase()}] ${f.title}`);
      if (f.file) {
        const loc = f.line ? `${f.file}:${f.line}` : f.file;
        console.log(`     ${loc}`);
      }
      console.log(`     ${f.message}`);
      if (f.fix) {
        const lines = f.fix.split('\n');
        console.log(`     Fix: ${lines[0]}`);
        for (const line of lines.slice(1)) {
          console.log(`          ${line}`);
        }
      }
      console.log();
      idx++;
    }
  }

  console.log('  Run with --json for machine-readable output.');
  console.log('  This is a first-line static check, not a full penetration test.');
  console.log();
}

export function printJson(result) {
  console.log(JSON.stringify(result, null, 2));
}
