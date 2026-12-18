import { readFile } from 'fs/promises';
import { relative, join } from 'path';

const KNOWN_RISKY = new Set([
  'event-stream',
  'flatmap-stream',
  'ua-parser-js',
  'node-ipc',
  'colors',
  'faker',
  'crossenv',
  'cross-env.js',
  'babelcli',
  'mongose',
  'elecrto',
]);

const INSTALL_SCRIPT_KEYS = ['preinstall', 'install', 'postinstall', 'preuninstall', 'uninstall', 'postuninstall'];

export async function scanDeps(root, walk) {
  const findings = [];

  const pkgFiles = (await walk(root)).filter(f => f.endsWith('package.json'));

  for (const pkgPath of pkgFiles) {
    let pkg;
    try {
      const raw = await readFile(pkgPath, 'utf8');
      pkg = JSON.parse(raw);
    } catch {
      continue;
    }

    const rel = relative(root, pkgPath);
    if (/\.(test|spec|example|sample|mock)\./i.test(rel) || /__tests__|__mocks__|fixtures/i.test(rel)) continue;
    const allDeps = {
      ...(pkg.dependencies || {}),
      ...(pkg.devDependencies || {}),
      ...(pkg.optionalDependencies || {}),
      ...(pkg.peerDependencies || {}),
    };

    for (const [name, version] of Object.entries(allDeps)) {
      if (KNOWN_RISKY.has(name)) {
        findings.push({
          rule: 'known-risky-package',
          category: 'risky-dependencies',
          severity: 'high',
          title: `Known risky package: ${name}`,
          message: `"${name}@${version}" has been involved in past supply-chain or protestware incidents.`,
          fix: `Review whether you still need this package. Prefer well-maintained alternatives and pin exact versions.`,
          file: rel,
          package: name,
          version,
        });
      }
    }

    if (pkg.scripts) {
      for (const key of INSTALL_SCRIPT_KEYS) {
        if (pkg.scripts[key]) {
          findings.push({
            rule: 'root-install-script',
            category: 'risky-dependencies',
            severity: 'medium',
            title: `Install lifecycle script present: ${key}`,
            message: `The package.json defines a "${key}" script. Malicious packages often use these to run code on install.`,
            fix: 'Ensure the script is intentional and does not download or execute untrusted code.',
            file: rel,
            script: key,
            command: String(pkg.scripts[key]).slice(0, 120),
          });
        }
      }
    }

    const criticalPkgs = ['lodash', 'axios', 'express', 'react', 'next', 'vue', '@supabase/supabase-js'];
    for (const name of criticalPkgs) {
      const ver = allDeps[name];
      if (ver && (ver === '*' || ver.startsWith('>') || ver === 'latest')) {
        findings.push({
          rule: 'loose-version-range',
          category: 'risky-dependencies',
          severity: 'low',
          title: `Loose version range on ${name}`,
          message: `"${name}" is specified as "${ver}". This can pull in unexpected versions.`,
          fix: 'Pin to a specific version or use a caret/tilde range that you have tested.',
          file: rel,
          package: name,
          version: ver,
        });
      }
    }
  }

  return findings;
}
