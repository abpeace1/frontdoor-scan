import { mkdtemp, rm, access, readdir, writeFile } from 'fs/promises';
import { join, relative } from 'path';
import { tmpdir } from 'os';
import { execFile } from 'child_process';
import { promisify } from 'util';
import { scanSecrets } from './secrets.js';
import { scanRls } from './rls.js';
import { scanDeps } from './deps.js';
import { scanWeb } from './web.js';

const execFileAsync = promisify(execFile);

/**
 * Simple recursive file walker (zero external deps)
 */
async function walk(dir, opts = {}) {
  const results = [];
  const ignore = opts.ignore || [
    /node_modules/,
    /\.git\b/,
    /\/dist\b/,
    /\/build\b/,
    /\.next\b/,
    /coverage/,
    /\.turbo\b/,
    /\.vercel\b/,
    /\.cache\b/,
  ];
  const extensions = opts.extensions || null;

  async function recurse(current) {
    let entries;
    try {
      entries = await readdir(current, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      const full = join(current, entry.name);
      if (ignore.some(re => re.test(full))) continue;

      if (entry.isDirectory()) {
        await recurse(full);
      } else if (entry.isFile()) {
        if (!extensions || extensions.some(ext => full.endsWith(ext) || full.endsWith(ext.toUpperCase()))) {
          results.push(full);
        }
      }
    }
  }
  await recurse(dir);
  return results;
}

export async function analyzeRepo(target, opts = {}) {
  let workDir = target;
  let isTemp = false;
  let repoMeta = { source: target, kind: 'local' };

  const githubMatch = String(target).match(
    /(?:https?:\/\/)?(?:www\.)?github\.com\/([^\/]+)\/([^\/]+?)(?:\.git)?(?:\/.*)?$/i
  );

  if (githubMatch || String(target).startsWith('github.com/')) {
    const owner = githubMatch ? githubMatch[1] : target.split('/')[1];
    const repo = (githubMatch ? githubMatch[2] : target.split('/')[2]).replace(/\.git$/, '');
    repoMeta = { source: `https://github.com/${owner}/${repo}`, kind: 'github', owner, repo };

    workDir = await mkdtemp(join(tmpdir(), 'frontdoor-'));
    isTemp = true;

    try {
      await fetchAndExtractTarball(owner, repo, workDir);
    } catch (tarballErr) {
      try {
        await execFileAsync('git', [
          'clone', '--depth', '1', '--single-branch',
          `https://github.com/${owner}/${repo}.git`,
          workDir,
        ], { timeout: 90_000 });
      } catch (cloneErr) {
        throw new Error(
          `Failed to fetch ${owner}/${repo}.\nTarball: ${tarballErr.message}\nClone: ${cloneErr.message}`
        );
      }
    }
  } else {
    try {
      await access(workDir);
    } catch {
      throw new Error(`Path does not exist: ${workDir}`);
    }
  }

  try {
    const findings = [];

    findings.push(...await scanSecrets(workDir, walk));
    findings.push(...await scanRls(workDir, walk));
    findings.push(...await scanDeps(workDir, walk));
    findings.push(...await scanWeb(workDir, walk));

    const score = computeScore(findings);
    const filesScanned = (await walk(workDir)).length;

    return {
      meta: {
        ...repoMeta,
        scannedAt: new Date().toISOString(),
        filesScanned,
        toolVersion: '0.1.0',
      },
      score,
      findings: findings.sort((a, b) => severityRank(b.severity) - severityRank(a.severity)),
      summary: {
        critical: findings.filter(f => f.severity === 'critical').length,
        high: findings.filter(f => f.severity === 'high').length,
        medium: findings.filter(f => f.severity === 'medium').length,
        low: findings.filter(f => f.severity === 'low').length,
      },
    };
  } finally {
    if (isTemp && !opts.keepTemp) {
      await rm(workDir, { recursive: true, force: true }).catch(() => {});
    } else if (isTemp) {
      console.error(`Temp clone kept at: ${workDir}`);
    }
  }
}

async function fetchAndExtractTarball(owner, repo, dest) {
  const refs = ['main', 'master', 'HEAD'];
  let lastErr;
  for (const ref of refs) {
    const url = `https://github.com/${owner}/${repo}/archive/refs/heads/${ref}.tar.gz`;
    try {
      const res = await fetch(url, {
        headers: { 'User-Agent': 'frontdoor-cli/0.1' },
        redirect: 'follow',
      });
      if (!res.ok) {
        lastErr = new Error(`HTTP ${res.status} for ${ref}`);
        continue;
      }
      const buffer = Buffer.from(await res.arrayBuffer());
      const tarPath = join(dest, 'repo.tar.gz');
      await writeFile(tarPath, buffer);

      await execFileAsync('tar', ['-xzf', tarPath, '-C', dest, '--strip-components=1']);
      await rm(tarPath).catch(() => {});
      return;
    } catch (e) {
      lastErr = e;
    }
  }
  throw lastErr || new Error('Could not fetch any branch tarball');
}

function severityRank(s) {
  return { critical: 4, high: 3, medium: 2, low: 1 }[s] || 0;
}

function computeScore(findings) {
  let score = 100;
  for (const f of findings) {
    if (f.severity === 'critical') score -= 30;
    else if (f.severity === 'high') score -= 12;
    else if (f.severity === 'medium') score -= 4;
    else score -= 1;
  }
  return Math.max(0, Math.min(100, score));
}
