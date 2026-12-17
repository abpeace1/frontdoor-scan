import { readFile } from 'fs/promises';
import { relative } from 'path';

/**
 * Static checks for common web / API security footguns that show up in vibe-coded apps.
 */
const WEB_RULES = [
  {
    id: 'open-cors',
    severity: 'high',
    title: 'Overly permissive CORS (origin: *)',
    test: (content, rel) => {
      const findings = [];
      // Common patterns in Express, Next.js, Hono, Fastify, etc.
      const patterns = [
        /Access-Control-Allow-Origin['"\s:=]+['"]?\*['"]?/i,
        /origin\s*:\s*['"]?\*['"]?/i,
        /cors\(\s*\{\s*origin\s*:\s*true/i,
        /cors\(\s*\{\s*origin\s*:\s*['"]?\*['"]?/i,
      ];
      for (const re of patterns) {
        if (re.test(content)) {
          const line = content.split('\n').findIndex(l => re.test(l)) + 1 || 1;
          findings.push({
            line,
            message: 'CORS appears to allow any origin (*). Combined with credentials this lets any website act as your users.',
            fix: 'Restrict Access-Control-Allow-Origin to your real frontend origin(s). Avoid origin: * when credentials are involved.',
          });
          break;
        }
      }
      return findings;
    },
  },
  {
    id: 'credentials-with-star',
    severity: 'critical',
    title: 'CORS credentials + wildcard origin',
    test: (content) => {
      const findings = [];
      if (/Access-Control-Allow-Credentials['"\s:=]+true/i.test(content) &&
          /Access-Control-Allow-Origin['"\s:=]+['"]?\*/i.test(content)) {
        findings.push({
          line: 1,
          message: 'Allow-Credentials is true while Allow-Origin is *. Browsers will reject this, but the intent is dangerous.',
          fix: 'Never combine credentials: true with origin: *. List explicit origins instead.',
        });
      }
      return findings;
    },
  },
  {
    id: 'dangerous-html',
    severity: 'high',
    title: 'Potential XSS sink (dangerouslySetInnerHTML / innerHTML)',
    test: (content, rel) => {
      const findings = [];
      if (!/\.(jsx|tsx|js|ts|vue|svelte)$/i.test(rel)) return findings;
      const re = /dangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:| \.innerHTML\s*=/g;
      let m;
      while ((m = re.exec(content)) !== null) {
        const line = content.slice(0, m.index).split('\n').length;
        findings.push({
          line,
          message: 'Direct HTML injection sink detected. If the value is user-controlled this is XSS.',
          fix: 'Prefer safe rendering. If you must use it, sanitize with a trusted library (DOMPurify etc.).',
        });
      }
      return findings;
    },
  },
  {
    id: 'eval-usage',
    severity: 'high',
    title: 'Use of eval / new Function',
    test: (content, rel) => {
      const findings = [];
      if (!/\.(js|jsx|ts|tsx|mjs|cjs)$/i.test(rel)) return findings;
      const re = /\beval\s*\(|new\s+Function\s*\(/g;
      let m;
      while ((m = re.exec(content)) !== null) {
        const line = content.slice(0, m.index).split('\n').length;
        findings.push({
          line,
          message: 'eval() or new Function() detected. This is a common injection vector.',
          fix: 'Avoid dynamic code execution. Refactor to safer alternatives.',
        });
      }
      return findings;
    },
  },
  {
    id: 'localstorage-token',
    severity: 'medium',
    title: 'Auth token stored in localStorage',
    test: (content, rel) => {
      const findings = [];
      if (!/\.(js|jsx|ts|tsx)$/i.test(rel)) return findings;
      const re = /localStorage\.(?:setItem|getItem)\s*\(\s*['"`](?:token|access_token|auth_token|jwt|session|id_token)/i;
      if (re.test(content)) {
        const line = content.split('\n').findIndex(l => re.test(l)) + 1 || 1;
        findings.push({
          line,
          message: 'Auth-related token appears to be stored in localStorage. Any XSS can steal it.',
          fix: 'Prefer httpOnly secure cookies for session tokens when possible.',
        });
      }
      return findings;
    },
  },
  {
    id: 'hardcoded-password',
    severity: 'critical',
    title: 'Hard-coded password in source',
    test: (content) => {
      const findings = [];
      const re = /(?:password|passwd|pwd)\s*[:=]\s*['"`][^'"`\s]{6,}['"`]/gi;
      let m;
      while ((m = re.exec(content)) !== null) {
        // Skip obvious placeholders
        const val = m[0].toLowerCase();
        if (/password|secret|changeme|example|placeholder|xxx|123456|test/.test(val)) continue;
        const line = content.slice(0, m.index).split('\n').length;
        findings.push({
          line,
          message: 'Possible hard-coded password found.',
          fix: 'Never hard-code passwords. Use environment variables or a secrets manager.',
        });
      }
      return findings;
    },
  },
];

const WEB_EXTS = ['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.vue', '.svelte', '.json', '.env', '.env.local'];

export async function scanWeb(root, walk) {
  const findings = [];
  const files = await walk(root, { extensions: WEB_EXTS });

  for (const file of files) {
    let content;
    try {
      content = await readFile(file, 'utf8');
    } catch {
      continue;
    }
    if (content.length > 700_000) continue;

    const rel = relative(root, file);
    if (/\.(test|spec|example|sample|mock)\./i.test(rel) || /__tests__|__mocks__|fixtures|node_modules/i.test(rel)) continue;

    for (const rule of WEB_RULES) {
      const hits = rule.test(content, rel);
      for (const hit of hits) {
        findings.push({
          rule: rule.id,
          category: 'web-security',
          severity: rule.severity,
          title: rule.title,
          message: hit.message,
          fix: hit.fix,
          file: rel,
          line: hit.line || null,
        });
      }
    }
  }

  return findings;
}
