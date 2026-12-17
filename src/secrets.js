import { readFile } from 'fs/promises';
import { relative } from 'path';

/**
 * High-signal secret patterns.
 * Public keys that are *supposed* to be client-side (Stripe pk_, NEXT_PUBLIC_*,
 * Supabase anon, Firebase apiKey) are either ignored or low severity.
 */
const SECRET_PATTERNS = [
  // ── Critical ──────────────────────────────────────────────
  {
    id: 'supabase-service-role',
    name: 'Supabase service_role key / JWT',
    severity: 'critical',
    regex: /(?:service[_-]?role|SUPABASE_SERVICE_ROLE(?:_KEY)?)\s*[:=]\s*['"`]?eyJ[A-Za-z0-9_-]{20,}['"`]?|(?:eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]*service_role[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+)/i,
    message: 'Supabase service_role key or JWT found. This bypasses ALL RLS. Anyone with it owns your database.',
    fix: 'Move to a server-only env var. Never ship service_role to the browser. Rotate the key immediately.',
  },
  {
    id: 'stripe-secret',
    name: 'Stripe secret key',
    severity: 'critical',
    regex: /(?:sk_live|sk_test)_[0-9a-zA-Z]{20,}/g,
    message: 'Stripe secret key found in source. Anyone can create charges or access customer data.',
    fix: 'Move to a server route / edge function. Rotate the key.',
  },
  {
    id: 'openai-key',
    name: 'OpenAI / compatible secret key',
    severity: 'critical',
    regex: /sk-(?:proj-)?[a-zA-Z0-9]{20,}/g,
    message: 'OpenAI (or compatible) secret key detected.',
    fix: 'Proxy all LLM calls through your backend. Never expose the key to the browser.',
  },
  {
    id: 'anthropic-key',
    name: 'Anthropic API key',
    severity: 'critical',
    regex: /sk-ant-[a-zA-Z0-9\-_]{20,}/g,
    message: 'Anthropic API key found.',
    fix: 'Keep Anthropic keys server-side only.',
  },
  {
    id: 'aws-access-key',
    name: 'AWS Access Key ID',
    severity: 'critical',
    regex: /(?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}/g,
    message: 'AWS Access Key ID found.',
    fix: 'Remove from client code. Use IAM roles or temporary credentials on the server.',
  },
  {
    id: 'aws-secret-key',
    name: 'AWS Secret Access Key',
    severity: 'critical',
    regex: /(?:aws_secret_access_key|AWS_SECRET_ACCESS_KEY)\s*[:=]\s*['"`][A-Za-z0-9/+=]{30,}['"`]/i,
    message: 'AWS Secret Access Key found.',
    fix: 'Rotate immediately and keep server-side only.',
  },
  {
    id: 'github-token',
    name: 'GitHub token',
    severity: 'critical',
    regex: /(?:ghp_|github_pat_|gho_|ghu_|ghs_|ghr_)[A-Za-z0-9_]{20,}/g,
    message: 'GitHub personal access token or similar found.',
    fix: 'Revoke the token immediately and never commit it again.',
  },
  {
    id: 'private-key',
    name: 'Private key block',
    severity: 'critical',
    regex: /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----/,
    message: 'Private key material detected in source.',
    fix: 'Remove immediately and rotate any associated credentials.',
  },
  {
    id: 'sendgrid-key',
    name: 'SendGrid API key',
    severity: 'critical',
    regex: /SG\.[A-Za-z0-9\-_]{20,}\.[A-Za-z0-9\-_]{20,}/g,
    message: 'SendGrid API key found.',
    fix: 'Move to server-side environment variables.',
  },
  {
    id: 'twilio-key',
    name: 'Twilio credentials',
    severity: 'high',
    regex: /(?:AC[a-z0-9]{32}|SK[a-z0-9]{32})/g,
    message: 'Possible Twilio Account SID or API key.',
    fix: 'Keep Twilio credentials server-side.',
  },
  {
    id: 'slack-token',
    name: 'Slack token',
    severity: 'critical',
    regex: /xox[baprs]-[0-9A-Za-z\-]+/g,
    message: 'Slack token found.',
    fix: 'Revoke and store only on the server.',
  },
  {
    id: 'google-api-key',
    name: 'Google API key',
    severity: 'high',
    regex: /AIza[0-9A-Za-z\-_]{30,}/g,
    message: 'Google API key found. Confirm it is restricted and intended for client use.',
    fix: 'Prefer server-side keys with IP/HTTP referrer restrictions. Rotate if unrestricted.',
  },
  // ── High ─────────────────────────────────────────────────
  {
    id: 'generic-secret-assignment',
    name: 'Hard-coded secret / password / token',
    severity: 'high',
    regex: /(?:api[_-]?key|secret[_-]?key|secret|password|passwd|token|auth[_-]?token|access[_-]?token|private[_-]?key|client[_-]?secret)\s*[:=]\s*['"`][^'"`\s]{16,}['"`]/gi,
    message: 'Possible hard-coded secret or credential.',
    fix: 'Move to environment variables. Ensure the value never appears in client bundles.',
  },
  {
    id: 'db-url-with-creds',
    name: 'Database connection string with credentials',
    severity: 'high',
    regex: /(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/[^:\s\/]+:[^@\s\/]+@/i,
    message: 'Database URL containing username/password found in source.',
    fix: 'Never put connection strings with credentials in client-side code.',
  },
  {
    id: 'jwt-secret',
    name: 'JWT secret / signing key',
    severity: 'high',
    regex: /(?:jwt[_-]?secret|JWT_SECRET|signing[_-]?key|TOKEN_SECRET)\s*[:=]\s*['"`][^'"`\s]{12,}['"`]/i,
    message: 'JWT signing secret found in source.',
    fix: 'JWT secrets must stay on the server. Rotate if exposed.',
  },
  // ── Low / informational ──────────────────────────────────
  {
    id: 'supabase-anon',
    name: 'Supabase anon key (normally OK)',
    severity: 'low',
    regex: /(?:anon|SUPABASE_ANON_KEY|NEXT_PUBLIC_SUPABASE_ANON_KEY|NEXT_PUBLIC_SUPABASE_KEY)\s*[:=]\s*['"`]?eyJ[A-Za-z0-9_-]{20,}['"`]?/i,
    message: 'Supabase anon key found (normally intended for the client).',
    fix: 'Confirm it is the public anon key and not the service_role key.',
  },
];

const CLIENT_EXTS = ['.js', '.jsx', '.ts', '.tsx', '.vue', '.svelte', '.html', '.mjs', '.cjs', '.json', '.env', '.env.local', '.env.production'];

export async function scanSecrets(root, walk) {
  const findings = [];
  const files = await walk(root, { extensions: CLIENT_EXTS });

  for (const file of files) {
    let content;
    try {
      content = await readFile(file, 'utf8');
    } catch {
      continue;
    }
    if (content.length > 900_000) continue;

    const rel = relative(root, file);
    // Skip obvious test / example files even if they slipped through
    if (/\.(test|spec|example|sample|mock)\./i.test(rel) || /__tests__|__mocks__|fixtures/i.test(rel)) continue;

    for (const pattern of SECRET_PATTERNS) {
      pattern.regex.lastIndex = 0;
      let match;
      const isGlobal = pattern.regex.global;
      while ((match = pattern.regex.exec(content)) !== null) {
        const line = content.slice(0, match.index).split('\n').length;
        const snippet = match[0].length > 90 ? match[0].slice(0, 87) + '…' : match[0];

        const already = findings.some(
          f => f.file === rel && f.rule === pattern.id && f.line === line
        );
        if (already) {
          if (!isGlobal) break;
          continue;
        }

        findings.push({
          rule: pattern.id,
          category: 'client-side-secrets',
          severity: pattern.severity,
          title: pattern.name,
          message: pattern.message,
          fix: pattern.fix,
          file: rel,
          line,
          snippet: snippet.replace(/['"`]/g, ''),
        });

        if (!isGlobal) break;
      }
    }
  }

  return findings;
}
