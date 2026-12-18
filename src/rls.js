import { readFile } from 'fs/promises';
import { relative } from 'path';

const RLS_RULES = [
  {
    id: 'missing-rls-enable',
    severity: 'critical',
    title: 'Table created without ENABLE ROW LEVEL SECURITY',
    test: (content) => {
      const findings = [];
      const createTableRe = /CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:public\.)?["']?(\w+)["']?/gi;
      let m;
      while ((m = createTableRe.exec(content)) !== null) {
        const table = m[1].toLowerCase();
        // Skip obvious system / auth tables that are often managed differently
        if (['schema_migrations', 'supabase_migrations', 'schema_migrations'].includes(table)) continue;

        const enableRe = new RegExp(
          `ALTER\\s+TABLE\\s+(?:public\\.)?["']?${table}["']?\\s+ENABLE\\s+ROW\\s+LEVEL\\s+SECURITY`,
          'i'
        );
        if (!enableRe.test(content)) {
          const line = content.slice(0, m.index).split('\n').length;
          findings.push({
            table,
            line,
            message: `Table "${table}" is created but Row Level Security is never enabled in this migration.`,
            fix: `Add:\n  ALTER TABLE ${table} ENABLE ROW LEVEL SECURITY;\nThen create appropriate policies. Without RLS the anon key can read/write everything.`,
          });
        }
      }
      return findings;
    },
  },
  {
    id: 'policy-using-true',
    severity: 'critical',
    title: 'Policy uses USING (true) or WITH CHECK (true)',
    test: (content) => {
      const findings = [];
      const re = /CREATE\s+POLICY\s+["']?([^"'\s]+)["']?[\s\S]{0,400}?(?:USING|WITH\s+CHECK)\s*\(\s*true\s*\)/gi;
      let m;
      while ((m = re.exec(content)) !== null) {
        const line = content.slice(0, m.index).split('\n').length;
        findings.push({
          policy: m[1],
          line,
          message: `Policy "${m[1]}" uses a constant-true expression. Anyone (including the anon key) can access the rows.`,
          fix: 'Replace `true` with a real predicate such as `(select auth.uid()) = user_id` or a tenant-scoping column.',
        });
      }
      return findings;
    },
  },
  {
    id: 'bypass-rls-grant',
    severity: 'critical',
    title: 'GRANT BYPASSRLS detected',
    test: (content) => {
      const findings = [];
      const re = /GRANT\s+BYPASSRLS\s+ON\s+/gi;
      let m;
      while ((m = re.exec(content)) !== null) {
        const line = content.slice(0, m.index).split('\n').length;
        findings.push({
          line,
          message: 'BYPASSRLS privilege granted. This completely disables row-level security for the grantee.',
          fix: 'Remove the GRANT BYPASSRLS unless you have a very strong, documented reason.',
        });
      }
      return findings;
    },
  },
  {
    id: 'no-policies-after-enable',
    severity: 'high',
    title: 'RLS enabled but no policies created',
    test: (content) => {
      const findings = [];
      const enableRe = /ALTER\s+TABLE\s+(?:public\.)?["']?(\w+)["']?\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY/gi;
      let m;
      while ((m = enableRe.exec(content)) !== null) {
        const table = m[1];
        const policyRe = new RegExp(
          `CREATE\\s+POLICY[\\s\\S]*?ON\\s+(?:public\\.)?["']?${table}["']?`,
          'i'
        );
        if (!policyRe.test(content)) {
          const line = content.slice(0, m.index).split('\n').length;
          findings.push({
            table,
            line,
            message: `RLS is enabled on "${table}" but no CREATE POLICY statements for it appear in this file.`,
            fix: 'Add at least one policy, or confirm policies are defined in a later migration. With zero policies the table is locked down (or falls back to grants).',
          });
        }
      }
      return findings;
    },
  },
  {
    id: 'policy-for-all',
    severity: 'medium',
    title: 'Policy uses FOR ALL',
    test: (content) => {
      const findings = [];
      const re = /CREATE\s+POLICY\s+["']?([^"'\s]+)["']?[\s\S]{0,200}?FOR\s+ALL\b/gi;
      let m;
      while ((m = re.exec(content)) !== null) {
        const line = content.slice(0, m.index).split('\n').length;
        findings.push({
          policy: m[1],
          line,
          message: `Policy "${m[1]}" is defined FOR ALL. Prefer explicit FOR SELECT / INSERT / UPDATE / DELETE.`,
          fix: 'Split into separate policies per command when possible for clearer intent and safer defaults.',
        });
      }
      return findings;
    },
  },
  {
    id: 'storage-public-bucket',
    severity: 'high',
    title: 'Storage bucket appears public',
    test: (content) => {
      const findings = [];
      // Common Supabase storage policy that makes a bucket fully public
      if (/CREATE\s+POLICY[\s\S]*?ON\s+storage\.objects[\s\S]*?USING\s*\(\s*true\s*\)/i.test(content) ||
          /bucket_id\s*=\s*['"][^'"]+['"][\s\S]*?USING\s*\(\s*true\s*\)/i.test(content)) {
        findings.push({
          line: 1,
          message: 'A storage policy appears to allow unrestricted access (USING true) on storage.objects.',
          fix: 'Restrict storage policies by bucket_id, owner, or auth.uid(). Public buckets should be intentional and documented.',
        });
      }
      return findings;
    },
  },
];

export async function scanRls(root, walk) {
  const findings = [];
  const files = await walk(root, { extensions: ['.sql'] });

  for (const file of files) {
    let content;
    try {
      content = await readFile(file, 'utf8');
    } catch {
      continue;
    }

    const rel = relative(root, file);
    if (/\.(test|spec|example|sample|mock)\./i.test(rel) || /__tests__|__mocks__|fixtures/i.test(rel)) continue;

    for (const rule of RLS_RULES) {
      const hits = rule.test(content);
      for (const hit of hits) {
        findings.push({
          rule: rule.id,
          category: 'rls-policies',
          severity: rule.severity,
          title: rule.title,
          message: hit.message,
          fix: hit.fix,
          file: rel,
          line: hit.line || null,
          table: hit.table || null,
          policy: hit.policy || null,
        });
      }
    }
  }

  return findings;
}
