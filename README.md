# frontdoor-scan

**The zero-install front door for vibe-coded apps.**

Paste a public GitHub URL. Get a static security report in seconds.  
Focused on the exact leaks that keep shipping: exposed secrets, broken RLS, open CORS, and risky dependencies.

```bash
npx frontdoor-scan https://github.com/owner/repo
```

No install. No account. No telemetry. Just the signal.

---

## Why it exists

AI coding tools ship apps fast. They also ship the same high-severity mistakes at scale:

- Supabase `service_role` keys in the browser
- Tables with no Row Level Security
- Policies that use `USING (true)`
- Stripe / OpenAI secrets in client bundles
- Open CORS + credentials
- Auth tokens in `localStorage`

Security tools built for enterprises are too heavy and too noisy for this wave of builders.  
**frontdoor-scan** is the first-line check you run before you ship (or before you clone).

---

## How frontdoor-scan is different

Most tools solve only one slice of the problem. Secret scanners find keys. RLS linters check migrations. Malware scanners watch for shady packages. LeakTrap is excellent for local projects but expects you to already have the code on disk.

frontdoor-scan is the zero-install front door: paste a public GitHub URL (or point it at a local folder) and get one high-signal report covering the four failure modes that actually leak vibe-coded apps — client-side secrets, broken RLS policies, common web footguns, and risky dependencies.

You get a single 0–100 score and a clear verdict (**Do not ship** / **Needs attention** / **Looking good**), plain-English fixes, and CI-ready exit codes so you can fail the build on high or critical findings. No account, no database connection, no noise.

---

## What you get

A prioritized report with:

| Category              | What it catches                                      | Severity focus |
|-----------------------|------------------------------------------------------|----------------|
| Client-side secrets   | service_role, Stripe sk_, OpenAI, AWS, private keys  | Critical       |
| RLS policies          | Missing ENABLE, USING(true), no policies, BYPASSRLS  | Critical / High|
| Web / API footguns    | Open CORS, XSS sinks, eval, localStorage tokens      | High / Medium  |
| Risky dependencies    | Known bad packages, install scripts, loose ranges    | High / Medium  |

Plus a 0–100 score and a clear verdict: **Looking good** / **Needs attention** / **Do not ship**.

---

## Usage

```bash
npx frontdoor-scan <github-url-or-path>

# Examples
npx frontdoor-scan https://github.com/owner/repo
npx frontdoor-scan .
npx frontdoor-scan github.com/owner/repo --json
npx frontdoor-scan . --fail-on high
```

**Options**
- `--json` — machine-readable output
- `--fail-on <level>` — exit 1 on critical|high|medium|low (default: critical)
- `--no-cleanup` — keep temp clone for debugging

**Exit codes**  
`0` clean · `1` findings at/above threshold · `2` error

---

## CI

Drop this into any repo:

```yaml
# .github/workflows/frontdoor-scan.yml
- uses: actions/checkout@v4
- uses: actions/setup-node@v4
  with: { node-version: '20' }
- run: npx frontdoor-scan . --fail-on high
```

A ready-made workflow is already in this repository.

---

## Honest limits

This is a **first-line static check**, not a penetration test.  
It will miss runtime-only bugs, complex live RLS interactions, and heavily obfuscated secrets.

Run it. Fix the criticals. Then do the deeper work.

---

## License

MIT
