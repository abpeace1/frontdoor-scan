# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-10-27

### Added
- Initial release
- Zero-dependency CLI (`npx frontdoor-scan <url-or-path>`)
- Client-side secret detection (Supabase service_role, Stripe, OpenAI, Anthropic, AWS, GitHub tokens, private keys, DB URLs, JWT secrets, etc.)
- RLS policy analysis in SQL migrations (missing ENABLE, USING(true), no policies after enable, BYPASSRLS, public storage)
- Web / API security checks (open CORS, credentials + wildcard, XSS sinks, eval, localStorage tokens)
- Risky dependency signals (known compromised packages, install lifecycle scripts, loose version ranges)
- Score + verdict (0–100) with plain-English fixes
- `--json`, `--fail-on`, `--no-cleanup` options
- GitHub Action workflow for CI
- Local test fixture (`test/fixtures/bad-app`)

### Notes
- Static analysis only — high-signal, low-noise heuristics tuned for vibe-coded / Supabase / Next.js style apps
- Prefers GitHub tarball fetch; falls back to shallow clone
