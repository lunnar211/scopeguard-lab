# ScopeGuard Power — Authorized Ethical Hacking Lab

Powerful, authorized-only upgrade pack by **Dipesh Karki, Nepal**.
Golden rule: own systems, written permission, official bug bounty scope, or CTF labs.
**No permission = no testing. This is not a “hack any website” service.**

## Direct online tools (browser, instant, no upload)
- Scope gate with expiry — Nuclei builder stays locked until authorization passes
- JWT decoder (alg=none / expiry warnings), URL analyzer, security-header checker
- Hash identifier (identify only, no cracking), Base64/URL encoder-decoder
- CVSS 3.1 calculator, Nuclei template generator, report builder
- **All Modules (section 10)**: 40 safe bug-hunting cards (20 core modules + Attack Types tree: Web, Network, People, Malware, Passwords) with search, group filters, browser-saved progress and per-card bug-report template copy. Defensive authorized checks only — no scanning/exploits/payloads.
- **Bug Hunter Power (section 11)**: 10 authorized checklists (IDOR, Auth, XSS, SQLi, SSRF, Upload, CSRF, Headers, Exposure, Business Logic) with CWE/OWASP mapping, safe test-plan generator, pro report generator (Generic/HackerOne/Bugcrowd) with report-quality score, finding→report skeleton
- Findings lab: JSONL parsing, dedupe, ranking, new/fixed diff, CSV/JSON export
- AI Security Assistant: optional user API key (Groq/OpenAI/OpenRouter/Gemini/custom OpenAI-compatible), sessionStorage-only in browser tab, secret-redacted prompts, authorized-only triage/report/template/test-plan/explain; local fallback without key
- Built-in Nuclei templates: exposed .env, exposed .git config, missing security headers

## Backend stack
Full status + env table: `docs/backend-stack.md`. Env-gated, no secrets in
repo; owner pastes values in Vercel. `api/config.js` (Vercel only) exposes
whitelisted public values; GitHub Pages keeps empty defaults (features off).
- **OpenCode**: `opencode.json` — local dev config, authorized-only prompt.
- **PostHog**: privacy-safe manual pageview only (consent + DNT/GPC, no
  autocapture/recording/cookies/PII), **off by default** (empty key).
- **Neon / Cloudflare / Dodo Payments**: documented, not connected — see doc
  for why and the exact owner tap if ever needed.
- **Supabase**: `supabase/schema.txt` — programs/assets/scans/findings/audit_log,
  RLS owner-only, indexes, `open_findings_by_host` view. Website connects with
  anon key + optional user token. **Never paste service-role key into a website.**
- **Kaggle**: `kaggle/` notebook + `analyze_findings.py` — findings analysis,
  host risk, severity chart. Analysis only; never scan from Kaggle.
- **n8n** (self-hosted on your VPS): scheduled authorized re-scan with scope-expiry
  gate, findings webhook → Supabase + alert, daily scope-expiry guard.
  Add your own credentials inside n8n; none are included.

## Fast authorized workflow
1. Pass scope gate → download `targets.txt` + `scope.json`
2. Run Nuclei on your machine/VPS with the generated polite command
3. Paste `findings.jsonl` into Findings lab → diff vs last run
4. Push ranked findings to Supabase; alert only new high/critical via n8n
5. Weekly Kaggle analysis; verify by hand; submit clean report

## Honest limits
- Website never scans arbitrary targets. Public scanning services are abuse-prone
  and Nuclei docs warn against running it as a service.
- Supabase/Kaggle/n8n need your own accounts/VPS and credentials.
- Live on GitHub Pages and Vercel. AI key is user-supplied and browser-only; no owner key is embedded.

## Test
```bash
node tests/test.mjs
python3 kaggle/analyze_findings.py downloads/sample-findings.jsonl
```
