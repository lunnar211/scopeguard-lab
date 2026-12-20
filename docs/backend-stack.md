# Backend stack — ScopeGuard Lab

Env-gated only. No secrets in code, config, commits or chat — the owner
pastes values into Vercel → Project → Settings → Environment Variables.
Authorized-only guardrails are unchanged: own systems, written permission,
official bug-bounty scope, or CTF labs. The browser AI key stays
**sessionStorage-only** (this tab, cleared on close) and is never sent to a
ScopeGuard server.

## How env-gating works on a static site

- **Vercel**: `api/config.js` reads environment variables and returns only
  whitelisted *public* values (PostHog `phc_` key, Supabase URL + anon key).
  Server secrets (Neon, Cloudflare, Dodo) are reported as
  `configured: true/false` only — values never leave the server.
  A personal PostHog key (`phx_`) or a Supabase secret/service-role key
  pasted into a public slot is **refused**, not published.
- **GitHub Pages**: no server, no env vars. `/api/config` does not exist, so
  `config.js` empty defaults apply and PostHog / Supabase prefill stay off.
  That is intentional — do not commit keys to make Pages "work".
- `config.js` defaults are empty. Empty key = feature disabled, no banner,
  no network request.

## Status per service

| Service | Status | What is wired | Owner tap to activate |
|---|---|---|---|
| OpenCode | ✅ config in repo | `opencode.json` (instructions + ask-permission + authorized-only prompt). Local dev tool only, no provider key in repo. | Install OpenCode, sign in with your own provider key in OpenCode itself. |
| PostHog | ✅ code ready, **off by default** | `analytics.js`: manual `$pageview` only, no PostHog JS library → no autocapture, no session recording, no heatmaps, no cookies. Consent banner + Do Not Track / Global Privacy Control respected; query/hash/referrer stripped; ephemeral per-tab anonymous id; no PII. | Create PostHog project, copy the **project** key (`phc_…`), set `NEXT_PUBLIC_POSTHOG_KEY` (+ `NEXT_PUBLIC_POSTHOG_HOST` if EU) in Vercel, redeploy. |
| Supabase | ✅ schema exists, connect your project | `supabase/schema.txt`: programs/assets/scans/findings/audit_log, RLS owner-only, `security_invoker` view. Browser uses anon/publishable key + optional user token; service-role keys are rejected by the UI. Optional env prefill via `NEXT_PUBLIC_SUPABASE_URL` / `NEXT_PUBLIC_SUPABASE_ANON_KEY`. | Create project → SQL Editor → run `schema.txt` → enable Auth, create your user → paste URL + anon key in the site (or set the two env vars in Vercel). |
| Neon | 📄 documented, not connected | Alternative Postgres only. ScopeGuard's data model + Auth + RLS are Supabase-shaped; Neon cannot replace Supabase Auth/RLS. Running both = duplicate databases. `DATABASE_URL` is a server secret and must never reach the browser. | Only if you deliberately migrate the DB: create Neon project, set pooled `DATABASE_URL` (+ direct URL for migrations) in Vercel server env, migrate data, re-test. Not needed today. |
| Cloudflare | 📄 documented, not connected | No Cloudflare code: site is static on Vercel + GitHub Pages, no form/abuse surface needing Turnstile, no uploads needing R2, no Worker needed. Adding any of those later means a server-side verify step + CSP update. `CLOUDFLARE_API_TOKEN` is a server secret. | Only when a real need appears (custom domain DNS/WAF, Turnstile on a future form, R2 storage): create the resource, set token in Vercel server env, then wire + test. |
| Dodo Payments | 📄 documented, not connected | No checkout, no paid tier today — nothing to charge for yet. If a paid tier is added: checkout + webhook verification run **server-side only** (Vercel functions), `DODO_PAYMENTS_API_KEY` + webhook secret in server env, never in browser code, and plan state is granted only after a verified webhook. | Only with a real paid offer: Dodo account + product, set keys in Vercel server env, then build checkout/webhook + test in test mode first. |

Kaggle (analysis only, never scanning) and self-hosted n8n on your VPS stay
as before — your accounts, your credentials, added inside those tools.

## Environment variables

See `.env.example` (empty placeholders only). Summary:

| Variable | Public or secret | Used by |
|---|---|---|
| `NEXT_PUBLIC_POSTHOG_KEY` | public (`phc_` only) | browser pageview, after consent |
| `NEXT_PUBLIC_POSTHOG_HOST` | public | `https://us.i.posthog.com` or EU host |
| `NEXT_PUBLIC_SUPABASE_URL` | public | browser prefill |
| `NEXT_PUBLIC_SUPABASE_ANON_KEY` | public (anon/publishable only) | browser, RLS-protected |
| `DATABASE_URL` / `NEON_DATABASE_URL` | **secret** | server only, if Neon is ever adopted |
| `CLOUDFLARE_API_TOKEN` / `CLOUDFLARE_ACCOUNT_ID` | **secret** | server only, if Cloudflare is ever adopted |
| `DODO_PAYMENTS_API_KEY` + webhook secret | **secret** | server only, if payments are ever added |

Never set a secret value in a `NEXT_PUBLIC_*` variable. Anything pasted in
chat is treated as exposed — rotate it and paste the fresh value only in
Vercel / the provider page.

## Security notes (2026-12-20 own-site audit)

- Vercel sends CSP (`script-src 'self'`, `object-src 'none'`,
  `frame-ancestors 'none'`), HSTS, nosniff, frame DENY, referrer,
  permissions, COOP/CORP. `connect-src 'self' https:` is deliberately wide
  because the *user* configures their own AI provider / Supabase project;
  scripts and objects stay locked to self/none.
- GitHub Pages cannot set response headers; the page carries meta CSP +
  referrer policy instead. HSTS is provided by GitHub. Frame protection
  there is weaker than Vercel — Vercel is the primary host.
- `/.env`, `/.git/config`, `/.git/HEAD`, `/admin` return 404 on both hosts.
  No secret patterns in the repo. Findings/report rendering escapes HTML;
  CSV export neutralizes spreadsheet formulas; Markdown report/audit cells
  are pipe/newline/HTML-sanitized.
