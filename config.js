// Public, non-secret defaults. Empty = feature disabled.
// On Vercel, /api/config overrides these from environment variables
// (whitelisted public values only — see api/config.js + docs/backend-stack.md).
// GitHub Pages cannot read env vars, so it stays with these empty defaults.
// NEVER put a secret key here: no service-role, database URL, payment or
// personal API keys. A PostHog phc_ key and a Supabase anon key are the only
// publishable values this file may ever hold, and only by owner choice.
export const PUBLIC_CONFIG = {
  posthogKey: '',
  posthogHost: 'https://us.i.posthog.com',
  supabaseUrl: '',
  supabaseAnonKey: '',
};
