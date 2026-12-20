// Vercel-only endpoint: exposes WHITELISTED public config from env vars.
// Secrets are never returned — only "configured: true/false" for server-side
// services (Neon / Cloudflare / Dodo). GitHub Pages has no /api, so the site
// falls back to the empty defaults in config.js there (features disabled).

const isHttpsUrl = v => { try { return new URL(v).protocol === 'https:'; } catch { return false; } };

// Decode a JWT payload without verifying (only to read the role claim so a
// service-role key pasted into the anon slot is refused, never published).
function jwtRole(token) {
  try {
    const part = String(token).split('.')[1];
    if (!part) return '';
    const json = Buffer.from(part.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8');
    return JSON.parse(json).role || '';
  } catch { return ''; }
}

export function buildPublicConfig(env = {}) {
  // PostHog: only a publishable project key (phc_) may reach the browser.
  // A personal key (phx_) or anything else is refused.
  const phKey = String(env.NEXT_PUBLIC_POSTHOG_KEY || env.POSTHOG_PUBLIC_KEY || '').trim();
  const posthogKey = /^phc_[A-Za-z0-9_-]+$/.test(phKey) ? phKey : '';
  const phHost = String(env.NEXT_PUBLIC_POSTHOG_HOST || env.POSTHOG_HOST || '').trim().replace(/\/$/, '');
  const posthogHost = isHttpsUrl(phHost) && /(^|\.)posthog\.com$/.test(new URL(phHost).hostname)
    ? phHost : 'https://us.i.posthog.com';

  // Supabase: project URL + anon/publishable key only. Secret/service-role
  // keys are refused even if the owner pastes one into the wrong variable.
  const sbUrl = String(env.NEXT_PUBLIC_SUPABASE_URL || env.PUBLIC_SUPABASE_URL || '').trim().replace(/\/$/, '');
  const sbKey = String(env.NEXT_PUBLIC_SUPABASE_ANON_KEY || env.PUBLIC_SUPABASE_ANON_KEY || '').trim();
  const sbKeyOk = !!sbKey && !sbKey.startsWith('sb_secret_') && jwtRole(sbKey) !== 'service_role';

  return {
    posthogKey,
    posthogHost,
    supabaseUrl: isHttpsUrl(sbUrl) ? sbUrl : '',
    supabaseAnonKey: sbKeyOk ? sbKey : '',
    // Status only — values stay server-side, always.
    backend: {
      supabase: isHttpsUrl(sbUrl) && sbKeyOk,
      neon: !!(env.DATABASE_URL || env.NEON_DATABASE_URL),
      cloudflare: !!(env.CLOUDFLARE_API_TOKEN || env.CLOUDFLARE_ACCOUNT_ID),
      dodo: !!(env.DODO_PAYMENTS_API_KEY || env.DODO_API_KEY),
      posthog: !!posthogKey,
    },
  };
}

export default function handler(req, res) {
  if (req.method !== 'GET') { res.status(405).json({ error: 'GET only' }); return; }
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.status(200).json(buildPublicConfig(process.env));
}
