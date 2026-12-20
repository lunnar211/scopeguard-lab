// Privacy-safe PostHog pageview — no PostHog JS library is loaded.
// That means: no autocapture, no session recording, no heatmaps, no cookies,
// no fingerprinting. Exactly one manual $pageview is sent, and only when ALL
// of these hold: a publishable key is configured (empty default = off),
// the visitor clicked Accept on the consent banner, and the browser is not
// sending Do Not Track / Global Privacy Control. Query string, hash and
// referrer are stripped, so tokens or search terms in a URL never leave.

export function shouldTrack({ key, consent, dnt, gpc } = {}) {
  if (!key || !/^phc_/.test(String(key))) return false; // empty/non-publishable = disabled
  if (consent !== 'granted') return false;
  if (dnt === '1' || dnt === true) return false;
  if (gpc === true) return false;
  return true;
}

export function sanitizedPageUrl(href) {
  try { const u = new URL(href); return u.origin + u.pathname; } catch { return ''; }
}

export function buildPageview({ key, href, distinctId }) {
  const u = (() => { try { return new URL(href); } catch { return null; } })();
  return {
    api_key: key,
    event: '$pageview',
    properties: {
      // Ephemeral per-tab id (sessionStorage): counts a visit, never a person
      // across sessions. No name, email, IP-based id or account id, ever.
      distinct_id: distinctId,
      $current_url: sanitizedPageUrl(href),
      $host: u ? u.host : '',
      $pathname: u ? u.pathname : '/',
      $referrer: '',
      $lib: 'scopeguard-privacy-pageview',
      $geoip_disable: true,
    },
  };
}

const CONSENT_KEY = 'scopeguard-analytics-consent';

export function initAnalytics(config = {}) {
  if (typeof document === 'undefined') return 'disabled';
  const key = String(config.posthogKey || '');
  if (!/^phc_/.test(key)) return 'disabled'; // default: no key, no banner, no request
  const host = /^https:\/\/([a-z0-9-]+\.)*posthog\.com$/i.test(String(config.posthogHost || ''))
    ? String(config.posthogHost).replace(/\/$/, '') : 'https://us.i.posthog.com';
  const dnt = navigator.doNotTrack || window.doNotTrack;
  const gpc = navigator.globalPrivacyControl === true;
  let consent = null;
  try { consent = localStorage.getItem(CONSENT_KEY); } catch { /* private mode */ }

  const send = () => {
    if (!shouldTrack({ key, consent, dnt, gpc })) return;
    let id = null;
    try {
      id = sessionStorage.getItem('scopeguard-anon-id');
      if (!id) { id = 'anon-' + (crypto.randomUUID ? crypto.randomUUID() : Math.random().toString(36).slice(2)); sessionStorage.setItem('scopeguard-anon-id', id); }
    } catch { id = 'anon-ephemeral'; }
    fetch(host + '/i/v0/e/', {
      method: 'POST', credentials: 'omit', referrerPolicy: 'no-referrer', keepalive: true,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(buildPageview({ key, href: location.href, distinctId: id })),
    }).catch(() => { /* analytics must never break the tool */ });
  };

  const setConsent = value => {
    consent = value;
    try { localStorage.setItem(CONSENT_KEY, value); } catch { /* ignore */ }
    document.getElementById('analyticsConsent')?.remove();
    if (value === 'granted') send();
  };

  // Footer reset link (only exists when analytics is configured at all).
  const footer = document.querySelector('footer');
  if (footer) {
    const btn = document.createElement('button');
    btn.type = 'button'; btn.className = 'btn small'; btn.textContent = 'Analytics privacy choice';
    btn.onclick = () => { try { localStorage.removeItem(CONSENT_KEY); } catch { /* ignore */ } consent = null; showBanner(); };
    footer.append(' ', btn);
  }

  function showBanner() {
    if (dnt === '1' || gpc) return; // DNT/GPC is already a "no" — do not nag
    if (document.getElementById('analyticsConsent')) return;
    const bar = document.createElement('div');
    bar.id = 'analyticsConsent'; bar.className = 'card consent';
    bar.setAttribute('role', 'region'); bar.setAttribute('aria-label', 'Analytics consent');
    const text = document.createElement('p');
    text.textContent = 'Optional anonymous pageview counting (PostHog). No autocapture, no recording, no cookies, no personal data, URL query stripped. Decline and nothing is sent.';
    const accept = document.createElement('button');
    accept.className = 'btn small primary'; accept.textContent = 'Accept pageview counting';
    accept.onclick = () => setConsent('granted');
    const decline = document.createElement('button');
    decline.className = 'btn small'; decline.textContent = 'Decline';
    decline.onclick = () => setConsent('denied');
    bar.append(text, accept, ' ', decline);
    document.body.append(bar);
  }

  if (consent === 'granted') send();
  else if (consent !== 'denied') showBanner();
  return shouldTrack({ key, consent, dnt, gpc }) ? 'on' : 'awaiting-consent';
}
