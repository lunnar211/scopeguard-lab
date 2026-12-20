// ScopeGuard Power — pure helpers (browser + tests). No network, no scanning.
export const SEVERITY_WEIGHT = { critical: 100, high: 75, medium: 50, low: 25, info: 5, informational: 5, unknown: 10 };

export function normalizeTargets(raw, max = 200) {
  const seen = new Set(); const targets = []; const rejected = [];
  for (const line of String(raw || '').split(/\r?\n/)) {
    const v = line.trim(); if (!v || v.startsWith('#')) continue;
    let host = v.replace(/^https?:\/\//i, '').split(/[/?#]/)[0].toLowerCase();
    const wildcard = host.startsWith('*.');
    const bare = wildcard ? host.slice(2) : host;
    const port=bare.match(/:(\d+)$/)?.[1]; const hostname=port?bare.slice(0,-port.length-1):bare; const ok = /^[a-z0-9.-]+(?::\d{1,5})?$/.test(bare) && hostname.includes('.') && hostname.split('.').every(l=>/^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/.test(l)) && (!port || (+port>=1 && +port<=65535));
    if (!ok) { rejected.push(v); continue; }
    const clean = (wildcard ? '*.' : '') + bare;
    if (!seen.has(clean)) { seen.add(clean); targets.push(clean); }
    if (targets.length >= max) break;
  }
  return { targets, rejected, wildcards: targets.filter(t => t.startsWith('*.')) };
}

export function validateScope({ targetsRaw, basis, reference, readRules, rateOk, dataOk, expiry }) {
  const { targets, rejected, wildcards } = normalizeTargets(targetsRaw);
  const errors = []; const warnings = [];
  if (!targets.length) errors.push('Add at least one valid target host.');
  if (rejected.length) warnings.push(`Rejected invalid lines: ${rejected.join(', ')}`);
  if (!['own', 'written', 'bounty', 'ctf'].includes(basis)) errors.push('Authorization basis is required. No permission = no testing.');
  if (!String(reference || '').trim()) errors.push('Program / permission reference is required.');
  if (!readRules) errors.push('Confirm you read the full scope and out-of-scope list.');
  if (!rateOk) errors.push('Confirm rate-limit and stop rules.');
  if (!dataOk) errors.push('Confirm private-data stop-and-report rule.');
  if (expiry) {
    const d = new Date(expiry + 'T23:59:59');
    if (Number.isNaN(d.getTime())) errors.push('Expiry date is invalid.');
    else if (d < new Date()) errors.push('Authorization / scope is expired.');
    else if ((d - Date.now()) / 86400000 < 7) warnings.push('Scope expires within 7 days — re-check program rules.');
  } else warnings.push('No expiry date set. Add one so automation stops when permission ends.');
  if (wildcards.length) warnings.push(`Wildcard target(s): ${wildcards.join(', ')} — use only if every subdomain is explicitly in scope.`);
  return { ok: errors.length === 0, errors, warnings, targets, wildcards };
}

const shellQuote = s => `'${String(s).replace(/'/g, `'\\''`)}'`;
export function buildNucleiCommand(o = {}) {
  const preset = { polite: { rate: 10, conc: 5, bulk: 5 }, balanced: { rate: 30, conc: 10, bulk: 10 }, fast: { rate: 80, conc: 25, bulk: 25 } }[o.preset] || { rate: 30, conc: 10, bulk: 10 };
  const num=(v,d)=>Number.isFinite(+v)&&+v>0?+v:d; const rate = Math.min(150, Math.max(1, num(o.rate,preset.rate)));
  const conc = Math.min(50, Math.max(1, num(o.conc,preset.conc)));
  const bulk = Math.min(50, Math.max(1, num(o.bulk,preset.bulk)));
  const sevList=(o.severities?.length?o.severities:['critical','high','medium']).map(x=>String(x).toLowerCase()).filter(x=>['critical','high','medium','low','info','unknown'].includes(x)); const sev=(sevList.length?[...new Set(sevList)]:['critical','high','medium']).join(',');
  const parts = ['nuclei', '-list', shellQuote(o.list || 'targets.txt'), '-severity', sev,
    '-rate-limit', rate, '-concurrency', conc, '-bulk-size', bulk,
    '-timeout', Math.min(60, Math.max(3, num(o.timeout,10))),
    '-retries', '1', '-host-backoff', '-no-interactsh',
    '-exclude-tags', 'dos,fuzz,intrusive,bruteforce',
    '-jsonl-export', shellQuote(o.output || 'findings.jsonl'), '-stats'];
  if (o.tags) parts.push('-tags', shellQuote(o.tags));
  if (o.template) parts.push('-t', shellQuote(o.template));
  if (o.excludeHosts) parts.push('-exclude-hosts', shellQuote(o.excludeHosts));
  if (o.newOnly) parts.push('-new-templates');
  return parts.join(' ');
}

export function parseFindings(text) {
  const rows = []; let bad = 0;
  const trimmed = String(text || '').trim(); if (!trimmed) return { rows, bad };
  const push = obj => {
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) { bad++; return; }
    const info = (obj.info && typeof obj.info==='object') ? obj.info : {};
    let severity = String(info.severity || obj.severity || 'unknown').toLowerCase(); if(severity==='informational')severity='info'; if(!['critical','high','medium','low','info','unknown'].includes(severity))severity='unknown';
    const matched = obj['matched-at'] || obj.matched_at || obj.url || obj.host || '';
    rows.push({
      template: obj['template-id'] || obj.template_id || obj.template || 'unknown',
      name: info.name || obj.name || obj['template-id'] || 'Finding',
      severity, host: obj.host || safeHost(matched), matched,
      type: obj.type || '', timestamp: obj.timestamp || obj.created_at || '',
      score: (SEVERITY_WEIGHT[severity] ?? 10) + (/\.env|\.git|admin|login|api/i.test(matched) ? 8 : 0)
    });
  };
  if (trimmed.startsWith('[')) { try { const arr=JSON.parse(trimmed); if(Array.isArray(arr)){arr.forEach(push); return { rows, bad };} bad++; } catch { bad++; } }
  for (const line of trimmed.split(/\r?\n/)) { if (!line.trim()) continue; try { push(JSON.parse(line)); } catch { bad++; } }
  return { rows, bad };
}
function safeHost(u) { try { return new URL(u).host; } catch { return String(u || '').split('/')[0]; } }

export function dedupeRank(rows) {
  const map = new Map();
  for (const r of rows) { const k = `${r.template}|${r.matched}`; if (!map.has(k)) map.set(k, r); }
  return [...map.values()].sort((a, b) => b.score - a.score || a.host.localeCompare(b.host));
}
export function diffFindings(current, previous) {
  const prev = new Set(previous.map(r => `${r.template}|${r.matched}`));
  const cur = new Set(current.map(r => `${r.template}|${r.matched}`));
  return { newRows: current.filter(r => !prev.has(`${r.template}|${r.matched}`)), fixedRows: previous.filter(r => !cur.has(`${r.template}|${r.matched}`)) };
}
export function severityStats(rows) {
  const s = { total: rows.length, critical: 0, high: 0, medium: 0, low: 0, info: 0, unknown: 0, hosts: new Set() };
  for (const r of rows) { s[['critical','high','medium','low','info','unknown'].includes(r.severity) ? r.severity : 'unknown']++; if (r.host) s.hosts.add(r.host); }
  s.hostCount = s.hosts.size; delete s.hosts; return s;
}
export const toCsv = rows => ['severity,score,name,host,matched_at,template', ...rows.map(r => [r.severity, r.score, r.name, r.host, r.matched, r.template].map(csvCell).join(','))].join('\n');
const csvCell = v => { let t=String(v ?? ''); if(/^[=+\-@\t\r]/.test(t)) t="'"+t; return `"${t.replace(/"/g, '""')}"`; };

export function jwtDecode(token) {
  const parts = String(token || '').trim().split('.');
  if (parts.length !== 3) throw new Error('JWT must have 3 parts: header.payload.signature');
  const dec = s => { try { if(!/^[A-Za-z0-9_-]*$/.test(s)) throw 0; return JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(s.length / 4) * 4, '=')), c => c.charCodeAt(0)))); } catch { throw new Error('Invalid JWT: header/payload is not valid base64url JSON. Paste the full token.'); } };
  const header = dec(parts[0]); const payload = dec(parts[1]);
  const notes = [];
  if (String(header.alg).toLowerCase() === 'none') notes.push('CRITICAL: alg=none — unsigned token accepted would be a serious bug (verify only on your own app).');
  if (payload.exp && payload.exp * 1000 < Date.now()) notes.push('Token is expired.');
  if (!payload.exp) notes.push('No exp claim — token may never expire.');
  return { header, payload, notes };
}

export function analyzeUrl(raw) {
  let text=String(raw||'').trim(); if(!text) throw new Error('Paste a URL first.'); if(!/^[a-z][a-z0-9+.-]*:\/\//i.test(text)) text='https://'+text;
  let u; try{u=new URL(text);}catch{throw new Error('Invalid URL. Example: https://app.example.com/path?id=1');}
  const params = [...u.searchParams.entries()].map(([k, v]) => ({ k, v, hint: /id|user|account|file|path|url|redirect|next|token/i.test(k) ? 'Review: object reference / redirect / file parameter — test only in scope with your own accounts.' : '' }));
  return { protocol: u.protocol, host: u.host, path: u.pathname, params, https: u.protocol === 'https:', notes: [
    ...(u.protocol !== 'https:' ? ['Not HTTPS — sensitive data may travel in plain text.'] : []),
    ...(u.username || u.password ? ['Credentials embedded in URL — remove and rotate.'] : []),
    ...(params.some(p => p.hint) ? ['Interesting parameters found — check authorization with two accounts you own.'] : [])
  ]};
}

export function analyzeHeaders(text) {
  const h = {};
  for (const line of String(text || '').split(/\r?\n/)) { const i = line.indexOf(':'); if (i > 0) h[line.slice(0, i).trim().toLowerCase()] = line.slice(i + 1).trim(); }
  const checks = [
    ['strict-transport-security', 'HSTS forces HTTPS'], ['content-security-policy', 'CSP limits XSS impact'],
    ['x-content-type-options', 'Stops MIME sniffing (nosniff)'], ['x-frame-options', 'Clickjacking protection (or CSP frame-ancestors)'],
    ['referrer-policy', 'Limits referrer leakage'], ['permissions-policy', 'Limits browser features']];
  return checks.map(([name, why]) => { const value=h[name]||''; let weak='';
    if(name==='strict-transport-security'&&value&&!(/max-age\s*=\s*(\d+)/i.test(value)&&+value.match(/max-age\s*=\s*(\d+)/i)[1]>=31536000)) weak='weak: max-age under 1 year';
    if(name==='content-security-policy'&&/unsafe-inline|unsafe-eval/i.test(value)) weak='weak: unsafe-inline/eval present';
    if(name==='x-content-type-options'&&value&&!/^nosniff$/i.test(value.trim())) weak='weak: value must be nosniff';
    if(name==='x-frame-options'&&value&&!/deny|sameorigin/i.test(value)) weak='weak: use DENY or SAMEORIGIN';
    if(name==='referrer-policy'&&/unsafe-url/i.test(value)) weak='weak: unsafe-url leaks full URL';
    return { name, why, present: name in h || (name === 'x-frame-options' && /frame-ancestors/i.test(h['content-security-policy'] || '')), value, weak }; });
}

export function hashIdentify(s) {
  const v = String(s || '').trim();
  const out = [];
  if (/^[a-f0-9]{32}$/i.test(v)) out.push('MD5 (or NTLM) — 32 hex');
  if (/^[a-f0-9]{40}$/i.test(v)) out.push('SHA-1 — 40 hex');
  if (/^[a-f0-9]{64}$/i.test(v)) out.push('SHA-256 — 64 hex');
  if (/^[a-f0-9]{128}$/i.test(v)) out.push('SHA-512 — 128 hex');
  if (/^\$2[aby]\$\d{2}\$/.test(v)) out.push('bcrypt');
  if (/^\$argon2/.test(v)) out.push('Argon2');
  if (/^[A-Za-z0-9+/=_-]{20,}$/.test(v) && !out.length) out.push('Possibly Base64 / token — decode locally, never paste real secrets into websites.');
  return out.length ? out : ['Unknown format'];
}

// CVSS 3.1 base score
export function cvss31(m) {
  const AV = { N: .85, A: .62, L: .55, P: .2 }[m.AV], AC = { L: .77, H: .44 }[m.AC];
  const UI = { N: .85, R: .62 }[m.UI], S = m.S;
  const PR = S === 'U' ? { N: .85, L: .62, H: .27 }[m.PR] : { N: .85, L: .68, H: .5 }[m.PR];
  const CIA = { N: 0, L: .22, H: .56 };
  const iss = 1 - (1 - CIA[m.C]) * (1 - CIA[m.I]) * (1 - CIA[m.A]);
  const impact = S === 'U' ? 6.42 * iss : 7.52 * (iss - .029) - 3.25 * Math.pow(iss - .02, 15);
  const exploit = 8.22 * AV * AC * PR * UI;
  if (impact <= 0) return { score: 0, rating: 'None', vector: vector(m) };
  const raw = S === 'U' ? Math.min(impact + exploit, 10) : Math.min(1.08 * (impact + exploit), 10);
  const intInput=Math.round(raw*100000); const score=(intInput%10000===0?intInput/100000:(Math.floor(intInput/10000)+1)/10);
  return { score, rating: score >= 9 ? 'Critical' : score >= 7 ? 'High' : score >= 4 ? 'Medium' : score > 0 ? 'Low' : 'None', vector: vector(m) };
}
const vector = m => `CVSS:3.1/AV:${m.AV}/AC:${m.AC}/PR:${m.PR}/UI:${m.UI}/S:${m.S}/C:${m.C}/I:${m.I}/A:${m.A}`;

export function templateYaml({ id, name, author, severity, path, words, logic }) {
  const cleanId = String(id || 'my-check').toLowerCase().replace(/[^a-z0-9-]/g, '-');
  const wordList = String(words || '').split(',').map(s => s.trim()).filter(Boolean);
  const yq=v=>JSON.stringify(String(v)); const sevOk=['critical','high','medium','low','info','unknown'].includes(String(severity).toLowerCase())?String(severity).toLowerCase():'info';
  return `id: ${cleanId}\n\ninfo:\n  name: ${yq(name || 'My Detection Check')}\n  author: ${yq(author || 'dipeshkarki')}\n  severity: ${sevOk}\n  description: Detection-only check. Verify manually before reporting.\n  tags: exposure,misconfig\n\nhttp:\n  - method: GET\n    path:\n      - ${yq("{{BaseURL}}"+(String(path||'/').startsWith('/')?path:'/'+path))}\n    matchers-condition: and\n    matchers:\n      - type: word\n        part: body\n        words:\n${wordList.map(w => `          - ${yq(w)}`).join('\n') || '          - "example"'}\n        condition: or\n${logic === 'negative' ? '        negative: true\n' : ''}      - type: status\n        status:\n          - 200\n`;
}

export function reportMarkdown(r) {
  const steps = String(r.steps || '').split(/\r?\n/).filter(Boolean).map((s, i) => `${i + 1}. ${s.replace(/^\d+\.\s*/, '')}`).join('\n');
  return `# ${r.title || 'Security finding'}\n\n**Severity:** ${r.severity || 'Medium'}  \n**Asset:** ${r.asset || ''}  \n**CVSS:** ${r.cvss || 'Not scored'}\n\n## Summary\n${r.summary || ''}\n\n## Steps to reproduce\n${steps}\n\n## Proof\n${r.proof || 'Redact cookies, tokens and other users data before submitting.'}\n\n## Impact\n${r.impact || ''}\n\n## Suggested fix\n${r.fix || ''}\n\n---\nTested only inside authorized scope. One bug per report. Impact stated only as proven.\n`;
}
