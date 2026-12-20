import assert from 'node:assert';
import { normalizeTargets, validateScope, buildNucleiCommand, parseFindings, dedupeRank, diffFindings, jwtDecode, analyzeHeaders, cvss31, templateYaml } from '../lib.js';
let n = 0; const ok = (c, m) => { assert.ok(c, m); n++; };

let t = normalizeTargets('https://App.Example.com/path\napp.example.com\n*.example.com\nbad host\n# comment');
ok(t.targets.length === 2 && t.wildcards.length === 1 && t.rejected.length === 1, 'normalize targets');

let bad = validateScope({ targetsRaw: 'example.com', basis: 'none', reference: '', readRules: false, rateOk: false, dataOk: false });
ok(!bad.ok && bad.errors.length >= 4, 'no permission locked');
let good = validateScope({ targetsRaw: 'app.example.com', basis: 'bounty', reference: 'Program scope page', expiry: '2099-01-01', readRules: true, rateOk: true, dataOk: true });
ok(good.ok, 'authorized scope passes');
let expired = validateScope({ targetsRaw: 'app.example.com', basis: 'own', reference: 'mine', expiry: '2020-01-01', readRules: true, rateOk: true, dataOk: true });
ok(!expired.ok, 'expired scope locked');

let cmd = buildNucleiCommand({ preset: 'fast', tags: 'cve,exposure' });
ok(cmd.includes('-rate-limit 80') && cmd.includes('-exclude-tags dos,fuzz,intrusive,bruteforce') && cmd.includes('-no-interactsh'), 'safe fast command');
ok(buildNucleiCommand({ rate: 9999 }).includes('-rate-limit 150'), 'rate capped');

const sample = [
  '{"template-id":"a","info":{"name":"A","severity":"high"},"host":"https://x.example.com","matched-at":"https://x.example.com/.env"}',
  '{"template-id":"a","info":{"name":"A","severity":"high"},"host":"https://x.example.com","matched-at":"https://x.example.com/.env"}',
  '{"template-id":"b","info":{"name":"B","severity":"low"},"host":"https://x.example.com","matched-at":"https://x.example.com/"}',
  'not json'
].join('\n');
let parsed = parseFindings(sample);
ok(parsed.rows.length === 3 && parsed.bad === 1, 'parse findings');
let ranked = dedupeRank(parsed.rows);
ok(ranked.length === 2 && ranked[0].severity === 'high', 'dedupe + rank');
let d = diffFindings(ranked, ranked.slice(1));
ok(d.newRows.length === 1 && d.fixedRows.length === 0, 'diff new');

const b64 = o => Buffer.from(JSON.stringify(o)).toString('base64url');
let jwt = jwtDecode(`${b64({ alg: 'none' })}.${b64({ sub: '1' })}.sig`);
ok(jwt.notes.some(x => x.includes('alg=none')), 'jwt none warning');
let hdrs = analyzeHeaders('Strict-Transport-Security: max-age=31536000\nX-Content-Type-Options: nosniff');
ok(hdrs.find(h => h.name === 'strict-transport-security').present && !hdrs.find(h => h.name === 'content-security-policy').present, 'headers');
let cvss = cvss31({ AV: 'N', AC: 'L', PR: 'N', UI: 'N', S: 'U', C: 'H', I: 'H', A: 'H' });
ok(cvss.score === 9.8 && cvss.rating === 'Critical', 'cvss 9.8');
ok(templateYaml({ id: 'My Check', words: 'secret', logic: 'positive' }).includes('id: my-check'), 'template yaml');
console.log(`PASS ${n}/${n}`);
