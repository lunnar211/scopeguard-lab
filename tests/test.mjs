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
// --- bug-fix regression tests (2026-12-20) ---
import { severityStats, toCsv, analyzeUrl } from '../lib.js';
ok(normalizeTargets('app.example.com:99999').rejected.length===1,'bad port rejected');
ok(buildNucleiCommand({rate:'abc'}).includes('-rate-limit 30'),'NaN rate falls back');
ok(!buildNucleiCommand({severities:['high','evil;rm']}).includes('evil'),'severity whitelist');
let arr=parseFindings(JSON.stringify([{ 'template-id':'x',info:{severity:'informational'},host:'h.example.com','matched-at':'https://h.example.com/'},null,'junk']));
ok(arr.rows.length===1&&arr.rows[0].severity==='info'&&arr.bad===2,'array parse robust');
ok(severityStats([{severity:'total',host:'a'},{severity:'info',host:'a'}]).unknown===1,'stats guard');
ok(toCsv([{severity:'high',score:1,name:'=cmd',host:'h',matched:'m',template:'t'}]).includes('"\'=cmd"'),'csv formula neutralized');
try{jwtDecode('a.b.c');ok(false,'jwt throws')}catch(e){ok(/Invalid JWT/.test(e.message),'jwt friendly error')}
ok(analyzeUrl('app.example.com/x?id=1').host==='app.example.com','url scheme added');
ok(analyzeHeaders('Strict-Transport-Security: max-age=60')[0].weak.includes('weak'),'weak HSTS flagged');
ok(cvss31({AV:'N',AC:'L',PR:'N',UI:'N',S:'C',C:'H',I:'H',A:'H'}).score===10,'cvss scope changed 10');
ok(templateYaml({id:'x',name:'a: "b" #c',words:'a"b',path:'admin'}).includes('name: "a: \\"b\\" #c"'),'yaml quoted');
console.log('REGRESSION PASS');
import { redactSecrets, buildAiPrompt, localAiFallback, aiProviderConfig, AI_SYSTEM } from '../lib.js';
ok(redactSecrets('Authorization: Bearer abcdefghijklmnop api_key=supersecretvalue').includes('[REDACTED]') && !redactSecrets('api_key=supersecretvalue').includes('supersecretvalue'),'ai redacts secrets');
ok(buildAiPrompt('triage','token=abc123456789').includes('false positives'),'ai triage prompt');
ok(localAiFallback('plan','').includes('written scope'),'ai local fallback');
ok(aiProviderConfig('groq','').base.includes('api.groq.com'),'groq preset');
ok(aiProviderConfig('gemini','').kind==='gemini','gemini preset');
ok(AI_SYSTEM.includes('Refuse unauthorized hacking'),'ai guardrail');
console.log('AI PASS');
import { ownAuditReport, ownAuditScore } from '../lib.js';
ok(ownAuditScore({status:200,missing:[],paths:{'/.env':404,'/.git/config':404},secretPatterns:0})===100,'own audit perfect score');
ok(ownAuditReport([{name:'x',url:'https://x.example',status:200,missing:['x-frame-options'],paths:{'/.env':404,'/.git/config':404,'/admin':404},secretPatterns:0}],'2026-12-20').includes('add headers'),'own audit bug report');
console.log('OWN-AUDIT PASS');
