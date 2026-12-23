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

// --- backend stack + own-site audit hardening (2026-12-20) ---
import { shouldTrack, sanitizedPageUrl, buildPageview } from '../analytics.js';
import { buildPublicConfig } from '../api/config.js';
import { reportMarkdown, isServiceRoleKey } from '../lib.js';
import { readFileSync } from 'node:fs';
ok(!shouldTrack({key:'',consent:'granted'}),'posthog empty key = disabled');
ok(!shouldTrack({key:'phc_x',consent:null}),'posthog needs consent');
ok(!shouldTrack({key:'phc_x',consent:'granted',dnt:'1'}),'posthog respects DNT');
ok(!shouldTrack({key:'phc_x',consent:'granted',gpc:true}),'posthog respects GPC');
ok(shouldTrack({key:'phc_x',consent:'granted'}),'posthog on only with key+consent');
ok(sanitizedPageUrl('https://x.example/p?token=secret#frag')==='https://x.example/p','pageview strips query/hash');
const pv=buildPageview({key:'phc_x',href:'https://x.example/p?a=1',distinctId:'anon-1'});
ok(pv.event==='$pageview'&&pv.properties.$referrer===''&&pv.properties.$geoip_disable===true&&!JSON.stringify(pv).includes('a=1'),'pageview payload has no query/PII');
let cfg=buildPublicConfig({});
ok(cfg.posthogKey===''&&cfg.supabaseAnonKey===''&&!cfg.backend.posthog&&!cfg.backend.neon,'env empty = all disabled');
cfg=buildPublicConfig({NEXT_PUBLIC_POSTHOG_KEY:'phx_personal_secret',NEXT_PUBLIC_SUPABASE_URL:'https://x.supabase.co',NEXT_PUBLIC_SUPABASE_ANON_KEY:'sb_secret_nope',DATABASE_URL:'set',CLOUDFLARE_API_TOKEN:'cf-secret',DODO_PAYMENTS_API_KEY:'dodo-secret'});
ok(cfg.posthogKey===''&&cfg.supabaseAnonKey==='','personal/service keys refused from public config');
ok(cfg.backend.neon&&cfg.backend.cloudflare&&cfg.backend.dodo&&!JSON.stringify(cfg).includes('DATABASE_URL')&&!JSON.stringify(cfg).includes('cf-secret')&&!JSON.stringify(cfg).includes('dodo-secret'),'server secrets: status only, values never returned');
cfg=buildPublicConfig({NEXT_PUBLIC_POSTHOG_KEY:'phc_public123',NEXT_PUBLIC_POSTHOG_HOST:'https://evil.example',NEXT_PUBLIC_SUPABASE_URL:'http://x.supabase.co',NEXT_PUBLIC_SUPABASE_ANON_KEY:'sb_publishable_abc'});
ok(cfg.posthogKey==='phc_public123'&&cfg.posthogHost==='https://us.i.posthog.com'&&cfg.supabaseUrl===''&&cfg.supabaseAnonKey==='sb_publishable_abc','public config whitelist + https/host checks');
const srJwt='eyJhbGciOiJIUzI1NiJ9.'+Buffer.from(JSON.stringify({role:'service_role'})).toString('base64url')+'.sig';
ok(isServiceRoleKey(srJwt)&&isServiceRoleKey('sb_secret_x')&&!isServiceRoleKey('sb_publishable_x'),'service-role detection');
ok(toCsv([{severity:'high',score:1,name:' =cmd',host:'h',matched:'|calc',template:'t'}]).includes('"\' =cmd"'),'csv whitespace formula neutralized');
const md=ownAuditReport([{name:'x|y\n<script>alert(1)</script>',url:'https://x.example',status:200,missing:[],paths:{'/.env':404,'/.git/config':404,'/admin':404},secretPatterns:0}],'2026-12-20');
ok(md.includes('x\\|y')&&!md.includes('<script>'),'audit markdown injection sanitized');
const rep=reportMarkdown({title:'T\n# Injected <b>x</b>',asset:'https://a.example\n## Evil',severity:'High',summary:'s',steps:'one',proof:'p',impact:'i',fix:'f'});
ok(rep.startsWith('# T # Injected &lt;b&gt;')&&!rep.includes('\n## Evil'),'report title/asset single-line sanitized');
const appSrc=readFileSync(new URL('../app.js',import.meta.url),'utf8');
ok(appSrc.includes("sessionStorage.setItem('scopeguard-ai'")&&!appSrc.includes("localStorage.setItem('scopeguard-ai'"),'AI key sessionStorage only');
const analyticsSrc=readFileSync(new URL('../analytics.js',import.meta.url),'utf8');
ok(!/autocapture\s*:\s*true|session_recording|posthog\.init/.test(analyticsSrc),'no autocapture/recording/library init');
console.log('BACKEND-STACK PASS');
import { BUG_CATEGORIES, hunterChecklist, proReport, reportQuality, findingToReport } from '../lib.js';
ok(Object.keys(BUG_CATEGORIES).length>=10 && BUG_CATEGORIES.idor.cwe==='CWE-639','hunter categories');
ok(hunterChecklist('ssrf','app.example.com').includes('server you control'),'ssrf safe checklist');
ok(proReport({category:'xss',asset:'https://a.example/x',summary:'s',steps:'a\nb\nc',proof:'redacted',impact:'x'.repeat(40),fix:'encode'},'hackerone').includes('CWE-79'),'pro report hackerone');
ok(reportQuality({title:'t'}).ready===false && reportQuality({title:'t',asset:'https://a.example',summary:'s',steps:'a\nb\nc',proof:'redacted',impact:'x'.repeat(40),fix:'f'}).ready===true,'report quality gate');
ok(findingToReport({name:'Exposed .env',host:'a.example',matched:'https://a.example/.env',severity:'high',template:'exposed-env'}).summary.includes('Manual verification'),'finding to report');
console.log('HUNTER-POWER PASS');

// --- All Modules section 10 (2026-12-23): 40 safe cards ---
const indexSrc = readFileSync(new URL('../index.html', import.meta.url), 'utf8');
const modulesSrc = readFileSync(new URL('../modules.js', import.meta.url), 'utf8');
const cardCount = (indexSrc.match(/class="mod-card"/g) || []).length;
ok(cardCount === 40, 'exactly 40 module cards');
for (const g of ['Core','Web','Network','People','Malware','Passwords'])
  ok(indexSrc.includes(`data-filter="${g}"`) && indexSrc.includes(`data-group="${g}"`), 'filter+group ' + g);
for (const name of ['Recon','Port Scan','SQL Injection','XSS','Phishing','Ransomware','Brute Force','Detection','Tailgating','Credential Stuffing'])
  ok(indexSrc.includes('<h3>' + name + '</h3>'), 'module present ' + name);
ok((indexSrc.match(/class="mod-done"/g) || []).length === 40, '40 safe-check ticks');
ok((indexSrc.match(/class="btn small mod-report"/g) || []).length === 40, '40 report buttons');
ok(indexSrc.includes('id="modules"') && indexSrc.includes('href="#modules"') && indexSrc.includes('src="modules.js"'), 'modules section/nav/script wired');
ok(!/onclick=|oninput=/.test(indexSrc), 'no inline handlers (CSP script-src self)');
ok(modulesSrc.includes('scopeguard-modules-done') && modulesSrc.includes('modSearch') && !/fetch\(|XMLHttpRequest/.test(modulesSrc), 'modules.js local-only, no network');
ok(indexSrc.includes('No scanning, exploits, payloads, phishing or malware creation'), 'authorized-only wording');
console.log('ALL-MODULES PASS');
