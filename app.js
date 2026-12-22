import { validateScope, buildNucleiCommand, parseFindings, dedupeRank, diffFindings, severityStats, toCsv, jwtDecode, analyzeUrl, analyzeHeaders, hashIdentify, cvss31, templateYaml, reportMarkdown, redactSecrets, AI_SYSTEM, buildAiPrompt, localAiFallback, aiProviderConfig, ownAuditReport, ownAuditScore, isServiceRoleKey, BUG_CATEGORIES, hunterChecklist, proReport, reportQuality } from './lib.js';
import { PUBLIC_CONFIG } from './config.js';
import { initAnalytics } from './analytics.js';
const $ = id => document.getElementById(id);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
function download(name, text, type='text/plain'){const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([text],{type}));a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(a.href),500);}
let scopeOk=false, scopeData=null, ranked=[], lastCvss='';

// Scope gate
$('scopeForm').addEventListener('submit', e=>{e.preventDefault();
  const v=validateScope({targetsRaw:$('targets').value,basis:$('basis').value,reference:$('reference').value,expiry:$('expiry').value,readRules:$('readRules').checked,rateOk:$('rateOk').checked,dataOk:$('dataOk').checked});
  scopeOk=v.ok; scopeData={...v,basis:$('basis').value,reference:$('reference').value,expiry:$('expiry').value,checkedAt:new Date().toISOString()};
  $('verdict').className='verdict '+(v.ok?'ok':'bad');
  $('verdict').innerHTML=(v.ok?'<b>✅ Scope passed.</b> Nuclei builder unlocked for these targets only.':'<b>⛔ Locked.</b>')+
    (v.errors.length?'<ul>'+v.errors.map(x=>`<li>${esc(x)}</li>`).join('')+'</ul>':'')+
    (v.warnings.length?'<p>⚠️ '+v.warnings.map(esc).join('<br>⚠️ ')+'</p>':'')+
    (v.targets.length?`<p>Targets (${v.targets.length}): ${v.targets.map(esc).join(', ')}</p>`:'');
  $('dlTargets').disabled=!v.ok; $('dlScope').disabled=!v.ok; $('copyCmd').disabled=!v.ok;
  $('lockBadge').textContent=v.ok?'Unlocked — authorized targets only':'Locked by scope gate';
  $('lockBadge').className='badge '+(v.ok?'open':''); updateCmd();
});
$('dlTargets').onclick=()=>download('targets.txt',scopeData.targets.join('\n'));
$('dlScope').onclick=()=>download('scope.json',JSON.stringify(scopeData,null,2),'application/json');

// Any scope edit after passing re-locks the builder until re-checked
['targets','basis','reference','expiry','readRules','rateOk','dataOk'].forEach(id=>{const el=$(id); if(el) el.addEventListener('input',()=>{ if(scopeOk){scopeOk=false; $('dlTargets').disabled=true; $('dlScope').disabled=true; $('copyCmd').disabled=true; $('lockBadge').textContent='Locked — scope changed, re-check'; $('lockBadge').className='badge'; $('verdict').className='verdict bad'; $('verdict').innerHTML='<b>⛔ Locked.</b> Scope changed — run the scope check again.'; updateCmd();} });});

// Direct tools
$('jwtBtn').onclick=()=>{try{$('jwtOut').textContent=JSON.stringify(jwtDecode($('jwtIn').value),null,2);}catch(e){$('jwtOut').textContent='Error: '+e.message;}};
$('urlBtn').onclick=()=>{try{$('urlOut').textContent=JSON.stringify(analyzeUrl($('urlIn').value),null,2);}catch(e){$('urlOut').textContent='Error: '+e.message;}};
$('hdrBtn').onclick=()=>{$('hdrOut').textContent=analyzeHeaders($('hdrIn').value).map(c=>`${c.present?(c.weak?'⚠️':'✅'):'❌'} ${c.name} — ${c.why}${c.weak?' ('+c.weak+')':''}${c.value?' | '+c.value:''}`).join('\n');};
$('hashBtn').onclick=()=>{$('hashOut').textContent=hashIdentify($('hashIn').value).join('\n');};
document.querySelectorAll('[data-enc]').forEach(b=>b.onclick=()=>{const v=$('encIn').value;try{
  $('encOut').textContent={b64e:btoa(unescape(encodeURIComponent(v))),b64d:(()=>{const t=v.trim().replace(/-/g,'+').replace(/_/g,'/'); if(!/^[A-Za-z0-9+/]*={0,2}$/.test(t)) throw new Error('Invalid Base64 text.'); return decodeURIComponent(escape(atob(t.padEnd(Math.ceil(t.length/4)*4,'='))));})(),urle:encodeURIComponent(v),urld:decodeURIComponent(v)}[b.dataset.enc];
}catch(e){$('encOut').textContent='Error: '+e.message;}});

// CVSS
const cvssFields=[['AV','Attack Vector',['N','A','L','P']],['AC','Complexity',['L','H']],['PR','Privileges',['N','L','H']],['UI','User Interaction',['N','R']],['S','Scope',['U','C']],['C','Confidentiality',['N','L','H']],['I','Integrity',['N','L','H']],['A','Availability',['N','L','H']]];
$('cvssForm').innerHTML=cvssFields.map(([k,label,opts])=>`<label>${label}<select id="cv-${k}">${opts.map(o=>`<option>${o}</option>`).join('')}</select></label>`).join('');
$('cvssBtn').onclick=()=>{const m={};cvssFields.forEach(([k])=>m[k]=$('cv-'+k).value);const r=cvss31(m);lastCvss=`${r.score} (${r.rating}) ${r.vector}`;$('cvssOut').textContent=lastCvss;updateReport();};

// Nuclei builder + template
function updateCmd(){ $('cmdOut').textContent=scopeOk?buildNucleiCommand({preset:$('preset').value,tags:$('tags').value.trim(),excludeHosts:$('excludeHosts').value.trim(),template:$('templateFile').value.trim(),newOnly:$('newOnly').checked}):'Pass the scope gate first.'; }
['preset','tags','excludeHosts','templateFile','newOnly'].forEach(id=>$(id).addEventListener('input',updateCmd));
$('copyCmd').onclick=()=>navigator.clipboard.writeText($('cmdOut').textContent);
let tplText='';
$('tplBtn').onclick=()=>{tplText=templateYaml({id:$('tplId').value,name:$('tplId').value,path:$('tplPath').value,words:$('tplWords').value,logic:$('tplLogic').value,severity:'info'});$('tplOut').textContent=tplText;};
$('dlTpl').onclick=()=>{if(!tplText)$('tplBtn').click();download((String($('tplId').value||'template').toLowerCase().replace(/[^a-z0-9-]/g,'-')||'template')+'.yaml',tplText);};

// Findings use the same parser as tests (no separate worker copy to drift)
function renderFindings(result){
  ranked=result.ranked; const s=severityStats(ranked);
  $('stats').innerHTML=[['Total',s.total],['Critical',s.critical],['High',s.high],['Medium',s.medium],['Low',s.low],['Hosts',s.hostCount],...(result.hasPrev?[['New',result.newCount],['Fixed',result.fixedCount]]:[]),['Bad lines',result.bad]].map(([k,v])=>`<span class="stat"><b>${esc(v)}</b> ${esc(k)}</span>`).join('');
  $('findBody').innerHTML=ranked.slice(0,200).map(r=>`<tr><td>${esc(r.score)}</td><td class="sev-${esc(r.severity)}">${esc(r.severity)}</td><td>${esc(r.name)}<br><small>${esc(r.template)}</small></td><td>${esc(r.host)}</td><td>${esc(r.matched)}</td></tr>`).join('')||'<tr><td colspan="5">No valid findings.</td></tr>';
  $('csvBtn').disabled=$('jsonBtn').disabled=$('pushBtn').disabled=!ranked.length;
}
$('findBtn').onclick=()=>{
  const text=$('findIn').value, prev=$('prevIn').value;
  const cur=parseFindings(text),old=parseFindings(prev);const r=dedupeRank(cur.rows),p=dedupeRank(old.rows);const d=diffFindings(r,p);renderFindings({ranked:r,bad:cur.bad,newCount:d.newRows.length,fixedCount:d.fixedRows.length,hasPrev:p.length>0});
};
$('sampleBtn').onclick=async()=>{$('findIn').value=await(await fetch('downloads/sample-findings.jsonl')).text();$('findBtn').click();};
$('findFile').onchange=async e=>{if(e.target.files[0]){$('findIn').value=await e.target.files[0].text();$('findBtn').click();}};
$('csvBtn').onclick=()=>download('findings-ranked.csv',toCsv(ranked),'text/csv');
$('jsonBtn').onclick=()=>download('findings-ranked.json',JSON.stringify(ranked,null,2),'application/json');

// Supabase (anon key + optional user token; never service role)
const sbLoad=()=>{try{const s=JSON.parse(localStorage.getItem('scopeguard-sb')||'{}');$('sbUrl').value=s.url||'';$('sbKey').value=s.key||'';}catch{}};
sbLoad();
$('sbSave').onclick=()=>{localStorage.setItem('scopeguard-sb',JSON.stringify({url:$('sbUrl').value.trim(),key:$('sbKey').value.trim()}));$('sbOut').textContent='Saved in this browser only. Token is never saved.';};
async function sbFetch(path,opts={}){const url=$('sbUrl').value.trim().replace(/\/$/,'');const key=$('sbKey').value.trim();const token=$('sbToken').value.trim();
  if(!url||!key)throw new Error('Add Supabase URL + anon key first.');
  if(!/^https:\/\//i.test(url))throw new Error('Supabase URL must start with https:// — keys are never sent over plain HTTP.');
  if(isServiceRoleKey(key)||isServiceRoleKey(token))throw new Error('That looks like a service-role/secret key. Never paste it into a website — use the anon/publishable key + a user token.');
  const res=await fetch(`${url}/rest/v1/${path}`,{credentials:'omit',referrerPolicy:'no-referrer',...opts,headers:{apikey:key,Authorization:`Bearer ${token||key}`,'Content-Type':'application/json',Prefer:'return=representation',...(opts.headers||{})}});
  const text=await res.text(); if(!res.ok)throw new Error(`HTTP ${res.status}: ${text.slice(0,300)}`); return text?JSON.parse(text):null;}
$('sbTest').onclick=async()=>{try{await sbFetch('programs?select=id&limit=1');$('sbOut').textContent='✅ Connected. Schema found and RLS responded.';}catch(e){$('sbOut').textContent='❌ '+e.message+'\nCheck schema.txt was run and URL/key are correct.';}};
$('pushBtn').onclick=async()=>{try{
  const rows=ranked.map(r=>({template_id:r.template,name:r.name,severity:r.severity,host:r.host,matched_at:r.matched,score:r.score,status:'open'}));
  const out=await sbFetch('findings',{method:'POST',body:JSON.stringify(rows)});
  $('sbOut').textContent=`✅ Pushed ${out?.length??rows.length} findings to Supabase.`;location.hash='supabase';
}catch(e){$('sbOut').textContent='❌ Push failed: '+e.message+'\nRLS owner rows need a signed-in user access token.';location.hash='supabase';}};

// Report
function updateReport(){$('repOut').textContent=reportMarkdown({title:$('repTitle').value,asset:$('repAsset').value,severity:$('repSeverity').value,cvss:lastCvss,summary:$('repSummary').value,steps:$('repSteps').value,proof:$('repProof').value,impact:$('repImpact').value,fix:$('repFix').value});}
document.querySelectorAll('#repForm input,#repForm textarea,#repForm select').forEach(el=>el.addEventListener('input',updateReport));updateReport();
$('copyRep').onclick=()=>navigator.clipboard.writeText($('repOut').textContent);
$('dlRep').onclick=()=>download('bug-bounty-report.md',$('repOut').textContent);


// AI assistant — user's own key, sessionStorage only, redacted prompts
const aiLoad=()=>{try{const a=JSON.parse(sessionStorage.getItem('scopeguard-ai')||'{}');if(a.provider)$('aiProvider').value=a.provider;$('aiModel').value=a.model||'';$('aiBase').value=a.base||'';$('aiKey').value=a.key||'';$('aiBaseWrap').hidden=$('aiProvider').value!=='custom';if(a.key)$('aiKeyOut').textContent='Key loaded for this tab session only.';}catch{}};
aiLoad();
$('aiProvider').onchange=()=>{$('aiBaseWrap').hidden=$('aiProvider').value!=='custom';};
$('aiSave').onclick=()=>{sessionStorage.setItem('scopeguard-ai',JSON.stringify({provider:$('aiProvider').value,model:$('aiModel').value.trim(),base:$('aiBase').value.trim(),key:$('aiKey').value.trim()}));$('aiKeyOut').textContent=$('aiKey').value.trim()?'✅ Saved for this tab session only. Clear it anytime.':'Saved provider/model. No key — local fallback will run.';};
$('aiClear').onclick=()=>{sessionStorage.removeItem('scopeguard-ai');$('aiKey').value='';$('aiKeyOut').textContent='Key cleared from this browser tab.';};
$('aiUseFindings').onclick=()=>{$('aiTask').value='triage';$('aiContext').value=ranked.length?JSON.stringify(ranked.slice(0,50),null,2):$('findIn').value;};
$('aiUseReport').onclick=()=>{$('aiTask').value='report';$('aiContext').value=$('repOut').textContent;};
$('aiUseTemplate').onclick=()=>{$('aiTask').value='template';$('aiContext').value=tplText||`Template id ${$('tplId').value}, path ${$('tplPath').value}, words ${$('tplWords').value}`;};
async function runAi(task,context){
  const key=$('aiKey').value.trim();
  const scopeNote=scopeOk?`Authorized scope passed for: ${scopeData.targets.join(', ')}. Basis: ${scopeData.basis}. Reference: ${scopeData.reference}.`:'Scope gate not passed in this session. Give general/defensive guidance only unless user confirms authorization.';
  const prompt=buildAiPrompt(task,scopeNote+'\n\n'+context);
  if(!key) return localAiFallback(task,context);
  const cfg=aiProviderConfig($('aiProvider').value,$('aiModel').value,$('aiBase').value);
  if(!cfg.base||!/^https:\/\//i.test(cfg.base)) throw new Error('Custom provider needs an https:// base URL.');
  if(!cfg.model) throw new Error('Add a model name for custom provider.');
  let res,data;
  if(cfg.kind==='gemini'){
    res=await fetch(`${cfg.base}/models/${encodeURIComponent(cfg.model)}:generateContent`,{method:'POST',credentials:'omit',referrerPolicy:'no-referrer',headers:{'Content-Type':'application/json','x-goog-api-key':key},body:JSON.stringify({systemInstruction:{parts:[{text:AI_SYSTEM}]},contents:[{parts:[{text:prompt}]}],generationConfig:{temperature:0.2,maxOutputTokens:1800}})});
    data=await res.json().catch(()=>({}));
    if(!res.ok) throw new Error(data.error?.message||`AI HTTP ${res.status}`);
    return data.candidates?.[0]?.content?.parts?.map(x=>x.text).join('')||'AI returned empty response.';
  }
  res=await fetch(`${cfg.base}/chat/completions`,{method:'POST',credentials:'omit',referrerPolicy:'no-referrer',headers:{'Content-Type':'application/json',Authorization:`Bearer ${key}`},body:JSON.stringify({model:cfg.model,temperature:0.2,max_tokens:1800,messages:[{role:'system',content:AI_SYSTEM},{role:'user',content:prompt}]})});
  data=await res.json().catch(()=>({}));
  if(!res.ok) throw new Error(data.error?.message||`AI HTTP ${res.status}`);
  return data.choices?.[0]?.message?.content||'AI returned empty response.';
}
$('aiRun').onclick=async()=>{$('aiOut').textContent='Running…';try{$('aiOut').textContent=await runAi($('aiTask').value,$('aiContext').value);}catch(e){$('aiOut').textContent='❌ AI error: '+e.message+'\nCheck key/model/provider CORS. Local fallback:\n\n'+localAiFallback($('aiTask').value,$('aiContext').value);}};
$('aiTest').onclick=async()=>{$('aiKeyOut').textContent='Testing…';try{const out=await runAi('chat','Reply with: ScopeGuard AI ready. Authorized testing only.');$('aiKeyOut').textContent='✅ '+out.slice(0,300);}catch(e){$('aiKeyOut').textContent='❌ '+e.message;}};
$('aiCopy').onclick=()=>navigator.clipboard.writeText($('aiOut').textContent);
$('aiDownload').onclick=()=>download('scopeguard-ai-output.md',$('aiOut').textContent);

// --- Own-site safe audit ---
let oaReport='';
$('oaRun').onclick=async()=>{
  if(!$('oaOwn').checked){$('oaOut').textContent='⛔ Tick ownership/permission first. Only audit sites you own or have written permission for.';return;}
  const urls=$('oaSites').value.split(/\n+/).map(x=>x.trim()).filter(Boolean).slice(0,30);
  if(!urls.length){$('oaOut').textContent='Add at least one site URL.';return;}
  $('oaOut').textContent='Running safe checks…'; const rows=[];
  for(const u of urls){
    const url=/^https?:\/\//i.test(u)?u:'https://'+u; const r={name:url,url,status:0,missing:[],paths:{},secretPatterns:0};
    try{const res=await fetch(url,{method:'GET',mode:'cors',credentials:'omit',referrerPolicy:'no-referrer'});r.status=res.status;
      const need=['content-security-policy','strict-transport-security','x-content-type-options','x-frame-options','referrer-policy','permissions-policy'];
      r.missing=need.filter(h=>!res.headers.get(h)&&!(h==='content-security-policy'&&res.headers.get('content-security-policy-report-only')));
      const txt=(await res.text()).slice(0,400000);
      r.secretPatterns=[/sk-[A-Za-z0-9]{20,}/,/gsk_[A-Za-z0-9]{20,}/,/AIza[A-Za-z0-9_-]{20,}/,/-----BEGIN (RSA |EC )?PRIVATE KEY-----/].filter(p=>p.test(txt)).length;
    }catch(e){r.status=0;r.missing=['(browser CORS blocked header read — verify server-side)'];}
    for(const path of ['/.env','/.git/config','/admin']){try{const h=await fetch(url.replace(/\/$/,'')+path,{method:'HEAD',mode:'cors',credentials:'omit',referrerPolicy:'no-referrer'});r.paths[path]=h.status;}catch(e){r.paths[path]='CORS';}}
    rows.push(r);
  }
  oaReport=ownAuditReport(rows,new Date().toISOString().slice(0,10));
  $('oaOut').textContent=oaReport; $('oaDl').disabled=false;
};
$('oaDl').onclick=()=>download('own-site-bug-report.md',oaReport);


// Backend stack (env-gated, no secrets): on Vercel /api/config returns only
// whitelisted public values; on GitHub Pages it 404s and empty defaults keep
// PostHog/Supabase-prefill disabled. AI key stays sessionStorage-only above.
(async()=>{
  let cfg={...PUBLIC_CONFIG};
  try{
    const res=await fetch('api/config',{credentials:'omit',referrerPolicy:'no-referrer'});
    if(res.ok){const remote=await res.json(); cfg={...cfg,...remote};}
  }catch{/* static host: defaults stay */}
  if(cfg.supabaseUrl&&!$('sbUrl').value)$('sbUrl').value=cfg.supabaseUrl;
  if(cfg.supabaseAnonKey&&!$('sbKey').value)$('sbKey').value=cfg.supabaseAnonKey;
  initAnalytics(cfg);
})();

// Hunter Power v2
$('huntCat').innerHTML=Object.entries(BUG_CATEGORIES).map(([k,c])=>`<option value="${k}">${esc(c.label)} (${c.cwe})</option>`).join('');
$('huntPlan').onclick=()=>{$('huntOut').textContent=hunterChecklist($('huntCat').value,$('huntTarget').value||($('targets').value.split(/\r?\n/)[0]||''));};
$('huntReport').onclick=()=>{const r={category:$('huntCat').value,title:$('repTitle').value,asset:$('repAsset').value||$('huntTarget').value,severity:$('repSeverity').value,cvss:lastCvss,summary:$('repSummary').value,steps:$('repSteps').value,proof:$('repProof').value,impact:$('repImpact').value,fix:$('repFix').value};$('huntOut').textContent=proReport(r,$('huntFormat').value);};
$('huntDl').onclick=()=>download('scopeguard-hunter-report.md',$('huntOut').textContent);
