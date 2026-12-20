import { validateScope, buildNucleiCommand, parseFindings, dedupeRank, diffFindings, severityStats, toCsv, jwtDecode, analyzeUrl, analyzeHeaders, hashIdentify, cvss31, templateYaml, reportMarkdown } from './lib.js';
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

// Direct tools
$('jwtBtn').onclick=()=>{try{$('jwtOut').textContent=JSON.stringify(jwtDecode($('jwtIn').value),null,2);}catch(e){$('jwtOut').textContent='Error: '+e.message;}};
$('urlBtn').onclick=()=>{try{$('urlOut').textContent=JSON.stringify(analyzeUrl($('urlIn').value),null,2);}catch(e){$('urlOut').textContent='Error: '+e.message;}};
$('hdrBtn').onclick=()=>{$('hdrOut').textContent=analyzeHeaders($('hdrIn').value).map(c=>`${c.present?'✅':'❌'} ${c.name} — ${c.why}${c.value?' | '+c.value:''}`).join('\n');};
$('hashBtn').onclick=()=>{$('hashOut').textContent=hashIdentify($('hashIn').value).join('\n');};
document.querySelectorAll('[data-enc]').forEach(b=>b.onclick=()=>{const v=$('encIn').value;try{
  $('encOut').textContent={b64e:btoa(unescape(encodeURIComponent(v))),b64d:decodeURIComponent(escape(atob(v.trim()))),urle:encodeURIComponent(v),urld:decodeURIComponent(v)}[b.dataset.enc];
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
$('dlTpl').onclick=()=>{if(!tplText)$('tplBtn').click();download(($('tplId').value||'template')+'.yaml',tplText);};

// Findings worker (fast, UI stays responsive)
const workerSrc=`onmessage=e=>{const {text,prev}=e.data;const W={critical:100,high:75,medium:50,low:25,info:5,unknown:10};
const parse=t=>{const rows=[];let bad=0;for(const line of String(t||'').split(/\\r?\\n/)){if(!line.trim())continue;try{const o=JSON.parse(line);const info=o.info||{};const sev=String(info.severity||o.severity||'unknown').toLowerCase();const matched=o['matched-at']||o.matched_at||o.url||o.host||'';rows.push({template:o['template-id']||o.template_id||'unknown',name:info.name||o.name||'Finding',severity:sev,host:o.host||matched,matched,score:(W[sev]??10)+(/\\.env|\\.git|admin|login|api/i.test(matched)?8:0)});}catch{bad++;}}return{rows,bad};};
const dedupe=rows=>{const m=new Map();for(const r of rows){const k=r.template+'|'+r.matched;if(!m.has(k))m.set(k,r);}return[...m.values()].sort((a,b)=>b.score-a.score);};
const cur=parse(text),old=parse(prev);const ranked=dedupe(cur.rows),prevRanked=dedupe(old.rows);
const prevKeys=new Set(prevRanked.map(r=>r.template+'|'+r.matched));const curKeys=new Set(ranked.map(r=>r.template+'|'+r.matched));
postMessage({ranked,bad:cur.bad,newCount:ranked.filter(r=>!prevKeys.has(r.template+'|'+r.matched)).length,fixedCount:prevRanked.filter(r=>!curKeys.has(r.template+'|'+r.matched)).length,hasPrev:prevRanked.length>0});};`;
let worker; try{worker=new Worker(URL.createObjectURL(new Blob([workerSrc],{type:'text/javascript'})));}catch{worker=null;}
function renderFindings(result){
  ranked=result.ranked; const s=severityStats(ranked);
  $('stats').innerHTML=[['Total',s.total],['Critical',s.critical],['High',s.high],['Medium',s.medium],['Low',s.low],['Hosts',s.hostCount],...(result.hasPrev?[['New',result.newCount],['Fixed',result.fixedCount]]:[]),['Bad lines',result.bad]].map(([k,v])=>`<span class="stat"><b>${v}</b> ${k}</span>`).join('');
  $('findBody').innerHTML=ranked.slice(0,200).map(r=>`<tr><td>${r.score}</td><td class="sev-${esc(r.severity)}">${esc(r.severity)}</td><td>${esc(r.name)}<br><small>${esc(r.template)}</small></td><td>${esc(r.host)}</td><td>${esc(r.matched)}</td></tr>`).join('')||'<tr><td colspan="5">No valid findings.</td></tr>';
  $('csvBtn').disabled=$('jsonBtn').disabled=$('pushBtn').disabled=!ranked.length;
}
$('findBtn').onclick=()=>{
  const text=$('findIn').value, prev=$('prevIn').value;
  if(worker){worker.onmessage=e=>renderFindings(e.data);worker.postMessage({text,prev});}
  else{const cur=parseFindings(text),old=parseFindings(prev);const r=dedupeRank(cur.rows),p=dedupeRank(old.rows);const d=diffFindings(r,p);renderFindings({ranked:r,bad:cur.bad,newCount:d.newRows.length,fixedCount:d.fixedRows.length,hasPrev:p.length>0});}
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
  const res=await fetch(`${url}/rest/v1/${path}`,{...opts,headers:{apikey:key,Authorization:`Bearer ${token||key}`,'Content-Type':'application/json',Prefer:'return=representation',...(opts.headers||{})}});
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
