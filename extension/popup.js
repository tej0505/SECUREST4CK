const $ = s => document.querySelector(s);
const $$ = s => [...document.querySelectorAll(s)];
const API = 'http://127.0.0.1:5000';
const REPORTS_KEY = 'secure_st4ck_saved_reports';

const esc = v => String(v ?? '').replaceAll('&','&amp;').replaceAll('<','&lt;')
  .replaceAll('>','&gt;').replaceAll('"','&quot;').replaceAll("'",'&#039;');

function reports(){ try{return JSON.parse(localStorage.getItem(REPORTS_KEY)||'[]')}catch{return[]} }
function save(type,data,meta={}){
  const r=reports(); r.unshift({id:crypto.randomUUID(),type,data,meta,createdAt:new Date().toISOString()});
  localStorage.setItem(REPORTS_KEY,JSON.stringify(r.slice(0,50)));
}
function status(id,html,hidden=false){const e=$(id);e.innerHTML=html;e.classList.toggle('hidden',hidden)}
function summaryList(title,items){
  if(!Array.isArray(items)||!items.length)return '';
  return `<div class="metric-row"><b>${esc(title)}</b></div><ul>${items.map(x=>`<li>${esc(x)}</li>`).join('')}</ul>`;
}

$$('.tab-btn').forEach(b=>b.onclick=()=>{
  $$('.tab-btn').forEach(x=>x.classList.remove('active'));$$('.tab-content').forEach(x=>x.classList.remove('active'));
  b.classList.add('active');$('#'+b.dataset.tab).classList.add('active');
  if(b.dataset.tab==='tab-reports') renderReports();
});

async function currentTab(){
  const [tab]=await chrome.tabs.query({active:true,currentWindow:true});
  if(!tab) return;
  const url=tab.url||'';
  let label=tab.title||url;
  try{
    const u=new URL(url);
    if(/^https?:$/.test(u.protocol)) label=u.hostname;
  }catch{}
  $('#targetInput').value=label;
  $('#pageTitle').textContent=tab.title||'';
}
currentTab();
(async()=>{
  const data=await chrome.storage.local.get(['pendingImageAnalysis','pendingImageAnalysisError']);
  if(data.pendingImageAnalysis){
    const p=data.pendingImageAnalysis;
    await chrome.storage.local.remove('pendingImageAnalysis');
    $$('.tab-btn').forEach(x=>x.classList.remove('active'));$$('.tab-content').forEach(x=>x.classList.remove('active'));
    $('[data-tab="tab-image"]').classList.add('active');$('#tab-image').classList.add('active');
    renderImage(p.result,p.preview,p.source||'Web page image');
  }
  if(data.pendingImageAnalysisError){
    await chrome.storage.local.remove('pendingImageAnalysisError');
    status('#imageStatus',`<span class="score-bad">${esc(data.pendingImageAnalysisError)}</span>`);
  }
})();

$('#clearTargetBtn').onclick=()=>{$('#targetInput').value='';$('#pageTitle').textContent=''};
$('#scanBtn').onclick=async()=>{
  const target=$('#targetInput').value.trim();if(!target)return;
  status('#scanStatus','<div class="caption">Collecting website evidence and preparing the report...</div>');
  $('#scanResults').innerHTML='';
  try{
    const r=await fetch(API+'/api/scan',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({target})});
    const d=await r.json();if(!r.ok)throw Error(d.error||'Scan failed');
    const c=d.totalScore>=80?'score-good':d.totalScore>=50?'score-warn':'score-bad';
    const metric=(t,s,sm)=>`<div class="card"><div class="metric-row"><b>${esc(t)}</b><span>${s}/100</span></div><div class="progress-track"><div class="progress-fill" style="width:${s}%"></div></div><div class="metric-desc">${esc(sm)}</div></div>`;
    $('#scanResults').innerHTML=`<div class="card score-card"><span class="section-label">Domain Indicator Score</span><div class="score-display ${c}">${d.totalScore}</div><div class="score-label ${c}">${esc(d.verdict)}</div><div class="caption">${esc(d.domain)} · Higher scores mean more favorable observed indicators; not a safety guarantee.</div></div>`+
      metric('VirusTotal Threat Intel',d.metrics.virustotal.score,d.metrics.virustotal.summary)+
      metric('WHOIS / RDAP Domain Age',d.metrics.domainAge.score,d.metrics.domainAge.summary)+
      metric('DNS Configuration',d.metrics.dns.score,d.metrics.dns.summary)+
      metric('Scam / Phishing Indicators',d.metrics.scamRisk.score,d.metrics.scamRisk.summary);
    const g=d.summary||{};
    const summaryTitle=g.source==='Gemini interpretation'?'Gemini Interpretation':'Evidence-based Summary';
    $('#scanResults').innerHTML+=`<div class="card"><span class="section-label">${summaryTitle}</span><p>${esc(g.summary||'No summary was returned.')}</p><div class="metric-row"><b>What this score means</b></div><p>${esc(g.score_explanation||d.scoreExplanation||'The score is an indicator, not a probability or safety guarantee.')}</p>${g.provider_note?`<p class="caption">${esc(g.provider_note)}</p>`:''}${summaryList('Observations',g.observations)}${summaryList('Risk factors',g.risk_factors)}${summaryList('Evidence limitations',g.limitations)}${summaryList('Next steps',g.next_steps)}</div><div class="card action-row"><button id="saveScan" class="btn-primary">Save Report</button></div>`;
    $('#saveScan').onclick=()=>{save('website',d,{target:d.domain});$('#saveScan').textContent='Saved ✓';$('#saveScan').disabled=true};
    status('#scanStatus','',true);
  }catch(e){status('#scanStatus',`<span class="score-bad">${esc(e.message)}</span>`)}
};

function fileDataUrl(file){return new Promise((res,rej)=>{const x=new FileReader();x.onload=()=>res(x.result);x.onerror=rej;x.readAsDataURL(file)})}
async function analyzeFile(file,source='Upload'){
  status('#imageStatus','<div class="caption">Analyzing image...</div>');
  try{
    const fd=new FormData();fd.append('image',file);
    const r=await fetch(API+'/api/image',{method:'POST',body:fd});const d=await r.json();if(!r.ok)throw Error(d.error||'Image analysis failed');
    renderImage(d,await fileDataUrl(file),source);status('#imageStatus','',true);
  }catch(e){status('#imageStatus',`<span class="score-bad">${esc(e.message)}</span>`)}
}
function displayImageSource(source) {
  if (!source) return 'Web page image';

  try {
    const url = new URL(source);

    // Only show the useful part, never the huge query string.
    return url.hostname + (url.pathname !== '/' ? url.pathname : '');
  } catch {
    // For non-URL source text, keep it short.
    return source.length > 60
      ? source.substring(0, 57) + '...'
      : source;
  }
}
function renderImage(d,preview,source){
  const c=d.synthetic?'score-bad':'score-good';
  $('#imageResults').innerHTML=`<div class="card image-report-card"><span class="section-label">Image Report</span><span class="caption">${esc(displayImageSource(source))}</span>${preview?`<img class="report-thumb" src="${preview}">`:''}<div class="score-display ${c}">${d.synthetic?d.aiPercent:d.humanPercent}%</div><div class="score-label ${c}">${esc(d.verdict)}</div><div class="metric-row"><span>AI</span><b>${d.aiPercent}%</b></div><div class="progress-track"><div class="progress-fill fill-red" style="width:${d.aiPercent}%"></div></div><div class="metric-row"><span>Human</span><b>${d.humanPercent}%</b></div><div class="progress-track"><div class="progress-fill fill-green" style="width:${d.humanPercent}%"></div></div></div><div class="card action-row"><button id="saveImg" class="btn-primary">Save Report</button><button id="downloadImg" class="btn-secondary">Download PNG</button></div>`;
  $('#saveImg').onclick=()=>{save('image',d,{source,preview});$('#saveImg').textContent='Saved ✓';$('#saveImg').disabled=true};
  $('#downloadImg').onclick=()=>downloadPNG(d,preview,source);
}
function downloadPNG(d,preview,source){
  const canvas=document.createElement('canvas');canvas.width=900;canvas.height=preview?1080:760;const ctx=canvas.getContext('2d');
  ctx.fillStyle='#fff';ctx.fillRect(0,0,900,canvas.height);ctx.fillStyle='#202124';ctx.font='700 38px Arial';ctx.fillText('SECURE ST4CK · Image Report',48,68);ctx.fillStyle='#5f6368';ctx.font='22px Arial';ctx.fillText(source||'Image',48,105);
  let y=145;const finish=()=>{ctx.fillStyle=d.synthetic?'#d93025':'#188038';ctx.font='700 42px Arial';ctx.fillText(d.verdict,48,y+55);ctx.fillStyle='#202124';ctx.font='700 30px Arial';ctx.fillText(`AI: ${d.aiPercent}%`,48,y+110);ctx.fillText(`Human: ${d.humanPercent}%`,48,y+160);ctx.fillStyle='#e8eaed';ctx.fillRect(48,y+190,804,18);ctx.fillStyle='#d93025';ctx.fillRect(48,y+190,804*d.aiPercent/100,18);ctx.fillStyle='#e8eaed';ctx.fillRect(48,y+245,804,18);ctx.fillStyle='#188038';ctx.fillRect(48,y+245,804*d.humanPercent/100,18);const a=document.createElement('a');a.download='secure-st4ck-image-report.png';a.href=canvas.toDataURL();a.click()};
  if(preview){const img=new Image();img.onload=()=>{const ratio=Math.min(804/img.width,430/img.height);const w=img.width*ratio,h=img.height*ratio;ctx.drawImage(img,48,y,w,h);y+=h+45;finish()};img.onerror=finish;img.src=preview}else finish();
}
$('#imageFileInput').onchange=e=>e.target.files[0]&&analyzeFile(e.target.files[0]);
$('#analyzeUrlBtn').onclick=async()=>{const url=$('#imageUrlInput').value.trim();if(!url)return;status('#imageStatus','<div class="caption">Fetching image...</div>');try{const r=await fetch(API+'/api/image-url',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({url})});const d=await r.json();if(!r.ok)throw Error(d.error||'Image analysis failed');renderImage(d,url,url);status('#imageStatus','',true)}catch(e){status('#imageStatus',`<span class="score-bad">${esc(e.message)}</span>`)}};

$('#generateDorkBtn').onclick=async()=>{
  const keyword=$('#dorkKeyword').value.trim(),domain=$('#dorkDomain').value.trim();if(!keyword)return;
  $('#dorkList').innerHTML='<div class="card"><div class="caption">Generating scoped audit queries...</div></div>';
  try{const r=await fetch(API+'/api/dorks',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({keyword,domain})});const d=await r.json();if(!r.ok)throw Error(d.error||'Dork generation failed');$('#dorkList').innerHTML='';(d.queries||[]).forEach(q=>{const e=document.createElement('div');e.className='dork-item';e.innerHTML=`<strong>${esc(q.title)}</strong><div class="caption">${esc(q.description)}</div><code>${esc(q.query)}</code><div class="dork-actions"><button class="btn-secondary copy">Copy</button><button class="btn-primary open">Open in Google</button></div>`;e.querySelector('.copy').onclick=async x=>{await navigator.clipboard.writeText(q.query);x.target.textContent='Copied ✓'};e.querySelector('.open').onclick=()=>chrome.tabs.create({url:'https://www.google.com/search?q='+encodeURIComponent(q.query)});$('#dorkList').appendChild(e)})}catch(e){$('#dorkList').innerHTML=`<div class="card"><span class="score-bad">${esc(e.message)}</span></div>`}
};
$('#clearDorkBtn').onclick=()=>{$('#dorkKeyword').value='';$('#dorkDomain').value='';$('#dorkList').innerHTML=''};

function renderReports(){
  const rs=reports();const box=$('#savedReportsList');
  if(!rs.length){box.innerHTML='<div class="card empty-state">No saved reports yet.</div>';return}
  box.innerHTML=rs.map(r=>r.type==='website'
    ? `<div class="card saved-report"><div class="metric-row"><b>Website Report</b><span>${esc(new Date(r.createdAt).toLocaleString())}</span></div><div class="caption">${esc(r.meta.target)}</div><div class="saved-score">${esc(r.data.totalScore)}/100</div><div class="metric-desc">${esc(r.data.verdict)}</div><button class="btn-secondary del" data-id="${r.id}">Delete</button></div>`
    : `<div class="card saved-report"><div class="metric-row"><b>Image Report</b><span>${esc(new Date(r.createdAt).toLocaleString())}</span></div>${r.meta.preview?`<img class="saved-thumb" src="${r.meta.preview}">`:''}<div class="caption">${esc(r.meta.source)}</div><div class="metric-desc">AI ${esc(r.data.aiPercent)}% · Human ${esc(r.data.humanPercent)}%</div><button class="btn-secondary del" data-id="${r.id}">Delete</button></div>`
  ).join('');
  $$('.del').forEach(b=>b.onclick=()=>{localStorage.setItem(REPORTS_KEY,JSON.stringify(reports().filter(r=>r.id!==b.dataset.id)));renderReports()});
}
$('#clearReportsBtn').onclick=()=>{localStorage.removeItem(REPORTS_KEY);renderReports()};
renderReports();

chrome.runtime.onMessage.addListener(msg=>{
  if(msg.type==='image-analysis-ready'){
    $$('.tab-btn').forEach(x=>x.classList.remove('active'));$$('.tab-content').forEach(x=>x.classList.remove('active'));
    $('[data-tab="tab-image"]').classList.add('active');$('#tab-image').classList.add('active');
    if(msg.preview) renderImage(msg.result,msg.preview,msg.source||'Web page image');
  }
});
