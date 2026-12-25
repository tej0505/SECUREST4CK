const $ = (s) => document.querySelector(s);
const $$ = (s) => [...document.querySelectorAll(s)];
const REPORTS_KEY = 'secure_st4ck_saved_reports';

const escapeHtml = (v) => String(v ?? '')
  .replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;')
  .replaceAll('"','&quot;').replaceAll("'",'&#039;');

$$('.tab-btn').forEach(btn => btn.addEventListener('click', () => {
  $$('.tab-btn').forEach(b => b.classList.remove('active'));
  $$('.tab-content').forEach(c => c.classList.remove('active'));
  btn.classList.add('active');
  $('#' + btn.dataset.tab).classList.add('active');
  if (btn.dataset.tab === 'tab-reports') renderSavedReports();
}));

function status(id, html, hidden=false) {
  const el = $('#' + id);
  if (!el) return;
  el.innerHTML = html;
  el.classList.toggle('hidden', hidden);
}

function metricCard(title, score, summary) {
  const safeScore = Math.max(0, Math.min(100, Number(score) || 0));
  return `<div class="card">
    <div class="metric-row"><b>${escapeHtml(title)}</b><span>${safeScore}/100</span></div>
    <div class="progress-track"><div class="progress-fill" style="width:${safeScore}%"></div></div>
    <div class="metric-desc">${escapeHtml(summary)}</div>
  </div>`;
}

function summaryList(title, items) {
  if (!Array.isArray(items) || !items.length) return '';
  return `<div class="metric-row"><b>${escapeHtml(title)}</b></div>
    <ul>${items.map(item => `<li>${escapeHtml(item)}</li>`).join('')}</ul>`;
}

function saveReport(type, data, meta = {}) {
  const reports = JSON.parse(localStorage.getItem(REPORTS_KEY) || '[]');
  reports.unshift({
    id: crypto.randomUUID ? crypto.randomUUID() : String(Date.now()),
    type,
    createdAt: new Date().toISOString(),
    meta,
    data
  });
  localStorage.setItem(REPORTS_KEY, JSON.stringify(reports.slice(0, 50)));
}

function getReports() {
  try { return JSON.parse(localStorage.getItem(REPORTS_KEY) || '[]'); }
  catch { return []; }
}

async function scan() {
  const target = $('#targetInput').value.trim();
  if (!target) return;

  status('scanStatus', '<div class="caption">Collecting website evidence and preparing the report...</div>');
  $('#scanResults').innerHTML = '';

  try {
    const r = await fetch('/api/scan', {
      method:'POST',
      headers:{'Content-Type':'application/json'},
      body:JSON.stringify({target})
    });
    const data = await r.json();
    if (!r.ok) throw new Error(data.error || 'Scan failed');

    const colorClass = data.totalScore >= 80 ? 'score-good' :
      data.totalScore >= 50 ? 'score-warn' : 'score-bad';

    $('#scanResults').innerHTML =
      `<div class="card score-card">
        <span class="section-label">Domain Indicator Score</span>
        <div class="score-display ${colorClass}">${data.totalScore}</div>
        <div class="score-label ${colorClass}">${escapeHtml(data.verdict)}</div>
        <div class="caption">${escapeHtml(data.domain)} · Higher scores mean more favorable observed indicators; not a safety guarantee.</div>
      </div>` +
      metricCard('VirusTotal Threat Intel',data.metrics.virustotal.score,data.metrics.virustotal.summary) +
      metricCard('WHOIS / RDAP Domain Age',data.metrics.domainAge.score,data.metrics.domainAge.summary) +
      metricCard('DNS Configuration',data.metrics.dns.score,data.metrics.dns.summary) +
      metricCard('Scam / Phishing Indicators',data.metrics.scamRisk.score,data.metrics.scamRisk.summary);

    const g = data.summary || {};
    const summaryTitle = g.source === 'Gemini interpretation' ? 'Gemini Interpretation' : 'Evidence-based Summary';
    $('#scanResults').innerHTML += `<div class="card">
      <span class="section-label">${summaryTitle}</span>
      <p>${escapeHtml(g.summary || 'No summary was returned.')}</p>
      <div class="metric-row"><b>What this score means</b></div>
      <p>${escapeHtml(g.score_explanation || data.scoreExplanation || 'The score is an indicator, not a probability or safety guarantee.')}</p>
      ${g.provider_note ? `<p class="caption">${escapeHtml(g.provider_note)}</p>` : ''}
      ${summaryList('Observations', g.observations)}
      ${summaryList('Risk factors', g.risk_factors)}
      ${summaryList('Evidence limitations', g.limitations)}
      ${summaryList('Next steps', g.next_steps)}
    </div>`;

    $('#scanResults').innerHTML += `<div class="card action-row">
      <button id="saveScanBtn" class="btn-primary">Save Report</button>
    </div>`;
    $('#saveScanBtn').onclick = () => {
      saveReport('website', data, { target: data.domain });
      $('#saveScanBtn').textContent = 'Saved ✓';
      $('#saveScanBtn').disabled = true;
    };

    status('scanStatus','',true);
  } catch(e) {
    status('scanStatus',`<span class="score-bad">${escapeHtml(e.message)}</span>`);
  }
}
$('#scanBtn').onclick = scan;
$('#targetInput').addEventListener('keydown',e=>{if(e.key==='Enter')scan()});

function dataUrlFromFile(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(reader.result);
    reader.onerror = reject;
    reader.readAsDataURL(file);
  });
}

async function imageFile(file, source='Upload') {
  status('imageStatus','<div class="caption">Analyzing image...</div>');
  $('#imageResults').innerHTML='';
  const fd = new FormData();
  fd.append('image',file);

  try {
    const r=await fetch('/api/image',{method:'POST',body:fd});
    const d=await r.json();
    if(!r.ok) throw new Error(d.error||'Image analysis failed');
    const preview = await dataUrlFromFile(file);
    renderImage(d, preview, source);
    status('imageStatus','',true);
  } catch(e) {
    status('imageStatus',`<span class="score-bad">${escapeHtml(e.message)}</span>`);
  }
}

function renderImage(d, preview='', source='Image') {
  const dominant = d.synthetic ? d.aiPercent : d.humanPercent;
  const cls = d.synthetic ? 'score-bad' : 'score-good';
  $('#imageResults').innerHTML = `
    <div id="imageReportCard" class="card image-report-card">
      <div class="image-report-header">
        <span class="section-label">Image Report</span>
        <span class="caption">${escapeHtml(source)}</span>
      </div>
      ${preview ? `<img class="report-thumb" src="${preview}" alt="Analyzed image">` : ''}
      <div class="score-display ${cls}">${dominant}%</div>
      <div class="score-label ${cls}">${escapeHtml(d.verdict)}</div>
      <div class="image-bars">
        <div class="metric-row"><span>AI</span><b>${d.aiPercent}%</b></div>
        <div class="progress-track"><div class="progress-fill fill-red" style="width:${d.aiPercent}%"></div></div>
        <div class="metric-row"><span>Human</span><b>${d.humanPercent}%</b></div>
        <div class="progress-track"><div class="progress-fill fill-green" style="width:${d.humanPercent}%"></div></div>
      </div>
    </div>
    <div class="card action-row">
      <button id="saveImageBtn" class="btn-primary">Save Report</button>
      <button id="downloadImageBtn" class="btn-secondary">Download PNG</button>
    </div>`;

  $('#saveImageBtn').onclick = () => {
    saveReport('image', d, { source, preview });
    $('#saveImageBtn').textContent = 'Saved ✓';
    $('#saveImageBtn').disabled = true;
  };
  $('#downloadImageBtn').onclick = () => downloadImageReport(d, preview, source);
}

function downloadImageReport(d, preview, source) {
  const canvas = document.createElement('canvas');
  canvas.width = 900; canvas.height = preview ? 1080 : 760;
  const ctx = canvas.getContext('2d');
  ctx.fillStyle = '#ffffff'; ctx.fillRect(0,0,canvas.width,canvas.height);
  ctx.fillStyle = '#202124'; ctx.font = '700 38px Arial';
  ctx.fillText('SECURE ST4CK · Image Report', 48, 68);
  ctx.fillStyle = '#5f6368'; ctx.font = '22px Arial';
  ctx.fillText(source || 'Image', 48, 105);

  let y = 145;
  if (preview) {
    const img = new Image();
    img.onload = () => {
      const maxW=804, maxH=430, ratio=Math.min(maxW/img.width,maxH/img.height);
      const w=img.width*ratio, h=img.height*ratio;
      ctx.drawImage(img,48,y,w,h); y += h + 45; finish();
    };
    img.onerror = finish;
    img.src = preview;
  } else finish();

  function finish() {
    ctx.fillStyle = d.synthetic ? '#d93025' : '#188038';
    ctx.font = '700 46px Arial';
    ctx.fillText(d.verdict, 48, y+55);
    ctx.fillStyle = '#202124'; ctx.font = '700 30px Arial';
    ctx.fillText(`AI: ${d.aiPercent}%`,48,y+110);
    ctx.fillText(`Human: ${d.humanPercent}%`,48,y+160);
    ctx.fillStyle = '#e8eaed'; ctx.fillRect(48,y+190,804,18);
    ctx.fillStyle = '#d93025'; ctx.fillRect(48,y+190,804*d.aiPercent/100,18);
    ctx.fillStyle = '#e8eaed'; ctx.fillRect(48,y+245,804,18);
    ctx.fillStyle = '#188038'; ctx.fillRect(48,y+245,804*d.humanPercent/100,18);
    ctx.fillStyle = '#5f6368'; ctx.font = '18px Arial';
    ctx.fillText(new Date().toLocaleString(),48,y+300);
    const a=document.createElement('a');
    a.download='secure-st4ck-image-report.png';
    a.href=canvas.toDataURL('image/png');
    a.click();
  }
}

$('#imageFileInput').onchange=e=>{if(e.target.files[0])imageFile(e.target.files[0])};
$('#analyzeUrlBtn').onclick=async()=>{
  const url=$('#imageUrlInput').value.trim();
  if(!url)return;
  status('imageStatus','<div class="caption">Fetching image...</div>');
  try{
    const r=await fetch('/api/image-url',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({url})});
    const d=await r.json();
    if(!r.ok)throw new Error(d.error||'Image analysis failed');
    renderImage(d,url,url);
    status('imageStatus','',true)
  }catch(e){status('imageStatus',`<span class="score-bad">${escapeHtml(e.message)}</span>`)}
};

function renderDork(q){
  const item=document.createElement('div');
  item.className='dork-item';
  item.innerHTML=`<strong>${escapeHtml(q.title||'Audit Query')}</strong>
    <div class="caption">${escapeHtml(q.description||'Defensive audit query')}</div>
    <code>${escapeHtml(q.query)}</code>
    <div class="dork-actions"><button class="btn-secondary copy">Copy</button>
    <button class="btn-primary open">Open in Google</button></div>`;
  item.querySelector('.copy').onclick=async e=>{
    await navigator.clipboard.writeText(q.query);
    e.target.textContent='Copied ✓';
    setTimeout(()=>e.target.textContent='Copy',1000)
  };
  item.querySelector('.open').onclick=()=>window.open(
    'https://www.google.com/search?q='+encodeURIComponent(q.query),'_blank'
  );
  $('#dorkList').appendChild(item)
}

$('#generateDorkBtn').onclick=async()=>{
  const keyword=$('#dorkKeyword').value.trim(),domain=$('#dorkDomain').value.trim();
  if(!keyword){
    $('#dorkList').innerHTML='<div class="card"><span class="score-warn">Enter a keyword first.</span></div>';
    return
  }
  const b=$('#generateDorkBtn');
  b.disabled=true;b.textContent='Generating...';
  $('#dorkList').innerHTML='<div class="card"><div class="caption">Generating scoped audit queries...</div></div>';
  try{
    const r=await fetch('/api/dorks',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({keyword,domain})});
    const d=await r.json();
    if(!r.ok)throw new Error(d.error||'Dork generation failed');
    $('#dorkList').innerHTML='';(d.queries||[]).forEach(renderDork)
  }catch(e){
    $('#dorkList').innerHTML=`<div class="card"><span class="score-bad">${escapeHtml(e.message)}</span></div>`
  }finally{b.disabled=false;b.textContent='Generate with Gemini'}
};
$('#clearDorkBtn').onclick=()=>{$('#dorkKeyword').value='';$('#dorkDomain').value='';$('#dorkList').innerHTML=''};

function renderSavedReports() {
  const list = $('#savedReportsList');
  const reports = getReports();
  if (!reports.length) {
    list.innerHTML = '<div class="card empty-state">No saved reports yet.</div>';
    return;
  }
  list.innerHTML = reports.map(r => {
    const date = new Date(r.createdAt).toLocaleString();
    if (r.type === 'website') {
      return `<div class="card saved-report">
        <div class="metric-row"><b>Website Report</b><span>${escapeHtml(date)}</span></div>
        <div class="caption">${escapeHtml(r.meta?.target || r.data?.domain || '')}</div>
        <div class="saved-score">${escapeHtml(r.data?.totalScore ?? '')}/100</div>
        <div class="metric-desc">${escapeHtml(r.data?.verdict || '')}</div>
        <button class="btn-secondary delete-report" data-id="${r.id}">Delete</button>
      </div>`;
    }
    return `<div class="card saved-report">
      <div class="metric-row"><b>Image Report</b><span>${escapeHtml(date)}</span></div>
      ${r.meta?.preview ? `<img class="saved-thumb" src="${r.meta.preview}" alt="">` : ''}
      <div class="caption">${escapeHtml(r.meta?.source || 'Image')}</div>
      <div class="metric-desc">AI ${escapeHtml(r.data?.aiPercent)}% · Human ${escapeHtml(r.data?.humanPercent)}%</div>
      <button class="btn-secondary delete-report" data-id="${r.id}">Delete</button>
    </div>`;
  }).join('');

  $$('.delete-report').forEach(btn => btn.onclick = () => {
    const next = getReports().filter(r => r.id !== btn.dataset.id);
    localStorage.setItem(REPORTS_KEY, JSON.stringify(next));
    renderSavedReports();
  });
}

$('#clearReportsBtn').onclick = () => {
  if (!getReports().length) return;
  localStorage.removeItem(REPORTS_KEY);
  renderSavedReports();
};
renderSavedReports();
