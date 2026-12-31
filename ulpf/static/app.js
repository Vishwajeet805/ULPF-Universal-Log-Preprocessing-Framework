const $ = (id) => document.getElementById(id);
const state = { events: [], inspection: null, analysis: null, mappings: {}, currentDraft: null };
const targets = ["", "@timestamp", "event.action", "event.category", "event.type", "event.severity", "event.outcome", "source.ip", "source.port", "destination.ip", "destination.port", "network.transport", "network.application", "observer.vendor", "observer.product", "observer.name"];

function esc(value) {
  return String(value ?? "").replace(/[&<>'"]/g, (c) => ({'&':'&amp;','<':'&lt;','>':'&gt;',"'":'&#39;','"':'&quot;'}[c]));
}
function pretty(value) { return JSON.stringify(value, null, 2); }
function toast(message, error=false) {
  const el = $('toast'); el.textContent = message; el.classList.toggle('error', error); el.classList.add('show');
  clearTimeout(window.__toast); window.__toast = setTimeout(() => el.classList.remove('show'), 3200);
}
async function api(url, options={}, returnResponse=false) {
  const res = await fetch(url, {headers: {'Content-Type':'application/json', ...(options.headers || {})}, ...options});
  if (!res.ok) { let detail = `${res.status} ${res.statusText}`; try { detail = (await res.json()).detail || detail; } catch (_) {} if (Array.isArray(detail)) detail = detail.map(x => `${(x.loc || []).join('.')}: ${x.msg}`).join('; '); throw new Error(detail); }
  return returnResponse ? res : res.json();
}
function switchScreen(name) {
  document.querySelectorAll('.screen').forEach(el => el.classList.toggle('active', el.id === `screen-${name}`));
  document.querySelectorAll('.nav-item').forEach(el => el.classList.toggle('active', el.dataset.screen === name));
  $('screen-title').textContent = ({overview:'Overview', ingestion:'Ingestion', queue:'Ingestion Queue', collectors:'Live Collectors / SIEM', security:'Security / Forensics', explorer:'Unified Event Explorer', inspector:'Hero Event Inspector', registry:'Parser Registry', onboarding:'Unknown Event / Onboarding'})[name];
  if (name === 'overview') loadOverview();
  if (name === 'explorer') loadEvents();
  if (name === 'queue') refreshQueue();
  if (name === 'collectors') refreshCollectors();
  if (name === 'security') refreshSecurity();
  if (name === 'registry') { loadRegistry(); loadDrafts(); }
  if (name === 'onboarding') { loadUnknownState(); refreshAdvancedCandidates(); }
}

document.querySelectorAll('.nav-item').forEach(btn => btn.addEventListener('click', () => switchScreen(btn.dataset.screen)));

function bars(containerId, data) {
  const el = $(containerId); const entries = Object.entries(data || {}).sort((a,b)=>b[1]-a[1]);
  if (!entries.length) { el.className = 'bar-list empty-state'; el.textContent = 'No events yet.'; return; }
  const max = Math.max(...entries.map(x=>x[1])); el.className = 'bar-list';
  el.innerHTML = entries.map(([label,count]) => `<div class="bar-row"><label>${esc(label)}</label><div class="bar-track"><div class="bar-fill" style="width:${Math.max(6,(count/max)*100)}%"></div></div><b>${count}</b></div>`).join('');
}
async function loadOverview() {
  try {
    const d = await api('/api/v1/overview');
    $('m-total').textContent = d.total_events; $('m-parsed').textContent = d.parsed_events; $('m-failed').textContent = d.unknown_failed; $('m-plugins').textContent = d.active_plugins; $('m-pending-note').textContent = `${d.pending_events || 0} pending · raw events preserved`;
    if (d.latest_throughput) {
      $('m-throughput').textContent = `${d.latest_throughput.events_per_sec.toFixed(1)} ev/s`;
      $('m-throughput-note').textContent = `${d.latest_throughput.batch_size} event(s) · ${d.latest_throughput.elapsed_ms.toFixed(1)} ms · local measurement`;
    } else { $('m-throughput').textContent = '—'; $('m-throughput-note').textContent = 'Run an ingestion batch'; }
    if (d.published_benchmark?.events_per_sec != null) {
      $('m-benchmark').textContent = `${d.published_benchmark.events_per_sec.toFixed(1)} ev/s`;
      $('m-benchmark-note').textContent = `${d.published_benchmark.events} synthetic events · p95 ${d.published_benchmark.p95_ms.toFixed(1)} ms · ${(d.published_benchmark.failure_rate*100).toFixed(1)}% failures`;
    } else { $('m-benchmark').textContent = '—'; $('m-benchmark-note').textContent = 'Run scripts/benchmark.py'; }
    bars('vendor-bars', d.vendor_distribution); bars('action-bars', d.action_distribution);
  } catch (e) { toast(`Overview failed: ${e.message}`, true); }
}

async function loadDataset(id, switchToIngest=true) {
  const d = await api(`/api/v1/demo/datasets/${id}`); clearSelectedFile(); $('ingest-text').value = d.payload;
  if ($('unknown-payload') && id === 'unknown') $('unknown-payload').value = d.events[0] || d.payload;
  if (switchToIngest) switchScreen('ingestion');
  toast(`${d.label}: ${id} loaded`); return d;
}
document.querySelectorAll('[data-dataset]').forEach(btn => btn.addEventListener('click', () => loadDataset(btn.dataset.dataset).catch(e => toast(e.message, true))));
document.querySelectorAll('.button[data-screen-jump]').forEach(btn => btn.addEventListener('click', () => switchScreen(btn.dataset.screenJump)));
document.querySelectorAll('.vendor-source').forEach(btn => btn.addEventListener('click', () => {
  document.querySelectorAll('.vendor-source').forEach(item => {
    const selected = item === btn;
    item.classList.toggle('active', selected);
    item.setAttribute('aria-pressed', String(selected));
  });
  const label = $('network-source-label');
  if (label) label.textContent = btn.dataset.vendorSource.toUpperCase();
}));
$('judge-demo').addEventListener('click', async () => { try { await loadDataset('mixed'); } catch (e) { toast(e.message, true); } });

function renderProcessResults(items) {
  const el = $('processing-results');
  if (!items.length) { el.className='result-list empty-state'; el.textContent='No results.'; return; }
  const stored = items.filter(x=>x.status==='STORED').length; const q = items.length-stored;
  $('batch-summary').textContent = `${stored} stored · ${q} quarantined`;
  el.className='result-list'; el.innerHTML = items.map((x,i)=>`<div class="result-item"><strong class="${x.status==='STORED'?'status-stored':'status-quarantined'}">${esc(x.status)}</strong><span>${esc(x.plugin_id || x.reason || 'unknown')}</span><code>${esc(x.event_id || x.raw_event_id)}</code>${x.event_id?`<button class="button small inspect-result" data-event="${esc(x.event_id)}">Inspect</button>`:'<span></span>'}</div>`).join('');
  document.querySelectorAll('.inspect-result').forEach(btn => btn.addEventListener('click', ()=>openInspector(btn.dataset.event)));
}
let processing = false;
let selectedFile = null;
let queueSubmissionKey = null;
let fileSelectionVersion = 0;
function clearSelectedFile() {
  fileSelectionVersion++;
  selectedFile = null;
  queueSubmissionKey = null;
  $('file-selection-note').textContent = '';
}
$('ingest-text').addEventListener('input', clearSelectedFile);
async function processPayloads(mode) {
  if (processing) return;
  const text = $('ingest-text').value; if (!text.trim()) return toast('Paste or load log events first.', true);
  processing = true;
  $('process-paste').disabled = $('process-batch').disabled = $('queue-submit').disabled = true;
  try {
    let data;
    const file = selectedFile;
    if (file) {
      const res = await api(`/api/v1/ingest/file?split_lines=${mode === 'batch'}`,
        {method:'POST', headers:{'Content-Type':'application/octet-stream'}, body:file}, true);
      data = await res.json();
      if (selectedFile === file) $('file-selection-note').textContent = `Original file archived · ${res.headers.get('X-ULPF-File-ID')}`;
    }
    else if (mode === 'paste') data = [await api('/api/v1/ingest/paste', {method:'POST', body:JSON.stringify({payload:text})})];
    else { const payloads = text.split(/\r?\n/).filter(x=>x.trim()); data = await api('/api/v1/ingest/batch', {method:'POST', body:JSON.stringify({payloads})}); }
    renderProcessResults(data); await loadOverview(); toast(`Processed ${data.length} event(s). Exact raw copies preserved.`);
  } catch (e) { toast(`Processing failed: ${e.message}`, true); }
  finally { processing = false; $('process-paste').disabled = $('process-batch').disabled = false; $('queue-submit').disabled = !state.queueAvailable; }
}
$('process-paste').addEventListener('click', ()=>processPayloads('paste'));
$('process-batch').addEventListener('click', ()=>processPayloads('batch'));
$('file-input').addEventListener('change', async (e) => {
  const file = e.target.files[0]; if (!file) return;
  clearSelectedFile();
  const version = fileSelectionVersion;
  try {
    const health=await api('/health');
    if(file.size > health.security_limits.max_file_bytes) throw new Error('File exceeds configured size limit');
    const preview = new TextDecoder('utf-8', {fatal:true, ignoreBOM:true}).decode(await file.arrayBuffer());
    if (version !== fileSelectionVersion) return;
    selectedFile = file;
    $('ingest-text').value = preview;
    $('file-selection-note').textContent = `${file.name} · ${file.size} bytes · original bytes will be archived; editing switches to text ingestion.`;
    toast(`${file.name} loaded locally.`);
  } catch(err) { if (version === fileSelectionVersion) toast(err.message,true); }
  finally { e.target.value=''; }
});

// Queued ingestion is explicit; the original synchronous buttons keep their behavior.
let queueRequestOffset = 0, queueJobOffset = 0, queueSelected = null;
let queueRefreshing = false, queueRefreshWanted = false;
const REQUEST_PAGE = 20, JOB_PAGE = 50;
function makeIdempotencyKey() {
  return Array.from(window.crypto.getRandomValues(new Uint8Array(16)), x=>x.toString(16).padStart(2,'0')).join('');
}
$('queue-submit').addEventListener('click', async () => {
  if (processing || !state.queueAvailable) return;
  const text = $('ingest-text').value;
  if (!text.trim()) return toast('Paste or load log events first.', true);
  processing = true;
  $('queue-submit').disabled = $('process-paste').disabled = $('process-batch').disabled = true;
  const inputVersion = fileSelectionVersion, file = selectedFile;
  // Preserve key across failed network attempts for an unchanged input.
  const key = queueSubmissionKey || (queueSubmissionKey = makeIdempotencyKey());
  try {
    const receipt = file
      ? await api('/api/v2/queue/file?split_lines=true', {method:'POST',headers:{'Content-Type':'application/octet-stream','Idempotency-Key':key},body:file})
      : await api('/api/v2/queue/batch', {method:'POST',headers:{'Content-Type':'application/json','Idempotency-Key':key},
          body:JSON.stringify({payloads:text.split(/\r?\n/).filter(x=>x.trim())})});
    if (fileSelectionVersion === inputVersion) {
      queueSubmissionKey = null;
      if (file) $('file-selection-note').textContent = `Original file archived · ${receipt.file_id}`;
    }
    queueSelected = receipt.request_id; queueJobOffset = queueRequestOffset = 0;
    toast(`${receipt.event_count} durable receipt(s) accepted${receipt.idempotency_reused ? ' (existing request)' : ''}.`);
    switchScreen('queue');
  } catch(e) { toast(`Queue submission failed: ${e.message}`,true); }
  finally { processing = false; $('process-paste').disabled = $('process-batch').disabled = false; $('queue-submit').disabled = !state.queueAvailable; }
});
function selectQueueRequest(id) {
  queueSelected = id; queueJobOffset = 0; refreshQueue();
}
async function refreshQueue() {
  if (!$('screen-queue').classList.contains('active')) return;
  if (queueRefreshing) { queueRefreshWanted = true; return; }
  queueRefreshing = true;
  try {
    if (!state.queueAvailable) {
      const health = await api('/health'); state.queueAvailable = health.durable_queue === true;
      if (!state.queueAvailable) {
        $('queue-status-note').textContent = 'Durable queue requires the persistent local runtime. Use synchronous ingestion in the hosted demo.';
        return;
      }
      $('queue-submit').disabled = processing;
    }
    const requestOffset = queueRequestOffset, selected = queueSelected, jobOffset = queueJobOffset;
    const [stats,requests,jobs,detail] = await Promise.all([
      api('/api/v2/queue/stats'),
      api(`/api/v2/queue/requests?limit=${REQUEST_PAGE}&offset=${requestOffset}`),
      selected ? api(`/api/v2/queue/requests/${encodeURIComponent(selected)}/jobs?limit=${JOB_PAGE}&offset=${jobOffset}`) : Promise.resolve([]),
      selected ? api(`/api/v2/queue/requests/${encodeURIComponent(selected)}`) : Promise.resolve(null)
    ]);
    if (requestOffset !== queueRequestOffset || selected !== queueSelected || jobOffset !== queueJobOffset) return;
    $('queue-status-note').textContent = `${stats.live_workers} live worker(s) · ${stats.active_jobs} / ${stats.max_active_jobs} active jobs · ${stats.lease_seconds}s recovery lease`;
    for (const kind of ['pending','running','retry','completed','dead']) $('queue-'+kind).textContent = stats.counts[kind.toUpperCase()];
    $('queue-request-prev').disabled = requestOffset === 0;
    $('queue-request-next').disabled = requests.length < REQUEST_PAGE;
    $('queue-job-prev').disabled = jobOffset === 0 || !selected;
    $('queue-job-next').disabled = jobs.length < JOB_PAGE || !selected;
    $('queue-requests').innerHTML = requests.length ? requests.map(r=>{
      const pct = r.event_count ? Math.round(100*r.finished/r.event_count) : 0;
      return `<button class="queue-request ${r.request_id===selected?'selected':''}" data-request="${esc(r.request_id)}"><span><strong>${esc(r.source.toUpperCase())} · ${r.event_count} events</strong><small>${esc(r.request_id)}</small></span><span><strong>${esc(r.status)}</strong><small>${r.finished}/${r.event_count} finished · ${r.stored} stored · ${r.quarantined} quarantined</small></span><progress max="100" value="${pct}" aria-label="Request progress"></progress></button>`;
    }).join('') : '<div class="empty-state">No queued requests.</div>';
    $('queue-requests').querySelectorAll('[data-request]').forEach(btn=>btn.addEventListener('click',()=>selectQueueRequest(btn.dataset.request)));
    $('queue-selected').textContent = detail ? `${detail.request_id} · ${detail.status} · ${detail.finished}/${detail.event_count} finished` : 'Select a request to view jobs.';
    $('queue-jobs').innerHTML = jobs.length ? jobs.map(j=>{
      const replayable = j.status==='DEAD' || j.result_status==='QUARANTINED';
      return `<tr><td><code>${esc(j.raw_event_id)}</code></td><td><strong>${esc(j.status)}</strong></td><td>${j.attempts}/${j.max_attempts} · run ${j.generation+1}</td><td>${esc(j.last_error || j.quarantine_reason || j.result_status || '—')}</td><td>${j.event_id?`<button class="button small queue-inspect" data-event="${esc(j.event_id)}">Inspect</button>`:replayable?`<button class="button small queue-replay" data-job="${esc(j.job_id)}">Replay</button>`:'—'}</td></tr>`;
    }).join('') : '<tr><td colspan="5">No jobs on this page.</td></tr>';
    $('queue-jobs').querySelectorAll('.queue-inspect').forEach(btn=>btn.addEventListener('click',()=>openInspector(btn.dataset.event)));
    $('queue-jobs').querySelectorAll('.queue-replay').forEach(btn=>btn.addEventListener('click',async()=>{
      btn.disabled=true;
      try { await api(`/api/v2/queue/jobs/${encodeURIComponent(btn.dataset.job)}/replay`,{method:'POST',body:'{}'}); toast('Original receipt queued for replay.'); refreshQueue(); }
      catch(e) { toast(e.message,true); btn.disabled=false; }
    }));
  } catch(e) { $('queue-status-note').textContent = `Queue unavailable: ${e.message}`; }
  finally { queueRefreshing=false; if(queueRefreshWanted){queueRefreshWanted=false;refreshQueue();} }
}
$('queue-refresh').addEventListener('click', refreshQueue);
$('queue-request-prev').addEventListener('click',()=>{queueRequestOffset=Math.max(0,queueRequestOffset-REQUEST_PAGE);refreshQueue();});
$('queue-request-next').addEventListener('click',()=>{queueRequestOffset+=REQUEST_PAGE;refreshQueue();});
$('queue-job-prev').addEventListener('click',()=>{queueJobOffset=Math.max(0,queueJobOffset-JOB_PAGE);refreshQueue();});
$('queue-job-next').addEventListener('click',()=>{queueJobOffset+=JOB_PAGE;refreshQueue();});
setInterval(()=>{if(!document.hidden) refreshQueue();},1500);

function qs() {
  const params = new URLSearchParams();
  const pairs = [['search','f-search'],['action','f-action'],['vendor','f-vendor'],['source_ip','f-source'],['destination_ip','f-destination'],['protocol','f-protocol']];
  pairs.forEach(([key,id]) => { const v=$(id).value.trim(); if(v) params.set(key,v); }); params.set('limit','500'); return params.toString();
}
async function loadEvents() {
  try {
    const rows = await api(`/api/v1/events?${qs()}`); state.events = rows; $('event-count').textContent = `${rows.length} event${rows.length===1?'':'s'}`;
    const body = $('events-body'); body.innerHTML = rows.map(e => `<tr data-event="${esc(e.event_id)}" tabindex="0" aria-label="Inspect event ${esc(e.event_id)}"><td>${esc(e['@timestamp'])}</td><td>${esc(e.observer?.vendor)}</td><td>${esc(e.observer?.product)}</td><td>${esc(e.source?.ip || '—')}</td><td>${esc(e.destination?.ip || '—')}</td><td>${esc(e.destination?.port ?? '—')}</td><td>${esc(e.network?.transport || '—')}</td><td><span class="action-pill ${e.event?.action==='DENY'?'deny':''}">${esc(e.event?.action || '—')}</span></td><td>${esc(e.event?.category || '—')}</td><td>${esc(e.provenance?.parser_version || '—')}</td><td>${esc(e._status || 'STORED')}</td></tr>`).join('');
    $('events-empty').style.display = rows.length ? 'none' : 'block';
    body.querySelectorAll('tr[data-event]').forEach(tr => { tr.addEventListener('click', () => openInspector(tr.dataset.event)); tr.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); openInspector(tr.dataset.event); } }); });
  } catch (e) { toast(`Explorer failed: ${e.message}`, true); }
}
$('apply-filters').addEventListener('click', loadEvents);
$('clear-filters').addEventListener('click', () => { ['f-search','f-action','f-vendor','f-source','f-destination','f-protocol'].forEach(id=>$(id).value=''); loadEvents(); });

async function openInspector(eventId) {
  try {
    const d = await api(`/api/v1/events/${encodeURIComponent(eventId)}/inspect`); state.inspection=d;
    $('inspect-title').textContent = `${d.normalized.observer?.vendor || 'Unknown'} ${d.normalized.event?.action || ''} event`;
    $('inspect-subtitle').textContent = `${d.normalized.provenance?.parser_id} ${d.normalized.provenance?.parser_version} · mapping ${d.normalized.provenance?.mapping_version}`;
    $('inspect-event-id').textContent = `event_id: ${d.event_id}`; $('inspect-raw-id').textContent = `raw_event_id: ${d.raw_event_id}`;
    $('raw-hash').textContent = `SHA-256 ${d.raw.sha256.slice(0,12)}… · ${d.raw.integrity_ok ? 'MATCH' : 'MISMATCH'}${d.forensic_receipts ? ' · seals '+d.forensic_receipts.status : ''}`; $('parsed-plugin').textContent = `parser ${d.plugin_id}`; $('validation-status').textContent = `validation ${d.validation.status}`;
    const evidence = d.raw.file_evidence;
    $('file-evidence-panel').classList.toggle('hidden', !evidence);
    if (evidence) {
      $('file-evidence-info').textContent = `${evidence.file_id} · frame ${evidence.ordinal + 1} · bytes [${evidence.start_byte}, ${evidence.end_byte}) · ${evidence.integrity_ok ? 'MATCH' : 'MISMATCH'}`;
      $('file-evidence-hash').textContent = `SHA-256 ${evidence.file_sha256}`;
      $('file-evidence-download').classList.toggle('hidden', !evidence.integrity_ok);
      $('file-evidence-download').href = `/api/v1/evidence/files/${encodeURIComponent(evidence.file_id)}/content`;
    } else $('file-evidence-download').removeAttribute('href');
    $('raw-view').textContent = d.raw.payload; $('parsed-view').textContent = pretty(d.parsed); $('normalized-view').textContent = pretty(d.normalized); $('extensions-view').textContent = pretty(d.extensions || {});
    const trace = d.field_trace || {}; $('trace-body').innerHTML = Object.entries(trace).map(([target,v]) => `<tr><td>${esc(target)}</td><td>${esc(Array.isArray(v.source_field)?v.source_field.join(', '):(v.source_field || (v.default?'default':'—')))}</td><td>${esc(v.transform || v.cast || (v.default?'default':'—'))}</td></tr>`).join('') || '<tr><td colspan="3">No trace entries.</td></tr>';
    switchScreen('inspector');
  } catch (e) { toast(`Inspector failed: ${e.message}`, true); }
}

async function loadRegistry() {
  try {
    const plugins = await api('/api/v1/plugins'); const el=$('registry-grid');
    el.innerHTML = plugins.map(p=>`<article class="plugin-card"><div class="plugin-top"><div><h4>${esc(p.vendor)} · ${esc(p.product)}</h4><p>${esc(p.id)}</p><p class="version-label">v${esc(p.active_version)} ACTIVE</p></div><button class="toggle ${p.enabled?'on':''}" data-plugin="${esc(p.id)}" data-enabled="${p.enabled}" aria-label="Toggle ${esc(p.id)}"></button></div><div class="plugin-meta"><div><span>Format</span><strong>${esc(p.format)}</strong></div><div><span>Contract</span><strong>${esc(p.contract_status)}</strong></div><div><span>Detection</span><strong>${esc(p.detection_summary)}</strong></div><div><span>Fixtures</span><strong>${esc(p.fixture_count)} test log(s)</strong></div></div><div class="button-row"><button class="button small versions-btn" data-plugin="${esc(p.id)}" data-version-count="${p.version_count}">Versions (${p.version_count})</button></div></article>`).join('');
    el.querySelectorAll('.toggle').forEach(btn => btn.addEventListener('click', async () => { const enabled=btn.dataset.enabled!=='true'; try { await api(`/api/v1/plugins/${btn.dataset.plugin}/state`, {method:'PATCH', body:JSON.stringify({enabled})}); toast(`${btn.dataset.plugin} ${enabled?'enabled':'disabled'} for this runtime.`); loadRegistry(); loadOverview(); } catch(e){toast(e.message,true);} }));
    el.querySelectorAll('.versions-btn').forEach(btn => btn.addEventListener('click', async () => { try { await openVersionPanel(btn.dataset.plugin); } catch(e){toast(e.message,true);} }));
  } catch(e){toast(`Registry failed: ${e.message}`,true);}
}

function compareVersions(a, b) {
  const toParts = (version) => {
    const match = /^\d+\.\d+\.\d+$/.exec(String(version || ''));
    if (!match) return [0, 0, 0];
    return match[0].split('.').map(Number);
  };
  const pa = toParts(a);
  const pb = toParts(b);
  for (let i = 0; i < 3; i += 1) {
    if (pa[i] !== pb[i]) return pa[i] - pb[i];
  }
  return 0;
}

async function openVersionPanel(pluginId) {
  try {
    const data = await api(`/api/v1/plugins/${pluginId}/versions`);
    const versionsHtml = data.versions.map(v => `<div class="version-item"><div><strong>v${esc(v.version)}</strong>${v.active ? ' <span class="badge">ACTIVE</span>' : ''}${!v.active ? `<div style="margin-top:8px"><button class="button small activate-version-btn" data-plugin="${esc(pluginId)}" data-version="${esc(v.version)}">Activate</button></div>` : ''}</div></div>`).join('');
    const modal = document.createElement('div'); modal.className = 'modal-overlay'; modal.innerHTML = `<div class="modal-panel"><div class="modal-header"><h3>${esc(pluginId)} — Version History</h3><button class="button ghost" id="close-version-modal">×</button></div><div class="modal-body"><div class="versions-list">${versionsHtml}</div><div class="modal-section"><h4>Create New Version</h4><div class="form-group"><label>Bump type<select id="version-bump-type"><option value="patch">Patch (1.0.0 → 1.0.1)</option><option value="minor">Minor (1.0.0 → 1.1.0)</option><option value="major">Major (1.0.0 → 2.0.0)</option></select></label><label>Release notes<textarea id="version-release-notes" placeholder="Optional notes about this version" rows="2"></textarea></label></div><button id="create-version-btn" class="button primary" data-plugin="${esc(pluginId)}">Publish Version</button></div></div></div>`;
    document.body.appendChild(modal);
    modal.querySelector('#close-version-modal').addEventListener('click', () => modal.remove());
    modal.querySelectorAll('.activate-version-btn').forEach(btn => btn.addEventListener('click', async () => {
      try {
        const v = btn.dataset.version;
        const isRollback = compareVersions(data.active_version, v) > 0;
        await api(`/api/v1/plugins/${btn.dataset.plugin}/versions/${v}/${isRollback ? 'rollback' : 'activate'}`, {method:'POST', body:'{}'});
        toast(isRollback ? `Rolled back ${btn.dataset.plugin} to v${v}.` : `Activated ${btn.dataset.plugin} v${v}.`);
        modal.remove();
        loadRegistry();
        loadOverview();
      } catch (e) {
        toast(e.message, true);
      }
    }));
    modal.querySelector('#create-version-btn').addEventListener('click', async () => { try { const bumpType = $('version-bump-type').value; const releaseNotes = $('version-release-notes').value; const result = await api(`/api/v1/plugins/${pluginId}/versions`, {method:'POST', body:JSON.stringify({bump_type:bumpType, release_notes:releaseNotes})}); toast(`Version ${result.version} created and activated.`); modal.remove(); loadRegistry(); loadOverview(); } catch(e){toast(e.message,true);} });
  } catch(e){ throw new Error(`Failed to load versions: ${e.message}`); }
}

function mappingOptions(selected='') { return targets.map(t=>`<option value="${esc(t)}" ${t===selected?'selected':''}>${esc(t || '— do not map —')}</option>`).join(''); }
// liveLookup=true is used for rows the user adds by hand (the "Add row" button): as they type
// a source field name, we look it up in the most recently analyzed payload instead of leaving
// the observed-value column blank, matching what the auto-populated rows already show.
function addMappingRow(source='', value='', target='', liveLookup=false) {
  const tr=document.createElement('tr'); tr.innerHTML=`<td><input class="map-source" value="${esc(source)}" /></td><td><code class="map-value">${esc(String(value).slice(0,80))}</code></td><td><select class="map-target mapping-select">${mappingOptions(target)}</select></td><td><button class="icon-button remove-map">×</button></td>`;
  tr.querySelector('.remove-map').addEventListener('click',()=>tr.remove());
  if (liveLookup) {
    const sourceInput = tr.querySelector('.map-source');
    const valueCell = tr.querySelector('.map-value');
    const updateObservedValue = () => {
      const key = sourceInput.value.trim();
      const fields = state.analysis?.fields || {};
      if (!key) { valueCell.textContent = ''; valueCell.classList.remove('muted-note'); return; }
      if (Object.prototype.hasOwnProperty.call(fields, key)) {
        valueCell.textContent = String(fields[key]).slice(0, 80);
        valueCell.classList.remove('muted-note');
      } else {
        valueCell.textContent = 'Not found in sample.';
        valueCell.classList.add('muted-note');
      }
    };
    sourceInput.addEventListener('input', updateObservedValue);
  }
  $('mapping-body').appendChild(tr);
}
function collectMappings() { const out=Object.create(null); document.querySelectorAll('#mapping-body tr').forEach(tr=>{const s=tr.querySelector('.map-source').value.trim(); const t=tr.querySelector('.map-target').value.trim(); if(s&&t) out[s]=t;}); return out; }
async function analyzeUnknown() {
  const payload=$('unknown-payload').value; if(!payload.trim()) return toast('Paste or load an unknown payload.',true);
  try {
    const d=await api('/api/v1/onboarding/analyze',{method:'POST',body:JSON.stringify({payload})}); state.analysis=d;
    $('analysis-summary').className='analysis-summary'; $('analysis-summary').innerHTML=`<div><span class="badge">${esc(d.format_hint)}</span> <span class="badge subtle">${d.field_count} fields</span></div><div>${(d.structure_notes||[]).map(n=>`<span class="analysis-chip">${esc(n)}</span>`).join('')}</div>`;
    $('mapping-body').innerHTML=''; Object.entries(d.fields||{}).forEach(([k,v])=>addMappingRow(k,v,d.suggested_mappings?.[k] || ''));
    toast(`Detected ${d.field_count} candidate field(s) without activating a parser.`);
  } catch(e){toast(`Analysis failed: ${e.message}`,true);}
}
async function loadUnknownState() {
  try {
    const [q,drafts]=await Promise.all([api('/api/v1/quarantine?limit=8'),api('/api/v1/onboarding/drafts?limit=8')]); const items=[];
    q.forEach(x=>items.push(`<div class="result-item"><strong class="status-quarantined">${esc(x.reason)}</strong><span>quarantine</span><code>${esc(x.raw_event_id)}</code><button class="button small use-quarantine" data-payload="${encodeURIComponent(x.payload)}">Use</button></div>`));
    drafts.forEach(x=>items.push(`<div class="result-item"><strong>${esc(x.status)}</strong><span>${esc(x.plugin_id)}</span><code>${esc(x.draft_id)}</code><span></span></div>`));
    $('unknown-list').className=items.length?'result-list':'result-list empty-state'; $('unknown-list').innerHTML=items.join('') || 'No unknown events or drafts yet.';
    document.querySelectorAll('.use-quarantine').forEach(btn=>btn.addEventListener('click',()=>{$('unknown-payload').value=decodeURIComponent(btn.dataset.payload); analyzeUnknown();}));
  } catch(e){toast(e.message,true);}
}
async function runPreview(save=false) {
  const payload=$('unknown-payload').value; if(!payload.trim()) return toast('Unknown payload is empty.',true);
  const body={payload,mappings:collectMappings(),vendor:$('draft-vendor').value.trim()||'Unknown',product:$('draft-product').value.trim()||'Unknown',plugin_id:$('draft-plugin').value.trim()||'draft_plugin'};
  try {
    if(save){const d=await api('/api/v1/onboarding/drafts',{method:'POST',body:JSON.stringify(body)}); state.lastSavedDraft = d.draft_id; state.cachedDraft = {...body, ...d, analysis: d.analysis || state.analysis || {}}; toast(`Draft ${d.draft_id} saved. Auto-activated: ${d.auto_activated}.`); await loadUnknownState(); return;}
    const d=await api('/api/v1/onboarding/preview',{method:'POST',body:JSON.stringify(body)}); $('preview-json').textContent=pretty(d.normalized_preview); const ok=d.validation.ready_for_plugin_review; $('preview-status').textContent=ok?'Ready for review':'Needs mapping'; $('preview-status').className=`badge ${ok?'':'warning'}`; if(d.validation.missing_recommended_fields.length) toast(`Preview: missing ${d.validation.missing_recommended_fields.join(', ')}`); else if(d.validation.warnings.length) toast(d.validation.warnings.join('; '), true); else toast('Preview generated. Draft still requires human review.');
  } catch(e){toast(`Preview failed: ${e.message}`,true);}
}
$('load-unknown').addEventListener('click',async()=>{try{const d=await loadDataset('unknown',false);$('unknown-payload').value=d.events[0]||d.payload;analyzeUnknown();}catch(e){toast(e.message,true);}});
$('analyze-unknown').addEventListener('click',analyzeUnknown); $('add-mapping').addEventListener('click',()=>addMappingRow('','','',true)); $('preview-mapping').addEventListener('click',()=>runPreview(false)); $('save-draft').addEventListener('click',()=>runPreview(true));

// ---- Registry: Unknown / Draft Parsers queue + review + test + register ----
async function loadDrafts() {
  try {
    const drafts = await api('/api/v1/onboarding/drafts?limit=20');
    const pending = drafts.filter(d => d.status !== 'REGISTERED');
    if (state.temporary && state.cachedDraft && !drafts.some(d => d.draft_id === state.cachedDraft.draft_id)) pending.unshift(state.cachedDraft);
    if (state.temporary && state.lastSavedDraft && !drafts.some(d => d.draft_id === state.lastSavedDraft)) {
      $('drafts-empty').textContent = 'The saved draft is unavailable in this runtime. Return to onboarding and recreate it, or use the offline app.';
    } else { $('drafts-empty').textContent = 'No drafts waiting for review — onboard an unknown log to start one.'; }
    const el = $('drafts-grid');
    $('drafts-empty').style.display = pending.length ? 'none' : 'block';
    el.innerHTML = pending.map(d => `<article class="plugin-card draft-card"><div class="plugin-top"><div><h4>${esc(d.vendor)} · ${esc(d.product)}</h4><p>${esc(d.plugin_id)}</p></div><span class="badge warning">${esc(d.status.replace(/_/g,' '))}</span></div><div class="button-row"><button class="button small review-draft" data-draft="${esc(d.draft_id)}">Review &amp; register</button></div></article>`).join('');
    el.querySelectorAll('.review-draft').forEach(btn => btn.addEventListener('click', () => openDraftReview(btn.dataset.draft)));
  } catch (e) { toast(`Drafts failed: ${e.message}`, true); }
}
$('add-parser').addEventListener('click', () => switchScreen('onboarding'));

function currentDetectionRules() {
  const markers = $('draft-detection-all').value.split(',').map(s => s.trim()).filter(Boolean);
  return { confidence: 0.75, rules: { all_contains: markers } };
}

async function openDraftReview(draftId) {
  try {
    const cached = state.temporary && state.cachedDraft?.draft_id === draftId ? state.cachedDraft : null;
    const d = cached || await api(`/api/v1/onboarding/drafts/${draftId}`);
    state.currentDraft = d;
    $('draft-review-title').textContent = `${d.vendor} · ${d.product} — ${d.plugin_id}`;
    const fields = d.analysis.fields || {};
    $('draft-mapping-body').innerHTML = Object.entries(d.mappings).map(([s,t]) => `<tr><td>${esc(s)}</td><td><code>${esc(String(fields[s] ?? 'Not found in sample.')).slice(0,60)}</code></td><td>${esc(t)}</td></tr>`).join('') || '<tr><td colspan="3">No mappings were saved with this draft.</td></tr>';
    const markers = (d.analysis.suggested_detection?.rules?.all_contains) || [];
    $('draft-detection-all').value = markers.join(', ');
    $('draft-test-payload').value = '';
    $('draft-test-result').textContent = 'Paste another raw log above and run a test to see whether these rules match it and how it would map.';
    $('draft-review-panel').classList.remove('hidden');
    $('draft-review-panel').scrollIntoView({behavior:'smooth', block:'start'});
  } catch (e) { toast(`Review failed: ${e.message}`, true); }
}
$('close-draft-review').addEventListener('click', () => $('draft-review-panel').classList.add('hidden'));

$('draft-test-btn').addEventListener('click', async () => {
  const draft = state.currentDraft; if (!draft) return;
  const payload = $('draft-test-payload').value;
  if (!payload.trim()) return toast('Paste a log to test the draft against.', true);
  try {
    const body = { payload, detection_rules: currentDetectionRules() };
    const hostedBody = state.temporary ? {...body, draft: {payload:draft.payload,mappings:draft.mappings,vendor:draft.vendor,product:draft.product,plugin_id:draft.plugin_id}} : body;
    const d = await api(state.temporary ? '/api/v1/onboarding/demo/test' : `/api/v1/onboarding/drafts/${draft.draft_id}/test`, {method:'POST', body: JSON.stringify(hostedBody)});
    const verdict = !d.detection.matched ? 'NO MATCH — detection rules need adjusting' : d.validation.ready_for_plugin_review ? 'MATCH — mapping also valid' : 'MATCH — mapping needs correction';
    $('draft-test-result').textContent = `${verdict}\n${(d.validation.warnings || []).join('\n')}\n\n${pretty(d.normalized_preview)}`;
  } catch (e) { toast(`Test failed: ${e.message}`, true); }
});

$('draft-register-btn').addEventListener('click', async () => {
  const draft = state.currentDraft; if (!draft) return;
  if ($('draft-register-btn').disabled) return;
  $('draft-register-btn').disabled = true;
  try {
    const body = { detection_rules: currentDetectionRules(), fixtures: $('draft-test-payload').value.trim() ? [$('draft-test-payload').value] : [] };
    if (state.temporary) {
      const result = await api('/api/v1/onboarding/demo/register-and-verify', {method:'POST', body: JSON.stringify({...body, draft_id:draft.draft_id,draft:{payload:draft.payload,mappings:draft.mappings,vendor:draft.vendor,product:draft.product,plugin_id:draft.plugin_id}})});
      if (state.cachedDraft?.draft_id === draft.draft_id) { state.cachedDraft = null; state.lastSavedDraft = null; }
      toast(result.verified ? `${result.plugin.id} registered and verified in this request. Temporary only.` : 'Registered, but verification did not select the new parser.', !result.verified);
    } else {
      const d = await api(`/api/v1/onboarding/drafts/${draft.draft_id}/register`, {method:'POST', body: JSON.stringify(body)});
      toast(`${d.id} registered — now live in the active registry, no restart needed.`);
    }
    $('draft-review-panel').classList.add('hidden');
    loadRegistry(); loadDrafts(); loadOverview();
  } catch (e) { toast(`Register failed: ${e.message}`, true); }
  finally { $('draft-register-btn').disabled = false; }
});

loadOverview();

async function loadRuntimeNotice() {
  try {
    const health = await api('/health');
    state.temporary = health.temporary_state === true;
    state.queueAvailable = health.durable_queue === true;
    $('queue-submit').disabled = !state.queueAvailable || processing;
    if (state.temporary) {
      const notice = $('runtime-notice');
      notice.textContent = 'Hosted demo: events, drafts and custom parsers are temporary. They may disappear between requests, on cold starts or redeployments. Use synthetic logs only; use the offline application for permanent storage.';
      notice.hidden = false;
    }
  } catch (_) { /* Health failures are surfaced by the existing dashboard requests. */ }
}
loadRuntimeNotice();

// Phase 4: immutable saved review, never activate based on discovery alone.
let advancedReview = null, advancedSaved = null;
const advLines = id => $(id).value.split(/\r?\n/).filter(line => line.trim());
function advSpec() {
  return {plugin_id:$('advanced-plugin').value.trim(),vendor:$('advanced-vendor').value.trim(),
    product:$('advanced-product').value.trim(), identity_key:$('advanced-identity').value,
    training:advLines('advanced-training'),holdout:advLines('advanced-holdout'),
    negatives:advLines('advanced-negatives'),mappings:JSON.parse($('advanced-mappings').value)};
}
function advPost(path, body) {
  return api('/api/v2/onboarding/'+path,{method:'POST',body:JSON.stringify(body)});
}
function invalidateAdvancedPreview() {
  advancedReview=null; $('advanced-save').disabled=true;
}
for (const id of ['advanced-plugin','advanced-vendor','advanced-product','advanced-training','advanced-holdout','advanced-negatives','advanced-identity','advanced-mappings']) {
  $(id).addEventListener('input',invalidateAdvancedPreview);
  $(id).addEventListener('change',invalidateAdvancedPreview);
}
$('advanced-discover').addEventListener('click',async ()=>{
  invalidateAdvancedPreview();
  try {
    const d=await advPost('discover',{samples:advLines('advanced-training')});
    $('advanced-discovery').textContent=pretty({templates:d.templates,identity_candidates:d.identity_candidates,
      mapping_evidence:d.mapping_evidence,mapping_conflicts:d.mapping_conflicts,missing_required_targets:d.missing_required_targets,note:d.note});
    $('advanced-identity').replaceChildren(new Option('Select source identity',''));
    for(const item of d.identity_candidates) $('advanced-identity').add(new Option(item.key+' = '+item.value,item.key));
    if(d.identity_candidates.length===1) $('advanced-identity').value=d.identity_candidates[0].key;
    $('advanced-mappings').value=pretty(d.suggested_mappings);
    toast('Discovery complete: '+d.templates.length+' template(s). No parser activated.');
  } catch(e) { toast(e.message,true); }
});
$('advanced-validate').addEventListener('click',async ()=>{
  invalidateAdvancedPreview();
  try {
    const spec=advSpec();
    const d=await advPost('candidates/preview',spec);
    $('advanced-preview').textContent=pretty(d);
    if(JSON.stringify(spec)===JSON.stringify(advSpec()) && d.ready_for_review) {
      advancedReview=JSON.stringify(spec);$('advanced-save').disabled=!!state.temporary;
    }
  } catch(e) {toast(e.message,true);}
});
async function refreshAdvancedCandidates() {
  if(state.temporary) return;
  try {
    const rows=await api('/api/v2/onboarding/candidates');
    const selected=$('advanced-candidates').value;
    $('advanced-candidates').replaceChildren(new Option('Select saved candidate',''));
    for(const row of rows) $('advanced-candidates').add(new Option(row.plugin_id+' · '+row.status,row.candidate_id));
    if(rows.some(r=>r.candidate_id===selected)) $('advanced-candidates').value=selected;
  } catch(e) {toast(e.message,true);}
}
function showAdvancedSaved(data) {
  advancedSaved=data;
  $('advanced-review').textContent=pretty({candidate_id:data.candidate_id,status:data.status,spec:data.spec,review:data.review});
  $('advanced-status').textContent=data.status;
  $('advanced-confirm').checked=false;
  $('advanced-confirm').disabled=data.status!=='DRAFT_REVIEW_REQUIRED';
  $('advanced-approve').disabled=true;
}
$('advanced-save').addEventListener('click',async ()=>{
  try {
    const spec=advSpec();
    if(JSON.stringify(spec)!==advancedReview) throw new Error('Validate the current inputs first.');
    invalidateAdvancedPreview();
    const data=await advPost('candidates',spec);
    await refreshAdvancedCandidates();$('advanced-candidates').value=data.candidate_id;showAdvancedSaved(data);
  } catch(e) {toast(e.message,true);}
});
$('advanced-candidates').addEventListener('change',()=>{
  advancedSaved=null;$('advanced-confirm').checked=false;$('advanced-confirm').disabled=true;
  $('advanced-approve').disabled=true;$('advanced-review').textContent='Load the selected saved review.';
});
$('advanced-load').addEventListener('click',async ()=>{
  try {
    const id=$('advanced-candidates').value;
    if(!id) throw new Error('Select a candidate.');
    const data=await api('/api/v2/onboarding/candidates/'+encodeURIComponent(id));
    if($('advanced-candidates').value===id) showAdvancedSaved(data);
  } catch(e) {toast(e.message,true);}
});
$('advanced-confirm').addEventListener('change',()=>{
  $('advanced-approve').disabled=!($('advanced-confirm').checked && advancedSaved?.status==='DRAFT_REVIEW_REQUIRED');
});
$('advanced-approve').addEventListener('click',async ()=>{
  if(!advancedSaved || !$('advanced-confirm').checked) return;
  const saved=advancedSaved;
  $('advanced-approve').disabled=true;$('advanced-confirm').disabled=true;
  try {
    await advPost('candidates/'+encodeURIComponent(saved.candidate_id)+'/approve',{approved:true,spec_fingerprint:saved.review.spec_fingerprint});
    await refreshAdvancedCandidates();
    const current=await api('/api/v2/onboarding/candidates/'+encodeURIComponent(saved.candidate_id));
    if(advancedSaved===saved) showAdvancedSaved(current);
    toast('Parser registered after explicit human approval.');
  } catch(e) {toast(e.message,true);$('advanced-confirm').disabled=false;$('advanced-confirm').checked=false;}
});

$('advanced-demo').addEventListener('click',async ()=>{
  try {
    const d=await api('/api/v2/onboarding/demo');
    $('advanced-plugin').value=d.plugin_id;$('advanced-vendor').value=d.vendor;$('advanced-product').value=d.product;
    for(const group of ['training','holdout','negatives']) $('advanced-'+group).value=d[group].join('\n');
    invalidateAdvancedPreview();
    $('advanced-discover').click();
  } catch(e) {toast(e.message,true);}
});

let collectorRefreshing=false, siemPreview=null;
async function refreshCollectors() {
  if (!$('screen-collectors').classList.contains('active') || collectorRefreshing) return;
  collectorRefreshing=true;
  try {
    const [data,siem]=await Promise.all([api('/api/v2/collectors'),api('/api/v2/siem/status')]);
    $('collector-status').textContent=data.available ? 'Persistent local runtime · '+data.collectors.length+' collector(s) · '+(data.remote_bind_enabled?'Explicit remote bind enabled':'Loopback only') : 'Live collectors require the persistent offline runtime.';
    $('collector-root').textContent='Input directory: '+(data.file_root || 'not available');
    $('collector-list').innerHTML=data.collectors.map(c=>`<article class="collector-card">
      <div class="panel-head"><div><h3>${esc(c.collector_id)}</h3><p class="evidence-note">${esc(c.kind.toUpperCase())} · ${esc(c.relative_path || (c.address+':'+c.port))}</p></div><span class="badge">${esc(c.state)}</span></div>
      <div class="collector-metrics"><div><small>Durable accepted</small><strong>${c.accepted}</strong></div><div><small>Rejected</small><strong>${c.rejected}</strong></div><div><small>Backpressure</small><strong>${c.backpressure}</strong></div><div><small>UDP queue drops</small><strong>${c.udp_dropped}</strong></div></div>
      <p class="evidence-note">Connections: ${c.active_connections} · Rejected connections: ${c.connections_rejected} · Incomplete frames: ${c.incomplete_frames} ${c.offset==null?'':'· Checkpoint: '+c.offset} ${c.last_error?'· '+esc(c.last_error):''}</p>
      <div class="button-row"><button class="button small collector-receipt-btn" data-id="${esc(c.collector_id)}">Receipts</button><button class="button small collector-stop-btn" data-id="${esc(c.collector_id)}" ${['RUNNING','STOPPING'].includes(c.state)?'':'disabled'}>Stop</button></div></article>`).join('') || 'No collectors started.';
    $('siem-status').textContent=siem.available ? 'Outbox: '+siem.outbox+' · Latest cursor: '+siem.latest_cursor+' · Spools: '+(siem.spools.map(x=>x.target+'='+x.cursor).join(', ')||'none') : 'Available in persistent offline runtime only.';
    for(const id of ['collector-start-network','collector-start-file','siem-pull','siem-spool']) $(id).disabled=!data.available;
  } catch(e) { $('collector-status').textContent='Status unavailable: '+e.message; }
  finally { collectorRefreshing=false; }
}
$('collector-refresh').onclick=refreshCollectors;
$('collector-start-network').onclick=async ()=>{
  try {
    const c=await api('/api/v2/collectors/network',{method:'POST',body:JSON.stringify({
      collector_id:$('collector-id').value,kind:$('collector-kind').value,host:$('collector-host').value,
      port:Number($('collector-port').value),framing:$('collector-framing').value})});
    toast('Listener started on '+c.address+':'+c.port);refreshCollectors();
  } catch(e){toast(e.message,true);}
};
$('collector-start-file').onclick=async ()=>{
  try {
    await api('/api/v2/collectors/file',{method:'POST',body:JSON.stringify({collector_id:$('file-collector-id').value,
      path:$('file-collector-path').value,reset_checkpoint:$('file-collector-reset').checked})});
    $('file-collector-reset').checked=false;toast('File monitoring started');refreshCollectors();
  } catch(e){toast(e.message,true);}
};
$('collector-list').onclick=async e=>{
  const id=e.target.dataset.id;if(!id)return;
  try{
    if(e.target.classList.contains('collector-stop-btn')){
      await api('/api/v2/collectors/'+encodeURIComponent(id)+'/stop',{method:'POST'});refreshCollectors();
    } else if(e.target.classList.contains('collector-receipt-btn')){
      const rows=await api('/api/v2/collectors/'+encodeURIComponent(id)+'/receipts');
      $('collector-receipts').textContent=pretty(rows);
    }
  }catch(err){toast(err.message,true);}
};
$('siem-pull').onclick=async ()=>{
  try {
    const target=$('siem-target').value, after=Number($('siem-cursor').value);
    const res=await api('/api/v2/siem/pull/'+target+'?after='+encodeURIComponent(after)+'&limit=100',{},true);
    const body=await res.text(),next=res.headers.get('X-ULPF-Next-Cursor');
    siemPreview={target,after,next,body};
    $('siem-download').disabled=false;
    $('siem-result').textContent='Count: '+res.headers.get('X-ULPF-Count')+' · Next cursor: '+next+' · More: '+res.headers.get('X-ULPF-Has-More')+'\n'+body.slice(0,16000);
    // Preview does not advance the operator's cursor; downloading applies the next cursor.
  }catch(e){siemPreview=null;$('siem-download').disabled=true;toast(e.message,true);}
};
for(const id of ['siem-target','siem-cursor']) $(id).addEventListener('input',()=>{siemPreview=null;$('siem-download').disabled=true;});
$('siem-download').onclick=()=>{
  if(!siemPreview)return;
  const url=URL.createObjectURL(new Blob([siemPreview.body],{type:'application/x-ndjson'}));
  const a=document.createElement('a');a.href=url;a.download='ulpf-'+siemPreview.target+'-'+siemPreview.after+'-'+siemPreview.next+'.ndjson';a.click();
  setTimeout(()=>URL.revokeObjectURL(url),1000);
  $('siem-cursor').value=siemPreview.next;siemPreview=null;$('siem-download').disabled=true;
};
$('siem-spool').onclick=async ()=>{
  try{
    const data=await api('/api/v2/siem/spool/'+$('siem-target').value,{method:'POST'});
    $('siem-result').textContent=pretty(data);refreshCollectors();
  }catch(e){toast(e.message,true);}
};
setInterval(refreshCollectors,2000);

$('collector-kind').addEventListener('change',()=>{if($('collector-kind').value==='tls')$('collector-framing').value='octet';});
function downloadSecurityJSON(data,name){
  const url=URL.createObjectURL(new Blob([pretty(data)],{type:'application/json'}));
  const a=document.createElement('a');a.href=url;a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
}
async function refreshSecurity(){
  try{
    const session=await api('/api/v3/security/session');
    $('security-role').textContent=session.actor+' · '+session.role;
    $('security-mode').textContent=session.mode==='legacy-local'?'Local prototype: authentication not configured. Configure an offline RBAC directory for protected operation.':session.mode+' access mode';
    const available=session.forensics_available&&['admin','auditor'].includes(session.role);
    for(const id of ['forensic-verify','forensic-anchor','forensic-anchor-file','retention-review','retention-archive'])$(id).disabled=!available;
    for(const id of ['retention-save','hold-create','hold-release'])$(id).disabled=!available||session.role!=='admin';
    if(available){
      const [status,policy]=await Promise.all([api('/api/v3/forensics/status'),api('/api/v3/retention/policy')]);
      $('forensic-result').textContent=pretty(status);
      $('retention-days').value=policy.days;
    }else $('forensic-result').textContent='Not available for this role or runtime.';
  }catch(e){toast(e.message,true);}
}
$('forensic-verify').onclick=async()=>{try{$('forensic-result').textContent=pretty(await api('/api/v3/forensics/verify'));}catch(e){toast(e.message,true);}};
$('forensic-anchor').onclick=async()=>{try{downloadSecurityJSON(await api('/api/v3/forensics/checkpoint'),'ulpf-checkpoint.json');}catch(e){toast(e.message,true);}};
$('forensic-anchor-file').onchange=async()=>{try{const f=$('forensic-anchor-file').files[0];if(!f)return;if(f.size>16384)throw new Error('Checkpoint too large');$('forensic-result').textContent=pretty(await api('/api/v3/forensics/checkpoint/verify',{method:'POST',body:JSON.stringify(JSON.parse(await f.text()))}));}catch(e){toast(e.message,true);}finally{$('forensic-anchor-file').value='';}};
$('retention-save').onclick=async()=>{try{$('retention-result').textContent=pretty(await api('/api/v3/retention/policy',{method:'POST',body:JSON.stringify({days:Number($('retention-days').value)})}));}catch(e){toast(e.message,true);}};
async function updateHold(release){try{$('retention-result').textContent=pretty(await api('/api/v3/retention/hold',{method:'POST',body:JSON.stringify({kind:$('hold-kind').value,record_id:$('hold-id').value,reason:$('hold-reason').value,release})}));}catch(e){toast(e.message,true);}}
$('hold-create').onclick=()=>updateHold(false);
$('hold-release').onclick=()=>updateHold(true);
$('retention-review').onclick=async()=>{try{$('retention-result').textContent=pretty(await api('/api/v3/retention/review'));}catch(e){toast(e.message,true);}};
$('retention-archive').onclick=async()=>{try{downloadSecurityJSON(await api('/api/v3/retention/archive'),'ulpf-retention-archive.json');}catch(e){toast(e.message,true);}};
