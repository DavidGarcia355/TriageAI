/* =====================================================
   TriageAI — Main Frontend Logic
   ===================================================== */

'use strict';

// ---- State ----
let allAlerts = [];
let filterText = '';
let refreshTimer = null;
const REFRESH_INTERVAL = 30_000; // 30 seconds

// ---- DOM refs ----
const alertFeed       = document.getElementById('alert-feed');
const incidentList    = document.getElementById('incident-list');
const agentListEl     = document.getElementById('agent-list');
const navRiskBadge    = document.getElementById('nav-risk-badge');
const navAgentsCount  = document.getElementById('nav-agents-count');
const navAlertsCount  = document.getElementById('nav-alerts-count');
const connStatus      = document.getElementById('connection-status');
const queryInput      = document.getElementById('query-input');
const queryOutput     = document.getElementById('query-output');
const btnQuery        = document.getElementById('btn-query');
const triageModal     = document.getElementById('triage-modal');
const modalBody       = document.getElementById('modal-body');
const modalClose      = document.getElementById('modal-close');
const alertFilterInput = document.getElementById('alert-filter');

// ---- Severity helpers ----
function levelToSeverity(level) {
  const l = parseInt(level, 10);
  if (l >= 13) return 'Critical';
  if (l >= 9)  return 'High';
  if (l >= 5)  return 'Medium';
  return 'Low';
}

function sevClass(sev) {
  const map = { Critical: 'sev-critical', High: 'sev-high', Medium: 'sev-medium', Low: 'sev-low' };
  return map[sev] || 'sev-low';
}

function riskClass(score) {
  if (score >= 75) return 'risk-critical';
  if (score >= 50) return 'risk-high';
  if (score >= 25) return 'risk-medium';
  return 'risk-low';
}

function formatTs(ts) {
  if (!ts) return '--';
  try {
    const d = new Date(ts);
    return d.toLocaleTimeString('en-US', { hour12: false }) + ' ' +
           d.toLocaleDateString('en-US', { month: '2-digit', day: '2-digit' });
  } catch { return ts.slice(0, 16); }
}

// ---- Connection indicator ----
function setConnStatus(ok) {
  connStatus.className = 'conn-status ' + (ok ? 'conn-ok' : 'conn-error');
}

// ---- API helpers ----
async function apiFetch(url, options = {}) {
  const resp = await fetch(url, options);
  if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
  return resp.json();
}

// ---- Alert Feed ----
function renderAlerts(alerts) {
  if (!alerts.length) {
    alertFeed.innerHTML = '<div class="loading-placeholder"><span class="muted">No alerts found.</span></div>';
    return;
  }

  const existingIds = new Set(
    [...alertFeed.querySelectorAll('.alert-item')].map(el => el.dataset.id)
  );

  const frag = document.createDocumentFragment();
  for (const a of alerts) {
    const rule   = a.rule   || {};
    const agent  = a.agent  || {};
    const id     = String(a.id || '');
    const sev    = levelToSeverity(rule.level);
    const isNew  = !existingIds.has(id);
    const desc   = rule.description || 'Unknown Rule';
    const ts     = formatTs(a.timestamp);

    const item = document.createElement('div');
    item.className = 'alert-item' + (isNew ? ' new-alert' : '');
    item.dataset.id = id;
    item.dataset.search = (desc + ' ' + (agent.name || '') + ' ' + id).toLowerCase();

    item.innerHTML = `
      <div class="alert-sev">
        <span class="sev-badge ${sevClass(sev)}">${sev.toUpperCase()}</span>
      </div>
      <div class="alert-desc" title="${escHtml(desc)}">${escHtml(desc)}</div>
      <div class="alert-actions">
        <button class="btn-triage" data-id="${escHtml(id)}" data-loaded="false">TRIAGE</button>
      </div>
      <div></div>
      <div class="alert-meta">
        <span class="alert-agent">${escHtml(agent.name || 'unknown')}</span>
        <span class="alert-rule-id">Rule ${escHtml(String(rule.id || '?'))}</span>
        <span class="alert-ts">${escHtml(ts)}</span>
      </div>
    `;

    const triageBtn = item.querySelector('.btn-triage');
    triageBtn.addEventListener('click', () => handleTriage(id, triageBtn));

    frag.appendChild(item);
  }

  alertFeed.innerHTML = '';
  alertFeed.appendChild(frag);
  applyFilter();
}

function applyFilter() {
  const q = filterText.toLowerCase();
  for (const item of alertFeed.querySelectorAll('.alert-item')) {
    const match = !q || item.dataset.search.includes(q);
    item.classList.toggle('hidden-filter', !match);
  }
}

// ---- Triage ----
async function handleTriage(alertId, btn) {
  btn.disabled = true;
  btn.classList.add('loading');
  btn.textContent = '...';

  triageModal.classList.remove('hidden');
  modalTabs.classList.add('hidden');
  modalBody.innerHTML = '<div class="spinner-center"><div class="spinner"></div><span>Analyzing with AI...</span></div>';

  try {
    const data = await apiFetch(`/api/alerts/triage/${encodeURIComponent(alertId)}`);
    if (data.status !== 'ok') throw new Error(data.message || 'Triage failed');
    renderTriageModal(data.triage);
  } catch (err) {
    modalBody.innerHTML = `<div class="triage-section">
      <span class="triage-label">Error</span>
      <span class="triage-value" style="color:var(--red)">${escHtml(err.message)}</span>
    </div>`;
  } finally {
    btn.disabled = false;
    btn.classList.remove('loading');
    btn.textContent = 'TRIAGE';
  }
}

// ---- Triage modal tabs ----

let _currentTriage = null;

const modalTabs = document.getElementById('modal-tabs');
modalTabs.addEventListener('click', e => {
  const btn = e.target.closest('.modal-tab');
  if (!btn || !_currentTriage) return;
  modalTabs.querySelectorAll('.modal-tab').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  renderTriageTab(_currentTriage, btn.dataset.tab);
});

function renderTriageModal(t) {
  _currentTriage = t;
  // Reset to Analyst tab
  modalTabs.querySelectorAll('.modal-tab').forEach(b =>
    b.classList.toggle('active', b.dataset.tab === 'analyst')
  );
  modalTabs.classList.remove('hidden');
  renderTriageTab(t, 'analyst');
}

function renderTriageTab(t, tab) {
  const mitre   = t.mitre      || {};
  const conf    = t.confidence || {};
  const tech    = t.technical  || {};
  const sev     = t.ai_severity || 'Medium';
  const actions = Array.isArray(t.recommended_actions) ? t.recommended_actions : ['Review the alert manually.'];

  if (tab === 'analyst')   { modalBody.innerHTML = _tabAnalyst(t, mitre, conf, sev, actions); return; }
  if (tab === 'technical') { modalBody.innerHTML = _tabTechnical(t, mitre, conf, tech, sev, actions); return; }
  if (tab === 'executive') { modalBody.innerHTML = _tabExecutive(t, sev); return; }
}

function _sevBadge(sev) {
  return `<span class="triage-sev-badge sev-badge ${sevClass(sev)}">${escHtml(sev)}</span>`;
}

function _section(label, content) {
  return `<div class="triage-section"><span class="triage-label">${label}</span>${content}</div>`;
}

function _actionList(actions) {
  return `<div class="triage-action-list">${
    actions.map(a => `<div class="triage-action-item">${escHtml(String(a))}</div>`).join('')
  }</div>`;
}

function _tabAnalyst(t, mitre, conf, sev, actions) {
  const chainHtml = (t.attack_chain || []).map((step, i) =>
    `<div class="triage-chain-step"><span class="chain-num">${i + 1}</span><span>${escHtml(step)}</span></div>`
  ).join('');

  const mitreStr = mitre.technique_id !== 'N/A'
    ? `${escHtml(mitre.technique)} &nbsp;<span class="triage-mitre">${escHtml(mitre.technique_id)}</span>&nbsp;·&nbsp;${escHtml(mitre.tactic)}`
    : `<span class="muted">Unknown</span>`;

  return `
    ${_section('Summary', `<span class="triage-value">${escHtml(t.summary || '')}</span>`)}
    ${_section('Attack Chain', chainHtml || '<span class="muted">No chain data.</span>')}
    ${_section('MITRE ATT&CK', `<span class="triage-value">${mitreStr}</span>`)}
    ${_section('AI Severity', _sevBadge(sev) + `&nbsp;<span class="triage-sev-reason">${escHtml(t.severity_reasoning || '')}</span>`)}
    ${_section('Confidence', `<span class="triage-confidence-score">${conf.score ?? 50}%</span>&nbsp;<span class="triage-sev-reason">${escHtml(conf.reasoning || '')}</span>`)}
    ${_section('Recommended Actions', _actionList(actions))}
  `;
}

function _tabTechnical(t, mitre, conf, tech, sev, actions) {
  const groups = Array.isArray(tech.rule_groups) ? tech.rule_groups.join(', ') : '—';
  return `
    ${_section('Detection', `
      <div class="triage-kv-grid">
        <span class="kv-key">Rule ID</span>      <span class="kv-val">${escHtml(tech.rule_id)}</span>
        <span class="kv-key">Level</span>         <span class="kv-val">${escHtml(tech.rule_level)} / 15</span>
        <span class="kv-key">Rule</span>          <span class="kv-val">${escHtml(tech.rule_desc)}</span>
        <span class="kv-key">Groups</span>        <span class="kv-val">${escHtml(groups)}</span>
        <span class="kv-key">Alert ID</span>      <span class="kv-val">${escHtml(tech.alert_id)}</span>
        <span class="kv-key">Timestamp</span>     <span class="kv-val">${escHtml(tech.timestamp)}</span>
      </div>`)}
    ${_section('Network', `
      <div class="triage-kv-grid">
        <span class="kv-key">Agent</span>         <span class="kv-val">${escHtml(tech.agent_name)}</span>
        <span class="kv-key">Agent IP</span>      <span class="kv-val">${escHtml(tech.agent_ip)}</span>
        <span class="kv-key">Source IP</span>     <span class="kv-val kv-highlight">${escHtml(tech.src_ip)}</span>
      </div>`)}
    ${_section('MITRE ATT&CK', `
      <div class="triage-kv-grid">
        <span class="kv-key">Technique</span>     <span class="kv-val triage-mitre">${escHtml(mitre.technique)}</span>
        <span class="kv-key">ID</span>             <span class="kv-val triage-mitre">${escHtml(mitre.technique_id)}</span>
        <span class="kv-key">Tactic</span>        <span class="kv-val">${escHtml(mitre.tactic)}</span>
      </div>`)}
    ${_section('AI Assessment', `
      <div class="triage-kv-grid">
        <span class="kv-key">Severity</span>      <span class="kv-val">${_sevBadge(sev)}</span>
        <span class="kv-key">Confidence</span>    <span class="kv-val triage-confidence-score">${conf.score ?? 50}%</span>
        <span class="kv-key">Confidence Basis</span><span class="kv-val">${escHtml(conf.reasoning || '')}</span>
      </div>`)}
    ${_section('Raw Log Excerpt', `<pre class="triage-raw-log">${escHtml(tech.raw_excerpt || '—')}</pre>`)}
    ${_section('Recommended Actions', _actionList(actions))}
  `;
}

function _tabExecutive(t, sev) {
  const sevColors = { Critical: 'var(--red)', High: 'var(--yellow)', Medium: 'var(--blue)', Low: 'var(--green)' };
  const sevColor = sevColors[sev] || 'var(--green)';
  return `
    <div class="triage-executive">
      <div class="exec-severity" style="border-color:${sevColor};color:${sevColor}">
        ${escHtml(sev).toUpperCase()} SEVERITY
      </div>
      ${_section('What Happened', `<span class="triage-value exec-text">${escHtml(t.summary || '')}</span>`)}
      ${_section('Business Impact', `<span class="triage-value exec-text">${escHtml(t.business_impact || '')}</span>`)}
      ${_section('If Left Unaddressed', `<span class="triage-value exec-text" style="color:var(--yellow)">${escHtml(t.if_ignored || '')}</span>`)}
    </div>
  `;
}

// ---- Incidents ----
function renderIncidents(incidents) {
  if (!incidents.length) {
    incidentList.innerHTML = '<div class="loading-placeholder"><span class="muted">No correlated incidents.</span></div>';
    return;
  }

  incidentList.innerHTML = '';
  for (const inc of incidents) {
    const item = document.createElement('div');
    item.className = 'incident-item';
    item.innerHTML = `
      <div class="incident-header" data-open="false">
        <span class="incident-expand">▶</span>
        <span class="incident-sev-dot dot-${inc.severity}"></span>
        <div class="incident-info">
          <div class="incident-title" title="${escHtml(inc.title)}">${escHtml(inc.title)}</div>
          <div class="incident-sub">
            ${escHtml(inc.source_ip || '?')} &nbsp;·&nbsp;
            First: ${escHtml(formatTs(inc.first_seen))} &nbsp;·&nbsp;
            Last: ${escHtml(formatTs(inc.last_seen))}
          </div>
        </div>
        <span class="incident-count">${inc.alert_count} alert${inc.alert_count !== 1 ? 's' : ''}</span>
      </div>
      <div class="incident-body">
        ${(inc.alert_ids || []).slice(0, 10).map(aid =>
          `<div class="incident-alert-row">
            <span style="color:var(--text-dim)">ID:</span>
            <span style="color:var(--blue)">${escHtml(String(aid))}</span>
          </div>`
        ).join('')}
        ${inc.alert_ids && inc.alert_ids.length > 10
          ? `<div class="incident-alert-row"><span class="muted">... and ${inc.alert_ids.length - 10} more</span></div>`
          : ''}
      </div>
    `;

    const header = item.querySelector('.incident-header');
    const body   = item.querySelector('.incident-body');
    const arrow  = item.querySelector('.incident-expand');
    header.addEventListener('click', () => {
      const open = header.dataset.open === 'true';
      header.dataset.open = String(!open);
      body.classList.toggle('open', !open);
      arrow.textContent = open ? '▶' : '▼';
    });

    incidentList.appendChild(item);
  }
}

// ---- Risk Score ----
function renderRisk(risk) {
  const score = risk.overall || 0;
  const bd    = risk.breakdown || {};

  // Update gauge
  const gaugeScore = document.getElementById('gauge-score');
  const gaugeFill  = document.getElementById('gauge-fill');
  gaugeScore.textContent = score;

  // Arc length for 180-degree gauge: radius=80, arc=π*80≈251.3
  const arcLen = 251.3;
  const filled = (score / 100) * arcLen;
  gaugeFill.style.strokeDasharray = `${filled} ${arcLen}`;

  // Color gauge by score
  if (score >= 75)      gaugeFill.style.stroke = 'var(--red)';
  else if (score >= 50) gaugeFill.style.stroke = 'var(--yellow)';
  else if (score >= 25) gaugeFill.style.stroke = 'var(--blue)';
  else                  gaugeFill.style.stroke = 'var(--green)';
  gaugeScore.style.fill = gaugeFill.style.stroke;

  // Update navbar badge
  navRiskBadge.textContent = score;
  navRiskBadge.className   = `risk-badge ${riskClass(score)}`;

  // Update breakdown bars
  const bars = {
    'failed-logins':       bd.failed_logins       || 0,
    'malware':             bd.malware             || 0,
    'suspicious-processes': bd.suspicious_processes || 0,
    'file-integrity':      bd.file_integrity      || 0,
  };
  for (const [key, val] of Object.entries(bars)) {
    const bar = document.getElementById(`bar-${key}`);
    const valEl = document.getElementById(`val-${key}`);
    if (bar)   bar.style.width = `${val}%`;
    if (valEl) valEl.textContent = val;
  }
}

// ---- Agents ----
function renderAgents(agents) {
  navAgentsCount.textContent = agents.length;

  if (!agents.length) {
    agentListEl.innerHTML = '<span class="muted">No agents connected.</span>';
    return;
  }

  agentListEl.innerHTML = '';
  for (const ag of agents.slice(0, 20)) {
    const status = ag.status || 'never_connected';
    const dotClass = status === 'active'
      ? 'agent-active'
      : status === 'disconnected'
        ? 'agent-disconnected'
        : 'agent-never';

    const row = document.createElement('div');
    row.className = 'agent-row';
    row.innerHTML = `
      <span class="agent-status-dot ${dotClass}"></span>
      <span class="agent-name">${escHtml(ag.name || ag.id || '?')}</span>
      <span class="agent-ip">${escHtml(ag.ip || '--')}</span>
    `;
    agentListEl.appendChild(row);
  }
  if (agents.length > 20) {
    agentListEl.insertAdjacentHTML('beforeend',
      `<span class="muted" style="font-size:0.65rem">+${agents.length - 20} more</span>`);
  }
}

// ---- Natural Language Query ----
async function handleQuery() {
  const question = queryInput.value.trim();
  if (!question) return;

  appendQueryMsg(question, 'user-msg');
  queryInput.value = '';
  btnQuery.disabled = true;

  const thinkingEl = appendQueryMsg('Analyzing...', 'ai-msg');
  thinkingEl.querySelector('.msg-text').innerHTML =
    '<span class="spinner" style="display:inline-block;vertical-align:middle;margin-right:6px"></span>Analyzing...';

  try {
    const data = await apiFetch('/api/query', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ question }),
    });
    thinkingEl.remove();
    if (data.status !== 'ok') throw new Error(data.message || 'Query failed');
    appendQueryMsg(data.answer, 'ai-msg');
  } catch (err) {
    thinkingEl.remove();
    appendQueryMsg(`Error: ${err.message}`, 'error-msg');
  } finally {
    btnQuery.disabled = false;
  }
}

function appendQueryMsg(text, cls) {
  const msg = document.createElement('div');
  msg.className = `query-msg ${cls}`;
  msg.innerHTML = `<span class="msg-text">${escHtml(text)}</span>`;
  queryOutput.appendChild(msg);
  queryOutput.scrollTop = queryOutput.scrollHeight;
  return msg;
}

// ---- Refresh cycle ----
async function refreshAlerts() {
  try {
    const data = await apiFetch('/api/alerts');
    setConnStatus(true);
    allAlerts = data.alerts || [];
    navAlertsCount.textContent = allAlerts.length;
    renderAlerts(allAlerts);
  } catch (err) {
    setConnStatus(false);
    console.error('Alerts fetch error:', err);
  }
}

async function refreshIncidents() {
  try {
    const data = await apiFetch('/api/incidents');
    renderIncidents(data.incidents || []);
  } catch (err) {
    console.error('Incidents fetch error:', err);
  }
}

async function refreshRisk() {
  try {
    const data = await apiFetch('/api/risk');
    renderRisk(data.risk || {});
  } catch (err) {
    console.error('Risk fetch error:', err);
  }
}

async function refreshAgents() {
  try {
    const data = await apiFetch('/api/agents');
    renderAgents(data.agents || []);
  } catch (err) {
    console.error('Agents fetch error:', err);
  }
}

async function fullRefresh() {
  await Promise.allSettled([
    refreshAlerts(),
    refreshIncidents(),
    refreshAgents(),
  ]);
}

// Risk is slow (calls Ollama) — refresh separately, less often
let riskRefreshCount = 0;
async function scheduledRefresh() {
  await fullRefresh();
  riskRefreshCount++;
  if (riskRefreshCount % 3 === 1) {  // every 3rd tick (~90s)
    await refreshRisk();
  }
}

// ---- Add refresh-timer indicator ----
function startRefreshTimer() {
  let remaining = REFRESH_INTERVAL / 1000;
  const ind = document.createElement('div');
  ind.className = 'refresh-indicator';
  document.body.appendChild(ind);

  function tick() {
    ind.textContent = `Auto-refresh in ${remaining}s`;
    if (remaining <= 0) {
      remaining = REFRESH_INTERVAL / 1000;
      scheduledRefresh();
    }
    remaining--;
  }
  tick();
  setInterval(tick, 1000);
}

// ---- Event listeners ----
document.getElementById('btn-refresh-alerts').addEventListener('click', refreshAlerts);
document.getElementById('btn-refresh-incidents').addEventListener('click', refreshIncidents);
document.getElementById('btn-refresh-risk').addEventListener('click', refreshRisk);

alertFilterInput.addEventListener('input', e => {
  filterText = e.target.value;
  applyFilter();
});

btnQuery.addEventListener('click', handleQuery);
queryInput.addEventListener('keydown', e => {
  if (e.key === 'Enter') handleQuery();
});

modalClose.addEventListener('click', () => triageModal.classList.add('hidden'));
triageModal.addEventListener('click', e => {
  if (e.target === triageModal) triageModal.classList.add('hidden');
});

// ---- Escape HTML ----
function escHtml(str) {
  if (str == null) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

// ---- Bootstrap ----
(async function init() {
  // Show loading state
  incidentList.innerHTML = '<div class="loading-placeholder"><div class="spinner"></div><span>Loading...</span></div>';

  await Promise.allSettled([
    refreshAlerts(),
    refreshIncidents(),
    refreshAgents(),
    refreshRisk(),
  ]);

  startRefreshTimer();
})();
