const tabs = document.querySelectorAll('.tab');
const targetInput = document.getElementById('targetInput');
const inputPrefix = document.getElementById('inputPrefix');
const shodanRow = document.getElementById('shodanRow');
const scanBtn = document.getElementById('scanBtn');
const errorMsg = document.getElementById('errorMsg');
const scanningState = document.getElementById('scanningState');
const scanningText = document.getElementById('scanningText');
const results = document.getElementById('results');
const resultsBody = document.getElementById('resultsBody');
const resultsTitle = document.getElementById('resultsTitle');
const downloadBtn = document.getElementById('downloadBtn');

let mode = 'domain';

const MODE_CONFIG = {
  domain: { prefix: 'domain@target ~ $', placeholder: 'example.com', label: 'GATHERING INFRASTRUCTURE DATA…' },
  username: { prefix: 'user@target ~ $', placeholder: 'johndoe', label: 'SWEEPING PLATFORMS…' },
  ip: { prefix: 'ip@target ~ $', placeholder: '8.8.8.8', label: 'QUERYING INTELLIGENCE FEEDS…' },
  email: { prefix: 'mail@target ~ $', placeholder: 'name@example.com', label: 'CHECKING BREACH DATABASES…' },
  phone: { prefix: 'tel@target ~ $', placeholder: '+1 415 555 2671', label: 'LOOKING UP NUMBER DATA…' },
  profile: { prefix: 'profile@target ~ $', placeholder: 'example.com', label: 'BUILDING FULL DOSSIER…' },
};

const historyPanel = document.getElementById('historyPanel');
const historyList = document.getElementById('historyList');
let scanHistory = []; // { type, target, results } — in-memory, current session only

tabs.forEach(tab => {
  tab.addEventListener('click', () => {
    tabs.forEach(t => t.classList.remove('active'));
    tab.classList.add('active');
    mode = tab.dataset.mode;
    const cfg = MODE_CONFIG[mode];
    inputPrefix.textContent = cfg.prefix;
    targetInput.placeholder = cfg.placeholder;
    shodanRow.style.display = (mode === 'ip' || mode === 'profile') ? 'block' : 'none';
    hideError();
    results.style.display = 'none';
  });
});

targetInput.addEventListener('keydown', (e) => {
  if (e.key === 'Enter') runScan();
});
scanBtn.addEventListener('click', runScan);

function hideError() {
  errorMsg.classList.remove('show');
  errorMsg.textContent = '';
}
function showError(msg) {
  errorMsg.textContent = '⚠ ' + msg;
  errorMsg.classList.add('show');
}

async function runScan() {
  const target = targetInput.value.trim();
  if (!target) { showError('Enter a target first.'); return; }
  hideError();
  results.style.display = 'none';
  scanningState.style.display = 'flex';
  scanningText.textContent = MODE_CONFIG[mode].label;
  scanBtn.disabled = true;

  const payload = { type: mode, target };
  if (mode === 'ip' || mode === 'profile') payload.shodan_key = document.getElementById('shodanKey').value.trim();

  try {
    const resp = await fetch('/api/scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    const data = await resp.json();
    scanningState.style.display = 'none';
    scanBtn.disabled = false;

    if (!resp.ok) {
      showError(data.error || 'Scan failed.');
      return;
    }
    renderResults(mode, data.target, data.results);
  } catch (err) {
    scanningState.style.display = 'none';
    scanBtn.disabled = false;
    showError('Could not reach the server. Try again.');
  }
}

function renderResults(scanType, target, data) {
  resultsTitle.textContent = `07 — DOSSIER: ${target}`;
  resultsBody.innerHTML = '';

  if (scanType === 'domain') resultsBody.innerHTML = renderDomain(data);
  if (scanType === 'username') resultsBody.innerHTML = renderUsername(data);
  if (scanType === 'ip') resultsBody.innerHTML = renderIp(data);
  if (scanType === 'email') resultsBody.innerHTML = renderEmail(data);
  if (scanType === 'phone') resultsBody.innerHTML = renderPhone(data);
  if (scanType === 'profile') resultsBody.innerHTML = renderProfile(data);

  results.style.display = 'block';
  addToHistory(scanType, target, data);
  results.scrollIntoView({ behavior: 'smooth', block: 'start' });
}

function addToHistory(type, target, data) {
  // Avoid duplicate consecutive entries for the same scan
  scanHistory = scanHistory.filter(h => !(h.type === type && h.target === target));
  scanHistory.unshift({ type, target, data });
  scanHistory = scanHistory.slice(0, 8);
  renderHistory();
}

function renderHistory() {
  if (!scanHistory.length) { historyPanel.style.display = 'none'; return; }
  historyPanel.style.display = 'block';
  historyList.innerHTML = scanHistory.map((h, i) =>
    `<div class="history-chip" data-idx="${i}"><span class="htype">${h.type}</span> ${escapeHtml(h.target)}</div>`
  ).join('');
  historyList.querySelectorAll('.history-chip').forEach(chip => {
    chip.addEventListener('click', () => {
      const h = scanHistory[parseInt(chip.dataset.idx)];
      // Switch active tab to match this entry's scan type
      tabs.forEach(t => t.classList.toggle('active', t.dataset.mode === h.type));
      mode = h.type;
      const cfg = MODE_CONFIG[mode];
      inputPrefix.textContent = cfg.prefix;
      targetInput.placeholder = cfg.placeholder;
      targetInput.value = h.target;
      shodanRow.style.display = (mode === 'ip' || mode === 'profile') ? 'block' : 'none';
      renderResults(h.type, h.target, h.data);
    });
  });
}

function kv(label, value) {
  if (value === null || value === undefined || value === '') value = '—';
  return `<div class="k">${label}</div><div class="v">${escapeHtml(String(value))}</div>`;
}

function escapeHtml(str) {
  const div = document.createElement('div');
  div.textContent = str;
  return div.innerHTML;
}

function renderDomain(data) {
  let html = `<div class="card"><h3>Target Overview</h3><div class="kv">
    ${kv('Domain', data.target)}
    ${kv('Resolved IP', data.ip_address)}
  </div></div>`;

  html += `<div class="card"><h3>WHOIS</h3>`;
  if (data.whois.error) {
    html += `<p class="empty-note">${escapeHtml(data.whois.error)}</p>`;
  } else {
    html += `<div class="kv">
      ${kv('Registrar', data.whois.registrar)}
      ${kv('Organization', data.whois.org)}
      ${kv('Created', data.whois.creation_date)}
      ${kv('Expires', data.whois.expiration_date)}
      ${kv('Name Servers', data.whois.name_servers)}
      ${kv('Country', data.whois.country)}
    </div>`;
  }
  html += `</div>`;

  html += `<div class="card"><h3>DNS Records</h3><div class="kv">`;
  for (const [type, vals] of Object.entries(data.dns_records)) {
    html += kv(type, vals.length ? vals.join(', ') : '—');
  }
  html += `</div></div>`;

  html += `<div class="card"><h3>Subdomains Discovered (${data.subdomains.length})</h3>`;
  if (data.subdomains.length) {
    html += `<div class="pill-list">${data.subdomains.map(s => `<span class="pill">${escapeHtml(s)}</span>`).join('')}</div>`;
  } else {
    html += `<p class="empty-note">None found via certificate transparency logs.</p>`;
  }
  html += `</div>`;

  const sh = data.security_headers;
  html += `<div class="card"><h3>Security Headers ${sh.reachable ? '(' + sh.score + ')' : ''}</h3>`;
  if (!sh.reachable) {
    html += `<p class="empty-note">Site not reachable over HTTPS: ${escapeHtml(sh.error || 'unknown error')}</p>`;
  } else {
    if (Object.keys(sh.present).length) {
      html += `<p class="empty-note" style="color:var(--green);font-style:normal;">Present:</p>`;
      html += `<div class="kv">` + Object.entries(sh.present).map(([k, v]) => kv(k, v)).join('') + `</div>`;
    }
    if (sh.missing.length) {
      html += `<p class="empty-note" style="color:var(--red);font-style:normal;margin-top:12px;">Missing (recommended):</p>`;
      html += `<div class="pill-list">${sh.missing.map(m => `<span class="pill">${escapeHtml(m)}</span>`).join('')}</div>`;
    }
  }
  html += `</div>`;

  return html;
}

function renderEmail(data) {
  if (data.error && !data.status) {
    return `<div class="card"><p class="empty-note">${escapeHtml(data.error)}</p></div>`;
  }

  let statusClass = 'status-unknown';
  let statusText = 'CHECK FAILED';
  if (data.status === 'exposed') { statusClass = 'status-notfound'; statusText = `EXPOSED IN ${data.breach_count} BREACH${data.breach_count === 1 ? '' : 'ES'}`; }
  if (data.status === 'clean') { statusClass = 'status-found'; statusText = 'NO KNOWN BREACHES'; }

  let html = `<div class="card"><h3>Breach Exposure</h3>
    <div class="kv">
      ${kv('Email', data.email)}
      ${kv('Domain', data.domain)}
    </div>
    <p style="margin-top:14px;"><span class="status-badge ${statusClass}">${statusText}</span></p>
  </div>`;

  if (data.breaches && data.breaches.length) {
    html += `<div class="card"><h3>Known Breaches</h3><div class="pill-list">`;
    html += data.breaches.map(b => `<span class="pill">${escapeHtml(String(b))}</span>`).join('');
    html += `</div></div>`;
  }

  if (data.status === 'check_failed') {
    html += `<div class="card"><p class="empty-note">${escapeHtml(data.error || 'Breach database temporarily unavailable.')}</p></div>`;
  }

  return html;
}

function renderUsername(data) {
  const found = data.filter(r => r.found === true).length;
  const notFound = data.filter(r => r.found === false).length;
  const unknown = data.filter(r => r.found === null).length;

  let html = `<div class="summary-strip">
    <div class="stat"><div class="num">${found}</div><div class="label">FOUND</div></div>
    <div class="stat"><div class="num">${notFound}</div><div class="label">NOT FOUND</div></div>
    <div class="stat"><div class="num">${unknown}</div><div class="label">INCONCLUSIVE</div></div>
  </div>`;

  html += `<div class="card"><h3>Platform Sweep Results</h3>`;
  data.forEach(r => {
    const statusClass = r.found === true ? 'status-found' : r.found === false ? 'status-notfound' : 'status-unknown';
    const statusText = r.found === true ? 'FOUND' : r.found === false ? 'NOT FOUND' : 'UNKNOWN';
    html += `<div class="username-row">
      <span>${escapeHtml(r.platform)}</span>
      <span style="display:flex;align-items:center;gap:14px;">
        <a href="${r.url}" target="_blank" rel="noopener">${r.found ? 'view profile ↗' : ''}</a>
        <span class="status-badge ${statusClass}">${statusText}</span>
      </span>
    </div>`;
  });
  html += `</div>`;
  return html;
}

function renderIp(data) {
  let html = `<div class="card"><h3>Geolocation</h3>`;
  if (data.geolocation.error) {
    html += `<p class="empty-note">${escapeHtml(data.geolocation.error)}</p>`;
  } else {
    html += `<div class="kv">
      ${kv('IP', data.geolocation.ip)}
      ${kv('City', data.geolocation.city)}
      ${kv('Region', data.geolocation.region)}
      ${kv('Country', data.geolocation.country)}
      ${kv('ISP', data.geolocation.isp)}
      ${kv('Organization', data.geolocation.org)}
      ${kv('AS', data.geolocation.as)}
    </div>`;
  }
  html += `</div>`;

  html += `<div class="card"><h3>Shodan Enrichment</h3>`;
  if (data.shodan.skipped) {
    html += `<p class="empty-note">${escapeHtml(data.shodan.skipped)} — paste a free API key above to enable this.</p>`;
  } else if (data.shodan.error) {
    html += `<p class="empty-note">${escapeHtml(data.shodan.error)}</p>`;
  } else {
    html += `<div class="kv">
      ${kv('Open Ports', data.shodan.open_ports.join(', '))}
      ${kv('Hostnames', data.shodan.hostnames.join(', '))}
      ${kv('Organization', data.shodan.org)}
      ${kv('OS', data.shodan.os)}
      ${kv('Known Vulns', (data.shodan.vulns || []).join(', '))}
    </div>`;
  }
  html += `</div>`;
  return html;
}

function renderPhone(data) {
  const validClass = data.valid ? 'status-found' : 'status-notfound';
  const validText = data.valid ? 'VALID NUMBER' : (data.possible ? 'POSSIBLE BUT UNVERIFIED' : 'INVALID');

  let html = `<div class="card"><h3>Number Details</h3>
    <p style="margin:0 0 14px;"><span class="status-badge ${validClass}">${validText}</span></p>
    <div class="kv">
      ${kv('International Format', data.international_format)}
      ${kv('E.164 Format', data.e164_format)}
      ${kv('Country Code', data.country_code)}
      ${kv('Region', data.region)}
      ${kv('Line Type', data.line_type)}
      ${kv('Timezone(s)', (data.timezones || []).join(', '))}
      ${kv('Carrier (original assignment)', data.carrier)}
    </div>
    <p class="empty-note" style="margin-top:14px;">Carrier reflects the number block's original assignment from an offline database — not a live lookup. If the number has been ported, the actual current carrier may differ.</p>
  </div>`;
  return html;
}

function gaugeColor(rating) {
  if (rating === 'LOW') return '#7fbf7f';
  if (rating === 'MODERATE') return '#ffb454';
  return '#d9634a';
}

function renderExposureGauge(exposure) {
  const score = exposure.score;
  const circumference = 2 * Math.PI * 52;
  const offset = circumference - (score / 100) * circumference;
  const color = gaugeColor(exposure.rating);

  const svg = `
    <svg width="130" height="130" viewBox="0 0 130 130">
      <circle cx="65" cy="65" r="52" fill="none" stroke="#3a3327" stroke-width="10" />
      <circle cx="65" cy="65" r="52" fill="none" stroke="${color}" stroke-width="10"
        stroke-dasharray="${circumference}" stroke-dashoffset="${offset}"
        stroke-linecap="round" transform="rotate(-90 65 65)"
        style="transition: stroke-dashoffset 0.8s ease;" />
    </svg>`;

  const factorsHtml = exposure.factors.length
    ? `<ul>${exposure.factors.map(f => `<li>${escapeHtml(f)}</li>`).join('')}</ul>`
    : `<p class="empty-note">No exposure factors detected from available data.</p>`;

  return `<div class="card"><h3>Exposure Score</h3>
    <div class="gauge-wrap">
      <div class="gauge-score" style="position:relative;">
        ${svg}
        <div style="position:absolute; inset:0; display:flex; flex-direction:column; align-items:center; justify-content:center;">
          <div class="gauge-num" style="color:${color};">${score}</div>
        </div>
        <div class="gauge-rating rating-${exposure.rating}">${exposure.rating} EXPOSURE</div>
      </div>
      <div class="gauge-factors">
        <p class="empty-note" style="font-style:normal;">Contributing factors:</p>
        ${factorsHtml}
      </div>
    </div>
  </div>`;
}

function renderProfile(data) {
  let html = renderExposureGauge(data.exposure);
  html += `<div class="section-divider">DOMAIN INTELLIGENCE</div>`;
  html += renderDomain(data.domain);
  html += `<div class="section-divider">IP INTELLIGENCE${data.ip.target ? ' — ' + escapeHtml(data.ip.target) : ''}</div>`;
  if (data.ip.geolocation && data.ip.geolocation.error === 'No resolvable IP') {
    html += `<div class="card"><p class="empty-note">Domain did not resolve to an IP — skipped.</p></div>`;
  } else {
    html += renderIp(data.ip);
  }
  return html;
}

downloadBtn.addEventListener('click', () => {
  window.location.href = `/api/report/${mode}`;
});
