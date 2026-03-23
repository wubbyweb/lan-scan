/**
 * LAN Scanner Dashboard — Main Application Logic
 * Handles API communication, dynamic rendering, and interactions.
 */

// ── Device Type Icons ──────────────────────────
const DEVICE_ICONS = {
  router: '🌐',
  computer: '💻',
  phone: '📱',
  printer: '🖨️',
  smart_home: '🏠',
  media: '📺',
  camera: '📷',
  unknown: '❓',
};

const DEVICE_TYPE_LABELS = {
  router: 'Router / Gateway',
  computer: 'Computer',
  phone: 'Phone / Tablet',
  printer: 'Printer',
  smart_home: 'Smart Home',
  media: 'Media Device',
  camera: 'IP Camera',
  unknown: 'Unknown Device',
};

const RISKY_PORTS = new Set([21, 23, 25, 110, 135, 139, 143, 445, 1433, 1883, 3306, 3389, 5900]);

// ── State ──────────────────────────────────────
let currentDevices = [];
let activeFilter = 'all';

// ── API ────────────────────────────────────────

async function fetchDevices() {
  try {
    const res = await fetch('/api/devices');
    return await res.json();
  } catch {
    return { devices: [], summary: null };
  }
}

async function triggerScan() {
  const btn = document.getElementById('scan-btn');
  const statusEl = document.getElementById('scan-status');
  const statusText = statusEl.querySelector('.status-text');

  btn.disabled = true;
  btn.classList.add('scanning');
  btn.querySelector('span').textContent = 'Scanning...';
  statusEl.className = 'scan-status scanning';
  statusText.textContent = 'Scanning';

  // Show scanning UI
  document.getElementById('empty-state').style.display = 'none';
  document.getElementById('devices-section').style.display = 'none';
  document.getElementById('alerts-section').style.display = 'none';
  document.getElementById('scanning-state').style.display = 'block';

  try {
    const res = await fetch('/api/scan');
    const data = await res.json();

    if (data.status === 'complete') {
      currentDevices = data.devices || [];
      renderDashboard(data);
      statusText.textContent = `Done · ${data.scan_duration}s`;
    } else if (data.status === 'already_scanning') {
      statusText.textContent = 'In progress...';
      pollForResults();
      return;
    } else {
      statusText.textContent = 'Error';
      statusEl.className = 'scan-status error';
    }
  } catch (e) {
    console.error('Scan failed:', e);
    statusEl.className = 'scan-status error';
    statusText.textContent = 'Failed';
    document.getElementById('scanning-state').style.display = 'none';
    document.getElementById('empty-state').style.display = 'block';
  } finally {
    btn.disabled = false;
    btn.classList.remove('scanning');
    btn.querySelector('span').textContent = 'Scan Network';
    setTimeout(() => {
      statusEl.className = 'scan-status idle';
      statusText.textContent = 'Ready';
    }, 5000);
  }
}

async function pollForResults() {
  for (let i = 0; i < 60; i++) {
    await new Promise(r => setTimeout(r, 3000));
    try {
      const res = await fetch('/api/status');
      const status = await res.json();
      if (!status.scanning) {
        const data = await fetchDevices();
        currentDevices = data.devices || [];
        renderDashboard(data);
        return;
      }
    } catch { /* keep polling */ }
  }
}

// ── Rendering ──────────────────────────────────

function renderDashboard(data) {
  const devices = data.devices || [];
  const summary = data.summary || {};

  document.getElementById('scanning-state').style.display = 'none';
  document.getElementById('empty-state').style.display = 'none';

  // Stats
  document.getElementById('stat-total-value').textContent = summary.total || 0;
  document.getElementById('stat-risk-value').textContent = summary.avg_risk_score || 0;
  document.getElementById('stat-critical-value').textContent =
    (summary.by_risk?.critical || 0) + (summary.by_risk?.high || 0);
  document.getElementById('stat-findings-value').textContent = summary.total_findings || 0;

  // Color the risk stat
  const riskVal = summary.avg_risk_score || 0;
  const riskEl = document.getElementById('stat-risk-value');
  riskEl.style.color = riskVal >= 40 ? 'var(--severity-critical)' :
    riskVal >= 20 ? 'var(--severity-high)' :
    riskVal > 0 ? 'var(--severity-medium)' : 'var(--severity-safe)';

  // Filter chips
  renderFilterChips(summary.by_type || {});

  // Devices
  renderDeviceGrid(devices);

  // Alerts
  renderAlerts(devices);

  // Last scan time
  if (data.last_scan || data.scan_duration) {
    document.getElementById('last-scan-time').textContent =
      `Scanned in ${data.scan_duration || '?'}s · ${new Date().toLocaleTimeString()}`;
  }

  document.getElementById('devices-section').style.display = 'block';
  document.getElementById('alerts-section').style.display = 'block';
}

function renderFilterChips(byType) {
  const container = document.getElementById('filter-chips');
  const types = Object.keys(byType);
  let html = `<button class="filter-chip ${activeFilter === 'all' ? 'active' : ''}" onclick="setFilter('all')">All</button>`;
  types.forEach(type => {
    const label = DEVICE_TYPE_LABELS[type] || type;
    const count = byType[type];
    html += `<button class="filter-chip ${activeFilter === type ? 'active' : ''}" onclick="setFilter('${type}')">${DEVICE_ICONS[type] || '❓'} ${label} (${count})</button>`;
  });
  container.innerHTML = html;
}

function setFilter(type) {
  activeFilter = type;
  renderDeviceGrid(currentDevices);
  // Update chip states
  document.querySelectorAll('.filter-chip').forEach(chip => {
    const chipType = chip.getAttribute('onclick').match(/'(.+)'/)?.[1];
    chip.classList.toggle('active', chipType === type);
  });
}

function renderDeviceGrid(devices) {
  const grid = document.getElementById('device-grid');
  const filtered = activeFilter === 'all' ? devices :
    devices.filter(d => d.device_type === activeFilter);

  grid.innerHTML = filtered.map((d, i) => {
    const icon = DEVICE_ICONS[d.device_type] || '❓';
    const typeName = DEVICE_TYPE_LABELS[d.device_type] || 'Unknown';
    const displayName = d.hostname || d.ip;
    const riskClass = getRiskClass(d.risk_score);
    const riskLabel = getRiskLabel(d.risk_score);
    const openPorts = Object.entries(d.open_ports || {});
    const findings = d.security_findings || [];
    const criticalFindings = findings.filter(f => f.severity === 'critical' || f.severity === 'high');

    return `
      <div class="device-card" style="animation-delay: ${i * 0.06}s" onclick='openDeviceModal(${JSON.stringify(d).replace(/'/g, "&#39;")})'>
        <div class="device-card-header">
          <div class="device-card-left">
            <div class="device-type-icon">${icon}</div>
            <div class="device-card-info">
              <h3>${escapeHtml(displayName)}</h3>
              <span class="device-ip">${d.ip}</span>
            </div>
          </div>
          <span class="risk-badge ${riskClass}">${riskLabel}</span>
        </div>
        <div class="device-card-meta">
          <span class="meta-tag">${typeName}</span>
          <span class="meta-tag">${d.vendor !== 'Unknown' ? d.vendor : 'Unknown Vendor'}</span>
          <span class="meta-tag">${d.mac}</span>
        </div>
        ${openPorts.length > 0 ? `
          <div class="device-card-ports">
            ${openPorts.slice(0, 8).map(([port, svc]) =>
              `<span class="port-chip ${RISKY_PORTS.has(Number(port)) ? 'risky' : ''}">${port}/${svc}</span>`
            ).join('')}
            ${openPorts.length > 8 ? `<span class="port-chip">+${openPorts.length - 8}</span>` : ''}
          </div>` : ''}
        ${findings.length > 0 ? `
          <div class="device-card-findings">
            <span class="finding-count">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
              ${findings.length} finding${findings.length !== 1 ? 's' : ''}${criticalFindings.length > 0 ? ` · <span style="color:var(--severity-critical)">${criticalFindings.length} critical/high</span>` : ''}
            </span>
          </div>` : ''}
      </div>
    `;
  }).join('');
}

function renderAlerts(devices) {
  const container = document.getElementById('alerts-list');
  const allFindings = [];

  devices.forEach(d => {
    (d.security_findings || []).forEach(f => {
      if (f.severity !== 'info') {
        allFindings.push({ ...f, device_ip: d.ip, device_hostname: d.hostname });
      }
    });
  });

  // Sort by severity
  const order = { critical: 0, high: 1, medium: 2, low: 3 };
  allFindings.sort((a, b) => (order[a.severity] ?? 4) - (order[b.severity] ?? 4));

  if (allFindings.length === 0) {
    container.innerHTML = `
      <div class="alert-item" style="justify-content: center; padding: 40px;">
        <div style="text-align: center; color: var(--severity-safe);">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" style="width:32px;height:32px;margin:0 auto 8px;">
            <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><polyline points="9 12 12 15 16 10"/></svg>
          <div style="font-weight:600;font-size:1rem;">Network looks secure</div>
          <div style="font-size:0.82rem;color:var(--text-muted);margin-top:4px;">No critical or high-severity findings detected.</div>
        </div>
      </div>`;
    return;
  }

  container.innerHTML = allFindings.map((f, i) => `
    <div class="alert-item ${f.severity}" style="animation-delay: ${i * 0.04}s">
      <div class="alert-severity-bar"></div>
      <div class="alert-content">
        <div class="alert-header">
          <span class="alert-title">${escapeHtml(f.title)}</span>
          <span class="alert-device">${f.device_hostname || f.device_ip}${f.port ? ` · :${f.port}` : ''}</span>
        </div>
        <p class="alert-description">${escapeHtml(f.description)}</p>
      </div>
    </div>
  `).join('');
}

// ── Device Detail Modal ────────────────────────

function openDeviceModal(device) {
  const content = document.getElementById('modal-content');
  const icon = DEVICE_ICONS[device.device_type] || '❓';
  const typeName = DEVICE_TYPE_LABELS[device.device_type] || 'Unknown';
  const displayName = device.hostname || device.ip;
  const riskClass = getRiskClass(device.risk_score);
  const riskColor = getRiskColor(device.risk_score);
  const openPorts = Object.entries(device.open_ports || {});
  const findings = device.security_findings || [];

  content.innerHTML = `
    <div class="modal-device-header">
      <div class="modal-device-icon">${icon}</div>
      <div class="modal-device-info">
        <h2>${escapeHtml(displayName)}</h2>
        <p>${typeName} · ${device.vendor}${device.is_gateway ? ' · <strong>Gateway</strong>' : ''}</p>
      </div>
    </div>

    <div class="modal-section">
      <h3>Risk Score</h3>
      <div class="risk-gauge">
        <div class="risk-gauge-bar">
          <div class="risk-gauge-fill" style="width:${device.risk_score}%;background:${riskColor}"></div>
        </div>
        <span class="risk-gauge-value" style="color:${riskColor}">${device.risk_score}</span>
      </div>
    </div>

    <div class="modal-section">
      <h3>Device Details</h3>
      <div class="modal-detail-grid">
        <div class="modal-detail-item">
          <div class="label">IP Address</div>
          <div class="value">${device.ip}</div>
        </div>
        <div class="modal-detail-item">
          <div class="label">MAC Address</div>
          <div class="value">${device.mac}</div>
        </div>
        <div class="modal-detail-item">
          <div class="label">Hostname</div>
          <div class="value">${device.hostname || '—'}</div>
        </div>
        <div class="modal-detail-item">
          <div class="label">Vendor</div>
          <div class="value">${device.vendor}</div>
        </div>
      </div>
    </div>

    ${openPorts.length > 0 ? `
      <div class="modal-section">
        <h3>Open Ports (${openPorts.length})</h3>
        <div class="modal-ports-grid">
          ${openPorts.map(([port, svc]) =>
            `<span class="modal-port-tag ${RISKY_PORTS.has(Number(port)) ? 'risky' : ''}">${port} · ${svc}</span>`
          ).join('')}
        </div>
      </div>` : ''}

    ${findings.length > 0 ? `
      <div class="modal-section">
        <h3>Security Findings (${findings.length})</h3>
        ${findings.map(f => `
          <div class="modal-finding ${f.severity}">
            <div class="modal-finding-title">${escapeHtml(f.title)}</div>
            <div class="modal-finding-desc">${escapeHtml(f.description)}</div>
            ${f.remediation ? `<div class="modal-finding-remediation">${escapeHtml(f.remediation)}</div>` : ''}
          </div>
        `).join('')}
      </div>` : `
      <div class="modal-section">
        <h3>Security Findings</h3>
        <p style="color:var(--severity-safe);font-size:0.9rem;">✓ No security issues detected.</p>
      </div>`}
  `;

  document.getElementById('modal-overlay').classList.add('active');
  document.body.style.overflow = 'hidden';
}

function closeModal(event) {
  if (event && event.target !== event.currentTarget && event.target.className !== 'modal-close') return;
  document.getElementById('modal-overlay').classList.remove('active');
  document.body.style.overflow = '';
}

// ── Helpers ────────────────────────────────────

function getRiskClass(score) {
  if (score >= 60) return 'critical';
  if (score >= 40) return 'high';
  if (score >= 20) return 'medium';
  if (score > 0) return 'low';
  return 'safe';
}

function getRiskLabel(score) {
  if (score >= 60) return 'Critical';
  if (score >= 40) return 'High';
  if (score >= 20) return 'Medium';
  if (score > 0) return 'Low';
  return 'Safe';
}

function getRiskColor(score) {
  if (score >= 60) return 'var(--severity-critical)';
  if (score >= 40) return 'var(--severity-high)';
  if (score >= 20) return 'var(--severity-medium)';
  if (score > 0) return 'var(--severity-low)';
  return 'var(--severity-safe)';
}

function escapeHtml(str) {
  if (!str) return '';
  return str.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#039;');
}

// Keyboard shortcut for modal close
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') closeModal();
});

// ── Expose globals ─────────────────────────────
window.triggerScan = triggerScan;
window.openDeviceModal = openDeviceModal;
window.closeModal = closeModal;
window.setFilter = setFilter;

// ── Init ───────────────────────────────────────
(async function init() {
  // Check for cached results
  const data = await fetchDevices();
  if (data.devices && data.devices.length > 0) {
    currentDevices = data.devices;
    renderDashboard(data);
  }
})();
