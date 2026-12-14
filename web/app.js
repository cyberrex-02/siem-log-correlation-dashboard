"use strict";

const state = {
  activeTab: "overview",
  currentAlertId: null,
  logsCache: [],
  rulesCache: [],
  autoRefreshTimer: null,
};

function escapeHtml(value) {
  if (value === null || value === undefined) return "";
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function sevBadge(sev) {
  const s = (sev || "info").toLowerCase();
  return `<span class="sev-badge sev-${escapeHtml(s)}">${escapeHtml(s)}</span>`;
}

function statusBadge(status) {
  const st = status || "OPEN";
  return `<span class="status-badge status-${escapeHtml(st)}">${escapeHtml(st)}</span>`;
}

function showToast(msg) {
  const el = document.getElementById("toastBanner");
  el.textContent = msg;
  el.classList.remove("hidden");
  setTimeout(() => el.classList.add("hidden"), 4200);
}

async function apiJson(url, options = {}) {
  const res = await fetch(url, {
    headers: { "Content-Type": "application/json" },
    ...options,
  });
  const data = await res.json();
  if (!res.ok) {
    throw new Error(data.error || `HTTP ${res.status}`);
  }
  return data;
}

/* --- Tab Switching --- */
function switchTab(tabName) {
  state.activeTab = tabName;
  document.querySelectorAll(".tab").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.tab === tabName);
  });
  document.querySelectorAll(".tab-panel").forEach((panel) => {
    panel.classList.toggle("active", panel.id === `tab-${tabName}`);
  });

  if (tabName === "alerts") loadAlerts();
  if (tabName === "logs") loadLogs();
  if (tabName === "rules") loadRules();
}

/* --- Overview & Charts --- */
async function loadStats() {
  const stats = await apiJson("/api/stats");
  document.getElementById("kpiTotalEvents").textContent = stats.total_events.toLocaleString();
  document.getElementById("kpiOpenAlerts").textContent = stats.open_alerts.toLocaleString();
  document.getElementById("kpiTotalAlertsSub").textContent = `${stats.total_alerts} total correlated`;
  document.getElementById("kpiCriticalAlerts").textContent = stats.critical_alerts.toLocaleString();
  document.getElementById("kpiHighAlerts").textContent = stats.high_alerts.toLocaleString();
  document.getElementById("kpiSources").textContent = stats.monitored_sources.toLocaleString();
  document.getElementById("tabAlertCount").textContent = stats.open_alerts;

  renderSourceBreakdown(stats.events_by_source || {}, stats.total_events || 1);
  renderAlertSeverityBreakdown(stats.alerts_by_severity || {});
  renderTopIps(stats.top_attacker_ips || []);
  renderTopHosts(stats.top_targeted_hosts || []);
  renderMitreMatrix(stats.mitre_techniques || []);
  renderTimelineChart(stats.timeline || []);
}

function renderSourceBreakdown(bySource, total) {
  const container = document.getElementById("sourceBreakdown");
  const entries = Object.entries(bySource);
  if (entries.length === 0) {
    container.innerHTML = `<p class="muted">No events ingested yet.</p>`;
    return;
  }
  container.innerHTML = entries
    .map(([src, cnt]) => {
      const pct = Math.max(4, Math.round((cnt / total) * 100));
      return `
        <div class="bar-row">
          <div class="bar-meta">
            <span>${escapeHtml(src)}</span>
            <strong>${cnt} (${Math.round((cnt / total) * 100)}%)</strong>
          </div>
          <div class="bar-track"><div class="bar-fill" style="width:${pct}%"></div></div>
        </div>
      `;
    })
    .join("");
}

function renderAlertSeverityBreakdown(bySev) {
  const container = document.getElementById("alertSeverityBreakdown");
  const order = ["critical", "high", "medium", "low"];
  container.innerHTML = order
    .map(
      (sev) => `
      <div class="sev-stat-box">
        ${sevBadge(sev)}
        <strong>${bySev[sev] || 0}</strong>
      </div>
    `
    )
    .join("");
}

function renderTopIps(ips) {
  const tbody = document.getElementById("topIpsBody");
  if (!ips.length) {
    tbody.innerHTML = `<tr><td colspan="4" class="muted">No source IP telemetry yet.</td></tr>`;
    return;
  }
  tbody.innerHTML = ips
    .map(
      (row) => `
      <tr>
        <td class="mono">${escapeHtml(row.ip)}</td>
        <td>${row.events}</td>
        <td><strong class="${row.failures > 0 ? "text-red" : ""}">${row.failures}</strong></td>
        <td><button class="btn btn-secondary btn-sm" onclick="filterLogsByIp('${escapeHtml(row.ip)}')">Inspect</button></td>
      </tr>
    `
    )
    .join("");
}

function renderTopHosts(hosts) {
  const tbody = document.getElementById("topHostsBody");
  if (!hosts.length) {
    tbody.innerHTML = `<tr><td colspan="4" class="muted">No host telemetry yet.</td></tr>`;
    return;
  }
  tbody.innerHTML = hosts
    .map(
      (row) => `
      <tr>
        <td class="mono">${escapeHtml(row.host)}</td>
        <td>${row.events}</td>
        <td><strong class="${row.high_sev > 0 ? "text-orange" : ""}">${row.high_sev}</strong></td>
        <td><button class="btn btn-secondary btn-sm" onclick="filterLogsByHost('${escapeHtml(row.host)}')">Inspect</button></td>
      </tr>
    `
    )
    .join("");
}

function renderMitreMatrix(techniques) {
  const el = document.getElementById("mitreMatrix");
  if (!techniques.length) {
    el.innerHTML = `<p class="muted">No MITRE ATT&amp;CK techniques triggered yet. Run an attack simulation to observe detections.</p>`;
    return;
  }
  el.innerHTML = techniques
    .map(
      (t) => `
      <div class="mitre-card active-hit">
        <div class="mitre-tactic">${escapeHtml(t.tactic)}</div>
        <div class="mitre-tech">${escapeHtml(t.technique)}</div>
        <div class="muted">${t.alerts} alert(s) &bull; ${t.hits} hit(s) &bull; ${sevBadge(t.max_severity)}</div>
      </div>
    `
    )
    .join("");
}

function renderTimelineChart(points) {
  const canvas = document.getElementById("timelineCanvas");
  const ctx = canvas.getContext("2d");
  const dpr = window.devicePixelRatio || 1;
  const width = canvas.clientWidth || 680;
  const height = 220;
  canvas.width = width * dpr;
  canvas.height = height * dpr;
  ctx.scale(dpr, dpr);

  ctx.clearRect(0, 0, width, height);

  if (!points.length) {
    ctx.fillStyle = "#9ca3af";
    ctx.font = "13px sans-serif";
    ctx.fillText("Waiting for event timeline data...", 20, 110);
    return;
  }

  const pad = { top: 20, right: 16, bottom: 36, left: 38 };
  const plotW = width - pad.left - pad.right;
  const plotH = height - pad.top - pad.bottom;
  const maxVal = Math.max(5, ...points.map((p) => p.total));

  // Grid lines
  ctx.strokeStyle = "#1f2a3d";
  ctx.lineWidth = 1;
  ctx.fillStyle = "#9ca3af";
  ctx.font = "11px sans-serif";

  for (let i = 0; i <= 4; i++) {
    const y = pad.top + (plotH * i) / 4;
    ctx.beginPath();
    ctx.moveTo(pad.left, y);
    ctx.lineTo(width - pad.right, y);
    ctx.stroke();
    const label = Math.round(maxVal * (1 - i / 4));
    ctx.fillText(String(label), 6, y + 4);
  }

  const slotW = plotW / points.length;
  const barW = Math.max(8, Math.min(34, slotW * 0.56));

  points.forEach((pt, idx) => {
    const x = pad.left + idx * slotW + (slotW - barW) / 2;
    const totalH = (pt.total / maxVal) * plotH;
    const elevH = (pt.elevated / maxVal) * plotH;

    // Total events bar
    ctx.fillStyle = "rgba(59, 130, 246, 0.55)";
    ctx.fillRect(x, pad.top + plotH - totalH, barW, totalH);

    // High/Critical overlay bar
    if (pt.elevated > 0) {
      ctx.fillStyle = "rgba(239, 68, 68, 0.85)";
      ctx.fillRect(x, pad.top + plotH - elevH, barW, elevH);
    }

    // X labels (thin out if crowded)
    if (points.length <= 10 || idx % 2 === 0) {
      ctx.fillStyle = "#9ca3af";
      const timePart = pt.bucket.slice(11, 16) || pt.bucket;
      ctx.fillText(timePart, x - 2, height - 12);
    }
  });
}

/* --- Alerts --- */
async function loadAlerts() {
  const q = document.getElementById("alertSearch").value.trim();
  const status = document.getElementById("alertStatusFilter").value;
  const severity = document.getElementById("alertSeverityFilter").value;
  const params = new URLSearchParams({ limit: "150" });
  if (q) params.set("q", q);
  if (status) params.set("status", status);
  if (severity) params.set("severity", severity);

  const data = await apiJson(`/api/alerts?${params.toString()}`);
  const tbody = document.getElementById("alertsTableBody");

  if (!data.items.length) {
    tbody.innerHTML = `<tr><td colspan="9" class="muted">No alerts match the current filter.</td></tr>`;
    return;
  }

  tbody.innerHTML = data.items
    .map(
      (a) => `
      <tr class="clickable-row" onclick="openAlertModal('${escapeHtml(a.alert_id)}')">
        <td>${sevBadge(a.severity)}</td>
        <td>
          <strong>${escapeHtml(a.rule_name)}</strong>
          <div class="muted mono">${escapeHtml(a.rule_id)}</div>
        </td>
        <td><span class="source-badge">${escapeHtml(a.source_summary)}</span></td>
        <td class="mono">${escapeHtml(a.src_ip || "-")} / ${escapeHtml(a.host || "-")}</td>
        <td><span class="muted">${escapeHtml(a.mitre_technique)}</span></td>
        <td><strong>${a.hit_count}</strong></td>
        <td>${statusBadge(a.status)}</td>
        <td class="mono">${escapeHtml((a.last_seen || "").replace("T", " ").replace("Z", ""))}</td>
        <td><button class="btn btn-secondary btn-sm">Triage</button></td>
      </tr>
    `
    )
    .join("");
}

async function openAlertModal(alertId) {
  const alert = await apiJson(`/api/alerts/${encodeURIComponent(alertId)}`);
  state.currentAlertId = alert.alert_id;

  const sevEl = document.getElementById("modalAlertSev");
  sevEl.className = `sev-badge sev-${(alert.severity || "info").toLowerCase()}`;
  sevEl.textContent = alert.severity;

  document.getElementById("modalAlertTitle").textContent = `${alert.rule_id}: ${alert.rule_name}`;
  document.getElementById("modalAlertDesc").textContent = alert.description;
  document.getElementById("modalAlertStatus").value = alert.status;
  document.getElementById("modalAlertNotes").value = alert.analyst_notes || "";

  document.getElementById("modalAlertMeta").innerHTML = `
    <div class="meta-item"><span>Correlated Sources</span><strong>${escapeHtml(alert.source_summary)}</strong></div>
    <div class="meta-item"><span>Source IP</span><strong class="mono">${escapeHtml(alert.src_ip || "N/A")}</strong></div>
    <div class="meta-item"><span>Host / User</span><strong class="mono">${escapeHtml(alert.host || "-")} / ${escapeHtml(alert.user || "-")}</strong></div>
    <div class="meta-item"><span>MITRE ATT&amp;CK</span><strong>${escapeHtml(alert.mitre_tactic)} (${escapeHtml(alert.mitre_technique)})</strong></div>
    <div class="meta-item"><span>Hit Count</span><strong>${alert.hit_count}</strong></div>
    <div class="meta-item"><span>Window</span><strong class="mono">${escapeHtml(alert.first_seen)} -> ${escapeHtml(alert.last_seen)}</strong></div>
  `;

  const evList = alert.evidence_events || [];
  document.getElementById("evidenceCount").textContent = evList.length;
  document.getElementById("modalEvidenceList").innerHTML = evList.length
    ? evList
        .map(
          (ev) => `
          <div class="evidence-item">
            <div class="bar-meta">
              <span>${sevBadge(ev.severity)} <span class="source-badge">${escapeHtml(ev.source)}</span> <strong>${escapeHtml(ev.event_type)}</strong></span>
              <span class="mono muted">${escapeHtml(ev.timestamp)}</span>
            </div>
            <div style="margin-top:0.35rem">${escapeHtml(ev.message)}</div>
            <pre class="code-box" style="margin-top:0.4rem">${escapeHtml(ev.raw_log)}</pre>
          </div>
        `
        )
        .join("")
    : `<p class="muted">No linked evidence events found.</p>`;

  document.getElementById("alertModal").classList.remove("hidden");
}

async function saveAlertTriage() {
  if (!state.currentAlertId) return;
  const status = document.getElementById("modalAlertStatus").value;
  const analyst_notes = document.getElementById("modalAlertNotes").value;

  await apiJson(`/api/alerts/${encodeURIComponent(state.currentAlertId)}`, {
    method: "PATCH",
    body: JSON.stringify({ status, analyst_notes }),
  });

  document.getElementById("alertModal").classList.add("hidden");
  showToast(`Alert ${state.currentAlertId} updated to ${status}.`);
  await refreshAll();
}

/* --- Logs --- */
async function loadLogs() {
  const q = document.getElementById("logSearch").value.trim();
  const source = document.getElementById("logSourceFilter").value;
  const severity = document.getElementById("logSeverityFilter").value;
  const params = new URLSearchParams({ limit: "150" });
  if (q) params.set("q", q);
  if (source) params.set("source", source);
  if (severity) params.set("severity", severity);

  const data = await apiJson(`/api/logs?${params.toString()}`);
  state.logsCache = data.items || [];
  const tbody = document.getElementById("logsTableBody");

  if (!state.logsCache.length) {
    tbody.innerHTML = `<tr><td colspan="7" class="muted">No log events match the current filter.</td></tr>`;
    return;
  }

  tbody.innerHTML = state.logsCache
    .map(
      (ev, idx) => `
      <tr class="clickable-row" onclick="openLogModal(${idx})">
        <td class="mono">${escapeHtml((ev.timestamp || "").replace("T", " ").replace("Z", ""))}</td>
        <td><span class="source-badge">${escapeHtml(ev.source)}</span></td>
        <td>${sevBadge(ev.severity)}</td>
        <td class="mono">${escapeHtml(ev.host)}</td>
        <td class="mono">${escapeHtml(ev.src_ip || "-")}</td>
        <td class="mono">${escapeHtml(ev.event_type)}</td>
        <td>${escapeHtml(ev.message)}</td>
      </tr>
    `
    )
    .join("");
}

function openLogModal(idx) {
  const ev = state.logsCache[idx];
  if (!ev) return;
  document.getElementById("modalRawLog").textContent = ev.raw_log || "";
  const copy = { ...ev };
  delete copy.raw_log;
  document.getElementById("modalNormJson").textContent = JSON.stringify(copy, null, 2);
  document.getElementById("logModal").classList.remove("hidden");
}

window.filterLogsByIp = (ip) => {
  document.getElementById("logSearch").value = ip;
  switchTab("logs");
};

window.filterLogsByHost = (host) => {
  document.getElementById("logSearch").value = host;
  switchTab("logs");
};

window.openAlertModal = openAlertModal;
window.openLogModal = openLogModal;

/* --- Rules --- */
async function loadRules() {
  const data = await apiJson("/api/rules");
  state.rulesCache = data.items || [];
  const tbody = document.getElementById("rulesTableBody");
  tbody.innerHTML = state.rulesCache
    .map(
      (r) => `
      <tr>
        <td class="mono"><strong>${escapeHtml(r.id)}</strong></td>
        <td><strong>${escapeHtml(r.name)}</strong></td>
        <td><span class="source-badge">${escapeHtml(r.type)}</span></td>
        <td>${sevBadge(r.severity)}</td>
        <td class="mono">${r.type === "single" ? "Immediate" : `${r.threshold} in ${r.window_seconds}s`}</td>
        <td>${escapeHtml(r.mitre_tactic)} &bull; <span class="muted">${escapeHtml(r.mitre_technique)}</span></td>
        <td class="muted">${escapeHtml(r.description)}</td>
      </tr>
    `
    )
    .join("");
}

/* --- Simulation & Manual Ingestion --- */
async function triggerSimulation() {
  const scenario = document.getElementById("simScenario").value;
  const btn = document.getElementById("btnSimulate");
  btn.disabled = true;
  try {
    const res = await apiJson("/api/simulate", {
      method: "POST",
      body: JSON.stringify({ scenario }),
    });
    showToast(
      `Simulation "${res.scenario}" complete: ${res.events_ingested} events ingested, ${res.alerts_triggered} rule triggers.`
    );
    await refreshAll();
  } catch (err) {
    showToast(`Simulation error: ${err.message}`);
  } finally {
    btn.disabled = false;
  }
}

async function submitManualIngest() {
  const hint = document.getElementById("ingestSourceHint").value || null;
  const rawText = document.getElementById("ingestPayload").value.trim();
  if (!rawText) return;

  const logs = rawText.split(/\r?\n/).filter((l) => l.trim().length > 0);
  const res = await apiJson("/api/ingest", {
    method: "POST",
    body: JSON.stringify({ source_hint: hint, logs }),
  });

  document.getElementById("ingestModal").classList.add("hidden");
  document.getElementById("ingestPayload").value = "";
  showToast(`Ingested ${res.events_ingested} log(s); ${res.alerts_triggered} alert trigger(s).`);
  await refreshAll();
}

async function refreshAll() {
  await loadStats();
  if (state.activeTab === "alerts") await loadAlerts();
  if (state.activeTab === "logs") await loadLogs();
  if (state.activeTab === "rules") await loadRules();
}

function setupAutoRefresh() {
  const checkbox = document.getElementById("autoRefreshToggle");
  const start = () => {
    if (state.autoRefreshTimer) clearInterval(state.autoRefreshTimer);
    if (checkbox.checked) {
      state.autoRefreshTimer = setInterval(() => {
        refreshAll().catch(() => {});
      }, 5000);
    }
  };
  checkbox.addEventListener("change", start);
  start();
}

/* --- Init --- */
document.addEventListener("DOMContentLoaded", () => {
  document.querySelectorAll(".tab").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });

  document.getElementById("btnRefresh").addEventListener("click", refreshAll);
  document.getElementById("btnSimulate").addEventListener("click", triggerSimulation);
  document.getElementById("btnFilterAlerts").addEventListener("click", loadAlerts);
  document.getElementById("btnFilterLogs").addEventListener("click", loadLogs);
  document.getElementById("btnClearLogFilters").addEventListener("click", () => {
    document.getElementById("logSearch").value = "";
    document.getElementById("logSourceFilter").value = "";
    document.getElementById("logSeverityFilter").value = "";
    loadLogs();
  });

  document.getElementById("closeAlertModal").addEventListener("click", () => {
    document.getElementById("alertModal").classList.add("hidden");
  });
  document.getElementById("closeLogModal").addEventListener("click", () => {
    document.getElementById("logModal").classList.add("hidden");
  });
  document.getElementById("btnOpenIngest").addEventListener("click", () => {
    document.getElementById("ingestModal").classList.remove("hidden");
  });
  document.getElementById("closeIngestModal").addEventListener("click", () => {
    document.getElementById("ingestModal").classList.add("hidden");
  });

  document.getElementById("btnSaveTriage").addEventListener("click", saveAlertTriage);
  document.getElementById("btnSubmitIngest").addEventListener("click", submitManualIngest);

  ["alertSearch", "logSearch"].forEach((id) => {
    document.getElementById(id).addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        if (id === "alertSearch") loadAlerts();
        else loadLogs();
      }
    });
  });

  setupAutoRefresh();
  refreshAll();
});
