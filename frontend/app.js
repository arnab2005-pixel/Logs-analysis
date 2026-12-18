const state = {
  rulesMap: {},
  offset: 0,
  limit: 50,
  totalMatched: 0,
  liveTimer: null,
};

const els = {
  statusDot: document.getElementById('engineStatusDot'),
  statusText: document.getElementById('engineStatusText'),
  runBadge: document.getElementById('runStateBadge'),
  btnRunBench: document.getElementById('btnRunBench'),
  evtxSelect: document.getElementById('evtxSelect'),
  evtxPathInput: document.getElementById('evtxPathInput'),
  btnRunEvtx: document.getElementById('btnRunEvtx'),
  evtxFileUpload: document.getElementById('evtxFileUpload'),
  btnStartLive: document.getElementById('btnStartLive'),
  btnStopLive: document.getElementById('btnStopLive'),
  kpiEvents: document.getElementById('kpiEvents'),
  kpiThroughput: document.getElementById('kpiThroughput'),
  kpiLatency: document.getElementById('kpiLatency'),
  kpiDrops: document.getElementById('kpiDrops'),
  kpiAlerts: document.getElementById('kpiAlerts'),
  kpiScore: document.getElementById('kpiScore'),
  chartSeverity: document.getElementById('chartSeverity'),
  chartDetector: document.getElementById('chartDetector'),
  chartRules: document.getElementById('chartRules'),
  filterSeverity: document.getElementById('filterSeverity'),
  filterDetector: document.getElementById('filterDetector'),
  filterRule: document.getElementById('filterRule'),
  filterSearch: document.getElementById('filterSearch'),
  alertsCountLabel: document.getElementById('alertsCountLabel'),
  alertsTableBody: document.getElementById('alertsTableBody'),
  btnPrevPage: document.getElementById('btnPrevPage'),
  btnNextPage: document.getElementById('btnNextPage'),
  pageInfo: document.getElementById('pageInfo'),
  rulesList: document.getElementById('rulesList'),
  consoleOutput: document.getElementById('consoleOutput'),
};

function fmtNum(n) {
  if (n === undefined || n === null || Number.isNaN(n)) return '—';
  return Number(n).toLocaleString();
}

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function setRunningState(modeLabel, cssClass = 'running') {
  els.runBadge.textContent = modeLabel;
  els.runBadge.className = `badge ${cssClass}`;
  const busy = cssClass === 'running';
  els.btnRunBench.disabled = busy || cssClass === 'live';
  els.btnRunEvtx.disabled = busy || cssClass === 'live';
  els.btnStartLive.disabled = busy || cssClass === 'live';
  els.btnStopLive.disabled = cssClass !== 'live';
}

function renderBarChart(container, entries, colorFn) {
  const nonZero = entries.filter(([, v]) => v > 0);
  if (!nonZero.length) {
    container.className = 'bar-chart empty-msg';
    container.textContent = 'No alerts recorded for this breakdown.';
    return;
  }
  container.className = 'bar-chart';
  const max = Math.max(...nonZero.map(([, v]) => v), 1);
  container.innerHTML = nonZero
    .map(([label, val]) => {
      const pct = Math.max(2, Math.round((val / max) * 100));
      const color = colorFn(label);
      return `
        <div class="bar-row">
          <div class="bar-meta">
            <span>${escapeHtml(label)}</span>
            <strong>${fmtNum(val)}</strong>
          </div>
          <div class="bar-track">
            <div class="bar-fill" style="width:${pct}%;background:${color};"></div>
          </div>
        </div>
      `;
    })
    .join('');
}

function severityColor(sev) {
  switch (sev) {
    case 'CRITICAL': return 'var(--sev-critical)';
    case 'HIGH': return 'var(--sev-high)';
    case 'MEDIUM': return 'var(--sev-medium)';
    case 'LOW': return 'var(--sev-low)';
    default: return 'var(--sev-info)';
  }
}

function detectorColor(det) {
  switch (det) {
    case 'SIGMA': return '#3b82f6';
    case 'CORRELATION': return '#f97316';
    case 'EWMA_ZSCORE': return '#a855f7';
    case 'NOVELTY': return '#10b981';
    default: return '#64748b';
  }
}

function updateSummaryUI(summary, metrics = {}, mode = 'bench') {
  if (mode === 'bench') {
    els.kpiEvents.textContent = fmtNum(metrics.events);
    els.kpiThroughput.textContent = metrics.throughput
      ? `${(metrics.throughput / 1e6).toFixed(2)}M ev/s`
      : '—';
    els.kpiLatency.textContent = metrics.p50Ns !== undefined
      ? `${fmtNum(metrics.p50Ns)} / ${fmtNum(metrics.p99Ns)} / ${fmtNum(metrics.p999Ns)} ns`
      : '—';
    els.kpiDrops.textContent = fmtNum(metrics.drops);
  } else if (mode === 'evtx') {
    els.kpiEvents.textContent = fmtNum(metrics.recordsProcessed);
    els.kpiThroughput.textContent = 'EVTX mmap';
    els.kpiLatency.textContent = '—';
    els.kpiDrops.textContent = '0';
  } else {
    els.kpiEvents.textContent = 'Live ETW';
    els.kpiThroughput.textContent = 'Streaming';
    els.kpiLatency.textContent = '—';
    els.kpiDrops.textContent = '—';
  }

  els.kpiAlerts.textContent = fmtNum(summary.totalAlerts);
  els.kpiScore.textContent = summary.totalAlerts > 0
    ? `${summary.avgScore} / ${Number(summary.maxScore).toFixed(3)}`
    : '0 / 0';

  const sevOrder = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];
  renderBarChart(
    els.chartSeverity,
    sevOrder.map((s) => [s, summary.bySeverity?.[s] || 0]),
    severityColor
  );

  const detOrder = ['SIGMA', 'CORRELATION', 'EWMA_ZSCORE', 'NOVELTY'];
  renderBarChart(
    els.chartDetector,
    detOrder.map((d) => [d, summary.byDetector?.[d] || 0]),
    detectorColor
  );

  const ruleEntries = Object.entries(summary.byRuleId || {})
    .sort((a, b) => b[1] - a[1])
    .slice(0, 8)
    .map(([rid, count]) => {
      const r = state.rulesMap[rid];
      const label = r ? `#${rid} ${r.title}` : `Rule #${rid}`;
      return [label, count];
    });
  renderBarChart(els.chartRules, ruleEntries, () => '#38bdf8');
}

async function loadAlertsTable() {
  const params = new URLSearchParams({
    severity: els.filterSeverity.value,
    detector: els.filterDetector.value,
    rule_id: els.filterRule.value,
    search: els.filterSearch.value.trim(),
    offset: String(state.offset),
    limit: String(state.limit),
  });
  const res = await fetch(`/api/alerts?${params.toString()}`);
  const data = await res.json();
  state.totalMatched = data.totalMatched || 0;

  els.alertsCountLabel.textContent = `(${fmtNum(state.totalMatched)} matching)`;

  if (!data.items || !data.items.length) {
    els.alertsTableBody.innerHTML =
      '<tr><td colspan="10" class="empty-cell">No alerts match the current filters.</td></tr>';
  } else {
    els.alertsTableBody.innerHTML = data.items
      .map((a) => {
        const ruleInfo = state.rulesMap[String(a.rule_id)];
        const ruleTitle = ruleInfo ? `#${a.rule_id} (${ruleInfo.title})` : `#${a.rule_id}`;
        return `
          <tr>
            <td><span class="sev-pill sev-${escapeHtml(a.severity)}">${escapeHtml(a.severity)}</span></td>
            <td><span class="det-pill">${escapeHtml(a.detector)}</span></td>
            <td title="${escapeHtml(ruleTitle)}">#${escapeHtml(a.rule_id)}</td>
            <td>${escapeHtml(a.event_id)}</td>
            <td>${Number(a.score).toFixed(3)}</td>
            <td>${escapeHtml(a.pid)} / ${escapeHtml(a.tid)}</td>
            <td><code>${escapeHtml(a.status_text)}</code></td>
            <td>${escapeHtml(a.user || '—')}</td>
            <td>${escapeHtml(a.ip || '—')}</td>
            <td class="cmd-cell" title="${escapeHtml(a.cmd || '')}">${escapeHtml(a.cmd || '—')}</td>
          </tr>
        `;
      })
      .join('');
  }

  const totalPages = Math.max(1, Math.ceil(state.totalMatched / state.limit));
  const currentPage = Math.floor(state.offset / state.limit) + 1;
  els.pageInfo.textContent = `Page ${currentPage} of ${totalPages}`;
  els.btnPrevPage.disabled = state.offset <= 0;
  els.btnNextPage.disabled = state.offset + state.limit >= state.totalMatched;
}

async function initStatus() {
  try {
    const res = await fetch('/api/status');
    const data = await res.json();

    if (data.secBuilt) {
      els.statusDot.className = 'logo-dot ready';
      els.statusText.textContent = 'sec.exe Ready';
    } else {
      els.statusDot.className = 'logo-dot error';
      els.statusText.textContent = 'sec.exe Missing';
    }

    // Populate rules
    state.rulesMap = {};
    els.filterRule.innerHTML = '<option value="ALL">All Rules</option>';
    els.rulesList.innerHTML = (data.rules || [])
      .map((r) => {
        state.rulesMap[String(r.rule_id)] = r;
        const opt = document.createElement('option');
        opt.value = String(r.rule_id);
        opt.textContent = `#${r.rule_id} - ${r.title}`;
        els.filterRule.appendChild(opt);

        return `
          <div class="rule-item">
            <div>
              <strong>#${escapeHtml(r.rule_id)} ${escapeHtml(r.title)}</strong>
              <div class="muted">EventID: ${escapeHtml(r.event_id)} | Type: ${escapeHtml(r.type)}</div>
            </div>
            <span class="sev-pill sev-${escapeHtml(r.severity)}">${escapeHtml(r.severity)}</span>
          </div>
        `;
      })
      .join('');

    // Populate EVTX files
    (data.evtxFiles || []).forEach((f) => {
      const opt = document.createElement('option');
      opt.value = f.path;
      opt.textContent = `${f.name} (${(f.sizeBytes / 1024).toFixed(0)} KB)`;
      els.evtxSelect.appendChild(opt);
    });

    if (data.live?.running) {
      setRunningState('LIVE ETW', 'live');
      startLivePolling();
    } else {
      setRunningState('IDLE', '');
    }
  } catch (err) {
    els.statusDot.className = 'logo-dot error';
    els.statusText.textContent = `Server error: ${err.message}`;
  }
}

els.evtxSelect.addEventListener('change', () => {
  if (els.evtxSelect.value) {
    els.evtxPathInput.value = els.evtxSelect.value;
  }
});

els.btnRunBench.addEventListener('click', async () => {
  setRunningState('BENCHMARKING...', 'running');
  els.consoleOutput.textContent = 'Running sec.exe --benchmark (1,000,000 events)...';
  try {
    const res = await fetch('/api/run/benchmark', { method: 'POST' });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Benchmark failed');
    updateSummaryUI(data.summary, data.metrics, 'bench');
    els.consoleOutput.textContent = data.stdout || data.stderr || 'Done.';
    state.offset = 0;
    await loadAlertsTable();
  } catch (err) {
    els.consoleOutput.textContent = `Error: ${err.message}`;
  } finally {
    setRunningState('IDLE', '');
  }
});

els.btnRunEvtx.addEventListener('click', async () => {
  const evtxPath = els.evtxPathInput.value.trim();
  if (!evtxPath) {
    els.consoleOutput.textContent = 'Please select or enter an EVTX file path.';
    return;
  }
  setRunningState('ANALYZING EVTX...', 'running');
  els.consoleOutput.textContent = `Running sec.exe --evtx "${evtxPath}"...`;
  try {
    const res = await fetch('/api/run/evtx', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ evtxPath }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'EVTX analysis failed');
    updateSummaryUI(data.summary, data.metrics, 'evtx');
    els.consoleOutput.textContent = data.stdout || data.stderr || 'Done.';
    state.offset = 0;
    await loadAlertsTable();
  } catch (err) {
    els.consoleOutput.textContent = `Error: ${err.message}`;
  } finally {
    setRunningState('IDLE', '');
  }
});

els.evtxFileUpload.addEventListener('change', async (e) => {
  const file = e.target.files?.[0];
  if (!file) return;
  setRunningState('UPLOADING EVTX...', 'running');
  els.consoleOutput.textContent = `Uploading and analyzing ${file.name}...`;
  try {
    const res = await fetch('/api/run/evtx-upload', {
      method: 'POST',
      body: file,
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'EVTX upload failed');
    updateSummaryUI(data.summary, data.metrics, 'evtx');
    els.consoleOutput.textContent = data.stdout || data.stderr || 'Done.';
    state.offset = 0;
    await loadAlertsTable();
  } catch (err) {
    els.consoleOutput.textContent = `Error: ${err.message}`;
  } finally {
    setRunningState('IDLE', '');
    els.evtxFileUpload.value = '';
  }
});

function startLivePolling() {
  if (state.liveTimer) clearInterval(state.liveTimer);
  state.liveTimer = setInterval(async () => {
    try {
      const res = await fetch('/api/run/live/poll');
      const data = await res.json();
      updateSummaryUI(data.summary, {}, 'live');
      els.consoleOutput.textContent = (data.logs || []).join('\n') || 'Listening for ETW events...';
      await loadAlertsTable();
      if (!data.running) {
        clearInterval(state.liveTimer);
        state.liveTimer = null;
        setRunningState('IDLE', '');
      }
    } catch {
      // Ignore transient poll error
    }
  }, 1500);
}

els.btnStartLive.addEventListener('click', async () => {
  setRunningState('LIVE ETW', 'live');
  const res = await fetch('/api/run/live/start', { method: 'POST' });
  if (res.ok) {
    startLivePolling();
  } else {
    setRunningState('IDLE', '');
  }
});

els.btnStopLive.addEventListener('click', async () => {
  if (state.liveTimer) {
    clearInterval(state.liveTimer);
    state.liveTimer = null;
  }
  const res = await fetch('/api/run/live/stop', { method: 'POST' });
  const data = await res.json();
  setRunningState('IDLE', '');
  if (data.summary) {
    updateSummaryUI(data.summary, {}, 'live');
    await loadAlertsTable();
  }
});

[els.filterSeverity, els.filterDetector, els.filterRule].forEach((el) => {
  el.addEventListener('change', () => {
    state.offset = 0;
    loadAlertsTable();
  });
});

let searchTimer = null;
els.filterSearch.addEventListener('input', () => {
  clearTimeout(searchTimer);
  searchTimer = setTimeout(() => {
    state.offset = 0;
    loadAlertsTable();
  }, 200);
});

els.btnPrevPage.addEventListener('click', () => {
  state.offset = Math.max(0, state.offset - state.limit);
  loadAlertsTable();
});

els.btnNextPage.addEventListener('click', () => {
  if (state.offset + state.limit < state.totalMatched) {
    state.offset += state.limit;
    loadAlertsTable();
  }
});

initStatus();
