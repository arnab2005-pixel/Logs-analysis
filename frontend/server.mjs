import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');
const SEC_EXE = path.join(ROOT_DIR, 'build', 'sec.exe');
const RULES_PATH = path.join(ROOT_DIR, 'rules', 'default_rules.json');
const ALERTS_PATH = path.join(ROOT_DIR, 'build', 'ui_alerts.jsonl');
const UPLOADED_EVTX = path.join(ROOT_DIR, 'build', 'uploaded.evtx');

const PORT = Number(process.env.PORT || 3030);

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
};

let liveState = {
  running: false,
  proc: null,
  startedAt: null,
  logs: [],
  error: null,
};

function sendJson(res, status, data) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

function readJsonBody(req, maxBytes = 1024 * 1024) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > maxBytes) {
        reject(new Error('Request body too large'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      try {
        const raw = Buffer.concat(chunks).toString('utf8');
        resolve(raw ? JSON.parse(raw) : {});
      } catch (err) {
        reject(err);
      }
    });
    req.on('error', reject);
  });
}

function readRawBody(req, maxBytes = 64 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > maxBytes) {
        reject(new Error('Uploaded file too large (max 64MB)'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

function runSec(args) {
  return new Promise((resolve, reject) => {
    if (!fs.existsSync(SEC_EXE)) {
      reject(new Error(`sec.exe not found at ${SEC_EXE}`));
      return;
    }
    const proc = spawn(SEC_EXE, args, { cwd: ROOT_DIR, windowsHide: true });
    let stdout = '';
    let stderr = '';
    proc.stdout.on('data', (d) => {
      stdout += d.toString('utf8');
    });
    proc.stderr.on('data', (d) => {
      stderr += d.toString('utf8');
    });
    proc.on('error', reject);
    proc.on('close', (code) => {
      resolve({ code, stdout, stderr });
    });
  });
}

function parseBenchmarkMetrics(stdout) {
  const metrics = {};
  const line1 = stdout.match(
    /\[BENCHMARK\]\s+Events:\s*(\d+)\s*\|\s*Elapsed:\s*([\d.]+)\s*s\s*\|\s*Throughput:\s*(\d+)\s*ev\/s/i
  );
  const line2 = stdout.match(
    /\[BENCHMARK\]\s+Latency p50:\s*(\d+)\s*ns\s*\|\s*p99:\s*(\d+)\s*ns\s*\|\s*p99\.9:\s*(\d+)\s*ns\s*\|\s*Drops:\s*(\d+)\s*\|\s*Alerts:\s*(\d+)/i
  );
  if (line1) {
    metrics.events = Number(line1[1]);
    metrics.elapsedSec = Number(line1[2]);
    metrics.throughput = Number(line1[3]);
  }
  if (line2) {
    metrics.p50Ns = Number(line2[1]);
    metrics.p99Ns = Number(line2[2]);
    metrics.p999Ns = Number(line2[3]);
    metrics.drops = Number(line2[4]);
    metrics.alerts = Number(line2[5]);
  }
  return metrics;
}

function parseEvtxMetrics(stdout) {
  const m = stdout.match(/\[EVTX\]\s+Processed\s+(\d+)\s+records,\s+emitted\s+(\d+)\s+alerts/i);
  if (!m) return {};
  return {
    recordsProcessed: Number(m[1]),
    alerts: Number(m[2]),
  };
}

async function summarizeAlertsFile(filePath, sampleLimit = 200) {
  const summary = {
    totalAlerts: 0,
    bySeverity: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0, UNKNOWN: 0 },
    byDetector: { SIGMA: 0, CORRELATION: 0, EWMA_ZSCORE: 0, NOVELTY: 0, UNKNOWN: 0 },
    byRuleId: {},
    byEventId: {},
    maxScore: 0,
    minScore: null,
    avgScore: 0,
    sampleAlerts: [],
  };

  if (!fs.existsSync(filePath)) {
    return summary;
  }

  let scoreSum = 0;
  const rl = readline.createInterface({
    input: fs.createReadStream(filePath, { encoding: 'utf8' }),
    crlfDelay: Infinity,
  });

  for await (const line of rl) {
    if (!line.trim()) continue;
    let obj;
    try {
      obj = JSON.parse(line);
    } catch {
      continue;
    }
    summary.totalAlerts += 1;

    const sev = obj.severity || 'UNKNOWN';
    summary.bySeverity[sev] = (summary.bySeverity[sev] || 0) + 1;

    const det = obj.detector || 'UNKNOWN';
    summary.byDetector[det] = (summary.byDetector[det] || 0) + 1;

    const rid = String(obj.rule_id ?? '0');
    summary.byRuleId[rid] = (summary.byRuleId[rid] || 0) + 1;

    const eid = String(obj.event_id ?? '0');
    summary.byEventId[eid] = (summary.byEventId[eid] || 0) + 1;

    const sc = Number(obj.score ?? 0);
    scoreSum += sc;
    if (sc > summary.maxScore) summary.maxScore = sc;
    if (summary.minScore === null || sc < summary.minScore) summary.minScore = sc;

    if (summary.sampleAlerts.length < sampleLimit) {
      summary.sampleAlerts.push(obj);
    }
  }

  if (summary.totalAlerts > 0) {
    summary.avgScore = Number((scoreSum / summary.totalAlerts).toFixed(3));
  } else {
    summary.minScore = 0;
  }

  return summary;
}

async function queryAlertsFile(filePath, { severity, detector, ruleId, search, offset = 0, limit = 100 }) {
  if (!fs.existsSync(filePath)) {
    return { totalMatched: 0, items: [] };
  }
  const items = [];
  let matched = 0;
  const q = (search || '').toLowerCase();

  const rl = readline.createInterface({
    input: fs.createReadStream(filePath, { encoding: 'utf8' }),
    crlfDelay: Infinity,
  });

  for await (const line of rl) {
    if (!line.trim()) continue;
    let obj;
    try {
      obj = JSON.parse(line);
    } catch {
      continue;
    }
    if (severity && severity !== 'ALL' && obj.severity !== severity) continue;
    if (detector && detector !== 'ALL' && obj.detector !== detector) continue;
    if (ruleId && ruleId !== 'ALL' && String(obj.rule_id) !== String(ruleId)) continue;
    if (q) {
      const hay = `${obj.rule_id} ${obj.event_id} ${obj.severity} ${obj.detector} ${obj.status_text} ${obj.user} ${obj.ip} ${obj.cmd} ${obj.entity_hash}`.toLowerCase();
      if (!hay.includes(q)) continue;
    }
    if (matched >= offset && items.length < limit) {
      items.push(obj);
    }
    matched += 1;
  }

  return { totalMatched: matched, items };
}

function listAvailableEvtxFiles() {
  const found = [];
  const winLogs = 'C:\\Windows\\System32\\winevt\\Logs';
  try {
    if (fs.existsSync(winLogs)) {
      const entries = fs.readdirSync(winLogs);
      for (const name of entries) {
        if (name.toLowerCase().endsWith('.evtx')) {
          const full = path.join(winLogs, name);
          try {
            const st = fs.statSync(full);
            if (st.size > 0) {
              found.push({ name, path: full, sizeBytes: st.size });
            }
          } catch {
            // Skip unreadable system logs
          }
        }
      }
    }
  } catch {
    // Ignore permission errors
  }
  return found.slice(0, 40);
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url || '/', `http://localhost:${PORT}`);
  const pathname = url.pathname;

  try {
    if (req.method === 'GET' && pathname === '/api/status') {
      let rules = [];
      try {
        const raw = fs.readFileSync(RULES_PATH, 'utf8');
        rules = JSON.parse(raw).rules || [];
      } catch {
        rules = [];
      }
      return sendJson(res, 200, {
        secBuilt: fs.existsSync(SEC_EXE),
        secPath: SEC_EXE,
        rules,
        evtxFiles: listAvailableEvtxFiles(),
        live: {
          running: liveState.running,
          startedAt: liveState.startedAt,
          logs: liveState.logs.slice(-30),
          error: liveState.error,
        },
      });
    }

    if (req.method === 'POST' && pathname === '/api/run/benchmark') {
      if (liveState.running) {
        return sendJson(res, 409, { error: 'Stop live ETW mode before running benchmark.' });
      }
      const result = await runSec([
        '--benchmark',
        '--rules',
        RULES_PATH,
        '--out',
        ALERTS_PATH,
      ]);
      const metrics = parseBenchmarkMetrics(result.stdout);
      const summary = await summarizeAlertsFile(ALERTS_PATH, 250);
      return sendJson(res, 200, {
        ok: result.code === 0,
        exitCode: result.code,
        metrics,
        summary,
        stdout: result.stdout.slice(-4000),
        stderr: result.stderr,
      });
    }

    if (req.method === 'POST' && pathname === '/api/run/evtx') {
      if (liveState.running) {
        return sendJson(res, 409, { error: 'Stop live ETW mode before analyzing EVTX.' });
      }
      const body = await readJsonBody(req);
      const evtxPath = (body.evtxPath || '').trim();
      if (!evtxPath) {
        return sendJson(res, 400, { error: 'evtxPath is required' });
      }
      if (!fs.existsSync(evtxPath)) {
        return sendJson(res, 404, { error: `EVTX file not found: ${evtxPath}` });
      }
      const result = await runSec([
        '--evtx',
        evtxPath,
        '--rules',
        RULES_PATH,
        '--out',
        ALERTS_PATH,
      ]);
      const metrics = parseEvtxMetrics(result.stdout);
      const summary = await summarizeAlertsFile(ALERTS_PATH, 250);
      return sendJson(res, 200, {
        ok: result.code === 0,
        exitCode: result.code,
        evtxPath,
        metrics,
        summary,
        stdout: result.stdout.slice(-4000),
        stderr: result.stderr,
      });
    }

    if (req.method === 'POST' && pathname === '/api/run/evtx-upload') {
      if (liveState.running) {
        return sendJson(res, 409, { error: 'Stop live ETW mode before analyzing EVTX.' });
      }
      const buf = await readRawBody(req);
      if (!buf.length) {
        return sendJson(res, 400, { error: 'Empty EVTX upload' });
      }
      fs.writeFileSync(UPLOADED_EVTX, buf);
      const result = await runSec([
        '--evtx',
        UPLOADED_EVTX,
        '--rules',
        RULES_PATH,
        '--out',
        ALERTS_PATH,
      ]);
      const metrics = parseEvtxMetrics(result.stdout);
      const summary = await summarizeAlertsFile(ALERTS_PATH, 250);
      return sendJson(res, 200, {
        ok: result.code === 0,
        exitCode: result.code,
        evtxPath: 'uploaded.evtx',
        metrics,
        summary,
        stdout: result.stdout.slice(-4000),
        stderr: result.stderr,
      });
    }

    if (req.method === 'POST' && pathname === '/api/run/live/start') {
      if (liveState.running) {
        return sendJson(res, 200, { running: true, message: 'Already running' });
      }
      if (!fs.existsSync(SEC_EXE)) {
        return sendJson(res, 500, { error: 'sec.exe not found' });
      }
      try {
        fs.writeFileSync(ALERTS_PATH, '');
      } catch {
        // Ignore
      }
      const proc = spawn(SEC_EXE, ['--live', '--rules', RULES_PATH, '--out', ALERTS_PATH], {
        cwd: ROOT_DIR,
        windowsHide: true,
      });
      liveState = {
        running: true,
        proc,
        startedAt: Date.now(),
        logs: ['Started sec.exe --live'],
        error: null,
      };
      proc.stdout.on('data', (d) => {
        const lines = d.toString('utf8').split(/\r?\n/).filter(Boolean);
        liveState.logs.push(...lines);
        if (liveState.logs.length > 200) {
          liveState.logs = liveState.logs.slice(-200);
        }
      });
      proc.stderr.on('data', (d) => {
        const lines = d.toString('utf8').split(/\r?\n/).filter(Boolean);
        liveState.logs.push(...lines.map((l) => `[ERR] ${l}`));
        if (lines.length) liveState.error = lines[lines.length - 1];
      });
      proc.on('close', (code) => {
        liveState.running = false;
        liveState.proc = null;
        liveState.logs.push(`Process exited with code ${code}`);
      });
      return sendJson(res, 200, { running: true });
    }

    if (req.method === 'POST' && pathname === '/api/run/live/stop') {
      if (liveState.proc) {
        liveState.proc.kill();
        liveState.running = false;
        liveState.proc = null;
      }
      const summary = await summarizeAlertsFile(ALERTS_PATH, 250);
      return sendJson(res, 200, { running: false, summary });
    }

    if (req.method === 'GET' && pathname === '/api/run/live/poll') {
      const summary = await summarizeAlertsFile(ALERTS_PATH, 250);
      return sendJson(res, 200, {
        running: liveState.running,
        startedAt: liveState.startedAt,
        logs: liveState.logs.slice(-40),
        error: liveState.error,
        summary,
      });
    }

    if (req.method === 'GET' && pathname === '/api/alerts') {
      const severity = url.searchParams.get('severity') || 'ALL';
      const detector = url.searchParams.get('detector') || 'ALL';
      const ruleId = url.searchParams.get('rule_id') || 'ALL';
      const search = url.searchParams.get('search') || '';
      const offset = Math.max(0, Number(url.searchParams.get('offset') || 0));
      const limit = Math.min(500, Math.max(1, Number(url.searchParams.get('limit') || 100)));

      const result = await queryAlertsFile(ALERTS_PATH, {
        severity,
        detector,
        ruleId,
        search,
        offset,
        limit,
      });
      return sendJson(res, 200, result);
    }

    // Static file serving from frontend/
    let filePath = path.join(__dirname, pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, ''));
    if (!filePath.startsWith(__dirname)) {
      res.writeHead(403);
      return res.end('Forbidden');
    }
    if (!fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
      res.writeHead(404);
      return res.end('Not found');
    }
    const ext = path.extname(filePath).toLowerCase();
    res.writeHead(200, { 'Content-Type': MIME_TYPES[ext] || 'application/octet-stream' });
    fs.createReadStream(filePath).pipe(res);
  } catch (err) {
    sendJson(res, 500, { error: err.message || 'Internal Server Error' });
  }
});

server.listen(PORT, '127.0.0.1', () => {
  console.log(`SEC Visualization Server running at http://127.0.0.1:${PORT}`);
});
