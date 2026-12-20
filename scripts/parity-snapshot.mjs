// T0.3 parity snapshot runner.
// Captures authenticated official module GET snapshots, normalizes volatile
// values, saves fixtures under tests/parity/fixtures/<module>.json, runs the
// same requests against lucky-rs and writes tests/parity/PARITY_REPORT.md +
// tests/parity/parity_report.json.
//
// Usage:
//   node scripts/parity-snapshot.mjs                 # spawn dedicated oracle + Rust, capture & compare
//   node scripts/parity-snapshot.mjs --use-fixtures  # compare Rust against committed official fixtures
//   OFFICIAL_ORIGIN=http://127.0.0.1:16651 RUST_ORIGIN=http://127.0.0.1:16602 \
//     node scripts/parity-snapshot.mjs --external   # use already-running servers (never mutates oracle config)
//   node scripts/parity-snapshot.mjs --only ddns,cron
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import crypto from 'node:crypto';
import { spawn, execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const argv = process.argv.slice(2);
const hasFlag = (f) => argv.includes(f);
const argVal = (f, def) => { const i = argv.indexOf(f); return i >= 0 && argv[i + 1] ? argv[i + 1] : def; };
const only = new Set((argVal('--only', '') || '').split(',').map(s => s.trim()).filter(Boolean));
const useFixtures = hasFlag('--use-fixtures');
const external = hasFlag('--external');
const catalogPath = path.resolve(argVal('--catalog', path.join(REPO, 'tests/parity/endpoints.json')));
const fixturesDir = path.resolve(argVal('--fixtures', path.join(REPO, 'tests/parity/fixtures')));
const reportMdPath = path.resolve(argVal('--report-md', path.join(REPO, 'tests/parity/PARITY_REPORT.md')));
const reportJsonPath = path.resolve(argVal('--report-json', path.join(REPO, 'tests/parity/parity_report.json')));
const catalog = JSON.parse(fs.readFileSync(catalogPath, 'utf8'));
const RUST_PASSWORD = process.env.LUCKY_ADMIN_PASSWORD || 'parity-pass-123';
const OFFICIAL_ACCOUNT = process.env.OFFICIAL_ACCOUNT || '666';
const OFFICIAL_PASSWORD = process.env.OFFICIAL_PASSWORD || '666';

const sleep = (ms) => new Promise(r => setTimeout(r, ms));
function freePort() {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.unref();
    s.on('error', reject);
    s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => resolve(p)); });
  });
}
async function waitUrl(url, timeoutMs = 20000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const r = await fetch(url);
      if (r.status < 500) return true;
    } catch {}
    await sleep(150);
  }
  return false;
}
async function stopProc(proc) {
  if (!proc || proc.exitCode !== null) return;
  await new Promise((resolve) => {
    const timer = setTimeout(() => { try { proc.kill('SIGKILL'); } catch {} }, 2500);
    proc.once('exit', () => { clearTimeout(timer); resolve(); });
    try { proc.kill('SIGTERM'); } catch { clearTimeout(timer); resolve(); }
  });
}

const cleanups = [];
async function spawnOracle() {
  const httpPort = await freePort();
  const httpsPort = await freePort();
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'lucky-parity-oracle-'));
  const restoredBin = process.env.RESTORED_GO_BIN || path.join(REPO, 'restored-go/bin/lucky-restored');
  const useFresh = process.env.PARITY_ORACLE_DATA !== 'copy';
  let account = 'lucky', password = 'lucky';
  if (useFresh && fs.existsSync(restoredBin)) {
    // Fresh official installation: restored-go writes the official default LKCF
    // base config (default account lucky/lucky) and we reserve unique ports.
    try {
      // Set only the HTTPS port; the HTTP port is passed to the oracle via -port.
      // (restored-go -setconf rewrites AdminWebListenPort to its flag default on each call.)
      execFileSync(restoredBin, ['-cd', dataDir, '-setconf', '-key', 'AdminWebListenHttpsPort', '-value', String(httpsPort)], { stdio: 'ignore' });
    } catch (e) { console.error('warn: setconf failed:', e.message); }
  } else {
    const srcData = process.env.OFFICIAL_DATA_DIR || '/workspace/lucky-official/data';
    fs.cpSync(srcData, dataDir, { recursive: true });
    account = process.env.OFFICIAL_ACCOUNT || '666';
    password = process.env.OFFICIAL_PASSWORD || '666';
    if (fs.existsSync(restoredBin)) {
      try {
        execFileSync(restoredBin, ['-cd', dataDir, '-setconf', '-key', 'AdminWebListenHttpsPort', '-value', String(httpsPort)], { stdio: 'ignore' });
      } catch (e) { console.error('warn: setconf failed:', e.message); }
    }
  }
  if (process.env.OFFICIAL_ACCOUNT) account = process.env.OFFICIAL_ACCOUNT;
  if (process.env.OFFICIAL_PASSWORD) password = process.env.OFFICIAL_PASSWORD;
  const bin = process.env.OFFICIAL_BIN || '/workspace/lucky-official/lucky';
  if (!fs.existsSync(bin)) throw new Error(`official oracle binary not found: ${bin}`);
  let log = '';
  const proc = spawn(bin, ['-port', String(httpPort), '-cd', dataDir], { stdio: ['ignore', 'pipe', 'pipe'] });
  proc.stdout.on('data', d => { log += d.toString(); });
  proc.stderr.on('data', d => { log += d.toString(); });
  cleanups.push(async () => { await stopProc(proc); try { fs.rmSync(dataDir, { recursive: true, force: true }); } catch {} });
  const origin = `http://127.0.0.1:${httpPort}`;
  if (!(await waitUrl(origin + '/LoginPageConfig', 15000))) throw new Error(`oracle did not start on ${origin}: ${log.slice(0, 500)}`);
  return { origin, mode: 'spawned-fresh-oracle', account, password };
}
async function spawnRust() {
  const port = await freePort();
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'lucky-parity-rust-'));
  const dataDir = path.join(root, 'data');
  fs.mkdirSync(dataDir, { recursive: true });
  const candidates = [
    process.env.LUCKY_BIN,
    path.join(REPO, 'dist/lucky-rs-linux-x86_64-musl.raw'),
    path.join(REPO, 'target/release/lucky-rs'),
  ].filter(Boolean);
  const bin = candidates.find(p => fs.existsSync(p));
  if (!bin) throw new Error('no lucky-rs binary found (set LUCKY_BIN)');
  let log = '';
  const proc = spawn(bin, [], {
    cwd: REPO,
    env: {
      ...process.env,
      LUCKY_LISTEN: `127.0.0.1:${port}`,
      LUCKY_TLS: '0',
      LUCKY_DATA_DIR: dataDir,
      LUCKY_WEB_DIR: path.join(REPO, 'web'),
      LUCKY_ADMIN_PASSWORD: RUST_PASSWORD,
      RUST_LOG: 'error',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  proc.stdout.on('data', d => { log += d.toString(); });
  proc.stderr.on('data', d => { log += d.toString(); });
  cleanups.push(async () => { await stopProc(proc); try { fs.rmSync(root, { recursive: true, force: true }); } catch {} });
  const origin = `http://127.0.0.1:${port}`;
  if (!(await waitUrl(origin + '/LoginPageConfig', 20000))) throw new Error(`lucky-rs did not start on ${origin}: ${log.slice(0, 500)}`);
  return { origin, mode: 'spawned-lucky-rs', account: 'lucky', password: RUST_PASSWORD };
}

function encryptLogin(account, password, ch) {
  const payload = JSON.stringify({ account, password, challengeId: ch.challengeId, nonce: ch.nonce, twoFA: '' });
  return crypto.publicEncrypt({ key: ch.publicKey, padding: crypto.constants.RSA_PKCS1_PADDING }, Buffer.from(payload)).toString('base64');
}
async function login(origin, account, password) {
  let lastErr = '';
  for (let attempt = 0; attempt < 6; attempt++) {
    const session = crypto.randomBytes(32).toString('hex');
    try {
      const cr = await fetch(origin + '/api/login/challenge', { headers: { 'Lucky-Login-Session': session } });
      const ct = await cr.text();
      let ch = null;
      try { ch = JSON.parse(ct); } catch {}
      if (!ch || !ch.publicKey) { lastErr = `challenge ${cr.status}: ${ct.slice(0, 160)}`; await sleep(500); continue; }
      const lr = await fetch(origin + '/api/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Lucky-Login-Session': session },
        body: JSON.stringify({ challengeId: ch.challengeId, cipherText: encryptLogin(account, password, ch) }),
      });
      const lt = await lr.text();
      let lj = null;
      try { lj = JSON.parse(lt); } catch {}
      if (lj && lj.token) return lj.token;
      lastErr = `login ${lr.status}: ${lt.slice(0, 160)}`;
    } catch (e) { lastErr = e.message; }
    await sleep(500);
  }
  throw new Error(`login failed for ${origin}: ${lastErr}`);
}
async function waitOfficialReady(origin, token) {
  const start = Date.now();
  while (Date.now() - start < 6000) {
    try {
      const r = await fetch(origin + '/api/modules/list', { headers: { 'Lucky-Admin-Token': token, 'Content-Type': 'application/json' } });
      if (r.status === 200) {
        const j = await r.json();
        const mods = Array.isArray(j.Modules) ? j.Modules : [];
        const det = Array.isArray(j.detailedModules) ? j.detailedModules : [];
        const np = det.find((m) => m.key === 'nativepasskey');
        if (mods.length >= 24 && det.length >= 24 && np && np.lifecycleState === 'running') return true;
      }
    } catch {}
    await sleep(120);
  }
  return false;
}
async function getJson(origin, token, p) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 12000);
  try {
    const r = await fetch(origin + p, {
      headers: { 'Lucky-Admin-Token': token, 'Content-Type': 'application/json' },
      signal: controller.signal,
    });
    const text = await r.text();
    let body = null;
    try { body = JSON.parse(text); } catch {}
    return { status: r.status, contentType: r.headers.get('content-type') || '', body, text: body === null ? text.slice(0, 400) : undefined };
  } catch (e) {
    return { status: 0, error: e.name === 'AbortError' ? 'timeout' : e.message };
  } finally { clearTimeout(timer); }
}

const VOLATILE_KEY = /(token|password|passwd|secret|privatekey|nonce|challenge|session|ticket|csrf|cookie|traceid|pid|ppid|uptime|timestamp|updatedat|createdat|expiresat|lastupdate|lastseen|startedat|finishedat|duration|elapsed|querytime|runtime|boottime|currentprocessusedcpu|processusedmem|lastnetinspeed|lastnetoutspeed|netin|netout|handlecount|numgc|goroutine|heap|rss|cpuusage|cpuload|memoryusage|memusage|loadavg|adminweblistenport|adminweblistenhttpsport|totalconnections|externalconnections|listeningconnections|listeningprocesses|runningprocesses|totalprocesses|establishedcount|logscount|detectedat|lastchecked|sampledat|totlemem|usedmem|unusedmem|usedcpu|availablebytes|effectivetotalbytes)/i;
const VOLATILE_TIME = /(^|_)(time|date|now|localtime|lasttime|lastrun)(_|$)|logtime/i;
const REDACT = '<redacted>';
const TIME = '<time>';
function normalize(value, key = '') {
  if (value === null || value === undefined) return value;
  if (key === 'log' && typeof value === 'string') return REDACT;
  if (key === 'LogContent' && typeof value === 'string') {
    return value
      .replace(/^\[PortTrap\] \d{4}\/\d{2}\/\d{2} \d{2}:\d{2}:\d{2}\.\d+ /, '[PortTrap] <time> ')
      .replace(/\/(?:tmp|workspace)\/[^\s]+/g, '<path>');
  }
  if ((key === 'SafeURL' || key === 'BasicAccount') && typeof value === 'string') return value ? REDACT : value;
  if (key === 'logs' && Array.isArray(value) && value[0] && typeof value[0] === 'object' && 'log' in value[0]) return value.length ? [normalize(value[0], 'log')] : [];
  if (key === 'active' || key === 'publicActive') return typeof value === 'number' ? 0 : value;
  if (key === 'summary' && value && typeof value === 'object' && ('topCPU' in value || 'externalCount' in value)) return { _kind: 'host-summary' };
  if (value && typeof value === 'object' && !Array.isArray(value) && 'page' in value && 'pageSize' in value && 'summary' in value && Array.isArray(value.list)) {
    return {
      _kind: 'host-list',
      list: normalize(value.list, 'list'),
      page: value.page,
      pageSize: value.pageSize,
      ret: value.ret,
      summary: normalize(value.summary, 'summary'),
      total: typeof value.total === 'number' ? (value.total > 0 ? 1 : 0) : value.total
    };
  }
  if (Array.isArray(value)) {
    // Local path browser directory listings are host/filesystem dependent
    // (timestamps, sizes, filenames, paths). Keep structural properties only.
    if (value.length && value[0] && typeof value[0] === 'object' && 'isDir' in value[0] && 'readable' in value[0] && 'modTime' in value[0] && 'name' in value[0] && 'path' in value[0]) {
      const dirs = value.filter(v => v.isDir === true);
      const files = value.filter(v => v.isDir === false);
      const keys = Array.from(new Set(value.flatMap(v => Object.keys(v)))).sort();
      const firstFile = value.findIndex(v => v.isDir !== true);
      const lastDir = value.map(v => v.isDir === true).lastIndexOf(true);
      const dirsFirst = firstFile === -1 || firstFile > lastDir;
      return [{ _kind: 'local-path-entries', hasDirs: dirs.length > 0, hasFiles: files.length > 0, dirsFirst, readable: value.every(v => v.readable === true), fields: keys }];
    }
    if (value.length && value[0] && typeof value[0] === 'object' && 'command' in value[0] && 'username' in value[0]) return value.length ? [{ _kind: 'host-process' }] : [];
    if (value.length && value[0] && typeof value[0] === 'object' && 'protocol' in value[0] && 'localPort' in value[0]) return value.length ? [{ _kind: 'host-connection' }] : [];
    return value.map((v) => normalize(v, key));
  }
  if (typeof value === 'object') {
    const out = {};
    for (const k of Object.keys(value).sort()) out[k] = normalize(value[k], k);
    return out;
  }
  if (typeof key === 'string' && (VOLATILE_KEY.test(key) || VOLATILE_TIME.test(key))) {
    return typeof value === 'number' ? (VOLATILE_TIME.test(key) ? TIME : 0) : (VOLATILE_TIME.test(key) ? TIME : REDACT);
  }
  if (typeof value === 'string') {
    // Timestamps embedded in sample payloads/catalogs are generated relative to capture time.
    if (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/.test(value)) return TIME;
    // LightPanel request/revision ids are random per process.
    if (/^lp_[0-9a-f]{32}$/.test(value)) return '<lp-id>';
    // Normalize host-specific absolute data directories out of fixture values.
    if (/^\/(?:tmp|workspace)(?:\/|$)/.test(value)) return '<path>';
  }
  return value;
}
function normalizeModule(module, path, body) {
  if (module !== 'ingressprotection' || !body || typeof body !== 'object') return body;
  if (path === '/api/ingress-protection/runtime' && body.runtime && typeof body.runtime === 'object') {
    const rt = body.runtime;
    for (const k of ['totalTCPActive', 'totalProtocolActive', 'totalUDPActive']) {
      if (typeof rt[k] === 'number') rt[k] = 0;
    }
    for (const mapKey of ['classTCPActive', 'workActive', 'reasonCounts']) {
      if (rt[mapKey] && typeof rt[mapKey] === 'object') {
        for (const k of Object.keys(rt[mapKey])) if (typeof rt[mapKey][k] === 'number') rt[mapKey][k] = 0;
      }
    }
    if (rt.workClassActive && typeof rt.workClassActive === 'object') {
      for (const wk of Object.keys(rt.workClassActive)) {
        const m = rt.workClassActive[wk];
        if (m && typeof m === 'object') for (const k of Object.keys(m)) if (typeof m[k] === 'number') m[k] = 0;
      }
    }
    if (rt.platformResource && typeof rt.platformResource === 'object' && typeof rt.platformResource.current === 'number') rt.platformResource.current = 0;
    if (rt.processPressure && typeof rt.processPressure === 'object') {
      if (typeof rt.processPressure.cpuPercent === 'number') rt.processPressure.cpuPercent = 0;
      if (typeof rt.processPressure.rawCPUPercent === 'number') rt.processPressure.rawCPUPercent = 0;
    }
    if (Array.isArray(rt.endpoints)) {
      for (const e of rt.endpoints) {
        if (!e || typeof e !== 'object') continue;
        for (const k of ['active', 'accepted', 'rejected', 'protocolActive', 'udpActive', 'udpAccepted', 'udpRejected']) {
          if (typeof e[k] === 'number') e[k] = 0;
        }
        for (const k of ['id', 'address']) {
          if (typeof e[k] === 'string') e[k] = e[k].replace(/:(\d+)$/, ':<port>');
        }
        if (e.workActive && typeof e.workActive === 'object') {
          for (const k of Object.keys(e.workActive)) if (typeof e.workActive[k] === 'number') e.workActive[k] = 0;
        }
      }
    }
    if (Array.isArray(rt.blockedPrefixes)) rt.blockedPrefixes = [];
    if (Array.isArray(rt.recentDecisions)) rt.recentDecisions = [];
    return body;
  }
  if (path === '/api/ingress-protection/connections' && body.page && Array.isArray(body.page.items)) {
    const items = body.page.items;
    const fields = Array.from(new Set(items.flatMap(it => it && typeof it === 'object' ? Object.keys(it) : []))).sort();
    body.page = {
      items: items.length ? [{ _kind: 'ingress-connection', fields }] : [],
      limit: body.page.limit,
      offset: body.page.offset,
      total: body.page.total > 0 ? 1 : 0,
    };
    return body;
  }
  if (path === '/api/ingress-protection/history') {
    if (typeof body.snapshot === 'string' && /^[A-Z0-9]{26}$/.test(body.snapshot)) body.snapshot = '<snapshot>';
    return body;
  }
  return body;
}
function typeOf(v) {
  if (v === null) return 'null';
  if (Array.isArray(v)) return 'array';
  return typeof v;
}
function diffValues(a, b, p, out, stats) {
  const ta = typeOf(a), tb = typeOf(b);
  if (ta !== tb) { out.push({ path: p, kind: 'type', official: ta, rust: tb }); return; }
  if (ta === 'object') {
    const ka = Object.keys(a), kb = Object.keys(b);
    const keys = new Set([...ka, ...kb]);
    for (const k of [...keys].sort()) {
      const np = p ? `${p}.${k}` : k;
      if (!(k in a)) { out.push({ path: np, kind: 'missing-in-official', rust: b[k] }); stats.extraKeys++; }
      else if (!(k in b)) { out.push({ path: np, kind: 'missing-in-rust', official: a[k] }); stats.missingKeys++; }
      else diffValues(a[k], b[k], np, out, stats);
    }
    return;
  }
  if (ta === 'array') {
    if (a.length !== b.length) { out.push({ path: p, kind: 'array-length', official: a.length, rust: b.length }); stats.arrayLengthDiffs++; }
    const n = Math.min(a.length, b.length, 20);
    for (let i = 0; i < n; i++) diffValues(a[i], b[i], `${p}[${i}]`, out, stats);
    return;
  }
  if (a !== b) { out.push({ path: p, kind: 'value', official: a, rust: b }); stats.valueDiffs++; }
}

const summary = [];
let totalEndpoints = 0, totalMatched = 0, totalDiff = 0, totalOfficialErrors = 0, totalRustErrors = 0;
const allResults = [];
let oracle = null, rust = null;

try {
  if (!useFixtures) {
    if (external) {
      const origin = process.env.OFFICIAL_ORIGIN;
      if (!origin) throw new Error('--external requires OFFICIAL_ORIGIN');
      oracle = { origin, mode: 'external-oracle', account: OFFICIAL_ACCOUNT, password: OFFICIAL_PASSWORD };
      const oToken = await login(oracle.origin, oracle.account, oracle.password);
      oracle.token = oToken;
      await waitOfficialReady(oracle.origin, oracle.token);
    } else {
      oracle = await spawnOracle();
      oracle.token = await login(oracle.origin, oracle.account, oracle.password);
      await waitOfficialReady(oracle.origin, oracle.token);
    }
  } else {
    console.error('using committed official fixtures:', fixturesDir);
  }
  if (external) {
    const origin = process.env.RUST_ORIGIN;
    if (!origin) throw new Error('--external requires RUST_ORIGIN');
    rust = { origin, mode: 'external-rust', account: 'lucky', password: process.env.RUST_PASSWORD || 'lucky' };
  } else {
    rust = await spawnRust();
  }
  rust.token = await login(rust.origin, rust.account, rust.password);

  fs.mkdirSync(fixturesDir, { recursive: true });
  for (const [module, paths] of Object.entries(catalog.modules)) {
    if (only.size && !only.has(module)) continue;
    const fixtureFile = path.join(fixturesDir, `${module}.json`);
    let fixture = null;
    if (useFixtures) {
      if (!fs.existsSync(fixtureFile)) { console.error(`missing fixture for ${module}: ${fixtureFile}`); continue; }
      fixture = JSON.parse(fs.readFileSync(fixtureFile, 'utf8'));
    } else {
      fixture = { module, source: 'official Lucky 3.10.0 oracle', generatedBy: 'scripts/parity-snapshot.mjs', endpoints: {} };
    }
    const moduleResults = [];
    let moduleMatched = 0, moduleDiff = 0, moduleOfficialErr = 0, moduleRustErr = 0;
    for (const p of paths) {
      totalEndpoints++;
      let official;
      if (useFixtures) {
        const fe = fixture.endpoints[p];
        if (!fe) { moduleOfficialErr++; totalOfficialErrors++; moduleResults.push({ path: p, error: 'missing fixture entry' }); continue; }
        official = fe;
      } else {
        official = await getJson(oracle.origin, oracle.token, p);
        const officialNorm = official.body !== null && official.body !== undefined ? normalizeModule(module, p, normalize(official.body)) : official.text;
        fixture.endpoints[p] = { status: official.status, body: officialNorm };
        if (official.status === 0 || official.status >= 400 || official.body === null) {
          moduleOfficialErr++; totalOfficialErrors++;
        }
      }
      const rustRes = await getJson(rust.origin, rust.token, p);
      if (rustRes.status === 0 || rustRes.status >= 400 || rustRes.body === null) {
        moduleRustErr++; totalRustErrors++;
      }
      const officialBody = official.body !== undefined ? official.body : null;
      const normOfficial = officialBody !== null && officialBody !== undefined ? normalizeModule(module, p, normalize(officialBody)) : official.body;
      const normRust = rustRes.body !== null && rustRes.body !== undefined ? normalizeModule(module, p, normalize(rustRes.body)) : rustRes.text;
      const diffs = [];
      const stats = { missingKeys: 0, extraKeys: 0, valueDiffs: 0, arrayLengthDiffs: 0 };
      if (official.status !== rustRes.status) {
        diffs.push({ path: '$status', kind: 'status', official: official.status, rust: rustRes.status });
      }
      if (official.status < 400 && rustRes.status < 400 && normOfficial !== null && normRust !== null) {
        diffValues(normOfficial, normRust, '', diffs, stats);
      } else if (official.status !== rustRes.status && official.status < 400 && rustRes.status >= 400) {
        // status diff already recorded
      }
      const matched = diffs.length === 0;
      if (matched) { moduleMatched++; totalMatched++; }
      else { moduleDiff++; totalDiff++; }
      const result = {
        module, path: p, matched,
        officialStatus: official.status, rustStatus: rustRes.status,
        stats, diffs: diffs.slice(0, 60),
        diffCount: diffs.length,
      };
      moduleResults.push(result);
      allResults.push(result);
    }
    summary.push({ module, endpoints: paths.length, matched: moduleMatched, diff: moduleDiff, officialErrors: moduleOfficialErr, rustErrors: moduleRustErr, results: moduleResults });
    if (!useFixtures) {
      fs.writeFileSync(fixtureFile, JSON.stringify(fixture, null, 2) + '\n');
    }
    console.log(`${module}: ${moduleMatched}/${paths.length} matched, ${moduleDiff} diff${moduleOfficialErr ? `, ${moduleOfficialErr} official-error` : ''}${moduleRustErr ? `, ${moduleRustErr} rust-error` : ''}`);
  }
} catch (e) {
  console.error('parity runner error:', e.stack || e.message);
  for (const c of cleanups) { try { await c(); } catch {} }
  process.exit(1);
}
for (const c of cleanups) { try { await c(); } catch {} }

const report = {
  generatedBy: 'scripts/parity-snapshot.mjs',
  officialSource: oracle ? oracle.mode : 'committed fixtures (' + path.relative(REPO, fixturesDir) + ')',
  rustSource: rust.mode,
  counts: { endpoints: totalEndpoints, matched: totalMatched, diff: totalDiff, officialErrors: totalOfficialErrors, rustErrors: totalRustErrors },
  modules: summary.map(({ results, ...rest }) => rest),
  results: allResults,
};
fs.writeFileSync(reportJsonPath, JSON.stringify(report, null, 2) + '\n');

let md = '';
md += '# Official vs Rust parity snapshot report (T0.3)\n\n';
md += `Generated by \`node scripts/parity-snapshot.mjs\`. Official source: ${report.officialSource}; Rust source: ${report.rustSource}.\n\n`;
md += 'Volatile fields (tokens, timestamps, runtime gauges, temp paths) are normalized before comparison; all JSON keys/types and stable values are diffed recursively.\n\n';
md += '## Summary\n\n';
md += `- Endpoints compared: **${totalEndpoints}**\n`;
md += `- Exact structural/value matches: **${totalMatched}**\n`;
md += `- Endpoints with differences: **${totalDiff}**\n`;
md += `- Official fetch/non-JSON errors: **${totalOfficialErrors}**\n`;
md += `- Rust fetch/non-JSON errors: **${totalRustErrors}**\n\n`;
md += '## Per-module results\n\n';
md += '| Module | Endpoints | Matched | Diff | Official errors | Rust errors |\n|---|---:|---:|---:|---:|---:|\n';
for (const m of summary) md += `| ${m.module} | ${m.endpoints} | ${m.matched} | ${m.diff} | ${m.officialErrors} | ${m.rustErrors} |\n`;
md += '\n## Differences\n\n';
md += 'Detailed diffs are capped at 12 entries per endpoint here; full details are in `tests/parity/parity_report.json`.\n\n';
for (const m of summary) {
  const diffs = m.results.filter(r => !r.matched);
  if (!diffs.length && !m.officialErrors && !m.rustErrors) continue;
  md += `### ${m.module}\n\n`;
  for (const r of diffs) {
    md += `- \`${r.path}\` official=${r.officialStatus} rust=${r.rustStatus}, ${r.diffCount} diff(s)`;
    if (r.error) md += ` (${r.error})`;
    md += '\n';
    const items = (r.diffs || []).slice(0, 12);
    for (const d of items) {
      const os = d.official === undefined ? '' : ` official=${JSON.stringify(d.official).slice(0, 100)}`;
      const rs = d.rust === undefined ? '' : ` rust=${JSON.stringify(d.rust).slice(0, 100)}`;
      md += `  - \`${d.path}\` ${d.kind}${os}${rs}\n`;
    }
    if (r.diffCount > 12) md += `  - ... ${r.diffCount - 12} more\n`;
  }
  md += '\n';
}
fs.writeFileSync(reportMdPath, md);
console.log(`PARITY SNAPSHOT: ${totalMatched}/${totalEndpoints} matched, ${totalDiff} diffs, ${totalOfficialErrors} official errors, ${totalRustErrors} rust errors`);
process.exit(0);
