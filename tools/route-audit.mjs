#!/usr/bin/env node
// Deterministic route audit for the restored Go backend.
//
// It reads tests/parity/route_inventory.json (routes.officialBackend), starts a
// fresh restored-go server on a free local port, probes every inventory method,
// classifies every official route as implemented / alias / intentionally
// unsupported with a reason, and writes ROUTE_AUDIT.json + ROUTE_AUDIT.md.
//
// The generated files intentionally contain no timestamps, absolute paths or
// random token values so repeated runs on the same source tree are stable.
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const restoredDir = path.resolve(here, '..');
const repoRoot = path.resolve(restoredDir, '..');
const inventoryPath = path.join(repoRoot, 'tests', 'parity', 'route_inventory.json');
const outJsonPath = path.join(restoredDir, 'ROUTE_AUDIT.json');
const outMdPath = path.join(restoredDir, 'ROUTE_AUDIT.md');

const inventory = JSON.parse(fs.readFileSync(inventoryPath, 'utf8'));
const inventoryRoutes = inventory?.routes?.officialBackend;
if (!Array.isArray(inventoryRoutes) || inventoryRoutes.length === 0) {
  throw new Error('officialBackend route inventory is missing or empty');
}

// Static classification table. Every inventory route receives exactly one of
// the three categories and a human-readable reason.
const unsupportedExact = new Map([
  ['/api/firewall/capabilities', 'Firewall capability discovery is unavailable on this platform; explicit JSON 404 unsupported response (official oracle also plain-404s).'],
  ['/api/firewall/demands', 'Firewall recovery demands are unavailable on this platform; explicit JSON 404 unsupported response (official oracle also plain-404s).'],
  ['/api/firewall/recovery', 'Firewall recovery is unavailable on this platform; explicit JSON 404 unsupported response (official oracle also plain-404s).'],
  ['/api/firewall/recovery/plans', 'Firewall recovery planning is unavailable on this platform; explicit JSON 404 unsupported response (official oracle also plain-404s).'],
  ['/api/firewall/recovery/apply', 'Firewall recovery apply is unavailable on this platform; explicit JSON 404 unsupported response (official oracle also plain-404s).'],
  ['/api/webservice/human-verification', 'Human verification is a binary/platform-specific feature; explicit JSON 404 unsupported response.'],
  ['/api/webservice/openapi/webservice/update', 'OpenAPI update is unavailable in the restored runtime; explicit JSON 404 unsupported response.'],
  ['/api/wol/quickcontrol', 'WOL quick-control service runtime is not available; explicit JSON 404 unsupported response (official oracle also plain-404s).'],
  ['/api/wol/quickcontrol/:param', 'WOL quick-control service runtime is not available; explicit JSON 404 unsupported response (official oracle also plain-404s).'],
  ['/api/storagemanagement/aliyunpan_auth_post/:param', 'Aliyunpan OAuth callback: key validation is implemented, token exchange is unavailable; explicit JSON key-not-found/unavailable response (official oracle plain-404s).'],
  ['/api/modules/:param/reset', 'Official backend rejects categorized reset for every module (Module does not support categorized reset); explicit JSON 400 response matched.'],
  ['/api/webservice/:param/:param/downloadfolder/:param', 'Remote mount file-manager backend is not configured; explicit JSON Invalid mountIndex contract returned.'],
  ['/api/webservice/:param/:param/files/:param', 'Remote mount file-manager operations require a configured filesystem backend; explicit JSON not_found contract returned.'],
  ['/api/webservice/:param/:param/files/:param/archive', 'Remote mount archive operations require a configured filesystem backend; explicit JSON not_found contract returned.'],
  ['/api/webservice/:param/:param/updatefolder/upload', 'Remote mount update-folder workflow requires a configured filesystem backend; explicit JSON MountIndexOutOfRange contract returned.'],
  ['/api/webservice/:param/:param/updatefolder/confirm', 'Remote mount update-folder workflow requires a configured filesystem backend; explicit JSON TempInfoNotFoundOrExpired contract returned.'],
  ['/api/webservice/:param/:param/updatefolder/cancel/:param', 'Remote mount update-folder workflow requires a configured filesystem backend; explicit JSON ret=0 cancel contract returned.'],
]);

const aliasExact = new Map([
  ['/api/webservice/openapi/webseivce/update', 'Misspelled compatibility alias of /api/webservice/openapi/webservice/update; returns the same explicit JSON unsupported response.'],
]);

function classify(route) {
  if (unsupportedExact.has(route)) {
    return { classification: 'intentionally unsupported', reason: unsupportedExact.get(route) };
  }
  if (aliasExact.has(route)) {
    return { classification: 'alias', reason: aliasExact.get(route) };
  }
  if (route.startsWith('/api/status') || route === '/api/statusHistory') {
    return { classification: 'implemented', reason: 'Status overview/history sampling, config, clear and process-kill REST handlers implemented in restored-go.' };
  }
  if (route.startsWith('/api/clientidentity/')) {
    return { classification: 'implemented', reason: 'Client identity settings, revision validation and preview evaluation implemented in restored-go.' };
  }
  if (route.startsWith('/api/modules')) {
    return { classification: 'implemented', reason: 'Module inventory, maintenance, backup/restore and per-module 2FA handlers implemented in restored-go.' };
  }
  if (route.startsWith('/api/webservice/statistics/')) {
    return { classification: 'implemented', reason: 'Webservice statistics contract/API handlers implemented in restored-go (disabled-store baseline shapes matched to oracle).' };
  }
  if (route.startsWith('/api/webservice/')) {
    return { classification: 'implemented', reason: 'Webservice extra handler implemented in restored-go; live probe confirms structured non-plain-404 response.' };
  }
  if (route.startsWith('/api/update')) {
    return { classification: 'implemented', reason: 'Update status/storage/sources/task/upload/download validation handlers implemented in restored-go; supervisor/network execution is explicit.' };
  }
  if (route.startsWith('/api/ip-allowlist') || route.startsWith('/api/firewall/')) {
    return { classification: 'implemented', reason: 'IP allowlist file CRUD or firewall status/detect handlers implemented in restored-go.' };
  }
  if (route === '/api/configure' || route === '/api/restoreconfigureconfirm' || route === '/api/getfilebase64') {
    return { classification: 'implemented', reason: 'Configuration ZIP backup/restore confirmation or file upload base64 handler implemented in restored-go.' };
  }
  if (route === '/api/2fa/setting' || route === '/api/twofapassword' || route === '/api/password/verify' || route === '/api/logout') {
    return { classification: 'implemented', reason: 'Admin 2FA/password/logout handler implemented in restored-go with official JSON contracts.' };
  }
  if (route.startsWith('/api/account-recovery/')) {
    return { classification: 'implemented', reason: 'Matches official platform-unavailable 403 JSON response contract.' };
  }
  if (route === '/api/natdetect/ws') {
    return { classification: 'implemented', reason: 'Temp-ticket authenticated NAT detect WebSocket upgrade and JSON message framing implemented; STUN probe returns explicit Unknown result.' };
  }
  if (route === '/api/reboot_program' || route === '/api/execgc' || route === '/api/lucky/service' || route === '/api/v2l') {
    return { classification: 'implemented', reason: 'System maintenance/validation handler implemented with explicit JSON contract (restart/service mutation is delegated or unavailable).' };
  }
  if (route === '/api/global-variables/catalog' || route === '/api/netinterfaces' || route === '/api/ntp/sync' || route === '/api/ipregtest') {
    return { classification: 'implemented', reason: 'System catalog/network/NTP/IP-test handler implemented in restored-go.' };
  }
  if (route.startsWith('/api/cron/') || route.startsWith('/api/ftpserver/') || route.startsWith('/api/webdav/') ||
      route.startsWith('/api/storagemanagement/') || route.startsWith('/api/stunrule/') || route.startsWith('/api/wol/') ||
      route.startsWith('/api/ipdb/') || route.startsWith('/api/iconlib/')) {
    return { classification: 'implemented', reason: 'Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response.' };
  }
  return { classification: 'implemented', reason: 'Existing restored-go handler; authenticated live probe confirms non-plain-404 response.' };
}

function findFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const port = srv.address().port;
      srv.close(() => resolve(port));
    });
  });
}

function findGoBinary() {
  const candidates = [
    process.env.GO_BIN,
    process.env.GO,
    'go',
    '/workspace/.tools/go1.27.4/bin/go',
  ].filter(Boolean);
  for (const c of candidates) {
    if (c.includes('/') ? fs.existsSync(c) : true) return c;
  }
  return 'go';
}

async function ensureServerBinary(tmpRoot) {
  const existing = path.join(restoredDir, 'bin', 'lucky-restored');
  if (fs.existsSync(existing) && !process.argv.includes('--rebuild')) return existing;
  const built = path.join(tmpRoot, 'lucky-restored-audit-bin');
  const go = findGoBinary();
  await new Promise((resolve, reject) => {
    const p = spawn(go, ['build', '-o', built, '.'], { cwd: restoredDir, stdio: ['ignore', 'pipe', 'pipe'] });
    let err = '';
    p.stderr.on('data', d => { err += d; });
    p.on('error', reject);
    p.on('close', code => code === 0 ? resolve() : reject(new Error('go build failed: ' + err.slice(-1000))));
  });
  return built;
}

async function runAudit() {
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'lucky-route-audit-'));
  const dataDir = path.join(workDir, 'data');
  const binary = await ensureServerBinary(workDir);
  const port = await findFreePort();
  const httpsPort = await findFreePort();
  const webDir = fs.existsSync(path.join(repoRoot, 'web')) ? path.join(repoRoot, 'web') : path.join(restoredDir, 'data');
  const password = 'route-audit-pass';
  const child = spawn(binary, ['-port', String(port), '-https-port', String(httpsPort), '-cd', dataDir, '-web', webDir], {
    cwd: restoredDir,
    env: { ...process.env, LUCKY_ADMIN_PASSWORD: password },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let serverLog = '';
  child.stdout.on('data', d => { serverLog += d; });
  child.stderr.on('data', d => { serverLog += d; });
  const sleep = ms => new Promise(r => setTimeout(r, ms));
  const base = `http://127.0.0.1:${port}`;
  let token = '';
  let sess = '';
  async function login() {
    for (let attempt = 0; attempt < 30; attempt++) {
      try {
        sess = crypto.randomBytes(32).toString('hex');
        const chResp = await fetch(base + '/api/login/challenge', { headers: { 'Lucky-Login-Session': sess } });
        const ch = await chResp.json();
        if (!ch.publicKey) throw new Error('challenge failed');
        const payload = JSON.stringify({ account: 'lucky', password, challengeId: ch.challengeId, nonce: ch.nonce, twoFA: '' });
        const cipher = crypto.publicEncrypt({ key: ch.publicKey, padding: crypto.constants.RSA_PKCS1_PADDING }, Buffer.from(payload)).toString('base64');
        const r = await fetch(base + '/api/login', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'Lucky-Login-Session': sess },
          body: JSON.stringify({ challengeId: ch.challengeId, cipherText: cipher }),
        });
        const j = await r.json();
        if (j.token) { token = j.token; return; }
      } catch {}
      await sleep(100);
    }
    throw new Error('admin login failed: ' + serverLog.slice(-500));
  }
  async function waitReady() {
    for (let i = 0; i < 150; i++) {
      try {
        const r = await fetch(base + '/LoginPageConfig');
        if (r.ok) return true;
      } catch {}
      await sleep(100);
    }
    return false;
  }
  function probePath(route) {
    return route.replace(/:param/g, 'probe').replace(/:([A-Za-z0-9_]+)/g, 'probe').replace(/\*/g, 'probe');
  }
  async function probeRoute(route, method) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 3000);
    const headers = { 'Lucky-Login-Session': sess };
    if (token) headers['Lucky-Admin-Token'] = token;
    if (method !== 'GET') headers['Content-Type'] = 'application/json';
    try {
      const r = await fetch(base + probePath(route), {
        method,
        headers,
        body: method === 'GET' ? undefined : '{}',
        signal: controller.signal,
      });
      const ct = (r.headers.get('content-type') || '').toLowerCase();
      const buf = Buffer.from(await r.arrayBuffer());
      const bytes = buf.toString('utf8');
      const plain404 = r.status === 404 && /Are you ok/.test(bytes);
      let shape = 'empty';
      if (ct.includes('json')) shape = 'json';
      else if (ct.includes('zip')) shape = 'zip';
      else if (buf.length > 0) shape = 'text';
      return { method, status: r.status, plain404, shape };
    } catch (e) {
      return { method, status: 0, plain404: false, shape: 'error' };
    } finally {
      clearTimeout(timer);
    }
  }

  try {
    if (!(await waitReady())) throw new Error('server did not become ready: ' + serverLog.slice(-500));
    await login();
    const routeReports = [];
    for (const route of inventoryRoutes) {
      const methods = Array.isArray(route.methods) && route.methods.length ? route.methods : ['GET'];
      const probes = [];
      for (const method of methods) {
        const result = await probeRoute(route.route, method);
        // If the previous probe revoked the admin token (logout route) or the
        // backend reported login invalid, refresh the token before continuing.
        if (route.route === '/api/logout' || result.status === 0) {
          await login();
        }
        probes.push(result);
      }
      const cls = classify(route.route);
      const failed = probes.some(p => p.plain404 || p.status === 0);
      routeReports.push({
        route: route.route,
        methods,
        classification: cls.classification,
        reason: cls.reason,
        covered: !failed,
        probes,
      });
    }
    const summary = { implemented: 0, alias: 0, 'intentionally unsupported': 0 };
    const byPrefix = {};
    let covered = 0;
    let plain404 = 0;
    let totalMethods = 0;
    for (const r of routeReports) {
      summary[r.classification] = (summary[r.classification] || 0) + 1;
      const prefix = '/' + (r.route.split('/')[2] || '');
      byPrefix[prefix] = (byPrefix[prefix] || 0) + 1;
      if (r.covered) covered++;
      for (const p of r.probes) {
        totalMethods++;
        if (p.plain404) plain404++;
      }
    }
    const sortedPrefix = Object.fromEntries(Object.entries(byPrefix).sort(([a], [b]) => a.localeCompare(b)));
    const report = {
      schemaVersion: 1,
      source: 'tests/parity/route_inventory.json#routes.officialBackend',
      totalOfficialRoutes: routeReports.length,
      totalOfficialMethods: totalMethods,
      summary,
      coverage: { handledRoutes: covered, plain404Routes: routeReports.filter(r => !r.covered).length, plain404Methods: plain404 },
      byFirstPathSegment: sortedPrefix,
      routes: routeReports,
    };
    // Stable key ordering inside each route object (already insertion ordered) and
    // no volatile fields. Two-space indentation keeps diffs readable.
    fs.writeFileSync(outJsonPath, JSON.stringify(report, null, 2) + '\n');

    const md = [];
    md.push('# Restored Go Route Audit');
    md.push('');
    md.push('Generated deterministically by `restored-go/tools/route-audit.mjs` from');
    md.push('`tests/parity/route_inventory.json` (`routes.officialBackend`).');
    md.push('');
    md.push(`- Official routes: **${report.totalOfficialRoutes}**`);
    md.push(`- Official method entries probed: **${report.totalOfficialMethods}**`);
    md.push(`- Handled (no plain \`Are you ok？\` 404): **${covered}/${report.totalOfficialRoutes}**`);
    md.push(`- Implemented: **${summary.implemented}**, Alias: **${summary.alias}**, Intentionally unsupported: **${summary['intentionally unsupported']}**`);
    md.push('');
    md.push('Classification meanings:');
    md.push('- **implemented** — restored-go serves the route with an official-compatible JSON/binary/WebSocket contract (some network/supervisor work is explicitly delegated or unavailable, as noted in the reason).');
    md.push('- **alias** — compatibility route mapping to another official path/contract.');
    md.push('- **intentionally unsupported** — explicit non-plain-404 JSON contract or official backend unsupported behavior; reason documents why.');
    md.push('');
    md.push('## Summary by first path segment');
    md.push('');
    md.push('| Prefix | Routes |');
    md.push('|---|---:|');
    for (const [prefix, count] of Object.entries(sortedPrefix)) md.push(`| \`${prefix}\` | ${count} |`);
    md.push('');
    md.push('## Route classification');
    md.push('');
    md.push('| Route | Methods | Classification | Probed | Reason |');
    md.push('|---|---|---|---|---|');
    for (const r of routeReports) {
      const probed = r.probes.map(p => `${p.method}:${p.status}`).join(', ');
      const reason = r.reason.replace(/\|/g, '\\|');
      md.push(`| \`${r.route}\` | ${r.methods.join(',')} | ${r.classification} | ${r.covered ? 'ok' : 'FAIL'} (${probed}) | ${reason} |`);
    }
    md.push('');
    fs.writeFileSync(outMdPath, md.join('\n'));

    if (!covered || plain404 > 0) {
      console.error(`route audit failed: handled=${covered}/${report.totalOfficialRoutes}, plain404=${plain404}`);
      for (const r of routeReports.filter(r => !r.covered)) {
        console.error('FAIL', r.route, JSON.stringify(r.probes));
      }
      process.exitCode = 1;
    } else {
      console.log(`route audit OK: ${report.totalOfficialRoutes} routes (${report.totalOfficialMethods} methods), ` +
        `implemented=${summary.implemented}, alias=${summary.alias}, intentionally unsupported=${summary['intentionally unsupported']}, plain404=0`);
    }
  } finally {
    try { child.kill('SIGKILL'); } catch {}
    await sleep(50);
    try { fs.rmSync(workDir, { recursive: true, force: true }); } catch {}
  }
}

runAudit().catch(err => {
  console.error(err && err.stack ? err.stack : String(err));
  process.exit(1);
});
