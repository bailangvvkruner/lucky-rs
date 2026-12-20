// T0.4 official Vue frontend smoke harness (CDP).
// Logs into the recovered official Lucky 3.10.0 console served by lucky-rs at
// /lucky/official/, visits every module page, and asserts:
//   - no uncaught JS exceptions / console errors
//   - no same-origin API responses with HTTP >= 400
//   - every page renders non-empty app content
//
// By default spawns a fresh lucky-rs server and uses headless Chromium at :9222
// (see scripts/ui-e2e.sh). Env:
//   LUCKY_UI_URL    use an already-running Rust server (e.g. http://127.0.0.1:16602/lucky/official/)
//   LUCKY_BIN       lucky-rs binary for spawning (default dist/lucky-rs-linux-x86_64-musl.raw)
//   CDP_PORT        Chromium CDP port (default 9222)
//   UI_SHOTS        optional screenshot directory
//   UI_REPORT_MD / UI_REPORT_JSON  report output paths
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const argv = process.argv.slice(2);
const argVal = (f, def) => { const i = argv.indexOf(f); return i >= 0 && argv[i + 1] ? argv[i + 1] : def; };
const CDP_PORT = Number(process.env.CDP_PORT || argVal('--cdp-port', 9222));
const SHOTS = process.env.UI_SHOTS || argVal('--shots', '');
const REPORT_MD = argVal('--report-md', process.env.UI_REPORT_MD || path.join(REPO, 'tests/parity/UI_SMOKE.md'));
const REPORT_JSON = argVal('--report-json', process.env.UI_REPORT_JSON || path.join(REPO, 'tests/parity/ui_smoke_report.json'));
const ACCOUNT = process.env.LUCKY_UI_ACCOUNT || 'lucky';
const PASSWORD = process.env.LUCKY_UI_PASSWORD || 'parity-ui-pass-123';
if (SHOTS) fs.mkdirSync(SHOTS, { recursive: true });
const sleep = (ms) => new Promise(r => setTimeout(r, ms));

let passed = 0, failed = 0;
const failures = [];
function check(name, cond, extra = '') {
  if (cond) { passed++; console.log(`  ok  ${name}`); }
  else { failed++; failures.push(`${name}${extra ? ': ' + extra : ''}`); console.log(`FAIL  ${name}${extra ? ': ' + extra : ''}`); }
}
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
    try { const r = await fetch(url); if (r.status < 500) return true; } catch {}
    await sleep(120);
  }
  return false;
}

// Official Vue console routes (hash mode). Covers all module pages registered
// by the official 3.10.0 frontend router plus core status/settings/log/about
// pages. Note: Docker has no route in the official 3.10.0 frontend router (the
// /docker status link falls back to /status when no module route is mounted),
// /messagecenter is a query target inside message channels, and
// /systemfirewall is an alias redirecting to /set.
const ROUTES = [
  ['#/about', 'about'],
  ['#/status', 'status'],
  ['#/log', 'logs'],
  ['#/set', 'settings'],
  ['#/web', 'webservice'],
  ['#/ddns', 'ddns'],
  ['#/stun', 'stun'],
  ['#/ssl', 'ssl'],
  ['#/cron', 'cron'],
  ['#/webterminal', 'webterminal'],
  ['#/webdav', 'webdav'],
  ['#/ftpserver', 'ftpserver'],
  ['#/wol', 'wol'],
  ['#/iconlib', 'iconlib'],
  ['#/ipdb', 'ipdb'],
  ['#/portforward', 'portforward'],
  ['#/ipfilter', 'ipfilter'],
  ['#/porttrap', 'porttrap'],
  ['#/ingress-protection', 'ingressprotection'],
  ['#/securitygroups', 'securitygroups'],
  ['#/luckyid', 'luckyid'],
  ['#/thirdPartyAuthManager', 'thirdPartyAuthManager'],
  ['#/messagechannels', 'messagechannels'],
  ['#/eventcenter', 'eventcenter'],
  ['#/logscenter', 'logscenter'],
  ['#/nativepasskey', 'nativepasskey'],
  ['#/luckypanel', 'luckypanel'],
  ['#/storagemanagement', 'storage'],
  ['#/directory', 'module-directory'],
];

async function connectCdp() {
  let tabs;
  for (let i = 0; i < 60; i++) {
    try {
      const r = await fetch(`http://127.0.0.1:${CDP_PORT}/json/list`);
      tabs = await r.json();
      if (Array.isArray(tabs) && tabs.some(t => t.type === 'page')) break;
    } catch {}
    await sleep(250);
  }
  if (!tabs) throw new Error(`CDP not reachable on port ${CDP_PORT}`);
  let page = tabs.find(t => t.type === 'page');
  if (!page) {
    const r = await fetch(`http://127.0.0.1:${CDP_PORT}/json/new?about:blank`, { method: 'PUT' });
    page = await r.json();
  }
  const ws = new WebSocket(page.webSocketDebuggerUrl);
  await new Promise((res, rej) => { ws.onopen = res; ws.onerror = () => rej(new Error('CDP websocket error')); });
  let id = 1;
  const pending = new Map();
  const consoleErrors = [];
  const apiResponses = [];
  const failedRequests = [];
  const wsSend = (method, params = {}) => new Promise((resolve, reject) => {
    const n = id++;
    pending.set(n, { resolve, reject });
    ws.send(JSON.stringify({ id: n, method, params }));
  });
  ws.onmessage = (ev) => {
    let m;
    try { m = JSON.parse(ev.data); } catch { return; }
    if (m.id) {
      const p = pending.get(m.id);
      if (p) {
        pending.delete(m.id);
        if (m.error) p.reject(new Error(JSON.stringify(m.error)));
        else p.resolve(m.result);
      }
      return;
    }
    if (m.method === 'Runtime.exceptionThrown') {
      const d = m.params.exceptionDetails;
      consoleErrors.push('EXC: ' + (d?.exception?.description || d?.text || 'unknown'));
    }
    if (m.method === 'Runtime.consoleAPICalled' && m.params.type === 'error') {
      consoleErrors.push('CONSOLE: ' + m.params.args.map(a => a.value ?? a.description ?? '').join(' '));
    }
    if (m.method === 'Log.entryAdded' && m.params.entry.level === 'error') {
      consoleErrors.push('LOG: ' + m.params.entry.text + (m.params.entry.url ? ' @ ' + m.params.entry.url : ''));
    }
    if (m.method === 'Network.responseReceived') {
      const r = m.params.response;
      try {
        const u = new URL(r.url);
        if (u.pathname.includes('/api/')) apiResponses.push({ url: r.url, path: u.pathname, status: r.status, method: m.params.type });
      } catch {}
    }
    if (m.method === 'Network.loadingFailed') {
      failedRequests.push({ requestId: m.params.requestId, errorText: m.params.errorText, canceled: !!m.params.canceled });
    }
    if (m.method === 'Page.javascriptDialogOpening') {
      wsSend('Page.handleJavaScriptDialog', { accept: true }).catch(() => {});
    }
  };
  await wsSend('Page.enable');
  await wsSend('Runtime.enable');
  await wsSend('Log.enable');
  await wsSend('Network.enable');
  await wsSend('Emulation.setDeviceMetricsOverride', { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false });
  const evalJs = async (expression) => {
    const r = await wsSend('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true, userGesture: true });
    if (r.exceptionDetails) throw new Error('eval failed: ' + (r.exceptionDetails.exception?.description || r.exceptionDetails.text || ''));
    return r.result?.value;
  };
  const waitFor = async (expr, label, timeout = 12000) => {
    const start = Date.now();
    while (Date.now() - start < timeout) {
      try { if (await evalJs(expr)) return true; } catch {}
      await sleep(150);
    }
    throw new Error(`waitFor timeout: ${label}`);
  };
  const nativeSet = async (selector, value) => {
    const r = await evalJs(`(() => {
      const el = document.querySelector(${JSON.stringify(selector)});
      if (!el) return 'missing selector: ' + ${JSON.stringify(selector)};
      const proto = el instanceof HTMLTextAreaElement ? HTMLTextAreaElement.prototype : el instanceof HTMLSelectElement ? HTMLSelectElement.prototype : HTMLInputElement.prototype;
      const setter = Object.getOwnPropertyDescriptor(proto, 'value')?.set;
      setter ? setter.call(el, ${JSON.stringify(value)}) : (el.value = ${JSON.stringify(value)});
      el.dispatchEvent(new Event('input', { bubbles: true }));
      el.dispatchEvent(new Event('change', { bubbles: true }));
      return 'ok';
    })()`);
    if (r !== 'ok') throw new Error(r);
  };
  const screenshot = async (name) => {
    if (!SHOTS) return;
    const r = await wsSend('Page.captureScreenshot', { format: 'png' });
    fs.writeFileSync(path.join(SHOTS, name), Buffer.from(r.data, 'base64'));
  };
  return { ws, wsSend, evalJs, waitFor, nativeSet, screenshot, consoleErrors, apiResponses, failedRequests };
}

let serverProc = null;
let serverRoot = null;
const cleanups = [];
async function stopServer() {
  if (!serverProc || serverProc.exitCode !== null) return;
  await new Promise((resolve) => {
    const timer = setTimeout(() => { try { serverProc.kill('SIGKILL'); } catch {} }, 2500);
    serverProc.once('exit', () => { clearTimeout(timer); resolve(); });
    try { serverProc.kill('SIGTERM'); } catch { clearTimeout(timer); resolve(); }
  });
}
async function startRustIfNeeded() {
  if (process.env.LUCKY_UI_URL) {
    const base = process.env.LUCKY_UI_URL.replace(/\/+$/, '');
    return { origin: new URL(base).origin, pageUrl: base.endsWith('/lucky/official') ? base + '/' : base, mode: 'external' };
  }
  const port = await freePort();
  serverRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'lucky-parity-ui-'));
  const dataDir = path.join(serverRoot, 'data');
  fs.mkdirSync(dataDir, { recursive: true });
  const candidates = [
    process.env.LUCKY_BIN,
    path.join(REPO, 'dist/lucky-rs-linux-x86_64-musl.raw'),
    path.join(REPO, 'target/release/lucky-rs'),
  ].filter(Boolean);
  const bin = candidates.find(p => fs.existsSync(p));
  if (!bin) throw new Error('no lucky-rs binary found (set LUCKY_BIN)');
  let log = '';
  serverProc = spawn(bin, [], {
    cwd: REPO,
    env: {
      ...process.env,
      LUCKY_LISTEN: `127.0.0.1:${port}`,
      LUCKY_TLS: '0',
      LUCKY_DATA_DIR: dataDir,
      LUCKY_WEB_DIR: path.join(REPO, 'web'),
      LUCKY_ADMIN_PASSWORD: PASSWORD,
      RUST_LOG: 'error',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  serverProc.stdout.on('data', d => { log += d.toString(); });
  serverProc.stderr.on('data', d => { log += d.toString(); });
  cleanups.push(async () => { await stopServer(); try { fs.rmSync(serverRoot, { recursive: true, force: true }); } catch {} });
  const origin = `http://127.0.0.1:${port}`;
  if (!(await waitUrl(origin + '/LoginPageConfig', 20000))) throw new Error(`lucky-rs did not start on ${origin}: ${log.slice(0, 500)}`);
  return { origin, pageUrl: `${origin}/lucky/official/`, mode: 'spawned-lucky-rs' };
}

const routeResults = [];
let serverInfo = null;
let c = null;
try {
  serverInfo = await startRustIfNeeded();
  c = await connectCdp();
  const { ws, wsSend, evalJs, waitFor, nativeSet, screenshot, consoleErrors, apiResponses } = c;
  const pageOrigin = new URL(serverInfo.pageUrl).origin;

  // Clean auth state and open official console login page.
  await wsSend('Page.navigate', { url: serverInfo.pageUrl });
  await sleep(600);
  await evalJs(`(() => { try { localStorage.clear(); } catch {} return true; })()`);
  await wsSend('Page.navigate', { url: serverInfo.pageUrl });
  await sleep(1200);
  let loginReady = false;
  try {
    await waitFor(`!!document.querySelector('input[placeholder="用户名"]') || !!document.querySelector('input[type="password"]')`, 'official login form', 12000);
    loginReady = true;
  } catch {}
  check('official console login form renders', loginReady, (await evalJs('document.body.innerText')).slice(0, 160));
  if (!loginReady) throw new Error('login form did not render');
  await nativeSet('input[placeholder="用户名"]', ACCOUNT);
  await nativeSet('input[placeholder="密码"]', PASSWORD);
  const loginErrorsBefore = consoleErrors.length;
  const apiBefore = apiResponses.length;
  await evalJs(`(() => { const b = [...document.querySelectorAll('button')].find(b => b.innerText.trim() === '登录'); if (!b) return 'missing'; b.click(); return 'ok'; })()`);
  let loggedIn = false;
  try {
    await waitFor(`location.hash.startsWith('#/') && location.hash !== '#/login' && !document.querySelector('input[placeholder="用户名"]')`, 'logged-in route', 15000);
    loggedIn = true;
  } catch {}
  const loginApiErrors = apiResponses.slice(apiBefore).filter(x => x.status >= 400);
  const loginJsErrors = consoleErrors.slice(loginErrorsBefore);
  check('official console login succeeds', loggedIn, `hash=${await evalJs('location.hash')} errors=${JSON.stringify(loginJsErrors).slice(0, 160)}`);
  check('login phase has no API 4xx/5xx', loginApiErrors.length === 0, JSON.stringify(loginApiErrors.slice(0, 5)));
  check('login phase has no JS exceptions/console errors', loginJsErrors.length === 0, JSON.stringify(loginJsErrors.slice(0, 5)));
  await screenshot('official-after-login.png');

  for (const [hash, module] of ROUTES) {
    const apiStart = apiResponses.length;
    const consoleStart = consoleErrors.length;
    try {
      await evalJs(`location.hash = ${JSON.stringify(hash)}; true`);
      await sleep(1100);
      // Wait a little longer if an API request is in flight / page still showing loading.
      for (let i = 0; i < 10; i++) {
        const loading = await evalJs(`!!document.querySelector('.q-loading, .q-inner-loading, [aria-busy="true"]')`);
        if (!loading) break;
        await sleep(150);
      }
      const info = await evalJs(`(() => {
        const text = (document.body.innerText || '').trim();
        const app = document.querySelector('#app');
        return {
          hash: location.hash,
          title: document.title,
          textLen: text.length,
          sample: text.slice(0, 90),
          appChildren: app ? app.children.length : 0,
          hasLogin: !!document.querySelector('input[placeholder="用户名"]'),
        };
      })()`);
      await screenshot(`official-${module}.png`);
      const newApi = apiResponses.slice(apiStart);
      const apiErrors = newApi.filter(x => x.status >= 400);
      const jsErrors = consoleErrors.slice(consoleStart);
      const apiCalls = newApi.length;
      const renderOk = info.hash === hash && info.appChildren > 0 && info.textLen > 20 && !info.hasLogin && !/not found|404|页面不存在/i.test(info.sample);
      const ok = renderOk && apiErrors.length === 0 && jsErrors.length === 0;
      const result = {
        hash, module, ok, renderOk,
        apiCalls, apiErrors, jsErrors,
        page: info,
      };
      routeResults.push(result);
      if (ok) {
        passed++;
        console.log(`  ok  ${hash} (${module}) api=${apiCalls}`);
      } else {
        failed++;
        const parts = [];
        if (!renderOk) parts.push(`render=${JSON.stringify(info)}`);
        if (apiErrors.length) parts.push(`api=${JSON.stringify(apiErrors.slice(0, 6))}`);
        if (jsErrors.length) parts.push(`js=${JSON.stringify(jsErrors.slice(0, 4))}`);
        const msg = `${hash} (${module}): ${parts.join('; ')}`;
        failures.push(msg);
        console.log(`FAIL  ${msg}`);
      }
    } catch (e) {
      failed++;
      const msg = `${hash} (${module}): ${e.message}`;
      failures.push(msg);
      console.log(`FAIL  ${msg}`);
      routeResults.push({ hash, module, ok: false, error: e.message });
    }
  }
  // final check: no uncaught page-level JS errors since login already covered per route;
  // avoid flagging aborted navigation requests as API failures.
  check('visited every module page', routeResults.length === ROUTES.length, `${routeResults.length}/${ROUTES.length}`);
} catch (e) {
  failed++;
  failures.push('harness error: ' + (e.stack || e.message));
  console.error('UI smoke harness error:', e.stack || e.message);
} finally {
  for (const cfn of cleanups) { try { await cfn(); } catch {} }
}

const report = {
  generatedBy: 'scripts/parity-ui-smoke.mjs',
  server: serverInfo,
  counts: { passed, failed, routes: routeResults.length },
  routes: routeResults,
  failures,
};
fs.mkdirSync(path.dirname(REPORT_JSON), { recursive: true });
fs.writeFileSync(REPORT_JSON, JSON.stringify(report, null, 2) + '\n');
let md = '# Official Vue frontend smoke report (T0.4)\n\n';
md += `Generated by \`node scripts/parity-ui-smoke.mjs\`. Server: ${serverInfo ? serverInfo.mode + ' ' + serverInfo.pageUrl : 'n/a'}.\n\n`;
md += `Result: **${passed} passed, ${failed} failed** across ${routeResults.length} module pages.\n\n`;
md += '| Route | Module | Result | API calls | API >=400 | JS errors | Notes |\n|---|---|---|---:|---|---|---|\n';
for (const r of routeResults) {
  const apiErr = r.apiErrors ? r.apiErrors.map(e => `${e.status} ${e.path}`).slice(0, 4).join('; ') : '';
  const jsErr = r.jsErrors ? r.jsErrors.slice(0, 2).join('; ').replace(/\|/g, '\\|').slice(0, 160) : '';
  const notes = !r.ok ? (r.error || (!r.renderOk ? `render: ${r.page?.sample || ''}` : '')) : '';
  md += `| \`${r.hash}\` | ${r.module} | ${r.ok ? 'OK' : 'FAIL'} | ${r.apiCalls ?? '?'} | ${apiErr || (r.apiErrors?.length ? 'yes' : '')} | ${jsErr} | ${(notes || '').replace(/\|/g, '\\|').slice(0, 160)} |\n`;
}
md += '\n## Failures\n\n';
if (failures.length) for (const f of failures) md += `- ${f.replace(/\n/g, ' ')}\n`;
else md += 'None.\n';
fs.writeFileSync(REPORT_MD, md);
console.log(`\nOFFICIAL UI SMOKE: ${passed} passed, ${failed} failed`);
if (failed) { for (const f of failures.slice(0, 30)) console.log(' - ' + f.slice(0, 300)); process.exit(1); }
process.exit(0);
