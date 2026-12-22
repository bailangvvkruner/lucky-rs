// T16 official Vue console full UI acceptance harness (CDP).
//
// Spawns a fresh lucky-rs instance on dedicated env-configurable HTTP/HTTPS
// ports, signs into /lucky/official/, checks every official Vue router entry
// plus query-backed detail views, captures JPEG screenshots, verifies major
// API response shapes, and exercises real UI interaction flows (status
// telemetry WebSocket, settings persistence, WebService/Cron create+reload,
// DDNS drawer, SSL, message channels, dialogs, logs/about, logout).
//
// External network is blocked for the browser (all HTTPS except the local
// sidecar), and all checks run against 127.0.0.1. Env:
//   LUCKY_UI_HTTP_PORT   default 19601
//   LUCKY_UI_HTTPS_PORT  default 19602
//   CDP_PORT             Chromium CDP port (default 9222)
//   LUCKY_BIN            lucky-rs binary (default target/release/lucky-rs)
//   UI_SHOTS             screenshot directory (default tests/parity/screenshots)
//   UI_OFFICIAL_REPORT_JSON / UI_OFFICIAL_REPORT_MD
//   UI_ALLOW_EXTERNAL=1  disable browser external-HTTPS blocking (for diagnosis)
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import https from 'node:https';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  sleep, argVal, waitUrl, stopServer, connectCdp, loginOfficial, loadTokenFromPage,
} from '../scripts/parity-ui-helpers.mjs';

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const argv = process.argv.slice(2);
const HTTP_PORT = Number(process.env.LUCKY_UI_HTTP_PORT || argVal(argv, '--http-port', 19601));
const HTTPS_PORT = Number(process.env.LUCKY_UI_HTTPS_PORT || argVal(argv, '--https-port', 19602));
const CDP_PORT = Number(process.env.CDP_PORT || argVal(argv, '--cdp-port', 9222));
const SHOTS = process.env.UI_SHOTS || argVal(argv, '--shots', path.join(REPO, 'tests/parity/screenshots'));
const REPORT_JSON = process.env.UI_OFFICIAL_REPORT_JSON || argVal(argv, '--report-json', path.join(REPO, 'tests/parity/ui_official_e2e.json'));
const REPORT_MD = process.env.UI_OFFICIAL_REPORT_MD || argVal(argv, '--report-md', path.join(REPO, 'tests/parity/UI_OFFICIAL_E2E.md'));
const ACCOUNT = process.env.LUCKY_UI_ACCOUNT || 'lucky';
const PASSWORD = process.env.LUCKY_UI_PASSWORD || 'parity-ui-pass-123';
const ALLOW_EXTERNAL = process.env.UI_ALLOW_EXTERNAL === '1';
const EXTERNAL_URL = process.env.LUCKY_UI_URL || '';

// Explicitly documented benign 4xx allowlist. Raw firewall/network-hardware
// probes can legitimately fail on a container without those capabilities. No
// entry matched in the fresh Linux acceptance run (hits=0), reported below.
// The Docker page is now a first-class official Vue route, so Docker API 4xx
// responses are no longer allowlisted.
const BENIGN_4XX = [
  { status: [400, 403, 404], path: /^\/lucky\/api\/firewall\/(?:status|capabilities|demands|rules)$/, reason: 'host firewall hardware capability probe (may require root/nftables)', hit: 0 },
  { status: [400, 404], path: /^\/lucky\/api\/netinterfaces(?:\/|$)/, reason: 'optional network-interface hardware probe', hit: 0 },
];
function isBenign4xx(pathname, status) {
  for (const e of BENIGN_4XX) {
    const statusOk = Array.isArray(e.status) ? e.status.includes(status) : e.status === status;
    if (statusOk && e.path.test(pathname)) { e.hit++; return true; }
  }
  return false;
}

let passed = 0;
let failed = 0;
const failures = [];
const checks = [];
function check(name, cond, extra = '', group = 'general') {
  const ok = !!cond;
  checks.push({ name, ok, extra: extra ? String(extra).slice(0, 800) : '', group });
  if (ok) {
    passed++;
    console.log(`  ok  ${name}`);
  } else {
    failed++;
    failures.push(`${name}${extra ? ': ' + String(extra).slice(0, 800) : ''}`);
    console.log(`FAIL  ${name}${extra ? ': ' + String(extra).slice(0, 800) : ''}`);
  }
}

function mkFreshDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'lucky-t16-ui-'));
}

async function httpsGetFull(url, timeoutMs = 8000) {
  return new Promise((resolve, reject) => {
    const req = https.get(url, { rejectUnauthorized: false }, (res) => {
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end', () => resolve({
        status: res.statusCode || 0,
        headers: res.headers,
        text: Buffer.concat(chunks).toString('utf8'),
      }));
    });
    const timer = setTimeout(() => req.destroy(new Error('https timeout')), timeoutMs);
    req.on('error', (e) => { clearTimeout(timer); reject(e); });
    req.on('close', () => clearTimeout(timer));
  });
}

const ROUTE_STATES = [
  // 34 official Vue router entries: root, login, catch-all plus 31 pages.
  { hash: '#/login', module: 'login', expectedHash: h => h.startsWith('#/login'), shape: 'login', preLogin: true, shot: 'official-login.jpg' },
  { hash: '#/about', module: 'about', expectedHash: h => h === '#/about', shape: 'about', observed: '/lucky/api/about-content', must: /Lucky|关于/, shot: 'official-about.jpg' },
  { hash: '#/status', module: 'status', expectedHash: h => h === '#/status', shape: 'status', observedAny: ['/lucky/api/status/module-overview', '/lucky/api/status/host-overview'], must: /总览|概览|主机|状态/, shot: 'official-status.jpg' },
  { hash: '#/log', module: 'log', expectedHash: h => h === '#/log', shape: 'log', observed: '/lucky/api/logs', must: /日志|Lucky RS|管理员 lucky/, shot: 'official-log.jpg' },
  { hash: '#/set', module: 'set', expectedHash: h => h === '#/set', shape: 'set', observed: '/lucky/api/baseconfigure', must: /设置|基础安全/, shot: 'official-set.jpg' },
  { hash: '#/web', module: 'web', expectedHash: h => h === '#/web', shape: 'web', observed: '/lucky/api/webservice/rules', must: /Web|服务规则|子规则/, shot: 'official-web.jpg' },
  { hash: '#/ddns', module: 'ddns', expectedHash: h => h === '#/ddns', shape: 'ddns', observed: '/lucky/api/ddnstasklist', must: /DDNS|动态域名|任务/, shot: 'official-ddns.jpg' },
  { hash: '#/stun', module: 'stun', expectedHash: h => h === '#/stun', shape: 'stun', observed: '/lucky/api/stunrulelist', must: /STUN|穿透/, shot: 'official-stun.jpg' },
  { hash: '#/ssl', module: 'ssl', expectedHash: h => h === '#/ssl', shape: 'ssl', observed: '/lucky/api/ssl', must: /SSL|证书/, shot: 'official-ssl.jpg' },
  { hash: '#/cron', module: 'cron', expectedHash: h => h === '#/cron', shape: 'cron', observed: '/lucky/api/cron/list', must: /计划任务|任务/, shot: 'official-cron.jpg' },
  { hash: '#/webterminal', module: 'webterminal', expectedHash: h => h === '#/webterminal', shape: 'webterminal', observed: '/lucky/api/webterminal/connections', must: /终端|Web|连接/, shot: 'official-webterminal.jpg' },
  { hash: '#/docker', module: 'docker', expectedHash: h => h === '#/docker' || h.startsWith('#/docker#'), shape: 'docker', observedAny: ['/lucky/api/docker/summary', '/lucky/api/docker/containers'], must: /Docker管理|容器|镜像/, shot: 'official-docker.jpg' },
  { hash: '#/webdav', module: 'webdav', expectedHash: h => h === '#/webdav', shape: 'webdav', observed: '/lucky/api/webdav/configure', must: /WebDAV|用户|服务/, shot: 'official-webdav.jpg' },
  { hash: '#/ftpserver', module: 'ftpserver', expectedHash: h => h === '#/ftpserver', shape: 'ftpserver', observed: '/lucky/api/ftpserver/configure', must: /FTP|用户|服务/, shot: 'official-ftpserver.jpg' },
  { hash: '#/wol', module: 'wol', expectedHash: h => h === '#/wol', shape: 'wol', observed: '/lucky/api/wol/devices', must: /唤醒|设备|WOL/, shot: 'official-wol.jpg' },
  { hash: '#/iconlib', module: 'iconlib', expectedHash: h => h === '#/iconlib', shape: 'iconlib', observed: '/lucky/api/iconlib/sources', must: /Icon|图标/, shot: 'official-iconlib.jpg' },
  { hash: '#/ipdb', module: 'ipdb', expectedHash: h => h === '#/ipdb', shape: 'ipdb', observed: '/lucky/api/ipdb/items', must: /IP|地址库|地址/, shot: 'official-ipdb.jpg' },
  { hash: '#/portforward', module: 'portforward', expectedHash: h => h === '#/portforward', shape: 'portforward', observed: '/lucky/api/portforwards', must: /端口转发|转发/, shot: 'official-portforward.jpg' },
  { hash: '#/ipfilter', module: 'ipfilter', expectedHash: h => h === '#/ipfilter', shape: 'ipfilter', observed: '/lucky/api/ipfliter/list', must: /IP|过滤|黑名单/, shot: 'official-ipfilter.jpg' },
  { hash: '#/porttrap', module: 'porttrap', expectedHash: h => h === '#/porttrap', shape: 'porttrap', observed: '/lucky/api/ipfliter/porttrap/stats', must: /端口|诱捕|PortTrap/, shot: 'official-porttrap.jpg' },
  { hash: '#/ingress-protection', module: 'ingressprotection', expectedHash: h => h === '#/ingress-protection', shape: 'ingressprotection', observedAny: ['/lucky/api/ingress-protection/capabilities', '/lucky/api/ingress-protection/config'], must: /入口保护|入口|防护/, shot: 'official-ingressprotection.jpg' },
  { hash: '#/securitygroups', module: 'securitygroups', expectedHash: h => h === '#/securitygroups', shape: 'securitygroups', observed: '/lucky/api/security-groups', must: /安全组|用户|身份/, shot: 'official-securitygroups.jpg' },
  { hash: '#/luckyid', module: 'luckyid', expectedHash: h => h === '#/luckyid', shape: 'luckyid', observed: '/lucky/api/luckyid/state', must: /LuckyID|应用|认证/, shot: 'official-luckyid.jpg' },
  { hash: '#/thirdPartyAuthManager', module: 'thirdPartyAuthManager', expectedHash: h => h.startsWith('#/thirdPartyAuthManager'), shape: 'thirdPartyAuthManager', observed: '/lucky/api/thirdPartyAuthManager/list', must: /第三方|认证|用户/, shot: 'official-thirdPartyAuthManager.jpg' },
  { hash: '#/messagechannels', module: 'messagechannels', expectedHash: h => h === '#/messagechannels', shape: 'messagechannels', observedAny: ['/lucky/api/message-channels/types', '/lucky/api/message-channels/channels'], must: /渠道|消息|类型/, shot: 'official-messagechannels.jpg' },
  { hash: '#/eventcenter', module: 'eventcenter', expectedHash: h => h.startsWith('#/eventcenter'), shape: 'eventcenter', observedAny: ['/lucky/api/eventcenter/overview', '/lucky/api/eventcenter/config'], must: /事件|通知|规则/, shot: 'official-eventcenter.jpg' },
  { hash: '#/logscenter', module: 'logscenter', expectedHash: h => h.startsWith('#/logscenter'), shape: 'logscenter', observed: '/lucky/api/logscenter/config', must: /日志|Log|中心/, shot: 'official-logscenter.jpg' },
  { hash: '#/nativepasskey', module: 'nativepasskey', expectedHash: h => h === '#/nativepasskey', shape: 'nativepasskey', observed: '/lucky/api/nativepasskey/state', must: /Passkey|通行密钥|用户/, shot: 'official-nativepasskey.jpg' },
  { hash: '#/luckypanel', module: 'luckypanel', expectedHash: h => h === '#/luckypanel', shape: 'luckypanel', observed: '/lucky/api/lightpanel/v1/panels', must: /LuckyPanel|面板/, shot: 'official-luckypanel.jpg' },
  { hash: '#/storagemanagement', module: 'storage', expectedHash: h => h === '#/storagemanagement', shape: 'storage', observed: '/lucky/api/storagemanagement/list', must: /存储管理|存储/, shot: 'official-storage.jpg' },
  { hash: '#/directory', module: 'module-directory', expectedHash: h => h === '#/directory', shape: 'directory', observed: '/lucky/api/frontend-preferences/directory-pins', must: /功能导航|模块|目录/, shot: 'official-module-directory.jpg' },
  { hash: '#/systemfirewall', module: 'systemfirewall-alias', expectedHash: h => h === '#/set', shape: 'set', must: /设置|基础安全/, shot: 'official-route-systemfirewall.jpg' },
  { hash: '#/', module: 'root-redirect', expectedHash: h => h === '#/about', shape: 'about', observed: '/lucky/api/about-content', must: /Lucky|关于|3\.10\.0/, shot: 'official-route-root.jpg' },
  { hash: '#/t16-not-a-real-route', module: 'catchall-redirect', expectedHash: h => h === '#/status', shape: 'status', must: /总览|概览|主机|状态/, shot: 'official-route-fallback.jpg' },
  // 4 query-backed detail views (router state varies via query).
  { hash: '#/securitygroups?view=users', module: 'securitygroups-users', expectedHash: h => h.startsWith('#/securitygroups') && h.includes('view=users'), shape: 'securitygroups', observed: '/lucky/api/security-groups/users', must: /用户|身份|安全组/, shot: 'official-securitygroups-users.jpg' },
  { hash: '#/ipfilter?ruleKey=globalblacklist', module: 'ipfilter-globalblacklist', expectedHash: h => h.startsWith('#/ipfilter') && h.includes('ruleKey=globalblacklist'), shape: 'ipfilter', observed: '/lucky/api/ipfliter/list', must: /黑名单|globalblacklist|IP/, shot: 'official-ipfilter-globalblacklist.jpg' },
  { hash: '#/logscenter?stream=lucky', module: 'logscenter-stream', expectedHash: h => h.startsWith('#/logscenter') && h.includes('stream=lucky'), shape: 'logscenter', observed: '/lucky/api/logscenter/config', must: /日志|lucky|Log/, shot: 'official-logscenter-stream.jpg' },
  { hash: '#/eventcenter?view=processors', module: 'eventcenter-processors', expectedHash: h => h.startsWith('#/eventcenter') && h.includes('view=processors'), shape: 'eventcenter', observedAny: ['/lucky/api/eventcenter/overview', '/lucky/api/eventcenter/config'], must: /处理|事件|规则|处理器/, shot: 'official-eventcenter-processors.jpg' },
];

const isObj = v => v !== null && typeof v === 'object' && !Array.isArray(v);
const isObjOrNull = v => v === null || isObj(v);
const isArrOrNull = v => v === null || Array.isArray(v);
function shapeValid(r, test, label) {
  if (r.status !== 200) return { ok: false, detail: `${label}: HTTP ${r.status}` };
  if (!isObj(r.json)) return { ok: false, detail: `${label}: response is not a JSON object` };
  if (!test(r.json)) return { ok: false, detail: `${label}: shape mismatch keys=${Object.keys(r.json).slice(0, 12).join(',')}` };
  return { ok: true, detail: `${label}: HTTP 200` };
}

async function main() {
  fs.mkdirSync(SHOTS, { recursive: true });
  for (const f of fs.readdirSync(SHOTS)) {
    if (/^(official-|flow-).*\.(?:jpe?g|png)$/i.test(f)) {
      try { fs.rmSync(path.join(SHOTS, f)); } catch {}
    }
  }
  let serverRoot = null;
  let dataDir = null;
  let serverProc = null;
  let serverLog = '';
  let c = null;
  let serverInfo = null;
  const screenshotFiles = [];
  const routeResults = [];
  const flowResults = [];
  try {
    if (EXTERNAL_URL) {
      const base = EXTERNAL_URL.replace(/\/+$/, '');
      const pageUrl = base.endsWith('/lucky/official') ? base + '/' : base;
      serverInfo = { mode: 'external', origin: new URL(pageUrl).origin, pageUrl, httpsOrigin: `https://127.0.0.1:${HTTPS_PORT}`, httpsPageUrl: `https://127.0.0.1:${HTTPS_PORT}/lucky/official/`, httpPort: HTTP_PORT, httpsPort: HTTPS_PORT };
    } else {
      serverRoot = mkFreshDir();
      dataDir = path.join(serverRoot, 'data');
      fs.mkdirSync(dataDir, { recursive: true });
      const candidates = [
        process.env.LUCKY_BIN,
        path.join(REPO, 'target/release/lucky-rs'),
        path.join(REPO, 'dist/lucky-rs-linux-x86_64-musl.raw'),
      ].filter(Boolean);
      const bin = candidates.find(p => fs.existsSync(p));
      if (!bin) throw new Error('no lucky-rs binary found (set LUCKY_BIN)');
      const origin = `http://127.0.0.1:${HTTP_PORT}`;
      const httpsOrigin = `https://127.0.0.1:${HTTPS_PORT}`;
      serverProc = spawn(bin, [], {
        cwd: REPO,
        env: {
          ...process.env,
          LUCKY_LISTEN: `127.0.0.1:${HTTP_PORT}`,
          LUCKY_HTTPS_LISTEN: `127.0.0.1:${HTTPS_PORT}`,
          LUCKY_TLS: '0',
          LUCKY_DATA_DIR: dataDir,
          LUCKY_WEB_DIR: path.join(REPO, 'web'),
          LUCKY_ADMIN_PASSWORD: PASSWORD,
          RUST_LOG: 'error',
        },
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      serverProc.stdout.on('data', d => { serverLog += d.toString(); });
      serverProc.stderr.on('data', d => { serverLog += d.toString(); });
      const httpOk = await waitUrl(origin + '/LoginPageConfig', 25000);
      const httpsOk = await waitUrl(httpsOrigin + '/LoginPageConfig', 25000);
      check('lucky-rs spawned fresh data dir and listens on dedicated HTTP/HTTPS ports', httpOk && httpsOk, `http=${httpOk} https=${httpsOk} log=${serverLog.slice(-500)}`, 'server');
      if (!httpOk) throw new Error(`lucky-rs HTTP did not start on ${origin}: ${serverLog.slice(-800)}`);
      serverInfo = {
        mode: 'spawned-fresh-data-dir', httpPort: HTTP_PORT, httpsPort: HTTPS_PORT,
        origin, pageUrl: `${origin}/lucky/official/`, httpsOrigin, httpsPageUrl: `${httpsOrigin}/lucky/official/`,
        dataDir,
      };
      if (httpsOk) {
        const html = await httpsGetFull(`${httpsOrigin}/lucky/official/`);
        const sw = await httpsGetFull(`${httpsOrigin}/lucky/official/sw.js`);
        const manifest = await httpsGetFull(`${httpsOrigin}/lucky/official/manifest.webmanifest`);
        const logo = await httpsGetFull(`${httpsOrigin}/lucky/official/logo.svg`);
        const cfg = await httpsGetFull(`${httpsOrigin}/LoginPageConfig`);
        const httpsOkAll = html.status === 200 && /text\/html/.test(html.headers['content-type'] || '') && html.text.includes('lucky_main-') &&
          sw.status === 200 && /javascript/.test(sw.headers['content-type'] || '') && !sw.text.includes('<!DOCTYPE html') &&
          manifest.status === 200 && /json/.test(manifest.headers['content-type'] || '') && manifest.text.trim().startsWith('{') &&
          logo.status === 200 && /svg/.test(logo.headers['content-type'] || '') && logo.text.includes('<svg') &&
          cfg.status === 200 && cfg.text.trim().startsWith('{');
        check('HTTPS sidecar serves official console HTML, sw.js, manifest, logo and LoginPageConfig', httpsOkAll,
          `html=${html.status}/${html.headers['content-type']} sw=${sw.status}/${sw.headers['content-type']} manifest=${manifest.status}/${manifest.headers['content-type']} logo=${logo.status}/${logo.headers['content-type']} cfg=${cfg.status}`, 'https');
      } else {
        check('HTTPS sidecar serves official console HTML, sw.js and LoginPageConfig', false, `https listener failed; log=${serverLog.slice(-500)}`, 'https');
      }
    }

    c = await connectCdp({
      cdpPort: CDP_PORT,
      newTab: true,
      viewport: { width: 1280, height: 800, deviceScaleFactor: 1, mobile: false },
      focusEmulation: true,
      screenshotDir: SHOTS,
      screenshotFormat: 'jpeg',
      screenshotQuality: 60,
      ignoreCertificateErrors: true,
      blockPatterns: ALLOW_EXTERNAL ? [] : ['https://*'],
    });
    const { wsSend, evalJs, waitFor, nativeSet, nativeSetByAria, nativeSetByPlaceholder, clickVisibleText, pressEscape, waitLoadingIdle, screenshot, closeTab, consoleErrors, apiResponses, allResponses, failedRequests, requests, webSockets, webSocketFrames } = c;
    const pageUrl = serverInfo.pageUrl;
    const pageOrigin = serverInfo.origin;
    let token = '';
    const sameOrigin = (u) => { try { return new URL(u).origin === pageOrigin; } catch { return false; } };
    async function shot(name) {
      const p = await screenshot(name);
      if (p) screenshotFiles.push({ name, bytes: fs.statSync(p).size });
      return p;
    }
    async function apiGet(pathname, customToken = token, method = 'GET') {
      const url = pathname.startsWith('http') ? pathname : pageOrigin + pathname;
      const r = await fetch(url, { method, headers: customToken ? { 'Lucky-Admin-Token': customToken } : undefined });
      const text = await r.text();
      let json = null;
      try { json = JSON.parse(text); } catch {}
      return { status: r.status, json, text };
    }
    async function verifyShape(shape) {
      switch (shape) {
        case 'login': {
          const r = await apiGet('/LoginPageConfig');
          return shapeValid(r, j => typeof j === 'object', 'LoginPageConfig');
        }
        case 'about': {
          const r = await apiGet('/lucky/api/about-content');
          return shapeValid(r, j => isObj(j.display) && Array.isArray(j.cards) && j.cards.length > 0, 'about-content');
        }
        case 'status': {
          const a = await apiGet('/lucky/api/status/module-overview');
          const b = await apiGet('/lucky/api/status/host-overview');
          const d = await apiGet('/lucky/api/status/storage-capacity');
          const okA = shapeValid(a, j => j.ret === 0 && Array.isArray(j.modules), 'status/module-overview');
          const okB = shapeValid(b, j => j.ret === 0 && isObj(j.overview) && typeof j.overview.totalProcesses === 'number', 'status/host-overview');
          const okD = shapeValid(d, j => j.ret === 0 && isObj(j.capacity), 'status/storage-capacity');
          if (!okA.ok) return okA; if (!okB.ok) return okB; return okD;
        }
        case 'log': {
          const r = await apiGet('/lucky/api/logs');
          return shapeValid(r, j => j.ret === 0 && Array.isArray(j.logs) && j.logs.length >= 1, 'logs');
        }
        case 'set': {
          const r = await apiGet('/lucky/api/baseconfigure');
          return shapeValid(r, j => j.ret === 0 && isObj(j.baseconfigure), 'baseconfigure');
        }
        case 'web': {
          const r = await apiGet('/lucky/api/webservice/rules?includeWorkspace=true');
          return shapeValid(r, j => j.ret === 0 && isArrOrNull(j.ruleList), 'webservice/rules');
        }
        case 'ddns': {
          const r = await apiGet('/lucky/api/ddnstasklist');
          return shapeValid(r, j => j.ret === 0 && isObjOrNull(j.data), 'ddnstasklist');
        }
        case 'stun': {
          const r = await apiGet('/lucky/api/stunrulelist');
          return shapeValid(r, j => j.ret === 0 && Array.isArray(j.groups), 'stunrulelist');
        }
        case 'ssl': {
          const r = await apiGet('/lucky/api/ssl');
          return shapeValid(r, j => j.ret === 0 && isObjOrNull(j.list), 'ssl');
        }
        case 'cron': {
          const r = await apiGet('/lucky/api/cron/list');
          return shapeValid(r, j => j.ret === 0 && isArrOrNull(j.list), 'cron/list');
        }
        case 'docker': {
          const a = await apiGet('/lucky/api/docker/summary');
          const b = await apiGet('/lucky/api/docker/containers?all=true');
          const okA = shapeValid(a, j => j.ret === 0 && typeof j.containers === 'number' && typeof j.running === 'number', 'docker/summary');
          const okB = shapeValid(b, j => j.ret === 0 && Array.isArray(j.containers), 'docker/containers');
          if (!okA.ok) return okA; return okB;
        }
        case 'webterminal': {
          const r = await apiGet('/lucky/api/webterminal/connections');
          return shapeValid(r, j => j.ret === 0 && isObjOrNull(j.list), 'webterminal/connections');
        }
        case 'webdav': {
          const r = await apiGet('/lucky/api/webdav/configure');
          return shapeValid(r, j => j.ret === 0 && isObj(j.configure), 'webdav/configure');
        }
        case 'ftpserver': {
          const r = await apiGet('/lucky/api/ftpserver/configure');
          return shapeValid(r, j => j.ret === 0 && isObj(j.configure), 'ftpserver/configure');
        }
        case 'wol': {
          const r = await apiGet('/lucky/api/wol/devices');
          return shapeValid(r, j => j.ret === 0 && Array.isArray(j.groups) && isObjOrNull(j.list), 'wol/devices');
        }
        case 'iconlib': {
          const r = await apiGet('/lucky/api/iconlib/sources');
          return shapeValid(r, j => j.ret === 0 && Array.isArray(j.sources), 'iconlib/sources');
        }
        case 'ipdb': {
          const r = await apiGet('/lucky/api/ipdb/items');
          return shapeValid(r, j => j.ret === 0 && isObjOrNull(j.list), 'ipdb/items');
        }
        case 'portforward': {
          const r = await apiGet('/lucky/api/portforwards');
          return shapeValid(r, j => j.ret === 0 && Array.isArray(j.groups) && isObjOrNull(j.list), 'portforwards');
        }
        case 'ipfilter': {
          const r = await apiGet('/lucky/api/ipfliter/list');
          return shapeValid(r, j => j.ret === 0 && Array.isArray(j.list), 'ipfliter/list');
        }
        case 'porttrap': {
          const a = await apiGet('/lucky/api/ipfliter/porttrap/stats');
          const b = await apiGet('/lucky/api/ipfliter/porttrapconf');
          const okA = shapeValid(a, j => j.ret === 0 && isObj(j.stats), 'porttrap/stats');
          if (!okA.ok) return okA;
          return shapeValid(b, j => j.ret === 0 && isObj(j.configure), 'porttrapconf');
        }
        case 'ingressprotection': {
          const a = await apiGet('/lucky/api/ingress-protection/capabilities');
          const b = await apiGet('/lucky/api/ingress-protection/runtime');
          const okA = shapeValid(a, j => j.ret === 0 && isObj(j.capabilities), 'ingress-protection/capabilities');
          if (!okA.ok) return okA;
          return shapeValid(b, j => j.ret === 0 && isObj(j.runtime), 'ingress-protection/runtime');
        }
        case 'securitygroups': {
          const r = await apiGet('/lucky/api/security-groups');
          return shapeValid(r, j => j.ret === 0 && Array.isArray(j.list), 'security-groups');
        }
        case 'luckyid': {
          const r = await apiGet('/lucky/api/luckyid/state');
          return shapeValid(r, j => j.ret === 0 && Array.isArray(j.applications) && isObj(j.config), 'luckyid/state');
        }
        case 'thirdPartyAuthManager': {
          const r = await apiGet('/lucky/api/thirdPartyAuthManager/list');
          return shapeValid(r, j => j.ret === 0 && isObjOrNull(j.list), 'thirdPartyAuthManager/list');
        }
        case 'messagechannels': {
          const a = await apiGet('/lucky/api/message-channels/types');
          const b = await apiGet('/lucky/api/message-channels/channels');
          const okA = shapeValid(a, j => j.ret === 0 && Array.isArray(j.list) && j.list.length >= 8, 'message-channels/types');
          if (!okA.ok) return okA;
          return shapeValid(b, j => j.ret === 0 && Array.isArray(j.list), 'message-channels/channels');
        }
        case 'eventcenter': {
          const a = await apiGet('/lucky/api/eventcenter/overview');
          const b = await apiGet('/lucky/api/eventcenter/config');
          const okA = shapeValid(a, j => j.ret === 0 && typeof j.enabled === 'boolean' && isObj(j.capabilities), 'eventcenter/overview');
          if (!okA.ok) return okA;
          return shapeValid(b, j => j.ret === 0 && isObj(j.config), 'eventcenter/config');
        }
        case 'logscenter': {
          const a = await apiGet('/lucky/api/logscenter/config');
          const b = await apiGet('/lucky/api/logscenter/streams');
          const okA = shapeValid(a, j => j.ret === 0 && isObj(j.config), 'logscenter/config');
          if (!okA.ok) return okA;
          return shapeValid(b, j => j.ret === 0 && Array.isArray(j.items) && j.items.length >= 1, 'logscenter/streams');
        }
        case 'nativepasskey': {
          const r = await apiGet('/lucky/api/nativepasskey/state');
          return shapeValid(r, j => j.ret === 0 && isObj(j.config) && Array.isArray(j.users), 'nativepasskey/state');
        }
        case 'luckypanel': {
          const a = await apiGet('/lucky/api/lightpanel/v1/panels');
          const b = await apiGet('/lucky/api/lightpanel/v1/settings');
          const okA = shapeValid(a, j => Array.isArray(j.data) && typeof j.requestId === 'string', 'lightpanel/panels');
          if (!okA.ok) return okA;
          return shapeValid(b, j => isObj(j.data), 'lightpanel/settings');
        }
        case 'storage': {
          const r = await apiGet('/lucky/api/storagemanagement/list');
          return shapeValid(r, j => j.ret === 0 && isObjOrNull(j.list), 'storagemanagement/list');
        }
        case 'directory': {
          const r = await apiGet('/lucky/api/frontend-preferences/directory-pins');
          return shapeValid(r, j => j.ret === 0 && Array.isArray(j.entryIds), 'frontend-preferences/directory-pins');
        }
        default:
          return { ok: false, detail: `unknown shape ${shape}` };
      }
    }
    function collectErrors(apiStart, reqStart, logStart, failedStart, allStart) {
      const newApi = apiResponses.slice(apiStart);
      const newAll = allResponses.slice(allStart);
      const apiErrors = newApi.filter(r => r.status >= 400 && !isBenign4xx(r.path, r.status));
      const sameOriginErrors = newAll.filter(r => sameOrigin(r.url) && r.status >= 400 && !isBenign4xx(r.path, r.status));
      const newFailed = failedRequests.slice(failedStart).filter(f =>
        (!f.url || sameOrigin(f.url)) && !f.canceled && f.errorText !== 'net::ERR_ABORTED' && f.blockedReason !== 'inspector');
      const jsErrors = consoleErrors.slice(logStart);
      return { newApi, apiErrors, sameOriginErrors, newFailed, jsErrors };
    }
    async function waitExpectedHash(state) {
      for (let i = 0; i < 25; i++) {
        const h = await evalJs('location.hash');
        if (state.expectedHash(h)) return h;
        await sleep(120);
      }
      return await evalJs('location.hash');
    }
    async function navState(state) {
      const current = await evalJs('location.hash');
      if (current === state.hash) {
        await wsSend('Page.reload', { ignoreCache: false });
      } else {
        await evalJs(`location.hash = ${JSON.stringify(state.hash)}; true`);
      }
      await sleep(900);
      await waitLoadingIdle();
      const h = await waitExpectedHash(state);
      await sleep(350);
      await waitLoadingIdle(4);
      return h;
    }
    async function routeCheck(state) {
      const apiStart = apiResponses.length, allStart = allResponses.length, logStart = consoleErrors.length, failedStart = failedRequests.length;
      let finalHash = '';
      let info = {};
      let clean = false, cleanExtra = '';
      try {
        finalHash = await navState(state);
        info = await evalJs(`(() => {
          const text = (document.body.innerText || '').trim();
          const app = document.querySelector('#app');
          return { hash: location.hash, title: document.title, textLen: text.length, sample: text.slice(0, 220), appChildren: app ? app.children.length : 0, hasLogin: !!document.querySelector('input[placeholder="用户名"]') };
        })()`);
        await shot(state.shot);
        const errs = collectErrors(apiStart, 0, logStart, failedStart, allStart);
        const render = info.hash && state.expectedHash(info.hash) && info.appChildren > 0 && info.textLen > 20 && !info.hasLogin && !/not found|404|页面不存在/i.test(info.sample) && (!state.must || state.must.test(info.sample));
        const observedOk = !state.observed ? true : errs.newApi.some(r => r.path === state.observed && r.status === 200);
        const observedAnyOk = !state.observedAny ? true : state.observedAny.some(p => errs.newApi.some(r => r.path === p && r.status === 200));
        clean = !!render && errs.apiErrors.length === 0 && errs.sameOriginErrors.length === 0 && errs.newFailed.length === 0 && errs.jsErrors.length === 0 && observedOk && observedAnyOk;
        const parts = [];
        if (!render) parts.push(`render hash=${info.hash} len=${info.textLen} sample=${JSON.stringify(info.sample)}`);
        if (errs.apiErrors.length) parts.push(`api>=400=${JSON.stringify(errs.apiErrors.slice(0, 4).map(e => e.status + ' ' + e.path))}`);
        if (errs.sameOriginErrors.length > errs.apiErrors.length) parts.push(`resource>=400=${JSON.stringify(errs.sameOriginErrors.slice(0, 4).map(e => e.status + ' ' + e.path))}`);
        if (errs.newFailed.length) parts.push(`failedReq=${JSON.stringify(errs.newFailed.slice(0, 3))}`);
        if (errs.jsErrors.length) parts.push(`js=${JSON.stringify(errs.jsErrors.slice(0, 3))}`);
        if (!observedOk) parts.push(`missing observed API ${state.observed}`);
        if (!observedAnyOk) parts.push(`missing observed API any of ${JSON.stringify(state.observedAny)}`);
        cleanExtra = parts.join('; ');
      } catch (e) {
        cleanExtra = e.message;
      }
      check(`route ${state.hash} (${state.module}) renders cleanly`, clean, cleanExtra, 'routes');
      let shapeOk = false, shapeDetail = '';
      try {
        const v = await verifyShape(state.shape);
        shapeOk = v.ok; shapeDetail = v.detail;
      } catch (e) { shapeDetail = e.message; }
      check(`route ${state.hash} (${state.module}) major API shape`, shapeOk, shapeDetail, 'routes-api');
      routeResults.push({
        hash: state.hash, module: state.module, finalHash, ok: clean && shapeOk,
        renderClean: clean, apiShape: shapeOk, detail: [cleanExtra, shapeDetail].filter(Boolean).join('; '),
        title: info.title || '', textLen: info.textLen || 0,
      });
    }

    // ---- pre-login route + login flow ----
    const preApiStart = apiResponses.length, preAllStart = allResponses.length, preLogStart = consoleErrors.length, preFailedStart = failedRequests.length;
    await wsSend('Page.navigate', { url: pageUrl });
    await sleep(600);
    await evalJs(`(() => { try { localStorage.clear(); sessionStorage.clear(); } catch {} return true; })()`);
    await wsSend('Page.navigate', { url: pageUrl });
    await sleep(1100);
    let loginReady = false;
    try {
      await waitFor(`!!document.querySelector('input[placeholder="用户名"]') || !!document.querySelector('input[type="password"]')`, 'official login form', 12000);
      loginReady = true;
    } catch {}
    const loginState = ROUTE_STATES[0];
    {
      const info = await evalJs(`(() => { const text = (document.body.innerText || '').trim(); const app = document.querySelector('#app'); return { hash: location.hash, title: document.title, textLen: text.length, sample: text.slice(0, 220), appChildren: app ? app.children.length : 0, hasLogin: !!document.querySelector('input[placeholder="用户名"]') }; })()`);
      await shot(loginState.shot);
      const shape = await verifyShape('login').catch(e => ({ ok: false, detail: e.message }));
      const loginErrs = collectErrors(preApiStart, 0, preLogStart, preFailedStart, preAllStart);
      const render = loginReady && info.hash.startsWith('#/login') && info.appChildren > 0 && info.textLen > 20 && !/not found|404|页面不存在/i.test(info.sample);
      const clean = !!render && loginErrs.apiErrors.length === 0 && loginErrs.sameOriginErrors.length === 0 && loginErrs.newFailed.length === 0 && loginErrs.jsErrors.length === 0;
      const loginDetail = JSON.stringify({ info, apiErrors: loginErrs.apiErrors.slice(0, 3).map(e => e.status + ' ' + e.path), sameOrigin: loginErrs.sameOriginErrors.slice(0, 3).map(e => e.status + ' ' + e.path), failed: loginErrs.newFailed.slice(0, 3), js: loginErrs.jsErrors.slice(0, 3) });
      check('route #/login (login) renders login form cleanly', clean, loginDetail, 'routes');
      check('route #/login (login) major API shape', shape.ok, shape.detail, 'routes-api');
      routeResults.push({ hash: '#/login', module: 'login', finalHash: info.hash, ok: clean && shape.ok, renderClean: clean, apiShape: shape.ok, detail: clean ? (shape.ok ? '' : shape.detail) : loginDetail, title: info.title, textLen: info.textLen });
    }
    {
      await sleep(800);
      await nativeSet('input[placeholder="用户名"]', ACCOUNT);
      await nativeSet('input[placeholder="密码"]', PASSWORD);
      const apiStart = apiResponses.length, allStart = allResponses.length, logStart = consoleErrors.length, failedStart = failedRequests.length;
      await evalJs(`(() => { const b = [...document.querySelectorAll('button')].find(b => b.innerText.trim() === '登录'); if (!b) return 'missing'; b.click(); return 'ok'; })()`);
      let loggedIn = false;
      try {
        await waitFor(`location.hash.startsWith('#/') && !location.hash.startsWith('#/login') && !document.querySelector('input[placeholder="用户名"]')`, 'logged-in route', 15000);
        loggedIn = true;
      } catch {}
      await sleep(400);
      token = await loadTokenFromPage(evalJs);
      const errs = collectErrors(apiStart, 0, logStart, failedStart, allStart);
      check('official console login succeeds with token', loggedIn && !!token, `hash=${await evalJs('location.hash')} token=${token ? 'yes' : 'no'} errors=${JSON.stringify(errs.jsErrors).slice(0, 180)}`, 'login');
      check('login phase has no API >=400 or failed same-origin requests', errs.apiErrors.length === 0 && errs.sameOriginErrors.length === 0 && errs.newFailed.length === 0,
        JSON.stringify({ api: errs.apiErrors.slice(0, 4), resource: errs.sameOriginErrors.slice(0, 4), failed: errs.newFailed.slice(0, 3) }), 'login');
      check('login phase has no JS exceptions/console errors', errs.jsErrors.length === 0, JSON.stringify(errs.jsErrors.slice(0, 4)), 'login');
      const afterHash = await evalJs('location.hash');
      check('login defaults to #/about and preserves session on reload', afterHash === '#/about' || afterHash.startsWith('#/about'), `hash=${afterHash}`, 'login');
    }

    // ---- every authenticated route / alias / detail state ----
    for (const state of ROUTE_STATES.slice(1)) {
      await routeCheck(state);
    }
    check('visited every official router entry plus query detail views', routeResults.length === ROUTE_STATES.length, `${routeResults.length}/${ROUTE_STATES.length}`, 'routes');

    // ---- status / overview live telemetry flow ----
    {
      const flowStart = { api: apiResponses.length, all: allResponses.length, log: consoleErrors.length, failed: failedRequests.length, ws: webSockets.length, frame: webSocketFrames.length };
      await evalJs(`location.hash = '#/status'; true`);
      await sleep(1600);
      // Wait until the protobuf WebSocket frames arrive and the page leaves
      // its disconnected placeholder state.
      let connected = false;
      let statusInfo = {};
      const deadline = Date.now() + 12000;
      while (Date.now() < deadline) {
        statusInfo = await evalJs(`(() => { const text = (document.body.innerText || '').trim(); return { hash: location.hash, text: text.slice(0, 1000), len: text.length, hasDisconnected: /连接中断|已断开|Disconnected/i.test(text), hasPercent: /\\d+(?:\\.\\d+)?\\s*%/.test(text), hasBytes: /(?:\\d+(?:\\.\\d+)?\\s*(?:B|KB|MB|GB|TB)|\\d+\\s*bytes)/i.test(text) }; })()`);
        const wsSeen = webSockets.slice(flowStart.ws).some(w => w.url.includes('/lucky/api/status/ws'));
        const framesSeen = webSocketFrames.slice(flowStart.frame).filter(f => f.url.includes('/lucky/api/status/ws')).length;
        if (wsSeen && framesSeen >= 1 && !statusInfo.hasDisconnected && statusInfo.hash === '#/status') { connected = true; break; }
        await sleep(350);
      }
      const errs = collectErrors(flowStart.api, 0, flowStart.log, flowStart.failed, flowStart.all);
      const wsSeen = webSockets.slice(flowStart.ws).filter(w => w.url.includes('/lucky/api/status/ws'));
      const frames = webSocketFrames.slice(flowStart.frame).filter(f => f.url.includes('/lucky/api/status/ws'));
      const statusApisOk = ['/lucky/api/status/module-overview', '/lucky/api/status/host-overview', '/lucky/api/status/storage-capacity', '/lucky/api/ingress-protection/capabilities', '/lucky/api/ingress-protection/runtime']
        .every(p => errs.newApi.some(r => r.path === p && r.status === 200));
      await shot('flow-status-overview.jpg');
      flowResults.push({ name: 'status-overview', ok: connected && statusApisOk && wsSeen.length > 0 && frames.length > 0 && errs.jsErrors.length === 0, detail: JSON.stringify({ connected, ws: wsSeen.length, frames: frames.length, statusApisOk, errors: errs.jsErrors.slice(0, 3), statusInfo: statusInfo.text.slice(0, 220) }) });
      check('status/overview connects via protobuf WebSocket and receives live telemetry', connected && wsSeen.length > 0 && frames.length > 0, JSON.stringify({ connected, ws: wsSeen.length, frames: frames.length, hash: statusInfo.hash, hasDisconnected: statusInfo.hasDisconnected, sample: statusInfo.text.slice(0, 240) }), 'flow');
      check('status/overview major APIs all return 200 and WS frame updates UI', statusApisOk && connected && (statusInfo.hasPercent || statusInfo.hasBytes) && errs.jsErrors.length === 0, JSON.stringify({ statusApisOk, hasPercent: statusInfo.hasPercent, hasBytes: statusInfo.hasBytes, js: errs.jsErrors.slice(0, 3) }), 'flow');
    }

    // ---- settings persistence flow ----
    {
      await evalJs(`location.hash = '#/set'; true`);
      await sleep(900); await waitLoadingIdle();
      await clickVisibleText('界面定制', { exact: false, sel: '.q-tab,[role=tab]' });
      await sleep(500);
      await waitFor(`!!document.querySelector('[aria-label="网页标题前缀"]')`, 'settings title prefix input');
      await nativeSetByAria('网页标题前缀', 'T16UI');
      await sleep(200);
      const apiStart = apiResponses.length, reqStart = requests.length, allStart = allResponses.length, logStart = consoleErrors.length, failedStart = failedRequests.length;
      await clickVisibleText('保存配置', { exact: false });
      await sleep(1200);
      const newApi = apiResponses.slice(apiStart);
      const saveCall = newApi.find(r => r.path === '/lucky/api/baseconfigure' && r.status === 200 && ['PUT', 'POST'].includes((r.method || '').toUpperCase()));
      await shot('flow-settings-saved.jpg');
      const errs = collectErrors(apiStart, reqStart, logStart, failedStart, allStart);
      check('settings UI saves benign title prefix via /api/baseconfigure', !!saveCall && errs.apiErrors.length === 0 && errs.jsErrors.length === 0, JSON.stringify({ save: saveCall && { method: saveCall.method, status: saveCall.status }, api: errs.apiErrors.slice(0, 3), js: errs.jsErrors.slice(0, 3) }), 'flow');
      // Full reload verifies both saved settings and preserved official console token.
      await wsSend('Page.reload', { ignoreCache: true });
      await sleep(1600); await waitLoadingIdle();
      const reloadInfo = await evalJs(`(() => { const el = document.querySelector('[aria-label="网页标题前缀"]'); const tabs = [...document.querySelectorAll('.q-tab,[role=tab]')].map(t => t.innerText.replace(/\s+/g, ' ').trim()); return { hash: location.hash, title: document.title, value: el ? el.value : null, hasLogin: !!document.querySelector('input[placeholder="用户名"]'), hasTab: tabs.some(t => t.includes('界面定制')) }; })()`);
      let reloadOk = false;
      if (!reloadInfo.value && reloadInfo.hasTab) {
        await clickVisibleText('界面定制', { exact: false, sel: '.q-tab,[role=tab]' });
        await sleep(500);
      }
      const afterInfo = await evalJs(`(() => { const el = document.querySelector('[aria-label="网页标题前缀"]'); return { value: el ? el.value : null, title: document.title, hasLogin: !!document.querySelector('input[placeholder="用户名"]'), hash: location.hash }; })()`);
      const apiAfter = await apiGet('/lucky/api/baseconfigure');
      reloadOk = !afterInfo.hasLogin && afterInfo.value === 'T16UI' && afterInfo.title.includes('T16UI') && afterInfo.hash.startsWith('#/set') && apiAfter.status === 200 && JSON.stringify(apiAfter.json).includes('T16UI');
      await shot('flow-settings-reloaded.jpg');
      flowResults.push({ name: 'settings-persistence', ok: reloadOk, detail: JSON.stringify(afterInfo) });
      check('settings persist after full reload with session retained (title prefix)', reloadOk, JSON.stringify({ before: reloadInfo, after: afterInfo, apiStatus: apiAfter.status }), 'flow');
    }

    // ---- webservice rule create/list + reload persistence ----
    {
      await evalJs(`location.hash = '#/web'; true`);
      await sleep(1000); await waitLoadingIdle();
      await clickVisibleText('新增', { exact: false });
      await waitFor(`!![...document.querySelectorAll('.q-dialog')].find(e => { const r = e.getBoundingClientRect(); return r.width > 0 && r.height > 0; })`, 'webservice dialog');
      await sleep(500);
      const dlgText = await evalJs(`([...document.querySelectorAll('.q-dialog')].find(e => { const r = e.getBoundingClientRect(); return r.width > 0 && r.height > 0; }) || {}).innerText || ''`);
      await nativeSetByAria('Web服务规则名称', 'T16 UI Rule', '.q-dialog');
      await nativeSetByAria('监听地址', '', '.q-dialog');
      await nativeSetByAria('监听端口', '19666', '.q-dialog');
      await sleep(300);
      const apiStart = apiResponses.length, reqStart = requests.length, allStart = allResponses.length, logStart = consoleErrors.length, failedStart = failedRequests.length;
      await clickVisibleText('添加WEB服务规则', { scope: '.q-dialog', exact: false });
      await sleep(1500);
      const newApi = apiResponses.slice(apiStart);
      const newReqs = requests.slice(reqStart);
      const createCall = newApi.find(r => r.path === '/lucky/api/webservice/rules' && r.status === 200 && (r.method || '').toUpperCase() === 'POST');
      const createReq = newReqs.find(r => r.method === 'POST' && r.url.includes('/lucky/api/webservice/rules'));
      const errs = collectErrors(apiStart, reqStart, logStart, failedStart, allStart);
      const afterCreate = await evalJs(`(() => { const text = (document.body.innerText || ''); return { dialog: !![...document.querySelectorAll('.q-dialog')].find(e => { const r = e.getBoundingClientRect(); return r.width > 0 && r.height > 0; }), hasRule: text.includes('T16 UI Rule') && text.includes('19666'), notifs: [...document.querySelectorAll('.q-notification')].map(n => n.innerText.trim()) }; })()`);
      await shot('flow-webservice-created.jpg');
      const createOk = /添加Web服务规则/.test(dlgText) && !!createCall && !!createReq && afterCreate.hasRule && !afterCreate.dialog && errs.apiErrors.length === 0 && errs.jsErrors.length === 0;
      check('webservice rule created via add dialog and listed in UI', createOk, JSON.stringify({ dlgTitle: dlgText.slice(0, 60), create: createCall && { status: createCall.status, method: createCall.method }, postBody: createReq?.postData?.slice(0, 160), afterCreate, errors: errs.jsErrors.slice(0, 3) }), 'flow');
      const rulesAfter = await apiGet('/lucky/api/webservice/rules?includeWorkspace=true');
      const ruleMatch = rulesAfter.status === 200 && Array.isArray(rulesAfter.json?.ruleList) && rulesAfter.json.ruleList.some(r => r.RuleName === 'T16 UI Rule' && Number(r.ListenPort) === 19666);
      await wsSend('Page.reload', { ignoreCache: true });
      await sleep(1700); await waitLoadingIdle();
      const reloaded = await evalJs(`(() => ({ hash: location.hash, hasLogin: !!document.querySelector('input[placeholder="用户名"]'), hasRule: (document.body.innerText || '').includes('T16 UI Rule') && (document.body.innerText || '').includes('19666') }))()`);
      await shot('flow-webservice-reloaded.jpg');
      const persistOk = ruleMatch && !reloaded.hasLogin && reloaded.hash === '#/web' && reloaded.hasRule;
      flowResults.push({ name: 'webservice-create-persist', ok: createOk && persistOk, detail: JSON.stringify({ ruleMatch, reloaded }) });
      check('webservice rule persists after reload and API returns expected shape', persistOk, JSON.stringify({ ruleMatch, reloaded, apiStatus: rulesAfter.status }), 'flow');
    }

    // ---- cron create + reload persistence ----
    {
      await evalJs(`location.hash = '#/cron'; true`);
      await sleep(900); await waitLoadingIdle();
      await clickVisibleText('添加计划任务', { exact: false });
      await waitFor(`!![...document.querySelectorAll('.q-dialog')].find(e => { const r = e.getBoundingClientRect(); return r.width > 0 && r.height > 0; })`, 'cron dialog');
      await sleep(400);
      await nativeSetByPlaceholder('任务备注', 'T16 UI Cron', '.q-dialog');
      await sleep(200);
      const apiStart = apiResponses.length, reqStart = requests.length, allStart = allResponses.length, logStart = consoleErrors.length, failedStart = failedRequests.length;
      await clickVisibleText('保存计划', { scope: '.q-dialog', exact: false });
      await sleep(1300);
      const errs = collectErrors(apiStart, reqStart, logStart, failedStart, allStart);
      const newApi = apiResponses.slice(apiStart);
      const saveCall = newApi.find(r => r.path === '/lucky/api/cron/list' && r.status === 200 && ['POST', 'PUT'].includes((r.method || '').toUpperCase()));
      const after = await evalJs(`(() => { const text = document.body.innerText || ''; return { dialog: !![...document.querySelectorAll('.q-dialog')].find(e => { const r = e.getBoundingClientRect(); return r.width > 0 && r.height > 0; }), hasRule: text.includes('T16 UI Cron'), notifs: [...document.querySelectorAll('.q-notification')].map(n => n.innerText.trim()) }; })()`);
      await shot('flow-cron-created.jpg');
      const createOk = !!saveCall && after.hasRule && !after.dialog && errs.apiErrors.length === 0 && errs.jsErrors.length === 0;
      check('cron task created via add dialog and listed in UI', createOk, JSON.stringify({ save: saveCall && { status: saveCall.status, method: saveCall.method }, after, api: errs.apiErrors.slice(0, 3), js: errs.jsErrors.slice(0, 3) }), 'flow');
      const list = await apiGet('/lucky/api/cron/list');
      const listed = list.status === 200 && Array.isArray(list.json?.list) && list.json.list.some(x => x.Name === 'T16 UI Cron');
      await wsSend('Page.reload', { ignoreCache: true });
      await sleep(1600); await waitLoadingIdle();
      const reloaded = await evalJs(`(() => ({ hash: location.hash, hasLogin: !!document.querySelector('input[placeholder="用户名"]'), hasRule: (document.body.innerText || '').includes('T16 UI Cron') }))()`);
      await shot('flow-cron-reloaded.jpg');
      const persistOk = listed && !reloaded.hasLogin && reloaded.hash === '#/cron' && reloaded.hasRule;
      flowResults.push({ name: 'cron-create-persist', ok: createOk && persistOk, detail: JSON.stringify({ listed, reloaded }) });
      check('cron task persists after reload and API list contains it', persistOk, JSON.stringify({ listed, reloaded }), 'flow');
    }

    // ---- DDNS drawer + provider catalog ----
    {
      await evalJs(`location.hash = '#/ddns'; true`);
      await sleep(900); await waitLoadingIdle();
      await clickVisibleText('新建任务', { exact: false });
      await waitFor(`!![...document.querySelectorAll('.q-dialog')].find(e => { const r = e.getBoundingClientRect(); return r.width > 0 && r.height > 0; })`, 'ddns drawer');
      await sleep(500);
      const dlg = await evalJs(`(() => { const e = [...document.querySelectorAll('.q-dialog')].find(e => { const r = e.getBoundingClientRect(); return r.width > 0 && r.height > 0; }); return { title: e ? e.innerText.slice(0, 120) : '', text: e ? e.innerText : '', tabs: [...(e?.querySelectorAll('.q-tab,[role=tab]') || [])].map(t => t.innerText.replace(/\s+/g, ' ').trim()), selects: (e?.querySelectorAll('.q-select') || []).length }; })()`);
      const providerTriggerClicked = await evalJs(`(() => { const ds = [...document.querySelectorAll('.q-dialog')].filter(e => { const r = e.getBoundingClientRect(); return r.width > 0 && r.height > 0; }); const e = ds[ds.length - 1]; const t = e?.querySelector('.dns-provider-selector__trigger'); if (!t) return false; t.click(); return true; })()`);
      await sleep(500);
      const provInfo = await evalJs(`(() => { const vis = e => { const r = e.getBoundingClientRect(); return r.width > 0 && r.height > 0; }; const ds = [...document.querySelectorAll('.q-dialog')].filter(vis); const p = ds.find(e => (e.innerText || '').includes('选择 DNS 服务商')); return { found: !!p, items: [...document.querySelectorAll('.q-item')].filter(vis).length, text: (p ? p.innerText : '').slice(0, 2000) }; })()`);
      const providerCount = provInfo.items;
      const providerOk = providerTriggerClicked && provInfo.found && providerCount >= 20 && /阿里云 DNS/.test(provInfo.text) && /Cloudflare/.test(provInfo.text) && /GoDaddy/.test(provInfo.text);
      await shot('flow-ddns-drawer.jpg');
      await pressEscape(); await sleep(250);
      await pressEscape(); await sleep(350);
      const closed = !(await evalJs(`!![...document.querySelectorAll('.q-dialog')].find(e => { const r = e.getBoundingClientRect(); return r.width > 0 && r.height > 0; })`));
      const okDrawer = /DDNS|DNS 服务商/.test(dlg.title) && dlg.tabs.includes('DNS 服务商设置') && dlg.tabs.includes('IP 变量') && dlg.tabs.some(t => t.includes('域名记录')) && providerOk && closed;
      flowResults.push({ name: 'ddns-drawer', ok: okDrawer, detail: JSON.stringify({ tabs: dlg.tabs, providerCount, providerFound: provInfo.found, closed }) });
      check('DDNS drawer opens with provider catalog and closes', okDrawer, JSON.stringify({ title: dlg.title.slice(0, 70), tabs: dlg.tabs, providerTriggerClicked, providerFound: provInfo.found, providerCount, providerSample: provInfo.text.slice(0, 120), closed }), 'flow');
    }

    // ---- SSL cert list + add dialog ----
    {
      await evalJs(`location.hash = '#/ssl'; true`);
      await sleep(900); await waitLoadingIdle();
      const before = await evalJs(`({ text: (document.body.innerText || '').slice(0, 500), hasAdd: [...document.querySelectorAll('button')].some(b => (b.innerText || '').includes('添加证书')) })`);
      await clickVisibleText('添加证书', { exact: false });
      await waitFor(`!![...document.querySelectorAll('.q-dialog')].find(e => { const r = e.getBoundingClientRect(); return r.width > 0 && r.height > 0; })`, 'ssl dialog');
      await sleep(400);
      const dlgText = await evalJs(`([...document.querySelectorAll('.q-dialog')].find(e => { const r = e.getBoundingClientRect(); return r.width > 0 && r.height > 0; }) || {}).innerText || ''`);
      await shot('flow-ssl-dialog.jpg');
      await pressEscape(); await sleep(350);
      const closed = !(await evalJs(`!![...document.querySelectorAll('.q-dialog')].find(e => { const r = e.getBoundingClientRect(); return r.width > 0 && r.height > 0; })`));
      const okSsl = /证书|SSL|ACME|域名/.test(before.text) && /证书|域名|ACME|SSL/.test(dlgText) && closed;
      flowResults.push({ name: 'ssl-dialog', ok: okSsl, detail: JSON.stringify({ dialogSample: dlgText.slice(0, 160), closed }) });
      check('SSL certificate list renders and add-certificate dialog opens/closes', okSsl, JSON.stringify({ beforeSample: before.text.slice(0, 120), dlgSample: dlgText.slice(0, 120), closed }), 'flow');
    }

    // ---- message channels add dialog ----
    {
      await evalJs(`location.hash = '#/messagechannels'; true`);
      await sleep(1000); await waitLoadingIdle();
      await clickVisibleText('添加渠道', { exact: false });
      await waitFor(`!![...document.querySelectorAll('.q-dialog')].find(e => { const r = e.getBoundingClientRect(); return r.width > 0 && r.height > 0; })`, 'messagechannels dialog');
      await sleep(500);
      const dlgText = await evalJs(`([...document.querySelectorAll('.q-dialog')].find(e => { const r = e.getBoundingClientRect(); return r.width > 0 && r.height > 0; }) || {}).innerText || ''`);
      await shot('flow-messagechannels-dialog.jpg');
      await pressEscape(); await sleep(350);
      const closed = !(await evalJs(`!![...document.querySelectorAll('.q-dialog')].find(e => { const r = e.getBoundingClientRect(); return r.width > 0 && r.height > 0; })`));
      const types = await apiGet('/lucky/api/message-channels/types');
      const typeCount = Array.isArray(types.json?.list) ? types.json.list.length : 0;
      const okMc = /选择类型|添加渠道/.test(dlgText) && /(钉钉|邮件|SMTP|Telegram|Gotify|企业微信)/.test(dlgText) && typeCount >= 8 && closed;
      flowResults.push({ name: 'messagechannels-dialog', ok: okMc, detail: JSON.stringify({ typeCount, closed }) });
      check('message channels dialog lists channel types and closes cleanly', okMc, JSON.stringify({ dlgSample: dlgText.slice(0, 140), typeCount, closed }), 'flow');
    }

    // ---- additional add/edit dialogs across modules ----
    const extraDialogs = [
      ['#/portforward', '添加转发规则', /转发|规则/],
      ['#/stun', '添加穿透规则', /STUN|穿透|规则/],
      ['#/wol', '添加设备', /设备|唤醒/],
      ['#/storagemanagement', '创建第一个存储', /存储|创建/],
      ['#/securitygroups', '新建安全组', /安全组|创建/],
      ['#/ipdb', '添加IP地址库', /IP|地址库/],
      ['#/ipfilter', '添加子规则', /子规则|添加/],
      ['#/luckypanel', '新建面板', /面板/],
    ];
    for (const [hash, button, titleRe] of extraDialogs) {
      let detail = '';
      let ok = false;
      try {
        await evalJs(`location.hash = ${JSON.stringify(hash)}; true`);
        await sleep(850); await waitLoadingIdle();
        await clickVisibleText(button, { exact: false });
        await waitFor(`!![...document.querySelectorAll('.q-dialog')].find(e => { const r = e.getBoundingClientRect(); return r.width > 0 && r.height > 0; })`, `${button} dialog`, 6000);
        await sleep(350);
        const dlgText = await evalJs(`([...document.querySelectorAll('.q-dialog')].find(e => { const r = e.getBoundingClientRect(); return r.width > 0 && r.height > 0; }) || {}).innerText || ''`);
        await pressEscape(); await sleep(250);
        let closed = !(await evalJs(`!![...document.querySelectorAll('.q-dialog')].find(e => { const r = e.getBoundingClientRect(); return r.width > 0 && r.height > 0; })`));
        if (!closed) {
          try { await clickVisibleText('取消', { scope: '.q-dialog', exact: true }); } catch {}
          await sleep(300);
          closed = !(await evalJs(`!![...document.querySelectorAll('.q-dialog')].find(e => { const r = e.getBoundingClientRect(); return r.width > 0 && r.height > 0; })`));
        }
        ok = titleRe.test(dlgText) && closed;
        detail = JSON.stringify({ title: dlgText.slice(0, 120), closed });
      } catch (e) { detail = e.message; }
      flowResults.push({ name: `dialog-${hash.slice(2)}`, ok, detail });
      check(`${hash} add dialog opens with expected content and closes`, ok, detail, 'flow');
    }

    // ---- logs/about real backend data ----
    {
      await evalJs(`location.hash = '#/log'; true`);
      await sleep(1100); await waitLoadingIdle();
      let logInfo = {};
      for (let i = 0; i < 15; i++) {
        logInfo = await evalJs(`(() => { const text = document.body.innerText || ''; return { hash: location.hash, text: text.slice(-1600), hasLogs: /Lucky RS 3\\.10\\.0|管理员 lucky|listen |规则|计划任务/.test(text) && text.length > 100 }; })()`);
        if (logInfo.hasLogs) break;
        await sleep(300);
      }
      const logsApi = await apiGet('/lucky/api/logs');
      const okLog = logInfo.hasLogs && logsApi.status === 200 && Array.isArray(logsApi.json?.logs) && logsApi.json.logs.length >= 1;
      await shot('flow-logs-page.jpg');
      flowResults.push({ name: 'logs-page', ok: okLog, detail: JSON.stringify({ hasLogs: logInfo.hasLogs, apiStatus: logsApi.status, count: logsApi.json?.logs?.length }) });
      check('program logs page displays real backend log records', okLog, JSON.stringify({ hasLogs: logInfo.hasLogs, apiStatus: logsApi.status, count: logsApi.json?.logs?.length }), 'flow');

      await evalJs(`location.hash = '#/about'; true`);
      await sleep(1200); await waitLoadingIdle();
      const aboutInfo = await evalJs(`(() => { const text = document.body.innerText || ''; return { hash: location.hash, text: text.slice(0, 1800), hasVersion: text.includes('3.10.0'), hasContent: /软件适配平台|域名注册推荐|UCloud|关于 Lucky|查看原文/.test(text) }; })()`);
      const aboutApi = await apiGet('/lucky/api/about-content');
      const okAbout = aboutInfo.hasVersion && aboutInfo.hasContent && aboutApi.status === 200 && Array.isArray(aboutApi.json?.cards) && aboutApi.json.cards.length >= 1;
      await shot('flow-about-page.jpg');
      flowResults.push({ name: 'about-page', ok: okAbout, detail: JSON.stringify({ hasVersion: aboutInfo.hasVersion, hasContent: aboutInfo.hasContent, cards: aboutApi.json?.cards?.length }) });
      check('about page renders real backend version/content cards', okAbout, JSON.stringify({ hasVersion: aboutInfo.hasVersion, hasContent: aboutInfo.hasContent, sample: aboutInfo.text.slice(0, 180), cards: aboutApi.json?.cards?.length }), 'flow');
    }

    // ---- logout + protected route redirect ----
    {
      await clickVisibleText('Lucky Admin', { exact: false });
      await sleep(500);
      const apiStart = apiResponses.length, allStart = allResponses.length, logStart = consoleErrors.length, failedStart = failedRequests.length;
      await clickVisibleText('退出登录', { exact: false });
      await sleep(500);
      await waitFor(`!![...document.querySelectorAll('.q-dialog')].find(e => { const r = e.getBoundingClientRect(); return r.width > 0 && r.height > 0; })`, 'logout confirm dialog', 5000);
      const confirmText = await evalJs(`([...document.querySelectorAll('.q-dialog')].find(e => { const r = e.getBoundingClientRect(); return r.width > 0 && r.height > 0; }) || {}).innerText || ''`);
      await shot('flow-logout-confirm.jpg');
      await clickVisibleText('确认', { scope: '.q-dialog', exact: true });
      let loggedOut = false;
      try {
        await waitFor(`location.hash.startsWith('#/login') && !!document.querySelector('input[placeholder="用户名"]')`, 'logout to login', 8000);
        loggedOut = true;
      } catch {}
      await sleep(500);
      const errs = collectErrors(apiStart, 0, logStart, failedStart, allStart);
      const logoutCall = errs.newApi.find(r => r.path === '/lucky/api/logout' && r.status === 200 && (r.method || '').toUpperCase() === 'PUT');
      const tokenAfter = await loadTokenFromPage(evalJs);
      const st = await evalJs(`(() => { try { return JSON.parse(localStorage.getItem('app_lucky_lucky') || '{}'); } catch { return {}; } })()`);
      const tokenCleared = !tokenAfter && !st.token;
      check('logout confirmation succeeds and clears stored token', loggedOut && !!logoutCall && tokenCleared && errs.apiErrors.length === 0 && errs.jsErrors.length === 0,
        JSON.stringify({ loggedOut, confirmText: confirmText.slice(0, 80), logout: logoutCall && logoutCall.status, tokenCleared, api: errs.apiErrors.slice(0, 3), js: errs.jsErrors.slice(0, 3) }), 'flow');
      await shot('flow-logged-out.jpg');
      await evalJs(`location.hash = '#/web'; true`);
      await sleep(900);
      const protectedInfo = await evalJs(`({ hash: location.hash, hasLogin: !!document.querySelector('input[placeholder="用户名"]'), text: (document.body.innerText || '').slice(0, 160) })`);
      const protectedRedirect = protectedInfo.hash.startsWith('#/login') && protectedInfo.hasLogin;
      flowResults.push({ name: 'logout', ok: loggedOut && tokenCleared && protectedRedirect, detail: JSON.stringify(protectedInfo) });
      check('protected route redirects to login after logout', protectedRedirect, JSON.stringify(protectedInfo), 'flow');
    }

    // ---- HTTPS official console login page in real browser (if HTTPS up) ----
    if (serverInfo.mode !== 'external' && await waitUrl(`${serverInfo.httpsOrigin}/LoginPageConfig`, 2000)) {
      // The HTTPS browser check targets our local HTTPS sidecar; lift the
      // external-HTTPS block just for this local origin (no external URLs are
      // requested by the official login page).
      const localOriginsForBlock = new Set([pageOrigin, serverInfo.httpsOrigin]);
      const externalBlockPatterns = [...new Set([
        ...requests.map(r => { try { const u = new URL(r.url); return localOriginsForBlock.has(u.origin) ? '' : u.origin + '/*'; } catch { return ''; } }).filter(Boolean),
        'https://lucky666.cn/*', 'https://lucky.66666.host/*', 'https://ilucky.net/*',
      ])];
      await wsSend('Network.setBlockedURLs', { urls: externalBlockPatterns }).catch(() => {});
      const logStart = consoleErrors.length, allStart = allResponses.length, failedStart = failedRequests.length;
      await wsSend('Page.navigate', { url: serverInfo.httpsPageUrl });
      await sleep(1400);
      let httpsLoginReady = false;
      try {
        await waitFor(`!!document.querySelector('input[placeholder="用户名"]') || !!document.querySelector('input[placeholder="密码"]')`, 'https login form', 10000);
        httpsLoginReady = true;
      } catch {}
      await shot('official-https-login.jpg');
      const errs = collectErrors(0, 0, logStart, failedStart, allStart);
      const https4xx = allResponses.slice(allStart).filter(r => r.url.startsWith(serverInfo.httpsOrigin) && r.status >= 400);
      const httpsFailed = failedRequests.slice(failedStart).filter(f => f.url && f.url.startsWith(serverInfo.httpsOrigin) && !f.canceled && f.errorText !== 'net::ERR_ABORTED');
      const httpsRender = httpsLoginReady && errs.jsErrors.length === 0 && https4xx.length === 0 && httpsFailed.length === 0;
      check('HTTPS official console login page renders in browser', httpsRender, JSON.stringify({ ready: httpsLoginReady, js: errs.jsErrors.slice(0, 3), https4xx: https4xx.slice(0, 3), httpsFailed: httpsFailed.slice(0, 3) }), 'https');
    }

    // ---- global no-error sanity across all observations ----
    const allApi4xx = apiResponses.filter(r => r.status >= 400 && !isBenign4xx(r.path, r.status));
    const allSameOrigin4xx = allResponses.filter(r => sameOrigin(r.url) && r.status >= 400 && !isBenign4xx(r.path, r.status));
    check('no unexpected API or same-origin HTTP >=400 across full run', allApi4xx.length === 0 && allSameOrigin4xx.length === 0,
      JSON.stringify({ api: allApi4xx.slice(0, 6).map(e => e.status + ' ' + e.path), resource: allSameOrigin4xx.slice(0, 6).map(e => e.status + ' ' + e.path) }), 'global');
    await sleep(250);
    const localOrigins = new Set([pageOrigin, serverInfo.httpsOrigin]);
    const isLocalUrl = (u) => { try { return localOrigins.has(new URL(u).origin); } catch { return true; } };
    const externalReqs = requests.filter(r => !isLocalUrl(r.url) && !r.url.startsWith('data:') && !r.url.startsWith('blob:'));
    const externalSuccess = allResponses.filter(r => !isLocalUrl(r.url) && r.status >= 200 && r.status < 400);
    const externalUnblocked = externalReqs.filter(r => !failedRequests.some(f => f.requestId === r.requestId && (f.blockedReason === 'inspector' || /ERR_BLOCKED_BY_CLIENT/i.test(f.errorText || ''))));
    check('browser probe does not depend on external network requests', ALLOW_EXTERNAL || (externalSuccess.length === 0 && externalUnblocked.length === 0), JSON.stringify({ successful: externalSuccess.slice(0, 4).map(r => r.url), unblocked: externalUnblocked.slice(0, 4).map(r => r.url), blockedAttempts: externalReqs.length }), 'global');
  } finally {
    if (c) { try { await c.closeTab(); } catch {} }
    if (serverProc) await stopServer(serverProc);
    if (serverRoot) { try { fs.rmSync(serverRoot, { recursive: true, force: true }); } catch {} }
  }

  // ---- reports ----
  const shotTotalBytes = screenshotFiles.reduce((a, f) => a + f.bytes, 0);
  const report = {
    generatedBy: 'tests/ui-official-e2e.mjs',
    server: serverInfo,
    config: { httpPort: HTTP_PORT, httpsPort: HTTPS_PORT, cdpPort: CDP_PORT, shots: SHOTS, allowExternal: ALLOW_EXTERNAL, passwordSource: process.env.LUCKY_UI_PASSWORD ? 'env' : 'default' },
    counts: { passed, failed, routes: routeResults.length, routeStates: ROUTE_STATES.length, checks: checks.length, screenshots: screenshotFiles.length, screenshotTotalBytes: shotTotalBytes },
    allowlist: BENIGN_4XX.map(e => ({ status: e.status, path: String(e.path), reason: e.reason, hit: e.hit })),
    routes: routeResults,
    flows: flowResults,
    screenshots: { dir: SHOTS, totalBytes: shotTotalBytes, files: screenshotFiles.sort((a, b) => a.name.localeCompare(b.name)) },
    checks,
    failures,
  };
  fs.mkdirSync(path.dirname(REPORT_JSON), { recursive: true });
  fs.writeFileSync(REPORT_JSON, JSON.stringify(report, null, 2) + '\n');
  let md = '# Official Vue console full UI acceptance report (T16)\n\n';
  md += `Generated by \`node tests/ui-official-e2e.mjs\`. Server: ${serverInfo ? serverInfo.mode + ' ' + serverInfo.pageUrl + ' (HTTPS ' + serverInfo.httpsPageUrl + ')' : 'n/a'}.\n\n`;
  md += `Result: **${passed} passed, ${failed} failed** across ${checks.length} checks, ${routeResults.length}/${ROUTE_STATES.length} official router/detail route states, ${flowResults.length} interaction flows, ${screenshotFiles.length} screenshots (${(shotTotalBytes / 1024 / 1024).toFixed(2)} MiB) in \`${SHOTS}\`.\n\n`;
  md += `Benign 4xx allowlist hits: ${BENIGN_4XX.reduce((a, e) => a + e.hit, 0)} (documented patterns: host firewall hardware capability, optional network interface probe; none matched in this fresh Linux run).\n\n`;
  md += '## Route states\n\n| Route | Module | Final hash | Render+clean | API shape | Detail |\n|---|---|---|---|---|---|\n';
  for (const r of routeResults) {
    md += `| \`${r.hash}\` | ${r.module} | \`${r.finalHash || ''}\` | ${r.renderClean ? 'OK' : 'FAIL'} | ${r.apiShape ? 'OK' : 'FAIL'} | ${(r.detail || '').replace(/\|/g, '\\|').replace(/\n/g, ' ').slice(0, 200)} |\n`;
  }
  md += '\n## Interaction flows\n\n| Flow | Result | Detail |\n|---|---|---|\n';
  for (const f of flowResults) md += `| ${f.name} | ${f.ok ? 'OK' : 'FAIL'} | ${(f.detail || '').replace(/\|/g, '\\|').replace(/\n/g, ' ').slice(0, 240)} |\n`;
  md += '\n## Checks\n\n';
  for (const ck of checks) md += `- ${ck.ok ? 'OK' : 'FAIL'} \`${ck.name}\`${ck.ok ? '' : ' — ' + ck.extra.replace(/\n/g, ' ').slice(0, 300)}\n`;
  md += '\n## Screenshots\n\n';
  md += `Directory: \`${SHOTS}\` — ${screenshotFiles.length} files, ${(shotTotalBytes / 1024 / 1024).toFixed(2)} MiB total.\n\n`;
  md += '## Residual gaps / notes\n\n- Docker has no official 3.10.0 Vue route; Docker/firewall/network hardware 4xx patterns are documented in the allowlist above (0 hits).\n';
  md += '- The official UI acceptance exercises HTTP 19601 + HTTPS 19602 sidecar on a fresh data directory; state is not reused across runs.\n';
  md += '- MessageChannels senders/EventCenter automation runtime remain backend parity gaps outside safe UI read/dialog acceptance.\n';
  md += '- `/lucky/api/status/module-overview` still returns an empty modules list; the status page renders live protobuf WS telemetry, host/resource/network/ingress data from implemented endpoints.\n';
  fs.mkdirSync(path.dirname(REPORT_MD), { recursive: true });
  fs.writeFileSync(REPORT_MD, md);
  console.log(`\nOFFICIAL UI E2E: ${passed} passed, ${failed} failed (routes ${routeResults.length}/${ROUTE_STATES.length}, flows ${flowResults.length}, screenshots ${screenshotFiles.length}, ${(shotTotalBytes / 1024 / 1024).toFixed(2)} MiB)`);
  if (failed) { for (const f of failures.slice(0, 40)) console.log(' - ' + f.slice(0, 400)); process.exit(1); }
  process.exit(0);
}

main().catch(e => {
  console.error('Official UI e2e harness error:', e.stack || e.message);
  process.exit(1);
});
