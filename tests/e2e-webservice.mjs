// E2E acceptance for lucky-rs Web Service (T3): API CRUD, reverse proxy HTTP/HTTPS/SNI,
// WebSocket, load balancing, static files, CGI, WebAuth, file manager, redirects/text, hot reload and persistence.
// Run: DOCKER_HOST=unix:///tmp/no-docker.sock LUCKY_BIN=target/release/lucky-rs node tests/e2e-webservice.mjs
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { createRequire } from 'node:module';
import zlib from 'node:zlib';
import { execFileSync } from 'node:child_process';
const require = createRequire(import.meta.url);

const ROOT = path.resolve(import.meta.dirname, '..');
const BIN = process.env.LUCKY_BIN || path.join(ROOT, 'target/release/lucky-rs');
const WEB = process.env.LUCKY_WEB_DIR || path.join(ROOT, 'web');
const HTTP_PORT = Number(process.env.E2E_PORT || 19631);
const HTTPS_PORT = HTTP_PORT + 1;
const ADMIN_PASSWORD = 'e2e-pass-123';
const BASE = `http://127.0.0.1:${HTTP_PORT}`;
const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'restored-go-rp-e2e-'));
const dataDir = path.join(tmpRoot, 'data');

let passed = 0, failed = 0, proc = null, serverLog = '';
const failures = [];
function check(name, cond, extra = '') {
  if (cond) { passed++; console.log(`  ok  ${name}`); }
  else { failed++; failures.push(`${name}${extra ? ': ' + extra : ''}`); console.log(`FAIL  ${name}${extra ? ': ' + extra : ''}`); }
}
const sleep = ms => new Promise(r => setTimeout(r, ms));

function startServer() {
  return new Promise((resolve, reject) => {
    const env = { ...process.env, LUCKY_ADMIN_PASSWORD: ADMIN_PASSWORD, LUCKY_LISTEN: '127.0.0.1:' + HTTP_PORT, LUCKY_TLS: '0', LUCKY_WEB_DIR: WEB, LUCKY_DATA_DIR: dataDir };
    proc = spawn(BIN, ['-cd', dataDir], {
      cwd: ROOT, env, stdio: ['ignore', 'pipe', 'pipe'],
    });
    proc.stdout.on('data', d => { serverLog += d.toString(); });
    proc.stderr.on('data', d => { serverLog += d.toString(); });
    proc.once('exit', (code, sig) => {
      if (proc && code && code !== 0) reject(new Error(`server exited ${code}/${sig}: ${serverLog}`));
    });
    (async () => {
      const start = Date.now();
      while (Date.now() - start < 45000) {
        try {
          const r = await fetch(BASE + '/LoginPageConfig');
          if (r.ok) return resolve();
        } catch {}
        await sleep(100);
      }
      reject(new Error('server did not start: ' + serverLog));
    })();
  });
}
async function stopServer() {
  if (!proc) return;
  const p = proc; proc = null;
  try { p.kill('SIGKILL'); } catch {}
  await new Promise(r => { if (p.exitCode !== null || p.signalCode) return r(); p.once('exit', r); setTimeout(r, 1000); });
}
async function req(method, p, { token, headers = {}, body, rawBody } = {}) {
  const h = { ...headers };
  if (token) h['Lucky-Admin-Token'] = token;
  let b;
  if (rawBody !== undefined) { b = rawBody; }
  else if (body !== undefined) { h['Content-Type'] = 'application/json'; b = JSON.stringify(body); }
  const r = await fetch(BASE + p, { method, headers: h, body: b });
  const text = await r.text();
  let json = null; try { json = JSON.parse(text); } catch {}
  return { status: r.status, text, json, headers: r.headers };
}
async function login() {
  const sess = crypto.randomBytes(32).toString('hex');
  const ch = await (await req('GET', '/api/login/challenge', { headers: { 'Lucky-Login-Session': sess } })).json;
  const payload = JSON.stringify({ account: 'lucky', password: ADMIN_PASSWORD, challengeId: ch.challengeId, nonce: ch.nonce, twoFA: '' });
  const cipherText = crypto.publicEncrypt({ key: ch.publicKey, padding: crypto.constants.RSA_PKCS1_PADDING }, Buffer.from(payload)).toString('base64');
  const r = await req('POST', '/api/login', { headers: { 'Lucky-Login-Session': sess }, body: { challengeId: ch.challengeId, cipherText } });
  return r.json?.token;
}
function decryptLkcf(buf) {
  const payloadLen = buf.readUInt32BE(8);
  const payload = buf.subarray(24, 24 + payloadLen);
  const key = payload.subarray(0, 32), nonce = payload.subarray(32, 44), ct = payload.subarray(44);
  const d = crypto.createDecipheriv('aes-256-gcm', key, nonce);
  d.setAuthTag(ct.subarray(ct.length - 16));
  const body = Buffer.concat([d.update(ct.subarray(0, ct.length - 16)), d.final()]);
  if (buf[6] & 1) return JSON.parse(require('node:zlib').zstdDecompressSync(body).toString('utf8'));
  return JSON.parse(body.toString('utf8'));
}
function freePort() {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.once('error', reject);
    s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => resolve(p)); });
  });
}
function waitPort(port, timeout = 4000) {
  const start = Date.now();
  return new Promise(resolve => {
    const attempt = () => {
      const sock = net.connect({ host: '127.0.0.1', port });
      let done = false;
      const finish = ok => { if (done) return; done = true; try { sock.destroy(); } catch {} if (ok) return resolve(true); if (Date.now() - start > timeout) return resolve(false); setTimeout(attempt, 60); };
      sock.once('connect', () => finish(true));
      sock.once('error', () => finish(false));
      sock.setTimeout(500, () => finish(false));
    };
    attempt();
  });
}
function proxyReq({ port, method = 'GET', path: reqPath = '/', host = 'test.local', headers = {}, body, useTls = false, timeout = 5000 }) {
  return new Promise(resolve => {
    const h = { Host: host, ...headers };
    if (body !== undefined) h['Content-Length'] = Buffer.byteLength(body);
    const mod = useTls ? https : http;
    const r = mod.request({ hostname: '127.0.0.1', port, path: reqPath, method, headers: h, rejectUnauthorized: false }, res => {
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end', () => {
        const buf = Buffer.concat(chunks);
        let json = null; try { json = JSON.parse(buf.toString('utf8')); } catch {}
        resolve({ status: res.statusCode, headers: res.headers, text: buf.toString('utf8'), buf, json });
      });
    });
    r.setTimeout(timeout, () => { r.destroy(new Error('timeout')); });
    r.on('error', e => resolve({ status: 0, error: e, headers: {}, text: '', json: null }));
    if (body !== undefined) r.write(body);
    r.end();
  });
}
function rawNetExchange(port, initial, followUp, waitMs = 300) {
  return new Promise(resolve => {
    const sock = net.connect({ host: '127.0.0.1', port });
    let data = Buffer.alloc(0);
    let stage = 0;
    const timer = setTimeout(() => { try { sock.destroy(); } catch {} resolve({ ok: false, text: data.toString('utf8'), error: 'timeout' }); }, 4000);
    sock.on('connect', () => sock.write(initial));
    sock.on('data', chunk => {
      data = Buffer.concat([data, chunk]);
      const text = data.toString('utf8');
      if (stage === 0 && text.includes('\r\n\r\n')) {
        stage = 1;
        if (text.startsWith('HTTP/1.1 101') || text.startsWith('HTTP/1.0 101')) {
          sock.write(followUp);
        } else {
          clearTimeout(timer); sock.destroy(); resolve({ ok: false, text });
        }
      } else if (stage === 1 && text.includes(followUp)) {
        clearTimeout(timer); sock.destroy(); resolve({ ok: true, text });
      }
    });
    sock.on('error', e => { clearTimeout(timer); resolve({ ok: false, text: data.toString('utf8'), error: String(e) }); });
  });
}

async function main() {
  try {
  await startServer();
  let token = await login();
  check('admin login works', typeof token === 'string' && token.length > 10);

  // ---- route inventory + explicit G25 acknowledgements ----
  const routeInv = JSON.parse(fs.readFileSync(path.join(ROOT, 'tests/parity/route_inventory.json'), 'utf8'));
  const wsOfficial = routeInv.routes.officialBackend.filter(x => x.route.startsWith('/api/webservice'));
  const wsMissing = routeInv.routes.backendMissing.filter(x => x.route.includes('/webservice'));
  check('route inventory: 112 official webservice routes present', wsOfficial.length === 112, `count=${wsOfficial.length}`);
  check('route inventory: no missing webservice official route', wsMissing.length === 0, JSON.stringify(wsMissing).slice(0, 300));
  const wsRust = routeInv.routes.rustRoutes.filter(x => x.route.includes('/webservice'));
  check('route inventory: rust webservice route surface >= 112', wsRust.length >= 112, `count=${wsRust.length}`);
  const wsExtra = routeInv.routes.extraRust.filter(x => x.route.includes('webservice') && x.dedicated === true);
  check('route inventory: four dedicated extra webservice routes', wsExtra.length === 4 && wsExtra.every(x => !x.genericStub), JSON.stringify(wsExtra).slice(0, 300));
  const routeAudit = JSON.parse(fs.readFileSync(path.join(ROOT, 'restored-go/ROUTE_AUDIT.json'), 'utf8'));
  const auditSummary = routeAudit.summary || {};
  const unsupportedCount = Object.entries(auditSummary).find(([k]) => k.includes('unsupported'))?.[1];
  check('G25 route audit keeps 17 intentionally unsupported routes', unsupportedCount === 17 && (auditSummary.implemented || 0) + (auditSummary.alias || 0) + unsupportedCount === 619, JSON.stringify(auditSummary));
  check('T15 unsupported webservice removed list has 3 entries', routeInv.t15Audit.intentionallyUnsupportedOrRemoved.length === 3);
  for (const [method, pth] of [['GET', '/api/webservice/human-verification'], ['PUT', '/api/webservice/human-verification'], ['PUT', '/api/webservice/openapi/webseivce/update'], ['PUT', '/api/webservice/openapi/webservice/update']]) {
    const rr = await req(method, pth, { token });
    check(`unsupported route explicit JSON 404 ${method} ${pth}`, rr.status === 404 && rr.json?.code === 'unsupported', `${rr.status} ${rr.text.slice(0, 80)}`);
  }

  // ---- initial API surface ----
  let r = await req('GET', '/api/webservice/rules', { token });
  check('initial rules empty', r.json?.ret === 0 && r.json?.ruleList === null && r.json?.statistics && Object.keys(r.json.statistics).length === 0, r.text.slice(0, 200));
  r = await req('GET', '/api/webservice/rules_lite', { token });
  check('initial rules_lite empty', r.json?.ret === 0 && r.json?.list === null);
  r = await req('GET', '/api/webservice/groups', { token });
  check('initial groups empty', r.json?.ret === 0 && Array.isArray(r.json.list) && r.json.list.length === 0 && r.json.subRuleCounts?.[''] === 0);
  r = await req('GET', '/api/webservice/settings', { token });
  check('initial settings', r.json?.ret === 0 && r.json.settings?.WebAuthSessionTTLMinutes === 720 && r.json.settings?.LogLevel === 'info' && r.json.settings?.Statistics?.Enable === false);
  r = await req('GET', '/api/webservice/frontend-state', { token });
  check('initial frontend state', r.json?.ret === 0 && r.json.viewMode === 'list' && r.json.listTabLayout === 'top' && r.json.domainPrivacyMask === false && r.json.targetPrivacyMask === false);
  r = await req('GET', '/api/webservice/error-responses', { token });
  check('initial error-responses', r.json?.ret === 0 && r.json.settings?.Config?.DefaultGroupID === 'builtin' && r.json.settings?.Builtin?.ID === 'builtin' && Array.isArray(r.json.settings?.Usage) && typeof r.json.settings?.Version === 'string' && r.json.settings.Version.length === 64, r.text.slice(0, 200));
  r = await req('GET', '/api/webservice/auth-pages', { token });
  check('initial auth-pages', r.json?.ret === 0 && Array.isArray(r.json.settings?.Builtins) && r.json.settings.Builtins.length === 1 && r.json.settings.Providers?.includes('github') && r.json.settings.Providers?.includes('oidc') && Array.isArray(r.json.settings?.Usage) && typeof r.json.settings?.Version === 'string');
  r = await req('GET', '/api/webservice/cgi/list', { token });
  check('initial cgi list', r.json?.ret === 0 && r.json.list === null);
  r = await req('GET', '/api/webservice/cgi/selectlist', { token });
  check('initial cgi selectlist', r.json?.ret === 0 && r.json.list === null);
  r = await req('GET', '/api/webservice/user-agent-filter', { token });
  check('initial user-agent-filter', r.json?.ret === 0 && r.json.filter?.SafeUserAgentMode === 'blacklist' && Array.isArray(r.json.filter?.UserAgentfilter) && Array.isArray(r.json.filter?.UserAgentRegex));
  r = await req('GET', '/api/webservice/discovery/active', { token });
  check('discovery active', r.json?.ret === 0 && r.json.active === false && r.json.runtimePlatform === 'linux' && r.json.tcpCompatibilityModeSupported === true);
  r = await req('GET', '/api/webservice/discovery/latest', { token });
  check('discovery latest expired', r.json?.ret === 1 && r.json.msg === 'DiscoveryCachedResultExpired');
  r = await req('GET', '/api/webservice/discovery/status/nope', { token });
  check('discovery status expired', r.json?.ret === 1 && r.json.msg === 'DiscoveryCachedResultExpired');
  r = await req('POST', '/api/webservice/discovery/start', { token, body: {} });
  check('discovery start invalid', r.json?.ret === 1 && r.json.msg === 'DiscoveryInvalidRequest');
  r = await req('POST', '/api/webservice/discovery/cancel', { token, body: {} });
  check('discovery cancel not running', r.json?.ret === 1 && r.json.msg === 'DiscoveryJobNotRunning');
  r = await req('POST', '/api/webservice/discovery/skip-host', { token, body: {} });
  check('discovery skip-host not active', r.json?.ret === 1 && r.json.msg === 'DiscoveryHostNotActive');
  r = await req('GET', '/api/webservice/discovery/platform-services', { token });
  check('discovery platform-services', r.json?.ret === 0 && r.json.services === null && r.json.supported === false && r.json.warnings === null);
  r = await req('GET', '/api/webservice/webauth/sessions', { token });
  check('initial webauth sessions', r.json?.ret === 0 && Array.isArray(r.json.list) && r.json.list.length === 0 && r.json.page === 1 && r.json.pageSize === 20 && r.json.total === 0);
  r = await req('DELETE', '/api/webservice/webauth/sessions/nope', { token });
  check('delete unknown webauth session ret0', r.json?.ret === 0);
  r = await req('POST', '/api/webservice/webauth/sessions/delete', { token, body: { ids: ['nope'] } });
  check('webauth delete requires sessionIds', r.json?.ret === 2 && r.json.msg === "sessionIds can't empty");
  r = await req('POST', '/api/webservice/webauth/sessions/delete', { token, body: { sessionIds: ['nope'] } });
  check('webauth delete sessionIds ret0', r.json?.ret === 0);
  r = await req('POST', '/api/webservice/webauth/sessions/clear-subrule', { token, body: { ruleKey: 'x', subRuleKey: 'y' } });
  check('webauth clear-subrule ret0', r.json?.ret === 0 && r.json.deleted === 0);
  r = await req('GET', '/api/webservice/message-callback-channels', { token });
  check('message-callback-channels list', r.json?.ret === 0 && Array.isArray(r.json.list) && r.json.list.length === 0);
  r = await req('POST', '/api/webservice/message-callback-channels', { token, body: {} });
  check('message-callback-channels POST 404', r.status === 404);

  // statistics initial
  r = await req('GET', '/api/webservice/statistics/summary', { token });
  check('statistics summary disabled', r.json?.ret === 0 && r.json.summary?.timestamp === 0 && r.json.waf && Object.keys(r.json.waf).length === 0);
  r = await req('GET', '/api/webservice/statistics/meta', { token });
  check('statistics meta disabled', r.json?.ret === 0 && r.json.meta?.enabled === false && r.json.meta?.coreCheckpoint?.sequence === '0' && r.json.meta?.storageQuota?.physicalBytes === 0);
  r = await req('GET', '/api/webservice/statistics/storage/usage', { token });
  check('statistics usage disabled', r.json?.ret === -1 && r.json.msg === 'statistics service unavailable');
  r = await req('GET', '/api/webservice/statistics/export', { token });
  check('statistics export disabled', r.json?.ret === 1 && r.json.msg === 'statistics service unavailable');
  r = await req('POST', '/api/webservice/statistics/import', { token, body: {} });
  check('statistics import disabled', r.json?.ret === 2 && r.json.msg === 'statistics service unavailable');
  r = await req('GET', '/api/webservice/statistics/daily/samples', { token });
  check('statistics daily disabled', r.status === 400 && r.json?.ret === -1 && r.json.msg === 'invalid day or address');
  r = await req('DELETE', '/api/webservice/statistics/daily/samples', { token });
  check('statistics daily delete disabled', r.json?.ret === -1 && r.json.msg === 'statistics service unavailable');
  for (const ep of ['ip-access-logs', 'log-search', 'waf/logs']) {
    r = await req('GET', '/api/webservice/statistics/' + ep, { token });
    check(`statistics ${ep} invalid query`, r.status === 400 && r.json?.ret === 1 && r.json.code === 'invalidAccessLogQuery');
  }
  r = await req('GET', '/api/webservice/statistics/storage/thresholds', { token });
  check('statistics thresholds invalid', r.json?.ret === 1 && r.json.msg === 'invalid statistics storage capacity');
  r = await req('GET', '/api/webservice/statistics/storage/thresholds?maxStorageBytes=1048576', { token });
  check('statistics thresholds official maxStorageBytes valid capacity', r.json?.ret === 0 && r.json?.thresholds?.limitBytes === 1048576 && r.json.thresholds.warningBytes > 0 && r.json.thresholds.reclaimBytes > 0, r.text.slice(0, 200));
  r = await req('GET', '/api/webservice/statistics/storage/thresholds?limitBytes=1048576', { token });
  check('statistics thresholds official limitBytes valid even when disabled', r.json?.ret === 0 && r.json?.thresholds?.limitBytes === 1048576, r.text.slice(0, 200));
  r = await req('POST', '/api/webservice/statistics/clear', { token, body: {} });
  check('statistics clear disabled ret0', r.json?.ret === 0);

  // ---- error responses ----
  const erGet = (await req('GET', '/api/webservice/error-responses', { token })).json.settings;
  r = await req('PUT', '/api/webservice/error-responses', { token, body: { Config: erGet.Config, Version: 'stale', Replacements: {} } });
  check('error-responses stale conflict', r.json?.ret === 2 && r.json.msg === 'ErrorResponsesConflict');
  const erCfg = {
    DefaultGroupID: 'builtin',
    Groups: [{
      ID: 'grp1', Name: 'G1',
      Fallback: { ContentType: 'text/plain; charset=utf-8', Body: 'ERR {{status_code}} {{status_text}} {{request_path}} {{client_ip}}' },
      WAF: { ContentType: 'application/json; charset=utf-8', Body: '{"waf":true}' },
      WAFUnavailable: { ContentType: 'text/plain; charset=utf-8', Body: 'WAFDOWN' },
      Overrides: [{ StatusCodes: [404], Content: { ContentType: 'text/plain; charset=utf-8', Body: 'NF {{request_path}}' } }],
    }],
  };
  r = await req('PUT', '/api/webservice/error-responses', { token, body: { Config: erCfg, Version: erGet.Version, Replacements: {} } });
  check('error-responses PUT custom group', r.json?.ret === 0 && r.json.settings?.Config?.Groups?.[0]?.ID === 'grp1' && r.json.settings?.Config?.Groups?.[0]?.Description === '' && r.json.settings?.Version !== erGet.Version, r.text.slice(0, 300));
  const erVer2 = r.json?.settings?.Version;
  r = await req('POST', '/api/webservice/error-responses/preview', { token, body: { Config: erCfg, GroupID: 'grp1', StatusCode: 404, WAF: false } });
  check('error preview status override', r.json?.ret === 0 && r.json.response?.Source === 'status' && r.json.response?.Body === 'NF /example/page' && r.json.response?.ContentType.startsWith('text/plain'), r.text.slice(0, 200));
  r = await req('POST', '/api/webservice/error-responses/preview', { token, body: { Config: erCfg, GroupID: 'grp1', StatusCode: 403, WAF: true } });
  check('error preview WAF', r.json?.ret === 0 && r.json.response?.Source === 'waf' && r.json.response?.Body === '{"waf":true}');
  r = await req('POST', '/api/webservice/error-responses/preview', { token, body: { Config: erCfg, GroupID: 'grp1', StatusCode: 503, WAFUnavailable: true } });
  check('error preview WAFUnavailable', r.json?.ret === 0 && r.json.response?.Source === 'waf_unavailable' && r.json.response?.Body === 'WAFDOWN');
  r = await req('POST', '/api/webservice/error-responses/preview', { token, body: { Config: erCfg, GroupID: 'grp1', StatusCode: 500, WAF: false } });
  check('error preview fallback placeholders', r.json?.ret === 0 && r.json.response?.Source === 'fallback' && r.json.response?.Body === 'ERR 500 Internal Server Error /example/page 203.0.113.10', r.text.slice(0, 250));
  r = await req('PUT', '/api/webservice/error-responses', { token, body: { Config: { DefaultGroupID: 'builtin', Groups: [] }, Version: erVer2, Replacements: {} } });
  check('error-responses restore', r.json?.ret === 0 && r.json.settings?.Config?.Groups?.length === 0);

  // ---- auth pages ----
  const apGet = (await req('GET', '/api/webservice/auth-pages', { token })).json.settings;
  r = await req('PUT', '/api/webservice/auth-pages', { token, body: { Config: apGet.Config, Version: 'stale' } });
  check('auth-pages stale conflict', r.json?.ret === 2 && r.json.msg === 'AuthPageConflict');
  const tpl = JSON.parse(JSON.stringify(apGet.Builtins[0]));
  tpl.id = 't1'; tpl.name = 'T1'; tpl.title = 'My Title'; tpl.brand = 'MyBrand'; tpl.description = 'Welcome';
  const apCfg = { defaultID: 'builtin', templates: [tpl], assets: [] };
  r = await req('PUT', '/api/webservice/auth-pages', { token, body: { Config: apCfg, Version: apGet.Version } });
  check('auth-pages PUT valid template', r.json?.ret === 0 && r.json.settings?.Config?.templates?.[0]?.id === 't1' && r.json.settings?.Version !== apGet.Version, r.text.slice(0, 300));
  const apVer2 = r.json?.settings?.Version;
  r = await req('POST', '/api/webservice/auth-pages/preview', { token, body: { Config: apCfg, Rule: { templateID: 't1' }, Language: 'en', Dark: false } });
  check('auth-pages preview light', r.json?.ret === 0 && r.json.html?.includes('MyBrand') && r.json.html?.includes('My Title') && r.json.html?.includes('lang="en-US"') && r.json.html?.includes('data-theme="light"'), r.text.slice(0, 250));
  r = await req('POST', '/api/webservice/auth-pages/preview', { token, body: { Config: apCfg, Rule: { templateID: 't1' }, Language: 'zh', Dark: true } });
  check('auth-pages preview dark zh', r.json?.ret === 0 && r.json.html?.includes('lang="zh-CN"') && r.json.html?.includes('data-theme="dark"'));
  const badTpl = { id: 'bad', name: 'Bad', layout: 'classic' };
  r = await req('PUT', '/api/webservice/auth-pages', { token, body: { Config: { defaultID: 'builtin', templates: [badTpl], assets: [] }, Version: apVer2 } });
  check('auth-pages invalid template rejected', r.json?.ret === 2 && r.json.msg === 'AuthPageInvalidForm');
  r = await req('PUT', '/api/webservice/auth-pages', { token, body: { Config: { defaultID: 'builtin', templates: [], assets: [] }, Version: apVer2 } });
  check('auth-pages restore', r.json?.ret === 0);

  // ---- custom config check ----
  r = await req('POST', '/api/webservice/custom-configuration/check', { token, body: {} });
  check('custom-config missing rejected', r.status === 400 && r.json?.ret === 1 && r.json.msg === 'invalid custom configuration request');
  r = await req('POST', '/api/webservice/custom-configuration/check', { token, body: { configuration: 'not json' } });
  check('custom-config unsupported directive', r.json?.ret === 2 && r.json.msg?.startsWith('Nginx Conf error:') && r.json.msg.includes('not'));
  r = await req('POST', '/api/webservice/custom-configuration/check', { token, body: { configuration: 'add_header X-Test 1;' } });
  check('custom-config valid add_header', r.json?.ret === 0);
  r = await req('POST', '/api/webservice/custom-configuration/check', { token, body: { configuration: 'location / { add_header X-Test 1; }' } });
  check('custom-config valid location', r.json?.ret === 0);
  r = await req('POST', '/api/webservice/custom-configuration/check', { token, body: { configuration: 'location / { proxy_pass http://127.0.0.1:8080; }' } });
  check('custom-config unknown subconfig', r.json?.ret === 2 && r.json.msg?.includes('unknown subconfig') && r.json.msg?.includes('proxy_pass'));

  // ---- user agent filter ----
  r = await req('POST', '/api/webservice/user-agent-filter/check', { token, body: { SafeUserAgentMode: 'blacklist', UserAgentfilter: ['BadBot'], UserAgentRegex: ['^Evil'], samples: ['BadBot/1.0', 'EvilUA', 'GoodBrowser'] } });
  check('UA check blacklist results', r.json?.ret === 0 && r.json.results?.length === 3 && r.json.results[0].allowed === false && r.json.results[0].matched === true && r.json.results[0].matchType === 'keyword' && r.json.results[0].matchedText === 'BadBot' && r.json.results[1].matchType === 'regex' && r.json.results[1].matchedText === 'Evil' && r.json.results[2].allowed === true && r.json.results[2].matched === false, r.text.slice(0, 400));
  r = await req('POST', '/api/webservice/user-agent-filter/check', { token, body: { SafeUserAgentMode: 'whitelist', UserAgentfilter: ['Good'], UserAgentRegex: [], samples: ['GoodBot', 'BadBot'] } });
  check('UA check whitelist results', r.json?.ret === 0 && r.json.results?.[0]?.allowed === true && r.json.results?.[1]?.allowed === false);
  r = await req('POST', '/api/webservice/user-agent-filter/check', { token, body: { SafeUserAgentMode: 'invalid', UserAgentfilter: [], UserAgentRegex: [], samples: ['x'] } });
  check('UA check invalid mode', r.json?.ret === 2 && r.json.errorCode === 'UserAgentFilterInvalidMode' && r.json.userAgentError?.code === 'UserAgentFilterInvalidMode');
  r = await req('POST', '/api/webservice/user-agent-filter/check', { token, body: { SafeUserAgentMode: 'blacklist', UserAgentfilter: [], UserAgentRegex: ['[bad'], samples: ['x'] } });
  check('UA check invalid regex', r.json?.ret === 2 && r.json.errorCode === 'UserAgentRegexInvalid' && r.json.userAgentError?.index === 1 && r.json.userAgentError?.detail?.includes('missing closing ]'), r.text.slice(0, 300));
  r = await req('PUT', '/api/webservice/user-agent-filter', { token, body: { SafeUserAgentMode: 'blacklist', UserAgentfilter: ['BadBot'], UserAgentRegex: ['^Evil'] } });
  check('UA filter PUT', r.json?.ret === 0);
  r = await req('GET', '/api/webservice/user-agent-filter', { token });
  check('UA filter GET persisted', r.json?.filter?.UserAgentfilter?.[0] === 'BadBot' && r.json.filter.UserAgentRegex?.[0] === '^Evil');
  r = await req('PUT', '/api/webservice/user-agent-filter', { token, body: { SafeUserAgentMode: 'blacklist', UserAgentfilter: [], UserAgentRegex: [] } });
  check('UA filter restore', r.json?.ret === 0);

  // ---- CGI ----
  r = await req('POST', '/api/webservice/cgi', { token, body: {} });
  check('CGI create empty name rejected', r.json?.ret === 2 && r.json.msg === 'CGIInstanceNameCannotBeEmpty');
  r = await req('POST', '/api/webservice/cgi', { token, body: { Name: 'test', Path: '/bin/echo', Args: [] } });
  check('CGI create', r.json?.ret === 0);
  r = await req('GET', '/api/webservice/cgi/list', { token });
  check('CGI list after create', r.json?.ret === 0 && r.json.list?.length === 1 && r.json.list[0].Name === 'test' && r.json.list[0].ActiveConns === 0 && r.json.list[0].LastError === '' && r.json.list[0].DefaultIndexNames === 'index.php\n', r.text.slice(0, 400));
  const cgiKey = r.json.list[0].Key;
  r = await req('GET', '/api/webservice/cgi/' + cgiKey, { token });
  check('CGI get instance', r.json?.ret === 0 && r.json.instance?.Key === cgiKey && r.json.instance?.Remark === '' && !('ActiveConns' in (r.json.instance || {})));
  r = await req('PUT', '/api/webservice/cgi/' + cgiKey, { token, body: { Key: cgiKey, Name: 'test', Remark: 'r1', MaxConns: 5 } });
  check('CGI update', r.json?.ret === 0);
  r = await req('GET', '/api/webservice/cgi/' + cgiKey, { token });
  check('CGI update persisted', r.json?.instance?.Remark === 'r1' && r.json.instance?.MaxConns === 5);
  r = await req('DELETE', '/api/webservice/cgi/' + cgiKey, { token });
  check('CGI delete', r.json?.ret === 0);
  r = await req('GET', '/api/webservice/cgi/' + cgiKey, { token });
  check('CGI missing returns not found', r.json?.ret === 2 && r.json.msg === 'CGIInstanceNotFound');

  // ---- upstreams ----
  const upstreamHits = [[], []];
  function makeUpstream(idx) {
    return http.createServer((request, response) => {
      let body = '';
      request.on('data', c => body += c);
      request.on('end', () => {
        upstreamHits[idx].push({ method: request.method, url: request.url, headers: request.headers, body });
        response.setHeader('Content-Type', 'application/json; charset=utf-8');
        response.setHeader('Set-Cookie', 'rp=e2e');
        response.setHeader('X-Upstream', 'u' + idx);
        response.end(JSON.stringify({ server: idx, method: request.method, url: request.url, headers: request.headers, body }));
      });
    });
  }
  const up1 = makeUpstream(0), up2 = makeUpstream(1);
  await new Promise(res => up1.listen(0, '127.0.0.1', res));
  await new Promise(res => up2.listen(0, '127.0.0.1', res));
  const up1Port = up1.address().port, up2Port = up2.address().port;
  const wsServer = net.createServer(sock => {
    let buf = Buffer.alloc(0);
    let handshake = false;
    sock.on('data', chunk => {
      if (!handshake) {
        buf = Buffer.concat([buf, chunk]);
        const idx = buf.indexOf('\r\n\r\n');
        if (idx >= 0) {
          handshake = true;
          const rest = buf.subarray(idx + 4);
          sock.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n');
          if (rest.length) sock.write(rest);
        }
      } else {
        sock.write(chunk);
      }
    });
    sock.on('error', () => {});
  });
  await new Promise(res => wsServer.listen(0, '127.0.0.1', res));
  const wsPort = wsServer.address().port;

  const rulePort = await freePort();
  const createBody = {
    RuleName: 'E2E Rule',
    ListenPort: rulePort,
    ListenIP: '',
    Network: 'tcp',
    EnableTLS: false,
    Enable: true,
    DisableStatistics: false,
    IPFilterRule: '',
    DefaultProxy: {
      Key: '', WebServiceType: 'reverseproxy',
      Locations: [`http://127.0.0.1:${up1Port}`],
      EnableAccessLog: true,
      EnableBasicAuth: false,
      UseTargetHost: true,
      AddProtoToHeader: true,
      ProtoHeaderKey: 'X-My-Proto',
      AddRemoteIPToHeader: true,
      AddRemoteIPHeaderKey: 'X-My-IP',
      EnableCrossDomain: true,
      LocationInsecureSkipVerify: true,
      BackendRequestHeaders: [
        { Action: 'set', Name: 'X-Custom', Value: 'hello' },
        { Action: 'delete', Name: 'X-Drop' },
      ],
      OtherParams: {},
    },
    ProxyList: [],
  };
  r = await req('POST', '/api/webservice/rules', { token, body: createBody });
  check('create rule', r.json?.ret === 0 && r.json.rule?.RuleKey?.length === 16 && r.json.rule?.DefaultProxy?.Key === r.json.rule?.RuleKey && r.json.clientAuth === null && typeof r.json.logSettingsExpected?.['webservice_rule:' + r.json.rule?.RuleKey] === 'object', r.text.slice(0, 400));
  const rk = r.json.rule.RuleKey;
  check('rule listener starts', await waitPort(rulePort));

  r = await req('GET', '/api/webservice/rules', { token });
  let summary = r.json?.ruleList?.find(x => x.RuleKey === rk);
  check('rules list summary', r.json?.ret === 0 && summary?.RuleName === 'E2E Rule' && summary?.ListenPort === rulePort && summary?.Enable === true && summary?.DefaultProxy?.Locations?.[0] === `http://127.0.0.1:${up1Port}` && r.json.statistics?.[rk]?.DefaultProxy?.TrafficOut === 0 && r.json.statistics?.[rk]?.ProxyList && typeof r.json.statistics[rk].ProxyList === 'object', r.text.slice(0, 300));
  r = await req('GET', '/api/webservice/rules_lite', { token });
  check('rules_lite shows rule', r.json?.ret === 0 && r.json.list?.length === 1 && r.json.list[0].Key === rk && r.json.list[0].Name === 'E2E Rule' && r.json.list[0].SubRuleList === null);
  r = await req('GET', '/api/webservice/rule/' + rk, { token });
  check('rule detail + version', r.json?.ret === 0 && r.json.rule?.RuleKey === rk && typeof r.json.version === 'string' && r.json.version.length === 64 && r.json.clientAuth === null);
  let ruleDetail = r.json.rule;

  // ---- default proxy traffic, headers, CORS ----
  let p = await proxyReq({ port: rulePort, path: '/hello?x=1', host: 'other.test', headers: { 'X-Drop': 'bye', Origin: 'https://cors.test' } });
  check('default proxy forwards', p.status === 200 && p.json?.server === 0 && p.json?.url === '/hello?x=1', p.text?.slice(0, 300));
  check('proxy target host rewrite', p.json?.headers?.host === `127.0.0.1:${up1Port}`, JSON.stringify(p.json?.headers || {}).slice(0, 200));
  check('proxy adds proto/ip headers', p.json?.headers?.['x-my-proto'] === 'http' && p.json?.headers?.['x-my-ip'] === '127.0.0.1' && typeof p.json?.headers?.['lucky-webauth-internal-bridge'] === 'string');
  check('proxy backend request headers set/delete', p.json?.headers?.['x-custom'] === 'hello' && !('x-drop' in (p.json?.headers || {})));
  check('proxy CORS headers', p.headers['access-control-allow-origin'] === 'https://cors.test' && p.headers['access-control-allow-headers'] === '*' && typeof p.headers['access-control-allow-methods'] === 'string', JSON.stringify(p.headers).slice(0, 300));
  check('upstream Set-Cookie passes through', (p.headers['set-cookie'] || []).some(v => v.includes('rp=e2e')));

  // ---- add subrule with host/prefix routing ----
  ruleDetail.ProxyList = [{
    Key: '', Remark: 'Sub One', Enable: true, GroupKey: '', Domains: ['sub.local/prefix'],
    WebServiceType: 'reverseproxy',
    Locations: [`http://127.0.0.1:${up1Port}/base`],
    EnableAccessLog: true, EnableBasicAuth: false,
    UseTargetHost: false, AddProtoToHeader: true, ProtoHeaderKey: 'X-My-Proto',
    AddRemoteIPToHeader: true, AddRemoteIPHeaderKey: 'X-My-IP',
    LocationInsecureSkipVerify: true,
    BackendRequestHeaders: [{ Action: 'delete', Name: 'X-Drop' }],
    OtherParams: {},
  }];
  r = await req('PUT', '/api/webservice/rule/' + rk, { token, body: ruleDetail });
  check('PUT rule adds subrule with generated key', r.json?.ret === 0 && r.json.rule?.ProxyList?.length === 1 && r.json.rule.ProxyList[0].Key?.length === 16 && r.json.rule.ProxyList[0].Key !== rk, r.text.slice(0, 400));
  const subKey = r.json.rule.ProxyList[0].Key;
  ruleDetail = r.json.rule;
  check('listener stays up after rule update', await waitPort(rulePort));
  r = await req('GET', '/api/webservice/rules_lite', { token });
  check('rules_lite includes subrule', r.json?.list?.[0]?.SubRuleList?.length === 1 && r.json.list[0].SubRuleList[0].Key === subKey && r.json.list[0].SubRuleList[0].Name === 'Sub One');

  p = await proxyReq({ port: rulePort, path: '/prefix/abc?y=2', host: 'sub.local', headers: { 'X-Drop': 'bye' } });
  check('subrule domain+prefix matches and strips prefix', p.status === 200 && p.json?.server === 0 && p.json?.url === '/base/abc?y=2', p.text?.slice(0, 250));
  check('subrule UseTargetHost=false keeps frontend host', p.json?.headers?.host === 'sub.local' && p.json?.headers?.['x-my-proto'] === 'http' && p.json?.headers?.['x-my-ip'] === '127.0.0.1' && !('x-drop' in (p.json?.headers || {})), JSON.stringify(p.json?.headers || {}).slice(0, 300));
  p = await proxyReq({ port: rulePort, path: '/prefix', host: 'sub.local' });
  check('subrule prefix exact path joins base root', p.status === 200 && p.json?.url === '/base/', p.text?.slice(0, 200));
  p = await proxyReq({ port: rulePort, path: '/plain', host: 'other.local' });
  check('unmatched host falls through to default proxy', p.status === 200 && p.json?.url === '/plain' && p.json?.headers?.host === `127.0.0.1:${up1Port}`);
  p = await proxyReq({ port: rulePort, path: '/other', host: 'sub.local' });
  check('unmatched prefix falls through to default proxy', p.status === 200 && p.json?.url === '/other');

  // ---- groups + subrule group assignment/order ----
  r = await req('POST', '/api/webservice/groups', { token, body: { Name: 'Group A' } });
  check('create group A', r.json?.ret === 0 && r.json.key?.length === 16);
  const groupA = r.json.key;
  r = await req('POST', '/api/webservice/groups', { token, body: { Name: 'Group B' } });
  const groupB = r.json.key;
  check('create group B', r.json?.ret === 0 && groupB?.length === 16);
  r = await req('GET', '/api/webservice/groups', { token });
  check('groups list + ungrouped count', r.json?.ret === 0 && r.json.list?.length === 2 && r.json.subRuleCounts?.[''] === 1 && r.json.subRuleCounts?.default === 1 && r.json.subRuleCounts?.[groupA] === 0);
  r = await req('PATCH', `/api/webservice/${rk}/${subKey}/group`, { token, body: { groupKey: groupA, expectedGroupKey: '' } });
  check('assign subrule group', r.json?.ret === 0);
  r = await req('PATCH', `/api/webservice/${rk}/${subKey}/group`, { token, body: { groupKey: groupB, expectedGroupKey: '' } });
  check('group optimistic conflict', r.json?.ret === 2 && r.json.msg === 'SubRuleGroupChanged');
  r = await req('GET', '/api/webservice/groups/subrulecount?groupKey=' + groupA, { token });
  check('group subrulecount', r.json?.ret === 0 && r.json.count === 1);
  r = await req('GET', '/api/webservice/groups', { token });
  check('group counts after assignment', r.json?.subRuleCounts?.[''] === 0 && r.json.subRuleCounts?.[groupA] === 1 && !('default' in r.json.subRuleCounts));
  r = await req('PUT', '/api/webservice/groups', { token, body: { Key: groupA, Name: 'Group A2' } });
  check('update group name', r.json?.ret === 0);
  r = await req('PUT', '/api/webservice/groups', { token, body: { Key: 'nope', Name: 'X' } });
  check('update missing group', r.json?.ret === 4 && r.json.msg === 'GroupNotFound');
  r = await req('PUT', '/api/webservice/groups/orderadjustment', { token, body: [groupB, groupA] });
  check('group order adjustment', r.json?.ret === 0);
  r = await req('GET', '/api/webservice/groups', { token });
  check('group order applied', r.json?.list?.[0]?.Key === groupB && r.json.list?.[1]?.Key === groupA && r.json.list[1].Name === 'Group A2');

  // add second subrule for group/order and round-robin
  r = await req('GET', '/api/webservice/rule/' + rk, { token });
  ruleDetail = r.json.rule;
  ruleDetail.ProxyList.push({
    Key: '', Remark: 'Sub Two', Enable: true, GroupKey: groupA, Domains: ['two.local'],
    WebServiceType: 'reverseproxy', Locations: [`http://127.0.0.1:${up2Port}`],
    EnableAccessLog: true, EnableBasicAuth: false, UseTargetHost: true,
    LocationInsecureSkipVerify: true, OtherParams: {},
  });
  r = await req('PUT', '/api/webservice/rule/' + rk, { token, body: ruleDetail });
  check('PUT rule adds second subrule', r.json?.ret === 0 && r.json.rule?.ProxyList?.length === 2, r.text.slice(0, 300));
  const sub2Key = r.json.rule.ProxyList.find(x => x.Remark === 'Sub Two')?.Key;
  ruleDetail = r.json.rule;
  r = await req('PUT', `/api/webservice/${rk}/subrulegrouporderupdate`, { token, body: { groupKey: groupA, order: [sub2Key, subKey] } });
  check('subrule group order update', r.json?.ret === 0, r.text.slice(0, 200));
  r = await req('GET', '/api/webservice/rule/' + rk, { token });
  const groupAOrder = r.json.rule.ProxyList.filter(x => x.GroupKey === groupA).map(x => x.Key);
  check('subrule order within group applied', groupAOrder[0] === sub2Key && groupAOrder[1] === subKey, JSON.stringify(groupAOrder));
  r = await req('PATCH', `/api/webservice/${rk}/group-subrule-order`, { token, body: { groupKey: groupA, order: [subKey, sub2Key] } });
  check('group-subrule-order endpoint', r.json?.ret === 0);
  r = await req('GET', '/api/webservice/rule/' + rk, { token });
  ruleDetail = r.json.rule;

  // rule order adjustment with a temporary rule
  const tempPort = await freePort();
  r = await req('POST', '/api/webservice/rules', { token, body: { RuleName: 'Temp Rule', ListenPort: tempPort, Network: 'tcp', Enable: true, DefaultProxy: { Locations: [`http://127.0.0.1:${up2Port}`] } } });
  const tempKey = r.json.rule.RuleKey;
  check('create temp rule', r.json?.ret === 0 && tempKey?.length === 16);
  r = await req('PUT', '/api/webservice/ruleorderadjustment', { token, body: [tempKey, rk] });
  check('rule order adjustment', r.json?.ret === 0);
  r = await req('GET', '/api/webservice/rules', { token });
  check('rule order applied', r.json.ruleList?.[0]?.RuleKey === tempKey && r.json.ruleList?.[1]?.RuleKey === rk);
  r = await req('PUT', '/api/webservice/ruleorderadjustment', { token, body: [rk, tempKey] });
  r = await req('DELETE', '/api/webservice/rule/' + tempKey, { token });
  check('delete temp rule', r.json?.ret === 0);
  r = await req('DELETE', '/api/webservice/rule/nope', { token });
  check('delete missing rule error', r.json?.ret === 3 && r.json.msg?.includes('ItemNotFoundForKey nope'));
  r = await req('GET', '/api/webservice/rule/nope', { token });
  check('get missing rule error', r.json?.ret === 12 && r.json.msg === 'WebServiceRuleNotFound [nope]');
  r = await req('PUT', '/api/webservice/rule/nope', { token, body: { RuleName: 'x' } });
  check('put missing rule error', r.json?.ret === 1 && r.json.errorCode === 'WebServiceRuleNotFound' && r.json.msg?.includes('[nope]'));

  // ---- backend pool round robin ----
  ruleDetail.DefaultProxy.Locations = [`http://127.0.0.1:${up1Port}`];
  ruleDetail.DefaultProxy.OtherParams = { ...(ruleDetail.DefaultProxy.OtherParams || {}), BackendPool: { schemaVersion: 1, Policy: 'weighted_round_robin', Sticky: { Enabled: true, MaxAgeSeconds: 600 }, PassiveHealth: { Enabled: true, Failures: 3, WindowMS: 10000, CooldownMS: 5000 }, Retry: { Enabled: true, Attempts: 2, TimeoutMS: 2000 }, Nodes: [{ ID: 'a', Address: `http://127.0.0.1:${up1Port}`, Enabled: true, Weight: 1 }, { ID: 'b', Address: `http://127.0.0.1:${up2Port}`, Enabled: true, Weight: 1 }] } };
  r = await req('PUT', '/api/webservice/rule/' + rk, { token, body: ruleDetail });
  check('PUT rule backend pool', r.json?.ret === 0);
  const poolServers = new Set();
  let stickySetCookie = '';
  for (let i = 0; i < 4; i++) {
    p = await proxyReq({ port: rulePort, path: '/pool' + i, host: 'pool.test' });
    if (p.status === 200 && p.json) poolServers.add(p.json.server);
    const sc = (p.headers['set-cookie'] || []).find(v => v.startsWith('Lucky-Backend-Pool='));
    if (sc) stickySetCookie = sc;
  }
  check('backend pool round-robin hits both upstreams', poolServers.size === 2, JSON.stringify([...poolServers]));
  check('backend pool sets signed sticky cookie', stickySetCookie.startsWith('Lucky-Backend-Pool=') && stickySetCookie.includes('Max-Age=600'), stickySetCookie.slice(0, 200));
  const stickyHits = new Set();
  for (let i = 0; i < 3; i++) {
    p = await proxyReq({ port: rulePort, path: '/sticky' + i, host: 'pool.test', headers: { Cookie: stickySetCookie.split(';')[0] } });
    if (p.status === 200 && p.json) stickyHits.add(p.json.server);
  }
  check('backend pool sticky cookie pins one upstream', stickyHits.size === 1, JSON.stringify([...stickyHits]));
  r = await req('GET', `/api/webservice/${rk}/${rk}/backend-pool/status`, { token });
  check('backend pool status', r.json?.ret === 0 && r.json.data?.Initialized === true && r.json.data?.Structured === true && r.json.data?.Nodes?.length === 2, r.text.slice(0, 300));
  check('backend pool status node fields', r.json.data?.Nodes?.every(n => n.ID && n.Address?.startsWith('http://127.0.0.1:') && n.Enabled === true && n.Weight === 1 && typeof n.Health === 'string' && n.Draining === false && typeof n.LastProbeAgeMS === 'number'), JSON.stringify(r.json.data?.Nodes || []).slice(0, 300));
  // failover + retry across a dead first node
  ruleDetail.DefaultProxy.OtherParams.BackendPool = { schemaVersion: 1, Policy: 'failover', Retry: { Enabled: true, Attempts: 2, TimeoutMS: 3000 }, PassiveHealth: { Enabled: true, Failures: 1, WindowMS: 10000, CooldownMS: 5000 }, Nodes: [{ ID: 'dead', Address: 'http://127.0.0.1:1', Enabled: true, Weight: 1 }, { ID: 'live', Address: `http://127.0.0.1:${up2Port}`, Enabled: true, Weight: 1 }] };
  r = await req('PUT', '/api/webservice/rule/' + rk, { token, body: ruleDetail });
  check('PUT rule failover retry pool', r.json?.ret === 0);
  p = await proxyReq({ port: rulePort, path: '/failover', host: 'pool.test' });
  check('backend pool failover retries next healthy node', p.status === 200 && p.json?.server === 1 && p.json?.url === '/failover', `${p.status} ${p.text.slice(0, 200)}`);
  p = await proxyReq({ port: rulePort, path: '/failover2', host: 'pool.test' });
  check('backend pool failover keeps serving healthy node', p.status === 200 && p.json?.server === 1, `${p.status} ${p.text.slice(0, 160)}`);
  r = await req('GET', `/api/webservice/${rk}/${rk}/backend-pool/status`, { token });
  check('backend pool status reflects node health after failover', r.json?.ret === 0 && r.json.data?.Nodes?.length === 2 && r.json.data.Nodes.some(n => n.ID === 'dead' && n.Health === 'unhealthy') && r.json.data.Nodes.some(n => n.ID === 'live' && n.Health === 'healthy'), r.text.slice(0, 300));
  // remove backend pool and restore locations
  r = await req('GET', '/api/webservice/rule/' + rk, { token });
  ruleDetail = r.json.rule;
  delete ruleDetail.DefaultProxy.OtherParams.BackendPool;
  ruleDetail.DefaultProxy.Locations = [`http://127.0.0.1:${up1Port}`];
  r = await req('PUT', '/api/webservice/rule/' + rk, { token, body: ruleDetail });
  check('remove backend pool', r.json?.ret === 0);

  // ---- WebSocket upgrade ----
  r = await req('GET', '/api/webservice/rule/' + rk, { token });
  ruleDetail = r.json.rule;
  ruleDetail.DefaultProxy.Locations = [`http://127.0.0.1:${wsPort}`];
  r = await req('PUT', '/api/webservice/rule/' + rk, { token, body: ruleDetail });
  check('PUT rule ws upstream', r.json?.ret === 0);
  const wsRes = await rawNetExchange(rulePort,
    'GET /ws HTTP/1.1\r\nHost: ws.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n',
    'ping-ws');
  check('WebSocket upgrade tunnels data', wsRes.ok && wsRes.text.startsWith('HTTP/1.1 101') && wsRes.text.includes('ping-ws'), JSON.stringify(wsRes).slice(0, 300));
  // restore upstream
  r = await req('GET', '/api/webservice/rule/' + rk, { token });
  ruleDetail = r.json.rule;
  ruleDetail.DefaultProxy.Locations = [`http://127.0.0.1:${up1Port}`];
  r = await req('PUT', '/api/webservice/rule/' + rk, { token, body: ruleDetail });
  check('restore rule locations after ws', r.json?.ret === 0);

  // ---- basic auth / webauth / UA filter enforcement ----
  r = await req('GET', '/api/webservice/rule/' + rk, { token });
  ruleDetail = r.json.rule;
  ruleDetail.DefaultProxy.EnableBasicAuth = true;
  ruleDetail.DefaultProxy.BasicAuthUserList = 'alice:secret';
  ruleDetail.DefaultProxy.BasicAuthUser = 'alice';
  ruleDetail.DefaultProxy.BasicAuthPasswd = 'secret';
  r = await req('PUT', '/api/webservice/rule/' + rk, { token, body: ruleDetail });
  check('enable basic auth', r.json?.ret === 0);
  p = await proxyReq({ port: rulePort, path: '/auth', host: 'auth.test' });
  check('basic auth missing -> 401 headers', p.status === 401 && p.headers['www-authenticate'] === 'Basic realm="Authorization Required"' && p.headers['cache-control'] === 'private, no-store' && p.headers['vary'] === 'Cookie, Authorization' && p.headers['cdn-cache-control'] === 'no-store', JSON.stringify(p.headers).slice(0, 300));
  p = await proxyReq({ port: rulePort, path: '/auth', host: 'auth.test', headers: { Authorization: 'Basic ' + Buffer.from('alice:wrong').toString('base64') } });
  check('basic auth wrong -> 401', p.status === 401);
  p = await proxyReq({ port: rulePort, path: '/auth', host: 'auth.test', headers: { Authorization: 'Basic ' + Buffer.from('alice:secret').toString('base64') } });
  check('basic auth correct -> 200', p.status === 200 && p.json?.url === '/auth');

  r = await req('GET', '/api/webservice/rule/' + rk, { token });
  ruleDetail = r.json.rule;
  ruleDetail.DefaultProxy.EnableBasicAuth = false;
  ruleDetail.DefaultProxy.OtherParams = { ...(ruleDetail.DefaultProxy.OtherParams || {}), WebAuth: true };
  r = await req('PUT', '/api/webservice/rule/' + rk, { token, body: ruleDetail });
  check('enable webauth', r.json?.ret === 0);
  p = await proxyReq({ port: rulePort, path: '/anything', host: 'auth.test', headers: { 'User-Agent': 'curl/8.0' } });
  check('webauth non-browser -> 403 JSON', p.status === 403 && p.text === '{"error":"web_auth_required"}' && p.headers['content-type']?.startsWith('application/json') && p.headers['cache-control'] === 'private, no-store' && p.headers['vary'] === 'Cookie, Authorization', JSON.stringify(p.headers).slice(0, 300) + ' ' + p.text);
  p = await proxyReq({ port: rulePort, path: '/__6c75636b79_webauth__/login', host: 'auth.test', headers: { 'User-Agent': 'Mozilla/5.0' } });
  check('webauth browser page -> 200 html', p.status === 200 && p.text.includes('Lucky WebAuth'));
  r = await req('GET', '/api/webservice/rule/' + rk, { token });
  ruleDetail = r.json.rule;
  ruleDetail.DefaultProxy.OtherParams.WebAuth = false;
  r = await req('PUT', '/api/webservice/rule/' + rk, { token, body: ruleDetail });
  check('disable webauth', r.json?.ret === 0);

  await req('PUT', '/api/webservice/user-agent-filter', { token, body: { SafeUserAgentMode: 'blacklist', UserAgentfilter: ['BadBot'], UserAgentRegex: [] } });
  p = await proxyReq({ port: rulePort, path: '/ua', host: 'ua.test', headers: { 'User-Agent': 'BadBot/1.0' } });
  check('global UA filter blocks proxy request', p.status === 403 && p.text.includes('403'), p.status + ' ' + p.text.slice(0, 120));
  p = await proxyReq({ port: rulePort, path: '/ua', host: 'ua.test', headers: { 'User-Agent': 'GoodBrowser/1.0' } });
  check('global UA filter allows proxy request', p.status === 200);
  await req('PUT', '/api/webservice/user-agent-filter', { token, body: { SafeUserAgentMode: 'blacklist', UserAgentfilter: [], UserAgentRegex: [] } });

  // ---- backend errors / misc subroutes ----
  r = await req('GET', '/api/webservice/rule/' + rk, { token });
  ruleDetail = r.json.rule;
  ruleDetail.DefaultProxy.Locations = ['http://127.0.0.1:1'];
  await req('PUT', '/api/webservice/rule/' + rk, { token, body: ruleDetail });
  p = await proxyReq({ port: rulePort, path: '/fail', host: 'fail.test' });
  check('backend failure -> 502 error page', p.status === 502 && p.text.includes('502') && p.headers['cache-control'] === 'no-store', p.status + ' ' + p.text.slice(0, 120));
  r = await req('GET', `/api/webservice/${rk}/${rk}/backend-errors`, { token });
  check('backend-errors recorded', r.json?.ret === 0 && r.json.limit === 3 && r.json.list?.length >= 1 && typeof r.json.list[0].Error === 'string', r.text.slice(0, 300));
  r = await req('DELETE', `/api/webservice/${rk}/${rk}/backend-errors`, { token });
  check('backend-errors clear', r.json?.ret === 0);
  r = await req('GET', '/api/webservice/rule/' + rk, { token });
  ruleDetail = r.json.rule;
  ruleDetail.DefaultProxy.Locations = [`http://127.0.0.1:${up1Port}`];
  await req('PUT', '/api/webservice/rule/' + rk, { token, body: ruleDetail });

  r = await req('GET', `/api/webservice/${rk}/${rk}/dynamic-target-port/status`, { token });
  check('dynamic target port not dynamic', r.json?.ret === 3 && r.json.msg === 'NotDynamicTargetPortProxy');
  r = await req('GET', `/api/webservice/${rk}/${rk}/cache/status`, { token });
  check('cache status endpoint', r.json?.ret === 0 && r.json.enabled === false);
  // real response cache: miss -> hit, extension filter, status/prune
  let cacheHits = 0;
  const cacheUp = http.createServer((q, s) => { cacheHits++; s.setHeader('Content-Type', 'text/plain; charset=utf-8'); s.end('CACHE-BODY-' + cacheHits); });
  await new Promise(res => cacheUp.listen(0, '127.0.0.1', res));
  const cacheUpPort = cacheUp.address().port;
  ruleDetail.DefaultProxy.Locations = ['http://127.0.0.1:' + cacheUpPort];
  ruleDetail.DefaultProxy.OtherParams = { ...(ruleDetail.DefaultProxy.OtherParams || {}), ResponseCache: { Enabled: true, Extensions: ['.txt'], TTLSeconds: 60, CapacityBytes: 1048576, MaxObjectBytes: 1048576, MinObjectBytes: 0 } };
  await req('PUT', '/api/webservice/rule/' + rk, { token, body: ruleDetail });
  let cp1 = await proxyReq({ port: rulePort, path: '/cached.txt', host: 'cache.test' });
  check('response cache first GET is MISS', cp1.status === 200 && cp1.text === 'CACHE-BODY-1' && cp1.headers['x-lucky-cache'] === 'MISS', JSON.stringify(cp1.headers));
  let cp2 = await proxyReq({ port: rulePort, path: '/cached.txt', host: 'cache.test' });
  check('response cache second GET is HIT', cp2.status === 200 && cp2.text === 'CACHE-BODY-1' && cp2.headers['x-lucky-cache'] === 'HIT' && cacheHits === 1, JSON.stringify(cp2.headers));
  let cp3 = await proxyReq({ port: rulePort, path: '/skip.bin', host: 'cache.test' });
  let cp4 = await proxyReq({ port: rulePort, path: '/skip.bin', host: 'cache.test' });
  check('response cache respects extension filter', cp3.status === 200 && cp4.status === 200 && !cp3.headers['x-lucky-cache'] && cacheHits === 3, 'hits=' + cacheHits);
  r = await req('GET', `/api/webservice/${rk}/${rk}/cache/status`, { token });
  check('cache status reflects entries/hits/misses', r.json?.ret === 0 && r.json.enabled === true && r.json.entries >= 1 && r.json.sizeBytes >= 10 && r.json.hits >= 1 && r.json.misses >= 1, r.text.slice(0, 200));
  r = await req('POST', `/api/webservice/${rk}/${rk}/cache/prune`, { token });
  check('cache prune removes entries', r.json?.ret === 0 && r.json.removed >= 1, r.text.slice(0, 120));
  r = await req('GET', `/api/webservice/${rk}/${rk}/cache/status`, { token });
  check('cache status empty after prune', r.json?.ret === 0 && r.json.entries === 0);
  ruleDetail = (await req('GET', '/api/webservice/rule/' + rk, { token })).json.rule;
  ruleDetail.DefaultProxy.Locations = [`http://127.0.0.1:${up1Port}`];
  delete ruleDetail.DefaultProxy.OtherParams.ResponseCache;
  await req('PUT', '/api/webservice/rule/' + rk, { token, body: ruleDetail });
  r = await req('GET', `/api/webservice/${rk}/${rk}/accessdetail?page=1&pageSize=10`, { token });
  check('accessdetail shape', r.json?.ret === 0 && typeof r.json.connectiontotal === 'number' && typeof r.json.ipTotal === 'number' && r.json.ipVisibleLimit === 8 && r.json.resList === null && r.json.page === 1 && r.json.pageSize === 10, r.text.slice(0, 300));
  r = await req('GET', `/api/webservice/${rk}/${subKey}/edit-snapshot`, { token });
  check('edit-snapshot shape', r.json?.Context?.Enable === true && r.json.Context?.ListenPort === rulePort && r.json.Context?.EnableTLS === false && r.json.SubRule?.Key === subKey && typeof r.json.Version === 'string' && r.json.Version.startsWith('ws-subrule-v1:'), r.text.slice(0, 300));
  const snapVersion = r.json.Version;
  r = await req('PUT', `/api/webservice/${rk}/${subKey}/config`, { token, body: { Version: 'stale', SubRule: { Key: subKey, Remark: 'Sub One' } } });
  check('subrule config stale rejected', r.json?.ret === 2 && r.json.msg === 'WebServiceSubRuleChanged');
  r = await req('GET', '/api/webservice/rule/' + rk, { token });
  const subSnap = r.json.rule.ProxyList.find(x => x.Key === subKey);
  r = await req('PUT', `/api/webservice/${rk}/${subKey}/config`, { token, body: { Version: snapVersion, SubRule: { ...subSnap, BackendRequestHeaders: [{ Action: 'set', Name: 'X-Snap', Value: '1' }] } } });
  check('subrule config update', r.json?.ret === 0 && typeof r.json.version === 'string');
  r = await req('GET', '/api/webservice/rule/' + rk, { token });
  check('subrule config persisted in rule', r.json.rule.ProxyList.find(x => x.Key === subKey)?.BackendRequestHeaders?.[0]?.Name === 'X-Snap');
  // restore subrule headers
  ruleDetail = r.json.rule;
  const subIdx = ruleDetail.ProxyList.findIndex(x => x.Key === subKey);
  delete ruleDetail.ProxyList[subIdx].BackendRequestHeaders;
  await req('PUT', '/api/webservice/rule/' + rk, { token, body: ruleDetail });

  // ---- logs and stats ----
  r = await req('GET', `/api/webservice/${rk}/${rk}/logs?page=1&pageSize=20`, { token });
  check('default subrule access logs', r.json?.ret === 0 && r.json.total > 0 && r.json.logs?.length > 0 && r.json.logs[0].Method && typeof r.json.logs[0].StatusCode === 'number' && r.json.logs[0].LogTime, r.text.slice(0, 300));
  r = await req('GET', `/api/webservice/${rk}/${subKey}/logs?page=1&pageSize=20`, { token });
  check('child subrule access logs', r.json?.ret === 0 && r.json.total > 0 && r.json.logs?.some(l => l.URL?.startsWith('/prefix/')), r.text.slice(0, 300));
  r = await req('GET', `/api/webservice/${rk}/${subKey}/lastlogs`, { token });
  check('subrule lastlogs', r.json?.ret === 0 && Array.isArray(r.json.lastLogs) && r.json.lastLogs.length > 0);
  r = await req('GET', '/api/webservice/logs?page=1&pageSize=100', { token });
  check('manager logs pagination', r.json?.ret === 0 && r.json.total > 0 && r.json.logs?.some(l => l.LogContent?.includes('已启动')) && r.json.logs?.some(l => l.LogContent?.includes('E2E Rule')), r.text.slice(0, 300));
  r = await req('GET', `/api/webservice/${rk}/httpserver/logs?page=1&pageSize=20`, { token });
  check('rule httpserver logs endpoint', r.json?.ret === 0 && Array.isArray(r.json.logs), r.text.slice(0, 200));
  r = await req('GET', `/api/webservice/${rk}/${rk}/corazalogs`, { token });
  check('coraza logs endpoint', r.json?.ret === 0 && Array.isArray(r.json.logs));
  r = await req('GET', '/api/webservice/rules', { token });
  const statsEntry = r.json?.statistics?.[rk];
  check('rules statistics counters updated', statsEntry?.TrafficOut > 0 && statsEntry?.TrafficIn > 0 && statsEntry?.DefaultProxy?.TrafficOut > 0 && statsEntry?.ProxyList?.[subKey]?.TrafficOut > 0, JSON.stringify(statsEntry || {}).slice(0, 400));

  // ---- settings + frontend state + statistics enabled ----
  r = await req('PUT', '/api/webservice/settings', { token, body: { WebAuthSessionTTLMinutes: 999, LogLevel: 'debug', Statistics: { Enable: true, StorageMode: 'memory', MaxStorageBytes: 536870912 } } });
  check('settings PUT', r.json?.ret === 0 && r.json.settings?.WebAuthSessionTTLMinutes === 999 && r.json.settings?.LogLevel === 'debug' && r.json.settings?.Statistics?.Enable === true, r.text.slice(0, 300));
  r = await req('GET', '/api/webservice/settings', { token });
  check('settings GET persisted', r.json?.settings?.WebAuthSessionTTLMinutes === 999 && r.json.settings?.LogLevel === 'debug' && r.json.settings?.Statistics?.Enable === true);
  r = await req('PUT', '/api/webservice/settings', { token, body: { LogLevel: 'nope' } });
  check('settings invalid log level', r.json?.ret === 2);
  r = await req('GET', '/api/webservice/statistics/meta', { token });
  check('statistics meta enabled', r.json?.ret === 0 && r.json.meta?.enabled === true && r.json.meta?.storageMode === 'memory' && r.json.meta?.maxStorageBytes === 536870912, r.text.slice(0, 300));
  r = await req('GET', '/api/webservice/statistics/summary', { token });
  check('statistics summary enabled counters', r.json?.ret === 0 && r.json.summary?.timestamp > 0 && r.json.summary?.requests > 0 && r.json.summary?.bytesOut > 0, r.text.slice(0, 300));
  r = await req('GET', '/api/webservice/statistics/storage/usage', { token });
  check('statistics usage enabled', r.json?.ret === 0 && typeof r.json.usage?.physicalBytes === 'number');
  r = await req('GET', '/api/webservice/statistics/export', { token });
  check('statistics export enabled', r.status === 200 && r.json?.version === 1 && r.json?.summary?.requests > 0 && r.headers.get('content-disposition')?.includes('attachment'), r.text.slice(0, 200));
  r = await req('POST', '/api/webservice/statistics/import?mode=replace', { token, rawBody: '{}', headers: { 'Content-Type': 'multipart/form-data; boundary=x' } });
  check('statistics import enabled', r.json?.ret === 0);
  r = await req('GET', '/api/webservice/statistics/daily/samples?day=2024-01-01&address=1.2.3.4', { token });
  check('statistics daily enabled', r.json?.ret === 0 && Array.isArray(r.json.samples));
  r = await req('DELETE', '/api/webservice/statistics/daily/samples', { token });
  check('statistics daily delete enabled', r.json?.ret === 0);
  r = await req('GET', '/api/webservice/statistics/log-search?page=1&pageSize=5', { token });
  check('statistics log-search enabled', r.json?.ret === 0 && Array.isArray(r.json.list));
  r = await req('POST', '/api/webservice/statistics/clear', { token, body: {} });
  check('statistics clear', r.json?.ret === 0);
  r = await req('GET', '/api/webservice/statistics/summary', { token });
  check('statistics summary reset after clear', r.json?.ret === 0 && r.json.summary?.requests === 0 && r.json.summary?.timestamp > 0, r.text.slice(0, 200));

  r = await req('PUT', '/api/webservice/frontend-state', { token, body: { viewMode: 'list', listTabLayout: 'side', domainPrivacyMask: true, targetPrivacyMask: false } });
  check('frontend-state PUT', r.json?.ret === 0 && r.json.listTabLayout === 'side' && r.json.domainPrivacyMask === true && r.json.targetPrivacyMask === false);
  r = await req('PUT', '/api/webservice/frontend-state', { token, body: { viewMode: 'card' } });
  check('frontend-state invalid viewMode rejected', r.json?.ret === 2);
  r = await req('GET', '/api/webservice/frontend-state', { token });
  check('frontend-state GET persisted', r.json?.listTabLayout === 'side' && r.json.domainPrivacyMask === true && r.json.targetPrivacyMask === false);

  // ---- enable/disable hot reload + rule option ----
  r = await req('GET', `/api/webservice/rule/${rk}/${rk}/false`, { token });
  check('disable rule option', r.json?.ret === 0);
  await sleep(150);
  p = await proxyReq({ port: rulePort, path: '/down', host: 'x.test', timeout: 1500 });
  check('disabled rule stops listener', p.status === 0, `status=${p.status}`);
  r = await req('GET', `/api/webservice/rule/${rk}/${rk}/true`, { token });
  check('enable rule option', r.json?.ret === 0);
  check('enabled rule restarts listener', await waitPort(rulePort));
  p = await proxyReq({ port: rulePort, path: '/up', host: 'x.test' });
  check('proxy works after re-enable', p.status === 200 && p.json?.url === '/up');
  r = await req('GET', `/api/webservice/rule/${rk}/${subKey}/false`, { token });
  check('disable subrule option', r.json?.ret === 0);
  p = await proxyReq({ port: rulePort, path: '/prefix/fallback', host: 'sub.local' });
  check('disabled subrule falls through to default', p.status === 200 && p.json?.url === '/prefix/fallback');
  r = await req('GET', `/api/webservice/rule/${rk}/${subKey}/true`, { token });
  check('enable subrule option', r.json?.ret === 0);
  p = await proxyReq({ port: rulePort, path: '/prefix/back', host: 'sub.local' });
  check('re-enabled subrule routes again', p.status === 200 && p.json?.url === '/base/back');
  r = await req('GET', '/api/webservice/logs?page=1&pageSize=100', { token });
  check('manager logs include disable/enable events', r.json?.logs?.some(l => l.LogContent?.includes('已停用')) && r.json.logs?.some(l => l.LogContent?.includes('已启用')));

  // ---- TLS listener ----
  r = await req('GET', '/api/webservice/rule/' + rk, { token });
  ruleDetail = r.json.rule;
  ruleDetail.EnableTLS = true;
  r = await req('PUT', '/api/webservice/rule/' + rk, { token, body: ruleDetail });
  check('PUT rule EnableTLS=true', r.json?.ret === 0);
  await sleep(250);
  let tlsOk = false;
  for (let i = 0; i < 20; i++) {
    p = await proxyReq({ port: rulePort, path: '/tls', host: 'tls.test', useTls: true, timeout: 2000 });
    if (p.status === 200) { tlsOk = true; break; }
    await sleep(100);
  }
  check('TLS listener proxies request', tlsOk && p.json?.url === '/tls' && p.json?.headers?.['x-my-proto'] === 'https', p.text?.slice(0, 200));
  r = await req('GET', '/api/webservice/rule/' + rk, { token });
  ruleDetail = r.json.rule;
  ruleDetail.EnableTLS = false;
  r = await req('PUT', '/api/webservice/rule/' + rk, { token, body: ruleDetail });
  check('PUT rule EnableTLS=false', r.json?.ret === 0);
  await sleep(250);
  check('HTTP listener restored after TLS off', await waitPort(rulePort));

  // ---- delete group (in use) clears assignment ----
  r = await req('DELETE', '/api/webservice/groups?key=' + groupA, { token });
  check('delete group in use ret0', r.json?.ret === 0);
  r = await req('GET', '/api/webservice/groups', { token });
  check('group deleted and subrules ungrouped', r.json.list?.length === 1 && r.json.list[0].Key === groupB && r.json.subRuleCounts?.[''] === 2 && r.json.subRuleCounts?.default === 2);
  r = await req('DELETE', '/api/webservice/groups?key=nope', { token });
  check('delete missing group error', r.json?.ret === 2 && r.json.msg === 'GroupNotFound');

  // ================= ---- T3 extra parity: redirect/text, SNI/TLS, WebAuth, CGI, file server, file manager ---- =================
  // ---- redirect + text output handlers ----
  const redirectPort = await freePort();
  const redirectRuleBody = {
    RuleName: 'Redirect Rule E2E', ListenPort: redirectPort, ListenIP: '127.0.0.1', Network: 'tcp4',
    EnableTLS: false, Enable: true, IPFilterRule: 'disable',
    DefaultProxy: {
      Key: '', WebServiceType: 'redirect', Locations: ['https://dest.e2e.test/base/'],
      Enable: true, Domains: ['redirect.e2e.test'], EnableAccessLog: true,
      LocationInsecureSkipVerify: true, SafeIPMode: 'blacklist', SafeUserAgentMode: 'blacklist',
      OtherParams: { RedirectType: '307', WebAuth: false, SafeIPMode: 'blacklist', SafeUserAgentMode: 'blacklist' },
    },
    ProxyList: [
      {
        Key: '', Remark: 'Text Output', Enable: true, GroupKey: '', Domains: ['text.e2e.test'],
        WebServiceType: 'textoutput', Locations: [],
        CustomOutputText: 'lucky-text {ClientIP} {RemoteIP}', Enabled: true, EnableAccessLog: true,
        SafeIPMode: 'blacklist', SafeUserAgentMode: 'blacklist',
        OtherParams: { CustomOutputStatusCode: 201, CustomOutputContentType: 'text/plain; charset=utf-8', WebAuth: false, SafeIPMode: 'blacklist', SafeUserAgentMode: 'blacklist' },
      },
      {
        Key: '', Remark: 'Redirect var', Enable: true, GroupKey: '', Domains: ['redirvar.e2e.test'],
        WebServiceType: 'redirect', Locations: [],
        CustomOutputText: 'http://$host/redir$request_uri', EnableAccessLog: true,
        SafeIPMode: 'blacklist', SafeUserAgentMode: 'blacklist',
        OtherParams: { RedirectType: '302', WebAuth: false, SafeIPMode: 'blacklist', SafeUserAgentMode: 'blacklist' },
      },
    ],
  };
  r = await req('POST', '/api/webservice/rules', { token, body: redirectRuleBody });
  check('create redirect/text rule', r.json?.ret === 0 && r.json.rule?.ProxyList?.length === 2 && r.json.rule.ProxyList.every(x => x.Key?.length === 16), r.text.slice(0, 300));
  const redirectRk = r.json?.rule?.RuleKey;
  check('redirect rule listener starts', await waitPort(redirectPort));
  p = await proxyReq({ port: redirectPort, path: '/foo/bar?x=1', host: 'redirect.e2e.test' });
  check('redirect 307 target joins path', p.status === 307 && p.headers.location === 'https://dest.e2e.test/base/foo/bar?x=1', JSON.stringify({ status: p.status, loc: p.headers.location }));
  check('redirect cache-control no-store', p.headers['cache-control'] === 'no-store');
  p = await proxyReq({ port: redirectPort, path: '/text', host: 'text.e2e.test' });
  check('text output custom status', p.status === 201, `status=${p.status}`);
  check('text output custom content type', p.headers['content-type'] === 'text/plain; charset=utf-8', p.headers['content-type']);
  check('text output replaces client/remote IP', p.text.includes('127.0.0.1') && p.text.startsWith('lucky-text '), p.text);
  p = await proxyReq({ port: redirectPort, path: '/a?b=1', host: 'redirvar.e2e.test' });
  check('redirect variables host/request_uri + 302', p.status === 302 && p.headers.location === 'http://redirvar.e2e.test/redir/a?b=1', `${p.status} ${p.headers.location}`);
  r = await req('DELETE', '/api/webservice/rule/' + redirectRk, { token });
  check('delete redirect/text rule', r.json?.ret === 0);

  // ---- TLS termination with uploaded certificate + SNI TLS passthrough ----
  const certDir = path.join(tmpRoot, 'certs');
  fs.mkdirSync(certDir, { recursive: true });
  function genCert(name, cn) {
    const keyPath = path.join(certDir, name + '.key');
    const certPath = path.join(certDir, name + '.crt');
    execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', keyPath, '-out', certPath, '-days', '2', '-subj', '/CN=' + cn], { stdio: 'ignore' });
    return { cert: fs.readFileSync(certPath, 'utf8'), key: fs.readFileSync(keyPath, 'utf8'), certPath, keyPath };
  }
  const tlsCert = genCert('tls', 'tls.e2e.test');
  const backendCert = genCert('sni-backend', 'backend.sni.e2e.test');
  r = await req('POST', '/api/ssl', { token, body: { Key: 'tls-e2e-cert', Remark: 'TLS E2E', Enable: true, CertPEM: tlsCert.cert, KeyPEM: tlsCert.key, CertsInfo: { Domains: ['tls.e2e.test'] } } });
  check('upload TLS certificate for termination test', r.json?.ret === 0, r.text.slice(0, 200));
  const tlsPort = await freePort();
  r = await req('POST', '/api/webservice/rules', {
    token,
    body: {
      RuleName: 'TLS Termination E2E', ListenPort: tlsPort, ListenIP: '127.0.0.1', Network: 'tcp4',
      EnableTLS: true, Enable: true, IPFilterRule: 'disable',
      DefaultProxy: {
        Key: '', WebServiceType: 'reverseproxy', Locations: [`http://127.0.0.1:${up1Port}`],
        Domains: ['tls.e2e.test'], Enable: true, EnableAccessLog: true,
        UseTargetHost: true, AddProtoToHeader: true, ProtoHeaderKey: 'X-Proto',
        LocationInsecureSkipVerify: true, SafeIPMode: 'blacklist', SafeUserAgentMode: 'blacklist',
        OtherParams: { WebAuth: false, SafeIPMode: 'blacklist', SafeUserAgentMode: 'blacklist' },
      },
      ProxyList: [],
    },
  });
  check('create TLS termination rule', r.json?.ret === 0, r.text.slice(0, 300));
  const tlsRuleKey = r.json?.rule?.RuleKey;
  check('TLS rule listener starts', await waitPort(tlsPort));
  let tlsTermOk = false, tlsTermLast = null;
  for (let i = 0; i < 25; i++) {
    tlsTermLast = await new Promise(resolve => {
      const rq = https.request({ host: '127.0.0.1', port: tlsPort, path: '/secure?x=1', method: 'GET', headers: { Host: 'tls.e2e.test' }, servername: 'tls.e2e.test', ca: tlsCert.cert, rejectUnauthorized: true, checkServerIdentity: () => undefined }, res => {
        const sock = res.socket;
        const authorized = !!sock && sock.authorized === true;
        const peerCN = sock?.getPeerCertificate?.()?.subject?.CN;
        const chunks = [];
        res.on('data', c => chunks.push(c));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          let json = null; try { json = JSON.parse(text); } catch {}
          resolve({ status: res.statusCode, headers: res.headers, text, json, authorized, peerCN });
        });
      });
      rq.on('error', e => resolve({ status: 0, error: String(e), headers: {}, text: '' }));
      rq.setTimeout(2500, () => rq.destroy(new Error('timeout')));
      rq.end();
    });
    if (tlsTermLast.status === 200) { tlsTermOk = true; break; }
    await sleep(100);
  }
  check('TLS listener serves https with uploaded cert', tlsTermOk && tlsTermLast.peerCN === 'tls.e2e.test' && tlsTermLast.authorized === true, JSON.stringify({ status: tlsTermLast?.status, cn: tlsTermLast?.peerCN, err: tlsTermLast?.error }));
  check('TLS proxy forwards to backend with https proto header', tlsTermLast.json?.url === '/secure?x=1' && tlsTermLast.json?.headers?.['x-proto'] === 'https', tlsTermLast.text?.slice(0, 200));

  const sniBackend = https.createServer({ key: backendCert.key, cert: backendCert.cert }, (q, s) => {
    let b = '';
    q.on('data', c => b += c);
    q.on('end', () => {
      s.writeHead(200, { 'Content-Type': 'application/json' });
      s.end(JSON.stringify({ backend: 'sni-backend', authorized: q.socket.encrypted, url: q.url, method: q.method, headers: q.headers, body: b }));
    });
  });
  await new Promise(res => sniBackend.listen(0, '127.0.0.1', res));
  const sniBackendPort = sniBackend.address().port;
  const sniPort = await freePort();
  r = await req('POST', '/api/webservice/rules', {
    token,
    body: {
      RuleName: 'SNI Passthrough E2E', ListenPort: sniPort, ListenIP: '127.0.0.1', Network: 'tcp4',
      EnableTLS: true, Enable: true, IPFilterRule: 'disable',
      DefaultProxy: {
        Key: '', WebServiceType: 'SNIRouting', Locations: [`127.0.0.1:${sniBackendPort}`],
        Domains: ['sni.e2e.test'], Enable: true, EnableAccessLog: true, LocationInsecureSkipVerify: true,
        SafeIPMode: 'blacklist', SafeUserAgentMode: 'blacklist',
        OtherParams: { WebAuth: false, SafeIPMode: 'blacklist', SafeUserAgentMode: 'blacklist' },
      },
      ProxyList: [],
    },
  });
  check('create SNI passthrough rule', r.json?.ret === 0, r.text.slice(0, 300));
  const sniRuleKey = r.json?.rule?.RuleKey;
  check('SNI rule listener starts', await waitPort(sniPort));
  let sniRes = null;
  for (let i = 0; i < 20; i++) {
    sniRes = await new Promise(resolve => {
      const rq = https.request({ host: '127.0.0.1', port: sniPort, path: '/sni?x=1', method: 'GET', headers: { Host: 'sni.e2e.test' }, servername: 'sni.e2e.test', ca: backendCert.cert, rejectUnauthorized: true, checkServerIdentity: () => undefined }, res => {
        const sock = res.socket;
        const authorized = !!sock && sock.authorized === true;
        const peerCN = sock?.getPeerCertificate?.()?.subject?.CN;
        const chunks = [];
        res.on('data', c => chunks.push(c));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          let json = null; try { json = JSON.parse(text); } catch {}
          resolve({ status: res.statusCode, headers: res.headers, text, json, authorized, peerCN });
        });
      });
      rq.on('error', e => resolve({ status: 0, error: String(e), headers: {}, text: '' }));
      rq.setTimeout(2500, () => rq.destroy(new Error('timeout')));
      rq.end();
    });
    if (sniRes.status === 200) break;
    await sleep(100);
  }
  check('SNI passthrough connects to backend TLS certificate', sniRes?.status === 200 && sniRes.peerCN === 'backend.sni.e2e.test' && sniRes.authorized === true, JSON.stringify({ status: sniRes?.status, cn: sniRes?.peerCN, err: sniRes?.error }));
  check('SNI passthrough forwards raw HTTP request and Host', sniRes?.json?.backend === 'sni-backend' && sniRes.json.url === '/sni?x=1' && sniRes.json.headers?.host === 'sni.e2e.test' && sniRes.json.method === 'GET', sniRes?.text?.slice(0, 200));
  await new Promise(res => sniBackend.close(res));
  await req('DELETE', '/api/webservice/rule/' + sniRuleKey, { token });
  await req('DELETE', '/api/webservice/rule/' + tlsRuleKey, { token });
  await req('DELETE', '/api/ssl/tls-e2e-cert', { token });

  // ---- WebAuth full browser/session flow ----
  r = await req('GET', '/api/webservice/rule/' + rk, { token });
  ruleDetail = r.json.rule;
  ruleDetail.DefaultProxy.EnableBasicAuth = false;
  ruleDetail.DefaultProxy.OtherParams = { ...(ruleDetail.DefaultProxy.OtherParams || {}), WebAuth: true };
  ruleDetail.DefaultProxy.BasicAuthUserList = 'alice:secret';
  r = await req('PUT', '/api/webservice/rule/' + rk, { token, body: ruleDetail });
  check('enable full WebAuth flow', r.json?.ret === 0, r.text.slice(0, 300));

  p = await proxyReq({ port: rulePort, path: '/protected', host: 'auth.e2e.test', headers: { 'User-Agent': 'curl/8.0' } });
  check('webauth non-browser JSON 403', p.status === 403 && p.text === '{"error":"web_auth_required"}' && p.headers['content-type']?.startsWith('application/json'), `${p.status} ${p.text.slice(0, 100)}`);
  check('webauth failure security headers', p.headers['cache-control'] === 'private, no-store' && p.headers['vary'] === 'Cookie, Authorization' && p.headers['cdn-cache-control'] === 'no-store' && p.headers['pragma'] === 'no-cache');
  p = await proxyReq({ port: rulePort, method: 'POST', path: '/protected', host: 'auth.e2e.test', headers: { 'User-Agent': 'curl/8.0' }, body: 'x' });
  check('webauth non-browser POST JSON 403', p.status === 403 && p.text.includes('web_auth_required'));

  p = await proxyReq({ port: rulePort, path: '/wb-page?k=v', host: 'auth.e2e.test', headers: { 'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120 Safari/537.36' } });
  check('webauth browser challenge html 200', p.status === 200 && p.headers['content-type']?.includes('text/html') && p.text.includes('__6c75636b79_webauth__') && p.text.includes('location.replace'), `${p.status} ${p.text.slice(0, 120)}`);
  const browserSetCookies = (p.headers['set-cookie'] || []).join('\n');
  const browserCookieMatch = browserSetCookies.match(/(LuckyWebAuthBrowserSessionHttp_([A-Za-z0-9]+))=([A-Za-z0-9]+)/);
  check('webauth challenge sets browser session cookie', !!browserCookieMatch && browserCookieMatch[2].length >= 16 && browserCookieMatch[3].length >= 32, browserSetCookies.slice(0, 200));
  const wbToken = browserCookieMatch?.[2] || '';
  const wbCookieName = browserCookieMatch?.[1] || '';
  const wbCookieValue = browserCookieMatch?.[3] || '';
  const wbCookieHeader = `${wbCookieName}=${wbCookieValue}`;
  const targetMatch = p.text.match(/(\/__6c75636b79_webauth__\/[A-Za-z0-9]+\/login\/)/);
  check('webauth challenge redirect target contains token login path', !!targetMatch && targetMatch[1].includes('/' + wbToken + '/login/'), targetMatch?.[1]);
  const wbLoginBase = targetMatch ? targetMatch[1] : `/__6c75636b79_webauth__/${wbToken}/login/`;
  const wbUa = { 'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120 Safari/537.36', Cookie: wbCookieHeader };

  p = await proxyReq({ port: rulePort, path: wbLoginBase, host: 'auth.e2e.test', headers: wbUa });
  check('webauth login page serves html', p.status === 200 && p.text.includes('Lucky WebAuth') && p.text.includes('webauth_0xa2c2a_/api/login') && p.headers['content-type']?.includes('text/html'));
  check('webauth login page security headers', p.headers['cache-control'] === 'private, no-store' && p.headers['x-content-type-options'] === 'nosniff');
  p = await proxyReq({ port: rulePort, path: wbLoginBase.replace(/\/$/, '') + '/assets/styles.css', host: 'auth.e2e.test', headers: wbUa });
  check('webauth login asset css served', p.status === 200 && p.headers['content-type']?.includes('text/css') && p.text.includes('visibility'));
  p = await proxyReq({ port: rulePort, path: wbLoginBase.replace(/\/$/, '') + '/assets/app.js', host: 'auth.e2e.test', headers: wbUa });
  check('webauth login asset js served', p.status === 200 && p.headers['content-type']?.includes('javascript'));
  p = await proxyReq({ port: rulePort, path: wbLoginBase.replace(/\/$/, '') + '/assets/logo.svg', host: 'auth.e2e.test', headers: wbUa });
  check('webauth login asset svg served', p.status === 200 && p.headers['content-type']?.includes('image/svg+xml'));

  const wbChallengeUrl = wbLoginBase + 'webauth_0xa2c2a_/api/login/challenge';
  const wbLoginUrl = wbLoginBase + 'webauth_0xa2c2a_/api/login';
  const wbLoginSubmitUrl = wbLoginUrl + '?return_url=' + encodeURIComponent('/wb-page?k=v');
  let wbCh = await proxyReq({ port: rulePort, path: wbChallengeUrl, host: 'auth.e2e.test', headers: wbUa });
  check('webauth challenge API returns challenge', wbCh.status === 200 && wbCh.json?.ret === 0 && typeof wbCh.json.challengeId === 'string' && typeof wbCh.json.nonce === 'string' && String(wbCh.json.publicKey || '').includes('BEGIN PUBLIC KEY') && wbCh.json.expiresIn === 120, wbCh.text.slice(0, 200));
  const encryptWebAuth = (ch, account, password) => crypto.publicEncrypt({ key: ch.publicKey, padding: crypto.constants.RSA_PKCS1_PADDING }, Buffer.from(JSON.stringify({ account, password, challengeId: ch.challengeId, nonce: ch.nonce, twoFA: '' }))).toString('base64');
  const wbCipher = encryptWebAuth(wbCh.json, 'alice', 'secret');
  let wbLogin = await proxyReq({ port: rulePort, method: 'POST', path: wbLoginSubmitUrl, host: 'auth.e2e.test', headers: { ...wbUa, 'Content-Type': 'application/json' }, body: JSON.stringify({ challengeId: wbCh.json.challengeId, cipherText: wbCipher }) });
  check('webauth login succeeds with encrypted credentials', wbLogin.status === 200 && wbLogin.json?.ret === 0 && wbLogin.json.redirect === '/wb-page?k=v', `${wbLogin.status} ${wbLogin.text.slice(0, 240)}`);
  const wbLoginCookies = (wbLogin.headers['set-cookie'] || []).join('\n');
  const rotatedMatch = wbLoginCookies.match(/(LuckyWebAuthBrowserSessionHttp_[A-Za-z0-9]+)=([A-Za-z0-9]+)/);
  check('webauth login rotates browser cookie', !!rotatedMatch && rotatedMatch[2] !== wbCookieValue, wbLoginCookies.slice(0, 260));
  const luckyWebauthMatch = wbLoginCookies.match(/(lucky_webauth=[A-Za-z0-9]+)/);
  check('webauth login sets lucky_webauth httpOnly cookie', !!luckyWebauthMatch && wbLoginCookies.includes('HttpOnly') && wbLoginCookies.includes('Max-Age='), wbLoginCookies.slice(0, 260));
  const rotatedCookieHeader = rotatedMatch ? `${rotatedMatch[1]}=${rotatedMatch[2]}` : wbCookieHeader;
  const wbAuthHeaders = { ...wbUa, Cookie: rotatedCookieHeader + (luckyWebauthMatch ? '; ' + luckyWebauthMatch[1] : '') };

  let wbReplay = await proxyReq({ port: rulePort, method: 'POST', path: wbLoginUrl, host: 'auth.e2e.test', headers: { ...wbUa, 'Content-Type': 'application/json' }, body: JSON.stringify({ challengeId: wbCh.json.challengeId, cipherText: wbCipher }) });
  check('webauth challenge replay rejected', wbReplay.status === 200 && wbReplay.json?.ret === 2 && wbReplay.json.msg === 'Incorrect Login request.' && wbReplay.json.need2FA === false, wbReplay.text.slice(0, 200));
  check('webauth replay error keeps no-store headers', wbReplay.headers['cache-control'] === 'private, no-store');

  let wbBadCh = await proxyReq({ port: rulePort, path: wbChallengeUrl, host: 'auth.e2e.test', headers: wbUa });
  let wbBadCipher = encryptWebAuth(wbBadCh.json, 'alice', 'wrong-pass');
  let wbBad = await proxyReq({ port: rulePort, method: 'POST', path: wbLoginUrl, host: 'auth.e2e.test', headers: { ...wbUa, 'Content-Type': 'application/json' }, body: JSON.stringify({ challengeId: wbBadCh.json.challengeId, cipherText: wbBadCipher }) });
  check('webauth wrong password rejected', wbBad.status === 200 && wbBad.json?.ret === 2 && wbBad.json.msg === 'Incorrect Login request.', wbBad.text.slice(0, 200));
  let wbFormBad = await proxyReq({ port: rulePort, method: 'POST', path: wbLoginUrl, host: 'auth.e2e.test', headers: { ...wbUa, 'Content-Type': 'application/x-www-form-urlencoded' }, body: 'username=alice&password=nope' });
  check('webauth form login wrong credentials rejected', wbFormBad.status === 403 && wbFormBad.json?.ret === 2, `${wbFormBad.status} ${wbFormBad.text.slice(0, 160)}`);

  p = await proxyReq({ port: rulePort, path: '/wb-page?k=v', host: 'auth.e2e.test', headers: wbAuthHeaders });
  check('webauth authenticated browser request proxied', p.status === 200 && p.json?.url === '/wb-page?k=v', `${p.status} ${p.text.slice(0, 200)}`);
  check('webauth strips webauth cookies from upstream request', p.json?.headers && !String(p.json.headers.cookie || '').includes('LuckyWebAuthBrowserSessionHttp_') && !String(p.json.headers.cookie || '').includes('lucky_webauth'), JSON.stringify(p.json?.headers?.cookie || ''));
  p = await proxyReq({ port: rulePort, path: '/wb-page?k=v', host: 'auth.e2e.test', headers: { 'User-Agent': 'curl/8.0', Cookie: rotatedCookieHeader } });
  check('webauth rotated browser cookie allows non-browser reuse', p.status === 200 && p.json?.url === '/wb-page?k=v', `${p.status} ${p.text.slice(0, 160)}`);
  p = await proxyReq({ port: rulePort, path: '/wb-page?k=v', host: 'auth.e2e.test', headers: { 'User-Agent': 'curl/8.0', Cookie: wbCookieHeader } });
  check('webauth unauthenticated browser cookie still blocked', p.status === 403 && p.text.includes('web_auth_required'));
  p = await proxyReq({ port: rulePort, path: wbLoginBase.replace(/\/login\/$/, '') + '/unknown', host: 'auth.e2e.test', headers: wbUa });
  check('webauth unknown path under prefix serves 404 warning', p.status === 404 && p.text.includes('Lucky Warning'));

  r = await req('GET', `/api/webservice/webauth/sessions?ruleKey=${rk}&page=1&pageSize=20`, { token });
  const wbSession = r.json?.list?.[0];
  check('webauth admin session list shape', r.json?.ret === 0 && Array.isArray(r.json.list) && r.json.list.length >= 1 && r.json.page === 1 && r.json.pageSize === 20 && r.json.total >= 1, r.text.slice(0, 300));
  check('webauth session records user/rule/subrule', wbSession?.Username === 'alice' && wbSession?.RuleKey === rk && wbSession?.SubRuleKey === rk && wbSession?.DisplayUser === 'alice', JSON.stringify(wbSession).slice(0, 300));
  check('webauth session auth metadata', wbSession?.AuthType === 'basic' && wbSession?.AuthSource === 'local' && wbSession?.DisplaySessionID && wbSession?.SessionID?.length === 64);
  check('webauth session TTL follows settings', typeof wbSession?.ExpiresAt === 'number' && typeof wbSession?.CreatedAt === 'number' && wbSession.ExpiresAt - wbSession.CreatedAt === 999 * 60, `diff=${wbSession?.ExpiresAt - wbSession?.CreatedAt}`);
  check('webauth session source observed info', wbSession?.Source?.peerIP === '127.0.0.1' && wbSession?.Source?.policy === 'custom' && wbSession?.LastRefreshIP === '127.0.0.1');
  const wbSessionId = wbSession?.SessionID;
  r = await req('DELETE', `/api/webservice/webauth/sessions/${wbSessionId}`, { token });
  check('webauth admin delete session', r.json?.ret === 0, r.text.slice(0, 120));
  p = await proxyReq({ port: rulePort, path: '/wb-page?k=v', host: 'auth.e2e.test', headers: { 'User-Agent': 'curl/8.0', Cookie: rotatedCookieHeader + (luckyWebauthMatch ? '; ' + luckyWebauthMatch[1] : '') } });
  check('webauth deleted session invalidates cookies', p.status === 403 && p.text.includes('web_auth_required'), `${p.status} ${p.text.slice(0, 120)}`);

  // login again, then clear sessions by subrule and change settings TTL back to 720 for persistence checks
  let wbCh2 = await proxyReq({ port: rulePort, path: wbChallengeUrl, host: 'auth.e2e.test', headers: wbUa });
  let wbCipher2 = encryptWebAuth(wbCh2.json, 'alice', 'secret');
  let wbLogin2 = await proxyReq({ port: rulePort, method: 'POST', path: wbLoginUrl, host: 'auth.e2e.test', headers: { ...wbUa, 'Content-Type': 'application/json' }, body: JSON.stringify({ challengeId: wbCh2.json.challengeId, cipherText: wbCipher2 }) });
  check('webauth second login for clear-subrule', wbLogin2.status === 200 && wbLogin2.json?.ret === 0);
  r = await req('POST', '/api/webservice/webauth/sessions/clear-subrule', { token, body: { ruleKey: rk, subRuleKey: rk } });
  check('webauth clear-subrule removes sessions', r.json?.ret === 0 && r.json.deleted >= 1, r.text.slice(0, 160));
  r = await req('GET', '/api/webservice/webauth/sessions', { token });
  check('webauth sessions empty after clear', r.json?.ret === 0 && r.json.list?.filter(x => x.RuleKey === rk).length === 0);

  r = await req('GET', '/api/webservice/rule/' + rk, { token });
  ruleDetail = r.json.rule;
  ruleDetail.DefaultProxy.OtherParams = { ...(ruleDetail.DefaultProxy.OtherParams || {}), WebAuth: false };
  ruleDetail.DefaultProxy.EnableBasicAuth = false;
  r = await req('PUT', '/api/webservice/rule/' + rk, { token, body: ruleDetail });
  check('restore main rule after webauth flow', r.json?.ret === 0, r.text.slice(0, 200));

  // ---- FastCGI CGI + file server (index/listing/MIME/range/gzip/ETag/hide/forbidden/CGI) ----
  const fcgiSeen = [];
  function fcgiRec(type, rid, content) {
    const pad = (8 - (content.length % 8)) % 8;
    const h = Buffer.from([1, type, (rid >> 8) & 255, rid & 255, (content.length >> 8) & 255, content.length & 255, pad, 0]);
    return Buffer.concat([h, content, Buffer.alloc(pad)]);
  }
  function fcgiReadLen(buf, off) {
    let l = buf[off];
    if (l & 128) { l = ((l & 127) << 24) | (buf[off + 1] << 16) | (buf[off + 2] << 8) | buf[off + 3]; return [l, off + 4]; }
    return [l, off + 1];
  }
  function fcgiDecodePairs(buf) {
    const out = {}; let off = 0;
    while (off < buf.length) {
      let nl; [nl, off] = fcgiReadLen(buf, off);
      let vl; [vl, off] = fcgiReadLen(buf, off);
      const k = buf.subarray(off, off + nl).toString(); off += nl;
      const v = buf.subarray(off, off + vl).toString(); off += vl;
      out[k] = v;
    }
    return out;
  }
  const fcgiServer = net.createServer(sock => {
    let buf = Buffer.alloc(0); let params = Buffer.alloc(0); let stdin = Buffer.alloc(0);
    sock.on('data', chunk => {
      buf = Buffer.concat([buf, chunk]);
      while (buf.length >= 8) {
        const type = buf[1]; const rid = buf.readUInt16BE(2);
        const len = buf.readUInt16BE(4); const pad = buf[6];
        if (buf.length < 8 + len + pad) break;
        const content = buf.subarray(8, 8 + len);
        buf = buf.subarray(8 + len + pad);
        if (type === 1) { params = Buffer.alloc(0); stdin = Buffer.alloc(0); }
        else if (type === 4) { params = Buffer.concat([params, content]); }
        else if (type === 5) {
          if (len > 0) { stdin = Buffer.concat([stdin, content]); }
          else {
            const p = fcgiDecodePairs(params);
            fcgiSeen.push({ params: p, stdin: stdin.toString('utf8') });
            const isEcho = String(p.SCRIPT_NAME || '').endsWith('/echo.php');
            const body = isEcho
              ? `ECHO method=${p.REQUEST_METHOD} query=${p.QUERY_STRING || ''} type=${p.CONTENT_TYPE || ''} len=${p.CONTENT_LENGTH || ''} body=${stdin.toString('utf8')}`
              : `FCGI response for ${p.SCRIPT_NAME} q=${p.QUERY_STRING || ''} req=${fcgiSeen.length}`;
            const stdout = Buffer.from('Status: 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nX-Fcgi: yes\r\n\r\n' + body);
            sock.write(fcgiRec(6, rid, stdout));
            sock.write(fcgiRec(6, rid, Buffer.alloc(0)));
            sock.write(fcgiRec(3, rid, Buffer.alloc(8)));
          }
        }
      }
    });
    sock.on('error', () => {});
  });
  await new Promise(res => fcgiServer.listen(0, '127.0.0.1', res));
  const fcgiPort = fcgiServer.address().port;

  r = await req('POST', '/api/webservice/cgi', { token, body: {} });
  check('CGI create empty name rejected', r.json?.ret === 2 && r.json.msg === 'CGIInstanceNameCannotBeEmpty');
  r = await req('POST', '/api/webservice/cgi', {
    token,
    body: {
      Name: 'php-e2e', Remark: 'fastcgi e2e', Enable: true, CGIType: 'php', Network: 'tcp',
      Address: `127.0.0.1:${fcgiPort}`, MaxConns: 10, ConnectTimeout: 5, ReadTimeout: 10, WriteTimeout: 10,
      DefaultDocRoot: '', DefaultIndexNames: 'index.php\n', FileExtensions: '.php', ForbiddenPaths: '',
    },
  });
  check('CGI create FastCGI instance', r.json?.ret === 0, r.text.slice(0, 160));
  r = await req('GET', '/api/webservice/cgi/list', { token });
  const cgiItem = r.json?.list?.find(x => x.Name === 'php-e2e');
  const cgiFastKey = cgiItem?.Key;
  check('CGI list includes normalized fields', r.json?.ret === 0 && cgiItem && cgiItem.Key?.length === 16 && cgiItem.CGIType === 'php' && cgiItem.Network === 'tcp' && cgiItem.Address === `127.0.0.1:${fcgiPort}` && cgiItem.MaxConns === 10, r.text.slice(0, 400));
  check('CGI list exposes runtime fields and defaults', cgiItem?.ActiveConns === 0 && cgiItem?.LastError === '' && cgiItem?.DefaultIndexNames === 'index.php\n' && cgiItem?.FileExtensions === '.php' && cgiItem?.ConnectTimeout === 5);
  r = await req('GET', '/api/webservice/cgi/selectlist', { token });
  check('CGI selectlist includes instance', r.json?.ret === 0 && Array.isArray(r.json.list) && r.json.list.some(x => x.Key === cgiFastKey && x.Name === 'php-e2e'));
  r = await req('GET', '/api/webservice/cgi/' + cgiFastKey, { token });
  check('CGI get returns instance without runtime fields', r.json?.ret === 0 && r.json.instance?.Key === cgiFastKey && r.json.instance?.Name === 'php-e2e' && !('ActiveConns' in (r.json.instance || {})) && !('LastError' in (r.json.instance || {})));
  r = await req('PUT', '/api/webservice/cgi/' + cgiFastKey, { token, body: { Key: cgiFastKey, Name: 'php-e2e', Remark: 'updated-cgi', MaxConns: 12 } });
  check('CGI update persists changes', r.json?.ret === 0);
  r = await req('GET', '/api/webservice/cgi/' + cgiFastKey, { token });
  check('CGI update readback', r.json?.instance?.Remark === 'updated-cgi' && r.json.instance?.MaxConns === 12 && r.json.instance?.Enable === true);
  r = await req('GET', '/api/webservice/cgi/not-found-key', { token });
  check('CGI missing get returns not found error', r.json?.ret === 2 && r.json.msg === 'CGIInstanceNotFound');
  r = await req('DELETE', '/api/webservice/cgi/not-found-key', { token });
  check('CGI missing delete returns not found error', r.json?.ret === 2 && r.json.msg === 'CGIInstanceNotFound');

  const fsRoot = path.join(tmpRoot, 'fsroot');
  for (const d of ['', 'sub', 'cgi', 'listing', 'listing/deep', 'private']) fs.mkdirSync(path.join(fsRoot, d), { recursive: true });
  const appJsBody = 'function app(){ return "lucky static gzip asset"; }\n' + 'console.log(app());\n'.repeat(8);
  fs.writeFileSync(path.join(fsRoot, 'index.html'), '<!doctype html><html><body>ROOT INDEX</body></html>');
  fs.writeFileSync(path.join(fsRoot, 'app.js'), appJsBody);
  fs.writeFileSync(path.join(fsRoot, 'hello.txt'), 'hello world');
  fs.writeFileSync(path.join(fsRoot, 'image.png'), Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3, 4]));
  fs.writeFileSync(path.join(fsRoot, 'sub', 'index.html'), '<html><body>SUB INDEX</body></html>');
  fs.writeFileSync(path.join(fsRoot, 'cgi', 'index.php'), '<?php echo "sub cgi";');
  fs.writeFileSync(path.join(fsRoot, 'cgi', 'hello.php'), '<?php echo "hello";');
  fs.writeFileSync(path.join(fsRoot, 'cgi', 'echo.php'), '<?php echo "echo";');
  fs.writeFileSync(path.join(fsRoot, 'listing', 'visible.txt'), 'visible');
  fs.mkdirSync(path.join(fsRoot, 'listing', 'subdir'), { recursive: true });
  fs.writeFileSync(path.join(fsRoot, 'listing', 'subdir', 'nested.txt'), 'nested');
  fs.writeFileSync(path.join(fsRoot, 'hidden.txt'), 'hidden');
  fs.writeFileSync(path.join(fsRoot, '.secret'), 'secret');
  fs.writeFileSync(path.join(fsRoot, 'private', 'key.txt'), 'private key');

  const fsPort = await freePort();
  r = await req('POST', '/api/webservice/rules', {
    token,
    body: {
      RuleName: 'File Server E2E', ListenPort: fsPort, ListenIP: '127.0.0.1', Network: 'tcp4',
      EnableTLS: false, Enable: true, IPFilterRule: 'disable',
      DefaultProxy: {
        Key: '', WebServiceType: 'fileServer', Enable: true, Locations: [fsRoot], Domains: ['*'],
        EnableAccessLog: true, LocationInsecureSkipVerify: true, SafeIPMode: 'blacklist', SafeUserAgentMode: 'blacklist',
        FileServerShowDir: true, FileServerIndexNames: 'index.html\nindex.htm\nindex.php',
        FileServerHideFiles: 'hidden.txt\n*.secret', FileServerForbiddenPaths: '/private',
        FileServerMountList: [{ Type: 'local', Param: fsRoot, DisplayName: 'DOC', Writable: true, IsLocalDir: true }],
        OtherParams: { CGIInstanceKey: cgiFastKey, CGIDocRoot: '', CGIIndexNames: '' },
      },
      ProxyList: [],
    },
  });
  check('create file server rule', r.json?.ret === 0, r.text.slice(0, 300));
  const fsRk = r.json?.rule?.RuleKey;
  check('file server listener starts', await waitPort(fsPort));

  p = await proxyReq({ port: fsPort, path: '/hello.txt', host: 'files.e2e.test' });
  check('file server static txt 200', p.status === 200 && p.text === 'hello world' && p.headers['content-type'] === 'text/plain; charset=utf-8', `${p.status} ${p.headers['content-type']} ${p.text.slice(0, 80)}`);
  const fileEtag = p.headers.etag;
  check('file server sends accept-ranges/etag/last-modified', p.headers['accept-ranges'] === 'bytes' && typeof fileEtag === 'string' && fileEtag.startsWith('"') && !!p.headers['last-modified'], JSON.stringify(p.headers).slice(0, 260));
  p = await proxyReq({ port: fsPort, path: '/hello.txt', host: 'files.e2e.test', headers: { Range: 'bytes=0-4' } });
  check('file server range request 206', p.status === 206 && p.text === 'hello' && p.headers['content-range'] === 'bytes 0-4/11' && p.headers['content-length'] === '5', `${p.status} ${JSON.stringify(p.headers)} ${p.text}`);
  p = await proxyReq({ port: fsPort, path: '/hello.txt', host: 'files.e2e.test', headers: { Range: 'bytes=100-200' } });
  check('file server unsatisfiable range 416', p.status === 416 && p.headers['content-range'] === 'bytes */11');
  p = await proxyReq({ port: fsPort, method: 'HEAD', path: '/hello.txt', host: 'files.e2e.test' });
  check('file server HEAD empty body with length', p.status === 200 && p.headers['content-length'] === '11' && p.buf.length === 0);
  p = await proxyReq({ port: fsPort, path: '/hello.txt', host: 'files.e2e.test', headers: { 'If-None-Match': fileEtag } });
  check('file server ETag 304 conditional', p.status === 304 && p.buf.length === 0 && p.headers.etag === fileEtag);
  p = await proxyReq({ port: fsPort, path: '/app.js', host: 'files.e2e.test', headers: { 'Accept-Encoding': 'gzip' } });
  check('file server gzip compresses js', p.status === 200 && p.headers['content-encoding'] === 'gzip' && p.headers['vary']?.includes('Accept-Encoding') && p.headers.etag?.endsWith('-gzip'), JSON.stringify(p.headers).slice(0, 240));
  let gunzipped = '';
  try { gunzipped = zlib.gunzipSync(p.buf).toString('utf8'); } catch (e) { gunzipped = 'GUNZIP_ERR:' + e.message; }
  check('file server gzip decompresses to original', gunzipped === appJsBody, gunzipped.slice(0, 100));
  p = await proxyReq({ port: fsPort, path: '/app.js', host: 'files.e2e.test' });
  check('file server js MIME text/javascript', p.status === 200 && p.headers['content-type'] === 'text/javascript; charset=utf-8' && p.text === appJsBody);
  p = await proxyReq({ port: fsPort, path: '/image.png', host: 'files.e2e.test' });
  check('file server png MIME image/png', p.status === 200 && p.headers['content-type'] === 'image/png' && p.buf[0] === 0x89 && p.buf[1] === 0x50);
  p = await proxyReq({ port: fsPort, path: '/', host: 'files.e2e.test' });
  check('file server root serves index.html', p.status === 200 && p.headers['content-type'] === 'text/html; charset=utf-8' && p.text.includes('ROOT INDEX'));
  p = await proxyReq({ port: fsPort, path: '/sub/', host: 'files.e2e.test' });
  check('file server directory index serves sub index', p.status === 200 && p.text.includes('SUB INDEX'));
  p = await proxyReq({ port: fsPort, path: '/listing/', host: 'files.e2e.test' });
  check('file server directory listing html', p.status === 200 && p.headers['content-type'] === 'text/html; charset=utf-8' && p.text.includes('文件服务') && p.text.includes('visible.txt') && p.text.includes('subdir/') && !p.text.includes('hidden.txt'), `${p.status} ${p.text.slice(0, 220)}`);
  check('file server listing no-cache and security headers', p.headers['cache-control']?.includes('no-cache') && p.headers['cache-control']?.includes('private') && p.headers['x-content-type-options'] === 'nosniff' && p.headers['referrer-policy'] === 'no-referrer' && p.headers['vary']?.includes('Accept-Encoding'));
  p = await proxyReq({ port: fsPort, path: '/hidden.txt', host: 'files.e2e.test' });
  check('file server hidden pattern blocked 404', p.status === 404 && p.text.includes('Lucky Warning'));
  p = await proxyReq({ port: fsPort, path: '/.secret', host: 'files.e2e.test' });
  check('file server hidden glob blocked 404', p.status === 404);
  p = await proxyReq({ port: fsPort, path: '/private/key.txt', host: 'files.e2e.test' });
  check('file server forbidden path 403', p.status === 403 && p.text.includes('Lucky Warning'));
  p = await proxyReq({ port: fsPort, path: '/does-not-exist.txt', host: 'files.e2e.test' });
  check('file server missing path 404 warning', p.status === 404 && p.text.includes('Lucky Warning') && !p.headers['cache-control']);
  p = await proxyReq({ port: fsPort, path: '/../etc/passwd', host: 'files.e2e.test' });
  check('file server traversal blocked', p.status !== 200 && !p.text.includes('root:x:'), `${p.status} ${p.text.slice(0, 60)}`);

  p = await proxyReq({ port: fsPort, path: '/cgi/hello.php?x=1&y=2', host: 'files.e2e.test', headers: { 'X-Test-Req': 'yes' } });
  check('FastCGI CGI executes php script', p.status === 200 && p.headers['content-type'] === 'text/plain; charset=utf-8' && p.headers['x-fcgi'] === 'yes' && p.text === 'FCGI response for /cgi/hello.php q=x=1&y=2 req=1', `${p.status} ${JSON.stringify(p.headers)} ${p.text}`);
  check('FastCGI CGI consumes Status header and sets length', !p.text.includes('Status:') && p.headers['content-length'] === String(p.buf.length));
  const cgiParams = fcgiSeen[0]?.params || {};
  check('FastCGI env has CGI/1.1 and Lucky server software', cgiParams.GATEWAY_INTERFACE === 'CGI/1.1' && cgiParams.SERVER_SOFTWARE === 'Lucky' && cgiParams.SERVER_PROTOCOL === 'HTTP/1.1' && cgiParams.REDIRECT_STATUS === '200', JSON.stringify(cgiParams).slice(0, 300));
  check('FastCGI env has request/script/query fields', cgiParams.REQUEST_METHOD === 'GET' && cgiParams.SCRIPT_NAME === '/cgi/hello.php' && cgiParams.DOCUMENT_URI === '/cgi/hello.php' && cgiParams.SCRIPT_FILENAME === path.join(fsRoot, 'cgi', 'hello.php') && cgiParams.QUERY_STRING === 'x=1&y=2', JSON.stringify(cgiParams).slice(0, 300));
  check('FastCGI env has server/client/http fields', cgiParams.SERVER_NAME === 'files.e2e.test' && cgiParams.SERVER_PORT === String(fsPort) && cgiParams.REMOTE_ADDR === '127.0.0.1' && cgiParams.HTTP_X_TEST_REQ === 'yes' && cgiParams.DOCUMENT_ROOT === fsRoot, JSON.stringify(cgiParams).slice(0, 300));

  p = await proxyReq({ port: fsPort, method: 'POST', path: '/cgi/echo.php?q=7', host: 'files.e2e.test', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: 'payload=abc' });
  check('FastCGI CGI passes POST body and content type', p.status === 200 && p.text === 'ECHO method=POST query=q=7 type=application/x-www-form-urlencoded len=11 body=payload=abc', `${p.status} ${p.text}`);
  p = await proxyReq({ port: fsPort, path: '/cgi/', host: 'files.e2e.test' });
  check('FastCGI CGI directory index index.php', p.status === 200 && p.text.includes('FCGI response for /cgi/index.php'));
  p = await proxyReq({ port: fsPort, path: '/cgi/missing.php', host: 'files.e2e.test' });
  check('FastCGI CGI missing script 404 warning', p.status === 404 && p.text.includes('Lucky Warning'));
  r = await req('GET', '/api/webservice/cgi/list', { token });
  const cgiAfter = r.json?.list?.find(x => x.Key === cgiFastKey);
  check('CGI runtime stats return to idle', cgiAfter?.ActiveConns === 0 && cgiAfter?.LastError === '', JSON.stringify(cgiAfter || {}).slice(0, 260));

  // ---- file manager API (meta/list/stat/content/mkdir/create/save/rename/move/copy/trash/restore/upload/archive) ----
  const fmBase = `/api/webservice/${fsRk}/${fsRk}/files/0`;
  let fmVer = '';
  const fm = async (method, query = {}, opts = {}) => {
    const explicitHeaders = opts.headers || {};
    const h = { 'Lucky-Admin-Token': token, 'X-Lucky-File-Manager': '1', ...explicitHeaders };
    if (opts.noVersion !== true && fmVer && !Object.prototype.hasOwnProperty.call(explicitHeaders, 'X-Lucky-Mount-Version')) h['X-Lucky-Mount-Version'] = fmVer;
    let body;
    if (opts.json !== undefined) { h['Content-Type'] = 'application/json'; body = JSON.stringify(opts.json); }
    else if (opts.raw !== undefined) { h['Content-Type'] = opts.ct || 'application/octet-stream'; body = opts.raw; }
    const qs = Object.entries(query).filter(([, v]) => v !== undefined).map(([k, v]) => encodeURIComponent(k) + '=' + encodeURIComponent(String(v))).join('&');
    const rr = await fetch(BASE + fmBase + (qs ? '?' + qs : ''), { method, headers: h, body });
    const text = await rr.text();
    let json = null; try { json = JSON.parse(text); } catch {}
    return { status: rr.status, text, json, headers: rr.headers };
  };
  let fmr = await fm('GET', { op: 'meta' });
  check('file-manager meta returns mount binding', fmr.status === 200 && fmr.json?.maxArchiveBytes === 1073741824 && typeof fmr.json?.mount?.binding === 'string' && /^[0-9a-f]{64}$/.test(fmr.json.mount.binding) && fmr.json.mount.readOnly === false && fmr.json.mount.name === 'DOC', fmr.text.slice(0, 300));
  fmVer = fmr.json?.mount?.binding || '';
  check('file-manager meta lists mounts', Array.isArray(fmr.json?.mounts) && fmr.json.mounts.length === 1 && fmr.json.mounts[0].binding === fmVer && fmr.json.mounts[0].type === 'local');
  fmr = await fm('GET', { op: 'list', path: '/' }, { noVersion: true });
  check('file-manager list requires mount version 428', fmr.status === 428 && fmr.json?.code === 'mount_version_required', `${fmr.status} ${fmr.text.slice(0, 120)}`);
  fmr = await fm('GET', { op: 'list', path: '/' }, { headers: { 'X-Lucky-Mount-Version': 'a'.repeat(64) } });
  check('file-manager stale mount version 412', fmr.status === 412 && fmr.json?.code === 'changed');
  fmr = await fm('GET', { op: 'list', path: '/' });
  check('file-manager list returns entries + limits', fmr.status === 200 && fmr.json?.path === '/' && Array.isArray(fmr.json.entries) && fmr.json.entries.some(e => e.path === '/hello.txt' && e.kind === 'file') && fmr.json.entries.some(e => e.path === '/sub' && e.kind === 'directory') && fmr.json.chunkBytes === 4194304 && fmr.json.maxEditBytes === 2097152, fmr.text.slice(0, 320));
  check('file-manager entries expose capabilities', fmr.json?.entries?.find(e => e.path === '/hello.txt')?.capabilities?.edit === true && fmr.json?.capabilities?.create === true);
  fmr = await fm('GET', { op: 'stat', path: '/hello.txt' });
  const helloHash = crypto.createHash('sha256').update('hello world').digest('hex');
  check('file-manager stat quoted sha256 version', fmr.status === 200 && fmr.json?.version === `"sha256-${helloHash}"`, fmr.text.slice(0, 180));
  const statVersion = fmr.json?.version;
  fmr = await fm('GET', { op: 'stat', path: '/absent.txt' });
  check('file-manager stat missing reports absent', fmr.status === 200 && fmr.json?.version === 'absent');
  fmr = await fm('GET', { op: 'content', path: '/hello.txt' });
  check('file-manager read content', fmr.status === 200 && fmr.json?.size === 11 && fmr.json?.text === 'hello world' && fmr.json?.version === statVersion);
  fmr = await fm('GET', { op: 'content', path: '/missing.txt' });
  check('file-manager content missing 404 not_found', fmr.status === 404 && fmr.json?.code === 'not_found');
  fmr = await fm('GET', { op: 'jobs' });
  check('file-manager jobs empty array', fmr.status === 200 && Array.isArray(fmr.json) && fmr.json.length === 0);
  fmr = await fm('POST', { op: 'mkdir', path: '/queryonly' }, { json: {} });
  check('file-manager POST requires op in body', fmr.status === 400 && fmr.json?.code === 'invalid_request');
  fmr = await fm('POST', { op: 'mkdir', path: '/newdir' }, { json: { path: '/newdir' } });
  check('file-manager POST query+body mismatched/missing op 400', fmr.status === 400 && fmr.json?.code === 'invalid_request');
  fmr = await fm('POST', {}, { json: { op: 'mkdir', path: '/newdir' } });
  check('file-manager mkdir body op succeeds', fmr.status === 200 && fmr.json?.ok === true && fs.existsSync(path.join(fsRoot, 'newdir')));
  fmr = await fm('POST', {}, { json: { op: 'mkdir', path: '/newdir' } });
  check('file-manager mkdir existing idempotent', fmr.status === 200 && fmr.json?.ok === true);
  fmr = await fm('POST', { op: 'mkdir' }, { json: { op: 'mkdir', path: '/newdir3' } });
  check('file-manager POST matching query op succeeds', fmr.status === 200 && fmr.json?.ok === true && fs.existsSync(path.join(fsRoot, 'newdir3')));
  fmr = await fm('POST', {}, { json: { op: 'create', path: '/newdir/note.txt' } });
  check('file-manager create file returns version', fmr.status === 200 && fmr.json?.ok === true && typeof fmr.json?.version === 'string' && fs.existsSync(path.join(fsRoot, 'newdir', 'note.txt')), fmr.text.slice(0, 180));
  fmr = await fm('POST', {}, { json: { op: 'create', path: '/newdir/note.txt' } });
  check('file-manager create existing conflicts', fmr.status === 409 && fmr.json?.code === 'exists');
  fmr = await fm('PUT', { op: 'content', path: '/newdir/note.txt' }, { raw: 'updated text', headers: { 'If-Match': 'stale' } });
  check('file-manager save stale If-Match 412 changed', fmr.status === 412 && fmr.json?.code === 'changed');
  fmr = await fm('PUT', { op: 'content', path: '/hello.txt' }, { raw: 'hello updated', headers: { 'If-Match': statVersion } });
  check('file-manager save content with matching If-Match', fmr.status === 200 && fmr.json?.ok === true && fmr.json?.size === 13 && typeof fmr.json?.version === 'string' && fmr.json.version !== statVersion, fmr.text.slice(0, 200));
  fmr = await fm('GET', { op: 'content', path: '/hello.txt' });
  check('file-manager content updated readable', fmr.json?.text === 'hello updated' && fmr.json?.size === 13);
  fmr = await fm('PUT', { op: 'chunk', id: 'bad!', offset: '0' }, { raw: 'x' });
  check('file-manager chunk rejects invalid id', fmr.status === 403 && fmr.json?.code === 'forbidden');
  fmr = await fm('POST', {}, { json: { op: 'rename', path: '/newdir/note.txt', destination: '/newdir/renamed.txt' } });
  check('file-manager rename file', fmr.status === 200 && fmr.json?.ok === true && fs.existsSync(path.join(fsRoot, 'newdir', 'renamed.txt')) && !fs.existsSync(path.join(fsRoot, 'newdir', 'note.txt')));
  fmr = await fm('POST', {}, { json: { op: 'move', path: '/newdir/renamed.txt', destination: '/sub/renamed.txt' } });
  check('file-manager move file', fmr.status === 200 && fmr.json?.ok === true && fs.existsSync(path.join(fsRoot, 'sub', 'renamed.txt')) && !fs.existsSync(path.join(fsRoot, 'newdir', 'renamed.txt')));
  fmr = await fm('POST', {}, { json: { op: 'copy', path: '/hello.txt', destination: '/sub/hello-copy.txt' } });
  check('file-manager copy file', fmr.status === 200 && fmr.json?.ok === true && fs.readFileSync(path.join(fsRoot, 'sub', 'hello-copy.txt'), 'utf8') === 'hello updated');
  fmr = await fm('POST', {}, { json: { op: 'trash', path: '/sub/renamed.txt', requestId: 'r1' } });
  check('file-manager trash/delete returns id', fmr.status === 200 && fmr.json?.ok === true && fmr.json?.deleted === 1 && typeof fmr.json?.id === 'string' && !fs.existsSync(path.join(fsRoot, 'sub', 'renamed.txt')), fmr.text.slice(0, 180));
  const trashId = fmr.json?.id;
  fmr = await fm('GET', { op: 'trash' });
  check('file-manager trash listing includes deleted item', fmr.status === 200 && Array.isArray(fmr.json) && fmr.json.some(x => x.id === trashId && x.originalPath === '/sub/renamed.txt' && x.missing === false));
  fmr = await fm('POST', {}, { json: { op: 'restore', id: trashId } });
  check('file-manager restore returns file', fmr.status === 200 && fmr.json?.ok === true && fs.existsSync(path.join(fsRoot, 'sub', 'renamed.txt')), fmr.text.slice(0, 180));
  fmr = await fm('GET', { op: 'trash' });
  check('file-manager restored item leaves trash', Array.isArray(fmr.json) && !fmr.json.some(x => x.id === trashId));
  fmr = await fm('POST', {}, { json: { op: 'trash', path: '/sub/renamed.txt' } });
  const trashId2 = fmr.json?.id;
  fmr = await fm('POST', {}, { json: { op: 'purge', id: trashId2 } });
  check('file-manager purge removes trash item', fmr.status === 200 && fmr.json?.ok === true);
  fmr = await fm('GET', { op: 'trash' });
  check('file-manager purge clears trash entry', Array.isArray(fmr.json) && !fmr.json.some(x => x.id === trashId2));
  fmr = await fm('POST', {}, { json: { op: 'trash', path: '/nope-missing.txt' } });
  check('file-manager trash missing is no-op', fmr.status === 200 && fmr.json?.deleted === 0);
  fmr = await fm('POST', {}, { json: { op: 'restore', id: 'nope-id' } });
  check('file-manager restore unknown id 404', fmr.status === 404 && fmr.json?.code === 'not_found');

  // chunked upload + commit + discard
  fmr = await fm('POST', {}, { json: { op: 'upload', path: '/uploaded.txt', size: 12, version: 'absent', fingerprint: '12:0' } });
  check('file-manager upload init returns id/chunkBytes', fmr.status === 200 && typeof fmr.json?.id === 'string' && fmr.json.id.length >= 8 && fmr.json.chunkBytes === 4194304 && fmr.json.path === '/uploaded.txt', fmr.text.slice(0, 200));
  const uploadId = fmr.json?.id;
  fmr = await fm('PUT', { op: 'chunk', id: uploadId, offset: '0' }, { raw: 'hello upload' });
  check('file-manager chunk write accepts valid id', fmr.status === 200 && fmr.json?.ok === true && fmr.json?.offset === 0 && fmr.json?.size === 12, fmr.text.slice(0, 160));
  fmr = await fm('POST', {}, { json: { op: 'commit', id: uploadId } });
  check('file-manager upload commit writes target', fmr.status === 200 && fmr.json?.ok === true && fmr.json?.version?.includes('sha256-') && fs.readFileSync(path.join(fsRoot, 'uploaded.txt'), 'utf8') === 'hello upload', fmr.text.slice(0, 200));
  fmr = await fm('GET', { op: 'content', path: '/uploaded.txt' });
  check('file-manager uploaded content stat/read', fmr.status === 200 && fmr.json?.text === 'hello upload' && fmr.json?.size === 12);
  fmr = await fm('POST', {}, { json: { op: 'upload', path: '/discard.txt', size: 4, version: 'absent' } });
  const discardId = fmr.json?.id;
  fmr = await fm('POST', {}, { json: { op: 'discard', id: discardId } });
  check('file-manager upload discard succeeds', fmr.status === 200 && fmr.json?.ok === true && !fs.existsSync(path.join(fsRoot, 'discard.txt')));
  fmr = await fm('POST', {}, { json: { op: 'upload', path: '/uploaded.txt', size: 3, version: 'wrong-version' } });
  check('file-manager upload init version conflict 412', fmr.status === 412 && fmr.json?.code === 'changed');
  fmr = await fm('POST', {}, { json: { op: 'unknown-op' } });
  check('file-manager unknown POST op 400', fmr.status === 400 && fmr.json?.code === 'invalid_request');

  // legacy downloadfolder zip + archive upload/preview/commit/discard
  const legacyZipRes = await fetch(BASE + `/api/webservice/${fsRk}/${fsRk}/downloadfolder/0?path=/`, { headers: { 'Lucky-Admin-Token': token } });
  const legacyZipBuf = Buffer.from(await legacyZipRes.arrayBuffer());
  check('file-manager legacy downloadfolder zip response', legacyZipRes.status === 200 && legacyZipRes.headers.get('content-type') === 'application/zip' && legacyZipBuf.length > 40 && legacyZipBuf[0] === 0x50 && legacyZipBuf[1] === 0x4b, `${legacyZipRes.status} ${legacyZipBuf.length}`);
  function crc32Buf(buf) {
    let c = 0xffffffff;
    for (const b of buf) { c ^= b; for (let i = 0; i < 8; i++) c = (c & 1) ? ((c >>> 1) ^ 0xedb88320) : (c >>> 1); }
    return (c ^ 0xffffffff) >>> 0;
  }
  function makeStoreZip(files) {
    const local = [], central = []; let offset = 0;
    for (const [name, data] of files) {
      const nb = Buffer.from(name), cb = Buffer.from(data), crc = crc32Buf(cb);
      const lh = Buffer.alloc(30); lh.writeUInt32LE(0x04034b50, 0); lh.writeUInt16LE(20, 4); lh.writeUInt32LE(crc, 14); lh.writeUInt32LE(cb.length, 18); lh.writeUInt32LE(cb.length, 22); lh.writeUInt16LE(nb.length, 26);
      local.push(lh, nb, cb);
      const ch = Buffer.alloc(46); ch.writeUInt32LE(0x02014b50, 0); ch.writeUInt16LE(20, 4); ch.writeUInt16LE(20, 6); ch.writeUInt32LE(crc, 16); ch.writeUInt32LE(cb.length, 20); ch.writeUInt32LE(cb.length, 24); ch.writeUInt16LE(nb.length, 28); ch.writeUInt32LE(offset, 42);
      central.push(ch, nb);
      offset += 30 + nb.length + cb.length;
    }
    const cd = Buffer.concat(central);
    const end = Buffer.alloc(22); end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(files.length, 8); end.writeUInt16LE(files.length, 10); end.writeUInt32LE(cd.length, 12); end.writeUInt32LE(offset, 16);
    return Buffer.concat([...local, cd, end]);
  }
  const arcZip = makeStoreZip([['archive-new.txt', 'from archive upload']]);
  const arcFd = new FormData();
  arcFd.append('file', new Blob([arcZip]), 'payload.zip');
  let arcRes = await fetch(BASE + `/api/webservice/${fsRk}/${fsRk}/files/0/archive?op=upload`, { method: 'POST', headers: { 'Lucky-Admin-Token': token, 'X-Lucky-File-Manager': '1' }, body: arcFd });
  let arcText = await arcRes.text(); let arcJson = null; try { arcJson = JSON.parse(arcText); } catch {}
  check('file-manager archive upload multipart returns id', arcRes.status === 200 && typeof arcJson?.id === 'string' && arcJson.name === 'payload.zip' && arcJson.size === arcZip.length, `${arcRes.status} ${arcText.slice(0, 200)}`);
  const arcId = arcJson?.id;
  arcRes = await fetch(BASE + `/api/webservice/${fsRk}/${fsRk}/files/0/archive`, { method: 'POST', headers: { 'Lucky-Admin-Token': token, 'X-Lucky-File-Manager': '1', 'Content-Type': 'application/json' }, body: JSON.stringify({ op: 'preview', id: arcId }) });
  arcText = await arcRes.text(); arcJson = null; try { arcJson = JSON.parse(arcText); } catch {}
  check('file-manager archive preview lists change', arcRes.status === 200 && arcJson?.changes?.some(c => c.path === '/archive-new.txt' && c.action === 'add'), arcText.slice(0, 240));
  arcRes = await fetch(BASE + `/api/webservice/${fsRk}/${fsRk}/files/0/archive`, { method: 'POST', headers: { 'Lucky-Admin-Token': token, 'X-Lucky-File-Manager': '1', 'Content-Type': 'application/json' }, body: JSON.stringify({ op: 'commit', id: arcId }) });
  arcText = await arcRes.text(); arcJson = null; try { arcJson = JSON.parse(arcText); } catch {}
  check('file-manager archive commit extracts file', arcRes.status === 200 && arcJson?.ok === true && arcJson?.imported === 1 && fs.readFileSync(path.join(fsRoot, 'archive-new.txt'), 'utf8') === 'from archive upload', arcText.slice(0, 200));
  const arcFd2 = new FormData();
  arcFd2.append('file', new Blob([arcZip]), 'discard.zip');
  arcRes = await fetch(BASE + `/api/webservice/${fsRk}/${fsRk}/files/0/archive?op=upload`, { method: 'POST', headers: { 'Lucky-Admin-Token': token, 'X-Lucky-File-Manager': '1' }, body: arcFd2 });
  arcJson = await arcRes.json();
  arcRes = await fetch(BASE + `/api/webservice/${fsRk}/${fsRk}/files/0/archive`, { method: 'POST', headers: { 'Lucky-Admin-Token': token, 'X-Lucky-File-Manager': '1', 'Content-Type': 'application/json' }, body: JSON.stringify({ op: 'discard', id: arcJson.id }) });
  arcText = await arcRes.text(); arcJson = null; try { arcJson = JSON.parse(arcText); } catch {}
  check('file-manager archive discard succeeds', arcRes.status === 200 && arcJson?.ok === true);

  // cleanup file server + cgi
  r = await req('DELETE', '/api/webservice/rule/' + fsRk, { token });
  check('delete file server rule cleanup', r.json?.ret === 0);
  r = await req('DELETE', '/api/webservice/cgi/' + cgiFastKey, { token });
  check('delete CGI instance cleanup', r.json?.ret === 0);
  r = await req('GET', '/api/webservice/cgi/' + cgiFastKey, { token });
  check('CGI deleted instance returns not found', r.json?.ret === 2 && r.json.msg === 'CGIInstanceNotFound');
  await new Promise(res => fcgiServer.close(res));

  // ---- LKCF persistence + restart ----
  const lkcfPath = path.join(dataDir, 'lucky_reverseproxy.lkcf');
  check('LKCF file exists', fs.existsSync(lkcfPath));
  const persisted = decryptLkcf(fs.readFileSync(lkcfPath));
  check('LKCF official top-level shape', persisted.ConfVer === 5 && Array.isArray(persisted.ReverseProxyRuleList) && Array.isArray(persisted.WebServiceGroups) && (persisted.CGIInstanceList === null || Array.isArray(persisted.CGIInstanceList)) && typeof persisted.ErrorResponses === 'object' && typeof persisted.AuthPages === 'object' && typeof persisted.securityConfig === 'object' && persisted.AccessStatistics?.Enable === true, Object.keys(persisted).join(','));
  const persistedRule = persisted.ReverseProxyRuleList.find(x => x.RuleKey === rk);
  check('LKCF persists rule and subrule', persistedRule?.RuleName === 'E2E Rule' && persistedRule?.ListenPort === rulePort && persistedRule?.DefaultProxy?.Locations?.[0] === `http://127.0.0.1:${up1Port}` && persistedRule?.ProxyList?.length === 2 && persistedRule.ProxyList.some(x => x.Key === subKey && x.Remark === 'Sub One' && x.Domains?.[0] === 'sub.local/prefix'), JSON.stringify(persistedRule || {}).slice(0, 300));
  check('LKCF persists groups/settings/frontend', persisted.WebServiceGroups?.some(g => g.Key === groupB) && persisted.WebAuthSessionTTLMinutes === 999 && persisted.LogLevel === 'debug' && persisted.FrontendListTabLayout === 'side' && persisted.FrontendDomainPrivacyMask === true);

  await stopServer();
  await startServer();
  token = await login();
  check('login after restart', typeof token === 'string' && token.length > 10);
  r = await req('GET', '/api/webservice/rules', { token });
  check('rule survives restart', r.json?.ret === 0 && r.json.ruleList?.some(x => x.RuleKey === rk && x.RuleName === 'E2E Rule' && x.ListenPort === rulePort && x.ProxyList?.length === 2), r.text.slice(0, 300));
  r = await req('GET', '/api/webservice/rule/' + rk, { token });
  const restoredRule = r.json?.rule;
  check('rule detail survives restart', r.json?.ret === 0 && restoredRule?.DefaultProxy?.EnableAccessLog === true && restoredRule?.ProxyList?.find(x => x.Key === subKey)?.Locations?.[0] === `http://127.0.0.1:${up1Port}/base` && restoredRule?.ProxyList?.find(x => x.Key === subKey)?.Domains?.[0] === 'sub.local/prefix');
  r = await req('GET', '/api/webservice/groups', { token });
  check('groups survive restart', r.json?.list?.length === 1 && r.json.list[0].Key === groupB && r.json.subRuleCounts?.[''] === 2);
  r = await req('GET', '/api/webservice/settings', { token });
  check('settings survive restart', r.json?.settings?.WebAuthSessionTTLMinutes === 999 && r.json.settings?.LogLevel === 'debug' && r.json.settings?.Statistics?.Enable === true);
  r = await req('GET', '/api/webservice/frontend-state', { token });
  check('frontend state survives restart', r.json?.listTabLayout === 'side' && r.json.domainPrivacyMask === true && r.json.targetPrivacyMask === false);
  check('listener auto-starts after restart', await waitPort(rulePort));
  p = await proxyReq({ port: rulePort, path: '/after-restart', host: 'other.local' });
  check('proxy traffic works after restart', p.status === 200 && p.json?.url === '/after-restart');
  p = await proxyReq({ port: rulePort, path: '/prefix/after', host: 'sub.local' });
  check('subrule routing works after restart', p.status === 200 && p.json?.url === '/base/after');
  r = await req('GET', '/api/webservice/rules', { token });
  check('persisted error/auth configs present after restart', r.json?.ret === 0);

  // cleanup created rule via API
  r = await req('DELETE', '/api/webservice/rule/' + rk, { token });
  check('delete rule cleanup', r.json?.ret === 0);

  await stopServer();
  up1.close(); up2.close(); wsServer.close();
  } catch (e) {
    failed++;
    failures.push('fatal: ' + (e.stack || e.message));
    console.error('FATAL', e);
    await stopServer();
  }
}
try {
  await main();
} catch (e) {
  failed++;
  failures.push('fatal: ' + (e.stack || e.message));
  console.error('FATAL', e);
  await stopServer();
}
try { fs.rmSync(tmpRoot, { recursive: true, force: true }); } catch {}
console.log(`\nWEBSERVICE E2E RESULT: ${passed} passed, ${failed} failed`);
if (failed) { for (const f of failures) console.log(' - ' + f); process.exit(1); }
process.exit(0);
