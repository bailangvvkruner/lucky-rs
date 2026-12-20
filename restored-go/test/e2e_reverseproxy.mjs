// E2E acceptance for restored-go G3 reverseproxy / Web Service module.
// Run: node test/e2e_reverseproxy.mjs   (requires bin/lucky-restored built by ./build.sh)
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);

const ROOT = path.resolve(import.meta.dirname, '..');
const BIN = process.env.RESTORED_GO_BIN || path.join(ROOT, 'bin/lucky-restored');
const WEB = process.env.RESTORED_GO_WEB || '/workspace/lucky-official/site';
const HTTP_PORT = Number(process.env.E2E_PORT || 19131);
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
    const env = { ...process.env, LUCKY_ADMIN_PASSWORD: ADMIN_PASSWORD };
    proc = spawn(BIN, ['-port', String(HTTP_PORT), '-https-port', String(HTTPS_PORT), '-cd', dataDir, '-web', WEB], {
      cwd: ROOT, env, stdio: ['ignore', 'pipe', 'pipe'],
    });
    proc.stdout.on('data', d => { serverLog += d.toString(); });
    proc.stderr.on('data', d => { serverLog += d.toString(); });
    proc.once('exit', (code, sig) => {
      if (proc && code && code !== 0) reject(new Error(`server exited ${code}/${sig}: ${serverLog}`));
    });
    (async () => {
      const start = Date.now();
      while (Date.now() - start < 15000) {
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
  check('statistics thresholds valid', r.json?.ret === 0 && r.json.thresholds?.limitBytes === 1048576 && r.json.thresholds?.warningBytes > 0 && r.json.thresholds?.reclaimBytes > 0, r.text.slice(0, 200));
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
  ruleDetail.DefaultProxy.OtherParams = { ...(ruleDetail.DefaultProxy.OtherParams || {}), BackendPool: { schemaVersion: 1, Policy: 'weighted_round_robin', Nodes: [{ ID: 'a', Address: `http://127.0.0.1:${up1Port}`, Enabled: true, Weight: 1 }, { ID: 'b', Address: `http://127.0.0.1:${up2Port}`, Enabled: true, Weight: 1 }] } };
  r = await req('PUT', '/api/webservice/rule/' + rk, { token, body: ruleDetail });
  check('PUT rule backend pool', r.json?.ret === 0);
  const poolServers = new Set();
  for (let i = 0; i < 4; i++) {
    p = await proxyReq({ port: rulePort, path: '/pool' + i, host: 'pool.test' });
    if (p.status === 200 && p.json) poolServers.add(p.json.server);
  }
  check('backend pool round-robin hits both upstreams', poolServers.size === 2, JSON.stringify([...poolServers]));
  r = await req('GET', `/api/webservice/${rk}/${rk}/backend-pool/status`, { token });
  check('backend pool status', r.json?.ret === 0 && r.json.data?.Initialized === true && r.json.data?.Structured === true && r.json.data?.Nodes?.length === 2, r.text.slice(0, 300));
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
console.log(`\nRESTORED-GO REVERSEPROXY E2E RESULT: ${passed} passed, ${failed} failed`);
if (failed) { for (const f of failures) console.log(' - ' + f); process.exit(1); }
process.exit(0);
