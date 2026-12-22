// E2E acceptance for restored-go G25 final integration / route audit surface.
// Run: node test/e2e_g25.mjs   (requires bin/lucky-restored built by ./build.sh)
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const ROOT = path.resolve(import.meta.dirname, '..');
const BIN = process.env.RESTORED_GO_BIN || path.join(ROOT, 'bin/lucky-restored');
const WEB = process.env.RESTORED_GO_WEB || '/workspace/lucky-official/site';
const HTTP_PORT = Number(process.env.E2E_G25_PORT || 18885);
const HTTPS_PORT = HTTP_PORT + 1;
const ADMIN_PASSWORD = 'g25-e2e-pass-123';
const BASE = `http://127.0.0.1:${HTTP_PORT}`;
const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'restored-go-g25-e2e-'));
const dataDir = path.join(tmpRoot, 'data');
const sleep = ms => new Promise(r => setTimeout(r, ms));

let passed = 0, failed = 0, proc = null, serverLog = '';
let token = '';
let session = '';
const failures = [];
function check(name, cond, extra = '') {
  if (cond) { passed++; console.log(`  ok  ${name}`); }
  else { failed++; const d = typeof extra === 'string' ? extra : JSON.stringify(extra); failures.push(`${name}${d ? ': ' + d.slice(0, 400) : ''}`); console.log(`FAIL  ${name}${d ? ': ' + d.slice(0, 400) : ''}`); }
}

function startServer() {
  return new Promise((resolve, reject) => {
    proc = spawn(BIN, ['-port', String(HTTP_PORT), '-https-port', String(HTTPS_PORT), '-cd', dataDir, '-web', WEB], {
      cwd: ROOT,
      env: { ...process.env, LUCKY_ADMIN_PASSWORD: ADMIN_PASSWORD },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    proc.stdout.on('data', d => { serverLog += d.toString(); });
    proc.stderr.on('data', d => { serverLog += d.toString(); });
    proc.once('exit', (code, sig) => {
      if (proc && code && code !== 0) reject(new Error(`server exited ${code}/${sig}: ${serverLog.slice(-1000)}`));
    });
    (async () => {
      const start = Date.now();
      while (Date.now() - start < 15000) {
        try {
          const r = await fetch(BASE + '/LoginPageConfig');
          if (r.ok) return resolve();
        } catch {}
        await sleep(120);
      }
      reject(new Error('server did not start: ' + serverLog.slice(-1000)));
    })();
  });
}
async function stopServer() {
  if (!proc) return;
  const p = proc; proc = null;
  try { p.kill('SIGKILL'); } catch {}
  await new Promise(r => { if (p.exitCode !== null || p.signalCode) return r(); p.once('exit', r); setTimeout(r, 1000); });
}

async function req(method, p, { body, raw, contentType, auth = true, headers = {}, tokenOverride } = {}) {
  const h = { ...headers };
  if (auth) {
    h['Lucky-Admin-Token'] = tokenOverride ?? token;
    h['Lucky-Login-Session'] = session;
  }
  let b;
  if (body instanceof FormData) {
    b = body; // fetch sets multipart boundary/content-type
  } else if (raw !== undefined) {
    b = raw;
    if (contentType) h['Content-Type'] = contentType;
  } else if (body !== undefined) {
    h['Content-Type'] = 'application/json';
    b = JSON.stringify(body);
  }
  const r = await fetch(BASE + p, { method, headers: h, body: b });
  const ct = r.headers.get('content-type') || '';
  let buf = Buffer.from(await r.arrayBuffer());
  let json = null;
  try { json = JSON.parse(buf.toString('utf8')); } catch {}
  return { status: r.status, headers: r.headers, contentType: ct, buf, text: buf.toString('utf8'), json };
}

async function login() {
  session = crypto.randomBytes(32).toString('hex');
  const chResp = await req('GET', '/api/login/challenge', { auth: false, headers: { 'Lucky-Login-Session': session } });
  const ch = chResp.json;
  if (!ch?.publicKey) throw new Error('challenge failed: ' + chResp.text);
  const payload = JSON.stringify({ account: 'lucky', password: ADMIN_PASSWORD, challengeId: ch.challengeId, nonce: ch.nonce, twoFA: '' });
  const cipher = crypto.publicEncrypt({ key: ch.publicKey, padding: crypto.constants.RSA_PKCS1_PADDING }, Buffer.from(payload)).toString('base64');
  const r = await req('POST', '/api/login', { auth: false, headers: { 'Lucky-Login-Session': session }, body: { challengeId: ch.challengeId, cipherText: cipher } });
  if (!r.json?.token) throw new Error('login failed: ' + r.text);
  token = r.json.token;
  return r;
}

function base32Decode(s) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = 0, value = 0;
  const out = [];
  for (const ch of s.toUpperCase().replace(/=+$/, '')) {
    const idx = alphabet.indexOf(ch);
    if (idx < 0) throw new Error('invalid base32');
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}
function totp(secret, when = Date.now()) {
  const counter = Math.floor(when / 1000 / 30);
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(BigInt(counter));
  const mac = crypto.createHmac('sha1', base32Decode(secret)).update(buf).digest();
  const off = mac[mac.length - 1] & 0x0f;
  const code = ((mac.readUInt32BE(off) & 0x7fffffff) % 1000000).toString().padStart(6, '0');
  return code;
}
function isPlain404(r) {
  return r.status === 404 && /Are you ok/.test(r.text);
}
function natDetectWs(ticket, timeoutMs = 5000) {
  return new Promise(resolve => {
    const frames = [];
    let settled = false;
    const ws = new WebSocket(`ws://127.0.0.1:${HTTP_PORT}/api/natdetect/ws?Lucky-Temp-Access-Ticket=${encodeURIComponent(ticket)}`);
    const finish = extra => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try { ws.close(); } catch {}
      resolve({ frames, ...extra });
    };
    const timer = setTimeout(() => finish({ timeout: true }), timeoutMs);
    ws.onmessage = ev => {
      try { frames.push(JSON.parse(String(ev.data))); } catch { frames.push({ raw: String(ev.data) }); }
      if (frames.length >= 2) finish();
    };
    ws.onerror = e => finish({ error: String(e) });
    ws.onclose = () => { if (frames.length < 2) finish(); };
  });
}

async function main() {
  await startServer();
  await login();

  // A. Public/auth gating must remain intact.
  {
    let r = await req('GET', '/api/status', { auth: false });
    check('unauthenticated /api/status keeps login invalid contract', r.status === 200 && r.json?.ret === -1 && r.json?.msg === 'login invalid', r.text);
    r = await req('POST', '/api/account-recovery/status', { auth: false, body: {} });
    check('account recovery status unavailable 403', r.status === 403 && r.json?.code === 'unavailable' && r.json?.ret === 1, r.text);
    r = await req('POST', '/api/account-recovery/request', { auth: false, body: { email: 'a@example.com' } });
    check('account recovery request unavailable 403', r.status === 403 && r.json?.code === 'unavailable' && r.json?.ret === 1, r.text);
    r = await req('POST', '/api/account-recovery/complete', { auth: false, body: {} });
    check('account recovery complete unavailable 403', r.status === 403 && r.json?.code === 'unavailable' && r.json?.ret === 1, r.text);
    r = await req('GET', '/api/account-recovery/status', { auth: false });
    check('account recovery non-POST gives structured 405', r.status === 405 && r.json?.code === 'method_not_allowed' && r.json?.ret === 1, r.text);
    r = await req('GET', '/api/natdetect/ws', { auth: false });
    check('unauth natdetect WS gives login invalid JSON', r.status === 200 && r.json?.ret === -1 && r.json?.msg === 'login invalid', r.text);
  }

  // B. System status / network / 2FA / password / maintenance.
  {
    let r = await req('GET', '/api/status');
    check('GET /api/status overview shape', r.status === 200 && r.json?.ret === 0 && typeof r.json?.data?.HeapInuse === 'string' &&
      r.json?.data?.totleMem > 0 && typeof r.json?.data?.NumForcedGC === 'number' && typeof r.json?.data?.NumGC === 'number', r.text);
    r = await req('GET', '/api/netinterfaces');
    const v4 = r.json?.data?.IPv4NewInterfaces;
    check('GET /api/netinterfaces shape', r.status === 200 && r.json?.ret === 0 && Array.isArray(v4) && Array.isArray(r.json?.data?.IPv6NewInterfaces), r.text);
    const firstV4 = Array.isArray(v4) ? v4.find(i => Array.isArray(i.AddressList) && i.AddressList.length > 0) : null;
    if (firstV4) {
      r = await req('GET', `/api/ipregtest?iptype=IPv4&netinterface=${encodeURIComponent(firstV4.NetInterfaceName)}&ipreg=`);
      check('GET /api/ipregtest returns interface IPv4', r.json?.ret === 0 && r.json?.ip === firstV4.AddressList[0], r.text);
    } else {
      r = await req('GET', '/api/ipregtest?iptype=IPv4&netinterface=probe&ipreg=');
      check('GET /api/ipregtest empty fallback', r.json?.ret === 0 && r.json?.ip === '', r.text);
    }
    r = await req('GET', '/api/global-variables/catalog');
    check('GET /api/global-variables/catalog has 26 variables', r.json?.ret === 0 && Array.isArray(r.json?.variables) && r.json.variables.length === 26, r.text.slice(0, 200));
    r = await req('POST', '/api/ntp/sync', { body: {} });
    check('POST /api/ntp/sync empty body returns 0s offset', r.json?.ret === 0 && r.json?.offset === '0s', r.text);
    r = await req('POST', '/api/ntp/sync', { body: { NTPServerList: ['127.0.0.1'] } });
    check('POST /api/ntp/sync unreachable server fails cleanly', r.json?.ret === 1 && r.json?.code === 'NTPServersFailed', r.text);
    r = await req('GET', '/api/execgc');
    check('GET /api/execgc returns ret 0', r.json?.ret === 0, r.text);
    r = await req('GET', '/api/reboot_program');
    check('GET /api/reboot_program acknowledges safely', r.json?.ret === 0 && typeof r.json?.msg === 'string', r.text);
    r = await req('PUT', '/api/lucky/service?option=bad');
    check('PUT /api/lucky/service unknown option rejects', r.json?.ret === 1 && String(r.json?.msg).includes('未知操作'), r.text);
    r = await req('POST', '/api/v2l', { body: {} });
    check('POST /api/v2l invalid payload returns ret 2', r.json?.ret === 2, r.text);

    r = await req('PUT', '/api/password/verify', { body: { oldPassword: 'wrong-password' } });
    check('PUT /api/password/verify wrong password', r.json?.ret === 2 && r.json?.msg === '原密码错误', r.text);
    r = await req('PUT', '/api/password/verify', { body: { oldPassword: ADMIN_PASSWORD } });
    check('PUT /api/password/verify correct password', r.json?.ret === 0 && r.json?.msg === '密码验证成功', r.text);

    const secret = 'JBSWY3DPEHPK3PXP';
    r = await req('GET', '/api/twofapassword');
    check('GET /api/twofapassword disabled contract', r.json?.ret === 1 && r.json?.msg === '两步验证未启用', r.text);
    r = await req('PUT', '/api/2fa/setting', { body: { TwoFAEnable: true, TwoFAKey: 'BAD', TwoFACode: '000000' } });
    check('PUT /api/2fa/setting invalid key', r.json?.ret === 2 && r.json?.msg === '两步验证密钥无效', r.text);
    r = await req('PUT', '/api/2fa/setting', { body: { TwoFAEnable: true, TwoFAKey: secret, TwoFACode: '000000' } });
    check('PUT /api/2fa/setting invalid code', r.json?.ret === 4 && r.json?.msg === '两步验证码错误', r.text);
    r = await req('PUT', '/api/2fa/setting', { body: { TwoFAEnable: true, TwoFAKey: secret, TwoFACode: totp(secret) } });
    check('PUT /api/2fa/setting enables with valid TOTP', r.json?.ret === 0 && r.json?.TwoFAKeySet === true, r.text);
    r = await req('GET', '/api/twofapassword');
    check('GET /api/twofapassword returns current TOTP', r.json?.ret === 0 && r.json?.password === totp(secret), r.text);
    r = await req('PUT', '/api/2fa/setting', { body: { TwoFAEnable: false, TwoFAKey: '', TwoFACode: '000000' } });
    check('PUT /api/2fa/setting disable rejects wrong code', r.json?.ret === 4, r.text);
    r = await req('PUT', '/api/2fa/setting', { body: { TwoFAEnable: false, TwoFAKey: '', TwoFACode: totp(secret) } });
    check('PUT /api/2fa/setting disables with valid TOTP', r.json?.ret === 0 && r.json?.TwoFAKeySet === true, r.text);
    r = await req('GET', '/api/twofapassword');
    check('GET /api/twofapassword disabled again', r.json?.ret === 1, r.text);

    // Logout token revocation + re-login.
    r = await req('PUT', '/api/logout');
    check('PUT /api/logout succeeds', r.json?.ret === 0 && r.json?.msg === '已退出登录', r.text);
    r = await req('GET', '/api/status');
    check('PUT /api/logout revokes token', r.json?.ret === -1 && r.json?.msg === 'login invalid', r.text);
    await login();
    r = await req('GET', '/api/status');
    check('login works after PUT /api/logout', r.json?.ret === 0, r.text);
  }

  // C. Client identity settings/preview.
  {
    let r = await req('GET', '/api/clientidentity/settings');
    check('GET clientidentity settings default', r.json?.ret === 0 && r.json?.config?.version === 1 && r.json?.config?.defaultRule?.ipMode === 'proxy' &&
      Array.isArray(r.json?.config?.defaultRule?.clientIPHeaders) && typeof r.json?.revision === 'number', r.text);
    const rev = r.json.revision;
    r = await req('PUT', '/api/clientidentity/settings', { body: {} });
    check('PUT clientidentity requires config+revision', r.status === 400 && r.json?.ret === 1, r.text);
    const cfg = {
      version: 1, rules: null,
      defaultRule: { action: 'allow', ipMode: 'proxy', trustedProxyCIDRs: ['127.0.0.0/8'], clientIPHeaders: ['X-Forwarded-For'], authHeader: '' },
    };
    r = await req('PUT', '/api/clientidentity/settings', { body: { config: cfg, revision: rev } });
    check('PUT clientidentity valid increments revision', r.json?.ret === 0 && r.json?.revision === rev + 1 && r.json?.config?.defaultRule?.trustedProxyCIDRs?.[0] === '127.0.0.0/8', r.text);
    r = await req('PUT', '/api/clientidentity/settings', { body: { config: cfg, revision: rev } });
    check('PUT clientidentity stale revision 409', r.status === 409 && r.json?.ret === 1, r.text);
    r = await req('POST', '/api/clientidentity/preview', { body: { remoteIP: '127.0.0.1' } });
    check('POST clientidentity preview rejects invalid source', r.status === 400 && r.json?.ret === 1 && r.json?.msg === 'invalid preview source', r.text);
    r = await req('POST', '/api/clientidentity/preview', { body: { peerIP: '127.0.0.1', host: 'example.com', headers: { 'X-Forwarded-For': '1.2.3.4' }, config: cfg } });
    check('POST clientidentity preview resolves proxy client IP', r.json?.ret === 0 && r.json?.identity?.verified === true &&
      r.json?.identity?.clientIP === '1.2.3.4' && r.json?.identity?.mode === 'proxy' && Array.isArray(r.json?.evaluations), r.text);
    r = await req('POST', '/api/clientidentity/preview', { body: { peerIP: '127.0.0.1', host: 'example.com', headers: {}, config: cfg } });
    check('POST clientidentity preview direct peer fallback', r.json?.ret === 0 && r.json?.identity?.clientIP === '127.0.0.1', r.text);
  }

  // D. Configure backup/restore + base64 upload.
  {
    let r = await req('GET', '/api/configure');
    const cd = r.headers.get('content-disposition') || '';
    check('GET /api/configure returns ZIP attachment', r.status === 200 && r.contentType.includes('zip') && /lucky_.*\.zip/.test(cd) &&
      r.buf.includes(Buffer.from('lucky_base.lkcf')), `${r.status} ${r.contentType} ${cd}`);
    const backup = r.buf;
    r = await req('POST', '/api/configure', { body: {} });
    check('POST /api/configure non-multipart reports upload error', r.json?.ret === 1 && String(r.json?.msg).includes("multipart/form-data"), r.text);
    const fd = new FormData();
    fd.append('file', new Blob([backup]), 'backup.zip');
    r = await req('POST', '/api/configure', { body: fd });
    const key = r.json?.restoreConfigureKey;
    check('POST /api/configure multipart issues restore key', r.json?.ret === 0 && r.json?.file === 'backup.zip' && /^\d+$/.test(String(key)), r.text);
    r = await req('GET', '/api/restoreconfigureconfirm?key=invalid&sourceIdentity=preserve');
    check('GET restoreconfigureconfirm invalid key', r.json?.ret === 1 && r.json?.msg === '还原配置确认密钥错误', r.text);
    r = await req('GET', `/api/restoreconfigureconfirm?key=${encodeURIComponent(key)}&sourceIdentity=preserve`);
    check('GET restoreconfigureconfirm valid key succeeds', r.json?.ret === 0 && r.json?.sourceIdentity === 'preserve' && r.json?.msg === '还原配置成功', r.text);
    r = await req('GET', '/api/status');
    check('server remains healthy after restore confirm', r.json?.ret === 0, r.text);

    const upload = new FormData();
    upload.append('file', new Blob(['hello world']), 'a.txt');
    r = await req('POST', '/api/getfilebase64', { body: upload });
    check('POST /api/getfilebase64 returns base64', r.json?.ret === 0 && r.json?.file === 'a.txt' && Buffer.from(r.json?.base64 || '', 'base64').toString() === 'hello world', r.text);
    r = await req('POST', '/api/getfilebase64', { body: {} });
    check('POST /api/getfilebase64 non-multipart error', r.json?.ret === 1 && String(r.json?.msg).includes('multipart'), r.text);
  }

  // E. Modules inventory, per-module 2FA, maintenance, backup/restore, reset/config.
  {
    let r = await req('GET', '/api/modules/list');
    check('GET /api/modules/list module inventory (24 Go / 25 Rust) and metadata', r.json?.ret === 0 && Array.isArray(r.json?.Modules) &&
      r.json.Modules.length === 25 && r.json.Modules.includes('docker') && r.json?.detailedModules?.length === r.json.Modules.length &&
      r.json?.modulesVerifyStatus && r.json?.noSetSafeURL === true && Array.isArray(r.json?.extraModules), JSON.stringify(r.json).slice(0, 300));
    r = await req('GET', '/api/modules/probe/2fa/status');
    check('GET unknown module 2fa status ret 3', r.json?.ret === 3, r.text);
    r = await req('GET', '/api/modules/ssl/2fa/status');
    check('GET /api/modules/ssl/2fa/status', r.json?.ret === 0 && r.json?.data?.enable === false && r.json?.data?.validated === false && r.json?.data?.hasKey === false, r.text);
    r = await req('GET', '/api/modules/ssl/2fa/config');
    check('GET /api/modules/ssl/2fa/config', r.json?.ret === 0 && r.json?.data?.enable === false, r.text);
    r = await req('PUT', '/api/modules/ssl/2fa/config', { body: { twoFAEnable: false } });
    check('PUT /api/modules/ssl/2fa/config legacy alias', r.json?.ret === 0, r.text);
    r = await req('POST', '/api/modules/ssl/verify2fa', { body: { code: '000000' } });
    check('POST module verify2fa invalid code safe error', r.json?.ret === 4 && r.json?.errorCount === 1 && r.json?.maxErrors === 10, r.text);
    r = await req('GET', '/api/modules/probe/maintenance');
    check('GET unknown module maintenance 404 structured', r.status === 404 && r.json?.ret === 1, r.text);
    r = await req('GET', '/api/modules/ssl/maintenance');
    check('GET /api/modules/ssl/maintenance', r.status === 200 && r.json?.ret === 0 && 'categories' in r.json, r.text);
    r = await req('GET', '/api/modules/ssl/backup');
    const cd = r.headers.get('content-disposition') || '';
    check('GET module backup returns ZIP attachment', r.status === 200 && r.contentType.includes('zip') && /_ssl_/.test(cd) && r.buf.length > 20, `${r.status} ${cd}`);
    const moduleBackup = r.buf;
    const previewForm = new FormData();
    previewForm.append('file', new Blob([moduleBackup]), 'ssl.zip');
    r = await req('POST', '/api/modules/ssl/restore?preview=1', { body: previewForm });
    check('POST module restore preview lists files', r.json?.ret === 0 && Array.isArray(r.json?.files), r.text);
    r = await req('POST', '/api/modules/ssl/restore', { body: {} });
    check('POST module restore non-multipart structured 400', r.status === 400 && r.json?.ret === 3, r.text);
    const restoreForm = new FormData();
    restoreForm.append('file', new Blob([moduleBackup]), 'ssl.zip');
    r = await req('POST', '/api/modules/ssl/restore?sourceIdentity=preserve', { body: restoreForm });
    check('POST module restore succeeds', r.json?.ret === 0 && r.json?.module === 'ssl', r.text);
    r = await req('POST', '/api/modules/ssl/reset', { body: {} });
    check('POST module categorized reset explicit unsupported 400', r.status === 400 && r.json?.ret === 3, r.text);
    r = await req('PUT', '/api/modules/hidden', { body: { hiddenModules: ['ddns'] } });
    check('PUT /api/modules/hidden enforces security gate', r.json?.ret === 6 && Array.isArray(r.json?.issues) && r.json.issues.includes('未设置安全入口'), r.text);
    r = await req('PUT', '/api/modules/more-features', { body: { hideMoreFeatures: true } });
    check('PUT /api/modules/more-features persists flag', r.json?.ret === 0 && r.json?.hideMoreFeatures === true, r.text);
    r = await req('POST', '/api/modules/reset-config', { body: {} });
    check('POST /api/modules/reset-config invalid 400', r.status === 400 && r.json?.ret === 1, r.text);
    r = await req('POST', '/api/modules/reset-config', { body: { modules: ['ssl'] } });
    check('POST /api/modules/reset-config accepts module list', r.status === 200 && r.json?.ret === 0, r.text);
  }

  // F. Status history REST.
  {
    let r = await req('GET', '/api/statusHistory');
    check('GET /api/statusHistory returns samples', r.json?.ret === 0 && Array.isArray(r.json?.data) && r.json.data.length > 0, r.text.slice(0, 250));
    r = await req('GET', '/api/status/history/meta');
    check('GET status history meta defaults retentionDays 30', r.json?.ret === 0 && r.json?.meta?.retentionDays === 30 && r.json?.meta?.processHistorySupported === true, r.text);
    r = await req('PUT', '/api/status/history/config', { body: { retentionDays: 15 } });
    check('PUT status history config updates retentionDays', r.status === 200 && r.json?.ret === 0 && r.json?.meta?.retentionDays === 15, r.text);
    r = await req('GET', '/api/status/history/meta');
    check('status history meta reflects updated retentionDays', r.json?.meta?.retentionDays === 15, r.text);
    r = await req('PUT', '/api/status/history/config', { body: { statusHistoryRetentionDays: 30, enableStatusHistory: true } });
    check('PUT status history config accepts official keys', r.status === 200 && r.json?.ret === 0 && r.json?.meta?.retentionDays === 30 && r.json?.meta?.enabled === true, r.text);
    const nowSec = Math.floor(Date.now() / 1000);
    r = await req('GET', `/api/status/history?start=${nowSec - 3600}&end=${nowSec}&bucket=auto`);
    check('GET status history valid range returns official series contract', r.json?.ret === 0 && r.json?.bucket === '1m' && r.json?.enabled === true &&
      r.json?.retentionDays === 30 && Array.isArray(r.json?.series) && r.json?.pointCount === r.json.series.length, r.text.slice(0, 300));
    r = await req('GET', '/api/status/history');
    check('GET status history range validates time bounds', r.json?.ret === 1 && r.json?.msg === 'invalid time range', r.text);
    r = await req('GET', `/api/status/history?start=${nowSec - 100 * 86400}&end=${nowSec}`);
    check('GET status history range rejects over 93 days', r.json?.ret === 1 && r.json?.msg === 'query range exceeds 93 days', r.text);
    r = await req('PUT', '/api/status/history/config', { body: { enableStatusHistory: false, statusHistoryRetentionDays: 30 } });
    check('PUT status history config disables recording', r.status === 200 && r.json?.ret === 0 && r.json?.meta?.enabled === false, r.text);
    r = await req('POST', '/api/status/history/clear');
    check('POST status history clear returns ok', r.json?.ret === 0 && r.json?.msg === 'ok', r.text);
    r = await req('POST', '/api/status/host-process-kill', { body: { pid: 999999 } });
    check('POST host-process-kill nonexistent pid rejects', r.json?.ret === 1, r.text);
    r = await req('POST', '/api/status/history/process-kill', { body: { pid: 1 } });
    check('POST history process-kill protects pid 1', r.json?.ret === 1, r.text);
  }

  // G. IP allowlist file + firewall status/detect/classified unsupported.
  {
    let r = await req('GET', '/api/ip-allowlist');
    check('GET /api/ip-allowlist empty list', r.json?.ret === 0 && Array.isArray(r.json?.ips) && r.json.ips.length === 0 && String(r.json?.path).endsWith('ip-allowlist.txt'), r.text);
    r = await req('GET', '/api/ip-allowlist/file');
    const file = r.json?.file;
    check('GET /api/ip-allowlist/file metadata', r.json?.ret === 0 && file?.exists === true && file?.content === '' && file?.activeCount === 0 && /^[0-9a-f]{64}$/.test(file?.revision || ''), r.text);
    const rev = file.revision;
    r = await req('PUT', '/api/ip-allowlist/file', { body: { revision: rev, content: 'not-an-ip\n' } });
    check('PUT ip-allowlist rejects invalid address', r.json?.ret === 1 && r.json?.code === 'invalid_address' && r.json?.line === 1, r.text);
    r = await req('PUT', '/api/ip-allowlist/file', { body: { revision: rev, content: '1.2.3.4\n# hi\n' } });
    check('PUT ip-allowlist updates file and revision', r.json?.ret === 0 && r.json?.file?.activeCount === 1 && r.json?.file?.revision !== rev, r.text);
    const rev2 = r.json?.file?.revision;
    r = await req('PUT', '/api/ip-allowlist/file', { body: { revision: rev, content: '5.6.7.8\n' } });
    check('PUT ip-allowlist stale revision rejected', r.json?.ret === 1 && r.json?.code === 'file_changed', r.text);
    r = await req('GET', '/api/ip-allowlist');
    check('GET ip-allowlist reflects active IP', r.json?.ips?.length === 1 && r.json.ips[0] === '1.2.3.4', r.text);
    r = await req('GET', '/api/ip-allowlist/file');
    check('ip-allowlist file keeps revision after stale write', r.json?.file?.revision === rev2 && r.json?.file?.content === '1.2.3.4\n# hi\n', r.text);

    r = await req('GET', '/api/firewall/status');
    check('GET firewall status unavailable shape', r.json?.ret === 0 && r.json?.status?.state === 'unavailable' && r.json?.status?.backend === '', r.text);
    r = await req('POST', '/api/firewall/detect', { body: {} });
    check('POST firewall detect refreshes timestamp', r.json?.ret === 0 && typeof r.json?.status?.detectedAt === 'string', r.text);
    for (const path of ['/api/firewall/capabilities', '/api/firewall/demands', '/api/firewall/recovery', '/api/firewall/recovery/plans']) {
      r = await req('GET', path);
      check(`${path} explicit JSON unsupported 404`, r.status === 404 && r.json?.code === 'unsupported' && !isPlain404(r), r.text);
    }
    r = await req('POST', '/api/firewall/recovery/apply', { body: {} });
    check('/api/firewall/recovery/apply explicit JSON unsupported 404', r.status === 404 && r.json?.code === 'unsupported' && !isPlain404(r), r.text);
  }

  // H. Legacy manager extras, WOL, IPDB, iconlib.
  {
    let r = await req('GET', '/api/cron/lastlogs');
    check('GET cron lastlogs shape', r.json?.ret === 0 && Array.isArray(r.json?.lastLogs) && typeof r.json?.partial === 'boolean', r.text);
    for (const sub of ['ftpserver', 'webdav', 'storagemanagement']) {
      r = await req('GET', `/api/${sub}/lastlogs`);
      check(`GET /api/${sub}/lastlogs shape`, r.json?.ret === 0 && 'lastLogs' in r.json, r.text);
    }
    for (const sub of ['ftpserver', 'webdav']) {
      r = await req('GET', `/api/${sub}/ipv4list`);
      check(`GET /api/${sub}/ipv4list shape`, r.json?.ret === 0 && Array.isArray(r.json?.ipv4list), r.text);
    }
    r = await req('POST', '/api/storagemanagement/mountlistcheck', { body: [] });
    check('POST mountlistcheck empty list', r.json?.ret === 0, r.text);
    r = await req('POST', '/api/storagemanagement/mountlistcheck', { body: {} });
    check('POST mountlistcheck non-array bind error', r.status === 400 && r.json?.ret === 1 && String(r.json?.msg).includes('Bind error:json: cannot unmarshal object'), r.text);
    r = await req('POST', '/api/storagemanagement/mountlistcheck', { body: [{}] });
    check('POST mountlistcheck invalid entry reports index', r.json?.ret === 2 && String(r.json?.msg).includes('第 1 条'), r.text);
    r = await req('GET', '/api/storagemanagement/aliyunpan_auth_post/probe');
    check('GET aliyunpan auth callback explicit JSON', r.status === 200 && r.json && r.json.ret !== 0 && !isPlain404(r), r.text);
    r = await req('GET', '/api/stunrule/logs?key=abc');
    check('GET stunrule logs missing key item', r.json?.ret === 1 && String(r.json?.msg).includes('ItemNotFoundForKey abc'), r.text);

    r = await req('GET', '/api/wol/service');
    check('GET /api/wol/service returns empty 200', r.status === 200 && r.buf.length === 0, r.text);
    r = await req('PUT', '/api/wol/deviceorderadjustment', { body: [] });
    check('PUT wol deviceorderadjustment empty order', r.json?.ret === 0, r.text);
    r = await req('PUT', '/api/wol/deviceorderadjustment', { body: ['a'] });
    check('PUT wol deviceorderadjustment invalid order', r.json?.ret === 2 && String(r.json?.msg).includes('IllegalOperation'), r.text);
    r = await req('PUT', '/api/wol/deviceorderadjustment', { body: {} });
    check('PUT wol deviceorderadjustment non-array 400', r.status === 400 && r.json?.ret === 1, r.text);
    for (const method of ['GET', 'POST']) {
      r = await req(method, '/api/wol/device/shutdown?key=probe', method === 'POST' ? { body: {} } : {});
      check(`${method} wol device shutdown missing item`, r.json?.ret === 1 && String(r.json?.msg).includes('ItemNotFoundForKey'), r.text);
    }
    for (const p of ['/api/wol/quickcontrol', '/api/wol/quickcontrol/probe']) {
      r = await req('GET', p);
      check(`${p} explicit JSON unsupported 404`, r.status === 404 && r.json?.code === 'unsupported' && !isPlain404(r), r.text);
    }
    r = await req('GET', '/api/ipdb/download-tasks/probe');
    check('GET ipdb download task missing item', r.json?.ret === 1 && r.json?.code === 'task_not_found', r.text);
    r = await req('DELETE', '/api/ipdb/download-tasks/probe');
    check('DELETE ipdb download task missing item', r.json?.ret === 1 && r.json?.code === 'task_not_found', r.text);
    r = await req('GET', '/api/iconlib/sources/probe/enable/probe');
    check('GET iconlib invalid enable value structured error', r.status === 200 && r.json?.ret === 2 && r.json?.msg === 'IconSourceNotFound', r.text);
  }

  // I. Update API contracts (no external network/install side effects).
  {
    let r = await req('GET', '/api/update/status');
    check('GET /api/update/status shape', r.json?.ret === 0 && r.json?.upgrade === null && r.json?.error === '', r.text);
    r = await req('GET', '/api/update/cancel');
    check('GET /api/update/cancel ret 0', r.json?.ret === 0, r.text);
    r = await req('PUT', '/api/update/comfire', { body: {} });
    check('PUT /api/update/comfire without task rejects', r.json?.ret === 1 && r.json?.code === 'task_changed', r.text);
    r = await req('POST', '/api/update/download', { body: {} });
    check('POST /api/update/download rejects invalid URL', r.json?.ret === 1 && r.json?.code === 'invalid_url', r.text);
    r = await req('POST', '/api/update/download', { body: { url: 'http://127.0.0.1:1/lucky.bin' } });
    const taskId = r.json?.task?.id;
    check('POST /api/update/download creates pending task', r.json?.ret === 0 && typeof taskId === 'string' && r.json?.task?.state === 'pending' && r.json?.task?.host === '127.0.0.1:1', r.text);
    r = await req('PUT', '/api/update/comfire', { body: { taskId } });
    check('PUT /api/update/comfire confirms matching task', r.json?.ret === 0 && r.json?.task?.phase === 'confirmed', r.text);
    r = await req('DELETE', `/api/update/task/${encodeURIComponent(taskId)}`);
    check('DELETE /api/update/task/:id removes task', r.json?.ret === 0 && Array.isArray(r.json?.removed) && r.json.removed.includes(taskId), r.text);
    r = await req('PUT', '/api/update/comfire', { body: { taskId } });
    check('comfire after removal is task_changed', r.json?.ret === 1 && r.json?.code === 'task_changed', r.text);
    r = await req('POST', '/api/update/online/probe', { body: {} });
    check('POST online probe invalid source changed', r.json?.ret === 1 && r.json?.code === 'online_source_changed', r.text);
    r = await req('POST', '/api/update/online/catalog', { body: { sourceId: 'server-1' } });
    check('POST online catalog known source unavailable JSON', r.json?.ret === 1 && r.json?.code === 'online_unavailable', r.text);
    r = await req('POST', '/api/update/online/readme', { body: { sourceKey: 'server-2' } });
    check('POST online readme known source unavailable JSON', r.json?.ret === 1 && r.json?.code === 'online_unavailable', r.text);
    r = await req('GET', '/api/update/online/sources');
    check('GET online sources returns two sources', r.json?.ret === 0 && Array.isArray(r.json?.sources?.items) && r.json.sources.items.length === 2, r.text);
    r = await req('GET', '/api/update/storage');
    check('GET update storage returns volume estimates', r.json?.ret === 0 && r.json?.storage?.estimated === true && Array.isArray(r.json?.storage?.volumes) && r.json.storage.volumes.length >= 1 &&
      typeof r.json.storage.volumes[0].availableBytes === 'number', r.text);
    r = await req('POST', '/api/update', { body: {} });
    check('POST /api/update non-multipart structured upload_failed', r.json?.ret === 1 && r.json?.code === 'upload_failed', r.text);
    const upload = new FormData();
    upload.append('file', new Blob(['dummy-update']), 'lucky.bin');
    r = await req('POST', '/api/update', { body: upload });
    check('POST /api/update multipart creates upload task', r.json?.ret === 0 && r.json?.task?.kind === 'upload' && r.json?.task?.filename === 'lucky.bin', r.text);
    r = await req('GET', '/api/update/cancel');
    check('GET /api/update/cancel clears task', r.json?.ret === 0, r.text);
  }

  // J. Webservice extras + statistics contract + file-manager structured errors.
  {
    let r = await req('GET', '/api/webservice/lastlogs');
    check('GET webservice lastlogs shape', r.json?.ret === 0 && 'lastLogs' in r.json, r.text);
    r = await req('GET', '/api/webservice/tipinfo');
    check('GET webservice tipinfo initial needShow', r.json?.ret === 0 && r.json?.version === 2 && r.json?.needShow === true, r.text);
    r = await req('PUT', '/api/webservice/tipread');
    check('PUT webservice tipread ret 0', r.json?.ret === 0, r.text);
    r = await req('GET', '/api/webservice/tipinfo');
    check('GET webservice tipinfo after read needShow false', r.json?.needShow === false, r.text);
    for (const method of ['GET', 'PUT']) {
      r = await req(method, '/api/webservice/human-verification', method === 'PUT' ? { body: {} } : {});
      check(`${method} human-verification explicit JSON unsupported 404`, r.status === 404 && r.json?.code === 'unsupported' && !isPlain404(r), r.text);
    }
    for (const p of ['/api/webservice/openapi/webservice/update', '/api/webservice/openapi/webseivce/update']) {
      r = await req('PUT', p, { body: {} });
      check(`${p} explicit JSON unsupported 404`, r.status === 404 && r.json?.code === 'unsupported' && !isPlain404(r), r.text);
    }

    r = await req('GET', '/api/webservice/statistics/capabilities');
    check('GET stats capabilities contract', r.json?.ret === 0 && r.json?.capabilities?.contractVersion === 'webstats-contract-v1' &&
      r.json?.capabilities?.retention?.dayDays === 730 && Array.isArray(r.json?.capabilities?.metrics), r.text.slice(0, 250));
    r = await req('GET', '/api/webservice/statistics/realtime');
    check('GET stats realtime shape', r.json?.ret === 0 && typeof r.json?.servedAt === 'number' && r.json?.meta && r.json?.settings?.StorageMode === 'memory', r.text.slice(0, 250));
    r = await req('GET', '/api/webservice/statistics/daily');
    check('GET stats daily 7 days Asia/Shanghai', r.json?.ret === 0 && Array.isArray(r.json?.days) && r.json.days.length === 7 && r.json?.timeZone === 'Asia/Shanghai' && typeof r.json?.quality === 'object', r.text.slice(0, 250));
    r = await req('GET', '/api/webservice/statistics/daily/insights?date=2026-01-02');
    check('GET stats daily insights', r.json?.ret === 0 && r.json?.date === '2026-01-02' && typeof r.json?.insights === 'object', r.text.slice(0, 250));
    r = await req('GET', '/api/webservice/statistics/daily/subnet-details');
    check('GET stats subnet-details invalid 400', r.status === 400 && r.json?.ret === -1, r.text);
    r = await req('GET', '/api/webservice/statistics/connections/history');
    check('GET stats connections history', r.json?.ret === 0 && Array.isArray(r.json?.points), r.text);
    r = await req('GET', '/api/webservice/statistics/connections/realtime');
    check('GET stats connections realtime', r.json?.ret === 0 && Array.isArray(r.json?.snapshot?.items), r.text);
    r = await req('GET', '/api/webservice/statistics/connections/summary');
    check('GET stats connections summary', r.json?.ret === 0 && typeof r.json?.summary?.timestamp === 'number', r.text);
    r = await req('POST', '/api/webservice/statistics/clock/confirm', { body: {} });
    check('POST stats clock confirm missing fields rejected', r.json?.ret === -1 && r.json?.msg === 'invalid time confirmation', r.text);
    r = await req('POST', '/api/webservice/statistics/clock/confirm', { body: { confirmedAt: Date.now() } });
    check('POST stats clock confirm accepted', r.json?.ret === 0 && r.json?.meta, r.text);
    r = await req('GET', '/api/webservice/statistics/events');
    check('GET stats events list', r.json?.ret === 0 && Array.isArray(r.json?.list) && r.json?.total === 0, r.text);
    r = await req('GET', '/api/webservice/statistics/events/probe');
    check('GET stats event invalid ID', r.json?.ret === 1 && r.json?.msg === 'invalid request ID', r.text);
    r = await req('GET', '/api/webservice/statistics/events/0123456789abcdef');
    check('GET stats event valid-format missing ID', r.json?.ret === 1 && r.json?.msg === 'event not found', r.text);
    r = await req('GET', '/api/webservice/statistics/geo/aggregate');
    check('GET stats geo aggregate', r.json?.ret === 0 && Array.isArray(r.json?.page?.items), r.text);
    r = await req('POST', '/api/webservice/statistics/geo/rebuild', { body: {} });
    check('POST stats geo rebuild unavailable cleanly', r.json?.ret === 1, r.text);
    r = await req('GET', '/api/webservice/statistics/geo/rebuild/status');
    check('GET stats geo rebuild status idle', r.json?.ret === 1 && r.json?.status?.state === 'idle', r.text);
    r = await req('POST', '/api/webservice/statistics/geo/rebuild/cancel', { body: {} });
    check('POST stats geo rebuild cancel cleanly', r.json?.ret === 1, r.text);
    r = await req('GET', '/api/webservice/statistics/history');
    check('GET stats history', r.json?.ret === 0 && Array.isArray(r.json?.points), r.text);
    r = await req('GET', '/api/webservice/statistics/import/status');
    check('GET stats import status', r.json?.ret === 0 && r.json?.status?.state === 'idle', r.text);
    r = await req('GET', '/api/webservice/statistics/ip-info-refresh');
    check('GET stats ip-info-refresh status', r.json?.ret === 1 && r.json?.status?.state === 'idle', r.text);
    r = await req('POST', '/api/webservice/statistics/ip-info-refresh', { body: {} });
    check('POST stats ip-info-refresh cleanly unavailable', r.json?.ret === 1, r.text);
    r = await req('POST', '/api/webservice/statistics/ip-info-refresh/cancel', { body: {} });
    check('POST stats ip-info-refresh cancel cleanly', r.json?.ret === 1, r.text);
    r = await req('GET', '/api/webservice/statistics/ip-profile?ip=1.2.3.4');
    check('GET stats ip-profile storeClosed', r.json?.ret === 0 && r.json?.ip === '1.2.3.4' && r.json?.accessStatus?.code === 'storeClosed', r.text);
    r = await req('GET', '/api/webservice/statistics/rankings');
    check('GET stats rankings', r.json?.ret === 0 && Array.isArray(r.json?.items), r.text);
    r = await req('GET', '/api/webservice/statistics/recent-ips');
    check('GET stats recent-ips', r.json?.ret === 0 && Array.isArray(r.json?.items) && typeof r.json?.total === 'number', r.text);
    r = await req('GET', '/api/webservice/statistics/recent-ips/visits');
    check('GET stats recent-ips visits missing ip', r.json?.ret === 1 && r.json?.msg === "ip can't empty", r.text);
    r = await req('GET', '/api/webservice/statistics/recent-ips/visits?ip=1.2.3.4');
    check('GET stats recent-ips visits with ip', r.json?.ret === 0 && Array.isArray(r.json?.items), r.text);
    r = await req('GET', '/api/webservice/statistics/scopes/summary');
    check('GET stats scopes summary', r.json?.ret === 0 && Array.isArray(r.json?.rules) && Array.isArray(r.json?.subrules), r.text);
    r = await req('GET', '/api/webservice/statistics/sites');
    check('GET stats sites', r.json?.ret === 0 && Array.isArray(r.json?.items), r.text);
    r = await req('GET', '/api/webservice/statistics/waf/events');
    check('GET stats waf events', r.json?.ret === 0 && Array.isArray(r.json?.list), r.text);
    r = await req('PUT', '/api/webservice/statistics/waf/events/probe/disposition', { body: {} });
    check('PUT stats waf disposition invalid ID', r.json?.ret === 1 && r.json?.msg === 'invalid request ID', r.text);
    r = await req('GET', '/api/webservice/statistics/waf/events/probe/export');
    check('GET stats waf export invalid ID', r.json?.ret === 1 && r.json?.msg === 'invalid request ID', r.text);
    r = await req('GET', '/api/webservice/statistics/waf/live');
    check('GET stats waf live reset baseline', r.json?.ret === 0 && r.json?.activity?.reset === true && Array.isArray(r.json?.activity?.upsert), r.text);
    r = await req('GET', '/api/webservice/statistics/waf/summary');
    check('GET stats waf summary', r.json?.ret === 0 && r.json?.summary, r.text);
    r = await req('GET', '/api/webservice/statistics/waf/transactions');
    check('GET stats waf transactions invalid query 400', r.status === 400 && r.json?.code === 'invalidTransactionQuery', r.text);
    r = await req('GET', '/api/webservice/statistics/waf/transactions/probe/evidence');
    check('GET stats waf evidence invalid query 400', r.status === 400 && r.json?.code === 'invalidTransactionQuery', r.text);
    r = await req('GET', '/api/webservice/statistics/diagnosis');
    check('GET stats diagnosis requires range 400', r.status === 400 && r.json?.code === 'invalidDiagnosisQuery', r.text);
    r = await req('GET', '/api/webservice/statistics/diagnosis?start=1&end=2');
    check('GET stats diagnosis with range returns issues', r.json?.ret === 0 && Array.isArray(r.json?.diagnosis?.issues), r.text);

    r = await req('PUT', '/api/webservice/probe/probe/backend-pool', { body: {} });
    check('PUT backend-pool invalid body rejects', r.json?.ret === 1 && r.json?.msg === 'InvalidBackendPoolUpdate', r.text);
    r = await req('GET', '/api/webservice/probe/probe/downloadfolder/probe');
    check('GET downloadfolder invalid mountIndex 400', r.status === 400 && r.json?.ret === 2 && r.json?.msg === 'Invalid mountIndex', r.text);
    for (const method of ['GET', 'POST', 'PUT']) {
      r = await req(method, '/api/webservice/probe/probe/files/probe', method === 'GET' ? {} : { body: {} });
      check(`${method} webservice file route structured not_found`, r.status === 404 && r.json?.code === 'not_found' && !isPlain404(r), r.text);
    }
    r = await req('POST', '/api/webservice/probe/probe/files/probe/archive', { body: {} });
    check('POST webservice archive structured not_found', r.status === 404 && r.json?.code === 'not_found' && !isPlain404(r), r.text);
    r = await req('POST', '/api/webservice/probe/probe/updatefolder/upload', { body: {} });
    check('POST updatefolder upload explicit mount error', r.json?.ret === 5 && r.json?.msg === 'MountIndexOutOfRange', r.text);
    r = await req('POST', '/api/webservice/probe/probe/updatefolder/confirm', { body: { tempId: 'probe' } });
    check('POST updatefolder confirm expired temp id', r.json?.ret === 2 && r.json?.msg === 'TempInfoNotFoundOrExpired', r.text);
    r = await req('DELETE', '/api/webservice/probe/probe/updatefolder/cancel/probe');
    check('DELETE updatefolder cancel ret 0', r.json?.ret === 0, r.text);
  }

  // K. NAT detect WebSocket temp-ticket flow.
  {
    let r = await req('POST', '/api/temp-access-tickets', { body: { method: 'GET', path: '/api/natdetect/ws', query: { server: 'stun.miwifi.com:3478' } } });
    const ticket = r.json?.ticket;
    check('POST temp-access-tickets issues natdetect ticket', r.json?.ret === 0 && typeof ticket === 'string' && ticket.length > 10 && r.json?.ticketParam === 'Lucky-Temp-Access-Ticket', r.text);
    const ws = await natDetectWs(ticket);
    check('NAT detect WebSocket streams log + final frames', ws.frames.length >= 2 && typeof ws.frames[0]?.log === 'string' &&
      ws.frames[0].log.includes('stun.miwifi.com:3478') && ws.frames[1]?.server === 'stun.miwifi.com:3478' &&
      ws.frames[1]?.display?.result === 'Unknown' && Array.isArray(ws.frames[1]?.warnings), JSON.stringify(ws).slice(0, 400));
    r = await req('GET', `/api/natdetect/ws?Lucky-Temp-Access-Ticket=${encodeURIComponent(ticket)}`);
    check('NAT detect ticket is single-use', r.json?.ret === -1 && r.json?.msg === 'login invalid', r.text);
  }

  await stopServer();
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
console.log(`\nRESTORED-GO G25 E2E RESULT: ${passed} passed, ${failed} failed`);
if (failed) { for (const f of failures) console.log(' - ' + f); process.exit(1); }
process.exit(0);
