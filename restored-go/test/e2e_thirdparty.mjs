// Dedicated restored-go G19 thirdPartyAuthManager E2E: config validation,
// account CRUD/masking, OAuth relay tmpcode/status/userinfo/login, 2FA,
// SafeURL gating, OIDC sync endpoints, logs and persistence.
import { spawn, spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';

const ROOT = path.resolve(import.meta.dirname, '..');
const BIN = process.env.RESTORED_GO_BIN || path.join(ROOT, 'bin/lucky-restored');
const WEB = process.env.RESTORED_GO_WEB || '/workspace/lucky-official/site';
const HTTP_PORT = Number(process.env.E2E_PORT || 19081);
const HTTPS_PORT = HTTP_PORT + 1;
const FIXTURE_PORT = 29081;
const PASSWORD = 'e2e-tpa-pass-123';
const BASE = `http://127.0.0.1:${HTTP_PORT}`;
const SAFE_BASE = `${BASE}/s1`;
const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'restored-go-thirdparty-'));
const dataDir = path.join(tmpRoot, 'data');
fs.mkdirSync(dataDir, { recursive: true });

let proc = null, serverLog = '', passed = 0, failed = 0;
const failures = [];
function check(name, cond, extra = '') {
  if (cond) { passed++; console.log(`  ok  ${name}`); }
  else { failed++; failures.push(`${name}${extra ? ': ' + extra : ''}`); console.log(`FAIL  ${name}${extra ? ': ' + extra : ''}`); }
}
const sleep = ms => new Promise(r => setTimeout(r, ms));
const enc = s => encodeURIComponent(s);

function encodeLkcf(obj) {
  const plain = Buffer.from(JSON.stringify(obj));
  const key = crypto.randomBytes(32), nonce = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', key, nonce);
  const sealed = Buffer.concat([c.update(plain), c.final(), c.getAuthTag()]);
  const payload = Buffer.concat([key, nonce, sealed]);
  const hdr = Buffer.alloc(24);
  hdr.write('LKCF', 0, 'latin1'); hdr[4] = 2; hdr[5] = 1; hdr[6] = 0;
  hdr.writeUInt32BE(payload.length, 8); hdr.writeUInt32BE(plain.length, 12);
  let crc = 0;
  for (const b of hdr.subarray(0, 16)) {
    crc ^= b << 8;
    for (let i = 0; i < 8; i++) crc = (crc & 0x8000) ? ((crc << 1) ^ 0x1021) & 0xffff : (crc << 1) & 0xffff;
  }
  hdr.writeUInt16BE(crc, 16);
  let x = 0xffffffff;
  for (const b of payload) { x ^= b; for (let i = 0; i < 8; i++) x = (x & 1) ? (0xedb88320 ^ (x >>> 1)) : (x >>> 1); }
  hdr.writeUInt32BE((x ^ 0xffffffff) >>> 0, 18);
  const content = Buffer.concat([hdr, payload]);
  const backup = Buffer.alloc(256);
  content.copy(backup, 0, 0, Math.min(256, content.length));
  return Buffer.concat([content, backup]);
}
function decryptLkcf(buf) {
  const payloadLen = buf.readUInt32BE(8);
  const payload = buf.subarray(24, 24 + payloadLen);
  const key = payload.subarray(0, 32), nonce = payload.subarray(32, 44), ct = payload.subarray(44);
  const d = crypto.createDecipheriv('aes-256-gcm', key, nonce);
  d.setAuthTag(ct.subarray(ct.length - 16));
  const body = Buffer.concat([d.update(ct.subarray(0, ct.length - 16)), d.final()]);
  return JSON.parse(body.toString('utf8'));
}

// ---- local HTTPS OAuth relay fixture ----
const certPath = path.join(tmpRoot, 'fixture-cert.pem');
const keyPath = path.join(tmpRoot, 'fixture-key.pem');
{
  const r = spawnSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', keyPath, '-out', certPath, '-days', '2', '-subj', '/CN=127.0.0.1', '-addext', 'subjectAltName=IP:127.0.0.1,DNS:localhost'], { encoding: 'utf8' });
  if (r.status !== 0) throw new Error('openssl cert generation failed: ' + r.stderr);
}
const relaySecret = Buffer.from('replace-with-32-byte-secret----------------');
function encryptFrame(obj) {
  const pt = Buffer.from(typeof obj === 'string' ? obj : JSON.stringify(obj));
  const nonce = crypto.randomBytes(12);
  const key = crypto.createHmac('sha256', nonce).update(relaySecret).digest();
  const c = crypto.createCipheriv('aes-256-gcm', key, nonce);
  const ct = Buffer.concat([c.update(pt), c.final()]);
  const tag = c.getAuthTag();
  return Buffer.concat([Buffer.from([1]), nonce, ct, tag]);
}
function decryptFrame(buf) {
  if (buf.length < 29 || buf[0] !== 1) throw new Error('bad frame');
  const nonce = buf.subarray(1, 13);
  const key = crypto.createHmac('sha256', nonce).update(relaySecret).digest();
  const d = crypto.createDecipheriv('aes-256-gcm', key, nonce);
  const ct = buf.subarray(13);
  d.setAuthTag(ct.subarray(ct.length - 16));
  const pt = Buffer.concat([d.update(ct.subarray(0, ct.length - 16)), d.final()]);
  return JSON.parse(pt.toString('utf8'));
}
let fixtureMode = 'success'; // success | createRet5 | createMsg | statusPending | statusAuth | statusTerminal | statusRet5 | userInfo | http418 | badFrame | altUserInfo
let fixtureAuth = false, fixtureTerminal = false, fixtureUserInfo = { ID: '1001', Name: 'Bob', Avatar: 'http://av', EMail: 'bob@example.com', Phone: '13800000000', RefreshToken: 'rtok', AccessToken: 'atok' };
const fixtureRequests = [];
let fixtureUnexpected = 0;
const HTTPS = https.createServer({ key: fs.readFileSync(keyPath), cert: fs.readFileSync(certPath) }, (req, res) => {
  const chunks = [];
  req.on('data', c => chunks.push(c));
  req.on('end', () => {
    const raw = Buffer.concat(chunks);
    let parsed = null;
    try { parsed = decryptFrame(raw); } catch { fixtureUnexpected++; res.writeHead(400); res.end('bad frame'); return; }
    fixtureRequests.push({ method: req.method, url: req.url, path: parsed });
    if (fixtureMode === 'http418') { res.writeHead(418); res.end('teapot'); return; }
    if (fixtureMode === 'badFrame') { res.writeHead(200, { 'Content-Type': 'application/octet-stream' }); res.end(Buffer.from('not-a-frame')); return; }
    let obj;
    if (parsed.action === 'CreateTmpCode') {
      if (fixtureMode === 'createRet5') obj = { ret: 5, success: false, msg: 'boom' };
      else if (fixtureMode === 'createEmptyCode') obj = { ret: 0, success: true, tmpCode: '' };
      else obj = { ret: 0, success: true, tmpCode: `lucky666_${(parsed.authType || 'x').toUpperCase()}` };
    } else if (parsed.action === 'GetTmpCode') {
      if (parsed.statusOnly) {
        if (fixtureMode === 'statusAuth') obj = { ret: 0, auth: true };
        else if (fixtureMode === 'statusTerminal') obj = { ret: 0, auth: false, terminal: true };
        else if (fixtureMode === 'statusRet5') obj = { ret: 5 };
        else obj = { ret: 0, auth: false };
      } else {
        if (fixtureMode === 'altUserInfo') obj = { ret: 0, success: true, userInfo: { id: '2002', name: 'Alice' } };
        else if (fixtureMode === 'userInfoRet') obj = { ret: 3, msg: 'nope' };
        else obj = { ret: 0, success: true, userInfo: fixtureUserInfo };
      }
    } else if (parsed.action === 'DeleteTmpCode') {
      obj = { ret: 0, success: true };
    } else {
      obj = { ret: 1, msg: 'unknown action' };
    }
    const frame = encryptFrame(obj);
    res.writeHead(200, { 'Content-Type': 'application/octet-stream' });
    res.end(frame);
  });
});
await new Promise((resolve, reject) => HTTPS.listen(FIXTURE_PORT, '127.0.0.1', resolve).once('error', reject));
const FIXTURE_URL = `https://127.0.0.1:${FIXTURE_PORT}/oauth`;

async function start() {
  proc = spawn(BIN, ['-port', String(HTTP_PORT), '-https-port', String(HTTPS_PORT), '-cd', dataDir, '-web', WEB], {
    cwd: ROOT, env: { ...process.env, LUCKY_ADMIN_PASSWORD: PASSWORD, SSL_CERT_FILE: certPath }, stdio: ['ignore', 'pipe', 'pipe'],
  });
  proc.stdout.on('data', d => serverLog += d);
  proc.stderr.on('data', d => serverLog += d);
  const startAt = Date.now();
  while (Date.now() - startAt < 15000) {
    try {
      const r = await fetch(BASE + '/LoginPageConfig');
      if (r.status === 200) return;
      const r2 = await fetch(SAFE_BASE + '/LoginPageConfig');
      if (r2.status === 200) return;
    } catch {}
    await sleep(120);
  }
  throw new Error('server did not start: ' + serverLog);
}
async function stop() {
  if (!proc) return;
  const p = proc; proc = null;
  try { p.kill('SIGKILL'); } catch {}
  await new Promise(r => { if (p.exitCode !== null || p.signalCode) return r(); p.once('exit', r); setTimeout(r, 1000); });
}
async function req(method, p, { token, body, rawBody, headers = {}, base = BASE } = {}) {
  const h = { ...headers };
  if (token) h['Lucky-Admin-Token'] = token;
  let b;
  if (rawBody !== undefined) { h['Content-Type'] = h['Content-Type'] || 'application/json'; b = rawBody; }
  else if (body !== undefined) { if (!h['Content-Type']) h['Content-Type'] = 'application/json'; b = JSON.stringify(body); }
  const r = await fetch(base + p, { method, headers: h, body: b });
  const text = await r.text();
  let json = null; try { json = JSON.parse(text); } catch {}
  return { status: r.status, text, json, headers: r.headers };
}
async function adminLogin(account, password, base = BASE) {
  const sess = crypto.randomBytes(32).toString('hex');
  const c = await (await fetch(base + '/api/login/challenge', { headers: { 'Lucky-Login-Session': sess } })).json();
  if (c.ret !== 0 || !c.publicKey) throw new Error('challenge failed: ' + JSON.stringify(c));
  const payload = JSON.stringify({ account, password, challengeId: c.challengeId, nonce: c.nonce, twoFA: '' });
  const ct = crypto.publicEncrypt({ key: c.publicKey, padding: crypto.constants.RSA_PKCS1_PADDING }, Buffer.from(payload)).toString('base64');
  const lj = await (await fetch(base + '/api/login', {
    method: 'POST', headers: { 'Content-Type': 'application/json', 'Lucky-Login-Session': sess },
    body: JSON.stringify({ challengeId: c.challengeId, cipherText: ct }),
  })).json();
  if (lj.ret !== 0) throw new Error('login failed: ' + JSON.stringify(lj));
  return lj;
}
function diTimestamp(ms = Date.now()) {
  const t = String(ms);
  const prefix = t.slice(0, -1);
  let sum = 0; for (const ch of prefix) sum += Number(ch);
  return prefix + String(sum % 8);
}
function b32(s) {
  const a = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'; let bits = 0, v = 0, out = [];
  for (const ch of s.toUpperCase().replace(/=+/g, '')) { v = (v << 5) | a.indexOf(ch); bits += 5; if (bits >= 8) { out.push((v >>> (bits - 8)) & 255); bits -= 8; } }
  return Buffer.from(out);
}
function totp(sec, digits = 6, step = 30, skew = 0) {
  const key = b32(sec);
  const ctr = Math.floor(Date.now() / 1000 / step) + skew;
  const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(ctr));
  const h = crypto.createHmac('sha1', key).update(b).digest();
  const o = h[h.length - 1] & 15;
  const n = ((h[o] & 127) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3];
  return String(n % 10 ** digits).padStart(digits, '0');
}
async function encryptOAuthPayload(payload, base = BASE) {
  const sess = crypto.randomBytes(32).toString('hex');
  const c = await (await fetch(base + '/api/login/challenge', { headers: { 'Lucky-Login-Session': sess } })).json();
  if (c.ret !== 0 || !c.publicKey) throw new Error('challenge failed: ' + JSON.stringify(c));
  const full = { challengeId: c.challengeId, nonce: c.nonce, ...payload };
  const ct = crypto.publicEncrypt({ key: c.publicKey, padding: crypto.constants.RSA_PKCS1_PADDING }, Buffer.from(JSON.stringify(full))).toString('base64');
  return { challengeId: c.challengeId, cipherText: ct, session: sess };
}
async function oauthLogin(payload, { base = BASE, ts, rawBody, headers = {} } = {}) {
  const e = await encryptOAuthPayload(payload, base);
  const q = ts === undefined ? '?_=' + diTimestamp() : (ts === null ? '' : '?_=' + ts);
  return req('POST', '/api/oauth/login' + q, {
    base, rawBody: rawBody !== undefined ? rawBody : JSON.stringify({ challengeId: e.challengeId, cipherText: e.cipherText }),
    headers: { 'Lucky-Login-Session': e.session, ...headers },
  });
}
const isKey16 = s => typeof s === 'string' && /^[A-Za-z0-9]{16}$/.test(s);
const validEmails = ['a@b.c', 'ab@c.de', 'abc@def.ghi', 'abcd@e.f', 'abcde@f.gh', 'a.b+c@d.e'];

let token = '';

try {
  await start();
  token = (await adminLogin('lucky', PASSWORD)).token;

  // ================= AUTH + ROUTING =================
  {
    let r = await req('GET', '/api/thirdPartyAuthManager/config');
    check('unauth tpa config login invalid', r.status === 200 && r.json?.ret === -1 && r.json?.msg === 'login invalid', r.text);
    r = await req('GET', '/api/oauth/status');
    check('public oauth status shape', r.status === 200 && r.json?.auth === false && r.json?.ret === 0, r.text);
    r = await req('GET', '/api/oauth/status?type=github&code=x');
    check('public oauth status with params shape', r.json?.auth === false && r.json?.ret === 0, r.text);
    r = await req('GET', '/api/oauth/userinfo?type=github&code=x');
    check('oauth userinfo requires admin auth', r.status === 200 && r.json?.ret === -1 && r.json?.msg === 'login invalid', r.text);
    r = await req('GET', '/api/oauth/tmpcode?type=github');
    check('tmpcode missing _ suspicious', r.json?.ret === 2 && r.json?.msg === '可疑请求', r.text);
    r = await req('GET', '/api/oauth/tmpcode?type=github&_=123');
    check('tmpcode short _ suspicious', r.json?.ret === 2 && r.json?.msg === '可疑请求', r.text);
    r = await req('GET', '/LoginPageConfig');
    check('LoginPageConfig initial shape', r.status === 200 && r.json?.ret === 0 && r.json?.accountRecovery?.available === false &&
      r.json?.nativePasskey?.available === false && r.json?.nativePasskey?.modulePresent === true &&
      r.json?.oauthcfg?.ThirdAuthLoginEnable === false && r.json?.oauthcfg?.ThirdAuthLoginSkipTwoFA === false &&
      r.json?.oauthcfg?.oauthOIDC === false && r.json?.oauthcfg?.NativePasskeyBridgeAvailable === false, r.text);
    check('LoginPageConfig cache-control no-store', r.headers.get('cache-control') === 'no-store', String(r.headers.get('cache-control')));
    r = await req('GET', '/lucky/LoginPageConfig');
    check('lucky LoginPageConfig 404', r.status === 404, String(r.status));
  }

  // ================= CONFIG DEFAULTS + VALIDATION =================
  let originalCfg;
  {
    let r = await req('GET', '/api/thirdPartyAuthManager/config', { token });
    const cfg = r.json?.config || {};
    originalCfg = cfg;
    check('config GET wrapper shape', r.status === 200 && r.json?.ret === 0 && !!r.json?.config, r.text);
    check('config fresh defaults', cfg.GithubRedirectURI === 'https://oauth2.lucky666.cn/github' && cfg.GithubClientID === 'Ov23livMHwaT6DaCbku8' &&
      cfg.GoogleRedirectURI === 'https://oauth2.lucky666.cn/google' && cfg.GoogleClientID === '877736815023-6r0h1hgmaagg5sladdsbrarqecs8ba4a.apps.googleusercontent.com' &&
      cfg.QQRedirectURI === 'https://oauth.lucky666.cn/qq' && cfg.QQClientID === '102812345' &&
      cfg.WeiboRedirectURI === 'https://oauth.lucky666.cn/weibo' && cfg.WeiboClientKey === '2042513299' &&
      cfg.OIDCRedirectURI === '' && cfg.OIDCClientID === '' && cfg.OIDCAuthorizationEndpoint === '' && cfg.NativePasskeyBridgeURI === '', JSON.stringify(cfg));
    check('config omits empty OIDCDisplayName and secrets', !('OIDCDisplayName' in cfg) && !('GithubClientSecret' in cfg) && !('OIDCClientSecret' in cfg), JSON.stringify(Object.keys(cfg)));

    // partial merge
    r = await req('PUT', '/api/thirdPartyAuthManager/config', { token, body: { GithubClientID: 'only' } });
    check('config PUT partial ret0', r.status === 200 && r.json?.ret === 0, r.text);
    r = await req('GET', '/api/thirdPartyAuthManager/config', { token });
    check('config partial merged with defaults', r.json?.config?.GithubClientID === 'only' && r.json?.config?.GoogleClientID === originalCfg.GoogleClientID, JSON.stringify(r.json?.config));

    // malformed bodies exact binding errors
    r = await req('PUT', '/api/thirdPartyAuthManager/config', { token, rawBody: 'null' });
    check('config PUT null ret0', r.status === 200 && r.json?.ret === 0, r.text);
    r = await req('PUT', '/api/thirdPartyAuthManager/config', { token, rawBody: '[]' });
    check('config PUT array 400 type error', r.status === 400 && r.json?.ret === 1 && r.json?.msg === 'json: cannot unmarshal array into Go value of type authprotocol.Config', r.text);
    r = await req('PUT', '/api/thirdPartyAuthManager/config', { token, rawBody: '{' });
    check('config PUT malformed 400 unexpected EOF', r.status === 400 && r.json?.msg === 'unexpected EOF', r.text);
    r = await req('PUT', '/api/thirdPartyAuthManager/config', { token, rawBody: '{"GithubClientID":123}' });
    check('config PUT number field error', r.status === 400 && r.json?.msg === 'json: cannot unmarshal number into Go struct field Config.GithubClientID of type string', r.text);

    // restore original
    r = await req('PUT', '/api/thirdPartyAuthManager/config', { token, body: originalCfg });
    check('config PUT full restore', r.json?.ret === 0, r.text);

    const cfgPut = async patch => req('PUT', '/api/thirdPartyAuthManager/config', { token, body: { ...originalCfg, ...patch } });
    const tests = [
      [{ GithubRedirectURI: 'http://x' }, 'Github RedirectURI must start with https://'],
      [{ GoogleRedirectURI: 'http://x' }, 'Google RedirectURI must start with https://'],
      [{ QQRedirectURI: 'http://x' }, 'QQ RedirectURI must start with https://'],
      [{ NativePasskeyBridgeURI: 'http://x' }, 'NativePasskeyBridgeURI must be an exact HTTPS origin'],
      [{ NativePasskeyBridgeURI: 'https://x/path' }, 'NativePasskeyBridgeURI must not contain a path, query, or fragment'],
      [{ NativePasskeyBridgeURI: 'https://x?q=1' }, 'NativePasskeyBridgeURI must not contain a path, query, or fragment'],
      [{ NativePasskeyBridgeURI: 'https://x#f' }, 'NativePasskeyBridgeURI must be an exact HTTPS origin'],
      [{ NativePasskeyBridgeURI: 'https://x:0' }, 'NativePasskeyBridgeURI must use a valid HTTPS port'],
      [{ NativePasskeyBridgeURI: 'https://x:65536' }, 'NativePasskeyBridgeURI must use a valid HTTPS port'],
      [{ NativePasskeyBridgeURI: 'https://x:abc' }, 'NativePasskeyBridgeURI must be an exact HTTPS origin'],
      [{ NativePasskeyBridgeURI: 'https://127.0.0.1:8443' }, 'NativePasskeyBridgeURI must use a concrete host'],
      [{ NativePasskeyBridgeURI: 'https://[::1]' }, 'NativePasskeyBridgeURI must use a concrete host'],
    ];
    for (const [patch, msg] of tests) {
      const rr = await cfgPut(patch);
      check('config validation ' + JSON.stringify(patch), rr.status === 200 && rr.json?.ret === 1 && rr.json?.msg === msg, rr.text);
    }
    let rr = await cfgPut({ GithubRedirectURI: 'http://a', GoogleRedirectURI: 'http://b', NativePasskeyBridgeURI: 'bad' });
    check('config validation bridge checked before providers', rr.json?.msg === 'NativePasskeyBridgeURI must be an exact HTTPS origin', rr.text);
    rr = await cfgPut({ GithubRedirectURI: ' http://a ', GoogleRedirectURI: 'http://b' });
    check('config validation github checked before google', rr.json?.msg === 'Github RedirectURI must start with https://', rr.text);
    rr = await cfgPut({ GoogleRedirectURI: ' http://b ', QQRedirectURI: 'http://c' });
    check('config validation google checked before qq', rr.json?.msg === 'Google RedirectURI must start with https://', rr.text);
    rr = await cfgPut({ WeiboRedirectURI: 'http://x', OIDCRedirectURI: 'http://y' });
    check('weibo and oidc redirect uris allow http', rr.json?.ret === 0, rr.text);
    await cfgPut({});

    const normCases = [
      ['https://Example.COM', 'https://example.com'],
      ['https://Example.COM:443/', 'https://example.com'],
      ['https://example.com:8443/', 'https://example.com:8443'],
      ['https://example.com.', 'https://example.com'],
      ['https://example.com:0443', 'https://example.com'],
      ['HTTPS://X', 'https://x'],
      ['https://localhost', 'https://localhost'],
      ['https://foo_bar', 'https://foo_bar'],
      ['https://x:1', 'https://x:1'],
    ];
    for (const [input, expected] of normCases) {
      rr = await cfgPut({ NativePasskeyBridgeURI: input });
      if (rr.json?.ret !== 0) { check('bridge normalize ' + input, false, rr.text); continue; }
      const g = await req('GET', '/api/thirdPartyAuthManager/config', { token });
      check('bridge normalize ' + input, g.json?.config?.NativePasskeyBridgeURI === expected, JSON.stringify(g.json?.config?.NativePasskeyBridgeURI));
    }
    await cfgPut({});

    // display name filter
    rr = await cfgPut({ OIDCDisplayName: 'A\u200BB\u2028C\u2029D\nE\tF' });
    let g = await req('GET', '/api/thirdPartyAuthManager/config', { token });
    check('OIDCDisplayName strips control/Cf/Zl/Zp', rr.json?.ret === 0 && g.json?.config?.OIDCDisplayName === 'ABCDEF', JSON.stringify(g.json?.config?.OIDCDisplayName));
    rr = await cfgPut({ OIDCDisplayName: 'あ'.repeat(30) });
    g = await req('GET', '/api/thirdPartyAuthManager/config', { token });
    check('OIDCDisplayName caps 79 bytes on rune boundary', g.json?.config?.OIDCDisplayName === 'あ'.repeat(26) && Buffer.byteLength(g.json.config.OIDCDisplayName) === 78, JSON.stringify(g.json?.config?.OIDCDisplayName));
    rr = await cfgPut({ OIDCDisplayName: '  \u200B  ' });
    g = await req('GET', '/api/thirdPartyAuthManager/config', { token });
    check('OIDCDisplayName empty omitted', !('OIDCDisplayName' in g.json.config), JSON.stringify(g.json?.config));
    rr = await cfgPut({ OIDCDisplayName: 'x'.repeat(79) + 'あ' });
    g = await req('GET', '/api/thirdPartyAuthManager/config', { token });
    check('OIDCDisplayName 79 bytes max', g.json.config.OIDCDisplayName === 'x'.repeat(79), Buffer.byteLength(g.json.config.OIDCDisplayName));
    await cfgPut({});
  }

  // ================= LIST CRUD / MASK / UPDATE / ORDER =================
  {
    let r = await req('GET', '/api/thirdPartyAuthManager/list', { token });
    check('empty list is null', r.json?.ret === 0 && r.json?.list === null, r.text);
    r = await req('POST', '/api/thirdPartyAuthManager/list', { token, body: {} });
    check('add empty IDCannotBeEmpty ret2', r.status === 200 && r.json?.ret === 2 && r.json?.msg === 'IDCannotBeEmpty', r.text);
    r = await req('POST', '/api/thirdPartyAuthManager/list', { token, body: { Type: 'github' } });
    check('add empty IDCannotBeEmpty (type only)', r.json?.ret === 2 && r.json?.msg === 'IDCannotBeEmpty', r.text);
    r = await req('POST', '/api/thirdPartyAuthManager/list', { token, body: { ID: 'x' } });
    check('add empty TypeCannotBeEmpty', r.json?.msg === 'TypeCannotBeEmpty', r.text);
    r = await req('POST', '/api/thirdPartyAuthManager/list', { token, rawBody: '[]' });
    check('add array 400 type error', r.status === 400 && r.json?.msg === 'json: cannot unmarshal array into Go value of type authprotocol.AuthUser', r.text);
    r = await req('POST', '/api/thirdPartyAuthManager/list', { token, body: { Type: 'github', ID: 'id1', LocalPasskey: true } });
    check('add bool LocalPasskey binding error', r.status === 400 && r.json?.msg === 'json: cannot unmarshal bool into Go struct field AuthUser.LocalPasskey of type authprotocol.LocalPasskeyIdentity', r.text);
    r = await req('POST', '/api/thirdPartyAuthManager/list', { token, body: { Type: 'local', ID: 'loc1', LocalPasskey: {} } });
    check('add local passkey needs native API', r.json?.ret === 2 && r.json?.msg === 'LocalPasskeyUsersRequireNativePasskeyAPI', r.text);
    r = await req('POST', '/api/thirdPartyAuthManager/list', { token, body: { Type: 'github', ID: 'loc2', LocalPasskey: { Handle: 'h' } } });
    check('add github with LocalPasskey rejected', r.json?.msg === 'LocalPasskeyUsersRequireNativePasskeyAPI', r.text);

    // whitespace trim + mask
    r = await req('POST', '/api/thirdPartyAuthManager/list', { token, body: { Type: '  github  ', ID: ' id1 ', Key: '  mykey  ', Remark: '  R  ', Name: '  N  ', Avatar: '  A  ', EMail: 'a@b.c', Phone: ' 123456 ', TwoFAKey: '  tfa  ', Enable: true } });
    check('add trims type/id/key and returns key', r.json?.ret === 0 && r.json?.key === 'mykey', r.text);
    r = await req('GET', '/api/thirdPartyAuthManager/list/mykey', { token });
    const u = r.json?.authUser;
    check('detail shape/masking exact', r.json?.ret === 0 && u.Key === 'mykey' && u.Enable === true && u.Remark === '  R  ' && u.Name === '  N  ' &&
      u.Avatar === '  A  ' && u.Type === 'github' && u.ID === 'i*1' && u.EMail === 'a***@b.c' && u.Phone === ' 12****456 ' &&
      u.HasTwoFA === true && u.TwoFAKey === '******' && u.IsNew === false && u.LocalPasskey === false && u.PasskeyCredentialCount === 0 &&
      u.CreateTime === 0 && u.UpdateTime === 0, JSON.stringify(u));
    r = await req('GET', '/api/thirdPartyAuthManager/list/mykey/', { token });
    check('detail trailing slash', r.json?.authUser?.Key === 'mykey', r.text);
    r = await req('GET', '/api/thirdPartyAuthManager/list', { token });
    const row = r.json?.list?.find(x => x.Key === 'mykey');
    check('list row shape', row && row.EnabledCredentialCount === 0 && row.PasskeyCredentialCount === 0 && row.HasTwoFA === true && row.EMail === 'a***@b.c', JSON.stringify(row));

    // duplicate checks
    r = await req('POST', '/api/thirdPartyAuthManager/list', { token, body: { Type: 'github', ID: 'id2', Key: 'mykey' } });
    check('duplicate key error', r.json?.ret === 2 && r.json?.msg === 'ItemExistsForKey mykey', r.text);
    r = await req('POST', '/api/thirdPartyAuthManager/list', { token, body: { Type: 'github', ID: 'id1' } });
    check('duplicate type+id error', r.json?.ret === 2 && r.json?.msg === 'SameTypeIDAlreadyExists', r.text);

    // option route
    for (const [op, expected] of [['false', false], ['1', false], ['true', true], ['true/', true], ['0', true]]) {
      const rr = await req('GET', '/api/thirdPartyAuthManager/list/mykey/' + op, { token });
      check('option ' + op + ' ret0', rr.json?.ret === 0, rr.text);
      const d = await req('GET', '/api/thirdPartyAuthManager/list/mykey', { token });
      check('option ' + op + ' enable=' + expected, d.json?.authUser?.Enable === expected, JSON.stringify(d.json?.authUser));
    }
    r = await req('GET', '/api/thirdPartyAuthManager/list/nope', { token });
    check('detail missing ret1', r.json?.ret === 1 && r.json?.msg === 'ItemNotFoundForKey nope', r.text);
    r = await req('GET', '/api/thirdPartyAuthManager/list/nope/true', { token });
    check('option missing ret1', r.json?.ret === 1 && r.json?.msg === 'ItemNotFoundForKey nope', r.text);
    r = await req('DELETE', '/api/thirdPartyAuthManager/list/nope', { token });
    check('delete missing ret1', r.json?.ret === 1 && r.json?.msg === 'ItemNotFoundForKey nope', r.text);
    r = await req('GET', '/api/thirdPartyAuthManager/list/mykey/extra/more', { token });
    check('extra list path 404', r.status === 404, r.status + ' ' + r.text);

    // update isolation
    r = await req('PUT', '/api/thirdPartyAuthManager/list', { token, body: { Enable: true } });
    check('PUT list missing Key binding error', r.status === 400 && r.json?.msg === "Key: 'Key' Error:Field validation for 'Key' failed on the 'required' tag", r.text);
    r = await req('PUT', '/api/thirdPartyAuthManager/list', { token, body: { Key: 'nope', Remark: 'x' } });
    check('PUT list missing key ret1', r.json?.ret === 1 && r.json?.msg === 'ItemNotFoundForKey nope', r.text);
    r = await req('PUT', '/api/thirdPartyAuthManager/list', { token, body: { Key: 'mykey', Remark: 'only-remark' } });
    check('PUT list remark-only success', r.json?.ret === 0 && r.json?.key === 'mykey', r.text);
    r = await req('GET', '/api/thirdPartyAuthManager/list/mykey', { token });
    check('PUT remark-only resets Enable/TwoFAKey, preserves others', r.json?.authUser?.Remark === 'only-remark' && r.json?.authUser?.Enable === false &&
      r.json?.authUser?.HasTwoFA === false && r.json?.authUser?.TwoFAKey === '' && r.json?.authUser?.Name === '  N  ' &&
      r.json?.authUser?.ID === 'i*1' && r.json?.authUser?.Type === 'github' && r.json?.authUser?.UpdateTime === 0, JSON.stringify(r.json?.authUser));
    r = await req('PUT', '/api/thirdPartyAuthManager/list', { token, body: { Key: 'mykey', Remark: 'x', Enable: true, ID: 'newid', Type: 'google', Name: 'newN', EMail: 'z@y.x', Phone: '999', Avatar: 'newA', TwoFAKey: ' tfa2 ' } });
    check('PUT list full fields success', r.json?.ret === 0, r.text);
    r = await req('GET', '/api/thirdPartyAuthManager/list/mykey', { token });
    check('PUT ignores ID/Type/Name/Email/Phone/Avatar', r.json?.authUser?.ID === 'i*1' && r.json?.authUser?.Type === 'github' &&
      r.json?.authUser?.Name === '  N  ' && r.json?.authUser?.EMail === 'a***@b.c' && r.json?.authUser?.Phone === ' 12****456 ' &&
      r.json?.authUser?.Avatar === '  A  ' && r.json?.authUser?.HasTwoFA === true && r.json?.authUser?.Enable === true, JSON.stringify(r.json?.authUser));
    await req('PUT', '/api/thirdPartyAuthManager/list', { token, body: { Key: 'mykey', Remark: 'x', Enable: true, TwoFAKey: '******' } });
    r = await req('GET', '/api/thirdPartyAuthManager/list/mykey', { token });
    check('PUT ****** keeps existing TwoFAKey', r.json?.authUser?.HasTwoFA === true && r.json?.authUser?.TwoFAKey === '******', JSON.stringify(r.json?.authUser));
    await req('PUT', '/api/thirdPartyAuthManager/list', { token, body: { Key: 'mykey', Remark: 'x', Enable: true, TwoFAKey: '' } });
    r = await req('GET', '/api/thirdPartyAuthManager/list/mykey', { token });
    check('PUT empty TwoFAKey clears it', r.json?.authUser?.HasTwoFA === false && r.json?.authUser?.TwoFAKey === '', JSON.stringify(r.json?.authUser));
    r = await req('DELETE', '/api/thirdPartyAuthManager/list/mykey', { token });
    check('delete success ret0', r.json?.ret === 0, r.text);

    // max five users + masking edge cases
    const ids = ['a', 'ab', 'abc', 'abcd', 'abcde', 'abcdef', 'abcdefg'];
    const added = [];
    for (let i = 0; i < 5; i++) {
      const rr = await req('POST', '/api/thirdPartyAuthManager/list', {
        token, body: { Type: 'github', ID: ids[i], Key: 'k' + i, Enable: true, EMail: validEmails[i], Phone: ['1', '12', '123', '1234', '12345678'][i] },
      });
      if (rr.json?.ret === 0) added.push({ key: rr.json.key, id: rr.json?.key });
      check('add mask user ' + ids[i], rr.json?.ret === 0 && rr.json?.key === 'k' + i, rr.text);
    }
    r = await req('POST', '/api/thirdPartyAuthManager/list', { token, body: { Type: 'github', ID: ids[5] } });
    check('sixth user OnlySupportFiveUsers ret2', r.json?.ret === 2 && r.json?.msg === 'OnlySupportFiveUsers', r.text);
    r = await req('GET', '/api/thirdPartyAuthManager/list', { token });
    const expected = [
      ['a*', 'a***@b.c', '1***'],
      ['a*', 'a***@c.de', '12***'],
      ['a*c', 'a***c@def.ghi', '123***'],
      ['a**d', 'a***d@e.f', '123*'],
      ['a***e', 'a***e@f.gh', '123****5678'],
    ];
    const rows = r.json?.list || [];
    for (let i = 0; i < 5; i++) {
      const row = rows.find(x => x.Key === 'k' + i);
      check('mask case ' + i, row && row.ID === expected[i][0] && row.EMail === expected[i][1] && row.Phone === expected[i][2], JSON.stringify(row));
    }
    // unicode byte-based masking
    await req('DELETE', '/api/thirdPartyAuthManager/list/k0', { token });
    r = await req('POST', '/api/thirdPartyAuthManager/list', { token, body: { Type: 'github', ID: 'ééééé', Key: 'uni', EMail: 'ééé@x.com', Phone: 'éééé' } });
    check('add unicode mask user', r.json?.ret === 0, r.text);
    let ur = await req('GET', '/api/thirdPartyAuthManager/list/uni', { token });
    check('byte based unicode masking', ur.json?.authUser?.ID === 'é\uFFFD***\uFFFDé' && ur.json?.authUser?.EMail === 'Ã***©@x.com' && ur.json?.authUser?.Phone === 'é\uFFFD****éé', JSON.stringify(ur.json?.authUser));

    // order adjustment
    r = await req('PUT', '/api/thirdPartyAuthManager/orderadjustment', { token, rawBody: '[1,2]' });
    check('orderadjustment number 400 message', r.status === 400 && r.json?.msg === 'json: cannot unmarshal number into .0 of type string', r.text);
    // currently 5 users: k1,k2,k3,k4,uni
    r = await req('PUT', '/api/thirdPartyAuthManager/orderadjustment', { token, body: ['k1', 'k1', 'k2', 'k3', 'k4'] });
    check('order dup illegal 001', r.json?.ret === 2 && r.json?.msg === 'IllegalOperation 001 [1:5]', r.text);
    r = await req('PUT', '/api/thirdPartyAuthManager/orderadjustment', { token, body: ['k1', 'k2'] });
    check('order length mismatch illegal 002', r.json?.ret === 2 && r.json?.msg === 'IllegalOperation 002 [5:2]', r.text);
    r = await req('PUT', '/api/thirdPartyAuthManager/orderadjustment', { token, body: ['k1', 'nope', 'k2', 'k3', 'k4'] });
    check('order missing key ret2', r.json?.ret === 2 && r.json?.msg === 'ItemNotFoundForKey nope', r.text);
    r = await req('PUT', '/api/thirdPartyAuthManager/orderadjustment', { token, body: ['uni', 'k4', 'k3', 'k2', 'k1'] });
    check('order valid ret0', r.json?.ret === 0, r.text);
    r = await req('GET', '/api/thirdPartyAuthManager/list', { token });
    check('order persisted reversed', JSON.stringify(r.json?.list?.map(x => x.Key)) === JSON.stringify(['uni', 'k4', 'k3', 'k2', 'k1']), JSON.stringify(r.json?.list?.map(x => x.Key)));
    // cleanup
    for (const k of ['uni', 'k4', 'k3', 'k2', 'k1']) await req('DELETE', '/api/thirdPartyAuthManager/list/' + k, { token });
    r = await req('GET', '/api/thirdPartyAuthManager/list', { token });
    check('list cleanup null', r.json?.list === null, r.text);
  }

  // ================= TMPCODE / STATUS / USERINFO RELAY =================
  {
    // configure fixture redirects
    let r = await req('PUT', '/api/thirdPartyAuthManager/config', { token, body: { ...originalCfg, GithubRedirectURI: FIXTURE_URL, GoogleRedirectURI: FIXTURE_URL } });
    check('set github/google fixture redirect', r.json?.ret === 0, r.text);
    fixtureMode = 'success';
    // timestamp validity: stale accepted, bad checksum rejected
    let rr = await req('GET', '/api/oauth/tmpcode?type=github&_=' + diTimestamp(Date.now() - 120000));
    check('tmpcode stale timestamp accepted (no freshness window)', rr.json?.ret === 0 && rr.json?.tmpCode === 'lucky666_GITHUB', rr.text);
    const ts = diTimestamp();
    rr = await req('GET', '/api/oauth/tmpcode?type=github&_=' + ts.slice(0, -1) + ((Number(ts.slice(-1)) + 1) % 8));
    check('tmpcode bad checksum suspicious', rr.json?.ret === 2 && rr.json?.msg === '可疑请求', rr.text);
    rr = await req('GET', '/api/oauth/tmpcode?_=' + diTimestamp());
    check('tmpcode missing type suspicious', rr.json?.ret === 2 && rr.json?.msg === '可疑请求', rr.text);
    rr = await req('GET', '/api/oauth/tmpcode?type=&_=' + diTimestamp());
    check('tmpcode empty type invalid params', rr.json?.ret === 1 && rr.json?.error === 'invalid CreateTmpCode parameters' && rr.json?.msg === '创建 OAuth 临时码失败', rr.text);
    rr = await req('GET', '/api/oauth/tmpcode?type=bad&_=' + diTimestamp());
    check('tmpcode bad type redirect error', rr.json?.ret === 1 && rr.json?.error === '[bad]redirectURI is empty' && rr.json?.msg === '创建 OAuth 临时码失败', rr.text);
    rr = await req('GET', '/api/oauth/tmpcode?type=GITHUB&_=' + diTimestamp());
    check('tmpcode type case sensitive', rr.json?.error === '[GITHUB]redirectURI is empty', rr.text);

    // success auth URLs providers
    fixtureRequests.length = 0;
    rr = await req('GET', '/api/oauth/tmpcode?type=github&_=' + diTimestamp());
    check('tmpcode github success shape', rr.json?.ret === 0 && rr.json?.authServer === '' && rr.json?.tmpCode === 'lucky666_GITHUB' &&
      rr.json.authUrl === 'https://github.com/login/oauth/authorize?client_id=Ov23livMHwaT6DaCbku8&redirect_uri=' + enc(FIXTURE_URL) + '&scope=read%3Auser&state=lucky666_GITHUB', rr.text);
    check('fixture received CreateTmpCode frame', fixtureRequests.length === 1 && fixtureRequests[0].path?.action === 'CreateTmpCode' &&
      fixtureRequests[0].path?.authType === 'github' && fixtureRequests[0].path?.token === '', JSON.stringify(fixtureRequests));
    rr = await req('GET', '/api/oauth/tmpcode?type=google&_=' + diTimestamp());
    check('tmpcode google auth url', rr.json?.ret === 0 && rr.json.authUrl.startsWith('https://accounts.google.com/o/oauth2/v2/auth?') &&
      rr.json.authUrl.includes('client_id=' + originalCfg.GoogleClientID) && rr.json.authUrl.includes('response_type=code&scope=openid+email+profile&state=lucky666_GOOGLE'), rr.text);
    await req('PUT', '/api/thirdPartyAuthManager/config', { token, body: { ...originalCfg, QQRedirectURI: FIXTURE_URL, WeiboRedirectURI: FIXTURE_URL } });
    rr = await req('GET', '/api/oauth/tmpcode?type=qq&_=' + diTimestamp());
    check('tmpcode qq auth url', rr.json?.ret === 0 && rr.json.authUrl === 'https://graph.qq.com/oauth2.0/authorize?client_id=102812345&redirect_uri=' + enc(FIXTURE_URL) + '&response_type=code&state=lucky666_QQ', rr.text);
    rr = await req('GET', '/api/oauth/tmpcode?type=weibo&_=' + diTimestamp());
    check('tmpcode weibo auth url', rr.json?.ret === 0 && rr.json.authUrl === 'https://api.weibo.com/oauth2/authorize?client_id=2042513299&redirect_uri=' + enc(FIXTURE_URL) + '&response_type=code&scope=email&state=lucky666_WEIBO', rr.text);
    // oidc
    await req('PUT', '/api/thirdPartyAuthManager/config', { token, body: { ...originalCfg, OIDCRedirectURI: FIXTURE_URL, OIDCClientID: 'oidc-cid', OIDCAuthorizationEndpoint: 'https://idp.example/auth', OIDCDisplayName: 'MyIDP' } });
    rr = await req('GET', '/api/oauth/tmpcode?type=oidc&_=' + diTimestamp());
    check('tmpcode oidc auth url', rr.json?.ret === 0 && rr.json.authUrl.startsWith('https://idp.example/auth?') &&
      rr.json.authUrl.includes('client_id=oidc-cid') && rr.json.authUrl.includes('redirect_uri=' + enc(FIXTURE_URL)) &&
      rr.json.authUrl.includes('response_type=code') && rr.json.authUrl.includes('state=lucky666_OIDC'), rr.text);

    // fixture error modes
    await req('PUT', '/api/thirdPartyAuthManager/config', { token, body: { ...originalCfg, GithubRedirectURI: FIXTURE_URL } });
    fixtureMode = 'createRet5';
    rr = await req('GET', '/api/oauth/tmpcode?type=github&_=' + diTimestamp());
    check('tmpcode remote ret error', rr.json?.ret === 1 && rr.json?.error === 'get tmpCode error:boom:5' && rr.json?.msg === '创建 OAuth 临时码失败', rr.text);
    fixtureMode = 'http418';
    rr = await req('GET', '/api/oauth/tmpcode?type=github&_=' + diTimestamp());
    check('tmpcode remote http status error', rr.json?.ret === 1 && rr.json?.error === 'http status code:418', rr.text);
    fixtureMode = 'badFrame';
    rr = await req('GET', '/api/oauth/tmpcode?type=github&_=' + diTimestamp());
    check('tmpcode remote invalid frame error', rr.json?.ret === 1 && rr.json?.msg === '创建 OAuth 临时码失败' && typeof rr.json?.error === 'string', rr.text);
    fixtureMode = 'success';
    // network failure
    await req('PUT', '/api/thirdPartyAuthManager/config', { token, body: { ...originalCfg, GithubRedirectURI: 'https://127.0.0.1:1/unreachable' } });
    rr = await req('GET', '/api/oauth/tmpcode?type=github&_=' + diTimestamp());
    check('tmpcode remote network error string', rr.json?.ret === 1 && rr.json?.error?.startsWith('Post "https://127.0.0.1:1/unreachable":'), rr.text);
    await req('PUT', '/api/thirdPartyAuthManager/config', { token, body: { ...originalCfg, GithubRedirectURI: FIXTURE_URL } });

    // status flow
    for (const [mode, expected] of [
      ['statusPending', { auth: false, ret: 0 }],
      ['statusAuth', { auth: true, ret: 0 }],
      ['statusTerminal', { auth: false, ret: -1, terminal: true }],
      ['statusRet5', { auth: false, ret: 0 }],
    ]) {
      fixtureMode = mode;
      const s = await req('GET', '/api/oauth/status?type=github&code=lucky666_GITHUB');
      check('oauth status ' + mode, JSON.stringify(s.json) === JSON.stringify(expected), s.text);
    }
    fixtureRequests.length = 0;
    fixtureMode = 'statusAuth';
    await req('GET', '/api/oauth/status?type=github&code=code123');
    const sr = fixtureRequests[0];
    check('status fixture gets GetTmpCode statusOnly true', sr?.path?.action === 'GetTmpCode' && sr?.path?.token === 'code123' &&
      sr?.path?.authType === 'github' && sr?.path?.statusOnly === true, JSON.stringify(sr));
    fixtureMode = 'success';
    rr = await req('GET', '/api/oauth/status');
    check('status missing params no request', rr.json?.auth === false && rr.json?.ret === 0, rr.text);
    rr = await req('GET', '/api/oauth/status?type=bad&code=x');
    check('status bad type ret0', rr.json?.auth === false && rr.json?.ret === 0, rr.text);
    rr = await req('GET', '/api/oauth/status?type=github&code=x');
    check('status absent code pending', rr.json?.auth === false && rr.json?.ret === 0, rr.text);

    // userinfo
    rr = await req('GET', '/api/oauth/userinfo', { token });
    check('userinfo invalid params', rr.json?.ret === 1 && rr.json?.error === 'invalid QueryUserInfo parameters' && rr.json?.msg === '删除 OAuth 临时码失败', rr.text);
    rr = await req('GET', '/api/oauth/userinfo?type=github', { token });
    check('userinfo type only invalid', rr.json?.error === 'invalid QueryUserInfo parameters', rr.text);
    rr = await req('GET', '/api/oauth/userinfo?type=bad&code=x', { token });
    check('userinfo bad type redirect error', rr.json?.ret === 1 && rr.json?.error === 'redirect uri is empty', rr.text);
    fixtureMode = 'http418';
    rr = await req('GET', '/api/oauth/userinfo?type=github&code=http418', { token });
    check('userinfo http error', rr.json?.ret === 1 && rr.json?.error === 'http status code:418' && rr.json?.msg === '删除 OAuth 临时码失败', rr.text);
    fixtureMode = 'userInfo';
    fixtureRequests.length = 0;
    rr = await req('GET', '/api/oauth/userinfo?type=github&code=U1', { token });
    check('userinfo success fills Type and preserves fields', rr.json?.ret === 0 && rr.json?.userInfo?.Type === 'github' &&
      rr.json?.userInfo?.ID === '1001' && rr.json?.userInfo?.Name === 'Bob' && rr.json?.userInfo?.EMail === 'bob@example.com' &&
      rr.json?.userInfo?.RefreshToken === 'rtok' && rr.json?.userInfo?.AccessToken === 'atok', rr.text);
    check('userinfo fixture request GetTmpCode statusOnly false', fixtureRequests[0]?.path?.action === 'GetTmpCode' &&
      fixtureRequests[0]?.path?.token === 'U1' && fixtureRequests[0]?.path?.statusOnly !== true, JSON.stringify(fixtureRequests[0]));
    // cache: change remote userInfo, same code returns cached
    fixtureMode = 'altUserInfo';
    let rr2 = await req('GET', '/api/oauth/userinfo?type=github&code=U1', { token });
    check('userinfo cached repeat', rr2.json?.userInfo?.ID === '1001' && rr2.json?.userInfo?.Name === 'Bob', rr2.text);
    rr2 = await req('GET', '/api/oauth/userinfo?type=github&code=U2', { token });
    check('userinfo new code returns new remote info', rr2.json?.userInfo?.ID === '2002' && rr2.json?.userInfo?.Name === 'Alice' && rr2.json?.userInfo?.Type === 'github', rr2.text);
    fixtureMode = 'userInfoRet';
    rr2 = await req('GET', '/api/oauth/userinfo?type=github&code=U3', { token });
    check('userinfo remote ret error', rr2.json?.ret === 1 && rr2.json?.error === 'get user info from server error:nope' && rr2.json?.msg === '删除 OAuth 临时码失败', rr2.text);
    fixtureMode = 'success';
  }

  // ================= OAUTH LOGIN / SAFEURL / 2FA / LOGS =================
  {
    // Ensure third auth disabled first? Default false; test safeURL guard first
    let r = await oauthLogin({ type: 'github', token: 'x' });
    check('oauth login safeURL missing guard', r.status === 200 && r.json?.ret === 1 && r.json?.msg === '使用第三方登录前必须设置安全入口', r.text);
    check('oauth login no-store header', r.headers.get('cache-control') === 'no-store', String(r.headers.get('cache-control')));
    // bad timestamp takes precedence over safeURL guard after default-admin check
    r = await oauthLogin({ type: 'github', token: 'x' }, { ts: '1' });
    check('oauth login invalid timestamp code suspicious', r.json?.ret === 2 && r.json?.code === '可疑请求' && r.json?.msg === 'OAuth 令牌错误', r.text);

    // configure safe URL + enabled + allowlist false
    let bcRes = await req('GET', '/api/baseconfigure', { token });
    let bc = bcRes.json.baseconfigure;
    r = await req('PUT', '/api/baseconfigure', { token, body: { ...bc, SafeURL: '/s1', EnableThirdAuthLogin: true, AllowAllThirdAuthUsers: false, ThirdAuthLoginUserList: ['nope'], ThirdAuthLoginSkipTwoFA: false } });
    check('baseconfigure SafeURL result', r.json?.ret === 0 && r.json?.adminReloadDelayMs === 3000 && r.json?.adminLoginMode === 'manual' &&
      r.json?.baseconfigure?.SafeURL === '/s1' && r.json?.baseconfigure?.EnableThirdAuthLogin === true, r.text.slice(0, 400));
    token = (await adminLogin('lucky', PASSWORD, SAFE_BASE)).token;
    bc = (await req('GET', '/s1/api/baseconfigure', { token })).json.baseconfigure;
    r = await req('PUT', '/s1/api/baseconfigure', { token, body: { ...bc, SafeURL: '/s1' } });
    check('baseconfigure unchanged SafeURL delay 0', r.json?.ret === 0 && r.json?.adminReloadDelayMs === 0, r.text.slice(0, 200));
    // bare routes 404 with safeURL
    r = await req('GET', '/LoginPageConfig');
    check('safeURL bare LoginPageConfig 404', r.status === 404, r.status + ' ' + r.text);
    r = await req('GET', '/s1/LoginPageConfig');
    check('safeURL prefixed LoginPageConfig dynamic enabled', r.status === 200 && r.json?.oauthcfg?.ThirdAuthLoginEnable === true && r.json?.oauthcfg?.ThirdAuthLoginSkipTwoFA === false, r.text);
    r = await req('GET', '/s1/api/info');
    check('safeURL prefixed login invalid unauth', r.json?.ret === -1 && r.json?.msg === 'login invalid', r.text);
    token = (await adminLogin('lucky', PASSWORD, SAFE_BASE)).token;

    // create users
    let add = await req('POST', '/s1/api/thirdPartyAuthManager/list', { token, body: { Type: 'github', ID: 'gh1', Key: 'gh1key', Enable: true, Remark: 'R', Name: 'Bob', EMail: 'bob@example.com' } });
    check('safeURL add gh1', add.json?.ret === 0 && add.json?.key === 'gh1key', add.text);
    add = await req('POST', '/s1/api/thirdPartyAuthManager/list', { token, body: { Type: 'github', ID: 'gh2', Key: 'gh2key', Enable: true, Name: 'Two', TwoFAKey: 'JBSWY3DPEHPK3PXP', EMail: 'two@example.com' } });
    check('safeURL add gh2 with 2FA', add.json?.ret === 0 && add.json?.key === 'gh2key', add.text);

    // manual allowlist [nope] rejects
    r = await oauthLogin({ type: 'github', token: 'gh1' }, { base: SAFE_BASE });
    check('oauth login allowlist reject', r.json?.ret === 2 && r.json?.msg === 'OAuth 令牌错误' && r.json?.need2FA === false, r.text);
    // set allowlist [gh1key]
    bc = (await req('GET', '/s1/api/baseconfigure', { token })).json.baseconfigure;
    r = await req('PUT', '/s1/api/baseconfigure', { token, body: { ...bc, SafeURL: '/s1', AllowAllThirdAuthUsers: false, ThirdAuthLoginUserList: ['gh1key'] } });
    check('baseconfigure allowlist gh1key', r.json?.ret === 0 && r.json?.adminLoginMode === 'manual', r.text.slice(0, 250));
    r = await oauthLogin({ type: 'github', token: 'gh1' }, { base: SAFE_BASE });
    check('oauth login success allowlisted user', r.status === 200 && r.json?.ret === 0 && r.json?.msg === '管理员后台登录成功。' &&
      typeof r.json?.token === 'string' && r.json?.safeURL === '/s1' && r.json?.frontendsetting, r.text.slice(0, 600));
    const firstOAuthToken = r.json?.token;
    r = await req('GET', '/s1/api/thirdPartyAuthManager/config', { token });
    check('oauth login invalidates previous admin token', r.json?.ret === -1 && r.json?.msg === 'login invalid', r.text);
    token = (await adminLogin('lucky', PASSWORD, SAFE_BASE)).token;

    // allow all true; disable/enable user
    bc = (await req('GET', '/s1/api/baseconfigure', { token })).json.baseconfigure;
    r = await req('PUT', '/s1/api/baseconfigure', { token, body: { ...bc, SafeURL: '/s1', AllowAllThirdAuthUsers: true, ThirdAuthLoginUserList: null, ThirdAuthLoginSkipTwoFA: false } });
    check('baseconfigure allowall toggles adminLoginMode all', r.json?.ret === 0 && r.json?.adminLoginMode === 'all', r.text.slice(0, 250));
    await req('GET', '/s1/api/thirdPartyAuthManager/list/gh1key/false', { token });
    r = await oauthLogin({ type: 'github', token: 'gh1' }, { base: SAFE_BASE });
    check('oauth login disabled user rejected', r.json?.ret === 2 && r.json?.msg === 'OAuth 令牌错误' && r.json?.need2FA === false, r.text);
    await req('GET', '/s1/api/thirdPartyAuthManager/list/gh1key/true', { token });
    // wrong type/token/empty
    for (const [obj, label] of [
      [{ type: 'bad', token: 'x' }, 'bad type'],
      [{ type: 'github', token: '' }, 'empty token'],
      [{ type: 'github', token: 'missing' }, 'missing token'],
    ]) {
      const rr = await oauthLogin(obj, { base: SAFE_BASE });
      check('oauth login rejects ' + label, rr.json?.ret === 2 && rr.json?.msg === 'OAuth 令牌错误' && rr.json?.need2FA === false, rr.text);
    }
    // malformed body / bad cipher returns generic ret2
    r = await oauthLogin({}, { base: SAFE_BASE, rawBody: '{}' });
    check('oauth login malformed body generic ret2', r.json?.ret === 2 && r.json?.msg === 'OAuth 令牌错误' && r.json?.need2FA === false, r.text);
    r = await oauthLogin({}, { base: SAFE_BASE, rawBody: 'not-json' });
    check('oauth login bad json generic ret2', r.json?.ret === 2 && r.json?.need2FA === false, r.text);

    // disabled module
    bc = (await req('GET', '/s1/api/baseconfigure', { token })).json.baseconfigure;
    await req('PUT', '/s1/api/baseconfigure', { token, body: { ...bc, SafeURL: '/s1', EnableThirdAuthLogin: false } });
    token = (await adminLogin('lucky', PASSWORD, SAFE_BASE)).token;
    r = await oauthLogin({ type: 'github', token: 'gh1' }, { base: SAFE_BASE });
    check('oauth login third auth disabled rejected', r.json?.ret === 1 && r.json?.msg === '第三方登录未启用', r.text);
    bc = (await req('GET', '/s1/api/baseconfigure', { token })).json.baseconfigure;
    await req('PUT', '/s1/api/baseconfigure', { token, body: { ...bc, SafeURL: '/s1', EnableThirdAuthLogin: true, AllowAllThirdAuthUsers: true } });
    token = (await adminLogin('lucky', PASSWORD, SAFE_BASE)).token;

    // 2FA flow gh2
    r = await oauthLogin({ type: 'github', token: 'gh2' }, { base: SAFE_BASE });
    check('oauth 2FA missing code ret2 need2FA', r.json?.ret === 2 && r.json?.need2FA === true && r.json?.msg === 'OAuth 令牌错误', r.text);
    r = await oauthLogin({ type: 'github', token: 'gh2', twoFA: '000000' }, { base: SAFE_BASE });
    check('oauth 2FA wrong code ret2 need2FA', r.json?.ret === 2 && r.json?.need2FA === true, r.text);
    r = await oauthLogin({ type: 'github', token: 'gh2', twoFA: totp('JBSWY3DPEHPK3PXP', 8) }, { base: SAFE_BASE });
    check('oauth 2FA wrong digit count rejected', r.json?.ret === 2 && r.json?.need2FA === true, r.text);
    r = await oauthLogin({ type: 'github', token: 'gh2', twoFA: totp('JBSWY3DPEHPK3PXP', 6) }, { base: SAFE_BASE });
    check('oauth 2FA correct code succeeds', r.json?.ret === 0 && typeof r.json?.token === 'string' && r.json?.safeURL === '/s1', r.text.slice(0, 400));
    token = (await adminLogin('lucky', PASSWORD, SAFE_BASE)).token;
    // skip 2FA
    bc = (await req('GET', '/s1/api/baseconfigure', { token })).json.baseconfigure;
    r = await req('PUT', '/s1/api/baseconfigure', { token, body: { ...bc, SafeURL: '/s1', ThirdAuthLoginSkipTwoFA: true } });
    check('baseconfigure skip2FA response', r.json?.ret === 0 && r.json?.baseconfigure?.ThirdAuthLoginSkipTwoFA === true, r.text.slice(0, 250));
    token = (await adminLogin('lucky', PASSWORD, SAFE_BASE)).token;
    r = await oauthLogin({ type: 'github', token: 'gh2' }, { base: SAFE_BASE });
    check('oauth skip 2FA succeeds without code', r.json?.ret === 0 && typeof r.json?.token === 'string', r.text.slice(0, 300));
    token = (await adminLogin('lucky', PASSWORD, SAFE_BASE)).token;

    // logs endpoint
    let logs = await req('GET', '/s1/api/thirdPartyAuthManager/logs', { token });
    check('tpa logs default shape', logs.json?.ret === 0 && logs.json?.page === 1 && logs.json?.pageSize === 10 &&
      typeof logs.json?.total === 'number' && logs.json.total >= 4 && Array.isArray(logs.json?.logs), logs.text.slice(0, 400));
    check('tpa logs have expected entries', logs.json.logs.some(e => e.LogContent?.includes('GitHub 身份验证通过') && e.LogContent?.includes('账号 Two')) &&
      logs.json.logs.some(e => e.LogContent?.includes('2FA 验证码校验失败')) &&
      logs.json.logs.some(e => e.LogContent?.includes('身份验证失败，未取得可用的认证结果')), JSON.stringify(logs.json.logs.slice(0, 3)));
    const entry = logs.json.logs[0];
    check('tpa log entry shape', entry && typeof entry.LogContent === 'string' && /^\d{4}\/\d{2}\/\d{2} \d{2}:\d{2}:\d{2}$/.test(entry.LogTime) &&
      entry.ShowTime === false && entry.Level === 'info', JSON.stringify(entry));
    const p2 = await req('GET', '/s1/api/thirdPartyAuthManager/logs?page=2&pageSize=2', { token });
    check('tpa logs pagination', p2.json?.page === 2 && p2.json?.pageSize === 2 && p2.json?.logs?.length === 2 &&
      p2.json?.total === logs.json.total && p2.json.logs[0].LogContent !== logs.json.logs[0].LogContent, p2.text.slice(0, 300));
    const p0 = await req('GET', '/s1/api/thirdPartyAuthManager/logs?page=0&pageSize=0', { token });
    check('tpa logs zero params default', p0.json?.page === 1 && p0.json?.pageSize === 10, p0.text.slice(0, 150));
    const px = await req('GET', '/s1/api/thirdPartyAuthManager/logs?page=x&pageSize=y', { token });
    check('tpa logs invalid params default', px.json?.page === 1 && px.json?.pageSize === 10, px.text.slice(0, 150));
  }

  // ================= OIDC SYNC + LOGIN PAGE OIDC FLAG =================
  {
    let r = await req('GET', '/s1/api/thirdPartyAuthManager/oidc-sync/sources', { token });
    check('oidc sync sources shape', r.json?.ret === 0 && Array.isArray(r.json?.sources) && r.json.sources.length === 0, r.text);
    r = await req('GET', '/s1/api/thirdPartyAuthManager/oidc-sync/sources');
    check('oidc sync sources requires auth', r.json?.ret === -1 && r.json?.msg === 'login invalid', r.text);
    for (const [body, label] of [
      [{}, 'empty'],
      [{ ruleKey: '', subRuleKey: '' }, 'empty keys'],
    ]) {
      const rr = await req('POST', '/s1/api/thirdPartyAuthManager/oidc-sync/preview', { token, body });
      check('oidc preview invalid ' + label, rr.json?.ret === 1 && rr.json?.msg === 'OIDCSyncInvalid', rr.text);
    }
    r = await req('POST', '/s1/api/thirdPartyAuthManager/oidc-sync/preview', { token, body: { ruleKey: 'x', subRuleKey: 'y' } });
    check('oidc preview unknown rule', r.json?.ret === 1 && r.json?.msg === 'WebServiceRuleNotFound [x]', r.text);
    r = await req('PUT', '/s1/api/thirdPartyAuthManager/oidc-sync', { token, body: {} });
    check('oidc apply empty invalid', r.json?.ret === 1 && r.json?.msg === 'OIDCSyncInvalid', r.text);
    r = await req('PUT', '/s1/api/thirdPartyAuthManager/oidc-sync', { token, body: { ruleKey: 'x', subRuleKey: 'y' } });
    check('oidc apply loose invalid', r.json?.ret === 1 && r.json?.msg === 'OIDCSyncInvalid', r.text);
    r = await req('PUT', '/s1/api/thirdPartyAuthManager/oidc-sync', { token, body: { source: { ruleKey: 'x', subRuleKey: 'y', settings: { authorizationEndpoint: 'https://a', clientId: 'c', redirectUri: 'https://r' } }, previous: { authorizationEndpoint: '', clientId: '', redirectUri: '' } } });
    check('oidc apply unknown rule', r.json?.ret === 1 && r.json?.msg === 'WebServiceRuleNotFound [x]', r.text);
    for (const [m, p] of [['PUT', '/s1/api/thirdPartyAuthManager/oidc-sync/preview'], ['POST', '/s1/api/thirdPartyAuthManager/oidc-sync/apply'], ['GET', '/s1/api/thirdPartyAuthManager/oidc-sync/preview']]) {
      const rr = await req(m, p, { token });
      check('oidc wrong method/path 404 ' + m + ' ' + p, rr.status === 404, rr.status + ' ' + rr.text);
    }
    // LoginPageConfig oauthOIDC flag
    const cfgNow = (await req('GET', '/s1/api/thirdPartyAuthManager/config', { token })).json.config;
    r = await req('PUT', '/s1/api/thirdPartyAuthManager/config', { token, body: { ...cfgNow, OIDCRedirectURI: 'https://cb', OIDCClientID: 'id', OIDCAuthorizationEndpoint: 'https://idp/auth' } });
    check('config oidc set', r.json?.ret === 0, r.text);
    r = await req('GET', '/s1/LoginPageConfig');
    check('LoginPageConfig oauthOIDC true when redirect+endpoint set', r.json?.oauthcfg?.oauthOIDC === true &&
      r.json?.oauthcfg?.ThirdAuthLoginEnable === true && r.json?.oauthcfg?.ThirdAuthLoginSkipTwoFA === true &&
      r.json?.oauthcfg?.NativePasskeyBridgeAvailable === false, r.text);
    // partial OIDC: redirect only should be false
    await req('PUT', '/s1/api/thirdPartyAuthManager/config', { token, body: { ...cfgNow, OIDCRedirectURI: 'https://cb', OIDCClientID: 'id', OIDCAuthorizationEndpoint: '' } });
    r = await req('GET', '/s1/LoginPageConfig');
    check('LoginPageConfig oauthOIDC false without endpoint', r.json?.oauthcfg?.oauthOIDC === false, r.text);
  }

  // ================= PERSISTENCE ACROSS RESTART =================
  {
    const cfgNow = (await req('GET', '/s1/api/thirdPartyAuthManager/config', { token })).json.config;
    await req('PUT', '/s1/api/thirdPartyAuthManager/config', { token, body: { ...cfgNow, NativePasskeyBridgeURI: 'https://Persist.Example.COM:443/' } });
    const listBefore = (await req('GET', '/s1/api/thirdPartyAuthManager/list', { token })).json.list;
    await stop();
    await start();
    token = (await adminLogin('lucky', PASSWORD, SAFE_BASE)).token;
    const cfgAfter = (await req('GET', '/s1/api/thirdPartyAuthManager/config', { token })).json.config;
    check('config persists normalized bridge across restart', cfgAfter.NativePasskeyBridgeURI === 'https://persist.example.com', JSON.stringify(cfgAfter.NativePasskeyBridgeURI));
    const listAfter = (await req('GET', '/s1/api/thirdPartyAuthManager/list', { token })).json.list;
    check('auth users persist across restart', Array.isArray(listAfter) && listAfter.length === listBefore.length &&
      listAfter.some(u => u.Key === 'gh2key' && u.HasTwoFA === true) && listAfter.some(u => u.Key === 'gh1key'), JSON.stringify(listAfter));
    const lkcf = path.join(dataDir, 'lucky_thirdparty.lkcf');
    check('thirdparty LKCF file persisted encrypted', fs.existsSync(lkcf) && !fs.readFileSync(lkcf).includes(Buffer.from('gh1key')));
    const stored = decryptLkcf(fs.readFileSync(lkcf));
    check('thirdparty LKCF decodes valid state', Array.isArray(stored.users) && stored.config?.NativePasskeyBridgeURI === 'https://persist.example.com', JSON.stringify(Object.keys(stored)));
  }

  // ================= STARTUP LOG + DEFAULT ADMIN GUARD =================
  {
    token = (await adminLogin('lucky', PASSWORD, SAFE_BASE)).token;
    let logRes = await req('GET', '/s1/api/logs', { token });
    check('startup logs contain LuckyWeb', logRes.json?.ret === 0 && Array.isArray(logRes.json?.logs) && logRes.json.logs.some(x => String(x?.log || x).includes('LuckyWeb 启动成功')), logRes.text.slice(-300));
    let bc = (await req('GET', '/s1/api/baseconfigure', { token })).json.baseconfigure;
    let r = await req('PUT', '/s1/api/baseconfigure', { token, body: { ...bc, SafeURL: '/s1', AdminAccount: '666', AdminPassword: '666' } });
    check('set default admin 666/666', r.json?.ret === 0, r.text.slice(0, 200));
    r = await oauthLogin({ type: 'github', token: 'gh1' }, { base: SAFE_BASE });
    check('oauth login default admin rejected before body', r.status === 200 && r.json?.ret === 1 &&
      r.json?.msg === '使用默认管理员账号和密码时不能使用第三方登录', r.text);
  }

} catch (e) {
  console.error('E2E crashed:', e && e.stack || e);
  failed++;
  failures.push('crash: ' + (e && e.message || e));
} finally {
  try { await stop(); } catch {}
  try { HTTPS.close(); } catch {}
  try { fs.rmSync(tmpRoot, { recursive: true, force: true }); } catch {}
}

console.log(`\nG19 thirdPartyAuthManager E2E: ${passed} passed, ${failed} failed`);
if (failed) {
  console.log('Failures:\n - ' + failures.join('\n - '));
  process.exit(1);
}
process.exit(0);
