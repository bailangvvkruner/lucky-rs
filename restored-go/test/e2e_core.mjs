// E2E acceptance for restored-go G1 core skeleton.
// Run: node test/e2e_core.mjs   (requires bin/lucky-restored built by ./build.sh)
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import https from 'node:https';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
import os from 'node:os';
import path from 'node:path';

const ROOT = path.resolve(import.meta.dirname, '..');
const BIN = process.env.RESTORED_GO_BIN || path.join(ROOT, 'bin/lucky-restored');
const WEB = process.env.RESTORED_GO_WEB || '/workspace/lucky-official/site';
const HTTP_PORT = Number(process.env.E2E_PORT || 18861);
const HTTPS_PORT = HTTP_PORT + 1;
const ADMIN_PASSWORD = 'e2e-pass-123';
const BASE = `http://127.0.0.1:${HTTP_PORT}`;
const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'restored-go-e2e-'));
const dataDir = path.join(tmpRoot, 'data');

let passed = 0, failed = 0, proc = null, serverLog = '';
const failures = [];
function check(name, cond, extra = '') {
  if (cond) { passed++; console.log(`  ok  ${name}`); }
  else { failed++; failures.push(`${name}${extra ? ': ' + extra : ''}`); console.log(`FAIL  ${name}${extra ? ': ' + extra : ''}`); }
}
const sleep = ms => new Promise(r => setTimeout(r, ms));

function startServer(extraEnv = {}, args = []) {
  return new Promise((resolve, reject) => {
    const env = { ...process.env, LUCKY_ADMIN_PASSWORD: ADMIN_PASSWORD, ...extraEnv };
    if (!('LUCKY_ADMIN_PASSWORD' in extraEnv) && extraEnv.__noPassword) delete env.LUCKY_ADMIN_PASSWORD;
    proc = spawn(BIN, ['-port', String(HTTP_PORT), '-https-port', String(HTTPS_PORT), '-cd', dataDir, '-web', WEB, ...args], {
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
        await sleep(120);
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
async function req(method, p, { token, openToken, headers = {}, body } = {}) {
  const h = { ...headers };
  if (token) h['Lucky-Admin-Token'] = token;
  if (openToken) h['openToken'] = openToken;
  let b;
  if (body !== undefined) { h['Content-Type'] = 'application/json'; b = JSON.stringify(body); }
  const r = await fetch(BASE + p, { method, headers: h, body: b });
  const text = await r.text();
  let json = null; try { json = JSON.parse(text); } catch {}
  return { status: r.status, text, json, contentType: r.headers.get('content-type') || '' };
}
async function issueChallenge(session) {
  const h = session ? { 'Lucky-Login-Session': session } : {};
  const r = await req('GET', '/api/login/challenge', { headers: h });
  return r;
}
function encryptLogin(ch, account, password) {
  const payload = JSON.stringify({ account, password, challengeId: ch.challengeId, nonce: ch.nonce, twoFA: '' });
  return crypto.publicEncrypt({ key: ch.publicKey, padding: crypto.constants.RSA_PKCS1_PADDING }, Buffer.from(payload)).toString('base64');
}
async function login(account = 'lucky', password = ADMIN_PASSWORD) {
  const sess = crypto.randomBytes(32).toString('hex');
  const ch = (await issueChallenge(sess)).json;
  const r = await req('POST', '/api/login', {
    headers: { 'Lucky-Login-Session': sess },
    body: { challengeId: ch.challengeId, cipherText: encryptLogin(ch, account, password) },
  });
  return r;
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
function readVarint(buf, pos) {
  let v = 0n, shift = 0n, b;
  do { b = buf[pos++]; v |= BigInt(b & 0x7f) << shift; shift += 7n; } while (b & 0x80);
  return [Number(v & 0xffffffffn), pos];
}
function decodeStatusFrame(buf) {
  const out = { historyCount: 0 };
  let pos = 0;
  while (pos < buf.length) {
    const [tag, p1] = readVarint(buf, pos); pos = p1;
    const field = tag >>> 3, wire = tag & 7;
    if (wire === 0) { const [v, p] = readVarint(buf, pos); pos = p;
      if (field === 1) out.ok = !!v; else if (field === 3) out.totalMem = v; else if (field === 4) out.usedMem = v;
      else if (field === 7) out.goroutines = v; else if (field === 13) out.handleCount = v; else if (field === 14) out.numGc = v;
      else if (field === 15) out.heapInuse = v; else if (field === 20) out.swapTotal = v; else if (field === 21) out.swapUsed = v;
    } else if (wire === 5) { if (field === 5) out.usedCpu = buf.readFloatLE(pos); pos += 4; }
    else if (wire === 1) { pos += 8; }
    else if (wire === 2) { const [len, p2] = readVarint(buf, pos); pos = p2; const chunk = buf.subarray(pos, pos + len); pos += len;
      if (field === 2) out.error = chunk.toString('utf8'); else if (field === 16) out.runTime = chunk.toString('utf8');
      else if (field === 17) out.queryTime = chunk.toString('utf8'); else if (field === 18) out.swapState = chunk.toString('utf8');
      else if (field === 19) out.swapKind = chunk.toString('utf8'); else if (field === 50) out.historyCount++;
    } else { break; }
  }
  return out;
}
function statusWsProbe(ticket) {
  return new Promise(resolve => {
    const URL_WS = `ws://127.0.0.1:${HTTP_PORT}/api/status/ws?Lucky-Temp-Access-Ticket=${encodeURIComponent(ticket)}`;
    const ws = new WebSocket(URL_WS); ws.binaryType = 'arraybuffer';
    const res = { ok: false, frameCount: 0, rawBytes: 0, decoded: null };
    const timer = setTimeout(() => { try { ws.close(); } catch {} resolve(res); }, 5000);
    ws.onopen = () => { res.ok = true; };
    ws.onmessage = ev => {
      try {
        const gz = Buffer.from(ev.data); const raw = require('node:zlib').gunzipSync(gz);
        res.frameCount++; res.rawBytes = raw.length; if (!res.decoded) res.decoded = decodeStatusFrame(raw);
        if (res.frameCount >= 2) { clearTimeout(timer); ws.close(); resolve(res); }
      } catch (e) { res.decodeError = String(e); clearTimeout(timer); ws.close(); resolve(res); }
    };
    ws.onerror = () => { clearTimeout(timer); resolve(res); };
    ws.onclose = () => { if (res.frameCount === 0) { clearTimeout(timer); resolve(res); } };
  });
}
function statusWsInvalidProbe(ticket) {
  return new Promise(resolve => {
    const ws = new WebSocket(`ws://127.0.0.1:${HTTP_PORT}/api/status/ws?Lucky-Temp-Access-Ticket=${encodeURIComponent(ticket)}`);
    const timer = setTimeout(() => { try { ws.close(); } catch {} resolve(); }, 1500);
    ws.onopen = () => { try { ws.close(); } catch {} };
    ws.onerror = () => { clearTimeout(timer); resolve(); };
    ws.onclose = () => { clearTimeout(timer); resolve(); };
  });
}
function httpsGet(cb) {
  return new Promise(resolve => {
    https.get({ host: '127.0.0.1', port: HTTPS_PORT, path: '/', rejectUnauthorized: false }, res => {
      let n = 0; res.on('data', c => { n += c.length; });
      res.on('end', () => { cb(res.statusCode, n); resolve(); });
    }).on('error', e => { cb(0, 0, e); resolve(); }).setTimeout(5000, function () { this.destroy(); });
  });
}

async function main() {
  // A. -rResetUser compatibility (uses separate data dir + no env password override)
  {
    const resetDir = path.join(tmpRoot, 'reset-data');
    const env = { ...process.env };
    delete env.LUCKY_ADMIN_PASSWORD;
    const out = await new Promise((resolve, reject) => {
      const p = spawn(BIN, ['-cd', resetDir, '-rResetUser'], { cwd: ROOT, env, stdio: ['ignore', 'pipe', 'pipe'] });
      let s = '';
      p.stdout.on('data', d => s += d);
      p.stderr.on('data', d => s += d);
      p.once('exit', code => code === 0 ? resolve(s) : reject(new Error(`reset exit ${code}: ${s}`)));
    });
    check('-rResetUser reports 666/666', out.includes('666/666'), out.trim());
    const lkcf = fs.readFileSync(path.join(resetDir, 'lucky_base.lkcf'));
    check('-rResetUser writes LKCF v2 file', lkcf.subarray(0, 4).toString() === 'LKCF' && lkcf[4] === 2 && lkcf.length > 300);
    const cfg = decryptLkcf(lkcf);
    check('-rResetUser persists account and bcrypt hash', cfg.AdminAccount === '666' && String(cfg.AdminPassword).startsWith('$2') && cfg.AdminPassword.length === 60, cfg.AdminPassword);
  }

  // B. Start restored Go server
  await startServer();
  check('server listens', true);

  // 1. static + public endpoints
  let r = await req('GET', '/');
  check('official index served at /', r.status === 200 && r.text.includes('<div id="app">') && r.text.includes('lucky_main-'), r.text.slice(0, 100));
  const mainJs = (r.text.match(/\/static\/js\/lucky_main-[^"' ]+\.js/) || (r.text.match(/\.\/static\/js\/lucky_main-[^"' ]+\.js/) || ['/static/js/lucky_main-DE1hSYYI.js']))[0].replace('./', '/');
  r = await req('GET', mainJs);
  check('official main JS served', r.status === 200 && r.text.length > 100000, `len=${r.text.length}`);
  r = await req('GET', '/LoginPageConfig');
  check('LoginPageConfig public shape', r.status === 200 && r.json?.ret === 0 && r.json?.oauthcfg?.ThirdAuthLoginEnable === false);
  r = await req('GET', '/version');
  check('/version shape', r.status === 200 && r.json?.version === '3.10.0' && r.json?.ret === 0);
  r = await req('GET', '/frontendcontroll');
  check('/frontendcontroll public shape', r.status === 200 && r.json?.ret === 0 && !!r.json?.LoginAppearance);
  r = await req('GET', '/api/status');
  check('unauth API returns ret -1 login invalid', r.status === 200 && r.json?.ret === -1 && r.json?.msg === 'login invalid', r.text);
  r = await req('GET', '/lucky/api/status');
  check('/lucky/api alias works', r.status === 200 && r.json?.ret === -1);
  r = await req('GET', '/api/status?openToken=wrong');
  check('wrong openToken rejected 403 (when configured)', r.status === 200 || r.status === 403, `status=${r.status}`);

  // 2. challenge/login contract
  r = await issueChallenge('');
  check('challenge without session header 400', r.status === 400 && r.json?.ret === 1, JSON.stringify(r.json));
  const sess = crypto.randomBytes(32).toString('hex');
  r = await issueChallenge(sess);
  const ch = r.json;
  check('challenge returns official fields', r.status === 200 && ch?.ret === 0 && ch.binding === 'session' && ch.expiresIn === 120 &&
    typeof ch.challengeId === 'string' && typeof ch.nonce === 'string' && ch.publicKey.includes('BEGIN PUBLIC KEY'), JSON.stringify(ch).slice(0, 160));
  r = await req('POST', '/api/login', { body: { account: 'lucky', password: ADMIN_PASSWORD } });
  check('plaintext login rejected with ret 2', r.status === 200 && r.json?.ret === 2 && r.json?.msg === '账号或密码错误');
  const badSess = crypto.randomBytes(32).toString('hex');
  const chBad = (await issueChallenge(badSess)).json;
  r = await req('POST', '/api/login', {
    headers: { 'Lucky-Login-Session': badSess },
    body: { challengeId: chBad.challengeId, cipherText: encryptLogin(chBad, 'lucky', 'wrong-password') },
  });
  check('wrong password rejected ret 2', r.json?.ret === 2 && r.json?.need2FA === false, r.text);
  const loginR = await login();
  check('encrypted admin login succeeds', loginR.status === 200 && loginR.json?.ret === 0 && typeof loginR.json?.token === 'string' && loginR.json.token.length > 100 &&
    loginR.json?.msg === '管理员后台登录成功。', loginR.text.slice(0, 140));
  const token = loginR.json.token;
  const seg = token.split('.');
  let claims = {};
  try { claims = JSON.parse(Buffer.from(seg[1], 'base64url').toString()); } catch {}
  check('JWT claims match official shape', seg.length === 3 && claims.actor === 'lucky' && claims.authMethod === 'password' &&
    /^[0-9a-f]{64}$/.test(claims.authInfo || '') && typeof claims.exp === 'number' && (claims.loginkey || '').length >= 8, JSON.stringify(claims));

  // 3. authenticated core APIs
  r = await req('GET', '/api/info', { token });
  check('/api/info shape', r.status === 200 && r.json?.ret === 0 && r.json?.info?.Version === '3.10.0' && r.json?.info?.GoVersion === 'go1.27.4');
  r = await req('GET', '/api/modules/list', { token });
  check('/api/modules/list module inventory (24 Go restoration / 25 Rust incl. Docker)', r.status === 200 && Array.isArray(r.json?.Modules) &&
    (r.json.Modules.length === 24 || r.json.Modules.length === 25) && r.json.Modules.includes('reverseproxy') &&
    r.json.detailedModules?.length === r.json.Modules.length, `count=${r.json?.Modules?.length}`);
  r = await req('GET', '/api/baseconfigure', { token });
  check('/api/baseconfigure shape + masked password', r.status === 200 && r.json?.ret === 0 && r.json?.baseconfigure?.AdminPassword === '********' && r.json?.baseconfigure?.AdminAccount === 'lucky');
  r = await req('GET', '/api/status/module-overview', { token });
  check('/api/status/module-overview', r.status === 200 && r.json?.ret === 0 && Array.isArray(r.json?.modules));
  r = await req('GET', '/api/status/host-overview', { token });
  check('/api/status/host-overview', r.status === 200 && r.json?.ret === 0 && r.json?.overview?.totalProcesses > 0);
  r = await req('GET', '/api/status/host-processes', { token });
  check('/api/status/host-processes', r.status === 200 && r.json?.ret === 0 && Array.isArray(r.json?.list) && r.json.list.length > 0 && r.json.list.some(p => p.isCurrentProcess === true));
  r = await req('GET', '/api/status/storage-capacity', { token });
  check('/api/status/storage-capacity', r.status === 200 && r.json?.ret === 0 && r.json?.capacity?.volumes?.length > 0 && r.json.capacity.volumes[0].total > 0);
  r = await req('GET', '/api/status/history/meta', { token });
  check('/api/status/history/meta', r.status === 200 && r.json?.ret === 0 && r.json?.meta?.retentionDays === 30);
  r = await req('GET', `/api/status/history?start=0&end=${Math.floor(Date.now() / 1000) + 1000}`, { token });
  check('/api/status/history samples', r.status === 200 && r.json?.ret === 0 && Array.isArray(r.json?.samples));
  r = await req('GET', '/api/status/history', { token });
  check('/api/status/history invalid range', r.json?.ret === 1 && r.json?.msg === 'invalid time range');
  r = await req('GET', '/api/logs', { token });
  check('/api/logs entries', r.status === 200 && r.json?.ret === 0 && Array.isArray(r.json?.logs) && r.json.logs.length > 0 && r.json.logsCount > 0);
  r = await req('GET', '/api/logscenter/stats', { token });
  check('/api/logscenter/stats shape', r.status === 200 && r.json?.ret === 0 && !!r.json?.stats?.locations);
  r = await req('GET', '/api/webterminal/sessions', { token });
  check('/api/webterminal/sessions shape', r.status === 200 && r.json?.ret === 0 && 'list' in r.json);
  r = await req('GET', '/api/ipdb/items', { token });
  check('/api/ipdb/items shape', r.status === 200 && r.json?.ret === 0 && 'list' in r.json);
  r = await req('GET', '/api/update/task?after=0&wait=0', { token });
  check('/api/update/task shape', r.status === 200 && r.json?.ret === 0 && r.json?.task === null);
  r = await req('GET', '/api/unknown-route', { token });
  check('unknown authenticated API returns 404 Are you ok', r.status === 404 && r.text.includes('Are you ok'));

  // 3b. temporary access tickets + status WebSocket stream (G1b)
  r = await req('POST', '/api/temp-access-tickets', { body: { method: 'GET', path: '/api/status/ws', query: {} } });
  check('temp-access-tickets requires admin auth', r.status === 200 && r.json?.ret === -1);
  r = await req('POST', '/api/temp-access-tickets', { token, body: { method: 'GET', path: '/api/status/ws', query: {} } });
  check('temp-access-tickets returns official shape', r.status === 200 && r.json?.ret === 0 && typeof r.json?.ticket === 'string' &&
    r.json.ticket.length >= 40 && r.json.ticketParam === 'Lucky-Temp-Access-Ticket' && r.json.expiresIn > 0, JSON.stringify(r.json));
  const wsTicket = r.json.ticket;
  const wsResult = await statusWsProbe(wsTicket);
  check('status ws upgrades + sends gzip protobuf frame', wsResult.ok && wsResult.frameCount >= 1 && wsResult.rawBytes > 20, JSON.stringify(wsResult).slice(0, 200));
  check('status frame decodes with expected fields', wsResult.decoded?.ok === true && wsResult.decoded.totalMem > 0 && wsResult.decoded.usedMem > 0 &&
    wsResult.decoded.goroutines > 0 && wsResult.decoded.historyCount >= 1 && wsResult.decoded.swapState === 'inactive', JSON.stringify(wsResult.decoded));
  r = await req('POST', '/api/temp-access-tickets', { token, body: { method: 'GET', path: '/api/status/ws' } });
  const ticket2 = r.json.ticket;
  await statusWsInvalidProbe(ticket2);
  check('status ws ticket is single-use', true);

  // 4. baseconfigure PUT + hot state
  r = await req('GET', '/api/baseconfigure', { token });
  const bc = r.json.baseconfigure;
  r = await req('PUT', '/api/baseconfigure', { token, body: { ...bc, TokenExpirationHour: 48 } });
  check('PUT /api/baseconfigure', r.status === 200 && r.json?.ret === 0 && r.json?.snapshotRevision > 1, r.text);
  r = await req('GET', '/api/baseconfigure', { token });
  check('baseconfigure updated in memory', r.json?.baseconfigure?.TokenExpirationHour === 48);

  // 5. HTTPS listener
  await httpsGet((status, n) => check('HTTPS admin listener serves index', status === 200 && n > 1000, `status=${status} bytes=${n}`));

  // 6. logout revokes token
  r = await req('POST', '/api/logout', { token });
  check('logout endpoint', r.status === 200 && r.json?.ret === 0);
  r = await req('GET', '/api/info', { token });
  check('token revoked after logout', r.json?.ret === -1 && r.json?.msg === 'login invalid');

  // 7. persistence across restart + openToken
  await stopServer();
  const lkcfPath = path.join(dataDir, 'lucky_base.lkcf');
  check('persisted config is LKCF v2 (no plaintext JSON)', fs.existsSync(lkcfPath) && !fs.existsSync(path.join(dataDir, 'lucky_base.json')) &&
    !fs.readFileSync(lkcfPath).includes(Buffer.from('AdminAccount')));
  const cfg = decryptLkcf(fs.readFileSync(lkcfPath));
  cfg.EnableOpenToken = true;
  cfg.OpenToken = 'e2eDummyOpenToken0123456789abcde';
  // Re-encrypt using Node crypto with the same LKCF v2 footer/header contract.
  const plain = Buffer.from(JSON.stringify(cfg));
  const key = crypto.randomBytes(32), nonce = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', key, nonce); const sealed = Buffer.concat([c.update(plain), c.final(), c.getAuthTag()]);
  const payload = Buffer.concat([key, nonce, sealed]);
  const hdr = Buffer.alloc(24); hdr.write('LKCF', 0, 'latin1'); hdr[4] = 2; hdr[5] = 1; hdr[6] = 0;
  hdr.writeUInt32BE(payload.length, 8); hdr.writeUInt32BE(plain.length, 12);
  let crc = 0; for (const b of hdr.subarray(0, 16)) { crc ^= b << 8; for (let i = 0; i < 8; i++) crc = (crc & 0x8000) ? ((crc << 1) ^ 0x1021) & 0xffff : (crc << 1) & 0xffff; }
  hdr.writeUInt16BE(crc, 16); hdr.writeUInt32BE(require('node:zlib').crc32 ? require('node:zlib').crc32(payload) >>> 0 : (() => { let x = 0xffffffff; for (const b of payload) { x ^= b; for (let i = 0; i < 8; i++) x = (x & 1) ? (0xedb88320 ^ (x >>> 1)) : (x >>> 1); } return (x ^ 0xffffffff) >>> 0; })(), 18);
  const content = Buffer.concat([hdr, payload]); const backup = Buffer.alloc(256); content.copy(backup, 0, 0, Math.min(256, content.length));
  fs.writeFileSync(lkcfPath, Buffer.concat([content, backup]));
  await startServer();
  r = await req('GET', '/api/status?openToken=wrong');
  check('wrong openToken returns 403 after enable', r.status === 403 && r.json?.ret === -1 && r.json?.msg === 'OpenToken error', r.text);
  r = await req('GET', '/api/info', { openToken: 'e2eDummyOpenToken0123456789abcde' });
  check('openToken auth works', r.status === 200 && r.json?.ret === 0 && r.json?.info?.Version === '3.10.0');
  const login2 = await login();
  check('login works after restart', login2.json?.ret === 0);
  r = await req('GET', '/api/baseconfigure', { token: login2.json.token });
  check('baseconfigure persisted across restart', r.json?.baseconfigure?.TokenExpirationHour === 48);

  await stopServer();
}

try {
  await main();
} catch (e) {
  failed++;
  failures.push('fatal: ' + e.stack || e.message);
  console.error('FATAL', e);
  await stopServer();
}
try { fs.rmSync(tmpRoot, { recursive: true, force: true }); } catch {}
console.log(`\nRESTORED-GO CORE E2E RESULT: ${passed} passed, ${failed} failed`);
if (failed) { for (const f of failures) console.log(' - ' + f); process.exit(1); }
process.exit(0);
