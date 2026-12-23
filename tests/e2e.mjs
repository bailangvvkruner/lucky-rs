import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import http from 'node:http';
import net from 'node:net';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';
import dgram from 'node:dgram';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(__dirname, '..');
const BIN = process.env.LUCKY_BIN || path.join(root, 'target/release/lucky-rs');
const PORT = Number(process.env.E2E_PORT || 18661);
const BASE = `http://127.0.0.1:${PORT}`;
const OPEN_TOKEN = 'e2eDummyOpenToken0123456789abcde';
const ADMIN_PASSWORD = 'e2e-pass-123';

let passed = 0, failed = 0;
const failures = [];
function check(name, cond, extra = '') {
  if (cond) { passed++; console.log(`  ok  ${name}`); }
  else { failed++; failures.push(`${name}${extra ? ': ' + extra : ''}`); console.log(`FAIL  ${name}${extra ? ': ' + extra : ''}`); }
}
const sleep = (ms) => new Promise(r => setTimeout(r, ms));

async function req(method, p, { body, token, openToken, headers = {}, raw = false, redirect = 'manual' } = {}) {
  const h = { ...headers };
  if (token) h['Lucky-Admin-Token'] = token;
  if (openToken) h['openToken'] = openToken;
  let payload = body;
  if (body !== undefined && !(body instanceof Buffer) && typeof body !== 'string' && !(body instanceof FormData)) {
    payload = JSON.stringify(body);
    h['Content-Type'] = h['Content-Type'] || 'application/json';
  }
  const res = await fetch(BASE + p, { method, headers: h, body: payload, redirect });
  const buf = Buffer.from(await res.arrayBuffer());
  if (raw) return { status: res.status, headers: res.headers, buf };
  let json = null;
  try { json = JSON.parse(buf.toString('utf8')); } catch {}
  return { status: res.status, headers: res.headers, text: buf.toString('utf8'), json };
}

async function rawHttp(port, host, path, { method = 'GET', headers = {}, body } = {}) {
  return await new Promise((resolve, reject) => {
    const r = http.request({ host: '127.0.0.1', port, path, method, headers: { Host: host, ...headers } }, res => {
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString('utf8') }));
    });
    r.on('error', reject);
    if (body) r.write(body);
    r.end();
  });
}

async function waitPort(port, timeout = 15000) {
  const start = Date.now();
  while (Date.now() - start < timeout) {
    try {
      await new Promise((resolve, reject) => {
        const s = net.connect({ host: '127.0.0.1', port }, () => { s.end(); resolve(); });
        s.on('error', reject);
        s.setTimeout(200, () => { s.destroy(); reject(new Error('timeout')); });
      });
      return true;
    } catch { await sleep(50); }
  }
  return false;
}

// ---------- upstream fixtures ----------
const upstreamCalls = [];
let webhookCalls = [];
const upstream = http.createServer((request, response) => {
  const chunks = [];
  request.on('data', c => chunks.push(c));
  request.on('end', () => {
    const body = Buffer.concat(chunks);
    const bodyText = body.toString();
    upstreamCalls.push({ url: request.url, method: request.method, headers: request.headers, body: bodyText });
    const parsedUrl = new URL(request.url, 'http://127.0.0.1');
    const pathname = parsedUrl.pathname;
    if (pathname === '/' && request.headers['x-tc-action']) {
      const act = request.headers['x-tc-action'];
      response.writeHead(200, { 'content-type': 'application/json' });
      if (act === 'DescribeZones') {
        response.end(JSON.stringify({ Response: { TotalCount: 1, Zones: [{ ZoneId: 'zone-1', ZoneName: 'e2e.example.com' }] } }));
      } else if (act === 'DescribeDnsRecords') {
        const reqBody = JSON.parse(bodyText || '{}');
        const name = reqBody?.Filters?.find(f => f.Name === 'name')?.Values?.[0] || 'home.e2e.example.com';
        const dnsRecords = name.startsWith('new.') ? [] : [{ RecordId: 'eo-rec-1', Name: name, Type: 'A', Content: '198.51.100.6', Location: 'Default', TTL: 600, Status: 'enable' }];
        response.end(JSON.stringify({ Response: { TotalCount: dnsRecords.length, DnsRecords: dnsRecords } }));
      } else if (act === 'CreateDnsRecord') {
        response.end(JSON.stringify({ Response: { RecordId: 'eo-rec-2' } }));
      } else {
        response.end(JSON.stringify({ Response: {} }));
      }
      return;
    }
    if (parsedUrl.searchParams.get('Version') === '2024-09-10') {
      const action = parsedUrl.searchParams.get('Action');
      response.writeHead(200, { 'content-type': 'application/json' });
      if (action === 'ListSites') {
        response.end(JSON.stringify({ TotalCount: 1, Sites: [{ SiteId: 9001, SiteName: 'e2e.example.com', AccessType: 'CNAME' }] }));
      } else if (action === 'ListRecords') {
        const name = parsedUrl.searchParams.get('RecordName') || '';
        const recs = name.startsWith('new.') ? [] : [{ RecordId: 301, RecordName: 'home.e2e.example.com', Type: 'A', Data: { Value: '198.51.100.5' }, Ttl: 600 }];
        response.end(JSON.stringify({ TotalCount: recs.length, Records: recs }));
      } else if (action === 'CreateRecord') {
        response.end(JSON.stringify({ RecordId: 302, RequestId: 'req-create' }));
      } else {
        response.end(JSON.stringify({ RequestId: 'req-update' }));
      }
      return;
    }
    if (pathname === '/Record.List' || pathname === '/Record.Modify' || pathname === '/Record.Create' || pathname === '/Domain.Info') {
      response.writeHead(200, { 'content-type': 'application/json' });
      if (pathname === '/Domain.Info') {
        response.end(JSON.stringify({ status: { code: '1', message: 'ok' }, domain: { id: '4242', name: 'e2e.example.com' } }));
      } else if (pathname === '/Record.List') {
        const isCn = bodyText.includes('login_token=');
        const form = new URLSearchParams(bodyText);
        const isAAAA = form.get('record_type') === 'AAAA';
        const isNew = form.get('sub_domain') === 'new';
        const records = isAAAA || isNew ? [] : [{ id: isCn ? '88' : '89', name: 'home', type: 'A', value: isCn ? '198.51.100.2' : '198.51.100.3', record_line: isCn ? '默认' : 'default', ttl: '600' }];
        response.end(JSON.stringify({ status: { code: '1', message: 'ok' }, records }));
      } else {
        response.end(JSON.stringify({ status: { code: '1', message: 'ok' } }));
      }
      return;
    }
    if (pathname === '/set_ddns') {
      response.writeHead(200, { 'content-type': 'application/json' });
      response.end(JSON.stringify({ status: 'success', error_code: 0, content: [] }));
      return;
    }
    if (pathname.startsWith('/api/')) {
      response.writeHead(200, { 'content-type': 'application/json' });
      if (pathname === '/api/recordList') {
        const host = parsedUrl.searchParams.get('host');
        const results = host === 'new' ? [] : [{ id: '55', host: 'home', type: 1, data: '198.51.100.4' }];
        response.end(JSON.stringify({ code: 200, msg: 'ok', data: { total: results.length, results } }));
      } else {
        response.end(JSON.stringify({ code: 200, msg: 'ok', data: { id: '55' } }));
      }
      return;
    }
    if (pathname.startsWith('/v2/regions/')) {
      response.writeHead(200, { 'content-type': 'application/json' });
      if (request.method === 'GET' && pathname.endsWith('/domain')) {
        response.end(JSON.stringify({ requestId: 'r1', result: { dataList: [{ id: 7001, domainName: 'e2e.example.com' }], totalCount: 1, totalPage: 1, currentCount: 1 } }));
      } else if (request.method === 'GET' && pathname.endsWith('/ResourceRecord')) {
        const search = parsedUrl.searchParams.get('search');
        const dataList = search === 'new' ? [] : [{ id: 8001, hostRecord: 'home', hostValue: '198.51.100.7', type: 'A', ttl: 600, viewValue: [-1] }];
        response.end(JSON.stringify({ requestId: 'r2', result: { dataList, totalCount: dataList.length, totalPage: 1, currentCount: dataList.length } }));
      } else if (request.method === 'POST' && pathname.endsWith('/ResourceRecord')) {
        response.end(JSON.stringify({ requestId: 'r3', result: { dataList: { id: 8002 } } }));
      } else {
        response.end(JSON.stringify({ requestId: 'r4', result: {} }));
      }
      return;
    }
    if (pathname === '/index.php') {
      const endpoint = parsedUrl.searchParams.get('endpoint');
      const action = parsedUrl.searchParams.get('action');
      response.writeHead(200, { 'content-type': 'application/json' });
      if (endpoint === 'subdomains' && action === 'list') {
        response.end(JSON.stringify({ success: true, message: 'ok', count: 1, subdomains: [{ id: 5001, subdomain: 'e2e', rootdomain: 'example.com', full_domain: 'e2e.example.com', status: 'active' }] }));
      } else if (endpoint === 'dns_records' && action === 'list') {
        const subId = parsedUrl.searchParams.get('subdomain_id');
        const records = subId === '5001' ? [{ id: 5101, record_id: '5101', name: 'home', type: 'A', content: '198.51.100.9', ttl: 300, status: 'active' }] : [];
        response.end(JSON.stringify({ success: true, message: 'ok', count: records.length, records }));
      } else {
        response.end(JSON.stringify({ success: true, message: 'ok', id: 5101 }));
      }
      return;
    }
    if (pathname === '/domain/') {
      const act = parsedUrl.searchParams.get('act');
      response.writeHead(200, { 'content-type': 'application/json' });
      if (act === 'getdnsrecord') {
        response.end(JSON.stringify({ result: 200, msg: 'ok', data: { items: [{ id: 6001, item: 'home', value: '198.51.100.8', type: 'A', ttl: 600, line: '', pause: 0 }], total: 1, totalpages: 1 } }));
      } else {
        response.end(JSON.stringify({ result: 200, msg: 'ok' }));
      }
      return;
    }
    if (request.url.startsWith('/?Action=')) {
      const action = new URL(request.url, 'http://127.0.0.1').searchParams.get('Action');
      response.writeHead(200, { 'content-type': 'application/json' });
      if (action === 'ListZones') {
        response.end(JSON.stringify({ Result: { Zones: [{ ZID: 4242, ZoneName: 'e2e.example.com' }] } }));
      } else if (action === 'ListRecords') {
        response.end(JSON.stringify({ Result: { Records: [{ RecordID: '77', Host: 'home', Type: 'A', Value: '198.51.100.1' }] } }));
      } else {
        response.end(JSON.stringify({ Result: {} }));
      }
      return;
    }
    if (request.url === '/ip4') { response.writeHead(200, { 'content-type': 'text/plain' }); response.end('203.0.113.7\n'); return; }
    if (request.url === '/webhook' || request.url === '/cronhook') {
      webhookCalls.push({ url: request.url, method: request.method, headers: request.headers, body: body.toString() });
      response.writeHead(200, { 'content-type': 'text/plain' }); response.end('ok'); return;
    }
    if (request.url === '/notfound-e2e') { response.writeHead(404, { 'content-type': 'text/plain' }); response.end('nope'); return; }
    if (request.url === '/slow') { setTimeout(() => { response.writeHead(200, { 'content-type': 'text/plain' }); response.end('slow-ok'); }, 300); return; }
    if (request.url === '/big') { response.writeHead(200, { 'content-type': 'text/plain' }); response.end('x'.repeat(65536)); return; }
    if (request.url === '/absredir') { response.writeHead(302, { location: 'http://127.0.0.1:18671/foo?x=1' }); response.end(); return; }
    if (request.url === '/absredir2') { response.writeHead(302, { location: 'http://redir.local/keep' }); response.end(); return; }
    if (request.url === '/stream') {
      response.writeHead(200, { 'content-type': 'text/plain', 'x-upstream': 'yes' });
      response.write('chunk1-');
      setTimeout(() => { response.end('chunk2'); }, 30);
      return;
    }
    if (request.url === '/redirect') {
      response.writeHead(302, { location: '/target' }); response.end(); return;
    }
    response.writeHead(200, { 'content-type': 'application/json', 'x-upstream': 'yes' });
    response.end(JSON.stringify({ url: request.url, method: request.method, headers: request.headers, body: body.toString() }));
  });
});
upstream.on('upgrade', (request, socket) => {
  const key = request.headers['sec-websocket-key'];
  const accept = crypto.createHash('sha1').update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
  socket.write(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`);
  // send a masked? server frames are unmasked: text "hello-ws"
  const payload = Buffer.from('hello-ws');
  socket.write(Buffer.concat([Buffer.from([0x81, payload.length]), payload]));
  setTimeout(() => socket.end(), 200);
});

let serverProc;
let serverLog = '';
const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'lucky-e2e-'));
const dataDir = path.join(tmpRoot, 'data');
const upstreamPort = 18671;
let echoUpstream;

function startServer(extraEnv = {}) {
  serverProc = spawn(BIN, [], {
    cwd: root,
    env: {
      ...process.env,
      LUCKY_LISTEN: `127.0.0.1:${PORT}`,
      LUCKY_TLS: '0',
      LUCKY_DATA_DIR: dataDir,
      LUCKY_WEB_DIR: path.join(root, 'web'),
      LUCKY_ADMIN_PASSWORD: ADMIN_PASSWORD,
      RUST_LOG: 'warn',
      ...extraEnv,
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  serverProc.stdout.on('data', d => serverLog += d.toString());
  serverProc.stderr.on('data', d => serverLog += d.toString());
}
async function stopServer() {
  if (!serverProc) return;
  const proc = serverProc;
  serverProc = null;
  const timer = setTimeout(() => { try { proc.kill('SIGKILL'); } catch {} }, 1500);
  proc.kill('SIGTERM');
  await new Promise(r => { proc.once('exit', r); });
  clearTimeout(timer);
}

let lastLoginBody = null;
async function login() {
  const session = 'a'.repeat(64);
  const ch = await req('GET', '/lucky/api/login/challenge', { headers: { 'Lucky-Login-Session': session } });
  if (!ch.json?.publicKey) throw new Error('no challenge: ' + ch.text);
  const payload = JSON.stringify({ account: 'lucky', password: ADMIN_PASSWORD, challengeId: ch.json.challengeId, nonce: ch.json.nonce, twoFA: '' });
  const cipher = crypto.publicEncrypt({ key: ch.json.publicKey, padding: crypto.constants.RSA_PKCS1_PADDING }, Buffer.from(payload)).toString('base64');
  const r = await req('POST', '/lucky/api/login', { body: { challengeId: ch.json.challengeId, cipherText: cipher }, headers: { 'Lucky-Login-Session': session } });
  if (!r.json?.token) throw new Error('login failed: ' + r.text);
  lastLoginBody = r.json;
  return r.json.token;
}
async function poll(fn, timeout = 4500, interval = 200) {
  const end = Date.now() + timeout;
  let last;
  while (Date.now() < end) {
    last = await fn();
    if (last) return last;
    await sleep(interval);
  }
  return last;
}

async function main() {
  // start upstream
  await new Promise(r => upstream.listen(upstreamPort, '127.0.0.1', r));
  echoUpstream = upstream;

  // 1. start server & basic static/auth
  startServer();
  check('server listens', await waitPort(PORT, 30000), serverLog);
  let r = await req('GET', '/lucky/');
  check('SPA index served', r.status === 200 && r.text.includes('<html'));
  r = await req('GET', '/lucky/manifest.webmanifest');
  check('manifest served', r.status === 200 && r.text.includes('{'));
  r = await req('GET', '/lucky/wasm/');
  check('Rust WASM shell served', r.status === 200 && r.text.includes('lucky_wasm.js') && r.text.includes('Lucky Rust WASM'), r.text.slice(0, 160));
  r = await req('GET', '/lucky/static/wasm/lucky_wasm.js');
  check('WASM JS glue served', r.status === 200 && r.text.includes('init') && r.text.length > 1000, r.text.slice(0, 120));
  r = await req('GET', '/lucky/static/wasm/lucky_wasm_bg.wasm', { raw: true });
  check('WASM binary served', r.status === 200 && r.buf.length > 500000 && r.buf[0] === 0 && r.buf[1] === 0x61 && r.buf[2] === 0x73 && r.buf[3] === 0x6d, 'len=' + r.buf?.length);
  const staticFiles = fs.readdirSync(path.join(root, 'web/static/js')).filter(f => f.endsWith('.js'));
  r = await req('GET', '/lucky/static/js/' + staticFiles[0]);
  check('static asset served', r.status === 200 && r.text.length > 0);
  r = await req('GET', '/lucky/some/spa/route');
  check('SPA fallback', r.status === 200 && r.text.includes('<html'));
  // Official Lucky v3.10.0 Vue console extracted from the official binary is
  // available at /lucky/official/ alongside the default Rust/Yew WASM console.
  r = await req('GET', '/lucky/official/');
  check('official Vue console served', r.status === 200 && r.text.includes('/lucky/static/js/lucky_main-BgJxAnwy.js') && r.text.includes('__lucky_rs_official_base'), r.text.slice(0, 160));
  r = await req('GET', '/lucky/official/status');
  check('official Vue console SPA fallback', r.status === 200 && r.text.includes('/lucky/static/js/lucky_main-BgJxAnwy.js'));
  r = await req('GET', '/lucky/static/css/lucky_loginInfoChange-uPNMI3ps.css');
  check('official Vue console lazy CSS served', r.status === 200 && r.text.length > 10000 && r.text.includes('{'), 'len=' + r.text.length);
  r = await req('GET', '/lucky/static/js/lucky_Login-DPYVBpgW.js');
  check('official Vue console lazy JS served', r.status === 200 && r.text.length > 1000, 'len=' + r.text.length);
  r = await req('GET', '/lucky/api/status');
  check('unauth API returns ret -1', r.status === 200 && r.json?.ret === -1 && r.json?.msg === 'login invalid', r.text);
  r = await req('GET', '/lucky/api/status?openToken=wrong');
  check('wrong openToken 403', r.status === 403 && r.json?.ret === -1, r.text);
  r = await req('GET', '/lucky/api/info');
  check('info public shape without token', r.json?.ret === -1);
  r = await req('GET', '/lucky/api/info', { openToken: OPEN_TOKEN });
  check('openToken auth works', r.status === 200 && r.json?.info?.Version === '3.10.0', r.text);
  r = await req('GET', '/lucky/version', { openToken: OPEN_TOKEN });
  check('version endpoint', r.json?.version === '3.10.0');
  r = await req('GET', '/lucky/LoginPageConfig');
  check('LoginPageConfig endpoint', r.json?.ret === 0 && r.json?.oauthcfg && r.json.oauthcfg && !('github' in r.json.oauthcfg) && !('LoginAppearance' in r.json));
  r = await req('GET', '/lucky/api/login/challenge');
  check('challenge requires login session header', r.status === 400 && r.json?.ret === 1 && r.json?.msg === '登录会话无效，请刷新登录页面后重试。', r.text);
  r = await req('GET', '/lucky/api/login/challenge', { headers: { 'Lucky-Login-Session': 'abc' } });
  check('challenge rejects malformed session header', r.status === 400 && r.json?.ret === 1, r.text);
  r = await req('GET', '/lucky/api/login/challenge', { headers: { 'Lucky-Login-Session': 'A'.repeat(64) } });
  check('challenge response contract', r.status === 200 && r.json?.ret === 0 && r.json?.binding === 'session' && r.json?.expiresIn === 120 && r.json.challengeId.length === 24 && r.json.nonce.length === 24 && r.json.publicKey.includes('BEGIN PUBLIC KEY'), r.text.slice(0, 200));

  // 2. login flow / challenge encryption
  r = await req('POST', '/lucky/api/login', { body: { account: 'lucky', password: 'wrong' } });
  check('plain wrong password rejected', r.json?.ret === 2 && r.json?.need2FA === false && r.json?.msg === '账号或密码错误', r.text);
  r = await req('POST', '/lucky/api/login', { body: { account: 'lucky', password: ADMIN_PASSWORD } });
  check('plain correct password rejected like official', r.json?.ret === 2 && r.json?.need2FA === false, r.text);
  {
    const session = 'b'.repeat(64);
    const ch = await req('GET', '/lucky/api/login/challenge', { headers: { 'Lucky-Login-Session': session } });
    const payload = JSON.stringify({ account: 'lucky', password: 'wrong-pass', challengeId: ch.json.challengeId, nonce: ch.json.nonce, twoFA: '' });
    const cipher = crypto.publicEncrypt({ key: ch.json.publicKey, padding: crypto.constants.RSA_PKCS1_PADDING }, Buffer.from(payload)).toString('base64');
    r = await req('POST', '/lucky/api/login', { body: { challengeId: ch.json.challengeId, cipherText: cipher }, headers: { 'Lucky-Login-Session': session } });
    check('challenge wrong password contract', r.json?.ret === 2 && r.json?.need2FA === false && r.json?.msg === '账号或密码错误', r.text);
  }
  const token = await login();
  check('challenge login returns token', typeof token === 'string' && token.length === 303);
  {
    const parts = token.split('.');
    let header = {};
    try { header = JSON.parse(Buffer.from(parts[0].replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString()); } catch {}
    check('login token is HS256 JWT shape', parts.length === 3 && header.alg === 'HS256' && header.typ === 'JWT', token.slice(0, 60));
    check('login response contract', lastLoginBody?.ret === 0 && lastLoginBody?.msg === '管理员后台登录成功。' && lastLoginBody?.safeURL === '' && !('need2FA' in lastLoginBody) && typeof lastLoginBody?.frontendsetting === 'object' && !('LoginAppearance' in lastLoginBody));
  }
  r = await req('GET', '/lucky/api/status', { token });
  check('authenticated status ret 0', r.json?.ret === 0, r.text.slice(0, 120));
  const statusLive = await poll(async () => {
    const sr = await req('GET', '/lucky/api/status', { token });
    return sr.json?.ret === 0 && sr.json?.data?.totleMem > 0 && sr.json?.data?.usedCPU ? sr : null;
  });
  check('authenticated status warms up to live values', !!statusLive && statusLive.json.data.maxTCPConnections === '1024', statusLive?.text?.slice(0, 120));
  r = await req('GET', '/lucky/api/modules/list', { token });
  check('modules list shape', Array.isArray(r.json?.Modules) && r.json.Modules.includes('reverseproxy') && r.json.Modules.includes('docker') && r.json.detailedModules.length === 25 && r.json.baseURL === '' && r.json.noSetSafeURL === true && Array.isArray(r.json?.extraModules) && r.json.extraModules.includes('web_snirouting') && r.json.extraModules.includes('web_ech'));
  r = await req('GET', '/lucky/api/baseconfigure', { token });
  check('baseconfigure shape', r.json?.ret === 0 && r.json?.baseconfigure?.AdminAccount === 'lucky' && r.json?.baseconfigure?.AdminPassword === '********');
  r = await req('GET', `/lucky/api/status/host-processes`, { token });
  check('host processes', r.json?.ret === 0 && Array.isArray(r.json?.list) && r.json.list.length > 0);

  r = await req('GET', '/frontendcontroll');
  check('frontendcontroll shape', r.status === 200 && r.json?.ret === 0 && r.json?.DirectoryPinsSupported === true && r.json?.Background === null && r.json?.LoginAppearance?.config?.Version === 1, r.text.slice(0, 200));
  r = await req('GET', '/lucky/api/frontend-preferences/directory-pins', { token });
  check('directory pins default shape', r.json?.ret === 0 && r.json?.configured === false && Array.isArray(r.json?.entryIds), r.text);
  r = await req('PATCH', '/lucky/api/frontend-preferences/directory-pins', { token, body: { entryIds: ['p1', 'p2'] } });
  check('directory pins PATCH saves', r.json?.ret === 0 && r.json?.configured === true && r.json?.entryIds?.length === 2, r.text);
  {
    const fd = new FormData();
    fd.append('file', new Blob([Buffer.from('PNGDATA123')], { type: 'image/png' }), 'bg-test.png');
    const upB = await fetch(BASE + '/lucky/api/backgrounds', { method: 'POST', headers: { 'Lucky-Admin-Token': token }, body: fd });
    const upJ = await upB.json();
    check('background upload multipart', upB.status === 200 && upJ?.ret === 0 && upJ?.assets?.length === 1, JSON.stringify(upJ));
    const bgKey = upJ?.assets?.[0]?.key;
    if (bgKey) {
      r = await req('GET', '/lucky/api/backgrounds', { token });
      check('background asset listed', r.json?.ret === 0 && r.json.assets.some(a => a.key === bgKey));
      const rawBg = await req('GET', '/lucky/api/backgrounds/' + bgKey, { token, raw: true });
      check('background asset content served', rawBg.status === 200 && rawBg.buf.toString() === 'PNGDATA123');
      r = await req('DELETE', '/lucky/api/backgrounds/' + bgKey, { token });
      check('background asset deleted', r.json?.ret === 0);
    }
  }
  r = await req('PUT', '/lucky/api/frontend-preferences', { token, body: { domainPrivacyMask: true } });
  check('frontend preferences PUT', r.json?.ret === 0, r.text.slice(0, 160));
  r = await req('POST', '/lucky/api/loginappearance/preview', { token, body: { config: { Version: 1 } } });
  check('login appearance preview', r.json?.ret === 0 && r.json?.config?.Version === 1, r.text.slice(0, 160));
  r = await req('GET', '/lucky/api/backgrounds', { token });
  check('backgrounds list shape', r.json?.ret === 0 && Array.isArray(r.json?.assets), r.text);
  r = await req('GET', '/lucky/api/baseconfigure/resource-usage', { token });
  check('resource usage shape', r.json?.ret === 0 && r.json?.usage?.work?.http_request?.maxActive === 1024 && typeof r.json?.usage?.sampledAt === 'number' && typeof r.json?.usage?.work?.authentication?.publicAvailable === 'number', r.text.slice(0, 200));
  r = await req('GET', '/lucky/api/status/host-processes', { token });
  check('host processes official shape', r.json?.ret === 0 && Array.isArray(r.json?.list) && r.json.list.length > 0 && ['pid','name','username','status','cpuPercent','memoryBytes','command'].every(k => k in r.json.list[0]) && !('exe' in r.json.list[0]), JSON.stringify(r.json?.list?.[0] || {}).slice(0, 200));
  r = await req('GET', '/lucky/api/status/host-connections', { token });
  check('host connections official shape', r.json?.ret === 0 && Array.isArray(r.json?.list) && (r.json.list.length === 0 || ['protocol','state','localIP','localPort','remoteIP','remotePort','scope','pid','processName','ipLocation'].every(k => k in r.json.list[0])), r.text.slice(0, 200));
  r = await req('GET', '/lucky/api/restoreconfigureconfirm', { token });
  check('restore configure requires key', r.json?.ret === 1 && r.json?.msg === '还原配置确认密钥错误', r.text);
  {
    const exportRes = await req('GET', '/lucky/api/configure', { token, raw: true });
    const hasZip = exportRes.status === 200 && exportRes.buf?.length > 4 && exportRes.buf[0] === 0x50 && exportRes.buf[1] === 0x4b;
    const hasEntry = hasZip && exportRes.buf.includes(Buffer.from('lucky_base.lkcf'));
    check('configure export zip contains lucky_base.lkcf', hasZip && hasEntry && /zip/.test(exportRes.headers.get('content-type') || ''), 'status=' + exportRes.status + ' len=' + exportRes.buf?.length);
    if (hasZip) {
      const imp = await req('POST', '/lucky/api/configure', { token, body: exportRes.buf, headers: { 'Content-Type': 'application/zip' } });
      check('configure import returns confirmation key', imp.json?.ret === 0 && typeof imp.json?.key === 'string' && imp.json.key.length > 0, imp.text.slice(0, 160));
      if (imp.json?.key) {
        const conf = await req('GET', '/lucky/api/restoreconfigureconfirm?key=' + encodeURIComponent(imp.json.key), { token });
        check('restore configure confirm applies', conf.json?.ret === 0, conf.text.slice(0, 160));
      }
      const rep = await req('GET', '/lucky/api/restoreconfigureconfirm?key=' + encodeURIComponent(imp.json?.key || 'missing'), { token });
      check('restore configure key is single use', rep.json?.ret === 1, rep.text);
    }
  }
  r = await req('GET', `/lucky/api/status/storage-capacity`, { token });
  check('storage capacity initial shape', r.json?.ret === 0 && Array.isArray(r.json?.capacity?.volumes) && Array.isArray(r.json?.capacity?.choices), r.text.slice(0, 120));
  const capLive = await poll(async () => {
    const sr = await req('GET', '/lucky/api/status/storage-capacity', { token });
    return sr.json?.capacity?.volumes?.length > 0 ? sr : null;
  });
  check('storage capacity warms up', !!capLive, capLive?.text?.slice(0, 120));
  r = await req('GET', `/lucky/api/logs`, { token });
  check('logs endpoint', Array.isArray(r.json?.logs), r.text.slice(0, 120));
  r = await req('GET', `/lucky/api/status/history/meta`, { token });
  check('status history meta default disabled', r.json?.meta?.enabled === false && r.json?.meta?.sampleIntervalSeconds === 60 && r.json?.meta?.lastSampleAt === 0, r.text.slice(0, 200));
  r = await req('GET', `/lucky/api/status/history`, { token });
  check('status history invalid range', r.json?.ret === 1 && r.json?.msg === 'invalid time range', r.text);
  r = await req('GET', `/lucky/api/status/history?start=0&end=${Math.floor(Date.now() / 1000) + 1000}`, { token });
  check('status history samples', r.json?.ret === 0 && Array.isArray(r.json?.samples));

  // 3. baseconfigure hot update persists to disk
  r = await req('PUT', '/lucky/api/baseconfigure', { token, body: { ...(await req('GET', '/lucky/api/baseconfigure', { token })).json.baseconfigure, TokenExpirationHour: 48, EnableStatusHistory: true, StatusHistorySampleIntervalSeconds: 1 } });
  check('baseconfigure PUT', r.json?.ret === 0, r.text.slice(0, 200));
  const savedCfg = JSON.parse(fs.readFileSync(path.join(dataDir, 'lucky.json'), 'utf8'));
  check('base config persisted to lucky.json', savedCfg.base.TokenExpirationHour === 48);
  await sleep(1600);
  r = await req('GET', `/lucky/api/status/history/meta`, { token });
  check('status history meta enabled after config', r.json?.meta?.enabled === true && r.json?.meta?.sampleIntervalSeconds === 1, r.text.slice(0, 200));
  r = await req('GET', `/lucky/api/status/history?start=0&end=${Math.floor(Date.now() / 1000) + 1000}`, { token });
  check('status history records samples after enabling', r.json?.ret === 0 && Array.isArray(r.json?.samples) && r.json.samples.length > 0, r.text.slice(0, 120));

  // 4. webservice CRUD + hot reload textoutput
  const ruleText = {
    RuleKey: 'ruletxt1', RuleName: 'e2e text', Network: 'tcp4', ListenIP: '127.0.0.1', ListenPort: 18701,
    EnableTLS: false, Enable: true, IPFilterRule: 'disable',
    DefaultProxy: { Key: 'ruletxt1', GroupKey: '', WebServiceType: 'reverseproxy', Enable: true, Locations: ['/'], Domains: ['*'], OtherParams: {} },
    ProxyList: [{
      Key: 'subtxt1', GroupKey: '', WebServiceType: 'textoutput', Enable: true,
      Locations: ['/'], Domains: ['*'], CustomOutputText: 'hello-v1',
      OtherParams: { CustomOutputContentType: 'text/plain; charset=utf-8', CustomOutputStatusCode: 200 }
    }]
  };
  r = await req('POST', '/lucky/api/webservice/rules', { token, body: ruleText });
  check('create rule', r.json?.ret === 0 && r.json?.ruleKey === 'ruletxt1', r.text.slice(0, 250));
  check('listener port opened', await waitPort(18701), serverLog);
  let up = await rawHttp(18701, 'anything.local', '/');
  check('textoutput served', up.status === 200 && up.body === 'hello-v1', JSON.stringify(up));
  r = await req('GET', '/lucky/api/webservice/rules', { token });
  check('rules list includes rule', r.json?.ruleList?.some(x => x.RuleKey === 'ruletxt1'));
  r = await req('GET', '/lucky/api/webservice/rules_lite', { token });
  check('rules_lite shape', r.json?.list?.some(x => x.Key === 'ruletxt1' && x.SubRuleList?.[0]?.Key === 'subtxt1'));
  r = await req('GET', '/lucky/api/webservice/rule/ruletxt1', { token });
  check('get rule', r.json?.rule?.RuleName === 'e2e text');
  const ruleTextUpdated = structuredClone(ruleText);
  ruleTextUpdated.ProxyList[0].CustomOutputText = 'hello-v2';
  r = await req('PUT', '/lucky/api/webservice/rule/ruletxt1', { token, body: ruleTextUpdated });
  check('update rule', r.json?.ret === 0);
  await sleep(150);
  up = await rawHttp(18701, 'anything.local', '/');
  check('hot-reload updated textoutput on live listener', up.body === 'hello-v2', up.body);
  const ruleTextDisabled = structuredClone(ruleTextUpdated);
  ruleTextDisabled.Enable = false;
  r = await req('PUT', '/lucky/api/webservice/rule/ruletxt1', { token, body: ruleTextDisabled });
  check('disable rule PUT', r.json?.ret === 0, r.text.slice(0, 150));
  await sleep(300);
  check('disabled rule closes listener', !(await waitPort(18701, 350)));
  r = await req('PUT', '/lucky/api/webservice/rule/ruletxt1', { token, body: ruleTextUpdated });
  check('re-enable rule PUT', r.json?.ret === 0, r.text.slice(0, 150));
  check('re-enabled rule reopens listener', await waitPort(18701, 3000));
  up = await rawHttp(18701, 'anything.local', '/');
  check('re-enabled rule serves again', up.body === 'hello-v2', up.body);

  // external config file edit triggers notify hot reload
  const cfgPath = path.join(dataDir, 'lucky.json');
  const onDisk = JSON.parse(fs.readFileSync(cfgPath, 'utf8'));
  onDisk.webservice.rules.find(x => x.RuleKey === 'ruletxt1').ProxyList[0].CustomOutputText = 'hello-external';
  fs.writeFileSync(cfgPath, JSON.stringify(onDisk));
  let externalOk = false;
  for (let i = 0; i < 30; i++) {
    await sleep(100);
    up = await rawHttp(18701, 'anything.local', '/');
    if (up.body === 'hello-external') { externalOk = true; break; }
  }
  check('external lucky.json edit hot reloads listener', externalOk, up.body);

  // 5. reverseproxy rule: HTTP + streaming + headers + websocket
  const ruleProxy = {
    RuleKey: 'ruleprx1', RuleName: 'e2e proxy', Network: 'tcp4', ListenIP: '127.0.0.1', ListenPort: 18702,
    EnableTLS: false, Enable: true, IPFilterRule: 'disable',
    DefaultProxy: { Key: 'ruleprx1', GroupKey: '', WebServiceType: 'reverseproxy', Enable: true, Locations: ['/'], Domains: ['*'], OtherParams: {} },
    ProxyList: [{
      Key: 'subprx1', GroupKey: '', WebServiceType: 'reverseproxy', Enable: true,
      Locations: [`http://127.0.0.1:${upstreamPort}`], Domains: ['*'], OtherParams: {}
    }]
  };
  r = await req('POST', '/lucky/api/webservice/rules', { token, body: ruleProxy });
  check('create proxy rule', r.json?.ret === 0, r.text.slice(0, 200));
  check('proxy listener opened', await waitPort(18702));
  up = await rawHttp(18702, 'proxy.local', '/echo?a=1&b=2', { headers: { 'X-Forwarded-For': '10.1.2.3', 'X-Real-IP': '10.1.2.3' } });
  let echo = JSON.parse(up.body);
  check('reverse proxy forwards path+query', echo.url === '/echo?a=1&b=2', up.body);
  check('reverse proxy adds XFF', (echo.headers['x-forwarded-for'] || '').includes('10.1.2.3'));
  check('reverse proxy upstream response header', up.headers['x-upstream'] === 'yes');
  up = await rawHttp(18702, 'proxy.local', '/echo-post', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{"hello":"world"}' });
  echo = JSON.parse(up.body);
  check('reverse proxy forwards POST body', echo.method === 'POST' && echo.body === '{"hello":"world"}');
  up = await rawHttp(18702, 'proxy.local', '/stream');
  check('reverse proxy streams response', up.body === 'chunk1-chunk2', up.body);

  // websocket via proxy
  const wsResult = await new Promise((resolve) => {
    const s = net.connect({ host: '127.0.0.1', port: 18702 }, () => {
      const key = Buffer.from('dGhlIHNhbXBsZSBub25jZQ==').toString('base64');
      s.write(`GET /ws HTTP/1.1\r\nHost: proxy.local\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ${key}\r\nSec-WebSocket-Version: 13\r\n\r\n`);
    });
    let data = Buffer.alloc(0);
    s.on('data', d => { data = Buffer.concat([data, d]); });
    s.on('end', () => resolve(data.toString('latin1')));
    s.on('error', () => resolve(data.toString('latin1')));
    setTimeout(() => { s.destroy(); resolve(data.toString('latin1')); }, 800);
  });
  check('websocket proxy returns 101', wsResult.startsWith('HTTP/1.1 101'), wsResult.slice(0, 80));
  check('websocket proxy relays upstream frame', wsResult.includes('hello-ws'), JSON.stringify(wsResult.slice(-80)));

  // 6. fileServer rule + file manager
  const docRoot = path.join(tmpRoot, 'docs');
  fs.mkdirSync(docRoot, { recursive: true });
  fs.writeFileSync(path.join(docRoot, 'hello.txt'), 'file-content-123');
  fs.writeFileSync(path.join(docRoot, 'index.html'), '<h1>dir-index</h1>');
  const ruleFile = {
    RuleKey: 'rulefile1', RuleName: 'e2e files', Network: 'tcp4', ListenIP: '127.0.0.1', ListenPort: 18703,
    EnableTLS: false, Enable: true, IPFilterRule: 'disable',
    DefaultProxy: { Key: 'rulefile1', GroupKey: '', WebServiceType: 'reverseproxy', Enable: true, Locations: ['/'], Domains: ['*'], OtherParams: {} },
    ProxyList: [{
      Key: 'subfile1', GroupKey: '', WebServiceType: 'fileServer', Enable: true,
      Locations: ['/'], Domains: ['*'],
      FileServerMountList: [{ Type: 'local', Param: docRoot, DisplayName: 'docs', Writable: true, IsLocalDir: true }],
      OtherParams: {}
    }]
  };
  r = await req('POST', '/lucky/api/webservice/rules', { token, body: ruleFile });
  check('create file rule', r.json?.ret === 0);
  check('file listener opened', await waitPort(18703));
  up = await rawHttp(18703, 'files.local', '/hello.txt');
  check('file server serves file', up.status === 200 && up.body === 'file-content-123', up.body);
  up = await rawHttp(18703, 'files.local', '/');
  check('file server serves index', up.status === 200 && up.body.includes('dir-index'), up.body);
  const bigBody = '0123456789abcdef'.repeat(512); // 8192 bytes: exercises the io_uring sendfile path
  fs.writeFileSync(path.join(docRoot, 'big.txt'), bigBody);
  up = await rawHttp(18703, 'files.local', '/big.txt');
  const bigEtag = up.headers.etag;
  check('file server serves 8K file (sendfile)', up.status === 200 && up.body === bigBody && bigEtag, up.status + ' len=' + up.body.length);
  up = await rawHttp(18703, 'files.local', '/big.txt', { headers: { Range: 'bytes=100-5199' } });
  check('file server large range (sendfile offset)', up.status === 206 && up.headers['content-range'] === 'bytes 100-5199/8192' && up.body === bigBody.slice(100, 5200), up.status + ' ' + up.headers['content-range']);
  up = await rawHttp(18703, 'files.local', '/big.txt', { method: 'HEAD' });
  check('file server HEAD large file', up.status === 200 && up.headers['content-length'] === '8192' && up.body === '', up.status + ' ' + up.headers['content-length']);
  up = await rawHttp(18703, 'files.local', '/big.txt', { headers: { 'If-None-Match': bigEtag } });
  check('file server ETag 304', up.status === 304 && up.body === '', up.status);
  r = await req('GET', '/lucky/api/webservice/rulefile1/subfile1/files/0?op=meta', { token });
  check('file manager meta', r.json?.ret === 0 && r.json?.writable === true, r.text.slice(0, 200));
  r = await req('GET', '/lucky/api/webservice/rulefile1/subfile1/files/0?op=list&path=/', { token });
  check('file manager list', r.json?.entries?.some(e => e.name === 'hello.txt'), r.text.slice(0, 200));
  r = await req('POST', '/lucky/api/webservice/rulefile1/subfile1/files/0?op=mkdir', { token, body: { path: '/newdir' } });
  check('file manager mkdir', r.json?.ret === 0 && fs.existsSync(path.join(docRoot, 'newdir')));
  r = await req('PUT', '/lucky/api/webservice/rulefile1/subfile1/files/0?op=content&path=/newdir/a.txt', { token, body: 'written-via-fm' });
  check('file manager content write', r.json?.ret === 0 && fs.readFileSync(path.join(docRoot, 'newdir/a.txt'), 'utf8') === 'written-via-fm');
  r = await req('GET', '/lucky/api/webservice/rulefile1/subfile1/files/0?op=read&path=/newdir/a.txt', { token });
  check('file manager read', r.json?.content === 'written-via-fm');

  // 7. redirect rule
  const ruleRedirect = {
    RuleKey: 'ruleredir1', RuleName: 'e2e redirect', Network: 'tcp4', ListenIP: '127.0.0.1', ListenPort: 18704,
    EnableTLS: false, Enable: true, IPFilterRule: 'disable',
    DefaultProxy: { Key: 'ruleredir1', GroupKey: '', WebServiceType: 'reverseproxy', Enable: true, Locations: ['/'], Domains: ['*'], OtherParams: {} },
    ProxyList: [{
      Key: 'subredir1', GroupKey: '', WebServiceType: 'redirect', Enable: true,
      Locations: ['/'], Domains: ['*'], CustomOutputText: 'https://example.com$request_uri',
      OtherParams: { RedirectType: 302 }
    }]
  };
  r = await req('POST', '/lucky/api/webservice/rules', { token, body: ruleRedirect });
  check('create redirect rule', r.json?.ret === 0);
  await waitPort(18704);
  up = await rawHttp(18704, 'redir.local', '/foo?x=1');
  check('redirect status + location', up.status === 302 && up.headers.location === 'https://example.com/foo?x=1', JSON.stringify(up.headers));

  // 8. groups CRUD
  r = await req('POST', '/lucky/api/webservice/groups', { token, body: { Name: 'e2e-group' } });
  check('create group', r.json?.ret === 0 && r.json?.Key, r.text);
  const gkey = r.json.Key;
  r = await req('PUT', '/lucky/api/webservice/groups', { token, body: { Key: gkey, Name: 'e2e-group2' } });
  check('update group', r.json?.ret === 0);
  r = await req('GET', '/lucky/api/webservice/groups', { token });
  check('groups list', r.json?.list?.some(g => g.Key === gkey && g.Name === 'e2e-group2'));
  r = await req('DELETE', '/lucky/api/webservice/groups', { token, body: { Key: gkey } });
  check('delete group', r.json?.ret === 0);

  // 9. subrule config save hot swap / delete
  const subRule = { Key: 'subtxt1', GroupKey: '', WebServiceType: 'textoutput', Enable: true, Locations: ['/'], Domains: ['*'], CustomOutputText: 'hello-subcfg', OtherParams: { CustomOutputContentType: 'text/plain', CustomOutputStatusCode: 200 } };
  r = await req('PUT', '/lucky/api/webservice/ruletxt1/subtxt1/config', { token, body: subRule });
  check('subrule config PUT', r.json?.ret === 0, r.text.slice(0, 150));
  await sleep(200);
  up = await rawHttp(18701, 'anything.local', '/');
  check('subrule config hot swapped', up.body === 'hello-subcfg', up.body);

  // 10. IP filter rule & blocking
  r = await req('GET', '/lucky/api/ipfliter/list', { token });
  check('ipfilter list has builtins', r.json?.list?.some(x => x.Key === 'globalblacklist'));
  r = await req('PUT', '/lucky/api/ipfliter/porttrapconf', { token, body: { configure: { Enable: true, TCPPorts: [18800] } } });
  check('ipfilter porttrapconf save', r.json?.ret === 0, r.text.slice(0, 100));
  r = await req('GET', '/lucky/api/ipfliter/porttrapconf', { token });
  check('ipfilter porttrapconf persisted', r.json?.configure?.Enable === true && r.json?.configure?.TCPPorts?.[0] === 18800);
  // blacklist 127.0.0.1 via globalblacklist member then access text listener
  r = await req('PUT', '/lucky/api/ipfliter/list/globalblacklist', { token, body: { Key: 'globalblacklist', Name: 'globalblacklist', Action: 1, Members: ['127.0.0.1'] } });
  check('ipfilter globalblacklist update', r.json?.ret === 0, r.text.slice(0, 100));
  await sleep(150);
  up = await rawHttp(18701, 'anything.local', '/');
  check('IP filter blocks blacklisted client', up.status === 403, up.status + ' ' + up.body.slice(0, 100));
  r = await req('PUT', '/lucky/api/ipfliter/list/globalblacklist', { token, body: { Key: 'globalblacklist', Name: 'globalblacklist', Action: 1, Members: [] } });
  await sleep(150);
  up = await rawHttp(18701, 'anything.local', '/');
  check('IP filter unblocked after member removal', up.status === 200, up.status + ' ' + up.body.slice(0, 100));

  // 11. basic auth subrule
  r = await req('PUT', '/lucky/api/webservice/ruletxt1/subtxt1/config', { token, body: { ...subRule, EnableBasicAuth: true, BasicAuthUserList: 'alice:secret' } });
  check('basic auth subrule update', r.json?.ret === 0);
  await sleep(200);
  up = await rawHttp(18701, 'anything.local', '/');
  check('basic auth rejects anonymous', up.status === 401 && /Basic/.test(up.headers['www-authenticate'] || ''), JSON.stringify(up.headers));
  up = await rawHttp(18701, 'anything.local', '/', { headers: { Authorization: 'Basic ' + Buffer.from('alice:secret').toString('base64') } });
  check('basic auth accepts valid credentials', up.status === 200 && up.body === 'hello-subcfg');
  // restore no auth
  await req('PUT', '/lucky/api/webservice/ruletxt1/subtxt1/config', { token, body: subRule });

  // 12. WebAuth login form flow
  r = await req('PUT', '/lucky/api/webservice/ruletxt1/subtxt1/config', { token, body: { ...subRule, EnableBasicAuth: false, BasicAuthUserList: 'bob:pw', OtherParams: { ...subRule.OtherParams, WebAuth: true, WebAuthPathPrefix: '/__6c75636b79_webauth__' } } });
  check('webauth subrule update', r.json?.ret === 0);
  await sleep(200);
  up = await rawHttp(18701, 'anything.local', '/');
  check('webauth redirects/prompts unauthenticated', [200, 302, 307, 401].includes(up.status), up.status + ' ' + up.body.slice(0, 100));
  // submit login
  up = await rawHttp(18701, 'anything.local', '/__6c75636b79_webauth__', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: 'username=bob&password=pw' });
  const cookie = [].concat(up.headers['set-cookie'] || []).join(';').match(/lucky_webauth=([^;]+)/)?.[0];
  check('webauth login sets cookie', up.status === 302 && !!cookie, JSON.stringify(up.headers));
  if (cookie) {
    up = await rawHttp(18701, 'anything.local', '/', { headers: { Cookie: cookie } });
    check('webauth cookie grants access', up.status === 200 && up.body === 'hello-subcfg', up.status + ' ' + up.body);
  }
  await req('PUT', '/lucky/api/webservice/ruletxt1/subtxt1/config', { token, body: subRule });
  r = await req('GET', '/lucky/api/webservice/webauth/sessions', { token });
  check('webauth sessions endpoint', r.json?.ret === 0 && Array.isArray(r.json?.list));

  // 13. TLS rule with default dynamic self-signed certificate
  const ruleTls = {
    RuleKey: 'ruletls1', RuleName: 'e2e tls', Network: 'tcp4', ListenIP: '127.0.0.1', ListenPort: 18705,
    EnableTLS: true, TLSMinVersion: 3, Enable: true, IPFilterRule: 'disable',
    DefaultProxy: { Key: 'ruletls1', GroupKey: '', WebServiceType: 'reverseproxy', Enable: true, Locations: ['/'], Domains: ['*'], OtherParams: {} },
    ProxyList: [{ Key: 'subtls1', GroupKey: '', WebServiceType: 'textoutput', Enable: true, Locations: ['/'], Domains: ['*'], CustomOutputText: 'tls-ok', OtherParams: { CustomOutputContentType: 'text/plain', CustomOutputStatusCode: 200 } }]
  };
  r = await req('POST', '/lucky/api/webservice/rules', { token, body: ruleTls });
  check('create TLS rule', r.json?.ret === 0, r.text.slice(0, 200));
  await waitPort(18705);
  let tlsResult = '';
  try {
    const https = await import('node:https');
    tlsResult = await new Promise((resolve, reject) => {
      process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
      const rq = https.get({ host: '127.0.0.1', port: 18705, path: '/', rejectUnauthorized: false }, res => {
        let b = ''; res.on('data', d => b += d); res.on('end', () => resolve(res.statusCode + ':' + b));
      });
      rq.on('error', reject);
    });
  } catch (e) { tlsResult = 'ERR:' + e.message; }
  check('TLS listener serves via dynamic cert', tlsResult === '200:tls-ok', tlsResult);

  // 14. DDNS CRUD + manual sync callback
  const ddnsTask = {
    TaskName: 'e2e-ddns', TaskType: 'IPv4', Enable: true,
    V4QueryIPEnable: true, V4QueryIPType: 'url', V4QueryUrl: `http://127.0.0.1:${upstreamPort}/ip4`,
    V4NetInterface: '', V4GetIPScript: '', GetType: '', URL: '',
    DNS: { Name: 'callback', Callback: { URL: `http://127.0.0.1:${upstreamPort}/webhook`, Method: 'POST', RequestBody: '{"ip":"{ipv4Addr}","task":"e2e"}', Headers: [] } },
    Records: []
  };
  r = await req('POST', '/lucky/api/ddns/task', { token, body: ddnsTask });
  check('create ddns task', r.json?.ret === 0 && r.json?.TaskKey, r.text.slice(0, 200));
  const ddnsKey = r.json.TaskKey;
  r = await req('GET', `/lucky/api/ddns/task/${ddnsKey}`, { token });
  check('get ddns task', r.json?.task?.TaskKey === ddnsKey && r.json?.task?.TaskName === 'e2e-ddns', r.text.slice(0, 200));
  webhookCalls = [];
  r = await req('POST', `/lucky/api/ddns/manualSync/${ddnsKey}`, { token });
  check('ddns manual sync response', r.json?.ret === 0, r.text.slice(0, 250));
  check('ddns resolved IP via URL provider', JSON.stringify(r.json).includes('203.0.113.7'), r.text.slice(0, 300));
  check('ddns callback webhook received IP', webhookCalls.some(c => c.url === '/webhook' && c.body.includes('203.0.113.7')), JSON.stringify(webhookCalls));
  r = await req('GET', '/lucky/api/ddns/configure', { token });
  check('ddns configure shape', !!r.json?.ddnsconfigure);
  r = await req('PUT', '/lucky/api/ddns/configure', { token, body: { ddnsconfigure: { ...r.json.ddnsconfigure, Intervals: 60 } } });
  check('ddns configure save', r.json?.ret === 0);
  r = await req('GET', '/lucky/api/ddns/logs', { token });
  check('ddns logs', r.json?.ret === 0 && r.json.logs.length > 0);

  // 14b. DDNS provider integration through dns-update (mock Volcengine endpoint)
  const ddnsVolcTask = {
    TaskName: 'e2e-ddns-volcengine', TaskType: 'IPv4', Enable: false, Intervals: 60, FirstCheckDelay: 3600,
    V4QueryIPEnable: true, V4QueryIPType: 'url', V4QueryUrl: `http://127.0.0.1:${upstreamPort}/ip4`,
    V4NetInterface: '', V4GetIPScript: '',
    DNS: {
      Name: 'volcengine', ID: 'AK-E2E', Secret: 'SK-E2E', Region: 'cn-north-1',
      Host: `127.0.0.1:${upstreamPort}`, Scheme: 'http'
    },
    Records: [{
      Key: 'ec1', Disable: false,
      SyncRecordData: {
        type: 'A', DomainName: 'e2e.example.com', SubDomainName: 'home',
        fullDomainName: 'home.e2e.example.com', ttl: 60
      }
    }]
  };
  r = await req('POST', '/lucky/api/ddns/task', { token, body: ddnsVolcTask });
  check('create dns-update provider task', r.json?.ret === 0 && r.json?.TaskKey, r.text.slice(0, 200));
  const ddnsVolcKey = r.json?.TaskKey || '';
  r = await req('GET', `/lucky/api/ddns/task/${ddnsVolcKey}`, { token });
  check('dns-update provider config persisted', r.json?.task?.DNS?.Name === 'volcengine' && r.json?.task?.DNS?.Region === 'cn-north-1', r.text.slice(0, 250));
  r = await req('POST', `/lucky/api/ddns/manualSync/${ddnsVolcKey}`, { token });
  check('dns-update provider manual sync succeeds', r.json?.ret === 0 && r.json?.result?.success === true, r.text.slice(0, 300));
  const volcActions = upstreamCalls.filter(c => c.url.includes('Action='));
  check('dns-update provider queried zones and records',
    volcActions.some(c => c.url.includes('Action=ListZones') && c.body.includes('e2e.example.com'))
      && volcActions.some(c => c.url.includes('Action=ListRecords') && c.body.includes('"Host":"home"')),
    JSON.stringify(volcActions.map(c => ({ u: c.url, b: c.body }))));
  check('dns-update provider replaced stale record with resolved IP',
    volcActions.some(c => c.url.includes('Action=DeleteRecord') && c.body.includes('"RecordID":"77"'))
      && volcActions.some(c => c.url.includes('Action=CreateRecord') && c.body.includes('203.0.113.7') && c.body.includes('"Host":"home"')),
    JSON.stringify(volcActions.map(c => ({ u: c.url, b: c.body }))));

  // 14c. Remaining Lucky DNS providers: aliesa, edgeone, dnshe, dnsla, dnspod, dnspodcom, dynadot, jdcloud, west
  async function runProviderCase(label, provider, id, secret, extraDns, subs, verify, recordType = 'A') {
    const records = subs.map((sub, idx) => ({
      Key: `${label}${idx + 1}`, Disable: false,
      SyncRecordData: {
        type: recordType, DomainName: 'e2e.example.com', SubDomainName: sub,
        fullDomainName: `${sub}.e2e.example.com`, ttl: 60
      }
    }));
    const task = {
      TaskName: `e2e-ddns-${label}`, TaskType: 'IPv4', Enable: false, Intervals: 60, FirstCheckDelay: 3600,
      V4QueryIPEnable: true, V4QueryIPType: 'url', V4QueryUrl: `http://127.0.0.1:${upstreamPort}/ip4`,
      V4NetInterface: '', V4GetIPScript: '',
      DNS: { Name: provider, ID: id, Secret: secret, Host: `127.0.0.1:${upstreamPort}`, Scheme: 'http', ...extraDns },
      Records: records
    };
    const before = upstreamCalls.length;
    let r = await req('POST', '/lucky/api/ddns/task', { token, body: task });
    check(`create ddns task ${label}`, r.json?.ret === 0 && !!r.json?.TaskKey, r.text.slice(0, 200));
    const key = r.json?.TaskKey || '';
    r = await req('POST', `/lucky/api/ddns/manualSync/${key}`, { token });
    check(`ddns ${label} manual sync succeeds`, r.json?.ret === 0 && r.json?.result?.success === true, r.text.slice(0, 320));
    const calls = upstreamCalls.slice(before);
    check(`ddns ${label} API calls`, verify(calls), JSON.stringify(calls.map(c => ({ m: c.method, u: c.url.slice(0, 200), a: String(c.headers.authorization || c.headers['x-api-key'] || c.headers['x-tc-action'] || '').slice(0, 70), b: c.body.slice(0, 180) }))));
  }

  await runProviderCase('aliesa', 'aliesa', 'E2E_AK', 'E2E-SK', {}, ['home', 'new'], calls =>
    calls.some(c => c.url.includes('Action=ListSites') && c.url.includes('AccessKeyId=E2E_AK') && c.url.includes('Signature='))
    && calls.some(c => c.url.includes('Action=UpdateRecord') && c.url.includes('RecordId=301') && c.url.includes('Type=A%2FAAAA') && decodeURIComponent(c.url).includes('"value":"203.0.113.7"'))
    && calls.some(c => c.url.includes('Action=CreateRecord') && c.url.includes('RecordName=new.e2e.example.com') && c.url.includes('Type=A%2FAAAA') && decodeURIComponent(c.url).includes('"value":"203.0.113.7"') && c.url.includes('Proxied=true')),
    'ALIESAIPS'
  );
  await runProviderCase('edgeone', 'edgeone', 'E2E-SID', 'E2E-SKEY', {}, ['home', 'new'], calls =>
    calls.some(c => c.headers['x-tc-action'] === 'ModifyDnsRecords' && c.body.includes('"RecordId":"eo-rec-1"') && c.body.includes('"Content":"203.0.113.7"') && String(c.headers.authorization || '').startsWith('TC3-HMAC-SHA256 Credential=E2E-SID/'))
    && calls.some(c => c.headers['x-tc-action'] === 'CreateDnsRecord' && c.body.includes('new.e2e.example.com') && c.body.includes('203.0.113.7'))
  );
  await runProviderCase('dnshe', 'dnshe', 'DHE-KEY', 'DHE-SECRET', {}, ['home', 'new'], calls =>
    calls.some(c => c.url.includes('endpoint=subdomains') && c.headers['x-api-key'] === 'DHE-KEY' && c.headers['x-api-secret'] === 'DHE-SECRET')
    && calls.some(c => c.url.includes('action=update') && c.headers['x-api-key'] === 'DHE-KEY' && c.body.includes('"id":5101') && c.body.includes('203.0.113.7'))
    && calls.some(c => c.url.includes('action=create') && c.body.includes('"name":"new"') && c.body.includes('203.0.113.7'))
  );
  await runProviderCase('dnsla', 'dnsla', 'E2E-ID', 'E2E-KEY', {}, ['home', 'new'], calls =>
    calls.some(c => c.url.startsWith('/api/recordList') && c.headers.authorization === 'Basic ' + Buffer.from('E2E-ID:E2E-KEY').toString('base64'))
    && calls.some(c => c.method === 'PUT' && c.body.includes('"Id":"55"') && c.body.includes('203.0.113.7'))
    && calls.some(c => c.method === 'POST' && c.body.includes('"Host":"new"') && c.body.includes('203.0.113.7'))
  );
  await runProviderCase('dnspod', 'dnspod', '12345', 'TOK', {}, ['home', 'new'], calls =>
    calls.some(c => c.url === '/Record.Modify' && c.body.includes('login_token=12345%2CTOK') && c.body.includes('record_id=88') && c.body.includes('value=203.0.113.7'))
    && calls.some(c => c.url === '/Record.Create' && c.body.includes('sub_domain=new') && c.body.includes('value=203.0.113.7'))
  );
  await runProviderCase('dnspodcom', 'dnspodcom', '67890', 'TOKCOM', {}, ['home', 'new'], calls =>
    calls.some(c => c.url === '/Domain.Info' && c.body.includes('user_token=67890%2CTOKCOM'))
    && calls.some(c => c.url === '/Record.Modify' && c.body.includes('domain_id=4242') && c.body.includes('record_id=89') && c.body.includes('record_line=default') && c.body.includes('user_token=67890%2CTOKCOM'))
    && calls.some(c => c.url === '/Record.Create' && c.body.includes('sub_domain=new') && c.body.includes('domain_id=4242') && c.body.includes('user_token=67890%2CTOKCOM'))
  );
  await runProviderCase('dynadot', 'dynadot', '', 'DYN-PWD', {}, ['home'], calls =>
    calls.some(c => c.url === '/set_ddns' && c.body.includes('domain=e2e.example.com') && c.body.includes('subDomain=home') && c.body.includes('type=A') && c.body.includes('ip=203.0.113.7') && c.body.includes('pwd=DYN-PWD') && c.body.includes('containRoot=false'))
  );
  await runProviderCase('jdcloud', 'jdcloud', 'JD-AK', 'JD-SK', { Region: 'cn-north-1' }, ['home', 'new'], calls => {
    const put = calls.find(c => c.method === 'PUT' && c.url.includes('/domain/7001/ResourceRecord/8001'));
    const post = calls.find(c => c.method === 'POST' && c.url.endsWith('/domain/7001/ResourceRecord'));
    let putBody = {}, postBody = {};
    try { putBody = JSON.parse(put?.body || '{}'); } catch {}
    try { postBody = JSON.parse(post?.body || '{}'); } catch {}
    return !!put && String(put.headers.authorization || '').startsWith('JDCLOUD2-HMAC-SHA256 Credential=JD-AK/')
      && putBody.regionId === 'cn-north-1' && putBody.domainId === '7001' && putBody.resourceRecordId === '8001'
      && putBody.req?.hostValue === '203.0.113.7' && putBody.req?.domainName === 'e2e.example.com'
      && !!post && postBody.regionId === 'cn-north-1' && postBody.domainId === '7001'
      && postBody.req?.hostRecord === 'new' && postBody.req?.hostValue === '203.0.113.7';
  });
  await runProviderCase('west', 'west', 'WESTUSER', 'WESTPASS', {}, ['home', 'new'], calls =>
    calls.some(c => c.url.includes('act=moddnsrecord') && c.body.includes('id=6001') && c.body.includes('value=203.0.113.7') && /token=[0-9a-f]{32}/.test(c.body))
    && calls.some(c => c.url.includes('act=adddnsrecord') && c.body.includes('host=new') && c.body.includes('value=203.0.113.7') && c.body.includes('username=WESTUSER'))
  );

  // 15. SSL CRUD + setting
  r = await req('GET', '/lucky/api/ssl/setting', { token });
  check('ssl setting shape', r.json?.ret === 0 && Array.isArray(r.json?.certificateOptions));
  r = await req('PUT', '/lucky/api/ssl/setting', { token, body: { ...r.json, defaultCertificateKey: '', autoSelectIPCertificate: true } });
  check('ssl setting save', r.json?.ret === 0);
  r = await req('POST', '/lucky/api/ssl', { token, body: { Key: 'ssltest1', Remark: 'e2e-cert', Enable: true, CertsInfo: { Domains: ['e2e.local'] } } });
  check('ssl create item', r.json?.ret === 0, r.text.slice(0, 150));
  r = await req('GET', '/lucky/api/ssl', { token });
  check('ssl list includes item', r.json?.list?.some(x => x.Key === 'ssltest1'), r.text.slice(0, 200));
  r = await req('DELETE', '/lucky/api/ssl/ssltest1', { token });
  check('ssl delete item', r.json?.ret === 0);
  r = await req('POST', '/lucky/api/ssl/generate', { token, body: { domains: ['e2e.local', '*.e2e.local'] } });
  check('ssl self-signed generate', r.json?.ret === 0 && String(r.json?.certPem).includes('BEGIN CERTIFICATE') && String(r.json?.keyPem).includes('PRIVATE KEY'), r.text.slice(0, 160));
  const genCert = r.json?.certPem, genKey = r.json?.keyPem;
  if (genCert && genKey) {
    r = await req('POST', '/lucky/api/ssl', { token, body: { Key: 'sslgen1', Remark: 'e2e-generated', Enable: true, CertPEM: genCert, KeyPEM: genKey, CertsInfo: { Domains: ['e2e.local', '*.e2e.local'] } } });
    check('ssl save generated cert', r.json?.ret === 0, r.text.slice(0, 150));
    r = await req('GET', '/lucky/api/ssl', { token });
    check('ssl generated cert listed', r.json?.list?.some(x => x.Key === 'sslgen1'), r.text.slice(0, 200));
    r = await req('DELETE', '/lucky/api/ssl/sslgen1', { token });
    check('ssl generated cert delete', r.json?.ret === 0);
  }

  // 16. cron CRUD + trigger webhook job
  const cronTask = {
    Name: 'e2e-cron', Enable: true, Type: 1,
    ExecSecond: 5, ExecMinute: 30, ExecHour: 3,
    Jobs: [{ Key: 'job1', Remark: 'hook', Type: 'Webhook', Options: { URL: `http://127.0.0.1:${upstreamPort}/cronhook`, Method: 'POST', Body: '{"cron":"ran"}' } }]
  };
  r = await req('POST', '/lucky/api/cron/list', { token, body: cronTask });
  check('cron create', r.json?.ret === 0, r.text.slice(0, 200));
  r = await req('GET', '/lucky/api/cron/list', { token });
  const createdCron = r.json?.list?.find(x => x.Name === 'e2e-cron');
  check('cron list includes task', !!createdCron && createdCron.Jobs?.length === 1, r.text.slice(0, 300));
  webhookCalls = [];
  if (createdCron) {
    r = await req('POST', '/lucky/api/cron/jobs/trigger', { token, body: { cronKey: createdCron.Key, jobIndex: 0 } });
    check('cron trigger endpoint', r.json?.ret === 0, r.text.slice(0, 200));
    check('cron job delivered webhook', webhookCalls.length > 0, JSON.stringify(webhookCalls));
    r = await req('GET', '/lucky/api/cron/logs', { token });
    check('cron logs recorded', r.json?.ret === 0 && r.json.logs.length > 0, r.text.slice(0, 200));
    r = await req('DELETE', '/lucky/api/cron/list', { token, body: { Key: createdCron.Key } });
    check('cron delete', r.json?.ret === 0);
  }
  r = await req('GET', '/lucky/api/cron/boot-status', { token });
  check('cron boot status', r.json?.status?.available === true);

  // 17. portforward TCP + STUN UDP
  const echoServer = net.createServer(s => { s.on('data', d => s.write(Buffer.concat([Buffer.from('echo:'), d]))); });
  await new Promise(r => echoServer.listen(18711, '127.0.0.1', r));
  const pf = { Key: 'pftest1', Name: 'e2e pf', Enable: true, Network: 'tcp4', ListenIP: '127.0.0.1', ListenPort: 18710, TargetIP: '127.0.0.1', TargetPort: 18711 };
  r = await req('POST', '/lucky/api/portforward', { token, body: pf });
  check('portforward create', r.json?.ret === 0, r.text.slice(0, 200));
  check('portforward listener opens', await waitPort(18710, 3000));
  const pfOut = await new Promise((resolve, reject) => {
    const s = net.connect({ host: '127.0.0.1', port: 18710 }, () => s.write('ping'));
    let d = ''; s.on('data', c => { d += c.toString(); if (d === 'echo:ping') { s.end(); resolve(d); } });
    s.on('error', reject); setTimeout(() => resolve(d), 1000);
  });
  check('portforward forwards tcp payload', pfOut === 'echo:ping', pfOut);
  echoServer.close();
  // STUN UDP responder
  const stunRule = { Key: 'stuntest1', Name: 'e2e stun', Enable: true, ListenIP: '127.0.0.1', ListenPort: 18712, TargetIP: '127.0.0.1', TargetPort: 18713 };
  r = await req('POST', '/lucky/api/stunrule', { token, body: stunRule });
  check('stun rule create', r.json?.ret === 0, r.text.slice(0, 150));
  await sleep(250);
  const stunResp = await new Promise((resolve) => {
    const sock = dgram.createSocket('udp4');
    const reqBuf = Buffer.alloc(20);
    reqBuf.writeUInt16BE(1, 0); reqBuf.writeUInt32BE(0x2112a442, 4);
    crypto.randomFillSync(reqBuf, 8, 12);
    sock.on('message', (msg) => { sock.close(); resolve(msg); });
    sock.send(reqBuf, 18712, '127.0.0.1');
    setTimeout(() => { try { sock.close(); } catch {} resolve(Buffer.alloc(0)); }, 1000);
  });
  check('STUN binding response', stunResp.length >= 20 && stunResp.readUInt16BE(0) === 0x0101, stunResp.toString('hex'));
  r = await req('GET', '/lucky/api/stunrule/stuntest1', { token });
  check('stunrule key alias GET', r.json?.ret === 0 && r.json?.rule?.Key === 'stuntest1', r.text.slice(0, 150));
  r = await req('GET', '/lucky/api/stun/results', { token });
  check('stun results endpoint', r.status === 200 && r.json?.ret === 0 && typeof r.json.results === 'object', r.text.slice(0, 120));
  r = await req('GET', '/lucky/api/stun/logs', { token });
  check('stun logs endpoint', r.status === 200 && r.json?.ret === 0 && Array.isArray(r.json.logs), r.text.slice(0, 120));
  const stunRule2 = { ...stunRule, ListenPort: 18714 };
  r = await req('PUT', '/lucky/api/stunrule/stuntest1', { token, body: stunRule2 });
  check('stun hot reload port PUT', r.json?.ret === 0, r.text.slice(0, 150));
  await sleep(350);
  const stunResp2 = await new Promise((resolve) => {
    const sock = dgram.createSocket('udp4');
    const reqBuf = Buffer.alloc(20);
    reqBuf.writeUInt16BE(1, 0); reqBuf.writeUInt32BE(0x2112a442, 4);
    crypto.randomFillSync(reqBuf, 8, 12);
    sock.on('message', (msg) => { sock.close(); resolve(msg); });
    sock.send(reqBuf, 18714, '127.0.0.1');
    setTimeout(() => { try { sock.close(); } catch {} resolve(Buffer.alloc(0)); }, 800);
  });
  check('STUN rebinds to new port', stunResp2.length >= 20 && stunResp2.readUInt16BE(0) === 0x0101, stunResp2.toString('hex'));
  r = await req('DELETE', '/lucky/api/stunrule/stuntest1', { token });
  check('stunrule key alias DELETE', r.json?.ret === 0, r.text.slice(0, 150));
  r = await req('GET', '/lucky/api/stunrule/stuntest1', { token });
  check('stunrule deleted', r.json?.ret === -1 || !r.json?.rule, r.text.slice(0, 120));

  // 18. other module CRUD surfaces
  r = await req('POST', '/lucky/api/security-groups', { token, body: { Name: 'sg-e2e', Users: [] } });
  check('security group create', r.json?.ret === 0, r.text.slice(0, 100));
  r = await req('GET', '/lucky/api/security-groups', { token });
  check('security group list', r.json?.list?.some(x => x.Name === 'sg-e2e'));
  r = await req('POST', '/lucky/api/security-groups/users', { token, body: { Username: 'e2euser', Password: 'pw' } });
  check('security group user create', r.json?.ret === 0);
  r = await req('GET', '/lucky/api/security-groups/users', { token });
  check('security group users list', r.json?.list?.some(x => x.Username === 'e2euser'));
  r = await req('POST', '/lucky/api/message-channels', { token, body: { Key: 'msg1', Name: 'hook', Type: 'webhook', Enable: true, Config: { URL: 'http://127.0.0.1/x' } } });
  check('message channel create', r.json?.ret === 0);
  r = await req('GET', '/lucky/api/message-channels', { token });
  check('message channel list', r.json?.list?.some(x => x.Key === 'msg1'));
  r = await req('GET', '/lucky/api/webservice/message-callback-channels', { token });
  check('message callback channels endpoint', r.json?.ret === 0);
  r = await req('GET', '/lucky/api/webterminal/shells', { token });
  check('webterminal shells', r.json?.ret === 0 && Array.isArray(r.json.shells) && r.json.shells.length > 0, r.text.slice(0, 200));
  r = await req('POST', '/lucky/api/webterminal/connections', { token, body: { Key: 'term1', Name: 'local', Type: 'local', Shell: '/bin/sh', Enable: true } });
  check('webterminal connection create', r.json?.ret === 0, r.text.slice(0, 150));
  r = await req('GET', '/lucky/api/webterminal/connections', { token });
  check('webterminal connections list', r.json?.list?.some(x => x.Key === 'term1'));
  r = await req('GET', '/lucky/api/webterminal/sessions', { token });
  check('webterminal sessions list', r.json?.ret === 0 && (r.json.list === null || Array.isArray(r.json.list)));
  r = await req('PUT', '/lucky/api/webterminal/config', { token, body: { config: { idleTimeout: 45, bufferSize: 2048, heartbeatInterval: 30, maxSessions: 10, sessionKeepAlive: 60 } } });
  check('webterminal config save', r.json?.ret === 0);
  r = await req('GET', '/lucky/api/webterminal/config', { token });
  check('webterminal config read', r.json?.config?.idleTimeout === 45);
  r = await req('GET', '/lucky/api/webdav/configure', { token });
  check('webdav configure', r.json?.ret === 0 && r.json?.configure);
  r = await req('GET', '/lucky/api/ftpserver/configure', { token });
  check('ftpserver configure', r.json?.ret === 0 && r.json?.configure);
  r = await req('GET', '/lucky/api/wol/devices', { token });
  check('wol devices', r.json?.ret === 0 && Array.isArray(r.json.groups));

  // 19. WOL wakeup magic packet
  const udpSock = dgram.createSocket('udp4');
  await new Promise(r => udpSock.bind(18720, '127.0.0.1', r));
  const magicPromise = new Promise(resolve => { udpSock.once('message', msg => resolve(msg)); setTimeout(() => resolve(Buffer.alloc(0)), 1000); });
  r = await req('POST', '/lucky/api/wol/device', { token, body: { Key: 'wol1', Name: 'pc', Mac: 'AA:BB:CC:DD:EE:FF', Broadcast: '127.0.0.1', Port: 18720 } });
  check('wol device create', r.json?.ret === 0, r.text.slice(0, 120));
  r = await req('POST', '/lucky/api/wol/device/wakeup', { token, body: { Key: 'wol1' } });
  check('wol wakeup api', r.json?.ret === 0, r.text.slice(0, 150));
  const magic = await magicPromise;
  check('wol magic packet received', magic.length === 102 && magic.subarray(0, 6).equals(Buffer.alloc(6, 0xff)) && magic.subarray(90, 96).equals(Buffer.from([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF])), magic.length);
  udpSock.close();

  // 20. remaining module surfaces
  const surfaces = [
    ['GET', '/lucky/api/iconlib/sources'], ['GET', '/lucky/api/ipdb/items'], ['GET', '/lucky/api/ipdb/configure'],
    ['GET', '/lucky/api/ingress-protection/config'], ['GET', '/lucky/api/ingress-protection/runtime'],
    ['GET', '/lucky/api/nativepasskey/state'], ['GET', '/lucky/api/luckyid'], ['GET', '/lucky/api/eventcenter/automation-rules'],
    ['GET', '/lucky/api/storagemanagement/list'], ['GET', '/lucky/api/thirdPartyAuthManager/config'],
    ['GET', '/lucky/api/logscenter'], ['GET', '/lucky/api/logscenter/query'],
    ['GET', '/lucky/api/webservice/settings'], ['GET', '/lucky/api/webservice/frontend-state'],
    ['GET', '/lucky/api/webservice/auth-pages'], ['GET', '/lucky/api/webservice/error-responses'],
    ['GET', '/lucky/api/webservice/user-agent-filter'], ['GET', '/lucky/api/webservice/cgi/list'],
    ['GET', '/lucky/api/webservice/statistics/summary'], ['GET', '/lucky/api/webservice/statistics/meta'],
    ['GET', '/lucky/api/webservice/logs'], ['GET', '/lucky/api/docker/summary'],
    ['GET', '/lucky/api/backgrounds'], ['GET', '/lucky/api/status/module-overview'],
    ['GET', '/lucky/api/status/host-overview'], ['GET', '/lucky/api/firewall/status'],
    ['GET', '/lucky/api/update/status'], ['GET', '/lucky/api/netinterfaces']
  ];
  for (const [m, p] of surfaces) {
    const rr = await req(m, p, { token });
    check(`surface ${p}`, rr.status === 200 && rr.json && (rr.json.ret === 0 || rr.json.ret === 1), `status=${rr.status} ${rr.text.slice(0, 120)}`);
  }

  // ua filter
  r = await req('PUT', '/lucky/api/webservice/user-agent-filter', { token, body: { filter: { SafeUserAgentMode: 'blacklist', UserAgentfilter: ['BadBot'], UserAgentRegex: [] } } });
  check('ua filter save', r.json?.ret === 0);
  r = await req('POST', '/lucky/api/webservice/user-agent-filter/check', { token, body: { userAgent: 'Mozilla BadBot/1.0' } });
  check('ua filter check blocks', r.json?.ret === 0 && r.json?.blocked === true);

  // status ws binary gzip protobuf (official Vue console schema)
  try {
    const decodeStatusPb = (buf) => {
      let pos = 0;
      const varint = () => { let v = 0n, shift = 0n; for (;;) { const b = buf[pos++]; v |= BigInt(b & 0x7f) << shift; if (!(b & 0x80)) return v; shift += 7n; } };
      const out = {};
      while (pos < buf.length) {
        const key = Number(varint());
        const field = key >>> 3, wire = key & 7;
        if (wire === 0) {
          const v = varint();
          if (field === 1) out.ok = v !== 0n;
          else if (field === 3) out.totleMem = Number(v);
          else if (field === 4) out.usedMem = Number(v);
          else if (field === 7) out.goroutine = Number(v);
          else if (field === 8) out.processUsedMem = Number(v);
          else if (field === 13) out.handleCount = Number(v);
        } else if (wire === 5) {
          const v = buf.readFloatLE(pos); pos += 4;
          if (field === 5) out.usedCpu = v;
          else if (field === 6) out.currentProcessUsedCpu = v;
        } else if (wire === 2) {
          const len = Number(varint());
          const bytes = buf.subarray(pos, pos + len); pos += len;
          if (field === 16) out.runTime = bytes.toString('utf8');
          else if (field === 17) out.queryTime = bytes.toString('utf8');
          else if (field === 50) out.history = (out.history || 0) + 1;
        } else if (wire === 1) {
          pos += 8;
        } else break;
      }
      return out;
    };
    const wsData = await new Promise((resolve, reject) => {
      const url = `ws://127.0.0.1:${PORT}/lucky/api/status/ws?Lucky-Admin-Token=${token}`;
      const ws = new WebSocket(url);
      ws.binaryType = 'arraybuffer';
      ws.onmessage = ev => {
        try {
          const buf = zlib.gunzipSync(Buffer.from(ev.data));
          ws.close();
          resolve(decodeStatusPb(buf));
        } catch (e) { reject(e); }
      };
      ws.onerror = () => reject(new Error('ws error'));
      setTimeout(() => reject(new Error('ws timeout')), 3000);
    });
    check('status websocket pushes gzip protobuf status', wsData.ok === true && typeof wsData.totleMem === 'number' && wsData.totleMem > 0 && typeof wsData.usedCpu === 'number' && wsData.history >= 1, JSON.stringify(wsData));
  } catch (e) { check('status websocket pushes gzip status', false, e.message); }

  // 20b. trailing-slash normalization, extra SPA aliases and admin helpers
  r = await req('GET', '/lucky/api/status/', { token });
  check('trailing slash API route works', r.status === 200 && r.json?.ret === 0, r.text.slice(0, 120));
  r = await req('GET', '/lucky/api/stun/', { token });
  check('stun root list alias works', r.status === 200 && r.json?.ret === 0 && Array.isArray(r.json?.list), r.text.slice(0, 120));
  r = await req('GET', '/lucky/api/webservice', { token });
  check('webservice root alias lists rules', r.status === 200 && r.json?.ret === 0 && Array.isArray(r.json?.ruleList), r.text.slice(0, 120));
  r = await req('DELETE', '/lucky/api/webservice/statistics/daily/samples', { token });
  check('daily samples clear alias', r.status === 200 && r.json?.ret === 0);
  r = await req('POST', '/lucky/api/nativepasskey/bridge/check', { token, body: {} });
  check('nativepasskey bridge check POST', r.status === 200 && r.json?.ret === 0);
  r = await req('PUT', '/lucky/api/wol/groups', { token, body: { groups: [{ Key: 'default', Name: '', Collapsed: true }] } });
  check('wol groups save', r.json?.ret === 0, r.text.slice(0, 120));
  r = await req('PATCH', '/lucky/api/wol/group/collapsed', { token, body: { key: 'default', collapsed: false } });
  check('wol group collapsed patch', r.json?.ret === 0);
  r = await req('GET', '/lucky/api/wol/groups', { token });
  check('wol groups reflects patch', r.json?.groups?.some?.(g => g.Key === 'default' && g.Collapsed === false));
  const lpbPath = path.join(tmpRoot, 'lpb-test');
  r = await req('POST', '/lucky/api/local-path-browser/mkdir', { token, body: { path: lpbPath } });
  check('local path browser mkdir', r.json?.ret === 0 && fs.existsSync(lpbPath), r.text.slice(0, 120));
  r = await req('PUT', '/lucky/api/local-path-browser/rename', { token, body: { path: lpbPath, newName: 'lpb-renamed' } });
  const lpbRenamed = path.join(tmpRoot, 'lpb-renamed');
  check('local path browser rename', r.json?.ret === 0 && fs.existsSync(lpbRenamed), r.text.slice(0, 120));
  r = await req('DELETE', '/lucky/api/local-path-browser/path', { token, body: { path: lpbRenamed } });
  check('local path browser delete', r.json?.ret === 0 && !fs.existsSync(lpbRenamed), r.text.slice(0, 120));
  const cacheAsset = await req('GET', '/lucky/static/js/' + staticFiles[0]);
  check('static asset cache-control immutable', cacheAsset.status === 200 && /immutable/.test(cacheAsset.headers.get('cache-control') || ''));
  const opt = await fetch(BASE + '/lucky/api/status', { method: 'OPTIONS', headers: { Origin: 'http://example.test', 'Access-Control-Request-Method': 'GET' } });
  check('CORS preflight responds', opt.status === 200 || opt.status === 204);

  // 20b2. Docker Engine API control-plane tests (only when a Docker socket is reachable)
  const dockerSock = (process.env.DOCKER_HOST || 'unix:///var/run/docker.sock').replace(/^unix:\/\//, '');
  if (fs.existsSync(dockerSock)) {
    r = await req('GET', '/lucky/api/docker/summary', { token });
    check('docker summary reachable', r.status === 200 && r.json?.ret === 0 && r.json?.available === true && typeof r.json?.containers === 'number', r.text.slice(0, 150));
    if (r.json?.ret === 0) {
      const netName = 'lucky-e2e-net-' + Date.now();
      r = await req('POST', '/lucky/api/docker/networks/create', { token, body: { name: netName, driver: 'bridge' } });
      check('docker network create', r.json?.ret === 0, r.text.slice(0, 150));
      if (r.json?.ret === 0) {
        r = await req('GET', '/lucky/api/docker/networks', { token });
        check('docker network listed', JSON.stringify(r.json).includes(netName));
        r = await req('DELETE', '/lucky/api/docker/networks/' + encodeURIComponent(netName), { token });
        check('docker network delete', r.json?.ret === 0, r.text.slice(0, 150));
      }
      const volName = 'lucky-e2e-vol-' + Date.now();
      r = await req('POST', '/lucky/api/docker/volumes/create', { token, body: { name: volName } });
      check('docker volume create', r.json?.ret === 0, r.text.slice(0, 150));
      if (r.json?.ret === 0) {
        r = await req('GET', '/lucky/api/docker/volumes', { token });
        check('docker volume listed', JSON.stringify(r.json).includes(volName));
        r = await req('DELETE', '/lucky/api/docker/volumes/' + encodeURIComponent(volName), { token });
        check('docker volume delete', r.json?.ret === 0, r.text.slice(0, 150));
      }
    }
  } else {
    console.log('  skip docker tests (no unix socket at ' + dockerSock + ')');
  }

  // 20c. CRUD round-trips across remaining modules
  r = await req('POST', '/lucky/api/iconlib/sources', { token, body: { Alias: 'e2eicon', Type: 'http', Path: 'https://icons.example.invalid/', Enable: true } });
  check('iconlib source create', r.json?.ret === 0, r.text.slice(0, 120));
  r = await req('GET', '/lucky/api/iconlib/sources', { token });
  check('iconlib source listed', r.json?.sources?.some(s => s.Alias === 'e2eicon'));
  r = await req('DELETE', '/lucky/api/iconlib/sources/e2eicon', { token });
  check('iconlib source delete', r.json?.ret === 0);

  r = await req('POST', '/lucky/api/ipdb/items', { token, body: { Key: 'db1', Name: 'geo-db' } });
  check('ipdb item create', r.json?.ret === 0, r.text.slice(0, 120));
  r = await req('GET', '/lucky/api/ipdb/items', { token });
  check('ipdb item listed', r.json?.list?.some?.(x => x.Key === 'db1'));
  r = await req('GET', '/lucky/api/ipdb/query?ip=1.1.1.1', { token });
  check('ipdb query responds', r.json && (r.json.ret === 0 || r.json.ret === 1));
  r = await req('DELETE', '/lucky/api/ipdb/item/db1', { token });
  check('ipdb item delete by path', r.json?.ret === 0, r.text.slice(0, 120));

  r = await req('POST', '/lucky/api/storagemanagement/list', { token, body: { Key: 'st1', Name: 'local-store', Type: 'local', Params: { LocalPath: docRoot } } });
  check('storage item create', r.json?.ret === 0, r.text.slice(0, 120));
  r = await req('GET', '/lucky/api/storagemanagement/list', { token });
  check('storage item listed', JSON.stringify(r.json).includes('st1'));
  r = await req('DELETE', '/lucky/api/storagemanagement/list', { token, body: { Key: 'st1' } });
  check('storage item delete', r.json?.ret === 0);

  r = await req('POST', '/lucky/api/thirdPartyAuthManager/list', { token, body: { Key: 'tp1', Name: 'github' } });
  check('thirdparty create', r.json?.ret === 0, r.text.slice(0, 120));
  r = await req('GET', '/lucky/api/thirdPartyAuthManager/list', { token });
  check('thirdparty listed', JSON.stringify(r.json).includes('tp1'));
  r = await req('DELETE', '/lucky/api/thirdPartyAuthManager/list', { token, body: { Key: 'tp1' } });
  check('thirdparty delete', r.json?.ret === 0);

  r = await req('POST', '/lucky/api/eventcenter/automation-rules', { token, body: { Key: 'ev1', Name: 'rule-one' } });
  check('eventcenter rule create', r.json?.ret === 0, r.text.slice(0, 120));
  r = await req('GET', '/lucky/api/eventcenter/automation-rules', { token });
  check('eventcenter rule listed', r.json?.list?.some?.(x => x.Key === 'ev1'));
  r = await req('DELETE', '/lucky/api/eventcenter/automation-rules', { token, body: { Key: 'ev1' } });
  check('eventcenter rule delete', r.json?.ret === 0);

  r = await req('POST', '/lucky/api/ingress-protection/blocks', { token, body: { ip: '203.0.113.9', reason: 'e2e' } });
  check('ingress block create', r.json?.ret === 0, r.text.slice(0, 120));
  r = await req('GET', '/lucky/api/ingress-protection/blocks', { token });
  check('ingress block listed', JSON.stringify(r.json).includes('203.0.113.9'));
  r = await req('POST', '/lucky/api/ingress-protection/blocks/unblock', { token, body: { ip: '203.0.113.9' } });
  check('ingress block removed', r.json?.ret === 0);
  r = await req('GET', '/lucky/api/ingress-protection/blocks', { token });
  check('ingress block list cleared', !JSON.stringify(r.json).includes('203.0.113.9'));

  r = await req('POST', '/lucky/api/nativepasskey/entries', { token, body: { Key: 'entry1', RPID: 'e2e.local' } });
  check('nativepasskey entry create', r.json?.ret === 0, r.text.slice(0, 120));
  r = await req('GET', '/lucky/api/nativepasskey/entries', { token });
  check('nativepasskey entry listed', JSON.stringify(r.json).includes('entry1'));
  r = await req('DELETE', '/lucky/api/nativepasskey/entries/entry1', { token });
  check('nativepasskey entry delete by path', r.json?.ret === 0, r.text.slice(0, 120));


  // 20d. advanced Web 服务 option surface: defaults, Nginx, backend headers, pool, dynamic port, limits, client identity
  {
    const ngConf = [
      'proxy_set_header X-NG-Custom "$scheme|$host|$request_uri|$arg_foo|$http_user_agent";',
      'proxy_hide_header X-Upstream;',
      'add_header X-NG-Status "$status" always;',
      'add_header X-NG-Resp "$upstream_http_content_type" always;',
      'proxy_set_header X-Leak "should-hide";',
      'location /loc/ {',
      '    proxy_set_header X-Loc "loc-$uri";',
      '}',
      'location /redirect {',
      '    proxy_redirect /target https://front.example.com$request_uri;',
      '}'
    ].join('\n');

    // defaults & numeric JSON faithfulness
    const ruleDef = {
      RuleKey: 'ruledef1', RuleName: 'defaults check', Network: 'tcp4', ListenIP: '127.0.0.1', ListenPort: 18730,
      EnableTLS: false, Enable: true,
      DefaultProxy: { Key: 'ruledef1' },
      ProxyList: [{ Key: 'subdef1', WebServiceType: 'textoutput', Domains: ['def.local'], Locations: ['/'], CustomOutputText: 'def-ok' }]
    };
    r = await req('POST', '/lucky/api/webservice/rules', { token, body: ruleDef });
    check('defaults rule create', r.json?.ret === 0 && r.json?.ruleKey === 'ruledef1', r.text.slice(0, 200));
    r = await req('GET', '/lucky/api/webservice/rule/ruledef1', { token });
    const dr = r.json?.rule || {};
    const ds = dr.ProxyList?.[0] || {};
    check('rule defaults TLSMinVersion=2 number', dr.TLSMinVersion === 2, JSON.stringify(dr.TLSMinVersion));
    check('rule defaults MaxHeaderKBytes=32 number', dr.MaxHeaderKBytes === 32, JSON.stringify(dr.MaxHeaderKBytes));
    check('rule defaults numeric 404/coraza/firewall', typeof dr.MaxContinuous404Count === 'number' && dr.MaxContinuous404Count === 0 && typeof dr.MaxCorazaInterceptionCount === 'number' && dr.MaxCorazaInterceptionCount === 0 && dr.AutoOptionsFirewall === true, JSON.stringify(dr).slice(0, 200));
    check('rule defaults log/diag/otherParams', dr.LogLevel === 'info' && dr.DiaglogShowMode === 'diy' && dr.OtherParams?.FrontendPortVariableRules === '', JSON.stringify({ l: dr.LogLevel, d: dr.DiaglogShowMode, o: dr.OtherParams }));
    check('subrule defaults option surface', ds.NginxConf === '' && ds.EasyLucky === true && ds.ClientIPMode === 'global' && ds.ForwardedByClientIP === false && Array.isArray(ds.TrustedCIDRsStrList) && ds.TrustedCIDRsStrList.length === 0 && Array.isArray(ds.RemoteIPHeaders) && ds.RemoteIPHeaders.join(',') === 'X-Forwarded-For,X-Real-IP', JSON.stringify({ n: ds.NginxConf, e: ds.EasyLucky, c: ds.ClientIPMode, f: ds.ForwardedByClientIP, t: ds.TrustedCIDRsStrList, r: ds.RemoteIPHeaders }));
    check('subrule defaults file server + auth numeric', ds.FileServerIndexNames.includes('index.html\nindex.htm') && typeof ds.BasicAuthMaxLoginErrorCount === 'number' && ds.BasicAuthMaxLoginErrorCount === 0 && ds.OtherParams?.CustomOutputStatusCode === 200, JSON.stringify({ i: ds.FileServerIndexNames, b: ds.BasicAuthMaxLoginErrorCount, o: ds.OtherParams?.CustomOutputStatusCode }));
    check('defaults rule serves', (await rawHttp(18730, 'def.local', '/')).body === 'def-ok');
    r = await req('PUT', '/lucky/api/webservice/rule/ruledef1', { token, body: { ...ruleDef, ProxyList: [{ ...ruleDef.ProxyList[0], NginxConf: 'proxy_set_header X-Broken' }] } });
    check('invalid NginxConf rejected', r.json?.ret !== 0 && /NginxConf/i.test(r.json?.msg || '') && Array.isArray(r.json?.errors), r.text.slice(0, 220));
    let badPool = structuredClone(ruleDef);
    badPool.ProxyList[0].OtherParams = { BackendPool: { schemaVersion: 1, Enabled: true, Policy: 'bogus', Nodes: [], Sticky: { Enabled: true, MaxAgeSeconds: 999999999, Secret: 'short' }, Retry: { Enabled: true, Attempts: 99, TimeoutMS: 1 } } };
    r = await req('PUT', '/lucky/api/webservice/rule/ruledef1', { token, body: badPool });
    check('invalid BackendPool rejected', r.json?.ret !== 0 && /BackendPool/i.test(r.json?.msg || ''), r.text.slice(0, 220));
    // update rule with valid advanced options
    const ruleNg = {
      RuleKey: 'ruleng1', RuleName: 'nginx advanced', Network: 'tcp4', ListenIP: '127.0.0.1', ListenPort: 18731,
      EnableTLS: false, Enable: true, MaxHeaderKBytes: 32,
      DefaultProxy: { Key: 'ruleng1' },
      ProxyList: [
        {
          Key: 'subng1', WebServiceType: 'reverseproxy', Enable: true, Domains: ['ng.local'],
          Locations: ['http://127.0.0.1:' + upstreamPort], EasyLucky: true, ClientIPMode: 'custom', ForwardedByClientIP: false,
          NginxConf: ngConf,
          OtherParams: {
            BackendRequestHeaders: [
              { Name: 'X-Backend', Action: 'set', Value: 'backend-$host' },
              { Name: 'X-Remove-Me', Action: 'delete' }
            ],
            CustomOutputStatusCode: 200, CustomOutputContentType: 'text/plain; charset=utf-8'
          }
        },
        {
          Key: 'subngtext', WebServiceType: 'textoutput', Enable: true, Domains: ['txt.local'], Locations: ['/'],
          CustomOutputText: '{ClientIP}|{RemoteIP}|{time}'
        }
      ]
    };
    r = await req('POST', '/lucky/api/webservice/rules', { token, body: ruleNg });
    check('nginx advanced rule create', r.json?.ret === 0, r.text.slice(0, 260));
    check('nginx listener opened', await waitPort(18731));

    // nginx request headers, backend request headers, variables, hide/add response headers
    up = await rawHttp(18731, 'ng.local', '/ngpath?foo=bar', { headers: { 'X-Remove-Me': 'secret', 'User-Agent': 'NG-UA' } });
    let ngEcho = null; try { ngEcho = JSON.parse(up.body); } catch {}
    check('nginx proxy_set_header variables expanded', up.status === 200 && ngEcho?.headers?.['x-ng-custom'] === 'http|ng.local|/ngpath?foo=bar|bar|NG-UA', JSON.stringify(ngEcho?.headers));
    check('backend request header set with variable', ngEcho?.headers?.['x-backend'] === 'backend-ng.local', JSON.stringify(ngEcho?.headers));
    check('backend request header delete removes header', ngEcho && !('x-remove-me' in ngEcho.headers), JSON.stringify(ngEcho?.headers));
    check('nginx proxy_hide_header hides upstream header', up.headers['x-upstream'] === undefined, JSON.stringify(up.headers));
    check('nginx add_header status+upstream variables', up.headers['x-ng-status'] === '200' && (up.headers['x-ng-resp'] || '').includes('application/json'), JSON.stringify(up.headers));
    check('EasyLucky adds X-Real-IP even with nginx', ngEcho?.headers?.['x-real-ip'] === '127.0.0.1' && !!ngEcho?.headers?.['x-forwarded-proto'], JSON.stringify(ngEcho?.headers));

    // nginx location matching replaces request headers in location
    up = await rawHttp(18731, 'ng.local', '/loc/test', { headers: { 'X-NG-Custom': 'from-client' } });
    let locEcho = null; try { locEcho = JSON.parse(up.body); } catch {}
    check('nginx location request headers selected', up.status === 200 && locEcho?.headers?.['x-loc'] === 'loc-/loc/test', JSON.stringify(locEcho?.headers));
    check('nginx location overrides inherited proxy_set_header', locEcho?.headers?.['x-ng-custom'] === 'from-client' && locEcho?.headers?.['x-loc'] === 'loc-/loc/test', JSON.stringify(locEcho?.headers));

    // nginx proxy_redirect explicit
    up = await rawHttp(18731, 'ng.local', '/redirect');
    check('nginx proxy_redirect rewrites Location', up.status === 302 && up.headers['location'] === 'https://front.example.com/redirect', JSON.stringify(up.headers));

    // CustomOutputText variables
    up = await rawHttp(18731, 'txt.local', '/');
    check('CustomOutputText variables rendered', up.status === 200 && /^127\.0\.0\.1\|127\.0\.0\.1\|\d{4}-\d{2}-\d{2}T/.test(up.body), up.body);

    // AutoProxyLocation rewrite
    const ruleRedir = {
      RuleKey: 'ruleredir1', RuleName: 'auto proxy location', Network: 'tcp4', ListenIP: '127.0.0.1', ListenPort: 18736,
      EnableTLS: false, Enable: true, DefaultProxy: { Key: 'ruleredir1' },
      ProxyList: [
        { Key: 'subredir1', WebServiceType: 'reverseproxy', Enable: true, Domains: ['redir.local'], Locations: ['http://127.0.0.1:' + upstreamPort], AutoProxyLocation: true, AutoProxyLocationWithoutSameHost: true },
        { Key: 'subredir2', WebServiceType: 'reverseproxy', Enable: true, Domains: ['redir2.local'], Locations: ['http://127.0.0.1:' + upstreamPort], AutoProxyLocation: true, AutoProxyLocationWithoutSameHost: false }
      ]
    };
    r = await req('POST', '/lucky/api/webservice/rules', { token, body: ruleRedir });
    check('auto proxy location rule create', r.json?.ret === 0, r.text.slice(0, 200));
    await waitPort(18736);
    up = await rawHttp(18736, 'redir.local', '/absredir');
    check('AutoProxyLocation rewrites absolute Location', up.status === 302 && up.headers['location'] === 'http://redir.local/foo?x=1', JSON.stringify(up.headers));
    up = await rawHttp(18736, 'redir.local', '/absredir2');
    check('AutoProxyLocationWithoutSameHost keeps same-host Location', up.status === 302 && up.headers['location'] === 'http://redir.local/keep', JSON.stringify(up.headers));
    up = await rawHttp(18736, 'redir2.local', '/absredir');
    check('AutoProxyLocation rewrites when same-host flag off', up.status === 302 && up.headers['location'] === 'http://redir2.local/foo?x=1', JSON.stringify(up.headers));

    // backend pool: sticky, round robin, status, retry, validation already tested
    const stickySecret = 'a'.repeat(64);
    const rulePool = {
      RuleKey: 'rulepool1', RuleName: 'backend pool', Network: 'tcp4', ListenIP: '127.0.0.1', ListenPort: 18732,
      EnableTLS: false, Enable: true, DefaultProxy: { Key: 'rulepool1' },
      ProxyList: [
        {
          Key: 'subpool1', WebServiceType: 'reverseproxy', Enable: true, Domains: ['pool.local'], Locations: [],
          OtherParams: { BackendPool: {
            schemaVersion: 1, Enabled: true, Policy: 'weighted_round_robin',
            Nodes: [
              { ID: 'n1', Address: 'http://127.0.0.1:' + upstreamPort, Enabled: true, Weight: 1, MaxActiveRequests: 0 },
              { ID: 'n2', Address: 'http://127.0.0.1:' + upstreamPort, Enabled: true, Weight: 1, MaxActiveRequests: 0 }
            ],
            Sticky: { Enabled: true, MaxAgeSeconds: 3600, Secret: stickySecret },
            Retry: { Enabled: true, Attempts: 2, TimeoutMS: 2000 },
            PassiveHealth: { Enabled: true, Failures: 2, WindowMS: 10000, CooldownMS: 1000, CountHTTP5xx: false },
            HealthCheck: { schemaVersion: 1, Enabled: false, Protocol: 'http', Path: '/', ExpectedStatus: 0, IntervalMS: 1000, TimeoutMS: 500, Concurrency: 1, Failures: 1, Successes: 1 }
          } }
        },
        {
          Key: 'subpoolretry', WebServiceType: 'reverseproxy', Enable: true, Domains: ['poolretry.local'], Locations: [],
          OtherParams: { BackendPool: {
            schemaVersion: 1, Enabled: true, Policy: 'weighted_round_robin',
            Nodes: [
              { ID: 'dead', Address: 'http://127.0.0.1:18679', Enabled: true, Weight: 1000, MaxActiveRequests: 0 },
              { ID: 'live', Address: 'http://127.0.0.1:' + upstreamPort, Enabled: true, Weight: 1, MaxActiveRequests: 0 }
            ],
            Sticky: { Enabled: false, MaxAgeSeconds: 60, Secret: stickySecret },
            Retry: { Enabled: true, Attempts: 2, TimeoutMS: 2000 },
            PassiveHealth: { Enabled: true, Failures: 1, WindowMS: 10000, CooldownMS: 2000, CountHTTP5xx: false },
            HealthCheck: { schemaVersion: 1, Enabled: false, Protocol: 'http', Path: '/', ExpectedStatus: 0, IntervalMS: 1000, TimeoutMS: 500, Concurrency: 1, Failures: 1, Successes: 1 }
          } }
        }
      ]
    };
    r = await req('POST', '/lucky/api/webservice/rules', { token, body: rulePool });
    check('backend pool rule create', r.json?.ret === 0, r.text.slice(0, 260));
    await waitPort(18732);
    up = await rawHttp(18732, 'pool.local', '/pool1');
    const cookie1 = [].concat(up.headers['set-cookie'] || []).find(c => c.startsWith('Lucky-Backend-Pool=')) || '';
    const node1 = cookie1.match(/Lucky-Backend-Pool=(n\d+)\./)?.[1];
    check('backend pool selects node and sets signed sticky cookie', up.status === 200 && !!node1 && cookie1.includes('HttpOnly') && cookie1.includes('SameSite=Lax'), JSON.stringify(up.headers));
    const cookieVal = cookie1.split(';')[0];
    up = await rawHttp(18732, 'pool.local', '/pool2', { headers: { Cookie: cookieVal } });
    const cookie2 = [].concat(up.headers['set-cookie'] || []).find(c => c.startsWith('Lucky-Backend-Pool=')) || '';
    check('backend pool sticky cookie keeps node', up.status === 200 && cookie2.startsWith('Lucky-Backend-Pool=' + node1 + '.'), node1 + ' vs ' + cookie2);
    up = await rawHttp(18732, 'pool.local', '/pool3', { headers: { Cookie: 'Lucky-Backend-Pool=n1.forged' } });
    const cookie3 = [].concat(up.headers['set-cookie'] || []).find(c => c.startsWith('Lucky-Backend-Pool=')) || '';
    check('backend pool rejects forged sticky cookie', up.status === 200 && !!cookie3.match(/Lucky-Backend-Pool=n\d+\.[0-9a-f]{64}/), cookie3);
    r = await req('GET', '/lucky/api/webservice/rulepool1/subpool1/backend-pool/status', { token });
    check('backend pool status endpoint shape', r.json?.ret === 0 && Array.isArray(r.json?.Nodes) && r.json.Nodes.length === 2 && r.json.healthy === 2 && r.json.total === 2 && r.json.Policy === 'weighted_round_robin', r.text.slice(0, 300));
    up = await rawHttp(18732, 'poolretry.local', '/retry');
    check('backend pool retry fails over from dead node', up.status === 200 && JSON.parse(up.body).url === '/retry', up.status + ' ' + up.body.slice(0, 120));

    // dynamic target port proxy
    const ruleDyn = {
      RuleKey: 'ruledyn1', RuleName: 'dynamic target port', Network: 'tcp4', ListenIP: '127.0.0.1', ListenPort: 18733,
      EnableTLS: false, Enable: true, DefaultProxy: { Key: 'ruledyn1' },
      ProxyList: [{
        Key: 'subdyn1', WebServiceType: 'dynamicTargetPortProxy', Enable: true,
        Domains: ['app-{targetPort}.dyn.local'], Locations: [],
        DynamicTargetPortProxy: { BackendIP: '127.0.0.1', AllowedPorts: '18671,18680-18690' }
      }]
    };
    r = await req('POST', '/lucky/api/webservice/rules', { token, body: ruleDyn });
    check('dynamic target port rule create', r.json?.ret === 0, r.text.slice(0, 220));
    await waitPort(18733);
    up = await rawHttp(18733, 'app-' + upstreamPort + '.dyn.local', '/dyn?z=1');
    let dynEcho = null; try { dynEcho = JSON.parse(up.body); } catch {}
    check('dynamic target port proxies extracted port', up.status === 200 && dynEcho?.url === '/dyn?z=1', up.status + ' ' + up.body.slice(0, 160));
    up = await rawHttp(18733, 'app-18699.dyn.local', '/');
    check('dynamic target port rejects disallowed port', up.status === 403, up.status + ' ' + up.body.slice(0, 100));
    r = await req('GET', '/lucky/api/webservice/ruledyn1/subdyn1/dynamic-target-port/status', { token });
    check('dynamic target port status reports cached port', r.json?.ret === 0 && Array.isArray(r.json?.items) && r.json.items.some(i => i.Port === upstreamPort && i.scheme === 'http') && r.json.httpCount >= 1, r.text.slice(0, 320));

    // rule limits: max header, client IP connection limit, response rate limit, UA filter, 404 ban
    const ruleLim = {
      RuleKey: 'rulelim1', RuleName: 'limits', Network: 'tcp4', ListenIP: '127.0.0.1', ListenPort: 18734,
      EnableTLS: false, Enable: true, MaxContinuous404Count: 2, MaxHeaderKBytes: 32,
      SingleIPConnectionsLimitEnabled: true, SingleIPConnectionsLimit: 1,
      SingleConnSendRateLimitEnabled: true, SingleConnSendRateLimit: 100,
      DefaultProxy: { Key: 'rulelim1' },
      ProxyList: [{
        Key: 'sublim1', WebServiceType: 'reverseproxy', Enable: true, Domains: ['lim.local'], Locations: ['http://127.0.0.1:' + upstreamPort],
        SafeUserAgentMode: 'blacklist', UserAgentfilter: ['BadBot']
      }]
    };
    r = await req('POST', '/lucky/api/webservice/rules', { token, body: ruleLim });
    check('limits rule create', r.json?.ret === 0, r.text.slice(0, 220));
    await waitPort(18734);
    let bigHeaderStatus = 0;
    try {
      up = await rawHttp(18734, 'lim.local', '/', { headers: { 'X-Huge': 'a'.repeat(40000) } });
      bigHeaderStatus = up.status;
    } catch (e) { bigHeaderStatus = e.code === 'HPE_HEADER_OVERFLOW' ? 431 : 0; }
    check('MaxHeaderKBytes rejects oversized headers with 431', bigHeaderStatus === 431, String(bigHeaderStatus));
    up = await rawHttp(18734, 'lim.local', '/', { headers: { 'User-Agent': 'BadBot/1.0' } });
    check('per-subrule UA blacklist blocks', up.status === 403, up.status + ' ' + up.body.slice(0, 120));
    up = await rawHttp(18734, 'lim.local', '/', { headers: { 'User-Agent': 'GoodBrowser' } });
    check('per-subrule UA filter allows good UA', up.status === 200, up.status + ' ' + up.body.slice(0, 120));
    const slowStart = Date.now();
    const slowPair = await Promise.all([
      rawHttp(18734, 'lim.local', '/slow'),
      new Promise(resolve => setTimeout(resolve, 30)).then(() => rawHttp(18734, 'lim.local', '/slow'))
    ]);
    const slowStatuses = slowPair.map(x => x.status).sort();
    check('SingleIPConnectionsLimit allows 1 and rejects 2nd concurrent with 429', slowStatuses[0] === 200 && slowStatuses[1] === 429, JSON.stringify(slowStatuses));
    const bigStart = Date.now();
    up = await rawHttp(18734, 'lim.local', '/big');
    const bigElapsed = Date.now() - bigStart;
    check('SingleConnSendRateLimit slows response body', up.status === 200 && up.body.length === 65536 && bigElapsed >= 300, 'elapsed=' + bigElapsed + ' len=' + up.body.length);
    await sleep(50);
    let nf1 = await rawHttp(18734, 'lim.local', '/notfound-e2e');
    let nf2 = await rawHttp(18734, 'lim.local', '/notfound-e2e');
    let nf3 = await rawHttp(18734, 'lim.local', '/notfound-e2e');
    check('MaxContinuous404Count bans after threshold with 429', nf1.status === 404 && nf2.status === 404 && nf3.status === 429, [nf1.status, nf2.status, nf3.status].join(','));

    // client IP modes + global client identity + preview + revision conflict
    const ruleCip = {
      RuleKey: 'rulecip1', RuleName: 'client ip', Network: 'tcp4', ListenIP: '127.0.0.1', ListenPort: 18735,
      EnableTLS: false, Enable: true, IPFilterRule: 'disable', DefaultProxy: { Key: 'rulecip1' },
      ProxyList: [
        { Key: 'subcipdir', WebServiceType: 'reverseproxy', Enable: true, Domains: ['direct.cip.local'], Locations: ['http://127.0.0.1:' + upstreamPort], EasyLucky: true, ClientIPMode: 'direct' },
        { Key: 'subcipcus', WebServiceType: 'reverseproxy', Enable: true, Domains: ['custom.cip.local'], Locations: ['http://127.0.0.1:' + upstreamPort], EasyLucky: true, ClientIPMode: 'custom', ForwardedByClientIP: true, TrustedCIDRsStrList: ['127.0.0.0/8'], RemoteIPHeaders: ['X-Test-IP'] },
        { Key: 'subcipglb', WebServiceType: 'reverseproxy', Enable: true, Domains: ['global.cip.local'], Locations: ['http://127.0.0.1:' + upstreamPort], EasyLucky: true, ClientIPMode: 'global' }
      ]
    };
    r = await req('POST', '/lucky/api/webservice/rules', { token, body: ruleCip });
    check('client identity rule create', r.json?.ret === 0, r.text.slice(0, 220));
    await waitPort(18735);
    up = await rawHttp(18735, 'direct.cip.local', '/', { headers: { 'X-Test-IP': '203.0.113.50', 'X-Forwarded-For': '203.0.113.51' } });
    let cipEcho = JSON.parse(up.body);
    check('ClientIPMode direct uses peer IP', up.status === 200 && cipEcho.headers['x-real-ip'] === '127.0.0.1', JSON.stringify(cipEcho.headers));
    up = await rawHttp(18735, 'custom.cip.local', '/', { headers: { 'X-Test-IP': '203.0.113.51' } });
    cipEcho = JSON.parse(up.body);
    check('ClientIPMode custom trusts configured header from trusted CIDR', up.status === 200 && cipEcho.headers['x-real-ip'] === '203.0.113.51', JSON.stringify(cipEcho.headers));
    r = await req('GET', '/lucky/api/clientidentity/settings', { token });
    check('clientidentity GET shape', r.json?.ret === 0 && r.json?.config?.version === 1 && Number.isSafeInteger(r.json?.revision) && Array.isArray(r.json?.globalTrustedProxyCIDRs), r.text.slice(0, 220));
    const idRev = r.json.revision;
    const idConf = {
      version: 1,
      defaultRule: {
        action: 'allow', ipMode: 'proxy', trustedProxyCIDRs: ['127.0.0.0/8'],
        clientIPHeaders: ['X-Forwarded-For'], authHeader: '', secret: '', secretConfigured: false
      },
      rules: [{
        id: 'r1', name: 'secret source', enabled: true, hosts: ['global.cip.local'],
        peerCIDRs: ['127.0.0.0/8'], peerKeywords: [], trustedRelayCIDRs: [],
        clientIPHeaders: ['X-Real-IP'], authMode: 'secret', onFailure: 'reject',
        authHeader: 'X-Client-Auth', secret: 's'.repeat(64), secretConfigured: true
      }]
    };
    r = await req('PUT', '/lucky/api/clientidentity/settings', { token, body: { config: idConf, revision: idRev } });
    check('clientidentity PUT saves + revision increments', r.json?.ret === 0 && r.json?.revision === idRev + 1 && r.json?.config?.rules?.[0]?.id === 'r1', r.text.slice(0, 240));
    const rev2 = r.json.revision;
    r = await req('PUT', '/lucky/api/clientidentity/settings', { token, body: { config: idConf, revision: 1 } });
    check('clientidentity revision conflict returns 409', r.status === 409 && r.json?.ret !== 0, r.status + ' ' + r.text.slice(0, 120));
    up = await rawHttp(18735, 'global.cip.local', '/', { headers: { 'X-Forwarded-For': '198.51.100.77' } });
    check('global identity custom rule rejects missing secret with 403', up.status === 403, up.status + ' ' + up.body.slice(0, 120));
    up = await rawHttp(18735, 'global.cip.local', '/', { headers: { 'X-Forwarded-For': '198.51.100.77', 'X-Client-Auth': 's'.repeat(64), 'X-Real-IP': '8.8.8.8' } });
    cipEcho = JSON.parse(up.body);
    check('global identity custom secret rule resolves public client IP', up.status === 200 && cipEcho.headers['x-real-ip'] === '8.8.8.8', up.status + ' ' + up.body.slice(0, 180));
    r = await req('POST', '/lucky/api/clientidentity/preview', { token, body: { config: idConf, globalTrustedProxyCIDRs: [], peerIP: '127.0.0.1', host: 'global.cip.local', headers: { 'X-Client-Auth': 's'.repeat(64), 'X-Real-IP': '8.8.8.8' } } });
    check('clientidentity preview resolves rule', r.json?.ret === 0 && r.json?.identity?.default === false && r.json?.identity?.verified === true && r.json?.identity?.clientIP === '8.8.8.8' && r.json?.identity?.ruleIDs?.[0] === 'r1' && r.json?.evaluations?.[0]?.state === 'matched', r.text.slice(0, 320));
    r = await req('POST', '/lucky/api/clientidentity/preview', { token, body: { config: idConf, globalTrustedProxyCIDRs: [], peerIP: '127.0.0.1', host: 'global.cip.local', headers: { 'X-Client-Auth': 'wrong', 'X-Real-IP': '8.8.8.8' } } });
    check('clientidentity preview traces rejected rule', r.json?.ret === 0 && r.json?.identity?.verified === false && r.json?.identity?.reason === 'authentication_failed' && r.json?.evaluations?.[0]?.state === 'rejected', r.text.slice(0, 320));
    // preview default XFF chain
    const chainConf = { version: 1, defaultRule: { action: 'allow', ipMode: 'proxy', trustedProxyCIDRs: ['127.0.0.0/8'], clientIPHeaders: ['X-Forwarded-For'], authHeader: '', secret: '', secretConfigured: false }, rules: [] };
    r = await req('POST', '/lucky/api/clientidentity/preview', { token, body: { config: chainConf, globalTrustedProxyCIDRs: [], peerIP: '127.0.0.1', host: 'x.test', headers: { 'X-Forwarded-For': '203.0.113.9, 127.0.0.1' } } });
    check('clientidentity preview default XFF chain right-to-left', r.json?.ret === 0 && r.json?.identity?.default === true && r.json?.identity?.verified === true && r.json?.identity?.clientIP === '203.0.113.9', r.text.slice(0, 260));
    // restore identity default direct so it cannot affect other tests
    r = await req('PUT', '/lucky/api/clientidentity/settings', { token, body: { config: chainConf, revision: rev2 } });
    check('clientidentity restore succeeds', r.json?.ret === 0, r.text.slice(0, 160));
    up = await rawHttp(18735, 'global.cip.local', '/', { headers: { 'X-Forwarded-For': '198.51.100.77' } });
    cipEcho = JSON.parse(up.body);
    check('global identity default proxy resolves XFF', up.status === 200 && cipEcho.headers['x-real-ip'] === '198.51.100.77', up.status + ' ' + up.body.slice(0, 160));

    // cleanup advanced rules
    for (const k of ['ruledef1', 'ruleng1', 'ruleredir1', 'rulepool1', 'ruledyn1', 'rulelim1', 'rulecip1']) {
      await req('DELETE', '/lucky/api/webservice/rule/' + k, { token });
    }
    await sleep(250);
  }

  // 21. persistence across restart + login with same password
  await stopServer();
  startServer();
  check('server restarts', await waitPort(PORT, 30000));
  const token2 = await login();
  r = await req('GET', '/lucky/api/webservice/rules', { token: token2 });
  check('rules persisted across restart', r.json?.ruleList?.some(x => x.RuleKey === 'ruletxt1'), r.text.slice(0, 200));
  check('listener restored after restart', await waitPort(18701, 3000));
  up = await rawHttp(18701, 'anything.local', '/');
  check('restored listener serves text', up.body === 'hello-subcfg', up.body);

  // 22. cleanup: delete rule stops listener hot
  r = await req('DELETE', '/lucky/api/webservice/rule/ruletxt1', { token: token2 });
  check('delete rule', r.json?.ret === 0);
  await sleep(250);
  let closed = false;
  try { await waitPort(18701, 250); } catch { closed = true; }
  const portStill = await waitPort(18701, 250);
  check('deleted rule closes listener', !portStill);

  // 23. logout revokes token
  r = await req('PUT', '/lucky/api/logout', { token: token2 });
  check('logout endpoint', r.json?.ret === 0);
  r = await req('GET', '/lucky/api/status', { token: token2 });
  check('token revoked after logout', r.json?.ret === -1, r.text.slice(0, 120));

  // summary
  await stopServer();
  upstream.close();
  echoUpstream.close();
  console.log(`\nE2E RESULT: ${passed} passed, ${failed} failed`);
  if (failed) {
    console.log('FAILURES:\n' + failures.map(f => ' - ' + f).join('\n'));
    if (process.env.E2E_SHOW_LOG) console.log(serverLog);
    process.exit(1);
  }
  try { fs.rmSync(tmpRoot, { recursive: true, force: true }); } catch {}
}

main().catch(async (e) => {
  console.error('E2E crashed:', e);
  console.error('server log tail:', serverLog.slice(-3000));
  await stopServer().catch(() => {});
  process.exit(1);
});
