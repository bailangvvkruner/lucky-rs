// lucky-rs T4 DDNS official-parity E2E.
// Exercises official /api/ddns* routes, validation messages, task/record CRUD,
// scheduler hot-reload + IP-change polling, callback sync + webhook execution,
// provider API payloads, IP source resolution, router adapters, logs pagination,
// hot reload and LKCF persistence across restart.
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';

const ROOT = path.resolve(import.meta.dirname, '..');
const BIN = process.env.LUCKY_BIN || path.join(ROOT, 'target/release/lucky-rs');
const HTTP_PORT = Number(process.env.E2E_DDNS_PORT || 19451);
const HTTPS_PORT = HTTP_PORT + 1;
const PASSWORD = 'e2e-ddns-pass';
const BASE = `http://127.0.0.1:${HTTP_PORT}`;
const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'lucky-t4-ddns-'));
const dataDir = path.join(tmpRoot, 'data');
const LKCF = path.join(dataDir, 'lucky_ddns.lkcf');
let proc = null, serverLog = '', passed = 0, failed = 0;
const failures = [];
function check(name, cond, extra = '') {
  if (cond) { passed++; console.log(`  ok  ${name}`); }
  else { failed++; failures.push(`${name}${extra ? ': ' + extra : ''}`); console.log(`FAIL  ${name}${extra ? ': ' + extra : ''}`); }
}
const sleep = ms => new Promise(r => setTimeout(r, ms));
async function poll(fn, timeout = 5000, interval = 80) {
  const start = Date.now();
  let last;
  while (Date.now() - start < timeout) {
    try { last = await fn(); if (last) return last; } catch {}
    await sleep(interval);
  }
  return last;
}
async function start() {
  proc = spawn(BIN, [], {
    cwd: ROOT,
    env: {
      ...process.env,
      LUCKY_LISTEN: `127.0.0.1:${HTTP_PORT}`,
      LUCKY_TLS: '0',
      LUCKY_DATA_DIR: dataDir,
      LUCKY_WEB_DIR: path.join(ROOT, 'web'),
      LUCKY_ADMIN_PASSWORD: PASSWORD,
      RUST_LOG: 'error',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  proc.stdout.on('data', d => serverLog += d);
  proc.stderr.on('data', d => serverLog += d);
  const startAt = Date.now();
  while (Date.now() - startAt < 15000) {
    try { const r = await fetch(BASE + '/LoginPageConfig'); if (r.ok) return; } catch {}
    await sleep(100);
  }
  throw new Error('server did not start: ' + serverLog);
}
async function stop() {
  if (!proc) return;
  const p = proc; proc = null;
  try { p.kill('SIGKILL'); } catch {}
  await new Promise(r => { if (p.exitCode !== null || p.signalCode) return r(); p.once('exit', r); setTimeout(r, 1000); });
}
async function login() {
  const sess = crypto.randomBytes(32).toString('hex');
  const cr = await fetch(BASE + '/api/login/challenge', { headers: { 'Lucky-Login-Session': sess } });
  const c = await cr.json();
  const payload = JSON.stringify({ account: 'lucky', password: PASSWORD, challengeId: c.challengeId, nonce: c.nonce, twoFA: '' });
  const ct = crypto.publicEncrypt({ key: c.publicKey, padding: crypto.constants.RSA_PKCS1_PADDING }, Buffer.from(payload)).toString('base64');
  const lr = await fetch(BASE + '/api/login', {
    method: 'POST', headers: { 'Content-Type': 'application/json', 'Lucky-Login-Session': sess },
    body: JSON.stringify({ challengeId: c.challengeId, cipherText: ct }),
  });
  const lj = await lr.json();
  if (lj.ret !== 0) throw new Error('login failed: ' + JSON.stringify(lj));
  return lj.token;
}
async function api(method, p, { token, body, rawBody, contentType } = {}) {
  const h = {};
  if (token) h['Lucky-Admin-Token'] = token;
  let b;
  if (rawBody !== undefined) { h['Content-Type'] = contentType || 'application/json'; b = rawBody; }
  else if (body !== undefined) { h['Content-Type'] = 'application/json'; b = JSON.stringify(body); }
  const r = await fetch(BASE + p, { method, headers: h, body: b });
  const text = await r.text();
  let json = null; try { json = JSON.parse(text); } catch {}
  return { status: r.status, text, json };
}

// LKCF v2 encode/decode helpers for external hot-reload testing.
function crc16x(data) {
  let crc = 0;
  for (const b of data) {
    crc ^= b << 8;
    for (let i = 0; i < 8; i++) crc = (crc & 0x8000) ? ((crc << 1) ^ 0x1021) & 0xffff : (crc << 1) & 0xffff;
  }
  return crc & 0xffff;
}
const crc32Table = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    t[n] = c >>> 0;
  }
  return t;
})();
function crc32buf(buf) {
  let c = 0xffffffff;
  for (const b of buf) c = crc32Table[(c ^ b) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}
function encodeLkcf(obj) {
  const plain = Buffer.from(JSON.stringify(obj) + '\n');
  const key = crypto.randomBytes(32), nonce = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, nonce);
  const ct = Buffer.concat([cipher.update(plain), cipher.final(), cipher.getAuthTag()]);
  const payload = Buffer.concat([key, nonce, ct]);
  const header = Buffer.alloc(24);
  header.write('LKCF', 0, 'latin1'); header[4] = 2; header[5] = 1; header[6] = 0;
  header.writeUInt32BE(payload.length, 8); header.writeUInt32BE(plain.length, 12);
  header.writeUInt16BE(crc16x(header.subarray(0, 16)), 16);
  header.writeUInt32BE(crc32buf(payload), 18);
  const out = Buffer.concat([header, payload]);
  const backup = Buffer.alloc(256); out.copy(backup, 0, 0, Math.min(256, out.length));
  return Buffer.concat([out, backup]);
}
function decodeLkcf(data) {
  const payloadLen = data.readUInt32BE(8);
  const payload = data.subarray(24, 24 + payloadLen);
  const key = payload.subarray(0, 32), nonce = payload.subarray(32, 44), ct = payload.subarray(44);
  const d = crypto.createDecipheriv('aes-256-gcm', key, nonce);
  d.setAuthTag(ct.subarray(ct.length - 16));
  const plain = Buffer.concat([d.update(ct.subarray(0, ct.length - 16)), d.final()]);
  return JSON.parse(plain.toString('utf8'));
}

// ---------------------------------------------------------------------------
// Local fixture HTTP server (dual-stack so IPv6 URL sources can reach it).
// ---------------------------------------------------------------------------
const fx = {
  ip: '1.2.3.4', ip6: '2001:db8::1234', updateStatus: 200, updateBody: 'updated',
  webhookStatus: 200, webhookBody: 'ok', requests: [],
};
function resetReqs() { fx.requests = []; }
function reqs(prefix = '') { return fx.requests.filter(r => r.path.startsWith(prefix)); }
const fixture = http.createServer(async (req, res) => {
  let body = '';
  for await (const c of req) body += c;
  const u = new URL(req.url, 'http://fixture');
  const entry = { method: req.method, path: u.pathname, url: req.url, query: Object.fromEntries(u.searchParams), headers: req.headers, body };
  fx.requests.push(entry);
  const send = (status, text, ct = 'text/plain') => {
    res.writeHead(status, { 'Content-Type': ct }); res.end(text);
  };
  if (u.pathname === '/ip') return send(200, fx.ip);
  if (u.pathname === '/ip6') return send(200, fx.ip6);
  if (u.pathname === '/notip') return send(200, 'hello world');
  if (u.pathname === '/echo') return send(200, JSON.stringify({ ip: '127.0.0.1', url: req.url }), 'application/json');
  if (u.pathname === '/update' && !u.searchParams.has('domains') && !u.searchParams.has('token')) return send(fx.updateStatus, fx.updateBody);
  if (u.pathname === '/webhook') return send(fx.webhookStatus, fx.webhookBody);
  // iKuai simple adapter fixture (login + homepage sysstat / interfaces call)
  if (u.pathname === '/ikuai/Action/login') return send(200, JSON.stringify({ Result: 10000, Data: null }), 'application/json');
  if (u.pathname === '/ikuai/Action/call') return send(200, JSON.stringify({
    Result: 10000,
    Data: [
      { interface: 'wan1', ip_addr: '10.0.0.2', ipv6_addr: '' },
      { interface: 'wan2', ip_addr: '10.0.0.3', ipv6_addr: '2001:db8:10::2' },
    ],
  }), 'application/json');
  // OpenWrt ubus JSON-RPC fixture
  if (u.pathname === '/ubus') {
    let reqj = null; try { reqj = JSON.parse(body); } catch {}
    if (reqj?.method === 'call' && reqj?.params?.[1] === 'session') {
      return send(200, JSON.stringify({ jsonrpc: '2.0', id: reqj.id, result: [0, { ubus_rpc_session: 'sess-1' }] }), 'application/json');
    }
    return send(200, JSON.stringify({
      jsonrpc: '2.0', id: reqj?.id || 2,
      result: [0, {
        interface: [{
          interface: 'wan', device: 'eth0', up: true, proto: 'static',
          'ipv4-address': [{ address: '10.0.0.4', mask: 24 }],
          'ipv6-address': [{ address: '2001:db8::5', mask: 64 }],
        }],
      }],
    }), 'application/json');
  }
  // RouterOS REST fixture
  if (u.pathname === '/rest/ip/address') {
    return send(200, JSON.stringify([
      { address: '10.0.0.6/24', interface: 'ether1', disabled: 'false', dynamic: 'false' },
      { address: '2001:db8:20::6/64', interface: 'ether1', disabled: 'false', dynamic: 'false' },
    ]), 'application/json');
  }
  // Provider API fixtures (Host/Scheme points local provider requests at this server).
  if (u.pathname === '/client/v4/zones') {
    return send(200, JSON.stringify({ success: true, result: [{ id: 'zone-cf-1', name: u.searchParams.get('name') }] }), 'application/json');
  }
  if (u.pathname.startsWith('/client/v4/zones/')) {
    const parts = u.pathname.split('/');
    if (req.method === 'GET' && u.pathname.endsWith('/dns_records')) {
      const hasNew = (u.searchParams.get('name') || '').startsWith('new.');
      return send(200, JSON.stringify({
        success: true,
        result: hasNew ? [] : [{ id: 'rec-cf-1', type: u.searchParams.get('type') || 'A', name: u.searchParams.get('name'), content: '198.51.100.1' }],
      }), 'application/json');
    }
    return send(200, JSON.stringify({ success: true, result: { id: parts.at(-1) || 'rec-cf-2' } }), 'application/json');
  }
  if (u.pathname === '/' && req.headers['x-tc-action']) {
    const action = req.headers['x-tc-action'];
    let bodyj = {}; try { bodyj = JSON.parse(body || '{}'); } catch {}
    if (action === 'DescribeRecordList') {
      const isNew = bodyj.Subdomain === 'new';
      return send(200, JSON.stringify({ Response: { RecordCountInfo: { RecordList: isNew ? [] : [{ RecordId: 123, Name: 'a', Type: 'A', Value: '198.51.100.3', Line: '默认' }] } } }), 'application/json');
    }
    return send(200, JSON.stringify({ Response: { RecordId: action === 'CreateRecord' ? 124 : 123 } }), 'application/json');
  }
  if (u.pathname === '/' && u.searchParams.has('Action')) {
    const action = u.searchParams.get('Action');
    if (action === 'DescribeDomainRecords') {
      const isNew = u.searchParams.get('RRKeyWord') === 'new';
      return send(200, JSON.stringify({ DomainRecords: { Record: isNew ? [] : [{ RecordId: 'ali-rec-1', RR: 'a', Type: 'A', Value: '198.51.100.2' }] } }), 'application/json');
    }
    return send(200, JSON.stringify({ RequestId: 'req-' + action, RecordId: 'ali-rec-2' }), 'application/json');
  }
  if (u.pathname.startsWith('/v1/domains/')) {
    return send(200, JSON.stringify({ data: [] }), 'application/json');
  }
  if (u.pathname === '/xml.response') {
    if (u.searchParams.get('Command') === 'namecheap.domains.dns.getHosts') {
      return send(200, '<?xml version="1.0" encoding="utf-8"?><interface-response><hosts><host Name="@" Type="A" Address="1.2.3.4" TTL="1800" MXPref="10"/><host Name="a" Type="A" Address="198.51.100.4" TTL="1800" MXPref="10"/></hosts></interface-response>', 'text/xml');
    }
    return send(200, '<?xml version="1.0" encoding="utf-8"?><interface-response><Command>SETDNSHOST</Command><IP>127.0.0.1</IP><ErrCount>0</ErrCount><Done>true</Done></interface-response>', 'text/xml');
  }
  if (u.pathname === '/nic/update') return send(200, 'good 203.0.113.7');
  if (u.pathname === '/update' && u.searchParams.has('domains')) return send(200, 'OK');
  if (u.pathname === '/api/update') return send(200, 'OK');
  if (u.pathname === '/update' && u.searchParams.has('token')) return send(200, 'OK');
  if (u.pathname === '/api/dns/record/list') {
    const isNew = u.searchParams.get('subDomain') === 'new' || new URLSearchParams(body).get('subDomain') === 'new';
    return send(200, JSON.stringify({ code: 0, data: { records: isNew ? [] : [{ id: 'dc-rec-1', type: 'A', value: '198.51.100.5' }] } }), 'application/json');
  }
  if (u.pathname === '/api/dns/record/modify' || u.pathname === '/api/dns/record/create') {
    return send(200, JSON.stringify({ code: 0, msg: 'ok' }), 'application/json');
  }
  if (u.pathname === '/dyndns/update') return send(200, 'good 203.0.113.7');
  send(404, 'nf');
});
const fxPort = await new Promise((resolve, reject) => {
  fixture.on('error', reject);
  fixture.listen(0, '::', () => resolve(fixture.address().port));
});
const FIX = `http://127.0.0.1:${fxPort}`;
const FIX6 = `http://[::1]:${fxPort}`;

// Template helpers matching official task/record JSON shapes.
function cbDns(url = `${FIX}/update`, extra = {}) {
  return {
    Name: 'callback', ID: '', Secret: '', ForceInterval: 60, ResolverDoaminCheck: false, CallAPINetwork: '',
    Callback: {
      URL: url, Method: 'get', Headers: [], RequestBody: '', Server: '', DisableCallbackSuccessContentCheck: true,
      CallbackSuccessContent: [], ...extra,
    },
    HttpClientProxyType: '', HttpClientProxyAddr: '', HttpClientProxyUser: '', HttpClientProxyPassword: '',
  };
}
function rec(type, fullDomainName, field, value, extra = {}) {
  const { ttl, ...restExtra } = extra;
  const data = { type, fullDomainName, ttl: ttl !== undefined ? ttl : 60, remark: '' };
  if (field) data[field] = value;
  return { SyncRecordData: data, Key: '', Disable: false, ...restExtra };
}
function baseTask(over = {}, records = null) {
  return {
    TaskName: 'e2e-main', Enable: false, Expanded: false, IPSectionExpanded: false, DiaglogShowMode: 'simple',
    V4QueryIPEnable: true, V4QueryIPType: 'url', V4QueryUrl: `${FIX}/ip`,
    V6QueryIPEnable: true, V6QueryIPType: 'url', V6QueryUrl: `${FIX6}/ip6`,
    Intervals: 30, FirstCheckDelay: 0, HttpClientTimeout: 10,
    DNS: cbDns(),
    Records: records || [
      rec('A', 'a.example.com', 'ipv4Address', '{ipv4Addr}'),
      rec('AAAA', 'a6.example.com', 'ipv6Address', '{ipv6Addr}'),
      rec('TXT', 'txt.example.com', 'TXTContent', 'hi'),
      rec('CNAME', 'cn.example.com', 'CNAMEContent', 'a.example.com'),
    ],
    ...over,
  };
}
async function createTask(token, body) {
  const r = await api('POST', '/api/ddns', { token, body });
  return { r, key: r.json?.taskKey || '' };
}
async function getTask(token, key) {
  const r = await api('GET', `/api/ddns/task/${encodeURIComponent(key)}`, { token });
  return r.json?.task;
}
async function listTasks(token) {
  const r = await api('GET', '/api/ddnstasklist', { token });
  return r.json;
}
async function waitRecord(token, key, recKey, want = 'SYNC_SUCCESS', timeout = 6000) {
  return poll(async () => {
    const t = await getTask(token, key);
    const list = await listTasks(token);
    const li = list?.data?.find?.(x => x.TaskKey === key);
    const rec = t?.Records?.find?.(r => r.Key === recKey);
    const lr = li?.Records?.find?.(r => r.Key === recKey);
    if (rec && lr && lr.UpdateStatus === want) return { task: t, item: li, rec, lr };
    return null;
  }, timeout);
}
async function waitForRequest(prefix, timeout = 5000, pred = null) {
  return poll(() => fx.requests.find(r => r.path.startsWith(prefix) && (!pred || pred(r))), timeout, 60);
}
const createdKeys = [];
async function delTask(token, key) {
  if (!key) return;
  try { await api('DELETE', `/api/ddns?key=${encodeURIComponent(key)}`, { token }); } catch {}
}

let token;
let originalCfg = null;
let savedLeasePath = null;
try {
  await start();
  token = await login();

  // ========================= 1. Auth + baseline + provider catalog =========================
  let r = await api('GET', '/api/ddnstasklist');
  check('task list requires auth', r.status === 200 && r.json?.ret === -1, r.text.slice(0, 120));
  r = await api('GET', '/api/ddns/configure');
  check('configure requires auth', r.json?.ret === -1);
  r = await api('GET', '/api/ddns/logs');
  check('logs requires auth', r.json?.ret === -1);

  r = await api('GET', '/api/ddnstasklist', { token });
  check('fresh task list ret 0', r.status === 200 && r.json?.ret === 0, r.text.slice(0, 160));
  check('fresh task list data null', r.json?.data === null);
  check('fresh task list response has no msg key', !('msg' in (r.json || {})));

  r = await api('GET', '/api/ddns/configure', { token });
  originalCfg = r.json?.ddnsconfigure;
  check('configure endpoint ret 0', r.json?.ret === 0, r.text.slice(0, 200));
  check('default config Enable true', r.json?.ddnsconfigure?.Enable === true);
  check('default config Intervals 36', r.json?.ddnsconfigure?.Intervals === 36);
  check('default config FirstCheckDelay 16', r.json?.ddnsconfigure?.FirstCheckDelay === 16);
  check('default config LogLevel info', r.json?.ddnsconfigure?.LogLevel === 'info');
  check('default config webhook disabled', r.json?.ddnsconfigure?.WebhookEnable === false);
  check('default suffix list has com.cn + duckdns.org',
    String(r.json?.ddnsconfigure?.CustomDomainSuffix || '').includes('com.cn') &&
    String(r.json?.ddnsconfigure?.CustomDomainSuffix || '').includes('duckdns.org'));
  check('default custom full domain empty', r.json?.ddnsconfigure?.CustomFullDomain === '');
  check('configure includes all webhook fields',
    'WebhookURL' in (r.json?.ddnsconfigure || {}) && 'WebhookMethod' in (r.json?.ddnsconfigure || {}) &&
    'WebhookHeaders' in (r.json?.ddnsconfigure || {}) && 'WebHookTimeout' in (r.json?.ddnsconfigure || {}));

  r = await api('GET', '/api/ddns/router-providers', { token });
  const provs = r.json?.data || [];
  check('router-providers ret 0', r.json?.ret === 0 && Array.isArray(provs), r.text.slice(0, 200));
  check('router-providers has 4 official providers', provs.length === 4 && ['ikuai', 'openwrt', 'routeros', 'xiaomi'].every(id => provs.some(p => p.id === id)));
  const pIkuai = provs.find(p => p.id === 'ikuai');
  const pOpenwrt = provs.find(p => p.id === 'openwrt');
  const pRouteros = provs.find(p => p.id === 'routeros');
  const pXiaomi = provs.find(p => p.id === 'xiaomi');
  check('ikuai exposes web+api protocols', JSON.stringify((pIkuai?.protocols || []).map(x => x.id)) === '["web","api"]');
  check('ikuai api authentication is token', pIkuai?.protocols?.find(x => x.id === 'api')?.authentication === 'token');
  check('openwrt exposes ubus+ssh', JSON.stringify((pOpenwrt?.protocols || []).map(x => x.id)) === '["ubus","ssh"]');
  check('openwrt ubus supports both families', JSON.stringify(pOpenwrt?.protocols?.find(x => x.id === 'ubus')?.families) === '[4,6]');
  check('routeros has 4 protocols', JSON.stringify((pRouteros?.protocols || []).map(x => x.id)) === '["api","api-ssl","rest","ssh"]');
  check('xiaomi web password-only authentication', pXiaomi?.protocols?.find(x => x.id === 'web')?.authentication === 'password-only');
  check('router-providers response has no msg key', !('msg' in (r.json || {})));

  r = await api('GET', '/api/ddns/credential-sources', { token });
  check('credential-sources fresh ret 0 and no msg key', r.json?.ret === 0 && !('msg' in (r.json || {})), r.text.slice(0, 160));
  check('credential-sources fresh empty', Array.isArray(r.json?.data ?? r.json?.sources) && (r.json?.data ?? r.json?.sources).length === 0, r.text.slice(0, 160));

  r = await api('GET', '/api/ddns/ip-source-defaults', { token });
  check('ip-source-defaults ret 0 and no msg key', r.json?.ret === 0 && !('msg' in (r.json || {})), r.text.slice(0, 160));
  check('ip-source-defaults data has string ipv6Interface', typeof r.json?.data?.ipv6Interface === 'string');

  r = await api('GET', '/api/ddns/logs', { token });
  check('fresh logs ret 0', r.json?.ret === 0, r.text.slice(0, 160));
  check('fresh logs total 0', r.json?.total === 0);
  check('fresh logs null list', r.json?.logs === null);
  check('fresh logs hasMore false', r.json?.hasMore === false);
  check('fresh logs page 0 pageSize 10', r.json?.page === 0 && r.json?.pageSize === 10);
  r = await api('GET', '/api/ddns/lastlogs', { token });
  check('fresh lastlogs ret 0', r.json?.ret === 0 && r.json?.msg === '');
  check('fresh lastlogs empty', r.json?.lastLogs === null && r.json?.partial === false);

  r = await api('GET', '/api/ddns/task/nope', { token });
  check('unknown task ret 11', r.status === 200 && r.json?.ret === 11);
  check('unknown task message ItemNotFoundForKey nope', r.json?.msg === 'ItemNotFoundForKey nope');
  r = await api('GET', '/api/ddns/task', { token });
  check('GET /api/ddns/task is 404', r.status === 404);
  r = await api('GET', '/api/ddns/task/', { token });
  check('GET /api/ddns/task/ is 404', r.status === 404);
  r = await api('DELETE', '/api/ddns/nope', { token });
  check('unknown DELETE /api/ddns/nope is 404', r.status === 404 && r.text.includes('Are you ok'), r.text);
  r = await api('GET', '/api/ddns/expanded', { token });
  check('expanded missing key error', r.json?.ret === 1 && r.json?.msg === 'DDNSTaskKeyCannotBeEmpty', r.text);
  r = await api('GET', '/api/ddns/ipsectionexpanded?key=nope&expanded=true', { token });
  check('ipsectionexpanded unknown key error', r.json?.ret === 1 && r.json?.msg === 'ItemNotFoundForKey nope', r.text);
  r = await api('GET', '/api/ddns/enable?key=nope&enable=true', { token });
  check('enable unknown key error', r.json?.ret === 1 && r.json?.msg === '开关DDNS任务出错:ItemNotFoundForKey nope', r.text);
  r = await api('GET', '/api/ddns/manualSync/nope', { token });
  check('manualSync unknown task ret 2', r.json?.ret === 2 && r.json?.msg === 'ItemNotFoundForKey nope', r.text);

  // ========================= 2. Validation errors (exact messages) =========================
  async function expectBad(name, body, msg, ret = 2) {
    const { r } = await createTask(token, body);
    check(`validation ${name}`, r.status === 200 && r.json?.ret === ret && r.json?.msg === msg,
      `got ${r.status} ${r.text.slice(0, 220)} want ret=${ret} msg=${JSON.stringify(msg)}`);
  }
  await expectBad('empty object', {}, 'DNS configuration cannot be empty');
  await expectBad('no DNS', { TaskName: 'x' }, 'DNS configuration cannot be empty');
  await expectBad('empty DNS name', baseTask({ DNS: {} }), 'unsupported DNS provider: ');
  await expectBad('unknown provider', baseTask({ DNS: { Name: 'nope' } }), 'unsupported DNS provider: nope');
  await expectBad('callback no records', baseTask({}, []), 'SyncDomainRecordCannotBeEmpty');
  await expectBad('record empty fullDomainName',
    baseTask({}, [rec('A', '', 'ipv4Address', '{ipv4Addr}')]), 'SyncDomainRecordCannotBeEmpty');
  await expectBad('A empty address',
    baseTask({}, [rec('A', 'a.example.com', 'ipv4Address', '')]), 'IPv4AddressCannotBeEmpty [A]a.example.com');
  await expectBad('A whitespace address',
    baseTask({}, [rec('A', 'a.example.com', 'ipv4Address', '   ')]), 'IPv4AddressCannotBeEmpty [A]a.example.com');
  await expectBad('AAAA empty address',
    baseTask({}, [rec('AAAA', 'a.example.com', 'ipv6Address', '')]), 'IPv6AddressCannotBeEmpty [AAAA]a.example.com');
  await expectBad('CNAME empty target',
    baseTask({}, [rec('CNAME', 'a.example.com', 'CNAMEContent', '')]), 'TargetCannotBeEmpty [CNAME]a.example.com');
  await expectBad('ALIESAIPS empty target',
    baseTask({}, [rec('ALIESAIPS', 'a.example.com', 'AliESAIPS', '')]), 'AliESAIPSCannotBeEmpty [ALIESAIPS]a.example.com');
  await expectBad('NS empty content',
    baseTask({}, [rec('NS', 'a.example.com', 'NSContent', '')]), 'NSCannotBeEmpty [NS]a.example.com');
  await expectBad('TXT empty content',
    baseTask({}, [rec('TXT', 'a.example.com', 'TXTContent', '')]), 'ContentCannotBeEmpty [TXT]a.example.com');
  await expectBad('SPF empty content',
    baseTask({}, [rec('SPF', 'a.example.com', 'SPFContent', '')]), 'ContentCannotBeEmpty [SPF]a.example.com');
  await expectBad('MX empty content',
    baseTask({}, [rec('MX', 'a.example.com', 'MXContent', '')]), 'ContentCannotBeEmpty [MX]a.example.com');
  await expectBad('SRV empty content',
    baseTask({}, [rec('SRV', 'a.example.com', 'SRVContent', '')]), 'ContentCannotBeEmpty [SRV]a.example.com');
  await expectBad('CAA empty content',
    baseTask({}, [rec('CAA', 'a.example.com', 'CAAContent', '')]), 'ContentCannotBeEmpty [CAA]a.example.com');
  await expectBad('HTTPS empty content',
    baseTask({}, [rec('HTTPS', 'a.example.com', 'HTTPSContent', '')]), 'ContentCannotBeEmpty [HTTPS]a.example.com');
  await expectBad('SVCB empty content',
    baseTask({}, [rec('SVCB', 'a.example.com', 'SVCBContent', '')]), 'ContentCannotBeEmpty [SVCB]a.example.com');
  await expectBad('duplicate A records',
    baseTask({}, [rec('A', 'a.example.com', 'ipv4Address', '1.1.1.1'), rec('A', 'a.example.com', 'ipv4Address', '2.2.2.2')]),
    'RecordSetConflict A-a.example.com ');
  await expectBad('CNAME conflicts A same name',
    baseTask({}, [rec('CNAME', 'x.example.com', 'CNAMEContent', 'a.example.com'),
      rec('A', 'x.example.com', 'ipv4Address', '1.1.1.1')]),
    'CNAMERecordSetAndSameNameARecordConflict x.example.com ');
  await expectBad('CNAME conflicts AAAA same name',
    baseTask({}, [rec('CNAME', 'x.example.com', 'CNAMEContent', 'a.example.com'),
      rec('AAAA', 'x.example.com', 'ipv6Address', '::1')]),
    'CNAMERecordSetAndSameNameAAAARecordConflict x.example.com ');
  await expectBad('duplicate CNAME records',
    baseTask({}, [rec('CNAME', 'x.example.com', 'CNAMEContent', 'a.example.com'),
      rec('CNAME', 'x.example.com', 'CNAMEContent', 'b.example.com')]),
    'RecordSetConflict CNAME-x.example.com ');
  await expectBad('TTL negative',
    baseTask({}, [rec('A', 'a.example.com', 'ipv4Address', '1.1.1.1', { ttl: -1 })]), 'InvalidRecordTTL');
  await expectBad('TTL string',
    baseTask({}, [rec('A', 'a.example.com', 'ipv4Address', '1.1.1.1', { ttl: '60' })]), 'InvalidRecordTTL');
  await expectBad('TTL float',
    baseTask({}, [rec('A', 'a.example.com', 'ipv4Address', '1.1.1.1', { ttl: 60.5 })]), 'InvalidRecordTTL');
  await expectBad('TTL above int32 max',
    baseTask({}, [rec('A', 'a.example.com', 'ipv4Address', '1.1.1.1', { ttl: 2147483648 })]), 'InvalidRecordTTL');
  await expectBad('cloudflare missing credentials',
    baseTask({ DNS: { Name: 'cloudflare' } }),
    'getZones faild: []\n{"success":false,"errors":[{"code":6003,"message":"Invalid request headers","error_chain":[{"code":6111,"message":"Invalid format for Authorization header"}]}],"messages":[],"result":null}');
  await expectBad('alidns missing credentials',
    baseTask({ DNS: { Name: 'alidns' } }),
    'get domains error[MissingAccessKeyId] [AccessKeyId is mandatory for this action.]');
  r = await api('POST', '/api/ddns', { token, rawBody: '{bad', contentType: 'application/json' });
  check('malformed JSON rejected ret 1', r.status === 200 && r.json?.ret === 1, r.text.slice(0, 160));

  // ========================= 3. Task/record CRUD, defaults, ordering =========================
  resetReqs();
  let cr = await createTask(token, baseTask({ TaskName: 'e2e-main' }));
  let mainKey = cr.key;
  check('create task ret 0', cr.r.status === 200 && cr.r.json?.ret === 0, cr.r.text);
  check('create task key 16 alphanumeric', /^[A-Za-z0-9]{16}$/.test(mainKey));
  check('create task msg/warning empty', cr.r.json?.msg === '' && cr.r.json?.warning === '');
  createdKeys.push(mainKey);
  let task = await getTask(token, mainKey);
  check('created task TaskName persisted', task?.TaskName === 'e2e-main');
  check('created task TaskType IPv4&IPv6', task?.TaskType === 'IPv4&IPv6', task?.TaskType);
  check('created task Disable? Enable false', task?.Enable === false);
  check('created task Expanded forced true', task?.Expanded === true);
  check('created task IPSectionExpanded forced true', task?.IPSectionExpanded === true);
  check('created task V4QueryIPEnable true', task?.V4QueryIPEnable === true);
  check('created task V6QueryIPEnable true', task?.V6QueryIPEnable === true);
  check('created task V4QueryIPType url', task?.V4QueryIPType === 'url');
  check('created task V6QueryIPType url', task?.V6QueryIPType === 'url');
  check('created task V4QueryUrl preserved', task?.V4QueryUrl === `${FIX}/ip`);
  check('created task V6QueryUrl preserved', task?.V6QueryUrl === `${FIX6}/ip6`);
  check('created task Intervals 30', task?.Intervals === 30);
  check('created task HttpClientTimeout 10', task?.HttpClientTimeout === 10);
  check('created task callback DNS preserved', task?.DNS?.Name === 'callback' && task?.DNS?.Callback?.URL === `${FIX}/update`);
  check('created task ForceInterval default 60', task?.DNS?.ForceInterval === 60);
  check('created task DiaglogShowMode preserved', task?.DiaglogShowMode === 'simple');
  check('created task records length 4', task?.Records?.length === 4);
  check('record keys are 16 alphanumeric', task.Records.every(x => /^[A-Za-z0-9]{16}$/.test(x.Key)));
  check('record keys are unique', new Set(task.Records.map(x => x.Key)).size === 4);
  check('record A split domain example.com / a',
    task.Records[0].SyncRecordData.DomainName === 'example.com' && task.Records[0].SyncRecordData.SubDomainName === 'a');
  check('record AAAA split domain example.com / a6',
    task.Records[1].SyncRecordData.DomainName === 'example.com' && task.Records[1].SyncRecordData.SubDomainName === 'a6');
  check('record TXT content preserved', task.Records[2].SyncRecordData.TXTContent === 'hi');
  check('record CNAME content preserved', task.Records[3].SyncRecordData.CNAMEContent === 'a.example.com');
  check('records all enabled initially', task.Records.every(x => x.Disable === false));
  const origRecKeys = task.Records.map(x => x.Key);

  let listResp = await listTasks(token);
  let item = listResp?.data?.[0];
  check('task list has one task', listResp?.data?.length === 1 && item?.TaskKey === mainKey);
  check('task list item name/key', item?.TaskName === 'e2e-main' && item?.TaskType === 'IPv4&IPv6');
  check('task list item DNS callback', item?.DNS?.Name === 'callback' && 'Server' in (item?.DNS?.Callback || {}));
  check('task list item records 4', item?.Records?.length === 4);
  check('task list item initial IP empty', item?.Ipv4Addr === '' && item?.Ipv6Addr === '');
  check('task list item no sync times', item?.LastSyncTime === '' && item?.NextSyncTime === '');
  check('task list item histories null', item?.SyncTimeHistroy === null);
  check('task list item webhook disabled', item?.WebhookEnable === false && item?.GlobalWebhook === false && item?.WebhookCallResult === false);
  check('task list item querying flags false', item?.QueryingIPv4Addr === false && item?.QueryingIPv6Addr === false);
  check('task list record value string', item?.Records?.[0]?.Type === 'A' &&
    item?.Records?.[0]?.RecordValue === '{ipv4Addr}' && item?.Records?.[0]?.DomainName === 'example.com' &&
    item?.Records?.[0]?.SubDomain === 'a');

  // expanded / ipsection flags
  r = await api('GET', `/api/ddns/expanded?key=${mainKey}&expanded=false`, { token });
  check('expanded false ret 0', r.json?.ret === 0 && r.json?.msg === '', r.text);
  r = await api('GET', `/api/ddns/ipsectionexpanded?key=${mainKey}&expanded=false`, { token });
  check('ipsectionexpanded false ret 0', r.json?.ret === 0 && r.json?.msg === '', r.text);
  task = await getTask(token, mainKey);
  check('expanded flags persisted false', task?.Expanded === false && task?.IPSectionExpanded === false);

  // PUT update: preserve flags, rename, update V4 URL/timeout
  let putBody = baseTask({
    TaskKey: mainKey, TaskName: 'e2e-main-updated', Expanded: false, IPSectionExpanded: false,
    V4QueryUrl: `${FIX}/ip`, HttpClientTimeout: 15, Intervals: 30,
  });
  // record keys must be preserved to keep metadata and order
  putBody.Records.forEach((x, i) => { x.Key = origRecKeys[i]; });
  r = await api('PUT', `/api/ddns?key=${mainKey}`, { token, body: putBody });
  check('PUT task ret 0', r.json?.ret === 0 && r.json?.msg === '' && r.json?.warning === '', r.text);
  task = await getTask(token, mainKey);
  check('PUT task renamed', task?.TaskName === 'e2e-main-updated');
  check('PUT task preserves Expanded false', task?.Expanded === false && task?.IPSectionExpanded === false);
  check('PUT task updates timeout', task?.HttpClientTimeout === 15);
  check('PUT task preserves record keys', JSON.stringify(task.Records.map(x => x.Key)) === JSON.stringify(origRecKeys));
  r = await api('PUT', '/api/ddns', { token, body: putBody });
  check('PUT task missing key query rejects', r.json?.ret !== 0, r.text.slice(0, 120));

  // second task + ordering
  cr = await createTask(token, baseTask({ TaskName: 'e2e-second', V6QueryIPEnable: false }, [
    rec('A', 'second.example.com', 'ipv4Address', '{ipv4Addr}'),
  ]));
  const secondKey = cr.key;
  check('create second task ret 0', cr.r.json?.ret === 0, cr.r.text);
  createdKeys.push(secondKey);
  r = await api('GET', `/api/ddns/task/${secondKey}`, { token });
  check('second task TaskType IPv4', r.json?.task?.TaskType === 'IPv4', r.json?.task?.TaskType);
  r = await api('PUT', '/api/ddns/taskorderadjustment', { token, body: [secondKey, mainKey] });
  check('task order adjust ret 0', r.status === 200 && r.json?.ret === 0, r.text);
  listResp = await listTasks(token);
  check('task order adjusted', listResp?.data?.[0]?.TaskKey === secondKey && listResp?.data?.[1]?.TaskKey === mainKey,
    JSON.stringify((listResp?.data || []).map(x => x.TaskKey)));
  r = await api('PUT', '/api/ddns/taskorderadjustment', { token, body: [secondKey, secondKey] });
  check('task order duplicate error ret2', r.json?.ret === 2 && r.json?.msg === 'IllegalOperation 001 [2:2]', r.text);
  r = await api('PUT', '/api/ddns/taskorderadjustment', { token, body: [secondKey, 'nope'] });
  check('task order unknown key error ret2', r.json?.ret === 2 && r.json?.msg === 'IllegalOperation 002 [2:2]', r.text);
  r = await api('PUT', '/api/ddns/taskorderadjustment', { token, rawBody: '{"a":1}' });
  check('task order non-array 400 ret1', r.status === 400 && r.json?.ret === 1 &&
    String(r.json?.msg || '').includes('cannot unmarshal object into Go value of type []string'), r.text);
  r = await api('PUT', '/api/ddns/taskorderadjustment', { token, body: [mainKey, secondKey] });
  check('task order restore ret 0', r.json?.ret === 0);
  listResp = await listTasks(token);
  check('task order restored', listResp?.data?.[0]?.TaskKey === mainKey && listResp?.data?.[1]?.TaskKey === secondKey);

  // record ordering
  const rev = [...origRecKeys].reverse();
  r = await api('PUT', `/api/ddns/recordOrderadjustment/${mainKey}`, { token, body: rev });
  check('record order adjust ret 0', r.json?.ret === 0, r.text);
  task = await getTask(token, mainKey);
  check('record order reversed', JSON.stringify(task?.Records?.map(x => x.Key)) === JSON.stringify(rev));
  r = await api('PUT', `/api/ddns/recordOrderadjustment/${mainKey}`, { token, body: [origRecKeys[0], origRecKeys[0]] });
  check('record order duplicate rejected', r.json?.ret === 33 && r.json?.msg === 'IllegalOperation 001 [4:2]', r.text.slice(0, 160));
  r = await api('PUT', `/api/ddns/recordOrderadjustment/${mainKey}`, { token, body: origRecKeys });
  check('record order restore ret 0', r.json?.ret === 0, r.text);
  r = await api('PUT', `/api/ddns/recordOrderadjustment/nope`, { token, body: origRecKeys });
  check('record order unknown task ret33', r.json?.ret === 33 && r.json?.msg === 'ItemNotFoundForKey nope', r.text);
  r = await api('PUT', `/api/ddns/recordOrderadjustment/nope`, { token, rawBody: '{"a":1}' });
  check('record order non-array 400 ret22', r.status === 400 && r.json?.ret === 22 &&
    String(r.json?.msg || '').includes('cannot unmarshal object into Go value of type []string'), r.text);

  // record option semantics
  const aKey = origRecKeys[0];
  const aaaaKey = origRecKeys[1];
  r = await api('PUT', `/api/ddns/${mainKey}/${aKey}/option/disable`, { token });
  check('record option disable ret0', r.json?.ret === 0);
  task = await getTask(token, mainKey);
  check('record option disable sets Disable', task?.Records?.find(x => x.Key === aKey)?.Disable === true);
  check('record option disable recomputes TaskType IPv6', task?.TaskType === 'IPv6', task?.TaskType);
  check('record option disable recomputes V4QueryIPEnable false', task?.V4QueryIPEnable === false);
  check('record option disable keeps V6 true', task?.V6QueryIPEnable === true);
  r = await api('PUT', `/api/ddns/${mainKey}/${aKey}/option/on`, { token });
  check('record option on ret0', r.json?.ret === 0);
  task = await getTask(token, mainKey);
  check('record option on re-enables and recomputes', task?.Records?.find(x => x.Key === aKey)?.Disable === false &&
    task?.TaskType === 'IPv4&IPv6' && task?.V4QueryIPEnable === true);
  for (const op of ['enable', 'off', 'bogus']) {
    r = await api('PUT', `/api/ddns/${mainKey}/${aKey}/option/${op}`, { token });
    task = await getTask(token, mainKey);
    check(`record option ${op} disables (only on enables)`, r.json?.ret === 0 && task?.Records?.find(x => x.Key === aKey)?.Disable === true);
  }
  r = await api('PUT', `/api/ddns/${mainKey}/${aKey}/option/on`, { token });
  check('record option on final restore', r.json?.ret === 0);
  r = await api('PUT', `/api/ddns/${mainKey}/nope/option/on`, { token });
  check('record option unknown record ret11', r.json?.ret === 11 && r.json?.msg === 'ItemNotFoundForKey nope', r.text);
  r = await api('PUT', `/api/ddns/nope/${aKey}/option/on`, { token });
  check('record option unknown task ret11', r.json?.ret === 11 && r.json?.msg === 'ItemNotFoundForKey nope', r.text);

  // ========================= 4. Real callback sync + scheduler hot reload =========================
  // Callback URL exercises all official placeholders.
  const cbUrl = `${FIX}/update?ip=#{ip}&domain=#{domain}&type=#{recordType}&ttl=#{ttl}&answer=#{answer}`;
  putBody = baseTask({
    TaskKey: mainKey, TaskName: 'e2e-main-updated', Expanded: false, IPSectionExpanded: false,
    V4QueryIPEnable: true, V4QueryIPType: 'url', V4QueryUrl: `${FIX}/ip`,
    V6QueryIPEnable: true, V6QueryIPType: 'url', V6QueryUrl: `${FIX6}/ip6`,
    Intervals: 30, FirstCheckDelay: 0, HttpClientTimeout: 10,
    DNS: cbDns(cbUrl),
  });
  putBody.Records = [
    rec('A', 'a.example.com', 'ipv4Address', '{ipv4Addr}'),
    rec('AAAA', 'a6.example.com', 'ipv6Address', '{ipv6Addr}'),
    rec('TXT', 'txt.example.com', 'TXTContent', 'hi'),
    rec('CNAME', 'cn.example.com', 'CNAMEContent', 'a.example.com'),
  ];
  putBody.Records.forEach((x, i) => { x.Key = origRecKeys[i]; });
  r = await api('PUT', `/api/ddns?key=${mainKey}`, { token, body: putBody });
  check('PUT main task callback URL updated', r.json?.ret === 0, r.text);
  fx.ip = '1.2.3.4'; fx.ip6 = '2001:db8::1234'; resetReqs();
  r = await api('GET', `/api/ddns/enable?key=${mainKey}&enable=true`, { token });
  check('enable main task ret 0', r.json?.ret === 0 && r.json?.msg === '' && r.json?.warning === '', r.text);
  let synced = await waitRecord(token, mainKey, aKey, 'SYNC_SUCCESS');
  check('main task A record reached SYNC_SUCCESS', !!synced, serverLog.slice(-400));
  let ipQuery = await waitForRequest('/ip', 1500, x => x.path === '/ip');
  check('IPv4 IP URL queried', !!ipQuery);
  check('IPv4 IP query UA is official Lucky UA', ipQuery?.headers?.['user-agent'] === 'Lucky/DDNS (linux;amd64) https://lucky666.cn');
  let ip6Query = await waitForRequest('/ip6', 1500);
  check('IPv6 IP URL queried over IPv6', !!ip6Query);
  const updates = await poll(() => reqs('/update').length >= 4 ? reqs('/update') : null, 5000);
  check('all 4 records called callback', Array.isArray(updates) && updates.length >= 4,
    `got ${reqs('/update').length}: ${JSON.stringify(reqs('/update').map(x => x.url))}`);
  const updA = reqs('/update').find(x => x.query.domain === 'a.example.com');
  check('callback A vars ip/domain/type/ttl/answer',
    updA?.query?.ip === '1.2.3.4' && updA?.query?.type === 'A' && updA?.query?.ttl === '60' && updA?.query?.answer === '1.2.3.4',
    JSON.stringify(updA?.url));
  const updAAAA = reqs('/update').find(x => x.query.domain === 'a6.example.com');
  check('callback AAAA vars use IPv6 answer',
    updAAAA?.query?.type === 'AAAA' && updAAAA?.query?.answer === '2001:db8::1234' && updAAAA?.query?.ip === '2001:db8::1234',
    JSON.stringify(updAAAA?.url));
  const updTXT = reqs('/update').find(x => x.query.domain === 'txt.example.com');
  check('callback TXT vars', updTXT?.query?.type === 'TXT' && updTXT?.query?.answer === 'hi', JSON.stringify(updTXT?.url));
  const updCNAME = reqs('/update').find(x => x.query.domain === 'cn.example.com');
  check('callback CNAME answer has trailing dot',
    updCNAME?.query?.type === 'CNAME' && updCNAME?.query?.answer === 'a.example.com.', JSON.stringify(updCNAME?.url));
  check('callback default UA is Chrome/Edg',
    String(updA?.headers?.['user-agent'] || '').includes('Chrome/166') && String(updA?.headers?.['user-agent'] || '').includes('Edg/166'),
    updA?.headers?.['user-agent']);

  let list = await listTasks(token);
  item = list?.data?.find(x => x.TaskKey === mainKey);
  check('synced list Ipv4Addr set', item?.Ipv4Addr === '1.2.3.4');
  check('synced list Ipv6Addr set', item?.Ipv6Addr === '2001:db8::1234');
  check('synced list LastSyncTime/NextSyncTime set', item?.LastSyncTime !== '' && item?.NextSyncTime !== '');
  check('synced list SyncTimeHistroy populated', Array.isArray(item?.SyncTimeHistroy) && item.SyncTimeHistroy.length >= 1);
  check('synced list IPv4 history populated', Array.isArray(item?.IPV4AddrHistory) && item.IPV4AddrHistory[0]?.IPaddr === '1.2.3.4');
  check('synced list IPv6 history populated', Array.isArray(item?.IPV6AddrHistory) && item.IPV6AddrHistory[0]?.IPaddr === '2001:db8::1234');
  check('synced list querying flags false', item?.QueryingIPv4Addr === false && item?.QueryingIPv6Addr === false);
  const itemA = item?.Records?.find(x => x.Key === aKey);
  check('A record SYNC_SUCCESS status', itemA?.UpdateStatus === 'SYNC_SUCCESS');
  check('A record UpdateHistroy latest sync pair', Array.isArray(itemA?.UpdateHistroy) && itemA.UpdateHistroy.length >= 2 &&
    itemA.UpdateHistroy.at(-2).UpdateStatus === '' && itemA.UpdateHistroy.at(-1).UpdateStatus === 'SYNC_SUCCESS',
    JSON.stringify(itemA?.UpdateHistroy));
  check('A record DesiredValues', JSON.stringify(itemA?.DesiredValues) === '["1.2.3.4"]', JSON.stringify(itemA?.DesiredValues));
  check('A record LastRecord value', itemA?.LastRecord?.[0]?.Record === '1.2.3.4', JSON.stringify(itemA?.LastRecord));
  check('A record RecordHistory latest value', itemA?.RecordHistory?.at(-1)?.Records?.[0]?.Value === '1.2.3.4');
  check('A record LastUpdateStatusTime set', itemA?.LastUpdateStatusTime !== '');
  check('A record message empty', itemA?.Message === '');
  check('A record RecordValue preserves template', String(itemA?.RecordValue || '').includes('{ipv4Addr}'));
  const itemAAAA = item?.Records?.find(x => x.Key === aaaaKey);
  check('AAAA record DesiredValues IPv6', JSON.stringify(itemAAAA?.DesiredValues) === '["2001:db8::1234"]');
  const itemTXT = item?.Records?.find(x => x.Type === 'TXT');
  check('TXT record success but DesiredValues null', itemTXT?.UpdateStatus === 'SYNC_SUCCESS' && itemTXT?.DesiredValues === null);
  const itemCNAME = item?.Records?.find(x => x.Type === 'CNAME');
  check('CNAME record success with trailing dot history',
    itemCNAME?.UpdateStatus === 'SYNC_SUCCESS' && itemCNAME?.LastRecord?.[0]?.Record === 'a.example.com.',
    JSON.stringify(itemCNAME?.LastRecord));

  // IP change -> manualSync -> updated callback and histories
  fx.ip = '5.6.7.8'; await sleep(1100); resetReqs();
  r = await api('GET', `/api/ddns/manualSync/${mainKey}`, { token });
  check('manualSync enabled task ret 0', r.json?.ret === 0, r.text);
  const upd2 = await poll(() => reqs('/update').find(x => x.query.domain === 'a.example.com' && x.query.answer === '5.6.7.8'), 5000);
  check('manualSync callback uses new IPv4', !!upd2, JSON.stringify(reqs('/update').map(x => x.url)));
  list = await listTasks(token);
  item = list?.data?.find(x => x.TaskKey === mainKey);
  const itemA2 = item?.Records?.find(x => x.Key === aKey);
  check('after IP change list Ipv4Addr updated', item?.Ipv4Addr === '5.6.7.8');
  check('after IP change DesiredValues updated', JSON.stringify(itemA2?.DesiredValues) === '["5.6.7.8"]');
  check('after IP change RecordHistory grew', Array.isArray(itemA2?.RecordHistory) && itemA2.RecordHistory.length >= 2,
    JSON.stringify(itemA2?.RecordHistory));
  check('IPv4 history includes both addresses',
    (item?.IPV4AddrHistory || []).some(x => x.IPaddr === '1.2.3.4') && (item?.IPV4AddrHistory || []).some(x => x.IPaddr === '5.6.7.8'));
  check('SyncTimeHistroy grew', item?.SyncTimeHistroy?.length >= 2);
  check('UpdateHistroy repeated sync entries', itemA2?.UpdateHistroy?.length >= 4, JSON.stringify(itemA2?.UpdateHistroy));

  // Real scheduler interval polling: change IP source and wait for automatic sync (Intervals=30s).
  fx.ip = '7.7.7.7'; await sleep(1100); resetReqs();
  const schedUpd = await waitForRequest('/update', 38000, x => x.query.domain === 'a.example.com' && x.query.answer === '7.7.7.7');
  check('scheduler auto-syncs on IP change after interval', !!schedUpd, JSON.stringify(fx.requests.filter(x => x.path === '/update').map(x => x.url)));
  const schedList = await listTasks(token);
  const schedItem = schedList?.data?.find(x => x.TaskKey === mainKey);
  check('scheduler IP change updates task list Ipv4Addr', schedItem?.Ipv4Addr === '7.7.7.7', schedItem?.Ipv4Addr);
  check('scheduler IP change updates DesiredValues', JSON.stringify(schedItem?.Records?.find(x => x.Key === aKey)?.DesiredValues) === '["7.7.7.7"]');

  // disable task -> manual sync rejected with DDNSTaskNotEnable
  r = await api('GET', `/api/ddns/enable?key=${mainKey}&enable=false`, { token });
  check('disable main task ret 0', r.json?.ret === 0);
  task = await getTask(token, mainKey);
  check('disable main task persisted', task?.Enable === false);
  r = await api('GET', `/api/ddns/manualSync/${mainKey}`, { token });
  check('manualSync disabled task ret 3 DDNSTaskNotEnable', r.json?.ret === 3 && r.json?.msg === 'DDNSTaskNotEnable', r.text);

  // callback success / failure checks
  r = await api('GET', `/api/ddns/enable?key=${secondKey}&enable=true`, { token });
  check('enable second task ret 0', r.json?.ret === 0);
  let secondOk = await waitRecord(token, secondKey, (await getTask(token, secondKey)).Records[0].Key, 'SYNC_SUCCESS');
  check('second task simple sync success', !!secondOk);

  // dedicated success-content task
  fx.updateBody = 'expected-ok'; fx.updateStatus = 200;
  cr = await createTask(token, baseTask({
    TaskName: 'e2e-check', DNS: cbDns(`${FIX}/update`, { DisableCallbackSuccessContentCheck: false, CallbackSuccessContent: ['expected-ok'] }),
    V6QueryIPEnable: false,
  }, [rec('A', 'chk.example.com', 'ipv4Address', '{ipv4Addr}')]));
  const checkKey = cr.key;
  check('create success-check task ret 0', cr.r.json?.ret === 0, cr.r.text);
  createdKeys.push(checkKey);
  const checkRec = (await getTask(token, checkKey)).Records[0].Key;
  r = await api('GET', `/api/ddns/enable?key=${checkKey}&enable=true`, { token });
  check('enable success-check task ret 0', r.json?.ret === 0);
  let chk = await waitRecord(token, checkKey, checkRec, 'SYNC_SUCCESS');
  check('success-content match passes sync', !!chk);
  fx.updateBody = 'unexpected';
  r = await api('GET', `/api/ddns/manualSync/${checkKey}`, { token });
  chk = await waitRecord(token, checkKey, checkRec, 'SYNC_FAILURE');
  check('success-content mismatch fails sync', !!chk, JSON.stringify(chk?.lr?.Message));
  check('success-content mismatch message exact', chk?.lr?.Message === 'callback failed:\nunexpected', JSON.stringify(chk?.lr?.Message));
  fx.updateStatus = 500; fx.updateBody = 'boom';
  r = await api('GET', `/api/ddns/manualSync/${checkKey}`, { token });
  const chk500 = await poll(async () => {
    const li = (await listTasks(token))?.data?.find(x => x.TaskKey === checkKey);
    const lr = li?.Records?.find(x => x.Key === checkRec);
    return lr?.UpdateStatus === 'SYNC_FAILURE' && String(lr?.Message || '').includes('statusCode:500') ? lr : null;
  }, 5000);
  check('HTTP 500 callback failure recorded', !!chk500 && String(chk500?.Message).includes('statusCode:500') && String(chk500?.Message).includes('boom'),
    JSON.stringify(chk500?.Message));
  fx.updateStatus = 200; fx.updateBody = 'updated';

  // unknown record variable -> VariableNotFound, task disabled/cleanup
  await api('GET', `/api/ddns/enable?key=${checkKey}&enable=false`, { token });

  // IP query failure task
  cr = await createTask(token, baseTask({
    TaskName: 'e2e-ipfail', V4QueryUrl: `${FIX}/notip`, V6QueryIPEnable: false,
  }, [rec('A', 'fail.example.com', 'ipv4Address', '{ipv4Addr}')]));
  const failKey = cr.key;
  check('create IP-failure task ret 0', cr.r.json?.ret === 0, cr.r.text);
  createdKeys.push(failKey);
  const failRec = (await getTask(token, failKey)).Records[0].Key;
  r = await api('GET', `/api/ddns/enable?key=${failKey}&enable=true`, { token });
  check('enable IP-failure task ret 0', r.json?.ret === 0);
  const failedRec = await poll(async () => {
    const li = (await listTasks(token))?.data?.find(x => x.TaskKey === failKey);
    const lr = li?.Records?.find(x => x.Key === failRec);
    return lr?.UpdateStatus === 'SYNC_FAILURE' ? { li, lr } : null;
  }, 5000);
  check('IP query failure marks record SYNC_FAILURE', !!failedRec);
  check('IP query failure message mentions VariableNotFound ipv4Addr',
    String(failedRec?.lr?.Message || '').includes('VariableNotFound') && String(failedRec?.lr?.Message || '').includes('ipv4Addr'),
    JSON.stringify(failedRec?.lr?.Message));
  check('IP query failure list error message populated',
    String(failedRec?.li?.Ipv4AddrErrMsg || '').includes('Failed_to_obtain_IP_from_interface') ||
    String(failedRec?.li?.Ipv4AddrErrMsg || '').includes('All_interfaces_querying_the_public_network_failed'),
    JSON.stringify(failedRec?.li?.Ipv4AddrErrMsg));
  await api('GET', `/api/ddns/enable?key=${failKey}&enable=false`, { token });

  // ========================= 4b. Official provider payloads =========================
  fx.ip = '203.0.113.7';
  await sleep(1100); // expire short-lived IP source cache from scheduler test
  function pRec(full, extra = {}) {
    return {
      Key: '', Disable: false,
      SyncRecordData: { type: 'A', fullDomainName: full, ttl: 60, remark: '', ipv4Address: '{ipv4Addr}', ...extra },
    };
  }
  async function runOfficialProvider(label, dns, records, verify) {
    const body = baseTask({
      TaskName: `e2e-provider-${label}`, V6QueryIPEnable: false, WebhookEnable: false,
      DNS: { ...dns, Host: `127.0.0.1:${fxPort}`, Scheme: 'http' },
      Records: records,
    });
    resetReqs();
    let r = await api('POST', '/api/ddns', { token, body });
    check(`provider ${label} create ret0`, r.json?.ret === 0 && /^[A-Za-z0-9]{16}$/.test(r.json?.taskKey || ''), r.text.slice(0, 260));
    const key = r.json?.taskKey || '';
    if (!key) return;
    createdKeys.push(key);
    const task = await getTask(token, key);
    const recKey = task?.Records?.[0]?.Key || '';
    resetReqs();
    const er = await api('GET', `/api/ddns/enable?key=${key}&enable=true`, { token });
    check(`provider ${label} enable ret0`, er.json?.ret === 0, er.text.slice(0, 180));
    const synced = await waitRecord(token, key, recKey, 'SYNC_SUCCESS', 6000);
    const allRecs = task?.Records?.length || 1;
    const allSynced = await poll(async () => {
      const li = await listTasks(token);
      const item = li?.data?.find(x => x.TaskKey === key);
      const recs = item?.Records || [];
      return recs.length >= allRecs && recs.every(r => r.UpdateStatus === 'SYNC_SUCCESS') ? item : null;
    }, 6000);
    check(`provider ${label} sync success`, !!synced && !!allSynced, JSON.stringify(synced?.lr?.Message || er.text.slice(0, 220)));
    const calls = fx.requests.slice();
    const dump = () => JSON.stringify(calls.map(c => ({ m: c.method, p: c.path, q: c.query, b: c.body.slice(0, 220) })));
    check(`provider ${label} payload`, verify(calls), dump());
    await api('GET', `/api/ddns/enable?key=${key}&enable=false`, { token });
    await delTask(token, key);
  }

  await runOfficialProvider('cloudflare', { Name: 'cloudflare', ID: 'CFID', Secret: 'CFTOKEN' },
    [pRec('a.example.com'), pRec('new.example.com')], calls =>
      calls.some(c => c.method === 'GET' && c.path === '/client/v4/zones' && c.query.name === 'example.com' && c.headers.authorization === 'Bearer CFTOKEN')
      && calls.some(c => c.method === 'PUT' && c.path === '/client/v4/zones/zone-cf-1/dns_records/rec-cf-1' && c.body.includes('"content":"203.0.113.7"'))
      && calls.some(c => c.method === 'POST' && c.path === '/client/v4/zones/zone-cf-1/dns_records' && c.body.includes('new.example.com') && c.body.includes('203.0.113.7')));

  await runOfficialProvider('alidns', { Name: 'alidns', ID: 'ALIAK', Secret: 'ALISK' },
    [pRec('a.example.com'), pRec('new.example.com')], calls =>
      calls.some(c => c.path === '/' && c.query.Action === 'DescribeDomainRecords' && c.query.AccessKeyId === 'ALIAK' && !!c.query.Signature)
      && calls.some(c => c.path === '/' && c.query.Action === 'UpdateDomainRecord' && c.query.RR === 'a' && c.query.Value === '203.0.113.7' && c.query.RecordId === 'ali-rec-1')
      && calls.some(c => c.path === '/' && c.query.Action === 'AddDomainRecord' && c.query.RR === 'new' && c.query.Value === '203.0.113.7' && c.query.DomainName === 'example.com'));

  await runOfficialProvider('tencentcloud', { Name: 'tencentcloud', ID: 'TCID', Secret: 'TCKEY' },
    [pRec('a.example.com'), pRec('new.example.com')], calls =>
      calls.some(c => c.headers['x-tc-action'] === 'DescribeRecordList' && String(c.headers.authorization).startsWith('TC3-HMAC-SHA256 Credential=TCID/') && c.body.includes('"Domain":"example.com"'))
      && calls.some(c => c.headers['x-tc-action'] === 'ModifyRecord' && c.body.includes('"Value":"203.0.113.7"') && c.body.includes('"RecordId":"123"'))
      && calls.some(c => c.headers['x-tc-action'] === 'CreateRecord' && c.body.includes('"SubDomain":"new"') && c.body.includes('"Value":"203.0.113.7"')));

  await runOfficialProvider('godaddy', { Name: 'godaddy', ID: 'GDKEY', Secret: 'GDSEC' },
    [pRec('a.example.com')], calls =>
      calls.some(c => c.method === 'PUT' && c.path === '/v1/domains/example.com/records/A/a' && c.headers.authorization === 'sso-key GDKEY:GDSEC' && c.body.includes('"data":"203.0.113.7"') && c.body.includes('"ttl":60')));

  await runOfficialProvider('namecheap', { Name: 'namecheap', ID: 'NCUSER', Secret: 'NCKEY' },
    [pRec('a.example.com')], calls =>
      calls.some(c => c.path === '/xml.response' && c.query.Command === 'namecheap.domains.dns.getHosts' && c.query.ApiUser === 'NCUSER' && c.query.SLD === 'example')
      && calls.some(c => c.path === '/xml.response' && c.query.Command === 'namecheap.domains.dns.setHosts' && c.query.Address2 === '203.0.113.7' && c.query.HostName2 === 'a'));

  await runOfficialProvider('noip', { Name: 'noip', ID: 'NOUSER', Secret: 'NOPASS' },
    [pRec('a.example.com')], calls =>
      calls.some(c => c.path === '/nic/update' && c.headers.authorization === 'Basic ' + Buffer.from('NOUSER:NOPASS').toString('base64') && c.query.hostname === 'a.example.com' && c.query.myip === '203.0.113.7'));

  await runOfficialProvider('duckdns', { Name: 'duckdns', ID: '', Secret: 'DUCKTOKEN' },
    [pRec('a.duckdns.org')], calls =>
      calls.some(c => c.path === '/update' && c.query.domains === 'a' && c.query.token === 'DUCKTOKEN' && c.query.ip === '203.0.113.7' && c.query.verbose === 'true'));

  await runOfficialProvider('dynv6', { Name: 'dynv6', ID: '', Secret: 'DYNTOKEN' },
    [pRec('a.example.com')], calls =>
      calls.some(c => c.path === '/api/update' && c.query.hostname === 'a.example.com' && c.query.token === 'DYNTOKEN' && c.query.ipv4 === '203.0.113.7'));

  await runOfficialProvider('freemyip', { Name: 'freemyip', ID: '', Secret: 'FREEKEY' },
    [pRec('a.example.com')], calls =>
      calls.some(c => c.path === '/update' && c.query.domain === 'a.example.com' && c.query.token === 'FREEKEY' && c.query.myip === '203.0.113.7'));

  await runOfficialProvider('dnscom', { Name: 'dnscom', ID: 'DCID', Secret: 'DCSEC' },
    [pRec('a.example.com'), pRec('new.example.com')], calls =>
      calls.some(c => c.path === '/api/dns/record/list' && c.method === 'POST' && c.body.includes('apiKey=DCID') && c.body.includes('apiSecret=DCSEC'))
      && calls.some(c => c.path === '/api/dns/record/modify' && c.body.includes('recordId=dc-rec-1') && c.body.includes('value=203.0.113.7'))
      && calls.some(c => c.path === '/api/dns/record/create' && c.body.includes('subDomain=new') && c.body.includes('value=203.0.113.7')));

  await runOfficialProvider('3322', { Name: '3322', ID: 'U3322', Secret: 'P3322' },
    [pRec('a.example.com')], calls =>
      calls.some(c => c.path === '/dyndns/update' && c.headers.authorization === 'Basic ' + Buffer.from('U3322:P3322').toString('base64') && c.query.hostname === 'a.example.com' && c.query.myip === '203.0.113.7'));

  // ========================= 5. Webhook task/global/test =========================
  fx.webhookBody = 'ok'; fx.webhookStatus = 200; fx.ip = '1.2.3.4';
  await sleep(1100); // let the short-lived IP source cache expire
  const whUrl = `${FIX}/webhook?ip=#{ipAddr}&v4=#{ipv4Addr}&v6=#{ipv6Addr}&sd=#{successDomains}&fd=#{failedDomains}&sdl=#{successDomainsLine}&fdl=#{failedDomainsLine}&t=#{time}&tn=#{taskName}`;
  cr = await createTask(token, baseTask({
    TaskName: 'e2e-webhook', V6QueryIPEnable: false, V4QueryUrl: `${FIX}/ip`,
    WebhookEnable: true, GlobalWebhook: false,
    WebhookURL: whUrl, WebhookMethod: 'post', WebhookHeaders: ['X-Test: #{taskName}', 'Content-Type: text/plain'],
    WebhookRequestBody: 'body #{ipAddr} #{ipv4Addr} #{ipv6Addr} #{successDomains} #{failedDomains} #{successDomainsLine} #{failedDomainsLine} #{taskName}',
    WebhookDisableCallbackSuccessContentCheck: true, WebhookSuccessContent: [],
  }, [rec('A', 'wh.example.com', 'ipv4Address', '{ipv4Addr}')]));
  const whKey = cr.key;
  check('create webhook task ret 0', cr.r.json?.ret === 0, cr.r.text);
  createdKeys.push(whKey);
  const whRec = (await getTask(token, whKey)).Records[0].Key;
  resetReqs();
  r = await api('GET', `/api/ddns/enable?key=${whKey}&enable=true`, { token });
  check('enable webhook task ret 0', r.json?.ret === 0);
  const whRecSynced = await waitRecord(token, whKey, whRec, 'SYNC_SUCCESS');
  check('webhook task record synced', !!whRecSynced);
  const wr = await waitForRequest('/webhook', 5000);
  check('task webhook called', !!wr, JSON.stringify(fx.requests.filter(x => x.path === '/webhook')));
  check('webhook query ipAddr replaced', wr?.query?.ip === '1.2.3.4', JSON.stringify(wr?.query));
  check('webhook query ipv4/ipv6 replaced', wr?.query?.v4 === '1.2.3.4' && wr?.query?.v6 === '', JSON.stringify(wr?.query));
  check('webhook query successDomains/failedDomains', wr?.query?.sd === 'wh.example.com' && wr?.query?.fd === '', JSON.stringify(wr?.query));
  check('webhook query successDomainsLine/failedDomainsLine', String(wr?.query?.sdl || '').includes('wh.example.com') && wr?.query?.fdl === '');
  check('webhook query unknown #{taskName} becomes empty', wr?.query?.tn === '');
  check('webhook query time replaced', typeof wr?.query?.t === 'string' && wr.query.t.length >= 10);
  check('webhook header #{taskName} left literal', wr?.headers?.['x-test'] === '#{taskName}', wr?.headers?.['x-test']);
  check('webhook body placeholders replaced', String(wr?.body || '').includes('body 1.2.3.4 1.2.3.4') &&
    String(wr?.body || '').includes('wh.example.com') && String(wr?.body || '').includes('#{taskName}'), wr?.body);
  let whList = await poll(async () => {
    const li = (await listTasks(token))?.data?.find(x => x.TaskKey === whKey);
    return li?.WebhookCallResult === true ? li : null;
  }, 4000);
  check('task webhook success recorded in task list', !!whList);
  check('task webhook CallTime/CallErrorMsg/History', whList?.WebhookCallTime !== '' &&
    whList?.WebhookCallErrorMsg === '' && Array.isArray(whList?.WebhookCallHistroy) && whList.WebhookCallHistroy.length >= 1,
    JSON.stringify({ t: whList?.WebhookCallTime, e: whList?.WebhookCallErrorMsg, h: whList?.WebhookCallHistroy }));
  check('task webhook history result success string',
    /success/i.test(String(whList?.WebhookCallHistroy?.at(-1)?.CallResult || '')), JSON.stringify(whList?.WebhookCallHistroy));

  // webhook failure: content check + bogus method + refused + unknown var URL
  async function whTest(name, body, pred) {
    const r = await api('POST', '/api/ddns/webhooktest', { token, body });
    check(name, r.status === 200 && r.json?.ret === 0 && pred(r.json || {}), r.text.slice(0, 300));
    return r;
  }
  resetReqs();
  let wt = await whTest('webhooktest success shape',
    { WebhookURL: `${FIX}/webhook?x=#{ipAddr}`, WebhookMethod: 'get', WebhookDisableCallbackSuccessContentCheck: true },
    j => j.msg === 'Webhook接口调用成功' && j.Response === 'ok');
  const wtReq = reqs('/webhook').at(-1);
  check('webhooktest sample ipAddr replaced', wtReq?.query?.x === '66.66.66.66', JSON.stringify(wtReq?.query));
  fx.webhookBody = 'bad';
  wt = await whTest('webhooktest success-content failure message',
    { WebhookURL: `${FIX}/webhook`, WebhookMethod: 'get', WebhookDisableCallbackSuccessContentCheck: false, WebhookSuccessContent: ['ok'] },
    j => j.Response === 'bad' && String(j.msg).startsWith('NetworkCallApiFailure') && String(j.msg).includes('statusCode:200') && String(j.msg).includes('bad'));
  fx.webhookBody = 'ok';
  await whTest('webhooktest unsupported method',
    { WebhookURL: `${FIX}/webhook`, WebhookMethod: 'BOGUS', WebhookDisableCallbackSuccessContentCheck: true },
    j => j.msg === 'UnsupportMethod BOGUS');
  await whTest('webhooktest empty body empty method',
    {}, j => j.msg === 'UnsupportMethod ' && j.Response === '');
  await whTest('webhooktest refused connection',
    { WebhookURL: 'http://127.0.0.1:1/webhook', WebhookMethod: 'get', WebhookDisableCallbackSuccessContentCheck: true },
    j => String(j.msg).startsWith('NetworkCallApiFailure') && String(j.msg).includes('connection refused'));
  await whTest('webhooktest bad header entry message',
    { WebhookURL: `${FIX}/webhook`, WebhookMethod: 'get', WebhookHeaders: ['X-Ok: 1', 'BadHeader'], WebhookDisableCallbackSuccessContentCheck: true },
    j => String(j.msg).includes('invalid webhook header at entry 2'));
  resetReqs();
  await whTest('webhooktest request body/headers/variables',
    {
      WebhookURL: `${FIX}/webhook`, WebhookMethod: 'post',
      WebhookHeaders: ['X-Test: #{taskName}', 'X-Ip: #{ipAddr}'],
      WebhookRequestBody: 'v=#{ipAddr} v4=#{ipv4Addr} v6=#{ipv6Addr} sd=#{successDomains} fd=#{failedDomains}',
      WebhookDisableCallbackSuccessContentCheck: true,
    },
    j => j.msg === 'Webhook接口调用成功');
  const wtReq2 = reqs('/webhook').at(-1);
  check('webhooktest sample body values',
    String(wtReq2?.body || '').includes('v=66.66.66.66') && String(wtReq2?.body || '').includes('v4=66.66.66.66') &&
    String(wtReq2?.body || '').includes('v6=::6') && String(wtReq2?.body || '').includes('sd=www1.google.com') &&
    String(wtReq2?.body || '').includes('fd=www1.github.com'), wtReq2?.body);
  check('webhooktest header variable #{taskName} literal', wtReq2?.headers?.['x-test'] === '#{taskName}');
  check('webhooktest header ipAddr replaced', wtReq2?.headers?.['x-ip'] === '66.66.66.66', wtReq2?.headers?.['x-ip']);

  // task webhook failure paths
  let whBody = await getTask(token, whKey);
  whBody.WebhookSuccessContent = ['ok']; whBody.WebhookDisableCallbackSuccessContentCheck = false;
  whBody.Records.forEach(x => { x.Key = whRec; });
  r = await api('PUT', `/api/ddns?key=${whKey}`, { token, body: whBody });
  check('PUT webhook task success-content config', r.json?.ret === 0, r.text);
  fx.webhookBody = 'nope'; resetReqs();
  r = await api('GET', `/api/ddns/manualSync/${whKey}`, { token });
  check('manualSync webhook task ret0', r.json?.ret === 0);
  let whFail = await poll(async () => {
    const li = (await listTasks(token))?.data?.find(x => x.TaskKey === whKey);
    return li?.WebhookCallResult === false && String(li?.WebhookCallErrorMsg || '').includes('nope') ? li : null;
  }, 5000);
  check('task webhook content failure recorded', !!whFail, JSON.stringify(whFail?.WebhookCallErrorMsg));
  check('task webhook failure message exact-ish',
    String(whFail?.WebhookCallErrorMsg || '').includes('statusCode:200') && String(whFail?.WebhookCallErrorMsg || '').includes('nope'),
    JSON.stringify(whFail?.WebhookCallErrorMsg));
  fx.webhookBody = 'ok';

  whBody = await getTask(token, whKey);
  whBody.WebhookURL = `${FIX}/webhook`; whBody.WebhookMethod = 'BOGUS';
  whBody.WebhookDisableCallbackSuccessContentCheck = true; whBody.Records.forEach(x => { x.Key = whRec; });
  r = await api('PUT', `/api/ddns?key=${whKey}`, { token, body: whBody });
  r = await api('GET', `/api/ddns/manualSync/${whKey}`, { token });
  whFail = await poll(async () => {
    const li = (await listTasks(token))?.data?.find(x => x.TaskKey === whKey);
    return li?.WebhookCallResult === false && String(li?.WebhookCallErrorMsg || '').includes('UnsupportMethod') ? li : null;
  }, 5000);
  check('task webhook bogus method error recorded', whFail?.WebhookCallErrorMsg === 'UnsupportMethod BOGUS', JSON.stringify(whFail?.WebhookCallErrorMsg));

  whBody = await getTask(token, whKey);
  whBody.WebhookURL = 'http://127.0.0.1:1/webhook'; whBody.WebhookMethod = 'get';
  whBody.Records.forEach(x => { x.Key = whRec; });
  await api('PUT', `/api/ddns?key=${whKey}`, { token, body: whBody });
  await api('GET', `/api/ddns/manualSync/${whKey}`, { token });
  whFail = await poll(async () => {
    const li = (await listTasks(token))?.data?.find(x => x.TaskKey === whKey);
    return li?.WebhookCallResult === false && String(li?.WebhookCallErrorMsg || '').includes('connection refused') ? li : null;
  }, 5000);
  check('task webhook refused connection recorded', !!whFail && String(whFail?.WebhookCallErrorMsg).startsWith('NetworkCallApiFailure'), JSON.stringify(whFail?.WebhookCallErrorMsg));

  whBody = await getTask(token, whKey);
  whBody.WebhookURL = `${FIX}/webhook?x=#{noSuchWebhookVar}`; whBody.WebhookMethod = 'get'; whBody.Records.forEach(x => { x.Key = whRec; });
  resetReqs();
  await api('PUT', `/api/ddns?key=${whKey}`, { token, body: whBody });
  await api('GET', `/api/ddns/manualSync/${whKey}`, { token });
  const whUnknown = await poll(() => reqs('/webhook').find(x => x.query && 'x' in x.query), 5000);
  check('task webhook unknown variable URL becomes empty', !!whUnknown && whUnknown.query.x === '', JSON.stringify(whUnknown?.query));
  await api('GET', `/api/ddns/enable?key=${whKey}&enable=false`, { token });

  // global webhook
  r = await api('GET', '/api/ddns/configure', { token });
  let cfgNow = r.json?.ddnsconfigure;
  cfgNow.WebhookEnable = true; cfgNow.WebhookURL = `${FIX}/webhook?g=#{ipAddr}&s=#{successDomains}&f=#{failedDomains}`;
  cfgNow.WebhookMethod = 'get'; cfgNow.WebhookDisableCallbackSuccessContentCheck = true;
  cfgNow.WebhookHeaders = []; cfgNow.WebhookRequestBody = ''; cfgNow.WebhookSuccessContent = [];
  r = await api('PUT', '/api/ddns/configure', { token, body: cfgNow });
  check('PUT global webhook configure ret0', r.json?.ret === 0, r.text);
  fx.ip = '1.2.3.4'; await sleep(1100); resetReqs();
  cr = await createTask(token, baseTask({
    TaskName: 'e2e-globalwh', V6QueryIPEnable: false, V4QueryUrl: `${FIX}/ip`,
    GlobalWebhook: true, WebhookEnable: false,
  }, [rec('A', 'gw.example.com', 'ipv4Address', '{ipv4Addr}')]));
  const gwKey = cr.key;
  check('create global-webhook task ret0', cr.r.json?.ret === 0, cr.r.text);
  createdKeys.push(gwKey);
  const gwRec = (await getTask(token, gwKey)).Records[0].Key;
  r = await api('GET', `/api/ddns/enable?key=${gwKey}&enable=true`, { token });
  check('enable global-webhook task ret0', r.json?.ret === 0);
  const gwReq = await waitForRequest('/webhook', 5000);
  check('global webhook called with vars', !!gwReq && gwReq.query?.g === '1.2.3.4' &&
    gwReq.query?.s === 'gw.example.com' && gwReq.query?.f === '', gwReq?.url);
  const gwList = await poll(async () => {
    const li = (await listTasks(token))?.data?.find(x => x.TaskKey === gwKey);
    return li?.GlobalWebhookCallResult === true ? li : null;
  }, 4000);
  check('global webhook result in task list', !!gwList);
  check('global webhook CallTime/ErrorMsg/History', gwList?.GlobalWebhookCallTime !== '' &&
    gwList?.GlobalWebhookCallErrorMsg === '' && Array.isArray(gwList?.GlobalWebhookCallHistroy) && gwList.GlobalWebhookCallHistroy.length >= 1,
    JSON.stringify({ t: gwList?.GlobalWebhookCallTime, e: gwList?.GlobalWebhookCallErrorMsg, h: gwList?.GlobalWebhookCallHistroy }));
  check('global webhook does not set task webhook result', gwList?.WebhookCallResult === false);
  await api('GET', `/api/ddns/enable?key=${gwKey}&enable=false`, { token });
  cfgNow.WebhookEnable = false;
  await api('PUT', '/api/ddns/configure', { token, body: cfgNow });

  // ========================= 6. IP sources, IPv6 selection, command, router, odhcpd =========================
  fx.ip = '1.2.3.4'; fx.ip6 = '2001:db8::1234'; resetReqs();
  r = await api('POST', '/api/ddns/ip-source-test', { token, body: { TaskName: 'probe', Family: 4, Sources: [`${FIX}/ip`] } });
  check('ip-source-test HTTP IPv4 ret0', r.json?.ret === 0 && r.json?.ip === '1.2.3.4', r.text);
  check('ip-source-test IPv4 trims body text', r.json?.ip === '1.2.3.4' && !r.json?.ip.includes('\n'));
  r = await api('POST', '/api/ddns/ip-source-test', { token, body: { TaskName: 'probe', Family: 4, Sources: [`${FIX}/echo`] } });
  check('ip-source-test JSON echo extracts first IPv4', r.json?.ret === 0 && r.json?.ip === '127.0.0.1', r.text);
  r = await api('POST', '/api/ddns/ip-source-test', { token, body: { TaskName: 'probe', Family: 4, Sources: [`${FIX}/missing`, `${FIX}/ip`] } });
  check('ip-source-test falls back to next source', r.json?.ret === 0 && r.json?.ip === '1.2.3.4', r.text);
  r = await api('POST', '/api/ddns/ip-source-test', { token, body: { TaskName: 'probe', Family: 4, Sources: [`${FIX}/missing`] } });
  check('ip-source-test all fail error shape', r.json?.ret === 1 && String(r.json?.msg).includes('[IP source preview]') &&
    String(r.json?.msg).includes('Interface_access_failed') && String(r.json?.msg).includes('All_interfaces_querying_the_public_network_failed [IPv4][IP source preview]'), r.text.slice(0, 400));
  r = await api('POST', '/api/ddns/ip-source-test', { token, body: { TaskName: 'probe', Family: 4, Sources: [`https://127.0.0.1:${fxPort}/ip`] } });
  check('ip-source-test HTTPS to HTTP fails with clear error', r.json?.ret === 1 &&
    String(r.json?.msg).includes('server gave HTTP response to HTTPS client'), r.text.slice(0, 400));
  r = await api('POST', '/api/ddns/ip-source-test', { token, body: { TaskName: 'probe', Family: 6, Sources: [`${FIX}/ip6`] } });
  check('ip-source-test IPv6 over IPv4 URL fails family dial', r.json?.ret === 1 &&
    (String(r.json?.msg).includes('must use :tcp6') || String(r.json?.msg).includes('no suitable address')), r.text.slice(0, 400));
  r = await api('POST', '/api/ddns/ip-source-test', { token, body: { TaskName: 'probe', Family: 6, Sources: [`${FIX6}/ip6`] } });
  check('ip-source-test IPv6 URL succeeds', r.json?.ret === 0 && r.json?.ip === '2001:db8::1234', r.text);
  r = await api('POST', '/api/ddns/ip-source-test', { token, body: { TaskName: 'probe', Family: 4, Sources: ['ftp://x'] } });
  check('ip-source-test invalid scheme 400 IPSourceInvalidConfig', r.status === 400 && r.json?.ret === 1 && r.json?.msg === 'IPSourceInvalidConfig', r.text);
  r = await api('POST', '/api/ddns/ip-source-test', { token, body: { TaskName: 'probe', Family: 4, Sources: [] } });
  check('ip-source-test empty sources invalid', r.status === 400 && r.json?.msg === 'IPSourceInvalidConfig', r.text);
  r = await api('POST', '/api/ddns/ip-source-test', { token, body: { TaskName: 'probe', Family: 0, Sources: [`${FIX}/ip`] } });
  check('ip-source-test family 0 invalid', r.status === 400 && r.json?.msg === 'IPSourceInvalidConfig', r.text);
  r = await api('POST', '/api/ddns/ip-source-test', { token, body: { TaskName: 'probe', Family: 4, Sources: ['not-a-url'] } });
  check('ip-source-test bare invalid source', r.status === 400 && r.json?.msg === 'IPSourceInvalidConfig', r.text);
  r = await api('POST', '/api/ddns/ip-source-test', { token, body: { TaskName: 'probe', Family: 4, Sources: ['stun://127.0.0.1:1'] } });
  check('ip-source-test STUN unreachable error', r.json?.ret === 1 && String(r.json?.msg).includes('unexpected STUN response') &&
    String(r.json?.msg).includes('[IPv4]'), r.text.slice(0, 400));
  r = await api('POST', '/api/ddns/ip-source-test', { token, body: { TaskName: 'probe', Family: 4, Sources: ['dns://127.0.0.1:1/example.com/A'] } });
  check('ip-source-test DNS unreachable error', r.json?.ret === 1 && String(r.json?.msg).includes('udp4') &&
    String(r.json?.msg).includes('connection refused') && String(r.json?.msg).includes('[IPv4]'), r.text.slice(0, 400));

  // IPv6 local selection endpoint
  r = await api('POST', '/api/ddns/ipv6-selection-test', { token, body: { interface: 'lo' } });
  check('ipv6-selection-test response shape', r.json?.ret === 1 && r.json?.data && Array.isArray(r.json.data.addresses) && 'ip' in r.json.data, r.text.slice(0, 300));
  check('ipv6-selection-test lo addresses include ::1 non-public', r.json?.data?.addresses?.some(a => a.ip === '::1' && a.reason === 'notPublic'),
    JSON.stringify(r.json?.data?.addresses));
  check('ipv6-selection-test no public address message', String(r.json?.msg || '').includes('公网 IPv6'), JSON.stringify(r.json?.msg));
  r = await api('POST', '/api/ddns/ipv6-selection-test', { token, body: { interface: 'no_such_if_xyz' } });
  check('ipv6-selection-test unknown interface error', r.json?.ret === 1 && r.json?.data?.ip === '' &&
    String(r.json?.msg || '').includes('no such network interface'), r.text.slice(0, 300));
  r = await api('POST', '/api/ddns/ipv6-selection-test', { token, body: {} });
  check('ipv6-selection-test empty body invalid interface', r.json?.ret === 1 && String(r.json?.msg || '').includes('invalid network interface name'), r.text.slice(0, 260));
  r = await api('POST', '/api/ddns/ipv6-selection-test', { token, body: { interface: 'lo', preference: 'any' } });
  check('ipv6-selection-test bad preference message', r.json?.ret === 1 && r.json?.msg === 'IPv6 地址优先选择方式无效：any。', r.text.slice(0, 260));
  r = await api('POST', '/api/ddns/ipv6-selection-test', { token, body: { interface: 'lo', filter: '2409' } });
  check('ipv6-selection-test numeric filter requires legacy', r.json?.ret === 1 && r.json?.msg === '按数字序号选择地址需要使用传统选择模式。', r.text.slice(0, 260));
  r = await api('POST', '/api/ddns/ipv6-selection-test', { token, body: { interface: 'lo', filter: '[bad' } });
  check('ipv6-selection-test invalid filter regex', r.json?.ret === 1 && r.json?.msg === 'IPv6 地址筛选条件无效。', r.text.slice(0, 260));
  r = await api('POST', '/api/ddns/ipv6-selection-test', { token, body: { taskKey: 'nope' } });
  check('ipv6-selection-test unknown taskKey message', r.json?.ret === 1 && r.json?.msg === '找不到指定的 DDNS 任务。', r.text.slice(0, 260));

  // command IP test
  const cmdUrl = (iptype, command) => `/api/ddns/getipfromcmdtest?iptype=${encodeURIComponent(iptype)}&command=${encodeURIComponent(command)}`;
  r = await api('GET', cmdUrl('IPv4', 'echo 1.2.3.4'), { token });
  check('getipfromcmdtest IPv4 echo', r.json?.ret === 0 && r.json?.output === '1.2.3.4', r.text);
  r = await api('GET', cmdUrl('IPv4', 'printf "1.2.3.4\\n5.6.7.8\\n"'), { token });
  check('getipfromcmdtest IPv4 first line', r.json?.ret === 0 && r.json?.output === '1.2.3.4', r.text);
  r = await api('GET', cmdUrl('IPv4', 'echo not-an-ip'), { token });
  check('getipfromcmdtest rejects non-IP', r.json?.ret === 0 && r.json?.output === '', r.text);
  r = await api('GET', cmdUrl('IPv4', ''), { token });
  check('getipfromcmdtest empty command', r.json?.ret === 0 && r.json?.output === '', r.text);
  r = await api('GET', cmdUrl('IPv6', 'echo 2001:db8::1'), { token });
  check('getipfromcmdtest IPv6 echo', r.json?.ret === 0 && r.json?.output === '2001:db8::1', r.text);
  r = await api('GET', cmdUrl('IPv6', 'printf "::1\\n"'), { token });
  check('getipfromcmdtest IPv6 ::1', r.json?.ret === 0 && r.json?.output === '::1', r.text);
  r = await api('GET', cmdUrl('IPv5', 'echo 1.2.3.4'), { token });
  check('getipfromcmdtest invalid iptype ret1', r.json?.ret === 1, r.text.slice(0, 200));

  // router-test validation + real local fixture adapters
  const rt = body => api('POST', '/api/ddns/router-test', { token, body });
  r = await rt({});
  check('router-test empty body 400 RouterInvalidConfig', r.status === 400 && r.json?.ret === 1 && r.json?.msg === 'RouterInvalidConfig', r.text);
  r = await rt({ TaskKey: '', Family: 4, Source: null });
  check('router-test null source 400 RouterInvalidConfig', r.status === 400 && r.json?.ret === 1 && r.json?.msg === 'RouterInvalidConfig', r.text);
  r = await rt({ TaskKey: '', Family: 4, Source: { Connection: {}, WANs: [] } });
  check('router-test empty connection RouterFamilyUnsupported', r.json?.ret === 1 && r.json?.msg === 'RouterFamilyUnsupported', r.text);
  r = await rt({ TaskKey: '', Family: 4, Source: { Connection: { Provider: 'nope', Protocol: 'web' } } });
  check('router-test unknown provider RouterFamilyUnsupported', r.json?.ret === 1 && r.json?.msg === 'RouterFamilyUnsupported', r.text);
  r = await rt({ TaskKey: '', Family: 6, Source: { Connection: { Provider: 'ikuai', Protocol: 'api', Endpoint: 'router', Token: 't' } } });
  check('router-test ikuai api family6 unsupported', r.json?.ret === 1 && r.json?.msg === 'RouterFamilyUnsupported', r.text);
  r = await rt({ TaskKey: '', Family: 5, Source: { Connection: { Provider: 'ikuai', Protocol: 'web' } } });
  check('router-test family 5 400 invalid', r.status === 400 && r.json?.ret === 1 && r.json?.msg === 'RouterInvalidConfig', r.text);
  r = await rt({ TaskKey: '', Family: 4, Source: { Connection: { Provider: 'ikuai', Protocol: 'web', Endpoint: FIX } } });
  check('router-test ikuai web missing creds invalid config', r.json?.ret === 1 && r.json?.msg === 'RouterInvalidConfig', r.text);
  r = await rt({ TaskKey: '', Family: 4, Source: { Connection: { Provider: 'ikuai', Protocol: 'web', Endpoint: 'router', Username: 'admin', Password: 'pw' } } });
  check('router-test ikuai web missing scheme invalid config', r.json?.ret === 1 && r.json?.msg === 'RouterInvalidConfig', r.text);
  r = await rt({ TaskKey: '', Family: 4, Source: { Connection: { Provider: 'ikuai', Protocol: 'web', Endpoint: 'http://127.0.0.1:1', Username: 'admin', Password: 'pw' } } });
  check('router-test ikuai web refused RouterUnavailable', r.json?.ret === 1 && r.json?.msg === 'RouterUnavailable', r.text);
  resetReqs();
  r = await rt({ TaskKey: '', Family: 4, Source: { Connection: { Provider: 'ikuai', Protocol: 'web', Endpoint: `${FIX}/ikuai`, Username: 'admin', Password: 'pw' } } });
  check('router-test ikuai web fixture success', r.json?.ret === 0 && r.status === 200, r.text.slice(0, 350));
  check('router-test ikuai fixture returns addresses', Array.isArray(r.json?.data?.addresses) &&
    r.json.data.addresses.some(a => a.ip === '10.0.0.2') && r.json.data.addresses.some(a => a.ip === '10.0.0.3'),
    JSON.stringify(r.json?.data?.addresses));
  const ikuaiLogin = reqs('/ikuai/Action/login')[0];
  check('ikuai login request credentials encoding', !!ikuaiLogin && ikuaiLogin.method === 'POST' &&
    JSON.parse(ikuaiLogin.body).pass === Buffer.from('salt_11admin').toString('base64') &&
    JSON.parse(ikuaiLogin.body).passwd === crypto.createHash('md5').update('pw').digest('hex'), ikuaiLogin?.body);
  const ikuaiCall = reqs('/ikuai/Action/call')[0];
  check('ikuai call request wan action', !!ikuaiCall && JSON.parse(ikuaiCall.body).action === 'show' &&
    JSON.parse(ikuaiCall.body).func_name === 'wan', ikuaiCall?.body);

  r = await rt({ TaskKey: '', Family: 4, Source: { Connection: { Provider: 'openwrt', Protocol: 'ubus', Endpoint: FIX } } });
  check('router-test openwrt ubus missing creds invalid', r.json?.ret === 1 && r.json?.msg === 'RouterInvalidConfig', r.text);
  resetReqs();
  r = await rt({ TaskKey: '', Family: 4, Source: { Connection: { Provider: 'openwrt', Protocol: 'ubus', Endpoint: FIX, Username: 'root', Password: 'pw' } } });
  check('router-test openwrt ubus fixture success', r.json?.ret === 0, r.text.slice(0, 400));
  check('router-test openwrt returns IPv4+IPv6 addresses',
    (r.json?.data?.addresses || []).some(a => a.ip === '10.0.0.4' && a.family === 4) &&
    (r.json?.data?.addresses || []).some(a => a.ip === '2001:db8::5' && a.family === 6),
    JSON.stringify(r.json?.data?.addresses));
  check('openwrt ubus uses login session for dump', reqs('/ubus').length === 2 &&
    String(reqs('/ubus')[1]?.body || '').includes('sess-1'), JSON.stringify(reqs('/ubus').map(x => x.body)));

  resetReqs();
  r = await rt({ TaskKey: '', Family: 4, Source: { Connection: { Provider: 'routeros', Protocol: 'rest', Endpoint: FIX, Username: 'admin', Password: 'pw' } } });
  check('router-test routeros rest fixture success', r.json?.ret === 0, r.text.slice(0, 400));
  check('router-test routeros rest returns addresses',
    (r.json?.data?.addresses || []).some(a => a.ip === '10.0.0.6' && a.family === 4) &&
    (r.json?.data?.addresses || []).some(a => a.ip === '2001:db8:20::6' && a.family === 6),
    JSON.stringify(r.json?.data?.addresses));
  check('routeros rest basic auth header sent',
    reqs('/rest/ip/address')[0]?.headers?.authorization === 'Basic ' + Buffer.from('admin:pw').toString('base64'),
    reqs('/rest/ip/address')[0]?.headers?.authorization);
  r = await rt({ TaskKey: '', Family: 4, Source: { Connection: { Provider: 'routeros', Protocol: 'api', Endpoint: 'http://127.0.0.1:1' } } });
  check('router-test routeros api rejects scheme', r.json?.ret === 1 && r.json?.msg === 'RouterInvalidConfig', r.text);
  r = await rt({ TaskKey: '', Family: 4, Source: { Connection: { Provider: 'routeros', Protocol: 'api', Endpoint: '127.0.0.1:1', Username: 'admin', Password: 'pw' } } });
  check('router-test routeros api refused RouterUnavailable', r.json?.ret === 1 && r.json?.msg === 'RouterUnavailable', r.text);
  r = await rt({ TaskKey: '', Family: 4, Source: { Connection: { Provider: 'routeros', Protocol: 'ssh', Endpoint: '127.0.0.1:1', Username: 'admin', Password: 'pw' } } });
  check('router-test routeros ssh empty host key allowed to dial', r.json?.ret === 1 && r.json?.msg === 'RouterUnavailable', r.text);
  r = await rt({ TaskKey: '', Family: 4, Source: { Connection: { Provider: 'routeros', Protocol: 'ssh', Endpoint: '127.0.0.1:1', Username: 'admin', Password: 'pw', SSHHostKey: 'not-a-host-key' } } });
  check('router-test routeros ssh malformed host key invalid', r.json?.ret === 1 && r.json?.msg === 'RouterInvalidConfig', r.text);
  r = await rt({ TaskKey: 'nope', Family: 4, Source: { Connection: { Provider: 'ikuai', Protocol: 'web', Endpoint: FIX, Username: 'admin', Password: 'pw' } } });
  check('router-test unknown taskKey error', r.json?.ret === 1 && r.json?.msg === 'DDNS task not found', r.text);
  r = await api('POST', '/api/ddns/router-ssh-host-key', { token, body: {} });
  check('router-ssh-host-key empty body 400 invalid config', r.status === 400 && r.json?.ret === 1 && r.json?.msg === 'RouterInvalidConfig', r.text);
  r = await api('POST', '/api/ddns/router-ssh-host-key', { token, body: { Provider: 'ikuai', Protocol: 'web', Endpoint: FIX } });
  check('router-ssh-host-key non-ssh protocol 400 invalid config', r.status === 400 && r.json?.ret === 1 && r.json?.msg === 'RouterInvalidConfig', r.text);
  r = await api('POST', '/api/ddns/router-ssh-host-key', { token, body: { Provider: 'openwrt', Protocol: 'ssh', Endpoint: '127.0.0.1:1' } });
  check('router-ssh-host-key valid config reaches network', r.status === 200 && r.json?.ret === 1 &&
    ['RouterUnavailable', 'RouterInvalidResponse'].includes(r.json?.msg), r.text);

  // odhcpdclients route + odhcpdfile IP source sync
  const leaseFile = '/tmp/odhcpd.leases';
  try { savedLeasePath = fs.existsSync(leaseFile) ? fs.readFileSync(leaseFile) : null; } catch {}
  fs.writeFileSync(leaseFile, '# br-lan 0001000123456789abcdef 1 host1 3600 1 128 fd00::1/128 fd00::9/128\n');
  r = await api('GET', '/api/ddns/odhcpdclients', { token });
  check('odhcpdclients ret 0', r.json?.ret === 0 && r.json?.msg === undefined, r.text);
  check('odhcpdclients path and count', r.json?.path === leaseFile && Array.isArray(r.json?.clients) && r.json.clients.length === 2, r.text);
  check('odhcpdclients parsed host/DUID/addresses',
    r.json?.clients?.[0]?.Name === 'host1' && r.json?.clients?.[0]?.DUID === '0001000123456789abcdef' &&
    r.json?.clients?.[0]?.IPv6Addr === 'fd00::1' && r.json?.clients?.[1]?.IPv6Addr === 'fd00::9', r.text);
  fs.unlinkSync(leaseFile);
  r = await api('GET', '/api/ddns/odhcpdclients', { token });
  check('odhcpdclients missing file error shape', r.json?.ret === 1 && r.json?.path === '' &&
    String(r.json?.msg || '').includes('DHCPv6 lease file not found'), r.text);
  fs.writeFileSync(leaseFile, '# br-lan 0001000123456789abcdef 1 host1 3600 1 128 fd00::1/128 fd00::9/128\n');
  cr = await createTask(token, baseTask({
    TaskName: 'e2e-odhcpd', V4QueryIPEnable: false, V6QueryIPEnable: true,
    V6QueryIPType: 'odhcpdfile', V6DUID: '0001000123456789abcdef', V6QueryUrl: '',
    V6NetInterface: '', V6GetIPScript: '',
    DNS: cbDns(`${FIX}/update?domain=#{domain}&answer=#{answer}`),
  }, [rec('AAAA', 'odhcpd.example.com', 'ipv6Address', '{ipv6Addr}')]));
  const odKey = cr.key;
  check('create odhcpdfile task ret0', cr.r.json?.ret === 0, cr.r.text);
  createdKeys.push(odKey);
  const odRec = (await getTask(token, odKey)).Records[0].Key;
  resetReqs();
  r = await api('GET', `/api/ddns/enable?key=${odKey}&enable=true`, { token });
  check('enable odhcpdfile task ret0', r.json?.ret === 0);
  const odSync = await waitRecord(token, odKey, odRec, 'SYNC_SUCCESS');
  check('odhcpdfile sync uses lease IPv6', !!odSync && JSON.stringify(odSync.lr.DesiredValues) === '["fd00::1"]',
    JSON.stringify(odSync?.lr?.DesiredValues));
  const odUpd = reqs('/update').find(x => x.query.domain === 'odhcpd.example.com');
  check('odhcpdfile callback answered fd00::1', odUpd?.query?.answer === 'fd00::1', JSON.stringify(odUpd?.url));
  await api('GET', `/api/ddns/enable?key=${odKey}&enable=false`, { token });
  fs.unlinkSync(leaseFile);
  if (savedLeasePath) fs.writeFileSync(leaseFile, savedLeasePath);

  // ========================= 7. Config PUT normalization + logs pagination =========================
  r = await api('GET', '/api/ddns/configure', { token });
  const beforeCfg = r.json?.ddnsconfigure;
  r = await api('PUT', '/api/ddns/configure', { token, body: {} });
  check('configure PUT empty object ret0', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/ddns/configure', { token });
  check('configure PUT {} resets Enable false', r.json?.ddnsconfigure?.Enable === false);
  check('configure PUT {} resets Intervals 0', r.json?.ddnsconfigure?.Intervals === 0);
  check('configure PUT {} resets FirstCheckDelay 0', r.json?.ddnsconfigure?.FirstCheckDelay === 0);
  check('configure PUT {} normalizes LogLevel info', r.json?.ddnsconfigure?.LogLevel === 'info');
  check('configure PUT {} regenerates suffix defaults', String(r.json?.ddnsconfigure?.CustomDomainSuffix || '').includes('duckdns.org'));
  r = await api('PUT', '/api/ddns/configure', { token, body: { Enable: false, Intervals: 5, FirstCheckDelay: -1, LogLevel: 'bogus', CustomDomainSuffix: 'x' } });
  check('configure PUT partial body accepted', r.json?.ret === 0);
  r = await api('GET', '/api/ddns/configure', { token });
  check('configure PUT preserves unusual Intervals/FirstCheckDelay values', r.json?.ddnsconfigure?.Intervals === 5 &&
    r.json?.ddnsconfigure?.FirstCheckDelay === -1);
  check('configure PUT bad LogLevel falls back info', r.json?.ddnsconfigure?.LogLevel === 'info');
  check('configure PUT custom suffix preserved when non-empty', r.json?.ddnsconfigure?.CustomDomainSuffix === 'x');
  r = await api('PUT', '/api/ddns/configure', { token, body: beforeCfg });
  check('configure restore original ret0', r.json?.ret === 0);

  // Generate additional log entries then test pagination edges.
  for (let i = 0; i < 5; i++) {
    await api('POST', '/api/ddns/ip-source-test', { token, body: { TaskName: 'log-gen', Family: 4, Sources: [`${FIX}/missing`] } });
  }
  r = await api('GET', '/api/ddns/logs?page=0&pageSize=0', { token });
  const logTotal = r.json?.total || 0;
  check('logs total generated >= 5', logTotal >= 5, r.text.slice(0, 200));
  check('logs response all metadata fields',
    r.json?.ret === 0 && r.json?.page === 0 && r.json?.pageSize === 10 && r.json?.partial === false &&
    r.json?.totalExact === true && r.json?.msg === '', r.text.slice(0, 220));
  check('logs pageSize 0 defaults to 10', r.json?.pageSize === 10 && Array.isArray(r.json?.logs) && r.json.logs.length === Math.min(10, logTotal));
  check('logs loadedCount page 0 equals min(total,10)', r.json?.loadedCount === Math.min(10, logTotal));
  check('logs hasMore matches total vs loaded', r.json?.hasMore === (logTotal > 10));
  check('log entries official fields', typeof r.json?.logs?.[0]?.LogContent === 'string' && r.json.logs[0].LogContent.length > 0 &&
    /^\d{4}\/\d{2}\/\d{2} \d{2}:\d{2}:\d{2}$/.test(r.json.logs[0].LogTime) && typeof r.json.logs[0].Level === 'string' &&
    r.json.logs[0].ShowTime === false, JSON.stringify(r.json?.logs?.[0]));
  r = await api('GET', '/api/ddns/logs?page=0&pageSize=2', { token });
  check('logs page 0 pageSize 2 shape', r.json?.page === 0 && r.json?.pageSize === 2 && r.json?.logs?.length === 2 &&
    r.json?.loadedCount === 2 && r.json?.hasMore === (logTotal > 2), r.text.slice(0, 200));
  const firstLogTime = r.json?.logs?.[0]?.LogTime;
  const firstLogContent = r.json?.logs?.[0]?.LogContent;
  r = await api('GET', '/api/ddns/logs?page=1&pageSize=2', { token });
  check('logs page 1 is treated as first page', r.json?.page === 1 && r.json?.loadedCount === 2 &&
    r.json?.logs?.[0]?.LogTime === firstLogTime && r.json?.logs?.[0]?.LogContent === firstLogContent, r.text.slice(0, 200));
  r = await api('GET', '/api/ddns/logs?page=2&pageSize=2', { token });
  check('logs page 2 loads cumulative count with page slice', r.json?.page === 2 && r.json?.loadedCount === 4 && r.json?.logs?.length === 2,
    r.text.slice(0, 200));
  r = await api('GET', '/api/ddns/logs?page=-1&pageSize=2', { token });
  check('logs negative page handled', r.json?.page === -1 && r.json?.loadedCount === 2 && r.json?.logs?.length === 2, r.text.slice(0, 200));
  r = await api('GET', '/api/ddns/logs?page=99&pageSize=2', { token });
  check('logs out-of-range page returns null logs', r.json?.page === 99 && r.json?.logs === null &&
    r.json?.loadedCount === logTotal && r.json?.hasMore === false, r.text.slice(0, 200));
  r = await api('GET', '/api/ddns/logs?page=0&pageSize=-5', { token });
  check('logs negative pageSize defaults 10', r.json?.pageSize === 10 && r.json?.page === 0);
  r = await api('GET', '/api/ddns/lastlogs', { token });
  check('lastlogs populated and sorted shape', r.json?.ret === 0 && Array.isArray(r.json?.lastLogs) &&
    r.json.lastLogs.length === Math.min(500, logTotal) && r.json?.partial === false && r.json?.msg === '', r.text.slice(0, 220));
  check('lastlogs contains latest failures',
    r.json?.lastLogs?.some(x => String(x.LogContent).includes('所有 4 公网 IP 查询接口均失败')) ||
    r.json?.lastLogs?.some(x => String(x.LogContent).includes('公网 IP')), JSON.stringify(r.json?.lastLogs?.at(-1)));

  // credentials endpoint with existing callback tasks
  r = await api('GET', '/api/ddns/credential-sources', { token });
  const creds = r.json?.data ?? r.json?.sources ?? [];
  check('credential-sources includes callback tasks', Array.isArray(creds) && creds.length >= 2, r.text.slice(0, 220));
  const credMain = creds.find(x => x.sourceKey === mainKey);
  check('credential source fields for callback task',
    credMain?.id === `ddns:${mainKey}` && credMain?.kind === 'ddns' && credMain?.provider === 'callback' &&
    credMain?.label === 'e2e-main-updated' && credMain?.idValue === '' && credMain?.secretValue === '',
    JSON.stringify(credMain));
  check('credential source proxy fields present',
    'callApiNetwork' in (credMain || {}) && 'proxyType' in (credMain || {}) && 'proxyAddr' in (credMain || {}));

  // ========================= 8. LKCF persistence + restart scheduler resume =========================
  // Keep only a persistent enabled task and a persistent order/config state.
  for (const k of [whKey, checkKey, failKey, gwKey, odKey, secondKey]) await delTask(token, k);
  // Configure persisted non-default values while keeping global Enable true.
  r = await api('GET', '/api/ddns/configure', { token });
  let pcfg = r.json?.ddnsconfigure;
  pcfg.Enable = true; pcfg.Intervals = 36; pcfg.FirstCheckDelay = 16; pcfg.LogLevel = 'debug';
  pcfg.CustomDomainSuffix = 'persist.example\n'; pcfg.CustomFullDomain = 'persist.full\n';
  r = await api('PUT', '/api/ddns/configure', { token, body: pcfg });
  check('configure persisted values PUT ret0', r.json?.ret === 0, r.text);
  task = await getTask(token, mainKey);
  const persistBody = baseTask({
    TaskKey: mainKey, TaskName: 'e2e-persist', Expanded: false, IPSectionExpanded: false,
    V4QueryIPEnable: true, V4QueryIPType: 'url', V4QueryUrl: `${FIX}/ip`,
    V6QueryIPEnable: true, V6QueryIPType: 'url', V6QueryUrl: `${FIX6}/ip6`,
    Intervals: 45, FirstCheckDelay: 7, HttpClientTimeout: 20,
    DNS: cbDns(`${FIX}/update?ip=#{ip}&domain=#{domain}&answer=#{answer}`),
    Records: task.Records.map((rec, i) => ({
      SyncRecordData: { ...rec.SyncRecordData, remark: `persist-${i}` },
      Key: origRecKeys[i], Disable: false,
    })),
  });
  r = await api('PUT', `/api/ddns?key=${mainKey}`, { token, body: persistBody });
  check('persist task PUT ret0', r.json?.ret === 0, r.text);
  r = await api('GET', `/api/ddns/enable?key=${mainKey}&enable=true`, { token });
  check('persist task enabled ret0', r.json?.ret === 0);
  const savedTask = await getTask(token, mainKey);
  check('persist task expanded false before restart', savedTask?.Expanded === false && savedTask?.IPSectionExpanded === false);
  check('persist task intervals 45 timeout 20', savedTask?.Intervals === 45 && savedTask?.HttpClientTimeout === 20);
  const savedRecordKeys = savedTask.Records.map(x => x.Key);
  // wait for a completed initial sync, then persist exact state
  const preRestartSync = await waitRecord(token, mainKey, savedRecordKeys[0], 'SYNC_SUCCESS');
  check('persist task synced before restart', !!preRestartSync);
  await sleep(150);
  check('LKCF file exists non-empty', fs.existsSync(LKCF) && fs.statSync(LKCF).size > 100);
  const lkcfBuf = fs.readFileSync(LKCF);
  check('LKCF magic header', lkcfBuf.subarray(0, 4).toString('latin1') === 'LKCF');
  check('LKCF v2 version byte', lkcfBuf[4] === 2, lkcfBuf.subarray(0, 8).toString('hex'));

  await stop();
  fx.requests = []; resetReqs();
  await start();
  token = await login();
  r = await api('GET', '/api/ddns/configure', { token });
  check('config Enable persisted after restart', r.json?.ddnsconfigure?.Enable === true);
  check('config Intervals persisted after restart', r.json?.ddnsconfigure?.Intervals === 36);
  check('config FirstCheckDelay persisted after restart', r.json?.ddnsconfigure?.FirstCheckDelay === 16);
  check('config LogLevel persisted after restart', r.json?.ddnsconfigure?.LogLevel === 'debug');
  check('config custom suffix persisted after restart', r.json?.ddnsconfigure?.CustomDomainSuffix === 'persist.example\n');
  check('config custom full domain persisted after restart', r.json?.ddnsconfigure?.CustomFullDomain === 'persist.full\n');
  let restartedTask = await getTask(token, mainKey);
  check('task persisted after restart', restartedTask?.TaskName === 'e2e-persist');
  check('task enabled flag persisted after restart', restartedTask?.Enable === true);
  check('task expanded flags persisted after restart', restartedTask?.Expanded === false && restartedTask?.IPSectionExpanded === false);
  check('task intervals/timeout persisted after restart', restartedTask?.Intervals === 45 && restartedTask?.HttpClientTimeout === 20);
  check('task firstcheckdelay/callback persisted after restart',
    restartedTask?.FirstCheckDelay === 7 && restartedTask?.DNS?.Callback?.URL === `${FIX}/update?ip=#{ip}&domain=#{domain}&answer=#{answer}`);
  check('task record keys/remarks persisted after restart',
    JSON.stringify(restartedTask?.Records?.map(x => x.Key)) === JSON.stringify(savedRecordKeys) &&
    restartedTask?.Records?.[0]?.SyncRecordData?.remark === 'persist-0');
  check('task type recomputed after restart', restartedTask?.TaskType === 'IPv4&IPv6');
  // scheduler should auto-run enabled task after restart
  const autoUpd = await waitForRequest('/update', 6000, x => x.query.domain === 'a.example.com' && x.query.answer === '1.2.3.4');
  check('enabled task auto-syncs after restart', !!autoUpd, JSON.stringify(fx.requests.map(x => x.url)));
  restartedTask = await poll(async () => {
    const li = (await listTasks(token))?.data?.find(x => x.TaskKey === mainKey);
    return li?.Records?.find(x => x.Key === savedRecordKeys[0])?.UpdateStatus === 'SYNC_SUCCESS' &&
      li?.Ipv4Addr === '1.2.3.4' ? li : null;
  }, 5000);
  check('auto-synced task list has SYNC_SUCCESS + IP after restart', !!restartedTask);
  check('persisted task list only contains remaining task', (await listTasks(token))?.data?.length === 1);

  // External LKCF file hot reload: watcher reloads task/config without restart API.
  const hotWrap = decodeLkcf(fs.readFileSync(LKCF));
  hotWrap.DDNSTaskList[0].TaskName = 'e2e-hot-reloaded';
  hotWrap.DDNSConfigure.LogLevel = 'warn';
  fs.writeFileSync(LKCF, encodeLkcf(hotWrap));
  const hotTask = await poll(async () => {
    const t = await getTask(token, mainKey);
    return t?.TaskName === 'e2e-hot-reloaded' ? t : null;
  }, 4000);
  check('external LKCF edit hot reloads task', !!hotTask);
  r = await api('GET', '/api/ddns/configure', { token });
  check('external LKCF edit hot reloads config', r.json?.ddnsconfigure?.LogLevel === 'warn', r.text.slice(0, 220));
  check('external LKCF edit keeps task record keys', JSON.stringify(hotTask?.Records?.map(x => x.Key)) === JSON.stringify(savedRecordKeys));

  // delete remaining task and verify empty persisted list after restart
  r = await api('DELETE', `/api/ddns?key=${mainKey}`, { token });
  check('DELETE task ret0', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/ddnstasklist', { token });
  check('task deleted from list', r.json?.data === null || r.json?.data?.length === 0);
  r = await api('DELETE', `/api/ddns?key=${mainKey}`, { token });
  check('DELETE missing task ret2?', r.json?.ret !== 0, r.text.slice(0, 120));
} catch (err) {
  failed++;
  failures.push('exception: ' + err.stack);
  console.error('E2E EXCEPTION:', err?.stack || err);
  if (serverLog) console.error('--- server log tail ---\n' + serverLog.slice(-2000));
} finally {
  await stop();
  try { fixture.close(); } catch {}
  try {
    if (savedLeasePath !== null) fs.writeFileSync('/tmp/odhcpd.leases', savedLeasePath);
  } catch {}
  try { fs.rmSync(tmpRoot, { recursive: true, force: true }); } catch {}
}
console.log(`DDNS E2E RESULT: ${passed} passed, ${failed} failed`);
if (failed > 0) {
  console.error('Failures:\n' + failures.map(x => ' - ' + x).join('\n'));
  process.exit(1);
}
process.exit(0);
