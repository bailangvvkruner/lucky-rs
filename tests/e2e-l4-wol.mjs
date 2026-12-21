// Dedicated Rust T5 E2E: PortForward, STUN and WOL (APIs + real data plane).
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import dgram from 'node:dgram';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';

const ROOT = path.resolve(import.meta.dirname, '..');
const BIN = process.env.LUCKY_BIN || path.join(ROOT, 'target/release/lucky-rs');
const WEB = process.env.LUCKY_WEB_DIR || path.join(ROOT, 'web');
const HTTP_PORT = Number(process.env.E2E_PORT || 19431);
const HTTPS_PORT = HTTP_PORT + 1;
const PASSWORD = 'e2e-pass-123';
const BASE = `http://127.0.0.1:${HTTP_PORT}`;
const sleep = ms => new Promise(r => setTimeout(r, ms));
const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'lucky-rs-l4-wol-'));
const dataDir = path.join(tmpRoot, 'data');

let proc = null, serverLog = '', passed = 0, failed = 0;
const failures = [];
function check(name, cond, extra = '') {
  if (cond) { passed++; console.log(`  ok  ${name}`); }
  else { failed++; failures.push(`${name}${extra ? ': ' + extra : ''}`); console.log(`FAIL  ${name}${extra ? ': ' + extra : ''}`); }
}

function freeTcpPort() {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.on('error', reject);
    s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => resolve(p)); });
  });
}
function freeUdpPort() {
  return new Promise((resolve, reject) => {
    const s = dgram.createSocket('udp4');
    s.on('error', reject);
    s.bind(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => resolve(p)); });
  });
}
async function freeTcpUdpPort() {
  for (let i = 0; i < 100; i++) {
    const p = await freeTcpPort();
    const ok = await new Promise(resolve => {
      const u = dgram.createSocket('udp4');
      u.once('error', () => resolve(false));
      u.bind(p, '127.0.0.1', () => u.close(() => resolve(true)));
    });
    if (ok) return p;
  }
  throw new Error('no free tcp+udp port');
}

async function start() {
  proc = spawn(BIN, [], {
    cwd: ROOT,
    env: {
      ...process.env,
      LUCKY_LISTEN: `127.0.0.1:${HTTP_PORT}`,
      LUCKY_TLS: '0',
      LUCKY_DATA_DIR: dataDir,
      LUCKY_WEB_DIR: WEB,
      LUCKY_ADMIN_PASSWORD: PASSWORD,
      RUST_LOG: 'error',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  proc.stdout.on('data', d => serverLog += d);
  proc.stderr.on('data', d => serverLog += d);
  const startAt = Date.now();
  while (Date.now() - startAt < 20000) {
    try { const r = await fetch(BASE + '/LoginPageConfig'); if (r.ok) return; } catch {}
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
async function api(method, p, { token, body, rawBody } = {}) {
  const h = {};
  if (token) h['Lucky-Admin-Token'] = token;
  let b;
  if (rawBody !== undefined) { h['Content-Type'] = 'application/json'; b = rawBody; }
  else if (body !== undefined) { h['Content-Type'] = 'application/json'; b = JSON.stringify(body); }
  const r = await fetch(BASE + p, { method, headers: h, body: b });
  const text = await r.text();
  let json = null; try { json = JSON.parse(text); } catch {}
  return { status: r.status, text, json };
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

function tcpEcho(port, payload, timeout = 2500) {
  return new Promise(res => {
    const s = net.connect(port, '127.0.0.1');
    let data = ''; let done = false;
    const finish = v => { if (done) return; done = true; try { s.destroy(); } catch {}; res(v); };
    s.setTimeout(timeout, () => finish('TIMEOUT:' + data));
    s.on('connect', () => s.write(payload));
    s.on('data', d => { data += d.toString(); s.end(); });
    s.on('error', e => finish('ERR:' + (e.code || e.message)));
    s.on('close', () => finish(data));
  });
}
function udpEcho(port, payload, timeout = 1500) {
  return new Promise(res => {
    const u = dgram.createSocket('udp4');
    let done = false;
    const finish = v => { if (done) return; done = true; try { u.close(); } catch {}; res(v); };
    u.on('message', m => finish(m.toString()));
    u.send(payload, port, '127.0.0.1');
    setTimeout(() => finish('TIMEOUT'), timeout);
  });
}
function rule(name, listenPort, targetPort, type, extra = {}) {
  return {
    Name: name, Enable: true, GroupKey: 'default', ForwardTypes: [type],
    ListenAddress: '127.0.0.1', ListenPorts: String(listenPort),
    TargetAddressList: ['127.0.0.1'], TargetPorts: String(targetPort),
    LogLevel: 4, AccessLogMaxNum: 100,
    Options: { SingleProxyMaxTCPConnections: 32, SingleProxyMaxUDPReadTargetDatagoroutineCount: 8, UDPSessionTimeout: 5, UDPPacketSize: 1500, DisableSelfForwardingCheck: true },
    ...extra,
  };
}
function stunRule(name, stunType, listenPort, targetPort, extra = {}) {
  return {
    Name: name, Enable: true, StunType: stunType, StunListenType: 'ip', ListenIP: '127.0.0.1',
    ListenPort: listenPort, TargetAddressList: ['127.0.0.1'], TargetPort: targetPort,
    StunServerList: ['127.0.0.1:' + STUN_PORT], StunTimeout: 500, StunHeartbeatInterval: 1000, StunRetryInterval: 500,
    DisablePortForward: false, LogLevel: 4, AccessLogMaxNum: 100,
    Options: { SingleProxyMaxTCPConnections: 32, SingleProxyMaxUDPReadTargetDatagoroutineCount: 8, UDPSessionTimeout: 5000, UDPPacketSize: 1500, DisableSelfForwardingCheck: true },
    ...extra,
  };
}

// Dynamic ports for data plane fixtures.
const TCP_LISTEN = await freeTcpPort();
const TCP_TARGET = await freeTcpPort();
const UDP_LISTEN = await freeUdpPort();
const UDP_TARGET = await freeUdpPort();
const UDP_LIMIT_LISTEN = await freeUdpPort();
const TCP_LIMIT_LISTEN = await freeTcpPort();
const BADTYPE_LISTEN = await freeTcpPort();
const STUN_TCP_LISTEN = await freeTcpPort();
const STUN_UDP_LISTEN = await freeUdpPort();
const STUN_TCP_TARGET = TCP_TARGET;
const STUN_UDP_TARGET = UDP_TARGET;
const STUN_PORT = await freeTcpUdpPort();
const STUN_BLACKHOLE = await freeTcpPort();
const WOL_UDP = await freeUdpPort();
const EMPTY1_LISTEN = await freeTcpPort();
const EMPTY2_LISTEN = await freeTcpPort();
const PERSIST_TCP_LISTEN = await freeTcpPort();

const DEFAULT_CFG = {
  Enable: true, PortForwardsLimit: 128, TCPPortforwardMaxConnections: 1024, UDPReadTargetDataMaxgoroutineCount: 1024,
  Nolimit: false, IPUploadRateLimitEnabled: false, IPUploadRateLimit: 0, IPDownloadRateLimitEnabled: false, IPDownloadRateLimit: 0,
  ConnectionUploadRateLimitEnabled: false, ConnectionUploadRateLimit: 0, ConnectionDownloadRateLimitEnabled: false, ConnectionDownloadRateLimit: 0,
  IPConnectionsLimit: false, IPMaxConnections: 0, ConfVer: 3,
};

// ---------- fixture servers ----------
const tcpEchoServer = net.createServer(sock => sock.on('data', d => sock.write(Buffer.concat([Buffer.from('ECHO:'), d]))));
const udpEchoServer = dgram.createSocket('udp4');
udpEchoServer.on('message', (msg, rinfo) => udpEchoServer.send(Buffer.concat([Buffer.from('UECHO:'), msg]), rinfo.port, rinfo.address));

// Self-contained fake STUN server (binding request -> XOR-MAPPED-ADDRESS 198.51.100.10:45678).
const stunSeen = [];
function stunBindingResponse(req) {
  const tid = req.subarray(8, 20);
  const magic = Buffer.from([0x21, 0x12, 0xa4, 0x42]);
  const port = 45678, xorPort = port ^ 0x2112;
  const ip = [198, 51, 100, 10];
  const xaddr = Buffer.alloc(4);
  for (let i = 0; i < 4; i++) xaddr[i] = ip[i] ^ magic[i];
  const attr = Buffer.alloc(12);
  attr.writeUInt16BE(0x0020, 0); attr.writeUInt16BE(8, 2);
  attr.writeUInt8(0, 4); attr.writeUInt8(1, 5); attr.writeUInt16BE(xorPort, 6); xaddr.copy(attr, 8);
  const msg = Buffer.alloc(32);
  msg.writeUInt16BE(0x0101, 0); msg.writeUInt16BE(12, 2); magic.copy(msg, 4); tid.copy(msg, 8); attr.copy(msg, 20);
  return msg;
}
function handleStunReq(buf, proto, reply) {
  stunSeen.push({ proto, len: buf.length, type: buf.length >= 2 ? buf.readUInt16BE(0) : -1, cookie: buf.length >= 8 ? buf.readUInt32BE(4).toString(16) : '' });
  if (buf.length >= 20 && buf.readUInt16BE(0) === 0x0001) reply(stunBindingResponse(buf));
}
const stunTCP = net.createServer(sock => sock.on('data', d => handleStunReq(d, 'tcp', m => { try { sock.write(m); } catch {} })));
const stunUDP = dgram.createSocket('udp4');
stunUDP.on('message', (m, ri) => handleStunReq(m, 'udp', out => stunUDP.send(out, ri.port, ri.address)));

// Blackhole TCP server that accepts and never responds (timeout log).
const blackholeSockets = [];
const blackhole = net.createServer(sock => { blackholeSockets.push(sock); sock.on('error', () => {}); });

// HTTP webhook fixture.
const hookHits = [];
const hookServer = http.createServer((req, res) => {
  let body = ''; req.on('data', d => body += d);
  req.on('end', () => {
    hookHits.push({ url: req.url, method: req.method, header: req.headers['x-test'], body });
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    if (req.url === '/wolhook') res.end(`${req.method}:${req.headers['x-test']}:${body}`);
    else res.end('HOOK:' + body);
  });
});

const wolPackets = [];
const wolSock = dgram.createSocket('udp4');

let token;
const keys = {};
try {
  await new Promise(r => tcpEchoServer.listen(TCP_TARGET, '127.0.0.1', r));
  await new Promise(r => udpEchoServer.bind(UDP_TARGET, '127.0.0.1', r));
  await new Promise(r => stunTCP.listen(STUN_PORT, '127.0.0.1', r));
  await new Promise(r => stunUDP.bind(STUN_PORT, '127.0.0.1', r));
  await new Promise(r => blackhole.listen(STUN_BLACKHOLE, '127.0.0.1', r));
  await new Promise(r => hookServer.listen(0, '127.0.0.1', r));
  const hookPort = hookServer.address().port;
  await new Promise(r => wolSock.bind(WOL_UDP, '0.0.0.0', r));
  wolSock.on('message', m => wolPackets.push(Buffer.from(m)));

  await start();
  token = await login();

  // ===================== PortForward =====================
  let r = await api('GET', '/api/portforwards');
  check('PF requires auth', r.json?.ret === -1, r.text);
  r = await api('GET', '/api/portforward/configure', { token });
  check('PF configure defaults exact', r.json?.ret === 0 && JSON.stringify(r.json.configure) === JSON.stringify(DEFAULT_CFG), JSON.stringify(r.json));
  r = await api('GET', '/api/portforwards', { token });
  check('PF empty list shape', r.json?.ret === 0 && r.json?.Moduledisable === false && r.json?.groupError === '' &&
    /^[0-9a-f]{64}$/.test(r.json?.groupRevision || '') && r.json?.list === null &&
    JSON.stringify(r.json?.statistics) === '{}' && r.json?.groups?.length === 1 && r.json.groups[0].Key === 'default', r.text);
  const emptyRev = r.json.groupRevision;
  r = await api('GET', '/api/portforwards_lite', { token });
  check('PF lite empty shape', r.json?.ret === 0 && r.json?.Moduledisable === false && r.json?.list === null, r.text);
  r = await api('GET', '/api/portforward/nope', { token });
  check('PF detail missing ret1', r.json?.ret === 1 && r.json?.msg === 'ItemNotFoundForKey nope', r.text);
  r = await api('GET', '/api/portforward/nope/logs', { token });
  check('PF logs missing ret1', r.json?.ret === 1 && r.json?.msg === 'ItemNotFoundForKey nope', r.text);
  r = await api('GET', '/api/portforward/enable?key=missing&enable=true', { token });
  check('PF enable missing exact msg', r.json?.ret === 1 && r.json?.msg === 'option rule error:ItemNotFoundForKey missing', r.text);
  r = await api('GET', '/api/portforward/enable', { token });
  check('PF enable fixture shape trailing space', r.json?.ret === 1 && r.json?.msg === 'option rule error:ItemNotFoundForKey ', JSON.stringify(r.json));

  r = await api('POST', '/api/portforward', { token, body: rule('Bad Port', 'abc', TCP_TARGET, 'tcp') });
  check('PF bad port exact ret4', r.json?.ret === 4 && r.json?.msg === 'GetListenPorts err:port format is wrong :strconv.Atoi: parsing "abc": invalid syntax', r.text);
  r = await api('POST', '/api/portforward', { token, body: rule('Echo TCP', TCP_LISTEN, TCP_TARGET, 'tcp') });
  const keyA = r.json?.key; keys.A = keyA;
  check('PF add TCP rule returns key + logSettingsExpected', r.json?.ret === 0 && typeof keyA === 'string' && keyA.length === 16 &&
    r.json?.logSettingsExpected?.localEnabled === false && r.json?.logSettingsExpected?.locationKey === '' &&
    r.json?.logSettingsExpected?.memoryMaxEntries === 100 && r.json?.logSettingsExpected?.retentionDays === 0 &&
    r.json?.logSettingsExpected?.archiveEnabled === false && r.json?.logSettingsExpected?.status === 'active' && !('warning' in r.json), r.text);
  r = await api('POST', '/api/portforward', { token, body: rule('Echo TCP', 29999, TCP_TARGET, 'tcp') });
  check('PF duplicate non-empty name ret4', r.json?.ret === 4 && r.json?.msg === 'RuleNameExists', r.text);
  r = await api('POST', '/api/portforward', { token, body: rule('', EMPTY1_LISTEN, TCP_TARGET, 'tcp', { Enable: false }) });
  const k1 = r.json?.key;
  r = await api('POST', '/api/portforward', { token, body: rule('', EMPTY2_LISTEN, TCP_TARGET, 'tcp', { Enable: false }) });
  const k2 = r.json?.key;
  check('PF duplicate empty names allowed', typeof k1 === 'string' && typeof k2 === 'string' && k1 !== k2);
  await api('DELETE', '/api/portforward?key=' + k1, { token });
  await api('DELETE', '/api/portforward?key=' + k2, { token });
  r = await api('POST', '/api/portforward', { token, body: { Name: 'Defaults', Enable: false, ListenAddress: '', ListenPorts: '', TargetAddressList: [], TargetPorts: '', ForwardTypes: [] } });
  const kDef = r.json?.key;
  r = await api('GET', '/api/portforward/' + kDef, { token });
  check('PF options defaults applied', r.json?.rule?.Options?.UDPSessionTimeout === 30 && r.json?.rule?.Options?.UDPPacketSize === 1500 &&
    r.json?.rule?.Options?.SecurityGroupAccessMode === 'disabled' && r.json?.rule?.Options?.DisableSelfForwardingCheck === false &&
    r.json?.rule?.ForwardTypes === null && r.json?.rule?.TargetAddressList === null && r.json?.rule?.LogLevel === 0 &&
    r.json?.rule?.WebListShowLastLogMaxCount === 0 && r.json?.rule?.OpenFirewallPorts === false && r.json?.rule?.DiaglogShowMode === '', JSON.stringify(r.json));
  await api('DELETE', '/api/portforward?key=' + kDef, { token });

  r = await api('GET', '/api/portforwards', { token });
  const itemA = r.json?.list?.find(x => x.Key === keyA);
  check('PF list rule shape', itemA && itemA.GroupKey === 'default' && itemA.Key === keyA && itemA.Name === 'Echo TCP' &&
    JSON.stringify(itemA.ForwardTypes) === '["tcp"]' && itemA.Enable === true && itemA.ListenAddress === '127.0.0.1' &&
    itemA.ListenPorts === String(TCP_LISTEN) && JSON.stringify(itemA.TargetAddressList) === '["127.0.0.1"]' &&
    itemA.TargetPorts === String(TCP_TARGET) && itemA.Options.SingleProxyMaxTCPConnections === 32 &&
    itemA.Options.UDPSessionTimeout === 5 && itemA.Options.UDPPacketSize === 1500 &&
    itemA.Options.SecurityGroupAccessMode === 'disabled' && itemA.RuntimeStatus === 'running' && itemA.State === '' &&
    itemA.RuntimeReason === '' && itemA.RuntimeSince > 0, JSON.stringify(itemA));
  check('PF list omits detail fields', itemA && !('LogLevel' in itemA) && !('AccessLogMaxNum' in itemA) && !('DiaglogShowMode' in itemA));
  check('PF groupRevision changed', r.json.groupRevision !== emptyRev && /^[0-9a-f]{64}$/.test(r.json.groupRevision));
  check('PF statistics entry present', !!r.json.statistics?.[keyA] && typeof r.json.statistics[keyA].TrafficIn === 'number' &&
    r.json.statistics[keyA].SpeedReady === false && r.json.statistics[keyA].TCPCurrentConnections === 0 && r.json.statistics[keyA].UDPQueueDrops === 0);
  r = await api('GET', '/api/portforward/' + keyA, { token });
  check('PF detail shape', r.json?.ret === 0 && r.json?.rule?.Name === 'Echo TCP' && r.json?.rule?.Key === keyA &&
    r.json?.rule?.Enable === true && r.json?.rule?.DiaglogShowMode === '' &&
    JSON.stringify(r.json?.rule?.ForwardTypes) === '["tcp"]' && r.json?.rule?.ListenPorts === String(TCP_LISTEN) &&
    r.json?.rule?.LogLevel === 4 && r.json?.rule?.AccessLogMaxNum === 100 &&
    !('GroupKey' in r.json.rule) && !('State' in r.json.rule), JSON.stringify(r.json));
  r = await api('GET', '/api/portforwards_lite', { token });
  check('PF lite Name+Key only', r.json?.ret === 0 && r.json?.list?.length === 1 &&
    r.json.list[0].Key === keyA && r.json.list[0].Name === 'Echo TCP' && Object.keys(r.json.list[0]).length === 2, r.text);

  let out = await tcpEcho(TCP_LISTEN, 'hello-tcp');
  check('PF TCP forwarding echoes payload', out === 'ECHO:hello-tcp', JSON.stringify(out));
  out = await tcpEcho(TCP_LISTEN, 'second');
  check('PF TCP forwarding works repeatedly', out === 'ECHO:second', JSON.stringify(out));
  r = await api('GET', '/api/portforwards', { token });
  check('PF TCP stats recorded', r.json?.statistics?.[keyA]?.TrafficIn > 0 && r.json?.statistics?.[keyA]?.TrafficOut > 0 &&
    r.json?.statistics?.[keyA]?.TCPCurrentConnections === 0, JSON.stringify(r.json.statistics?.[keyA]));
  await sleep(150);
  r = await api('GET', `/api/portforward/${keyA}/logs?page=1&pageSize=20`, { token });
  const pfLogs = r.json?.logs || [];
  check('PF startup + access logs exact', r.json?.ret === 0 && r.json?.accessDecision === 'all' && r.json?.total >= 3 &&
    pfLogs.some(l => l.LogContent === `转发服务已启动：tcp@127.0.0.1:${TCP_LISTEN} ===> [127.0.0.1]:${TCP_TARGET}` && l.Level === 'info') &&
    pfLogs.some(l => l.LogContent.startsWith(`tcp@127.0.0.1:${TCP_LISTEN} 的客户端 127.0.0.1:`) && l.LogContent.includes(`连接到 127.0.0.1:${TCP_TARGET}`)) &&
    pfLogs.every(l => typeof l.LogTime === 'string' && l.ShowTime === false && typeof l.Level === 'string'), JSON.stringify(pfLogs).slice(0, 400));
  r = await api('GET', `/api/portforward/${keyA}/logs?page=1&pageSize=20&accessDecision=allowed`, { token });
  check('PF allowed filter', r.json?.ret === 0 && r.json?.accessDecision === 'allowed' && r.json?.total >= 2 &&
    (r.json.logs || []).every(l => l.LogContent.includes('的客户端')), r.text.slice(0, 300));
  r = await api('GET', `/api/portforward/${keyA}/logs?page=1&pageSize=20&accessDecision=blocked`, { token });
  check('PF blocked filter empty', r.json?.ret === 0 && r.json?.total === 0 && r.json?.logs === null && r.json?.hasMore === false, r.text);
  for (const bad of ['allow', 'deny']) {
    r = await api('GET', `/api/portforward/${keyA}/logs?page=1&pageSize=20&accessDecision=${bad}`, { token });
    check(`PF invalid accessDecision ${bad}`, r.json?.ret === 1 && r.json?.msg === 'invalid accessDecision', r.text);
  }

  // UDP forwarding + limits
  r = await api('POST', '/api/portforward', { token, body: rule('Echo UDP', UDP_LISTEN, UDP_TARGET, 'udp', { Options: { DisableSelfForwardingCheck: true, SingleProxyMaxUDPReadTargetDatagoroutineCount: 8, UDPSessionTimeout: 5, UDPPacketSize: 1500 } }) });
  const keyB = r.json?.key; keys.B = keyB;
  check('PF add UDP rule ok', r.json?.ret === 0 && typeof keyB === 'string' && keyB.length === 16, r.text);
  await sleep(120);
  out = await udpEcho(UDP_LISTEN, 'hello-udp');
  check('PF UDP forwarding echoes payload', out === 'UECHO:hello-udp', JSON.stringify(out));
  await sleep(120);
  r = await api('GET', `/api/portforward/${keyB}/logs?page=1&pageSize=20`, { token });
  check('PF UDP startup + access logs', (r.json?.logs || []).some(l => l.LogContent === `转发服务已启动：udp@127.0.0.1:${UDP_LISTEN} ===> [127.0.0.1]:${UDP_TARGET}`) &&
    (r.json?.logs || []).some(l => l.LogContent.startsWith(`udp@127.0.0.1:${UDP_LISTEN} 的客户端`) && l.LogContent.includes(`连接到 [127.0.0.1]:${UDP_TARGET}`)), JSON.stringify(r.json?.logs).slice(0, 500));
  r = await api('GET', '/api/portforwards', { token });
  check('PF UDP stats recorded', r.json?.statistics?.[keyB]?.TrafficIn > 0 && r.json?.statistics?.[keyB]?.TrafficOut > 0, JSON.stringify(r.json.statistics?.[keyB]));
  r = await api('POST', '/api/portforward', { token, body: rule('UDP Limit 0', UDP_LIMIT_LISTEN, UDP_TARGET, 'udp', { Options: { SingleProxyMaxUDPReadTargetDatagoroutineCount: 0, UDPSessionTimeout: 5, UDPPacketSize: 1500 } }) });
  const keyC = r.json?.key;
  check('PF add UDP limit rule', r.json?.ret === 0 && typeof keyC === 'string', r.text);
  await sleep(120);
  out = await udpEcho(UDP_LIMIT_LISTEN, 'blocked', 600);
  check('PF UDP max sessions 0 drops packet', out === 'TIMEOUT', out);
  r = await api('GET', `/api/portforward/${keyC}/logs?page=1&pageSize=10`, { token });
  check('PF UDP limit warn log', (r.json?.logs || []).some(l => l.Level === 'warn' && l.LogContent.includes('已达到会话限制：maximum number of single-port UDP sessions exceeded [0]')), JSON.stringify(r.json).slice(0, 400));
  r = await api('GET', `/api/portforward/${keyC}/logs?page=1&pageSize=10&accessDecision=blocked`, { token });
  check('PF blocked filter includes UDP warning', r.json?.total >= 1 && r.json?.logs?.every(l => l.Level === 'warn'), r.text.slice(0, 300));
  r = await api('POST', '/api/portforward', { token, body: rule('TCP Limit 0', TCP_LIMIT_LISTEN, TCP_TARGET, 'tcp', { Options: { SingleProxyMaxTCPConnections: 0 } }) });
  const keyD = r.json?.key;
  check('PF add TCP limit rule', r.json?.ret === 0 && typeof keyD === 'string', r.text);
  await sleep(120);
  out = await tcpEcho(TCP_LIMIT_LISTEN, 'blocked', 800);
  check('PF TCP max connections 0 closes without forwarding', out === '' || out === 'ERR:ECONNRESET', JSON.stringify(out));
  await sleep(80);
  r = await api('GET', `/api/portforward/${keyD}/logs?page=1&pageSize=10`, { token });
  check('PF TCP limit warn log', (r.json?.logs || []).some(l => l.Level === 'warn' && l.LogContent.includes('已达到连接数限制：maximum number of single-port TCP connections exceeded [0]')), JSON.stringify(r.json).slice(0, 400));

  // Unsupported type warning + update
  r = await api('POST', '/api/portforward', { token, body: rule('BadType', BADTYPE_LISTEN, TCP_TARGET, 'TCP') });
  const keyE = r.json?.key;
  check('PF unsupported proxyType warning', r.json?.ret === 0 && typeof keyE === 'string' && r.json?.warning === 'InitProxyList error:unsupport proxyType:TCP', r.text);
  r = await api('GET', '/api/portforwards', { token });
  check('PF failed runtime state exposed', r.json?.list?.find(x => x.Key === keyE)?.RuntimeStatus === 'failed' &&
    r.json?.list?.find(x => x.Key === keyE)?.State === 'InitProxyList error:unsupport proxyType:TCP');
  r = await api('PUT', '/api/portforward', { token, body: { ...rule('BadType', BADTYPE_LISTEN, TCP_TARGET, 'tcp'), Key: keyE } });
  check('PF update fixes rule', r.json?.ret === 0 && r.json?.key === keyE && !('warning' in r.json), r.text);
  await sleep(100);
  out = await tcpEcho(BADTYPE_LISTEN, 'fixed');
  check('PF updated rule forwards', out === 'ECHO:fixed', JSON.stringify(out));
  r = await api('PUT', '/api/portforward', { token, body: rule('Echo TCP', TCP_LISTEN, TCP_TARGET, 'tcp', { Key: keyE }) });
  check('PF update duplicate name ret4', r.json?.ret === 4 && r.json?.msg === 'RuleNameExists', r.text);
  r = await api('PUT', '/api/portforward', { token, body: rule('Nope', TCP_LISTEN, TCP_TARGET, 'tcp', { Key: 'nope' }) });
  check('PF update missing ret1', r.json?.ret === 1 && r.json?.msg === 'option rule error:ItemNotFoundForKey nope', r.text);

  // Enable toggles + listener lifecycle
  r = await api('GET', `/api/portforward/enable?key=${keyA}&enable=false`, { token });
  check('PF disable rule ret0 warning empty', r.json?.ret === 0 && r.json?.warning === '', r.text);
  r = await api('GET', '/api/portforwards', { token });
  check('PF disabled rule stopped', r.json?.list?.find(x => x.Key === keyA)?.RuntimeStatus === 'stopped');
  out = await tcpEcho(TCP_LISTEN, 'off', 500);
  check('PF disabled listener closed', out.startsWith('ERR:'), JSON.stringify(out));
  r = await api('GET', `/api/portforward/enable?key=${keyA}&enable=true`, { token });
  check('PF re-enable ret0', r.json?.ret === 0 && r.json?.warning === '', r.text);
  await sleep(120);
  out = await tcpEcho(TCP_LISTEN, 'on');
  check('PF re-enabled forwards', out === 'ECHO:on', JSON.stringify(out));

  // Order adjustment
  r = await api('GET', '/api/portforwards', { token });
  const allBefore = (r.json?.list || []).map(x => x.Key);
  const reversed = [...allBefore].reverse();
  r = await api('PUT', '/api/portforward/ruleorderadjustment', { token, rawBody: JSON.stringify(reversed) });
  check('PF rule order adjustment works', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/portforwards', { token });
  check('PF rule order applied', JSON.stringify((r.json?.list || []).map(x => x.Key)) === JSON.stringify(reversed));
  r = await api('PUT', '/api/portforward/ruleorderadjustment', { token, rawBody: '[]' });
  check('PF order wrong length ret2', r.json?.ret === 2 && r.json?.msg === `IllegalOperation 002 [${allBefore.length}:0]`, r.text);
  r = await api('PUT', '/api/portforward/ruleorderadjustment', { token, rawBody: JSON.stringify([allBefore[0], ...allBefore.slice(1, -1), 'nope']) });
  check('PF order unknown key ret2', r.json?.ret === 2 && r.json?.msg === 'ItemNotFoundForKey nope', r.text);
  r = await api('PUT', '/api/portforward/ruleorderadjustment', { token, body: { a: 1 } });
  check('PF order object body HTTP 400', r.status === 400 && r.json?.ret === 1, r.status + ' ' + r.text);
  await api('PUT', '/api/portforward/ruleorderadjustment', { token, rawBody: JSON.stringify(allBefore) });

  // Configure PUT/hot reload
  const cfg2 = { ...DEFAULT_CFG, PortForwardsLimit: 64, ConfVer: 4 };
  r = await api('PUT', '/api/portforward/configure', { token, body: cfg2 });
  check('PF configure PUT ret0', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/portforward/configure', { token });
  check('PF configure persisted updated', r.json?.configure?.PortForwardsLimit === 64 && r.json?.configure?.ConfVer === 4 && r.json?.configure?.Enable === true, r.text);
  await api('PUT', '/api/portforward/configure', { token, body: { ...DEFAULT_CFG, Enable: false } });
  r = await api('GET', '/api/portforwards', { token });
  check('PF module disable Moduledisable true + stopped', r.json?.Moduledisable === true && (r.json?.list || []).every(x => x.RuntimeStatus === 'stopped'), r.text.slice(0, 300));
  r = await api('GET', '/api/portforwards_lite', { token });
  check('PF lite Moduledisable true', r.json?.Moduledisable === true);
  out = await tcpEcho(TCP_LISTEN, 'disabled', 500);
  check('PF module disable closes listener', out.startsWith('ERR:'), JSON.stringify(out));
  await api('PUT', '/api/portforward/configure', { token, body: DEFAULT_CFG });
  await sleep(120);
  out = await tcpEcho(TCP_LISTEN, 'back');
  check('PF module re-enable restores forwarding', out === 'ECHO:back', JSON.stringify(out));
  r = await api('PUT', '/api/portforward/configure', { token, body: {} });
  r = await api('GET', '/api/portforward/configure', { token });
  check('PF configure PUT {} zeroes config', r.json?.configure?.Enable === false && r.json?.configure?.PortForwardsLimit === 0 && r.json?.configure?.ConfVer === 0 && r.json?.configure?.TCPPortforwardMaxConnections === 0, r.text);
  await api('PUT', '/api/portforward/configure', { token, body: DEFAULT_CFG });
  await sleep(120);
  r = await api('POST', '/api/portforward', { token, body: rule('Persist TCP', PERSIST_TCP_LISTEN, TCP_TARGET, 'tcp') });
  const keyP = r.json?.key; keys.P = keyP;
  check('PF add persist rule', r.json?.ret === 0 && typeof keyP === 'string', r.text);
  r = await api('DELETE', '/api/portforward?key=' + keyE, { token });
  check('PF delete existing ret0', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/portforward/' + keyE, { token });
  check('PF deleted detail missing', r.json?.ret === 1 && r.json?.msg === 'ItemNotFoundForKey ' + keyE, r.text);
  r = await api('DELETE', '/api/portforward?key=missing', { token });
  check('PF delete missing format', r.json?.ret === 1 && r.json?.msg === 'delete rule error:ItemNotFoundForKey missing', r.text);

  // ===================== STUN =====================
  r = await api('GET', '/api/stunrulelist');
  check('STUN requires auth', r.json?.ret === -1, r.text);
  r = await api('GET', '/api/stun/configure', { token });
  check('STUN configure default shape', r.json?.ret === 0 && r.json?.configure?.EnableModule === true &&
    r.json?.configure?.ConfVer === 1 && r.json?.configure?.WebhookEnable === false &&
    r.json?.configure?.WebhookOnlyAddrChange === false && r.json?.configure?.WebhookHeaders === null &&
    r.json?.configure?.WebhookSuccessContent === null && Array.isArray(r.json?.configure?.GlobalStunServerList) &&
    r.json.configure.GlobalStunServerList.length > 50 && r.json.configure.GlobalStunServerList[0] === 'stun.sipnet.com:3478', r.text.slice(0, 300));
  const origStunCfg = r.json.configure;
  r = await api('GET', '/api/stunrulelist', { token });
  check('STUN empty list shape', r.json?.ret === 0 && r.json?.ModuleEnable === true && r.json?.groupError === '' &&
    /^[0-9a-f]{64}$/.test(r.json?.groupRevision || '') && r.json?.list === null &&
    JSON.stringify(r.json?.statistics) === '{}' && r.json?.groups?.length === 1 && r.json.groups[0].Key === 'default', r.text);
  const emptyStunRev = r.json.groupRevision;
  r = await api('GET', '/api/stunrulelist_lite', { token });
  check('STUN lite empty shape', r.json?.ret === 0 && r.json?.ModuleEnable === true && r.json?.list === null, r.text);
  r = await api('GET', '/api/stun/missing', { token });
  check('STUN detail missing ret1', r.json?.ret === 1 && r.json?.msg === 'ItemNotFoundForKey missing', r.text);
  r = await api('GET', '/api/stun/missing/logs?page=1&pageSize=10', { token });
  check('STUN logs missing ret1', r.json?.ret === 1 && r.json?.msg === 'ItemNotFoundForKey missing', r.text);
  r = await api('GET', '/api/stunrule/enable?key=missing&enable=true', { token });
  check('STUN enable missing exact msg', r.json?.ret === 1 && r.json?.msg === '开关穿透规则出错:ItemNotFoundForKey missing', r.text);
  r = await api('DELETE', '/api/stunrule?key=missing', { token });
  check('STUN delete missing ret1', r.json?.ret === 1 && r.json?.msg === 'ItemNotFoundForKey missing', r.text);
  r = await api('PUT', '/api/stun/ruleorderadjustment', { token, rawBody: '["a"]' });
  check('STUN order length mismatch ret2', r.json?.ret === 2 && r.json?.msg === 'IllegalOperation 002 [0:1]', r.text);
  r = await api('PUT', '/api/stun/ruleorderadjustment', { token, body: { a: 1 } });
  check('STUN order object HTTP 400', r.status === 400 && r.json?.ret === 1, r.status + ' ' + r.text);
  r = await api('GET', '/api/stun/ruleorderadjustment', { token });
  check('STUN GET order fallback', r.json?.ret === 1 && r.json?.msg === 'ItemNotFoundForKey ruleorderadjustment', r.text);

  const stunBase = stunRule('V', 'tcp4', 0, STUN_TCP_TARGET, { DisablePortForward: true });
  r = await api('POST', '/api/stunrule', { token, body: { ...stunBase, Name: '' } });
  check('STUN empty name validation', r.json?.ret === 1 && r.json?.msg === '规则名称不能为空', r.text);
  r = await api('POST', '/api/stunrule', { token, body: { ...stunBase, Name: 'V', StunListenType: 'bad' } });
  check('STUN bad listen type validation', r.json?.ret === 1 && r.json?.msg === '不支持的穿透通道方式[bad]', r.text);
  r = await api('POST', '/api/stunrule', { token, body: { ...stunBase, Name: 'V', StunListenType: 'networkInterface', SpecifyNetworkInterface: '' } });
  check('STUN network interface empty validation', r.json?.ret === 1 && r.json?.msg === '指定网卡不能为空', r.text);
  r = await api('POST', '/api/stunrule', { token, body: { ...stunBase, Name: 'V', StunListenType: 'networkInterface', SpecifyNetworkInterface: 'lo' } });
  check('STUN network interface lo validation', r.json?.ret === 1 && /^指定网卡\[lo\]的 IP 匹配规则\[.*\]没有选出可用的 IPv4 地址$/.test(r.json?.msg || ''), r.text);
  r = await api('POST', '/api/stunrule', { token, body: { ...stunBase, Name: 'V', UPnP: true, NatPMP: true } });
  check('STUN UPnP+NAT-PMP conflict validation', r.json?.ret === 1 && r.json?.msg === 'UPnP 和 NAT-PMP 不能同时启用', r.text);
  r = await api('PUT', '/api/stunrule', { token, body: { ...stunBase, Name: 'NopeValid', Key: 'nope' } });
  check('STUN update missing key ret4', r.json?.ret === 4 && r.json?.msg === 'ItemNotFoundForKey nope', r.text);

  r = await api('POST', '/api/stunrule', { token, body: stunRule('STUN TCP', 'tcp4', STUN_TCP_LISTEN, STUN_TCP_TARGET) });
  const stunKeyA = r.json?.key; keys.SA = stunKeyA;
  check('STUN add TCP rule returns key + logSettingsExpected', r.json?.ret === 0 && typeof stunKeyA === 'string' && stunKeyA.length === 16 &&
    r.json?.logSettingsExpected?.localEnabled === false && r.json?.logSettingsExpected?.memoryMaxEntries === 100 &&
    r.json?.logSettingsExpected?.status === 'active', r.text);
  r = await api('POST', '/api/stunrule', { token, body: stunRule('STUN TCP', 'tcp4', STUN_TCP_LISTEN, STUN_TCP_TARGET) });
  check('STUN duplicate rule name ret4', r.json?.ret === 4 && r.json?.msg === 'RuleNameExists', r.text);
  r = await api('POST', '/api/stunrule', { token, body: { Name: 'Defaults Rule', Enable: false, StunType: 'tcp4', StunListenType: 'ip', ListenIP: '', ListenPort: 0, DisablePortForward: true } });
  const stunKeyDefaults = r.json?.key;
  check('STUN add defaults rule', r.json?.ret === 0 && typeof stunKeyDefaults === 'string', r.text);
  r = await api('POST', '/api/stunrule', { token, body: { ...stunBase, Name: 'Defaults Rule', StunListenType: 'ip' } });
  check('STUN duplicate defaults name ret4', r.json?.ret === 4 && r.json?.msg === 'RuleNameExists', r.text);
  r = await api('GET', '/api/stun/' + stunKeyDefaults, { token });
  check('STUN detail options defaults', r.json?.ret === 0 && r.json?.rule?.Options?.UDPPacketSize === 1500 &&
    r.json?.rule?.Options?.SecurityGroupAccessMode === 'disabled' && r.json?.rule?.StunServerList === null &&
    r.json?.rule?.TargetAddressList === null && r.json?.rule?.Options?.UDPSessionTimeout === 0 &&
    r.json?.rule?.LogLevel === 0 && r.json?.rule?.AccessLogMaxNum === 0 && r.json?.rule?.CallScript === false, JSON.stringify(r.json));
  await api('DELETE', '/api/stunrule?key=' + stunKeyDefaults, { token });

  await sleep(800);
  r = await api('GET', '/api/stunrulelist', { token });
  const stunItemA = (r.json?.list || []).find(x => x.Key === stunKeyA);
  check('STUN list rule shape', stunItemA && stunItemA.GroupKey === 'default' && stunItemA.Key === stunKeyA &&
    stunItemA.Name === 'STUN TCP' && stunItemA.StunType === 'tcp4' && stunItemA.Enable === true &&
    stunItemA.DisablePortForward === false && stunItemA.LastLogs === null &&
    stunItemA.StunLocalAddr === `127.0.0.1:${STUN_TCP_LISTEN}` && stunItemA.StunLocalPort === String(STUN_TCP_LISTEN) &&
    JSON.stringify(stunItemA.TargetAddrList) === JSON.stringify([`127.0.0.1:${STUN_TCP_TARGET}`]) &&
    stunItemA.PublicAddr === '198.51.100.10:45678' && typeof stunItemA.PublicAddrInfo === 'string' &&
    stunItemA.WebhookEnable === false && stunItemA.GlobalWebhook === false &&
    stunItemA.Options.SingleProxyMaxTCPConnections === 32 && stunItemA.Options.UDPPacketSize === 1500 &&
    stunItemA.Options.SecurityGroupAccessMode === 'disabled', JSON.stringify(stunItemA));
  check('STUN public history populated', Array.isArray(stunItemA?.PublicAddrHistroy) && stunItemA.PublicAddrHistroy.length >= 1);
  check('STUN statistics + active', r.json.statistics?.[stunKeyA] && typeof r.json.statistics[stunKeyA].TrafficIn === 'number' &&
    r.json.statistics[stunKeyA].SpeedReady === false && r.json.statistics[stunKeyA].ForwardingActive === true &&
    r.json.statistics[stunKeyA].DownloadBytesPerSecond === 0, JSON.stringify(r.json.statistics?.[stunKeyA]));
  check('STUN groupRevision changed', r.json.groupRevision !== emptyStunRev);
  r = await api('GET', '/api/stun/' + stunKeyA, { token });
  const sd = r.json?.rule;
  check('STUN detail shape', r.json?.ret === 0 && sd?.Name === 'STUN TCP' && sd?.Key === stunKeyA && sd?.Enable === true &&
    sd?.DiaglogShowMode === '' && sd?.StunType === 'tcp4' && sd?.UseGlobalStunServerList === false &&
    JSON.stringify(sd?.StunServerList) === JSON.stringify([`127.0.0.1:${STUN_PORT}`]) && sd?.StunListenType === 'ip' &&
    sd?.ListenIP === '127.0.0.1' && sd?.ListenPort === STUN_TCP_LISTEN && sd?.DisablePortForward === false &&
    JSON.stringify(sd?.TargetAddressList) === '["127.0.0.1"]' && sd?.TargetPort === STUN_TCP_TARGET &&
    sd?.StunHeartbeatInterval === 1000 && sd?.StunTimeout === 500 && sd?.StunRetryInterval === 500 &&
    sd?.LogLevel === 4 && sd?.AccessLogMaxNum === 100 && sd?.WebListShowLastLogMaxCount === 0 &&
    sd?.CallScript === false && sd?.CallScriptContent === '' && sd?.WebhookHeaders === null && sd?.WebhookSuccessContent === null, JSON.stringify(sd));
  r = await api('GET', '/api/stunrulelist_lite', { token });
  const stunLiteItem = (r.json?.list || []).find(x => x.Key === stunKeyA);
  check('STUN lite Name+Key only', r.json?.ret === 0 && stunLiteItem?.Name === 'STUN TCP' && Object.keys(stunLiteItem || {}).length === 2, r.text);
  check('fake STUN received TCP binding requests', stunSeen.some(x => x.proto === 'tcp' && x.len === 20 && x.type === 0x0001 && x.cookie === '2112a442'), JSON.stringify(stunSeen));

  out = await tcpEcho(STUN_TCP_LISTEN, 'hello-stun');
  check('STUN TCP forwarding echoes payload', out === 'ECHO:hello-stun', JSON.stringify(out));
  await sleep(150);
  r = await api('GET', '/api/stunrulelist', { token });
  check('STUN TCP stats recorded', r.json?.statistics?.[stunKeyA]?.TrafficIn > 0 && r.json?.statistics?.[stunKeyA]?.TrafficOut > 0, JSON.stringify(r.json.statistics?.[stunKeyA]));
  r = await api('GET', `/api/stun/${stunKeyA}/logs?page=1&pageSize=50`, { token });
  const stunLogs = r.json?.logs || [];
  check('STUN startup/server/update/access logs', r.json?.ret === 0 && r.json?.accessDecision === 'all' &&
    stunLogs.some(l => l.LogContent === `当前 STUN 服务器：127.0.0.1:${STUN_PORT}` && l.Level === 'info') &&
    stunLogs.some(l => l.LogContent === `ForwardingServiceEnabled [tcp4@127.0.0.1:${STUN_TCP_LISTEN} ===> [127.0.0.1]:${STUN_TCP_TARGET}]` && l.Level === 'info') &&
    stunLogs.some(l => l.LogContent === 'STUN 公网地址更新：198.51.100.10:45678' && l.Level === 'info') &&
    stunLogs.some(l => l.Level === 'info' && l.LogContent.startsWith(`tcp@127.0.0.1:${STUN_TCP_LISTEN} 的客户端`)), JSON.stringify(stunLogs).slice(0, 700));
  r = await api('GET', `/api/stun/${stunKeyA}/logs?page=1&pageSize=50&accessDecision=allowed`, { token });
  check('STUN allowed filter', r.json?.ret === 0 && r.json?.total >= 1 && (r.json.logs || []).every(l => l.LogContent.includes('的客户端')), r.text.slice(0, 300));
  r = await api('GET', `/api/stun/${stunKeyA}/logs?page=1&pageSize=50&accessDecision=blocked`, { token });
  check('STUN blocked filter empty', r.json?.ret === 0 && r.json?.total === 0 && r.json?.logs === null, r.text);
  r = await api('GET', `/api/stun/${stunKeyA}/logs?page=1&pageSize=50&accessDecision=bogus`, { token });
  check('STUN invalid accessDecision ret1', r.json?.ret === 1 && r.json?.msg === 'invalid accessDecision', r.text);

  // UDP STUN rule
  r = await api('POST', '/api/stunrule', { token, body: stunRule('STUN UDP', 'udp4', STUN_UDP_LISTEN, STUN_UDP_TARGET, { Options: { SingleProxyMaxUDPReadTargetDatagoroutineCount: 8, UDPSessionTimeout: 5000, UDPPacketSize: 1500 } }) });
  const stunKeyB = r.json?.key;
  check('STUN add UDP rule', r.json?.ret === 0 && typeof stunKeyB === 'string' && stunKeyB.length === 16, r.text);
  await sleep(700);
  check('fake STUN received UDP binding requests', stunSeen.some(x => x.proto === 'udp' && x.type === 0x0001 && x.cookie === '2112a442'), JSON.stringify(stunSeen.slice(-4)));
  out = await udpEcho(STUN_UDP_LISTEN, 'hello-udp-stun');
  check('STUN UDP forwarding echoes payload', out === 'UECHO:hello-udp-stun', JSON.stringify(out));
  await sleep(120);
  r = await api('GET', '/api/stunrulelist', { token });
  check('STUN UDP public addr + stats', r.json?.list?.find(x => x.Key === stunKeyB)?.PublicAddr === '198.51.100.10:45678' &&
    r.json?.statistics?.[stunKeyB]?.TrafficIn > 0 && r.json?.statistics?.[stunKeyB]?.TrafficOut > 0, JSON.stringify(r.json?.statistics?.[stunKeyB]));

  // Timeout + webhook
  r = await api('POST', '/api/stunrule', { token, body: stunRule('STUN Timeout', 'tcp4', 0, STUN_TCP_TARGET, { DisablePortForward: true, StunServerList: [`127.0.0.1:${STUN_BLACKHOLE}`], StunTimeout: 200, StunRetryInterval: 300, StunHeartbeatInterval: 1000 }) });
  const stunKeyC = r.json?.key;
  check('STUN add timeout rule', r.json?.ret === 0 && typeof stunKeyC === 'string', r.text);
  await sleep(600);
  r = await api('GET', `/api/stun/${stunKeyC}/logs?page=1&pageSize=50`, { token });
  check('STUN timeout error log exact', (r.json?.logs || []).some(l => l.Level === 'error' && l.LogContent === 'STUN 公网地址查询失败：stun get publicAddr timeout'), JSON.stringify(r.json?.logs).slice(0, 500));
  const hookBefore = hookHits.length;
  r = await api('POST', '/api/stunrule', { token, body: stunRule('STUN Webhook', 'tcp4', 0, STUN_TCP_TARGET, { DisablePortForward: true, WebhookEnable: true, WebhookOnlyAddrChange: false, WebhookURL: `http://127.0.0.1:${hookPort}/notify`, WebhookMethod: 'POST', WebhookHeaders: ['X-Test: stun'], WebhookRequestBody: '{"addr":"{publicAddr}"}', WebhookSuccessContent: ['HOOK:'], WebhookDisableCallbackSuccessContentCheck: false }) });
  const stunKeyD = r.json?.key;
  check('STUN add webhook rule', r.json?.ret === 0 && typeof stunKeyD === 'string', r.text);
  await sleep(600);
  check('STUN rule webhook invoked on discovery', hookHits.length > hookBefore &&
    hookHits.some(h => h.url === '/notify' && h.method === 'POST' && h.header === 'stun' && h.body === '{"addr":"198.51.100.10:45678"}'), JSON.stringify(hookHits.slice(-3)));
  r = await api('GET', '/api/stun/' + stunKeyD, { token });
  check('STUN webhook fields in detail', r.json?.rule?.WebhookEnable === true && r.json?.rule?.WebhookURL === `http://127.0.0.1:${hookPort}/notify` &&
    JSON.stringify(r.json?.rule?.WebhookHeaders) === '["X-Test: stun"]' && JSON.stringify(r.json?.rule?.WebhookSuccessContent) === '["HOOK:"]', JSON.stringify(r.json?.rule).slice(0, 400));

  // Enable toggle, update, order, webhooktest, configure hot reload
  r = await api('GET', `/api/stunrule/enable?key=${stunKeyA}&enable=false`, { token });
  check('STUN disable rule ret0', r.json?.ret === 0 && !('warning' in r.json), r.text);
  out = await tcpEcho(STUN_TCP_LISTEN, 'off', 500);
  check('STUN disabled listener closed', out.startsWith('ERR:'), JSON.stringify(out));
  r = await api('GET', `/api/stunrule/enable?key=${stunKeyA}&enable=true`, { token });
  check('STUN re-enable rule ret0', r.json?.ret === 0, r.text);
  await sleep(650);
  out = await tcpEcho(STUN_TCP_LISTEN, 'on');
  check('STUN re-enabled forwards', out === 'ECHO:on', JSON.stringify(out));
  r = await api('PUT', '/api/stunrule', { token, body: { ...stunRule('STUN TCP v2', 'tcp4', STUN_TCP_LISTEN, STUN_TCP_TARGET), Key: stunKeyA } });
  check('STUN update rule ret0 key', r.json?.ret === 0 && r.json?.key === stunKeyA, r.text);
  r = await api('GET', '/api/stun/' + stunKeyA, { token });
  check('STUN update persisted name', r.json?.rule?.Name === 'STUN TCP v2' && r.json?.rule?.ListenPort === STUN_TCP_LISTEN);
  r = await api('PUT', '/api/stunrule', { token, body: { ...stunRule('STUN UDP', 'tcp4', STUN_TCP_LISTEN, STUN_TCP_TARGET), Key: stunKeyA } });
  check('STUN update duplicate name ret4', r.json?.ret === 4 && r.json?.msg === 'RuleNameExists', r.text);
  r = await api('GET', '/api/stunrulelist', { token });
  const stunKeysBefore = (r.json?.list || []).map(x => x.Key);
  const stunRev = [...stunKeysBefore].reverse();
  r = await api('PUT', '/api/stun/ruleorderadjustment', { token, rawBody: JSON.stringify(stunRev) });
  check('STUN order adjustment works', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/stunrulelist', { token });
  check('STUN order applied', JSON.stringify((r.json?.list || []).map(x => x.Key)) === JSON.stringify(stunRev));
  r = await api('PUT', '/api/stun/ruleorderadjustment', { token, rawBody: JSON.stringify([stunKeysBefore[0], ...stunKeysBefore.slice(1, -1), 'nope']) });
  check('STUN order unknown key ret2', r.json?.ret === 2 && r.json?.msg === 'ItemNotFoundForKey nope', r.text);
  await api('PUT', '/api/stun/ruleorderadjustment', { token, rawBody: JSON.stringify(stunKeysBefore) });
  r = await api('POST', '/api/stunrule/webhooktest?key=missing', { token, body: {} });
  check('STUN webhooktest empty method exact', r.json?.ret === 0 && r.json?.Response === '' && r.json?.msg === 'UnsupportMethod ', r.text);
  r = await api('POST', '/api/stunrule/webhooktest', { token, body: { WebhookURL: `http://127.0.0.1:${hookPort}/test`, WebhookMethod: 'POST', WebhookRequestBody: '{"x":1}', WebhookHeaders: ['X-Test: hook'] } });
  check('STUN webhooktest performs request', r.json?.ret === 0 && r.json?.msg === '' && r.json?.Response === 'HOOK:{"x":1}', r.text);
  r = await api('POST', '/api/stunrule/webhooktest', { token, body: { WebhookURL: 'http://127.0.0.1:1/x', WebhookMethod: 'GET' } });
  check('STUN webhooktest failure shape', r.json?.ret === 0 && r.json?.Response === '' && (r.json?.msg || '').startsWith('NetworkCallApiFailure '), r.text);
  const stunCfg2 = { ...origStunCfg, GlobalStunServerList: [`127.0.0.1:${STUN_PORT}`], RetryCount: 2 };
  r = await api('PUT', '/api/stun/configure', { token, body: stunCfg2 });
  check('STUN configure PUT ret0', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/stun/configure', { token });
  check('STUN configure updated', r.json?.configure?.GlobalStunServerList?.[0] === `127.0.0.1:${STUN_PORT}` && r.json?.configure?.RetryCount === 2, r.text.slice(0, 300));
  await api('PUT', '/api/stun/configure', { token, body: { ...stunCfg2, EnableModule: false } });
  r = await api('GET', '/api/stunrulelist', { token });
  check('STUN EnableModule false reflected', r.json?.ModuleEnable === false && (r.json?.list || []).every(x => x.PublicAddr === '' || x.Key === stunKeyA), r.text.slice(0, 300));
  r = await api('GET', '/api/stunrulelist_lite', { token });
  check('STUN lite ModuleEnable false', r.json?.ModuleEnable === false);
  out = await tcpEcho(STUN_TCP_LISTEN, 'disabled', 500);
  check('STUN module disable closes listeners', out.startsWith('ERR:'), JSON.stringify(out));
  await api('PUT', '/api/stun/configure', { token, body: stunCfg2 });
  await sleep(700);
  out = await tcpEcho(STUN_TCP_LISTEN, 'back');
  check('STUN module re-enable restores forwarding', out === 'ECHO:back', JSON.stringify(out));
  r = await api('DELETE', '/api/stunrule?key=' + stunKeyD, { token });
  check('STUN delete rule ret0', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/stun/' + stunKeyD, { token });
  check('STUN deleted detail missing', r.json?.ret === 1 && r.json?.msg === 'ItemNotFoundForKey ' + stunKeyD, r.text);

  // ===================== WOL =====================
  r = await api('GET', '/api/wol/devices');
  check('WOL requires auth', r.json?.ret === -1, r.text);
  r = await api('GET', '/api/wol/devices', { token });
  check('WOL empty devices shape', r.status === 200 && r.json?.ret === 0 && r.json?.list === null &&
    r.json?.groupRevision === 0 && r.json?.groups?.[0]?.Key === 'default' && 'lastLogs' in r.json, r.text.slice(0, 200));
  r = await api('GET', '/api/wol/devices_lite', { token });
  check('WOL devices_lite empty shape', r.json?.ret === 0 && r.json?.list === null, r.text);
  r = await api('GET', '/api/wol/service/configure', { token });
  check('WOL service configure defaults', r.json?.ret === 0 && r.json?.configure?.Server?.Token &&
    'Enable' in (r.json?.configure?.Client || {}) && r.json?.serviceStatus === -1 && 'ClientState' in r.json, r.text.slice(0, 300));
  r = await api('GET', '/api/wol/service/getipv4interface', { token });
  const ifaces = r.json?.list || [];
  check('WOL getipv4interface metadata shape', r.json?.ret === 0 && Array.isArray(ifaces) &&
    ifaces.length > 0 && !!ifaces[0].NetInterfaceName && Array.isArray(ifaces[0].AddressList) &&
    /^(\d+\.){3}\d+$/.test(ifaces[0].AddressList[0].IP || '') &&
    /^(\d+\.){3}\d+$/.test(ifaces[0].AddressList[0].BroadcastIP || ''), JSON.stringify(ifaces).slice(0, 200));
  r = await api('GET', '/api/wol/client/state', { token });
  check('WOL client state default', r.json?.ret === 0 && r.json?.enabled === false && 'state' in r.json, r.text);
  r = await api('GET', '/api/wol/logs?page=1&pageSize=10', { token });
  check('WOL logs empty shape', r.json?.ret === 0 && r.json?.total === 0 && r.json?.logs === null && r.json?.hasMore === false, r.text);
  r = await api('GET', '/api/wol/lastlogs', { token });
  check('WOL lastlogs empty shape', r.json?.ret === 0 && r.json?.lastLogs === null, r.text);
  r = await api('GET', '/api/wol/management', { token });
  check('WOL management empty shape', r.json?.ret === 0 && r.json?.connections === null && Array.isArray(r.json?.groups) &&
    r.json?.references && typeof r.json.references === 'object' && r.json?.webTerminalAvailable === true, r.text.slice(0, 300));
  r = await api('GET', '/api/wol/groups', { token });
  check('WOL GET groups 404 like official', r.status === 404 && r.text.includes('Are you ok'), r.status + ' ' + r.text);

  const newDevice = {
    Key: '', GroupKey: 'default', DeviceName: 'E2E NAS', MacList: ['AA:BB:CC:DD:EE:FF'],
    BroadcastIPs: ['127.0.0.1'], ProbeTargets: [], ProbeIntervalSeconds: 15, ProbeFailureThreshold: 3,
    Port: WOL_UDP, Relay: true, Repeat: 3,
  };
  r = await api('POST', '/api/wol/device', { token, body: newDevice });
  check('WOL POST device ret0', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/wol/devices', { token });
  const dev = r.json?.list?.[0];
  check('WOL device defaults + computed state', r.json?.list?.length === 1 && /^[A-Za-z0-9]{8}$/.test(dev?.Key || '') &&
    dev.DeviceName === 'E2E NAS' && dev.Port === WOL_UDP && dev.Repeat === 3 && dev.GroupKey === 'default' &&
    dev.SSHShutdown?.Port === 22 && dev.State === 'Unknown' && dev.CanWakeup === true && dev.CanShutdown === false &&
    dev.Probe?.Enabled === false && dev.DianDengClientState === 'NotSet' && dev.UpdateTime > 0, JSON.stringify(dev).slice(0, 240));
  check('WOL groupRevision bumped on create', r.json?.groupRevision === 1, String(r.json?.groupRevision));
  const devKey = dev.Key;
  wolPackets.length = 0;
  r = await api('GET', `/api/wol/device/wakeup?key=${encodeURIComponent(devKey)}`, { token });
  await sleep(250);
  const mac = Buffer.from([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
  const expectedMagic = Buffer.concat([Buffer.alloc(6, 0xff), ...Array(16).fill(mac)]);
  check('WOL wakeup endpoint succeeds', r.status === 200 && r.json?.ret === 0, r.text);
  check('WOL wakeup sends Repeat magic packets', wolPackets.length === 3, `got ${wolPackets.length}`);
  check('WOL magic packet is 102-byte layout', wolPackets.length > 0 && wolPackets.every(p => p.length === 102 && p.equals(expectedMagic)), JSON.stringify(wolPackets.map(p => p.length)));
  r = await api('GET', '/api/wol/device/wakeup?key=nope', { token });
  check('WOL wakeup unknown key ret1', r.json?.ret === 1 && r.json?.msg === 'ItemNotFoundForKey nope', r.text);
  r = await api('GET', '/api/wol/logs?page=1&pageSize=10', { token });
  check('WOL wakeup writes log', r.json?.ret === 0 && r.json?.total >= 1 && r.json?.logs?.[0]?.Action === 'wakeup', JSON.stringify(r.json).slice(0, 300));
  r = await api('GET', '/api/wol/lastlogs', { token });
  check('WOL lastlogs returns recent entries', r.json?.ret === 0 && Array.isArray(r.json?.lastLogs) && r.json.lastLogs.length >= 1);
  r = await api('GET', '/api/wol/devices', { token });
  check('WOL devices lastLogs present', r.json?.lastLogs !== null);

  r = await api('PUT', '/api/wol/groups', { token, body: { Revision: 1, Groups: [
    { Key: 'default', Name: '', Collapsed: false }, { Key: 'living', Name: '客厅', Collapsed: false },
  ] } });
  check('WOL groups PUT ret0', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/wol/devices', { token });
  check('WOL groups persisted + revision bumped', r.json?.groups?.length === 2 &&
    r.json.groups.some(g => g.Key === 'living' && g.Name === '客厅') && r.json?.groupRevision === 2, JSON.stringify(r.json?.groups));
  r = await api('PATCH', '/api/wol/group/collapsed', { token, body: { Key: 'living', Collapsed: true } });
  check('WOL collapsed PATCH ret0', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/wol/devices', { token });
  check('WOL collapsed persisted', r.json?.groups?.find(g => g.Key === 'living')?.Collapsed === true);
  r = await api('PUT', '/api/wol/device', { token, body: { ...dev, DeviceName: 'E2E NAS 2', GroupKey: 'living' } });
  check('WOL PUT device edit ret0', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/wol/devices', { token });
  check('WOL device edit reflected', r.json?.list?.[0]?.DeviceName === 'E2E NAS 2' && r.json?.list?.[0]?.GroupKey === 'living');
  const revBeforeLayout = r.json.groupRevision;
  r = await api('PUT', '/api/wol/layout', { token, body: {
    Revision: revBeforeLayout, Groups: ['living', 'default'], Devices: [{ Key: devKey, GroupKey: 'default' }],
  } });
  check('WOL layout PUT ret0', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/wol/devices', { token });
  check('WOL layout applied', r.json?.groups?.[0]?.Key === 'living' && r.json?.list?.[0]?.GroupKey === 'default');
  r = await api('PUT', '/api/wol/layout', { token, body: { Revision: 999999, Groups: ['default'], Devices: [] } });
  check('WOL stale layout rejected', r.json?.ret === 1 && r.json?.msg === 'WOLLayoutChanged', r.text);
  r = await api('GET', '/api/wol/devices', { token });
  const devNow = r.json.list[0];
  r = await api('PUT', '/api/wol/deviceorderadjustment', { token, rawBody: '[]' });
  check('WOL deviceorderadjustment works', r.json?.ret === 0, r.text);
  r = await api('PUT', '/api/wol/deviceorderadjustment', { token, rawBody: JSON.stringify(['nope']) });
  check('WOL deviceorderadjustment unknown key ret2', r.json?.ret === 2, r.text);

  r = await api('POST', `/api/wol/device/shutdown?key=${encodeURIComponent(devKey)}`, { token });
  check('WOL shutdown without SSH config ret1', r.json?.ret === 1 && r.json?.msg === 'SSHConfigInvalid', r.text);
  r = await api('POST', '/api/wol/ssh/test', { token, body: {} });
  check('WOL SSH test validates config', r.json?.ret === 1 && r.json?.msg === 'SSHConfigInvalid', r.text);
  r = await api('PUT', '/api/wol/ssh/connection', { token, body: {
    ID: 'ssh-e2e-1', Name: 'Test SSH', Host: '127.0.0.1', Port: 1, Username: 'root',
    AuthMode: 'password', Password: 'secret', Command: 'poweroff', TimeoutSeconds: 2,
  } });
  check('WOL PUT SSH connection ret0', r.json?.ret === 0 && r.json?.ID === 'ssh-e2e-1', r.text);
  await api('PUT', '/api/wol/device', { token, body: { ...devNow, SSHWake: { ConnectionID: 'ssh-e2e-1', Command: '' } } });
  r = await api('GET', '/api/wol/management', { token });
  const mgmtConn = r.json?.connections?.find(c => c.ID === 'ssh-e2e-1');
  check('WOL management redacts SSH secrets', !!mgmtConn && mgmtConn.Name === 'Test SSH' &&
    !('Password' in mgmtConn) && !('PrivateKey' in mgmtConn) && mgmtConn.HasPassword === true, JSON.stringify(mgmtConn));
  check('WOL management reports references', Array.isArray(r.json?.references?.['ssh-e2e-1']) &&
    r.json.references['ssh-e2e-1'].some(x => x.DeviceKey === devKey && x.Action === 'wakeup'), JSON.stringify(r.json?.references));
  r = await api('POST', '/api/wol/ssh/test', { token, body: { Host: '127.0.0.1', Port: 1, Username: 'root', AuthMode: 'password', Password: 'x', TimeoutSeconds: 1 } });
  check('WOL SSH test connection failure reports error', r.json?.ret === 1 && typeof r.json?.msg === 'string', r.text);
  r = await api('PUT', '/api/wol/ssh/connection', { token, body: { ID: 'bad-fp', Host: '127.0.0.1', Port: 22, Username: 'root', AuthMode: 'password', Password: 'x', HostKeyFingerprint: 'bad' } });
  check('WOL invalid host key fingerprint rejected', r.json?.ret === 1 && r.json?.msg === 'SSHHostKeyInvalid', r.text);
  r = await api('PUT', '/api/wol/ssh/connection', { token, body: { ID: 'bad-key', Host: '127.0.0.1', Port: 22, Username: 'root', AuthMode: 'privatekey', PrivateKey: 'not-a-key' } });
  check('WOL invalid private key rejected', r.json?.ret === 1 && r.json?.msg === 'SSHPrivateKeyInvalid', r.text);

  r = await api('POST', '/api/wol/webhooktest', { token, body: {
    WebhookURL: `http://127.0.0.1:${hookPort}/wolhook`, WebhookMethod: 'POST',
    WebhookHeaders: ['X-Test: yes'], WebhookRequestBody: 'hello',
  } });
  check('WOL webhooktest real request', r.json?.ret === 0 && r.json?.Response === 'POST:yes:hello', JSON.stringify(r.json));
  r = await api('POST', '/api/wol/webhooktest', { token, body: { WebhookURL: 'http://127.0.0.1:1/', WebhookMethod: 'GET' } });
  check('WOL webhooktest failure ret0', r.json?.ret === 0 && String(r.json?.msg).includes('NetworkCallApiFailure'), r.text);

  r = await api('GET', '/api/wol/service/configure', { token });
  const wconf = r.json.configure;
  wconf.Client.Enable = true; wconf.Client.PowerOffCMD = 'poweroff'; wconf.Client.Repeat = 4;
  wconf.Server.Token = 'tok-e2e-42'; wconf.Server.Enable = true;
  r = await api('PUT', '/api/wol/service/configure', { token, body: wconf });
  check('WOL service configure PUT ret0', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/wol/service/configure', { token });
  check('WOL service configure persisted', r.json?.configure?.Client?.Enable === true && r.json?.configure?.Client?.Repeat === 4 &&
    r.json?.configure?.Server?.Token === 'tok-e2e-42' && r.json?.configure?.Server?.Enable === true);
  r = await api('GET', '/api/wol/client/state', { token });
  check('WOL client state enabled disconnected', r.json?.enabled === true && r.json?.state === 'disconnected');
  r = await api('GET', '/api/wol/quickcontrol', { token });
  check('WOL quickcontrol unsupported shape', r.status === 404 && r.json?.code === 'unsupported' && r.json?.ret === 1, r.status + ' ' + r.text);

  // Unknown routes (regression).
  r = await api('GET', '/api/portforwardsx', { token });
  check('PF unknown route 404', r.status === 404 && r.text === 'Are you ok？', r.status + ' ' + r.text);
  r = await api('GET', '/api/stunrulex', { token });
  check('STUN unknown route 404', r.status === 404 && r.text === 'Are you ok？', r.status + ' ' + r.text);

  r = await api('GET', '/api/portforwards', { token });
  check('PF pre-restart rule count/list', (r.json?.list || []).some(x => x.Key === keyA) && (r.json?.list || []).some(x => x.Key === keyB) && (r.json?.list || []).some(x => x.Key === keyP), JSON.stringify((r.json?.list || []).map(x => [x.Name, x.Key])));
  r = await api('GET', '/api/stunrulelist', { token });
  check('STUN pre-restart rule count/list', (r.json?.list || []).some(x => x.Key === stunKeyA) && (r.json?.list || []).some(x => x.Key === stunKeyB), JSON.stringify((r.json?.list || []).map(x => [x.Name, x.Key])));

  // ===================== Restart persistence =====================
  await stop();
  for (const rel of ['lucky_portforward.lkcf', 'lucky_stun.lkcf', 'lucky_wol.lkcf']) {
    const p = path.join(dataDir, rel);
    const buf = fs.existsSync(p) ? fs.readFileSync(p) : Buffer.alloc(0);
    check(`LKCF v2 encrypted file ${rel}`, fs.existsSync(p) && buf.subarray(0, 4).toString() === 'LKCF' && buf.length > 16, `${buf.length}`);
  }
  check('WOL LKCF does not store plaintext device name', !fs.readFileSync(path.join(dataDir, 'lucky_wol.lkcf')).includes(Buffer.from('E2E NAS')));
  await start();
  token = await login();
  r = await api('GET', '/api/portforward/configure', { token });
  check('PF configure survives restart', JSON.stringify(r.json?.configure) === JSON.stringify(DEFAULT_CFG), r.text);
  r = await api('GET', '/api/portforwards', { token });
  const persisted = r.json?.list || [];
  check('PF rules persisted + running', persisted.some(x => x.Key === keyA && x.RuntimeStatus === 'running') &&
    persisted.some(x => x.Key === keyB && x.RuntimeStatus === 'running') &&
    persisted.some(x => x.Key === keyP && x.RuntimeStatus === 'running'), JSON.stringify(persisted.map(x => [x.Name, x.RuntimeStatus])));
  await sleep(120);
  out = await tcpEcho(PERSIST_TCP_LISTEN, 'persisted');
  check('PF persisted rule forwards after restart', out === 'ECHO:persisted', JSON.stringify(out));
  out = await udpEcho(UDP_LISTEN, 'persisted-udp');
  check('PF persisted UDP forwards after restart', out === 'UECHO:persisted-udp', JSON.stringify(out));
  r = await api('GET', `/api/portforward/${keyA}/logs?page=1&pageSize=10`, { token });
  check('PF logs reset + fresh startup after restart', r.json?.total >= 1 &&
    (r.json?.logs || []).some(l => l.LogContent === `转发服务已启动：tcp@127.0.0.1:${TCP_LISTEN} ===> [127.0.0.1]:${TCP_TARGET}`), JSON.stringify(r.json?.logs || null).slice(0, 300));
  r = await api('GET', '/api/stun/configure', { token });
  check('STUN configure survives restart', r.json?.configure?.GlobalStunServerList?.[0] === `127.0.0.1:${STUN_PORT}` && r.json?.configure?.RetryCount === 2, r.text.slice(0, 300));
  r = await api('GET', '/api/stunrulelist', { token });
  const persistedA = (r.json?.list || []).find(x => x.Key === stunKeyA);
  check('STUN rules persisted after restart', persistedA?.Name === 'STUN TCP v2' && (r.json?.list || []).some(x => x.Key === stunKeyB), JSON.stringify(r.json?.list?.map(x => [x.Name, x.Key])));
  await sleep(700);
  r = await api('GET', '/api/stunrulelist', { token });
  check('STUN public addr re-discovered after restart', (r.json?.list || []).find(x => x.Key === stunKeyA)?.PublicAddr === '198.51.100.10:45678', JSON.stringify(r.json?.list?.map(x => [x.Key, x.PublicAddr])));
  out = await tcpEcho(STUN_TCP_LISTEN, 'persisted');
  check('STUN persisted TCP forwards after restart', out === 'ECHO:persisted', JSON.stringify(out));
  r = await api('GET', `/api/stun/${stunKeyA}/logs?page=1&pageSize=20`, { token });
  check('STUN logs reset + startup after restart', r.json?.total >= 2 && (r.json?.logs || []).some(l => l.LogContent.includes('ForwardingServiceEnabled')), JSON.stringify(r.json?.logs).slice(0, 300));
  r = await api('GET', '/api/wol/devices', { token });
  check('WOL devices/groups survive restart', r.json?.list?.[0]?.DeviceName === 'E2E NAS 2' &&
    r.json?.groups?.length === 2 && r.json?.list?.length === 1, JSON.stringify(r.json).slice(0, 200));
  r = await api('GET', '/api/wol/service/configure', { token });
  check('WOL service survives restart', r.json?.configure?.Client?.Enable === true && r.json?.configure?.Server?.Token === 'tok-e2e-42');
  r = await api('GET', '/api/wol/management', { token });
  check('WOL SSH connections survive restart', r.json?.connections?.some(c => c.ID === 'ssh-e2e-1'));

  // Delete cleanup
  r = await api('DELETE', `/api/wol/device?key=${encodeURIComponent(devKey)}`, { token });
  check('WOL DELETE device ret0', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/wol/devices', { token });
  check('WOL device removed', r.json?.list === null && r.json?.groups?.length === 2);
  r = await api('DELETE', '/api/wol/ssh/connection?id=ssh-e2e-1', { token });
  check('WOL DELETE SSH connection ret0', r.json?.ret === 0, r.text);
} catch (e) {
  failed++;
  failures.push('fatal: ' + (e?.stack || e));
  console.error('FATAL', e);
  await stop();
} finally {
  await stop();
  for (const s of blackholeSockets) { try { s.destroy(); } catch {} }
  try { tcpEchoServer.close(); } catch {}
  try { udpEchoServer.close(); } catch {}
  try { stunTCP.close(); } catch {}
  try { stunUDP.close(); } catch {}
  try { blackhole.close(); } catch {}
  try { hookServer.close(); } catch {}
  try { wolSock.close(); } catch {}
  console.log(`\n${passed} passed, ${failed} failed`);
  if (failures.length) console.log('Failures:\n' + failures.join('\n'));
  process.exit(failed ? 1 : 0);
}
