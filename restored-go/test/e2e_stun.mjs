// Dedicated restored-go G6 STUN E2E (API + real STUN discovery + TCP/UDP forwarding).
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import dgram from 'node:dgram';
import os from 'node:os';
import path from 'node:path';

const ROOT = path.resolve(import.meta.dirname, '..');
const BIN = process.env.RESTORED_GO_BIN || path.join(ROOT, 'bin/lucky-restored');
const WEB = process.env.RESTORED_GO_WEB || '/workspace/lucky-official/site';
const HTTP_PORT = Number(process.env.E2E_PORT || 19001);
const HTTPS_PORT = HTTP_PORT + 1;
const PASSWORD = 'e2e-pass-123';
const BASE = `http://127.0.0.1:${HTTP_PORT}`;
const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'restored-go-stun-'));
const dataDir = path.join(tmpRoot, 'data');
let proc = null, serverLog = '', passed = 0, failed = 0;
const failures = [];
function check(name, cond, extra = '') {
  if (cond) { passed++; console.log(`  ok  ${name}`); }
  else { failed++; failures.push(`${name}${extra ? ': ' + extra : ''}`); console.log(`FAIL  ${name}${extra ? ': ' + extra : ''}`); }
}
const sleep = ms => new Promise(r => setTimeout(r, ms));
async function start() {
  proc = spawn(BIN, ['-port', String(HTTP_PORT), '-https-port', String(HTTPS_PORT), '-cd', dataDir, '-web', WEB], {
    cwd: ROOT, env: { ...process.env, LUCKY_ADMIN_PASSWORD: PASSWORD }, stdio: ['ignore', 'pipe', 'pipe'],
  });
  proc.stdout.on('data', d => serverLog += d);
  proc.stderr.on('data', d => serverLog += d);
  const startAt = Date.now();
  while (Date.now() - startAt < 15000) {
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
// --- fake STUN server (TCP + UDP on 28990) ---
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
  stunSeen.push({ proto, len: buf.length, type: buf.readUInt16BE(0), cookie: buf.readUInt32BE(4).toString(16) });
  if (buf.length >= 20 && buf.readUInt16BE(0) === 0x0001) reply(stunBindingResponse(buf));
}
const stunTCP = net.createServer(sock => sock.on('data', d => handleStunReq(d, 'tcp', m => { try { sock.write(m); } catch {} })));
const stunUDP = dgram.createSocket('udp4');
stunUDP.on('message', (m, ri) => handleStunReq(m, 'udp', out => stunUDP.send(out, ri.port, ri.address)));
// --- blackhole TCP (accepts, never answers) for timeout log ---
const blackholeSockets = [];
const blackhole = net.createServer(sock => { blackholeSockets.push(sock); sock.on('error', () => {}); });
// --- TCP/UDP echo targets ---
const tcpEchoServer = net.createServer(sock => sock.on('data', d => sock.write(Buffer.concat([Buffer.from('ECHO:'), d]))));
const udpEchoServer = dgram.createSocket('udp4');
udpEchoServer.on('message', (msg, rinfo) => udpEchoServer.send(Buffer.concat([Buffer.from('UECHO:'), msg]), rinfo.port, rinfo.address));
// --- webhook receiver + test server ---
let hookHits = [];
const hookServer = http.createServer((req, res) => {
  let body = ''; req.on('data', d => body += d);
  req.on('end', () => { hookHits.push({ url: req.url, method: req.method, header: req.headers['x-test'], body }); res.end('HOOK:' + body); });
});
let token;
const keys = {};
function rule(name, stunType, listenPort, targetPort, extra = {}) {
  return {
    Name: name, Enable: true, StunType: stunType, StunListenType: 'ip', ListenIP: '127.0.0.1',
    ListenPort: listenPort, TargetAddressList: ['127.0.0.1'], TargetPort: targetPort,
    StunServerList: ['127.0.0.1:28990'], StunTimeout: 500, StunHeartbeatInterval: 1000, StunRetryInterval: 500,
    DisablePortForward: false, LogLevel: 4, AccessLogMaxNum: 100,
    Options: { SingleProxyMaxTCPConnections: 32, SingleProxyMaxUDPReadTargetDatagoroutineCount: 8, UDPSessionTimeout: 5000, UDPPacketSize: 1500, DisableSelfForwardingCheck: true },
    ...extra,
  };
}
try {
  await new Promise(r => tcpEchoServer.listen(28981, '127.0.0.1', r));
  await new Promise(r => udpEchoServer.bind(28983, '127.0.0.1', r));
  await new Promise(r => stunTCP.listen(28990, '127.0.0.1', r));
  await new Promise(r => stunUDP.bind(28990, '127.0.0.1', r));
  await new Promise(r => blackhole.listen(28991, '127.0.0.1', r));
  await new Promise(r => hookServer.listen(28992, '127.0.0.1', r));
  await start();
  token = await login();

  // 1. auth + configure defaults + empty lists
  let r = await api('GET', '/api/stunrulelist');
  check('stun API requires auth', r.json?.ret === -1, r.text);
  r = await api('GET', '/api/stun/configure', { token });
  check('configure default shape', r.json?.ret === 0 && r.json?.configure?.EnableModule === true && r.json?.configure?.ConfVer === 1 &&
    r.json?.configure?.WebhookEnable === false && r.json?.configure?.WebhookOnlyAddrChange === false &&
    r.json?.configure?.WebhookHeaders === null && r.json?.configure?.WebhookSuccessContent === null &&
    Array.isArray(r.json?.configure?.GlobalStunServerList) && r.json.configure.GlobalStunServerList.length > 50 &&
    r.json.configure.GlobalStunServerList[0] === 'stun.sipnet.com:3478', r.text.slice(0, 400));
  const origCfg = r.json.configure;
  r = await api('GET', '/api/stunrulelist', { token });
  check('empty list shape', r.json?.ret === 0 && r.json?.ModuleEnable === true && r.json?.groupError === '' &&
    /^[0-9a-f]{64}$/.test(r.json?.groupRevision || '') && r.json?.list === null &&
    JSON.stringify(r.json?.statistics) === '{}' && r.json?.groups?.length === 1 && r.json.groups[0].Key === 'default', r.text);
  const emptyRev = r.json.groupRevision;
  r = await api('GET', '/api/stunrulelist_lite', { token });
  check('lite empty shape', r.json?.ret === 0 && r.json?.ModuleEnable === true && r.json?.list === null, r.text);

  // 2. error surfaces
  r = await api('GET', '/api/stun/missing', { token });
  check('detail missing ret1', r.json?.ret === 1 && r.json?.msg === 'ItemNotFoundForKey missing', r.text);
  r = await api('GET', '/api/stun/missing/logs?page=1&pageSize=10', { token });
  check('logs missing ret1', r.json?.ret === 1 && r.json?.msg === 'ItemNotFoundForKey missing', r.text);
  r = await api('GET', '/api/stunrule/enable?key=missing&enable=true', { token });
  check('enable missing exact msg', r.json?.ret === 1 && r.json?.msg === '开关穿透规则出错:ItemNotFoundForKey missing', r.text);
  r = await api('DELETE', '/api/stunrule?key=missing', { token });
  check('delete missing ret1', r.json?.ret === 1 && r.json?.msg === 'ItemNotFoundForKey missing', r.text);
  r = await api('PUT', '/api/stun/ruleorderadjustment', { token, rawBody: '["a"]' });
  check('ruleorderadjustment length mismatch ret2', r.json?.ret === 2 && r.json?.msg === 'IllegalOperation 002 [0:1]', r.text);
  r = await api('PUT', '/api/stun/ruleorderadjustment', { token, body: { a: 1 } });
  check('ruleorderadjustment object HTTP 400 ret1', r.status === 400 && r.json?.ret === 1, r.status + ' ' + r.text);
  r = await api('GET', '/api/stun/ruleorderadjustment', { token });
  check('GET ruleorderadjustment detail fallback', r.json?.ret === 1 && r.json?.msg === 'ItemNotFoundForKey ruleorderadjustment', r.text);

  // 3. rule validation
  const base = rule('V', 'tcp4', 0, 28981, { DisablePortForward: true });
  r = await api('POST', '/api/stunrule', { token, body: { ...base, Name: '' } });
  check('empty name error', r.json?.ret === 1 && r.json?.msg === '规则名称不能为空', r.text);
  r = await api('POST', '/api/stunrule', { token, body: { ...base, Name: 'V', StunListenType: 'bad' } });
  check('invalid StunListenType error', r.json?.ret === 1 && r.json?.msg === '不支持的穿透通道方式[bad]', r.text);
  r = await api('POST', '/api/stunrule', { token, body: { ...base, Name: 'V', StunListenType: 'networkInterface', SpecifyNetworkInterface: '' } });
  check('network interface empty error', r.json?.ret === 1 && r.json?.msg === '指定网卡不能为空', r.text);
  r = await api('POST', '/api/stunrule', { token, body: { ...base, Name: 'V', StunListenType: 'networkInterface', SpecifyNetworkInterface: 'lo' } });
  check('network interface lo error', r.json?.ret === 1 && /^指定网卡\[lo\]的 IP 匹配规则\[.*\]没有选出可用的 IPv4 地址$/.test(r.json?.msg || ''), r.text);
  r = await api('POST', '/api/stunrule', { token, body: { ...base, Name: 'V', UPnP: true, NatPMP: true } });
  check('UPnP + NAT-PMP conflict error', r.json?.ret === 1 && r.json?.msg === 'UPnP 和 NAT-PMP 不能同时启用', r.text);
  r = await api('PUT', '/api/stunrule', { token, body: { ...base, Name: 'NopeValid', Key: 'nope' } });
  check('update missing key ret4', r.json?.ret === 4 && r.json?.msg === 'ItemNotFoundForKey nope', r.text);

  // 4. add TCP STUN rule + fake STUN discovery + real forwarding
  r = await api('POST', '/api/stunrule', { token, body: rule('STUN TCP', 'tcp4', 28980, 28981) });
  const keyA = r.json?.key; keys.A = keyA;
  check('add TCP STUN rule returns key + logSettingsExpected memoryMaxEntries', r.json?.ret === 0 && typeof keyA === 'string' && keyA.length === 16 &&
    r.json?.logSettingsExpected?.localEnabled === false && r.json?.logSettingsExpected?.memoryMaxEntries === 100 &&
    r.json?.logSettingsExpected?.status === 'active', r.text);
  r = await api('POST', '/api/stunrule', { token, body: rule('STUN TCP', 'tcp4', 28985, 28981) });
  check('duplicate rule name RuleNameExists ret4', r.json?.ret === 4 && r.json?.msg === 'RuleNameExists', r.text);
  // normalization rule (options omitted, DisablePortForward true, unique name)
  r = await api('POST', '/api/stunrule', { token, body: { Name: 'Defaults Rule', Enable: false, StunType: 'tcp4', StunListenType: 'ip', ListenIP: '', ListenPort: 0, DisablePortForward: true } });
  const keyDefaults = r.json?.key; keys.defaults = keyDefaults;
  r = await api('POST', '/api/stunrule', { token, body: { ...base, Name: 'Defaults Rule', StunListenType: 'ip' } });
  check('defaults duplicate check', r.json?.ret === 4 && r.json?.msg === 'RuleNameExists', r.text);
  r = await api('GET', '/api/stun/' + keyDefaults, { token });
  check('detail options defaults', r.json?.ret === 0 && r.json?.rule?.Options?.UDPPacketSize === 1500 &&
    r.json?.rule?.Options?.SecurityGroupAccessMode === 'disabled' && r.json?.rule?.StunServerList === null &&
    r.json?.rule?.TargetAddressList === null && r.json?.rule?.Options?.UDPSessionTimeout === 0 &&
    r.json?.rule?.LogLevel === 0 && r.json?.rule?.AccessLogMaxNum === 0 && r.json?.rule?.CallScript === false, JSON.stringify(r.json));
  await api('DELETE', '/api/stunrule?key=' + keyDefaults, { token });

  await sleep(900);
  r = await api('GET', '/api/stunrulelist', { token });
  const itemA = (r.json?.list || []).find(x => x.Key === keyA);
  check('list rule shape', itemA && itemA.GroupKey === 'default' && itemA.Key === keyA && itemA.Name === 'STUN TCP' &&
    itemA.StunType === 'tcp4' && itemA.Enable === true && itemA.DisablePortForward === false &&
    itemA.LastLogs === null && itemA.StunLocalAddr === '127.0.0.1:28980' && itemA.StunLocalPort === '28980' &&
    JSON.stringify(itemA.TargetAddrList) === '["127.0.0.1:28981"]' &&
    itemA.PublicAddr === '198.51.100.10:45678' && typeof itemA.PublicAddrInfo === 'string' &&
    itemA.WebhookEnable === false && itemA.GlobalWebhook === false &&
    itemA.Options.SingleProxyMaxTCPConnections === 32 && itemA.Options.UDPPacketSize === 1500 &&
    itemA.Options.SecurityGroupAccessMode === 'disabled', JSON.stringify(itemA));
  check('public history populated', Array.isArray(itemA?.PublicAddrHistroy) && itemA.PublicAddrHistroy.length >= 1, JSON.stringify(itemA?.PublicAddrHistroy));
  check('statistics shape + forwarding active', r.json.statistics?.[keyA] &&
    typeof r.json.statistics[keyA].TrafficIn === 'number' && r.json.statistics[keyA].SpeedReady === false &&
    r.json.statistics[keyA].ForwardingActive === true && r.json.statistics[keyA].DownloadBytesPerSecond === 0, JSON.stringify(r.json.statistics?.[keyA]));
  check('groupRevision changed', r.json.groupRevision !== emptyRev);
  r = await api('GET', '/api/stun/' + keyA, { token });
  const d = r.json?.rule;
  check('detail rule shape', r.json?.ret === 0 && d.Name === 'STUN TCP' && d.Key === keyA && d.Enable === true &&
    d.DiaglogShowMode === '' && d.StunType === 'tcp4' && d.UseGlobalStunServerList === false &&
    JSON.stringify(d.StunServerList) === '["127.0.0.1:28990"]' && d.StunListenType === 'ip' &&
    d.ListenIP === '127.0.0.1' && d.ListenPort === 28980 && d.DisablePortForward === false &&
    JSON.stringify(d.TargetAddressList) === '["127.0.0.1"]' && d.TargetPort === 28981 &&
    d.StunHeartbeatInterval === 1000 && d.StunTimeout === 500 && d.StunRetryInterval === 500 &&
    d.LogLevel === 4 && d.AccessLogMaxNum === 100 && d.WebListShowLastLogMaxCount === 0 &&
    d.CallScript === false && d.CallScriptContent === '' && d.WebhookHeaders === null && d.WebhookSuccessContent === null, JSON.stringify(d));
  r = await api('GET', '/api/stunrulelist_lite', { token });
  check('lite list Name+Key', r.json?.ret === 0 && r.json?.list?.some(x => x.Key === keyA && x.Name === 'STUN TCP' && Object.keys(x).length === 2), r.text);

  // fake STUN saw TCP binding requests with magic cookie
  check('fake STUN server received TCP binding requests', stunSeen.some(x => x.proto === 'tcp' && x.len === 20 && x.type === 0x0001 && x.cookie === '2112a442'), JSON.stringify(stunSeen));
  // real forwarding
  let out = await tcpEcho(28980, 'hello-stun');
  check('TCP STUN forwarding echoes payload', out === 'ECHO:hello-stun', JSON.stringify(out));
  await sleep(200);
  r = await api('GET', '/api/stunrulelist', { token });
  check('TCP stats record traffic', r.json?.statistics?.[keyA]?.TrafficIn > 0 && r.json?.statistics?.[keyA]?.TrafficOut > 0, JSON.stringify(r.json.statistics?.[keyA]));
  r = await api('GET', `/api/stun/${keyA}/logs?page=1&pageSize=50`, { token });
  let logs = r.json?.logs || [];
  check('logs include STUN server + forwarding enabled + public addr + access', r.json?.ret === 0 && r.json?.accessDecision === 'all' &&
    logs.some(l => l.LogContent === '当前 STUN 服务器：127.0.0.1:28990' && l.Level === 'info') &&
    logs.some(l => l.LogContent === 'ForwardingServiceEnabled [tcp4@127.0.0.1:28980 ===> [127.0.0.1]:28981]' && l.Level === 'info') &&
    logs.some(l => l.LogContent === 'STUN 公网地址更新：198.51.100.10:45678' && l.Level === 'info') &&
    logs.some(l => l.Level === 'info' && l.LogContent.startsWith('tcp@127.0.0.1:28980 的客户端')), JSON.stringify(logs).slice(0, 900));
  r = await api('GET', `/api/stun/${keyA}/logs?page=1&pageSize=50&accessDecision=allowed`, { token });
  check('allowed filter', r.json?.ret === 0 && r.json?.total >= 1 && (r.json.logs || []).every(l => !l.Level || l.LogContent.includes('的客户端') || l.LogContent.includes('STUN') || l.LogContent.includes('Forwarding')), r.text.slice(0, 500));
  r = await api('GET', `/api/stun/${keyA}/logs?page=1&pageSize=50&accessDecision=blocked`, { token });
  check('blocked filter empty', r.json?.ret === 0 && r.json?.total === 0 && r.json?.logs === null, r.text);
  r = await api('GET', `/api/stun/${keyA}/logs?page=1&pageSize=50&accessDecision=bogus`, { token });
  check('invalid accessDecision ret1', r.json?.ret === 1 && r.json?.msg === 'invalid accessDecision', r.text);

  // 5. UDP STUN rule with UDP discovery + forwarding
  r = await api('POST', '/api/stunrule', { token, body: rule('STUN UDP', 'udp4', 28982, 28983, { Options: { SingleProxyMaxUDPReadTargetDatagoroutineCount: 8, UDPSessionTimeout: 5000, UDPPacketSize: 1500 } }) });
  const keyB = r.json?.key; keys.B = keyB;
  check('add UDP STUN rule', r.json?.ret === 0 && typeof keyB === 'string' && keyB.length === 16, r.text);
  await sleep(800);
  check('fake STUN server received UDP binding requests', stunSeen.some(x => x.proto === 'udp' && x.type === 0x0001 && x.cookie === '2112a442'), JSON.stringify(stunSeen.slice(-5)));
  out = await udpEcho(28982, 'hello-udp-stun');
  check('UDP STUN forwarding echoes payload', out === 'UECHO:hello-udp-stun', JSON.stringify(out));
  await sleep(150);
  r = await api('GET', '/api/stunrulelist', { token });
  check('UDP rule public addr + stats', r.json?.list?.find(x => x.Key === keyB)?.PublicAddr === '198.51.100.10:45678' &&
    r.json?.statistics?.[keyB]?.TrafficIn > 0 && r.json?.statistics?.[keyB]?.TrafficOut > 0, JSON.stringify(r.json?.statistics?.[keyB]));

  // 6. STUN timeout failure log + webhook invocation
  r = await api('POST', '/api/stunrule', { token, body: rule('STUN Timeout', 'tcp4', 0, 28981, { DisablePortForward: true, StunServerList: ['127.0.0.1:28991'], StunTimeout: 200, StunRetryInterval: 300, StunHeartbeatInterval: 1000 }) });
  const keyC = r.json?.key; keys.C = keyC;
  await sleep(700);
  r = await api('GET', `/api/stun/${keyC}/logs?page=1&pageSize=50`, { token });
  check('STUN timeout error log exact', (r.json?.logs || []).some(l => l.Level === 'error' && l.LogContent === 'STUN 公网地址查询失败：stun get publicAddr timeout'), JSON.stringify(r.json?.logs).slice(0, 600));
  const hookBefore = hookHits.length;
  r = await api('POST', '/api/stunrule', { token, body: rule('STUN Webhook', 'tcp4', 0, 28981, { DisablePortForward: true, WebhookEnable: true, WebhookOnlyAddrChange: false, WebhookURL: 'http://127.0.0.1:28992/notify', WebhookMethod: 'POST', WebhookHeaders: ['X-Test: stun'], WebhookRequestBody: '{"addr":"{publicAddr}"}', WebhookSuccessContent: ['HOOK:'], WebhookDisableCallbackSuccessContentCheck: false }) });
  const keyD = r.json?.key; keys.D = keyD;
  await sleep(700);
  check('rule webhook invoked on public addr discovery', hookHits.length > hookBefore &&
    hookHits.some(h => h.url === '/notify' && h.method === 'POST' && h.header === 'stun' && h.body === '{"addr":"198.51.100.10:45678"}'), JSON.stringify(hookHits));
  r = await api('GET', `/api/stun/${keyD}`, { token });
  check('webhook fields in detail', r.json?.rule?.WebhookEnable === true && r.json?.rule?.WebhookURL === 'http://127.0.0.1:28992/notify' &&
    JSON.stringify(r.json?.rule?.WebhookHeaders) === '["X-Test: stun"]' && JSON.stringify(r.json?.rule?.WebhookSuccessContent) === '["HOOK:"]', JSON.stringify(r.json?.rule).slice(0, 500));

  // 7. enable toggle lifecycle
  r = await api('GET', `/api/stunrule/enable?key=${keyA}&enable=false`, { token });
  check('disable rule returns ret0', r.json?.ret === 0 && !('warning' in r.json), r.text);
  await sleep(100);
  out = await tcpEcho(28980, 'off', 600);
  check('disabled rule listener closed', out.startsWith('ERR:'), JSON.stringify(out));
  r = await api('GET', `/api/stunrule/enable?key=${keyA}&enable=true`, { token });
  check('enable rule returns ret0', r.json?.ret === 0, r.text);
  await sleep(700);
  out = await tcpEcho(28980, 'on');
  check('re-enabled rule forwards again', out === 'ECHO:on', JSON.stringify(out));

  // 8. update rule
  r = await api('PUT', '/api/stunrule', { token, body: { ...rule('STUN TCP v2', 'tcp4', 28980, 28981), Key: keyA } });
  check('update rule returns key + ret0', r.json?.ret === 0 && r.json?.key === keyA, r.text);
  r = await api('GET', '/api/stun/' + keyA, { token });
  check('update persisted fields', r.json?.rule?.Name === 'STUN TCP v2' && r.json?.rule?.ListenPort === 28980, JSON.stringify(r.json?.rule).slice(0, 300));
  // duplicate name on update
  r = await api('PUT', '/api/stunrule', { token, body: { ...rule('STUN UDP', 'tcp4', 28980, 28981), Key: keyA } });
  check('update duplicate name ret4', r.json?.ret === 4 && r.json?.msg === 'RuleNameExists', r.text);

  // 9. rule order adjustment
  r = await api('GET', '/api/stunrulelist', { token });
  const keysBefore = (r.json?.list || []).map(x => x.Key);
  const rev = [...keysBefore].reverse();
  r = await api('PUT', '/api/stun/ruleorderadjustment', { token, rawBody: JSON.stringify(rev) });
  check('ruleorderadjustment works', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/stunrulelist', { token });
  check('rule order applied', JSON.stringify((r.json?.list || []).map(x => x.Key)) === JSON.stringify(rev), '');
  r = await api('PUT', '/api/stun/ruleorderadjustment', { token, rawBody: JSON.stringify([keysBefore[0], ...keysBefore.slice(1, -1), 'nope']) });
  check('ruleorderadjustment unknown key ret2', r.json?.ret === 2 && r.json?.msg === 'ItemNotFoundForKey nope', r.text);
  await api('PUT', '/api/stun/ruleorderadjustment', { token, rawBody: JSON.stringify(keysBefore) });

  // 10. webhooktest endpoint
  r = await api('POST', '/api/stunrule/webhooktest?key=missing', { token, body: {} });
  check('webhooktest empty method exact response', r.json?.ret === 0 && r.json?.Response === '' && r.json?.msg === 'UnsupportMethod ', r.text);
  r = await api('POST', '/api/stunrule/webhooktest?key=' + keyA, { token, body: { WebhookURL: 'http://127.0.0.1:28992/test', WebhookMethod: 'POST', WebhookRequestBody: '{"x":1}', WebhookHeaders: ['X-Test: hook'] } });
  check('webhooktest performs HTTP request', r.json?.ret === 0 && r.json?.msg === '' && r.json?.Response === 'HOOK:{"x":1}', r.text);
  check('webhooktest delivered header/body', hookHits.some(h => h.url === '/test' && h.header === 'hook' && h.body === '{"x":1}'), JSON.stringify(hookHits.slice(-2)));
  r = await api('POST', '/api/stunrule/webhooktest?key=missing', { token, body: { WebhookURL: 'http://127.0.0.1:1/x', WebhookMethod: 'GET' } });
  check('webhooktest network failure shape', r.json?.ret === 0 && r.json?.Response === '' && (r.json?.msg || '').startsWith('NetworkCallApiFailure '), r.text);

  // 11. configure PUT + module disable/enable
  const cfg2 = { ...origCfg, GlobalStunServerList: ['127.0.0.1:28990'], RetryCount: 2 };
  r = await api('PUT', '/api/stun/configure', { token, body: cfg2 });
  check('configure PUT returns ret0', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/stun/configure', { token });
  check('configure updated', r.json?.configure?.GlobalStunServerList?.[0] === '127.0.0.1:28990' && r.json?.configure?.RetryCount === 2, r.text.slice(0, 300));
  r = await api('PUT', '/api/stun/configure', { token, body: { ...cfg2, EnableModule: false } });
  r = await api('GET', '/api/stunrulelist', { token });
  check('EnableModule=false ModuleEnable false', r.json?.ModuleEnable === false && r.json?.list?.every(x => x.PublicAddr === '' || x.Key === keyA), r.text.slice(0, 300));
  r = await api('GET', '/api/stunrulelist_lite', { token });
  check('lite ModuleEnable false', r.json?.ModuleEnable === false, r.text);
  out = await tcpEcho(28980, 'disabled', 600);
  check('module disable closes listeners', out.startsWith('ERR:'), JSON.stringify(out));
  await api('PUT', '/api/stun/configure', { token, body: cfg2 });
  await sleep(800);
  out = await tcpEcho(28980, 'back');
  check('module re-enable restores forwarding', out === 'ECHO:back', JSON.stringify(out));

  // 12. delete + persistence
  r = await api('DELETE', `/api/stunrule?key=${keyD}`, { token });
  check('delete rule ret0', r.json?.ret === 0, r.text);
  r = await api('GET', `/api/stun/${keyD}`, { token });
  check('deleted rule detail missing', r.json?.ret === 1 && r.json?.msg === 'ItemNotFoundForKey ' + keyD, r.text);
  await stop();
  await start();
  token = await login();
  r = await api('GET', '/api/stun/configure', { token });
  check('configure persisted across restart', r.json?.configure?.GlobalStunServerList?.[0] === '127.0.0.1:28990' && r.json?.configure?.RetryCount === 2, r.text.slice(0, 300));
  r = await api('GET', '/api/stunrulelist', { token });
  const persistedA = (r.json?.list || []).find(x => x.Key === keyA);
  check('rules persisted + runtime restarted', persistedA?.Name === 'STUN TCP v2' && (r.json?.list || []).some(x => x.Key === keyB), JSON.stringify(r.json?.list?.map(x => [x.Name, x.Key])));
  await sleep(900);
  r = await api('GET', '/api/stunrulelist', { token });
  check('public addr re-discovered after restart', (r.json?.list || []).find(x => x.Key === keyA)?.PublicAddr === '198.51.100.10:45678', JSON.stringify(r.json?.list?.map(x => [x.Key, x.PublicAddr])));
  out = await tcpEcho(28980, 'persisted');
  check('persisted TCP rule forwards after restart', out === 'ECHO:persisted', JSON.stringify(out));
  r = await api('GET', `/api/stun/${keyA}/logs?page=1&pageSize=20`, { token });
  check('logs reset on restart and record startup', r.json?.total >= 2 && (r.json?.logs || []).some(l => l.LogContent.includes('ForwardingServiceEnabled')), JSON.stringify(r.json?.logs).slice(0, 400));

  // 13. unknown route
  r = await api('GET', '/api/stunrulex', { token });
  check('unknown route 404', r.status === 404 && r.text.trim() === 'Are you ok？', r.status + ' ' + r.text);
} catch (e) {
  failed++;
  failures.push('EXCEPTION: ' + (e?.stack || e));
  console.log('EXCEPTION', e?.stack || e);
} finally {
  await stop();
  for (const s of blackholeSockets) { try { s.destroy(); } catch {} }
  try { tcpEchoServer.close(); } catch {}
  try { udpEchoServer.close(); } catch {}
  try { stunTCP.close(); } catch {}
  try { stunUDP.close(); } catch {}
  try { blackhole.close(); } catch {}
  try { hookServer.close(); } catch {}
  console.log(`\n${passed} passed, ${failed} failed`);
  if (failures.length) console.log('Failures:\n' + failures.join('\n'));
  process.exit(failed ? 1 : 0);
}
