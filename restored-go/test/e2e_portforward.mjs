// Dedicated restored-go G5 PortForward E2E (API + real TCP/UDP forwarding).
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import dgram from 'node:dgram';
import os from 'node:os';
import path from 'node:path';

const ROOT = path.resolve(import.meta.dirname, '..');
const BIN = process.env.RESTORED_GO_BIN || path.join(ROOT, 'bin/lucky-restored');
const WEB = process.env.RESTORED_GO_WEB || '/workspace/lucky-official/site';
const HTTP_PORT = Number(process.env.E2E_PORT || 18991);
const HTTPS_PORT = HTTP_PORT + 1;
const PASSWORD = 'e2e-pass-123';
const BASE = `http://127.0.0.1:${HTTP_PORT}`;
const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'restored-go-portforward-'));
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
  return { status: r.status, text, json, headers: r.headers };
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
const tcpEchoServer = net.createServer(sock => { sock.on('data', d => sock.write(Buffer.concat([Buffer.from('ECHO:'), d]))); });
const udpEchoServer = dgram.createSocket('udp4');
udpEchoServer.on('message', (msg, rinfo) => udpEchoServer.send(Buffer.concat([Buffer.from('UECHO:'), msg]), rinfo.port, rinfo.address));
const DEFAULT_CFG = {
  Enable: true, PortForwardsLimit: 128, TCPPortforwardMaxConnections: 1024, UDPReadTargetDataMaxgoroutineCount: 1024,
  Nolimit: false, IPUploadRateLimitEnabled: false, IPUploadRateLimit: 0, IPDownloadRateLimitEnabled: false, IPDownloadRateLimit: 0,
  ConnectionUploadRateLimitEnabled: false, ConnectionUploadRateLimit: 0, ConnectionDownloadRateLimitEnabled: false, ConnectionDownloadRateLimit: 0,
  IPConnectionsLimit: false, IPMaxConnections: 0, ConfVer: 3,
};
let token;
const keys = {};
try {
  await new Promise(r => tcpEchoServer.listen(28866, '127.0.0.1', r));
  await new Promise(r => udpEchoServer.bind(28868, '127.0.0.1', r));
  await start();
  token = await login();

  // 1. auth + defaults
  let r = await api('GET', '/api/portforwards');
  check('portforward requires auth', r.json?.ret === -1, r.text);
  r = await api('GET', '/api/portforward/configure', { token });
  check('configure defaults match decrypted config', r.json?.ret === 0 && JSON.stringify(r.json.configure) === JSON.stringify(DEFAULT_CFG), JSON.stringify(r.json));
  r = await api('GET', '/api/portforwards', { token });
  check('empty list shape', r.json?.ret === 0 && r.json?.Moduledisable === false && r.json?.groupError === '' &&
    /^[0-9a-f]{64}$/.test(r.json?.groupRevision || '') &&
    Array.isArray(r.json?.groups) && r.json.groups.length === 1 && r.json.groups[0].Key === 'default' && r.json.groups[0].Name === '' && r.json.groups[0].Collapsed === false &&
    r.json?.list === null && JSON.stringify(r.json?.statistics) === '{}', r.text);
  const emptyRev = r.json.groupRevision;
  r = await api('GET', '/api/portforwards_lite', { token });
  check('lite empty shape', r.json?.ret === 0 && r.json?.Moduledisable === false && r.json?.list === null, r.text);
  r = await api('GET', '/api/portforward/nope', { token });
  check('detail missing ret1', r.json?.ret === 1 && r.json?.msg === 'ItemNotFoundForKey nope', r.text);
  r = await api('GET', '/api/portforward/nope/logs', { token });
  check('logs missing rule ret1', r.json?.ret === 1 && r.json?.msg === 'ItemNotFoundForKey nope', r.text);

  // 2. add validation
  r = await api('POST', '/api/portforward', { token, body: rule('Bad Port', 'abc', 28866, 'tcp') });
  check('bad listen port exact error ret4', r.json?.ret === 4 && r.json?.msg === 'GetListenPorts err:port format is wrong :strconv.Atoi: parsing "abc": invalid syntax', r.text);
  r = await api('POST', '/api/portforward', { token, body: rule('Echo TCP', 28865, 28866, 'tcp') });
  const keyA = r.json?.key;
  keys.A = keyA;
  check('add TCP rule ok with key + logSettingsExpected', r.json?.ret === 0 && typeof keyA === 'string' && keyA.length === 16 &&
    r.json?.logSettingsExpected?.localEnabled === false && r.json?.logSettingsExpected?.locationKey === '' &&
    r.json?.logSettingsExpected?.memoryMaxEntries === 100 && r.json?.logSettingsExpected?.retentionDays === 0 &&
    r.json?.logSettingsExpected?.archiveEnabled === false && r.json?.logSettingsExpected?.status === 'active' && !('warning' in r.json), r.text);
  r = await api('POST', '/api/portforward', { token, body: rule('Echo TCP', 28899, 28866, 'tcp') });
  check('duplicate non-empty name RuleNameExists ret4', r.json?.ret === 4 && r.json?.msg === 'RuleNameExists', r.text);
  r = await api('POST', '/api/portforward', { token, body: rule('', 28898, 28866, 'tcp', { Enable: false }) });
  const keyEmptyName1 = r.json?.key;
  r = await api('POST', '/api/portforward', { token, body: rule('', 28897, 28866, 'tcp', { Enable: false }) });
  const keyEmptyName2 = r.json?.key;
  check('duplicate empty names allowed', typeof keyEmptyName1 === 'string' && typeof keyEmptyName2 === 'string' && keyEmptyName1 !== keyEmptyName2);
  await api('DELETE', '/api/portforward?key=' + keyEmptyName1, { token });
  await api('DELETE', '/api/portforward?key=' + keyEmptyName2, { token });
  // default option normalization when fields missing
  r = await api('POST', '/api/portforward', { token, body: { Name: 'Defaults', Enable: false, ListenAddress: '', ListenPorts: '', TargetAddressList: [], TargetPorts: '', ForwardTypes: [] } });
  const keyDefaults = r.json?.key; keys.defaults = keyDefaults;
  r = await api('GET', '/api/portforward/' + keyDefaults, { token });
  check('options defaults applied', r.json?.rule?.Options?.UDPSessionTimeout === 30 && r.json?.rule?.Options?.UDPPacketSize === 1500 &&
    r.json?.rule?.Options?.SecurityGroupAccessMode === 'disabled' && r.json?.rule?.Options?.DisableSelfForwardingCheck === false &&
    r.json?.rule?.ForwardTypes === null && r.json?.rule?.TargetAddressList === null && r.json?.rule?.LogLevel === 0 &&
    r.json?.rule?.WebListShowLastLogMaxCount === 0 && r.json?.rule?.OpenFirewallPorts === false && r.json?.rule?.DiaglogShowMode === '', JSON.stringify(r.json));
  await api('DELETE', '/api/portforward?key=' + keyDefaults, { token });

  // 3. list + detail + lite
  r = await api('GET', '/api/portforwards', { token });
  const itemA = r.json?.list?.find(x => x.Key === keyA);
  check('list rule full shape', itemA && itemA.GroupKey === 'default' && itemA.Key === keyA && itemA.Name === 'Echo TCP' &&
    JSON.stringify(itemA.ForwardTypes) === '["tcp"]' && itemA.Enable === true && itemA.ListenAddress === '127.0.0.1' && itemA.ListenPorts === '28865' &&
    JSON.stringify(itemA.TargetAddressList) === '["127.0.0.1"]' && itemA.TargetPorts === '28866' &&
    itemA.Options.SingleProxyMaxTCPConnections === 32 && itemA.Options.UDPSessionTimeout === 5 && itemA.Options.UDPPacketSize === 1500 &&
    itemA.Options.SecurityGroupAccessMode === 'disabled' && itemA.RuntimeStatus === 'running' && itemA.State === '' && itemA.RuntimeReason === '' && itemA.RuntimeSince > 0, JSON.stringify(itemA));
  check('list does not expose detail-only fields', itemA && !('LogLevel' in itemA) && !('AccessLogMaxNum' in itemA) && !('DiaglogShowMode' in itemA));
  check('groupRevision changed after add', r.json.groupRevision !== emptyRev && /^[0-9a-f]{64}$/.test(r.json.groupRevision));
  check('statistics entry per rule', r.json.statistics?.[keyA] && typeof r.json.statistics[keyA].TrafficIn === 'number' &&
    r.json.statistics[keyA].SpeedReady === false && r.json.statistics[keyA].TCPCurrentConnections === 0 && r.json.statistics[keyA].UDPQueueDrops === 0, JSON.stringify(r.json.statistics));
  r = await api('GET', '/api/portforward/' + keyA, { token });
  check('detail rule shape', r.json?.ret === 0 && r.json?.rule?.Name === 'Echo TCP' && r.json?.rule?.Key === keyA && r.json?.rule?.Enable === true &&
    r.json?.rule?.DiaglogShowMode === '' && JSON.stringify(r.json?.rule?.ForwardTypes) === '["tcp"]' && r.json?.rule?.ListenAddress === '127.0.0.1' &&
    r.json?.rule?.ListenPorts === '28865' && JSON.stringify(r.json?.rule?.TargetAddressList) === '["127.0.0.1"]' && r.json?.rule?.TargetPorts === '28866' &&
    r.json?.rule?.OpenFirewallPorts === false && r.json?.rule?.LogLevel === 4 && r.json?.rule?.AccessLogMaxNum === 100 &&
    r.json?.rule?.WebListShowLastLogMaxCount === 0 && !('GroupKey' in r.json.rule) && !('State' in r.json.rule), JSON.stringify(r.json));
  r = await api('GET', '/api/portforwards_lite', { token });
  check('lite returns Name+Key only', r.json?.ret === 0 && r.json?.list?.length === 1 && r.json.list[0].Key === keyA && r.json.list[0].Name === 'Echo TCP' && Object.keys(r.json.list[0]).length === 2, r.text);

  // 4. real TCP forwarding + logs + stats + decision filters
  let out = await tcpEcho(28865, 'hello-tcp');
  check('TCP forwarding echoes payload', out === 'ECHO:hello-tcp', JSON.stringify(out));
  out = await tcpEcho(28865, 'second');
  check('TCP forwarding works repeatedly', out === 'ECHO:second', JSON.stringify(out));
  r = await api('GET', '/api/portforwards', { token });
  check('TCP traffic stats recorded', r.json?.statistics?.[keyA]?.TrafficIn > 0 && r.json?.statistics?.[keyA]?.TrafficOut > 0 && r.json?.statistics?.[keyA]?.TCPCurrentConnections === 0, JSON.stringify(r.json.statistics[keyA]));
  await sleep(200);
  r = await api('GET', `/api/portforward/${keyA}/logs?page=1&pageSize=20`, { token });
  let logs = r.json?.logs || [];
  check('startup log exact + access logs', r.json?.ret === 0 && r.json?.accessDecision === 'all' && r.json?.total >= 3 &&
    logs.some(l => l.LogContent === '转发服务已启动：tcp@127.0.0.1:28865 ===> [127.0.0.1]:28866' && l.Level === 'info') &&
    logs.some(l => l.LogContent.startsWith('tcp@127.0.0.1:28865 的客户端 127.0.0.1:') && l.LogContent.includes('连接到 127.0.0.1:28866')) &&
    logs.every(l => typeof l.LogTime === 'string' && l.ShowTime === false && typeof l.Level === 'string'), JSON.stringify(logs).slice(0, 500));
  r = await api('GET', `/api/portforward/${keyA}/logs?page=1&pageSize=20&accessDecision=allowed`, { token });
  check('accessDecision=allowed filters allowed logs', r.json?.ret === 0 && r.json?.accessDecision === 'allowed' && r.json?.total >= 2 && (r.json.logs || []).every(l => l.LogContent.includes('的客户端')), r.text.slice(0, 400));
  r = await api('GET', `/api/portforward/${keyA}/logs?page=1&pageSize=20&accessDecision=blocked`, { token });
  check('accessDecision=blocked none for healthy rule', r.json?.ret === 0 && r.json?.accessDecision === 'blocked' && r.json?.total === 0 && r.json?.logs === null && r.json?.hasMore === false, r.text);
  for (const bad of ['allow', 'deny', 'blocked2']) {
    r = await api('GET', `/api/portforward/${keyA}/logs?page=1&pageSize=20&accessDecision=${bad}`, { token });
    check(`invalid accessDecision ${bad} ret1`, r.json?.ret === 1 && r.json?.msg === 'invalid accessDecision', r.text);
  }

  // 5. UDP rule + real forwarding + limit
  r = await api('POST', '/api/portforward', { token, body: rule('Echo UDP', 28867, 28868, 'udp', { Options: { DisableSelfForwardingCheck: true, SingleProxyMaxUDPReadTargetDatagoroutineCount: 8, UDPSessionTimeout: 5, UDPPacketSize: 1500 } }) });
  const keyB = r.json?.key; keys.B = keyB;
  check('add UDP rule ok', r.json?.ret === 0 && typeof keyB === 'string' && keyB.length === 16, r.text);
  await sleep(150);
  out = await udpEcho(28867, 'hello-udp');
  check('UDP forwarding echoes payload', out === 'UECHO:hello-udp', JSON.stringify(out));
  await sleep(150);
  r = await api('GET', `/api/portforward/${keyB}/logs?page=1&pageSize=20`, { token });
  logs = r.json?.logs || [];
  check('UDP startup + access logs', logs.some(l => l.LogContent === '转发服务已启动：udp@127.0.0.1:28867 ===> [127.0.0.1]:28868') &&
    logs.some(l => l.LogContent.startsWith('udp@127.0.0.1:28867 的客户端') && l.LogContent.includes('连接到 [127.0.0.1]:28868')), JSON.stringify(logs).slice(0, 600));
  r = await api('GET', '/api/portforwards', { token });
  check('UDP traffic stats recorded', r.json?.statistics?.[keyB]?.TrafficIn > 0 && r.json?.statistics?.[keyB]?.TrafficOut > 0, JSON.stringify(r.json.statistics[keyB]));
  // UDP session limit 0 blocks + warn log
  r = await api('POST', '/api/portforward', { token, body: rule('UDP Limit 0', 28869, 28868, 'udp', { Options: { SingleProxyMaxUDPReadTargetDatagoroutineCount: 0, UDPSessionTimeout: 5, UDPPacketSize: 1500 } }) });
  const keyC = r.json?.key; keys.C = keyC;
  await sleep(150);
  out = await udpEcho(28869, 'blocked', 700);
  check('UDP max sessions 0 drops packets', out === 'TIMEOUT', out);
  r = await api('GET', `/api/portforward/${keyC}/logs?page=1&pageSize=10`, { token });
  check('UDP limit warn log + blocked filter', (r.json?.logs || []).some(l => l.Level === 'warn' && l.LogContent.includes('已达到会话限制：maximum number of single-port UDP sessions exceeded [0]')), JSON.stringify(r.json).slice(0, 500));
  r = await api('GET', `/api/portforward/${keyC}/logs?page=1&pageSize=10&accessDecision=blocked`, { token });
  check('blocked filter exposes UDP warning', r.json?.total >= 1 && r.json?.logs?.every(l => l.Level === 'warn'), r.text.slice(0, 300));
  // TCP limit 0 blocks + warn log
  r = await api('POST', '/api/portforward', { token, body: rule('TCP Limit 0', 28870, 28866, 'tcp', { Options: { SingleProxyMaxTCPConnections: 0 } }) });
  const keyD = r.json?.key; keys.D = keyD;
  await sleep(150);
  out = await tcpEcho(28870, 'blocked', 1000);
  check('TCP max connections 0 closes without forwarding', out === '', JSON.stringify(out));
  await sleep(100);
  r = await api('GET', `/api/portforward/${keyD}/logs?page=1&pageSize=10`, { token });
  check('TCP limit warn log', (r.json?.logs || []).some(l => l.Level === 'warn' && l.LogContent.includes('已达到连接数限制：maximum number of single-port TCP connections exceeded [0]')), JSON.stringify(r.json).slice(0, 500));

  // 6. unsupported ForwardTypes warning + update
  r = await api('POST', '/api/portforward', { token, body: rule('BadType', 28871, 28866, 'TCP') });
  const keyE = r.json?.key; keys.E = keyE;
  check('unsupported proxyType returns warning', r.json?.ret === 0 && typeof keyE === 'string' && r.json?.warning === 'InitProxyList error:unsupport proxyType:TCP', r.text);
  r = await api('GET', '/api/portforwards', { token });
  let itemE = r.json?.list?.find(x => x.Key === keyE);
  check('unsupported rule runtime failed with state', itemE?.RuntimeStatus === 'failed' && itemE?.State === 'InitProxyList error:unsupport proxyType:TCP', JSON.stringify(itemE));
  r = await api('PUT', '/api/portforward', { token, body: { ...rule('BadType', 28871, 28866, 'tcp'), Key: keyE } });
  check('update fixes unsupported rule', r.json?.ret === 0 && r.json?.key === keyE && !('warning' in r.json), r.text);
  await sleep(150);
  out = await tcpEcho(28871, 'fixed');
  check('updated rule forwards traffic', out === 'ECHO:fixed', JSON.stringify(out));
  r = await api('PUT', '/api/portforward', { token, body: rule('Echo TCP', 28865, 28866, 'tcp', { Key: keyE }) });
  check('update rename to existing name ret4', r.json?.ret === 4 && r.json?.msg === 'RuleNameExists', r.text);
  r = await api('PUT', '/api/portforward', { token, body: rule('Nope', 28872, 28866, 'tcp', { Key: 'nope' }) });
  check('update missing key ret1', r.json?.ret === 1 && r.json?.msg === 'option rule error:ItemNotFoundForKey nope', r.text);

  // 7. enable toggles + listener lifecycle
  r = await api('GET', '/api/portforward/enable?key=missing&enable=true', { token });
  check('enable missing rule error', r.json?.ret === 1 && r.json?.msg === 'option rule error:ItemNotFoundForKey missing', r.text);
  r = await api('GET', `/api/portforward/enable?key=${keyA}&enable=false`, { token });
  check('disable existing returns warning empty', r.json?.ret === 0 && r.json?.warning === '', r.text);
  r = await api('GET', '/api/portforwards', { token });
  check('disabled rule runtime stopped', r.json?.list?.find(x => x.Key === keyA)?.RuntimeStatus === 'stopped', JSON.stringify(r.json?.list?.find(x => x.Key === keyA)));
  out = await tcpEcho(28865, 'off', 600);
  check('disabled rule listener closed', out.startsWith('ERR:'), JSON.stringify(out));
  r = await api('GET', `/api/portforward/enable?key=${keyA}&enable=true`, { token });
  check('re-enable rule ret0', r.json?.ret === 0 && r.json?.warning === '', r.text);
  await sleep(150);
  out = await tcpEcho(28865, 'on');
  check('re-enabled rule forwards again', out === 'ECHO:on', JSON.stringify(out));

  // 8. order adjustment
  r = await api('GET', '/api/portforwards', { token });
  const allBefore = (r.json?.list || []).map(x => x.Key);
  const reversed = [...allBefore].reverse();
  r = await api('PUT', '/api/portforward/ruleorderadjustment', { token, rawBody: JSON.stringify(reversed) });
  check('ruleorderadjustment reorders', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/portforwards', { token });
  check('rule order matches adjustment', JSON.stringify((r.json?.list || []).map(x => x.Key)) === JSON.stringify(reversed), JSON.stringify((r.json?.list || []).map(x => x.Key)));
  r = await api('PUT', '/api/portforward/ruleorderadjustment', { token, rawBody: '[]' });
  check('ruleorderadjustment wrong length IllegalOperation', r.json?.ret === 2 && r.json?.msg === `IllegalOperation 002 [${allBefore.length}:0]`, r.text);
  r = await api('PUT', '/api/portforward/ruleorderadjustment', { token, rawBody: JSON.stringify([allBefore[0], ...allBefore.slice(1, -1), 'nope']) });
  check('ruleorderadjustment unknown key ret2', r.json?.ret === 2 && r.json?.msg === 'ItemNotFoundForKey nope', r.text);
  r = await api('PUT', '/api/portforward/ruleorderadjustment', { token, body: { a: 1 } });
  check('ruleorderadjustment object body HTTP 400 ret1', r.status === 400 && r.json?.ret === 1, r.status + ' ' + r.text);
  r = await api('PUT', '/api/portforward/ruleorderadjustment', { token, rawBody: JSON.stringify(allBefore) });
  check('restore rule order', r.json?.ret === 0, r.text);

  // 9. configure PUT semantics
  const cfg2 = { ...DEFAULT_CFG, PortForwardsLimit: 64, ConfVer: 4 };
  r = await api('PUT', '/api/portforward/configure', { token, body: cfg2 });
  check('configure PUT full returns ret0', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/portforward/configure', { token });
  check('configure persisted updated values', r.json?.configure?.PortForwardsLimit === 64 && r.json.configure.ConfVer === 4 && r.json.configure.Enable === true, r.text);
  r = await api('PUT', '/api/portforward/configure', { token, body: { ...DEFAULT_CFG, Enable: false } });
  r = await api('GET', '/api/portforwards', { token });
  check('configure Enable=false sets Moduledisable true and stops rules', r.json?.Moduledisable === true && (r.json?.list || []).every(x => x.RuntimeStatus === 'stopped'), r.text.slice(0, 500));
  r = await api('GET', '/api/portforwards_lite', { token });
  check('lite Moduledisable true', r.json?.Moduledisable === true, r.text);
  out = await tcpEcho(28865, 'disabled', 600);
  check('module disable closes listeners', out.startsWith('ERR:'), JSON.stringify(out));
  r = await api('PUT', '/api/portforward/configure', { token, body: DEFAULT_CFG });
  await sleep(150);
  out = await tcpEcho(28865, 'back');
  check('module re-enable restores forwarding', out === 'ECHO:back', JSON.stringify(out));
  r = await api('PUT', '/api/portforward/configure', { token, body: {} });
  r = await api('GET', '/api/portforward/configure', { token });
  check('configure PUT {} replaces with zero struct', r.json?.configure?.Enable === false && r.json.configure.PortForwardsLimit === 0 && r.json.configure.ConfVer === 0 && r.json.configure.TCPPortforwardMaxConnections === 0, r.text);
  await api('PUT', '/api/portforward/configure', { token, body: DEFAULT_CFG });
  await sleep(150);

  // 10. delete
  r = await api('DELETE', '/api/portforward?key=missing', { token });
  check('delete missing error format', r.json?.ret === 1 && r.json?.msg === 'delete rule error:ItemNotFoundForKey missing', r.text);
  const keyP = (await (async () => {
    const rr = await api('POST', '/api/portforward', { token, body: rule('Persist TCP', 28872, 28866, 'tcp') });
    return rr.json?.key;
  })());
  keys.P = keyP;
  r = await api('DELETE', `/api/portforward?key=${keyE}`, { token });
  check('delete existing ret0', r.json?.ret === 0, r.text);
  r = await api('GET', `/api/portforward/${keyE}`, { token });
  check('deleted rule detail missing', r.json?.ret === 1 && r.json?.msg === 'ItemNotFoundForKey ' + keyE, r.text);
  r = await api('GET', '/api/portforwards', { token });
  check('deleted rule gone from list', !(r.json?.list || []).some(x => x.Key === keyE), '');

  // 11. persistence across restart + runtime restarts automatically
  await stop();
  await start();
  token = await login();
  r = await api('GET', '/api/portforward/configure', { token });
  check('configure persisted across restart', JSON.stringify(r.json?.configure) === JSON.stringify(DEFAULT_CFG), r.text);
  r = await api('GET', '/api/portforwards', { token });
  const persisted = r.json?.list || [];
  check('rules persisted across restart', persisted.some(x => x.Key === keyA && x.RuntimeStatus === 'running') &&
    persisted.some(x => x.Key === keyB && x.RuntimeStatus === 'running') &&
    persisted.some(x => x.Key === keyP && x.RuntimeStatus === 'running'), JSON.stringify(persisted.map(x => [x.Name, x.RuntimeStatus])));
  await sleep(200);
  out = await tcpEcho(28872, 'persisted');
  check('persisted rule forwards after restart', out === 'ECHO:persisted', JSON.stringify(out));
  out = await udpEcho(28867, 'persisted-udp');
  check('persisted UDP rule forwards after restart', out === 'UECHO:persisted-udp', JSON.stringify(out));
  r = await api('GET', `/api/portforward/${keyA}/logs?page=1&pageSize=10`, { token });
  check('logs reset on restart and record fresh startup', r.json?.total >= 1 && (r.json?.logs || []).some(l => l.LogContent === '转发服务已启动：tcp@127.0.0.1:28865 ===> [127.0.0.1]:28866'), JSON.stringify(r.json).slice(0, 400));

  // 12. unknown route
  r = await api('GET', '/api/portforwardsx', { token });
  check('unknown portforward route 404', r.status === 404 && r.text.trim() === 'Are you ok？', r.status + ' ' + r.text);
} catch (e) {
  failed++;
  failures.push('EXCEPTION: ' + (e?.stack || e));
  console.log('EXCEPTION', e?.stack || e);
} finally {
  await stop();
  try { tcpEchoServer.close(); } catch {}
  try { udpEchoServer.close(); } catch {}
  console.log(`\n${passed} passed, ${failed} failed`);
  if (failures.length) console.log('Failures:\n' + failures.join('\n'));
  process.exit(failed ? 1 : 0);
}
