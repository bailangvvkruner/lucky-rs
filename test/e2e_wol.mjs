// Dedicated restored-go G22 WOL module E2E.
// Exercises official WOL API shapes, magic packet emission, groups/layout,
// SSH connection management, webhook test, service config, and LKCF persistence.
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import dgram from 'node:dgram';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';

const ROOT = path.resolve(import.meta.dirname, '..');
const BIN = process.env.RESTORED_GO_BIN || path.join(ROOT, 'bin/lucky-restored');
const WEB = process.env.RESTORED_GO_WEB || '/workspace/lucky-official/site';
const HTTP_PORT = Number(process.env.E2E_PORT || 18881);
const HTTPS_PORT = HTTP_PORT + 1;
const PASSWORD = 'e2e-pass-123';
const BASE = `http://127.0.0.1:${HTTP_PORT}`;
const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'restored-go-wol-'));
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
async function api(method, p, { token, body } = {}) {
  const h = {};
  if (token) h['Lucky-Admin-Token'] = token;
  let b;
  if (body !== undefined) { h['Content-Type'] = 'application/json'; b = JSON.stringify(body); }
  const r = await fetch(BASE + p, { method, headers: h, body: b });
  const text = await r.text();
  let json = null; try { json = JSON.parse(text); } catch {}
  return { status: r.status, text, json };
}
async function login() {
  const sess = crypto.randomBytes(32).toString('hex');
  const ch = (await api('GET', '/api/login/challenge', { headers: {} })).status === 200 ? null : null;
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

let udpPackets = [];
let udpSock = null;
function startUDP() {
  return new Promise((resolve, reject) => {
    udpSock = dgram.createSocket('udp4');
    udpSock.on('message', msg => udpPackets.push(Buffer.from(msg)));
    udpSock.on('error', reject);
    udpSock.bind(0, '127.0.0.1', () => resolve(udpSock.address().port));
  });
}

let token;
try {
  await start();
  token = await login();

  // 1. auth + baseline shapes
  let r = await api('GET', '/api/wol/devices');
  check('WOL requires auth', r.json?.ret === -1);
  r = await api('GET', '/api/wol/devices', { token });
  check('empty WOL devices shape', r.status === 200 && r.json?.ret === 0 && r.json?.list === null &&
    r.json?.groupRevision === 0 && r.json?.groups?.[0]?.Key === 'default' && 'lastLogs' in r.json, r.text.slice(0, 200));
  r = await api('GET', '/api/wol/devices_lite', { token });
  check('devices_lite shape', r.json?.ret === 0 && r.json?.list === null);
  r = await api('GET', '/api/wol/service/configure', { token });
  check('service/configure shape', r.json?.ret === 0 && r.json?.configure?.Server?.Token &&
    'Enable' in r.json.configure.Client && r.json?.serviceStatus === -1 && 'ClientState' in r.json);
  r = await api('GET', '/api/wol/service/getipv4interface', { token });
  check('getipv4interface shape', r.json?.ret === 0 && Array.isArray(r.json?.list), r.text.slice(0, 160));
  const ifaceList = r.json?.list || [];
  check('getipv4interface exposes IPv4 interface metadata', ifaceList.length > 0 && !!ifaceList[0].NetInterfaceName &&
    Array.isArray(ifaceList[0].AddressList) && /^(\d+\.){3}\d+$/.test(ifaceList[0].AddressList[0].IP || '') &&
    /^(\d+\.){3}\d+$/.test(ifaceList[0].AddressList[0].BroadcastIP || ''), JSON.stringify(ifaceList).slice(0, 200));
  r = await api('GET', '/api/wol/client/state', { token });
  check('client/state shape', r.json?.ret === 0 && r.json?.enabled === false && 'state' in r.json);
  r = await api('GET', '/api/wol/logs?page=1&pageSize=10', { token });
  check('logs empty shape', r.json?.ret === 0 && r.json?.total === 0 && r.json?.logs === null && r.json?.hasMore === false);
  r = await api('GET', '/api/wol/lastlogs', { token });
  check('lastlogs empty shape', r.json?.ret === 0 && r.json?.lastLogs === null);
  r = await api('GET', '/api/wol/management', { token });
  check('management empty shape', r.json?.ret === 0 && r.json?.connections === null && Array.isArray(r.json?.groups) &&
    r.json?.references && typeof r.json.references === 'object' && r.json?.webTerminalAvailable === true);
  r = await api('GET', '/api/wol/groups', { token });
  check('GET /api/wol/groups is 404 like official', r.status === 404 && r.text.includes('Are you ok'));

  // 2. device CRUD + real magic packet wakeup
  const udpPort = await startUDP();
  const newDevice = {
    Key: '', GroupKey: 'default', DeviceName: 'E2E NAS', MacList: ['AA:BB:CC:DD:EE:FF'],
    BroadcastIPs: ['127.0.0.1'], ProbeTargets: [], ProbeIntervalSeconds: 15, ProbeFailureThreshold: 3,
    Port: udpPort, Relay: true, Repeat: 3,
  };
  r = await api('POST', '/api/wol/device', { token, body: newDevice });
  check('POST device', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/wol/devices', { token });
  const dev = r.json?.list?.[0];
  check('device appears with official defaults + computed state', r.json?.list?.length === 1 && /^[A-Za-z0-9]{8}$/.test(dev?.Key || '') &&
    dev.DeviceName === 'E2E NAS' && dev.Port === udpPort && dev.Repeat === 3 && dev.GroupKey === 'default' &&
    dev.SSHShutdown?.Port === 22 && dev.State === 'Unknown' && dev.CanWakeup === true && dev.CanShutdown === false &&
    dev.Probe?.Enabled === false && dev.DianDengClientState === 'NotSet' && dev.UpdateTime > 0, JSON.stringify(dev).slice(0, 240));
  check('groupRevision bumped on device create', r.json?.groupRevision === 1);
  const devKey = dev.Key;

  await sleep(80);
  udpPackets = [];
  r = await api('GET', `/api/wol/device/wakeup?key=${encodeURIComponent(devKey)}`, { token });
  await sleep(350);
  const mac = Buffer.from([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
  const expectedMagic = Buffer.concat([Buffer.alloc(6, 0xff), ...Array(16).fill(mac)]);
  check('wakeup endpoint succeeds', r.status === 200 && r.json?.ret === 0, r.text);
  check('wakeup emits Repeat magic packets', udpPackets.length === 3, `got ${udpPackets.length}`);
  check('magic packet has official 102-byte layout', udpPackets.length > 0 && udpPackets.every(p => p.length === 102 && p.equals(expectedMagic)));
  const wakeNotFound = await api('GET', '/api/wol/device/wakeup?key=nope', { token });
  check('wakeup unknown key returns ItemNotFoundForKey', wakeNotFound.json?.ret === 1 && wakeNotFound.json?.msg === 'ItemNotFoundForKey nope');
  r = await api('GET', '/api/wol/logs?page=1&pageSize=10', { token });
  check('wakeup writes WOL log', r.json?.ret === 0 && r.json?.total >= 1 && r.json?.logs?.[0]?.Action === 'wakeup');
  r = await api('GET', '/api/wol/lastlogs', { token });
  check('lastlogs returns recent entries', r.json?.ret === 0 && Array.isArray(r.json?.lastLogs) && r.json.lastLogs.length >= 1);

  // 3. groups / collapsed / device edit / layout
  r = await api('PUT', '/api/wol/groups', { token, body: { Revision: 1, Groups: [
    { Key: 'default', Name: '', Collapsed: false }, { Key: 'living', Name: '客厅', Collapsed: false },
  ] } });
  check('PUT groups adds group', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/wol/devices', { token });
  check('groups persisted + revision bumped', r.json?.groups?.length === 2 && r.json.groups.some(g => g.Key === 'living' && g.Name === '客厅') &&
    r.json?.groupRevision === 2, JSON.stringify(r.json?.groups));
  r = await api('PATCH', '/api/wol/group/collapsed', { token, body: { Key: 'living', Collapsed: true } });
  check('PATCH group collapsed', r.json?.ret === 0);
  r = await api('GET', '/api/wol/devices', { token });
  check('collapsed flag persisted', r.json?.groups?.find(g => g.Key === 'living')?.Collapsed === true);

  r = await api('PUT', '/api/wol/device', { token, body: { ...dev, DeviceName: 'E2E NAS 2', GroupKey: 'living' } });
  check('PUT device edits fields', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/wol/devices', { token });
  check('device edit reflected', r.json?.list?.[0]?.DeviceName === 'E2E NAS 2' && r.json?.list?.[0]?.GroupKey === 'living');
  const revBeforeLayout = r.json.groupRevision;
  r = await api('PUT', '/api/wol/layout', { token, body: {
    Revision: revBeforeLayout, Groups: ['living', 'default'], Devices: [{ Key: devKey, GroupKey: 'default' }],
  } });
  check('PUT layout reorders groups/devices', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/wol/devices', { token });
  check('layout applied', r.json?.groups?.[0]?.Key === 'living' && r.json?.list?.[0]?.GroupKey === 'default');

  // 4. shutdown error path + SSH management + webhook test
  r = await api('POST', `/api/wol/device/shutdown?key=${encodeURIComponent(devKey)}`, { token });
  check('shutdown without SSH config returns SSHConfigInvalid', r.json?.ret === 1 && r.json?.msg === 'SSHConfigInvalid');
  r = await api('POST', '/api/wol/ssh/test', { token, body: {} });
  check('ssh test validates config first', r.json?.ret === 1 && r.json?.msg === 'SSHConfigInvalid');
  r = await api('PUT', '/api/wol/ssh/connection', { token, body: {
    ID: 'ssh-e2e-1', Name: 'Test SSH', Host: '127.0.0.1', Port: 1, Username: 'root',
    AuthMode: 'password', Password: 'secret', Command: 'poweroff', TimeoutSeconds: 2,
  } });
  check('PUT ssh connection', r.json?.ret === 0 && r.json?.ID === 'ssh-e2e-1', r.text);
  // reference from device SSH wake
  r = await api('GET', '/api/wol/devices', { token });
  const devNow = r.json.list[0];
  await api('PUT', '/api/wol/device', { token, body: { ...devNow, SSHWake: { ConnectionID: 'ssh-e2e-1', Command: '' } } });
  r = await api('GET', '/api/wol/management', { token });
  const conn = r.json?.connections?.find(c => c.ID === 'ssh-e2e-1');
  check('management lists SSH connection without secrets', !!conn && conn.Name === 'Test SSH' && !('Password' in conn) && !('PrivateKey' in conn));
  check('management reports device connection references', Array.isArray(r.json?.references?.['ssh-e2e-1']) &&
    r.json.references['ssh-e2e-1'].some(x => x.DeviceKey === devKey && x.Action === 'wakeup'), JSON.stringify(r.json?.references));
  r = await api('POST', '/api/wol/ssh/test', { token, body: { Host: '127.0.0.1', Port: 1, Username: 'root', AuthMode: 'password', Password: 'x', TimeoutSeconds: 1 } });
  check('ssh test reports connection failure', r.json?.ret === 1 && typeof r.json?.msg === 'string');

  // Local HTTP server for webhooktest.
  const hookServer = http.createServer((req, res) => {
    let body = '';
    req.on('data', d => body += d);
    req.on('end', () => { res.writeHead(200, { 'Content-Type': 'text/plain' }); res.end(`${req.method}:${req.headers['x-test']}:${body}`); });
  });
  await new Promise(r => hookServer.listen(0, '127.0.0.1', r));
  const hookPort = hookServer.address().port;
  r = await api('POST', '/api/wol/webhooktest', { token, body: {
    WebhookURL: `http://127.0.0.1:${hookPort}/hook`, WebhookMethod: 'POST',
    WebhookHeaders: ['X-Test: yes'], WebhookRequestBody: 'hello',
  } });
  check('webhooktest performs real HTTP request', r.json?.ret === 0 && r.json?.Response === 'POST:yes:hello', JSON.stringify(r.json));
  await new Promise(r => hookServer.close(r));
  r = await api('POST', '/api/wol/webhooktest', { token, body: { WebhookURL: 'http://127.0.0.1:1/', WebhookMethod: 'GET' } });
  check('webhooktest reports network failure with ret 0', r.json?.ret === 0 && String(r.json?.msg).includes('NetworkCallApiFailure'));

  // 5. service configure persistence
  r = await api('GET', '/api/wol/service/configure', { token });
  const conf = r.json.configure;
  conf.Client.Enable = true; conf.Client.PowerOffCMD = 'poweroff'; conf.Client.Repeat = 4;
  conf.Server.Token = 'tok-e2e-42'; conf.Server.Enable = true;
  r = await api('PUT', '/api/wol/service/configure', { token, body: conf });
  check('PUT service configure', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/wol/service/configure', { token });
  check('service configure updated', r.json?.configure?.Client?.Enable === true && r.json?.configure?.Client?.Repeat === 4 &&
    r.json?.configure?.Server?.Token === 'tok-e2e-42' && r.json?.configure?.Server?.Enable === true);
  r = await api('GET', '/api/wol/client/state', { token });
  check('client/state reflects enabled config', r.json?.enabled === true && r.json?.state === 'disconnected');

  // 6. restart persistence from LKCF
  await stop();
  const lkcfPath = path.join(dataDir, 'lucky_wol.lkcf');
  check('WOL config written as LKCF v2', fs.existsSync(lkcfPath) && fs.readFileSync(lkcfPath).subarray(0, 4).toString() === 'LKCF' &&
    !fs.readFileSync(lkcfPath).includes(Buffer.from('E2E NAS')));
  await start();
  token = await login();
  r = await api('GET', '/api/wol/devices', { token });
  check('devices/groups survive restart', r.json?.list?.[0]?.DeviceName === 'E2E NAS 2' && r.json?.groups?.length === 2 &&
    r.json?.lists !== null && r.json?.list?.length === 1, JSON.stringify(r.json).slice(0, 200));
  r = await api('GET', '/api/wol/service/configure', { token });
  check('service configure survives restart', r.json?.configure?.Client?.Enable === true && r.json?.configure?.Server?.Token === 'tok-e2e-42');
  r = await api('GET', '/api/wol/management', { token });
  check('SSH connections survive restart', r.json?.connections?.some(c => c.ID === 'ssh-e2e-1'));

  // 7. delete cleanup
  r = await api('DELETE', `/api/wol/device?key=${encodeURIComponent(devKey)}`, { token });
  check('DELETE device', r.json?.ret === 0);
  r = await api('GET', '/api/wol/devices', { token });
  check('device removed', r.json?.list === null && r.json?.groups?.length === 2);
  r = await api('DELETE', '/api/wol/ssh/connection?id=ssh-e2e-1', { token });
  check('DELETE ssh connection', r.json?.ret === 0);

  await stop();
  if (udpSock) udpSock.close();
} catch (e) {
  failed++;
  failures.push('fatal: ' + (e.stack || e.message));
  console.error('FATAL', e);
  await stop();
  if (udpSock) { try { udpSock.close(); } catch {} }
}
try { fs.rmSync(tmpRoot, { recursive: true, force: true }); } catch {}
console.log(`\nRESTORED-GO WOL E2E RESULT: ${passed} passed, ${failed} failed`);
if (failed) { for (const f of failures) console.log(' - ' + f); process.exit(1); }
process.exit(0);
