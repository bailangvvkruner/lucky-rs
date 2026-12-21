// T14 WebTerminal E2E for lucky-rs.
// Exercises config, connections CRUD/test/order, shells, shortcuts/layout,
// logs pagination, real local PTY WebSocket sessions, attach/reconnect,
// concurrent sessions/maxSessions, telnet session, local SFTP/filebrowser,
// search WebSocket, auth/ticket rejection and LKCF restart persistence.
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';

const ROOT = path.resolve(import.meta.dirname, '..');
const BIN = process.env.LUCKY_BIN || path.join(ROOT, 'target/release/lucky-rs');
const WEB = process.env.LUCKY_WEB_DIR || path.join(ROOT, 'web');
const HTTP_PORT = Number(process.env.E2E_PORT || 19471);
const HTTPS_PORT = HTTP_PORT + 1;
const PASSWORD = 'e2e-pass-123';
const BASE = `http://127.0.0.1:${HTTP_PORT}`;
const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'lucky-rs-webterminal-'));
const dataDir = path.join(tmpRoot, 'data');
const workDir = path.join(tmpRoot, 'work');
fs.mkdirSync(workDir, { recursive: true });
let proc = null, serverLog = '', passed = 0, failed = 0;
const failures = [];
function check(name, cond, extra = '') {
  if (cond) { passed++; console.log(`  ok  ${name}`); }
  else { failed++; failures.push(`${name}${extra ? ': ' + extra : ''}`); console.log(`FAIL  ${name}${extra ? ': ' + extra : ''}`); }
}
const sleep = ms => new Promise(r => setTimeout(r, ms));
async function start() {
  proc = spawn(BIN, [], {
    cwd: ROOT, env: { ...process.env, LUCKY_LISTEN: `127.0.0.1:${HTTP_PORT}`, LUCKY_TLS: '0', LUCKY_DATA_DIR: dataDir, LUCKY_WEB_DIR: WEB, LUCKY_ADMIN_PASSWORD: PASSWORD, RUST_LOG: 'warn' }, stdio: ['ignore', 'pipe', 'pipe'],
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
  try { p.kill('SIGTERM'); } catch {}
  await new Promise(r => {
    if (p.exitCode !== null || p.signalCode) return r();
    const t = setTimeout(() => { try { p.kill('SIGKILL'); } catch {} r(); }, 1500);
    p.once('exit', () => { clearTimeout(t); r(); });
  });
}
async function api(method, p, { token, body, rawBody, headers = {} } = {}) {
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
async function tempTicket(token, ticketPath, query = {}) {
  const r = await api('POST', '/api/temp-access-tickets', { token, body: { method: 'GET', path: ticketPath, query } });
  if (r.json?.ret !== 0) throw new Error('ticket failed: ' + r.text);
  return r.json.ticket;
}
function wsConnect(url) {
  const ws = new WebSocket(url);
  ws.binaryType = 'arraybuffer';
  const texts = [], bins = [], all = [];
  let closed = false, closeCode = 0;
  ws.onmessage = ev => {
    if (typeof ev.data === 'string') {
      let j = null; try { j = JSON.parse(ev.data); } catch {}
      texts.push(j ?? ev.data); all.push({ type: 'text', data: j ?? ev.data, raw: ev.data });
    } else {
      const b = Buffer.from(ev.data);
      bins.push(b); all.push({ type: 'bin', data: b });
    }
  };
  ws.onclose = ev => { closed = true; closeCode = ev.code; };
  ws.onerror = () => {};
  return { ws, texts, bins, all, isClosed: () => closed, closeCode: () => closeCode };
}
async function waitFor(fn, timeout = 4000, interval = 40) {
  const end = Date.now() + timeout;
  while (Date.now() < end) {
    const v = fn();
    if (v) return v;
    await sleep(interval);
  }
  return fn();
}
function allBinText(c) { return Buffer.concat(c.bins).toString('utf8'); }

let token;
const cleanupServers = [];
try {
  await start();
  token = await login();

  // 1. auth + config + shells
  let r = await api('GET', '/api/webterminal/config');
  check('webterminal requires auth', r.status === 200 && r.json?.ret === -1 && r.json?.msg === 'login invalid', r.text);
  r = await api('GET', '/api/webterminal/config', { token });
  check('default session config', r.json?.ret === 0 && r.json?.config?.idleTimeout === 30 &&
    r.json.config.bufferSize === 1024 && r.json.config.heartbeatInterval === 30 &&
    r.json.config.maxSessions === 20 && r.json.config.sessionKeepAlive === 60, r.text);
  r = await api('PUT', '/api/webterminal/config', { token, body: { idleTimeout: 45 } });
  check('PUT config partial succeeds', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/webterminal/config', { token });
  check('PUT config replaces missing fields with zero', r.json?.config?.idleTimeout === 45 && r.json.config.bufferSize === 0 &&
    r.json.config.maxSessions === 0, r.text);
  r = await api('PUT', '/api/webterminal/config', { token, rawBody: '{bad', headers: { 'Content-Type': 'application/json' } });
  check('PUT config bad JSON returns 400 RequestParseError', r.status === 400 && r.json?.ret === 1 && r.json?.msg === 'RequestParseError', r.text);
  r = await api('PUT', '/api/webterminal/config', { token, body: { idleTimeout: 30, bufferSize: 1024, heartbeatInterval: 30, maxSessions: 20, sessionKeepAlive: 60 } });
  check('PUT config restore', r.json?.ret === 0);
  r = await api('POST', '/api/webterminal/config', { token, body: {} });
  check('unsupported method on config is 404', r.status === 404 && r.text.includes('Are you ok'), r.status + ' ' + r.text);
  r = await api('GET', '/api/webterminal/shells', { token });
  check('shells enumeration', r.json?.ret === 0 && r.json?.platform === 'linux' && Array.isArray(r.json?.shells) &&
    r.json.shells.length === 4 && r.json.shells[0].name === 'Bash' && r.json.shells[0].path === '/bin/bash' &&
    r.json.shells[0].platform === 'unix' && r.json.shells.some(s => s.name === 'Fish' && s.path === '/usr/bin/fish'), r.text);

  // 2. connections validation + CRUD + masking + quickaccess + order + test
  r = await api('POST', '/api/webterminal/connections', { token, body: {} });
  check('connection name required', r.json?.ret === 2 && r.json?.msg === 'connection name is required', r.text);
  r = await api('POST', '/api/webterminal/connections', { token, body: { key: 'x', name: 'X', type: 'bogus' } });
  check('unsupported type rejected', r.json?.ret === 2 && r.json?.msg === 'unsupported connection type: bogus', r.text);
  r = await api('POST', '/api/webterminal/connections', { token, body: { key: 'x', name: 'X', type: 'local' } });
  check('local config required', r.json?.ret === 2 && r.json?.msg === 'local config is required for local connection', r.text);
  r = await api('POST', '/api/webterminal/connections', { token, body: { key: 'x', name: 'X', type: 'local', localConfig: {} } });
  check('local shell required', r.json?.ret === 2 && r.json?.msg === 'shell is required for local connection', r.text);
  r = await api('POST', '/api/webterminal/connections', { token, body: { key: 'x', name: 'X', type: 'ssh', sshConfig: {} } });
  check('ssh host required', r.json?.ret === 2 && r.json?.msg === 'host is required for ssh connection', r.text);
  r = await api('POST', '/api/webterminal/connections', { token, body: { key: 'x', name: 'X', type: 'telnet', telnetConfig: {} } });
  check('telnet host required', r.json?.ret === 2 && r.json?.msg === 'host is required for telnet connection', r.text);

  const localConn = {
    key: 'local1', name: 'Local One', type: 'local', remark: 'local remark',
    localConfig: { shell: '/bin/sh', workDir: workDir, env: { WT_ENV_TEST: 'ok' } },
    shortcuts: [{ id: 's1', name: 'ls', command: 'ls -la', hotkey: 'Ctrl+L', autoExecute: false, steps: [] }],
    quickAccessDirs: ['/tmp', workDir],
  };
  r = await api('POST', '/api/webterminal/connections', { token, body: localConn });
  check('create local connection', r.json?.ret === 0, r.text);
  r = await api('POST', '/api/webterminal/connections', { token, body: localConn });
  check('duplicate key rejected', r.json?.ret === 3 && r.json?.msg === 'connection already exists: local1', r.text);
  r = await api('POST', '/api/webterminal/connections', { token, body: { key: 'ssh1', name: 'SSH One', type: 'ssh', remark: 'ssh rem',
    sshConfig: { host: '10.0.0.9', port: 0, username: 'root', authType: 'password', password: 'secret', privateKey: 'KEY', passphrase: 'PP',
      timeout: 0, keepAlive: 0, proxy: { enabled: true, type: 'socks5', host: '1.2.3.4', port: 1080, username: 'pu', password: 'pp' } } } });
  check('create ssh connection with defaults', r.json?.ret === 0, r.text);
  r = await api('POST', '/api/webterminal/connections', { token, body: { key: 'tel1', name: 'Tel One', type: 'telnet',
    telnetConfig: { host: '10.0.0.6', port: 2323, username: 'u', password: 'p', timeout: 8 } } });
  check('create telnet connection', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/webterminal/connections', { token });
  const list = r.json?.list || [];
  check('connection list summaries', r.json?.ret === 0 && list.length === 3 &&
    list.find(c => c.key === 'local1')?.target === '/bin/sh' &&
    list.find(c => c.key === 'ssh1')?.target === 'root@10.0.0.9:22' &&
    list.find(c => c.key === 'tel1')?.target === '10.0.0.6:2323', r.text);
  r = await api('GET', '/api/webterminal/connections/ssh1', { token });
  const sshGet = r.json?.connection;
  check('GET ssh masks secrets + defaults', sshGet?.sshConfig?.port === 22 && sshGet.sshConfig.timeout === 10 &&
    sshGet.sshConfig.keepAlive === 60 && sshGet.sshConfig.password === '******' &&
    sshGet.sshConfig.privateKey === '******' && sshGet.sshConfig.passphrase === '******' &&
    sshGet.sshConfig.proxy?.password === '******', r.text);
  r = await api('GET', '/api/webterminal/connections/nope', { token });
  check('GET missing connection ret1', r.json?.ret === 1 && r.json?.msg === 'connection not found: nope', r.text);
  r = await api('PUT', '/api/webterminal/connections', { token, body: { ...sshGet, remark: 'updated' } });
  check('PUT ssh with masked secrets accepted', r.json?.ret === 0, r.text);
  // PUT with empty password preserves existing secret; verify by trusting host key and reading storage? Just verify GET still masks.
  const sshUpdate = JSON.parse(JSON.stringify(sshGet)); sshUpdate.remark = 'updated2';
  sshUpdate.sshConfig.password = ''; sshUpdate.sshConfig.privateKey = ''; sshUpdate.sshConfig.passphrase = ''; sshUpdate.sshConfig.proxy.password = '';
  r = await api('PUT', '/api/webterminal/connections', { token, body: sshUpdate });
  check('PUT ssh with empty secrets accepted', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/webterminal/connections/ssh1', { token });
  check('empty secrets preserved on update', r.json?.connection?.sshConfig?.password === '******' &&
    r.json.connection.sshConfig.privateKey === '******' && r.json.connection.sshConfig.proxy.password === '******', r.text);
  r = await api('PUT', '/api/webterminal/connections', { token, body: { ...localConn, name: 'Local Updated', localConfig: { shell: '/bin/sh', workDir: workDir, env: { A: 'B' } }, quickAccessDirs: ['/tmp'] } });
  check('PUT local connection update', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/webterminal/connections/local1', { token });
  check('local update reflected', r.json?.connection?.name === 'Local Updated' && r.json.connection.localConfig.env?.A === 'B' &&
    r.json.connection.shortcuts?.length === 1 && r.json.connection.quickAccessDirs?.length === 1, r.text);
  r = await api('PUT', '/api/webterminal/connections', { token, body: { ...localConn, key: 'nope' } });
  check('PUT missing connection ret3', r.json?.ret === 3 && r.json?.msg === 'connection not found: nope', r.text);
  r = await api('PUT', '/api/webterminal/connections/local1/quickaccess', { token, body: { quickAccessDirs: ['/tmp', '/etc'] } });
  check('PUT quickaccess', r.json?.ret === 0);
  r = await api('GET', '/api/webterminal/connections/local1', { token });
  check('quickaccess updated', JSON.stringify(r.json?.connection?.quickAccessDirs) === JSON.stringify(['/tmp', '/etc']), r.text);
  r = await api('PUT', '/api/webterminal/connections/nope/quickaccess', { token, body: { quickAccessDirs: ['/tmp'] } });
  check('quickaccess missing connection ret2', r.json?.ret === 2 && r.json?.msg === 'connection not found: nope', r.text);
  r = await api('PUT', '/api/webterminal/connections/ssh1/ssh-host-key', { token, body: { host: '10.0.0.9', port: 22, hostKey: 'ssh-ed25519 AAAA', hostKeyFingerprint: 'SHA256:abc', keyType: 'ssh-ed25519' } });
  check('trust ssh host key', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/webterminal/connections/ssh1', { token });
  check('host key fields saved', r.json?.connection?.sshConfig?.hostKey === 'ssh-ed25519 AAAA' &&
    r.json.connection.sshConfig.hostKeyFingerprint === 'SHA256:abc' && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(r.json.connection.sshConfig.hostKeyTrustedAt || ''), r.text);
  r = await api('PUT', '/api/webterminal/connections/ssh1/ssh-host-key', { token, body: { host: '10.0.0.9', port: 2222, hostKey: 'k', hostKeyFingerprint: 'f' } });
  check('host key target mismatch ret3', r.json?.ret === 3 && r.json?.msg === 'connection target changed while saving SSH host key: ssh1', r.text);
  r = await api('PUT', '/api/webterminal/connections/ssh1/ssh-host-key', { token, body: { host: '10.0.0.9', port: 22 } });
  check('host key required ret2', r.json?.ret === 2 && r.json?.msg === 'SSHHostKeyRequired', r.text);
  r = await api('DELETE', '/api/webterminal/connections/ssh1/ssh-host-key', { token });
  check('reset ssh host key', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/webterminal/connections/ssh1', { token });
  check('host key cleared', !r.json?.connection?.sshConfig?.hostKey && !r.json.connection.sshConfig.hostKeyFingerprint, r.text);
  r = await api('DELETE', '/api/webterminal/connections/nope/ssh-host-key', { token });
  check('reset missing host key ret1', r.json?.ret === 1 && r.json?.msg === 'connection not found: nope', r.text);

  r = await api('PUT', '/api/webterminal/connectionorderadjustment', { token, body: ['tel1', 'local1'] });
  check('connection order adjustment', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/webterminal/connections', { token });
  check('specified keys ordered first', r.json?.list?.[0]?.key === 'tel1' && r.json?.list?.[1]?.key === 'local1' && r.json?.list?.[2]?.key === 'ssh1', r.text);

  r = await api('POST', '/api/webterminal/connections/test', { token, body: { key: 't1', name: 'Test Local', type: 'local', localConfig: { shell: '/bin/sh' } } });
  check('test local connection success', r.json?.ret === 0 && r.json?.msg === 'ConnectionTestSuccess', r.text);
  r = await api('POST', '/api/webterminal/connections/test', { token, body: { key: 't2', name: 'Test Bad Local', type: 'local', localConfig: { shell: '/no/such/shell' } } });
  check('test local missing shell failure', r.json?.ret === 4 && r.json?.msg === 'connection failed: shell not found: /no/such/shell', r.text);
  r = await api('POST', '/api/webterminal/connections/test', { token, body: { key: 't3', name: 'Test SSH', type: 'ssh', sshConfig: { host: '127.0.0.1', port: 1, username: 'u', authType: 'password', password: 'p', timeout: 1 } } });
  check('test ssh failure generic', r.json?.ret === 4 && r.json?.msg === 'connection failed: SSH connection failed', r.text);

  // 3. globalshortcuts + splitlayout
  r = await api('GET', '/api/webterminal/globalshortcuts', { token });
  check('initial shortcuts null', r.json?.ret === 0 && r.json?.shortcuts === null, r.text);
  const shortcuts = [
    { id: 'g1', name: 'List', command: 'ls -la', hotkey: 'Ctrl+L', autoExecute: false, steps: [] },
    { id: 'g2', name: 'Multi', command: '', hotkey: 'Ctrl+M', autoExecute: true,
      steps: [{ command: 'pwd', autoExecute: true, delay: 100, description: 'd' }, { command: 'whoami', autoExecute: false, delay: 50, description: 'w' }] },
  ];
  r = await api('PUT', '/api/webterminal/globalshortcuts', { token, body: shortcuts });
  check('PUT global shortcuts', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/webterminal/globalshortcuts', { token });
  check('GET global shortcuts', r.json?.ret === 0 && r.json?.shortcuts?.length === 2 && r.json.shortcuts[1].steps?.length === 2 &&
    r.json.shortcuts[0].hotkey === 'Ctrl+L', r.text);
  r = await api('PUT', '/api/webterminal/globalshortcuts', { token, body: { bad: true } });
  check('PUT shortcuts bad JSON 400', r.status === 400 && r.json?.ret === 1 && r.json?.msg === 'RequestParseError', r.text);
  r = await api('GET', '/api/webterminal/splitlayout', { token });
  check('initial splitlayout absent', r.json?.ret === 0 && r.json?.exists === false && r.json?.layout === null, r.text);
  r = await api('PUT', '/api/webterminal/splitlayout', { token, body: { direction: 'vertical', isQuadLayout: true,
    panes: [{ paneId: 'p1', sessionId: 's1', connectionKey: 'local1' }, { paneId: 'p2', sessionId: '', connectionKey: 'ssh1' }] } });
  check('PUT splitlayout', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/webterminal/splitlayout', { token });
  check('GET splitlayout saved', r.json?.exists === true && r.json?.layout?.direction === 'vertical' && r.json?.layout?.isQuadLayout === true &&
    r.json?.layout?.panes?.length === 2 && r.json.layout.panes[0].connectionKey === 'local1' && !('sessionId' in r.json.layout.panes[1]) &&
    /^\d{4}-\d\d-\d\dT/.test(r.json.layout.savedAt || ''), r.text);
  r = await api('PUT', '/api/webterminal/splitlayout', { token, body: { direction: 1 } });
  check('PUT splitlayout bad JSON 400', r.status === 400 && r.json?.ret === 1 && r.json?.msg === 'RequestParseError', r.text);

  // 4. logs pagination
  r = await api('GET', '/api/webterminal/logs?page=1&pageSize=5', { token });
  check('logs pagination shape', r.json?.ret === 0 && r.json?.page === 1 && r.json?.pageSize === 5 && Array.isArray(r.json?.logs) &&
    r.json.logs.length === 5 && r.json.total >= 5 && r.json.logs[0].LogContent === 'SplitLayout saved: 2 panes, direction: vertical, quad: true' &&
    /^\d{4}\/\d\d\/\d\d \d\d:\d\d:\d\d$/.test(r.json.logs[0].LogTime) && r.json.logs[0].ShowTime === false && r.json.logs[0].Level === 'info', JSON.stringify(r.json).slice(0, 400));
  const totalLogs = r.json.total;
  r = await api('GET', '/api/webterminal/logs?page=999&pageSize=10', { token });
  check('logs out of range null', r.json?.ret === 0 && r.json?.logs === null && r.json?.page === 999 && r.json?.total === totalLogs, r.text);
  r = await api('GET', '/api/webterminal/logs?page=0&pageSize=0', { token });
  check('logs defaults page 1 size 10', r.json?.page === 1 && r.json?.pageSize === 10 && r.json?.logs?.length === Math.min(10, totalLogs), r.text);
  r = await api('GET', '/api/webterminal/logs?page=1&pageSize=1000', { token });
  check('logs contain connection test + CRUD entries', r.json?.logs?.some(l => l.LogContent === 'ConnectionTestSuccess [Test Local] type:local') &&
    r.json?.logs?.some(l => l.LogContent === 'ConnectionAddSuccess [Local One] type:local'), r.text.slice(0, 500));

  // 5. sessions: WS real PTY local
  r = await api('GET', '/api/webterminal/sessions', { token });
  check('initial sessions empty null', r.json?.ret === 0 && r.json?.list === null, r.text);
  // no ticket / bad ticket / unknown key
  r = await api('GET', '/api/webterminal/connect/local1');
  check('WS connect no ticket returns login invalid JSON', r.status === 200 && r.json?.ret === -1 && r.json?.msg === 'login invalid', r.text);
  const badTicket = await tempTicket(token, '/api/webterminal/connect/nope');
  r = await api('GET', `/api/webterminal/connect/nope?Lucky-Temp-Access-Ticket=${badTicket}`);
  check('WS connect unknown key ret1', r.status === 200 && r.json?.ret === 1 && r.json?.msg === 'connection not found: nope', r.text);
  // bad shell WS error event
  await api('POST', '/api/webterminal/connections', { token, body: { key: 'badlocal', name: 'Bad Local', type: 'local', localConfig: { shell: '/no/such/shell' } } });
  let ticket = await tempTicket(token, '/api/webterminal/connect/badlocal');
  let c = wsConnect(`ws://127.0.0.1:${HTTP_PORT}/api/webterminal/connect/badlocal?Lucky-Temp-Access-Ticket=${ticket}`);
  await waitFor(() => c.texts.length >= 2, 3000);
  check('WS bad connection emits connecting + error', c.texts[0]?.type === 'connecting' && c.texts[0]?.msg === 'Establishing connection...' &&
    c.texts[1]?.type === 'error' && c.texts[1]?.error === 'connection failed: shell not found: /no/such/shell', JSON.stringify(c.texts));
  await waitFor(() => c.isClosed(), 2000);
  check('WS bad connection closed', c.isClosed());
  await api('DELETE', '/api/webterminal/connections/badlocal', { token });

  ticket = await tempTicket(token, '/api/webterminal/connect/local1');
  c = wsConnect(`ws://127.0.0.1:${HTTP_PORT}/api/webterminal/connect/local1?Lucky-Temp-Access-Ticket=${ticket}`);
  await waitFor(() => c.texts.some(t => t.type === 'connected'), 4000);
  const connected = c.texts.find(t => t.type === 'connected');
  const sessionId = connected?.sessionId || '';
  check('WS connect emits connecting/connected', c.texts[0]?.type === 'connecting' && c.texts[0]?.conn?.key === 'local1' &&
    c.texts[0]?.conn?.target === '/bin/sh' && connected?.msg === 'Terminal connected' && typeof sessionId === 'string' && sessionId.length > 10,
    JSON.stringify(c.texts));
  await waitFor(() => c.bins.length > 0, 3000);
  check('WS receives initial shell output as binary', c.bins.length > 0, JSON.stringify(allBinText(c)));
  // env var was configured on connection
  c.ws.send('echo WT_MARKER_$A\r');
  await waitFor(() => allBinText(c).includes('WT_MARKER_B'), 4000);
  check('interactive local PTY echoes command output', allBinText(c).includes('WT_MARKER_B'), JSON.stringify(allBinText(c)));
  c.ws.send(new TextEncoder().encode('echo BINARY_INPUT_OK\r'));
  await waitFor(() => allBinText(c).includes('BINARY_INPUT_OK'), 4000);
  check('binary WS input reaches shell', allBinText(c).includes('BINARY_INPUT_OK'), JSON.stringify(allBinText(c)));
  c.ws.send(JSON.stringify({ type: 'resize', cols: 88, rows: 22 }));
  await sleep(150);
  r = await api('GET', `/api/webterminal/sessions/${sessionId}`, { token });
  check('session detail shape + resize applied', r.json?.ret === 0 && r.json?.session?.id === sessionId &&
    r.json.session.connectionKey === 'local1' && r.json.session.connectionType === 'local' &&
    r.json.session.state === 'active' && r.json.session.termSize?.cols === 88 && r.json.session.termSize?.rows === 22 &&
    r.json.session.clientIP === '127.0.0.1' && r.json.session.remark === '', r.text);
  r = await api('GET', '/api/webterminal/sessions', { token });
  check('session listed active', r.json?.ret === 0 && Array.isArray(r.json?.list) && r.json.list.length === 1 &&
    r.json.list[0].id === sessionId && r.json.list[0].state === 'active', r.text);
  r = await api('PUT', `/api/webterminal/sessions/${sessionId}/remark`, { token, body: { remark: 'my e2e session' } });
  check('session remark update', r.json?.ret === 0, r.text);
  r = await api('GET', `/api/webterminal/sessions/${sessionId}`, { token });
  check('session remark reflected', r.json?.session?.remark === 'my e2e session', r.text);
  r = await api('GET', `/api/webterminal/sessions/${sessionId}/stats`, { token });
  check('local session stats fields', r.json?.ret === 0 && r.json?.stats && typeof r.json.stats.cpuUsage === 'number' &&
    typeof r.json.stats.memTotal === 'number' && typeof r.json.stats.memUsed === 'number' &&
    typeof r.json.stats.memUsage === 'number' && typeof r.json.stats.diskTotal === 'number' &&
    typeof r.json.stats.diskUsage === 'number' && typeof r.json.stats.loadAverage === 'string' &&
    'swapTotal' in r.json.stats && 'uptime' in r.json.stats, r.text);
  r = await api('GET', '/api/webterminal/sessions/nope/stats', { token });
  check('stats missing session ret1', r.json?.ret === 1 && r.json?.msg === 'session not found: nope', r.text);

  // close connect WS -> detached, process stays alive
  c.ws.close();
  await waitFor(() => c.isClosed(), 2000);
  await sleep(150);
  r = await api('GET', `/api/webterminal/sessions/${sessionId}`, { token });
  check('closing WS detaches session', r.json?.session?.state === 'detached', r.text);

  // attach WS: replay buffer first, then attached JSON
  ticket = await tempTicket(token, `/api/webterminal/attach/${sessionId}`);
  let a = wsConnect(`ws://127.0.0.1:${HTTP_PORT}/api/webterminal/attach/${sessionId}?Lucky-Temp-Access-Ticket=${ticket}`);
  await waitFor(() => a.texts.some(t => t.type === 'attached'), 3000);
  const attached = a.texts.find(t => t.type === 'attached');
  check('attach emits replay binary then attached JSON', a.bins.length > 0 && a.all[0]?.type === 'bin' &&
    allBinText(a).includes('WT_MARKER_B') && attached?.sessionId === sessionId &&
    attached?.session?.state === 'active' && attached?.msg === 'Session attached', JSON.stringify(a.texts));
  a.ws.send('echo ATTACH_OK\r');
  await waitFor(() => allBinText(a).includes('ATTACH_OK'), 4000);
  check('attached WS receives live output', allBinText(a).includes('ATTACH_OK'), JSON.stringify(allBinText(a)));
  a.ws.close();
  await waitFor(() => a.isClosed(), 2000);
  await sleep(150);
  r = await api('GET', `/api/webterminal/sessions/${sessionId}`, { token });
  check('closing attached WS detaches again', r.json?.session?.state === 'detached', r.text);

  // 6. local SFTP / filebrowser endpoints
  const sftpDir = path.join(workDir, 'sftp');
  fs.mkdirSync(path.join(sftpDir, 'sub'), { recursive: true });
  fs.writeFileSync(path.join(sftpDir, 'hello.txt'), 'Hello SFTP\nline2\n');
  fs.writeFileSync(path.join(sftpDir, 'sub', 'a.txt'), 'A');
  fs.symlinkSync('hello.txt', path.join(sftpDir, 'link-good'));
  fs.symlinkSync('nope', path.join(sftpDir, 'link-bad'));
  const P = `/api/webterminal/sftp/${sessionId}`;
  r = await api('GET', `/api/webterminal/filebrowser/${sessionId}/support`, { token });
  check('filebrowser support local sftp', r.json?.ret === 0 && r.json?.supported === true && r.json?.sftp === true &&
    r.json?.scp === true && r.json?.canDownload === true && r.json?.canUpload === true && r.json?.mode === 'sftp', r.text);
  r = await api('GET', '/api/webterminal/filebrowser/nope/support', { token });
  check('support missing session ret1', r.json?.ret === 1 && r.json?.msg === 'session not found: nope', r.text);
  r = await api('GET', `${P}/list?path=${encodeURIComponent(sftpDir)}`, { token });
  const files = r.json?.files || [];
  check('sftp list dir sorted with symlink metadata', r.json?.ret === 0 && r.json?.mode === 'sftp' && r.json?.path === sftpDir &&
    files.length === 4 && files[0].name === 'hello.txt' && files[0].isDir === false && files[0].size === 17 &&
    /^-rw/.test(files[0].mode) && files.find(f => f.name === 'link-good')?.isSymlink === true &&
    files.find(f => f.name === 'link-good')?.linkTarget === 'hello.txt' &&
    files.find(f => f.name === 'link-good')?.linkStatus === 'unresolved' &&
    files.find(f => f.name === 'sub')?.isDir === true && /^drwx/.test(files.find(f => f.name === 'sub')?.mode || ''), r.text);
  r = await api('GET', `${P}/list?path=${encodeURIComponent(path.join(sftpDir, 'hello.txt'))}`, { token });
  check('sftp list file returns ret3', r.json?.ret === 3 && /failed to read directory/.test(r.json?.msg || ''), r.text);
  r = await api('GET', `${P}/list?path=${encodeURIComponent(path.join(sftpDir, 'nope'))}`, { token });
  check('sftp list missing ret3', r.json?.ret === 3 && /failed to read directory/.test(r.json?.msg || ''), r.text);
  r = await api('GET', `${P}/resolve-link?path=${encodeURIComponent(path.join(sftpDir, 'link-good'))}`, { token });
  check('resolve-link good file', r.json?.ret === 0 && r.json?.link?.isSymlink === true && r.json?.link?.linkTarget === 'hello.txt' &&
    r.json.link.linkStatus === 'ok' && r.json.link.resolvedPath === path.join(sftpDir, 'hello.txt'), r.text);
  r = await api('GET', `${P}/resolve-link?path=${encodeURIComponent(path.join(sftpDir, 'link-bad'))}`, { token });
  check('resolve-link broken missing', r.json?.ret === 0 && r.json?.link?.linkStatus === 'missing' && r.json?.link?.linkTarget === 'nope', r.text);
  r = await api('GET', `${P}/resolve-link?path=${encodeURIComponent(path.join(sftpDir, 'hello.txt'))}`, { token });
  check('resolve-link non-symlink official quirk', r.json?.ret === 0 && r.json?.link?.isSymlink === true && r.json?.link?.linkStatus === 'not_symlink', r.text);
  r = await api('GET', `${P}/resolve-link`, { token });
  check('resolve-link missing path ret1', r.json?.ret === 1 && r.json?.msg === 'Invalid path', r.text);
  r = await api('GET', `${P}/read?path=${encodeURIComponent(path.join(sftpDir, 'hello.txt'))}`, { token });
  check('sftp read file', r.json?.ret === 0 && r.json?.content === 'Hello SFTP\nline2\n' && r.json?.path === path.join(sftpDir, 'hello.txt'), r.text);
  r = await api('GET', `${P}/read?path=${encodeURIComponent(path.join(sftpDir, 'nope'))}`, { token });
  check('sftp read missing ret4', r.json?.ret === 4 && /failed to open file: open .*no such file/.test(r.json?.msg || ''), r.text);
  r = await api('GET', `${P}/read?path=${encodeURIComponent(sftpDir)}`, { token });
  check('sftp read dir ret5', r.json?.ret === 5 && /is a directory/.test(r.json?.msg || ''), r.text);
  r = await api('GET', `${P}/read`, { token });
  check('sftp read missing path ret1', r.json?.ret === 1 && r.json?.msg === 'path is required', r.text);
  r = await api('POST', `${P}/write`, { token, body: { path: path.join(sftpDir, 'written.txt'), content: 'Written Content\n' } });
  check('sftp write new file', r.json?.ret === 0 && r.json?.path === path.join(sftpDir, 'written.txt'), r.text);
  r = await api('POST', `${P}/write`, { token, body: { content: 'x' } });
  check('sftp write missing path ret1', r.json?.ret === 1 && r.json?.msg === 'path is required', r.text);
  r = await api('POST', `${P}/write`, { token, body: { path: path.join(sftpDir, 'nodir', 'nested.txt'), content: 'nested' } });
  check('sftp write creates parent dirs', r.json?.ret === 0 && fs.existsSync(path.join(sftpDir, 'nodir', 'nested.txt')), r.text);
  r = await api('POST', `${P}/mkdir`, { token, body: { path: path.join(sftpDir, 'newdir', 'deep') } });
  check('sftp mkdir nested', r.json?.ret === 0 && fs.statSync(path.join(sftpDir, 'newdir', 'deep')).isDirectory(), r.text);
  r = await api('POST', `${P}/mkdir`, { token, body: {} });
  check('sftp mkdir missing path ret0 quirk', r.json?.ret === 0, r.text);
  r = await api('POST', `${P}/touch`, { token, body: { path: path.join(sftpDir, 'touched.txt') } });
  check('sftp touch creates file', r.json?.ret === 0 && fs.existsSync(path.join(sftpDir, 'touched.txt')), r.text);
  r = await api('POST', `${P}/touch`, { token, body: {} });
  check('sftp touch missing path ret1', r.json?.ret === 1 && r.json?.msg === 'path is required', r.text);
  r = await api('POST', `${P}/rename`, { token, body: { oldPath: path.join(sftpDir, 'written.txt'), newPath: path.join(sftpDir, 'renamed.txt') } });
  check('sftp rename', r.json?.ret === 0 && fs.existsSync(path.join(sftpDir, 'renamed.txt')), r.text);
  r = await api('POST', `${P}/rename`, { token, body: { oldPath: path.join(sftpDir, 'nope'), newPath: path.join(sftpDir, 'x') } });
  check('sftp rename missing ret4', r.json?.ret === 4 && /rename .*no such file/.test(r.json?.msg || ''), r.text);
  r = await api('POST', `${P}/copy`, { token, body: { src_path: path.join(sftpDir, 'renamed.txt'), dst_path: path.join(sftpDir, 'copied.txt') } });
  check('sftp copy file', r.json?.ret === 0 && fs.readFileSync(path.join(sftpDir, 'copied.txt'), 'utf8') === 'Written Content\n', r.text);
  r = await api('POST', `${P}/copy`, { token, body: { src_path: path.join(sftpDir, 'sub'), dst_path: path.join(sftpDir, 'subcopy') } });
  check('sftp copy dir recursive', r.json?.ret === 0 && fs.readFileSync(path.join(sftpDir, 'subcopy', 'a.txt'), 'utf8') === 'A', r.text);
  r = await api('POST', `${P}/copy`, { token, body: {} });
  check('sftp copy missing fields ret1', r.json?.ret === 1 && r.json?.msg === 'src_path and dst_path are required', r.text);
  r = await api('POST', `${P}/copy`, { token, body: { src_path: path.join(sftpDir, 'nope'), dst_path: path.join(sftpDir, 'x') } });
  check('sftp copy missing src ret4', r.json?.ret === 4 && /^source not found: stat /.test(r.json?.msg || ''), r.text);
  r = await api('POST', `${P}/chmod`, { token, body: { path: path.join(sftpDir, 'copied.txt'), permissions: '0600' } });
  check('sftp chmod string octal', r.json?.ret === 0 && (fs.statSync(path.join(sftpDir, 'copied.txt')).mode & 0o777) === 0o600, r.text);
  r = await api('POST', `${P}/chmod`, { token, body: { path: path.join(sftpDir, 'copied.txt'), permissions: 600 } });
  check('sftp chmod numeric parse error 400', r.status === 400 && r.json?.ret === 1 && r.json?.msg === 'RequestParseError', r.text);
  r = await api('POST', `${P}/chmod`, { token, body: { path: path.join(sftpDir, 'copied.txt'), permissions: 'zzz' } });
  check('sftp chmod invalid permissions ret4', r.json?.ret === 4 && r.json?.msg === 'invalid permissions: zzz', r.text);
  r = await api('POST', `${P}/chmod`, { token, body: { permissions: '0644' } });
  check('sftp chmod missing path ret1', r.json?.ret === 1 && r.json?.msg === 'path and permissions are required', r.text);
  r = await api('DELETE', `${P}/remove?path=${encodeURIComponent(path.join(sftpDir, 'touched.txt'))}`, { token });
  check('sftp remove file', r.json?.ret === 0 && !fs.existsSync(path.join(sftpDir, 'touched.txt')), r.text);
  r = await api('DELETE', `${P}/remove?path=${encodeURIComponent(path.join(sftpDir, 'subcopy'))}`, { token });
  check('sftp remove directory recursive', r.json?.ret === 0 && !fs.existsSync(path.join(sftpDir, 'subcopy')), r.text);
  r = await api('DELETE', `${P}/remove?path=${encodeURIComponent(path.join(sftpDir, 'nope'))}`, { token });
  check('sftp remove missing ret4', r.json?.ret === 4 && /^failed to stat: lstat /.test(r.json?.msg || ''), r.text);
  r = await api('DELETE', `${P}/remove`, { token });
  check('sftp remove missing path ret1', r.json?.ret === 1 && r.json?.msg === 'path is required', r.text);

  // compress / preview / decompress / download
  r = await api('POST', `${P}/compress`, { token, body: { paths: [path.join(sftpDir, 'hello.txt'), path.join(sftpDir, 'copied.txt')], output_path: sftpDir, output_name: 'pack.tar.gz' } });
  check('sftp compress tar.gz', r.json?.ret === 0 && r.json?.output === path.join(sftpDir, 'pack.tar.gz') && fs.existsSync(path.join(sftpDir, 'pack.tar.gz')), r.text);
  r = await api('POST', `${P}/compress`, { token, body: { paths: [path.join(sftpDir, 'hello.txt')], output_path: sftpDir, output_name: 'pack.zip' } });
  check('sftp compress appends tar.gz suffix', r.json?.ret === 0 && r.json?.output === path.join(sftpDir, 'pack.zip.tar.gz'), r.text);
  r = await api('POST', `${P}/compress`, { token, body: { paths: [] } });
  check('sftp compress empty paths ret1', r.json?.ret === 1 && r.json?.msg === 'paths are required', r.text);
  r = await api('GET', `${P}/preview-archive?path=${encodeURIComponent(path.join(sftpDir, 'pack.tar.gz'))}`, { token });
  check('sftp preview archive content', r.json?.ret === 0 && r.json?.content === 'hello.txt\ncopied.txt\n' && r.json?.path === path.join(sftpDir, 'pack.tar.gz'), r.text);
  r = await api('GET', `${P}/preview-archive?path=${encodeURIComponent(path.join(sftpDir, 'hello.txt'))}`, { token });
  check('sftp preview unsupported format ret4', r.json?.ret === 4 && r.json?.msg === 'unsupported archive format: .txt', r.text);
  r = await api('GET', `${P}/preview-archive`, { token });
  check('sftp preview missing path ret1', r.json?.ret === 1 && r.json?.msg === 'path is required', r.text);
  r = await api('POST', `${P}/decompress`, { token, body: { file_path: path.join(sftpDir, 'pack.tar.gz'), output_path: path.join(sftpDir, 'unpack') } });
  check('sftp decompress tar.gz', r.json?.ret === 0 && fs.readFileSync(path.join(sftpDir, 'unpack', 'hello.txt'), 'utf8') === 'Hello SFTP\nline2\n', r.text);
  r = await api('POST', `${P}/decompress`, { token, body: {} });
  check('sftp decompress missing file_path ret1', r.json?.ret === 1 && r.json?.msg === 'file_path is required', r.text);
  r = await api('POST', `${P}/decompress`, { token, body: { file_path: path.join(sftpDir, 'hello.txt'), output_path: path.join(sftpDir, 'u2') } });
  check('sftp decompress unsupported format ret4', r.json?.ret === 4 && r.json?.msg === 'unsupported archive format: .txt', r.text);
  r = await api('GET', `${P}/download.withoutcompression?path=${encodeURIComponent(path.join(sftpDir, 'hello.txt'))}`, { token });
  check('sftp download.withoutcompression with admin token', r.status === 200 && r.text === 'Hello SFTP\nline2\n' &&
    /application\/octet-stream/.test(r.headers.get('content-type') || '') &&
    /attachment; filename="hello.txt"/.test(r.headers.get('content-disposition') || ''), r.status + ' ' + r.text.slice(0, 100));
  const dlPath = `${P}/download.withoutcompression`;
  const dlTicket = await tempTicket(token, dlPath, { path: path.join(sftpDir, 'hello.txt') });
  r = await api('GET', `${dlPath}?path=${encodeURIComponent(path.join(sftpDir, 'hello.txt'))}&Lucky-Temp-Access-Ticket=${dlTicket}`);
  check('sftp download.withoutcompression with temp ticket', r.status === 200 && r.text === 'Hello SFTP\nline2\n', r.status + ' ' + r.text.slice(0, 100));
  r = await api('GET', `${P}/download.withoutcompression?path=${encodeURIComponent(path.join(sftpDir, 'nope'))}`, { token });
  check('sftp download missing ret4', r.json?.ret === 4 && /^failed to stat: stat /.test(r.json?.msg || ''), r.text);
  r = await api('GET', `${P}/download.withoutcompression?path=${encodeURIComponent(sftpDir)}`, { token });
  check('sftp download dir ret5', r.json?.ret === 5 && r.json?.msg === 'cannot download directory', r.text);
  r = await api('GET', `${P}/download.withoutcompression`, { token });
  check('sftp download missing path ret1', r.json?.ret === 1 && r.json?.msg === 'path is required', r.text);

  // upload multipart + streaming
  const boundary = '----g21e2eboundary';
  const upTarget = path.join(sftpDir, 'multi.txt');
  const mp = `--${boundary}\r\nContent-Disposition: form-data; name="path"\r\n\r\n${upTarget}\r\n--${boundary}\r\nContent-Disposition: form-data; name="filename"\r\n\r\nmulti.txt\r\n--${boundary}\r\nContent-Disposition: form-data; name="file"; filename="multi.txt"\r\nContent-Type: application/octet-stream\r\n\r\nMULTI-DATA\r\n--${boundary}--\r\n`;
  r = await api('POST', `${P}/upload`, { token, rawBody: mp, headers: { 'Content-Type': `multipart/form-data; boundary=${boundary}` } });
  check('sftp upload multipart', r.json?.ret === 0 && r.json?.mode === 'sftp' && r.json?.path === upTarget &&
    fs.readFileSync(upTarget, 'utf8') === 'MULTI-DATA', r.text);
  const mpNoPath = `--${boundary}\r\nContent-Disposition: form-data; name="file"; filename="only.txt"\r\nContent-Type: application/octet-stream\r\n\r\nONLY\r\n--${boundary}--\r\n`;
  r = await api('POST', `${P}/upload`, { token, rawBody: mpNoPath, headers: { 'Content-Type': `multipart/form-data; boundary=${boundary}` } });
  check('sftp upload missing path ret1', r.json?.ret === 1 && r.json?.msg === 'path is required', r.text);
  r = await api('POST', `${P}/upload`, { token, rawBody: 'x', headers: { 'Content-Type': 'text/plain' } });
  check('sftp upload missing boundary ret1', r.json?.ret === 1 && /^parse form failed:/.test(r.json?.msg || ''), r.text);
  const streamTarget = path.join(sftpDir, 'stream.txt');
  r = await api('POST', `${P}/upload-streaming?path=${encodeURIComponent(streamTarget)}&filename=stream.txt`, { token, rawBody: 'STREAM-BODY', headers: { 'Content-Type': 'application/octet-stream' } });
  check('sftp upload streaming', r.json?.ret === 0 && r.json?.path === streamTarget && r.json?.size === 11 &&
    fs.readFileSync(streamTarget, 'utf8') === 'STREAM-BODY', r.text);
  r = await api('POST', `${P}/upload-streaming?path=${encodeURIComponent(streamTarget)}`, { token, rawBody: 'x', headers: { 'Content-Type': 'application/octet-stream' } });
  check('sftp upload streaming missing filename ret1', r.json?.ret === 1 && r.json?.msg === 'filename is required', r.text);

  // search WebSocket
  const searchPath = `${P}/search`;
  const searchParams = { path: sftpDir, keyword: 'hello', recursive: true, maxDepth: 5 };
  const st = await tempTicket(token, searchPath, searchParams);
  let sws = wsConnect(`ws://127.0.0.1:${HTTP_PORT}${searchPath}?${new URLSearchParams(searchParams)}&Lucky-Temp-Access-Ticket=${st}`);
  await waitFor(() => sws.texts.some(t => t.type === 'complete'), 4000);
  const startMsg = sws.texts.find(t => t.type === 'start');
  const scanMsgs = sws.texts.filter(t => t.type === 'scanning');
  const resultMsgs = sws.texts.filter(t => t.type === 'result');
  const completeMsg = sws.texts.find(t => t.type === 'complete');
  check('search WS emits start/scanning/result/complete', startMsg?.path === sftpDir && startMsg?.keyword === 'hello' &&
    scanMsgs.some(m => m.path === sftpDir) && resultMsgs.length >= 1 &&
    resultMsgs.some(m => m.file?.name === 'hello.txt' && m.file?.path === path.join(sftpDir, 'hello.txt') && m.file?.searchDir === sftpDir) &&
    resultMsgs.some(m => m.file?.path === path.join(sftpDir, 'unpack', 'hello.txt')) &&
    completeMsg?.count === resultMsgs.length && completeMsg?.scannedDirs >= 1 && completeMsg?.truncated === false, JSON.stringify(sws.texts).slice(0, 600));
  sws.ws.close();
  await sleep(100);

  // 7. telnet session with mock server
  const telEvents = [];
  let telSock = null;
  const telServer = net.createServer(sock => {
    telSock = sock;
    sock.on('data', d => { telEvents.push(Buffer.from(d)); });
    sock.write('login: ');
  });
  await new Promise(res => telServer.listen(0, '127.0.0.1', res));
  cleanupServers.push(telServer);
  const telPort = telServer.address().port;
  r = await api('POST', '/api/webterminal/connections', { token, body: { key: 'telws', name: 'TelWS', type: 'telnet',
    telnetConfig: { host: '127.0.0.1', port: telPort, username: 'alice', password: 'secret', timeout: 2 } } });
  check('create telnet ws connection', r.json?.ret === 0, r.text);
  r = await api('POST', '/api/webterminal/connections/test', { token, body: { key: 'tt', name: 'TTest', type: 'telnet', telnetConfig: { host: '127.0.0.1', port: telPort, timeout: 2 } } });
  check('test telnet connection success', r.json?.ret === 0 && r.json?.msg === 'ConnectionTestSuccess', r.text);
  ticket = await tempTicket(token, '/api/webterminal/connect/telws');
  let tc = wsConnect(`ws://127.0.0.1:${HTTP_PORT}/api/webterminal/connect/telws?Lucky-Temp-Access-Ticket=${ticket}`);
  await waitFor(() => tc.texts.some(t => t.type === 'connected'), 4000);
  const telSid = tc.texts.find(t => t.type === 'connected')?.sessionId || '';
  await waitFor(() => telEvents.some(b => b.includes(Buffer.from('secret\r\n'))), 3000);
  const telAll = Buffer.concat(telEvents);
  check('telnet session negotiates NAWS + auto-login', telAll.includes(Buffer.from([0xff, 0xfb, 0x18])) &&
    telAll.includes(Buffer.from([0xff, 0xfb, 0x1f])) && telAll.includes(Buffer.from([0xff, 0xfa, 0x1f])) &&
    telAll.includes(Buffer.from('alice\r\n')) && telAll.includes(Buffer.from('secret\r\n')), JSON.stringify(telAll.toString('latin1')));
  tc.ws.send('hello telnet\r');
  await waitFor(() => telEvents.some(b => b.includes(Buffer.from('hello telnet\r'))), 3000);
  check('telnet input forwarded to socket', telEvents.some(b => b.includes(Buffer.from('hello telnet\r'))));
  tc.ws.send(JSON.stringify({ type: 'resize', cols: 90, rows: 25 }));
  await waitFor(() => telEvents.some(b => b.includes(Buffer.from([0xff, 0xfa, 0x1f, 0x00, 90, 0x00, 25, 0xff, 0xf0]))), 3000);
  check('telnet resize emits NAWS subnegotiation', telEvents.some(b => b.includes(Buffer.from([0xff, 0xfa, 0x1f, 0x00, 90, 0x00, 25, 0xff, 0xf0]))));
  r = await api('GET', `/api/webterminal/sessions/${telSid}/stats`, { token });
  check('telnet stats unsupported ret2', r.json?.ret === 2 && r.json?.msg === 'System stats not supported', r.text);
  r = await api('GET', `/api/webterminal/filebrowser/${telSid}/support`, { token });
  check('telnet filebrowser unsupported shape', r.json?.ret === 0 && r.json?.supported === false && r.json?.mode === '' &&
    r.json?.canDownload === false && r.json?.canUpload === false, r.text);
  tc.ws.close();
  await waitFor(() => tc.isClosed(), 2000);
  r = await api('DELETE', `/api/webterminal/sessions/${telSid}`, { token });
  check('close telnet session', r.json?.ret === 0, r.text);
  try { if (telSock) telSock.destroy(); } catch {}
  await api('DELETE', '/api/webterminal/connections/telws', { token });

  // 8. close local session + error cases
  r = await api('DELETE', `/api/webterminal/sessions/${sessionId}`, { token });
  check('close local session', r.json?.ret === 0, r.text);
  r = await api('GET', `/api/webterminal/sessions/${sessionId}`, { token });
  check('closed session not found', r.json?.ret === 1 && r.json?.msg === `session not found: ${sessionId}`, r.text);
  r = await api('DELETE', `/api/webterminal/sessions/nope`, { token });
  check('delete missing session ret1', r.json?.ret === 1 && r.json?.msg === 'session not found: nope', r.text);
  r = await api('PUT', '/api/webterminal/sessions/nope/remark', { token, body: { remark: 'x' } });
  check('remark missing session ret2', r.json?.ret === 2 && r.json?.msg === 'session not found: nope', r.text);
  r = await api('GET', '/api/webterminal/sessions', { token });
  check('sessions list empty null after close', r.json?.ret === 0 && r.json?.list === null, r.text);

  // 8b. auth/ticket rejection, concurrent sessions, maxSessions, exit lifecycle, connection delete
  r = await api('GET', '/api/webterminal/config', { token: 'not-a-real-token' });
  check('invalid admin token rejected with login invalid', r.status === 200 && r.json?.ret === -1 && r.json?.msg === 'login invalid', r.text);
  r = await api('GET', '/api/webterminal/config', { headers: { 'Lucky-Temp-Access-Ticket': 'bogus-ticket' } });
  check('bogus temp ticket rejected', r.status === 200 && r.json?.ret === -1 && r.json?.msg === 'login invalid', r.text);
  r = await api('GET', '/api/webterminal/connect/local1', { token });
  check('WS connect rejects admin token without temp ticket', r.status === 200 && r.json?.ret === -1 && r.json?.msg === 'login invalid', r.text);
  r = await api('GET', '/api/webterminal/attach/nope', { token });
  check('WS attach rejects admin token without temp ticket', r.status === 200 && r.json?.ret === -1 && r.json?.msg === 'login invalid', r.text);
  const wrongPathTicket = await tempTicket(token, '/api/webterminal/connect/local1');
  r = await api('GET', `/api/webterminal/attach/nope?Lucky-Temp-Access-Ticket=${wrongPathTicket}`);
  check('temp ticket bound to method+path rejects other endpoint', r.status === 200 && r.json?.ret === -1 && r.json?.msg === 'login invalid', r.text);
  const oneTimeTicket = await tempTicket(token, '/api/webterminal/connect/local1');
  r = await api('GET', `/api/webterminal/connect/local1?Lucky-Temp-Access-Ticket=${oneTimeTicket}`);
  check('valid ticket without WS upgrade reaches handler', r.status === 200 && r.json?.ret === 1 && r.json?.msg === 'invalid websocket upgrade', r.text);
  r = await api('GET', `/api/webterminal/connect/local1?Lucky-Temp-Access-Ticket=${oneTimeTicket}`);
  check('temp ticket is single-use', r.status === 200 && r.json?.ret === -1 && r.json?.msg === 'login invalid', r.text);

  // two concurrent local PTY sessions + maxSessions cap
  r = await api('PUT', '/api/webterminal/config', { token, body: { idleTimeout: 30, bufferSize: 1024, heartbeatInterval: 30, maxSessions: 2, sessionKeepAlive: 60 } });
  check('set maxSessions=2', r.json?.ret === 0, r.text);
  ticket = await tempTicket(token, '/api/webterminal/connect/local1');
  let c1 = wsConnect(`ws://127.0.0.1:${HTTP_PORT}/api/webterminal/connect/local1?Lucky-Temp-Access-Ticket=${ticket}`);
  await waitFor(() => c1.texts.some(t => t.type === 'connected'), 4000);
  const sid1 = c1.texts.find(t => t.type === 'connected')?.sessionId || '';
  ticket = await tempTicket(token, '/api/webterminal/connect/local1');
  let c2 = wsConnect(`ws://127.0.0.1:${HTTP_PORT}/api/webterminal/connect/local1?Lucky-Temp-Access-Ticket=${ticket}`);
  await waitFor(() => c2.texts.some(t => t.type === 'connected'), 4000);
  const sid2 = c2.texts.find(t => t.type === 'connected')?.sessionId || '';
  check('two concurrent local sessions created', sid1.length > 10 && sid2.length > 10 && sid1 !== sid2, `${sid1} ${sid2}`);
  c1.ws.send('echo CONCURRENT_ONE\r');
  c2.ws.send('echo CONCURRENT_TWO\r');
  await waitFor(() => allBinText(c1).includes('CONCURRENT_ONE'), 4000);
  await waitFor(() => allBinText(c2).includes('CONCURRENT_TWO'), 4000);
  check('concurrent sessions isolate interactive output', allBinText(c1).includes('CONCURRENT_ONE') && !allBinText(c1).includes('CONCURRENT_TWO') && allBinText(c2).includes('CONCURRENT_TWO') && !allBinText(c2).includes('CONCURRENT_ONE'), allBinText(c1) + ' | ' + allBinText(c2));
  r = await api('GET', '/api/webterminal/sessions', { token });
  check('sessions list accounts both active sessions', r.json?.ret === 0 && Array.isArray(r.json?.list) && r.json.list.length === 2 && r.json.list.some(s => s.id === sid1) && r.json.list.some(s => s.id === sid2), r.text);
  ticket = await tempTicket(token, '/api/webterminal/connect/local1');
  let c3 = wsConnect(`ws://127.0.0.1:${HTTP_PORT}/api/webterminal/connect/local1?Lucky-Temp-Access-Ticket=${ticket}`);
  await waitFor(() => c3.texts.length >= 2, 3000);
  check('maxSessions rejects third concurrent connection', c3.texts[0]?.type === 'connecting' && c3.texts[1]?.type === 'error' && c3.texts[1]?.error === 'connection failed: max sessions reached: 2', JSON.stringify(c3.texts));
  await waitFor(() => c3.isClosed(), 2000);
  r = await api('DELETE', `/api/webterminal/sessions/${sid1}`, { token });
  check('delete first concurrent session', r.json?.ret === 0, r.text);
  await waitFor(() => c1.isClosed(), 2000);
  check('server closes WS of deleted session', c1.isClosed());
  c2.ws.send('exit\r');
  await waitFor(() => c2.isClosed(), 4000);
  check('shell exit closes WS', c2.isClosed());
  await sleep(150);
  r = await api('GET', `/api/webterminal/sessions/${sid2}`, { token });
  check('exited session removed from registry', r.json?.ret === 1 && r.json?.msg === `session not found: ${sid2}`, r.text);
  r = await api('GET', '/api/webterminal/sessions', { token });
  check('sessions list null after concurrent lifecycle', r.json?.ret === 0 && r.json?.list === null, r.text);
  r = await api('PUT', '/api/webterminal/config', { token, body: { idleTimeout: 30, bufferSize: 1024, heartbeatInterval: 30, maxSessions: 20, sessionKeepAlive: 60 } });
  check('restore session config defaults for persistence', r.json?.ret === 0, r.text);

  // deleting a connection terminates sessions bound to it
  r = await api('POST', '/api/webterminal/connections', { token, body: { key: 'tempdel', name: 'Temp Delete', type: 'local', localConfig: { shell: '/bin/sh' } } });
  check('create temporary connection', r.json?.ret === 0, r.text);
  ticket = await tempTicket(token, '/api/webterminal/connect/tempdel');
  let cd = wsConnect(`ws://127.0.0.1:${HTTP_PORT}/api/webterminal/connect/tempdel?Lucky-Temp-Access-Ticket=${ticket}`);
  await waitFor(() => cd.texts.some(t => t.type === 'connected'), 4000);
  const delSid = cd.texts.find(t => t.type === 'connected')?.sessionId || '';
  r = await api('DELETE', '/api/webterminal/connections/tempdel', { token });
  check('DELETE connection by key', r.json?.ret === 0, r.text);
  await waitFor(() => cd.isClosed(), 2000);
  check('deleting connection closes its active session WS', cd.isClosed());
  r = await api('GET', `/api/webterminal/sessions/${delSid}`, { token });
  check('deleted connection session removed', r.json?.ret === 1 && r.json?.msg === `session not found: ${delSid}`, r.text);
  r = await api('GET', '/api/webterminal/connections/tempdel', { token });
  check('deleted connection GET missing ret1', r.json?.ret === 1 && r.json?.msg === 'connection not found: tempdel', r.text);
  r = await api('DELETE', '/api/webterminal/connections/tempdel', { token });
  check('deleting missing connection ret1', r.json?.ret === 1 && r.json?.msg === 'connection not found: tempdel', r.text);

  // 9. restart persistence from LKCF
  await stop();
  const lkcfPath = path.join(dataDir, 'lucky_webterminal.lkcf');
  check('webterminal config written as LKCF v2', fs.existsSync(lkcfPath) &&
    fs.readFileSync(lkcfPath).subarray(0, 4).toString() === 'LKCF' &&
    !fs.readFileSync(lkcfPath).includes(Buffer.from('Local Updated')));
  await start();
  token = await login();
  r = await api('GET', '/api/webterminal/config', { token });
  check('session config survives restart', r.json?.config?.idleTimeout === 30 && r.json.config.bufferSize === 1024 &&
    r.json.config.maxSessions === 20, r.text);
  r = await api('GET', '/api/webterminal/connections', { token });
  check('connections + order survive restart', r.json?.list?.length === 3 && r.json?.list?.[0]?.key === 'tel1' &&
    r.json?.list?.[1]?.key === 'local1' && r.json?.list?.[1]?.name === 'Local Updated', r.text);
  r = await api('GET', '/api/webterminal/connections/ssh1', { token });
  check('ssh secrets preserved + masked after restart', r.json?.connection?.sshConfig?.password === '******' &&
    r.json.connection.sshConfig.privateKey === '******' && r.json.connection.sshConfig.proxy.password === '******', r.text);
  r = await api('GET', '/api/webterminal/connections/local1', { token });
  check('local connection extras survive restart', r.json?.connection?.localConfig?.env?.A === 'B' &&
    JSON.stringify(r.json.connection.quickAccessDirs) === JSON.stringify(['/tmp', '/etc']) &&
    r.json.connection.shortcuts?.length === 1, r.text);
  r = await api('GET', '/api/webterminal/globalshortcuts', { token });
  check('global shortcuts survive restart', r.json?.shortcuts?.length === 2 && r.json.shortcuts[0].id === 'g1', r.text);
  r = await api('GET', '/api/webterminal/splitlayout', { token });
  check('splitlayout survives restart', r.json?.exists === true && r.json?.layout?.direction === 'vertical' &&
    r.json?.layout?.panes?.length === 2, r.text);
  r = await api('DELETE', '/api/webterminal/splitlayout', { token });
  check('DELETE splitlayout', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/webterminal/splitlayout', { token });
  check('splitlayout cleared', r.json?.exists === false && r.json?.layout === null, r.text);
  r = await api('GET', '/api/webterminal/logs', { token });
  check('startup log includes loaded connection count', r.json?.logs?.some(l => l.LogContent === 'WebTerminal module started, 3 connections loaded'), r.text.slice(0, 400));

  await stop();
} catch (e) {
  failed++;
  failures.push('fatal: ' + (e.stack || e.message));
  console.error('FATAL', e);
  await stop();
}
for (const s of cleanupServers) { try { s.close(); } catch {} }
try { fs.rmSync(tmpRoot, { recursive: true, force: true }); } catch {}
console.log(`\nLUCKY-RS WEBTERMINAL E2E RESULT: ${passed} passed, ${failed} failed`);
if (failed) { for (const f of failures) console.log(' - ' + f); process.exit(1); }
process.exit(0);
