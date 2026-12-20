// Dedicated Rust Ftpserver E2E: API + real FTP/FTPS data plane (raw protocol client).
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import tls from 'node:tls';

const ROOT = path.resolve(import.meta.dirname, '..');
const BIN = process.env.LUCKY_BIN || path.join(ROOT, 'target/release/lucky-rs');
const WEB = process.env.LUCKY_WEB_DIR || path.join(ROOT, 'web');
const HTTP_PORT = Number(process.env.E2E_PORT || 19321);
const HTTPS_PORT = HTTP_PORT + 1;
const PASSWORD = 'e2e-pass-123';
const BASE = `http://127.0.0.1:${HTTP_PORT}`;
const sleep = ms => new Promise(r => setTimeout(r, ms));
function freePort() {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.unref();
    s.on('error', reject);
    s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => resolve(p)); });
  });
}
async function bindable(port) {
  return await new Promise(resolve => {
    const s = net.createServer();
    s.unref();
    s.once('error', () => resolve(false));
    s.listen(port, '127.0.0.1', () => s.close(() => resolve(true)));
  });
}
async function freePassiveRange(count) {
  for (let attempt = 0; attempt < 300; attempt++) {
    const base = await freePort();
    if (base + count > 65000) continue;
    let ok = true;
    for (let i = 0; i < count; i++) {
      if (!(await bindable(base + i))) { ok = false; break; }
    }
    if (ok) return base;
  }
  throw new Error('no free passive port range');
}
const PASV_START = await freePassiveRange(8);
const PASV_END = PASV_START + 7;
let FTP_PORT = await freePort();
while (FTP_PORT >= PASV_START && FTP_PORT <= PASV_END) FTP_PORT = await freePort();
const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'lucky-rs-ftp-'));
const dataDir = path.join(tmpRoot, 'data');
const rootDir = path.join(tmpRoot, 'root');
const dirA = path.join(tmpRoot, 'a');
const dirB = path.join(tmpRoot, 'b');
const storeDir = path.join(tmpRoot, 'store');
fs.mkdirSync(path.join(rootDir, 'sub'), { recursive: true });
fs.mkdirSync(dirA, { recursive: true });
fs.mkdirSync(dirB, { recursive: true });
fs.mkdirSync(storeDir, { recursive: true });
fs.writeFileSync(path.join(rootDir, 'root.txt'), 'root-data');
fs.writeFileSync(path.join(rootDir, 'sub', 'inner.txt'), 'inner');
fs.writeFileSync(path.join(dirA, 'a.txt'), 'AAA');
fs.writeFileSync(path.join(dirB, 'b.txt'), 'BBB');
fs.writeFileSync(path.join(storeDir, 's.txt'), 'stored');
fs.writeFileSync(path.join(tmpRoot, 'secret.txt'), 'top-secret');

let proc = null, serverLog = '', passed = 0, failed = 0;
const failures = [];
function check(name, cond, extra = '') {
  if (cond) { passed++; console.log(`  ok  ${name}`); }
  else { failed++; failures.push(`${name}${extra ? ': ' + extra : ''}`); console.log(`FAIL  ${name}${extra ? ': ' + extra : ''}`); }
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
async function api(method, p, { token, body } = {}) {
  const h = {};
  if (token) h['Lucky-Admin-Token'] = token;
  if (body !== undefined) h['Content-Type'] = 'application/json';
  const r = await fetch(BASE + p, { method, headers: h, body: body !== undefined ? JSON.stringify(body) : undefined });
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

class FtpClient {
  constructor({ implicitTLS = false } = {}) {
    this.implicitTLS = implicitTLS;
    this.buf = '';
    this.cur = null;
    this.resolvers = [];
    this.replies = [];
    this.closed = false;
    this.tlsData = false;
    this.sock = null;
  }
  attach(sock) {
    this.sock = sock;
    sock.on('data', d => {
      this.buf += d.toString('latin1');
      let idx;
      while ((idx = this.buf.indexOf('\r\n')) >= 0) {
        const line = this.buf.slice(0, idx);
        this.buf = this.buf.slice(idx + 2);
        this.onLine(line);
      }
    });
    sock.on('error', e => { this.closed = true; this.rejectAll(e); });
    sock.on('close', () => { this.closed = true; this.rejectAll(new Error('socket closed')); });
  }
  rejectAll(err) { while (this.resolvers.length) this.resolvers.shift().reject(err); }
  onLine(line) {
    if (!this.cur) {
      const m = /^(\d{3})([ -])/.exec(line);
      if (!m) return;
      if (m[2] === ' ') { this.emit(line); return; }
      this.cur = { code: m[1], lines: [line] };
    } else {
      this.cur.lines.push(line);
      if (line.startsWith(this.cur.code + ' ')) {
        const msg = this.cur.lines.join('\r\n');
        this.cur = null;
        this.emit(msg);
      }
    }
  }
  emit(msg) {
    if (this.resolvers.length) this.resolvers.shift().resolve(msg);
    else this.replies.push(msg);
  }
  wait(timeout = 4000) {
    if (this.replies.length) return Promise.resolve(this.replies.shift());
    if (this.closed) return Promise.reject(new Error('socket closed'));
    return new Promise((resolve, reject) => {
      const entry = { resolve, reject };
      entry.timer = setTimeout(() => {
        const i = this.resolvers.indexOf(entry);
        if (i >= 0) this.resolvers.splice(i, 1);
        reject(new Error('FTP reply timeout'));
      }, timeout);
      const origResolve = resolve;
      entry.resolve = v => { clearTimeout(entry.timer); origResolve(v); };
      this.resolvers.push(entry);
    });
  }
  async connect() {
    await new Promise((resolve, reject) => {
      let sock;
      if (this.implicitTLS) {
        sock = tls.connect({ host: '127.0.0.1', port: FTP_PORT, rejectUnauthorized: false });
        this.attach(sock);
        sock.once('secureConnect', resolve);
        sock.once('error', reject);
      } else {
        sock = net.createConnection({ host: '127.0.0.1', port: FTP_PORT });
        this.attach(sock);
        sock.once('connect', resolve);
        sock.once('error', reject);
      }
    });
    this.greeting = await this.wait();
    return this.greeting;
  }
  async cmd(line, timeout = 4000) {
    if (this.closed) throw new Error('socket closed before ' + line);
    this.sock.write(line + '\r\n');
    return await this.wait(timeout);
  }
  async code(line, expected) {
    const rep = await this.cmd(line);
    const c = Number(rep.slice(0, 3));
    if (expected !== undefined && c !== expected) throw new Error(`${line} expected ${expected} got ${rep}`);
    return rep;
  }
  async login(user, pass) {
    await this.code('USER ' + user, 331);
    return await this.code('PASS ' + pass, 230);
  }
  async upgradeTLS() {
    const raw = this.sock;
    raw.removeAllListeners('data');
    raw.removeAllListeners('error');
    raw.removeAllListeners('close');
    this.buf = ''; this.cur = null; this.resolvers = []; this.replies = [];
    const t = tls.connect({ socket: raw, rejectUnauthorized: false });
    this.attach(t);
    await new Promise((resolve, reject) => { t.once('secureConnect', resolve); t.once('error', reject); });
  }
  parsePassive(rep) {
    if (rep.startsWith('229')) {
      const m = rep.match(/\(\|\|\|(\d+)\|\)/);
      if (!m) throw new Error('bad EPSV reply ' + rep);
      return Number(m[1]);
    }
    const m = rep.match(/\((\d+),(\d+),(\d+),(\d+),(\d+),(\d+)\)/);
    if (!m) throw new Error('bad PASV reply ' + rep);
    return Number(m[5]) * 256 + Number(m[6]);
  }
  async openData(extended = false) {
    const rep = await this.cmd(extended ? 'EPSV' : 'PASV');
    if (!/^(227|229)/.test(rep)) throw new Error('passive failed: ' + rep);
    const port = this.parsePassive(rep);
    this.lastPassivePort = port;
    let ds;
    if (this.tlsData) {
      // Do not wait for TLS secureConnect here: the server accepts the data
      // socket and performs the TLS handshake only after the transfer command.
      ds = tls.connect({ host: '127.0.0.1', port, rejectUnauthorized: false });
      ds.on('error', () => {});
      await sleep(20);
    } else {
      ds = net.createConnection({ host: '127.0.0.1', port });
      await new Promise((resolve, reject) => { ds.once('connect', resolve); ds.once('error', reject); });
    }
    return ds;
  }
  collect(ds) {
    const chunks = [];
    ds.on('data', d => chunks.push(d));
    const ended = new Promise(resolve => {
      ds.once('end', resolve); ds.once('close', resolve); ds.once('error', resolve);
    });
    return { ended, data: () => Buffer.concat(chunks) };
  }
  async download(cmd, { extended = false } = {}) {
    const ds = await this.openData(extended);
    const col = this.collect(ds);
    const r1 = await this.cmd(cmd);
    const r2 = await this.wait();
    await Promise.race([col.ended, sleep(600)]);
    ds.destroy();
    return { r1, r2, data: col.data().toString('latin1') };
  }
  async upload(cmd, data) {
    const ds = await this.openData(false);
    const r1 = await this.cmd(cmd);
    ds.write(data);
    ds.end();
    const r2 = await this.wait();
    ds.destroy();
    return { r1, r2 };
  }
  async close() {
    if (!this.sock || this.closed) return;
    try { await this.cmd('QUIT'); } catch {}
    try { this.sock.destroy(); } catch {}
    this.closed = true;
  }
}

function userObj(extra = {}) {
  return { Username: '', Password: '', Dirs: '', ReadOnly: false, MountList: [], ...extra };
}
let token, storeKey, origConf;
try {
  await start();
  token = await login();

  // 1. API guards and initial config/status/logs
  let r = await api('GET', '/api/ftpserver/configure');
  check('ftpserver API requires auth', r.json?.ret === -1, r.text);
  r = await api('GET', '/api/ftpserver/status');
  check('ftpserver status API requires auth', r.json?.ret === -1, r.text);
  r = await api('GET', '/api/ftpserver/logs');
  check('ftpserver logs API requires auth', r.json?.ret === -1, r.text);
  {
    const ur = await fetch(BASE + '/api/ftpserver/configure', { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: '{}' });
    const uj = await ur.json();
    check('ftpserver configure PUT requires auth', uj?.ret === -1, JSON.stringify(uj));
  }
  r = await api('GET', '/api/ftpserver/configure', { token });
  origConf = r.json?.configure;
  check('initial configure ret0 + default fields', r.json?.ret === 0 &&
    origConf?.Enable === false && origConf?.Network === 'tcp' && origConf?.Port === 12121 &&
    origConf?.PassivePortStart === 12122 && origConf?.PassivePortEnd === 12132 && origConf?.Users === null &&
    origConf?.AutoFireWall === true && origConf?.AdvancedParametersShow === false && origConf?.TLSRequired === 0 &&
    origConf?.ActiveTransferPortNon20 === false && origConf?.IdleTimeout === 1800 && origConf?.ConnectionTimeout === 15 &&
    origConf?.DisableMLSD === true && origConf?.DisableMLST === true && origConf?.DisableMFMT === false &&
    origConf?.['DisableLISTArgs '] === false && origConf?.DisableSite === false && origConf?.DisableActiveMode === false &&
    origConf?.DisableSTAT === false && origConf?.DisableSYST === false && origConf?.EnableHASH === false &&
    origConf?.EnableCOMB === false && origConf?.DefaultTransferType === 1 &&
    origConf?.ActiveConnectionsCheck === 0 && origConf?.PasvConnectionsCheck === 0 && origConf?.ConfVersion === 2, r.text);
  check('configure uses official DisableLISTArgs trailing-space key only', 'DisableLISTArgs ' in origConf && !('DisableLISTArgs' in origConf));
  r = await api('GET', '/api/ftpserver/status', { token });
  check('initial status shape', r.json?.ret === 0 && r.json?.status === false && r.json?.errMsg === '', r.text);
  r = await api('GET', '/api/ftpserver/logs?page=1&pageSize=10', { token });
  check('initial logs shape', r.json?.ret === 0 && r.json?.logs === null && r.json?.page === 1 && r.json?.pageSize === 10 && r.json?.total === 0, r.text);

  // 2. validation
  {
    const br = await fetch(BASE + '/api/ftpserver/configure', { method: 'PUT', headers: { 'Content-Type': 'application/json', 'Lucky-Admin-Token': token }, body: 'not-json' });
    const bj = await br.json();
    check('invalid JSON configure ret1 exact msg', bj?.ret === 1 && bj?.msg === '无效的配置数据', JSON.stringify(bj));
    r = await api('GET', '/api/ftpserver/configure', { token });
    check('invalid JSON PUT did not change config', r.json?.configure?.Enable === false && r.json?.configure?.Port === 12121);
  }
  r = await api('PUT', '/api/ftpserver/configure', { token, body: { ...origConf, PassivePortStart: PASV_END, PassivePortEnd: PASV_START } });
  check('reversed passive range ret2 exact error', r.status === 200 && r.json?.ret === 2 && r.json?.msg === 'PassiveModeStartPortCannotBeGreaterThanEndPort', r.text);
  r = await api('GET', '/api/ftpserver/configure', { token });
  check('invalid PUT did not change config', r.json?.configure?.Enable === false && r.json?.configure?.PassivePortStart === 12122);

  // 3. create storage item and enable FTP with users
  r = await api('POST', '/api/storagemanagement/list', { token, body: { Type: 'local', Enable: true, Remark: 'FTP Store', Writable: true, Params: { LocalPath: storeDir } } });
  storeKey = r.json?.key;
  check('storage item created for store mount', r.json?.ret === 0 && typeof storeKey === 'string');
  const alice = userObj({ Username: 'alice', Password: 'pw1', MountList: [
    { Type: 'local', Param: dirA, DisplayName: 'Alpha', Writable: true },
    { Type: 'local', Param: dirB, DisplayName: 'Beta', Writable: false },
  ]});
  const single = userObj({ Username: 'single', Password: 'pw2', MountList: [{ Type: 'local', Param: rootDir, DisplayName: 'Solo', Writable: true }] });
  const storer = userObj({ Username: 'storer', Password: 'pw3', MountList: [
    { Type: 'store', Param: storeKey, DisplayName: 'Vault', Writable: true },
    { Type: 'local', Param: dirA, DisplayName: 'Alpha', Writable: true },
  ]});
  const ro = userObj({ Username: 'ro', Password: 'pw4', ReadOnly: true, MountList: [{ Type: 'local', Param: dirA, DisplayName: 'Alpha', Writable: true }] });
  const abnormal = userObj({ Username: 'legacy', Password: 'pw5', Modify: true, MountList: [{ Type: 'local', Param: dirA, DisplayName: 'A', Writable: true }] });
  const enabledConf = { ...origConf, Enable: true, Port: FTP_PORT, PassivePortStart: PASV_START, PassivePortEnd: PASV_END, Users: [alice, single, storer, ro, abnormal] };
  r = await api('PUT', '/api/ftpserver/configure', { token, body: enabledConf });
  check('PUT enabled config ret0', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/ftpserver/status', { token });
  check('status true after enable', r.json?.status === true && r.json?.errMsg === '' && r.json?.ret === 0, r.text);
  r = await api('GET', '/api/ftpserver/configure', { token });
  const confNow = r.json?.configure;
  const uAlice = confNow?.Users?.find(u => u.Username === 'alice');
  const uRo = confNow?.Users?.find(u => u.Username === 'ro');
  const uLegacy = confNow?.Users?.find(u => u.Username === 'legacy');
  check('configure normalizes users + mounts', confNow?.Enable === true && confNow?.Port === FTP_PORT &&
    uAlice?.Dirs === '' && uAlice?.ReadOnly === false && uAlice?.MountList?.length === 2 &&
    uAlice.MountList[0].Type === 'local' && uAlice.MountList[0].Param === dirA && uAlice.MountList[0].DisplayName === 'Alpha' &&
    uAlice.MountList[0].Writable === true && uAlice.MountList[0].IsLocalDir === true && uAlice.MountList[0].InvalidMsg === '' &&
    uAlice.MountList[1].Writable === false && !('Modify' in uAlice), JSON.stringify(uAlice));
  check('ReadOnly + Modify normalization', uRo?.ReadOnly === true && uLegacy?.ReadOnly === false);
  const uStorer = confNow?.Users?.find(u => u.Username === 'storer');
  check('store mount retained with IsLocalDir false', uStorer?.MountList?.[0]?.Type === 'store' && uStorer.MountList[0].Param === storeKey &&
    uStorer.MountList[0].IsLocalDir === false && uStorer.MountList[0].DisplayName === 'Vault');

  // 3b. unauthenticated FTP session guards
  {
    const cPre = new FtpClient();
    check('FTP pre-login connect banner', (await cPre.connect()) === '220 ftpserver');
    check('PASS before USER -> 503', (await cPre.cmd('PASS anything')).startsWith('503 '));
    check('file command before login rejected', (await cPre.cmd('STOR pre.txt')).startsWith('550 '));
    const u = await cPre.cmd('USER ghost');
    const p = await cPre.cmd('PASS x');
    check('unknown FTP user -> 530', u.startsWith('331 ') && p.startsWith('530 Permission denied'), u + ' / ' + p);
    await cPre.close();
  }

  // 4. FTP multi-mount protocol session
  const c = new FtpClient();
  check('FTP connect banner 220 ftpserver', (await c.connect()) === '220 ftpserver');
  check('SYST 215 UNIX Type: L8', (await c.code('SYST', 215)) === '215 UNIX Type: L8');
  const feat = await c.code('FEAT', 211);
  check('FEAT default feature lines', feat.startsWith('211- These are my features') && feat.includes('\r\n CLNT\r\n') &&
    feat.includes('\r\n UTF8\r\n') && feat.includes('\r\n SIZE\r\n') && feat.includes('\r\n MDTM\r\n') &&
    feat.includes('\r\n REST STREAM\r\n') && feat.includes('\r\n EPRT\r\n') && feat.includes('\r\n EPSV\r\n') &&
    feat.includes('\r\n MFMT\r\n') && feat.includes('\r\n AUTH TLS\r\n') && feat.includes('\r\n PBSZ\r\n') &&
    feat.includes('\r\n PROT\r\n') && !feat.includes('MLSD') && !feat.includes('MLST') && !feat.includes('HASH') && feat.endsWith('211 end'), feat);
  const badUserReply = await c.cmd('USER alice');
  const badPassReply = await c.cmd('PASS wrong');
  check('USER then wrong PASS -> 530', /^331/.test(badUserReply) && /^530/.test(badPassReply), badUserReply + ' / ' + badPassReply);
  check('PASS correct 230 Password ok, continue', (await c.login('alice', 'pw1')) === '230 Password ok, continue');
  check('PWD root 257', (await c.code('PWD', 257)).includes('"/" is the current directory'));
  let dl = await c.download('LIST');
  check('LIST PASV 150/226 + virtual root dirs', dl.r1.startsWith('150 ') && dl.r2.startsWith('226 ') &&
    dl.data.includes('drwxr-xr-x 1 ftp ftp') && dl.data.includes(' Alpha\r\n') && dl.data.includes(' Beta\r\n'), JSON.stringify(dl.data));
  check('PASV port inside configured range', c.lastPassivePort >= PASV_START && c.lastPassivePort <= PASV_END, String(c.lastPassivePort));
  let nl = await c.download('NLST', { extended: true });
  check('EPSV NLST returns mount names', nl.r1.startsWith('150 ') && nl.data === 'Alpha\r\nBeta\r\n', JSON.stringify(nl.data));
  check('CWD /Alpha -> 250', (await c.code('CWD /Alpha', 250)) === '250 CD worked on /Alpha');
  check('PWD /Alpha', (await c.code('PWD', 257)).includes('"/Alpha" is the current directory'));
  dl = await c.download('LIST');
  check('LIST /Alpha has a.txt metadata', /-rw-r--r-- 1 ftp ftp\s+3 Dec \d+ [\d:]+ a\.txt\r\n/.test(dl.data), JSON.stringify(dl.data));
  check('multi-mount traversal RETR rejected', (await c.cmd('RETR /Alpha/../../secret.txt')).startsWith('550 '));
  check('multi-mount traversal SIZE rejected', (await c.cmd('SIZE ../../secret.txt')).startsWith('550 '));
  check('multi-mount traversal STOR rejected', (await c.cmd('STOR /Alpha/../../escape.txt')).startsWith('550 ') && !fs.existsSync(path.join(tmpRoot, 'escape.txt')) && !fs.existsSync(path.join(dirA, 'escape.txt')));
  check('multi-mount traversal MKD rejected', (await c.cmd('MKD /Alpha/../../hacked')).startsWith('550 ') && !fs.existsSync(path.join(tmpRoot, 'hacked')) && !fs.existsSync(path.join(dirA, 'hacked')));
  check('SIZE a.txt -> 213 3', (await c.code('SIZE a.txt', 213)) === '213 3');
  const mdtm = await c.code('MDTM a.txt', 213);
  check('MDTM 213 UTC timestamp', /^213 \d{14}$/.test(mdtm), mdtm);
  let retr = await c.download('RETR a.txt');
  check('RETR a.txt content AAA', retr.r1.startsWith('150 ') && retr.r2.startsWith('226 ') && retr.data === 'AAA', JSON.stringify(retr));
  await c.code('REST 1', 350);
  retr = await c.download('RETR /Alpha/a.txt');
  check('REST offset RETR returns partial', retr.data === 'AA', JSON.stringify(retr));
  check('TYPE A/I', (await c.code('TYPE A', 200)) === '200 Type set to ASCII' && (await c.code('TYPE I', 200)) === '200 Type set to binary');
  let st = await c.upload('STOR new.txt', 'hello');
  check('STOR creates file + 226', st.r1.startsWith('150 ') && st.r2.startsWith('226 ') && fs.readFileSync(path.join(dirA, 'new.txt'), 'utf8') === 'hello');
  await c.upload('APPE new.txt', '!');
  check('APPE appends content', fs.readFileSync(path.join(dirA, 'new.txt'), 'utf8') === 'hello!');
  check('MKD newdir -> 257', (await c.cmd('MKD newdir')).startsWith('257 ') && fs.statSync(path.join(dirA, 'newdir')).isDirectory());
  await c.code('CWD newdir', 250);
  check('CWD newdir PWD /Alpha/newdir', (await c.code('PWD', 257)).includes('/Alpha/newdir'));
  await c.code('CDUP', 250);
  check('RMD newdir -> 250', (await c.code('RMD /Alpha/newdir', 250)).startsWith('250 ') && !fs.existsSync(path.join(dirA, 'newdir')));
  await c.code('RNFR /Alpha/new.txt', 350);
  check('RNTO renames file 250', (await c.code('RNTO /Alpha/moved.txt', 250)).startsWith('250 ') && fs.existsSync(path.join(dirA, 'moved.txt')) && !fs.existsSync(path.join(dirA, 'new.txt')));
  check('DELE moved.txt -> 250', (await c.code('DELE /Alpha/moved.txt', 250)).startsWith('250 ') && !fs.existsSync(path.join(dirA, 'moved.txt')));
  check('RNTO without RNFR -> 503', (await c.cmd('RNTO x')).startsWith('503 '));
  check('DELE missing -> 550', (await c.cmd('DELE /Alpha/nope.txt')).startsWith('550 '));
  await c.code('CWD /Beta', 250);
  check('PWD /Beta', (await c.code('PWD', 257)).includes('"/Beta" is the current directory'));
  retr = await c.download('RETR b.txt');
  check('read-only mount RETR b.txt works', retr.data === 'BBB');
  check('read-only STOR -> 550 permission', (await c.cmd('STOR x.txt')).startsWith('550 ') && !fs.existsSync(path.join(dirB, 'x.txt')));
  check('read-only DELE -> 550 permission', (await c.cmd('DELE /Beta/b.txt')).startsWith('550 ') && fs.existsSync(path.join(dirB, 'b.txt')));
  check('read-only MKD -> 550 permission', (await c.cmd('MKD dir')).startsWith('550 ') && !fs.existsSync(path.join(dirB, 'dir')));
  check('CWD missing -> 550 CD issue', (await c.cmd('CWD /Nope')).startsWith('550 CD issue:'));
  await c.code('CWD ..', 250);
  check('CDUP from /Beta back to /', (await c.code('PWD', 257)).includes('"/" is the current directory'));
  check('MLSD disabled -> 502', (await c.cmd('MLSD')).startsWith('502 '));
  check('MLST disabled -> 502', (await c.cmd('MLST a.txt')).startsWith('502 '));
  check('STAT server status 211 multiline', (await c.code('STAT', 211)).includes('Logged in as alice'));
  check('STAT path 211 multiline', (await c.code('STAT /Alpha', 211)).startsWith('211-'));
  const mfmt = await c.cmd('MFMT 20200102030405 /Alpha/a.txt');
  check('MFMT sets mtime + 213', mfmt.startsWith('213 Modify=20200102030405;') && (await c.code('MDTM /Alpha/a.txt', 213)) === '213 20200102030405', mfmt);
  await c.code('SITE CHMOD 600 /Alpha/a.txt', 200);
  check('SITE CHMOD applied', (fs.statSync(path.join(dirA, 'a.txt')).mode & 0o777) === 0o600);
  check('NOOP 200 + HELP 214', (await c.code('NOOP', 200)) === '200 OK' && (await c.code('HELP', 214)).startsWith('214 '));
  check('unknown command -> 500', (await c.cmd('FROBNICATE')).startsWith('500 Unknown command'));
  await c.close();
  await sleep(150);

  // 5. active mode PORT and EPRT
  const cActive = new FtpClient();
  await cActive.connect();
  await cActive.login('alice', 'pw1');
  for (const mode of ['PORT', 'EPRT']) {
    let incoming = [];
    const srv = net.createServer(sock => { const ch = []; sock.on('data', d => ch.push(d)); sock.on('end', () => incoming.push(Buffer.concat(ch).toString('latin1'))); sock.on('close', () => incoming.push(Buffer.concat(ch).toString('latin1'))); });
    await new Promise(res => srv.listen(0, '127.0.0.1', res));
    const port = srv.address().port;
    if (mode === 'PORT') await cActive.code(`PORT 127,0,0,1,${Math.floor(port / 256)},${port % 256}`, 200);
    else await cActive.code(`EPRT |1|127.0.0.1|${port}|`, 200);
    const r1 = await cActive.cmd('LIST /Alpha');
    const r2 = await cActive.wait(4000);
    await sleep(120);
    srv.close();
    const data = incoming[0] || '';
    check(`active mode ${mode} LIST transfer`, r1.startsWith('150 ') && r2.startsWith('226 ') && data.includes('a.txt'), JSON.stringify({ r1, r2, data }));
  }
  const badEprt = await cActive.cmd('EPRT |1|127.0.0.2|19999|');
  const badR1 = await cActive.cmd('LIST /Alpha');
  const badR2 = await cActive.wait(4000);
  check('active mode peer IP mismatch rejected with ActiveConnectionsCheck=0', badEprt.startsWith('200 ') && badR1.startsWith('150 ') && badR2.startsWith('550 unable to open transfer: data connection IP mismatch'), badEprt + ' / ' + badR1 + ' / ' + badR2);
  await cActive.close();

  // 6. single mount + store mount + readOnly global
  const cSingle = new FtpClient();
  await cSingle.connect();
  await cSingle.login('single', 'pw2');
  dl = await cSingle.download('LIST');
  check('single mount root exposes mount contents directly', dl.data.includes(' root.txt\r\n') && dl.data.includes(' sub\r\n') && !dl.data.includes(' Solo'), JSON.stringify(dl.data));
  check('single mount DisplayName is not a path', (await cSingle.cmd('CWD /Solo')).startsWith('550 CD issue:'));
  retr = await cSingle.download('RETR root.txt');
  check('single mount RETR root.txt', retr.data === 'root-data');
  await cSingle.upload('STOR upload.txt', 'uploaded');
  check('single mount STOR writes root', fs.readFileSync(path.join(rootDir, 'upload.txt'), 'utf8') === 'uploaded');
  check('single-mount traversal RETR rejected', (await cSingle.cmd('RETR ../secret.txt')).startsWith('550 '));
  check('single-mount traversal SIZE rejected', (await cSingle.cmd('SIZE /../secret.txt')).startsWith('550 '));
  const cdConfined = await cSingle.code('CWD ../..', 250);
  check('single-mount CWD .. stays confined at virtual root', cdConfined.includes('CD worked on /') && (await cSingle.code('PWD', 257)).includes('"/" is the current directory'), cdConfined);
  await cSingle.close();

  const cStore = new FtpClient();
  await cStore.connect();
  await cStore.login('storer', 'pw3');
  dl = await cStore.download('LIST');
  check('store mount virtual root lists Vault + Alpha', dl.data.includes(' Alpha\r\n') && dl.data.includes(' Vault\r\n'), JSON.stringify(dl.data));
  await cStore.code('CWD /Vault', 250);
  dl = await cStore.download('LIST');
  check('store mount CWD /Vault lists s.txt', dl.data.includes(' s.txt\r\n'), JSON.stringify(dl.data));
  retr = await cStore.download('RETR s.txt');
  check('store mount RETR s.txt', retr.data === 'stored');
  await cStore.upload('STOR added.txt', 'store-write');
  check('store mount STOR writes storage local path', fs.readFileSync(path.join(storeDir, 'added.txt'), 'utf8') === 'store-write');
  await cStore.close();

  const cRo = new FtpClient();
  await cRo.connect();
  await cRo.login('ro', 'pw4');
  retr = await cRo.download('RETR a.txt');
  check('ReadOnly user can read single mount root', retr.data === 'AAA');
  check('ReadOnly user STOR denied', (await cRo.cmd('STOR denied.txt')).startsWith('550 ') && !fs.existsSync(path.join(dirA, 'denied.txt')));
  check('ReadOnly user DELE denied', (await cRo.cmd('DELE a.txt')).startsWith('550 ') && fs.existsSync(path.join(dirA, 'a.txt')));
  await cRo.close();

  // 7. command flag toggles + reload closes existing connections
  const flagConf = { ...confNow, Enable: true, Port: FTP_PORT, PassivePortStart: PASV_START, PassivePortEnd: PASV_END,
    Users: [alice], DisableMLSD: false, DisableMLST: false, EnableHASH: true, DisableLISTArgs: true,
    DisableSite: true, DisableSYST: true, DisableMFMT: true, EnableCOMB: true };
  r = await api('PUT', '/api/ftpserver/configure', { token, body: flagConf });
  check('PUT flag config ret0', r.json?.ret === 0, r.text);
  const cFlags = new FtpClient();
  await cFlags.connect();
  await cFlags.login('alice', 'pw1');
  const feat2 = await cFlags.code('FEAT', 211);
  check('FEAT reflects toggles', feat2.includes('\r\n MLSD\r\n') && feat2.includes('\r\n MLST\r\n') &&
    feat2.includes('\r\n HASH\r\n') && !feat2.includes(' MFMT\r\n'), feat2);
  check('DisableSYST -> 502', (await cFlags.cmd('SYST')).startsWith('502 '));
  check('DisableMFMT -> 502', (await cFlags.cmd('MFMT 20200101000000 /Alpha/a.txt')).startsWith('502 '));
  check('DisableLISTArgs -> LIST with flag 502', (await cFlags.cmd('LIST -la')).startsWith('502 '));
  check('DisableSite -> 502', (await cFlags.cmd('SITE CHMOD 644 /Alpha/a.txt')).startsWith('502 '));
  dl = await cFlags.download('MLSD /Alpha');
  check('MLSD enabled lists type=file entries', dl.r1.startsWith('150 ') && dl.data.includes('type=file;') && dl.data.includes(' a.txt\r\n'), JSON.stringify(dl.data));
  const mlst = await cFlags.cmd('MLST /Alpha/a.txt');
  check('MLST enabled 250 multiline', mlst.startsWith('250-Listing /Alpha/a.txt') && mlst.includes('type=file;') && mlst.endsWith('250 End'), mlst);
  const hash = await cFlags.code('HASH /Alpha/a.txt', 213);
  const expectedHash = crypto.createHash('sha256').update('AAA').digest('hex');
  check('HASH returns SHA-256', hash === `213 SHA-256 0-3 ${expectedHash} /Alpha/a.txt`, hash);
  // existing connection before PUT reload is closed
  const cReload = new FtpClient();
  await cReload.connect();
  await cReload.login('alice', 'pw1');
  await api('PUT', '/api/ftpserver/configure', { token, body: { ...flagConf, DisableMLSD: true, DisableMLST: true, EnableHASH: false, DisableLISTArgs: false, DisableSite: false, DisableSYST: false, DisableMFMT: false } });
  await sleep(150);
  let closedErr = false;
  try { await cReload.cmd('PWD'); await sleep(150); await cReload.cmd('PWD'); } catch { closedErr = true; }
  check('reload closes previous FTP control connection', closedErr || cReload.closed);

  // 8. logs + store callback hooks + pagination
  r = await api('PUT', '/api/storagemanagement/list', { token, body: { Type: 'local', Enable: true, Key: storeKey, Remark: 'FTP Store 2', Writable: true, Params: { LocalPath: storeDir } } });
  check('storage update ret0', r.json?.ret === 0);
  r = await api('GET', '/api/ftpserver/logs?page=1&pageSize=10', { token });
  const logTexts = (r.json?.logs || []).map(x => x.LogContent);
  check('logs pagination shape + entries', r.json?.ret === 0 && r.json?.page === 1 && r.json?.pageSize === 10 &&
    r.json?.total > 5 && Array.isArray(r.json?.logs) && r.json.logs.length === 10 && r.json.total > 10, JSON.stringify(r.json).slice(0, 300));
  check('logs entries have official fields', r.json.logs.every(x => typeof x.LogContent === 'string' && /^\d{4}\/\d{2}\/\d{2} \d{2}:\d{2}:\d{2}$/.test(x.LogTime) && x.ShowTime === false && x.Level === 'info'));
  const allLogsResp = await api('GET', '/api/ftpserver/logs?page=1&pageSize=1000', { token });
  const allLogTexts = (allLogsResp.json?.logs || []).map(x => x.LogContent);
  check('logs include service + client + transfer + store callback', allLogTexts.some(x => x.includes('FtpServiceEnabled')) &&
    allLogTexts.some(x => x.startsWith('ClientConnected 127.0.0.1:')) && allLogTexts.some(x => /StreamReplicationCompleted \[\d+ B\] 127\.0\.0\.1:/.test(x)) &&
    allLogTexts.some(x => x.startsWith('FTP storeItemChangeCallback[add][' + storeKey + ']')) &&
    allLogTexts.some(x => x.startsWith('FTP storeItemChangeCallback[update][' + storeKey + ']')) &&
    allLogTexts.some(x => x.startsWith('ClientDisconnected 127.0.0.1:')), JSON.stringify(allLogTexts.slice(0, 12)));
  check('logs newest-first ordering', logTexts[0].includes('FTP storeItemChangeCallback[update]') || logTexts[0].startsWith('ClientDisconnected'));
  r = await api('GET', '/api/ftpserver/logs?page=2&pageSize=5', { token });
  check('logs page 2 size 5', r.json?.page === 2 && r.json?.pageSize === 5 && r.json?.logs?.length === 5);
  r = await api('GET', '/api/ftpserver/logs?page=9999&pageSize=10', { token });
  check('logs out-of-range page null logs', r.json?.ret === 0 && r.json?.logs === null && r.json?.total > 10);

  // 9. disable + persistence across restart
  r = await api('PUT', '/api/ftpserver/configure', { token, body: { ...flagConf, Enable: false, Users: [alice, single, storer, ro] } });
  check('PUT disable ret0', r.json?.ret === 0);
  r = await api('GET', '/api/ftpserver/status', { token });
  check('status false after disable', r.json?.status === false && r.json?.ret === 0);
  const portClosed = await new Promise(resolve => {
    const s = net.createConnection({ host: '127.0.0.1', port: FTP_PORT });
    s.once('connect', () => { s.destroy(); resolve(false); });
    s.once('error', () => resolve(true));
    setTimeout(() => { s.destroy(); resolve(true); }, 800);
  });
  check('FTP port closed after disable', portClosed);
  await stop();
  await start();
  token = await login();
  r = await api('GET', '/api/ftpserver/configure', { token });
  const persisted = r.json?.configure;
  check('FTP configuration persisted after restart', persisted?.Enable === false && persisted?.Port === FTP_PORT &&
    persisted?.PassivePortStart === PASV_START && persisted?.PassivePortEnd === PASV_END &&
    persisted?.Users?.length === 4 && persisted?.Users?.[0]?.Username === 'alice' &&
    persisted?.Users?.[0]?.MountList?.[0]?.IsLocalDir === true, JSON.stringify(persisted).slice(0, 500));
  r = await api('GET', '/api/ftpserver/status', { token });
  check('status false after restart with disabled config', r.json?.status === false);

  // 10. explicit FTPS (AUTH TLS) + PROT P data TLS
  const tlsConf = { ...persisted, Enable: true, Port: FTP_PORT, PassivePortStart: PASV_START, PassivePortEnd: PASV_END, Users: [alice], TLSRequired: 1 };
  r = await api('PUT', '/api/ftpserver/configure', { token, body: tlsConf });
  check('PUT explicit TLS config ret0', r.json?.ret === 0);
  const ce = new FtpClient();
  check('explicit TLS plaintext connect banner', (await ce.connect()) === '220 ftpserver');
  check('USER accepted before TLS', (await ce.cmd('USER alice')).startsWith('331 '));
  check('PASS rejected before AUTH TLS (534)', (await ce.cmd('PASS pw1')).startsWith('534 '));
  check('AUTH invalid type -> 504', (await ce.cmd('AUTH BOGUS')).startsWith('504 '));
  check('AUTH TLS -> 234', (await ce.cmd('AUTH TLS')) === '234 Proceed with negotiation');
  await ce.upgradeTLS();
  await ce.code('USER alice', 331);
  await ce.code('PASS pw1', 230);
  check('FTPS PWD works over TLS', (await ce.code('PWD', 257)).includes('"/" is the current directory'));
  check('PBSZ 0 -> 200', (await ce.code('PBSZ 0', 200)).startsWith('200 '));
  check('PROT P -> 200', (await ce.code('PROT P', 200)) === '200 Protection set to Private');
  ce.tlsData = true;
  dl = await ce.download('LIST');
  check('TLS protected PASV LIST works', dl.r1.startsWith('150 ') && dl.data.includes(' Alpha\r\n') && dl.data.includes(' Beta\r\n'), JSON.stringify(dl.data));
  retr = await ce.download('RETR /Alpha/a.txt');
  check('TLS protected RETR works', retr.data === 'AAA');
  ce.tlsData = false;
  check('PROT C -> 200', (await ce.code('PROT C', 200)) === '200 Protection set to Clear');
  dl = await ce.download('LIST');
  check('clear data PASV LIST works after PROT C', dl.data.includes(' Alpha\r\n'));
  await ce.close();

  // 11. implicit FTPS (TLSRequired=2)
  const implicitConf = { ...tlsConf, TLSRequired: 2, Users: [single] };
  r = await api('PUT', '/api/ftpserver/configure', { token, body: implicitConf });
  check('PUT implicit TLS config ret0', r.json?.ret === 0);
  const ci = new FtpClient({ implicitTLS: true });
  check('implicit TLS connect banner 220', (await ci.connect()) === '220 ftpserver');
  const featI = await ci.code('FEAT', 211);
  check('implicit FEAT omits AUTH TLS', !featI.includes('AUTH TLS') && featI.includes(' UTF8'), featI);
  await ci.login('single', 'pw2');
  check('implicit TLS login + PWD', (await ci.code('PWD', 257)).includes('"/" is the current directory'));
  dl = await ci.download('LIST');
  check('implicit TLS LIST works', dl.data.includes(' root.txt\r\n'));
  await ci.close();
  // plain connection to implicit port should not receive banner
  const plainBanner = await new Promise(resolve => {
    const s = net.createConnection({ host: '127.0.0.1', port: FTP_PORT });
    let got = '';
    s.on('data', d => { got += d.toString(); });
    s.on('error', () => resolve(''));
    setTimeout(() => { s.destroy(); resolve(got); }, 400);
  });
  check('plaintext connection to implicit TLS port gets no banner', plainBanner === '');

  // 11b. enabled config persists across restart and auto-starts
  const restartConf = { ...tlsConf, Enable: true, TLSRequired: 0, Users: [single, alice], Port: FTP_PORT, PassivePortStart: PASV_START, PassivePortEnd: PASV_END };
  r = await api('PUT', '/api/ftpserver/configure', { token, body: restartConf });
  check('PUT restartable enabled config ret0', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/ftpserver/status', { token });
  check('status true before restart', r.json?.status === true && r.json?.errMsg === '');
  await stop();
  await start();
  token = await login();
  r = await api('GET', '/api/ftpserver/configure', { token });
  check('enabled config persisted across restart', r.json?.configure?.Enable === true && r.json?.configure?.Users?.length === 2 && r.json?.configure?.TLSRequired === 0, r.text.slice(0, 300));
  r = await api('GET', '/api/ftpserver/status', { token });
  check('FTP service auto-starts after restart', r.json?.status === true && r.json?.errMsg === '');
  r = await api('GET', '/api/ftpserver/logs?page=1&pageSize=20', { token });
  check('fresh process logs service startup only', Array.isArray(r.json?.logs) && r.json.logs.some(x => x.LogContent.includes('FtpServiceEnabled')) && r.json.total <= 4);
  const cRestart = new FtpClient();
  check('FTP accepts connections after restart', (await cRestart.connect()) === '220 ftpserver');
  await cRestart.login('single', 'pw2');
  const rdl = await cRestart.download('LIST');
  check('FTP LIST works after restart', rdl.data.includes(' root.txt\r\n'));
  await cRestart.close();

  // 12. admin frontend reachable and cleanup store item
  r = await api('DELETE', `/api/storagemanagement/list?key=${storeKey}`, { token });
  check('storage item delete ret0', r.json?.ret === 0);
  r = await api('GET', '/api/ftpserver/logs?page=1&pageSize=3', { token });
  check('delete callback logged after restart', (r.json?.logs || []).some(x => x.LogContent.startsWith('FTP storeItemChangeCallback[delete][' + storeKey + ']')));
  r = await fetch(BASE + '/');
  check('official frontend served', r.status === 200 && (await r.text()).includes('<div id="app">'));
  // restore config to disabled clean
  await api('PUT', '/api/ftpserver/configure', { token, body: { ...implicitConf, Enable: false, TLSRequired: 0, Users: null } });
  r = await api('GET', '/api/ftpserver/status', { token });
  check('final disable status false', r.json?.status === false);
} catch (e) {
  failed++; failures.push('FATAL ' + (e?.stack || e));
  console.error('FATAL', e);
} finally {
  await stop();
  try { fs.rmSync(tmpRoot, { recursive: true, force: true }); } catch {}
}
console.log(`\nRUST FTPSERVER E2E RESULT: ${passed} passed, ${failed} failed`);
if (failed > 0) { console.log('Failures:\n' + failures.join('\n')); process.exit(1); }
process.exit(0);
