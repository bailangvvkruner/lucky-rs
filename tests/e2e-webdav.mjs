// T10 WebDAV E2E: config/status/logs API, Basic auth, PROPFIND/GET/HEAD/
// PUT/DELETE/MKCOL/COPY/MOVE/LOCK/UNLOCK/PROPPATCH, range GET, prefixes,
// multi-mount virtual root, read-only/front types, trust hosts, TLS,
// traversal rejection, hot reload, logs pagination and restart persistence.
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';

const ROOT = path.resolve(import.meta.dirname, '..');
const BIN = process.env.LUCKY_BIN || path.join(ROOT, 'target/release/lucky-rs');
const HTTP_PORT = Number(process.env.E2E_PORT || 19331);
const PASSWORD = 'webdav-e2e-pass-123';
const BASE = `http://127.0.0.1:${HTTP_PORT}`;
const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'lucky-rs-webdav-'));
const dataDir = path.join(tmpRoot, 'data');
const davRoot = path.join(tmpRoot, 'davroot');
const davDocs = path.join(tmpRoot, 'docs');
const davMedia = path.join(tmpRoot, 'media');
for (const d of [davRoot, path.join(davRoot, 'folder'), davDocs, davMedia]) fs.mkdirSync(d, { recursive: true });
fs.writeFileSync(path.join(davRoot, 'hello.txt'), 'hello-webdav\n');
fs.writeFileSync(path.join(davRoot, 'folder', 'nested.txt'), 'nested-content');
fs.writeFileSync(path.join(davDocs, 'doc.txt'), 'docs-content');
fs.writeFileSync(path.join(davMedia, 'song.txt'), 'media-content');

let proc = null;
let serverLog = '';
let passed = 0;
let failed = 0;
const failures = [];
function check(name, cond, extra = '') {
  if (cond) { passed++; console.log(`  ok  ${name}`); }
  else { failed++; failures.push(`${name}${extra ? ': ' + extra : ''}`); console.log(`FAIL  ${name}${extra ? ': ' + extra : ''}`); }
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
function freePort() {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.unref();
    s.on('error', reject);
    s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => resolve(p)); });
  });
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
  proc.stdout.on('data', (d) => { serverLog += d.toString(); });
  proc.stderr.on('data', (d) => { serverLog += d.toString(); });
  const startAt = Date.now();
  while (Date.now() - startAt < 20000) {
    try {
      const r = await fetch(BASE + '/LoginPageConfig');
      if (r.ok) return;
    } catch {}
    await sleep(120);
  }
  throw new Error('server did not start: ' + serverLog.slice(0, 600));
}
async function stop() {
  if (!proc) return;
  const p = proc;
  proc = null;
  await new Promise((resolve) => {
    const timer = setTimeout(() => { try { p.kill('SIGKILL'); } catch {} }, 2000);
    p.once('exit', () => { clearTimeout(timer); resolve(); });
    try { p.kill('SIGTERM'); } catch { clearTimeout(timer); resolve(); }
  });
}
async function api(method, p, { token, body, headers = {} } = {}) {
  const h = { ...headers };
  if (token) h['Lucky-Admin-Token'] = token;
  let payload;
  if (body !== undefined) {
    if (typeof body === 'string') {
      payload = body;
    } else {
      payload = JSON.stringify(body);
      h['Content-Type'] = 'application/json';
    }
  }
  const r = await fetch(BASE + p, { method, headers: h, body: payload });
  const text = await r.text();
  let json = null;
  try { json = JSON.parse(text); } catch {}
  return { status: r.status, text, json, headers: r.headers };
}
async function login() {
  const session = crypto.randomBytes(32).toString('hex');
  const cr = await api('GET', '/api/login/challenge', { headers: { 'Lucky-Login-Session': session } });
  const c = cr.json || {};
  if (!c.publicKey) throw new Error('challenge failed: ' + cr.text);
  const payload = JSON.stringify({
    account: 'lucky', password: PASSWORD, challengeId: c.challengeId, nonce: c.nonce, twoFA: '',
  });
  const ct = crypto.publicEncrypt(
    { key: c.publicKey, padding: crypto.constants.RSA_PKCS1_PADDING },
    Buffer.from(payload),
  ).toString('base64');
  const lr = await api('POST', '/api/login', {
    headers: { 'Lucky-Login-Session': session },
    body: { challengeId: c.challengeId, cipherText: ct },
  });
  if (lr.json?.ret !== 0 || !lr.json?.token) throw new Error('login failed: ' + lr.text);
  return lr.json.token;
}
function davReq(method, p, { auth, headers = {}, body, host, port, tls = false } = {}) {
  return new Promise((resolve, reject) => {
    const h = { ...headers };
    if (auth) h.Authorization = 'Basic ' + Buffer.from(auth).toString('base64');
    if (host) h.Host = host;
    let buf;
    if (body !== undefined) {
      buf = Buffer.isBuffer(body) ? body : Buffer.from(body);
      h['Content-Length'] = buf.length;
    }
    const mod = tls ? https : http;
    const req = mod.request({
      host: '127.0.0.1', port: port ?? davPort, method, path: p, headers: h,
      rejectUnauthorized: false, agent: false,
    }, (res) => {
      const chunks = [];
      res.on('data', (d) => chunks.push(d));
      res.on('end', () => {
        const out = Buffer.concat(chunks);
        resolve({ status: res.statusCode, headers: res.headers, body: out, text: out.toString('utf8') });
      });
    });
    req.on('error', reject);
    if (buf) req.write(buf);
    req.end();
  });
}
async function refused(fn) {
  try {
    await fn();
    return false;
  } catch (e) {
    return ['ECONNREFUSED', 'ECONNRESET', 'EPIPE'].includes(e?.code) || /socket hang up|ECONNREFUSED/i.test(String(e?.message || e));
  }
}
function baseConfig(users, extra = {}) {
  return {
    Enable: true,
    ListenIP: '127.0.0.1',
    ListenPort: davPort,
    ListenNetwork: 'tcp4',
    TLSEnable: false,
    TLSListenPort: davTlsPort,
    HTTPEnable: true,
    AutoFirewall: false,
    TrustHostList: '',
    Users: users,
    ...extra,
  };
}
const user1 = {
  Username: 'u', Password: 'p', Prefix: '', FrontType: 0, Modify: true,
  DownloadLimitKBps: 0, UploadLimitKBps: 0,
  MountList: [{ Type: 'local', Param: davRoot, DisplayName: '', Writable: true }],
};

let token;
let davPort;
let davTlsPort;
try {
  davPort = await freePort();
  davTlsPort = await freePort();
  await start();
  token = await login();

  // 1. baseline configure/status/logs and validation.
  let r = await api('GET', '/api/webdav/configure');
  check('configure requires auth', r.json?.ret === -1, r.text);
  r = await api('GET', '/api/webdav/configure', { token });
  const c0 = r.json?.configure || {};
  check('configure GET status/ret', r.status === 200 && r.json?.ret === 0, r.text);
  check('configure default enable/ports/network', c0.Enable === false && c0.ListenIP === '' &&
    c0.ListenPort === 18800 && c0.ListenNetwork === 'tcp4' && c0.HTTPEnable === true, JSON.stringify(c0));
  check('configure default tls/trust/firewall/version', c0.TLSEnable === false && c0.TLSListenPort === 18800 &&
    c0.AutoFirewall === false && c0.TrustHostList === '' && c0.WebDavConfVersion === 2, JSON.stringify(c0));
  check('configure default Users null', c0.Users === null, JSON.stringify(c0.Users));
  r = await api('GET', '/api/webdav/status', { token });
  check('status false when disabled', r.json?.ret === 0 && r.json?.status === false && r.json?.errMsg === '', r.text);
  r = await api('GET', '/api/webdav/logs?page=1&pageSize=10', { token });
  check('logs baseline shape null', r.json?.ret === 0 && r.json?.logs === null && r.json?.page === 1 &&
    r.json?.pageSize === 10 && r.json?.total === 0, r.text);
  r = await api('GET', '/api/webdav/logs', { token });
  check('logs default pagination', r.json?.page === 1 && r.json?.pageSize === 10 && r.json?.total === 0, r.text);
  r = await api('PUT', '/api/webdav/configure', {
    token, body: baseConfig([{ Username: 'a', Password: 'a', FrontType: 0 }, { Username: 'a', Password: 'b', FrontType: 0 }]),
  });
  check('duplicate username rejected', r.json?.ret === 1 && /UsernameDuplicate/.test(r.json?.msg || ''), r.text);
  r = await api('PUT', '/api/webdav/configure', { token, body: baseConfig([{ Username: '', Password: 'a' }]) });
  check('empty username rejected', r.json?.ret === 1 && r.json?.msg === 'UsernameRequired', r.text);
  r = await api('PUT', '/api/webdav/configure', { token, body: baseConfig([{ Username: 'x', FrontType: 9 }]) });
  check('invalid FrontType rejected', r.json?.ret === 1 && r.json?.msg === 'InvalidFrontType', r.text);
  r = await api('PUT', '/api/webdav/configure', {
    token, body: baseConfig([user1], { TLSEnable: true, TLSListenPort: davPort }),
  });
  check('port conflict rejected', r.json?.ret === 1 && r.json?.msg === 'PortConflict', r.text);
  r = await api('PUT', '/api/webdav/configure', {
    token, body: baseConfig([user1], { ListenNetwork: 'udp' }),
  });
  check('unsupported network rejected', r.json?.ret === 1 && /UnsupportedListenNetwork/.test(r.json?.msg || ''), r.text);
  r = await api('PUT', '/api/webdav/configure', {
    token, body: baseConfig([user1], { ListenPort: 0 }),
  });
  check('invalid listen port rejected', r.json?.ret === 1 && r.json?.msg === 'InvalidListenPort', r.text);
  r = await api('PUT', '/api/webdav/configure', {
    token, body: baseConfig([user1], { TLSEnable: true, TLSListenPort: 70000 }),
  });
  check('invalid tls listen port rejected', r.json?.ret === 1 && r.json?.msg === 'InvalidTLSListenPort', r.text);
  r = await api('PUT', '/api/webdav/configure', {
    token, body: baseConfig([{ Username: 'm', Password: 'p', MountList: [{ Type: 'local', Param: '' }] }]),
  });
  check('empty local mount path rejected', r.json?.ret === 1 && r.json?.msg === 'MountPathRequired', r.text);
  r = await api('PUT', '/api/webdav/configure', {
    token, body: baseConfig([{ Username: 'm', Password: 'p', MountList: [{ Type: 'local', Param: davRoot }, 'bad'] }]),
  });
  check('invalid mount entry rejected', r.json?.ret === 1 && r.json?.msg === 'InvalidMount', r.text);
  r = await api('PUT', '/api/webdav/configure', { token, body: baseConfig('not-an-array') });
  check('non-array Users rejected', r.json?.ret === 1 && r.json?.msg === 'InvalidUsers', r.text);
  r = await api('PUT', '/api/webdav/configure', { token, body: '{bad json' });
  check('invalid JSON body rejected', r.json?.ret === 1 && r.json?.msg === '无效的配置数据', r.text);
  r = await api('PUT', '/api/webdav/configure', {
    token,
    body: baseConfig([{ UserName: 'alias', Password: 'pw', MountList: [{ Param: davRoot }] }]),
  });
  check('PUT nested UserName/mount defaults accepted', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/webdav/configure', { token });
  const aliasUser = r.json?.configure?.Users?.[0];
  check('UserName normalized to Username', aliasUser?.Username === 'alias', JSON.stringify(aliasUser));
  check('Modify/mount defaults normalized', aliasUser?.Modify === true && aliasUser?.MountList?.[0]?.Type === 'local' &&
    aliasUser?.MountList?.[0]?.Writable === true, JSON.stringify(aliasUser));

  // 2. Enable HTTP listener and verify config persistence in admin config.
  r = await api('PUT', '/api/webdav/configure', { token, body: baseConfig([user1]) });
  check('PUT enable configure ret0', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/webdav/status', { token });
  check('status true after enable', r.json?.ret === 0 && r.json?.status === true && r.json?.errMsg === '', r.text);
  r = await api('GET', '/api/webdav/configure', { token });
  check('configure persisted users/mounts', r.json?.configure?.Enable === true &&
    r.json?.configure?.Users?.[0]?.Username === 'u' &&
    r.json?.configure?.Users?.[0]?.MountList?.[0]?.Param === davRoot,
  JSON.stringify(r.json?.configure).slice(0, 320));
  r = await api('GET', '/api/webdav/logs?page=1&pageSize=50', { token });
  check('listening info logged', r.json?.total > 0 && Array.isArray(r.json?.logs) &&
    r.json.logs.some((l) => /WebDAV HTTP listening/.test(l.LogContent)), JSON.stringify(r.json?.logs?.[0]));

  // 3. Basic auth and read-only protocol surface.
  let d = await davReq('GET', '/');
  check('unauthenticated -> 401 Basic challenge', d.status === 401 &&
    /Basic realm="Restricted"/.test(d.headers['www-authenticate'] || ''), `${d.status} ${d.headers['www-authenticate']}`);
  d = await davReq('GET', '/', { auth: 'u:bad' });
  check('wrong password -> 401', d.status === 401, `${d.status}`);
  d = await davReq('GET', '/', { auth: 'nobody:none' });
  check('unknown user -> 401', d.status === 401, `${d.status}`);
  d = await davReq('GET', '/', { auth: 'u:p' });
  check('authenticated root GET returns HTML listing', d.status === 200 &&
    (d.headers['content-type'] || '').includes('text/html') &&
    d.text.includes('hello.txt') && d.text.includes('folder/') && d.text.includes('文件服务'), `${d.status}`);
  check('root listing shows file byte sizes', d.text.includes('(13 bytes)'), d.text.slice(0, 250));
  d = await davReq('GET', '/hello.txt', { auth: 'u:p' });
  check('GET file bytes', d.status === 200 && d.text === 'hello-webdav\n', `${d.status} ${d.text}`);
  check('GET file content-type/length headers', (d.headers['content-type'] || '').startsWith('text/plain') &&
    d.headers['content-length'] === '13', JSON.stringify(d.headers));
  check('GET file etag/last-modified/range headers', !!d.headers['etag'] && !!d.headers['last-modified'] &&
    d.headers['accept-ranges'] === 'bytes', JSON.stringify(d.headers));
  check('GET file Content-Security-Policy sandbox', d.headers['content-security-policy'] === 'sandbox', d.headers['content-security-policy']);
  const etag1 = d.headers['etag'];
  d = await davReq('HEAD', '/hello.txt', { auth: 'u:p' });
  check('HEAD file no body', d.status === 200 && d.body.length === 0 && d.headers['content-length'] === '13', `${d.status} len=${d.body.length}`);
  d = await davReq('OPTIONS', '/', { auth: 'u:p' });
  check('OPTIONS advertises DAV 1,2', d.status === 200 && (d.headers['dav'] || '').includes('1,2') &&
    d.headers['ms-author-via'] === 'DAV', `${d.status} ${d.headers.dav} ${d.headers['ms-author-via']}`);
  check('OPTIONS advertises methods', ['PROPFIND', 'MOVE', 'COPY', 'LOCK', 'UNLOCK', 'MKCOL'].every((m) => (d.headers.allow || '').includes(m)), d.headers.allow);
  d = await davReq('PROPFIND', '/', { auth: 'u:p', headers: { Depth: '1' } });
  check('PROPFIND root Depth 1 -> 207 multistatus', d.status === 207 &&
    (d.headers['content-type'] || '').includes('text/xml') && d.text.includes('<D:multistatus'), `${d.status}`);
  check('PROPFIND root href + child hrefs', d.text.includes('<D:href>/</D:href>') &&
    d.text.includes('<D:href>/hello.txt</D:href>') && d.text.includes('<D:href>/folder/</D:href>'), d.text.slice(0, 420));
  check('PROPFIND root properties', d.text.includes('<D:collection') &&
    d.text.includes('<D:getcontentlength>13</D:getcontentlength>') &&
    d.text.includes('<D:displayname>hello.txt</D:displayname>'), d.text.slice(0, 520));
  d = await davReq('PROPFIND', '/', { auth: 'u:p', headers: { Depth: '0' } });
  check('PROPFIND root Depth 0 only root', d.status === 207 && d.text.includes('<D:href>/</D:href>') &&
    !d.text.includes('<D:href>/hello.txt</D:href>'), d.text.slice(0, 360));
  d = await davReq('PROPFIND', '/hello.txt', { auth: 'u:p', headers: { Depth: '0' } });
  check('PROPFIND file Depth 0', d.status === 207 &&
    d.text.includes('<D:displayname>hello.txt</D:displayname>') &&
    d.text.includes('<D:getcontentlength>13</D:getcontentlength>'), d.text);
  check('PROPFIND file etag/contenttype', d.text.includes('<D:getetag>') &&
    /<D:getcontenttype>text\/plain/.test(d.text), d.text);
  d = await davReq('PROPFIND', '/folder', { auth: 'u:p', headers: { Depth: '1' } });
  check('PROPFIND subdir lists nested file', d.status === 207 &&
    d.text.includes('<D:href>/folder/</D:href>') && d.text.includes('<D:href>/folder/nested.txt</D:href>'), d.text.slice(0, 420));
  d = await davReq('PROPFIND', '/missing', { auth: 'u:p' });
  check('PROPFIND missing -> 404', d.status === 404, `${d.status}`);
  d = await davReq('GET', '/folder/', { auth: 'u:p' });
  check('GET directory HTML listing', d.status === 200 && (d.headers['content-type'] || '').includes('text/html') &&
    d.text.includes('nested.txt') && d.text.includes('../'), d.text.slice(0, 300));
  d = await davReq('GET', '/missing.txt', { auth: 'u:p' });
  check('GET missing -> 404', d.status === 404, `${d.status}`);

  // 4. Range GET.
  d = await davReq('GET', '/hello.txt', { auth: 'u:p', headers: { Range: 'bytes=0-4' } });
  check('Range 0-4 -> 206 partial', d.status === 206 && d.text === 'hello' &&
    d.headers['content-range'] === 'bytes 0-4/13' && d.headers['content-length'] === '5', `${d.status} ${d.text} ${d.headers['content-range']}`);
  d = await davReq('GET', '/hello.txt', { auth: 'u:p', headers: { Range: 'bytes=5-' } });
  check('Range open-ended 5- -> 206', d.status === 206 && d.text === '-webdav\n' &&
    d.headers['content-range'] === 'bytes 5-12/13', `${d.status} ${JSON.stringify(d.text)}`);
  d = await davReq('GET', '/hello.txt', { auth: 'u:p', headers: { Range: 'bytes=0-0' } });
  check('Range 0-0 -> single byte', d.status === 206 && d.text === 'h' && d.headers['content-range'] === 'bytes 0-0/13');
  d = await davReq('GET', '/hello.txt', { auth: 'u:p', headers: { Range: 'bytes=99-100' } });
  check('unsatisfiable Range -> 416', d.status === 416 && d.headers['content-range'] === 'bytes */13', `${d.status}`);
  d = await davReq('HEAD', '/hello.txt', { auth: 'u:p', headers: { Range: 'bytes=0-4' } });
  check('HEAD Range returns headers no body', d.status === 206 && d.headers['content-range'] === 'bytes 0-4/13' &&
    d.headers['content-length'] === '5' && d.body.length === 0, `${d.status} ${d.body.length}`);
  d = await davReq('GET', '/hello.txt', { auth: 'u:p', headers: { Range: 'bytes=0-2,4-5' } });
  check('multi-range falls back to full 200', d.status === 200 && d.text === 'hello-webdav\n');

  // 5. Writes: PUT/MKCOL/MOVE/COPY/DELETE.
  d = await davReq('PUT', '/new.txt', { auth: 'u:p', body: 'new content' });
  check('PUT new file -> 201 Created', d.status === 201 && d.text === 'Created', `${d.status} ${d.text}`);
  d = await davReq('GET', '/new.txt', { auth: 'u:p' });
  check('PUT file readable with bytes', d.status === 200 && d.text === 'new content' &&
    fs.readFileSync(path.join(davRoot, 'new.txt'), 'utf8') === 'new content');
  const etagNew = d.headers['etag'];
  d = await davReq('PUT', '/new.txt', { auth: 'u:p', body: 'overwritten' });
  check('PUT existing file -> 204', d.status === 204 && d.body.length === 0, `${d.status}`);
  d = await davReq('GET', '/new.txt', { auth: 'u:p' });
  check('overwrite updates content', d.text === 'overwritten');
  check('overwrite changes etag', d.headers['etag'] !== etagNew, `${d.headers['etag']} vs ${etagNew}`);
  d = await davReq('PUT', '/no-parent/x.txt', { auth: 'u:p', body: 'x' });
  check('PUT missing parent -> 409', d.status === 409, `${d.status}`);
  d = await davReq('PUT', '/folder', { auth: 'u:p', body: 'x' });
  check('PUT onto directory -> 409', d.status === 409, `${d.status}`);
  d = await davReq('PUT', '/hello%20world.txt', { auth: 'u:p', body: 'spaced' });
  check('PUT encoded filename -> 201', d.status === 201 && fs.existsSync(path.join(davRoot, 'hello world.txt')), `${d.status}`);
  d = await davReq('GET', '/hello%20world.txt', { auth: 'u:p' });
  check('GET encoded filename decodes', d.status === 200 && d.text === 'spaced', `${d.status}`);
  d = await davReq('MKCOL', '/dir', { auth: 'u:p' });
  check('MKCOL new dir -> 201', d.status === 201 && d.text === 'Created' && fs.statSync(path.join(davRoot, 'dir')).isDirectory(), `${d.status}`);
  d = await davReq('MKCOL', '/dir', { auth: 'u:p' });
  check('MKCOL existing -> 405', d.status === 405, `${d.status}`);
  d = await davReq('MKCOL', '/missing-parent/dir', { auth: 'u:p' });
  check('MKCOL missing parent -> 409', d.status === 409, `${d.status}`);
  d = await davReq('PUT', '/dir/a.txt', { auth: 'u:p', body: 'alpha' });
  check('PUT inside new dir -> 201', d.status === 201, `${d.status}`);
  d = await davReq('PROPFIND', '/dir', { auth: 'u:p', headers: { Depth: '1' } });
  check('PROPFIND subdir hrefs', d.status === 207 && d.text.includes('<D:href>/dir/</D:href>') &&
    d.text.includes('<D:href>/dir/a.txt</D:href>'), d.text.slice(0, 380));
  d = await davReq('MOVE', '/dir/a.txt', {
    auth: 'u:p', headers: { Destination: `http://127.0.0.1:${davPort}/moved.txt` },
  });
  check('MOVE file -> 201', d.status === 201 && fs.existsSync(path.join(davRoot, 'moved.txt')) &&
    !fs.existsSync(path.join(davRoot, 'dir', 'a.txt')), `${d.status} ${d.text}`);
  d = await davReq('GET', '/moved.txt', { auth: 'u:p' });
  check('moved file content intact', d.status === 200 && d.text === 'alpha');
  d = await davReq('MOVE', '/dir/a.txt', { auth: 'u:p' });
  check('MOVE missing Destination -> 400', d.status === 400, `${d.status}`);
  d = await davReq('MOVE', '/missing.txt', {
    auth: 'u:p', headers: { Destination: `http://127.0.0.1:${davPort}/x.txt` },
  });
  check('MOVE missing source -> 404', d.status === 404, `${d.status}`);
  d = await davReq('COPY', '/moved.txt', {
    auth: 'u:p', headers: { Destination: `http://127.0.0.1:${davPort}/copy.txt` },
  });
  check('COPY file -> 201', d.status === 201 && d.text === 'Created' &&
    fs.readFileSync(path.join(davRoot, 'copy.txt'), 'utf8') === 'alpha', `${d.status}`);
  check('COPY keeps source file', fs.existsSync(path.join(davRoot, 'moved.txt')));
  d = await davReq('COPY', '/moved.txt', {
    auth: 'u:p', headers: { Destination: `http://127.0.0.1:${davPort}/copy.txt`, Overwrite: 'F' },
  });
  check('COPY overwrite F -> 412', d.status === 412, `${d.status}`);
  d = await davReq('MOVE', '/moved.txt', {
    auth: 'u:p', headers: { Destination: `http://127.0.0.1:${davPort}/copy.txt`, Overwrite: 'F' },
  });
  check('MOVE overwrite F -> 412', d.status === 412, `${d.status}`);
  d = await davReq('COPY', '/moved.txt', {
    auth: 'u:p', headers: { Destination: `/copy.txt`, Overwrite: 'T' },
  });
  check('COPY relative Destination overwrite T -> 201', d.status === 201 &&
    fs.readFileSync(path.join(davRoot, 'copy.txt'), 'utf8') === 'alpha', `${d.status}`);
  d = await davReq('PUT', '/dir2/sub.txt', { auth: 'u:p', body: 'x' });
  check('PUT into missing nested parent -> 409', d.status === 409, `${d.status}`);
  d = await davReq('MKCOL', '/dir2', { auth: 'u:p' });
  check('MKCOL dir2 -> 201', d.status === 201);
  d = await davReq('PUT', '/dir2/sub.txt', { auth: 'u:p', body: 'sub' });
  check('PUT file inside dir2 -> 201', d.status === 201);
  d = await davReq('MOVE', '/dir2', {
    auth: 'u:p', headers: { Destination: `http://127.0.0.1:${davPort}/moveddir` },
  });
  check('MOVE directory recursive -> 201', d.status === 201 &&
    fs.readFileSync(path.join(davRoot, 'moveddir', 'sub.txt'), 'utf8') === 'sub' &&
    !fs.existsSync(path.join(davRoot, 'dir2')), `${d.status}`);
  d = await davReq('COPY', '/moveddir', {
    auth: 'u:p', headers: { Destination: `http://127.0.0.1:${davPort}/copieddir` },
  });
  check('COPY directory recursive -> 201', d.status === 201 &&
    fs.readFileSync(path.join(davRoot, 'copieddir', 'sub.txt'), 'utf8') === 'sub', `${d.status}`);
  d = await davReq('DELETE', '/moved.txt', { auth: 'u:p' });
  check('DELETE file -> 204', d.status === 204 && !fs.existsSync(path.join(davRoot, 'moved.txt')), `${d.status}`);
  d = await davReq('DELETE', '/moveddir', { auth: 'u:p' });
  check('DELETE directory recursively -> 204', d.status === 204 && !fs.existsSync(path.join(davRoot, 'moveddir')));
  d = await davReq('DELETE', '/missing', { auth: 'u:p' });
  check('DELETE missing -> 404', d.status === 404, `${d.status}`);
  d = await davReq('DELETE', '/copy.txt', { auth: 'u:p' });
  check('DELETE copy -> 204', d.status === 204);
  d = await davReq('DELETE', '/copieddir', { auth: 'u:p' });
  check('DELETE copied dir -> 204', d.status === 204);
  d = await davReq('DELETE', '/dir', { auth: 'u:p' });
  check('DELETE dir -> 204', d.status === 204);
  d = await davReq('DELETE', '/hello%20world.txt', { auth: 'u:p' });
  check('DELETE encoded filename -> 204', d.status === 204 && !fs.existsSync(path.join(davRoot, 'hello world.txt')));

  // 6. Path traversal safety.
  d = await davReq('GET', '/..%2f..%2fetc%2fpasswd', { auth: 'u:p' });
  check('encoded traversal rejected/not leaked', d.status >= 400 && !d.text.includes('root:x:'), `${d.status}`);
  d = await davReq('GET', '/%2e%2e/%2e%2e/etc/passwd', { auth: 'u:p' });
  check('dot traversal rejected/not leaked', d.status >= 400 && !d.text.includes('root:x:'), `${d.status}`);
  d = await davReq('GET', '/folder/../../../etc/passwd', { auth: 'u:p' });
  check('plain dotdot traversal not leaked', d.status >= 400 && !d.text.includes('root:x:'), `${d.status}`);
  d = await davReq('PUT', '/..%2f..%2fescaped.txt', { auth: 'u:p', body: 'escape' });
  check('traversal PUT cannot escape mount root', !fs.existsSync(path.join(tmpRoot, 'escaped.txt')) &&
    !fs.existsSync(path.join(path.dirname(tmpRoot), 'escaped.txt')), `${d.status}`);

  // 7. LOCK/UNLOCK/PROPPATCH and unknown method.
  d = await davReq('LOCK', '/hello.txt', { auth: 'u:p' });
  check('LOCK -> 200 XML lockdiscovery', d.status === 200 &&
    (d.headers['content-type'] || '').includes('application/xml') &&
    d.text.includes('<D:lockdiscovery>') && d.text.includes('<D:locktoken>'), `${d.status} ${d.text.slice(0, 160)}`);
  check('LOCK token header', /^<?opaquelocktoken:lucky-rs-lock-1>?$/.test(d.headers['lock-token'] || ''), d.headers['lock-token']);
  d = await davReq('UNLOCK', '/hello.txt', { auth: 'u:p', headers: { 'Lock-Token': '<opaquelocktoken:lucky-rs-lock-1>' } });
  check('UNLOCK -> 204', d.status === 204, `${d.status}`);
  d = await davReq('PROPPATCH', '/hello.txt', { auth: 'u:p', body: '<D:propertyupdate xmlns:D="DAV:"/>' });
  check('PROPPATCH -> 207 multistatus', d.status === 207 && d.text.includes('<D:multistatus') &&
    d.text.includes('<D:href>/hello.txt</D:href>'), `${d.status} ${d.text.slice(0, 200)}`);
  d = await davReq('PATCH', '/hello.txt', { auth: 'u:p', body: 'x' });
  check('unsupported method -> 405', d.status === 405, `${d.status}`);

  // 8. Hot reload: read-only user, prefix user, front types, jumps.
  const roUser = { ...user1, Username: 'ro', Password: 'ro', Modify: false };
  r = await api('PUT', '/api/webdav/configure', { token, body: baseConfig([user1, roUser]) });
  check('update config with read-only user ret0', r.json?.ret === 0, r.text);
  d = await davReq('GET', '/hello.txt', { auth: 'ro:ro' });
  check('read-only user can GET', d.status === 200 && d.text === 'hello-webdav\n');
  d = await davReq('PUT', '/ro-test.txt', { auth: 'ro:ro', body: 'nope' });
  check('read-only user PUT -> 403', d.status === 403 && !fs.existsSync(path.join(davRoot, 'ro-test.txt')));
  d = await davReq('MKCOL', '/ro-dir', { auth: 'ro:ro' });
  check('read-only user MKCOL -> 403', d.status === 403);
  d = await davReq('DELETE', '/hello.txt', { auth: 'ro:ro' });
  check('read-only user DELETE -> 403', d.status === 403 && fs.existsSync(path.join(davRoot, 'hello.txt')));
  d = await davReq('MOVE', '/hello.txt', {
    auth: 'ro:ro', headers: { Destination: `http://127.0.0.1:${davPort}/x.txt` },
  });
  check('read-only user MOVE -> 403', d.status === 403 && fs.existsSync(path.join(davRoot, 'hello.txt')));
  d = await davReq('PROPPATCH', '/hello.txt', { auth: 'ro:ro', body: '<D:propertyupdate xmlns:D="DAV:"/>' });
  check('read-only user PROPPATCH -> 403', d.status === 403);
  d = await davReq('COPY', '/hello.txt', {
    auth: 'ro:ro', headers: { Destination: `http://127.0.0.1:${davPort}/ro-copy.txt` },
  });
  check('read-only user COPY allowed like restored-go', d.status === 201 &&
    fs.existsSync(path.join(davRoot, 'ro-copy.txt')), `${d.status}`);
  fs.rmSync(path.join(davRoot, 'ro-copy.txt'), { force: true });

  const prefUser = { ...user1, Username: 'pu', Password: 'pu', Prefix: '/dav' };
  r = await api('PUT', '/api/webdav/configure', { token, body: baseConfig([prefUser]) });
  check('update config prefix user ret0', r.json?.ret === 0, r.text);
  d = await davReq('GET', '/hello.txt', { auth: 'pu:pu' });
  check('prefix user outside prefix -> 404', d.status === 404, `${d.status}`);
  d = await davReq('GET', '/dav/hello.txt', { auth: 'pu:pu' });
  check('prefix user mapped path works', d.status === 200 && d.text === 'hello-webdav\n');
  d = await davReq('GET', '/dav/', { auth: 'pu:pu' });
  check('prefix root HTML listing links', d.status === 200 && d.text.includes('hello.txt'));
  d = await davReq('PROPFIND', '/dav/', { auth: 'pu:pu', headers: { Depth: '1' } });
  check('prefix PROPFIND hrefs include prefix', d.status === 207 &&
    d.text.includes('<D:href>/dav/</D:href>') && d.text.includes('<D:href>/dav/hello.txt</D:href>'), d.text.slice(0, 380));
  d = await davReq('PUT', '/dav/prefixed.txt', { auth: 'pu:pu', body: 'prefixed' });
  check('prefix PUT creates inside mount', d.status === 201 && fs.readFileSync(path.join(davRoot, 'prefixed.txt'), 'utf8') === 'prefixed');
  d = await davReq('MOVE', '/dav/prefixed.txt', {
    auth: 'pu:pu', headers: { Destination: `http://127.0.0.1:${davPort}/dav/prefixed2.txt` },
  });
  check('prefix MOVE destination under prefix -> 201', d.status === 201 &&
    fs.existsSync(path.join(davRoot, 'prefixed2.txt')), `${d.status}`);
  d = await davReq('MOVE', '/dav/prefixed2.txt', {
    auth: 'pu:pu', headers: { Destination: `http://127.0.0.1:${davPort}/outside.txt` },
  });
  check('prefix MOVE destination outside prefix -> 403', d.status === 403 && !fs.existsSync(path.join(davRoot, 'outside.txt')));
  fs.rmSync(path.join(davRoot, 'prefixed2.txt'), { force: true });

  const disUser = { ...user1, Username: 'dis', Password: 'dis', FrontType: 1 };
  const xmlUser = { ...user1, Username: 'xml', Password: 'xml', FrontType: 2 };
  r = await api('PUT', '/api/webdav/configure', { token, body: baseConfig([disUser, xmlUser]) });
  check('update config front type users ret0', r.json?.ret === 0, r.text);
  d = await davReq('GET', '/hello.txt', { auth: 'dis:dis' });
  check('FrontType disable -> 403', d.status === 403, `${d.status}`);
  d = await davReq('GET', '/', { auth: 'xml:xml' });
  check('FrontType XML dir GET -> 405', d.status === 405, `${d.status}`);
  d = await davReq('PROPFIND', '/', { auth: 'xml:xml', headers: { Depth: '1' } });
  check('FrontType XML still supports PROPFIND', d.status === 207 && d.text.includes('/hello.txt'), `${d.status}`);
  d = await davReq('GET', '/hello.txt', { auth: 'xml:xml' });
  check('FrontType XML file GET works', d.status === 200);

  // No mounts user -> virtual root only.
  const noMountUser = { ...user1, Username: 'nm', Password: 'nm', MountList: [] };
  r = await api('PUT', '/api/webdav/configure', { token, body: baseConfig([noMountUser]) });
  check('update config no-mount user ret0', r.json?.ret === 0);
  d = await davReq('GET', '/', { auth: 'nm:nm' });
  check('no-mount virtual root GET HTML', d.status === 200 && (d.headers['content-type'] || '').includes('text/html') &&
    d.text.includes('文件服务 (/ )') === false && d.text.includes('文件服务 (/'), `${d.status}`);
  d = await davReq('PROPFIND', '/', { auth: 'nm:nm', headers: { Depth: '1' } });
  check('no-mount virtual root PROPFIND 207', d.status === 207 && d.text.includes('<D:href>/</D:href>') &&
    d.text.includes('<D:collection'), `${d.status} ${d.text.slice(0, 200)}`);
  d = await davReq('GET', '/hello.txt', { auth: 'nm:nm' });
  check('no-mount user file path -> 404', d.status === 404, `${d.status}`);

  // 9. Multi-mount virtual root.
  const multiUser = {
    ...user1, Username: 'm', Password: 'm',
    MountList: [
      { Type: 'local', Param: davDocs, DisplayName: 'docs', Writable: true },
      { Type: 'local', Param: davMedia, DisplayName: 'media', Writable: true },
    ],
  };
  r = await api('PUT', '/api/webdav/configure', { token, body: baseConfig([multiUser]) });
  check('update config multi-mount ret0', r.json?.ret === 0, r.text);
  d = await davReq('GET', '/', { auth: 'm:m' });
  check('virtual root HTML lists mounts', d.status === 200 && d.text.includes('docs') && d.text.includes('media'));
  check('virtual root HTML mount hrefs', d.text.includes('href="/docs/"') && d.text.includes('href="/media/"'), d.text.slice(0, 240));
  d = await davReq('OPTIONS', '/', { auth: 'm:m' });
  check('virtual root OPTIONS limited methods', d.status === 200 && (d.headers.dav || '').includes('1,2') &&
    (d.headers.allow || '').includes('PROPFIND') && !(d.headers.allow || '').includes('PUT'), `${d.headers.allow}`);
  d = await davReq('PROPFIND', '/', { auth: 'm:m', headers: { Depth: '1' } });
  check('virtual root PROPFIND lists mount collections', d.status === 207 &&
    d.text.includes('<D:href>/docs/</D:href>') && d.text.includes('<D:href>/media/</D:href>'), d.text.slice(0, 320));
  d = await davReq('GET', '/docs/doc.txt', { auth: 'm:m' });
  check('multi-mount GET first mount', d.status === 200 && d.text === 'docs-content');
  d = await davReq('GET', '/media/song.txt', { auth: 'm:m' });
  check('multi-mount GET second mount', d.status === 200 && d.text === 'media-content');
  d = await davReq('GET', '/docs/', { auth: 'm:m' });
  check('multi-mount directory GET HTML', d.status === 200 && d.text.includes('doc.txt'));
  d = await davReq('PUT', '/docs/newdoc.txt', { auth: 'm:m', body: 'doc-new' });
  check('multi-mount PUT maps into selected mount', d.status === 201 &&
    fs.readFileSync(path.join(davDocs, 'newdoc.txt'), 'utf8') === 'doc-new', `${d.status}`);
  d = await davReq('PUT', '/rootfile.txt', { auth: 'm:m', body: 'x' });
  check('virtual root PUT rejected', [404, 405, 409].includes(d.status), `${d.status}`);
  d = await davReq('GET', '/unknown/doc.txt', { auth: 'm:m' });
  check('unknown mount -> 404', d.status === 404, `${d.status}`);
  d = await davReq('PROPFIND', '/docs/', { auth: 'm:m', headers: { Depth: '1' } });
  check('multi-mount subcollection PROPFIND hrefs', d.status === 207 &&
    d.text.includes('<D:href>/docs/doc.txt</D:href>') && d.text.includes('<D:href>/docs/newdoc.txt</D:href>'), d.text.slice(0, 420));
  d = await davReq('COPY', '/docs/doc.txt', {
    auth: 'm:m', headers: { Destination: `http://127.0.0.1:${davPort}/media/fromdocs.txt` },
  });
  check('multi-mount COPY cross-mount rejected', d.status === 403 && !fs.existsSync(path.join(davMedia, 'fromdocs.txt')), `${d.status}`);
  d = await davReq('COPY', '/docs/doc.txt', {
    auth: 'm:m', headers: { Destination: `http://127.0.0.1:${davPort}/docs/doc-copy.txt` },
  });
  check('multi-mount COPY same mount -> 201', d.status === 201 && fs.existsSync(path.join(davDocs, 'doc-copy.txt')), `${d.status}`);
  d = await davReq('DELETE', '/docs/newdoc.txt', { auth: 'm:m' });
  check('multi-mount DELETE -> 204', d.status === 204 && !fs.existsSync(path.join(davDocs, 'newdoc.txt')));
  d = await davReq('DELETE', '/docs/doc-copy.txt', { auth: 'm:m' });
  check('multi-mount DELETE copy -> 204', d.status === 204);

  // 10. TrustHostList.
  const hostUser = { ...user1, Username: 'h', Password: 'h' };
  r = await api('PUT', '/api/webdav/configure', {
    token, body: baseConfig([hostUser], { TrustHostList: 'allowed.example.com\n' }),
  });
  check('update config TrustHostList ret0', r.json?.ret === 0);
  d = await davReq('GET', '/hello.txt', { auth: 'h:h', host: '127.0.0.1:' + davPort });
  check('untrusted Host -> 403', d.status === 403, `${d.status}`);
  d = await davReq('GET', '/hello.txt', { auth: 'h:h', host: 'allowed.example.com' });
  check('trusted Host allowed', d.status === 200 && d.text === 'hello-webdav\n');
  d = await davReq('GET', '/hello.txt', { auth: 'h:h', host: 'allowed.example.com:' + davPort });
  check('trusted Host with port allowed', d.status === 200, `${d.status}`);

  // 11. TLS listener, TLS-only and disabled protocols.
  r = await api('PUT', '/api/webdav/configure', { token, body: baseConfig([user1], { TLSEnable: true }) });
  check('enable HTTP+TLS ret0', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/webdav/status', { token });
  check('status true with HTTP+TLS', r.json?.status === true && r.json?.errMsg === '', r.text);
  d = await davReq('GET', '/hello.txt', { auth: 'u:p', port: davTlsPort, tls: true });
  check('HTTPS WebDAV GET works', d.status === 200 && d.text === 'hello-webdav\n', `${d.status}`);
  d = await davReq('PROPFIND', '/', { auth: 'u:p', port: davTlsPort, tls: true, headers: { Depth: '1' } });
  check('HTTPS WebDAV PROPFIND works', d.status === 207 && d.text.includes('/hello.txt'), `${d.status}`);
  d = await davReq('PUT', '/tls-put.txt', { auth: 'u:p', port: davTlsPort, tls: true, body: 'tls' });
  check('HTTPS WebDAV PUT works', d.status === 201 && fs.readFileSync(path.join(davRoot, 'tls-put.txt'), 'utf8') === 'tls');
  d = await davReq('GET', '/tls-put.txt', { auth: 'u:p' });
  check('HTTP still works alongside TLS', d.status === 200 && d.text === 'tls');
  await davReq('DELETE', '/tls-put.txt', { auth: 'u:p' });
  r = await api('PUT', '/api/webdav/configure', { token, body: baseConfig([user1], { HTTPEnable: false, TLSEnable: false }) });
  check('disable both protocols ret0', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/webdav/status', { token });
  check('status false NoProtocolEnabled', r.json?.status === false && r.json?.errMsg === 'NoProtocolEnabled', r.text);
  check('HTTP listener closed when disabled', await refused(() => davReq('GET', '/hello.txt', { auth: 'u:p' })));
  r = await api('PUT', '/api/webdav/configure', {
    token, body: baseConfig([user1], { HTTPEnable: false, TLSEnable: true, TLSListenPort: davTlsPort }),
  });
  check('enable TLS-only ret0', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/webdav/status', { token });
  check('status true TLS-only', r.json?.status === true && r.json?.errMsg === '', r.text);
  d = await davReq('GET', '/hello.txt', { auth: 'u:p', port: davTlsPort, tls: true });
  check('TLS-only mode serves HTTPS', d.status === 200 && d.text === 'hello-webdav\n');
  check('HTTP listener closed in TLS-only mode', await refused(() => davReq('GET', '/hello.txt', { auth: 'u:p' })));

  // 12. Logs pagination and contents.
  r = await api('GET', '/api/webdav/logs?page=1&pageSize=50', { token });
  check('logs populated after requests', r.json?.ret === 0 && r.json?.total > 0 && Array.isArray(r.json?.logs), r.text.slice(0, 200));
  const lg = r.json?.logs?.[0] || {};
  check('log entry shape', typeof lg.LogContent === 'string' && typeof lg.LogTime === 'string' &&
    typeof lg.Level === 'string' && lg.ShowTime === false, JSON.stringify(lg));
  check('logs include PUT audit entry', r.json.logs.some((l) => /u PUT \/new\.txt/.test(l.LogContent)), JSON.stringify(r.json.logs.slice(0, 3)));
  check('logs include HTTPS listening entry', r.json.logs.some((l) => /WebDAV HTTPS listening/.test(l.LogContent)));
  const totalLogs = r.json.total;
  r = await api('GET', '/api/webdav/logs?page=2&pageSize=1', { token });
  check('logs pagination page2 size1', r.json?.ret === 0 && r.json?.page === 2 && r.json?.pageSize === 1 &&
    (r.json?.logs?.length || 0) <= 1 && r.json?.total === totalLogs, r.text.slice(0, 200));
  r = await api('GET', '/api/webdav/logs?page=9999&pageSize=5', { token });
  check('logs page beyond end returns null logs', r.json?.logs === null && r.json?.total === totalLogs, r.text);

  // 13. Restart persistence.
  r = await api('PUT', '/api/webdav/configure', {
    token, body: baseConfig([user1], { TLSEnable: false, HTTPEnable: true }),
  });
  check('restore HTTP-only config ret0', r.json?.ret === 0, r.text);
  check('persisted webdav config written to lucky.json',
    fs.existsSync(path.join(dataDir, 'lucky.json')) &&
    fs.readFileSync(path.join(dataDir, 'lucky.json'), 'utf8').includes('"webdav"'));
  let d2 = await davReq('PUT', '/persist.txt', { auth: 'u:p', body: 'persisted' });
  check('pre-restart PUT -> 201', d2.status === 201, `${d2.status}`);
  await stop();
  await start();
  token = await login();
  r = await api('GET', '/api/webdav/configure', { token });
  check('config persisted across restart', r.json?.configure?.Enable === true &&
    r.json?.configure?.HTTPEnable === true &&
    r.json?.configure?.Users?.[0]?.Username === 'u' &&
    r.json?.configure?.Users?.[0]?.MountList?.[0]?.Param === davRoot,
  JSON.stringify(r.json?.configure).slice(0, 320));
  r = await api('GET', '/api/webdav/status', { token });
  check('WebDAV listener auto-starts after restart', r.json?.status === true, r.text);
  d = await davReq('GET', '/hello.txt', { auth: 'u:p' });
  check('WebDAV serves after restart', d.status === 200 && d.text === 'hello-webdav\n');
  d = await davReq('GET', '/persist.txt', { auth: 'u:p' });
  check('uploaded file persists across restart', d.status === 200 && d.text === 'persisted', `${d.status}`);
  r = await api('PUT', '/api/webdav/configure', {
    token, body: baseConfig([user1], { Enable: false, TLSEnable: false }),
  });
  check('disable after restart ret0', r.json?.ret === 0);
  r = await api('GET', '/api/webdav/status', { token });
  check('status false after disabling', r.json?.status === false, r.text);
  check('listener closed after disable', await refused(() => davReq('GET', '/hello.txt', { auth: 'u:p' })));

  // 14. Official frontend console reachable (webdav module page target).
  r = await api('GET', '/lucky/official/');
  check('official Vue console served', r.status === 200 && r.text.includes('/lucky/static/js/lucky_main-'), r.text.slice(0, 120));
  r = await api('GET', '/lucky/official/webdav');
  check('official console webdav SPA fallback', r.status === 200 && r.text.includes('<div id="app">'), r.text.slice(0, 120));
} catch (e) {
  failed++;
  failures.push('FATAL ' + (e?.stack || e));
  console.error('FATAL', e);
} finally {
  await stop();
  try { fs.rmSync(tmpRoot, { recursive: true, force: true }); } catch {}
}
console.log(`\nRUST WEBDAV E2E RESULT: ${passed} passed, ${failed} failed`);
if (failed > 0) { console.log('Failures:\n' + failures.join('\n')); process.exit(1); }
process.exit(0);
