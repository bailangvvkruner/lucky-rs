// Dedicated restored-go G11 WebDAV core module E2E: config/status/logs API,
// real HTTP/HTTPS WebDAV data plane, Basic auth, local mounts, prefixes,
// multi-mount virtual root, read-only, OPTIONS/PROPFIND/GET/Range/PUT/MKCOL/
// MOVE/COPY/DELETE, trust hosts, validation, hot reload and LKCF persistence.
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';

const ROOT = path.resolve(import.meta.dirname, '..');
const BIN = process.env.RESTORED_GO_BIN || path.join(ROOT, 'bin/lucky-restored');
const WEB = process.env.RESTORED_GO_WEB || '/workspace/lucky-official/site';
const HTTP_PORT = Number(process.env.E2E_PORT || 18911);
const HTTPS_PORT = HTTP_PORT + 1;
const DAV_PORT = Number(process.env.E2E_DAV_PORT || 19811);
const DAV_TLS_PORT = DAV_PORT + 1;
const PASSWORD = 'e2e-pass-123';
const BASE = `http://127.0.0.1:${HTTP_PORT}`;
const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'restored-go-webdav-'));
const dataDir = path.join(tmpRoot, 'data');
const davRoot = path.join(tmpRoot, 'davroot');
const davDocs = path.join(tmpRoot, 'docs');
const davMedia = path.join(tmpRoot, 'media');
for (const d of [davRoot, davDocs, davMedia]) fs.mkdirSync(d, { recursive: true });
fs.writeFileSync(path.join(davRoot, 'hello.txt'), 'hello-webdav\n');
fs.writeFileSync(path.join(davDocs, 'doc.txt'), 'docs-content');
fs.writeFileSync(path.join(davMedia, 'song.txt'), 'media-content');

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
function davReq(method, p, { auth, headers = {}, body, host, port = DAV_PORT, tls = false } = {}) {
  return new Promise((resolve, reject) => {
    const h = { ...headers };
    if (auth) h.Authorization = 'Basic ' + Buffer.from(auth).toString('base64');
    if (host) h.Host = host;
    if (body !== undefined) { h['Content-Length'] = Buffer.byteLength(body); }
    const mod = tls ? https : http;
    const req = mod.request({ host: '127.0.0.1', port, method, path: p, headers: h, rejectUnauthorized: false }, res => {
      const chunks = [];
      res.on('data', d => chunks.push(d));
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks), text: Buffer.concat(chunks).toString() }));
    });
    req.on('error', reject);
    if (body !== undefined) req.write(body);
    req.end();
  });
}
function basicConfig(users, extra = {}) {
  return {
    Enable: true, ListenIP: '127.0.0.1', ListenPort: DAV_PORT, ListenNetwork: 'tcp4',
    TLSEnable: false, TLSListenPort: DAV_TLS_PORT, HTTPEnable: true, AutoFirewall: false,
    TrustHostList: '', UserSource: 'local', Users: users, ...extra,
  };
}
const user1 = {
  Username: 'u', Password: 'p', Prefix: '', FrontType: 0, Modify: true,
  DownloadLimitKBps: 0, UploadLimitKBps: 0,
  MountList: [{ Type: 'local', Param: davRoot, DisplayName: '', Writable: true }],
};

let token;
try {
  await start();
  token = await login();

  // 1. auth + baseline config/status/logs
  let r = await api('GET', '/api/webdav/configure');
  check('configure requires auth', r.json?.ret === -1, r.text);
  r = await api('GET', '/api/webdav/configure', { token });
  const c0 = r.json?.configure || {};
  check('default configure shape', r.status === 200 && r.json?.ret === 0 && c0.Enable === false &&
    c0.ListenIP === '' && c0.ListenPort === 18800 && c0.Users === null && c0.ListenNetwork === 'tcp4' &&
    c0.TLSEnable === false && c0.TLSListenPort === 18800 && c0.HTTPEnable === true &&
    c0.AutoFirewall === false && c0.TrustHostList === '' && c0.WebDavConfVersion === 2, JSON.stringify(c0));
  r = await api('GET', '/api/webdav/status', { token });
  check('status false when disabled', r.json?.ret === 0 && r.json?.status === false && r.json?.errMsg === '', r.text);
  r = await api('GET', '/api/webdav/logs?page=1&pageSize=10', { token });
  check('logs baseline shape', r.json?.ret === 0 && r.json?.logs === null && r.json?.page === 1 && r.json?.pageSize === 10 && r.json?.total === 0, r.text);
  r = await api('PUT', '/api/webdav/configure', { token, body: basicConfig([
    { Username: 'a', Password: 'a', FrontType: 0 }, { Username: 'a', Password: 'b', FrontType: 0 },
  ]) });
  check('duplicate username rejected', r.json?.ret === 1 && /UsernameDuplicate/.test(r.json?.msg || ''), r.text);
  r = await api('PUT', '/api/webdav/configure', { token, body: basicConfig([{ Username: '', Password: 'a' }]) });
  check('empty username rejected', r.json?.ret === 1 && r.json?.msg === 'UsernameRequired', r.text);
  r = await api('PUT', '/api/webdav/configure', { token, body: basicConfig([{ Username: 'x', FrontType: 9 }]) });
  check('invalid FrontType rejected', r.json?.ret === 1 && r.json?.msg === 'InvalidFrontType', r.text);
  r = await api('PUT', '/api/webdav/configure', { token, body: basicConfig([user1], { TLSEnable: true, TLSListenPort: DAV_PORT }) });
  check('port conflict rejected', r.json?.ret === 1 && r.json?.msg === 'PortConflict', r.text);
  r = await api('PUT', '/api/webdav/configure', { token, body: basicConfig([user1], { ListenNetwork: 'udp' }) });
  check('unsupported network rejected', r.json?.ret === 1 && /UnsupportedListenNetwork/.test(r.json?.msg || ''), r.text);

  // 2. enable + hot start HTTP WebDAV listener
  r = await api('PUT', '/api/webdav/configure', { token, body: basicConfig([user1]) });
  check('PUT enable configure ret0', r.json?.ret === 0, r.text);
  await sleep(150);
  r = await api('GET', '/api/webdav/status', { token });
  check('status true after enable', r.json?.ret === 0 && r.json?.status === true && r.json?.errMsg === '', r.text);
  r = await api('GET', '/api/webdav/configure', { token });
  check('configure persisted users/mounts', r.json?.configure?.Enable === true &&
    r.json?.configure?.Users?.[0]?.Username === 'u' && r.json?.configure?.Users?.[0]?.MountList?.[0]?.Param === davRoot,
    JSON.stringify(r.json?.configure).slice(0, 320));

  // 3. auth + WebDAV protocol
  let d = await davReq('GET', '/');
  check('unauthenticated -> 401 Basic challenge', d.status === 401 && /Basic realm="Restricted"/.test(d.headers['www-authenticate'] || ''), `${d.status} ${d.headers['www-authenticate']}`);
  d = await davReq('GET', '/', { auth: 'u:bad' });
  check('wrong password -> 401', d.status === 401);
  d = await davReq('GET', '/', { auth: 'u:p' });
  check('authenticated root GET returns HTML listing', d.status === 200 && (d.headers['content-type'] || '').includes('text/html') &&
    d.text.includes('hello.txt') && d.text.includes('文件服务'), `${d.status} ${d.headers['content-type']}`);
  d = await davReq('OPTIONS', '/', { auth: 'u:p' });
  check('OPTIONS advertises DAV 1,2 + methods', d.status === 200 && (d.headers['dav'] || '').includes('1,2') &&
    (d.headers['allow'] || '').includes('PROPFIND') && (d.headers['allow'] || '').includes('MOVE'), `${d.status} ${d.headers.dav} ${d.headers.allow}`);
  d = await davReq('PROPFIND', '/', { auth: 'u:p', headers: { Depth: '1' } });
  check('PROPFIND root Depth 1 returns 207 multistatus', d.status === 207 && (d.headers['content-type'] || '').includes('text/xml') &&
    d.text.includes('<D:multistatus') && d.text.includes('<D:href>/</D:href>') &&
    d.text.includes('<D:href>/hello.txt</D:href>') && d.text.includes('<D:collection') &&
    d.text.includes('<D:getcontentlength>13</D:getcontentlength>'), d.text.slice(0, 420));
  d = await davReq('PROPFIND', '/hello.txt', { auth: 'u:p', headers: { Depth: '0' } });
  check('PROPFIND file Depth 0', d.status === 207 && d.text.includes('<D:displayname>hello.txt</D:displayname>') &&
    d.text.includes('<D:getcontentlength>13</D:getcontentlength>') && d.text.includes('<D:getetag>'), d.text);
  d = await davReq('PROPFIND', '/missing', { auth: 'u:p' });
  check('PROPFIND missing -> 404', d.status === 404);
  d = await davReq('GET', '/hello.txt', { auth: 'u:p' });
  check('GET file bytes headers', d.status === 200 && d.text === 'hello-webdav\n' &&
    (d.headers['content-type'] || '').startsWith('text/plain') && d.headers['content-length'] === '13' &&
    !!d.headers['etag'] && !!d.headers['last-modified'], JSON.stringify(d.headers));
  d = await davReq('HEAD', '/hello.txt', { auth: 'u:p' });
  check('HEAD file no body', d.status === 200 && d.body.length === 0 && d.headers['content-length'] === '13');
  d = await davReq('GET', '/hello.txt', { auth: 'u:p', headers: { Range: 'bytes=0-4' } });
  check('Range request 206 partial', d.status === 206 && d.text === 'hello' && d.headers['content-range'] === 'bytes 0-4/13', `${d.status} ${d.text} ${d.headers['content-range']}`);
  d = await davReq('GET', '/hello.txt', { auth: 'u:p', headers: { Range: 'bytes=99-100' } });
  check('unsatisfiable Range -> 416', d.status === 416 && d.headers['content-range'] === 'bytes */13');
  d = await davReq('GET', '/missing.txt', { auth: 'u:p' });
  check('GET missing -> 404', d.status === 404);

  // 4. writes: PUT/MKCOL/MOVE/COPY/DELETE
  d = await davReq('PUT', '/new.txt', { auth: 'u:p', body: 'new content' });
  check('PUT new file -> 201 Created', d.status === 201 && d.text === 'Created', `${d.status} ${d.text}`);
  d = await davReq('GET', '/new.txt', { auth: 'u:p' });
  check('PUT file readable with bytes', d.status === 200 && d.text === 'new content' && fs.readFileSync(path.join(davRoot, 'new.txt'), 'utf8') === 'new content');
  const etag1 = d.headers['etag'];
  d = await davReq('PUT', '/new.txt', { auth: 'u:p', body: 'overwritten' });
  check('PUT existing file -> 204', d.status === 204, `${d.status}`);
  d = await davReq('GET', '/new.txt', { auth: 'u:p' });
  check('overwrite updates content + etag', d.text === 'overwritten' && d.headers['etag'] !== etag1, `${d.text} ${d.headers['etag']} vs ${etag1}`);
  d = await davReq('PUT', '/no-parent/x.txt', { auth: 'u:p', body: 'x' });
  check('PUT missing parent -> 409', d.status === 409);
  d = await davReq('MKCOL', '/dir', { auth: 'u:p' });
  check('MKCOL new dir -> 201', d.status === 201 && fs.statSync(path.join(davRoot, 'dir')).isDirectory(), `${d.status} ${d.text}`);
  d = await davReq('MKCOL', '/dir', { auth: 'u:p' });
  check('MKCOL existing -> 405', d.status === 405);
  d = await davReq('PUT', '/dir/a.txt', { auth: 'u:p', body: 'alpha' });
  check('PUT inside new dir', d.status === 201);
  d = await davReq('PROPFIND', '/dir', { auth: 'u:p', headers: { Depth: '1' } });
  check('PROPFIND subdir lists child', d.status === 207 && d.text.includes('<D:href>/dir/</D:href>') &&
    d.text.includes('<D:href>/dir/a.txt</D:href>'), d.text.slice(0, 380));
  d = await davReq('MOVE', '/dir/a.txt', { auth: 'u:p', headers: { Destination: `http://127.0.0.1:${DAV_PORT}/moved.txt` } });
  check('MOVE file -> 201', d.status === 201 && fs.existsSync(path.join(davRoot, 'moved.txt')) && !fs.existsSync(path.join(davRoot, 'dir', 'a.txt')), `${d.status} ${d.text}`);
  d = await davReq('GET', '/moved.txt', { auth: 'u:p' });
  check('moved file content intact', d.status === 200 && d.text === 'alpha');
  d = await davReq('COPY', '/moved.txt', { auth: 'u:p', headers: { Destination: `http://127.0.0.1:${DAV_PORT}/copy.txt` } });
  check('COPY file -> 201', d.status === 201 && fs.readFileSync(path.join(davRoot, 'copy.txt'), 'utf8') === 'alpha');
  d = await davReq('COPY', '/moved.txt', { auth: 'u:p', headers: { Destination: `http://127.0.0.1:${DAV_PORT}/copy.txt`, Overwrite: 'F' } });
  check('COPY overwrite F -> 412', d.status === 412);
  d = await davReq('DELETE', '/moved.txt', { auth: 'u:p' });
  check('DELETE file -> 204', d.status === 204 && !fs.existsSync(path.join(davRoot, 'moved.txt')));
  d = await davReq('DELETE', '/dir', { auth: 'u:p' });
  check('DELETE directory recursively -> 204', d.status === 204 && !fs.existsSync(path.join(davRoot, 'dir')));
  d = await davReq('DELETE', '/missing', { auth: 'u:p' });
  check('DELETE missing -> 404', d.status === 404);
  // traversal attempts
  d = await davReq('GET', '/..%2f..%2fetc%2fpasswd', { auth: 'u:p' });
  check('encoded traversal rejected/not leaked', d.status >= 400 && !d.text.includes('root:x:'), `${d.status} ${d.text.slice(0, 80)}`);
  d = await davReq('GET', '/%2e%2e/%2e%2e/etc/passwd', { auth: 'u:p' });
  check('dot traversal rejected/not leaked', d.status >= 400 && !d.text.includes('root:x:'), `${d.status} ${d.text.slice(0, 80)}`);

  // 5. hot reload: read-only user, prefix, disabled/XML front types
  const roUser = { ...user1, Username: 'ro', Password: 'ro', Modify: false };
  r = await api('PUT', '/api/webdav/configure', { token, body: basicConfig([user1, roUser]) });
  check('update config with read-only user ret0', r.json?.ret === 0, r.text);
  await sleep(120);
  d = await davReq('GET', '/hello.txt', { auth: 'ro:ro' });
  check('read-only user can GET', d.status === 200 && d.text === 'hello-webdav\n');
  d = await davReq('PUT', '/ro-test.txt', { auth: 'ro:ro', body: 'nope' });
  check('read-only user PUT -> 403', d.status === 403 && !fs.existsSync(path.join(davRoot, 'ro-test.txt')));
  d = await davReq('MKCOL', '/ro-dir', { auth: 'ro:ro' });
  check('read-only user MKCOL -> 403', d.status === 403);
  d = await davReq('DELETE', '/hello.txt', { auth: 'ro:ro' });
  check('read-only user DELETE -> 403', d.status === 403 && fs.existsSync(path.join(davRoot, 'hello.txt')));
  const prefUser = { ...user1, Username: 'pu', Password: 'pu', Prefix: '/dav' };
  r = await api('PUT', '/api/webdav/configure', { token, body: basicConfig([prefUser]) });
  await sleep(120);
  d = await davReq('GET', '/hello.txt', { auth: 'pu:pu' });
  check('prefix user outside prefix -> 404', d.status === 404);
  d = await davReq('GET', '/dav/hello.txt', { auth: 'pu:pu' });
  check('prefix user mapped path works', d.status === 200 && d.text === 'hello-webdav\n');
  d = await davReq('GET', '/dav/', { auth: 'pu:pu' });
  check('prefix root HTML listing links', d.status === 200 && d.text.includes('hello.txt'));
  d = await davReq('PROPFIND', '/dav/', { auth: 'pu:pu', headers: { Depth: '1' } });
  check('prefix PROPFIND hrefs include prefix', d.status === 207 && d.text.includes('<D:href>/dav/</D:href>') &&
    d.text.includes('<D:href>/dav/hello.txt</D:href>'), d.text.slice(0, 360));
  const disUser = { ...user1, Username: 'dis', Password: 'dis', FrontType: 1 };
  const xmlUser = { ...user1, Username: 'xml', Password: 'xml', FrontType: 2 };
  r = await api('PUT', '/api/webdav/configure', { token, body: basicConfig([disUser, xmlUser]) });
  await sleep(120);
  d = await davReq('GET', '/hello.txt', { auth: 'dis:dis' });
  check('FrontType Disable -> 403', d.status === 403);
  d = await davReq('GET', '/', { auth: 'xml:xml' });
  check('FrontType XML dir GET -> 405', d.status === 405);
  d = await davReq('PROPFIND', '/', { auth: 'xml:xml', headers: { Depth: '1' } });
  check('FrontType XML still supports WebDAV PROPFIND', d.status === 207 && d.text.includes('/hello.txt'));
  d = await davReq('GET', '/hello.txt', { auth: 'xml:xml' });
  check('FrontType XML file GET works', d.status === 200);

  // 6. multi-mount virtual root
  const multiUser = { ...user1, Username: 'm', Password: 'm', MountList: [
    { Type: 'local', Param: davDocs, DisplayName: 'docs', Writable: true },
    { Type: 'local', Param: davMedia, DisplayName: 'media', Writable: true },
  ]};
  r = await api('PUT', '/api/webdav/configure', { token, body: basicConfig([multiUser]) });
  check('update config multi-mount ret0', r.json?.ret === 0, r.text);
  await sleep(120);
  d = await davReq('GET', '/', { auth: 'm:m' });
  check('virtual root HTML lists mounts', d.status === 200 && d.text.includes('docs') && d.text.includes('media'));
  d = await davReq('PROPFIND', '/', { auth: 'm:m', headers: { Depth: '1' } });
  check('virtual root PROPFIND lists mount collections', d.status === 207 && d.text.includes('<D:href>/docs/</D:href>') &&
    d.text.includes('<D:href>/media/</D:href>'), d.text.slice(0, 320));
  d = await davReq('GET', '/docs/doc.txt', { auth: 'm:m' });
  check('multi-mount GET first mount', d.status === 200 && d.text === 'docs-content');
  d = await davReq('GET', '/media/song.txt', { auth: 'm:m' });
  check('multi-mount GET second mount', d.status === 200 && d.text === 'media-content');
  d = await davReq('PUT', '/docs/newdoc.txt', { auth: 'm:m', body: 'doc-new' });
  check('multi-mount PUT maps into selected mount', d.status === 201 && fs.readFileSync(path.join(davDocs, 'newdoc.txt'), 'utf8') === 'doc-new');
  d = await davReq('PUT', '/rootfile.txt', { auth: 'm:m', body: 'x' });
  check('virtual root PUT rejected', d.status === 404 || d.status === 405 || d.status === 409, `${d.status}`);
  d = await davReq('PROPFIND', '/docs/', { auth: 'm:m', headers: { Depth: '1' } });
  check('multi-mount subcollection PROPFIND href', d.status === 207 && d.text.includes('<D:href>/docs/doc.txt</D:href>'), d.text.slice(0, 360));

  // 7. TrustHostList
  const hostUser = { ...user1, Username: 'h', Password: 'h' };
  r = await api('PUT', '/api/webdav/configure', { token, body: basicConfig([hostUser], { TrustHostList: 'allowed.example.com\n' }) });
  await sleep(120);
  d = await davReq('GET', '/hello.txt', { auth: 'h:h', host: '127.0.0.1:' + DAV_PORT });
  check('untrusted Host -> 403', d.status === 403, `${d.status}`);
  d = await davReq('GET', '/hello.txt', { auth: 'h:h', host: 'allowed.example.com' });
  check('trusted Host allowed', d.status === 200 && d.text === 'hello-webdav\n');

  // 8. TLS listener + hot toggle
  r = await api('PUT', '/api/webdav/configure', { token, body: basicConfig([user1], { TLSEnable: true }) });
  check('enable HTTP+TLS ret0', r.json?.ret === 0, r.text);
  await sleep(180);
  r = await api('GET', '/api/webdav/status', { token });
  check('status true with HTTP+TLS', r.json?.status === true && r.json?.errMsg === '', r.text);
  d = await davReq('GET', '/hello.txt', { auth: 'u:p', port: DAV_TLS_PORT, tls: true });
  check('HTTPS WebDAV GET works', d.status === 200 && d.text === 'hello-webdav\n', `${d.status}`);
  r = await api('PUT', '/api/webdav/configure', { token, body: basicConfig([user1], { HTTPEnable: false, TLSEnable: false }) });
  check('disable both protocols ret0', r.json?.ret === 0, r.text);
  await sleep(150);
  r = await api('GET', '/api/webdav/status', { token });
  check('status false when both protocols disabled', r.json?.status === false && r.json?.errMsg === 'NoProtocolEnabled', r.text);
  r = await api('PUT', '/api/webdav/configure', { token, body: basicConfig([user1], { HTTPEnable: false, TLSEnable: true, TLSListenPort: DAV_TLS_PORT }) });
  await sleep(160);
  d = await davReq('GET', '/hello.txt', { auth: 'u:p', port: DAV_TLS_PORT, tls: true });
  check('TLS-only mode serves HTTPS', d.status === 200 && d.text === 'hello-webdav\n');
  let httpRefused = false;
  try { await davReq('GET', '/hello.txt', { auth: 'u:p', port: DAV_PORT }); } catch { httpRefused = true; }
  check('HTTP listener closed in TLS-only mode', httpRefused);

  // 9. logs
  r = await api('GET', '/api/webdav/logs?page=1&pageSize=50', { token });
  check('logs populated after requests', r.json?.ret === 0 && r.json?.total > 0 && Array.isArray(r.json?.logs) &&
    typeof r.json.logs[0]?.LogContent === 'string' && typeof r.json.logs[0]?.LogTime === 'string' &&
    typeof r.json.logs[0]?.Level === 'string' && 'ShowTime' in r.json.logs[0], JSON.stringify(r.json?.logs?.[0]));
  const totalLogs = r.json.total;
  r = await api('GET', '/api/webdav/logs?page=2&pageSize=1', { token });
  check('logs pagination', r.json?.ret === 0 && r.json?.page === 2 && r.json?.pageSize === 1 &&
    (r.json?.logs?.length || 0) <= 1 && r.json?.total === totalLogs);

  // 10. persistence across restart with lkcf + auto start
  r = await api('PUT', '/api/webdav/configure', { token, body: basicConfig([user1], { TLSEnable: false }) });
  check('restore HTTP-only config ret0', r.json?.ret === 0);
  await sleep(120);
  check('lucky_webdav.lkcf written', fs.existsSync(path.join(dataDir, 'lucky_webdav.lkcf')));
  await stop();
  await start();
  token = await login();
  r = await api('GET', '/api/webdav/configure', { token });
  check('config persisted across restart', r.json?.configure?.Enable === true && r.json?.configure?.HTTPEnable === true &&
    r.json?.configure?.Users?.[0]?.Username === 'u' && r.json?.configure?.Users?.[0]?.MountList?.[0]?.Param === davRoot,
    JSON.stringify(r.json?.configure).slice(0, 320));
  r = await api('GET', '/api/webdav/status', { token });
  check('WebDAV listener auto-starts after restart', r.json?.status === true, r.text);
  d = await davReq('GET', '/hello.txt', { auth: 'u:p' });
  check('WebDAV serves after restart', d.status === 200 && d.text === 'hello-webdav\n');
  r = await api('PUT', '/api/webdav/configure', { token, body: semiDisabledConfig() });
  check('disable after restart ret0', r.json?.ret === 0);
  await sleep(150);
  r = await api('GET', '/api/webdav/status', { token });
  check('status false after disabling', r.json?.status === false);
  httpRefused = false;
  try { await davReq('GET', '/hello.txt', { auth: 'u:p' }); } catch { httpRefused = true; }
  check('listener closed after disable', httpRefused);

  // 11. official frontend reachable
  r = await fetch(BASE + '/');
  check('official frontend served', r.status === 200 && (await r.text()).includes('<div id="app">'));
} catch (e) {
  failed++; failures.push('FATAL ' + (e?.stack || e));
  console.error('FATAL', e);
} finally {
  await stop();
  try { fs.rmSync(tmpRoot, { recursive: true, force: true }); } catch {}
}
function semiDisabledConfig() {
  return basicConfig([user1], { Enable: false, TLSEnable: false });
}
console.log(`\nRESTORED-GO WEBDAV E2E RESULT: ${passed} passed, ${failed} failed`);
if (failed > 0) { console.log('Failures:\n' + failures.join('\n')); process.exit(1); }
process.exit(0);
