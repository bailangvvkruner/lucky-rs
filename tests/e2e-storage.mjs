// Dedicated T11 StorageManagement + LocalPathBrowser E2E.
// Covers real filesystem operations, path traversal safety, validation/errors,
// LKCF persistence/restart, hot reload, logs, enable/order, AliyunPan mock
// authorization flow, storage root file API and WebDAV store-mount integration.
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const BIN = process.env.LUCKY_BIN || path.join(ROOT, 'target/release/lucky-rs');
const PORT = Number(process.env.E2E_PORT || 19421);
const PASSWORD = 'e2e-pass-123';
const BASE = `http://127.0.0.1:${PORT}`;
const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'lucky-rs-storage-'));
const dataDir = path.join(tmpRoot, 'data');
const browseDir = path.join(tmpRoot, 'browse');
const rootDir = path.join(tmpRoot, 'root');
const rootDir2 = path.join(tmpRoot, 'root2');
fs.mkdirSync(dataDir, { recursive: true });
fs.mkdirSync(path.join(browseDir, 'zdir'), { recursive: true });
fs.mkdirSync(path.join(browseDir, 'adir'), { recursive: true });
fs.writeFileSync(path.join(browseDir, 'b.txt'), 'bee');
fs.writeFileSync(path.join(browseDir, 'a.txt'), 'ay');
fs.mkdirSync(path.join(rootDir, 'docs'), { recursive: true });
fs.mkdirSync(path.join(rootDir, 'uploads'), { recursive: true });
fs.mkdirSync(path.join(rootDir, 'empty'), { recursive: true });
fs.writeFileSync(path.join(rootDir, 'docs', 'readme.txt'), 'hello storage');
fs.writeFileSync(path.join(rootDir, 'rootfile.txt'), 'root-file');
fs.mkdirSync(rootDir2, { recursive: true });
fs.writeFileSync(path.join(rootDir2, 'newhome.txt'), 'new-root-home');
fs.writeFileSync(path.join(tmpRoot, 'secret.txt'), 'outside-secret');
try { fs.symlinkSync(tmpRoot, path.join(rootDir, 'link'), 'dir'); } catch {}

let proc = null, serverLog = '', passed = 0, failed = 0;
const failures = [];
function check(name, cond, extra = '') {
  if (cond) { passed++; console.log(`  ok  ${name}`); }
  else { failed++; failures.push(`${name}${extra ? ': ' + extra : ''}`); console.log(`FAIL  ${name}${extra ? ': ' + extra : ''}`); }
}
const sleep = ms => new Promise(r => setTimeout(r, ms));
function freePort() {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.unref();
    s.on('error', reject);
    s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => resolve(p)); });
  });
}
function baseConfig(users) {
  return {
    Enable: true, ListenIP: '127.0.0.1', ListenPort: davPort, ListenNetwork: 'tcp4',
    TLSEnable: false, TLSListenPort: davTlsPort, HTTPEnable: true, AutoFirewall: false,
    TrustHostList: '', Users: users,
  };
}
let token, davPort, davTlsPort;
async function start() {
  proc = spawn(BIN, [], {
    cwd: ROOT,
    env: {
      ...process.env,
      LUCKY_LISTEN: `127.0.0.1:${PORT}`,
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
  while (Date.now() - startAt < 20000) {
    try { const r = await fetch(BASE + '/LoginPageConfig'); if (r.ok) return; } catch {}
    await sleep(120);
  }
  throw new Error('server did not start: ' + serverLog.slice(0, 800));
}
async function stop() {
  if (!proc) return;
  const p = proc; proc = null;
  try { p.kill('SIGTERM'); } catch {}
  await new Promise(r => { if (p.exitCode !== null || p.signalCode) return r(); p.once('exit', r); setTimeout(() => { try { p.kill('SIGKILL'); } catch {} r(); }, 1500); });
}
async function api(method, p, { token: tok, body, rawBody, headers = {}, rawBuf } = {}) {
  const h = { ...headers };
  if (tok) h['Lucky-Admin-Token'] = tok;
  let b;
  if (rawBuf !== undefined) b = rawBuf;
  else if (rawBody !== undefined) { h['Content-Type'] = h['Content-Type'] || 'application/json'; b = rawBody; }
  else if (body !== undefined) { h['Content-Type'] = h['Content-Type'] || 'application/json'; b = JSON.stringify(body); }
  const r = await fetch(BASE + p, { method, headers: h, body: b });
  const buf = Buffer.from(await r.arrayBuffer());
  const text = buf.toString('utf8');
  let json = null; try { json = JSON.parse(text); } catch {}
  return { status: r.status, headers: r.headers, text, json, buf };
}
async function login() {
  for (let attempt = 0; attempt < 5; attempt++) {
    const sess = crypto.randomBytes(32).toString('hex');
    try {
      const cr = await fetch(BASE + '/api/login/challenge', { headers: { 'Lucky-Login-Session': sess } });
      const c = await cr.json();
      if (!c?.publicKey) throw new Error('challenge missing publicKey');
      const payload = JSON.stringify({ account: 'lucky', password: PASSWORD, challengeId: c.challengeId, nonce: c.nonce, twoFA: '' });
      const ct = crypto.publicEncrypt({ key: c.publicKey, padding: crypto.constants.RSA_PKCS1_PADDING }, Buffer.from(payload)).toString('base64');
      const lr = await fetch(BASE + '/api/login', {
        method: 'POST', headers: { 'Content-Type': 'application/json', 'Lucky-Login-Session': sess },
        body: JSON.stringify({ challengeId: c.challengeId, cipherText: ct }),
      });
      const lj = await lr.json();
      if (lj.ret === 0 && lj.token) return lj.token;
    } catch {}
    await sleep(250);
  }
  throw new Error('login failed');
}
async function davReq(method, p, { auth, body, headers = {} } = {}) {
  const h = { ...headers };
  if (auth) h.Authorization = 'Basic ' + Buffer.from(auth).toString('base64');
  const r = await fetch(`http://127.0.0.1:${davPort}${p}`, { method, headers: h, body });
  const buf = Buffer.from(await r.arrayBuffer());
  return { status: r.status, headers: r.headers, text: buf.toString('utf8'), buf };
}
function localItem(remark, localPath, extra = {}) {
  return {
    Type: 'local', Enable: true, Key: '', Remark: remark, Writable: true, Log: false,
    Params: { Proxy: '', ProxyAddr: '', ProxyUser: '', ProxyPasswd: '', LocalPath: localPath, WebDAVURL: '', WebDAVUser: '', WebDAVPasswd: '', InsecureSkipVerify: false },
    SystemMount: { Enable: false, MountType: 'network', MountPoint: '', Label: '', OnleyCreateVFS: false },
    ...extra,
  };
}

try {
  davPort = await freePort();
  davTlsPort = await freePort();
  await start();
  token = await login();

  // 1. Auth enforcement across storage/local-path-browser endpoints.
  for (const [m, p] of [
    ['GET', '/api/storagemanagement/list'],
    ['GET', '/api/storagemanagement/litelist'],
    ['GET', '/api/storagemanagement/logs'],
    ['GET', '/api/storagemanagement/lastlogs'],
    ['GET', '/api/storagemanagement/enable?key=x&enable=true'],
    ['GET', '/api/storagemanagement/itemorderadjustment'],
    ['GET', '/api/storagemanagement/aliyunpan_auth'],
    ['GET', '/api/storagemanagement/aliyunpan_auth_check/x'],
    ['GET', '/api/local-path-browser/roots'],
    ['GET', '/api/local-path-browser/list'],
  ]) {
    const r = await api(m, p);
    check(`${m} ${p} requires auth`, r.status === 200 && r.json?.ret === -1, `${r.status} ${r.text.slice(0, 120)}`);
  }

  // 2. Empty storage baseline shapes (before any mutations/logs).
  let r = await api('GET', '/api/storagemanagement/list', { token });
  check('empty storage list shape', r.status === 200 && r.json?.ret === 0 && r.json?.list === null &&
    r.json?.aliyunpanAuthorizationList === null && r.json?.os === 'linux', r.text);
  r = await api('GET', '/api/storagemanagement/litelist', { token });
  check('empty litelist shape', r.json?.ret === 0 && r.json?.list === null, r.text);
  r = await api('GET', '/api/storagemanagement/logs?page=1&pageSize=10', { token });
  check('empty logs page shape', r.json?.ret === 0 && r.json?.logs === null && r.json?.page === 1 &&
    r.json?.pageSize === 10 && r.json?.total === 0, r.text);
  r = await api('GET', '/api/storagemanagement/logs', { token });
  check('logs default pagination', r.json?.page === 1 && r.json?.pageSize === 10 && r.json?.total === 0, r.text);
  r = await api('GET', '/api/storagemanagement/lastlogs', { token });
  check('empty lastlogs shape', r.json?.ret === 0 && r.json?.lastLogs === null, r.text);
  r = await api('GET', '/api/storagemanagement/enable?key=missing&enable=true', { token });
  check('enable missing key exact error', r.json?.ret === 1 &&
    r.json?.msg === 'OperationFailed :option storage item failed,not found key:missing', r.text);
  r = await api('GET', '/api/storagemanagement/enable', { token });
  check('enable without key error', r.json?.ret === 1 &&
    r.json?.msg === 'OperationFailed :option storage item failed,not found key:', r.text);
  r = await api('GET', '/api/storagemanagement/itemorderadjustment', { token });
  check('itemorderadjustment GET generic list', r.status === 200 && r.json && r.json.ret === 0, r.text);

  // 3. Local path browser roots/list metadata & errors.
  r = await api('GET', '/api/local-path-browser/roots', { token });
  check('local roots shape', r.status === 200 && r.json?.ret === 0 && r.json?.configPath === dataDir &&
    r.json?.defaultPath === dataDir && r.json?.rootPath === '' && Array.isArray(r.json?.roots) &&
    r.json.roots.length === 1 && r.json.roots[0].name === '/' && r.json.roots[0].path === '/', r.text);
  r = await api('GET', '/api/local-path-browser/list', { token });
  check('default list returns data dir', r.json?.ret === 0 && r.json?.data?.path === dataDir &&
    r.json?.data?.parent === path.dirname(dataDir) && r.json?.data?.rootPath === '' &&
    Array.isArray(r.json?.data?.entries), r.text.slice(0, 300));
  check('default data dir listing has config file entry', (r.json?.data?.entries || []).some(e => e.name === 'lucky.json' && e.isDir === false && e.readable === true), r.text.slice(0, 400));
  r = await api('GET', '/api/local-path-browser/list?path=' + encodeURIComponent(browseDir) + '&showFiles=true', { token });
  let entries = r.json?.data?.entries || [];
  check('browse list metadata', r.json?.ret === 0 && r.json?.data?.path === browseDir &&
    r.json?.data?.parent === path.dirname(browseDir) && entries.length === 4, JSON.stringify(entries).slice(0, 400));
  check('browse dirs-first order', entries[0]?.name === 'adir' && entries[0]?.isDir === true &&
    entries[1]?.name === 'zdir' && entries[1]?.isDir === true &&
    entries[2]?.name === 'a.txt' && entries[2]?.isDir === false &&
    entries[3]?.name === 'b.txt' && entries[3]?.isDir === false, JSON.stringify(entries.map(e => [e.name, e.isDir])));
  check('browse entry fields metadata', entries[2]?.size === 2 && entries[2]?.path === path.join(browseDir, 'a.txt') &&
    entries[2]?.readable === true && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}/.test(entries[2]?.modTime || ''), JSON.stringify(entries[2]));
  r = await api('GET', '/api/local-path-browser/list?path=' + encodeURIComponent(browseDir) + '&showFiles=false', { token });
  check('showFiles=false only dirs', r.json?.ret === 0 && r.json?.data?.entries?.length === 2 &&
    r.json.data.entries.every(e => e.isDir === true), r.text.slice(0, 300));
  r = await api('GET', '/api/local-path-browser/list?path=' + encodeURIComponent(path.join(browseDir, 'a.txt')) + '&showFiles=true', { token });
  check('list file path not a directory', r.json?.ret === 1 && /not a directory/i.test(r.json?.msg || ''), r.text);
  r = await api('GET', '/api/local-path-browser/list?path=' + encodeURIComponent(path.join(tmpRoot, 'nope')) + '&showFiles=true', { token });
  check('list missing path lstat error', r.json?.ret === 1 && /lstat .*no such file or directory/.test(r.json?.msg || ''), r.text);

  // 4. Local path browser mkdir/rename/delete + validation.
  const mk = path.join(browseDir, 'newdir');
  r = await api('POST', '/api/local-path-browser/mkdir', { token, body: { path: mk } });
  check('mkdir ret0 and on disk', r.json?.ret === 0 && r.json?.path === mk && fs.statSync(mk).isDirectory(), r.text);
  r = await api('POST', '/api/local-path-browser/mkdir', { token, body: { path: mk } });
  check('mkdir existing ret1 exists', r.json?.ret === 1 && /exists/.test(r.json?.msg || ''), r.text);
  r = await api('POST', '/api/local-path-browser/mkdir', { token, body: { path: path.join(browseDir, 'no-parent', 'child') } });
  check('mkdir missing parent ret1', r.json?.ret === 1 && /no such file/.test(r.json?.msg || ''), r.text);
  r = await api('POST', '/api/local-path-browser/mkdir', { token, body: { path: '  ' } });
  check('mkdir empty path rejected', r.json?.ret === 1 && /path is required/.test(r.json?.msg || ''), r.text);
  const renamed = path.join(browseDir, 'renameddir');
  r = await api('PUT', '/api/local-path-browser/rename', { token, body: { path: mk, newName: 'renameddir' } });
  check('rename ret0 and on disk', r.json?.ret === 0 && r.json?.path === renamed && fs.existsSync(renamed) && !fs.existsSync(mk), r.text);
  r = await api('PUT', '/api/local-path-browser/rename', { token, body: { path: renamed, newName: 'bad/name' } });
  check('rename slash rejected', r.json?.ret === 1 && /invalid newName/.test(r.json?.msg || ''), r.text);
  r = await api('PUT', '/api/local-path-browser/rename', { token, body: { path: renamed, newName: '..' } });
  check('rename dotdot rejected', r.json?.ret === 1 && /invalid newName/.test(r.json?.msg || ''), r.text);
  r = await api('PUT', '/api/local-path-browser/rename', { token, body: { path: path.join(browseDir, 'ghost'), newName: 'x' } });
  check('rename missing source lstat error', r.json?.ret === 1 && /lstat .*no such file or directory/.test(r.json?.msg || ''), r.text);
  r = await api('DELETE', '/api/local-path-browser/path', { token, body: { path: renamed, confirmName: 'wrong' } });
  check('delete confirm mismatch rejected', r.json?.ret === 1 && /confirm/i.test(r.json?.msg || '') && fs.existsSync(renamed), r.text);
  r = await api('DELETE', '/api/local-path-browser/path', { token, body: { path: '/', confirmName: '/' } });
  check('delete filesystem root rejected', r.json?.ret === 1 && fs.existsSync('/'), r.text);
  r = await api('DELETE', '/api/local-path-browser/path', { token, body: { path: renamed, confirmName: 'renameddir' } });
  check('delete dir with confirm ret0', r.json?.ret === 0 && !fs.existsSync(renamed), r.text);
  r = await api('DELETE', '/api/local-path-browser/path', { token, body: { path: path.join(browseDir, 'a.txt'), confirmName: 'a.txt' } });
  check('delete file with confirm ret0', r.json?.ret === 0 && !fs.existsSync(path.join(browseDir, 'a.txt')), r.text);
  r = await api('DELETE', '/api/local-path-browser/path', { token, body: { path: ' ' } });
  check('delete empty path rejected', r.json?.ret === 1 && /path is required/.test(r.json?.msg || ''), r.text);
  // local path extra helpers read/stat/write/download.
  fs.writeFileSync(path.join(browseDir, 'b2.txt'), 'read-me');
  r = await api('GET', '/api/local-path-browser/read?path=' + encodeURIComponent(path.join(browseDir, 'b2.txt')), { token });
  check('local path read returns content', r.json?.ret === 0 && r.json?.content === 'read-me', r.text);
  r = await api('GET', '/api/local-path-browser/stat?path=' + encodeURIComponent(path.join(browseDir, 'b2.txt')), { token });
  check('local path stat exists metadata', r.json?.ret === 0 && r.json?.exists === true && r.json?.isDir === false && r.json?.size === 7, r.text);
  r = await api('POST', '/api/local-path-browser/write?path=' + encodeURIComponent(path.join(browseDir, 'written.txt')), { token, rawBody: 'written-data' });
  check('local path write creates file', r.json?.ret === 0 && fs.readFileSync(path.join(browseDir, 'written.txt'), 'utf8') === 'written-data', r.text);
  r = await api('GET', '/api/local-path-browser/download?path=' + encodeURIComponent(path.join(browseDir, 'written.txt')), { token });
  check('local path download returns bytes', r.status === 200 && r.buf.toString() === 'written-data' &&
    /written\.txt/.test(r.headers.get('content-disposition') || ''), `${r.status} ${r.buf.length}`);
  r = await api('POST', '/api/local-path-browser/copy', { token, body: { from: path.join(browseDir, 'written.txt'), to: path.join(browseDir, 'written-copy.txt') } });
  check('local path copy', r.json?.ret === 0 && fs.readFileSync(path.join(browseDir, 'written-copy.txt'), 'utf8') === 'written-data', r.text);
  r = await api('POST', '/api/local-path-browser/move', { token, body: { from: path.join(browseDir, 'written-copy.txt'), to: path.join(browseDir, 'written-moved.txt') } });
  check('local path move', r.json?.ret === 0 && !fs.existsSync(path.join(browseDir, 'written-copy.txt')) &&
    fs.readFileSync(path.join(browseDir, 'written-moved.txt'), 'utf8') === 'written-data', r.text);

  // 5. Storage validation errors + mountlistcheck.
  r = await api('POST', '/api/storagemanagement/list', { token, body: localItem('x', '') });
  check('local missing LocalPath rejected', r.json?.ret === 1 && r.json?.msg === 'LocalPathRequired', r.text);
  r = await api('POST', '/api/storagemanagement/list', { token, body: localItem('x', rootDir, { Type: 'bogus' }) });
  check('unsupported storage type rejected', r.json?.ret === 1 && /UnsupportedStorageType/.test(r.json?.msg || ''), r.text);
  r = await api('POST', '/api/storagemanagement/list', { token, body: { Type: 'webdav', Remark: 'w', Params: {} } });
  check('webdav missing URL rejected', r.json?.ret === 1 && r.json?.msg === 'WebDAVURLRequired', r.text);
  r = await api('POST', '/api/storagemanagement/list', { token, body: { Type: 'webdav', Remark: 'w', Params: { WebDAVURL: 'ftp://x' } } });
  check('webdav invalid URL rejected', r.json?.ret === 1 && r.json?.msg === 'InvalidWebDAVURL', r.text);
  r = await api('POST', '/api/storagemanagement/list', { token, rawBody: '{bad json' });
  check('invalid JSON create -> 400 ret1', r.status === 400 && r.json?.ret === 1, `${r.status} ${r.text}`);
  r = await api('POST', '/api/storagemanagement/list', { token, body: [1, 2, 3] });
  check('non-object create rejected', r.json?.ret === 1, r.text);
  r = await api('POST', '/api/storagemanagement/mountlistcheck', { token, body: [] });
  check('mountlistcheck empty list ret0', r.json?.ret === 0, r.text);
  r = await api('POST', '/api/storagemanagement/mountlistcheck', { token, body: {} });
  check('mountlistcheck object bind error 400', r.status === 400 && r.json?.ret === 1 &&
    String(r.json?.msg).includes('Bind error:json: cannot unmarshal object'), `${r.status} ${r.text}`);
  r = await api('POST', '/api/storagemanagement/mountlistcheck', { token, body: [{}] });
  check('mountlistcheck invalid entry reports index', r.json?.ret === 2 && String(r.json?.msg).includes('第 1 条'), r.text);
  r = await api('POST', '/api/storagemanagement/mountlistcheck', { token, body: [localItem('ok', rootDir)] });
  check('mountlistcheck valid item ret0', r.json?.ret === 0, r.text);

  // 6. Storage item CRUD, normalization, computed Info/litelist.
  r = await api('POST', '/api/storagemanagement/list', { token, body: localItem('Probe Local', rootDir) });
  const key1 = r.json?.key;
  check('POST local item shape', r.status === 200 && r.json?.ret === 0 && typeof key1 === 'string' &&
    key1.length === 16 && r.json?.warning === '', r.text);
  r = await api('GET', '/api/storagemanagement/list', { token });
  let item1 = r.json?.list?.find(x => x.Key === key1);
  check('list local item normalized fields', r.json?.list?.length === 1 && item1?.Type === 'local' &&
    item1?.Enable === true && item1?.Remark === 'Probe Local' && item1?.Writable === true && item1?.Log === false, JSON.stringify(item1));
  check('local item Params strips empty known fields', JSON.stringify(item1?.Params) === JSON.stringify({ LocalPath: rootDir }), JSON.stringify(item1?.Params));
  check('local item SystemMount normalized', item1?.SystemMount?.Enable === false && item1?.SystemMount?.MountType === 'network' &&
    item1?.SystemMount?.MountPoint === '' && item1?.SystemMount?.Label === '' &&
    !('OnleyCreateVFS' in (item1?.SystemMount || {})), JSON.stringify(item1?.SystemMount));
  check('local item Info/MountMsg computed', item1?.Info === rootDir && item1?.MountMsg === '', JSON.stringify(item1));
  r = await api('GET', '/api/storagemanagement/litelist', { token });
  check('litelist local detail + rw', r.json?.ret === 0 && r.json?.list?.length === 1 &&
    r.json.list[0].Key === key1 && r.json.list[0].Remark === 'Probe Local' && r.json.list[0].Writable === true &&
    r.json.list[0].Detail === '[本地存储]Probe Local (读写)', JSON.stringify(r.json?.list));
  r = await api('POST', '/api/storagemanagement/list', { token, body: localItem('Read Only B', rootDir2, { Writable: false, Enable: false }) });
  const key2 = r.json?.key;
  check('POST second item read-only disabled', r.json?.ret === 0 && typeof key2 === 'string' && key2 !== key1, r.text);
  r = await api('GET', '/api/storagemanagement/litelist', { token });
  check('disabled item excluded from litelist', r.json?.list?.length === 1 && r.json.list[0].Key === key1, r.text);
  r = await api('GET', `/api/storagemanagement/enable?key=${key2}&enable=true`, { token });
  check('enable item ret0 warning empty', r.json?.ret === 0 && r.json?.warning === '', r.text);
  r = await api('GET', '/api/storagemanagement/litelist', { token });
  const l2 = (r.json?.list || []).find(x => x.Key === key2);
  check('enabled read-only item detail', r.json?.list?.length === 2 && l2?.Writable === false &&
    l2?.Detail === '[本地存储]Read Only B (只读)', JSON.stringify(r.json?.list));
  r = await api('GET', `/api/storagemanagement/enable?key=${key2}&enable=false`, { token });
  check('disable item ret0', r.json?.ret === 0 && r.json?.warning === '', r.text);
  r = await api('GET', `/api/storagemanagement/enable?key=missing&enable=true`, { token });
  check('enable unknown key error exact', r.json?.ret === 1 &&
    r.json?.msg === 'OperationFailed :option storage item failed,not found key:missing', r.text);
  r = await api('GET', '/api/storagemanagement/litelist', { token });
  check('disabled second item excluded again', r.json?.list?.length === 1 && r.json.list[0].Key === key1, r.text);
  r = await api('PUT', '/api/storagemanagement/list', {
    token,
    body: {
      ...localItem('Updated Local', rootDir, { Enable: true }),
      Key: key1,
      Params: { LocalPath: rootDir, WebDAVURL: '', Proxy: '', CustomParam: 'kept', EmptyUnknown: '' },
      SystemMount: { Enable: true, MountType: 'local', MountPoint: '/mnt/x', Label: 'lbl', OnleyCreateVFS: true },
    },
  });
  check('PUT update response shape', r.json?.ret === 0 && r.json?.key === key1 && r.json?.warning === '', r.text);
  r = await api('GET', '/api/storagemanagement/list', { token });
  item1 = r.json?.list?.find(x => x.Key === key1);
  check('updated item fields persisted', item1?.Remark === 'Updated Local' && item1?.Writable === true && item1?.Enable === true &&
    item1?.Params?.LocalPath === rootDir, JSON.stringify(item1));
  check('updated Params keeps unknown non-zero value', item1?.Params?.CustomParam === 'kept' && !('EmptyUnknown' in (item1?.Params || {})), JSON.stringify(item1?.Params));
  check('updated SystemMount OnleyCreateVFS true', item1?.SystemMount?.MountType === 'local' &&
    item1?.SystemMount?.MountPoint === '/mnt/x' && item1?.SystemMount?.Label === 'lbl' &&
    item1?.SystemMount?.OnleyCreateVFS === true, JSON.stringify(item1?.SystemMount));
  r = await api('PUT', '/api/storagemanagement/list', { token, body: { ...localItem('x', rootDir), Key: 'missing' } });
  check('PUT unknown item error', r.json?.ret === 1 && /not found key:missing/.test(r.json?.msg || ''), r.text);
  r = await api('POST', '/api/storagemanagement/list', {
    token,
    body: {
      Type: 'webdav', Enable: true, Remark: 'Remote DAV', Writable: false,
      Params: { WebDAVURL: 'https://dav.example.com/root', WebDAVUser: 'alice', WebDAVPasswd: 'secret', InsecureSkipVerify: true },
      SystemMount: { Enable: false }, Log: true,
    },
  });
  const key3 = r.json?.key;
  check('POST webdav item', r.json?.ret === 0 && typeof key3 === 'string' && key3.length === 16, r.text);
  r = await api('GET', '/api/storagemanagement/list', { token });
  const witem = r.json?.list?.find(x => x.Key === key3);
  check('webdav item params/info preserved', witem?.Type === 'webdav' && witem?.Writable === false && witem?.Log === true &&
    witem?.Params?.WebDAVURL === 'https://dav.example.com/root' && witem?.Params?.WebDAVUser === 'alice' &&
    witem?.Params?.WebDAVPasswd === 'secret' && witem?.Params?.InsecureSkipVerify === true &&
    witem?.Info === 'https://dav.example.com/root' && witem?.MountMsg === '', JSON.stringify(witem));
  r = await api('GET', '/api/storagemanagement/litelist', { token });
  const l3 = (r.json?.list || []).find(x => x.Key === key3);
  check('webdav litelist detail label', l3?.Detail === '[WebDAV]Remote DAV (只读)', JSON.stringify(l3));
  r = await api('POST', '/api/storagemanagement/list', {
    token,
    body: { Type: 'aliyunpan', Enable: true, Remark: 'Pan', Writable: true, Params: { AliyunpanRefreshToken: 'rt' }, Log: true },
  });
  const key4 = r.json?.key;
  check('POST aliyunpan item', r.json?.ret === 0 && typeof key4 === 'string', r.text);
  r = await api('GET', '/api/storagemanagement/litelist', { token });
  const l4 = (r.json?.list || []).find(x => x.Key === key4);
  check('aliyunpan litelist detail label', l4?.Detail === '[阿里云盘]Pan (读写)', JSON.stringify(l4));
  r = await api('GET', '/api/storagemanagement/list', { token });
  const aitem = r.json?.list?.find(x => x.Key === key4);
  check('aliyunpan info computed', aitem?.Info === 'aliyunpan' && aitem?.Params?.AliyunpanRefreshToken === 'rt', JSON.stringify(aitem));
  // Dedicated store mount item used later by WebDAV hot-reload tests.
  r = await api('POST', '/api/storagemanagement/list', { token, body: { ...localItem('Vault Store', rootDir), Key: 'storeKey' } });
  const storeKey = r.json?.key;
  check('POST store item preserves explicit core key', r.json?.ret === 0 && storeKey === 'storeKey', r.text);

  // 7. Order adjustment (raw []string body, object 400 error).
  r = await api('PUT', '/api/storagemanagement/itemorderadjustment', { token, body: { Keys: [key3] } });
  check('order object body -> Go type error 400', r.status === 400 && r.json?.ret === 1 &&
    r.json?.msg === 'json: cannot unmarshal object into Go value of type []string', `${r.status} ${r.text}`);
  r = await api('PUT', '/api/storagemanagement/itemorderadjustment', { token, rawBody: '{bad' });
  check('order invalid JSON -> 400', r.status === 400 && r.json?.ret === 1, `${r.status} ${r.text}`);
  r = await api('PUT', '/api/storagemanagement/itemorderadjustment', { token, rawBody: JSON.stringify([key3, key4, key1, key2, storeKey]) });
  check('order []string ret0', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/storagemanagement/list', { token });
  const after = (r.json?.list || []).map(x => x.Key);
  check('order adjustment reordered list', after.join(',') === [key3, key4, key1, key2, storeKey].join(','), after.join(','));

  // 8. Logs pagination/reverse/lastlogs fields.
  r = await api('GET', '/api/storagemanagement/logs?page=1&pageSize=3', { token });
  const totalLogs = r.json?.total || 0;
  check('logs total > 0 after mutations', r.json?.ret === 0 && r.json?.logs?.length === Math.min(3, totalLogs) &&
    r.json?.page === 1 && r.json?.pageSize === 3 && totalLogs > 3, JSON.stringify(r.json).slice(0, 300));
  const log0 = r.json?.logs?.[0];
  check('log entry fields shape', log0 && typeof log0.LogContent === 'string' && typeof log0.LogTime === 'string' &&
    log0.ShowTime === false && typeof log0.Level === 'string', JSON.stringify(log0));
  check('newest log first contains reorder', /reordered/i.test(log0?.LogContent || '') || /storage item/.test(log0?.LogContent || ''), log0?.LogContent);
  r = await api('GET', '/api/storagemanagement/logs?page=2&pageSize=2', { token });
  const p2 = r.json;
  const p1 = await api('GET', '/api/storagemanagement/logs?page=1&pageSize=2', { token });
  check('logs pagination page2', p2?.ret === 0 && p2?.page === 2 && p2?.pageSize === 2 && Array.isArray(p2?.logs) &&
    p2.logs[0].LogContent !== p1.json?.logs?.[0]?.LogContent, JSON.stringify(p2).slice(0, 240));
  r = await api('GET', '/api/storagemanagement/logs?page=999&pageSize=10', { token });
  check('logs beyond range -> logs null total kept', r.json?.ret === 0 && r.json?.logs === null && r.json?.total === totalLogs, r.text);
  r = await api('GET', '/api/storagemanagement/lastlogs', { token });
  check('lastlogs returns last entry object', r.json?.ret === 0 && r.json?.lastLogs &&
    typeof r.json.lastLogs.LogContent === 'string' && typeof r.json.lastLogs.LogTime === 'string', r.text);

  // 9. AliyunPan auth flow/auth check (mockable, no external network).
  r = await api('GET', '/api/storagemanagement/aliyunpan_auth?cburl=https://cb.example.com/x&lkurl=http://lk', { token });
  const ak = r.json?.key;
  check('aliyunpan auth key+url shape', r.json?.ret === 0 && typeof ak === 'string' && ak.length === 32 &&
    (r.json?.url || '').startsWith('https://openapi.alipan.com/oauth/authorize?') &&
    r.json.url.includes('client_id=39711a00367b490ca1e76912619e429a'), r.text);
  check('aliyunpan auth url encoded callback/state', r.json?.url?.includes('redirect_uri=' + encodeURIComponent('https://cb.example.com/x')) &&
    r.json?.url?.includes('state=' + encodeURIComponent('api/storagemanagement/aliyunpan_auth_post/' + ak)) &&
    r.json?.url?.includes('scope=user:base,file:all:read,file:all:write'), r.json?.url);
  r = await api('GET', '/api/storagemanagement/aliyunpan_auth_check/' + ak, { token });
  check('auth_check pending -> -1 key isn\'t exist', r.json?.ret === -1 && r.json?.msg === "key isn't exist", r.text);
  r = await api('GET', '/api/storagemanagement/aliyunpan_auth_check/does-not-exist', { token });
  check('auth_check unknown -> -1 key isn\'t exist', r.json?.ret === -1 && r.json?.msg === "key isn't exist", r.text);
  r = await api('GET', '/api/storagemanagement/aliyunpan_auth_post/does-not-exist?code=abc', { token });
  check('auth_post unknown key -> -1', r.status === 200 && r.json?.ret === -1 && r.json?.msg === "key isn't exist", r.text);
  r = await api('GET', `/api/storagemanagement/aliyunpan_auth_post/${ak}`, { token });
  check('auth_post missing code -> ret1', r.status === 200 && r.json?.ret === 1 && /授权码/.test(r.json?.msg || ''), r.text);
  r = await api('GET', `/api/storagemanagement/aliyunpan_auth_post/${ak}?code=mock-code-123`, { token });
  const mockToken = r.json?.token;
  check('auth_post with code completes mock flow', r.status === 200 && r.json?.ret === 0 &&
    typeof mockToken === 'string' && mockToken.startsWith('mock_aliyunpan_refresh_'), r.text);
  r = await api('GET', '/api/storagemanagement/aliyunpan_auth_check/' + ak, { token });
  check('auth_check after completion still missing key', r.json?.ret === -1 && r.json?.msg === "key isn't exist", r.text);
  r = await api('GET', '/api/storagemanagement/list', { token });
  check('auth completion adds to authorization list', Array.isArray(r.json?.aliyunpanAuthorizationList) &&
    r.json.aliyunpanAuthorizationList.includes(mockToken), JSON.stringify(r.json?.aliyunpanAuthorizationList));

  // 10. Storage root API: browse/read/write/upload/download/rename/copy/move/delete.
  r = await api('GET', `/api/storagemanagement/root/${key1}/browse`, { token });
  check('root browse ret0 dirs-first entries', r.json?.ret === 0 && r.json?.key === key1 && Array.isArray(r.json?.entries) &&
    r.json.entries[0]?.isDir === true && r.json.entries.some(e => e.name === 'docs' && e.isDir === true) &&
    r.json.entries.some(e => e.name === 'rootfile.txt' && e.isDir === false && e.size === 9), JSON.stringify(r.json).slice(0, 400));
  r = await api('GET', `/api/storagemanagement/root/${key1}/browse?showFiles=false`, { token });
  check('root browse showFiles=false', r.json?.ret === 0 && r.json?.entries?.every(e => e.isDir === true), JSON.stringify(r.json?.entries));
  r = await api('GET', `/api/storagemanagement/root/${key1}/browse?path=${encodeURIComponent('../secret')}`, { token });
  check('root browse traversal rejected', r.json?.ret === 1 && /traversal rejected/.test(r.json?.msg || ''), r.text);
  r = await api('GET', `/api/storagemanagement/root/${key1}/browse?path=${encodeURIComponent('link/secret.txt')}`, { token });
  check('root symlink escape rejected', r.json?.ret === 1 && /traversal rejected/.test(r.json?.msg || ''), r.text);
  r = await api('GET', `/api/storagemanagement/root/${key1}/read?path=${encodeURIComponent('docs/readme.txt')}`, { token });
  check('root read text content', r.json?.ret === 0 && r.json?.content === 'hello storage' && r.json?.size === 13 &&
    r.json?.truncated === false && r.json?.text === 'hello storage', r.text);
  r = await api('GET', `/api/storagemanagement/root/${key1}/read?path=${encodeURIComponent('docs/readme.txt')}&maxSize=5`, { token });
  check('root read maxSize truncates', r.json?.ret === 0 && r.json?.content === 'hello' && r.json?.truncated === true && r.json?.size === 13, r.text);
  r = await api('GET', `/api/storagemanagement/root/${key1}/read?path=${encodeURIComponent('missing.txt')}`, { token });
  check('root read missing -> ret1', r.json?.ret === 1 && /no such file or directory/.test(r.json?.msg || ''), r.text);
  r = await api('GET', `/api/storagemanagement/root/${key1}/read?path=${encodeURIComponent('../secret.txt')}`, { token });
  check('root read traversal rejected', r.json?.ret === 1 && /traversal rejected/.test(r.json?.msg || '') &&
    !String(r.json?.content || '').includes('outside-secret'), r.text);
  r = await api('POST', `/api/storagemanagement/root/${key1}/write?path=${encodeURIComponent('uploads/u.txt')}`, { token, rawBody: 'uploaded-via-write' });
  check('root write creates file', r.json?.ret === 0 && r.json?.size === 18 &&
    fs.readFileSync(path.join(rootDir, 'uploads', 'u.txt'), 'utf8') === 'uploaded-via-write', r.text);
  r = await api('POST', `/api/storagemanagement/root/${key1}/upload?path=${encodeURIComponent('uploads/up.bin')}&name=up.bin`, { token, rawBuf: Buffer.from('binary-up-bytes') });
  check('root upload raw bytes', r.json?.ret === 0 && r.json?.size === 15 &&
    fs.readFileSync(path.join(rootDir, 'uploads', 'up.bin'), 'utf8') === 'binary-up-bytes', r.text);
  r = await api('GET', `/api/storagemanagement/root/${key1}/download?path=${encodeURIComponent('docs/readme.txt')}`, { token });
  check('root download bytes + headers', r.status === 200 && r.buf.toString() === 'hello storage' &&
    /readme\.txt/.test(r.headers.get('content-disposition') || '') &&
    (r.headers.get('content-type') || '').startsWith('text/plain'), `${r.status} ${r.headers.get('content-type')}`);
  r = await api('POST', `/api/storagemanagement/root/${key1}/mkdir`, { token, body: { path: 'newdir' } });
  check('root mkdir creates directory', r.json?.ret === 0 && fs.statSync(path.join(rootDir, 'newdir')).isDirectory(), r.text);
  r = await api('POST', `/api/storagemanagement/root/${key1}/rename`, { token, body: { path: 'uploads/u.txt', newName: 'u2.txt' } });
  check('root rename within directory', r.json?.ret === 0 && r.json?.path === 'uploads/u2.txt' &&
    fs.existsSync(path.join(rootDir, 'uploads', 'u2.txt')) && !fs.existsSync(path.join(rootDir, 'uploads', 'u.txt')), r.text);
  r = await api('POST', `/api/storagemanagement/root/${key1}/copy`, { token, body: { from: 'uploads/u2.txt', to: 'uploads/u-copy.txt' } });
  check('root copy file', r.json?.ret === 0 && fs.readFileSync(path.join(rootDir, 'uploads', 'u-copy.txt'), 'utf8') === 'uploaded-via-write', r.text);
  r = await api('POST', `/api/storagemanagement/root/${key1}/move`, { token, body: { from: 'uploads/u-copy.txt', to: 'docs/u-moved.txt' } });
  check('root move file across dirs', r.json?.ret === 0 && !fs.existsSync(path.join(rootDir, 'uploads', 'u-copy.txt')) &&
    fs.readFileSync(path.join(rootDir, 'docs', 'u-moved.txt'), 'utf8') === 'uploaded-via-write', r.text);
  r = await api('POST', `/api/storagemanagement/root/${key1}/write?path=${encodeURIComponent('../escaped.txt')}`, { token, rawBody: 'escape' });
  check('root write traversal rejected', r.json?.ret === 1 && /traversal rejected/.test(r.json?.msg || '') &&
    !fs.existsSync(path.join(tmpRoot, 'escaped.txt')), r.text);
  r = await api('POST', `/api/storagemanagement/root/${key1}/delete`, { token, body: { path: '../secret.txt' } });
  check('root delete traversal rejected', r.json?.ret === 1 && /traversal rejected/.test(r.json?.msg || '') &&
    fs.existsSync(path.join(tmpRoot, 'secret.txt')), r.text);
  r = await api('POST', `/api/storagemanagement/root/${key1}/delete`, { token, body: { path: 'docs/u-moved.txt' } });
  check('root delete file', r.json?.ret === 0 && !fs.existsSync(path.join(rootDir, 'docs', 'u-moved.txt')), r.text);
  r = await api('POST', `/api/storagemanagement/root/${key1}/delete`, { token, body: { path: '' } });
  check('root delete root rejected', r.json?.ret === 1 && /cannot delete storage root/.test(r.json?.msg || ''), r.text);
  r = await api('GET', `/api/storagemanagement/root/${key1}/stat?path=${encodeURIComponent('docs/readme.txt')}`, { token });
  check('root stat file metadata', r.json?.ret === 0 && r.json?.name === 'readme.txt' && r.json?.isDir === false && r.json?.size === 13, r.text);
  // Read-only / disabled / unsupported root enforcement.
  r = await api('GET', `/api/storagemanagement/root/${key2}/browse`, { token });
  check('disabled storage root rejected', r.json?.ret === 1 && /disabled/.test(r.json?.msg || ''), r.text);
  r = await api('GET', `/api/storagemanagement/enable?key=${key2}&enable=true`, { token });
  r = await api('POST', `/api/storagemanagement/root/${key2}/write?path=${encodeURIComponent('nope.txt')}`, { token, rawBody: 'x' });
  check('read-only storage root write rejected', r.json?.ret === 1 && /read-only/.test(r.json?.msg || '') &&
    !fs.existsSync(path.join(rootDir2, 'nope.txt')), r.text);
  r = await api('GET', '/api/storagemanagement/enable?key=' + key2 + '&enable=false', { token });
  check('read-only item disabled again', r.json?.ret === 0);
  r = await api('GET', `/api/storagemanagement/root/${key3}/browse`, { token });
  check('webdav storage root rejects local ops', r.json?.ret === 1 && /does not support local/.test(r.json?.msg || ''), r.text);
  r = await api('GET', `/api/storagemanagement/root/nope/browse`, { token });
  check('unknown storage root rejected', r.json?.ret === 1 && /not found/.test(r.json?.msg || ''), r.text);

  // 11. WebDAV store mount integration + hot reload (enable/disable/path/writable).
  r = await api('PUT', '/api/webdav/configure', {
    token,
    body: baseConfig([{
      Username: 'u', Password: 'p', Prefix: '', FrontType: 0, Modify: true,
      DownloadLimitKBps: 0, UploadLimitKBps: 0,
      MountList: [{ Type: 'store', Param: storeKey, DisplayName: 'Vault', Writable: true }],
    }]),
  });
  check('webdav configure store mount ret0', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/webdav/status', { token });
  check('webdav store mount running', r.json?.ret === 0 && r.json?.status === true, r.text);
  let d = await davReq('GET', '/');
  check('webdav store mount auth required 401', d.status === 401, `${d.status}`);
  d = await davReq('GET', '/', { auth: 'u:wrong' });
  check('webdav store mount wrong password 401', d.status === 401, `${d.status}`);
  d = await davReq('PROPFIND', '/', { auth: 'u:p', headers: { Depth: '1' } });
  check('webdav store mount PROPFIND sees root', d.status === 207 && d.text.includes('/docs/') && d.text.includes('/rootfile.txt'), `${d.status} ${d.text.slice(0, 300)}`);
  d = await davReq('GET', '/docs/readme.txt', { auth: 'u:p' });
  check('webdav store mount GET file', d.status === 200 && d.text === 'hello storage', `${d.status} ${d.text}`);
  d = await davReq('MKCOL', '/davdir', { auth: 'u:p' });
  check('webdav store mount MKCOL', d.status === 201 && fs.statSync(path.join(rootDir, 'davdir')).isDirectory(), `${d.status}`);
  d = await davReq('PUT', '/davdir/new.txt', { auth: 'u:p', body: 'webdav-store-write' });
  check('webdav store mount PUT uploads into root', d.status === 201 &&
    fs.readFileSync(path.join(rootDir, 'davdir', 'new.txt'), 'utf8') === 'webdav-store-write', `${d.status} ${d.text}`);
  d = await davReq('GET', '/davdir/new.txt', { auth: 'u:p' });
  check('webdav store mount GET uploaded', d.status === 200 && d.text === 'webdav-store-write', `${d.status}`);
  d = await davReq('COPY', '/davdir/new.txt', { auth: 'u:p', headers: { Destination: `http://127.0.0.1:${davPort}/davdir/copied.txt` } });
  check('webdav store mount COPY', d.status === 201 && fs.readFileSync(path.join(rootDir, 'davdir', 'copied.txt'), 'utf8') === 'webdav-store-write', `${d.status}`);
  d = await davReq('MOVE', '/davdir/copied.txt', { auth: 'u:p', headers: { Destination: `http://127.0.0.1:${davPort}/davdir/moved.txt` } });
  check('webdav store mount MOVE', d.status === 201 && fs.existsSync(path.join(rootDir, 'davdir', 'moved.txt')) &&
    !fs.existsSync(path.join(rootDir, 'davdir', 'copied.txt')), `${d.status}`);
  d = await davReq('DELETE', '/davdir/moved.txt', { auth: 'u:p' });
  check('webdav store mount DELETE', d.status === 204 && !fs.existsSync(path.join(rootDir, 'davdir', 'moved.txt')), `${d.status}`);
  d = await davReq('GET', '/..%2f..%2fsecret.txt', { auth: 'u:p' });
  check('webdav store mount traversal blocked', d.status >= 400 && !d.text.includes('outside-secret'), `${d.status}`);
  d = await davReq('PUT', '/..%2f..%2fescaped-dav.txt', { auth: 'u:p', body: 'escape' });
  check('webdav store traversal PUT does not escape', !fs.existsSync(path.join(tmpRoot, 'escaped-dav.txt')) &&
    !fs.existsSync(path.join(path.dirname(tmpRoot), 'escaped-dav.txt')), `${d.status}`);
  // Hot reload: writable false on storage item.
  r = await api('PUT', '/api/storagemanagement/list', { token, body: { ...localItem('Vault Store RO', rootDir, { Writable: false }), Key: storeKey } });
  check('hot reload store writable false update ret0', r.json?.ret === 0, r.text);
  d = await davReq('GET', '/docs/readme.txt', { auth: 'u:p' });
  check('hot reload read-only store still readable', d.status === 200 && d.text === 'hello storage', `${d.status}`);
  d = await davReq('PUT', '/ro-dav.txt', { auth: 'u:p', body: 'nope' });
  check('hot reload store writable false PUT 403', d.status === 403 && !fs.existsSync(path.join(rootDir, 'ro-dav.txt')), `${d.status}`);
  // Hot reload: LocalPath change.
  r = await api('PUT', '/api/storagemanagement/list', { token, body: { ...localItem('Vault Store v2', rootDir2), Key: storeKey } });
  check('hot reload store path update ret0', r.json?.ret === 0, r.text);
  d = await davReq('GET', '/newhome.txt', { auth: 'u:p' });
  check('hot reload store serves new root path', d.status === 200 && d.text === 'new-root-home', `${d.status} ${d.text}`);
  d = await davReq('GET', '/docs/readme.txt', { auth: 'u:p' });
  check('hot reload store old root no longer visible', d.status === 404, `${d.status}`);
  // Hot reload: disable/enable item.
  r = await api('GET', `/api/storagemanagement/enable?key=${storeKey}&enable=false`, { token });
  check('hot reload store disable ret0', r.json?.ret === 0);
  d = await davReq('GET', '/newhome.txt', { auth: 'u:p' });
  check('disabled store mount unavailable immediately', d.status === 404, `${d.status}`);
  r = await api('GET', `/api/storagemanagement/enable?key=${storeKey}&enable=true`, { token });
  check('hot reload store enable ret0', r.json?.ret === 0);
  d = await davReq('GET', '/newhome.txt', { auth: 'u:p' });
  check('re-enabled store mount available immediately', d.status === 200 && d.text === 'new-root-home', `${d.status}`);
  // Restore store item to original root/writable for restart checks.
  r = await api('PUT', '/api/storagemanagement/list', { token, body: { ...localItem('Vault Store Final', rootDir), Key: storeKey } });
  check('restore store item final config ret0', r.json?.ret === 0, r.text);
  d = await davReq('GET', '/docs/readme.txt', { auth: 'u:p' });
  check('store mount restored to original root', d.status === 200 && d.text === 'hello storage', `${d.status}`);

  // 12. Persistence across restart + hot reload after restart.
  // Reapply a known order for restart assertion.
  r = await api('PUT', '/api/storagemanagement/itemorderadjustment', { token, rawBody: JSON.stringify([key3, key4, key1, key2, storeKey]) });
  check('final order ret0 before restart', r.json?.ret === 0);
  const lkcfPath = path.join(dataDir, 'lucky_storagemanagement.lkcf');
  check('lkcf persistence file exists non-empty', fs.existsSync(lkcfPath) && fs.statSync(lkcfPath).size > 0, `${lkcfPath}`);
  // Stop WebDAV before stop? process stop handles; leave config enabled to verify restart hot start.
  await stop();
  await start();
  token = await login();
  r = await api('GET', '/api/storagemanagement/list', { token });
  const persisted = r.json?.list || [];
  check('restart preserves item count/order', persisted.length === 5 &&
    persisted.map(x => x.Key).join(',') === [key3, key4, key1, key2, storeKey].join(','), persisted.map(x => x.Key).join(','));
  check('restart preserves local item fields', persisted.find(x => x.Key === key1)?.Remark === 'Updated Local' &&
    persisted.find(x => x.Key === key1)?.Params?.LocalPath === rootDir &&
    persisted.find(x => x.Key === key1)?.SystemMount?.OnleyCreateVFS === true, JSON.stringify(persisted.find(x => x.Key === key1)));
  check('restart preserves read-only disabled item', persisted.find(x => x.Key === key2)?.Writable === false &&
    persisted.find(x => x.Key === key2)?.Enable === false, JSON.stringify(persisted.find(x => x.Key === key2)));
  check('restart preserves webdav and aliyunpan items', persisted.find(x => x.Key === key3)?.Params?.WebDAVURL === 'https://dav.example.com/root' &&
    persisted.find(x => x.Key === key4)?.Type === 'aliyunpan', JSON.stringify(persisted.map(x => x.Type)));
  check('restart preserves authorization list token', Array.isArray(r.json?.aliyunpanAuthorizationList) &&
    r.json.aliyunpanAuthorizationList.includes(mockToken), JSON.stringify(r.json?.aliyunpanAuthorizationList));
  r = await api('GET', '/api/storagemanagement/litelist', { token });
  check('restart litelist reflects enabled items', r.json?.ret === 0 && r.json?.list?.some(x => x.Key === key1 && /Updated Local/.test(x.Detail)) &&
    r.json.list.some(x => x.Key === key3 && x.Detail === '[WebDAV]Remote DAV (只读)') &&
    !r.json.list.some(x => x.Key === key2), JSON.stringify(r.json?.list));
  r = await api('GET', '/api/local-path-browser/roots', { token });
  check('restart local path browser roots still valid', r.json?.ret === 0 && r.json?.configPath === dataDir, r.text);
  r = await api('GET', '/api/local-path-browser/list?path=' + encodeURIComponent(browseDir) + '&showFiles=true', { token });
  check('restart local path list sees surviving files', r.json?.ret === 0 && (r.json?.data?.entries || []).some(e => e.name === 'b.txt'), r.text.slice(0, 300));
  d = await davReq('GET', '/docs/readme.txt', { auth: 'u:p' });
  check('restart webdav store mount still works', d.status === 200 && d.text === 'hello storage', `${d.status}`);
  // Hot reload after restart: update item and verify WebDAV without restart.
  r = await api('GET', `/api/storagemanagement/root/${key1}/download?path=${encodeURIComponent('docs/readme.txt')}`, { token });
  check('restart storage root download still works', r.status === 200 && r.buf.toString() === 'hello storage' && r.json === null, `${r.status}`);

  // 13. Cleanup/delete + missing delete + frontend.
  for (const k of [key1, key2, key3, key4, storeKey]) {
    r = await api('DELETE', `/api/storagemanagement/list?key=${k}`, { token });
    check(`DELETE storage item ${k} ret0`, r.json?.ret === 0, r.text);
  }
  r = await api('DELETE', '/api/storagemanagement/list?key=missing', { token });
  check('DELETE missing item still ret0', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/storagemanagement/list', { token });
  check('storage list null after deletes', r.json?.ret === 0 && r.json?.list === null && r.json?.os === 'linux', r.text);
  r = await api('GET', '/api/storagemanagement/litelist', { token });
  check('litelist null after deletes', r.json?.ret === 0 && r.json?.list === null, r.text);
  const front = await fetch(BASE + '/');
  const frontText = await front.text();
  check('official frontend served', front.status === 200 && frontText.includes('<div id="app">'), `${front.status}`);
} catch (e) {
  failed++;
  failures.push('FATAL ' + (e?.stack || e));
  console.error('FATAL', e);
} finally {
  await stop();
  try { fs.rmSync(tmpRoot, { recursive: true, force: true }); } catch {}
}
console.log(`\nSTORAGE E2E RESULT: ${passed} passed, ${failed} failed`);
if (failed > 0) { console.log('Failures:\n' + failures.join('\n')); process.exit(1); }
process.exit(0);
