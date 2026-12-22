// Dedicated restored-go G13 StorageManagement + LocalPathBrowser E2E.
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const ROOT = path.resolve(import.meta.dirname, '..');
const BIN = process.env.RESTORED_GO_BIN || path.join(ROOT, 'bin/lucky-restored');
const WEB = process.env.RESTORED_GO_WEB || '/workspace/lucky-official/site';
const HTTP_PORT = Number(process.env.E2E_PORT || 18921);
const HTTPS_PORT = HTTP_PORT + 1;
const PASSWORD = 'e2e-pass-123';
const BASE = `http://127.0.0.1:${HTTP_PORT}`;
const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'restored-go-storage-'));
const dataDir = path.join(tmpRoot, 'data');
const browseDir = path.join(tmpRoot, 'browse');
fs.mkdirSync(path.join(browseDir, 'zdir'), { recursive: true });
fs.mkdirSync(path.join(browseDir, 'adir'), { recursive: true });
fs.writeFileSync(path.join(browseDir, 'b.txt'), 'bee');
fs.writeFileSync(path.join(browseDir, 'a.txt'), 'ay');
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
function localItem(remark, localPath, extra = {}) {
  return {
    Type: 'local', Enable: true, Key: '', Remark: remark, Writable: true, Log: false,
    Params: { Proxy: '', ProxyAddr: '', ProxyUser: '', ProxyPasswd: '', LocalPath: localPath, WebDAVURL: '', WebDAVUser: '', WebDAVPasswd: '', InsecureSkipVerify: false },
    SystemMount: { Enable: false, MountType: 'network', MountPoint: '', Label: '', OnleyCreateVFS: false },
    ...extra,
  };
}

let token;
try {
  await start();
  token = await login();

  // 1. auth + local-path-browser baseline
  let r = await api('GET', '/api/local-path-browser/roots');
  check('local-path-browser requires auth', r.json?.ret === -1, r.text);
  r = await api('GET', '/api/local-path-browser/roots', { token });
  check('local-path-browser roots shape', r.status === 200 && r.json?.ret === 0 &&
    r.json?.configPath === dataDir && r.json?.defaultPath === dataDir && r.json?.rootPath === '' &&
    Array.isArray(r.json?.roots) && r.json.roots.length === 1 && r.json.roots[0].name === '/' && r.json.roots[0].path === '/', r.text);
  r = await api('GET', '/api/local-path-browser/list', { token });
  check('default list returns config/data dir', r.json?.ret === 0 && r.json?.data?.path === dataDir &&
    r.json?.data?.parent === path.dirname(dataDir) && r.json?.data?.rootPath === '' && Array.isArray(r.json?.data?.entries) &&
    r.json.data.entries.some(e => e.name === 'lucky_base.lkcf' && e.isDir === false && e.readable === true && e.size > 0), JSON.stringify(r.json).slice(0, 400));

  // 2. list metadata, dirs-first ordering, showFiles filter, errors
  r = await api('GET', '/api/local-path-browser/list?path=' + encodeURIComponent(browseDir) + '&showFiles=true', { token });
  const entries = r.json?.data?.entries || [];
  check('list directory entries metadata', r.json?.ret === 0 && r.json?.data?.path === browseDir &&
    r.json?.data?.parent === path.dirname(browseDir) && entries.length === 4 &&
    entries[0].name === 'adir' && entries[0].isDir === true && entries[1].name === 'zdir' && entries[1].isDir === true &&
    entries[2].name === 'a.txt' && entries[2].isDir === false && entries[2].size === 2 && entries[2].path === path.join(browseDir, 'a.txt') &&
    entries[2].readable === true && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}/.test(entries[2].modTime || ''), JSON.stringify(entries).slice(0, 520));
  check('directories sorted before files', entries.findIndex(e => !e.isDir) > entries.map(e => e.isDir).lastIndexOf(true));
  r = await api('GET', '/api/local-path-browser/list?path=' + encodeURIComponent(browseDir) + '&showFiles=false', { token });
  check('showFiles=false lists only directories', r.json?.ret === 0 && r.json?.data?.entries?.length === 2 &&
    r.json.data.entries.every(e => e.isDir === true), r.text);
  r = await api('GET', '/api/local-path-browser/list?path=' + encodeURIComponent(path.join(browseDir, 'a.txt')) + '&showFiles=true', { token });
  check('list file path -> not a directory ret1', r.json?.ret === 1 && /not a directory/i.test(r.json?.msg || ''), r.text);
  r = await api('GET', '/api/local-path-browser/list?path=' + encodeURIComponent('/tmp/restored-go-no-such-dir') + '&showFiles=true', { token });
  check('list missing path -> lstat error ret1', r.json?.ret === 1 && /lstat .*no such file or directory/.test(r.json?.msg || ''), r.text);

  // 3. mkdir / rename / delete with confirm validation
  const mk = path.join(browseDir, 'newdir');
  r = await api('POST', '/api/local-path-browser/mkdir', { token, body: { path: mk } });
  check('mkdir returns path ret0', r.json?.ret === 0 && r.json?.path === mk && fs.statSync(mk).isDirectory(), r.text);
  r = await api('POST', '/api/local-path-browser/mkdir', { token, body: { path: mk } });
  check('mkdir existing -> ret1 error', r.json?.ret === 1 && /exists/.test(r.json?.msg || ''), r.text);
  r = await api('POST', '/api/local-path-browser/mkdir', { token, body: { path: path.join(browseDir, 'no-parent', 'child') } });
  check('mkdir missing parent -> ret1 error', r.json?.ret === 1 && /no such file/.test(r.json?.msg || ''), r.text);
  const renamed = path.join(browseDir, 'renameddir');
  r = await api('PUT', '/api/local-path-browser/rename', { token, body: { path: mk, newName: 'renameddir' } });
  check('rename returns new path ret0', r.json?.ret === 0 && r.json?.path === renamed && fs.existsSync(renamed) && !fs.existsSync(mk), r.text);
  r = await api('PUT', '/api/local-path-browser/rename', { token, body: { path: renamed, newName: 'bad/name' } });
  check('rename with slash rejected', r.json?.ret === 1 && /invalid newName/.test(r.json?.msg || ''), r.text);
  r = await api('PUT', '/api/local-path-browser/rename', { token, body: { path: renamed, newName: '..' } });
  check('rename with .. rejected', r.json?.ret === 1);
  r = await api('DELETE', '/api/local-path-browser/path', { token, body: { path: renamed, confirmName: 'wrong' } });
  check('delete confirmName mismatch rejected', r.json?.ret === 1 && /confirm/i.test(r.json?.msg || '') && fs.existsSync(renamed), r.text);
  r = await api('DELETE', '/api/local-path-browser/path', { token, body: { path: '/', confirmName: '/' } });
  check('delete root rejected', r.json?.ret === 1 && fs.existsSync('/'), r.text);
  r = await api('DELETE', '/api/local-path-browser/path', { token, body: { path: renamed, confirmName: 'renameddir' } });
  check('delete directory with confirm ret0', r.json?.ret === 0 && !fs.existsSync(renamed), r.text);
  r = await api('DELETE', '/api/local-path-browser/path', { token, body: { path: path.join(browseDir, 'a.txt'), confirmName: 'a.txt' } });
  check('delete file with confirm ret0', r.json?.ret === 0 && !fs.existsSync(path.join(browseDir, 'a.txt')), r.text);

  // 4. storage management baseline + validation
  r = await api('GET', '/api/storagemanagement/list');
  check('storage list requires auth', r.json?.ret === -1, r.text);
  r = await api('GET', '/api/storagemanagement/list', { token });
  check('empty storage list shape', r.json?.ret === 0 && r.json?.list === null &&
    r.json?.aliyunpanAuthorizationList === null && r.json?.os === 'linux', r.text);
  r = await api('GET', '/api/storagemanagement/litelist', { token });
  check('empty storage litelist shape', r.json?.ret === 0 && r.json?.list === null, r.text);
  r = await api('GET', '/api/storagemanagement/logs?page=1&pageSize=10', { token });
  check('empty storage logs shape', r.json?.ret === 0 && r.json?.logs === null && r.json?.page === 1 && r.json?.pageSize === 10 && r.json?.total === 0, r.text);
  r = await api('POST', '/api/storagemanagement/list', { token, body: localItem('x', '') });
  check('local item missing LocalPath rejected', r.json?.ret === 1 && r.json?.msg === 'LocalPathRequired', r.text);
  r = await api('POST', '/api/storagemanagement/list', { token, body: localItem('x', '/tmp', { Type: 'bogus' }) });
  check('unsupported storage type rejected', r.json?.ret === 1 && /UnsupportedStorageType/.test(r.json?.msg || ''), r.text);
  r = await api('POST', '/api/storagemanagement/list', { token, body: { Type: 'webdav', Remark: 'w', Params: {} } });
  check('webdav missing URL rejected', r.json?.ret === 1 && r.json?.msg === 'WebDAVURLRequired', r.text);
  r = await api('POST', '/api/storagemanagement/list', { token, body: { Type: 'webdav', Remark: 'w', Params: { WebDAVURL: 'ftp://x' } } });
  check('webdav invalid URL rejected', r.json?.ret === 1 && r.json?.msg === 'InvalidWebDAVURL', r.text);

  // 5. local item CRUD + computed Info/litelist Detail
  const localPathA = path.join(browseDir, 'zdir');
  r = await api('POST', '/api/storagemanagement/list', { token, body: localItem('Probe Local', localPathA) });
  const key1 = r.json?.key;
  check('POST local item shape', r.status === 200 && r.json?.ret === 0 && typeof key1 === 'string' && key1.length === 16 && r.json?.warning === '', r.text);
  r = await api('GET', '/api/storagemanagement/list', { token });
  let item = r.json?.list?.[0];
  check('list local item normalized shape', r.json?.list?.length === 1 && item?.Key === key1 && item?.Type === 'local' &&
    item?.Enable === true && item?.Remark === 'Probe Local' && item?.Writable === true && item?.Log === false &&
    JSON.stringify(item?.Params) === JSON.stringify({ LocalPath: localPathA }) &&
    item?.SystemMount?.Enable === false && item?.SystemMount?.MountType === 'network' &&
    item?.SystemMount?.MountPoint === '' && item?.SystemMount?.Label === '' && !('OnleyCreateVFS' in (item.SystemMount || {})) &&
    item?.Info === localPathA && item?.MountMsg === '', JSON.stringify(item));
  r = await api('GET', '/api/storagemanagement/litelist', { token });
  check('litelist local detail + rw', r.json?.ret === 0 && r.json?.list?.length === 1 &&
    r.json.list[0].Key === key1 && r.json.list[0].Remark === 'Probe Local' && r.json.list[0].Writable === true &&
    r.json.list[0].Detail === '[本地存储]Probe Local (读写)', JSON.stringify(r.json?.list));

  // 6. second item (read-only disabled) + enable/disable + litelist filter
  const localPathB = path.join(browseDir, 'adir');
  r = await api('POST', '/api/storagemanagement/list', { token, body: localItem('Read Only B', localPathB, { Writable: false, Enable: false }) });
  const key2 = r.json?.key;
  check('POST second item', r.json?.ret === 0 && typeof key2 === 'string' && key2 !== key1);
  r = await api('GET', '/api/storagemanagement/litelist', { token });
  check('disabled item excluded from litelist', r.json?.list?.length === 1 && r.json.list[0].Key === key1, r.text);
  r = await api('GET', `/api/storagemanagement/enable?key=${key2}&enable=true`, { token });
  check('enable endpoint ret0 warning empty', r.json?.ret === 0 && r.json?.warning === '', r.text);
  r = await api('GET', '/api/storagemanagement/litelist', { token });
  const l2 = (r.json?.list || []).find(x => x.Key === key2);
  check('enabled read-only item detail', r.json?.list?.length === 2 && l2?.Writable === false &&
    l2?.Detail === '[本地存储]Read Only B (只读)', JSON.stringify(r.json?.list));
  r = await api('GET', `/api/storagemanagement/enable?key=${key2}&enable=false`, { token });
  check('disable endpoint ret0', r.json?.ret === 0 && r.json?.warning === '');
  r = await api('GET', '/api/storagemanagement/enable?key=missing&enable=true', { token });
  check('enable unknown key error exact', r.json?.ret === 1 && r.json?.msg === 'OperationFailed :option storage item failed,not found key:missing', r.text);
  r = await api('GET', '/api/storagemanagement/litelist', { token });
  check('disabled second item excluded again', r.json?.list?.length === 1);

  // 7. update item + unknown update + webdav item shape
  r = await api('PUT', '/api/storagemanagement/list', { token, body: { ...localItem('Updated Local', localPathA, { Enable: true }), Key: key1, Params: { LocalPath: localPathA, WebDAVURL: '', Proxy: '' }, SystemMount: { Enable: true, MountType: 'local', MountPoint: '/mnt/x', Label: 'lbl', OnleyCreateVFS: true } } });
  check('PUT update response shape', r.json?.ret === 0 && r.json?.key === key1 && r.json?.warning === '', r.text);
  r = await api('GET', '/api/storagemanagement/list', { token });
  item = r.json?.list?.find(x => x.Key === key1);
  check('updated item persisted in memory', item?.Remark === 'Updated Local' && item?.Writable === true && item?.Enable === true &&
    item?.Params?.LocalPath === localPathA && item?.SystemMount?.MountType === 'local' &&
    item?.SystemMount?.MountPoint === '/mnt/x' && item?.SystemMount?.Label === 'lbl' &&
    item?.SystemMount?.OnleyCreateVFS === true && item?.Info === localPathA, JSON.stringify(item));
  r = await api('PUT', '/api/storagemanagement/list', { token, body: { ...localItem('x', localPathA), Key: 'missing' } });
  check('PUT unknown item error', r.json?.ret === 1 && /not found key:missing/.test(r.json?.msg || ''), r.text);
  r = await api('POST', '/api/storagemanagement/list', { token, body: {
    Type: 'webdav', Enable: true, Remark: 'Remote DAV', Writable: false,
    Params: { WebDAVURL: 'https://dav.example.com/root', WebDAVUser: 'alice', WebDAVPasswd: 'secret', InsecureSkipVerify: true },
    SystemMount: { Enable: false }, Log: true,
  }});
  const key3 = r.json?.key;
  check('POST webdav item', r.json?.ret === 0 && typeof key3 === 'string');
  r = await api('GET', '/api/storagemanagement/list', { token });
  const witem = r.json?.list?.find(x => x.Key === key3);
  check('webdav item Params/Info preserved', witem?.Type === 'webdav' && witem?.Writable === false && witem?.Log === true &&
    witem?.Params?.WebDAVURL === 'https://dav.example.com/root' && witem?.Params?.WebDAVUser === 'alice' &&
    witem?.Params?.WebDAVPasswd === 'secret' && witem?.Params?.InsecureSkipVerify === true &&
    witem?.Info === 'https://dav.example.com/root', JSON.stringify(witem));
  r = await api('GET', '/api/storagemanagement/litelist', { token });
  const l3 = (r.json?.list || []).find(x => x.Key === key3);
  check('webdav litelist detail type label', l3?.Detail === '[WebDAV]Remote DAV (只读)', JSON.stringify(l3));

  // 8. item order adjustment (raw []string body, object error)
  r = await api('PUT', '/api/storagemanagement/itemorderadjustment', { token, body: { Keys: [key3] } });
  check('order adjustment object body -> Go type error', r.status === 400 && r.json?.ret === 1 &&
    r.json?.msg === 'json: cannot unmarshal object into Go value of type []string', `${r.status} ${r.text}`);
  r = await api('GET', '/api/storagemanagement/list', { token });
  const before = (r.json?.list || []).map(x => x.Key);
  r = await api('PUT', '/api/storagemanagement/itemorderadjustment', { token, rawBody: JSON.stringify([key3, key1, key2]) });
  check('order adjustment []string ret0', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/storagemanagement/list', { token });
  const after = (r.json?.list || []).map(x => x.Key);
  check('order adjustment reordered list', after[0] === key3 && after[1] === key1 && after[2] === key2 &&
    before[0] !== after[0], `${before.join(',')} -> ${after.join(',')}`);

  // 9. aliyunpan auth surface + auth_check
  r = await api('GET', '/api/storagemanagement/aliyunpan_auth?cburl=https://cb.example.com/x&lkurl=http://lk', { token });
  const ak = r.json?.key;
  check('aliyunpan_auth returns key + oauth url', r.json?.ret === 0 && typeof ak === 'string' && ak.length === 32 &&
    (r.json?.url || '').startsWith('https://openapi.alipan.com/oauth/authorize?') &&
    r.json.url.includes('client_id=39711a00367b490ca1e76912619e429a') &&
    r.json.url.includes('state=' + encodeURIComponent('api/storagemanagement/aliyunpan_auth_post/' + ak)) &&
    r.json.url.includes('redirect_uri=https%3A%2F%2Fcb.example.com%2Fx'), r.text);
  r = await api('GET', '/api/storagemanagement/aliyunpan_auth_check/' + ak, { token });
  check('aliyunpan_auth_check unknown/pending -> key isn\'t exist', r.json?.ret === -1 && r.json?.msg === "key isn't exist", r.text);
  r = await api('GET', '/api/storagemanagement/aliyunpan_auth_check/nope', { token });
  check('aliyunpan_auth_check bogus key', r.json?.ret === -1 && r.json?.msg === "key isn't exist", r.text);

  // 10. persistence across restart
  check('lucky_storagemanagement.lkcf written', fs.existsSync(path.join(dataDir, 'lucky_storagemanagement.lkcf')));
  await stop();
  await start();
  token = await login();
  r = await api('GET', '/api/storagemanagement/list', { token });
  const persisted = r.json?.list || [];
  check('storage items persisted order/content', persisted.length === 3 && persisted[0].Key === key3 &&
    persisted[1].Key === key1 && persisted[1].Remark === 'Updated Local' &&
    persisted[2].Key === key2 && persisted[2].Writable === false && persisted[2].Enable === false &&
    persisted[0].Params?.WebDAVURL === 'https://dav.example.com/root', JSON.stringify(persisted).slice(0, 500));
  r = await api('GET', '/api/storagemanagement/litelist', { token });
  check('litelist persisted after restart', r.json?.list?.length === 2 &&
    r.json.list.some(x => x.Key === key1 && x.Detail === '[本地存储]Updated Local (读写)') &&
    r.json.list.some(x => x.Key === key3 && x.Detail === '[WebDAV]Remote DAV (只读)'), JSON.stringify(r.json?.list));
  r = await api('GET', '/api/local-path-browser/roots', { token });
  check('local-path-browser still works after restart', r.json?.ret === 0 && r.json?.configPath === dataDir);

  // 11. delete items + cleanup + official frontend reachable
  for (const k of [key1, key2, key3]) {
    r = await api('DELETE', `/api/storagemanagement/list?key=${k}`, { token });
    check(`DELETE storage item ${k} ret0`, r.json?.ret === 0, r.text);
  }
  r = await api('DELETE', '/api/storagemanagement/list?key=missing', { token });
  check('DELETE missing storage item still ret0', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/storagemanagement/list', { token });
  check('storage list empty after deletes', r.json?.ret === 0 && r.json?.list === null &&
    r.json?.aliyunpanAuthorizationList === null && r.json?.os === 'linux');
  r = await api('GET', '/api/storagemanagement/litelist', { token });
  check('storage litelist null after deletes', r.json?.ret === 0 && r.json?.list === null);
  r = await fetch(BASE + '/');
  check('official frontend served', r.status === 200 && (await r.text()).includes('<div id="app">'));
} catch (e) {
  failed++; failures.push('FATAL ' + (e?.stack || e));
  console.error('FATAL', e);
} finally {
  await stop();
  try { fs.rmSync(tmpRoot, { recursive: true, force: true }); } catch {}
}
console.log(`\nRESTORED-GO STORAGE E2E RESULT: ${passed} passed, ${failed} failed`);
if (failed > 0) { console.log('Failures:\n' + failures.join('\n')); process.exit(1); }
process.exit(0);
