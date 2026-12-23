// Dedicated restored-go G23 IconLib module E2E.
// Exercises source CRUD/enable/delete, local + HTTP directory browse, keyword/pagination,
// icon byte proxying with content-type, logs, LKCF persistence and error shapes.
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';

const ROOT = path.resolve(import.meta.dirname, '..');
const BIN = process.env.RESTORED_GO_BIN || path.join(ROOT, 'bin/lucky-restored');
const WEB = process.env.RESTORED_GO_WEB || '/workspace/lucky-official/site';
const HTTP_PORT = Number(process.env.E2E_PORT || 18891);
const HTTPS_PORT = HTTP_PORT + 1;
const PASSWORD = 'e2e-pass-123';
const BASE = `http://127.0.0.1:${HTTP_PORT}`;
const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'restored-go-iconlib-'));
const dataDir = path.join(tmpRoot, 'data');
const iconRoot = path.join(tmpRoot, 'icons');
fs.mkdirSync(path.join(iconRoot, 'brands'), { recursive: true });
const svgA = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16"><circle cx="8" cy="8" r="7"/></svg>';
const svgB = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16"><rect width="16" height="16"/></svg>';
fs.writeFileSync(path.join(iconRoot, 'router.svg'), svgA);
fs.writeFileSync(path.join(iconRoot, 'nas.svg'), svgB);
fs.writeFileSync(path.join(iconRoot, 'brands', 'cloud.svg'), svgA);
fs.writeFileSync(path.join(iconRoot, 'notes.txt'), 'not an icon');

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

// Local HTTP icon server: directory listing HTML at / and /sub/, bytes at /file.svg.
let httpHits = 0;
const iconSrv = http.createServer((req, res) => {
  httpHits++;
  const u = new URL(req.url, 'http://127.0.0.1');
  if (u.pathname === '/') {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end('<html><body><a href="remote.svg">remote.svg</a><a href="sub/">sub/</a><a href="../">../</a></body></html>');
  } else if (u.pathname === '/sub/') {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end('<html><body><a href="subicon.svg">subicon.svg</a></body></html>');
  } else if (u.pathname === '/remote.svg') {
    res.writeHead(200, { 'Content-Type': 'image/svg+xml' });
    res.end(svgB);
  } else if (u.pathname === '/sub/subicon.svg') {
    res.writeHead(200, { 'Content-Type': 'image/svg+xml' });
    res.end(svgA);
  } else if (u.pathname === '/jsonlist' || u.pathname === '/jsonlist/') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify([{ name: 'jsonicon.svg', size: 10, isDir: false }]));
  } else {
    res.writeHead(404); res.end('nope');
  }
});
await new Promise(r => iconSrv.listen(0, '127.0.0.1', r));
const httpIconBase = `http://127.0.0.1:${iconSrv.address().port}/`;

let token;
try {
  await start();
  token = await login();

  // 1. auth + default shape
  let r = await api('GET', '/api/iconlib/sources');
  check('iconlib requires auth', r.json?.ret === -1, r.text);
  r = await api('GET', '/api/iconlib/sources', { token });
  check('default source shape', r.status === 200 && r.json?.ret === 0 && Array.isArray(r.json?.sources) &&
    r.json.sources[0].Alias === 'default_http' && r.json.sources[0].Type === 'http' &&
    r.json.sources[0].Path === 'https://icons.666666.host/' && r.json.sources[0].Enable === true, r.text.slice(0, 240));
  r = await api('GET', '/api/iconlib/browse?path=', { token });
  check('browse without source -> IconSourceNotFound', r.json?.ret === 1 && r.json?.msg === 'IconSourceNotFound', r.text);
  r = await api('GET', '/api/iconlib/browse?source=nope&path=', { token });
  check('browse unknown source -> IconSourceNotFound', r.json?.ret === 1 && r.json?.msg === 'IconSourceNotFound');
  r = await api('GET', '/api/iconlib/icon?path=', { token });
  check('icon missing path -> 400 PathRequired', r.status === 400 && r.json?.ret === 1 && r.json?.msg === 'PathRequired', r.text);
  r = await api('GET', '/api/iconlib/logs?page=1&pageSize=10', { token });
  check('initial logs shape', r.json?.ret === 0 && r.json?.page === 1 && r.json?.pageSize === 10 && r.json?.total === 1 && r.json?.logs?.[0]?.LogContent === 'IconLibModuleStarted' && r.json?.logs?.[0]?.Level === 'info', r.text);

  // 2. local source CRUD
  const localSource = {
    Alias: 'localtest', Type: 'local', Path: iconRoot, RcloneKey: '', RcloneRoot: '',
    StoreKey: '', StoreRoot: '', Enable: true, Description: 'E2E local icons',
  };
  r = await api('POST', '/api/iconlib/sources', { token, body: localSource });
  check('POST local source', r.json?.ret === 0, r.text);
  r = await api('POST', '/api/iconlib/sources', { token, body: localSource });
  check('duplicate alias rejected', r.json?.ret === 1 && r.json?.msg === 'IconSourceAliasExists', r.text);
  r = await api('POST', '/api/iconlib/sources', { token, body: { Alias: '', Type: 'local', Path: iconRoot } });
  check('empty alias rejected', r.json?.ret === 1 && r.json?.msg === 'AliasRequired');
  r = await api('GET', '/api/iconlib/sources', { token });
  const listed = r.json?.sources?.find(s => s.Alias === 'localtest');
  check('source listed with full shape', !!listed && listed.Type === 'local' && listed.Enable === true &&
    listed.Description === 'E2E local icons' && 'RcloneKey' in listed && 'StoreKey' in listed, JSON.stringify(listed));

  // 3. local browse: root, keyword, pagination, subdir, missing path
  r = await api('GET', '/api/iconlib/browse?source=localtest&path=&page=1&pageSize=20', { token });
  let items = r.json?.items || [];
  check('local root browse shape', r.json?.ret === 0 && r.json?.total === 4 && r.json?.page === 1 &&
    r.json?.pageSize === 20 && r.json?.hasMore === false && items.length === 4, r.text.slice(0, 300));
  check('directories sorted first', items[0]?.IsDir === true && items[0]?.Name === 'brands' &&
    items[0]?.RelativePath === 'localtest/brands' && items[0]?.SourceAlias === 'localtest', JSON.stringify(items[0]));
  const routerItem = items.find(x => x.Name === 'router.svg');
  check('file item metadata', routerItem?.IsDir === false && routerItem?.Extension === 'svg' &&
    routerItem?.Size === Buffer.byteLength(svgA) && routerItem?.RelativePath === 'localtest/router.svg' &&
    routerItem?.matchesKeyword === true, JSON.stringify(routerItem));
  check('all items match keyword flag', items.every(x => x.matchesKeyword === true));
  r = await api('GET', '/api/iconlib/browse?source=localtest&path=&keyword=nas&page=1&pageSize=20', { token });
  check('keyword filter', r.json?.ret === 0 && r.json?.total === 1 && r.json?.items?.[0]?.Name === 'nas.svg', r.text);
  r = await api('GET', '/api/iconlib/browse?source=localtest&path=&page=1&pageSize=2', { token });
  check('pagination page 1', r.json?.ret === 0 && r.json?.total === 4 && r.json?.items?.length === 2 && r.json?.hasMore === true);
  r = await api('GET', '/api/iconlib/browse?source=localtest&path=&page=2&pageSize=2', { token });
  check('pagination page 2', r.json?.ret === 0 && r.json?.total === 4 && r.json?.items?.length === 2 && r.json?.hasMore === false);
  r = await api('GET', '/api/iconlib/browse?source=localtest&path=brands&page=1&pageSize=20', { token });
  check('subdirectory browse', r.json?.ret === 0 && r.json?.total === 1 && r.json?.items?.[0]?.Name === 'cloud.svg' &&
    r.json?.items?.[0]?.Folder === 'brands' && r.json?.items?.[0]?.RelativePath === 'localtest/brands/cloud.svg', r.text);
  r = await api('GET', '/api/iconlib/browse?path=localtest/brands&page=1&pageSize=20', { token });
  check('alias-prefixed path browse', r.json?.ret === 0 && r.json?.items?.[0]?.Name === 'cloud.svg', r.text);
  r = await api('GET', '/api/iconlib/browse?source=localtest&path=missing&page=1&pageSize=20', { token });
  check('missing dir -> PathNotFound', r.json?.ret === 1 && r.json?.msg === 'PathNotFound', r.text);
  r = await api('GET', '/api/iconlib/browse?source=localtest&path=../../etc&page=1&pageSize=20', { token });
  check('path traversal rejected', r.json?.ret === 1, r.text);

  // 4. local icon bytes + content types
  r = await api('GET', '/api/iconlib/icon?path=localtest/router.svg', { token });
  check('local icon proxy bytes', r.status === 200 && r.text === svgA &&
    r.headers.get('content-type')?.startsWith('image/svg+xml'), `${r.status} ${r.headers.get('content-type')}`);
  r = await api('GET', '/api/iconlib/icon?source=localtest&path=brands/cloud.svg', { token });
  check('local icon proxy source+relative', r.status === 200 && r.text === svgA && r.headers.get('content-type')?.startsWith('image/svg+xml'));
  r = await api('GET', '/api/iconlib/icon?path=localtest/missing.svg', { token });
  check('missing icon returns ret 1', r.status === 200 && r.json?.ret === 1, r.text);
  r = await api('GET', '/api/iconlib/icon?path=localtest/notes.txt', { token });
  check('non-image binary served with octet-stream', r.status === 200 && r.text === 'not an icon' &&
    r.headers.get('content-type')?.startsWith('application/octet-stream'));

  // 5. HTTP source browse + proxy (HTML anchor parsing and JSON listing)
  r = await api('POST', '/api/iconlib/sources', { token, body: {
    Alias: 'httptest', Type: 'http', Path: httpIconBase, RcloneKey: '', RcloneRoot: '',
    StoreKey: '', StoreRoot: '', Enable: true, Description: 'E2E HTTP icons',
  }});
  check('POST http source', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/iconlib/browse?source=httptest&path=&page=1&pageSize=20', { token });
  items = r.json?.items || [];
  check('http root listing parsed from HTML anchors', r.json?.ret === 0 && items.length === 2 &&
    items.some(x => x.Name === 'remote.svg' && x.Extension === 'svg' && x.IsDir === false) &&
    items.some(x => x.Name === 'sub' && x.IsDir === true), JSON.stringify(items));
  r = await api('GET', '/api/iconlib/browse?source=httptest&path=sub&page=1&pageSize=20', { token });
  check('http subdir listing', r.json?.ret === 0 && r.json?.items?.[0]?.Name === 'subicon.svg' &&
    r.json?.items?.[0]?.RelativePath === 'httptest/sub/subicon.svg', r.text);
  r = await api('GET', '/api/iconlib/browse?source=httptest&path=jsonlist&page=1&pageSize=20', { token });
  check('http JSON listing parsed', r.json?.ret === 0 && r.json?.items?.[0]?.Name === 'jsonicon.svg' &&
    r.json?.items?.[0]?.Size === 10, r.text);
  r = await api('GET', '/api/iconlib/icon?path=httptest/remote.svg', { token });
  check('http icon proxy bytes/content-type', r.status === 200 && r.text === svgB &&
    r.headers.get('content-type')?.startsWith('image/svg+xml'), `${r.status} ${r.headers.get('content-type')} ${r.text.slice(0, 80)}`);
  r = await api('GET', '/api/iconlib/icon?path=httptest/sub/subicon.svg', { token });
  check('http nested icon proxy', r.status === 200 && r.text === svgA);
  const hitsBefore = httpHits;
  r = await api('GET', '/api/iconlib/icon?path=httptest/notfound.svg', { token });
  check('http upstream 404 -> ret 1', httpHits > hitsBefore && r.json?.ret === 1 && /upstream status 404/.test(r.json?.msg || ''), r.text);

  // 6. enable/disable, update, reject unsupported types + delete default protection
  r = await api('GET', '/api/iconlib/sources/localtest/enable/false', { token });
  check('disable source endpoint', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/iconlib/browse?source=localtest&path=&page=1&pageSize=20', { token });
  check('disabled source browse -> IconSourceDisabled', r.json?.ret === 1 && r.json?.msg === 'IconSourceDisabled', r.text);
  r = await api('GET', '/api/iconlib/icon?path=localtest/router.svg', { token });
  check('disabled source icon -> IconSourceDisabled', r.json?.ret === 1 && r.json?.msg === 'IconSourceDisabled', r.text);
  r = await api('GET', '/api/iconlib/sources/localtest/enable/true', { token });
  check('re-enable source endpoint', r.json?.ret === 0);
  r = await api('GET', '/api/iconlib/browse?source=localtest&path=&page=1&pageSize=20', { token });
  check('re-enabled source browses', r.json?.ret === 0 && r.json?.total === 4);
  r = await api('PUT', '/api/iconlib/sources', { token, body: { ...localSource, Description: 'updated desc', Path: path.join(tmpRoot, 'missing-dir') } });
  check('PUT source', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/iconlib/sources', { token });
  check('PUT persisted description/path', r.json?.sources?.find(s => s.Alias === 'localtest')?.Description === 'updated desc');
  r = await api('PUT', '/api/iconlib/sources', { token, body: { ...localSource, Alias: 'ghost' } });
  check('PUT unknown alias rejected', r.json?.ret === 1 && r.json?.msg === 'IconSourceNotFound', r.text);
  r = await api('POST', '/api/iconlib/sources', { token, body: {
    Alias: 'unsupported', Type: 'rclone', Path: '', RcloneKey: 'k', RcloneRoot: '/', Enable: true,
  }});
  check('POST unsupported-type source accepted shape', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/iconlib/browse?source=unsupported&path=&page=1&pageSize=20', { token });
  check('unsupported source browse reports error', r.json?.ret === 1 && r.json?.msg === 'IconSourceTypeUnsupported', r.text);
  r = await api('DELETE', '/api/iconlib/sources/default_http', { token });
  check('default source delete protected', r.json?.ret === 1 && r.json?.msg === 'DefaultSourceCannotDelete', r.text);
  r = await api('DELETE', '/api/iconlib/sources/unsupported', { token });
  check('DELETE source', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/iconlib/sources/nope/enable/true', { token });
  check('enable unknown source -> IconSourceNotFound', r.json?.ret === 1 && r.json?.msg === 'IconSourceNotFound');

  // 7. logs
  r = await api('GET', '/api/iconlib/logs?page=1&pageSize=50', { token });
  check('logs populated after operations', r.json?.ret === 0 && r.json?.total > 0 &&
    Array.isArray(r.json?.logs) && typeof r.json.logs[0]?.LogContent === 'string' &&
    typeof r.json.logs[0]?.LogTime === 'string' && 'Level' in r.json.logs[0], r.text.slice(0, 260));
  const logTotal = r.json.total;
  r = await api('GET', '/api/iconlib/logs?page=2&pageSize=2', { token });
  check('logs pagination', r.json?.ret === 0 && r.json?.page === 2 && r.json?.pageSize === 2 &&
    (r.json?.logs?.length || 0) <= 2 && r.json.total === logTotal, r.text.slice(0, 160));

  // 8. persistence across restart + LKCF on disk
  check('lucky_iconlib.lkcf written', fs.existsSync(path.join(dataDir, 'lucky_iconlib.lkcf')));
  await stop();
  await start();
  token = await login();
  r = await api('GET', '/api/iconlib/sources', { token });
  const persisted = r.json?.sources || [];
  check('sources persisted across restart', persisted.some(s => s.Alias === 'localtest' && s.Description === 'updated desc') &&
    persisted.some(s => s.Alias === 'httptest') && !persisted.some(s => s.Alias === 'unsupported'), JSON.stringify(persisted).slice(0, 260));
  r = await api('GET', '/api/iconlib/browse?source=httptest&path=&page=1&pageSize=20', { token });
  check('HTTP source still functional after restart', r.json?.ret === 0 && (r.json?.items || []).length === 2);

  // 9. official UI route remains reachable
  r = await fetch(BASE + '/');
  check('official frontend served', r.status === 200 && (await r.text()).includes('<div id="app">'));
} catch (e) {
  failed++; failures.push('FATAL ' + (e?.stack || e));
  console.error('FATAL', e);
} finally {
  await stop();
  try { iconSrv.close(); } catch {}
  try { fs.rmSync(tmpRoot, { recursive: true, force: true }); } catch {}
}
console.log(`\nRESTORED-GO ICONLIB E2E RESULT: ${passed} passed, ${failed} failed`);
if (failed > 0) { console.log('Failures:\n' + failures.join('\n')); process.exit(1); }
process.exit(0);
