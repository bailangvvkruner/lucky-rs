// Dedicated restored-go G14 IPDB E2E (API + file validation + query + update pipeline + download tasks/stream).
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';

const ROOT = path.resolve(import.meta.dirname, '..');
const BIN = process.env.RESTORED_GO_BIN || path.join(ROOT, 'bin/lucky-restored');
const WEB = process.env.RESTORED_GO_WEB || '/workspace/lucky-official/site';
const HTTP_PORT = Number(process.env.E2E_PORT || 19011);
const HTTPS_PORT = HTTP_PORT + 1;
const FILE_PORT = 29021;
const PASSWORD = 'e2e-pass-123';
const BASE = `http://127.0.0.1:${HTTP_PORT}`;
const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'restored-go-ipdb-'));
const dataDir = path.join(tmpRoot, 'data');
const customDir = path.join(tmpRoot, 'custom');
fs.mkdirSync(customDir, { recursive: true });
fs.writeFileSync(path.join(customDir, 'custom.db'), Buffer.alloc(128, 7));
let proc = null, serverLog = '', passed = 0, failed = 0;
const failures = [];
function check(name, cond, extra = '') {
  if (cond) { passed++; console.log(`  ok  ${name}`); }
  else { failed++; failures.push(`${name}${extra ? ': ' + extra : ''}`); console.log(`FAIL  ${name}${extra ? ': ' + extra : ''}`); }
}
const sleep = ms => new Promise(r => setTimeout(r, ms));
function sha256(buf) { return crypto.createHash('sha256').update(buf).digest('hex'); }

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
async function api(method, p, { token, body, rawBody, headers = {} } = {}) {
  const h = { ...headers };
  if (token) h['Lucky-Admin-Token'] = token;
  let b;
  if (rawBody !== undefined) { h['Content-Type'] = h['Content-Type'] || 'application/json'; b = rawBody; }
  else if (body !== undefined) { if (!h['Content-Type']) h['Content-Type'] = 'application/json'; b = JSON.stringify(body); }
  const r = await fetch(BASE + p, { method, headers: h, body: b });
  const buf = Buffer.from(await r.arrayBuffer());
  const text = buf.toString('utf8');
  let json = null; try { json = JSON.parse(text); } catch {}
  return { status: r.status, text, json, buf };
}
async function login() {
  const sess = crypto.randomBytes(32).toString('hex');
  const c = await (await fetch(BASE + '/api/login/challenge', { headers: { 'Lucky-Login-Session': sess } })).json();
  const payload = JSON.stringify({ account: 'lucky', password: PASSWORD, challengeId: c.challengeId, nonce: c.nonce, twoFA: '' });
  const ct = crypto.publicEncrypt({ key: c.publicKey, padding: crypto.constants.RSA_PKCS1_PADDING }, Buffer.from(payload)).toString('base64');
  const lj = await (await fetch(BASE + '/api/login', {
    method: 'POST', headers: { 'Content-Type': 'application/json', 'Lucky-Login-Session': sess },
    body: JSON.stringify({ challengeId: c.challengeId, cipherText: ct }),
  })).json();
  if (lj.ret !== 0) throw new Error('login failed: ' + JSON.stringify(lj));
  return lj.token;
}
async function upload(token, name, buf) {
  const fd = new FormData();
  fd.append('file', new Blob([buf]), name);
  const r = await fetch(BASE + '/api/ipdb/upload', { method: 'POST', headers: { 'Lucky-Admin-Token': token }, body: fd });
  const text = await r.text();
  let json = null; try { json = JSON.parse(text); } catch {}
  return { status: r.status, text, json };
}

function makeTextDB(tag, extraPad = '') {
  const lines = [
    'LUCKY-IPDB-TEXT-V1',
    '# format test database ' + extraPad + ' padding padding padding padding padding padding padding padding',
    `8.8.8.0|8.8.8.255|US|Google DNS ${tag}`,
    `2001:4860:4860::|2001:4860:4860:ffff:ffff:ffff:ffff:ffff|US|Google IPv6 ${tag}`,
  ];
  return Buffer.from(lines.join('\n') + '\n');
}
function randomBin(n, seed = 1) {
  const b = Buffer.alloc(n);
  for (let i = 0; i < n; i++) b[i] = (i * 37 + seed * 11 + 3) & 0xff;
  return b;
}

// local download fixture server
const dlBody = randomBin(2048, 5);
const slowBody = randomBin(1024 * 512, 9);
const fixtures = {
  '/db-old.bin': makeTextDB('OLD'),
  '/db-new.bin': makeTextDB('NEW'),
  '/dl/download.bin': dlBody,
  '/dl/slow.bin': slowBody,
  '/dl/404.bin': null,
};
let servedNew = makeTextDB('NEW', 'p1');
let servedV3 = makeTextDB('V3');
let serverHit = 0;
const fileServer = http.createServer(async (req, res) => {
  const u = new URL(req.url, 'http://127.0.0.1');
  serverHit++;
  if (u.pathname === '/db-new.bin') { res.setHeader('Content-Length', servedNew.length); res.end(servedNew); return; }
  if (u.pathname === '/db-v3.bin') { res.setHeader('Content-Length', servedV3.length); res.end(servedV3); return; }
  if (u.pathname === '/dl/slow.bin') {
    res.writeHead(200, { 'Content-Length': slowBody.length, 'Content-Type': 'application/octet-stream' });
    let off = 0;
    const iv = setInterval(() => {
      if (off >= slowBody.length) { clearInterval(iv); try { res.end(); } catch {} return; }
      try { res.write(slowBody.subarray(off, off + 16384)); off += 16384; } catch { clearInterval(iv); }
    }, 25);
    req.on('close', () => clearInterval(iv));
    return;
  }
  const fx = fixtures[u.pathname];
  if (fx) { res.setHeader('Content-Length', fx.length); res.end(fx); return; }
  res.statusCode = 404; res.end('not found');
});
await new Promise(r => fileServer.listen(FILE_PORT, '127.0.0.1', r));

let token = '';
let itemAKey = '', itemBKey = '', itemCKey = '', itemDKey = '';
let itemBRevision = 0;
const updateOpts = (key, extra = {}) => ({
  riskAcknowledged: false, targetKey: key, url: `http://127.0.0.1:${FILE_PORT}/db-new.bin`,
  strategy: 'sha256', archivePath: '',
  testIPs: [
    { ip: '8.8.8.8', contains: 'NEW', countryCode: 'us' },
    { ip: '2001:4860:4860::8888', contains: 'NEW', countryCode: 'US' },
  ],
  timeoutSeconds: 600, reserveMiB: 32, maxDownloadMiB: 1024,
  network: { proxyMode: 'direct', insecureTls: false },
  ...extra,
});

async function pollDownload(token, id, pred, timeoutMs = 5000) {
  const start = Date.now(); let last = null;
  while (Date.now() - start < timeoutMs) {
    const r = await api('GET', '/api/ipdb/download-tasks', { token });
    last = r.json?.tasks?.find(t => t.id === id) || null;
    if (pred(last)) return last;
    await sleep(60);
  }
  return last;
}

try {
  await start();
  token = await login();

  // ---- auth ----
  {
    const r = await api('GET', '/api/ipdb/items');
    check('unauth items ret -1', r.json?.ret === -1 && r.json?.msg === 'login invalid', JSON.stringify(r.json));
    const r2 = await api('GET', '/api/ipdb/configure', { token });
    check('auth configure ret0', r2.json?.ret === 0 && r2.json?.customIPDBPath === '', JSON.stringify(r2.json));
    const r3 = await api('GET', '/api/ipdb/configure');
    check('unauth configure ret -1', r3.json?.ret === -1, JSON.stringify(r3.json));
  }

  // ---- configure ----
  {
    let r = await api('PUT', '/api/ipdb/configure', { token, body: { CustomIPDBPath: customDir } });
    check('configure PUT uppercase CustomIPDBPath', r.json?.ret === 0 && Object.keys(r.json).length === 1, JSON.stringify(r.json));
    r = await api('GET', '/api/ipdb/configure', { token });
    check('configure GET lowercase customIPDBPath', r.json?.customIPDBPath === customDir && r.json?.ret === 0, JSON.stringify(r.json));
    r = await api('PUT', '/api/ipdb/configure', { token, body: { customIPDBPath: '' } });
    check('configure PUT lowercase customIPDBPath', r.json?.ret === 0, JSON.stringify(r.json));
    r = await api('GET', '/api/ipdb/configure', { token });
    check('configure reset empty', r.json?.customIPDBPath === '', JSON.stringify(r.json));
    // restore custom path for persistence later
    r = await api('PUT', '/api/ipdb/configure', { token, body: { customIPDBPath: customDir } });
    check('configure set custom path', r.json?.ret === 0);
  }

  // ---- empty items / logs / runs / tasks / update stream ticket helper ----
  {
    let r = await api('GET', '/api/ipdb/items', { token });
    check('items empty list null', r.json?.ret === 0 && r.json?.list === null, JSON.stringify(r.json));
    r = await api('GET', '/api/ipdb/logs?page=1&pageSize=10', { token });
    check('logs empty shape', r.json?.ret === 0 && r.json?.logs === null && r.json?.page === 1 && r.json?.pageSize === 10 && r.json?.total === 0, JSON.stringify(r.json));
    r = await api('GET', '/api/ipdb/update-runs', { token });
    check('update-runs empty', r.json?.ret === 0 && Array.isArray(r.json?.tasks) && r.json.tasks.length === 0, JSON.stringify(r.json));
    r = await api('GET', '/api/ipdb/download-tasks', { token });
    check('download-tasks empty', r.json?.ret === 0 && Array.isArray(r.json?.tasks) && r.json.tasks.length === 0, JSON.stringify(r.json));
    r = await api('POST', '/api/ipdb/update-runs/nope/cancel', { token });
    check('update-runs cancel missing', r.json?.ret === 1 && r.json?.msg === 'IPDBUpdateRunMissing', JSON.stringify(r.json));
    r = await api('DELETE', '/api/ipdb/download-tasks', { token });
    check('download-tasks delete all empty', r.json?.ret === 0 && Array.isArray(r.json?.removed) && r.json.removed.length === 0 && r.json?.skipped === 0, JSON.stringify(r.json));
    r = await api('GET', '/api/ipdb/query', { token });
    check('query missing ip msg', r.json?.ret === 1 && r.json?.msg === '请输入要查询的 IP 地址。', JSON.stringify(r.json));
    r = await api('GET', '/api/ipdb/query?ip=not-an-ip', { token });
    check('query invalid ip msg', r.json?.ret === 1 && r.json?.msg === 'IP 地址格式有误。', JSON.stringify(r.json));
    r = await api('GET', '/api/ipdb/query?ip=1.1.1.1', { token });
    check('query not found msg', r.json?.ret === 1 && r.json?.msg === '未找到 IP 信息。', JSON.stringify(r.json));
  }

  // ---- upload + file validation ----
  let uploadBin, uploadText, uploadEmpty, uploadVer, uploadTiny, uploadGeo, uploadQQ, uploadIpip, uploadLk, uploadCz, uploadZx;
  {
    uploadBin = await upload(token, 'bin.dat', randomBin(1024, 3));
    check('upload bin.dat', uploadBin.json?.ret === 0 && uploadBin.json?.file === '@IPDB/bin.dat', JSON.stringify(uploadBin.json));
    uploadText = await upload(token, 'testdb.bin', makeTextDB('OLD'));
    check('upload testdb.bin', uploadText.json?.ret === 0 && uploadText.json?.file === '@IPDB/testdb.bin', JSON.stringify(uploadText.json));
    uploadEmpty = await upload(token, 'empty.xdb', Buffer.alloc(0));
    uploadVer = await upload(token, 'ver.xdb', Buffer.from([0, 1, 2, 3]));
    uploadTiny = await upload(token, 'tiny.mmdb', Buffer.alloc(128, 1));
    uploadGeo = await upload(token, 'geo.dat', randomBin(128, 4));
    uploadQQ = await upload(token, 'qq.dat', randomBin(100, 5));
    uploadIpip = await upload(token, 'ipip.dat', randomBin(100, 6));
    uploadLk = await upload(token, 'lk.dat', randomBin(128, 7));
    uploadCz = await upload(token, 'cz.dat', randomBin(1024, 8));
    uploadZx = await upload(token, 'zx.dat', randomBin(100, 9));
    let r = await upload(token, 'bad.txt', Buffer.from('abc'));
    check('upload returns @IPDB path', r.json?.ret === 0 && r.json?.file === '@IPDB/bad.txt', JSON.stringify(r.json));
    r = await api('POST', '/api/ipdb/upload', { token, rawBody: 'hello', headers: { 'Content-Type': 'application/json' } });
    check('upload non-multipart error', r.json?.ret === 1 && r.json?.msg === "c.FormFile err:request Content-Type isn't multipart/form-data", JSON.stringify(r.json));
    r = await api('GET', '/api/ipdb/avalidDBFiles?key=missing', { token });
    check('avalidDBFiles lists uploads', Array.isArray(r.json?.list) && r.json.list.includes('@IPDB/bin.dat') && r.json.list.includes('@IPDB/testdb.bin'), JSON.stringify(r.json));
    const sorted = [...r.json.list].sort();
    check('avalidDBFiles sorted', JSON.stringify(r.json.list) === JSON.stringify(sorted));
    r = await api('POST', '/api/ipdb/item', { token, body: { Remark: 'BadEmpty', Enable: true, Format: 'ip2region', FilePath: '@IPDB/empty.xdb', SupportTypes: 1, BufferType: 1 } });
    check('ip2region empty unexpected EOF', r.json?.ret === 3 && r.json?.msg === 'unexpected EOF', JSON.stringify(r.json));
    r = await api('POST', '/api/ipdb/item', { token, body: { Remark: 'BadVer', Enable: true, Format: 'ip2region', FilePath: '@IPDB/ver.xdb', SupportTypes: 1, BufferType: 1 } });
    check('ip2region invalid version', r.json?.ret === 3 && r.json?.msg === 'invalid version `256`', JSON.stringify(r.json));
    r = await api('POST', '/api/ipdb/item', { token, body: { Remark: 'BadMMDB', Enable: true, Format: 'mmdb', FilePath: '@IPDB/tiny.mmdb', SupportTypes: 1 } });
    check('unsupported format mmdb', r.json?.ret === 3 && r.json?.msg === 'UnsupportFormat mmdb', JSON.stringify(r.json));
    r = await api('POST', '/api/ipdb/item', { token, body: { Remark: 'BadGeo', Enable: true, Format: 'geoip', FilePath: '@IPDB/geo.dat', SupportTypes: 1 } });
    check('geoip invalid database', r.json?.ret === 3 && r.json?.msg === 'error opening database: invalid MaxMind DB file', JSON.stringify(r.json));
    r = await api('POST', '/api/ipdb/item', { token, body: { Remark: 'BadQQ', Enable: true, Format: 'qqwry', FilePath: '@IPDB/qq.dat', SupportTypes: 1 } });
    check('qqwry invalid database', r.json?.ret === 3 && r.json?.msg === '纯真 IP 库存在错误', JSON.stringify(r.json));
    r = await api('POST', '/api/ipdb/item', { token, body: { Remark: 'BadIpip', Enable: true, Format: 'ipip', FilePath: '@IPDB/ipip.dat', SupportTypes: 1 } });
    check('ipip invalid database', r.json?.ret === 3 && r.json?.msg === 'IP Database file size error.', JSON.stringify(r.json));
    r = await api('POST', '/api/ipdb/item', { token, body: { Remark: 'BadLk', Enable: true, Format: 'lkdb', FilePath: '@IPDB/lk.dat', SupportTypes: 1, DBParam1: '' } });
    check('lkdb decryption failed', r.json?.ret === 3 && r.json?.msg === 'AddressLibraryDecryptionFailed', JSON.stringify(r.json));
    r = await api('POST', '/api/ipdb/item', { token, body: { Remark: 'BadCz', Enable: true, Format: 'czdb', FilePath: '@IPDB/cz.dat', SupportTypes: 1, DBParam1: 'x' } });
    check('czdb invalid encrypted block', r.json?.ret === 3 && r.json?.msg === '读取加密块失败: unexpected EOF', JSON.stringify(r.json));
    r = await api('POST', '/api/ipdb/item', { token, body: { Remark: 'BadZx', Enable: true, Format: 'zxipv6wry', FilePath: '@IPDB/zx.dat', SupportTypes: 1 } });
    check('zxipv6wry invalid', r.json?.ret === 3 && r.json?.msg === 'ZX IPv6数据库存在错误，请重新下载', JSON.stringify(r.json));
    r = await api('POST', '/api/ipdb/item', { token, body: { Remark: 'NoFile', Enable: true, Format: 'ip2location', FilePath: '/tmp/definitely-not-here.dat', SupportTypes: 1 } });
    check('item file not found', r.json?.ret === 3 && r.json?.msg === 'file not found: /tmp/definitely-not-here.dat', JSON.stringify(r.json));
  }

  // ---- item field validation ----
  {
    const base = { Remark: 'V', Enable: true, Format: 'ip2location', FilePath: '@IPDB/bin.dat', SupportTypes: 1, BufferType: 0 };
    let r = await api('POST', '/api/ipdb/item', { token, body: { ...base, Remark: '' } });
    check('POST empty remark', r.json?.ret === 2 && r.json?.msg === 'RemarkCannotBeEmpty', JSON.stringify(r.json));
    r = await api('POST', '/api/ipdb/item', { token, body: { ...base, Format: '' } });
    check('POST empty format', r.json?.ret === 2 && r.json?.msg === 'TypeCannotBeEmpty', JSON.stringify(r.json));
    r = await api('POST', '/api/ipdb/item', { token, body: { ...base, FilePath: '' } });
    check('POST empty filepath', r.json?.ret === 2 && r.json?.msg === 'AddressLibraryPathCannotBeEmpty', JSON.stringify(r.json));
    r = await api('POST', '/api/ipdb/item', { token, body: { ...base, SupportTypes: 0 } });
    check('POST invalid support types', r.json?.ret === 2 && r.json?.msg === 'SupportedQueryIPTypeAtLeastOne', JSON.stringify(r.json));
  }

  // ---- create items ----
  {
    let r = await api('POST', '/api/ipdb/item', { token, body: { Remark: 'ItemA', Enable: true, Format: 'ip2location', FilePath: '@IPDB/bin.dat', SupportTypes: 3, BufferType: 0, DBParam1: '' } });
    itemAKey = r.json?.key || '';
    check('create itemA', r.json?.ret === 0 && /^[0-9a-f]{16}$/.test(itemAKey), JSON.stringify(r.json));
    r = await api('POST', '/api/ipdb/item', { token, body: { Remark: 'ItemA', Enable: true, Format: 'ip2location', FilePath: '@IPDB/bin.dat', SupportTypes: 3 } });
    check('POST duplicate remark ret4', r.json?.ret === 4 && r.json?.msg === 'RemarkConflict', JSON.stringify(r.json));
    r = await api('POST', '/api/ipdb/item', { token, body: { Remark: 'ItemB', Enable: true, Format: 'ip2location', FilePath: '@IPDB/testdb.bin', SupportTypes: 3, BufferType: 0, DBParam1: '' } });
    itemBKey = r.json?.key || '';
    check('create itemB text db', r.json?.ret === 0 && /^[0-9a-f]{16}$/.test(itemBKey), JSON.stringify(r.json));
    r = await api('POST', '/api/ipdb/item', { token, body: { Remark: 'ItemC', Enable: false, Format: 'ip2location', FilePath: '@IPDB/bin.dat', SupportTypes: 1, BufferType: 0 } });
    itemCKey = r.json?.key || '';
    check('create itemC disabled', r.json?.ret === 0, JSON.stringify(r.json));
    r = await api('POST', '/api/ipdb/item', { token, body: { Remark: 'ItemD', Enable: true, Format: 'ip2location', FilePath: '@IPDB/bin.dat', SupportTypes: 1, BufferType: 0 } });
    itemDKey = r.json?.key || '';
    check('create itemD ipv4', r.json?.ret === 0, JSON.stringify(r.json));
    r = await api('GET', '/api/ipdb/items', { token });
    const list = r.json?.list || [];
    check('items list shape and defaults', r.json?.ret === 0 && list.length === 4, JSON.stringify(r.json));
    const itB = list.find(x => x.Key === itemBKey);
    check('item view fields', !!itB && itB.Remark === 'ItemB' && itB.Enable === true && itB.Format === 'ip2location' && itB.FilePath === '@IPDB/testdb.bin' &&
      itB.SupportTypes === 3 && itB.BufferType === 0 && itB.Ready === true && typeof itB.Size === 'string' && /^\d+(\.\d+)? (B|KiB)$/.test(itB.Size) &&
      itB.DBParam1 === '' && itB.UpdateFilePolicy?.naming === 'original' && itB.UpdateFilePolicy?.retention === 'previous' &&
      !('UpdateSourceConfigured' in itB), JSON.stringify(itB));
    const itA = list.find(x => x.Key === itemAKey);
    check('itemA size 1 KiB', itA?.Size === '1 KiB', JSON.stringify(itA));
  }

  // ---- item update / delete semantics ----
  {
    let r = await api('PUT', '/api/ipdb/item', { token, body: { Key: 'missing', Remark: 'X', Enable: true, Format: 'ip2location', FilePath: '@IPDB/bin.dat', SupportTypes: 1 } });
    check('PUT missing key', r.json?.ret === 1 && r.json?.msg === 'ItemNotFoundForKey missing', JSON.stringify(r.json));
    r = await api('PUT', '/api/ipdb/item', { token, body: { Key: itemAKey, Remark: 'ItemA2', Enable: true, Format: '', FilePath: '@IPDB/bin.dat', SupportTypes: 1 } });
    check('PUT empty format ret1', r.json?.ret === 1 && r.json?.msg === 'TypeCannotBeEmpty', JSON.stringify(r.json));
    r = await api('PUT', '/api/ipdb/item', { token, body: { Key: itemAKey, Remark: 'ItemB', Enable: true, Format: 'ip2location', FilePath: '@IPDB/bin.dat', SupportTypes: 1 } });
    check('PUT duplicate remark ret1', r.json?.ret === 1 && r.json?.msg === 'RemarkConflict', JSON.stringify(r.json));
    r = await api('PUT', '/api/ipdb/item', { token, body: { Key: itemAKey, Remark: 'ItemA2', Enable: true, Format: 'ip2location', FilePath: '@IPDB/bin.dat', SupportTypes: 1, ExpectedFilePath: '@IPDB/other.dat' } });
    check('PUT expected file changed', r.json?.ret === 1 && r.json?.msg === 'IPDBUpdateTargetChanged', JSON.stringify(r.json));
    r = await api('PUT', '/api/ipdb/item', { token, body: { Key: itemAKey, Remark: 'ItemA2', Enable: true, Format: 'ip2location', FilePath: '@IPDB/bin.dat', SupportTypes: 3, ExpectedFilePath: '@IPDB/bin.dat' } });
    check('PUT update item', r.json?.ret === 0 && Object.keys(r.json).length === 1, JSON.stringify(r.json));
    r = await api('GET', '/api/ipdb/item/' + itemAKey + '/whatever', { token });
    check('item sub GET ret0', r.json?.ret === 0, JSON.stringify(r.json));
    r = await api('GET', '/api/ipdb/item/missing/whatever', { token });
    check('item sub GET missing', r.json?.ret === 1 && r.json?.msg === 'ItemNotFoundForKey missing', JSON.stringify(r.json));
    // custom dir listing
    r = await api('GET', '/api/ipdb/avalidDBFiles?key=missing', { token });
    check('avalidDBFiles includes custom dir', Array.isArray(r.json?.list) && r.json.list.includes('@CustomIPDB/custom.db'), JSON.stringify(r.json));
  }

  // ---- query (text db) ----
  {
    let r = await api('GET', '/api/ipdb/query?ip=8.8.8.8', { token });
    check('query text db ipv4 hit', r.json?.ret === 0 && Array.isArray(r.json?.result) && r.json.result.length === 1 &&
      r.json.result[0].DBRemark === 'ItemB' && r.json.result[0].Result === 'Google DNS OLD', JSON.stringify(r.json));
    r = await api('GET', '/api/ipdb/query?ip=2001:4860:4860::8888', { token });
    check('query text db ipv6 hit', r.json?.ret === 0 && r.json?.result?.[0]?.Result === 'Google IPv6 OLD', JSON.stringify(r.json));
    r = await api('GET', '/api/ipdb/query?ip=9.9.9.9', { token });
    check('query no match', r.json?.ret === 1 && r.json?.msg === '未找到 IP 信息。', JSON.stringify(r.json));
    // raw download
    r = await api('GET', '/api/ipdb/download?key=' + itemBKey, { token });
    check('download raw file', r.status === 200 && r.buf.equals(makeTextDB('OLD')), 'len=' + r.buf.length);
    r = await api('GET', '/api/ipdb/download?key=missing', { token });
    check('download missing item', r.json?.ret === 1 && r.json?.msg === 'ItemNotFoundForKey missing', JSON.stringify(r.json));
  }

  // ---- ordering ----
  {
    let r = await api('PUT', '/api/ipdb/instanceorderadjustment', { token, rawBody: '{"bad":1}', headers: { 'Content-Type': 'application/json' } });
    check('order object 400', r.status === 400 && r.json?.ret === 1 && String(r.json?.msg).includes('cannot unmarshal object'), JSON.stringify(r.json));
    r = await api('PUT', '/api/ipdb/instanceorderadjustment', { token, body: ['missing'] });
    check('order wrong length', r.json?.ret === 2 && r.json?.msg === 'IllegalOperation 002 [4:1]', JSON.stringify(r.json));
    r = await api('PUT', '/api/ipdb/instanceorderadjustment', { token, body: [itemBKey, itemAKey, itemCKey, itemDKey] });
    check('order valid', r.json?.ret === 0, JSON.stringify(r.json));
    r = await api('GET', '/api/ipdb/items', { token });
    check('order applied', r.json?.list?.[0]?.Key === itemBKey && r.json?.list?.[1]?.Key === itemAKey, JSON.stringify(r.json?.list?.map(x => x.Key)));
    // restore original order for clarity
    await api('PUT', '/api/ipdb/instanceorderadjustment', { token, body: [itemAKey, itemBKey, itemCKey, itemDKey] });
  }

  // ---- update-source ----
  {
    let r = await api('GET', '/api/ipdb/update-source/' + itemBKey, { token });
    check('update-source GET null', r.json?.ret === 0 && r.json?.state?.options === null && Number.isInteger(r.json?.state?.revision), JSON.stringify(r.json));
    itemBRevision = r.json.state.revision;
    r = await api('GET', '/api/ipdb/update-source/missing', { token });
    check('update-source GET missing target', r.json?.ret === 1 && r.json?.msg === 'IPDBUpdateTargetMissing', JSON.stringify(r.json));
    const opts = updateOpts(itemBKey);
    r = await api('PUT', '/api/ipdb/update-source/' + itemBKey, { token, body: { options: { ...opts, url: 'ftp://x' }, revision: itemBRevision } });
    check('update-source invalid url', r.json?.ret === 1 && r.json?.msg === 'IPDBUpdateInvalidOptions', JSON.stringify(r.json));
    r = await api('PUT', '/api/ipdb/update-source/' + itemBKey, { token, body: { options: { ...opts, strategy: 'bogus' }, revision: itemBRevision } });
    check('update-source invalid strategy', r.json?.ret === 1 && r.json?.msg === 'IPDBUpdateInvalidStrategy', JSON.stringify(r.json));
    r = await api('PUT', '/api/ipdb/update-source/' + itemBKey, { token, body: { options: { ...opts, testIPs: [] }, revision: itemBRevision } });
    check('update-source test required', r.json?.ret === 1 && r.json?.msg === 'IPDBUpdateTestRequired', JSON.stringify(r.json));
    r = await api('PUT', '/api/ipdb/update-source/' + itemBKey, { token, body: { options: { ...opts, testIPs: [{ ip: 'bad' }] }, revision: itemBRevision } });
    check('update-source invalid test ip', r.json?.ret === 1 && r.json?.msg === 'IPDBUpdateInvalidTestIP', JSON.stringify(r.json));
    r = await api('PUT', '/api/ipdb/update-source/' + itemBKey, { token, body: { options: { ...opts, testIPs: [{ ip: '8.8.8.8' }, { ip: '8.8.8.8' }] }, revision: itemBRevision } });
    check('update-source duplicate test ip', r.json?.ret === 1 && r.json?.msg === 'IPDBUpdateInvalidTestIP', JSON.stringify(r.json));
    r = await api('PUT', '/api/ipdb/update-source/' + itemBKey, { token, body: { options: { ...opts, timeoutSeconds: 5 }, revision: itemBRevision } });
    check('update-source invalid limits', r.json?.ret === 1 && r.json?.msg === 'IPDBUpdateInvalidLimits', JSON.stringify(r.json));
    r = await api('PUT', '/api/ipdb/update-source/' + itemBKey, { token, body: { options: { ...opts, archivePath: '../x' }, revision: itemBRevision } });
    check('update-source invalid archive', r.json?.ret === 1 && r.json?.msg === 'IPDBUpdateInvalidArchivePath', JSON.stringify(r.json));
    r = await api('PUT', '/api/ipdb/update-source/' + itemBKey, { token, body: { options: { ...opts, network: { proxyMode: 'custom', proxyType: 'ftp', proxyAddr: 'x' } }, revision: itemBRevision } });
    check('update-source invalid network', r.json?.ret === 1 && r.json?.msg === 'IPDBUpdateInvalidNetwork', JSON.stringify(r.json));
    r = await api('PUT', '/api/ipdb/update-source/' + itemBKey, { token, body: { options: opts, revision: itemBRevision + 5 } });
    check('update-source revision mismatch', r.json?.ret === 1 && r.json?.msg === 'IPDBUpdateTargetChanged', JSON.stringify(r.json));
    r = await api('PUT', '/api/ipdb/update-source/' + itemBKey, { token, body: { options: { ...opts, targetKey: 'new' }, revision: itemBRevision } });
    check('update-source risk required (target new)', r.json?.ret === 1 && r.json?.msg === 'IPDBUpdateRiskRequired', JSON.stringify(r.json));
    r = await api('PUT', '/api/ipdb/update-source/' + itemBKey, { token, body: { options: opts, revision: itemBRevision } });
    check('update-source risk required', r.json?.ret === 1 && r.json?.msg === 'IPDBUpdateRiskRequired', JSON.stringify(r.json));
    r = await api('PUT', '/api/ipdb/update-source/' + itemBKey, { token, body: { options: { ...opts, riskAcknowledged: true }, revision: itemBRevision } });
    const state = r.json?.state;
    check('update-source save normalized', r.json?.ret === 0 && state?.options?.targetKey === itemBKey && state?.options?.riskAcknowledged === true &&
      state.options.testIPs?.[0]?.ip === '8.8.8.8' && state.options.testIPs?.[0]?.contains === 'NEW' && state.options.testIPs?.[0]?.countryCode === 'US' &&
      state.options.network?.proxyMode === 'direct' && state.options.network?.proxyPassword?.mode === 'keep' &&
      !('insecureTls' in state.options.network) && state.revision > itemBRevision, JSON.stringify(r.json));
    itemBRevision = state.revision;
    r = await api('GET', '/api/ipdb/update-source/' + itemBKey, { token });
    check('update-source persisted', r.json?.state?.options?.url === opts.url && r.json?.state?.revision === itemBRevision, JSON.stringify(r.json));
    r = await api('GET', '/api/ipdb/items', { token });
    const itB = r.json?.list?.find(x => x.Key === itemBKey);
    check('item UpdateSourceConfigured true', itB?.UpdateSourceConfigured === true, JSON.stringify(itB));
  }

  // ---- update-policy ----
  {
    let r = await api('GET', '/api/ipdb/update-policy/' + itemBKey, { token });
    check('update-policy default', r.json?.ret === 0 && r.json?.state?.policy?.naming === 'original' && r.json?.state?.policy?.retention === 'previous' &&
      r.json?.state?.currentPath === '@IPDB/testdb.bin' && r.json?.state?.revision === itemBRevision, JSON.stringify(r.json));
    r = await api('GET', '/api/ipdb/update-policy/missing', { token });
    check('update-policy GET missing target', r.json?.ret === 1 && r.json?.msg === 'IPDBUpdateTargetMissing', JSON.stringify(r.json));
    r = await api('PUT', '/api/ipdb/update-policy/' + itemBKey, { token, body: { policy: { naming: 'bogus', retention: 'previous' }, revision: itemBRevision } });
    check('update-policy invalid naming', r.json?.ret === 1 && r.json?.msg === 'IPDBUpdateInvalidFilePolicy', JSON.stringify(r.json));
    r = await api('PUT', '/api/ipdb/update-policy/' + itemBKey, { token, body: { policy: { naming: 'versioned', retention: 'previous' } } });
    check('update-policy missing revision', r.json?.ret === 1 && r.json?.msg === 'IPDBUpdateInvalidFilePolicy', JSON.stringify(r.json));
    r = await api('PUT', '/api/ipdb/update-policy/' + itemBKey, { token, body: { policy: { naming: 'versioned', retention: 'previous' }, revision: itemBRevision + 9 } });
    check('update-policy revision mismatch', r.json?.ret === 1 && r.json?.msg === 'IPDBUpdateInvalidFilePolicy', JSON.stringify(r.json));
    r = await api('PUT', '/api/ipdb/update-policy/' + itemBKey, { token, body: { policy: { naming: 'versioned', retention: 'previous' }, revision: itemBRevision, acknowledged: false } });
    check('update-policy versioned accepted without ack', r.json?.ret === 0 && r.json?.state?.revision === itemBRevision + 1, JSON.stringify(r.json));
    itemBRevision = r.json.state.revision;
    r = await api('PUT', '/api/ipdb/update-policy/' + itemBKey, { token, body: { policy: { naming: 'preserve', retention: 'all' }, revision: itemBRevision, acknowledged: false } });
    check('update-policy preserve/all risk required', r.json?.ret === 1 && r.json?.msg === 'IPDBUpdateFilePolicyRiskRequired', JSON.stringify(r.json));
    r = await api('PUT', '/api/ipdb/update-policy/' + itemBKey, { token, body: { policy: { naming: 'preserve', retention: 'all' }, revision: itemBRevision, acknowledged: true } });
    check('update-policy preserve/all saved', r.json?.ret === 0 && r.json?.state?.policy?.naming === 'preserve' && r.json?.state?.policy?.retention === 'all' &&
      r.json?.state?.revision === itemBRevision + 1, JSON.stringify(r.json));
    itemBRevision = r.json.state.revision;
    // set original/previous back (requires ack because old all -> previous and old preserve -> original)
    r = await api('PUT', '/api/ipdb/update-policy/' + itemBKey, { token, body: { policy: { naming: 'original', retention: 'previous' }, revision: itemBRevision, acknowledged: false } });
    check('update-policy revert requires ack', r.json?.ret === 1 && r.json?.msg === 'IPDBUpdateFilePolicyRiskRequired', JSON.stringify(r.json));
    r = await api('PUT', '/api/ipdb/update-policy/' + itemBKey, { token, body: { policy: { naming: 'original', retention: 'previous' }, revision: itemBRevision, acknowledged: true } });
    check('update-policy revert saved', r.json?.ret === 0 && r.json?.state?.policy?.naming === 'original' && r.json?.state?.revision === itemBRevision + 1, JSON.stringify(r.json));
    itemBRevision = r.json.state.revision;
  }

  // ---- update-check ----
  {
    let r = await api('POST', '/api/ipdb/update-check', { token, body: { targetKey: 'missing', sourceMode: 'custom' } });
    check('update-check missing target', r.json?.ret === 1 && r.json?.msg === 'IPDBUpdateTargetMissing' && r.json?.result?.status === '' &&
      r.json?.result?.filePolicy?.naming === '' && r.json?.result?.filePolicy?.retention === '', JSON.stringify(r.json));
    r = await api('POST', '/api/ipdb/update-check', { token, body: { targetKey: itemCKey, sourceMode: 'custom' } });
    check('update-check disabled target', r.json?.ret === 1 && r.json?.msg === 'IPDBUpdateTargetDisabled', JSON.stringify(r.json));
    r = await api('POST', '/api/ipdb/update-check', { token, body: { targetKey: itemAKey, sourceMode: 'instance' } });
    check('update-check source missing', r.json?.ret === 1 && r.json?.msg === 'IPDBUpdateSourceMissing', JSON.stringify(r.json));
    const opts = { ...updateOpts(itemBKey), riskAcknowledged: true, targetKey: itemBKey, sourceMode: 'custom' };
    r = await api('POST', '/api/ipdb/update-check', { token, body: { ...opts, testIPs: [{ ip: '8.8.8.8', contains: 'NEW' }] } });
    check('update-check test family required', r.json?.ret === 1 && r.json?.msg === 'IPDBUpdateTestFamilyRequired', JSON.stringify(r.json));
    r = await api('POST', '/api/ipdb/update-check', { token, body: { ...opts, targetKey: itemDKey, testIPs: [{ ip: '2001:4860:4860::8888' }] } });
    check('update-check test family mismatch', r.json?.ret === 1 && r.json?.msg === 'IPDBUpdateTestFamilyMismatch', JSON.stringify(r.json));
    r = await api('POST', '/api/ipdb/update-check', { token, body: { ...opts, url: 'http://127.0.0.1:1/nope.bin', timeoutSeconds: 10 } });
    check('update-check download failure', r.json?.ret === 1 && String(r.json?.msg).startsWith('IPDBUpdateDownload') &&
      r.json?.result?.previousPath === '@IPDB/testdb.bin' && r.json?.result?.filePolicy?.naming === 'original', JSON.stringify(r.json));
    r = await api('POST', '/api/ipdb/update-check', { token, body: { ...opts, testIPs: [{ ip: '8.8.8.8', contains: 'IMPOSSIBLE' }, { ip: '2001:4860:4860::8888', contains: 'IMPOSSIBLE' }] } });
    check('update-check test failed', r.json?.ret === 1 && r.json?.msg === 'IPDBUpdateTestFailed: 8.8.8.8' &&
      r.json?.result?.status === '' && r.json?.result?.currentPath === '@IPDB/testdb.bin' &&
      r.json?.result?.size === servedNew.length && r.json?.result?.tests?.length === 2 &&
      r.json?.result?.tests?.[0]?.error === 'IPDBUpdateTestFailed' && Array.isArray(r.json?.result?.tests) === true, JSON.stringify(r.json));
    r = await api('POST', '/api/ipdb/update-check', { token, body: opts });
    check('update-check success available', r.json?.ret === 0 && r.json?.result?.status === 'available' &&
      r.json?.result?.previousPath === '@IPDB/testdb.bin' && r.json?.result?.size === servedNew.length &&
      r.json?.result?.tests?.every(t => !t.error) === true, JSON.stringify(r.json));
    r = await api('POST', '/api/ipdb/update-check', { token, body: { ...opts, testIPs: undefined } });
    check('update-check invalid options', r.json?.ret === 1 && r.json?.msg === 'IPDBUpdateTestRequired', JSON.stringify(r.json));
  }

  // ---- sync update ----
  {
    let r = await api('POST', '/api/ipdb/update/' + itemAKey, { token, body: {} });
    check('update source missing', r.json?.ret === 1 && r.json?.msg === 'IPDBUpdateSourceMissing', JSON.stringify(r.json));
    r = await api('POST', '/api/ipdb/update/' + itemBKey, { token, body: { revision: itemBRevision + 3 } });
    check('update revision changed', r.json?.ret === 1 && r.json?.msg === 'IPDBUpdateTargetChanged' && !('result' in r.json), JSON.stringify(r.json));
    r = await api('POST', '/api/ipdb/update/' + itemBKey, { token, body: {} });
    check('update sync ok', r.json?.ret === 0 && r.json?.result?.status === 'updated' && r.json?.result?.currentPath === '@IPDB/db-new.bin' &&
      r.json?.result?.tests?.every(t => !t.error) === true, JSON.stringify(r.json));
    itemBRevision += 1;
    const syncedPath = r.json?.result?.currentPath;
    r = await api('GET', '/api/ipdb/items', { token });
    let itB = r.json?.list?.find(x => x.Key === itemBKey);
    check('item revision incremented', itB?.Ready === true && itB?.FilePath === syncedPath, JSON.stringify(itB));
    r = await api('GET', '/api/ipdb/query?ip=8.8.8.8', { token });
    check('query reflects updated db', r.json?.result?.[0]?.Result === 'Google DNS NEW', JSON.stringify(r.json));
    // unchanged sha256 short-circuit
    r = await api('POST', '/api/ipdb/update/' + itemBKey, { token, body: {} });
    check('update unchanged sha256', r.json?.ret === 0 && r.json?.result?.status === 'unchanged_sha256', JSON.stringify(r.json));
    // GET update-policy currentPath and revision
    r = await api('GET', '/api/ipdb/update-policy/' + itemBKey, { token });
    check('policy state currentPath + revision', r.json?.state?.currentPath === syncedPath && r.json?.state?.revision === itemBRevision, JSON.stringify(r.json));
  }

  // ---- versioned naming update ----
  {
    let r = await api('PUT', '/api/ipdb/update-policy/' + itemBKey, { token, body: { policy: { naming: 'versioned', retention: 'previous' }, revision: itemBRevision, acknowledged: false } });
    check('set versioned policy', r.json?.ret === 0, JSON.stringify(r.json));
    itemBRevision = r.json.state.revision;
    // update source points to db-new.bin; serve a body that still contains NEW plus V3
    servedNew = makeTextDB('NEW-V3');
    r = await api('POST', '/api/ipdb/update/' + itemBKey, { token, body: {} });
    check('update versioned ok', r.json?.ret === 0 && r.json?.result?.status === 'updated' &&
      typeof r.json?.result?.currentPath === 'string' && r.json.result.currentPath.startsWith('@IPDB/db-new-') && r.json.result.currentPath.endsWith('.bin'), JSON.stringify(r.json));
    if (r.json?.ret === 0) itemBRevision += 1;
    const newPath = r.json?.result?.currentPath;
    r = await api('GET', '/api/ipdb/items', { token });
    const itB = r.json?.list?.find(x => x.Key === itemBKey);
    check('item FilePath versioned', itB?.FilePath === newPath, JSON.stringify(itB));
    r = await api('GET', '/api/ipdb/query?ip=8.8.8.8', { token });
    check('query V3 after versioned update', r.json?.result?.[0]?.Result === 'Google DNS NEW-V3', JSON.stringify(r.json));
    // old file retained
    r = await api('GET', '/api/ipdb/avalidDBFiles?key=' + itemBKey, { token });
    check('old file retained under versioned', r.json?.list?.includes('@IPDB/db-new.bin') && r.json?.list?.includes(newPath), JSON.stringify(r.json));
    // set original/previous for background update
    r = await api('GET', '/api/ipdb/update-policy/' + itemBKey, { token });
    itemBRevision = r.json.state.revision;
    r = await api('PUT', '/api/ipdb/update-policy/' + itemBKey, { token, body: { policy: { naming: 'original', retention: 'previous' }, revision: itemBRevision, acknowledged: false } });
    check('naming original requires ack from versioned', r.json?.ret === 1 && r.json?.msg === 'IPDBUpdateFilePolicyRiskRequired', JSON.stringify(r.json));
    r = await api('PUT', '/api/ipdb/update-policy/' + itemBKey, { token, body: { policy: { naming: 'original', retention: 'previous' }, revision: itemBRevision, acknowledged: true } });
    check('set original/previous back', r.json?.ret === 0, JSON.stringify(r.json));
    itemBRevision = r.json.state.revision;
  }

  // ---- background update ----
  {
    servedNew = makeTextDB('NEW-BGV4');
    let r = await api('POST', '/api/ipdb/update/' + itemBKey + '?background=true', { token, body: {} });
    check('update background returns task', r.json?.ret === 0 && r.json?.task?.id?.length === 32 && r.json?.task?.targetKey === itemBKey &&
      r.json?.task?.origin === 'manual' && !!r.json?.task?.createdAt, JSON.stringify(r.json));
    const taskId = r.json.task.id;
    let task = null;
    for (let i = 0; i < 80; i++) {
      const rr = await api('GET', '/api/ipdb/update-runs', { token });
      task = rr.json?.tasks?.find(t => t.id === taskId);
      if (task && task.result) break;
      await sleep(60);
    }
    check('background update completed', task?.state === 'completed' && task?.result?.status === 'updated', JSON.stringify(task));
    r = await api('GET', '/api/ipdb/query?ip=8.8.8.8', { token });
    check('query updated by background run', r.json?.result?.[0]?.Result === 'Google DNS NEW-BGV4', JSON.stringify(r.json));
    r = await api('POST', '/api/ipdb/update-runs/' + taskId + '/cancel', { token });
    check('cancel completed run returns task', r.json?.ret === 0 && r.json?.task?.id === taskId, JSON.stringify(r.json));
    if (task?.result?.status === 'updated') itemBRevision += 1;
    // background failure: point source URL to 404
    const badOpts = updateOpts(itemBKey, { riskAcknowledged: true, url: `http://127.0.0.1:${FILE_PORT}/missing.bin`, testIPs: [{ ip: '8.8.8.8', contains: 'X' }, { ip: '2001:4860:4860::8888', contains: 'X' }] });
    {
      const us = await api('GET', '/api/ipdb/update-source/' + itemBKey, { token });
      itemBRevision = us.json.state.revision;
    }
    r = await api('PUT', '/api/ipdb/update-source/' + itemBKey, { token, body: { options: badOpts, revision: itemBRevision } });
    check('set failing update source', r.json?.ret === 0, JSON.stringify(r.json));
    itemBRevision = r.json.state.revision;
    r = await api('POST', '/api/ipdb/update/' + itemBKey + '?background=true', { token, body: {} });
    const failTaskId = r.json?.task?.id;
    let failTask = null;
    for (let i = 0; i < 80; i++) {
      const rr = await api('GET', '/api/ipdb/update-runs', { token });
      failTask = rr.json?.tasks?.find(t => t.id === failTaskId);
      if (failTask && failTask.result) break;
      await sleep(60);
    }
    check('background update failure task', failTask?.state === 'failed' && String(failTask?.error || '').startsWith('IPDBUpdateDownload') && failTask?.result != null, JSON.stringify(failTask));
    // restore good source options
    const goodOpts = updateOpts(itemBKey, { riskAcknowledged: true });
    r = await api('GET', '/api/ipdb/update-source/' + itemBKey, { token });
    itemBRevision = r.json.state.revision;
    r = await api('PUT', '/api/ipdb/update-source/' + itemBKey, { token, body: { options: goodOpts, revision: itemBRevision } });
    check('restore good update source', r.json?.ret === 0, JSON.stringify(r.json));
    itemBRevision = r.json.state.revision;
  }

  // ---- download tasks ----
  {
    let r = await api('POST', '/api/ipdb/download-tasks', { token, body: { url: 'notaurl' } });
    check('download task invalid url', r.json?.ret === 1 && r.json?.code === 'invalid_url', JSON.stringify(r.json));
    r = await api('POST', '/api/ipdb/download-tasks', { token, body: { url: `http://127.0.0.1:${FILE_PORT}/dl/download.bin`, format: 'ip2location' } });
    check('download task missing requestId', r.json?.ret === 1 && r.json?.code === 'invalid_request', JSON.stringify(r.json));
    r = await api('POST', '/api/ipdb/download-tasks', { token, body: { url: `http://127.0.0.1:${FILE_PORT}/dl/download.bin`, format: 'badformat', requestId: 'req-badfmt' } });
    check('download task bad format', r.json?.ret === 1 && r.json?.code === 'invalid_request', JSON.stringify(r.json));
    const reqId = 'aabbccddeeff00112233445566778899';
    r = await api('POST', '/api/ipdb/download-tasks', { token, body: { url: `http://127.0.0.1:${FILE_PORT}/dl/download.bin`, format: 'ip2location', filename: '', key: '', originalFilename: true, network: { proxyMode: 'direct', insecureTls: false }, requestId: reqId } });
    check('download task created shape', r.json?.ret === 0 && r.json?.task?.id?.length === 32 && r.json?.task?.requestId === reqId &&
      r.json?.task?.format === 'ip2location' && r.json?.task?.host === '127.0.0.1' && r.json?.task?.state === 'running' &&
      r.json?.task?.phase === 'connecting' && r.json?.task?.bytes === 0 && r.json?.task?.total === -1 &&
      r.json?.task?.files === null && r.json?.task?.createdAt && r.json?.task?.sequence === 0, JSON.stringify(r.json));
    const taskId = r.json.task.id;
    let task = await pollDownload(token, taskId, t => t && t.state === 'completed');
    check('download task completed', task?.state === 'completed' && task?.phase === 'completed' && task?.bytes === dlBody.length &&
      task?.total === dlBody.length && task?.extractedBytes === dlBody.length && task?.entries === 1 && task?.checked === 1 &&
      task?.current === 'download.bin' && task?.errorCode === '' && task?.cleanupPending === false &&
      task?.files?.[0]?.path === '@IPDB/download.bin' && task?.files?.[0]?.entryPath === 'download.bin' &&
      task?.files?.[0]?.size === dlBody.length && task?.files?.[0]?.sha256 === sha256(dlBody) && task?.files?.[0]?.supportTypes === 3, JSON.stringify(task));
    r = await api('GET', '/api/ipdb/avalidDBFiles?key=missing', { token });
    check('downloaded file in avalidDBFiles', r.json?.list?.includes('@IPDB/download.bin'), JSON.stringify(r.json));
    // duplicate requestId returns same task
    r = await api('POST', '/api/ipdb/download-tasks', { token, body: { url: `http://127.0.0.1:${FILE_PORT}/dl/download.bin`, format: 'ip2location', filename: '', originalFilename: true, requestId: reqId } });
    check('download task duplicate requestId', r.json?.ret === 0 && r.json?.task?.id === taskId, JSON.stringify(r.json));
    // collision
    r = await api('POST', '/api/ipdb/download-tasks', { token, body: { url: `http://127.0.0.1:${FILE_PORT}/dl/download.bin`, format: 'ip2location', filename: '', originalFilename: true, requestId: 'req-collision-1' } });
    const collTaskId = r.json?.task?.id;
    const collTask = await pollDownload(token, collTaskId, t => t && t.state === 'completed');
    check('download collision renamed', collTask?.files?.[0]?.path === '@IPDB/download (1).bin' && collTask?.files?.[0]?.entryPath === 'download (1).bin', JSON.stringify(collTask));
    // 404 failure
    r = await api('POST', '/api/ipdb/download-tasks', { token, body: { url: `http://127.0.0.1:${FILE_PORT}/dl/404.bin`, format: 'ip2location', filename: 'notfound.bin', requestId: 'req-404' } });
    const failId = r.json?.task?.id;
    const failTask = await pollDownload(token, failId, t => t && t.state === 'failed');
    check('download task failure', failTask?.state === 'failed' && failTask?.phase === 'failed' && failTask?.errorCode !== '', JSON.stringify(failTask));
    // slow cancel
    r = await api('POST', '/api/ipdb/download-tasks', { token, body: { url: `http://127.0.0.1:${FILE_PORT}/dl/slow.bin`, format: 'ip2location', filename: 'slow.bin', requestId: 'req-slow' } });
    const slowId = r.json?.task?.id;
    const slowRunning = await pollDownload(token, slowId, t => t && t.phase === 'downloading' && t.bytes > 0);
    check('slow task downloading', slowRunning?.phase === 'downloading' && slowRunning?.bytes > 0, JSON.stringify(slowRunning));
    r = await api('POST', `/api/ipdb/download-tasks/${slowId}/cancel`, { token });
    check('cancel running task ret0', r.json?.ret === 0, JSON.stringify(r.json));
    const slowCancelled = await pollDownload(token, slowId, t => t && t.state === 'cancelled');
    check('slow task cancelled', slowCancelled?.state === 'cancelled' && slowCancelled?.phase === 'cancelled', JSON.stringify(slowCancelled));
    r = await api('POST', `/api/ipdb/download-tasks/${slowId}/cancel`, { token });
    check('cancel cancelled task ret0', r.json?.ret === 0, JSON.stringify(r.json));
    r = await api('POST', '/api/ipdb/download-tasks/doesnotexist/cancel', { token });
    check('cancel missing task', r.json?.ret === 1 && r.json?.code === 'task_not_found', JSON.stringify(r.json));
    r = await api('DELETE', '/api/ipdb/download-tasks/doesnotexist', { token });
    check('delete missing task', r.json?.ret === 1 && r.json?.code === 'task_not_found', JSON.stringify(r.json));
    // WS stream: get ticket, connect, snapshot then update on new task
    r = await api('POST', '/api/temp-access-tickets', { token, body: { method: 'GET', path: '/api/ipdb/download-tasks/stream', ttlSeconds: 60 } });
    check('temp ticket for stream', r.json?.ret === 0 && typeof r.json?.ticket === 'string' && r.json?.ticketParam === 'Lucky-Temp-Access-Ticket', JSON.stringify(r.json));
    const ticket = r.json.ticket;
    const wsUrl = `ws://127.0.0.1:${HTTP_PORT}/api/ipdb/download-tasks/stream?Lucky-Temp-Access-Ticket=${encodeURIComponent(ticket)}`;
    const wsMsgs = [];
    const ws = new WebSocket(wsUrl);
    const wsOpened = new Promise((resolve, reject) => {
      const to = setTimeout(() => reject(new Error('ws open timeout')), 3000);
      ws.onopen = () => { clearTimeout(to); resolve(); };
      ws.onerror = e => { clearTimeout(to); reject(new Error('ws error ' + (e?.message || ''))); };
    });
    ws.onmessage = ev => { try { wsMsgs.push(JSON.parse(ev.data)); } catch {} };
    let wsOk = false;
    try {
      await wsOpened;
      for (let i = 0; i < 40 && wsMsgs.length === 0; i++) await sleep(40);
      wsOk = wsMsgs[0]?.type === 'snapshot' && Array.isArray(wsMsgs[0]?.tasks);
      r = await api('POST', '/api/ipdb/download-tasks', { token, body: { url: `http://127.0.0.1:${FILE_PORT}/dl/download.bin`, format: 'ip2location', filename: 'ws.bin', requestId: 'req-ws' } });
      for (let i = 0; i < 60 && !wsMsgs.some(m => m.type === 'update'); i++) await sleep(50);
      wsOk = wsOk && wsMsgs.some(m => m.type === 'update' && Array.isArray(m.tasks) && Array.isArray(m.removed));
    } catch (e) {
      console.log('ws test error', e?.message || e);
    }
    check('download stream ws snapshot + update', wsOk, JSON.stringify(wsMsgs.map(m => m.type)));
    try { ws.close(); } catch {}
    await sleep(80);
    // delete single completed task
    r = await api('DELETE', '/api/ipdb/download-tasks/' + taskId, { token });
    check('delete single task', r.json?.ret === 0 && Array.isArray(r.json?.removed) && r.json.removed[0] === taskId, JSON.stringify(r.json));
    // create running slow task to test delete-all skips
    r = await api('POST', '/api/ipdb/download-tasks', { token, body: { url: `http://127.0.0.1:${FILE_PORT}/dl/slow.bin`, format: 'ip2location', filename: 'slow2.bin', requestId: 'req-slow2' } });
    const slow2 = r.json?.task?.id;
    await pollDownload(token, slow2, t => t && t.phase === 'downloading');
    r = await api('DELETE', '/api/ipdb/download-tasks', { token });
    check('delete all skips active', r.json?.ret === 0 && Array.isArray(r.json?.removed) && r.json.removed.length >= 2 && r.json?.skipped === 1, JSON.stringify(r.json));
    await api('POST', `/api/ipdb/download-tasks/${slow2}/cancel`, { token });
    r = await api('GET', '/api/ipdb/download-tasks', { token });
    check('remaining task is slow2', r.json?.tasks?.length === 1 && r.json?.tasks?.[0]?.id === slow2, JSON.stringify(r.json));
    r = await api('DELETE', '/api/ipdb/download-tasks', { token });
    check('delete all removes finished slow2', r.json?.skipped === 0 && r.json?.removed?.includes(slow2), JSON.stringify(r.json));
    // stream no ticket / bad ticket
    r = await api('GET', '/api/ipdb/download-tasks/stream', {});
    check('stream no ticket', r.json?.ret === -1 && r.json?.msg === 'login invalid', r.text.slice(0, 200));
    r = await api('GET', '/api/ipdb/download-tasks/stream?Lucky-Temp-Access-Ticket=bad', {});
    check('stream bad ticket 401', r.status === 401 && r.text === 'invalid ticket', r.status + ' ' + r.text.slice(0, 80));
  }

  // ---- item delete + dbfile ----
  {
    let r = await api('DELETE', '/api/ipdb/dbfile?key=missing&file=' + encodeURIComponent('x'), { token });
    check('dbfile missing key NoFilesToDelete', r.json?.ret === 1 && r.json?.msg === 'NoFilesToDelete x', JSON.stringify(r.json));
    r = await api('DELETE', '/api/ipdb/dbfile?key=' + itemAKey + '&file=' + encodeURIComponent('@IPDB/bin.dat'), { token });
    check('dbfile file in use', r.json?.ret === 1 && r.json?.msg === 'FileInUse' && Array.isArray(r.json?.references) &&
      r.json.references.some(x => x.key === itemAKey && x.remark === 'ItemA2' && x.enabled === true && x.kind === 'current') &&
      r.json.references.some(x => x.key === itemDKey), JSON.stringify(r.json));
    r = await api('DELETE', '/api/ipdb/dbfile?key=' + itemAKey + '&file=' + encodeURIComponent('@IPDB/bad.txt') + '&deleteRetained=true', { token });
    check('dbfile unreferenced delete', r.json?.ret === 0, JSON.stringify(r.json));
    r = await api('GET', '/api/ipdb/avalidDBFiles?key=missing', { token });
    check('dbfile removed from listing', !r.json?.list?.includes('@IPDB/bad.txt'), JSON.stringify(r.json));
    r = await api('DELETE', '/api/ipdb/item?key=missing', { token });
    check('delete missing item', r.json?.ret === 1 && r.json?.msg === 'ItemNotFoundForKey missing', JSON.stringify(r.json));
    // delete itemD with external? managed file referenced by A too -> deleteFile true deletes bin.dat; test external path not managed on separate item
    r = await api('DELETE', '/api/ipdb/item?key=' + itemDKey, { token });
    check('delete itemD', r.json?.ret === 0, JSON.stringify(r.json));
    r = await api('POST', '/api/ipdb/item', { token, body: { Remark: 'ExtItem', Enable: true, Format: 'ip2location', FilePath: path.join(tmpRoot, 'ext.dat'), SupportTypes: 1 } });
    const extKey = r.json?.key;
    const extPath = path.join(tmpRoot, 'ext.dat');
    fs.writeFileSync(extPath, randomBin(512, 21));
    r = await api('POST', '/api/ipdb/item', { token, body: { Remark: 'ExtItem2', Enable: true, Format: 'ip2location', FilePath: extPath, SupportTypes: 1 } });
    check('create external item', r.json?.ret === 0, JSON.stringify(r.json));
    const extKey2 = r.json.key;
    r = await api('DELETE', '/api/ipdb/item?key=' + extKey2 + '&deleteFile=true', { token });
    check('delete external item fileDeleteError', r.json?.ret === 0 && r.json?.fileDeleteError === 'NoFilesToDelete ' + extPath && fs.existsSync(extPath), JSON.stringify(r.json));
    // cleanup unused upload files except ones items use (bin.dat used by A/C)
    for (const name of ['bad.txt', 'empty.xdb', 'ver.xdb', 'tiny.mmdb', 'geo.dat', 'qq.dat', 'ipip.dat', 'lk.dat', 'cz.dat', 'zx.dat']) {
      try { fs.unlinkSync(path.join(dataDir, 'ipdb', name)); } catch {}
    }
  }

  // ---- persistence across restart ----
  {
    await api('DELETE', '/api/ipdb/item?key=' + itemCKey, { token });
    await stop();
    await start();
    token = await login();
    let r = await api('GET', '/api/ipdb/configure', { token });
    check('configure persisted', r.json?.customIPDBPath === customDir, JSON.stringify(r.json));
    r = await api('GET', '/api/ipdb/items', { token });
    const list = r.json?.list || [];
    const itB = list.find(x => x.Key === itemBKey);
    const itA = list.find(x => x.Key === itemAKey);
    check('items persisted after restart', list.length === 2 && itB?.Remark === 'ItemB' && itB?.Ready === true && itB?.UpdateSourceConfigured === true &&
      itA?.Remark === 'ItemA2', JSON.stringify(list));
    r = await api('GET', '/api/ipdb/update-source/' + itemBKey, { token });
    check('update-source persisted after restart', r.json?.ret === 0 && r.json?.state?.options?.url?.includes('/db-new.bin') &&
      r.json?.state?.options?.testIPs?.length === 2 && r.json?.state?.revision === itemBRevision, JSON.stringify(r.json));
    r = await api('GET', '/api/ipdb/update-policy/' + itemBKey, { token });
    check('update-policy persisted after restart', r.json?.state?.policy?.naming === 'original' && r.json?.state?.policy?.retention === 'previous' &&
      typeof r.json?.state?.currentPath === 'string' && r.json.state.currentPath.startsWith('@IPDB/'), JSON.stringify(r.json));
    r = await api('GET', '/api/ipdb/query?ip=8.8.8.8', { token });
    check('query persisted db after restart', r.json?.ret === 0 && r.json?.result?.length === 1, JSON.stringify(r.json));
    // cleanup items (deleteFile false to keep files)
    for (const k of [itemAKey, itemBKey]) await api('DELETE', '/api/ipdb/item?key=' + k, { token });
    r = await api('GET', '/api/ipdb/items', { token });
    check('cleanup items empty', r.json?.ret === 0 && r.json?.list === null, JSON.stringify(r.json));
    await api('PUT', '/api/ipdb/configure', { token, body: { customIPDBPath: '' } });
  }
} catch (e) {
  failed++;
  failures.push('EXCEPTION: ' + (e?.stack || e));
  console.log('EXCEPTION', e?.stack || e);
} finally {
  try { fileServer.close(); } catch {}
  await stop();
}
console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { console.log('Failures:\n' + failures.join('\n')); process.exit(1); }
process.exit(0);
