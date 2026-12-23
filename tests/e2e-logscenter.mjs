// Dedicated Rust LogsCenter (T7) E2E: config/state persistence, real NDJSON
// segment storage, module/cron log ingestion, query/export, retention/cleanup,
// backup/import, storage operations, live reload and restart.
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';

const ROOT = path.resolve(import.meta.dirname, '..');
const BIN = process.env.LUCKY_BIN || path.join(ROOT, 'target/release/lucky-rs');
const WEB = process.env.LUCKY_WEB_DIR || path.join(ROOT, 'web');
const HTTP_PORT = Number(process.env.E2E_PORT || 19461);
const HTTPS_PORT = Number(process.env.E2E_HTTPS_PORT || 19462);
const ADMIN_PASSWORD = process.env.LUCKY_ADMIN_PASSWORD || 'logscenter-e2e-pass';
const BASE = `http://127.0.0.1:${HTTP_PORT}`;
const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'restored-go-logscenter-e2e-'));
const dataDir = path.join(tmpRoot, 'data');

let passed = 0, failed = 0, proc = null, serverLog = '';
const failures = [];
function check(name, cond, extra = '') {
  if (cond) { passed++; console.log(`  ok  ${name}`); }
  else { failed++; failures.push(`${name}${extra ? ': ' + extra : ''}`); console.log(`FAIL  ${name}${extra ? ': ' + extra : ''}`); }
}
const sleep = ms => new Promise(r => setTimeout(r, ms));

function startServer() {
  return new Promise((resolve, reject) => {
    const env = {
      ...process.env,
      LUCKY_LISTEN: `127.0.0.1:${HTTP_PORT}`,
      LUCKY_TLS: '0',
      LUCKY_DATA_DIR: dataDir,
      LUCKY_WEB_DIR: WEB,
      LUCKY_ADMIN_PASSWORD: ADMIN_PASSWORD,
      RUST_LOG: 'error',
    };
    proc = spawn(BIN, [], { cwd: ROOT, env, stdio: ['ignore', 'pipe', 'pipe'] });
    proc.stdout.on('data', d => { serverLog += d.toString(); });
    proc.stderr.on('data', d => { serverLog += d.toString(); });
    proc.once('exit', (code, sig) => {
      if (proc && code && code !== 0) reject(new Error(`server exited ${code}/${sig}: ${serverLog}`));
    });
    (async () => {
      const start = Date.now();
      while (Date.now() - start < 20000) {
        try {
          const r = await fetch(BASE + '/LoginPageConfig');
          if (r.ok) return resolve();
        } catch {}
        await sleep(120);
      }
      reject(new Error('server did not start: ' + serverLog));
    })();
  });
}
async function stopServer() {
  if (!proc) return;
  const p = proc; proc = null;
  try { p.kill('SIGKILL'); } catch {}
  await new Promise(r => { if (p.exitCode !== null || p.signalCode) return r(); p.once('exit', r); setTimeout(r, 1000); });
}
async function req(method, p, { token, headers = {}, body, rawBody } = {}) {
  const h = { ...headers };
  if (token) h['Lucky-Admin-Token'] = token;
  let b;
  if (rawBody !== undefined) b = rawBody;
  else if (body !== undefined) { h['Content-Type'] = 'application/json'; b = JSON.stringify(body); }
  const r = await fetch(BASE + p, { method, headers: h, body: b });
  const buf = Buffer.from(await r.arrayBuffer());
  const text = buf.toString('utf8');
  let json = null; try { json = JSON.parse(text); } catch {}
  return { status: r.status, headers: r.headers, contentType: r.headers.get('content-type') || '', text, json, buf };
}
async function login(account = 'lucky', password = ADMIN_PASSWORD) {
  let last = '';
  for (let attempt = 0; attempt < 20; attempt++) {
    const sess = crypto.randomBytes(32).toString('hex');
    const chR = await req('GET', '/api/login/challenge', { headers: { 'Lucky-Login-Session': sess } });
    if (chR.status === 429) { await sleep(600); continue; }
    const ch = chR.json;
    if (!ch || !ch.publicKey) { last = chR.text; await sleep(150); continue; }
    const payload = JSON.stringify({ account, password, challengeId: ch.challengeId, nonce: ch.nonce, twoFA: '' });
    const cipherText = crypto.publicEncrypt({ key: ch.publicKey, padding: crypto.constants.RSA_PKCS1_PADDING }, Buffer.from(payload)).toString('base64');
    const r = await req('POST', '/api/login', { headers: { 'Lucky-Login-Session': sess }, body: { challengeId: ch.challengeId, cipherText } });
    if (r.json?.ret === 0 && typeof r.json?.token === 'string') return r.json.token;
    last = r.text;
    await sleep(150);
  }
  throw new Error('login failed: ' + last);
}
function decryptLkcf(buf) {
  const payloadLen = buf.readUInt32BE(8);
  const payload = buf.subarray(24, 24 + payloadLen);
  const key = payload.subarray(0, 32), nonce = payload.subarray(32, 44), ct = payload.subarray(44);
  const d = crypto.createDecipheriv('aes-256-gcm', key, nonce);
  d.setAuthTag(ct.subarray(ct.length - 16));
  const body = Buffer.concat([d.update(ct.subarray(0, ct.length - 16)), d.final()]);
  if (buf[6] & 1) return JSON.parse(zlib.zstdDecompressSync(body).toString('utf8'));
  return JSON.parse(body.toString('utf8'));
}
function crc16x(buf) {
  let crc = 0;
  for (const b of buf) {
    crc ^= b << 8;
    for (let i = 0; i < 8; i++) crc = (crc & 0x8000) ? ((crc << 1) ^ 0x1021) & 0xffff : (crc << 1) & 0xffff;
  }
  return crc & 0xffff;
}
function encryptLkcf(obj) {
  const plain = Buffer.from(JSON.stringify(obj));
  const key = crypto.randomBytes(32), nonce = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', key, nonce);
  const ct = Buffer.concat([c.update(plain), c.final(), c.getAuthTag()]);
  const payload = Buffer.concat([key, nonce, ct]);
  const header = Buffer.alloc(24);
  Buffer.from('LKCF').copy(header, 0);
  header[4] = 2; header[5] = 1; header[6] = 0; header[7] = 0;
  header.writeUInt32BE(payload.length, 8); header.writeUInt32BE(plain.length, 12);
  header.writeUInt16BE(crc16x(header.subarray(0, 16)), 16);
  header.writeUInt32BE(crc32(payload), 18);
  const out = Buffer.concat([header, payload]);
  const backup = Buffer.alloc(256); out.copy(backup, 0, 0, Math.min(out.length, 256));
  return Buffer.concat([out, backup]);
}
function walk(dir, out = []) {
  if (!fs.existsSync(dir)) return out;
  for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
    const fp = path.join(dir, ent.name);
    if (ent.isDirectory()) walk(fp, out);
    else if (ent.isFile()) out.push(fp);
  }
  return out;
}
function readJsonFile(p) { return JSON.parse(fs.readFileSync(p, 'utf8')); }
function ndjsonLines(text) { return text.split('\n').filter(x => x.trim().length > 0).map(x => JSON.parse(x)); }
function recordLine(seq, tsNs, msg) {
  return `{"seq":${seq},"ts":${tsNs},"stream":"lucky","module":"luckyweb","level":"info","msg":${JSON.stringify(msg)}}\n`;
}

// Minimal ZIP store writer + central-directory reader (supports store/deflate).
const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    t[n] = c >>> 0;
  }
  return t;
})();
function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}
function makeZip(entries) {
  const localChunks = [], centralChunks = [];
  let offset = 0;
  for (const [name, content] of entries) {
    const nameBuf = Buffer.from(name, 'utf8');
    const data = Buffer.isBuffer(content) ? content : Buffer.from(String(content), 'utf8');
    const crc = crc32(data);
    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0); lh.writeUInt16LE(20, 4); lh.writeUInt16LE(0, 6); lh.writeUInt16LE(0, 8);
    lh.writeUInt16LE(0, 10); lh.writeUInt16LE(0, 12); lh.writeUInt32LE(crc, 14);
    lh.writeUInt32LE(data.length, 18); lh.writeUInt32LE(data.length, 22);
    lh.writeUInt16LE(nameBuf.length, 26); lh.writeUInt16LE(0, 28);
    localChunks.push(lh, nameBuf, data);
    const ch = Buffer.alloc(46);
    ch.writeUInt32LE(0x02014b50, 0); ch.writeUInt16LE(20, 4); ch.writeUInt16LE(20, 6);
    ch.writeUInt16LE(0, 8); ch.writeUInt16LE(0, 10); ch.writeUInt16LE(0, 12); ch.writeUInt16LE(0, 14);
    ch.writeUInt32LE(crc, 16); ch.writeUInt32LE(data.length, 20); ch.writeUInt32LE(data.length, 24);
    ch.writeUInt16LE(nameBuf.length, 28); ch.writeUInt16LE(0, 30); ch.writeUInt16LE(0, 32);
    ch.writeUInt16LE(0, 34); ch.writeUInt16LE(0, 36); ch.writeUInt32LE(0, 38); ch.writeUInt32LE(offset, 42);
    centralChunks.push(ch, nameBuf);
    offset += 30 + nameBuf.length + data.length;
  }
  const central = Buffer.concat(centralChunks);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0); eocd.writeUInt16LE(0, 4); eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8); eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(central.length, 12); eocd.writeUInt32LE(offset, 16); eocd.writeUInt16LE(0, 20);
  return Buffer.concat([...localChunks, central, eocd]);
}
function readZip(buf) {
  let eocd = -1;
  for (let i = buf.length - 22; i >= Math.max(0, buf.length - 65557); i--) {
    if (buf.readUInt32LE(i) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd < 0) throw new Error('zip eocd not found');
  const count = buf.readUInt16LE(eocd + 10);
  let p = buf.readUInt32LE(eocd + 16);
  const entries = new Map();
  for (let i = 0; i < count; i++) {
    if (buf.readUInt32LE(p) !== 0x02014b50) throw new Error('bad central header');
    const method = buf.readUInt16LE(p + 10);
    const compSize = buf.readUInt32LE(p + 20);
    const nameLen = buf.readUInt16LE(p + 28);
    const extraLen = buf.readUInt16LE(p + 30);
    const commentLen = buf.readUInt16LE(p + 32);
    const lho = buf.readUInt32LE(p + 42);
    const name = buf.subarray(p + 46, p + 46 + nameLen).toString('utf8');
    const lNameLen = buf.readUInt16LE(lho + 26);
    const lExtraLen = buf.readUInt16LE(lho + 28);
    const dataStart = lho + 30 + lNameLen + lExtraLen;
    const raw = buf.subarray(dataStart, dataStart + compSize);
    let data;
    if (method === 0) data = Buffer.from(raw);
    else if (method === 8) data = zlib.inflateRawSync(raw);
    else throw new Error('unsupported zip method ' + method);
    entries.set(name, data);
    p += 46 + nameLen + extraLen + commentLen;
  }
  return { entries, names: [...entries.keys()] };
}

async function main() {
  await startServer();
  let token = await login();
  check('server starts and lucky admin token obtained', typeof token === 'string' && token.length > 50);

  // ---- A. Legacy integration + baseline stats/config/streams ----
  let r = await req('GET', '/api/logs', { token });
  check('legacy /api/logs preserved with entries', r.status === 200 && r.json?.ret === 0 && Array.isArray(r.json?.logs) && r.json.logs.length > 0 && r.json.logsCount > 0, r.text.slice(0, 120));
  check('legacy /api/logs entry fields preserved', r.json.logs.some(e => typeof e.timestamp === 'string' && typeof e.log === 'string' && typeof e.time === 'string'));
  r = await req('GET', '/api/logscenter/stats', { token });
  const stats0 = r.json?.stats;
  check('stats baseline shape and ret 0', r.status === 200 && r.json?.ret === 0 && stats0 && Array.isArray(stats0.locations));
  check('stats baseline 20 builtin active streams', stats0?.streamsTotal === 20 && stats0?.streamsOrphan === 0 && stats0?.streamsLocalEnabled === 0, JSON.stringify(stats0));
  check('stats baseline memory records captured from in-process logs', stats0?.memoryRecords > 0);
  check('stats baseline default paused location', stats0?.locations?.length === 1 && stats0.locations[0].key === 'default' && stats0.locations[0].enabled === false && stats0.locations[0].health === 'paused');
  check('stats baseline associations empty object', r.json?.associations && typeof r.json.associations === 'object');

  r = await req('GET', '/api/logscenter/config', { token });
  const cfg0 = r.json?.config;
  check('config GET full default shape', r.status === 200 && r.json?.ret === 0 && r.json?.locationQuerySupported === true && cfg0?.ConfigVersion === 1 && cfg0?.TimeZone === 'local');
  check('config default memory fields', cfg0?.Memory?.Enabled === true && cfg0.Memory.DefaultMaxEntries === 256 && cfg0.Memory.MaxMessageBytes === 8192 && cfg0.Memory.MaxFieldsBytes === 16384 && cfg0.Memory.MaxLineBytes === 32768);
  check('config default local fields', cfg0?.Local?.Enabled === true && cfg0.Local.DefaultLocation === 'default' && cfg0.Local.Locations?.length === 1 && cfg0.Local.Locations[0].Key === 'default' && cfg0.Local.Locations[0].Enabled === false);
  check('config default query fields', cfg0?.Query?.MaxQueryLimit === 1000 && cfg0.Query.DefaultRecentLimit === 100 && cfg0.Query.MaxScanFiles === 200 && cfg0.Query.KeywordMaxLength === 128 && cfg0.Query.IncludeArchiveInQuery === true);
  check('config default export fields', cfg0?.Export?.MaxExportRangeDays === 31 && cfg0.Export.MaxExportRecords === 200000 && cfg0.Export.MaxExportSizeMB === 256 && cfg0.Export.MaxConcurrentExports === 2);
  check('config default archive/remote fields', cfg0?.Archive?.Enabled === false && cfg0.Archive.CompressAfterDays === 7 && cfg0.Archive.DefaultRetentionDays === 90 && cfg0.Archive.ExternalEnabled === false && cfg0.Remote?.Enabled === false && cfg0.Remote.Type === 'loki');

  // Config validation errors.
  r = await req('PUT', '/api/logscenter/config', { token, body: {} });
  check('config PUT empty object ret 1 prefix', r.json?.ret === 1 && r.json.msg?.startsWith('日志配置请求结构无效，请直接提交完整配置对象，不要外包 config：'));
  r = await req('PUT', '/api/logscenter/config', { token, body: { config: cfg0 } });
  check('config PUT wrapped config rejected ret 1', r.json?.ret === 1 && r.json.msg?.includes('unknown field "config"'));
  let bad = JSON.parse(JSON.stringify(cfg0)); bad.Local.Enabled = true; bad.Local.Locations = [];
  r = await req('PUT', '/api/logscenter/config', { token, body: bad });
  check('config PUT empty locations when enabled ret 1', r.json?.ret === 1 && r.json.msg?.includes('Local.Locations must not be empty when local logging is enabled'));
  bad = JSON.parse(JSON.stringify(cfg0)); bad.Local.DefaultLocation = 'nope';
  r = await req('PUT', '/api/logscenter/config', { token, body: bad });
  check('config PUT missing default location ret 2', r.json?.ret === 2 && r.json.msg === '默认保存位置 nope 不存在');
  bad = JSON.parse(JSON.stringify(cfg0)); bad.Local.Locations[0].Root = '/';
  r = await req('PUT', '/api/logscenter/config', { token, body: bad });
  check('config PUT filesystem root rejected ret 2', r.json?.ret === 2 && r.json.msg === '日志保存目录 / 不能是文件系统根目录');
  bad = JSON.parse(JSON.stringify(cfg0)); bad.Local.Locations[0].Root = '';
  r = await req('PUT', '/api/logscenter/config', { token, body: bad });
  check('config PUT empty location root rejected ret 2', r.json?.ret === 2 && r.json.msg === '保存位置 default 的目录不能为空');
  bad = JSON.parse(JSON.stringify(cfg0)); bad.Local.Locations[0].MaxTotalSizeMB = 1;
  r = await req('PUT', '/api/logscenter/config', { token, body: bad });
  check('config PUT MaxTotalSizeMB < 16 ret 2', r.json?.ret === 2 && r.json.msg === 'location default MaxTotalSizeMB 必须大于或等于 16');
  bad = JSON.parse(JSON.stringify(cfg0)); bad.Local.Locations[0].MaxTotalSizeMB = 16; bad.Local.Locations[0].MaxFileSizeMB = 32;
  r = await req('PUT', '/api/logscenter/config', { token, body: bad });
  check('config PUT MaxTotalSizeMB < MaxFileSizeMB ret 2', r.json?.ret === 2 && r.json.msg === 'location default MaxTotalSizeMB 必须大于或等于 MaxFileSizeMB');
  const cfg1 = JSON.parse(JSON.stringify(cfg0));
  cfg1.Query.MaxQueryLimit = 500; cfg1.Export.MaxExportRecords = 1000; cfg1.Memory.MaxMessageBytes = 16384;
  cfg1.Local.RetentionCheckIntervalHours = 7; cfg1.Archive.UploadRetryMax = 4;
  r = await req('PUT', '/api/logscenter/config', { token, body: cfg1 });
  check('config PUT valid full object ret 0', r.json?.ret === 0, r.text);
  r = await req('GET', '/api/logscenter/config', { token });
  check('config PUT changes persisted in GET', r.json?.config?.Query?.MaxQueryLimit === 500 && r.json.config.Export.MaxExportRecords === 1000 && r.json.config.Memory.MaxMessageBytes === 16384 && r.json.config.Local.RetentionCheckIntervalHours === 7 && r.json.config.Archive.UploadRetryMax === 4);

  // Streams baseline.
  r = await req('GET', '/api/logscenter/streams', { token });
  check('streams list baseline total 20 pageSize 20', r.json?.ret === 0 && r.json.total === 20 && r.json.items?.length === 20 && r.json.page === 1 && r.json.pageSize === 20 && r.json.hasMore === false);
  const allStreamNames = new Set((r.json.items || []).map(x => x.stream));
  check('streams list contains builtin streams', allStreamNames.has('lucky') && allStreamNames.has('operation.audit') && allStreamNames.has('wol_module') && allStreamNames.has('cron_module'));
  r = await req('GET', '/api/logscenter/streams?pageSize=5&page=1', { token });
  check('streams pagination page 1', r.json?.items?.length === 5 && r.json.hasMore === true && r.json.total === 20 && r.json.pageSize === 5);
  const page1Streams = r.json.items.map(x => x.stream);
  r = await req('GET', '/api/logscenter/streams?pageSize=5&page=4', { token });
  check('streams pagination page 4 last page', r.json?.items?.length === 5 && r.json.hasMore === false && r.json.page === 4);
  check('streams pagination pages disjoint', r.json.items.every(x => !page1Streams.includes(x.stream)));
  r = await req('GET', '/api/logscenter/streams?pageSize=5&page=5', { token });
  check('streams pagination beyond end empty', r.json?.items?.length === 0 && r.json.total === 20 && r.json.hasMore === false);
  r = await req('GET', '/api/logscenter/streams?module=cron', { token });
  check('streams filter by module', r.json?.total === 1 && r.json.items[0]?.stream === 'cron_module');
  r = await req('GET', '/api/logscenter/streams?keyword=lucky', { token });
  check('streams filter by keyword', r.json?.total >= 1 && r.json.items.some(x => x.stream === 'lucky'));
  r = await req('GET', '/api/logscenter/streams?status=active', { token });
  check('streams filter active', r.json?.total === 20 && r.json.items.every(x => x.status === 'active'));
  r = await req('GET', '/api/logscenter/streams?status=orphan', { token });
  check('streams filter orphan baseline empty', r.json?.total === 0 && r.json.items?.length === 0);
  r = await req('GET', '/api/logscenter/storage?pageSize=50', { token });
  check('storage baseline lists 20 active items', r.json?.ret === 0 && r.json.total === 20 && r.json.items?.length === 20 && r.json.pageSize === 50);
  const cronItem = r.json.items.find(x => x.stream === 'cron_module');
  const luckyStorage0 = r.json.items.find(x => x.stream === 'lucky');
  check('storage non-local item writeState off and locations null', cronItem?.writeState === 'off' && cronItem?.localEnabled === false && cronItem?.locations === null && cronItem?.dataBytes === 0);
  check('storage non-local item owner shape', cronItem?.owner?.state === 'active' && cronItem.owner.module === 'cron' && cronItem.owner.canNavigate === false);
  check('storage lucky item baseline owner module_missing', luckyStorage0?.stream === 'lucky' && luckyStorage0?.owner?.state === 'module_missing' && luckyStorage0?.canViewLogs === true);
  r = await req('GET', '/api/logscenter/storage/jobs', { token });
  check('storage jobs baseline empty list', r.json?.ret === 0 && Array.isArray(r.json?.items) && r.json.items.length === 0);

  r = await req('GET', '/api/logscenter/stream?stream=lucky', { token });
  const lucky0 = r.json?.stream;
  check('stream lucky baseline descriptor', r.json?.ret === 0 && lucky0?.module === 'luckyweb' && lucky0?.type === 'service' && lucky0?.displayName === 'lucky' && lucky0?.ownerKey === 'lucky' && lucky0?.localEnabled === false && lucky0?.memoryMaxEntries === 1024 && lucky0?.status === 'active');
  r = await req('GET', '/api/logscenter/stream?stream=no_such_stream', { token });
  check('stream GET unknown returns ret 1', r.json?.ret === 1 && r.json.msg === '日志流不存在');
  r = await req('PUT', '/api/logscenter/stream/settings', { token, body: {} });
  check('stream settings empty object no-op ret 0', r.json?.ret === 0);

  // ---- B. Location validation and CRUD ----
  r = await req('GET', '/api/logscenter/locations', { token });
  check('locations GET baseline path context', r.json?.ret === 0 && r.json.defaultLocation === 'default' && r.json.list?.length === 1 && r.json.pathContext?.basePath === dataDir && r.json.pathContext?.isRelative === true && r.json.pathContext?.resolvedPath === path.join(dataDir, 'logs') && r.json.sealedCompressionSupported === true);
  r = await req('POST', '/api/logscenter/locations', { token, body: {} });
  check('location create empty name ret 2', r.json?.ret === 2 && r.json.msg === '保存位置名称不能为空');
  r = await req('POST', '/api/logscenter/locations', { token, body: { Name: 'NoRoot' } });
  check('location create missing root ret 2 generated key', r.json?.ret === 2 && /^保存位置 [A-Za-z0-9]{16} 的目录不能为空$/.test(r.json.msg || ''), r.text);
  r = await req('POST', '/api/logscenter/locations', { token, body: { Name: 'BadKey', Key: 'bad key!', Root: path.join(dataDir, 'bk') } });
  check('location create invalid key ret 2', r.json?.ret === 2 && r.json.msg?.includes('仅支持字母、数字、下划线、点和短横线'));
  r = await req('POST', '/api/logscenter/locations', { token, body: { Name: 'Default', Key: 'dupname', Root: path.join(dataDir, 'dn') } });
  check('location create duplicate name ret 6', r.json?.ret === 6 && r.json.msg === '保存位置名称 Default 已存在');
  r = await req('POST', '/api/logscenter/locations', { token, body: { Name: 'X', Key: 'default', Root: path.join(dataDir, 'dk') } });
  check('location create duplicate key ret 3', r.json?.ret === 3 && r.json.msg === '保存位置 Key default 已存在');
  r = await req('POST', '/api/logscenter/locations', { token, body: { Name: 'Same', Key: 'same', Root: 'logs' } });
  check('location create same root ret 4', r.json?.ret === 4 && r.json.msg === '保存目录已被 default 使用');
  r = await req('POST', '/api/logscenter/locations', { token, body: { Name: 'Nest', Key: 'nest', Root: 'logs/sub' } });
  check('location create nested root ret 4', r.json?.ret === 4 && r.json.msg === '保存目录不能与 default 相互嵌套');
  r = await req('POST', '/api/logscenter/locations', { token, body: { Name: 'Tiny', Key: 'tiny', Root: path.join(dataDir, 'tiny'), MaxTotalSizeMB: 8 } });
  check('location create capacity < 16 ret 2', r.json?.ret === 2 && r.json.msg === '保存位置总容量至少为 16 MB，且不能小于单文件大小');
  r = await req('POST', '/api/logscenter/locations', { token, body: { Name: 'Tiny2', Key: 'tiny2', Root: path.join(dataDir, 'tiny2'), MaxTotalSizeMB: 16, MaxFileSizeMB: 32 } });
  check('location create capacity < file size ret 2', r.json?.ret === 2 && r.json.msg?.includes('总容量至少为 16 MB'));
  r = await req('POST', '/api/logscenter/locations', { token, body: { Name: 'QBad', Key: 'qbad', Root: path.join(dataDir, 'qbad'), MaxQueueRecords: 100, MaxQueueRecordsPerStream: 1000 } });
  check('location create queue records range ret 5', r.json?.ret === 5 && r.json.msg?.includes('MaxQueueRecordsPerStream 必须在 1 到 MaxQueueRecords 之间'));
  r = await req('POST', '/api/logscenter/locations', { token, body: { Name: 'QBad2', Key: 'qbad2', Root: path.join(dataDir, 'qbad2'), MaxQueueBytesMB: 2, MaxQueueBytesPerStreamMB: 8 } });
  check('location create queue bytes range ret 5', r.json?.ret === 5 && r.json.msg?.includes('MaxQueueBytesPerStreamMB 必须在 1 到 MaxQueueBytesMB 之间'));
  r = await req('POST', '/api/logscenter/locations', { token, body: { Name: 'BadComp', Key: 'badcomp', Root: path.join(dataDir, 'badcomp'), SealedSegmentCompression: 'bogus' } });
  check('location create invalid compression ret 2', r.json?.ret === 2);
  r = await req('POST', '/api/logscenter/locations', { token, body: { Name: 'FsRoot', Key: 'fsroot', Root: '/' } });
  check('location create filesystem root ret 4', r.json?.ret === 4 && r.json.msg === '日志保存目录 / 不能是文件系统根目录');

  r = await req('POST', '/api/logscenter/locations/validate', { token, body: { Name: 'V', Key: 'v', Root: path.join(dataDir, 'vnew') } });
  check('location validate new path ret 0 warnings', r.json?.ret === 0 && r.json.exists === false && r.json.writable === false && r.json.warnings?.includes('路径尚不存在') && r.json.normalizedRoot === path.join(dataDir, 'vnew'));
  r = await req('POST', '/api/logscenter/locations/validate', { token, body: { Name: 'V', Key: 'v', Root: '/' } });
  check('location validate filesystem root ret 3', r.json?.ret === 3 && r.json.exists === false && r.json.writable === false && r.json.normalizedRoot === '' && r.json.msg === '日志保存目录 / 不能是文件系统根目录');
  r = await req('POST', '/api/logscenter/locations/validate', { token, body: { Name: 'V', Key: 'v', Root: path.join(dataDir, 'logs') } });
  check('location validate same root as default ret 3', r.json?.ret === 3 && r.json.sameAsLocationKey === 'default' && r.json.msg === '保存目录已被 default 使用');
  r = await req('POST', '/api/logscenter/locations/validate', { token, body: { Name: 'V', Key: 'v', Root: path.join(dataDir, 'logs', 'sub') } });
  check('location validate nested root ret 3', r.json?.ret === 3 && r.json.nestedWithLocationKey === 'default' && r.json.msg === '保存目录不能与 default 相互嵌套');
  const existingDir = path.join(dataDir, 'validated-existing');
  fs.mkdirSync(existingDir, { recursive: true });
  r = await req('POST', '/api/logscenter/locations/validate', { token, body: { Name: 'V', Key: 'v', Root: existingDir } });
  check('location validate existing directory writable', r.json?.ret === 0 && r.json.exists === true && r.json.writable === true);
  const existingFile = path.join(dataDir, 'validated-file');
  fs.writeFileSync(existingFile, 'not a dir');
  r = await req('POST', '/api/logscenter/locations/validate', { token, body: { Name: 'V', Key: 'v', Root: existingFile } });
  check('location validate existing file not folder', r.json?.ret === 0 && r.json.exists === true && r.json.writable === false && r.json.warnings?.includes('路径不是文件夹'));

  // Create enabled/disabled locations.
  const rootFull = path.join(dataDir, 'full-logs');
  const rootRot = path.join(dataDir, 'rot-logs');
  const rootImp = path.join(dataDir, 'imp-logs');
  const rootClean = path.join(dataDir, 'clean-logs');
  const rootNoq = path.join(dataDir, 'noq-logs');
  const rootDis = path.join(dataDir, 'dis-logs');
  const rootMoveOld = path.join(dataDir, 'move-old');
  const rootMoveNew = path.join(dataDir, 'move-new');
  r = await req('POST', '/api/logscenter/locations', { token, body: { Enabled: true, Name: 'FullLoc', Key: 'fullloc', Root: rootFull, MaxFileSizeMB: 10, MaxRecordsPerFile: 2, FlushIntervalSeconds: 1, MaxTotalSizeMB: 64, CleanupTargetSizeMB: 50, QueryEnabled: true, ExactTotalEnabled: true, SealedSegmentCompression: 'none' } });
  check('location fullloc created ret 0', r.json?.ret === 0 && r.json.key === 'fullloc', r.text);
  check('location fullloc creates directory and catalog', fs.statSync(rootFull).isDirectory() && fs.existsSync(path.join(rootFull, 'catalog.json')) && fs.existsSync(path.join(rootFull, 'catalog.json.bak')));
  r = await req('POST', '/api/logscenter/locations', { token, body: { Enabled: true, Name: 'RotLoc', Key: 'rotloc', Root: rootRot, MaxRecordsPerFile: 2, FlushIntervalSeconds: 1, MaxTotalSizeMB: 64, CleanupTargetSizeMB: 50, QueryEnabled: true, SealedSegmentCompression: 'none' } });
  check('location rotloc created ret 0', r.json?.ret === 0 && r.json.key === 'rotloc');
  r = await req('POST', '/api/logscenter/locations', { token, body: { Enabled: true, Name: 'ImpLoc', Key: 'imp', Root: rootImp, MaxTotalSizeMB: 64, CleanupTargetSizeMB: 50, QueryEnabled: true, SealedSegmentCompression: 'none' } });
  check('location imp created ret 0', r.json?.ret === 0 && r.json.key === 'imp');
  r = await req('POST', '/api/logscenter/locations', { token, body: { Enabled: true, Name: 'CleanLoc', Key: 'cleanloc', Root: rootClean, MaxTotalSizeMB: 64, CleanupTargetSizeMB: 50, QueryEnabled: true, SealedSegmentCompression: 'none' } });
  check('location cleanloc created ret 0', r.json?.ret === 0 && r.json.key === 'cleanloc');
  r = await req('POST', '/api/logscenter/locations', { token, body: { Enabled: true, Name: 'NoQuery', Key: 'noq', Root: rootNoq, MaxTotalSizeMB: 64, CleanupTargetSizeMB: 50, QueryEnabled: false } });
  check('location noq created ret 0', r.json?.ret === 0 && r.json.key === 'noq');
  r = await req('POST', '/api/logscenter/locations', { token, body: { Enabled: false, Name: 'DisabledLoc', Key: 'disloc', Root: rootDis, QueryEnabled: true } });
  check('location disloc created ret 0', r.json?.ret === 0 && r.json.key === 'disloc');
  check('disabled location does not create directory', !fs.existsSync(rootDis));
  r = await req('POST', '/api/logscenter/locations', { token, body: { Enabled: false, Name: 'TempDel', Key: 'tempdel', Root: path.join(dataDir, 'tempdel') } });
  check('location tempdel created ret 0', r.json?.ret === 0 && r.json.key === 'tempdel');
  r = await req('POST', '/api/logscenter/locations', { token, body: { Enabled: true, Name: 'MoveLoc', Key: 'moveloc', Root: rootMoveOld, MaxTotalSizeMB: 64, CleanupTargetSizeMB: 50, QueryEnabled: true } });
  check('location moveloc created ret 0', r.json?.ret === 0 && fs.existsSync(rootMoveOld));

  // Duplicate/nested against fullloc.
  r = await req('POST', '/api/logscenter/locations', { token, body: { Name: 'fullloc', Key: 'dup2', Root: path.join(dataDir, 'dup2') } });
  check('location create duplicate custom name ret 6', r.json?.ret === 6 && r.json.msg === '保存位置名称 fullloc 已存在');
  r = await req('POST', '/api/logscenter/locations', { token, body: { Name: 'DupRoot', Key: 'duproot', Root: rootFull } });
  check('location create same root as fullloc ret 4', r.json?.ret === 4 && r.json.msg === '保存目录已被 fullloc 使用');
  r = await req('POST', '/api/logscenter/locations', { token, body: { Name: 'NestFull', Key: 'nestfull', Root: path.join(rootFull, 'sub') } });
  check('location create nested under fullloc ret 4', r.json?.ret === 4 && r.json.msg === '保存目录不能与 fullloc 相互嵌套');

  r = await req('GET', '/api/logscenter/locations', { token });
  const locMap = Object.fromEntries(r.json.list.map(x => [x.Key, x]));
  check('locations GET includes created keys', ['default', 'fullloc', 'rotloc', 'imp', 'cleanloc', 'noq', 'disloc', 'moveloc'].every(k => locMap[k]));
  check('fullloc fields normalized', locMap.fullloc?.Enabled === true && locMap.fullloc?.MaxRecordsPerFile === 2 && locMap.fullloc?.MaxTotalSizeMB === 64 && locMap.fullloc?.CleanupTargetSizeMB === 50 && locMap.fullloc?.QueryEnabled === true && locMap.fullloc?.ExactTotalEnabled === true && locMap.fullloc?.SealedSegmentCompression === 'none');
  check('noq QueryEnabled false', locMap.noq?.QueryEnabled === false);
  check('disloc disabled and query enabled', locMap.disloc?.Enabled === false && locMap.disloc?.QueryEnabled === true);

  // Location update.
  r = await req('PUT', '/api/logscenter/locations/fullloc', { token, body: { ...locMap.fullloc, Name: 'FullLogsRenamed' } });
  check('location update name ret 0', r.json?.ret === 0);
  r = await req('GET', '/api/logscenter/locations', { token });
  check('location update reflected in list', r.json.list.find(x => x.Key === 'fullloc')?.Name === 'FullLogsRenamed');
  r = await req('PUT', '/api/logscenter/locations/nope', { token, body: { Name: 'Nope', Key: 'nope', Root: path.join(dataDir, 'nope'), Enabled: false } });
  check('location update missing ret 3', r.json?.ret === 3 && r.json.msg === '保存位置不存在');
  r = await req('PUT', '/api/logscenter/locations/rotloc', { token, body: { ...locMap.rotloc, Root: '' } });
  check('location update empty root ret 2', r.json?.ret === 2 && r.json.msg === '保存位置 rotloc 的目录不能为空');
  r = await req('PUT', '/api/logscenter/locations/moveloc', { token, body: { ...locMap.moveloc, Root: rootMoveNew } });
  check('location update root migration ret 0', r.json?.ret === 0 && fs.existsSync(rootMoveNew) && fs.existsSync(path.join(rootMoveNew, 'catalog.json')));
  r = await req('GET', '/api/logscenter/locations', { token });
  check('location updated root persisted', r.json.list.find(x => x.Key === 'moveloc')?.Root === rootMoveNew);

  // Location delete basics.
  r = await req('DELETE', '/api/logscenter/locations/default', { token });
  check('location delete default ret 2', r.json?.ret === 2 && r.json.msg === '不能删除默认保存位置');
  r = await req('DELETE', '/api/logscenter/locations/missing', { token });
  check('location delete missing ret 3', r.json?.ret === 3 && r.json.msg === '保存位置不存在');
  r = await req('DELETE', '/api/logscenter/locations/disloc', { token });
  check('location delete unreferenced disabled ret 0', r.json?.ret === 0);
  r = await req('DELETE', '/api/logscenter/locations/tempdel', { token });
  check('location delete unreferenced temp ret 0', r.json?.ret === 0);
  r = await req('GET', '/api/logscenter/locations', { token });
  check('deleted locations removed from list', !r.json.list.some(x => x.Key === 'disloc' || x.Key === 'tempdel'));

  // ---- C. Stream settings, validation, orphan lifecycle ----
  const settingsURL = '/api/logscenter/stream/settings';
  r = await req('PUT', settingsURL, { token, body: { stream: 'unknown_demo', module: 'demo', type: 'module', displayName: 'Demo Stream', localEnabled: false, locationKey: '', memoryMaxEntries: 102401, retentionDays: 11, archiveEnabled: false, status: 'active' } });
  check('unknown stream settings persisted ret 0', r.json?.ret === 0);
  r = await req('GET', '/api/logscenter/stream?stream=unknown_demo', { token });
  const demo0 = r.json?.stream;
  check('unknown stream GET fields', r.json?.ret === 0 && demo0?.module === 'demo' && demo0?.type === 'module' && demo0?.displayName === 'Demo Stream' && demo0?.localEnabled === false && demo0?.memoryMaxEntries === 102401 && demo0?.retentionDays === 11 && demo0?.status === 'active');
  r = await req('GET', '/api/logscenter/streams?keyword=Demonstration', { token });
  check('unknown stream keyword no match', r.json?.total === 0);
  r = await req('GET', '/api/logscenter/streams?keyword=Demo', { token });
  check('unknown stream appears in active list', r.json?.total === 1 && r.json.items[0]?.stream === 'unknown_demo');
  const expDemo = { localEnabled: false, locationKey: '', memoryMaxEntries: 102401, retentionDays: 11, archiveEnabled: false, status: 'active' };
  r = await req('PUT', settingsURL, { token, body: { stream: 'unknown_demo', module: 'demo', type: 'module', displayName: 'Demo Stream', localEnabled: true, locationKey: 'rotloc', memoryMaxEntries: 102401, retentionDays: 7, expectedSettings: expDemo } });
  check('stream settings enable local clamps memory to 256', r.json?.ret === 0);
  r = await req('GET', '/api/logscenter/stream?stream=unknown_demo', { token });
  check('stream settings local enabled clamp reflected', r.json.stream?.localEnabled === true && r.json.stream?.locationKey === 'rotloc' && r.json.stream?.memoryMaxEntries === 256 && r.json.stream?.retentionDays === 7);
  let curDemo = r.json.stream;
  r = await req('PUT', settingsURL, { token, body: { stream: 'unknown_demo', localEnabled: false, locationKey: 'rotloc', memoryMaxEntries: 300, retentionDays: 7, expectedSettings: { localEnabled: curDemo.localEnabled, locationKey: curDemo.locationKey, memoryMaxEntries: curDemo.memoryMaxEntries, retentionDays: curDemo.retentionDays, archiveEnabled: false, status: curDemo.status } } });
  check('stream settings disable local ret 0', r.json?.ret === 0);
  r = await req('GET', '/api/logscenter/stream?stream=unknown_demo', { token });
  curDemo = r.json.stream;
  check('disable local retains location and history and does not clamp memory', curDemo?.localEnabled === false && curDemo?.locationKey === 'rotloc' && curDemo?.memoryMaxEntries === 300 && curDemo?.historyLocationKeys?.includes('rotloc'));
  r = await req('PUT', settingsURL, { token, body: { stream: 'unknown_demo', localEnabled: false, locationKey: 'rotloc', memoryMaxEntries: 999, retentionDays: 7, expectedSettings: { localEnabled: false, locationKey: 'rotloc', memoryMaxEntries: 102401, retentionDays: 7, archiveEnabled: false, status: 'active' } } });
  check('stream settings stale expected ret 2', r.json?.ret === 2 && r.json.msg === '日志设置已在其他入口修改，请重新加载当前设置后再保存。');
  r = await req('PUT', settingsURL, { token, body: { stream: 'unknown_demo', localEnabled: true, locationKey: 'nope', memoryMaxEntries: 256, retentionDays: 7, expectedSettings: { localEnabled: false, locationKey: 'rotloc', memoryMaxEntries: 300, retentionDays: 7, archiveEnabled: false, status: 'active' } } });
  check('stream settings unknown location ret 2', r.json?.ret === 2 && r.json.msg === '未知日志保存位置 nope');
  r = await req('PUT', settingsURL, { token, body: { stream: 'unknown_demo', localEnabled: false, locationKey: 'rotloc', memoryMaxEntries: 300, retentionDays: 7, archiveEnabled: true, expectedSettings: { localEnabled: false, locationKey: 'rotloc', memoryMaxEntries: 300, retentionDays: 7, archiveEnabled: false, status: 'active' } } });
  check('stream settings archive reserved ret 2', r.json?.ret === 2 && r.json.msg === '日志流归档是预留功能，将在后续版本支持');
  r = await req('GET', '/api/logscenter/stream?stream=unknown_demo', { token });
  check('stream state unchanged after rejected settings', r.json.stream?.localEnabled === false && r.json.stream?.memoryMaxEntries === 300);

  r = await req('PUT', settingsURL, { token, body: { stream: 'orphan_demo', module: 'demo', type: 'module', displayName: 'Orphan Demo', localEnabled: false, memoryMaxEntries: 128, status: 'orphan' } });
  check('orphan stream created ret 0', r.json?.ret === 0);
  r = await req('GET', '/api/logscenter/streams?pageSize=50', { token });
  check('orphan stream excluded from active list', r.json?.total === 21 && !r.json.items.some(x => x.stream === 'orphan_demo'));
  r = await req('GET', '/api/logscenter/storage?pageSize=50', { token });
  check('orphan stream excluded from storage list', r.json?.total === 21 && !r.json.items.some(x => x.stream === 'orphan_demo'));
  r = await req('GET', '/api/logscenter/stats', { token });
  check('stats counts orphan stream', r.json?.stats?.streamsOrphan >= 1);
  r = await req('DELETE', '/api/logscenter/stream', { token, body: { stream: 'orphan_demo' } });
  check('stream delete missing confirm ret 2', r.json?.ret === 2 && r.json.msg === '请先确认操作');
  r = await req('DELETE', '/api/logscenter/stream', { token, body: { stream: 'lucky', confirm: true } });
  check('stream delete active non-orphan ret 3', r.json?.ret === 3 && r.json.msg === '只能彻底删除所属实例已删除的日志来源，请刷新来源列表后重试。');
  r = await req('DELETE', '/api/logscenter/stream', { token, body: { stream: 'no_such', confirm: true } });
  check('stream delete unknown ret 3', r.json?.ret === 3 && r.json.msg === '只能彻底删除所属实例已删除的日志来源，请刷新来源列表后重试。');
  r = await req('DELETE', '/api/logscenter/stream', { token, body: { stream: 'orphan_demo', confirm: true } });
  check('stream delete orphan observed ret 3', r.json?.ret === 3 && r.json.msg === '只能彻底删除所属实例已删除的日志来源，请刷新来源列表后重试。');
  r = await req('GET', '/api/logscenter/stream?stream=orphan_demo', { token });
  check('orphan descriptor removed after delete call', r.json?.ret === 1 && r.json.msg === '日志流不存在');
  r = await req('GET', '/api/logscenter/stats', { token });
  check('stats orphan count back to zero', r.json?.stats?.streamsOrphan === 0);

  // Lucky stream local logging: fullloc rotation, history, switch location.
  r = await req('GET', '/api/logscenter/stream?stream=lucky', { token });
  const luckyBase = r.json.stream;
  const luckyExp0 = { localEnabled: false, locationKey: '', memoryMaxEntries: 1024, retentionDays: 0, archiveEnabled: false, status: 'active' };
  r = await req('PUT', settingsURL, { token, body: { stream: 'lucky', localEnabled: true, locationKey: 'fullloc', memoryMaxEntries: 512, retentionDays: 7, expectedSettings: luckyExp0 } });
  check('lucky enable local on fullloc ret 0', r.json?.ret === 0, r.text);
  r = await req('GET', '/api/logscenter/stream?stream=lucky', { token });
  check('lucky local enabled clamped and retention set', r.json.stream?.localEnabled === true && r.json.stream?.locationKey === 'fullloc' && r.json.stream?.memoryMaxEntries === 256 && r.json.stream?.retentionDays === 7);
  // Generate 9 disk records via real admin logins.
  for (let i = 0; i < 9; i++) token = await login();
  r = await req('GET', '/api/logscenter/query?stream=lucky&locationKey=fullloc&limit=100', { token });
  check('9 login log records produced in lucky disk stream', r.json?.ret === 0 && r.json.total === 9 && r.json.logs?.length === 9);
  // Switch to rotloc: history must retain fullloc.
  let luckyCur = (await req('GET', '/api/logscenter/stream?stream=lucky', { token })).json.stream;
  r = await req('PUT', settingsURL, { token, body: { stream: 'lucky', localEnabled: true, locationKey: 'rotloc', memoryMaxEntries: 256, retentionDays: 7, expectedSettings: { localEnabled: luckyCur.localEnabled, locationKey: luckyCur.locationKey, memoryMaxEntries: luckyCur.memoryMaxEntries, retentionDays: luckyCur.retentionDays, archiveEnabled: false, status: luckyCur.status } } });
  check('lucky switch location to rotloc ret 0', r.json?.ret === 0);
  r = await req('GET', '/api/logscenter/stream?stream=lucky', { token });
  check('lucky history records fullloc after switch', r.json.stream?.locationKey === 'rotloc' && r.json.stream?.historyLocationKeys?.includes('fullloc'));
  for (let i = 0; i < 3; i++) token = await login();
  luckyCur = (await req('GET', '/api/logscenter/stream?stream=lucky', { token })).json.stream;
  r = await req('PUT', settingsURL, { token, body: { stream: 'lucky', localEnabled: true, locationKey: 'fullloc', memoryMaxEntries: 256, retentionDays: 7, expectedSettings: { localEnabled: luckyCur.localEnabled, locationKey: luckyCur.locationKey, memoryMaxEntries: luckyCur.memoryMaxEntries, retentionDays: luckyCur.retentionDays, archiveEnabled: false, status: luckyCur.status } } });
  check('lucky switch back to fullloc ret 0', r.json?.ret === 0);
  r = await req('GET', '/api/logscenter/stream?stream=lucky', { token });
  check('lucky history records both locations', r.json.stream?.locationKey === 'fullloc' && r.json.stream?.historyLocationKeys?.includes('fullloc') && r.json.stream?.historyLocationKeys?.includes('rotloc'));
  for (let i = 0; i < 2; i++) token = await login();

  // Referenced locations cannot be deleted (ret 4).
  r = await req('DELETE', '/api/logscenter/locations/fullloc', { token });
  check('location delete referenced by lucky ret 4', r.json?.ret === 4 && r.json.msg === '保存位置正在被日志流 lucky 使用', r.text);
  r = await req('DELETE', '/api/logscenter/locations/rotloc', { token });
  check('location delete referenced history/stream ret 4', r.json?.ret === 4 && r.json.msg?.startsWith('保存位置正在被日志流 ') && r.json.msg?.endsWith(' 使用'));

  // ---- D. Disk layout, catalog, manifest, rotation, LKCF ----
  const streamDir = path.join(rootFull, 'luckyweb', 'lucky');
  const dirFiles = fs.readdirSync(streamDir).sort();
  const rotated = dirFiles.filter(n => /^\d{4}-\d{2}-\d{2}\.\d+\.ndjson$/.test(n));
  check('fullloc stream directory has rotation files', fs.existsSync(streamDir) && rotated.length >= 4, dirFiles.join(','));
  check('fullloc current and manifest files exist', dirFiles.includes('current.ndjson') && dirFiles.includes('manifest.json') && dirFiles.includes('manifest.json.bak'));
  check('fullloc file modes are 0600 and dirs 0700', (fs.statSync(path.join(streamDir, 'current.ndjson')).mode & 0o777) === 0o600 && (fs.statSync(streamDir).mode & 0o777) === 0o700 && (fs.statSync(rootFull).mode & 0o777) === 0o700);
  const catalogFull = readJsonFile(path.join(rootFull, 'catalog.json'));
  check('catalog schema and lucky entry', catalogFull.version === 1 && catalogFull.locationKey === 'fullloc' && catalogFull.streams?.lucky?.stream === 'lucky' && catalogFull.streams.lucky.manifestPath === 'luckyweb/lucky/manifest.json' && catalogFull.streams.lucky.activeFilePath === 'luckyweb/lucky/current.ndjson');
  check('catalog tracks bytes, files, lastSeq', catalogFull.streams?.lucky?.localBytes > 0 && catalogFull.streams.lucky.localFileCount >= 5 && catalogFull.streams.lucky.lastSeq > 0);
  check('catalog backup matches primary', fs.readFileSync(path.join(rootFull, 'catalog.json')).equals(fs.readFileSync(path.join(rootFull, 'catalog.json.bak'))));
  const manifestFull = readJsonFile(path.join(streamDir, 'manifest.json'));
  check('manifest schema and rotation metadata', manifestFull.version === 1 && manifestFull.stream === 'lucky' && manifestFull.activeFile === 'current.ndjson' && manifestFull.activeRecords >= 1 && manifestFull.activeRecords <= 2 && manifestFull.activeSize > 0 && manifestFull.lastSeq > 0);
  check('manifest segments recorded and valid', Array.isArray(manifestFull.segments) && manifestFull.segments.length >= 4 && manifestFull.segments.every(s => s.name.endsWith('.ndjson') && s.records >= 1 && s.records <= 2 && s.size > 0 && s.statsVerified === true && s.endTs >= s.startTs));
  check('manifest segment files exist on disk', manifestFull.segments.every(s => fs.existsSync(path.join(streamDir, s.name))));
  const currentLines = ndjsonLines(fs.readFileSync(path.join(streamDir, 'current.ndjson'), 'utf8'));
  check('current.ndjson records parse and match active count', currentLines.length === manifestFull.activeRecords && currentLines.every(x => x.stream === 'lucky' && x.module === 'luckyweb' && x.level === 'info' && typeof x.msg === 'string' && typeof x.seq === 'number'));
  check('current.ndjson records carry numeric seq and ts', currentLines.every(x => typeof x.seq === 'number' && x.seq > 0 && typeof x.ts === 'number' && x.ts > 0));
  check('lucky logs center LKCF exists', fs.existsSync(path.join(dataDir, 'lucky_logscenter.lkcf')) && fs.statSync(path.join(dataDir, 'lucky_logscenter.lkcf')).size > 100);
  const lkcf0 = decryptLkcf(fs.readFileSync(path.join(dataDir, 'lucky_logscenter.lkcf')));
  check('LKCF decrypts official top-level schema', lkcf0.ConVer === 1 && !!lkcf0.Config && !!lkcf0.StreamConfigs && !!lkcf0.SecurityConfig);
  check('LKCF persists stream settings and history', lkcf0.StreamConfigs?.lucky?.localEnabled === true && lkcf0.StreamConfigs.lucky.locationKey === 'fullloc' && lkcf0.StreamConfigs.lucky.historyLocationKeys?.includes('rotloc'));
  check('LKCF persists modified config', lkcf0.Config?.Query?.MaxQueryLimit === 500 && lkcf0.Config?.Export?.MaxExportRecords === 1000 && lkcf0.Config?.Memory?.MaxMessageBytes === 16384);
  check('LKCF persists known custom location descriptors', lkcf0.Config?.Local?.Locations?.some(l => l.Key === 'fullloc' && l.MaxRecordsPerFile === 2) && lkcf0.Config?.Local?.Locations?.some(l => l.Key === 'imp'));

  // ---- E. Query / filters / pagination / export / temp tickets ----
  r = await req('GET', '/api/logscenter/query?stream=lucky&locationKey=fullloc&limit=3', { token });
  let q1 = r.json;
  check('query local fullloc returns paginated newest first', r.status === 200 && q1?.ret === 0 && q1.logs?.length === 3 && q1.total === 11 && q1.hasMore === true && q1.nextBeforeSeq !== '0', JSON.stringify(q1).slice(0, 200));
  check('query local record DTO fields', q1.logs.every(x => typeof x.seq === 'string' && typeof x.tsNs === 'string' && typeof x.tsMs === 'number' && /^\d{4}-\d{2}-\d{2}T/.test(x.time) && /[+-]\d{2}:\d{2}$/.test(x.time) && x.stream === 'lucky' && x.module === 'luckyweb' && x.level === 'info' && x.source === 'local' && x.msg.includes('登录成功')));
  check('query local scannedFiles and exact total', q1.scannedFiles >= 5 && q1.totalExact === true && q1.partial === false && q1.msg === '');
  const seq1 = q1.logs.map(x => BigInt(x.seq));
  check('query page 1 seq descending', seq1[0] > seq1[1] && seq1[1] > seq1[2]);
  r = await req('GET', `/api/logscenter/query?stream=lucky&locationKey=fullloc&limit=3&beforeSeq=${q1.nextBeforeSeq}`, { token });
  const q2 = r.json;
  check('query beforeSeq returns next page', q2?.ret === 0 && q2.logs?.length === 3 && q2.logs.every(x => BigInt(x.seq) < BigInt(q1.nextBeforeSeq)));
  const seq2 = q2.logs.map(x => BigInt(x.seq));
  check('query pages have no duplicate seq', seq2.every(s => !seq1.includes(s)) && seq2[0] > seq2[1] && seq2[1] > seq2[2]);
  r = await req('GET', '/api/logscenter/query?stream=lucky&locationKey=fullloc&limit=100', { token });
  const allFull = r.json.logs || [];
  check('query limit 100 returns all 11 records', allFull.length === 11 && r.json.total === 11 && r.json.hasMore === false && r.json.nextBeforeSeq === '0');
  r = await req('GET', '/api/logscenter/query?stream=lucky&locationKey=fullloc&limit=1&keyword=%E7%99%BB%E5%BD%95', { token });
  check('query keyword filter matches login records', r.json?.ret === 0 && r.json.logs?.length === 1 && r.json.total === 11 && r.json.logs[0].msg.includes('登录') && r.json.totalExact === false);
  r = await req('GET', '/api/logscenter/query?stream=lucky&locationKey=fullloc&limit=2&keyword=NO_SUCH_MARKER_999', { token });
  check('query unmatched keyword empty exact', r.json?.ret === 0 && r.json.logs?.length === 0 && r.json.total === 0 && r.json.totalExact === true && r.json.hasMore === false);
  r = await req('GET', '/api/logscenter/query?stream=lucky&locationKey=fullloc&limit=2&level=info', { token });
  check('query level filter info', r.json?.ret === 0 && r.json.logs?.length === 2 && r.json.logs.every(x => x.level === 'info') && r.json.total === 11 && r.json.totalExact === false);
  r = await req('GET', '/api/logscenter/query?stream=lucky&locationKey=fullloc&limit=2&level=error', { token });
  check('query level filter error empty exact', r.json?.ret === 0 && r.json.logs?.length === 0 && r.json.total === 0 && r.json.totalExact === true);
  const targetRec = allFull[allFull.length - 1];
  r = await req('GET', `/api/logscenter/query?stream=lucky&locationKey=fullloc&limit=100&startTs=${targetRec.tsNs}&endTs=${targetRec.tsNs}`, { token });
  check('query time range inclusive single record', r.json?.ret === 0 && r.json.logs?.length === 1 && r.json.logs[0].seq === targetRec.seq && r.json.total === 1);
  const futureNs = (BigInt(Date.now()) * 1000000n + 1000000000000000n).toString();
  r = await req('GET', `/api/logscenter/query?stream=lucky&locationKey=fullloc&limit=5&startTs=${futureNs}`, { token });
  check('query future startTs empty', r.json?.ret === 0 && r.json.logs?.length === 0 && r.json.total === 0);
  r = await req('GET', '/api/logscenter/query?stream=lucky&locationKey=fullloc&limit=1000', { token });
  check('query limit clamped to config MaxQueryLimit', r.json?.ret === 0 && r.json.logs?.length === 11);
  r = await req('GET', '/api/logscenter/query?stream=lucky&locationKey=rotloc&limit=100', { token });
  check('query historical location rotloc keeps records', r.json?.ret === 0 && r.json.total === 3 && r.json.logs.every(x => x.source === 'local'));
  r = await req('GET', '/api/logscenter/query?stream=lucky&limit=2', { token });
  check('query combined memory+current location', r.json?.ret === 0 && r.json.logs?.length === 2 && r.json.logs.some(x => x.source === 'memory') && r.json.scannedFiles >= 1);
  r = await req('GET', '/api/logscenter/query?stream=lucky&locationKey=nope', { token });
  check('query unknown location ret 1', r.json?.ret === 1 && r.json.msg === '未知日志保存位置 nope');
  r = await req('GET', '/api/logscenter/query?stream=lucky&locationKey=noq', { token });
  check('query QueryEnabled false location ret 1', r.json?.ret === 1 && r.json.msg === '保存位置 noq 未启用本地文件查询');
  r = await req('GET', '/api/logscenter/query?stream=lucky&locationKey=disloc', { token });
  check('query disabled/deleted location ret 1', r.json?.ret === 1 && r.json.msg === '未知日志保存位置 disloc');
  r = await req('GET', '/api/logscenter/query?stream=no_such_stream&locationKey=fullloc', { token });
  check('query unknown stream empty ret 0', r.json?.ret === 0 && r.json.logs?.length === 0 && r.json.total === 0 && r.json.totalExact === true);
  r = await req('GET', '/api/logscenter/query', { token });
  check('query empty stream empty ret 0', r.json?.ret === 0 && r.json.logs?.length === 0 && r.json.total === 0);

  // Export errors and valid NDJSON.
  r = await req('GET', '/api/logscenter/export?stream=lucky&locationKey=fullloc&limit=1001', { token });
  check('export limit above config max returns JSON ret 1', r.status === 200 && r.contentType.includes('application/json') && r.json?.ret === 1 && r.json.msg === '导出数量不能超过 1000 条');
  const nowMs = BigInt(Date.now());
  const start32 = (nowMs - 32n * 86400000n) * 1000000n;
  const endNow = nowMs * 1000000n;
  r = await req('GET', `/api/logscenter/export?stream=lucky&locationKey=fullloc&startTs=${start32}&endTs=${endNow}`, { token });
  check('export range > 31 days rejected ret 1', r.json?.ret === 1 && r.json.msg === '导出时间范围不能超过 31 天');
  r = await req('GET', `/api/logscenter/export?stream=lucky&locationKey=fullloc&startTs=${endNow}&endTs=${start32}`, { token });
  check('export end before start rejected ret 1', r.json?.ret === 1 && r.json.msg === '导出结束时间必须大于开始时间');
  r = await req('GET', '/api/logscenter/export?stream=lucky&locationKey=nope', { token });
  check('export unknown location ret 1', r.json?.ret === 1 && r.json.msg === '未知日志保存位置 nope');
  r = await req('GET', '/api/logscenter/export?stream=lucky&locationKey=fullloc&limit=3', { token });
  check('export NDJSON headers', r.status === 200 && r.contentType === 'application/x-ndjson' && (r.headers.get('content-disposition') || '').includes('logs.ndjson'));
  const expLines = ndjsonLines(r.text);
  check('export NDJSON 3 valid lines with fields', expLines.length === 3 && expLines.every(x => typeof x.seq === 'string' && typeof x.tsNs === 'string' && typeof x.tsMs === 'number' && typeof x.time === 'string' && x.stream === 'lucky' && x.module === 'luckyweb' && x.level === 'info' && typeof x.msg === 'string' && x.source === 'local'));
  check('export records newest first', BigInt(expLines[0].seq) > BigInt(expLines[1].seq) && BigInt(expLines[1].seq) > BigInt(expLines[2].seq));
  r = await req('GET', `/api/logscenter/export?stream=lucky&locationKey=fullloc&startTs=${targetRec.tsNs}&endTs=${BigInt(targetRec.tsNs) + 1n}`, { token });
  const expRange = ndjsonLines(r.text);
  check('export time range exact record', expRange.length === 1 && expRange[0].seq === targetRec.seq);
  r = await req('GET', '/api/logscenter/export?stream=lucky&locationKey=fullloc&keyword=NO_SUCH_MARKER_999', { token });
  check('export keyword no match empty NDJSON body', r.status === 200 && r.contentType === 'application/x-ndjson' && r.text === '');
  r = await req('GET', '/api/logscenter/export?stream=no_such_stream&locationKey=fullloc', { token });
  check('export unknown stream empty NDJSON body', r.status === 200 && r.contentType === 'application/x-ndjson' && r.text === '');
  r = await req('GET', '/api/logscenter/export?stream=lucky&limit=2', { token });
  check('export combined memory+current returns lines', r.status === 200 && r.contentType === 'application/x-ndjson' && ndjsonLines(r.text).length === 2);

  // Temp access ticket for export (single use) and unauthorized access.
  r = await req('GET', '/api/logscenter/export?stream=lucky&locationKey=fullloc&limit=1');
  check('export without token/ticket rejected login invalid', r.status === 200 && r.json?.ret === -1 && r.json.msg === 'login invalid');
  r = await req('POST', '/api/temp-access-tickets', { token, body: { method: 'GET', path: '/api/logscenter/export?stream=lucky&locationKey=fullloc&limit=2', module: 'logscenter', action: 'export', ttlSeconds: 60 } });
  const expTicket = r.json?.ticket;
  check('temp access ticket issued for export', r.status === 200 && r.json?.ret === 0 && typeof expTicket === 'string' && expTicket.length > 20 && r.json.ticketParam === 'Lucky-Temp-Access-Ticket' && r.json.expiresIn > 0);
  r = await req('GET', `/api/logscenter/export?stream=lucky&locationKey=fullloc&limit=2&${r.json.ticketParam}=${encodeURIComponent(expTicket)}`);
  check('export works with temp access ticket and no admin token', r.status === 200 && r.contentType === 'application/x-ndjson' && ndjsonLines(r.text).length === 2);
  r = await req('GET', `/api/logscenter/export?stream=lucky&locationKey=fullloc&limit=2&Lucky-Temp-Access-Ticket=${encodeURIComponent(expTicket)}`);
  check('temp access ticket is single-use', r.json?.ret === -1 && r.json.msg === 'login invalid');

  // ---- F. Storage inventory / jobs / operations / download ----
  r = await req('GET', '/api/logscenter/storage?stream=lucky&location=fullloc', { token });
  const stItem = r.json?.items?.[0];
  const stLoc = stItem?.locations?.find(x => x.locationKey === 'fullloc');
  check('storage lucky fullloc item shape', r.json?.ret === 0 && r.json.total === 1 && stItem?.stream === 'lucky' && stItem?.writeState === 'enabled' && stItem?.localEnabled === true && stItem?.locationKey === 'fullloc' && stItem?.canViewLogs === true);
  check('storage lucky fullloc location metrics', stLoc?.known === true && stLoc?.current === true && stLoc?.locationEnabled === true && stLoc?.health === 'ok' && stLoc?.writePaused === false && stLoc?.dataBytes > 0 && stLoc?.metadataBytes > 0 && stLoc?.fileCount >= 5 && stLoc?.startMs > 0 && stLoc?.endMs >= stLoc?.startMs);
  check('storage item aggregates bytes and files', stItem?.dataBytes > 0 && stItem?.fileCount >= 5 && stItem?.startMs > 0 && stItem?.endMs >= stItem?.startMs && stItem?.known === true);
  check('storage associations include fullloc', r.json?.associations?.fullloc?.total >= 1 && r.json.associations.fullloc.localEnabled >= 1 && r.json.locationQuerySupported === true);
  r = await req('GET', '/api/logscenter/storage?stream=lucky&location=fullloc&page=1&pageSize=25', { token });
  check('storage explicit page fields', r.json?.page === 1 && r.json?.pageSize === 25 && r.json?.total === 1);
  r = await req('GET', '/api/logscenter/storage?stream=lucky&location=rotloc', { token });
  const rotItem = r.json?.items?.[0];
  const rotLocEntry = rotItem?.locations?.find(x => x.locationKey === 'rotloc');
  check('storage historical location shown as historical', rotLocEntry?.current === false && rotLocEntry?.historical === true && rotLocEntry?.fileCount >= 2);
  r = await req('GET', '/api/logscenter/storage?stream=unknown_demo', { token });
  check('storage unknown stream history location rotloc reflected', r.json?.total === 1 && r.json.items[0]?.historyLocationKeys?.includes('rotloc') && r.json.items[0]?.writeState === 'off');
  r = await req('GET', '/api/logscenter/storage?status=active&pageSize=50', { token });
  check('storage all active items include lucky and demo', r.json?.total === 21 && r.json.items.some(x => x.stream === 'lucky') && r.json.items.some(x => x.stream === 'unknown_demo'));
  r = await req('GET', '/api/logscenter/storage?keyword=operation&pageSize=50', { token });
  check('storage keyword filter finds operation.audit', r.json?.total >= 1 && r.json.items.some(x => x.stream === 'operation.audit'));
  r = await req('GET', '/api/logscenter/storage?location=fullloc&pageSize=50', { token });
  check('storage location filter includes lucky only', r.json?.total === 1 && r.json.items[0]?.stream === 'lucky');

  // Storage operation validation.
  const scopeFull = { locations: ['fullloc'], streams: ['lucky'], allStreams: false, startMs: 0, endMs: 0, wholeFiles: false, includeMemory: false };
  r = await req('POST', '/api/logscenter/storage/operations', { token, body: { action: 'bogus', scope: scopeFull } });
  check('storage invalid action ret 1', r.json?.ret === 1 && r.json.msg === 'invalid storage action');
  r = await req('POST', '/api/logscenter/storage/operations', { token, body: { action: 'preview', scope: { ...scopeFull, locations: [] } } });
  check('storage invalid selection missing locations ret 1', r.json?.ret === 1 && r.json.msg === 'invalid storage selection');
  r = await req('POST', '/api/logscenter/storage/operations', { token, body: { action: 'preview', scope: { ...scopeFull, streams: [] } } });
  check('storage invalid selection streams required ret 1', r.json?.ret === 1 && r.json.msg === 'invalid storage selection');
  r = await req('POST', '/api/logscenter/storage/operations', { token, body: { action: 'preview', scope: { ...scopeFull, allStreams: true, streams: ['lucky'] } } });
  check('storage invalid selection allStreams plus streams ret 1', r.json?.ret === 1 && r.json.msg === 'invalid storage selection');
  r = await req('POST', '/api/logscenter/storage/operations', { token, body: { action: 'preview', scope: { ...scopeFull, locations: ['nope'] } } });
  check('storage unknown location selection ret 1', r.json?.ret === 1 && r.json.msg === '未知日志保存位置 nope');
  r = await req('POST', '/api/logscenter/storage/operations', { token, body: { action: 'compress', scope: { ...scopeFull, includeMemory: true } } });
  check('storage compress includeMemory invalid scope', r.json?.ret === 1 && r.json.code === 'compression_invalid_scope');
  r = await req('POST', '/api/logscenter/storage/operations', { token, body: { action: 'compress', scope: { ...scopeFull, wholeFiles: true } } });
  check('storage compress wholeFiles invalid scope', r.json?.ret === 1 && r.json.code === 'compression_invalid_scope');
  r = await req('POST', '/api/logscenter/storage/operations', { token, body: { action: 'compress', scope: { ...scopeFull, startMs: 1, endMs: 2 } } });
  check('storage compress time range invalid scope', r.json?.ret === 1 && r.json.code === 'compression_invalid_scope');
  r = await req('POST', '/api/logscenter/storage/operations', { token, body: { action: 'clear', scope: scopeFull } });
  check('storage clear without preview requires previewId', r.json?.ret === 2 && r.json.code === 'storage_preview_required');
  r = await req('POST', '/api/logscenter/storage/operations', { token, body: { action: 'clear', scope: scopeFull, previewId: 'not-a-job', confirm: true } });
  check('storage clear invalid previewId rejected', r.json?.ret === 2 && r.json.code === 'storage_preview_required');

  async function storageOp(body, label) {
    const resp = await req('POST', '/api/logscenter/storage/operations', { token, body });
    check(`${label} accepted ret 0`, resp.json?.ret === 0 && typeof resp.json?.jobId === 'string', resp.text);
    const jr = await req('GET', `/api/logscenter/backup/jobs/${resp.json.jobId}`, { token });
    return { jobId: resp.json.jobId, job: jr.json?.job, resp: jr };
  }
  let op = await storageOp({ action: 'export', scope: scopeFull }, 'storage export');
  check('storage export job done with storageResult', op.job?.type === 'storage-export' && op.job?.status === 'done' && op.job?.finished === true && op.job?.progress?.phase === 'storage-export' && op.job?.storageResult?.filesTotal >= 5 && op.job.storageResult.recordsMatched === 11 && op.job.storageResult.bytesTotal > 0 && op.job.storageResult.bytesReleased > 0);
  check('storage export job scope echoed', op.job?.storageScope?.locations?.[0] === 'fullloc' && op.job.storageScope.streams?.[0] === 'lucky' && op.job.storageScope.allStreams === false);
  const storageExportId = op.jobId;
  r = await req('GET', `/api/logscenter/backup/jobs/${storageExportId}/download`, { token });
  check('storage export download zip headers', r.status === 200 && r.contentType === 'application/zip' && (r.headers.get('content-disposition') || '').includes('logscenter-selection.zip'));
  const selZip = readZip(r.buf);
  check('storage export zip contains logs entries and export.json', selZip.entries.has('export.json') && selZip.names.some(n => /^logs\/\d{6}\.ndjson$/.test(n)), selZip.names.join(','));
  const exportMeta = JSON.parse(selZip.entries.get('export.json').toString('utf8'));
  check('storage export export.json files mapping', Array.isArray(exportMeta.files) && exportMeta.files.length >= 5 && exportMeta.files.every(f => f.locationKey === 'fullloc' && f.stream === 'lucky' && typeof f.path === 'string' && f.path.startsWith('logs/') && typeof f.originalFile === 'string'));
  check('storage export export.json result and scope', exportMeta.result?.filesProcessed >= 5 && exportMeta.result.recordsMatched === 11 && exportMeta.result.bytesTotal > 0 && exportMeta.scope?.locations?.[0] === 'fullloc');
  const firstLogName = exportMeta.files[0].path;
  const selLogs = ndjsonLines(selZip.entries.get(firstLogName).toString('utf8'));
  check('storage export log entry content valid', selLogs.length >= 1 && selLogs.every(x => x.stream === 'lucky' && typeof x.msg === 'string' && typeof x.seq === 'number' && typeof x.ts === 'number'));
  // Temp ticket download for storage export job.
  r = await req('POST', '/api/temp-access-tickets', { token, body: { method: 'GET', path: `/api/logscenter/backup/jobs/${storageExportId}/download`, module: 'logscenter', action: 'backup-download', ttlSeconds: 60 } });
  const dlTicket = r.json?.ticket;
  r = await req('GET', `/api/logscenter/backup/jobs/${storageExportId}/download?Lucky-Temp-Access-Ticket=${encodeURIComponent(dlTicket)}`);
  check('storage export download works with temp ticket', r.status === 200 && r.contentType === 'application/zip' && r.buf.subarray(0, 2).toString() === 'PK');
  // Preview + clear all fullloc data.
  op = await storageOp({ action: 'preview', scope: scopeFull }, 'storage preview');
  const previewJobId = op.jobId;
  check('storage preview job reports files/bytes/records', op.job?.type === 'storage-preview' && op.job?.status === 'done' && op.job?.storageResult?.filesTotal >= 5 && op.job.storageResult.filesDeleted >= 5 && op.job.storageResult.recordsMatched === 11 && op.job.storageResult.bytesReleased > 0 && op.job.storageResult.filesProcessed >= 5);
  r = await req('GET', '/api/logscenter/storage/jobs', { token });
  check('storage jobs list includes preview/export jobs', r.json?.ret === 0 && Array.isArray(r.json?.items) && r.json.items.some(j => j.id === previewJobId) && r.json.items.some(j => j.id === storageExportId));
  op = await storageOp({ action: 'clear', scope: scopeFull, previewId: previewJobId, confirm: true }, 'storage clear all');
  check('storage clear job done reports deleted files', op.job?.type === 'storage-clear' && op.job?.status === 'done' && op.job?.storageResult?.filesDeleted >= 5 && op.job.storageResult.bytesReleased > 0 && op.job.storageResult.recordsMatched === 11);
  check('storage clear removed fullloc stream directory', !fs.existsSync(streamDir));
  r = await req('GET', '/api/logscenter/query?stream=lucky&locationKey=fullloc&limit=10', { token });
  check('query fullloc empty after clear', r.json?.ret === 0 && r.json.logs?.length === 0 && r.json.total === 0);
  // Regenerate 6 records for partial clear/compress.
  for (let i = 0; i < 6; i++) token = await login();
  r = await req('GET', '/api/logscenter/query?stream=lucky&locationKey=fullloc&limit=100', { token });
  const regenLogs = r.json.logs || [];
  check('regenerated fullloc records available after clear', regenLogs.length === 6 && r.json.total === 6);
  const oldest = regenLogs[regenLogs.length - 1];
  const partialScope = { locations: ['fullloc'], streams: ['lucky'], allStreams: false, startMs: oldest.tsMs, endMs: oldest.tsMs + 1, wholeFiles: false, includeMemory: false };
  op = await storageOp({ action: 'preview', scope: partialScope }, 'storage partial preview');
  const partialPreviewId = op.jobId;
  check('storage partial preview matches record and rewrites/deletes file', op.job?.status === 'done' && op.job?.storageResult?.recordsMatched >= 1 && (op.job.storageResult.filesRewritten + op.job.storageResult.filesDeleted) >= 1 && op.job.storageResult.bytesReleased > 0, JSON.stringify(op.job?.storageResult));
  const matchedPartial = op.job.storageResult.recordsMatched;
  op = await storageOp({ action: 'clear', scope: partialScope, previewId: partialPreviewId, confirm: true }, 'storage partial clear');
  check('storage partial clear removes only matched record', op.job?.status === 'done' && op.job?.storageResult?.recordsMatched === matchedPartial && op.job.storageResult.filesDeleted + op.job.storageResult.filesRewritten >= 1);
  r = await req('GET', '/api/logscenter/query?stream=lucky&locationKey=fullloc&limit=100', { token });
  check('query fullloc count reduced after partial clear', r.json?.ret === 0 && r.json.total === 6 - matchedPartial && !r.json.logs.some(x => x.seq === oldest.seq));
  // allStreams preview.
  const allScope = { locations: ['fullloc'], streams: [], allStreams: true, startMs: 0, endMs: 0, wholeFiles: false, includeMemory: false };
  op = await storageOp({ action: 'preview', scope: allScope }, 'storage allStreams preview');
  check('storage allStreams preview includes lucky stream', op.job?.status === 'done' && op.job?.storageScope?.allStreams === true && op.job?.storageResult?.recordsMatched === 6 - matchedPartial && op.job.storageResult.filesTotal >= 1);
  // Compress fullloc sealed segments.
  op = await storageOp({ action: 'compress', scope: scopeFull }, 'storage compress');
  check('storage compress job done with compressed count', op.job?.type === 'storage-compress' && op.job?.status === 'done' && op.job?.storageResult?.filesCompressed >= 1 && op.job.storageResult.bytesReleased > 0 && op.job.storageResult.bytesTotal > 0);
  const dirFilesCompressed = fs.readdirSync(streamDir).sort();
  check('compressed segments renamed to .ndjson.zst', dirFilesCompressed.some(n => n.endsWith('.ndjson.zst')) && !dirFilesCompressed.some(n => /\.\d+\.ndjson$/.test(n)), dirFilesCompressed.join(','));
  const manifestAfterCompress = readJsonFile(path.join(streamDir, 'manifest.json'));
  check('manifest segments marked compressed with digest/rawSize', manifestAfterCompress.segments.filter(s => s.compressed).length >= 1 && manifestAfterCompress.segments.filter(s => s.compressed).every(s => s.name.endsWith('.ndjson.zst') && s.rawSize > 0 && typeof s.contentDigest === 'string' && s.contentDigest.length > 0));
  r = await req('GET', '/api/logscenter/query?stream=lucky&locationKey=fullloc&limit=100', { token });
  check('query reads compressed segments transparently', r.json?.ret === 0 && r.json.total === 6 - matchedPartial && r.json.logs?.length === 6 - matchedPartial && r.json.logs.every(x => x.source === 'local'));
  r = await req('GET', '/api/logscenter/export?stream=lucky&locationKey=fullloc&limit=100', { token });
  check('export reads compressed segments transparently', r.status === 200 && r.contentType === 'application/x-ndjson' && ndjsonLines(r.text).length === 6 - matchedPartial);

  // ---- G. Cleanup retention and cleanup stats ----
  const oldTsNs = (BigInt(Date.now() - 40 * 86400000) * 1000000n + 123456789n).toString();
  const recentTsNs = (BigInt(Date.now()) * 1000000n + 777n).toString();
  const oldLine = recordLine(900, oldTsNs, 'old-cleanup-segment-marker');
  const recentLine = recordLine(901, recentTsNs, 'current-cleanup-marker');
  const oldManifest = {
    version: 1, stream: 'lucky', activeFile: 'current.ndjson', activeFormatVersion: 1,
    activeDate: '2020-01-01', activeStartTs: recentTsNs, activeEndTs: recentTsNs,
    activeRecords: 1, activeSize: Buffer.byteLength(recentLine), lastSeq: 901,
    segments: [{ name: 'old.0.ndjson', formatVersion: 1, startTs: oldTsNs, endTs: oldTsNs, timeZone: 'local', size: Buffer.byteLength(oldLine), records: 1, lastSeq: 900, statsVerified: true }],
  };
  const cleanupCatalog = { version: 1, locationKey: 'cleanloc', streams: { lucky: { stream: 'lucky', manifestPath: 'luckyweb/lucky/manifest.json', activeFilePath: 'luckyweb/lucky/current.ndjson', lastSeq: 901, localBytes: Buffer.byteLength(oldLine) + Buffer.byteLength(recentLine), localFileCount: 2 } } };
  const cleanupZip = makeZip([
    ['catalog.json', JSON.stringify(cleanupCatalog, null, 2)],
    ['catalog.json.bak', JSON.stringify(cleanupCatalog, null, 2)],
    ['luckyweb/lucky/manifest.json', JSON.stringify(oldManifest, null, 2)],
    ['luckyweb/lucky/manifest.json.bak', JSON.stringify(oldManifest, null, 2)],
    ['luckyweb/lucky/current.ndjson', recentLine],
    ['luckyweb/lucky/old.0.ndjson', oldLine],
  ]);
  async function importZip(zipBuf, locationKey, filename = 'backup.zip') {
    const fd = new FormData();
    fd.append('locationKey', locationKey);
    fd.append('file', new Blob([zipBuf], { type: 'application/zip' }), filename);
    const ir = await fetch(BASE + '/api/logscenter/backup/import', { method: 'POST', headers: { 'Lucky-Admin-Token': token }, body: fd });
    const txt = await ir.text();
    let ij = null; try { ij = JSON.parse(txt); } catch {}
    let job = null;
    if (ij?.jobId) {
      const jr = await req('GET', `/api/logscenter/backup/jobs/${ij.jobId}`, { token });
      job = jr.json?.job;
    }
    return { status: ir.status, json: ij, job, text: txt };
  }
  let impRes = await importZip(cleanupZip, 'cleanloc', 'cleanup.zip');
  check('cleanup fixture import job done', impRes.json?.ret === 0 && impRes.job?.type === 'import' && impRes.job?.status === 'done' && impRes.job?.progress?.recordsImported === 2 && impRes.job?.progress?.filesTotal === 2, impRes.text);
  r = await req('GET', '/api/logscenter/query?stream=lucky&locationKey=cleanloc&limit=10', { token });
  check('cleanup fixture query returns old and current records', r.json?.ret === 0 && r.json.total === 2 && r.json.logs.some(x => x.msg === 'current-cleanup-marker') && r.json.logs.some(x => x.msg === 'old-cleanup-segment-marker'));
  r = await req('POST', '/api/logscenter/cleanup', { token, body: {} });
  check('cleanup missing confirm ret 2', r.json?.ret === 2 && r.json.msg === '请先确认操作');
  r = await req('POST', '/api/logscenter/cleanup', { token, body: { confirm: true } });
  check('cleanup performs retention deletion', r.json?.ret === 0 && r.json.result?.DeletedFiles >= 1 && r.json.result.DeletedBytes > 0 && r.json.result.RemainingBytes > 0, r.text);
  const cleanStreamDir = path.join(rootClean, 'luckyweb', 'lucky');
  check('cleanup deleted expired sealed segment only', !fs.existsSync(path.join(cleanStreamDir, 'old.0.ndjson')) && fs.existsSync(path.join(cleanStreamDir, 'current.ndjson')));
  r = await req('GET', '/api/logscenter/query?stream=lucky&locationKey=cleanloc&limit=10', { token });
  check('cleanup retained current record and query still works', r.json?.ret === 0 && r.json.total === 1 && r.json.logs[0]?.msg === 'current-cleanup-marker' && r.json.logs[0]?.source === 'local');
  r = await req('GET', '/api/logscenter/stats', { token });
  let cleanStat = r.json?.stats?.locations?.find(x => x.key === 'cleanloc');
  check('cleanup stats recorded on location', cleanStat?.cleanup?.state === 'done' && cleanStat.cleanup.deletedFiles >= 1 && cleanStat.cleanup.deletedBytes > 0 && typeof cleanStat.cleanup.lastRunAt === 'number' && cleanStat.cleanup.lastRunAt > 0, JSON.stringify(cleanStat));
  check('stats reports fullloc used bytes/files and enabled health', (() => { const f = r.json.stats.locations.find(x => x.key === 'fullloc'); return f?.enabled === true && f?.health === 'ok' && f?.pathExists === true && f?.usedBytes > 0 && f?.fileCount >= 1 && f?.cleanup && typeof f.cleanup === 'object'; })());
  check('stats localUsedBytes and localFileCount updated', r.json?.stats?.localUsedBytes > 0 && r.json?.stats?.localFileCount > 0);
  r = await req('POST', '/api/logscenter/cleanup', { token, body: { confirm: true } });
  check('cleanup second run has no extra expired files', r.json?.ret === 0 && r.json.result?.DeletedFiles === 0);
  // Stats orphan count lifecycle after cleanup; also local enabled count.
  r = await req('GET', '/api/logscenter/stats', { token });
  check('stats localEnabled stream count includes lucky', r.json?.stats?.streamsLocalEnabled >= 1 && r.json?.stats?.streamsTotal === 21);

  // ---- H. Backup export/import/jobs/download ----
  r = await req('GET', '/api/logscenter/backup/jobs', { token });
  check('backup jobs list route returns plain 404 Are you ok', r.status === 404 && r.text.trim() === 'Are you ok？' && r.contentType.startsWith('text/plain'));
  r = await req('GET', '/api/logscenter/nope', { token });
  check('unknown logscenter route plain 404', r.status === 404 && r.text.trim() === 'Are you ok？');
  r = await req('POST', '/api/logscenter/backup/export', { token, body: { locationKey: 'nope' } });
  const missingExportId = r.json?.jobId;
  check('backup export missing location job returned', r.json?.ret === 0 && typeof missingExportId === 'string');
  r = await req('GET', `/api/logscenter/backup/jobs/${missingExportId}`, { token });
  check('backup export missing location job error', r.json?.job?.status === 'error' && r.json.job.finished === true && r.json.job.error?.includes('读取日志实例 nope 的本地日志失败：logscenter.errors.unknownLocation {"location":"nope"}'));
  r = await req('POST', '/api/logscenter/backup/export', { token, body: {} });
  const emptyExportId = r.json?.jobId;
  r = await req('GET', `/api/logscenter/backup/jobs/${emptyExportId}`, { token });
  check('backup export empty body done with zero files', r.json?.job?.status === 'done' && r.json.job.result?.files === 0 && r.json.job.result?.bytes === 0 && r.json.job.progress?.filesTotal === 0);
  r = await req('GET', `/api/logscenter/backup/jobs/${emptyExportId}/download`, { token });
  const emptyZip = readZip(r.buf);
  const emptyMan = JSON.parse(emptyZip.entries.get('loghub-backup.json').toString('utf8'));
  check('empty backup zip manifest valid', r.status === 200 && r.contentType === 'application/zip' && emptyMan.version === 1 && emptyMan.locationKey === 'default' && Array.isArray(emptyMan.files) && emptyMan.files.length === 0);

  r = await req('POST', '/api/logscenter/backup/export', { token, body: { locationKey: 'fullloc' } });
  const exportJobId = r.json?.jobId;
  check('backup export fullloc job returned', r.json?.ret === 0 && typeof exportJobId === 'string');
  r = await req('GET', `/api/logscenter/backup/jobs/${exportJobId}`, { token });
  const exportJob = r.json?.job;
  check('backup export fullloc done with progress/result', exportJob?.type === 'export' && exportJob.status === 'done' && exportJob.finished === true && exportJob.progress?.phase === 'exporting' && exportJob.progress?.filesTotal >= 5 && exportJob.progress.filesProcessed === exportJob.progress.filesTotal && exportJob.progress.bytesTotal > 0 && exportJob.result?.files === exportJob.progress.filesTotal && exportJob.result.bytes === exportJob.progress.bytesTotal);
  r = await req('GET', `/api/logscenter/backup/jobs/${exportJobId}/download`, { token });
  check('backup export download zip headers', r.status === 200 && r.contentType === 'application/zip' && (r.headers.get('content-disposition') || '').includes('logscenter-backup.zip'));
  const backupZipBytes = r.buf;
  const backupZip = readZip(backupZipBytes);
  check('backup zip contains manifest/catalog/stream files', backupZip.entries.has('loghub-backup.json') && backupZip.entries.has('catalog.json') && backupZip.entries.has('catalog.json.bak') && backupZip.entries.has('luckyweb/lucky/manifest.json') && backupZip.entries.has('luckyweb/lucky/current.ndjson'), backupZip.names.join(','));
  const backupMan = JSON.parse(backupZip.entries.get('loghub-backup.json').toString('utf8'));
  check('backup loghub manifest fields', backupMan.version === 1 && backupMan.locationKey === 'fullloc' && typeof backupMan.createdAt === 'number' && backupMan.createdAt > 0 && Array.isArray(backupMan.files) && backupMan.files.length === exportJob.result.files && backupMan.files.every(f => typeof f.path === 'string' && f.size > 0 && backupZip.entries.has(f.path)));
  check('backup zip includes compressed segments', backupZip.names.some(n => n.endsWith('.ndjson.zst')));
  r = await req('GET', `/api/logscenter/backup/jobs/${exportJobId}/download`);
  check('backup download without token/ticket rejected', r.json?.ret === -1 && r.json.msg === 'login invalid');
  r = await req('POST', '/api/temp-access-tickets', { token, body: { method: 'GET', path: `/api/logscenter/backup/jobs/${exportJobId}/download`, module: 'logscenter', action: 'backup-download', ttlSeconds: 60 } });
  const backTicket = r.json?.ticket;
  r = await req('GET', `/api/logscenter/backup/jobs/${exportJobId}/download?Lucky-Temp-Access-Ticket=${encodeURIComponent(backTicket)}`);
  check('backup download works with temp ticket', r.status === 200 && r.contentType === 'application/zip' && r.buf.equals(backupZipBytes));
  r = await req('GET', `/api/logscenter/backup/jobs/${exportJobId}/download?Lucky-Temp-Access-Ticket=${encodeURIComponent(backTicket)}`);
  check('backup download temp ticket single-use', r.json?.ret === -1 && r.json.msg === 'login invalid');

  // Invalid import.
  let badImport = await importZip(Buffer.from('this is not a zip'), 'imp', 'bad.zip');
  check('backup import invalid zip job error', badImport.json?.ret === 0 && badImport.job?.type === 'import' && badImport.job?.status === 'error' && badImport.job?.error === 'zip: not a valid zip file' && badImport.job.result?.files === 0 && badImport.job.result?.bytes === 0 && badImport.job.progress?.recordsImported === 0);
  check('backup import error job download not found', (await req('GET', `/api/logscenter/backup/jobs/${badImport.json.jobId}/download`, { token })).json?.msg === '备份任务不存在');
  // Valid import of exported backup into imp location.
  let roundtrip = await importZip(backupZipBytes, 'imp', 'backup.zip');
  const expectedImported = 6 - matchedPartial;
  check('backup import roundtrip job done', roundtrip.json?.ret === 0 && roundtrip.job?.type === 'import' && roundtrip.job.status === 'done' && roundtrip.job.finished === true && roundtrip.job.progress?.phase === 'importing' && roundtrip.job.progress?.filesTotal >= 3 && roundtrip.job.progress.filesProcessed === roundtrip.job.progress.filesTotal && roundtrip.job.progress.bytesTotal > 0 && roundtrip.job.progress.bytesProcessed === roundtrip.job.progress.bytesTotal && roundtrip.job.progress.errors === 0 && roundtrip.job.progress.recordsSkipped === 0, JSON.stringify(roundtrip.job));
  check('backup import roundtrip counts records', roundtrip.job?.progress?.recordsImported === expectedImported && roundtrip.job?.result?.files >= 3 && roundtrip.job?.result?.bytes === 0, JSON.stringify(roundtrip.job?.progress));
  r = await req('GET', '/api/logscenter/query?stream=lucky&locationKey=imp&limit=100', { token });
  check('imported location query returns all records', r.json?.ret === 0 && r.json.total === expectedImported && r.json.logs?.length === expectedImported && r.json.logs.every(x => x.source === 'local' && x.msg.includes('登录成功')));
  r = await req('GET', '/api/logscenter/query?stream=lucky&locationKey=imp&limit=100&keyword=%E7%99%BB%E5%BD%95', { token });
  check('imported location keyword search works', r.json?.ret === 0 && r.json.logs?.length === expectedImported);
  r = await req('GET', '/api/logscenter/storage?stream=lucky&location=imp', { token });
  check('imported location storage inventory reports data', r.json?.total === 1 && r.json.items[0]?.locations?.some(x => x.locationKey === 'imp' && x.fileCount >= 3 && x.dataBytes > 0 && x.metadataBytes > 0));
  const impCatalog = readJsonFile(path.join(rootImp, 'catalog.json'));
  check('imported catalog rewritten to target location key', impCatalog.locationKey === 'imp' && impCatalog.streams?.lucky?.stream === 'lucky' && impCatalog.streams.lucky.localFileCount >= 3);
  const impManifest = readJsonFile(path.join(rootImp, 'luckyweb', 'lucky', 'manifest.json'));
  check('imported manifest records and compressed flags preserved', impManifest.stream === 'lucky' && impManifest.lastSeq > 0 && impManifest.segments.length >= 1 && impManifest.segments.some(s => s.compressed === true));
  check('imported files exist under target root', fs.existsSync(path.join(rootImp, 'luckyweb', 'lucky', 'manifest.json')) && fs.existsSync(path.join(rootImp, 'luckyweb', 'lucky', 'current.ndjson')));
  // Crafted valid import to imp2? reuse cleanloc fixture already imported; verify valid standalone record marker via new zip into imp.
  const imp2Line = recordLine(777, recentTsNs, 'imported-valid-marker');
  const imp2Manifest = { version: 1, stream: 'lucky', activeFile: 'current.ndjson', activeFormatVersion: 1, activeDate: '2020-01-01', activeStartTs: recentTsNs, activeEndTs: recentTsNs, activeRecords: 1, activeSize: Buffer.byteLength(imp2Line), lastSeq: 777, segments: [] };
  const imp2Catalog = { version: 1, locationKey: 'imp', streams: { lucky: { stream: 'lucky', manifestPath: 'luckyweb/lucky/manifest.json', activeFilePath: 'luckyweb/lucky/current.ndjson', lastSeq: 777, localBytes: Buffer.byteLength(imp2Line), localFileCount: 1 } } };
  const imp2Zip = makeZip([
    ['catalog.json', JSON.stringify(imp2Catalog)],
    ['luckyweb/lucky/manifest.json', JSON.stringify(imp2Manifest)],
    ['luckyweb/lucky/current.ndjson', imp2Line],
  ]);
  // Import this into a fresh location so it does not collide with roundtrip files.
  await req('POST', '/api/logscenter/locations', { token, body: { Enabled: true, Name: 'Imp2', Key: 'imp2', Root: path.join(dataDir, 'imp2-logs'), MaxTotalSizeMB: 64, CleanupTargetSizeMB: 50, QueryEnabled: true, SealedSegmentCompression: 'none' } });
  const imp2Res = await importZip(imp2Zip, 'imp2', 'single.zip');
  check('crafted single-record import done', imp2Res.job?.status === 'done' && imp2Res.job?.progress?.recordsImported === 1 && imp2Res.job?.progress?.filesTotal === 1);
  r = await req('GET', '/api/logscenter/query?stream=lucky&locationKey=imp2&limit=10&keyword=imported-valid-marker', { token });
  check('crafted single-record query marker found', r.json?.ret === 0 && r.json.total === 1 && r.json.logs[0]?.msg === 'imported-valid-marker' && r.json.logs[0]?.source === 'local');

  // Backup job GET/DELETE semantics.
  r = await req('DELETE', `/api/logscenter/backup/jobs/${exportJobId}`, { token });
  check('backup job delete ret 0', r.json?.ret === 0);
  r = await req('GET', `/api/logscenter/backup/jobs/${exportJobId}`, { token });
  check('backup job still queryable after delete call', r.json?.ret === 0 && r.json.job?.id === exportJobId);
  r = await req('DELETE', '/api/logscenter/backup/jobs/no-such-job', { token });
  check('backup delete missing ret 1', r.json?.ret === 1 && r.json.msg === '备份任务不存在');
  r = await req('GET', '/api/logscenter/backup/jobs/no-such-job/download', { token });
  check('backup download missing ret 1', r.json?.ret === 1 && r.json.msg === '备份任务不存在');
  r = await req('GET', `/api/logscenter/backup/jobs/${roundtrip.json.jobId}/download`, { token });
  check('import job download returns not found ret 1', r.json?.ret === 1 && r.json.msg === '备份任务不存在');
  r = await req('GET', '/api/logscenter/storage/operations?action=x', { token });
  check('storage operations wrong method/path 404 plain', r.status === 404 && r.text.trim() === 'Are you ok？');

  // ---- J. Persistence / restart ----
  const preRestart = await req('GET', '/api/logscenter/query?stream=lucky&locationKey=imp2&limit=10', { token });
  check('pre-restart imp2 record available', preRestart.json?.total === 1 && preRestart.json.logs[0]?.msg === 'imported-valid-marker');
  const lkcfBefore = decryptLkcf(fs.readFileSync(path.join(dataDir, 'lucky_logscenter.lkcf')));
  check('pre-restart LKCF includes locations and streams', lkcfBefore.Config.Local.Locations.some(l => l.Key === 'imp2') && lkcfBefore.StreamConfigs.webservice_abc === undefined && lkcfBefore.StreamConfigs.lucky?.locationKey === 'fullloc');
  await stopServer();
  await sleep(250);
  await startServer();
  token = await login();
  check('server restarts cleanly on same data dir', typeof token === 'string' && token.length > 50);
  r = await req('GET', '/api/logscenter/config', { token });
  check('restart preserves config modifications', r.json?.ret === 0 && r.json.config?.Query?.MaxQueryLimit === 500 && r.json.config?.Export?.MaxExportRecords === 1000 && r.json.config?.Memory?.MaxMessageBytes === 16384 && r.json.config?.Local?.RetentionCheckIntervalHours === 7);
  r = await req('GET', '/api/logscenter/locations', { token });
  const locAfter = Object.fromEntries(r.json.list.map(x => [x.Key, x]));
  check('restart preserves custom locations', ['fullloc', 'rotloc', 'imp', 'cleanloc', 'noq', 'moveloc', 'imp2'].every(k => locAfter[k]) && !locAfter.disloc && !locAfter.tempdel);
  check('restart preserves location configuration details', locAfter.fullloc?.Name === 'FullLogsRenamed' && locAfter.fullloc?.MaxRecordsPerFile === 2 && locAfter.moveloc?.Root === rootMoveNew && locAfter.noq?.QueryEnabled === false && locAfter.disloc === undefined);
  r = await req('GET', '/api/logscenter/stream?stream=lucky', { token });
  check('restart preserves lucky stream settings/history', r.json?.ret === 0 && r.json.stream?.localEnabled === true && r.json.stream?.locationKey === 'fullloc' && r.json.stream?.memoryMaxEntries === 256 && r.json.stream?.retentionDays === 7 && r.json.stream?.historyLocationKeys?.includes('rotloc'));
  r = await req('GET', '/api/logscenter/stream?stream=unknown_demo', { token });
  check('restart preserves unknown stream override', r.json?.ret === 0 && r.json.stream?.module === 'demo' && r.json.stream?.displayName === 'Demo Stream' && r.json.stream?.memoryMaxEntries === 300 && r.json.stream?.historyLocationKeys?.includes('rotloc'));
  r = await req('GET', '/api/logscenter/streams?pageSize=50', { token });
  check('restart preserves active stream list count', r.json?.total === 21 && r.json.items.some(x => x.stream === 'unknown_demo'));
  r = await req('GET', '/api/logscenter/query?stream=lucky&locationKey=imp2&limit=10', { token });
  check('restart preserves imported disk log query', r.json?.ret === 0 && r.json.total === 1 && r.json.logs[0]?.msg === 'imported-valid-marker' && r.json.logs[0]?.source === 'local');
  r = await req('GET', '/api/logscenter/query?stream=lucky&locationKey=imp&limit=100', { token });
  check('restart preserves roundtrip imported disk records', r.json?.ret === 0 && r.json.total === expectedImported && r.json.logs.every(x => x.source === 'local' && x.msg.includes('登录成功')));
  r = await req('GET', '/api/logscenter/query?stream=lucky&locationKey=cleanloc&limit=10', { token });
  check('restart preserves cleanup result on disk', r.json?.ret === 0 && r.json.total === 1 && r.json.logs[0]?.msg === 'current-cleanup-marker');
  // New login after restart writes to persisted location and appends to query.
  token = await login();
  r = await req('GET', '/api/logscenter/query?stream=lucky&locationKey=imp&limit=1', { token });
  check('query limit 1 after restart works', r.json?.ret === 0 && r.json.logs?.length === 1 && r.json.hasMore === true);
  r = await req('GET', '/api/logscenter/query?stream=lucky&limit=5', { token });
  check('post-restart in-process login log in memory', r.json?.ret === 0 && r.json.logs?.some(x => x.source === 'memory' && x.msg.includes('登录成功')));
  r = await req('GET', '/api/logscenter/stats', { token });
  check('post-restart stats retains streams/locations/local data', r.json?.ret === 0 && r.json.stats?.streamsTotal === 21 && r.json.stats?.streamsLocalEnabled >= 1 && r.json.stats?.localUsedBytes > 0 && r.json.stats?.locations?.some(x => x.key === 'fullloc' && x.enabled === true && x.health === 'ok' && x.usedBytes > 0));
  r = await req('GET', '/api/logs', { token });
  check('post-restart legacy /api/logs still available', r.json?.ret === 0 && Array.isArray(r.json?.logs) && r.json.logs.length > 0 && r.json.logsCount > 0);
  const lkcfAfter = decryptLkcf(fs.readFileSync(path.join(dataDir, 'lucky_logscenter.lkcf')));
  check('post-restart LKCF valid and persisted', lkcfAfter.ConVer === 1 && lkcfAfter.Config?.Query?.MaxQueryLimit === 500 && lkcfAfter.StreamConfigs?.lucky?.locationKey === 'fullloc' && lkcfAfter.StreamConfigs?.unknown_demo?.memoryMaxEntries === 300);
  check('post-restart temp data directory remains isolated', tmpRoot.startsWith(os.tmpdir()) && fs.existsSync(path.join(dataDir, 'lucky_logscenter.lkcf')));

  // ---- I. Stream local files + local-path-files + webservice orphan delete ----
  r = await req('DELETE', '/api/logscenter/local-path-files', { token, body: {} });
  check('local-path-files missing confirm ret 2', r.json?.ret === 2 && r.json.msg === '请先确认操作');
  r = await req('DELETE', '/api/logscenter/local-path-files', { token, body: { localPath: 'webservice/site' } });
  check('local-path-files confirm only false ret 2', r.json?.ret === 2 && r.json.msg === '请先确认操作');
  r = await req('DELETE', '/api/logscenter/local-path-files', { token, body: { confirm: true, localPath: 'x' } });
  check('local-path-files malformed shape ret 3', r.json?.ret === 3 && r.json.msg === 'webservice localPath 必须是 webservice/<规则文件夹>');
  r = await req('DELETE', '/api/logscenter/local-path-files', { token, body: { confirm: true, localPath: '/tmp/g8-lp-test' } });
  check('local-path-files absolute non-webservice shape ret 3', r.json?.ret === 3 && r.json.msg === 'webservice localPath 必须是 webservice/<规则文件夹>');
  r = await req('DELETE', '/api/logscenter/local-path-files', { token, body: { confirm: true, localPath: 'luckyweb/lucky' } });
  check('local-path-files non-webservice category ret 3', r.json?.ret === 3 && r.json.msg === '此接口只能删除 webservice 本地日志路径');
  r = await req('DELETE', '/api/logscenter/local-path-files', { token, body: { confirm: true, localPath: 'webservice/../x' } });
  check('local-path-files traversal rejected ret 3', r.json?.ret === 3 && r.json.msg === 'localPath 无效');
  r = await req('DELETE', '/api/logscenter/local-path-files', { token, body: { confirm: true, localPath: 'webservice' } });
  check('local-path-files bare webservice shape ret 3', r.json?.ret === 3 && r.json.msg === 'webservice localPath 必须是 webservice/<规则文件夹>');
  r = await req('PUT', '/api/logscenter/stream/settings', { token, body: { stream: 'webservice_abc', module: 'webservice', type: 'web_access', displayName: 'Site', localPathName: 'webservice/site', localEnabled: false, memoryMaxEntries: 256, status: 'orphan' } });
  check('webservice orphan stream created ret 0', r.json?.ret === 0);
  r = await req('GET', '/api/logscenter/stream?stream=webservice_abc', { token });
  check('webservice stream GET includes localPathName', r.json?.stream?.localPathName === 'webservice/site' && r.json.stream?.module === 'webservice' && r.json.stream?.status === 'orphan');
  r = await req('DELETE', '/api/logscenter/local-path-files', { token, body: { confirm: true, localPath: '/webservice/site', stream: 'webservice_abc' } });
  check('local-path-files valid leading slash ret 0', r.json?.ret === 0);
  r = await req('DELETE', '/api/logscenter/local-path-files', { token, body: { confirm: true, localPath: 'webservice/site', stream: 'nope', locationKey: 'nope' } });
  check('local-path-files valid plain path ret 0', r.json?.ret === 0);
  r = await req('DELETE', '/api/logscenter/stream', { token, body: { stream: 'webservice_abc', confirm: true } });
  check('orphan webservice stream delete observed ret 3', r.json?.ret === 3 && r.json.msg === '只能彻底删除所属实例已删除的日志来源，请刷新来源列表后重试。');
  r = await req('GET', '/api/logscenter/stream?stream=webservice_abc', { token });
  check('orphan webservice stream removed', r.json?.ret === 1 && r.json.msg === '日志流不存在');

  r = await req('DELETE', '/api/logscenter/stream/local-files', { token, body: {} });
  check('stream local-files missing confirm ret 2', r.json?.ret === 2 && r.json.msg === '请先确认操作');
  r = await req('DELETE', '/api/logscenter/stream/local-files', { token, body: { stream: 'lucky' } });
  check('stream local-files confirm false ret 2', r.json?.ret === 2 && r.json.msg === '请先确认操作');
  r = await req('DELETE', '/api/logscenter/stream/local-files', { token, body: { stream: 'no_such', confirm: true } });
  check('stream local-files unknown stream ret 0', r.json?.ret === 0);
  r = await req('DELETE', '/api/logscenter/stream/local-files', { token, body: { confirm: true } });
  check('stream local-files no stream ret 0', r.json?.ret === 0);
  const filesBeforeDelete = walk(rootFull).length;
  r = await req('DELETE', '/api/logscenter/stream/local-files', { token, body: { stream: 'lucky', confirm: true } });
  check('stream local-files lucky delete ret 0', r.json?.ret === 0);
  check('stream local-files removed lucky files from fullloc and rotloc and imp', !fs.existsSync(streamDir) && !fs.existsSync(path.join(rootImp, 'luckyweb', 'lucky')) && filesBeforeDelete > 0);
  r = await req('GET', '/api/logscenter/query?stream=lucky&locationKey=fullloc&limit=10', { token });
  check('query fullloc empty after stream local-files delete', r.json?.ret === 0 && r.json.total === 0 && r.json.logs?.length === 0);
  r = await req('GET', '/api/logscenter/storage?stream=lucky', { token });
  const stAfterDel = r.json?.items?.[0];
  check('storage lucky after local-files delete reports zero data', stAfterDel?.stream === 'lucky' && stAfterDel?.dataBytes === 0 && stAfterDel?.fileCount === 0 && stAfterDel?.writeState === 'enabled' && stAfterDel?.locations?.some(x => x.locationKey === 'fullloc' && x.dataBytes === 0 && x.metadataBytes === 0 && x.fileCount === 0 && x.current === true));

  // ---- K. Real Cron job lifecycle -> cron_module ingestion + hot reload ----
  const rootMod = path.join(dataDir, 'mod-logs');
  r = await req('POST', '/api/logscenter/locations', { token, body: { Enabled: true, Name: 'ModLoc', Key: 'modloc', Root: rootMod, MaxTotalSizeMB: 64, CleanupTargetSizeMB: 50, QueryEnabled: true, SealedSegmentCompression: 'none' } });
  check('module loc created', r.json?.ret === 0 && r.json?.key === 'modloc', r.text);
  const modStream0 = (await req('GET', '/api/logscenter/stream?stream=cron_module', { token })).json?.stream;
  r = await req('PUT', '/api/logscenter/stream/settings', { token, body: { stream: 'cron_module', localEnabled: true, locationKey: 'modloc', memoryMaxEntries: 256, retentionDays: 7, expectedSettings: { localEnabled: modStream0?.localEnabled, locationKey: modStream0?.locationKey, memoryMaxEntries: modStream0?.memoryMaxEntries, retentionDays: modStream0?.retentionDays, archiveEnabled: false, status: modStream0?.status } } });
  check('cron_module local logging enabled on modloc', r.json?.ret === 0, r.text);
  const cronTask0 = { Key: '', Name: 'LogsCenter Cron Job', Enable: false, OtherKey: '', Type: 8, TypeParams: '', BootDelaySeconds: 30, GroupKey: '', ExecSecond: 0, ExecMinute: 0, ExecHour: 0, Jobs: [{ Type: 'shell_option', Options: { shell_content: 'echo logscenter-module-ok', shell_timeout_seconds: 5 }, Remark: 'sh' }], Parallel: true };
  r = await req('POST', '/api/cron/list', { token, body: cronTask0 });
  check('cron job create ret 0', r.json?.ret === 0, r.text);
  let clist = (await req('GET', '/api/cron/list', { token })).json?.list || [];
  const cjob = clist.find(x => x.Name === 'LogsCenter Cron Job');
  check('cron job listed with key', !!cjob && typeof cjob.Key === 'string' && cjob.Key.length > 0, JSON.stringify(clist).slice(0, 200));
  r = await req('PUT', '/api/cron/list', { token, body: { ...cjob, Remark: 'edited', Jobs: [{ Type: 'shell_option', Options: { shell_content: 'echo logscenter-module-edited', shell_timeout_seconds: 5 }, Remark: 'sh' }] } });
  check('cron job edit ret 0', r.json?.ret === 0, r.text);
  r = await req('GET', '/api/cron/enable?key=' + encodeURIComponent(cjob.Key) + '&enable=true', { token });
  check('cron job enable ret 0', r.json?.ret === 0, r.text);
  r = await req('GET', '/api/cron/dojobs?key=' + encodeURIComponent(cjob.Key), { token });
  check('cron job trigger ret 0', r.json?.ret === 0, r.text);
  await sleep(700);
  r = await req('GET', '/api/logscenter/query?stream=cron_module&locationKey=modloc&limit=100', { token });
  const cronMsgs = (r.json?.logs || []).map(x => x.msg);
  check('cron module logs ingested to memory+disk', r.json?.ret === 0 && r.json.total >= 4 && cronMsgs.some(m => m.includes('添加计划任务 LogsCenter Cron Job')) && cronMsgs.some(m => m.includes('更新计划任务 LogsCenter Cron Job')) && cronMsgs.some(m => m.includes('手动触发计划任务 LogsCenter Cron Job')) && cronMsgs.some(m => m.includes('logscenter-module-edited')), JSON.stringify(cronMsgs).slice(0, 400));
  check('cron module disk source present', (r.json?.logs || []).some(x => x.source === 'local') && r.json.scannedFiles >= 1, JSON.stringify(r.json).slice(0, 250));
  const cronDir = path.join(rootMod, 'cron', 'cron_module');
  check('cron module real files and manifest', fs.existsSync(path.join(cronDir, 'current.ndjson')) && fs.existsSync(path.join(cronDir, 'manifest.json')) && fs.readFileSync(path.join(cronDir, 'current.ndjson'), 'utf8').includes('LogsCenter Cron Job'), '');
  r = await req('POST', '/api/logscenter/cleanup', { token, body: { confirm: true } });
  check('cleanup after cron ingestion ret 0', r.json?.ret === 0);
  r = await req('DELETE', '/api/logscenter/stream/local-files', { token, body: { stream: 'cron_module', confirm: true } });
  check('cleanup cron local files ret 0', r.json?.ret === 0 && !fs.existsSync(cronDir));

  // External LKCF edit hot reload.
  const lkcfMut = decryptLkcf(fs.readFileSync(path.join(dataDir, 'lucky_logscenter.lkcf')));
  lkcfMut.Config.Query.MaxQueryLimit = 321;
  fs.writeFileSync(path.join(dataDir, 'lucky_logscenter.lkcf'), encryptLkcf(lkcfMut));
  await sleep(800);
  r = await req('GET', '/api/logscenter/config', { token });
  check('hot reload picks up external LKCF config change', r.json?.ret === 0 && r.json?.config?.Query?.MaxQueryLimit === 321, r.text.slice(0, 180));
  lkcfMut.Config.Query.MaxQueryLimit = 500;
  fs.writeFileSync(path.join(dataDir, 'lucky_logscenter.lkcf'), encryptLkcf(lkcfMut));
  await sleep(600);
  r = await req('GET', '/api/logscenter/config', { token });
  check('hot reload restore works', r.json?.ret === 0 && r.json?.config?.Query?.MaxQueryLimit === 500, r.text.slice(0, 180));
}

let fatal = null;
try {
  await main();
} catch (e) {
  fatal = e;
  check('fatal unexpected error', false, e?.stack || String(e));
} finally {
  await stopServer();
}
console.log(`RESTORED-GO LOGSCENTER E2E RESULT: ${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
