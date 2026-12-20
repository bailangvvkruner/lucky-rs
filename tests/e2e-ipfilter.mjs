// G15 IP filter module E2E (T13a).
// Exercises /api/ipfliter: default policy, rule/subrule CRUD, edit revisions,
// member pagination/replacement, bans and history/settings, diagnose/match,
// port trap runtime capture/auto-ban/webhook/blocked-IP storage, logs,
// hot reload, LKCF v2/LevelDB persistence and restart recovery.
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(SCRIPT_DIR, '..');
const BIN = process.env.LUCKY_BIN || path.join(ROOT, 'target', 'release', 'lucky-rs');
const HTTP_PORT = Number(process.env.E2E_PORT || 19501);
const HTTPS_PORT = HTTP_PORT + 1;
const PASSWORD = 'e2e-pass-123';
const BASE = `http://127.0.0.1:${HTTP_PORT}`;
const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'lucky-ipfilter-e2e-'));
const dataDir = path.join(tmpRoot, 'data');
let proc = null, hookServer = null, serverLog = '', passed = 0, failed = 0;
const failures = [];
function check(name, cond, extra = '') {
  if (cond) { passed++; console.log(`  ok  ${name}`); }
  else { failed++; failures.push(`${name}${extra ? ': ' + extra : ''}`); console.log(`FAIL  ${name}${extra ? ': ' + extra : ''}`); }
}
const sleep = ms => new Promise(r => setTimeout(r, ms));
function tcpProbe(port) {
  return new Promise(resolve => {
    let connected = false, done = false;
    const sock = net.connect({ host: '127.0.0.1', port });
    const finish = v => { if (done) return; done = true; try { sock.destroy(); } catch {} resolve(v); };
    sock.setTimeout(1500, () => finish(false));
    sock.on('connect', () => { connected = true; });
    sock.on('close', () => finish(connected));
    sock.on('error', () => finish(false));
  });
}
const sha256 = s => crypto.createHash('sha256').update(s).digest('hex');
function crc16(buf) {
  let crc = 0;
  for (const b of buf) {
    crc ^= b << 8;
    for (let i = 0; i < 8; i++) crc = (crc & 0x8000) ? ((crc << 1) ^ 0x1021) & 0xffff : (crc << 1) & 0xffff;
  }
  return crc & 0xffff;
}
function crc32(buf) {
  let crc = 0xffffffff;
  for (const b of buf) {
    crc ^= b;
    for (let i = 0; i < 8; i++) crc = (crc & 1) ? (crc >>> 1) ^ 0xedb88320 : crc >>> 1;
  }
  return (crc ^ 0xffffffff) >>> 0;
}
function decodeLkcf(data) {
  if (data.length < 24 + 32 + 12 + 16 + 256 || data.subarray(0, 4).toString() !== 'LKCF') throw new Error('bad LKCF magic');
  if (data[4] !== 2) throw new Error('unexpected LKCF version ' + data[4]);
  const payloadLen = data.readUInt32BE(8);
  const plainLen = data.readUInt32BE(12);
  if (data.readUInt16BE(16) !== crc16(data.subarray(0, 16))) throw new Error('bad LKCF header crc16');
  const payload = data.subarray(24, 24 + payloadLen);
  if (payload.length !== payloadLen) throw new Error('truncated LKCF payload');
  if (data.readUInt32BE(18) !== crc32(payload)) throw new Error('bad LKCF payload crc32');
  const backup = data.subarray(data.length - 256);
  if (!backup.equals(data.subarray(0, 256))) throw new Error('bad LKCF backup header');
  const key = payload.subarray(0, 32), nonce = payload.subarray(32, 44);
  const ct = payload.subarray(44);
  if (ct.length < 16) throw new Error('truncated LKCF ciphertext');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, nonce);
  decipher.setAuthTag(ct.subarray(ct.length - 16));
  const plain = Buffer.concat([decipher.update(ct.subarray(0, ct.length - 16)), decipher.final()]);
  if (plain.length !== plainLen) throw new Error('LKCF plain length mismatch');
  return JSON.parse(plain.toString('utf8'));
}
function encodeLkcf(plain) {
  const key = crypto.randomBytes(32), nonce = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, nonce);
  const ct = Buffer.concat([cipher.update(plain), cipher.final()]);
  const tag = cipher.getAuthTag();
  const payload = Buffer.concat([key, nonce, ct, tag]);
  const header = Buffer.alloc(24);
  header.write('LKCF', 0, 'ascii');
  header[4] = 2; header[5] = 1; header[6] = 0; header[7] = 0;
  header.writeUInt32BE(payload.length, 8);
  header.writeUInt32BE(plain.length, 12);
  header.writeUInt16BE(crc16(header.subarray(0, 16)), 16);
  header.writeUInt32BE(crc32(payload), 18);
  const out = Buffer.concat([header, payload]);
  const backup = Buffer.alloc(256);
  out.copy(backup, 0, 0, Math.min(256, out.length));
  return Buffer.concat([out, backup]);
}
async function start() {
  serverLog = '';
  proc = spawn(BIN, [], {
    cwd: ROOT,
    env: { ...process.env, LUCKY_LISTEN: `127.0.0.1:${HTTP_PORT}`, LUCKY_TLS: '0',
      LUCKY_DATA_DIR: dataDir, LUCKY_WEB_DIR: path.join(ROOT, 'web'),
      LUCKY_ADMIN_PASSWORD: PASSWORD, RUST_LOG: 'error' },
    stdio: ['ignore', 'pipe', 'pipe'],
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
async function raw(method, p, { token, body, textBody, headers = {} } = {}) {
  const h = { ...headers };
  if (token) h['Lucky-Admin-Token'] = token;
  let b;
  if (textBody !== undefined) b = textBody;
  else if (body !== undefined) { h['Content-Type'] = 'application/json'; b = JSON.stringify(body); }
  const r = await fetch(BASE + p, { method, headers: h, body: b });
  const text = await r.text();
  let json = null; try { json = JSON.parse(text); } catch {}
  return { status: r.status, text, json, headers: r.headers };
}
async function api(method, p, opts = {}) {
  return raw(method, p, { ...opts, token });
}
async function waitForBlocked(ip, timeoutMs = 3000) {
  const end = Date.now() + timeoutMs;
  let last = null;
  while (Date.now() < end) {
    const rr = await api('GET', '/api/ipfliter/porttrap/blockedips');
    last = rr.json;
    if ((rr.json?.ips || []).some(x => x.ip === ip)) return rr.json;
    await sleep(80);
  }
  return last;
}
async function login() {
  for (let attempt = 0; attempt < 8; attempt++) {
    const sess = crypto.randomBytes(32).toString('hex');
    const cr = await fetch(BASE + '/api/login/challenge', { headers: { 'Lucky-Login-Session': sess } });
    if (cr.status === 429) { await sleep(1200); continue; }
    const c = await cr.json();
    if (!c.publicKey) { await sleep(1200); continue; }
    const payload = JSON.stringify({ account: 'lucky', password: PASSWORD, challengeId: c.challengeId, nonce: c.nonce, twoFA: '' });
    const ct = crypto.publicEncrypt({ key: c.publicKey, padding: crypto.constants.RSA_PKCS1_PADDING }, Buffer.from(payload)).toString('base64');
    const lr = await fetch(BASE + '/api/login', {
      method: 'POST', headers: { 'Content-Type': 'application/json', 'Lucky-Login-Session': sess },
      body: JSON.stringify({ challengeId: c.challengeId, cipherText: ct }),
    });
    const lj = await lr.json();
    if (lj.ret === 0) return lj.token;
    await sleep(1200);
  }
  throw new Error('login failed');
}
const isHex64 = s => typeof s === 'string' && /^[0-9a-f]{64}$/.test(s);
const isKey16 = s => typeof s === 'string' && /^[A-Za-z0-9]{16}$/.test(s);
const isUUID = s => typeof s === 'string' && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(s);
const isRFC3339 = s => typeof s === 'string' && !Number.isNaN(Date.parse(s)) && s.includes('T');

let token;
try {
  await start();
  token = await login();

  // 1. auth + baseline shapes
  let r = await raw('GET', '/api/ipfliter/list');
  check('IP filter API requires auth', r.json?.ret === -1, r.text.slice(0, 120));

  r = await api('GET', '/api/ipfliter/list');
  check('GET /list returns 3 defaults with log streams', r.status === 200 && r.json?.ret === 0 && r.json?.list?.length === 3 &&
    r.json.list.map(x => x.Key).join(',') === 'globalblacklist,blacklist,whitelist' &&
    r.json.list.every(x => x.LogStream === 'ipfilter_rule_' + sha256(x.Key)) &&
    r.json.list.map(x => x.Action).join(',') === '1,1,0', r.text.slice(0, 300));

  r = await api('GET', '/api/ipfliter/list/globalblacklist');
  check('default globalblacklist shape + fixed editRevision', r.json?.ret === 0 && r.json?.metadataOnly === false &&
    r.json?.editRevision === 'ac850fb1b326df4e278c38e6b338c7efffcd827a453ccc079fd579866116e848' &&
    r.json?.rule?.Name === 'globalblacklist' && r.json?.rule?.Key === 'globalblacklist' && r.json?.rule?.Action === 1 &&
    r.json?.rule?.SubRuleList === null && r.json?.rule?.AutoRecordTxtLimit === 2048 && r.json?.rule?.AutoRecordMemLimit === 1024,
    r.text.slice(0, 300));
  r = await api('GET', '/api/ipfliter/list/blacklist');
  check('default blacklist editRevision', r.json?.editRevision === 'ba8649989954c22f1f010192cb8d86973c623c9cba6019bcde399b0903a56989');
  r = await api('GET', '/api/ipfliter/list/whitelist');
  check('default whitelist shape + editRevision', r.json?.editRevision === '99207b5d3c03456dcb9e280db9a32ba6a8faa089ce9b67b6394b351309fa18ac' &&
    r.json?.rule?.Action === 0);
  r = await api('GET', '/api/ipfliter/list/globalblacklist?metadataOnly=true');
  check('GET rule metadataOnly hides subrule list', r.json?.metadataOnly === true && r.json?.rule?.SubRuleList === null &&
    r.json?.editRevision === 'ac850fb1b326df4e278c38e6b338c7efffcd827a453ccc079fd579866116e848');

  r = await api('GET', '/api/ipfliter/listlite');
  check('GET /listlite shape', r.json?.ret === 0 && r.json?.list?.length === 3 &&
    r.json.list.every(x => x.SubRuleList === null) && r.json?.unclaimedCollections === null, r.text.slice(0, 200));
  r = await api('GET', '/api/ipfliter/list/subrulelist/globalblacklist');
  check('subrule list is null when empty', r.json?.ret === 0 && r.json?.subRuleList === null);
  r = await api('GET', '/api/ipfliter/list/subrulelist/nope');
  check('subrule list unknown rule', r.json?.ret === 3 && r.json?.msg === 'RuleNotFoundForKey nope');
  r = await api('GET', '/api/ipfliter/list/globalblacklist/subrulelist');
  check('GET /list/:key/:subKey returns ret 4 for missing subrule', r.json?.ret === 4 && r.json?.msg === 'SubRuleNotFoundForKey [subrulelist]');
  r = await api('GET', '/api/ipfliter/list/nope');
  check('GET unknown rule returns ret 3', r.json?.ret === 3 && r.json?.msg === 'RuleNotFoundForKey nope');
  r = await api('GET', '/api/ipfliter/list/nope/e5URrvWcxnhdGY8z');
  check('GET unknown rule subrule returns RuleNotFoundForKey', r.json?.ret === 3 && r.json?.msg === 'RuleNotFoundForKey nope');

  r = await api('GET', '/api/ipfliter/autorecordipconf');
  check('GET autorecordipconf defaults', r.json?.ret === 0 && r.json?.configure?.Enable === false &&
    /^[A-Za-z0-9]{8}$/.test(r.json?.configure?.SafeURL || '') &&
    /^[A-Za-z0-9]{8}$/.test(r.json?.configure?.BasicAccount || '') &&
    /^[A-Za-z0-9]{8}$/.test(r.json?.configure?.BasicPassword || ''), r.text.slice(0, 200));
  r = await api('GET', '/api/ipfliter/oneclickrecord');
  check('oneclickrecord is license gated', r.json?.ret === 5 && r.json?.msg === 'InsufficientPermissions');

  r = await api('GET', '/api/ipfliter/porttrapconf');
  check('GET porttrapconf defaults', r.json?.ret === 0 && r.json?.configure?.Enable === false &&
    Array.isArray(r.json.configure.TCPPorts) && r.json.configure.TCPPorts.length === 0 &&
    Array.isArray(r.json.configure.UDPPorts) && r.json.configure.UDPPorts.length === 0 &&
    r.json.configure.TargetRuleKey === 'globalblacklist' &&
    JSON.stringify(r.json.configure.AllowRuleKeys) === '["whitelist"]' &&
    r.json.configure.IPv6PrefixLen === 64 && r.json.configure.WebhookMethod === 'POST' &&
    r.json.configure.WebhookRetryInterval === 500 && r.json.configure.WebhookTimeout === 30 &&
    r.json.configure.ScriptTriggerInterval === 1000 && r.json.configure.WebhookTriggerInterval === 1000 &&
    r.json?.defaultAllowIPsValidation?.hasInvalidEntries === false &&
    r.json?.defaultAllowIPsValidation?.invalidEntryCount === 0 &&
    Array.isArray(r.json.defaultAllowIPsValidation.invalidEntries) &&
    r.json.defaultAllowIPsValidation.invalidEntries.length === 0, r.text.slice(0, 300));

  r = await api('GET', '/api/ipfliter/porttrap/stats');
  check('porttrap stats default', r.json?.ret === 0 && r.json?.stats?.running === false &&
    r.json?.stats?.tcpListenerCount === 0 && r.json?.stats?.udpListenerCount === 0 &&
    r.json?.stats?.totalCaptureCount === 0 && r.json?.stats?.uniqueIPCount === 0);
  r = await api('GET', '/api/ipfliter/porttrap/logs?page=1&pageSize=20');
  check('porttrap startup logs', r.json?.ret === 0 && r.json?.total === 2 && r.json?.logs?.length === 2 &&
    r.json.logs[0].LogContent.includes('[PortTrap]') && r.json.logs[0].LogContent.includes('Not starting, disabled by configuration') &&
    r.json.logs[1].LogContent.includes('Database opened at ') && r.json.logs[1].Level === 'info' &&
    r.json.logs[0].ShowTime === false, r.text.slice(0, 300));
  r = await api('GET', '/api/ipfliter/porttrap/logs/last');
  check('porttrap logs/last insertion order', r.json?.ret === 0 && r.json?.logs?.length === 2 &&
    r.json.logs[0].LogContent.includes('Database opened at ') &&
    r.json.logs[1].LogContent.includes('Not starting, disabled by configuration'));

  r = await api('GET', '/api/ipfliter/porttrap/blockedips');
  check('blockedips empty shape', r.json?.ret === 0 && r.json?.ips === null && r.json?.page === 1 &&
    r.json?.pageSize === 20 && r.json?.total === 0);
  r = await api('GET', '/api/ipfliter/porttrap/blockedips?page=bad&pageSize=500');
  check('blockedips page/pageSize clamp', r.json?.page === 1 && r.json?.pageSize === 100 && r.json?.total === 0);
  r = await api('GET', '/api/ipfliter/porttrap/blockedips/search?q=1.2');
  check('blockedips search shape', r.json?.ret === 0 && r.json?.ips === null && r.json?.query === '1.2' &&
    r.json?.searchType === 'fuzzy' && r.json?.total === 0);
  r = await api('GET', '/api/ipfliter/porttrap/blockedips/stats');
  check('blockedips stats shape', r.json?.ret === 0 && r.json?.stats?.total === 0 &&
    JSON.stringify(r.json.stats.ports) === '{}' && JSON.stringify(r.json.stats.protocols) === '{}');
  r = await api('GET', '/api/ipfliter/porttrap/blockedips/export');
  check('blockedips export shape', r.json?.ret === 0 && r.json?.records === null && r.json?.total === 0);
  r = await api('GET', '/api/ipfliter/porttrap/blockedips/1.2.3.4');
  check('blockedip get missing', r.json?.ret === 3 && r.json?.msg === 'IP not found in records');
  r = await api('DELETE', '/api/ipfliter/porttrap/blockedips/notanip');
  check('blockedip delete idempotent', r.json?.ret === 0);
  r = await api('POST', '/api/ipfliter/porttrap/blockedips/batch-delete', { body: {} });
  check('batch-delete missing ips is HTTP 400 Invalid request', r.status === 400 && r.headers.get('content-type') === null &&
    r.json?.ret === 2 && r.json?.msg === 'Invalid request', `${r.status} ${r.text}`);
  r = await api('POST', '/api/ipfliter/porttrap/blockedips/batch-delete', { body: { ips: [] } });
  check('batch-delete empty ips', r.json?.ret === 1 && r.json?.msg === 'IPs list is empty');
  r = await api('POST', '/api/ipfliter/porttrap/blockedips/batch-delete', { body: { IPs: ['1.2.3.4'] } });
  check('batch-delete binds IPs case-insensitively', r.json?.ret === 0 && r.json?.deletedCount === 0);
  r = await api('POST', '/api/ipfliter/porttrap/blockedips/clear');
  check('blockedips clear empty', r.json?.ret === 0);
  r = await api('POST', '/api/ipfliter/porttrap/stats/reset');
  check('porttrap stats reset', r.json?.ret === 0);
  r = await api('POST', '/api/ipfliter/porttrap/blockedips/refresh-ipinfo', { body: { ips: ['1.2.3.4'] } });
  check('blockedips refresh-ipinfo', r.json?.ret === 0 && r.json?.count === 0);

  r = await api('GET', '/api/ipfliter/collections');
  check('collections empty list', r.json?.ret === 0 && Array.isArray(r.json?.collections) && r.json.collections.length === 0);
  r = await api('GET', '/api/ipfliter/collections/nope');
  check('GET collection route is 404', r.status === 404 && r.text.includes('Are you ok'));
  r = await api('GET', '/api/ipfliter/collections/nope/members');
  check('collection members not found', r.json?.ret === 1 && r.json?.msg === 'IP filter collection not found');

  r = await api('GET', '/api/ipfliter/ban-settings');
  check('ban-settings fresh defaults', r.json?.ret === 0 && r.json?.settings?.historyCapacity === 100000 &&
    r.json?.settings?.historyDays === 30);
  r = await api('GET', '/api/ipfliter/ban-history');
  check('ban-history empty shape', r.json?.ret === 0 && Array.isArray(r.json?.history?.items) && r.json.history.items.length === 0);
  r = await api('GET', '/api/ipfliter/ban-history?cursor=bad');
  check('ban-history invalid cursor', r.json?.ret === 1 && r.json?.msg === 'invalid IP filter history cursor');
  r = await api('GET', '/api/ipfliter/ban-history/export');
  check('ban-history export headers', r.status === 200 &&
    (r.headers.get('content-type') || '').startsWith('application/x-ndjson') &&
    (r.headers.get('content-disposition') || '').includes('ipfilter-legacy-history.ndjson'));
  r = await api('GET', '/api/ipfliter/member-records/globalblacklist');
  check('member-records empty', r.json?.ret === 0 && Array.isArray(r.json?.members?.items) && r.json.members.items.length === 0);
  r = await api('GET', '/api/ipfliter/member-records/globalblacklist/summary');
  check('member summary empty', r.json?.ret === 0 && r.json?.summary?.count === 0 &&
    Array.isArray(r.json?.summary?.items) && r.json.summary.items.length === 0);
  r = await api('GET', '/api/ipfliter/member-records/nope');
  check('member-records unknown rule', r.json?.ret === 1 && r.json?.msg === 'RuleNotFoundForKey nope');
  r = await api('GET', '/api/ipfliter/rule-log/globalblacklist');
  check('rule-log empty shape', r.json?.ret === 0 && Array.isArray(r.json?.history?.items) &&
    r.json.history.items.length === 0 && r.json?.history?.partial === false);
  r = await api('GET', '/api/ipfliter/rule-log/globalblacklist?cursor=x');
  check('rule-log invalid cursor', r.json?.ret === 1 && r.json?.msg === 'InvalidCursor');
  r = await api('GET', '/api/ipfliter/rule-log/nope');
  check('rule-log unknown rule', r.json?.ret === 1 && r.json?.msg === 'RuleNotFoundForKey nope');
  r = await api('GET', '/api/ipfliter/diagnose?ip=bad');
  check('diagnose invalid ip', r.json?.ret === 1 && r.json?.msg === 'invalid IP address');
  r = await api('GET', '/api/ipfliter/diagnose?ip=203.0.113.5');
  check('diagnose default allowed shape', r.json?.ret === 0 && r.json?.diagnosis?.ip === '203.0.113.5' &&
    r.json?.diagnosis?.ruleKey === 'globalblacklist' && r.json?.diagnosis?.allowed === true &&
    r.json?.diagnosis?.explicitAllowed === true && r.json?.diagnosis?.available === true &&
    Array.isArray(r.json?.diagnosis?.matches) && r.json.diagnosis.matches.length === 0 &&
    Array.isArray(r.json?.diagnosis?.bans) && r.json.diagnosis.bans.length === 0, r.text.slice(0, 300));

  r = await api('GET', '/api/ipfliter/portal/target?rule=globalblacklist');
  check('portal target rule-level', r.json?.ret === 0 && r.json?.target?.rule === 'globalblacklist' &&
    r.json?.target?.accept === false && r.json?.target?.name === 'globalblacklist' &&
    r.json?.target?.type === 'members' && r.json?.target?.available === true &&
    r.json?.target?.view === true && r.json?.target?.add === true && r.json?.target?.remove === true);
  r = await api('GET', '/api/ipfliter/portal/target?rule=whitelist&accept=true');
  check('portal target accepts action match', r.json?.target?.available === true && r.json?.target?.name === 'whitelist');
  r = await api('GET', '/api/ipfliter/portal/target?rule=whitelist&accept=false');
  check('portal target action mismatch unavailable', r.json?.target?.available === false &&
    r.json?.target?.name === '' && r.json?.target?.type === '');
  r = await api('GET', '/api/ipfliter/portal/target?rule=nope');
  check('portal target unknown rule', r.json?.ret === 0 && r.json?.target?.available === false &&
    r.json?.target?.rule === 'nope');
  r = await api('GET', '/api/ipfliter/bans');
  check('GET /bans is 404', r.status === 404 && r.text.includes('Are you ok'));
  r = await api('GET', '/api/ipfliter/does-not-exist');
  check('unknown ipfilter route is 404', r.status === 404 && r.text.includes('Are you ok'));

  // 2. rule creation, subrules, validation, revisions
  r = await api('POST', '/api/ipfliter/list', { body: {} });
  check('add rule empty name', r.json?.ret === 7 && r.json?.msg === 'RuleNameCannotBeEmpty');
  r = await api('POST', '/api/ipfliter/list', { body: { Name: '' } });
  check('add rule blank name', r.json?.ret === 7 && r.json?.msg === 'RuleNameCannotBeEmpty');
  r = await api('POST', '/api/ipfliter/list', { body: { Name: 'e2e-deny', Action: 1 } });
  check('add rule succeeds and returns key', r.json?.ret === 0 && isKey16(r.json?.Key), r.text);
  const ruleKey = r.json.Key;
  r = await api('GET', `/api/ipfliter/list/${ruleKey}`);
  check('new rule defaults', r.json?.ret === 0 && r.json?.rule?.Name === 'e2e-deny' &&
    r.json?.rule?.Action === 1 && r.json?.rule?.SubRuleList === null &&
    r.json?.rule?.AutoRecordTxtLimit === 0 && r.json?.rule?.AutoRecordMemLimit === 0 && isHex64(r.json?.editRevision));
  r = await api('POST', '/api/ipfliter/list', { body: { Name: 'overflow', Action: 1 } });
  check('license quota max 4 rules', r.json?.ret === 6 && r.json?.msg === 'InsufficientPermissionsToAddNewRule');

  r = await api('POST', `/api/ipfliter/list/${ruleKey}`, { body: { Type: 'txt', IPTextSets: 'bad' } });
  check('add txt subrule validates IP text', r.json?.ret === 3 &&
    r.json?.msg === 'SubRuleConfigurationError invalid IP or CIDR: bad');
  r = await api('POST', `/api/ipfliter/list/${ruleKey}`, { body: { Type: 'ip_info_keyword' } });
  check('add keyword subrule requires keywords', r.json?.ret === 3 &&
    r.json?.msg === 'SubRuleConfigurationError IPInfoKeywordFilterKeywordsCannotBeEmpty');
  r = await api('POST', `/api/ipfliter/list/${ruleKey}`, { body: { Type: 'ipdb' } });
  check('add ipdb subrule license gated', r.json?.ret === 3 && r.json?.msg === 'InsufficientPermissions');
  r = await api('POST', `/api/ipfliter/list/${ruleKey}`, { body: { Type: 'collection' } });
  check('add collection subrule requires existing collection', r.json?.ret === 1 && r.json?.msg === 'InvalidIPFilterMember');
  r = await api('POST', `/api/ipfliter/list/${ruleKey}`, { textBody: '{', headers: { 'Content-Type': 'application/json' } });
  check('malformed add-sub JSON returns BindJSONError', r.status === 400 && r.headers.get('content-type') === null &&
    r.json?.ret === 2 && r.json?.msg === 'BindJSONError unexpected EOF', `${r.status} ${r.text}`);

  r = await api('POST', `/api/ipfliter/list/${ruleKey}`, { body: {
    Type: 'txt', Enable: true, LongTermValid: true, Remark: 'members', IPTextSets: '1.2.3.4\n5.6.7.0/24\n8.8.8.8',
  } });
  check('add txt member subrule', r.json?.ret === 0, r.text);
  r = await api('POST', `/api/ipfliter/list/${ruleKey}`, { body: {
    Type: 'txt', Enable: false, LongTermValid: true, Remark: 'disabled', IPTextSets: '1.2.3.4',
  } });
  check('add disabled txt subrule', r.json?.ret === 0);
  r = await api('POST', `/api/ipfliter/list/${ruleKey}`, { body: {
    Type: 'txt', Enable: true, LongTermValid: false, ValidTimestamp: 1, Remark: 'expired', IPTextSets: '1.2.3.4',
  } });
  check('add expired txt subrule', r.json?.ret === 0);
  r = await api('POST', `/api/ipfliter/list/${ruleKey}`, { body: {
    Type: 'ip_info_keyword', Enable: true, LongTermValid: true, Remark: 'kw',
    IPInfoKeywordFilter: { IncludeKeywords: [' foo '], ExcludeKeywords: ['bar'] },
  } });
  check('add ip_info_keyword subrule', r.json?.ret === 0);

  r = await api('GET', `/api/ipfliter/list/${ruleKey}`);
  const subs = r.json?.rule?.SubRuleList || [];
  check('rule has 4 subrules with normalized fields', subs.length === 4 &&
    subs[0].Remark === 'members' && subs[0].Type === 'txt' && subs[0].IPTextSets === '1.2.3.4\n5.6.7.0/24\n8.8.8.8' &&
    subs[0].Enable === true && subs[0].LongTermValid === true && subs[0].ValidTimestamp === 0 &&
    subs[0].InvalidIPTextEntryCount === 0 && subs[0].InvalidIPTextEntriesPreview === null &&
    subs[0].IPInfoKeywordFilter.Source === '' && subs[0].IPInfoKeywordFilter.IncludeKeywords === null, JSON.stringify(subs[0]).slice(0, 300));
  check('disabled/expired/keyword subrules normalized', subs[1].Enable === false && subs[1].LongTermValid === true &&
    subs[2].LongTermValid === false && subs[2].ValidTimestamp === 1 &&
    subs[3].Type === 'ip_info_keyword' && subs[3].IPInfoKeywordFilter.Source === 'basic' &&
    JSON.stringify(subs[3].IPInfoKeywordFilter.IncludeKeywords) === '["foo"]' &&
    JSON.stringify(subs[3].IPInfoKeywordFilter.ExcludeKeywords) === '["bar"]' &&
    subs[3].IPInfoKeywordFilter.IncludeMode === 'all' && subs[3].IPInfoKeywordFilter.ExcludeMode === 'any', JSON.stringify(subs.slice(1)).slice(0, 500));
  const s1 = subs[0].Key, s2 = subs[1].Key, s3 = subs[2].Key, s4 = subs[3].Key;
  check('generated subrule keys are 16 alnum', [s1, s2, s3, s4].every(isKey16));

  r = await api('GET', `/api/ipfliter/list/subrulelist/${ruleKey}`);
  check('subrule list includes EffectiveDeadline only for timed subrules', r.json?.ret === 0 &&
    r.json?.subRuleList?.length === 4 &&
    r.json.subRuleList[0].IPTextSetsCount === 3 &&
    !('EffectiveDeadline' in r.json.subRuleList[0]) &&
    r.json.subRuleList[2].EffectiveDeadline === 1 &&
    r.json.subRuleList[3].Type === 'ip_info_keyword', r.text.slice(0, 400));
  r = await api('GET', `/api/ipfliter/list/${ruleKey}/${s1}`);
  check('GET single subrule shape', r.json?.ret === 0 && isHex64(r.json?.editRevision) &&
    r.json?.subRule?.Key === s1 && r.json?.subRule?.IPTextSets === '1.2.3.4\n5.6.7.0/24\n8.8.8.8');

  // match endpoint semantics
  r = await api('POST', `/api/ipfliter/list/${ruleKey}/${s1}/match`, { body: { ip: '1.2.3.4' } });
  check('match exact txt member', r.json?.ret === 0 && r.json?.result?.matched === true &&
    r.json?.result?.effectiveMatched === true && r.json?.result?.enabled === true &&
    r.json?.result?.valid === true && r.json?.result?.type === 'txt');
  r = await api('POST', `/api/ipfliter/list/${ruleKey}/${s1}/match`, { body: { ip: '5.6.7.9' } });
  check('match CIDR member', r.json?.result?.matched === true && r.json?.result?.effectiveMatched === true);
  r = await api('POST', `/api/ipfliter/list/${ruleKey}/${s1}/match`, { body: { ip: '::ffff:1.2.3.4' } });
  check('match unmaps IPv4-mapped IPv6', r.json?.result?.matched === true);
  r = await api('POST', `/api/ipfliter/list/${ruleKey}/${s1}/match`, { body: { ip: '2001:db8::1' } });
  check('match non-member false', r.json?.result?.matched === false && r.json?.result?.effectiveMatched === false);
  r = await api('POST', `/api/ipfliter/list/${ruleKey}/${s1}/match`, { body: { ip: '1.2.3.4/24' } });
  check('match rejects CIDR query', r.json?.ret === 1 && r.json?.msg === 'InvalidIPAddress');
  r = await api('POST', `/api/ipfliter/list/${ruleKey}/${s2}/match`, { body: { ip: '1.2.3.4' } });
  check('match disabled subrule reports matched but not effective', r.json?.result?.matched === true &&
    r.json?.result?.effectiveMatched === false && r.json?.result?.enabled === false && r.json?.result?.valid === true);
  r = await api('POST', `/api/ipfliter/list/${ruleKey}/${s3}/match`, { body: { ip: '1.2.3.4' } });
  check('match expired subrule reports matched but invalid', r.json?.result?.matched === true &&
    r.json?.result?.effectiveMatched === false && r.json?.result?.enabled === true && r.json?.result?.valid === false);
  r = await api('POST', `/api/ipfliter/list/${ruleKey}/${s4}/match`, { body: { ip: '1.2.3.4' } });
  check('match keyword subrule shape', r.json?.result?.matched === false && r.json?.result?.type === 'ip_info_keyword');

  // enable toggle
  r = await api('GET', `/api/ipfliter/list/${ruleKey}/${s2}/true`);
  check('enable subrule endpoint', r.json?.ret === 0);
  r = await api('GET', `/api/ipfliter/list/${ruleKey}/${s2}`);
  check('subrule enabled after toggle', r.json?.subRule?.Enable === true);
  r = await api('GET', `/api/ipfliter/list/${ruleKey}/${s2}/false`);
  check('disable subrule endpoint', r.json?.ret === 0);
  r = await api('GET', `/api/ipfliter/list/${ruleKey}/${s2}`);
  check('subrule disabled after toggle', r.json?.subRule?.Enable === false);

  // subrule PUT validation and update
  let gsub = await api('GET', `/api/ipfliter/list/${ruleKey}/${s1}`);
  let subRev = gsub.json.editRevision;
  let subBody = { ...gsub.json.subRule };
  r = await api('PUT', `/api/ipfliter/list/${ruleKey}/${s1}`, { body: { ...subBody, Key: s1, Remark: 'x' } });
  check('PUT subrule missing revision conflicts', r.json?.ret === 3 && r.json?.msg === 'RuleEditConflict');
  r = await api('PUT', `/api/ipfliter/list/${ruleKey}/${s1}`, { body: { ...subBody, Key: 'aaaaaaaaaaaaaaaa', EditRevision: subRev } });
  check('PUT subrule key mismatch', r.json?.ret === 3 && r.json?.msg === 'SubRuleConfigurationError key mismatch');
  r = await api('PUT', `/api/ipfliter/list/${ruleKey}/${s1}`, { body: { ...subBody, Key: s1, IPTextSets: 'bad', EditRevision: subRev } });
  check('PUT subrule invalid IP text', r.json?.ret === 3 && r.json?.msg === 'SubRuleConfigurationError invalid IP or CIDR: bad');
  r = await api('PUT', `/api/ipfliter/list/${ruleKey}/${s1}`, { body: {
    ...subBody, Key: s1, Remark: 'members2', MemberSource: 'manual',
    IPTextSets: '1.2.3.4\n5.6.7.0/24\n8.8.8.8\n9.9.9.9', EditRevision: subRev,
  } });
  check('PUT subrule succeeds with ret 0', r.json?.ret === 0 && Object.keys(r.json || {}).length === 1, r.text);
  r = await api('GET', `/api/ipfliter/list/${ruleKey}/${s1}`);
  check('PUT subrule updated fields and revision', isHex64(r.json?.editRevision) && r.json.editRevision !== subRev &&
    r.json?.subRule?.Key === s1 && r.json?.subRule?.Remark === 'members2' &&
    r.json?.subRule?.MemberSource === 'manual' &&
    r.json?.subRule?.IPTextSets === '1.2.3.4\n5.6.7.0/24\n8.8.8.8\n9.9.9.9', r.text.slice(0, 400));

  // subrule order endpoint
  r = await api('PUT', `/api/ipfliter/list/subrulelist/order/${ruleKey}`, { body: { keys: [s1] } });
  check('order endpoint rejects object body', r.status === 400 && r.json?.ret === 2 &&
    r.json?.msg === 'BindJSONError json: cannot unmarshal object into Go value of type []string', r.text);
  r = await api('PUT', `/api/ipfliter/list/subrulelist/order/${ruleKey}`, { body: [s1] });
  check('order endpoint validates count', r.json?.ret === 3 &&
    r.json?.msg === 'OrderListCountMismatch: submitted 1 keys but actual subRule count is 4', r.text);
  r = await api('PUT', `/api/ipfliter/list/subrulelist/order/${ruleKey}`, { body: [s1, s2, s3, 'nope'] });
  check('order endpoint validates keys', r.json?.ret === 3 && r.json?.msg === 'SubRuleNotFoundForKey nope');
  r = await api('PUT', `/api/ipfliter/list/subrulelist/order/${ruleKey}`, { body: [s4, s1, s2, s3] });
  check('order endpoint reorders subrules', r.json?.ret === 0);
  r = await api('GET', `/api/ipfliter/list/${ruleKey}`);
  check('rule subrule order updated', r.json?.rule?.SubRuleList?.map(x => x.Key).join(',') === [s4, s1, s2, s3].join(','));

  // delete subrule
  r = await api('DELETE', `/api/ipfliter/list/${ruleKey}/${s2}`);
  check('delete subrule', r.json?.ret === 0);
  r = await api('GET', `/api/ipfliter/list/${ruleKey}`);
  check('deleted subrule gone', r.json?.rule?.SubRuleList?.length === 3 &&
    !r.json.rule.SubRuleList.some(x => x.Key === s2));

  // rule PUT validation and update
  let gRule = await api('GET', `/api/ipfliter/list/${ruleKey}`);
  let ruleRev = gRule.json.editRevision;
  let ruleObj = gRule.json.rule;
  r = await api('PUT', `/api/ipfliter/list/${ruleKey}`, { body: { ...ruleObj, EditRevision: '' } });
  check('PUT rule missing revision', r.json?.ret === 6 && r.json?.msg === 'RuleEditConflict');
  r = await api('PUT', `/api/ipfliter/list/${ruleKey}`, { body: { ...ruleObj, EditRevision: 'bad' } });
  check('PUT rule bad revision', r.json?.ret === 6 && r.json?.msg === 'RuleEditConflict');
  r = await api('PUT', `/api/ipfliter/list/${ruleKey}`, { body: { ...ruleObj, Name: '', EditRevision: ruleRev } });
  check('PUT rule empty name', r.json?.ret === 7 && r.json?.msg === 'RuleNameCannotBeEmpty');
  r = await api('PUT', `/api/ipfliter/list/${ruleKey}`, { body: { ...ruleObj, EditRevision: ruleRev,
    SubnetPolicies: { ipv4: { mode: 'block', prefixBits: 15, threshold: 8, windowSeconds: 600, banSeconds: 1800 }, ipv6: { mode: 'off' } } } });
  check('PUT rule subnet validation', r.json?.ret === 7 && r.json?.msg === 'invalid subnet policy mode or prefix (/16 to /28)', r.text);
  r = await api('PUT', `/api/ipfliter/list/${ruleKey}`, { body: { ...ruleObj, EditRevision: ruleRev,
    SubnetPolicies: { ipv4: { mode: 'block', prefixBits: 24, threshold: 8, windowSeconds: 600, banSeconds: 1800, exclusions: [] }, ipv6: { mode: 'off' } } } });
  check('PUT rule subnet wrong JSON type', r.status === 400 && r.headers.get('content-type') === null && r.json?.ret === 2 &&
    r.json?.msg === 'BindJSONError json: cannot unmarshal array into Go struct field .SubnetPolicies.ipv4.exclusions of type string', `${r.status} ${r.text}`);
  r = await api('PUT', `/api/ipfliter/list/${ruleKey}`, { body: { ...ruleObj, EditRevision: ruleRev,
    SubRuleList: [{ Key: 'bbbbbbbbbbbbbbbb', Type: 'txt', Enable: true, LongTermValid: true, IPTextSets: 'bad' }] } });
  check('PUT rule subrule validation', r.json?.ret === 7 && r.json?.msg === 'invalid IP or CIDR: bad', r.text);
  r = await api('PUT', `/api/ipfliter/list/${ruleKey}`, { body: {
    ...ruleObj, Name: 'e2e-deny-meta', AutoRecordTxtLimit: 100, AutoRecordMemLimit: 50,
    EditRevision: ruleRev, MetadataOnly: true,
  } });
  check('PUT rule metadataOnly updates name/limits and preserves subrules', r.json?.ret === 0);
  r = await api('GET', `/api/ipfliter/list/${ruleKey}`);
  check('metadataOnly result keeps subrules', r.json?.rule?.Name === 'e2e-deny-meta' &&
    r.json?.rule?.AutoRecordTxtLimit === 100 && r.json?.rule?.AutoRecordMemLimit === 50 &&
    r.json?.rule?.SubRuleList?.length === 3 && r.json?.editRevision !== ruleRev);
  ruleRev = r.json.editRevision; ruleObj = r.json.rule;
  r = await api('PUT', `/api/ipfliter/list/${ruleKey}`, { body: {
    ...ruleObj, Name: 'e2e-deny2', Action: 1, AutoRecordTxtLimit: 2048, AutoRecordMemLimit: 1024,
    SubnetPolicies: {
      ipv4: { mode: 'block', prefixBits: 24, threshold: 8, windowSeconds: 600, banSeconds: 1800 },
      ipv6: { mode: 'off', prefixBits: 64, threshold: 16, windowSeconds: 600, banSeconds: 1800 },
    },
    EditRevision: ruleRev,
  } });
  check('PUT rule full update with subnet policy', r.json?.ret === 0, r.text);
  r = await api('GET', `/api/ipfliter/list/${ruleKey}`);
  check('full rule update persisted', r.json?.rule?.Name === 'e2e-deny2' && r.json?.rule?.Action === 1 &&
    r.json?.rule?.AutoRecordTxtLimit === 2048 && r.json?.rule?.AutoRecordMemLimit === 1024 &&
    r.json?.rule?.SubnetPolicies?.ipv4?.mode === 'block' && r.json?.rule?.SubnetPolicies?.ipv4?.prefixBits === 24 &&
    r.json?.rule?.SubnetPolicies?.ipv6?.mode === 'off' && r.json?.rule?.SubRuleList?.length === 3, r.text.slice(0, 500));

  // reserved rule key forcing
  for (const rk of ['globalblacklist', 'blacklist', 'whitelist']) {
    const g = await api('GET', `/api/ipfliter/list/${rk}?metadataOnly=true`);
    const expectedAction = rk === 'whitelist' ? 0 : 1;
    const put = await api('PUT', `/api/ipfliter/list/${rk}`, { body: {
      Name: '', Action: 9, Key: 'ignored', AutoRecordTxtLimit: g.json.rule.AutoRecordTxtLimit,
      AutoRecordMemLimit: g.json.rule.AutoRecordMemLimit, EditRevision: g.json.editRevision, MetadataOnly: true,
    } });
    const after = await api('GET', `/api/ipfliter/list/${rk}?metadataOnly=true`);
    check(`reserved ${rk} forces name/action`, put.json?.ret === 0 && after.json?.rule?.Name === rk &&
      after.json?.rule?.Action === expectedAction && after.json?.rule?.Key === rk);
  }

  // members GET pagination/filter/text and PUT replacement
  r = await api('GET', `/api/ipfliter/rules/${ruleKey}/${s1}/members`);
  check('rule members list shape', r.json?.ret === 0 && isHex64(r.json?.revision) &&
    r.json?.members?.total === 4 && JSON.stringify(r.json.members.items) ===
      JSON.stringify(['1.2.3.4', '5.6.7.0/24', '8.8.8.8', '9.9.9.9']), r.text.slice(0, 300));
  const memberRev = r.json.revision;
  r = await api('GET', `/api/ipfliter/rules/${ruleKey}/${s1}/members?offset=1`);
  check('rule members offset', JSON.stringify(r.json?.members?.items) === JSON.stringify(['5.6.7.0/24', '8.8.8.8', '9.9.9.9']) &&
    r.json?.members?.total === 4);
  r = await api('GET', `/api/ipfliter/rules/${ruleKey}/${s1}/members?limit=2`);
  check('rule members limit sets next', JSON.stringify(r.json?.members?.items) === JSON.stringify(['1.2.3.4', '5.6.7.0/24']) &&
    r.json?.members?.next === 2 && r.json?.members?.total === 4);
  r = await api('GET', `/api/ipfliter/rules/${ruleKey}/${s1}/members?offset=1&limit=1`);
  check('rule members offset+limit next absolute', JSON.stringify(r.json?.members?.items) === JSON.stringify(['5.6.7.0/24']) &&
    r.json?.members?.next === 2 && r.json?.members?.total === 4);
  r = await api('GET', `/api/ipfliter/rules/${ruleKey}/${s1}/members?search=9.9`);
  check('rule members search', JSON.stringify(r.json?.members?.items) === JSON.stringify(['9.9.9.9']) &&
    r.json?.members?.total === 4);
  r = await api('GET', `/api/ipfliter/rules/${ruleKey}/${s1}/members?format=text`);
  check('rule members format=text', r.status === 200 && r.text === '1.2.3.4\n5.6.7.0/24\n8.8.8.8\n9.9.9.9' &&
    (r.headers.get('content-type') || '').startsWith('text/plain'));
  r = await api('GET', `/api/ipfliter/rules/${ruleKey}/${s4}/members`);
  check('members endpoint rejects non-txt subrule', r.json?.ret === 1 && r.json?.msg === 'InvalidIPFilterMember');
  r = await api('PUT', `/api/ipfliter/rules/${ruleKey}/${s1}/members?revision=bad`, { textBody: '1.2.3.4', headers: { 'Content-Type': 'text/plain' } });
  check('replace members bad revision', r.json?.ret === 1 && r.json?.msg === 'RuleEditConflict');
  r = await api('PUT', `/api/ipfliter/rules/${ruleKey}/${s1}/members?revision=${memberRev}`, { textBody: 'bad', headers: { 'Content-Type': 'text/plain' } });
  check('replace members invalid address', r.json?.ret === 1 && r.json?.msg === 'ParseAddr("bad"): unable to parse IP');
  r = await api('PUT', `/api/ipfliter/rules/${ruleKey}/${s1}/members?revision=${memberRev}`, { textBody: 'bad/24', headers: { 'Content-Type': 'text/plain' } });
  check('replace members invalid prefix', r.json?.ret === 1 && r.json?.msg === 'ParsePrefix("bad/24"): unable to parse IP');
  r = await api('PUT', `/api/ipfliter/rules/${ruleKey}/${s1}/members?revision=${memberRev}`, {
    textBody: '1.2.3.4\n9.9.9.9\n10.0.0.0/8', headers: { 'Content-Type': 'text/plain' },
  });
  check('replace members succeeds with update summary', r.json?.ret === 0 && r.json?.update?.ruleKey === ruleKey &&
    r.json?.update?.subRuleKey === s1 && r.json?.update?.added === 1 && r.json?.update?.removed === 2 &&
    r.json?.update?.total === 3 && r.json?.update?.source === 'manual' && isRFC3339(r.json?.update?.at), r.text);
  r = await api('GET', `/api/ipfliter/list/${ruleKey}/${s1}`);
  check('replaced members stored and source manual', r.json?.subRule?.IPTextSets === '1.2.3.4\n9.9.9.9\n10.0.0.0/8' &&
    r.json?.subRule?.MemberSource === 'manual');

  // remove-exact order and log
  let curSub = await api('GET', `/api/ipfliter/list/${ruleKey}/${s1}`);
  const curSubRev = curSub.json.editRevision;
  r = await api('POST', '/api/ipfliter/members/remove-exact', { body: {} });
  check('remove-exact empty body', r.json?.ret === 1 && r.json?.msg === 'InvalidIPFilterMember');
  r = await api('POST', '/api/ipfliter/members/remove-exact', { body: { ruleKey: ruleKey, address: '1.2.3.4', revision: 1 } });
  check('remove-exact numeric revision bind error', r.json?.ret === 1 && r.json?.msg === 'InvalidIPFilterMember');
  r = await api('POST', '/api/ipfliter/members/remove-exact', { body: { ruleKey: ruleKey, address: '1.2.3.4', revision: curSubRev } });
  check('remove-exact missing subKey', r.json?.ret === 1 && r.json?.msg === 'SubRuleNotFoundForKey []');
  r = await api('POST', '/api/ipfliter/members/remove-exact', { body: { ruleKey: 'nope', address: '1.2.3.4' } });
  check('remove-exact unknown rule', r.json?.ret === 1 && r.json?.msg === 'RuleNotFoundForKey nope');
  r = await api('POST', '/api/ipfliter/members/remove-exact', { body: { ruleKey: ruleKey, subRuleKey: s1, address: 'bad', revision: curSubRev } });
  check('remove-exact rejects non-IP', r.json?.ret === 1 && r.json?.msg === 'IP filter removal requires an exact IP member');
  r = await api('POST', '/api/ipfliter/members/remove-exact', { body: { ruleKey: ruleKey, subRuleKey: s1, address: '10.0.0.0/8', revision: curSubRev } });
  check('remove-exact rejects CIDR', r.json?.ret === 1 && r.json?.msg === 'IP filter removal requires an exact IP member');
  r = await api('POST', '/api/ipfliter/members/remove-exact', { body: { ruleKey: ruleKey, subRuleKey: s1, address: '1.2.3.4', revision: 'bad' } });
  check('remove-exact existing member with bad revision conflicts', r.json?.ret === 1 && r.json?.msg === 'RuleEditConflict');
  r = await api('POST', '/api/ipfliter/members/remove-exact', { body: { ruleKey: ruleKey, subRuleKey: s1, address: '1.2.3.4', revision: curSubRev } });
  check('remove-exact removes member with matching revision', r.json?.ret === 0, r.text);
  r = await api('POST', '/api/ipfliter/members/remove-exact', { body: { ruleKey: ruleKey, subRuleKey: s1, address: '1.2.3.4', revision: curSubRev } });
  check('remove-exact second time reports gone', r.json?.ret === 1 && r.json?.msg === 'IP filter member no longer exists');
  r = await api('POST', '/api/ipfliter/members/remove-exact', { body: { ruleKey: ruleKey, subRuleKey: s1, address: '9.9.9.9', revision: 'bad' } });
  check('remove-exact existing member with bad revision', r.json?.ret === 1 && r.json?.msg === 'RuleEditConflict');
  let freshSub = await api('GET', `/api/ipfliter/list/${ruleKey}/${s1}`);
  r = await api('POST', '/api/ipfliter/members/remove-exact', { body: { ruleKey: ruleKey, subRuleKey: s1, address: '9.9.9.9', revision: freshSub.json.editRevision } });
  check('remove-exact accepts member with matching revision', r.json?.ret === 0, r.text);
  r = await api('GET', `/api/ipfliter/list/${ruleKey}/${s1}`);
  check('remove-exact removed only requested member', r.json?.subRule?.IPTextSets === '10.0.0.0/8');

  // 3. bans
  r = await api('POST', '/api/ipfliter/bans', { textBody: '{', headers: { 'Content-Type': 'application/json' } });
  check('POST bans malformed JSON', r.status === 200 && r.json?.ret === 1 && r.json?.msg === 'InvalidIPFilterBan');
  r = await api('POST', '/api/ipfliter/bans', { body: {} });
  check('POST bans missing fields', r.json?.ret === 1 && r.json?.msg === 'InvalidIPFilterBan');
  r = await api('POST', '/api/ipfliter/bans', { body: { address: '1.2.3.4', ruleKey: ruleKey, reason: 'r', requestId: 'b1' } });
  check('POST ban creates record', r.json?.ret === 0 && r.json?.ban?.ruleKey === ruleKey &&
    r.json?.ban?.address === '1.2.3.4' && r.json?.ban?.source === 'manual' &&
    r.json?.ban?.sourceName === 'ipfilter' && r.json?.ban?.reasonCode === 'manual' &&
    r.json?.ban?.reason === 'r' && r.json?.ban?.actor === 'lucky' && r.json?.ban?.requestId === 'b1' &&
    r.json?.ban?.origin === 'individual' && isUUID(r.json?.ban?.id) && r.json?.ban?.ruleName === 'e2e-deny2' &&
    isRFC3339(r.json?.ban?.createdAt) && isRFC3339(r.json?.ban?.updatedAt) && r.json?.ban?.revision === 1 &&
    !('accept' in r.json.ban) && !('expiresAt' in r.json.ban), r.text.slice(0, 400));
  const ban1 = r.json.ban;
  r = await api('POST', '/api/ipfliter/bans', { body: { address: '1.2.3.4', ruleKey: ruleKey, reason: 'r', requestId: 'b1' } });
  check('POST ban idempotent replay returns same record', r.json?.ret === 0 && r.json?.ban?.id === ban1.id &&
    r.json?.ban?.createdAt === ban1.createdAt, r.text.slice(0, 250));
  r = await api('POST', '/api/ipfliter/bans', { body: { address: '1.2.3.4', ruleKey: ruleKey, reason: 'different', requestId: 'b1' } });
  check('POST ban conflicting requestId rejected', r.json?.ret === 1 &&
    r.json?.msg === 'IP filter member request ID is already in use');
  r = await api('POST', '/api/ipfliter/bans', { body: { address: '1.2.3.4', ruleKey: ruleKey, reason: 'r', requestId: 'b1', expiresAt: '2030-01-01T00:00:00Z' } });
  check('POST ban conflicting expiry rejected', r.json?.ret === 1 &&
    r.json?.msg === 'IP filter member request ID is already in use');

  r = await api('POST', '/api/ipfliter/bans', { body: { address: 'bad', ruleKey: ruleKey, reason: 'r', requestId: 'b-bad' } });
  check('POST ban bad address', r.json?.ret === 1 && r.json?.msg === 'ParseAddr("bad"): unable to parse IP');
  r = await api('POST', '/api/ipfliter/bans', { body: { address: 'bad/24', ruleKey: ruleKey, reason: 'r', requestId: 'b-bad2' } });
  check('POST ban bad prefix', r.json?.ret === 1 && r.json?.msg === 'ParsePrefix("bad/24"): unable to parse IP');
  r = await api('POST', '/api/ipfliter/bans', { body: { address: '8.8.8.8', ruleKey: ruleKey, reason: 'r', requestId: 'b-past', expiresAt: '2020-01-01T00:00:00Z' } });
  check('POST ban past expiry rejected', r.json?.ret === 1 && r.json?.msg === 'member expiry must be in the future');
  r = await api('POST', '/api/ipfliter/bans', { body: { address: '8.8.8.8', ruleKey: 'nope', reason: 'r', requestId: 'b-nope' } });
  check('POST ban unknown rule action mismatch', r.json?.ret === 1 && r.json?.msg === 'IP filter member target action mismatch');
  r = await api('POST', '/api/ipfliter/bans', { body: { address: '8.8.8.8', ruleKey: 'whitelist', reason: 'r', requestId: 'b-wrongaccept' } });
  check('POST ban whitelist requires accept true', r.json?.ret === 1 && r.json?.msg === 'IP filter member target action mismatch');
  r = await api('POST', '/api/ipfliter/bans', { body: { address: '8.8.8.8', ruleKey: 'whitelist', reason: 'r', requestId: 'w1', accept: true } });
  check('POST ban whitelist accept true', r.json?.ret === 0 && r.json?.ban?.accept === true &&
    r.json?.ban?.ruleName === 'whitelist', r.text.slice(0, 300));
  const whitelistBan = r.json.ban;

  r = await api('POST', '/api/ipfliter/bans', { body: { address: '20.0.0.15/24', ruleKey: ruleKey, reason: 'r', requestId: 'b2', expiresAt: '2030-01-01T00:00:00Z' } });
  check('POST ban normalizes CIDR and stores expiry', r.json?.ret === 0 && r.json?.ban?.address === '20.0.0.0/24' &&
    r.json?.ban?.expiresAt === '2030-01-01T00:00:00Z', r.text.slice(0, 300));
  const ban2 = r.json.ban;
  r = await api('POST', '/api/ipfliter/bans', { body: { address: '::ffff:1.2.3.4', ruleKey: ruleKey, reason: 'r', requestId: 'b3' } });
  check('POST ban unmaps IPv4-mapped IPv6', r.json?.ret === 0 && r.json?.ban?.address === '1.2.3.4');
  const ban3 = r.json.ban;
  r = await api('POST', '/api/ipfliter/bans', { body: { address: '30.0.0.1', ruleKey: ruleKey, reason: 'r', requestId: 'b5', expiresAt: '2030-01-01T00:00:00Z' } });
  check('POST ban for renewal tests', r.json?.ret === 0);
  const ban5 = r.json.ban;
  r = await api('POST', '/api/ipfliter/bans', { body: { address: '40.0.0.0/24', ruleKey: ruleKey, reason: 'r', requestId: 'b6', expiresAt: '2030-01-01T00:00:00Z' } });
  check('POST CIDR ban for exactOnly tests', r.json?.ret === 0);
  const ban6 = r.json.ban;
  r = await api('POST', '/api/ipfliter/bans', { body: { address: '1.2.3.4', ruleKey: 'globalblacklist', reason: 'global', requestId: 'g1', expiresAt: '2030-01-01T00:00:00Z' } });
  check('POST globalblacklist ban for diagnose/persistence', r.json?.ret === 0);
  const globalBan = r.json.ban;

  // PATCH bans
  r = await api('PATCH', '/api/ipfliter/bans/nope', { body: { action: 'removed', revision: 1 } });
  check('PATCH unknown ban id', r.json?.ret === 1 && r.json?.msg === 'IP filter ban changed or cannot be edited');
  r = await api('PATCH', `/api/ipfliter/bans/${ban1.id}`, { body: { action: 'removed' } });
  check('PATCH ban missing revision', r.json?.ret === 1 && r.json?.msg === 'InvalidIPFilterBan');
  r = await api('PATCH', `/api/ipfliter/bans/${ban1.id}`, { body: { action: 'removed', revision: 9 } });
  check('PATCH ban stale revision', r.json?.ret === 1 && r.json?.msg === 'IP filter ban changed or cannot be edited');
  r = await api('PATCH', `/api/ipfliter/bans/${ban1.id}`, { body: { action: 'bogus', revision: 1 } });
  check('PATCH ban invalid action', r.json?.ret === 1 && r.json?.msg === 'invalid IP filter ban operation');
  r = await api('PATCH', `/api/ipfliter/bans/${ban1.id}`, { body: { action: 'renewed', revision: 1 } });
  check('PATCH ban renew requires expiry', r.json?.ret === 1 &&
    r.json?.msg === 'renewal requires an exact address and a later expiry');
  r = await api('PATCH', `/api/ipfliter/bans/${ban5.id}`, { body: { action: 'renewed', revision: 1, expiresAt: '2029-01-01T00:00:00Z' } });
  check('PATCH ban renew rejects earlier expiry', r.json?.ret === 1 &&
    r.json?.msg === 'renewal requires an exact address and a later expiry');
  r = await api('PATCH', `/api/ipfliter/bans/${ban5.id}`, { body: { action: 'renewed', revision: 1, expiresAt: '2031-01-01T00:00:00Z' } });
  check('PATCH ban renew succeeds', r.json?.ret === 0 && r.json?.ban?.revision === 2 &&
    r.json?.ban?.expiresAt === '2031-01-01T00:00:00Z', r.text.slice(0, 300));
  r = await api('PATCH', `/api/ipfliter/bans/${ban5.id}`, { body: { action: 'renewed', revision: 1, expiresAt: '2032-01-01T00:00:00Z' } });
  check('PATCH ban renew with stale revision rejected', r.json?.ret === 1 &&
    r.json?.msg === 'IP filter ban changed or cannot be edited');
  r = await api('PATCH', `/api/ipfliter/bans/${ban5.id}`, { body: { action: 'removed', revision: 2 } });
  check('PATCH ban removed succeeds', r.json?.ret === 0 && r.json?.ban?.revision === 3 &&
    isRFC3339(r.json?.ban?.endedAt) && r.json?.ban?.updatedAt === r.json?.ban?.endedAt, r.text.slice(0, 300));
  r = await api('PATCH', `/api/ipfliter/bans/${ban5.id}`, { body: { action: 'removed', revision: 2 } });
  check('PATCH ban removed already ended rejected', r.json?.ret === 1 &&
    r.json?.msg === 'IP filter ban changed or cannot be edited');
  r = await api('PATCH', `/api/ipfliter/bans/${ban2.id}`, { body: { action: 'renewed', revision: 1, expiresAt: '2031-01-01T00:00:00Z' } });
  check('PATCH ban renew CIDR rejected', r.json?.ret === 1 &&
    r.json?.msg === 'renewal requires an exact address and a later expiry');
  r = await api('PATCH', `/api/ipfliter/bans/${ban6.id}`, { body: { action: 'removed', revision: 1, exactOnly: true } });
  check('PATCH ban exactOnly rejects CIDR', r.json?.ret === 1 && r.json?.msg === 'IP filter ban changed or cannot be edited');
  r = await api('PATCH', `/api/ipfliter/bans/${ban2.id}`, { body: { action: 'removed', revision: 1 } });
  check('PATCH ban remove CIDR succeeds', r.json?.ret === 0 && r.json?.ban?.revision === 2 && isRFC3339(r.json?.ban?.endedAt));
  r = await api('PATCH', `/api/ipfliter/bans/${ban6.id}`, { body: { action: 'removed', revision: 1 } });
  check('PATCH ban remove CIDR succeeds without exactOnly', r.json?.ret === 0);

  // memory-only ban
  r = await api('POST', '/api/ipfliter/bans', { body: { address: '77.77.77.77', ruleKey: ruleKey, reason: 'mem', requestId: 'mem1', memoryOnly: true } });
  check('POST memoryOnly ban accepted', r.json?.ret === 0 && r.json?.ban?.address === '77.77.77.77');
  const memBan = r.json.ban;

  r = await api('GET', `/api/ipfliter/member-records/${ruleKey}`);
  const activeKey1 = r.json?.members?.items || [];
  check('member-records lists active bans sorted by id', r.json?.ret === 0 && activeKey1.length >= 2 &&
    activeKey1.every((b, i) => i === 0 || activeKey1[i - 1].id <= b.id) &&
    activeKey1.some(b => b.id === ban1.id) && activeKey1.some(b => b.id === memBan.id) &&
    !activeKey1.some(b => b.id === ban5.id) && !activeKey1.some(b => b.id === ban2.id), r.text.slice(0, 400));
  r = await api('GET', `/api/ipfliter/member-records/${ruleKey}/summary`);
  check('member summary matches active bans', r.json?.ret === 0 && r.json?.summary?.count === activeKey1.length &&
    r.json?.summary?.items?.length === activeKey1.length);

  // diagnose behavior with active bans/matches/keyword
  r = await api('GET', '/api/ipfliter/diagnose?ip=1.2.3.4&ruleKey=globalblacklist');
  check('diagnose sees global ban', r.json?.ret === 0 && r.json?.diagnosis?.allowed === false &&
    r.json?.diagnosis?.explicitAllowed === false && r.json?.diagnosis?.available === true &&
    r.json?.diagnosis?.bans?.some(b => b.id === globalBan.id && b.address === '1.2.3.4'), r.text.slice(0, 500));
  r = await api('GET', `/api/ipfliter/diagnose?ip=10.1.2.3&ruleKey=${ruleKey}`);
  check('diagnose finds matching subrule and keyword pseudo-match', r.json?.ret === 0 &&
    r.json?.diagnosis?.allowed === false && r.json?.diagnosis?.explicitAllowed === false &&
    r.json?.diagnosis?.available === true &&
    r.json?.diagnosis?.matches?.some(m => m.ruleKey === ruleKey && m.subRuleKey === s1 && m.type === 'txt' &&
      m.effective === true && m.address === '10.0.0.0/8' && m.exact === undefined && m.editable === undefined && isHex64(m.revision)) &&
    r.json?.diagnosis?.matches?.some(m => m.type === 'ip_info_keyword' && m.effective === false &&
      m.source === 'basic' && m.lookup === 'unavailable'), r.text.slice(0, 700));
  r = await api('GET', '/api/ipfliter/diagnose?ip=203.0.113.5&ruleKey=nope');
  check('diagnose unknown rule unavailable but returns matches', r.json?.ret === 0 &&
    r.json?.diagnosis?.available === false && r.json?.diagnosis?.allowed === false &&
    r.json?.diagnosis?.explicitAllowed === false && Array.isArray(r.json?.diagnosis?.matches));

  // bulk removal endpoint
  r = await api('POST', `/api/ipfliter/member-records/nope/remove`, { body: { scope: 'all' } });
  check('member-records remove unknown rule shape', r.json?.ret === 1 && r.json?.msg === 'RuleNotFoundForKey nope' &&
    r.json?.result?.removed === 0 && r.json?.result?.skipped === 0);
  r = await api('POST', `/api/ipfliter/member-records/${ruleKey}/remove`, { textBody: '{', headers: { 'Content-Type': 'application/json' } });
  check('member-records remove malformed JSON', r.status === 200 && r.json?.ret === 1 && r.json?.msg === 'InvalidIPFilterMember');
  r = await api('POST', `/api/ipfliter/member-records/${ruleKey}/remove`, { body: { scope: 'page' } });
  check('member-records remove page requires selection', r.json?.ret === 1 &&
    r.json?.msg === 'invalid IP filter member page' && r.json?.result?.removed === 0 && r.json?.result?.skipped === 0);
  r = await api('POST', `/api/ipfliter/member-records/${ruleKey}/remove`, { body: { scope: 'all', items: [{ id: 'x', revision: 1 }] } });
  check('member-records remove all rejects selection', r.json?.ret === 1 && r.json?.msg === 'invalid IP filter clear selection');
  r = await api('POST', `/api/ipfliter/member-records/${ruleKey}/remove`, { body: { scope: 'page', items: [{ id: '', revision: 1 }] } });
  check('member-records remove invalid selection id', r.json?.ret === 1 && r.json?.msg === 'invalid IP filter member selection');
  r = await api('POST', `/api/ipfliter/member-records/${ruleKey}/remove`, { body: { scope: 'page', items: [{ id: 'x', revision: 0 }] } });
  check('member-records remove invalid selection revision', r.json?.ret === 1 && r.json?.msg === 'invalid IP filter member selection');
  r = await api('POST', `/api/ipfliter/member-records/${ruleKey}/remove`, { body: { scope: 'page', items: [{ id: 'x', revision: 1 }] } });
  check('member-records remove page skipped unknown id', r.json?.ret === 0 && r.json?.result?.removed === 0 && r.json?.result?.skipped === 1);
  r = await api('POST', `/api/ipfliter/member-records/${ruleKey}/remove`, { body: { scope: 'bogus' } });
  check('member-records remove invalid scope', r.json?.ret === 1 && r.json?.msg === 'invalid IP filter removal scope');
  r = await api('POST', `/api/ipfliter/member-records/${ruleKey}/remove`, { body: { scope: 'all', accept: true } });
  check('member-records remove accept mismatch', r.json?.ret === 1 && r.json?.msg === 'RuleEditConflict');
  r = await api('POST', `/api/ipfliter/member-records/${ruleKey}/remove`, { body: { scope: 'all' } });
  check('member-records remove all active bans', r.json?.ret === 0 && r.json?.result?.skipped === 0 &&
    r.json?.result?.removed === activeKey1.length, r.text);
  r = await api('GET', `/api/ipfliter/member-records/${ruleKey}`);
  check('member-records empty after remove all', r.json?.ret === 0 && r.json?.members?.items?.length === 0);

  // ban-settings validation and final persisted values
  r = await api('PUT', '/api/ipfliter/ban-settings', { body: { historyDays: 0, historyCapacity: 100 } });
  check('ban-settings rejects zero days', r.json?.ret === 1 && r.json?.msg === 'invalid IP filter history settings');
  r = await api('PUT', '/api/ipfliter/ban-settings', { body: { historyDays: 30, historyCapacity: 0 } });
  check('ban-settings rejects zero capacity', r.json?.ret === 1 && r.json?.msg === 'invalid IP filter history settings');
  r = await api('PUT', '/api/ipfliter/ban-settings', { body: { historyDays: 30, historyCapacity: 100000, automatic: { foo: 1 } } });
  check('ban-settings automatic value type validation', r.json?.ret === 1 && r.json?.msg === 'InvalidIPFilterBan');
  r = await api('PUT', '/api/ipfliter/ban-settings', { body: { historyDays: 14, historyCapacity: 500, automatic: {} } });
  check('ban-settings update succeeds', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/ipfliter/ban-settings');
  check('ban-settings persisted in memory', r.json?.settings?.historyDays === 14 && r.json?.settings?.historyCapacity === 500);

  // rule log event coverage
  r = await api('GET', `/api/ipfliter/rule-log/${ruleKey}`);
  const logItems = r.json?.history?.items || [];
  const logActions = new Set(logItems.map(x => x?.fields?.action));
  check('rule-log newest-first with full entry shape', r.json?.ret === 0 && logItems.length > 5 &&
    logItems.every(e => typeof e.seq === 'string' && typeof e.tsNs === 'string' && typeof e.tsMs === 'number' &&
      isRFC3339(e.time) && e.stream === 'ipfilter_rule_' + sha256(ruleKey) && e.module === 'ipfilter' &&
      e.level === 'info' && typeof e.msg === 'string' && e.fields && typeof e.fields === 'object' &&
      e.source === 'memory') &&
    logItems.every((e, i) => i === 0 || Number(logItems[i - 1].seq) > Number(e.seq)), r.text.slice(0, 500));
  check('rule-log covers lifecycle actions', ['rule_updated', 'sub_added', 'sub_updated', 'sub_enabled',
    'sub_disabled', 'sub_removed', 'members_updated', 'member_removed', 'added', 'renewed', 'removed',
    'bulk_removed'].every(a => logActions.has(a)), JSON.stringify([...logActions]));
  const memberRemoved = logItems.find(e => e.fields?.action === 'member_removed' && e.fields?.address === '1.2.3.4');
  check('member_removed log fields match official shape', !!memberRemoved &&
    memberRemoved.msg === 'member_removed 1.2.3.4 manual  manual' &&
    memberRemoved.fields.source === 'manual' && memberRemoved.fields.sourceKey === s1 &&
    memberRemoved.fields.sourceName === '' && memberRemoved.fields.reasonCode === 'manual' &&
    memberRemoved.fields.reason === '' && memberRemoved.fields.memoryOnly === false &&
    memberRemoved.fields.accept === false && isUUID(memberRemoved.fields.recordId), JSON.stringify(memberRemoved));
  const ruleUpdated = logItems.find(e => e.fields?.action === 'rule_updated');
  check('rule_updated log fields match official shape', !!ruleUpdated && ruleUpdated.msg === 'rule_updated' &&
    ruleUpdated.fields.ruleKey === ruleKey && ruleUpdated.fields.subRuleKey === '' &&
    ruleUpdated.fields.accept === false);
  r = await api('GET', `/api/ipfliter/rule-log/${ruleKey}?keyword=added&keyword=remove`);
  check('rule-log keyword filter ORs multiple values', r.json?.ret === 0 &&
    r.json?.history?.items?.length > 0 &&
    r.json.history.items.every(e => e.msg.includes('added') || e.msg.includes('remove')));
  r = await api('GET', `/api/ipfliter/rule-log/${ruleKey}?keyword=zzz-nope`);
  check('rule-log keyword no match', r.json?.ret === 0 && r.json?.history?.items?.length === 0 &&
    r.json?.history?.partial === false);

  // 4. autorecord configuration
  r = await api('PUT', '/api/ipfliter/autorecordipconf', { body: { Enable: true } });
  check('autorecord enable requires credentials', r.json?.ret === 1 && r.json?.msg === 'UsernameOrPasswordCannotBeEmpty');
  r = await api('PUT', '/api/ipfliter/autorecordipconf', { textBody: '{', headers: { 'Content-Type': 'application/json' } });
  check('autorecord malformed JSON returns Chinese parse error', r.status === 400 && r.headers.get('content-type') === null &&
    r.json?.ret === 2 && r.json?.msg === '修改请求解析出错', `${r.status} ${r.text}`);
  r = await api('PUT', '/api/ipfliter/autorecordipconf', { body: { Configure: { Enable: true } } });
  check('autorecord wrapper key ignored', r.json?.ret === 0);
  r = await api('GET', '/api/ipfliter/autorecordipconf');
  check('autorecord wrapper resets top-level config to zero', r.json?.configure?.Enable === false &&
    r.json?.configure?.SafeURL === '' && r.json?.configure?.BasicAccount === '' && r.json?.configure?.BasicPassword === '');
  r = await api('PUT', '/api/ipfliter/autorecordipconf', { body: {
    Enable: true, SafeURL: 'http://127.0.0.1/autorecord', BasicAccount: 'e2e', BasicPassword: 'secret',
  } });
  check('autorecord valid config saved', r.json?.ret === 0);
  r = await api('GET', '/api/ipfliter/autorecordipconf');
  check('autorecord GET matches saved config', r.json?.configure?.Enable === true &&
    r.json?.configure?.SafeURL === 'http://127.0.0.1/autorecord' &&
    r.json?.configure?.BasicAccount === 'e2e' && r.json?.configure?.BasicPassword === 'secret');

  // 5. port trap config/log/stat transitions
  r = await api('PUT', '/api/ipfliter/porttrapconf', { textBody: '{', headers: { 'Content-Type': 'application/json' } });
  check('porttrap malformed JSON returns BindJSONError ret1', r.status === 400 &&
    r.headers.get('content-type') === null && r.json?.ret === 1 &&
    r.json?.msg === 'BindJSONError unexpected EOF', `${r.status} ${r.text}`);
  const badPorts = Array.from({ length: 21 }, (_, i) => 65000 + i);
  r = await api('PUT', '/api/ipfliter/porttrapconf', { body: { TCPPorts: badPorts } });
  check('porttrap validates max port count', r.json?.ret === 2 && r.json?.msg === 'too many ports: 21 (max 20)');
  r = await api('PUT', '/api/ipfliter/porttrapconf', { body: { TCPPorts: [0] } });
  check('porttrap validates TCP port range', r.json?.ret === 2 && r.json?.msg === 'invalid TCP port: 0');
  r = await api('PUT', '/api/ipfliter/porttrapconf', { body: { UDPPorts: [70000] } });
  check('porttrap validates UDP port range', r.json?.ret === 2 && r.json?.msg === 'invalid UDP port: 70000');
  r = await api('PUT', '/api/ipfliter/porttrapconf', { body: { DefaultAllowIPs: ['bad'] } });
  check('porttrap validates default allow IPs', r.json?.ret === 2 && r.json?.msg === 'invalid IP or CIDR: bad');
  r = await api('PUT', '/api/ipfliter/porttrapconf', { body: {} });
  check('porttrap PUT {} resets to defaults', r.json?.ret === 0);
  r = await api('GET', '/api/ipfliter/porttrapconf');
  check('porttrap defaults after {}', r.json?.configure?.Enable === false &&
    r.json?.configure?.TargetRuleKey === 'globalblacklist' &&
    JSON.stringify(r.json.configure.AllowRuleKeys) === '["whitelist"]' &&
    r.json.configure.WebhookMethod === 'POST' && r.json.configure.WebhookRetryInterval === 500);

  r = await api('PUT', '/api/ipfliter/porttrapconf', { body: {
    Enable: true, TCPPorts: [65002], UDPPorts: [65003], TargetRuleKey: 'globalblacklist',
    AllowRuleKeys: ['whitelist'], DefaultAllowIPs: ['127.0.0.1'], IPv6PrefixLen: 64,
  } });
  check('porttrap enable config', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/ipfliter/porttrapconf');
  check('porttrap enabled config returned', r.json?.configure?.Enable === true &&
    JSON.stringify(r.json.configure.TCPPorts) === '[65002]' &&
    JSON.stringify(r.json.configure.UDPPorts) === '[65003]' &&
    JSON.stringify(r.json.configure.DefaultAllowIPs) === '["127.0.0.1"]' &&
    r.json.configure.TargetRuleKey === 'globalblacklist');
  r = await api('GET', '/api/ipfliter/porttrap/stats');
  check('porttrap stats running with TCP listeners, UDP count 0', r.json?.stats?.running === true &&
    r.json?.stats?.tcpListenerCount === 1 && r.json?.stats?.udpListenerCount === 0);
  check('porttrap actually binds configured TCP port and closes connection', await tcpProbe(65002) === true);
  r = await api('GET', '/api/ipfliter/porttrap/stats');
  check('loopback connection is not recorded as capture', r.json?.stats?.totalCaptureCount === 0 &&
    r.json?.stats?.uniqueIPCount === 0);
  r = await api('GET', '/api/ipfliter/porttrap/blockedips');
  check('loopback connection does not create blocked IP', r.json?.total === 0);
  r = await api('GET', '/api/ipfliter/porttrap/logs?page=1&pageSize=5');
  check('porttrap logs start listener', r.json?.logs?.some(l => l.LogContent.includes('Starting with 1 TCP ports (UDP support disabled)')) &&
    r.json?.logs?.some(l => l.LogContent.includes('Listening on TCP port 65002')));
  r = await api('PUT', '/api/ipfliter/porttrapconf', { body: {} });
  check('porttrap PUT {} while enabled stops and resets', r.json?.ret === 0);
  r = await api('GET', '/api/ipfliter/porttrapconf');
  check('porttrap config reset after stopping', r.json?.configure?.Enable === false &&
    r.json?.configure?.TCPPorts?.length === 0 && r.json?.configure?.WebhookMethod === 'POST');
  r = await api('GET', '/api/ipfliter/porttrap/stats');
  check('porttrap stats stopped', r.json?.stats?.running === false && r.json?.stats?.tcpListenerCount === 0);
  check('porttrap TCP port is closed after stop', await tcpProbe(65002) === false);
  r = await api('GET', '/api/ipfliter/porttrap/logs?page=1&pageSize=10');
  check('porttrap logs stop lifecycle', r.json?.logs?.some(l => l.LogContent.includes('Stopping...')) &&
    r.json?.logs?.some(l => l.LogContent.includes('Stop signal sent')) &&
    r.json?.logs?.some(l => l.LogContent.includes('TCP listeners closed: 1')) &&
    r.json?.logs?.some(l => l.LogContent.includes('UDP listeners closed: 0')) &&
    r.json?.logs?.some(l => l.LogContent.includes('Stopped')));
  r = await api('PUT', '/api/ipfliter/porttrapconf', { body: {
    Enable: false, TCPPorts: [65004], UDPPorts: [], TargetRuleKey: 'globalblacklist',
    AllowRuleKeys: ['whitelist'], DefaultAllowIPs: ['127.0.0.1'], IPv6PrefixLen: 64,
  } });
  check('porttrap disabled custom config saved', r.json?.ret === 0);
  r = await api('GET', '/api/ipfliter/porttrapconf');
  check('porttrap disabled custom config returned', r.json?.configure?.Enable === false &&
    JSON.stringify(r.json.configure.TCPPorts) === '[65004]' &&
    JSON.stringify(r.json.configure.DefaultAllowIPs) === '["127.0.0.1"]');

  // 6. collections error surface
  r = await api('PUT', '/api/ipfliter/collections/col1', { body: {} });
  check('collection save requires name', r.json?.ret === 1 && r.json?.msg === 'InvalidIPFilterCollection');
  r = await api('PUT', '/api/ipfliter/collections/col1', { body: { name: 'col1', source: 'bogus' } });
  check('collection save validates source', r.json?.ret === 1 && r.json?.msg === 'invalid IP filter collection source');
  r = await api('PUT', '/api/ipfliter/collections/col1', { body: { name: 'col1', source: 'manual', members: 'bad', revision: 0 } });
  check('collection save validates members', r.json?.ret === 1 && r.json?.msg === 'ParseAddr("bad"): unable to parse IP');
  r = await api('PUT', '/api/ipfliter/collections/col1', { body: { name: 'col1', source: 'manual', members: '1.2.3.4', revision: 0 } });
  check('collection update requires existing collection', r.json?.ret === 1 && r.json?.msg === 'IP filter collection changed');
  r = await api('POST', '/api/ipfliter/collections/col1/bind', { body: { ruleKey: ruleKey } });
  check('collection bind requires existing collection', r.json?.ret === 1 && r.json?.msg === 'IP filter collection not found');
  r = await api('POST', '/api/ipfliter/collections/col1/bind', { body: { ruleKey: '' } });
  check('collection bind requires rule key', r.json?.ret === 1 && r.json?.msg === 'InvalidIPFilterCollection');

  // 7. delete rule guards
  r = await api('POST', '/api/ipfliter/bans', { body: { address: '77.77.77.77', ruleKey: ruleKey, reason: 'mem2', requestId: 'mem2', memoryOnly: true } });
  check('memory-only ban added before restart', r.json?.ret === 0);
  const mem2 = r.json.ban;
  r = await api('DELETE', `/api/ipfliter/list/${ruleKey}`);
  check('delete rule with active bans blocked', r.json?.ret === 6 && r.json?.msg === 'IP filter rule has active bans');
  r = await api('DELETE', '/api/ipfliter/list/nope');
  check('delete unknown rule', r.json?.ret === 6 && r.json?.msg === 'RuleNotFoundForKey nope');
  r = await api('DELETE', '/api/ipfliter/list/globalblacklist');
  check('delete default rule blocked', r.json?.ret === 6 && r.json?.msg === 'CannotDeleteDefaultRule');

  // 8. persistence reload with official on-disk layout
  const expectedRule = (await api('GET', `/api/ipfliter/list/${ruleKey}`)).json;
  const expectedWhitelist = (await api('GET', '/api/ipfliter/list/whitelist')).json;
  const expectedGlobal = (await api('GET', '/api/ipfliter/list/globalblacklist')).json;
  const dbDir = path.join(dataDir, 'ipfilterdb');
  const portDir = path.join(dataDir, 'porttrapdb');
  check('ipfilterdb uses official LevelDB layout', fs.existsSync(path.join(dbDir, 'CURRENT')) &&
    fs.readFileSync(path.join(dbDir, 'CURRENT'), 'utf8').trim().startsWith('MANIFEST-') &&
    fs.existsSync(path.join(dbDir, 'MANIFEST-000001')) &&
    fs.readdirSync(dbDir).some(f => f.endsWith('.log')), fs.existsSync(dbDir) ? fs.readdirSync(dbDir).join(',') : 'missing');
  check('porttrapdb uses official LevelDB layout', fs.existsSync(path.join(portDir, 'CURRENT')) &&
    fs.readFileSync(path.join(portDir, 'CURRENT'), 'utf8').trim().startsWith('MANIFEST-') &&
    fs.existsSync(path.join(portDir, 'MANIFEST-000001')) &&
    fs.readdirSync(portDir).some(f => f.endsWith('.log')), fs.existsSync(portDir) ? fs.readdirSync(portDir).join(',') : 'missing');

  // 8a. LKCF v2 compatibility snapshot alongside LevelDB
  const lkcfPath = path.join(dataDir, 'lucky_ipfilter.lkcf');
  const lkcfRaw = fs.existsSync(lkcfPath) ? fs.readFileSync(lkcfPath) : Buffer.alloc(0);
  check('lucky_ipfilter.lkcf exists with LKCF v2 magic/version/backup', lkcfRaw.length > 512 &&
    lkcfRaw.subarray(0, 4).toString() === 'LKCF' && lkcfRaw[4] === 2 &&
    lkcfRaw.subarray(lkcfRaw.length - 256).equals(lkcfRaw.subarray(0, 256)));
  let lkcfSnap = null;
  try { lkcfSnap = decodeLkcf(lkcfRaw); } catch (e) { check('lucky_ipfilter.lkcf decodes with valid crc16/crc32/gcm', false, e.message); }
  check('lucky_ipfilter.lkcf decodes with valid crc16/crc32/gcm', !!lkcfSnap &&
    lkcfSnap.windowVersion === 2 && lkcfSnap.configuration?.ConfVer === 2);
  check('LKCF snapshot stores live rule/member texts inline', !!lkcfSnap &&
    lkcfSnap.configuration?.RuleList?.some(r => r.Key === ruleKey && r.Name === 'e2e-deny2' &&
      (r.SubRuleList || []).some(su => su.Key === s1 && su.IPTextSets === '10.0.0.0/8' && su.MemberSource === 'manual')) &&
    Object.keys(lkcfSnap.members || {}).length === 0, JSON.stringify((lkcfSnap?.configuration?.RuleList || []).map(r => r.Key)));
  check('LKCF snapshot includes autorecord and porttrap config', !!lkcfSnap &&
    lkcfSnap.configuration?.AutoRecordIPConfigure?.Enable === true &&
    lkcfSnap.configuration.PortTrapConfigure?.TCPPorts?.[0] === 65004 &&
    lkcfSnap.configuration.PortTrapConfigure?.TargetRuleKey === 'globalblacklist');

  await stop();
  await start();
  token = await login();

  r = await api('GET', '/api/ipfliter/list');
  check('rules survive restart', r.json?.ret === 0 && r.json?.list?.length === 4 &&
    r.json.list.some(x => x.Key === ruleKey && x.Name === 'e2e-deny2' && x.Action === 1));
  r = await api('GET', `/api/ipfliter/list/${ruleKey}`);
  check('custom rule/subrules/members survive restart', r.json?.ret === 0 &&
    r.json?.editRevision === expectedRule.editRevision &&
    r.json?.rule?.Name === 'e2e-deny2' && r.json?.rule?.AutoRecordTxtLimit === 2048 &&
    r.json?.rule?.AutoRecordMemLimit === 1024 &&
    r.json?.rule?.SubnetPolicies?.ipv4?.prefixBits === 24 &&
    r.json?.rule?.SubRuleList?.length === 3 &&
    r.json?.rule?.SubRuleList?.some(s => s.Key === s1 && s.IPTextSets === '10.0.0.0/8' && s.MemberSource === 'manual') &&
    r.json?.rule?.SubRuleList?.some(s => s.Key === s4 && s.Type === 'ip_info_keyword' &&
      JSON.stringify(s.IPInfoKeywordFilter.IncludeKeywords) === '["foo"]'), r.text.slice(0, 700));
  r = await api('GET', '/api/ipfliter/list/whitelist');
  check('whitelist rule revision survives restart', r.json?.editRevision === expectedWhitelist.editRevision &&
    r.json?.rule?.Action === 0);
  r = await api('GET', '/api/ipfliter/list/globalblacklist');
  check('globalblacklist rule revision survives restart', r.json?.editRevision === expectedGlobal.editRevision);

  r = await api('GET', '/api/ipfliter/member-records/globalblacklist');
  check('globalblacklist ban survives restart', r.json?.ret === 0 &&
    r.json?.members?.items?.length === 1 && r.json.members.items[0].id === globalBan.id &&
    r.json.members.items[0].address === '1.2.3.4' && r.json.members.items[0].requestId === 'g1');
  r = await api('GET', '/api/ipfliter/member-records/whitelist');
  check('whitelist accept ban survives restart', r.json?.ret === 0 &&
    r.json?.members?.items?.some(b => b.id === whitelistBan.id && b.accept === true));
  r = await api('GET', `/api/ipfliter/member-records/${ruleKey}`);
  check('memory-only ban is not persisted', r.json?.ret === 0 &&
    !(r.json?.members?.items || []).some(b => b.id === mem2.id));
  r = await api('POST', '/api/ipfliter/bans', { body: { address: '1.2.3.4', ruleKey: 'globalblacklist', reason: 'global', requestId: 'g1', expiresAt: '2030-01-01T00:00:00Z' } });
  check('ban request idempotency survives restart', r.json?.ret === 0 && r.json?.ban?.id === globalBan.id);
  r = await api('POST', '/api/ipfliter/bans', { body: { address: '1.2.3.4', ruleKey: 'globalblacklist', reason: 'conflict', requestId: 'g1', expiresAt: '2030-01-01T00:00:00Z' } });
  check('ban request conflict survives restart', r.json?.ret === 1 &&
    r.json?.msg === 'IP filter member request ID is already in use');

  r = await api('GET', '/api/ipfliter/ban-settings');
  check('ban-settings survive restart', r.json?.settings?.historyDays === 14 && r.json?.settings?.historyCapacity === 500);
  r = await api('GET', '/api/ipfliter/autorecordipconf');
  check('autorecord config survives restart', r.json?.configure?.Enable === true &&
    r.json?.configure?.SafeURL === 'http://127.0.0.1/autorecord' &&
    r.json?.configure?.BasicAccount === 'e2e' && r.json?.configure?.BasicPassword === 'secret');
  r = await api('GET', '/api/ipfliter/porttrapconf');
  check('porttrap config survives restart', r.json?.configure?.Enable === false &&
    JSON.stringify(r.json.configure.TCPPorts) === '[65004]' &&
    JSON.stringify(r.json.configure.DefaultAllowIPs) === '["127.0.0.1"]');
  r = await api('GET', '/api/ipfliter/porttrap/logs?page=1&pageSize=20');
  check('porttrap logs are memory-only after restart', r.json?.ret === 0 && r.json?.total === 2 &&
    r.json.logs[0].LogContent.includes('Not starting, disabled by configuration') &&
    r.json.logs[1].LogContent.includes('Database opened at '));
  r = await api('GET', `/api/ipfliter/rule-log/${ruleKey}`);
  check('rule log resets after restart', r.json?.ret === 0 && r.json?.history?.items?.length === 0);

  // 8b. LKCF-only fallback restore (remove LevelDB directory)
  await stop();
  const dbBackup = dbDir + '.leveldb-bak';
  fs.renameSync(dbDir, dbBackup);
  await start();
  token = await login();
  r = await api('GET', '/api/ipfliter/list');
  check('LKCF fallback restores rule list', r.json?.ret === 0 && r.json?.list?.length === 4 &&
    r.json.list.some(x => x.Key === ruleKey), r.text.slice(0, 300));
  r = await api('GET', `/api/ipfliter/list/${ruleKey}`);
  check('LKCF fallback restores inline subrules and edit revision', r.json?.ret === 0 &&
    r.json?.editRevision === expectedRule.editRevision &&
    r.json?.rule?.SubRuleList?.some(su => su.Key === s1 && su.IPTextSets === '10.0.0.0/8' && su.MemberSource === 'manual') &&
    r.json?.rule?.SubRuleList?.some(su => su.Key === s4 && su.Type === 'ip_info_keyword'), r.text.slice(0, 700));
  r = await api('GET', '/api/ipfliter/autorecordipconf');
  check('LKCF fallback restores autorecord config', r.json?.configure?.Enable === true &&
    r.json?.configure?.SafeURL === 'http://127.0.0.1/autorecord');
  r = await api('GET', '/api/ipfliter/porttrapconf');
  check('LKCF fallback restores porttrap config', r.json?.configure?.Enable === false &&
    JSON.stringify(r.json.configure.TCPPorts) === '[65004]' &&
    JSON.stringify(r.json.configure.DefaultAllowIPs) === '["127.0.0.1"]');
  check('LKCF fallback recreates LevelDB layout on save', fs.existsSync(path.join(dbDir, 'CURRENT')) &&
    fs.existsSync(path.join(dbDir, 'MANIFEST-000001')) &&
    fs.readdirSync(dbDir).some(f => f.endsWith('.log')));

  // 8c. External lucky_ipfilter.lkcf hot reload
  const extPolicy = decodeLkcf(fs.readFileSync(lkcfPath));
  const extRule = extPolicy.configuration.RuleList.find(x => x.Key === ruleKey);
  extRule.Name = 'e2e-hot-reloaded';
  fs.writeFileSync(lkcfPath, encodeLkcf(Buffer.from(JSON.stringify(extPolicy))));
  let hotOk = false, hotJson = null;
  for (let i = 0; i < 50; i++) {
    await sleep(100);
    const hr = await api('GET', `/api/ipfliter/list/${ruleKey}`);
    hotJson = hr.json;
    if (hr.json?.rule?.Name === 'e2e-hot-reloaded') { hotOk = true; break; }
  }
  check('external lucky_ipfilter.lkcf hot reload applies policy', hotOk && hotJson?.ret === 0, JSON.stringify(hotJson).slice(0, 300));
  check('hot reload preserves inline subrule texts and changes revision', hotJson?.rule?.SubRuleList?.some(su => su.Key === s1 && su.IPTextSets === '10.0.0.0/8') &&
    hotJson?.editRevision !== expectedRule.editRevision);

  // 8d. IPv4/IPv6/CIDR/range matching via generated txt subrule
  r = await api('GET', `/api/ipfliter/list/${ruleKey}`);
  r = await api('POST', `/api/ipfliter/list/${ruleKey}`, { body: {
    Type: 'txt', Enable: true, LongTermValid: true, Remark: 'v6-range',
    IPTextSets: '2001:db8::/32\n192.0.2.10-192.0.2.20\n2001:db8:1::1-2001:db8:1::9\n2001:db8:2::/48',
  } });
  check('add IPv6/CIDR/range subrule', r.json?.ret === 0, r.text);
  r = await api('GET', `/api/ipfliter/list/${ruleKey}`);
  const rangeSub = (r.json?.rule?.SubRuleList || []).find(su => su.Remark === 'v6-range');
  check('range subrule listed with key and member count', !!rangeSub && isKey16(rangeSub.Key) &&
    (rangeSub.IPTextSets || '').split(/\s+/).filter(Boolean).length === 4 &&
    rangeSub.Type === 'txt' && rangeSub.Enable === true, JSON.stringify(rangeSub));
  const rangeKey = rangeSub?.Key || '';
  for (const [ip, expectedMatch] of [
    ['2001:db8::5', true], ['2001:db8:2::1', true], ['2001:db8:2:ffff::1', true],
    ['192.0.2.15', true], ['192.0.2.20', true], ['192.0.2.21', false],
    ['2001:db8:1::5', true], ['2001:db8:1::a', false], ['2001:db9::1', false],
  ]) {
    const mr = await api('POST', `/api/ipfliter/list/${ruleKey}/${rangeKey}/match`, { body: { ip } });
    check(`match ${ip} -> ${expectedMatch}`, mr.json?.ret === 0 &&
      mr.json?.result?.matched === expectedMatch && mr.json?.result?.effectiveMatched === expectedMatch, mr.text);
  }
  r = await api('POST', `/api/ipfliter/list/${ruleKey}`, { body: { Type: 'txt', Enable: true, LongTermValid: true, Remark: 'bad-range', IPTextSets: '192.0.2.30-192.0.2.10' } });
  check('invalid reversed IPv4 range rejected', r.json?.ret === 3 && String(r.json?.msg || '').includes('invalid IP or CIDR'), r.text);
  r = await api('POST', `/api/ipfliter/list/${ruleKey}`, { body: { Type: 'txt', Enable: true, LongTermValid: true, Remark: 'bad-v6', IPTextSets: 'gggg::1' } });
  check('invalid IPv6 address rejected', r.json?.ret === 3 && String(r.json?.msg || '').includes('invalid IP or CIDR'), r.text);

  // 8e. Port trap runtime: listener capture, auto-ban, webhook, blocked-IP storage
  const hookHits = [];
  hookServer = http.createServer((req, res) => {
    let body = '';
    req.on('data', d => body += d);
    req.on('end', () => {
      hookHits.push({ method: req.method, url: req.url, headers: req.headers, body });
      res.writeHead(200, { 'Content-Type': 'text/plain', 'Connection': 'close' });
      res.end('ok');
    });
  });
  await new Promise(resolve => hookServer.listen(0, '127.0.0.1', resolve));
  const hookPort = hookServer.address().port;
  const trapPort = 65005;
  r = await api('POST', '/api/ipfliter/list/globalblacklist', { body: { Type: 'porttrap', Enable: true, LongTermValid: true, Remark: 'trap-rule' } });
  check('add porttrap subrule to globalblacklist', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/ipfliter/list/globalblacklist');
  const trapSub = (r.json?.rule?.SubRuleList || []).find(su => su.Remark === 'trap-rule' && su.Type === 'porttrap');
  check('porttrap subrule listed', !!trapSub && isKey16(trapSub.Key));
  const trapSubKey = trapSub?.Key || '';
  r = await api('PUT', '/api/ipfliter/porttrapconf', { body: {
    Enable: true, TCPPorts: [trapPort], UDPPorts: [], TargetRuleKey: 'globalblacklist',
    AllowRuleKeys: ['whitelist'], DefaultAllowIPs: ['127.0.0.1'], IPv6PrefixLen: 64,
    WebhookEnable: true, WebhookURL: `http://127.0.0.1:${hookPort}/trap`, WebhookMethod: 'POST',
    WebhookHeaders: [{ name: 'X-Trap-Token', value: 'e2e-token' }],
    WebhookBody: '{"event":"trap","ip":"{{ip}}","port":{{port}},"ruleKey":"{{ruleKey}}"}',
    WebhookDisableCallbackSuccessContentCheck: true, WebhookRetryCount: 0, WebhookTimeout: 5,
  } });
  check('porttrap runtime config with webhook accepted', r.json?.ret === 0, r.text);
  const captureFrom = async source => new Promise(resolve => {
    let connected = false, done = false;
    const sock = net.connect({ host: '127.0.0.1', port: trapPort, localAddress: source });
    const finish = v => { if (done) return; done = true; try { sock.destroy(); } catch {} resolve(v); };
    sock.setTimeout(1500, () => finish(false));
    sock.on('connect', () => { connected = true; });
    sock.on('close', () => finish(connected));
    sock.on('error', () => finish(false));
  });
  check('porttrap listener accepts connection from non-allowed source', await captureFrom('127.0.0.2') === true);
  let hookHit = null;
  for (let i = 0; i < 40 && !hookHit; i++) { await sleep(100); if (hookHits.length) hookHit = hookHits[0]; }
  check('porttrap capture delivers webhook to local mock HTTP', !!hookHit && hookHit.method === 'POST' &&
    hookHit.url === '/trap' && hookHit.headers['x-trap-token'] === 'e2e-token', JSON.stringify(hookHit));
  let hookBody = null; try { hookBody = JSON.parse(hookHit?.body || ''); } catch {}
  check('webhook body template renders ip/port/ruleKey', hookBody?.event === 'trap' && hookBody?.ip === '127.0.0.2' &&
    hookBody?.port === trapPort && hookBody?.ruleKey === 'globalblacklist', hookHit?.body);
  r = await api('GET', '/api/ipfliter/porttrap/stats');
  check('porttrap stats record capture and unique IP', r.json?.stats?.running === true &&
    r.json?.stats?.tcpListenerCount === 1 && r.json?.stats?.totalCaptureCount >= 1 &&
    r.json?.stats?.uniqueIPCount >= 1, r.text);
  r = await api('POST', `/api/ipfliter/list/globalblacklist/${trapSubKey}/match`, { body: { ip: '127.0.0.2' } });
  check('porttrap subrule matches captured blocked IP', r.json?.ret === 0 &&
    r.json?.result?.matched === true && r.json?.result?.effectiveMatched === true, r.text);
  r = await api('GET', '/api/ipfliter/diagnose?ip=127.0.0.2&ruleKey=globalblacklist');
  check('diagnose reports porttrap match and automatic ban', r.json?.ret === 0 &&
    r.json?.diagnosis?.allowed === false && r.json?.diagnosis?.matches?.some(m => m.type === 'porttrap' && m.effective === true && m.ruleKey === 'globalblacklist') &&
    r.json?.diagnosis?.bans?.some(b => b.address === '127.0.0.2' && b.source === 'porttrap' && !b.accept), r.text.slice(0, 700));
  r = await api('GET', '/api/ipfliter/member-records/globalblacklist/summary');
  check('auto-ban visible in globalblacklist member summary', r.json?.ret === 0 &&
    r.json?.summary?.items?.some(m => m.address === '127.0.0.2' && m.source === 'porttrap' &&
      m.reasonCode === 'porttrap_capture' && !m.accept && m.ruleKey === 'globalblacklist') &&
    r.json?.summary?.count >= 1, r.text.slice(0, 700));
  let blockedList = await waitForBlocked('127.0.0.2');
  check('blocked IP list records captured source', blockedList?.ret === 0 && blockedList?.total >= 1 &&
    (blockedList?.ips || []).some(x => x.ip === '127.0.0.2' && x.count >= 1 &&
      x.port === trapPort && x.protocol === 'tcp'), JSON.stringify(blockedList).slice(0, 500));
  r = await api('GET', '/api/ipfliter/porttrap/blockedips/127.0.0.2');
  check('blocked IP lookup by address', r.json?.ret === 0 && r.json?.record?.ip === '127.0.0.2', r.text);
  r = await api('GET', '/api/ipfliter/porttrap/blockedips/search?q=127.0.0.2&searchType=exact');
  check('blocked IP exact search', r.json?.ret === 0 && r.json?.query === '127.0.0.2' && r.json?.searchType === 'exact' &&
    (r.json?.ips || []).some(x => x.ip === '127.0.0.2'), r.text);
  r = await api('GET', '/api/ipfliter/porttrap/blockedips/stats');
  check('blocked IP stats shape includes port/protocol counters', r.json?.ret === 0 &&
    r.json?.stats?.total >= 1 && r.json?.stats?.ports?.[String(trapPort)] >= 1 &&
    r.json?.stats?.protocols?.tcp >= 1, r.text);
  r = await api('GET', '/api/ipfliter/porttrap/blockedips/export');
  check('blocked IP export returns NDJSON records', r.json?.ret === 0 && Array.isArray(r.json?.records) &&
    r.json.records.some(x => x.ip === '127.0.0.2'), r.text.slice(0, 300));
  r = await api('POST', '/api/ipfliter/porttrap/blockedips/refresh-ipinfo', { body: {} });
  check('blocked IP refresh-ipinfo succeeds', r.json?.ret === 0 && r.json?.count === 0, r.text);
  check('second source capture succeeds', await captureFrom('127.0.0.3') === true);
  const blocked3 = await waitForBlocked('127.0.0.3');
  check('second source recorded before batch-delete', (blocked3?.ips || []).some(x => x.ip === '127.0.0.3'), JSON.stringify(blocked3).slice(0, 400));
  r = await api('POST', '/api/ipfliter/porttrap/blockedips/batch-delete', { body: { IPs: ['127.0.0.3'] } });
  check('blocked IP batch-delete removes selected IP', r.json?.ret === 0 && r.json?.deletedCount === 1, r.text);
  r = await api('DELETE', '/api/ipfliter/porttrap/exact/127.0.0.2');
  check('blocked IP exact delete removes address', r.json?.ret === 0, r.text);
  r = await api('DELETE', '/api/ipfliter/porttrap/exact/127.0.0.2');
  check('blocked IP exact delete missing reports error', r.json?.ret === 1, r.text);
  r = await api('GET', '/api/ipfliter/porttrap/blockedips');
  check('blocked IP list empty after deletes', r.json?.ret === 0 && (r.json?.total || 0) === 0, r.text);
  check('third source capture succeeds for clear test', await captureFrom('127.0.0.4') === true);
  const blocked4 = await waitForBlocked('127.0.0.4');
  check('third capture recorded before clear', (blocked4?.total || 0) === 1 && (blocked4?.ips || []).some(x => x.ip === '127.0.0.4'), JSON.stringify(blocked4).slice(0, 400));
  r = await api('POST', '/api/ipfliter/porttrap/blockedips/clear', { body: {} });
  check('blocked IP clear removes all records', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/ipfliter/porttrap/blockedips');
  check('blocked IP list empty after clear', r.json?.ret === 0 && (r.json?.total || 0) === 0, r.text);
  r = await api('POST', '/api/ipfliter/porttrap/stats/reset', { body: {} });
  check('blocked IP stats reset succeeds', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/ipfliter/porttrap/blockedips/stats');
  check('blocked IP stats zero after reset', r.json?.ret === 0 && (r.json?.stats?.total || 0) === 0 &&
    (r.json?.stats?.protocols?.tcp || 0) === 0, r.text);
  r = await api('POST', '/api/ipfliter/member-records/globalblacklist/remove', { body: { scope: 'all' } });
  check('remove automatic bans via member-records all', r.json?.ret === 0 && (r.json?.result?.removed || 0) >= 2, r.text);
  r = await api('GET', '/api/ipfliter/member-records/globalblacklist/summary');
  check('globalblacklist member summary empty after automatic cleanup', r.json?.ret === 0 &&
    (r.json?.summary?.items?.length || 0) === 0 && r.json?.summary?.count === 0, r.text.slice(0, 400));
  r = await api('PUT', '/api/ipfliter/porttrapconf', { body: {} });
  check('porttrap disable after runtime capture', r.json?.ret === 0);
  r = await api('GET', '/api/ipfliter/porttrap/stats');
  check('porttrap stopped after disable', r.json?.stats?.running === false && r.json?.stats?.tcpListenerCount === 0);
  check('porttrap TCP port closed after disable', await tcpProbe(trapPort) === false);
  if (hookServer.closeAllConnections) hookServer.closeAllConnections();
  await new Promise(resolve => hookServer.close(resolve));
  hookServer = null;

  // 9. final cleanup / delete rule now that no active bans remain
  r = await api('DELETE', `/api/ipfliter/list/${ruleKey}`);
  check('delete custom rule succeeds without active bans', r.json?.ret === 0);
  r = await api('GET', `/api/ipfliter/list/${ruleKey}`);
  check('deleted custom rule gone', r.json?.ret === 3 && r.json?.msg === `RuleNotFoundForKey ${ruleKey}`);
  r = await api('GET', '/api/ipfliter/list');
  check('list returns to 3 rules', r.json?.list?.length === 3);

  await stop();
} catch (e) {
  failed++;
  failures.push('fatal: ' + (e.stack || e.message));
  console.error('FATAL', e);
  await stop();
}
if (hookServer) {
  try {
    if (hookServer.closeAllConnections) hookServer.closeAllConnections();
    await new Promise(resolve => hookServer.close(resolve));
  } catch {}
}
try { fs.rmSync(tmpRoot, { recursive: true, force: true }); } catch {}
console.log(`\nIPFILTER E2E RESULT: ${passed} passed, ${failed} failed`);
if (failed) { for (const f of failures) console.log(' - ' + f); process.exit(1); }
process.exit(0);
