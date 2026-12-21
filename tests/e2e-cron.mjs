// Dedicated Rust Cron (T6) E2E: full API schema, schedule/NextRunAt,
// real command/webhook/sleep runtime, groups/order/collapse, logs,
// boot/lucky-start, hot reload and restart persistence.
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';

const ROOT = path.resolve(import.meta.dirname, '..');
const BIN = process.env.LUCKY_BIN || path.join(ROOT, 'target/release/lucky-rs');
const WEB = process.env.LUCKY_WEB_DIR || path.join(ROOT, 'web');
const HTTP_PORT = Number(process.env.E2E_PORT || 19441);
const PASSWORD = 'e2e-pass-123';
const BASE = `http://127.0.0.1:${HTTP_PORT}`;
const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'lucky-rs-cron-'));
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
const shJob = (content, remark = 'sh', timeout = 5) => ({ Type: 'shell_option', Options: { shell_content: content, shell_timeout_seconds: timeout }, Remark: remark });
function mkTask(name, extra = {}) {
  return {
    Key: '', Name: name, Enable: true, OtherKey: '', Type: 8, TypeParams: '',
    BootDelaySeconds: 30, GroupKey: '', ExecSecond: 0, ExecMinute: 0, ExecHour: 0,
    Jobs: [{ Type: 'shell_option', Options: { shell_content: 'true', shell_timeout_seconds: 5 }, Remark: 'sh' }],
    Parallel: true, ...extra,
  };
}
async function getList(token) {
  const r = await api('GET', '/api/cron/list', { token });
  return r.json?.list || [];
}
async function getLogs(token, page = 1, pageSize = 100) {
  const r = await api('GET', `/api/cron/logs?page=${page}&pageSize=${pageSize}`, { token });
  return r.json;
}
// Configured default TimeZone is Asia/Shanghai (UTC+8).
const TZ_OFF = 8 * 3600 * 1000;
function tzParts(ms) {
  const d = new Date(ms + TZ_OFF);
  return { day: d.getUTCDay(), hour: d.getUTCHours(), minute: d.getUTCMinutes(), second: d.getUTCSeconds(), date: d.getUTCDate(), month: d.getUTCMonth() + 1, year: d.getUTCFullYear() };
}
function nextDaily(h, m, s) {
  const now = Date.now();
  const loc = new Date(now + TZ_OFF);
  let target = Date.UTC(loc.getUTCFullYear(), loc.getUTCMonth(), loc.getUTCDate(), h, m, s) - TZ_OFF;
  if (target <= now) target += 86400000;
  return target;
}
function freePort() {
  return new Promise((resolve, reject) => {
    const s = http.createServer();
    s.once('error', reject);
    s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => resolve(p)); });
  });
}

// Local HTTP receiver for real callweb/webhook jobs.
const webCalls = [];
const webSrv = http.createServer((req, res) => {
  let body = '';
  req.on('data', d => body += d);
  req.on('end', () => {
    webCalls.push({ url: req.url, method: req.method, headers: req.headers, body });
    if (req.url === '/ok') {
      res.writeHead(200, { 'content-type': 'text/plain' }); res.end('webhook-ok');
    } else if (req.url === '/json') {
      res.writeHead(200, { 'content-type': 'application/json' }); res.end('{"ok":true,"token":"xyz"}');
    } else if (req.url === '/badstatus') {
      res.writeHead(503, { 'content-type': 'text/plain' }); res.end('down');
    } else {
      res.writeHead(200, { 'content-type': 'text/plain' }); res.end('ok');
    }
  });
});
const WEB_PORT = await freePort();
await new Promise(r => webSrv.listen(WEB_PORT, '127.0.0.1', r));
const WEB_BASE = `http://127.0.0.1:${WEB_PORT}`;

let token;
try {
  await start();
  token = await login();

  // 1. auth + initial state (fresh boot baseline)
  let r = await api('GET', '/api/cron/list');
  check('cron requires auth', r.json?.ret === -1 && r.json?.msg === 'login invalid', r.text);
  r = await api('GET', '/api/cron/list', { token });
  check('initial list empty null + supportsLuckyStart', r.status === 200 && r.json?.ret === 0 && r.json?.list === null && r.json?.supportsLuckyStart === true, r.text);
  r = await api('GET', '/api/cron/boot-status', { token });
  check('fresh boot-status baseline', r.json?.ret === 0 && r.json?.status?.available === true && r.json?.status?.reason === 'baseline', r.text);
  r = await api('GET', '/api/cron/groups', { token });
  check('initial groups empty array', r.json?.ret === 0 && Array.isArray(r.json?.list) && r.json.list.length === 0, r.text);
  r = await api('GET', '/api/cron/groups/collapsed/states', { token });
  check('initial collapsed states empty object', r.json?.ret === 0 && r.json?.states && Object.keys(r.json.states).length === 0, r.text);
  r = await api('GET', '/api/cron/groups/taskcount?groupKey=missing', { token });
  check('taskcount unknown group 0', r.json?.ret === 0 && r.json?.count === 0, r.text);
  r = await api('GET', '/api/cron/groups/taskcount', { token });
  check('taskcount missing query defaults bucket 0', r.json?.ret === 0 && r.json?.count === 0, r.text);
  r = await api('GET', '/api/cron/groups/collapsed', { token });
  check('GET groups/collapsed is 404 Are you ok？', r.status === 404 && r.text === 'Are you ok？', r.status + ' ' + r.text);
  r = await api('GET', '/api/cron/nope', { token });
  check('unknown cron route 404', r.status === 404 && r.text === 'Are you ok？', r.text);
  r = await api('GET', '/api/cron/', { token });
  check('trailing cron route 404', r.status === 404 && r.text === 'Are you ok？', r.text);
  r = await api('POST', '/api/cron/dojobs', { token, body: {} });
  check('wrong method cron route 404', r.status === 404 && r.text === 'Are you ok？', r.status + ' ' + r.text);

  // logs initial (official fresh baseline ordering)
  let logs = (await api('GET', '/api/cron/logs', { token })).json;
  const initContents = (logs?.logs || []).map(l => l.LogContent);
  check('logs initial shape + baseline+ServiceStarted', logs?.ret === 0 && logs?.total === 2 && Array.isArray(logs.logs) &&
    logs.logs[0].LogContent === '已建立本机启动基线，本次不执行开机任务，等待下次系统开机' &&
    logs.logs[1].LogContent === 'ServiceStarted [cronTimeCheck]', JSON.stringify(logs).slice(0, 320));
  check('logs entry fields/format', /^\d{4}\/\d{2}\/\d{2} \d{2}:\d{2}:\d{2}$/.test(logs.logs[0].LogTime) &&
    logs.logs[0].ShowTime === false && logs.logs[0].Level === 'info', JSON.stringify(logs.logs[0]));
  check('logs flags default pageSize 10', logs.hasMore === false && logs.partial === false && logs.totalExact === true && logs.msg === '' &&
    logs.page === 1 && logs.pageSize === 10 && logs.loadedCount === 2, JSON.stringify(logs).slice(0, 300));
  r = await api('GET', '/api/cron/lastlogs', { token });
  check('lastlogs shape chronological', r.json?.ret === 0 && Array.isArray(r.json?.lastLogs) && r.json.lastLogs.length === 2 &&
    r.json.lastLogs[0].LogContent === 'ServiceStarted [cronTimeCheck]' && r.json.lastLogs[1].LogContent.startsWith('已建立本机启动基线'), r.text);

  // odhcpdclients error shape
  r = await api('GET', '/api/cron/odhcpdclients', { token });
  if (!fs.existsSync('/tmp/odhcpd.leases') && !fs.existsSync('/tmp/hosts/odhcpd')) {
    check('odhcpdclients file not found error', r.json?.ret === 1 && r.json?.path === '' && r.json?.msg === 'DHCPv6 lease file not found (checked /tmp/odhcpd.leases, /tmp/hosts/odhcpd)', r.text);
  } else {
    check('odhcpdclients returns path when lease file exists', r.json?.path !== undefined, r.text);
  }

  // 2. expressioncheck
  r = await api('GET', '/api/cron/expressioncheck?expression=', { token });
  check('expressioncheck empty -> empty spec string', r.json?.ret === 1 && r.json?.msg === 'empty spec string', r.text);
  r = await api('GET', '/api/cron/expressioncheck?expression=' + encodeURIComponent('bad expr'), { token });
  check('expressioncheck bad expr exact message', r.json?.ret === 1 && r.json?.msg === 'expected 5 to 6 fields, found 2: [bad expr]', r.text);
  r = await api('GET', '/api/cron/expressioncheck?expression=' + encodeURIComponent('* * * *'), { token });
  check('expressioncheck 4 fields exact message', r.json?.ret === 1 && r.json?.msg === 'expected 5 to 6 fields, found 4: [* * * *]', r.text);
  r = await api('GET', '/api/cron/expressioncheck?expression=' + encodeURIComponent('*/5 * * * *'), { token });
  check('expressioncheck 5 fields valid', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/cron/expressioncheck?expression=' + encodeURIComponent('*/5 * * * * *'), { token });
  check('expressioncheck 6 fields valid', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/cron/expressioncheck?expression=' + encodeURIComponent('0 0 * * * *'), { token });
  check('expressioncheck midnight valid', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/cron/expressioncheck?expression=' + encodeURIComponent('99 * * * * *'), { token });
  check('expressioncheck out of range ret1 + message', r.json?.ret === 1 && r.json?.msg === 'end of range (99) above maximum (59): 99', r.text);
  r = await api('GET', '/api/cron/expressioncheck?expression=' + encodeURIComponent('0 0 0 * * 7'), { token });
  check('expressioncheck DOW 7 out of range', r.json?.ret === 1 && r.json?.msg === 'end of range (7) above maximum (6): 7', r.text);
  r = await api('GET', '/api/cron/expressioncheck?expression=' + encodeURIComponent('0 0 0 * JAN MON'), { token });
  check('expressioncheck named month/day valid', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/cron/expressioncheck?expression=' + encodeURIComponent('*/0 * * * * *'), { token });
  check('expressioncheck zero step message', r.json?.ret === 1 && r.json?.msg === 'step of range should be a positive number: */0', r.text);
  r = await api('GET', '/api/cron/expressioncheck?expression=' + encodeURIComponent('*/abc * * * * *'), { token });
  check('expressioncheck bad step message', r.json?.ret === 1 && /^failed to parse int from abc: strconv\.Atoi: parsing "abc": invalid syntax$/.test(r.json?.msg || ''), r.text);

  // 3. groups CRUD + ordering + collapsed
  r = await api('POST', '/api/cron/groups', { token, body: { Name: '' } });
  check('group add empty name ret2', r.json?.ret === 2 && r.json?.msg === 'GroupNameCannotBeEmpty', r.text);
  r = await api('POST', '/api/cron/groups', { token, body: { Name: 'Alpha' } });
  const gAlpha = r.json?.key;
  check('group add Alpha returns 16-char key', r.json?.ret === 0 && typeof gAlpha === 'string' && gAlpha.length === 16, r.text);
  r = await api('POST', '/api/cron/groups', { token, body: { Name: 'Beta' } });
  const gBeta = r.json?.key;
  check('group add Beta unique key', r.json?.ret === 0 && typeof gBeta === 'string' && gBeta.length === 16 && gBeta !== gAlpha, r.text);
  r = await api('POST', '/api/cron/groups', { token, body: { Name: 'Alpha' } });
  check('group duplicate name ret3', r.json?.ret === 3 && r.json?.msg === 'GroupNameAlreadyExists', r.text);
  r = await api('PUT', '/api/cron/groups', { token, body: { Key: 'missing', Name: 'X' } });
  check('group update missing ret4 GroupNotFound', r.json?.ret === 4 && r.json?.msg === 'GroupNotFound', r.text);
  r = await api('PUT', '/api/cron/groups', { token, body: { Key: gBeta, Name: 'Beta2' } });
  check('group update rename ok', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/cron/groups', { token });
  check('groups list preserves order and rename', r.json?.ret === 0 && r.json.list.length === 2 && r.json.list[0].Key === gAlpha && r.json.list[0].Name === 'Alpha' && r.json.list[1].Key === gBeta && r.json.list[1].Name === 'Beta2', r.text);
  r = await api('PUT', '/api/cron/groups', { token, body: { Key: gAlpha, Name: 'Beta2' } });
  check('group update duplicate name ret4', r.json?.ret === 4 && r.json?.msg === 'GroupNameAlreadyExists', r.text);
  r = await api('PUT', '/api/cron/groups', { token, body: { Key: gAlpha, Name: '' } });
  check('group update empty name ret3', r.json?.ret === 3 && r.json?.msg === 'GroupNameCannotBeEmpty', r.text);
  r = await api('PUT', '/api/cron/groups/orderadjustment', { token, rawBody: '["' + gBeta + '","' + gAlpha + '"]' });
  check('group orderadjustment reorder ok', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/cron/groups', { token });
  check('groups reordered Beta2 first', r.json?.list?.[0]?.Key === gBeta && r.json?.list?.[1]?.Key === gAlpha, r.text);
  r = await api('PUT', '/api/cron/groups/orderadjustment', { token, rawBody: '[]' });
  check('group orderadjustment wrong length IllegalOperation', r.json?.ret === 2 && r.json?.msg === 'IllegalOperation 002 [2:0]', r.text);
  r = await api('PUT', '/api/cron/groups/orderadjustment', { token, rawBody: '["' + gBeta + '","nope"]' });
  check('group orderadjustment unknown key ret2', r.json?.ret === 2 && r.json?.msg === 'ItemNotFoundForKey nope', r.text);
  r = await api('PUT', '/api/cron/groups/orderadjustment', { token, rawBody: '["' + gBeta + '","' + gBeta + '"]' });
  check('group orderadjustment duplicate key error', r.json?.ret === 2 && r.json?.msg === 'DuplicateGroupKey ' + gBeta, r.text);
  r = await api('PUT', '/api/cron/groups/orderadjustment', { token, body: { a: 1 } });
  check('group orderadjustment object body HTTP 400 ret1', r.status === 400 && r.json?.ret === 1, r.status + ' ' + r.text);
  r = await api('PUT', '/api/cron/groups/collapsed', { token, body: { key: gAlpha, collapsed: true } });
  check('group collapsed true ret0', r.json?.ret === 0, r.text);
  await api('PUT', '/api/cron/groups/collapsed', { token, body: { key: gBeta, collapsed: true } });
  await api('PUT', '/api/cron/groups/collapsed', { token, body: { key: gBeta, collapsed: false } });
  r = await api('GET', '/api/cron/groups/collapsed/states', { token });
  check('collapsed states stores only expanded=true', r.json?.ret === 0 && r.json?.states?.[gAlpha] === true && !(gBeta in (r.json?.states || {})), r.text);
  r = await api('PUT', '/api/cron/groups/collapsed', { token, body: { key: 'nope', collapsed: true } });
  check('group collapsed unknown key accepted and stored', r.json?.ret === 0, r.text);
  r = await api('PUT', '/api/cron/groups/collapsed', { token, body: { key: 'default', collapsed: true } });
  check('group collapsed default accepted', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/cron/groups/collapsed/states', { token });
  check('collapsed states includes default and unknown keys', r.json?.states?.[gAlpha] === true && r.json?.states?.nope === true && r.json?.states?.default === true, r.text);
  await api('PUT', '/api/cron/groups/collapsed', { token, body: { key: 'default', collapsed: false } });
  await api('PUT', '/api/cron/groups/orderadjustment', { token, rawBody: '["' + gAlpha + '","' + gBeta + '"]' });

  // 4. task add / validation / normalization
  r = await api('POST', '/api/cron/list', { token, body: mkTask('Probe A', { GroupKey: gAlpha, Enable: false, Jobs: [{ Type: 'shell_option', Options: { shell_content: 'true' }, Remark: 'sh' }] }) });
  check('task add ok', r.json?.ret === 0, r.text);
  r = await api('POST', '/api/cron/list', { token, body: mkTask('Bad Raw', { Type: 7, TypeParams: 'bad expr' }) });
  check('task add bad raw -> CronExpressionGenerationError ret4', r.json?.ret === 4 && r.json?.msg === 'CronExpressionGenerationError expected 5 to 6 fields, found 2: [bad expr]', r.text);
  r = await api('POST', '/api/cron/list', { token, body: mkTask('Bad Type', { Type: 99 }) });
  check('task add unsupported type ret4', r.json?.ret === 4 && r.json?.msg === '不支持的计划任务执行类型', r.text);
  r = await api('POST', '/api/cron/list', { token, body: mkTask('Neg Type', { Type: -1 }) });
  check('task add negative type ret4', r.json?.ret === 4 && r.json?.msg === '不支持的计划任务执行类型', r.text);
  r = await api('POST', '/api/cron/list', { token, body: mkTask('Bad Days', { Type: 3, TypeParams: '9' }) });
  check('task add custom days out of range error', r.json?.ret === 4 && r.json?.msg === 'CronExpressionGenerationError end of range (9) above maximum (6): 9', r.text);
  r = await api('POST', '/api/cron/list', { token, body: mkTask('Empty Days', { Type: 3, TypeParams: '' }) });
  check('task add custom days empty generation error', r.json?.ret === 4 && r.json?.msg === 'CronExpressionGenerationError beginning of range (0) below minimum (1): 0', r.text);
  r = await api('POST', '/api/cron/list', { token, body: mkTask('Bad Interval Empty', { Type: 4, TypeParams: '' }) });
  check('task add every-N empty params error', r.json?.ret === 4 && r.json?.msg.startsWith('CronExpressionGenerationError failed to parse int from :'), r.text);
  r = await api('POST', '/api/cron/list', { token, body: mkTask('Bad Interval Zero', { Type: 5, TypeParams: '0' }) });
  check('task add every-N zero params error', r.json?.ret === 4 && r.json?.msg === 'CronExpressionGenerationError step of range should be a positive number: */0', r.text);
  r = await api('POST', '/api/cron/list', { token, body: mkTask('Bad Interval Abc', { Type: 6, TypeParams: 'abc' }) });
  check('task add every-N non-numeric error', r.json?.ret === 4 && r.json?.msg.startsWith('CronExpressionGenerationError failed to parse int from abc:'), r.text);
  r = await api('POST', '/api/cron/list', { token, body: mkTask('Bad Startup Flags', { Type: 8, BootEnabled: true, LuckyStartEnabled: true }) });
  check('task add both startup flags ret4', r.json?.ret === 4 && r.json?.msg === '请选择一种适用于此任务的启动时机', r.text);
  r = await api('POST', '/api/cron/list', { token, body: mkTask('Type9 Lucky Flag', { Type: 9, LuckyStartEnabled: true }) });
  check('Type 9 rejects LuckyStartEnabled conflict', r.json?.ret === 4 && r.json?.msg === '请选择一种适用于此任务的启动时机', r.text);
  r = await api('POST', '/api/cron/list', { token, body: mkTask('Type10 Boot Flag', { Type: 10, BootEnabled: true }) });
  check('Type 10 rejects BootEnabled conflict', r.json?.ret === 4 && r.json?.msg === '请选择一种适用于此任务的启动时机', r.text);
  r = await api('POST', '/api/cron/list', { token, body: mkTask('Type9 Boot Flag', { Type: 9, BootEnabled: true }) });
  check('Type 9 accepts BootEnabled flag', r.json?.ret === 0, r.text);
  const listT9 = await getList(token);
  const t9flag = listT9.find(x => x.Name === 'Type9 Boot Flag');
  check('Type 9 BootEnabled serialized', t9flag?.BootEnabled === true && !('LuckyStartEnabled' in (t9flag || {})), JSON.stringify(t9flag)?.slice(0, 200));
  await api('DELETE', '/api/cron/list?key=' + encodeURIComponent(t9flag?.Key || 'missing'), { token });
  r = await api('POST', '/api/cron/list', { token, body: mkTask('Raw Empty', { Type: 7, TypeParams: '' }) });
  check('task add raw empty accepted', r.json?.ret === 0, r.text);
  let list = await getList(token);
  const probeA = list.find(x => x.Name === 'Probe A');
  check('task item full field surface', probeA && probeA.GroupKey === gAlpha && probeA.Enable === false && probeA.OtherKey === '' && probeA.Type === 8 && probeA.TypeParams === '' &&
    probeA.BootDelaySeconds === 30 && probeA.ExecSecond === 0 && probeA.ExecMinute === 0 && probeA.ExecHour === 0 &&
    Array.isArray(probeA.Jobs) && probeA.Jobs.length === 1 && /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(probeA.Jobs[0].Key) &&
    probeA.Jobs[0].Type === 'shell_option' && probeA.Jobs[0].Remark === 'sh' && probeA.Jobs[0].Options.shell_content === 'true' && probeA.Jobs[0].Options.shell_timeout_seconds === 600 &&
    probeA.Parallel === true && probeA.IOT_DianDeng_Enable === false && probeA.IOT_Bemfa_Enable === false &&
    probeA.RunState && probeA.RunState.Running === false && probeA.RunState.LastRunAt === 0 && probeA.RunState.ExecutionProgress?.stage === '' &&
    probeA.NextRunAt === 0, JSON.stringify(probeA)?.slice(0, 500));
  check('boot/lucky flags omitted when false', !('BootEnabled' in probeA) && !('LuckyStartEnabled' in probeA), JSON.stringify(probeA)?.slice(0, 200));
  check('disabled scheduled NextRunAt 0', probeA.NextRunAt === 0);
  r = await api('POST', '/api/cron/list', { token, body: { Name: 'Defaults' } });
  check('task add minimal body defaults accepted', r.json?.ret === 0, r.text);
  list = await getList(token);
  const defTask = list.find(x => x.Name === 'Defaults');
  check('minimal task defaults BootDelay omitted/0 Parallel false Jobs null', defTask && !('BootDelaySeconds' in defTask) && defTask.Parallel === false && defTask.Type === 0 && defTask.Jobs === null, JSON.stringify(defTask));
  await api('DELETE', '/api/cron/list?key=' + encodeURIComponent(defTask.Key), { token });
  r = await api('POST', '/api/cron/list', { token, body: mkTask('Job Normalize', { Enable: false, Jobs: [
    { Type: 'shell_option', Remark: 'nullto', Options: { shell_content: null, shell_timeout_seconds: null } },
    { Type: 'sleep_option', Remark: 'sl', Options: {} },
    { Type: 'bogus_option', Remark: 'bogus', Options: { a: 1 } },
    { Type: 'Webhook', Remark: 'legacy', Options: { URL: 'http://127.0.0.1/x' } },
  ] }) });
  check('job options normalization task accepted', r.json?.ret === 0, r.text);
  list = await getList(token);
  const jn = list.find(x => x.Name === 'Job Normalize');
  check('shell timeout null defaults 600 and content null', jn?.Jobs?.[0]?.Options?.shell_timeout_seconds === 600 && jn?.Jobs?.[0]?.Options?.shell_content === null, JSON.stringify(jn?.Jobs?.[0]));
  check('sleep missing option normalizes null', jn?.Jobs?.[1]?.Options?.sleep_milliseconds === null && Object.keys(jn?.Jobs?.[1]?.Options || {}).length === 1, JSON.stringify(jn?.Jobs?.[1]));
  check('unknown job type options cleared to {}', JSON.stringify(jn?.Jobs?.[2]?.Options) === '{}', JSON.stringify(jn?.Jobs?.[2]));
  check('legacy Webhook options preserved for core compatibility', jn?.Jobs?.[3]?.Options?.URL === 'http://127.0.0.1/x', JSON.stringify(jn?.Jobs?.[3]));
  await api('DELETE', '/api/cron/list?key=' + encodeURIComponent(jn?.Key || 'missing'), { token });
  r = await api('POST', '/api/cron/list', { token, body: mkTask('Bad Jobs Type', { Jobs: 'x' }) });
  check('task add malformed jobs HTTP 400 ret1', r.status === 400 && r.json?.ret === 1 && String(r.json?.msg).startsWith('RequestParsingError'), r.status + ' ' + r.text);
  r = await api('POST', '/api/cron/list', { token, rawBody: '{bad' });
  check('task add malformed json HTTP 400 ret1', r.status === 400 && r.json?.ret === 1 && String(r.json?.msg).startsWith('RequestParsingError'), r.status + ' ' + r.text);
  r = await api('PUT', '/api/cron/list', { token, body: { ...probeA, Name: 'Probe A2' } });
  check('task update existing ret0', r.json?.ret === 0, r.text);
  list = await getList(token);
  check('task update persisted name', list.find(x => x.Key === probeA.Key)?.Name === 'Probe A2', JSON.stringify(list.map(x => x.Name)));
  r = await api('PUT', '/api/cron/list', { token, body: { ...probeA, Key: 'nope', Name: 'x' } });
  check('task update unknown key ret4 ItemNotFoundForKey', r.json?.ret === 4 && r.json?.msg === 'ItemNotFoundForKey nope', r.text);
  r = await api('PUT', '/api/cron/list', { token, body: mkTask('x') });
  check('task update empty key ret4', r.json?.ret === 4 && r.json?.msg === 'ItemNotFoundForKey ', r.text);
  r = await api('GET', '/api/cron/enable?key=missing&enable=true', { token });
  check('enable unknown -> ret1 ItemNotFoundForKey', r.json?.ret === 1 && r.json?.msg === 'ItemNotFoundForKey missing', r.text);
  r = await api('GET', '/api/cron/enable?key=' + encodeURIComponent(probeA.Key) + '&enable=true', { token });
  check('enable existing ret0', r.json?.ret === 0, r.text);
  list = await getList(token);
  check('enable persisted', list.find(x => x.Key === probeA.Key)?.Enable === true, '');
  await api('GET', '/api/cron/enable?key=' + encodeURIComponent(probeA.Key) + '&enable=false', { token });
  r = await api('DELETE', '/api/cron/list?key=' + encodeURIComponent(probeA.Key), { token });
  check('task delete ret0', r.json?.ret === 0, r.text);
  list = await getList(token);
  check('task deleted from list', !list.some(x => x.Key === probeA.Key), JSON.stringify(list.map(x => x.Name)));
  r = await api('DELETE', '/api/cron/list?key=missing', { token });
  check('task delete missing ret0', r.json?.ret === 0, r.text);

  // 5. schedule types & NextRunAt (configured Asia/Shanghai timezone)
  const schedDefs = [
    ['S Daily', { Type: 1, ExecHour: 3, ExecMinute: 30, ExecSecond: 5 }, 'daily'],
    ['S Work', { Type: 2, ExecHour: 4, ExecMinute: 0, ExecSecond: 0 }, 'work'],
    ['S Days', { Type: 3, TypeParams: '1,3,5', ExecHour: 5, ExecMinute: 0, ExecSecond: 0 }, 'days'],
    ['S Secs', { Type: 4, TypeParams: '2' }, 'secs'],
    ['S Mins', { Type: 5, TypeParams: '15' }, 'mins'],
    ['S Hours', { Type: 6, TypeParams: '2' }, 'hours'],
    ['S Raw', { Type: 7, TypeParams: '0 */10 * * * *' }, 'raw'],
    ['S Once', { Type: 0, ExecHour: 23, ExecMinute: 59, ExecSecond: 58 }, 'once'],
    ['S Manual', { Type: 8 }, 'manual'],
    ['S Boot', { Type: 9, BootDelaySeconds: 10 }, 'boot'],
    ['S Lucky', { Type: 10, BootDelaySeconds: 5 }, 'lucky'],
  ];
  for (const [name, extra] of schedDefs) {
    r = await api('POST', '/api/cron/list', { token, body: mkTask(name, extra) });
    check(`task add ${name}`, r.json?.ret === 0, r.text);
  }
  list = await getList(token);
  const byName = Object.fromEntries(list.map(x => [x.Name, x]));
  const now = Date.now();
  const daily = byName['S Daily'];
  check('daily NextRunAt matches next 03:30:05 +08', daily?.NextRunAt && Math.abs(daily.NextRunAt - nextDaily(3, 30, 5)) < 1500, `${daily?.NextRunAt} vs ${nextDaily(3,30,5)}`);
  const work = byName['S Work'];
  const wp = tzParts(work.NextRunAt);
  check('workdays NextRunAt Mon-Fri 04:00:00 +08', work.NextRunAt > now && wp.day >= 1 && wp.day <= 5 && wp.hour === 4 && wp.minute === 0 && wp.second === 0, JSON.stringify(wp));
  const days = byName['S Days'];
  const dp = tzParts(days.NextRunAt);
  check('custom days NextRunAt Mon/Wed/Fri 05:00:00 +08', days.NextRunAt > now && [1, 3, 5].includes(dp.day) && dp.hour === 5 && dp.minute === 0 && dp.second === 0, JSON.stringify(dp));
  const secs = byName['S Secs'];
  check('every-2-seconds NextRunAt boundary', secs.NextRunAt > now && secs.NextRunAt <= now + 2100 && secs.NextRunAt % 2000 === 0, `${secs.NextRunAt - now}ms mod=${secs.NextRunAt % 2000}`);
  const mins = byName['S Mins'];
  const mp = tzParts(mins.NextRunAt);
  check('every-15-minutes NextRunAt minute%15 sec0', mins.NextRunAt > now && mp.minute % 15 === 0 && mp.second === 0, JSON.stringify(mp));
  const hours = byName['S Hours'];
  const hp = tzParts(hours.NextRunAt);
  check('every-2-hours NextRunAt even hour 00:00', hours.NextRunAt > now && hp.hour % 2 === 0 && hp.minute === 0 && hp.second === 0, JSON.stringify(hp));
  const raw = byName['S Raw'];
  const rp = tzParts(raw.NextRunAt);
  check('raw 6-field NextRunAt minute%10 sec0', raw.NextRunAt > now && rp.minute % 10 === 0 && rp.second === 0, JSON.stringify(rp));
  const once = byName['S Once'];
  const op = tzParts(once.NextRunAt);
  check('once NextRunAt future matching time', once.NextRunAt > now && op.hour === 23 && op.minute === 59 && op.second === 58, JSON.stringify(op));
  check('manual/boot/lucky-start NextRunAt 0', byName['S Manual']?.NextRunAt === 0 && byName['S Boot']?.NextRunAt === 0 && byName['S Lucky']?.NextRunAt === 0, JSON.stringify([byName['S Manual']?.NextRunAt, byName['S Boot']?.NextRunAt, byName['S Lucky']?.NextRunAt]));
  for (const name of ['Raw Empty']) {
    check('raw empty NextRunAt 0', list.find(x => x.Name === name)?.NextRunAt === 0, JSON.stringify(list.find(x => x.Name === name)));
  }

  // 6. manual execution success (parallel shell + sleep + callweb + shell)
  const outA = path.join(workDir, 'a.out');
  const outB = path.join(workDir, 'b.out');
  const succJobs = [
    shJob(`echo step1 >> ${outA}; echo hello`, 'step1'),
    { Type: 'sleep_option', Options: { sleep_milliseconds: 100 }, Remark: 'wait' },
    { Type: 'callweb_option', Options: { CallWebURL: `${WEB_BASE}/ok`, CallWebMethod: 'post', CallWebHeader: { 'X-Test': 'yes' }, CallWebRequestBody: '{"from":"cron"}', CallWebResponseOutput: true, CallWebTimeout: 5 }, Remark: 'web' },
    shJob(`echo step3 >> ${outB}`, 'step3'),
  ];
  await api('POST', '/api/cron/list', { token, body: mkTask('Run Succ', { Jobs: succJobs, Parallel: true, Enable: true }) });
  list = await getList(token);
  const runSucc = list.find(x => x.Name === 'Run Succ');
  r = await api('GET', '/api/cron/dojobs?key=missing', { token });
  check('dojobs unknown -> ret1 ItemNotFoundForKey', r.json?.ret === 1 && r.json?.msg === 'ItemNotFoundForKey missing', r.text);
  webCalls.length = 0;
  r = await api('GET', '/api/cron/dojobs?key=' + encodeURIComponent(runSucc.Key), { token });
  check('dojobs returns ret0', r.json?.ret === 0, r.text);
  await sleep(500);
  check('parallel shell jobs both wrote files', fs.existsSync(outA) && fs.existsSync(outB), '');
  check('callweb real HTTP POST delivered body+header', webCalls.length === 1 && webCalls[0].url === '/ok' && webCalls[0].method === 'POST' &&
    webCalls[0].body === '{"from":"cron"}' && webCalls[0].headers['x-test'] === 'yes', JSON.stringify(webCalls));
  list = await getList(token);
  let rs = list.find(x => x.Key === runSucc.Key)?.RunState;
  check('runState success fields', rs && rs.Running === false && rs.LastResult === 'success' && rs.LastError === '' && rs.LastTrigger === 'manual' &&
    rs.LastRunAt > 0 && rs.LastFinishedAt >= rs.LastRunAt && rs.LastDurationMs >= 90 && rs.RunningDurationMs === 0, JSON.stringify(rs));
  logs = await getLogs(token);
  const lc = (logs.logs || []).map(l => l.LogContent);
  check('logs manual success sequence', lc.some(x => x === '手动触发计划任务 Run Succ') &&
    lc.some(x => x === '计划任务 Run Succ 的脚本输出：hello') &&
    lc.some(x => x === '计划任务 Run Succ 的子任务 web 输出：webhook-ok') &&
    lc.some(x => /^任务 Run Succ 执行完成，耗时 \d+\.\d 秒$/.test(x)), lc.slice(0, 12).join(' | '));
  check('logs newest-first ordering', logs.logs.length >= 2 && logs.logs[0].LogTime >= logs.logs[logs.logs.length - 1].LogTime);

  // 7. failure modes
  await api('POST', '/api/cron/list', { token, body: mkTask('Run Fail', { Enable: false, Parallel: false, Jobs: [shJob('echo boom >&2; exit 3', 'failsh')] }) });
  list = await getList(token);
  const runFail = list.find(x => x.Name === 'Run Fail');
  r = await api('GET', '/api/cron/dojobs?key=' + encodeURIComponent(runFail.Key), { token });
  check('dojobs runs disabled task ret0', r.json?.ret === 0, r.text);
  await sleep(400);
  list = await getList(token);
  rs = list.find(x => x.Key === runFail.Key)?.RunState;
  check('failed shell RunState', rs && rs.LastResult === 'failed' && rs.LastError === 'exit status 3: boom' && rs.LastTrigger === 'manual', JSON.stringify(rs));
  logs = await getLogs(token);
  const fl = (logs.logs || []).map(l => l.LogContent);
  check('failure logs exact job + abort + task lines', fl.some(x => x === '计划任务 Run Fail 的子任务 failsh 执行失败：exit status 3: boom') &&
    fl.some(x => x === '计划任务 Run Fail 已中止') &&
    fl.some(x => /^任务 Run Fail 执行失败，耗时 \d+\.\d 秒：exit status 3: boom$/.test(x)), fl.slice(0, 8).join(' | '));

  // callweb failure + success content + status error
  await api('POST', '/api/cron/list', { token, body: mkTask('Run Web', { Enable: false, Jobs: [{ Type: 'callweb_option', Options: { CallWebURL: 'http://127.0.0.1:9/nope', CallWebMethod: 'get', CallWebTimeout: 1, CallWebResponseOutput: true }, Remark: 'web' }] }) });
  list = await getList(token);
  const runWeb = list.find(x => x.Name === 'Run Web');
  check('callweb options normalized with null defaults', runWeb.Jobs[0].Options.CallWebHeader === null && runWeb.Jobs[0].Options.CallWebMethod === 'get' &&
    runWeb.Jobs[0].Options.CallWebTimeout === 1 && runWeb.Jobs[0].Options.CallWebURL === 'http://127.0.0.1:9/nope' &&
    runWeb.Jobs[0].Options.ProxyUser === null && runWeb.Jobs[0].Options.DisableCallbackSuccessContentCheck === null, JSON.stringify(runWeb.Jobs[0].Options));
  await api('GET', '/api/cron/dojobs?key=' + encodeURIComponent(runWeb.Key), { token });
  await sleep(500);
  list = await getList(token);
  rs = list.find(x => x.Key === runWeb.Key)?.RunState;
  check('callweb failure RunState', rs && rs.LastResult === 'failed' && /^callWeb \[\] error:NetworkCallApiFailure Get "http:\/\/127\.0\.0\.1:9\/nope":/.test(rs.LastError), JSON.stringify(rs));
  logs = await getLogs(token);
  check('callweb failure log', (logs.logs || []).some(l => l.LogContent.startsWith('计划任务 Run Web 的子任务 web 执行失败：callWeb [] error:NetworkCallApiFailure')));
  await api('POST', '/api/cron/list', { token, body: mkTask('Run Web SuccessContent', { Enable: false, Jobs: [{ Type: 'callweb_option', Options: { CallWebURL: `${WEB_BASE}/json`, CallWebMethod: 'get', CallWebSuccessContent: 'missing-token' }, Remark: 'web2' }] }) });
  list = await getList(token);
  const wsc = list.find(x => x.Name === 'Run Web SuccessContent');
  await api('GET', '/api/cron/dojobs?key=' + encodeURIComponent(wsc.Key), { token });
  await sleep(300);
  list = await getList(token);
  rs = list.find(x => x.Key === wsc.Key)?.RunState;
  check('callweb success content check failed', rs?.LastResult === 'failed' && rs?.LastError === 'callWeb [] error:CallWebSuccessContentCheckFailed', JSON.stringify(rs));
  await api('POST', '/api/cron/list', { token, body: mkTask('Run Web DisabledCheck', { Enable: false, Jobs: [{ Type: 'callweb_option', Options: { CallWebURL: `${WEB_BASE}/json`, CallWebMethod: 'get', CallWebSuccessContent: 'missing-token', DisableCallbackSuccessContentCheck: true }, Remark: 'web3' }] }) });
  list = await getList(token);
  const wdc = list.find(x => x.Name === 'Run Web DisabledCheck');
  await api('GET', '/api/cron/dojobs?key=' + encodeURIComponent(wdc.Key), { token });
  await sleep(300);
  list = await getList(token);
  check('callweb success content check disabled succeeds', list.find(x => x.Key === wdc.Key)?.RunState?.LastResult === 'success', JSON.stringify(list.find(x => x.Key === wdc.Key)?.RunState));
  await api('POST', '/api/cron/list', { token, body: mkTask('Run Web BadStatus', { Enable: false, Jobs: [{ Type: 'callweb_option', Options: { CallWebURL: `${WEB_BASE}/badstatus`, CallWebMethod: 'get' }, Remark: 'web4' }] }) });
  list = await getList(token);
  const wbs = list.find(x => x.Name === 'Run Web BadStatus');
  await api('GET', '/api/cron/dojobs?key=' + encodeURIComponent(wbs.Key), { token });
  await sleep(300);
  list = await getList(token);
  check('callweb non-2xx error', list.find(x => x.Key === wbs.Key)?.RunState?.LastError === 'callWeb [] error:HttpStatusCode 503', JSON.stringify(list.find(x => x.Key === wbs.Key)?.RunState));

  // legacy webhook job + immediate trigger compatibility (core e2e)
  await api('POST', '/api/cron/list', { token, body: { Name: 'Legacy Webhook', Enable: false, Type: 8, Jobs: [{ Key: 'legacy1', Remark: 'hook', Type: 'Webhook', Options: { URL: `${WEB_BASE}/legacy`, Method: 'POST', Body: '{"cron":"ran"}' } }] } });
  list = await getList(token);
  const leg = list.find(x => x.Name === 'Legacy Webhook');
  webCalls.length = 0;
  r = await api('POST', '/api/cron/jobs/trigger', { token, body: { cronKey: leg.Key, jobIndex: 0 } });
  check('legacy webhook trigger ret0', r.json?.ret === 0, r.text);
  check('legacy webhook delivered before trigger response', webCalls.some(c => c.url === '/legacy' && c.method === 'POST' && c.body === '{"cron":"ran"}'), JSON.stringify(webCalls));
  r = await api('DELETE', '/api/cron/list', { token, body: { Key: leg.Key } });
  check('task delete with body key ret0', r.json?.ret === 0, r.text);

  // sequential stops on first failure
  const seqOut = path.join(workDir, 'seq.out');
  await api('POST', '/api/cron/list', { token, body: mkTask('Run Seq', { Enable: false, Parallel: false, Jobs: [shJob('exit 7', 'fail'), shJob(`echo after >> ${seqOut}`, 'after')] }) });
  list = await getList(token);
  const runSeq = list.find(x => x.Name === 'Run Seq');
  await api('GET', '/api/cron/dojobs?key=' + encodeURIComponent(runSeq.Key), { token });
  await sleep(400);
  check('sequential stops after failed job', !fs.existsSync(seqOut), '');
  list = await getList(token);
  check('sequential failed RunState error', list.find(x => x.Key === runSeq.Key)?.RunState?.LastError === 'exit status 7', JSON.stringify(list.find(x => x.Key === runSeq.Key)?.RunState));

  // legacy Command + BackupConfig jobs
  const cmdOut = path.join(workDir, 'legacycmd.out');
  await api('POST', '/api/cron/list', { token, body: mkTask('Run Command', { Enable: false, Jobs: [{ Type: 'Command', Remark: 'cmd', Options: { Command: `echo legacycmd > ${cmdOut}` } }] }) });
  list = await getList(token);
  const runCmd = list.find(x => x.Name === 'Run Command');
  await api('GET', '/api/cron/dojobs?key=' + encodeURIComponent(runCmd.Key), { token });
  await sleep(400);
  check('legacy Command job executed with preserved options', fs.existsSync(cmdOut) && fs.readFileSync(cmdOut, 'utf8').trim() === 'legacycmd', '');
  await api('POST', '/api/cron/list', { token, body: mkTask('Run Backup', { Enable: false, Jobs: [{ Type: 'BackupConfigToEmail', Remark: 'backup', Options: { BackupConfigToEmail_Remark: 'e2e' } }] }) });
  list = await getList(token);
  const runBackup = list.find(x => x.Name === 'Run Backup');
  await api('GET', '/api/cron/dojobs?key=' + encodeURIComponent(runBackup.Key), { token });
  await sleep(500);
  const findBackup = dir => {
    let found = null;
    try {
      for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
        const fp = path.join(dir, ent.name);
        if (ent.isDirectory()) { const f = findBackup(fp); if (f) found = f; }
        else if (ent.name.startsWith('lucky-backup-e2e-')) found = fp;
      }
    } catch {}
    return found;
  };
  const backupFile = findBackup(dataDir);
  check('BackupConfigToEmail job wrote backup file', !!backupFile && fs.statSync(backupFile).size > 0, backupFile || 'none');
  list = await getList(token);
  check('legacy Command/Backup RunState success', list.find(x => x.Key === runCmd.Key)?.RunState?.LastResult === 'success' &&
    list.find(x => x.Key === runBackup.Key)?.RunState?.LastResult === 'success', JSON.stringify([list.find(x => x.Key === runCmd.Key)?.RunState, list.find(x => x.Key === runBackup.Key)?.RunState]));

  // Type 0 ONCE scheduled trigger disables itself after running
  const onceOut = path.join(workDir, 'once.out');
  const tl = new Date(Date.now() + TZ_OFF + 2000);
  await api('POST', '/api/cron/list', { token, body: mkTask('Run Once', { Type: 0, ExecHour: tl.getUTCHours(), ExecMinute: tl.getUTCMinutes(), ExecSecond: tl.getUTCSeconds(), Enable: true, Jobs: [shJob(`echo once >> ${onceOut}`, 'once')] }) });
  list = await getList(token);
  const runOnce = list.find(x => x.Name === 'Run Once');
  let onceFired = false;
  for (let i = 0; i < 40; i++) { if (fs.existsSync(onceOut)) { onceFired = true; break; } await sleep(150); }
  await sleep(300);
  list = await getList(token);
  const onceState = list.find(x => x.Key === runOnce.Key);
  check('Type 0 ONCE scheduled task fired', onceFired && fs.readFileSync(onceOut, 'utf8').includes('once'), fs.existsSync(onceOut) ? fs.readFileSync(onceOut, 'utf8') : 'missing');
  check('Type 0 ONCE auto-disabled after scheduled run', onceState?.Enable === false && onceState?.NextRunAt === 0 && onceState?.RunState?.LastResult === 'success' && onceState?.RunState?.LastTrigger === 'schedule', JSON.stringify(onceState));

  // 8. jobs/trigger + busy + sleep
  r = await api('POST', '/api/cron/jobs/trigger', { token, body: {} });
  check('trigger missing cronKey HTTP 400 exact validation message', r.status === 400 && r.json?.ret === 1 &&
    r.json?.msg === "RequestParsingError Key: 'CronJobTriggerRequest.CronKey' Error:Field validation for 'CronKey' failed on the 'required' tag", r.status + ' ' + r.text);
  r = await api('POST', '/api/cron/jobs/trigger', { token, body: { cronKey: 'missing', jobIndex: 0 } });
  check('trigger unknown key ret2', r.json?.ret === 2 && r.json?.msg === 'ItemNotFoundForKey missing', r.text);
  r = await api('POST', '/api/cron/jobs/trigger', { token, body: { cronKey: runSucc.Key, jobIndex: 99 } });
  check('trigger invalid index ret4 InvalidJobIndex', r.json?.ret === 4 && r.json?.msg === 'InvalidJobIndex', r.text);
  r = await api('POST', '/api/cron/jobs/trigger', { token, body: { cronKey: runSucc.Key, jobIndex: -2 } });
  check('trigger index -2 ret4 InvalidJobIndex', r.json?.ret === 4 && r.json?.msg === 'InvalidJobIndex', r.text);
  const trig1 = path.join(workDir, 'trig1.out');
  const trig2 = path.join(workDir, 'trig2.out');
  await api('POST', '/api/cron/list', { token, body: mkTask('Run Trig', { Enable: false, Jobs: [shJob(`echo one >> ${trig1}`, 'one'), shJob(`echo two >> ${trig2}`, 'two')] }) });
  list = await getList(token);
  const runTrig = list.find(x => x.Name === 'Run Trig');
  r = await api('POST', '/api/cron/jobs/trigger', { token, body: { cronKey: runTrig.Key, jobIndex: 0 } });
  check('trigger single job ret0', r.json?.ret === 0, r.text);
  await sleep(400);
  check('single job trigger ran only job 0', fs.existsSync(trig1) && !fs.existsSync(trig2), '');
  r = await api('POST', '/api/cron/jobs/trigger', { token, body: { cronKey: runTrig.Key, jobIndex: 1 } });
  await sleep(400);
  check('trigger job 1 ran', r.json?.ret === 0 && fs.existsSync(trig2), '');
  r = await api('POST', '/api/cron/jobs/trigger', { token, body: { cronKey: runTrig.Key, jobIndex: -1 } });
  await sleep(500);
  check('trigger jobIndex -1 runs all jobs', r.json?.ret === 0 && fs.readFileSync(trig1, 'utf8').trim().split('\n').length === 2 && fs.readFileSync(trig2, 'utf8').trim().split('\n').length === 2, '');
  // busy handling while a sleep task runs
  await api('POST', '/api/cron/list', { token, body: mkTask('Run Busy', { Enable: false, Jobs: [{ Type: 'sleep_option', Options: { sleep_milliseconds: 600 }, Remark: 'wait' }] }) });
  list = await getList(token);
  const runBusy = list.find(x => x.Name === 'Run Busy');
  r = await api('POST', '/api/cron/jobs/trigger', { token, body: { cronKey: runBusy.Key, jobIndex: -1 } });
  check('busy task first trigger ret0', r.json?.ret === 0, r.text);
  await sleep(60);
  r = await api('POST', '/api/cron/jobs/trigger', { token, body: { cronKey: runBusy.Key, jobIndex: -1 } });
  check('busy trigger HTTP 429 ret5', r.status === 429 && r.json?.ret === 5 && r.json?.msg === 'task is busy or limited by ingress protection', r.status + ' ' + r.text);
  r = await api('GET', '/api/cron/dojobs?key=' + encodeURIComponent(runBusy.Key), { token });
  check('busy dojobs HTTP 429 ret2', r.status === 429 && r.json?.ret === 2 && r.json?.msg === 'task is busy or limited by ingress protection', r.status + ' ' + r.text);
  list = await getList(token);
  const busyState = list.find(x => x.Key === runBusy.Key)?.RunState;
  check('running task list shows Running + duration', busyState?.Running === true && busyState?.RunningDurationMs >= 0 && busyState?.LastTrigger === 'manual', JSON.stringify(busyState));
  await sleep(700);
  list = await getList(token);
  check('busy task finished success', list.find(x => x.Key === runBusy.Key)?.RunState?.LastResult === 'success' && list.find(x => x.Key === runBusy.Key)?.RunState?.Running === false, JSON.stringify(list.find(x => x.Key === runBusy.Key)?.RunState));
  r = await api('DELETE', '/api/cron/list?key=' + encodeURIComponent(runBusy.Key), { token });

  // 7b. scheduled firing + disable (hot reload of scheduler)
  const schedOut = path.join(workDir, 'sched.out');
  await api('POST', '/api/cron/list', { token, body: mkTask('Run Sched', { Type: 4, TypeParams: '1', Enable: true, Jobs: [shJob(`echo tick >> ${schedOut}`, 'tick')] }) });
  list = await getList(token);
  const runSched = list.find(x => x.Name === 'Run Sched');
  await sleep(3200);
  const ticks1 = fs.existsSync(schedOut) ? fs.readFileSync(schedOut, 'utf8').trim().split('\n').filter(Boolean).length : 0;
  check('scheduled task fired at least 2 times in ~3s', ticks1 >= 2, 'ticks=' + ticks1 + ' log=' + serverLog.slice(-300));
  list = await getList(token);
  rs = list.find(x => x.Key === runSched.Key)?.RunState;
  check('scheduled RunState trigger=schedule success', rs && rs.LastResult === 'success' && rs.LastTrigger === 'schedule' && rs.LastRunAt > 0, JSON.stringify(rs));
  logs = await getLogs(token, 1, 100);
  check('scheduled trigger log includes expression', (logs.logs || []).some(l => l.LogContent === '计划任务 Run Sched 按计划触发 [*/1 * * * * *]'), (logs.logs || []).slice(0, 5).map(l => l.LogContent).join(' | '));
  await api('GET', '/api/cron/enable?key=' + encodeURIComponent(runSched.Key) + '&enable=false', { token });
  const lastRun = (await getList(token)).find(x => x.Key === runSched.Key)?.RunState.LastRunAt;
  await sleep(1600);
  const lastRun2 = (await getList(token)).find(x => x.Key === runSched.Key)?.RunState.LastRunAt;
  check('disabled scheduled task stops firing', lastRun === lastRun2, `${lastRun} vs ${lastRun2}`);
  // re-enable via hot enable endpoint picks up schedule again
  await api('GET', '/api/cron/enable?key=' + encodeURIComponent(runSched.Key) + '&enable=true', { token });
  await sleep(1600);
  list = await getList(token);
  check('re-enabled scheduled task hot-reloads and fires', (list.find(x => x.Key === runSched.Key)?.RunState.LastRunAt || 0) > lastRun2, JSON.stringify(list.find(x => x.Key === runSched.Key)?.RunState));
  await api('GET', '/api/cron/enable?key=' + encodeURIComponent(runSched.Key) + '&enable=false', { token });

  // 9. group ordering + taskgrouporderupdate + taskorderadjustment
  await api('POST', '/api/cron/list', { token, body: mkTask('Ord 1', { GroupKey: gAlpha, Enable: false }) });
  await api('POST', '/api/cron/list', { token, body: mkTask('Ord 2', { GroupKey: gBeta, Enable: false }) });
  await api('POST', '/api/cron/list', { token, body: mkTask('Ord 3', { GroupKey: '', Enable: false }) });
  list = await getList(token);
  const o1 = list.find(x => x.Name === 'Ord 1'), o2 = list.find(x => x.Name === 'Ord 2'), o3 = list.find(x => x.Name === 'Ord 3');
  const totalCount = list.length;
  r = await api('GET', '/api/cron/groups/taskcount?groupKey=' + encodeURIComponent(gAlpha), { token });
  check('taskcount Alpha', r.json?.ret === 0 && r.json?.count === list.filter(x => x.GroupKey === gAlpha).length, r.text);
  r = await api('GET', '/api/cron/groups/taskcount?groupKey=', { token });
  check('taskcount default bucket', r.json?.ret === 0 && r.json?.count === list.filter(x => !x.GroupKey || x.GroupKey === 'default').length, r.text);
  r = await api('GET', '/api/cron/groups/taskcount?groupKey=default', { token });
  check('taskcount groupKey=default aliases default bucket', r.json?.ret === 0 && r.json?.count === list.filter(x => !x.GroupKey || x.GroupKey === 'default').length, r.text);
  r = await api('PUT', '/api/cron/taskgrouporderupdate', { token, body: { tasksMap: {}, orderList: [] } });
  check('taskgrouporderupdate wrong length ret2 IllegalOperation', r.json?.ret === 2 && r.json?.msg === `IllegalOperation 002 [${totalCount}:0]`, r.text);
  const orderList = [o3.Key, o1.Key, o2.Key, ...list.filter(x => ![o1.Key, o2.Key, o3.Key].includes(x.Key)).map(x => x.Key)];
  r = await api('PUT', '/api/cron/taskgrouporderupdate', { token, body: { tasksMap: { [o1.Key]: gBeta, [o2.Key]: '', [o3.Key]: gAlpha }, orderList } });
  check('taskgrouporderupdate ret0', r.json?.ret === 0, r.text);
  list = await getList(token);
  check('taskgrouporderupdate applied order and groups', list[0].Key === o3.Key && list[0].GroupKey === gAlpha &&
    list[1].Key === o1.Key && list[1].GroupKey === gBeta && list[2].Key === o2.Key && list[2].GroupKey === '', JSON.stringify(list.slice(0, 3).map(x => [x.Name, x.GroupKey])));
  r = await api('PUT', '/api/cron/taskgrouporderupdate', { token, body: { tasksMap: { nope: '' }, orderList: list.map(x => x.Key) } });
  check('taskgrouporderupdate unknown tasksMap key', r.json?.ret === 2 && r.json?.msg === 'ItemNotFoundForKey nope', r.text);
  r = await api('PUT', '/api/cron/taskgrouporderupdate', { token, body: { tasksMap: {}, orderList: ['nope', ...list.slice(1).map(x => x.Key)] } });
  check('taskgrouporderupdate unknown orderList key', r.json?.ret === 2 && r.json?.msg === 'ItemNotFoundForKey nope', r.text);
  r = await api('PUT', '/api/cron/taskgrouporderupdate', { token, body: { tasksMap: {}, orderList: [list[0].Key, list[0].Key, ...list.slice(2).map(x => x.Key)] } });
  check('taskgrouporderupdate duplicate key error', r.json?.ret === 2 && r.json?.msg === 'IllegalOperation duplicate key ' + list[0].Key, r.text);
  r = await api('PUT', '/api/cron/taskorderadjustment', { token, rawBody: JSON.stringify(list.map(x => x.Key).reverse()) });
  check('taskorderadjustment reorders', r.json?.ret === 0 && (await getList(token))[0].Key === list[list.length - 1].Key, r.text);
  r = await api('PUT', '/api/cron/taskorderadjustment', { token, rawBody: '[]' });
  check('taskorderadjustment length mismatch error', r.json?.ret === 2 && r.json?.msg === `IllegalOperation 002 [${totalCount}:0]`, r.text);
  r = await api('PUT', '/api/cron/taskorderadjustment', { token, rawBody: '{"x":1}' });
  check('taskorderadjustment object body HTTP 400', r.status === 400 && r.json?.ret === 1, r.status + ' ' + r.text);

  // 10. group deletion moves tasks to default group
  r = await api('POST', '/api/cron/groups', { token, body: { Name: 'TempGroup' } });
  const gTemp = r.json?.key;
  await api('POST', '/api/cron/list', { token, body: mkTask('Temp Task', { GroupKey: gTemp, Enable: false }) });
  list = await getList(token);
  const tempTask = list.find(x => x.Name === 'Temp Task');
  await api('PUT', '/api/cron/groups/collapsed', { token, body: { key: gTemp, collapsed: true } });
  r = await api('DELETE', '/api/cron/groups?key=' + encodeURIComponent(gTemp), { token });
  check('group delete ret0', r.json?.ret === 0, r.text);
  list = await getList(token);
  check('group delete moves tasks to default group', list.find(x => x.Key === tempTask.Key)?.GroupKey === 'default', list.find(x => x.Key === tempTask.Key)?.GroupKey);
  r = await api('GET', '/api/cron/groups/collapsed/states', { token });
  check('group delete clears collapsed state', !(gTemp in (r.json?.states || {})), r.text);
  r = await api('DELETE', '/api/cron/groups?key=missing', { token });
  check('group delete missing ret2 GroupNotFound', r.json?.ret === 2 && r.json?.msg === 'GroupNotFound', r.text);

  // 11. group-operation-catalog
  for (const [typ, mod, kind] of [['wol_option', 'wol', 'device'], ['portforward_option', 'portforward', 'rule'], ['stun_option', 'stun', 'rule'], ['web_option', 'webservice', 'subrule']]) {
    r = await api('POST', '/api/cron/group-operation-catalog', { token, body: { type: typ, options: {} } });
    check(`catalog ${typ} -> ${mod}/${kind}`, r.json?.ret === 0 && r.json?.catalog?.groups?.[0]?.module === mod && r.json?.catalog?.groups?.[0]?.id === 'default' &&
      r.json?.catalog?.groups?.[0]?.name === '' && r.json?.catalog?.groups?.[0]?.kind === kind && Array.isArray(r.json?.catalog?.members), r.text);
  }
  r = await api('POST', '/api/cron/group-operation-catalog', { token, body: {} });
  check('catalog invalid config', r.json?.ret === 1 && r.json?.msg === '分组操作配置无效', r.text);
  r = await api('POST', '/api/cron/group-operation-catalog', { token, body: { type: 'cloudflared_option' } });
  check('catalog cloudflared unavailable', r.json?.ret === 1 && r.json?.msg === '分组目录不可用：GroupCatalogUnavailable', r.text);
  r = await api('POST', '/api/cron/group-operation-catalog', { token, body: { type: 'frp_option' } });
  check('catalog frp unavailable', r.json?.ret === 1 && r.json?.msg === '分组目录不可用：GroupCatalogUnavailable', r.text);
  r = await api('POST', '/api/cron/group-operation-catalog', { token, body: { type: 'docker_option' } });
  check('catalog docker module missing', r.json?.ret === 1 && r.json?.msg === '分组目录不可用：ModuleNotFoundForControl : docker', r.text);

  // 12. ipv6-selection-test
  r = await api('POST', '/api/cron/ipv6-selection-test', { token, body: {} });
  check('ipv6 test missing interface error', r.json?.ret === 1 && r.json?.msg === 'route ip+net: invalid network interface name' && r.json?.data?.ip === '' && Array.isArray(r.json?.data?.addresses), r.text);
  r = await api('POST', '/api/cron/ipv6-selection-test', { token, body: { interface: 'lo' } });
  check('ipv6 test lo lists ::1 notPublic ret1', r.json?.ret === 1 && r.json?.msg === 'no preferred public IPv6 address matches the selection' &&
    Array.isArray(r.json?.data?.addresses) && r.json.data.addresses.length >= 1 && r.json.data.addresses.some(a => a.ip === '::1') &&
    r.json.data.addresses.every(a => a.state === 'preferred' && a.preferredLifetime === 4294967295 && a.validLifetime === 4294967295 && a.temporary === false) &&
    r.json.data.addresses.find(a => a.ip === '::1')?.reason === 'notPublic', r.text);
  r = await api('POST', '/api/cron/ipv6-selection-test', { token, body: { interface: 'nonexistentxyz' } });
  check('ipv6 test nonexistent interface error', r.json?.ret === 1 && r.json?.msg === 'route ip+net: no such network interface' && Array.isArray(r.json?.data?.addresses) && r.json.data.addresses.length === 0, r.text);

  // 13. logs pagination
  const allBefore = await getLogs(token, 1, 1000);
  const totalBefore = allBefore.total;
  logs = await getLogs(token, 1, 3);
  check('logs page1 size3 metadata', logs.page === 1 && logs.pageSize === 3 && logs.loadedCount === 3 && logs.total === totalBefore &&
    logs.hasMore === totalBefore > 3 && Array.isArray(logs.logs) && logs.logs.length === Math.min(3, totalBefore), JSON.stringify({ ...logs, logs: '...' }));
  logs = await getLogs(token, 99, 5);
  check('logs far page -> logs null loadedCount total no hasMore', logs.logs === null && logs.hasMore === false && logs.loadedCount === totalBefore && logs.total === totalBefore && logs.page === 99 && logs.pageSize === 5, JSON.stringify(logs));
  logs = await getLogs(token, 0, 0);
  check('logs page/pageSize 0 normalize defaults', logs.page === 1 && logs.pageSize === 10 && logs.loadedCount === Math.min(10, totalBefore), JSON.stringify({ ...logs, logs: '...' }));
  r = await api('GET', '/api/cron/lastlogs', { token });
  check('lastlogs returns <=20 chronological entries', r.json?.ret === 0 && Array.isArray(r.json?.lastLogs) && r.json.lastLogs.length <= 20 &&
    r.json.lastLogs.length >= 1 && typeof r.json.lastLogs[0].LogContent === 'string' && r.json.lastLogs[0].LogTime <= r.json.lastLogs[r.json.lastLogs.length - 1].LogTime, JSON.stringify(r.json).slice(0, 250));

  // 14. persistence + boot/lucky-start across restart
  const bootOut = path.join(workDir, 'boot10.out');
  const boot9Out = path.join(workDir, 'boot9.out');
  const boot8Out = path.join(workDir, 'boot8.out');
  await api('POST', '/api/cron/list', { token, body: mkTask('Run LuckyStart', { Type: 10, BootDelaySeconds: 1, Enable: true, Jobs: [shJob(`echo lucky >> ${bootOut}`, 'lucky')] }) });
  await api('POST', '/api/cron/list', { token, body: mkTask('Run Boot9', { Type: 9, BootDelaySeconds: 0, Enable: true, Jobs: [shJob(`echo boot9 >> ${boot9Out}`, 'boot9')] }) });
  await api('POST', '/api/cron/list', { token, body: mkTask('Run Boot8', { Type: 8, BootEnabled: true, BootDelaySeconds: 0, Enable: true, Jobs: [shJob(`echo boot8 >> ${boot8Out}`, 'boot8')] }) });
  list = await getList(token);
  const runLucky = list.find(x => x.Name === 'Run LuckyStart');
  const runBoot9 = list.find(x => x.Name === 'Run Boot9');
  const runBoot8 = list.find(x => x.Name === 'Run Boot8');
  const expectedNames = list.map(x => x.Name).sort();
  await stop();
  const cronFile = path.join(dataDir, 'lucky_cron.lkcf');
  check('lucky_cron.lkcf persisted', fs.existsSync(cronFile) && fs.statSync(cronFile).size > 100, fs.existsSync(cronFile) ? String(fs.statSync(cronFile).size) : 'missing');
  await start();
  token = await login();
  logs = await getLogs(token);
  const restartLogContents = (logs?.logs || []).map(x => x.LogContent);
  check('restart fresh logs start with ServiceStarted only', restartLogContents.includes('ServiceStarted [cronTimeCheck]') && !restartLogContents.some(x => x.includes('Run Succ')) && !restartLogContents.includes('添加计划任务 X，ID：2'), JSON.stringify(logs).slice(0, 220));
  r = await api('GET', '/api/cron/boot-status', { token });
  check('restart boot-status ready', r.json?.ret === 0 && r.json?.status?.available === true && r.json?.status?.reason === 'ready', r.text);
  list = await getList(token);
  check('tasks persisted across restart', JSON.stringify(list.map(x => x.Name).sort()) === JSON.stringify(expectedNames), JSON.stringify(list.map(x => x.Name)));
  r = await api('GET', '/api/cron/groups', { token });
  check('groups persisted across restart', r.json?.list?.some(g => g.Key === gAlpha && g.Name === 'Alpha') && r.json?.list?.some(g => g.Key === gBeta && g.Name === 'Beta2'), r.text);
  r = await api('GET', '/api/cron/groups/collapsed/states', { token });
  check('collapsed state persisted across restart', r.json?.states?.[gAlpha] === true, r.text);
  let luckyFired = false;
  for (let i = 0; i < 30; i++) { if (fs.existsSync(bootOut)) { luckyFired = true; break; } await sleep(150); }
  check('Type 10 lucky-start task fired after restart', luckyFired && fs.readFileSync(bootOut, 'utf8').includes('lucky'), fs.existsSync(bootOut) ? fs.readFileSync(bootOut, 'utf8') : 'missing');
  await sleep(300);
  check('boot tasks not re-fired on same system boot', !fs.existsSync(boot9Out) && !fs.existsSync(boot8Out), '');
  logs = await getLogs(token);
  check('lucky-start trigger logs + success', (logs.logs || []).some(l => l.LogContent === '计划任务 Run LuckyStart 开机触发') &&
    (logs.logs || []).some(l => /^任务 Run LuckyStart 执行完成/.test(l.LogContent)), (logs.logs || []).slice(0, 8).map(l => l.LogContent).join(' | '));
  list = await getList(token);
  const bootState = list.find(x => x.Key === runLucky.Key)?.RunState;
  check('lucky-start task RunState trigger', bootState && bootState.LastResult === 'success' && bootState.LastTrigger === 'lucky_start', JSON.stringify(bootState));

  // Simulate a new system boot by making the persisted boot id stale.
  await stop();
  const bootStatePath = path.join(dataDir, '.runtime', 'luckycron-boot-state.json');
  const bs = JSON.parse(fs.readFileSync(bootStatePath, 'utf8'));
  bs.bootId = 'previous-boot-id';
  fs.writeFileSync(bootStatePath, JSON.stringify(bs));
  fs.rmSync(bootOut, { force: true });
  await start();
  token = await login();
  let bootFired = false;
  for (let i = 0; i < 30; i++) { if (fs.existsSync(boot9Out) && fs.existsSync(boot8Out)) { bootFired = true; break; } await sleep(150); }
  check('Type 9 boot task fired on new boot id', bootFired && fs.readFileSync(boot9Out, 'utf8').includes('boot9'), fs.existsSync(boot9Out) ? fs.readFileSync(boot9Out, 'utf8') : 'missing');
  check('BootEnabled Type 8 task fired on new boot id', fs.existsSync(boot8Out) && fs.readFileSync(boot8Out, 'utf8').includes('boot8'), fs.existsSync(boot8Out) ? fs.readFileSync(boot8Out, 'utf8') : 'missing');
  await sleep(300);
  list = await getList(token);
  check('boot tasks RunState trigger boot', list.find(x => x.Key === runBoot9.Key)?.RunState?.LastTrigger === 'boot' &&
    list.find(x => x.Key === runBoot9.Key)?.RunState?.LastResult === 'success' &&
    list.find(x => x.Key === runBoot8.Key)?.RunState?.LastTrigger === 'boot', JSON.stringify([list.find(x => x.Key === runBoot9.Key)?.RunState, list.find(x => x.Key === runBoot8.Key)?.RunState]));
  logs = await getLogs(token);
  check('boot trigger logs recorded', (logs.logs || []).some(l => l.LogContent === '计划任务 Run Boot9 开机触发') &&
    (logs.logs || []).some(l => l.LogContent === '计划任务 Run Boot8 开机触发'), (logs.logs || []).slice(0, 8).map(l => l.LogContent).join(' | '));
  r = await api('GET', '/api/cron/boot-status', { token });
  check('new boot boot-status ready', r.json?.status?.reason === 'ready', r.text);
} catch (e) {
  failed++;
  failures.push('EXCEPTION: ' + (e?.stack || e));
  console.log('EXCEPTION', e?.stack || e);
} finally {
  try { webSrv.close(); } catch {}
  await stop();
  try { fs.rmSync(tmpRoot, { recursive: true, force: true }); } catch {}
  console.log(`\n${passed} passed, ${failed} failed`);
  if (failures.length) console.log('Failures:\n' + failures.join('\n'));
  process.exit(failed ? 1 : 0);
}
