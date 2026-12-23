// Dedicated restored-go G7 Cron (scheduled tasks) E2E.
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const ROOT = path.resolve(import.meta.dirname, '..');
const BIN = process.env.RESTORED_GO_BIN || path.join(ROOT, 'bin/lucky-restored');
const WEB = process.env.RESTORED_GO_WEB || '/workspace/lucky-official/site';
const HTTP_PORT = Number(process.env.E2E_PORT || 18981);
const HTTPS_PORT = HTTP_PORT + 1;
const PASSWORD = 'e2e-pass-123';
process.env.TZ = 'Asia/Shanghai'; // official default base TimeZone is Asia/Shanghai (UTC+8)
const BASE = `http://127.0.0.1:${HTTP_PORT}`;
const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'restored-go-cron-'));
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
function mkTask(name, extra = {}) {
  return {
    Key: '', Name: name, Enable: true, OtherKey: '', Type: 8, TypeParams: '',
    BootDelaySeconds: 30, GroupKey: '', ExecSecond: 0, ExecMinute: 0, ExecHour: 0,
    Jobs: [{ Type: 'shell_option', Options: { shell_content: 'true', shell_timeout_seconds: 5 }, Remark: 'sh' }],
    Parallel: true, ...extra,
  };
}
function shJob(content, remark = 'sh', timeout = 5) {
  return { Type: 'shell_option', Options: { shell_content: content, shell_timeout_seconds: timeout }, Remark: remark };
}
async function getList(token) {
  const r = await api('GET', '/api/cron/list', { token });
  return r.json?.list || [];
}
async function getLogs(token, page = 1, pageSize = 100) {
  const r = await api('GET', `/api/cron/logs?page=${page}&pageSize=${pageSize}`, { token });
  return r.json;
}
function nextDaily(h, m, s) {
  const now = new Date();
  const d = new Date(now.getFullYear(), now.getMonth(), now.getDate(), h, m, s, 0);
  if (d.getTime() <= now.getTime()) d.setDate(d.getDate() + 1);
  return d.getTime();
}

let token;
const cleanupKeys = [];
try {
  await start();
  token = await login();

  // 1. auth + initial state
  let r = await api('GET', '/api/cron/list');
  check('cron requires auth', r.json?.ret === -1 && r.json?.msg === 'login invalid', r.text);
  r = await api('GET', '/api/cron/list', { token });
  check('initial list empty null + supportsLuckyStart', r.status === 200 && r.json?.ret === 0 && r.json?.list === null && r.json?.supportsLuckyStart === true, r.text);
  r = await api('GET', '/api/cron/boot-status', { token });
  check('boot-status ready', r.json?.ret === 0 && r.json?.status?.available === true && r.json?.status?.reason === 'ready', r.text);
  r = await api('GET', '/api/cron/groups', { token });
  check('initial groups empty array', r.json?.ret === 0 && Array.isArray(r.json?.list) && r.json.list.length === 0, r.text);
  r = await api('GET', '/api/cron/groups/collapsed/states', { token });
  check('initial collapsed states empty object', r.json?.ret === 0 && r.json?.states && Object.keys(r.json.states).length === 0, r.text);
  r = await api('GET', '/api/cron/groups/taskcount?groupKey=missing', { token });
  check('taskcount unknown group 0', r.json?.ret === 0 && r.json?.count === 0, r.text);
  r = await api('GET', '/api/cron/groups/collapsed', { token });
  check('GET groups/collapsed is 404 Are you ok？', r.status === 404 && r.text.trim() === 'Are you ok？', r.status + ' ' + r.text);
  r = await api('GET', '/api/cron/nope', { token });
  check('unknown cron route 404', r.status === 404 && r.text.trim() === 'Are you ok？', r.text);
  r = await api('GET', '/api/cron/', { token });
  check('trailing cron route 404', r.status === 404 && r.text.trim() === 'Are you ok？', r.text);

  // logs initial
  let logs = await getLogs(token);
  check('logs initial shape + ServiceStarted', logs?.ret === 0 && logs?.total >= 1 && Array.isArray(logs.logs) && logs.logs[0].LogContent === 'ServiceStarted [cronTimeCheck]' &&
    /^\d{4}\/\d{2}\/\d{2} \d{2}:\d{2}:\d{2}$/.test(logs.logs[0].LogTime) && logs.logs[0].ShowTime === false && logs.logs[0].Level === 'info', JSON.stringify(logs).slice(0, 300));
  check('logs flags', logs.hasMore === false && logs.partial === false && logs.totalExact === true && logs.msg === '' && logs.page === 1 && logs.pageSize === 100 && logs.loadedCount === logs.total, JSON.stringify(logs).slice(0, 300));

  // odhcpdclients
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
  r = await api('GET', '/api/cron/expressioncheck?expression=' + encodeURIComponent('*/5 * * * *'), { token });
  check('expressioncheck 5 fields valid', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/cron/expressioncheck?expression=' + encodeURIComponent('*/5 * * * * *'), { token });
  check('expressioncheck 6 fields valid', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/cron/expressioncheck?expression=' + encodeURIComponent('0 0 * * * *'), { token });
  check('expressioncheck midnight valid', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/cron/expressioncheck?expression=' + encodeURIComponent('99 * * * * *'), { token });
  check('expressioncheck out of range ret1', r.json?.ret === 1, r.text);

  // 3. groups CRUD + ordering + collapsed
  r = await api('POST', '/api/cron/groups', { token, body: { Name: '' } });
  check('group add empty name ret2', r.json?.ret === 2 && r.json?.msg === 'GroupNameCannotBeEmpty', r.text);
  r = await api('POST', '/api/cron/groups', { token, body: { Name: 'Alpha' } });
  const gAlpha = r.json?.key;
  check('group add Alpha returns 16-char key', r.json?.ret === 0 && typeof gAlpha === 'string' && gAlpha.length === 16, r.text);
  r = await api('POST', '/api/cron/groups', { token, body: { Name: 'Beta' } });
  const gBeta = r.json?.key;
  check('group add Beta', r.json?.ret === 0 && typeof gBeta === 'string' && gBeta.length === 16 && gBeta !== gAlpha, r.text);
  r = await api('POST', '/api/cron/groups', { token, body: { Name: 'Alpha' } });
  check('group duplicate name ret3', r.json?.ret === 3 && r.json?.msg === 'GroupNameAlreadyExists', r.text);
  r = await api('PUT', '/api/cron/groups', { token, body: { Key: 'missing', Name: 'X' } });
  check('group update missing ret4 GroupNotFound', r.json?.ret === 4 && r.json?.msg === 'GroupNotFound', r.text);
  r = await api('PUT', '/api/cron/groups', { token, body: { Key: gBeta, Name: 'Beta2' } });
  check('group update rename ok', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/cron/groups', { token });
  check('groups list preserves order and rename', r.json?.ret === 0 && r.json.list.length === 2 && r.json.list[0].Key === gAlpha && r.json.list[0].Name === 'Alpha' && r.json.list[1].Key === gBeta && r.json.list[1].Name === 'Beta2', r.text);
  r = await api('PUT', '/api/cron/groups', { token, body: { Key: gAlpha, Name: 'Beta2' } });
  check('group update duplicate name ret3', r.json?.ret === 3 && r.json?.msg === 'GroupNameAlreadyExists', r.text);
  r = await api('PUT', '/api/cron/groups/orderadjustment', { token, rawBody: '["' + gBeta + '","' + gAlpha + '"]' });
  check('group orderadjustment reorder ok', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/cron/groups', { token });
  check('groups reordered Beta2 first', r.json?.list?.[0]?.Key === gBeta && r.json?.list?.[1]?.Key === gAlpha, r.text);
  r = await api('PUT', '/api/cron/groups/orderadjustment', { token, rawBody: '[]' });
  check('group orderadjustment wrong length IllegalOperation', r.json?.ret === 2 && r.json?.msg === 'IllegalOperation 002 [2:0]', r.text);
  r = await api('PUT', '/api/cron/groups/orderadjustment', { token, rawBody: '["' + gBeta + '","nope"]' });
  check('group orderadjustment unknown key ret2', r.json?.ret === 2 && r.json?.msg === 'ItemNotFoundForKey nope', r.text);
  r = await api('PUT', '/api/cron/groups/orderadjustment', { token, body: { a: 1 } });
  check('group orderadjustment object body HTTP 400 ret1', r.status === 400 && r.json?.ret === 1, r.status + ' ' + r.text);
  r = await api('PUT', '/api/cron/groups/collapsed', { token, body: { key: gAlpha, collapsed: true } });
  check('group collapsed true ret0', r.json?.ret === 0, r.text);
  r = await api('PUT', '/api/cron/groups/collapsed', { token, body: { key: gBeta, collapsed: true } });
  r = await api('PUT', '/api/cron/groups/collapsed', { token, body: { key: gBeta, collapsed: false } });
  r = await api('GET', '/api/cron/groups/collapsed/states', { token });
  check('collapsed states stores only expanded=true', r.json?.ret === 0 && r.json?.states?.[gAlpha] === true && !(gBeta in (r.json?.states || {})), r.text);
  r = await api('PUT', '/api/cron/groups/collapsed', { token, body: { key: 'nope', collapsed: true } });
  check('group collapsed unknown group -> GroupNotFound', r.json?.ret === 2 && r.json?.msg === 'GroupNotFound', r.text);
  // restore group order Alpha, Beta2
  await api('PUT', '/api/cron/groups/orderadjustment', { token, rawBody: '["' + gAlpha + '","' + gBeta + '"]' });

  // 4. task add / validation / normalization
  r = await api('POST', '/api/cron/list', { token, body: mkTask('Probe A', { GroupKey: gAlpha, Enable: false, Jobs: [{ Type: 'shell_option', Options: { shell_content: 'true' }, Remark: 'sh' }] }) });
  check('task add ok', r.json?.ret === 0, r.text);
  r = await api('POST', '/api/cron/list', { token, body: mkTask('Bad Raw', { Type: 7, TypeParams: 'bad expr' }) });
  check('task add bad raw -> CronExpressionGenerationError ret4', r.json?.ret === 4 && r.json?.msg === 'CronExpressionGenerationError expected 5 to 6 fields, found 2: [bad expr]', r.text);
  r = await api('POST', '/api/cron/list', { token, body: mkTask('Bad Type', { Type: 99 }) });
  check('task add unsupported type ret4', r.json?.ret === 4 && r.json?.msg === '不支持的计划任务执行类型', r.text);
  let list = await getList(token);
  const probeA = list.find(x => x.Name === 'Probe A');
  cleanupKeys.push(probeA.Key);
  check('task item full field surface', probeA && probeA.GroupKey === gAlpha && probeA.Enable === false && probeA.OtherKey === '' && probeA.Type === 8 && probeA.TypeParams === '' &&
    probeA.BootDelaySeconds === 30 && probeA.ExecSecond === 0 && probeA.ExecMinute === 0 && probeA.ExecHour === 0 &&
    Array.isArray(probeA.Jobs) && probeA.Jobs.length === 1 && /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(probeA.Jobs[0].Key) &&
    probeA.Jobs[0].Type === 'shell_option' && probeA.Jobs[0].Remark === 'sh' && probeA.Jobs[0].Options.shell_content === 'true' && probeA.Jobs[0].Options.shell_timeout_seconds === 600 &&
    probeA.Parallel === true && probeA.IOT_DianDeng_Enable === false && probeA.IOT_Bemfa_Enable === false &&
    probeA.RunState && probeA.RunState.Running === false && probeA.RunState.LastRunAt === 0 && probeA.RunState.ExecutionProgress?.stage === '' &&
    probeA.NextRunAt === 0, JSON.stringify(probeA)?.slice(0, 500));
  check('boot/lucky flags omitted when false', !('BootEnabled' in probeA) && !('LuckyStartEnabled' in probeA), JSON.stringify(probeA)?.slice(0, 200));
  check('disabled scheduled NextRunAt 0', probeA.NextRunAt === 0);
  // update existing / missing
  r = await api('PUT', '/api/cron/list', { token, body: { ...probeA, Name: 'Probe A2' } });
  check('task update existing ret0', r.json?.ret === 0, r.text);
  list = await getList(token);
  check('task update persisted name', list.find(x => x.Key === probeA.Key)?.Name === 'Probe A2', JSON.stringify(list.map(x => x.Name)));
  r = await api('PUT', '/api/cron/list', { token, body: { ...probeA, Key: 'nope', Name: 'x' } });
  check('task update unknown key ret4 ItemNotFoundForKey', r.json?.ret === 4 && r.json?.msg === 'ItemNotFoundForKey nope', r.text);
  r = await api('PUT', '/api/cron/list', { token, body: mkTask('x') });
  check('task update empty key ret4', r.json?.ret === 4 && r.json?.msg === 'ItemNotFoundForKey ', r.text);
  // enable flags
  r = await api('GET', '/api/cron/enable?key=missing&enable=true', { token });
  check('enable unknown -> ret1 ItemNotFoundForKey', r.json?.ret === 1 && r.json?.msg === 'ItemNotFoundForKey missing', r.text);
  r = await api('GET', '/api/cron/enable?key=' + encodeURIComponent(probeA.Key) + '&enable=true', { token });
  check('enable existing ret0', r.json?.ret === 0, r.text);
  list = await getList(token);
  check('enable persisted', list.find(x => x.Key === probeA.Key)?.Enable === true, '');
  await api('GET', '/api/cron/enable?key=' + encodeURIComponent(probeA.Key) + '&enable=false', { token });
  // delete probe A2 later after group tests? delete now and re-add for group ordering test
  r = await api('DELETE', '/api/cron/list?key=' + encodeURIComponent(probeA.Key), { token });
  check('task delete ret0', r.json?.ret === 0, r.text);
  list = await getList(token);
  check('task deleted from list', !list.some(x => x.Key === probeA.Key), JSON.stringify(list.map(x => x.Name)));
  r = await api('DELETE', '/api/cron/list?key=missing', { token });
  check('task delete missing ret0', r.json?.ret === 0, r.text);

  // 5. schedule types & NextRunAt
  const schedDefs = [
    ['S Daily', { Type: 1, ExecHour: 3, ExecMinute: 30, ExecSecond: 5 }, nextDaily(3, 30, 5), 'daily'],
    ['S Secs', { Type: 4, TypeParams: '2' }, null, 'every-2-seconds'],
    ['S Mins', { Type: 5, TypeParams: '15' }, null, 'every-15-minutes'],
    ['S Hours', { Type: 6, TypeParams: '2' }, null, 'every-2-hours'],
    ['S Raw', { Type: 7, TypeParams: '0 */10 * * * *' }, null, 'raw 6-field'],
    ['S Manual', { Type: 8 }, 0, 'manual no next'],
    ['S Boot', { Type: 9, BootDelaySeconds: 10 }, 0, 'boot no next'],
    ['S Lucky', { Type: 10, BootDelaySeconds: 5 }, 0, 'lucky-start no next'],
  ];
  for (const [name, extra] of schedDefs) {
    await api('POST', '/api/cron/list', { token, body: mkTask(name, extra) });
  }
  await api('POST', '/api/cron/list', { token, body: mkTask('S Work', { Type: 2, ExecHour: 4, ExecMinute: 0, ExecSecond: 0 }) });
  await api('POST', '/api/cron/list', { token, body: mkTask('S Days', { Type: 3, TypeParams: '1,3,5', ExecHour: 5, ExecMinute: 0, ExecSecond: 0 }) });
  list = await getList(token);
  for (const it of list) cleanupKeys.push(it.Key);
  const byName = Object.fromEntries(list.map(x => [x.Name, x]));
  const now = Date.now();
  const daily = byName['S Daily'];
  check('daily NextRunAt matches next 03:30:05', daily?.NextRunAt && Math.abs(daily.NextRunAt - nextDaily(3, 30, 5)) < 1500, `${daily?.NextRunAt} vs ${nextDaily(3,30,5)}`);
  const work = byName['S Work'];
  const wd = new Date(work.NextRunAt);
  check('workdays NextRunAt Mon-Fri 04:00:00', work.NextRunAt > now && wd.getDay() >= 1 && wd.getDay() <= 5 && wd.getHours() === 4 && wd.getMinutes() === 0 && wd.getSeconds() === 0, new Date(work.NextRunAt).toString() + ' ' + work.NextRunAt);
  const days = byName['S Days'];
  const dd = new Date(days.NextRunAt);
  check('custom days NextRunAt Mon/Wed/Fri 05:00:00', days.NextRunAt > now && [1, 3, 5].includes(dd.getDay()) && dd.getHours() === 5 && dd.getMinutes() === 0 && dd.getSeconds() === 0, new Date(days.NextRunAt).toString());
  const secs = byName['S Secs'];
  check('every-2-seconds NextRunAt boundary', secs.NextRunAt > now && secs.NextRunAt <= now + 2100 && secs.NextRunAt % 2000 === 0, `${secs.NextRunAt - now}ms mod=${secs.NextRunAt % 2000}`);
  const mins = byName['S Mins'];
  const md = new Date(mins.NextRunAt);
  check('every-15-minutes NextRunAt minute%15 sec0', mins.NextRunAt > now && md.getMinutes() % 15 === 0 && md.getSeconds() === 0, new Date(mins.NextRunAt).toString());
  const hours = byName['S Hours'];
  const hd = new Date(hours.NextRunAt);
  check('every-2-hours NextRunAt even hour 00:00', hours.NextRunAt > now && hd.getHours() % 2 === 0 && hd.getMinutes() === 0 && hd.getSeconds() === 0, new Date(hours.NextRunAt).toString());
  const raw = byName['S Raw'];
  const rd = new Date(raw.NextRunAt);
  check('raw 6-field NextRunAt minute%10 sec0', raw.NextRunAt > now && rd.getMinutes() % 10 === 0 && rd.getSeconds() === 0, new Date(raw.NextRunAt).toString());
  check('manual/boot/lucky-start NextRunAt 0', byName['S Manual']?.NextRunAt === 0 && byName['S Boot']?.NextRunAt === 0 && byName['S Lucky']?.NextRunAt === 0, JSON.stringify([byName['S Manual']?.NextRunAt, byName['S Boot']?.NextRunAt, byName['S Lucky']?.NextRunAt]));

  // 6. manual execution success (parallel shell + sleep + shell)
  const outA = path.join(workDir, 'a.out');
  const outB = path.join(workDir, 'b.out');
  const succJobs = [
    shJob(`echo step1 >> ${outA}; echo hello`, 'step1'),
    { Type: 'sleep_option', Options: { sleep_milliseconds: 100 }, Remark: 'wait' },
    shJob(`echo step3 >> ${outB}`, 'step3'),
  ];
  await api('POST', '/api/cron/list', { token, body: mkTask('Run Succ', { Jobs: succJobs, Parallel: true, Enable: true }) });
  list = await getList(token);
  const runSucc = list.find(x => x.Name === 'Run Succ'); cleanupKeys.push(runSucc.Key);
  r = await api('GET', '/api/cron/dojobs?key=missing', { token });
  check('dojobs unknown -> ret1 ItemNotFoundForKey', r.json?.ret === 1 && r.json?.msg === 'ItemNotFoundForKey missing', r.text);
  r = await api('GET', '/api/cron/dojobs?key=' + encodeURIComponent(runSucc.Key), { token });
  check('dojobs returns ret0 immediately', r.json?.ret === 0, r.text);
  await sleep(500);
  check('parallel shell jobs both wrote files', fs.existsSync(outA) && fs.existsSync(outB), '');
  list = await getList(token);
  let rs = list.find(x => x.Key === runSucc.Key)?.RunState;
  check('runState success fields', rs && rs.Running === false && rs.LastResult === 'success' && rs.LastError === '' && rs.LastTrigger === 'manual' &&
    rs.LastRunAt > 0 && rs.LastFinishedAt >= rs.LastRunAt && rs.LastDurationMs >= 90 && rs.RunningDurationMs === 0, JSON.stringify(rs));
  logs = await getLogs(token);
  const lc = (logs.logs || []).map(l => l.LogContent);
  check('logs manual success sequence', lc.some(x => x === '手动触发计划任务 Run Succ') &&
    lc.some(x => x === '计划任务 Run Succ 的脚本输出：hello') &&
    lc.some(x => /^任务 Run Succ 执行完成，耗时 \d+\.\d 秒$/.test(x)), lc.slice(0, 12).join(' | '));
  check('logs newest-first ordering', logs.logs.length >= 2 && logs.logs[0].LogTime >= logs.logs[logs.logs.length - 1].LogTime);

  // 7. failure modes
  r = await api('POST', '/api/cron/list', { token, body: mkTask('Run Fail', { Enable: false, Jobs: [shJob('echo boom >&2; exit 3', 'failsh')] }) });
  list = await getList(token);
  const runFail = list.find(x => x.Name === 'Run Fail'); cleanupKeys.push(runFail.Key);
  r = await api('GET', '/api/cron/dojobs?key=' + encodeURIComponent(runFail.Key), { token });
  check('dojobs runs disabled task ret0', r.json?.ret === 0, r.text);
  await sleep(400);
  list = await getList(token);
  rs = list.find(x => x.Key === runFail.Key)?.RunState;
  check('failed shell RunState', rs && rs.LastResult === 'failed' && rs.LastError === 'exit status 3: boom' && rs.LastTrigger === 'manual', JSON.stringify(rs));
  logs = await getLogs(token);
  const fl = (logs.logs || []).map(l => l.LogContent);
  check('failure logs exact job + task lines', fl.some(x => x === '计划任务 Run Fail 的子任务 failsh 执行失败：exit status 3: boom') &&
    fl.some(x => /^任务 Run Fail 执行失败，耗时 \d+\.\d 秒：exit status 3: boom$/.test(x)), fl.slice(0, 8).join(' | '));

  // callweb failure
  await api('POST', '/api/cron/list', { token, body: mkTask('Run Web', { Enable: false, Jobs: [{ Type: 'callweb_option', Options: { CallWebURL: 'http://127.0.0.1:9/nope', CallWebMethod: 'get', CallWebTimeout: 1, CallWebResponseOutput: true }, Remark: 'web' }] }) });
  list = await getList(token);
  const runWeb = list.find(x => x.Name === 'Run Web'); cleanupKeys.push(runWeb.Key);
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

  // sequential stops on first failure
  const seqOut = path.join(workDir, 'seq.out');
  await api('POST', '/api/cron/list', { token, body: mkTask('Run Seq', { Enable: false, Parallel: false, Jobs: [shJob('exit 7', 'fail'), shJob(`echo after >> ${seqOut}`, 'after')] }) });
  list = await getList(token);
  const runSeq = list.find(x => x.Name === 'Run Seq'); cleanupKeys.push(runSeq.Key);
  await api('GET', '/api/cron/dojobs?key=' + encodeURIComponent(runSeq.Key), { token });
  await sleep(400);
  check('sequential stops after failed job', !fs.existsSync(seqOut), '');

  // 8. jobs/trigger
  r = await api('POST', '/api/cron/jobs/trigger', { token, body: {} });
  check('trigger missing cronKey HTTP 400 exact validation message', r.status === 400 && r.json?.ret === 1 &&
    r.json?.msg === "RequestParsingError Key: 'CronJobTriggerRequest.CronKey' Error:Field validation for 'CronKey' failed on the 'required' tag", r.status + ' ' + r.text);
  r = await api('POST', '/api/cron/jobs/trigger', { token, body: { cronKey: 'missing', jobIndex: 0 } });
  check('trigger unknown key ret2', r.json?.ret === 2 && r.json?.msg === 'ItemNotFoundForKey missing', r.text);
  r = await api('POST', '/api/cron/jobs/trigger', { token, body: { cronKey: runSucc.Key, jobIndex: 99 } });
  check('trigger invalid index ret4 InvalidJobIndex', r.json?.ret === 4 && r.json?.msg === 'InvalidJobIndex', r.text);
  const trig1 = path.join(workDir, 'trig1.out');
  const trig2 = path.join(workDir, 'trig2.out');
  await api('POST', '/api/cron/list', { token, body: mkTask('Run Trig', { Enable: false, Jobs: [shJob(`echo one >> ${trig1}`, 'one'), shJob(`echo two >> ${trig2}`, 'two')] }) });
  list = await getList(token);
  const runTrig = list.find(x => x.Name === 'Run Trig'); cleanupKeys.push(runTrig.Key);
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

  // 9. scheduled firing + disable
  const schedOut = path.join(workDir, 'sched.out');
  await api('POST', '/api/cron/list', { token, body: mkTask('Run Sched', { Type: 4, TypeParams: '1', Enable: true, Jobs: [shJob(`echo tick >> ${schedOut}`, 'tick')] }) });
  list = await getList(token);
  const runSched = list.find(x => x.Name === 'Run Sched'); cleanupKeys.push(runSched.Key);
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

  // 10. group ordering + taskgrouporderupdate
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
  r = await api('PUT', '/api/cron/taskorderadjustment', { token, rawBody: JSON.stringify(list.map(x => x.Key).reverse()) });
  check('taskorderadjustment reorders', r.json?.ret === 0 && (await getList(token))[0].Key === list[list.length - 1].Key, r.text);
  r = await api('PUT', '/api/cron/taskorderadjustment', { token, rawBody: '[]' });
  check('taskorderadjustment length mismatch error', r.json?.ret === 2, r.text);

  // 11. group deletion moves tasks to default group
  r = await api('POST', '/api/cron/groups', { token, body: { Name: 'TempGroup' } });
  const gTemp = r.json?.key;
  await api('POST', '/api/cron/list', { token, body: mkTask('Temp Task', { GroupKey: gTemp, Enable: false }) });
  list = await getList(token);
  const tempTask = list.find(x => x.Name === 'Temp Task'); cleanupKeys.push(tempTask.Key);
  r = await api('DELETE', '/api/cron/groups?key=' + encodeURIComponent(gTemp), { token });
  check('group delete ret0', r.json?.ret === 0, r.text);
  list = await getList(token);
  check('group delete moves tasks to default group', list.find(x => x.Key === tempTask.Key)?.GroupKey === 'default', list.find(x => x.Key === tempTask.Key)?.GroupKey);
  r = await api('DELETE', '/api/cron/groups?key=missing', { token });
  check('group delete missing ret2 GroupNotFound', r.json?.ret === 2 && r.json?.msg === 'GroupNotFound', r.text);

  // 12. group-operation-catalog
  for (const [typ, mod, kind] of [['wol_option', 'wol', 'device'], ['portforward_option', 'portforward', 'rule'], ['stun_option', 'stun', 'rule'], ['web_option', 'webservice', 'subrule']]) {
    r = await api('POST', '/api/cron/group-operation-catalog', { token, body: { type: typ, options: {} } });
    check(`catalog ${typ} -> ${mod}/${kind}`, r.json?.ret === 0 && r.json?.catalog?.groups?.[0]?.module === mod && r.json?.catalog?.groups?.[0]?.id === 'default' &&
      r.json?.catalog?.groups?.[0]?.name === '' && r.json?.catalog?.groups?.[0]?.kind === kind && Array.isArray(r.json?.catalog?.members), r.text);
  }
  r = await api('POST', '/api/cron/group-operation-catalog', { token, body: {} });
  check('catalog invalid config', r.json?.ret === 1 && r.json?.msg === '分组操作配置无效', r.text);
  r = await api('POST', '/api/cron/group-operation-catalog', { token, body: { type: 'frp_option' } });
  check('catalog frp unavailable', r.json?.ret === 1 && r.json?.msg === '分组目录不可用：GroupCatalogUnavailable', r.text);
  r = await api('POST', '/api/cron/group-operation-catalog', { token, body: { type: 'docker_option' } });
  check('catalog docker module missing', r.json?.ret === 1 && r.json?.msg === '分组目录不可用：ModuleNotFoundForControl : docker', r.text);

  // 13. ipv6-selection-test
  r = await api('POST', '/api/cron/ipv6-selection-test', { token, body: {} });
  check('ipv6 test missing interface error', r.json?.ret === 1 && r.json?.msg === 'route ip+net: invalid network interface name' && r.json?.data?.ip === '' && Array.isArray(r.json?.data?.addresses), r.text);
  r = await api('POST', '/api/cron/ipv6-selection-test', { token, body: { interface: 'lo' } });
  check('ipv6 test lo lists ::1 notPublic ret1', r.json?.ret === 1 && r.json?.msg === 'no preferred public IPv6 address matches the selection' &&
    Array.isArray(r.json?.data?.addresses) && r.json.data.addresses.length >= 1 && r.json.data.addresses[0].ip === '::1' &&
    r.json.data.addresses[0].reason === 'notPublic' && r.json.data.addresses[0].state === 'preferred' &&
    r.json.data.addresses[0].preferredLifetime === 4294967295 && r.json.data.addresses[0].validLifetime === 4294967295, r.text);

  // 14. logs pagination
  const allBefore = await getLogs(token, 1, 1000);
  const totalBefore = allBefore.total;
  logs = await getLogs(token, 1, 3);
  check('logs page1 size3 metadata', logs.page === 1 && logs.pageSize === 3 && logs.loadedCount === 3 && logs.total === totalBefore &&
    logs.hasMore === totalBefore > 3 && Array.isArray(logs.logs) && logs.logs.length === Math.min(3, totalBefore), JSON.stringify({ ...logs, logs: '...' }));
  logs = await getLogs(token, 99, 5);
  check('logs far page -> logs null loadedCount total no hasMore', logs.logs === null && logs.hasMore === false && logs.loadedCount === totalBefore && logs.total === totalBefore && logs.page === 99 && logs.pageSize === 5, JSON.stringify(logs));

  // 15. persistence + boot task across restart
  const bootOut = path.join(workDir, 'boot.out');
  await api('POST', '/api/cron/list', { token, body: mkTask('Run Boot', { Type: 10, BootDelaySeconds: 1, Enable: true, Jobs: [shJob(`echo booted >> ${bootOut}`, 'bootsh')] }) });
  list = await getList(token);
  const runBoot = list.find(x => x.Name === 'Run Boot'); cleanupKeys.push(runBoot.Key);
  const expectedNames = list.map(x => x.Name).sort();
  await stop();
  const preLogSize = fs.existsSync(path.join(dataDir, 'lucky_cron.lkcf')) ? fs.statSync(path.join(dataDir, 'lucky_cron.lkcf')).size : 0;
  check('lucky_cron.lkcf persisted', preLogSize > 100, 'size=' + preLogSize);
  await start();
  token = await login();
  logs = await getLogs(token);
  check('fresh process logs start with ServiceStarted', logs?.logs?.[0]?.LogContent === 'ServiceStarted [cronTimeCheck]' && logs.total === 1, JSON.stringify(logs).slice(0, 220));
  list = await getList(token);
  check('tasks persisted across restart', JSON.stringify(list.map(x => x.Name).sort()) === JSON.stringify(expectedNames), JSON.stringify(list.map(x => x.Name)));
  r = await api('GET', '/api/cron/groups', { token });
  check('groups persisted across restart', r.json?.list?.some(g => g.Key === gAlpha && g.Name === 'Alpha') && r.json?.list?.some(g => g.Key === gBeta && g.Name === 'Beta2'), r.text);
  r = await api('GET', '/api/cron/groups/collapsed/states', { token });
  check('collapsed state persisted across restart', r.json?.states?.[gAlpha] === true, r.text);
  // boot task fires ~1s after startup
  let bootFired = false;
  for (let i = 0; i < 30; i++) { if (fs.existsSync(bootOut)) { bootFired = true; break; } await sleep(150); }
  check('Type 10 lucky-start task fired after restart', bootFired && fs.readFileSync(bootOut, 'utf8').includes('booted'), fs.existsSync(bootOut) ? fs.readFileSync(bootOut, 'utf8') : 'missing');
  await sleep(300);
  logs = await getLogs(token);
  check('boot trigger logs + success', (logs.logs || []).some(l => l.LogContent === '计划任务 Run Boot 开机触发') &&
    (logs.logs || []).some(l => /^任务 Run Boot 执行完成/.test(l.LogContent)), (logs.logs || []).slice(0, 8).map(l => l.LogContent).join(' | '));
  list = await getList(token);
  const bootState = list.find(x => x.Key === runBoot.Key)?.RunState;
  check('boot task RunState trigger', bootState && bootState.LastResult === 'success' && bootState.LastTrigger === 'lucky_start', JSON.stringify(bootState));
} catch (e) {
  failed++;
  failures.push('EXCEPTION: ' + (e?.stack || e));
  console.log('EXCEPTION', e?.stack || e);
} finally {
  await stop();
  console.log(`\n${passed} passed, ${failed} failed`);
  if (failures.length) console.log('Failures:\n' + failures.join('\n'));
  process.exit(failed ? 1 : 0);
}
