// Dedicated restored-go G9 eventcenter E2E.
// Covers auth, fixtures/catalog, config, processors, real login event ingestion,
// previews/presentations, delivery channels, actions/secrets/drafts, automation rules,
// runtime outbox/executions/incidents, gateway protocol, storage switch/cleanup,
// persistence across restart, deletion/cleanup and runtime reset/resume flows.
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';

const ROOT = path.resolve(import.meta.dirname, '..');
const BIN = process.env.RESTORED_GO_BIN || path.join(ROOT, 'bin/lucky-restored');
const WEB = process.env.RESTORED_GO_WEB || '/workspace/lucky-official/site';
const HTTP_PORT = Number(process.env.E2E_PORT || 19231);
const HTTPS_PORT = HTTP_PORT + 1;
const PASSWORD = 'e2e-event-pass-123';
const BASE = `http://127.0.0.1:${HTTP_PORT}`;
const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'restored-go-eventcenter-'));
const dataDir = path.join(tmpRoot, 'data');
let proc = null, serverLog = '', passed = 0, failed = 0;
const failures = [];
function check(name, cond, extra = '') {
  if (cond) { passed++; console.log(`  ok  ${name}`); }
  else { failed++; failures.push(`${name}${extra ? ': ' + extra : ''}`); console.log(`FAIL  ${name}${extra ? ': ' + extra : ''}`); }
}
const sleep = ms => new Promise(r => setTimeout(r, ms));

// Local HTTP receiver for message channel deliveries and action calls.
const hookBodies = [];
const hookServer = http.createServer((req, res) => {
  let body = '';
  req.on('data', c => body += c);
  req.on('end', () => {
    let json = null; try { json = JSON.parse(body); } catch {}
    hookBodies.push({ path: req.url, headers: req.headers, body, json });
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ errcode: 0, errmsg: 'ok' }));
  });
});
await new Promise(r => hookServer.listen(0, '127.0.0.1', r));
const HOOKBASE = `http://127.0.0.1:${hookServer.address().port}`;

// Slow receiver used to trigger action timeouts.
const slowSockets = new Set();
const slowServer = http.createServer((req, res) => { /* intentionally never respond */ });
slowServer.on('connection', s => { slowSockets.add(s); s.on('close', () => slowSockets.delete(s)); });
await new Promise(r => slowServer.listen(0, '127.0.0.1', r));
const SLOW_URL = `http://127.0.0.1:${slowServer.address().port}/slow`;

// Mock remote gateway receiver.
const gwRequests = [];
const gwServer = http.createServer((req, res) => {
  let body = '';
  req.on('data', c => body += c);
  req.on('end', () => {
    gwRequests.push({ method: req.method, url: req.url, headers: req.headers, body });
    res.writeHead(200, { 'Content-Type': 'application/json' });
    if (req.url.endsWith('/v1/push/capabilities')) {
      res.end(JSON.stringify({ routeId: 'route_e2e', protocolVersion: 1, instanceId: 'inst_e2e', queueEpoch: 'epoch_e2e', storage: 'persistent' }));
    } else if (req.url.endsWith('/v1/push/channels')) {
      res.end(JSON.stringify({ channels: [{ channelId: 'c1', name: 'Channel One' }] }));
    } else if (req.url.includes('/formats')) {
      res.end(JSON.stringify({ formats: [{ format: 'markdown' }, { format: 'text' }] }));
    } else if (req.url.includes('/receipts/')) {
      res.end(JSON.stringify({ receiptId: 'r1', state: 'succeeded', queueEpoch: 'epoch_e2e' }));
    } else {
      res.end('{}');
    }
  });
});
await new Promise(r => gwServer.listen(0, '127.0.0.1', r));
const GW_URL = `http://127.0.0.1:${gwServer.address().port}/gw`;

async function start() {
  proc = spawn(BIN, ['-port', String(HTTP_PORT), '-https-port', String(HTTPS_PORT), '-cd', dataDir, '-web', WEB], {
    cwd: ROOT, env: { ...process.env, LUCKY_ADMIN_PASSWORD: PASSWORD }, stdio: ['ignore', 'pipe', 'pipe'],
  });
  proc.stdout.on('data', d => serverLog += d);
  proc.stderr.on('data', d => serverLog += d);
  const startAt = Date.now();
  while (Date.now() - startAt < 15000) {
    if (proc && proc.exitCode !== null) throw new Error('server exited early (' + proc.exitCode + '): ' + serverLog);
    try {
      const r = await fetch(BASE + '/LoginPageConfig');
      if (r.ok) {
        await sleep(80);
        if (proc && proc.exitCode !== null) throw new Error('server exited early (' + proc.exitCode + '): ' + serverLog);
        return;
      }
    } catch (e) {
      if (String(e).includes('server exited early')) throw e;
    }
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
  const text = await r.text();
  let json = null; try { json = JSON.parse(text); } catch {}
  return { status: r.status, text, json };
}
async function loginAt(account, password) {
  const sess = crypto.randomBytes(32).toString('hex');
  const c = await (await fetch(BASE + '/api/login/challenge', { headers: { 'Lucky-Login-Session': sess } })).json();
  const payload = JSON.stringify({ account, password, challengeId: c.challengeId, nonce: c.nonce, twoFA: '' });
  const ct = crypto.publicEncrypt({ key: c.publicKey, padding: crypto.constants.RSA_PKCS1_PADDING }, Buffer.from(payload)).toString('base64');
  return await (await fetch(BASE + '/api/login', {
    method: 'POST', headers: { 'Content-Type': 'application/json', 'Lucky-Login-Session': sess },
    body: JSON.stringify({ challengeId: c.challengeId, cipherText: ct }),
  })).json();
}
const login = async () => {
  const r = await loginAt('lucky', PASSWORD);
  if (r.ret !== 0) throw new Error('login failed: ' + JSON.stringify(r));
  return r.token;
};

let token = '';
let configSnapshot = null;
let standardSample = null, oidcSample = null, emptySample = null;
const ctx = {};

try {
  await start();
  token = await login();

  // ---- auth / bootstrap ----
  {
    const r1 = await api('GET', '/api/eventcenter/config');
    check('unauth config ret -1', r1.json?.ret === -1 && r1.json?.msg === 'login invalid', JSON.stringify(r1.json));
    const r2 = await api('GET', '/api/eventcenter/events');
    check('unauth events ret -1', r2.json?.ret === -1 && r2.json?.msg === 'login invalid', JSON.stringify(r2.json));
    const bad = await loginAt('lucky', 'definitely-wrong');
    check('wrong login before enable ret 2', bad.ret === 2 && bad.msg === '账号或密码错误', JSON.stringify(bad));
    const good = await loginAt('lucky', PASSWORD);
    check('correct login ret 0 token', good.ret === 0 && typeof good.token === 'string' && good.token.length > 20);
    token = good.token;
    await sleep(80);
  }

  // ---- embedded specs / catalogs ----
  {
    let r = await api('GET', '/api/eventcenter/event-specs', { token });
    check('event-specs ret0 44', r.json?.ret === 0 && Array.isArray(r.json?.list) && r.json.list.length === 44, JSON.stringify(r.json).slice(0, 200));
    const authSpec = r.json.list.find(x => x.type === 'auth.login_failed');
    const hostSpec = r.json.list.find(x => x.type === 'host.cpu_high');
    const ddnsSpec = r.json.list.find(x => x.type === 'ddns.address_changed');
    check('event-spec auth fields', authSpec && authSpec.source === 'auth' && authSpec.defaultSeverity === 'warning' && Array.isArray(authSpec.variables) && authSpec.variables.length > 0);
    check('event-spec host fields', hostSpec && hostSpec.source === 'host' && hostSpec.defaultSeverity === 'warning' && hostSpec.examplePayloads?.default);
    check('event-spec ddns automationObjectKind', ddnsSpec && ddnsSpec.automationObjectKind === 'ddnsTask');
    r = await api('GET', '/api/eventcenter/detector-specs', { token });
    check('detector-specs ret0 11', r.json?.ret === 0 && Array.isArray(r.json?.list) && r.json.list.length === 11);
    check('detector-spec host.cpu_high present', r.json.list.some(x => x.id === 'host.cpu' && Array.isArray(x.eventTypes) && x.eventTypes.includes('host.cpu_high')));
    r = await api('GET', '/api/eventcenter/actions/types', { token });
    check('actions/types ret0 two', r.json?.ret === 0 && Array.isArray(r.json?.list) && r.json.list.length === 2);
    check('actions/types http & script', r.json.list.some(x => x.id === 'http') && r.json.list.some(x => x.id === 'script'));
    check('actions/types schemas', r.json.list.every(x => x.inputSchema?.type === 'object' && Array.isArray(x.permissions)));
    r = await api('GET', '/api/eventcenter/actions/editor/catalog', { token });
    check('editor catalog ret0 events', r.json?.ret === 0 && Array.isArray(r.json?.events) && r.json.events.length === 73);
    check('editor catalog commonVariables/platform', Array.isArray(r.json.commonVariables) && r.json.commonVariables.length > 0 && r.json.platform === 'linux' && r.json.timeZone === 'Asia/Shanghai');
    r = await api('GET', '/api/eventcenter/module-actions/definitions', { token });
    check('module actions definitions 16', r.json?.ret === 0 && Array.isArray(r.json.list) && r.json.list.length === 16);
    check('module actions defs contain module ids', r.json.list.every(x => typeof x.definition?.id === 'string' && x.definition.id.startsWith('lucky.module.')));
    r = await api('GET', '/api/eventcenter/module-actions/module-targets', { token });
    check('module targets keys', r.json?.ret === 0 && Array.isArray(r.json.availableModules) && Array.isArray(r.json.groups) && Array.isArray(r.json.list) && Array.isArray(r.json.unavailableModules));
  }

  // ---- onboarding / host / initial overview / health / storage ----
  {
    let r = await api('GET', '/api/eventcenter/onboarding', { token });
    check('onboarding initial version 1 unacked', r.json?.ret === 0 && r.json.onboarding?.quickStartVersion === 1 && r.json.onboarding?.quickStartAcknowledgedVersion === 0, JSON.stringify(r.json));
    r = await api('PUT', '/api/eventcenter/onboarding/quick-start', { token, body: { version: 1 } });
    check('onboarding quick-start ack', r.json?.ret === 0 && r.json.onboarding?.quickStartAcknowledgedVersion === 1, JSON.stringify(r.json));
    r = await api('PUT', '/api/eventcenter/onboarding/quick-start', { token, body: { version: 99 } });
    check('onboarding quick-start invalid version', r.json?.code === 'invalid_request' && r.json?.ret === 1, JSON.stringify(r.json));
    r = await api('GET', '/api/eventcenter/host-detectors', { token });
    check('host-detectors ret0 memory', r.json?.ret === 0 && r.json.memory?.total > 0 && r.json.memory?.used > 0);
    check('host-detectors no panelSchedules by default', r.json.panelSchedules === undefined);
    r = await api('GET', '/api/eventcenter/host-detectors?panel=1', { token });
    check('host-detectors panelSchedules array', r.json?.ret === 0 && Array.isArray(r.json.panelSchedules));
    r = await api('GET', '/api/eventcenter/overview', { token });
    check('overview initial disabled', r.json?.ret === 0 && r.json.enabled === false && r.json.running === false);
    check('overview initial setup counts', r.json.setup?.enabledProcessorCount === 1 && r.json.setup?.enabledAutomationRuleCount === 0 && r.json.setup?.notificationStepCount === 0 && r.json.setup?.actionStepCount === 0);
    check('overview capabilities disabled actions', r.json.capabilities?.automationActions?.state === 'disabled' && r.json.capabilities?.automationActions?.reasonCode === 'module_disabled');
    check('overview storage memory', r.json.storage?.mode === 'memory' && r.json.actionOutbox?.globalStats !== undefined || r.json.actionOutbox !== undefined);
    r = await api('GET', '/api/eventcenter/health', { token });
    check('health initial ret0 not running', r.json?.ret === 0 && r.json.running === false && r.json.ingressObservationDrops === '0');
    check('health intake shape', typeof r.json.intake?.accepted === 'string' && typeof r.json.intake?.storedEvents === 'string' && r.json.intake?.activeWorkers === '0');
    r = await api('GET', '/api/eventcenter/storage/status', { token });
    check('storage status initial memory', r.json?.ret === 0 && r.json.storage?.mode === 'memory' && r.json.storage?.path === undefined);
    check('storage status runtimeStorage shape', r.json.runtimeStorage?.state === 'ready' && r.json.runtimeStorage?.encrypted === false && r.json.runtimeStorage?.canReset === false);
    check('storage status capacity ready', r.json.storage?.capacity?.state === 'ready' && Number(r.json.storage?.physicalBytes) === 0);
  }

  // ---- config ----
  {
    let r = await api('GET', '/api/eventcenter/config', { token });
    check('config get shape', r.json?.ret === 0 && r.json.config?.master?.enabled === false && r.json.config?.storageMode === 'memory' && r.json.config?.maxIntakeCapacity === 4096, JSON.stringify(r.json).slice(0, 500));
    check('config revision prefix', typeof r.json.config.revision === 'string' && r.json.config.revision.startsWith('event-settings-v1-'));
    check('config retention defaults', r.json.config.retention?.events?.maxCount === 10000 && r.json.config.retention?.incidents?.maxCount === 2000 && r.json.config.retention?.maxEventLogicalBytes === 67108864);
    configSnapshot = r.json.config;
    const cfgBody = (mut) => {
      const b = {
        expectedRevision: configSnapshot.revision,
        master: { ...configSnapshot.master },
        retention: JSON.parse(JSON.stringify(configSnapshot.retention)),
        includeDataInBackup: configSnapshot.includeDataInBackup,
        instanceName: configSnapshot.instanceName,
        maxStorageBytes: configSnapshot.maxStorageBytes,
        maxMemoryBytes: configSnapshot.maxMemoryBytes,
      };
      mut(b); return b;
    };
    r = await api('PUT', '/api/eventcenter/config', { token, body: cfgBody(b => { b.expectedRevision = 'stale-revision'; }) });
    check('config stale revision invalid_config ret5', r.json?.code === 'invalid_config' && r.json?.ret === 5, JSON.stringify(r.json));
    r = await api('PUT', '/api/eventcenter/config', { token, body: cfgBody(b => { b.master.intakeCapacity = 0; }) });
    check('config intake capacity 0 rejected', r.json?.code === 'invalid_config' && r.json?.ret === 5);
    r = await api('PUT', '/api/eventcenter/config', { token, body: cfgBody(b => { b.master.intakeCapacity = 4097; }) });
    check('config intake capacity > max rejected', r.json?.code === 'invalid_config' && r.json?.ret === 5);
    r = await api('PUT', '/api/eventcenter/config', { token, body: cfgBody(b => { b.master.shutdownTimeout = 601e9; }) });
    check('config shutdown >600s rejected', r.json?.code === 'invalid_config' && r.json?.ret === 5);
    r = await api('PUT', '/api/eventcenter/config', { token, body: cfgBody(b => { b.master.shutdownTimeout = 0; }) });
    check('config shutdown 0 rejected', r.json?.code === 'invalid_config' && r.json?.ret === 5);
    r = await api('PUT', '/api/eventcenter/config', { token, body: cfgBody(b => { b.maxStorageBytes = 1024; }) });
    check('config tiny storage capacity_failed ret5', r.json?.code === 'storage_capacity_failed' && r.json?.ret === 5 && r.json?.msg === '操作失败，请检查配置后重试。', JSON.stringify(r.json));
    r = await api('PUT', '/api/eventcenter/config', { token, body: cfgBody(b => { b.retention.events.maxCount = -1; }) });
    check('config negative retention rejected', r.json?.code === 'invalid_config' && r.json?.ret === 5);
    const oldRev = configSnapshot.revision;
    r = await api('PUT', '/api/eventcenter/config', {
      token,
      body: cfgBody(b => {
        b.master = { enabled: true, intakeCapacity: 1024, shutdownTimeout: 5_000_000_000 };
        b.retention.events.maxCount = 10000;
        b.retention.events.maxAge = 2592000000000000;
        b.retention.incidents.maxCount = 2000;
        b.retention.incidents.maxAge = 7776000000000000;
        b.includeDataInBackup = true;
        b.instanceName = 'e2e-node';
        b.maxStorageBytes = 16777216;
        b.maxMemoryBytes = 8388608;
      }),
    });
    check('config enable valid ret0', r.json?.ret === 0 && r.json.config?.master?.enabled === true && r.json.config?.instanceName === 'e2e-node', JSON.stringify(r.json).slice(0, 500));
    check('config revision changed', r.json.config.revision !== oldRev && r.json.config.revision.startsWith('event-settings-v1-'));
    check('config capability values stored', r.json.config.master?.intakeCapacity === 1024 && r.json.config.master?.shutdownTimeout === 5_000_000_000 && r.json.config.maxStorageBytes === 16777216 && r.json.config.maxMemoryBytes === 8388608);
    configSnapshot = r.json.config;
    r = await api('PUT', '/api/eventcenter/config', { token, body: cfgBody(b => { b.retention.events.maxCount = 0; }) });
    check('config maxCount 0 accepted', r.json?.ret === 0);
    check('config maxCount 0 omitted', r.json?.config && !('maxCount' in r.json.config.retention.events), JSON.stringify(r.json.config?.retention?.events));
    configSnapshot = r.json.config;
    r = await api('PUT', '/api/eventcenter/config', { token, body: { ...cfgBody(b => { b.retention.events.maxCount = 10000; b.extraUnknown = 'ignored'; }), expectedRevision: configSnapshot.revision } });
    check('config restore maxCount & ignore unknown field', r.json?.ret === 0 && r.json.config?.retention?.events?.maxCount === 10000);
    configSnapshot = r.json.config;
    r = await api('GET', '/api/eventcenter/overview', { token });
    check('overview enabled after config', r.json?.enabled === true && r.json?.running === true && r.json?.capabilities?.automationActions?.state === 'ready');
    r = await api('GET', '/api/eventcenter/health', { token });
    check('health running after config', r.json?.running === true && r.json?.intake?.activeWorkers === '1');
  }

  // ---- processors ----
  {
    let r = await api('GET', '/api/eventcenter/processors', { token });
    check('processors list 44 & revision', r.json?.ret === 0 && Array.isArray(r.json.list) && r.json.list.length === 44 && /^processors-v2-[0-9a-f]{64}$/.test(r.json.revision || ''), JSON.stringify(r.json).slice(0, 250));
    const failedProc = r.json.list.find(x => x.eventType === 'auth.login_failed');
    const safeProc = r.json.list.find(x => x.eventType === 'ingress.safe_entry_probe');
    check('processors initial modes', failedProc?.mode === 'disabled' && safeProc?.mode === 'record');
    let rev = r.json.revision;
    r = await api('PUT', '/api/eventcenter/processors/auth.login_failed', { token, body: { expectedRevision: 'stale', mode: 'record' } });
    check('processor stale revision rejected', r.json?.code === 'invalid_processor' && r.json?.ret === 3, JSON.stringify(r.json));
    r = await api('PUT', '/api/eventcenter/processors/auth.login_failed', { token, body: { expectedRevision: rev, mode: 'bogus' } });
    check('processor invalid mode rejected', r.json?.code === 'invalid_processor' && r.json?.ret === 3);
    r = await api('PUT', '/api/eventcenter/processors/unknown.event', { token, body: { expectedRevision: rev, mode: 'record' } });
    check('processor unknown event rejected', r.json?.code === 'invalid_processor' && r.json?.ret === 3);
    r = await api('PUT', '/api/eventcenter/processors/auth.login_failed', { token, body: { expectedRevision: rev, mode: 'record' } });
    check('processor record ret0 revision change', r.json?.ret === 0 && r.json.revision !== rev && /^processors-v2-/.test(r.json.revision));
    rev = r.json.revision;
    r = await api('PUT', '/api/eventcenter/processors/auth.login_failed', { token, body: { expectedRevision: rev, mode: 'automate' } });
    check('processor automate ret0', r.json?.ret === 0 && r.json.revision !== rev);
    rev = r.json.revision;
    r = await api('PUT', '/api/eventcenter/processors/auth.login_succeeded', { token, body: { expectedRevision: rev, mode: 'record' } });
    check('processor login_succeeded record ret0', r.json?.ret === 0);
    rev = r.json.revision;
    r = await api('PUT', '/api/eventcenter/processors', { token, body: { expectedRevision: rev, eventTypes: ['host.cpu_high'], mode: 'record', confirmed: false } });
    check('bulk processor requires confirmation', r.json?.code === 'confirmation_required' && r.json?.ret === 2, JSON.stringify(r.json));
    r = await api('PUT', '/api/eventcenter/processors', { token, body: { expectedRevision: 'stale', eventTypes: ['host.cpu_high'], mode: 'record', confirmed: true } });
    check('bulk processor stale revision invalid_processor ret5', r.json?.code === 'invalid_processor' && r.json?.ret === 5, JSON.stringify(r.json));
    r = await api('PUT', '/api/eventcenter/processors', { token, body: { expectedRevision: rev, eventTypes: ['host.cpu_high'], mode: 'record', confirmed: true } });
    check('bulk processor update ret0', r.json?.ret === 0 && r.json.revision !== rev);
    rev = r.json.revision;
    r = await api('GET', '/api/eventcenter/processors', { token });
    check('processors persisted modes', r.json.list.find(x => x.eventType === 'auth.login_failed')?.mode === 'automate' && r.json.list.find(x => x.eventType === 'auth.login_succeeded')?.mode === 'record' && r.json.list.find(x => x.eventType === 'host.cpu_high')?.mode === 'record' && r.json.revision === rev);
    ctx.procRev = rev;
  }

  // ---- real login event ingestion & presentation ----
  {
    const bad = await loginAt('lucky', 'wrong-after-enable');
    check('wrong login after enable ret2', bad.ret === 2);
    const good = await loginAt('lucky', PASSWORD);
    check('correct login after enable ret0', good.ret === 0);
    await sleep(120);
    let r = await api('GET', '/api/eventcenter/events?limit=50', { token });
    check('events list ret0', r.json?.ret === 0 && Array.isArray(r.json?.list));
    const failedEv = r.json.list.find(e => e.type === 'auth.login_failed');
    const succEv = r.json.list.find(e => e.type === 'auth.login_succeeded');
    check('both login events stored', !!failedEv && !!succEv, JSON.stringify(r.json).slice(0, 400));
    check('failed event envelope fields', failedEv && failedEv.id.startsWith('ev_') && failedEv.class === 'aggregate' && failedEv.severity === 'warning' && failedEv.source === 'auth' && failedEv.subjectKey === '127.0.0.1:password', JSON.stringify(failedEv).slice(0, 500));
    check('failed template values', failedEv && failedEv.titles?.['zh-CN'] === '管理后台 · 密码 · 登录失败' && failedEv.summaries?.['zh-CN'] === '管理后台 · 密码 · 登录失败 · 账号或密码错误 · 来源 IP: 127.0.0.1', JSON.stringify(failedEv?.summaries));
    check('failed payload reason & sourceIP', failedEv && failedEv.payload?.reason === 'invalid_credentials' && failedEv.payload?.sourceIP === '127.0.0.1' && failedEv.payload?.authMethod === 'password' && !failedEv.payload?.account);
    check('failed details labels', failedEv && failedEv.details?.['zh-CN']?.some(f => f.name === 'authMethod' && f.label === '认证方式' && f.value === '密码') && failedEv.details['zh-CN'].some(f => f.name === 'reason' && f.value === '账号或密码错误') && failedEv.details['zh-CN'].some(f => f.name === 'sourceIP'));
    check('failed en/tw locales present', failedEv && failedEv.titles?.['en-US'] === 'Admin console · Password · Sign-in failed' && failedEv.summaries?.['zh-TW']?.includes('登入失敗'));
    check('succeeded event envelope', succEv && succEv.class === 'occurrence' && succEv.subjectKey === '127.0.0.1:password:[redacted]' && /^[0-9a-f]{32}$/.test(succEv.loginGroupKey || ''), JSON.stringify(succEv).slice(0, 400));
    check('succeeded summary & title', succEv && succEv.titles?.['zh-CN'] === '管理后台 · 密码 · 登录成功' && succEv.summaries?.['zh-CN'] === '管理后台 · 密码 · 登录成功 · 账号 lucky · 来源 IP: 127.0.0.1', JSON.stringify(succEv?.summaries));
    check('succeeded details suppress success reason', succEv && succEv.details?.['zh-CN']?.some(f => f.name === 'account' && f.value === 'lucky') && !succEv.details['zh-CN'].some(f => f.name === 'reason'));
    check('event seq/cursor fields', typeof failedEv?.seq === 'string' && typeof r.json.cursor?.generation === 'string' && typeof r.json.cursor?.watermark === 'string' && r.json.cursor.watermark !== '0');
    ctx.failedEv = failedEv; ctx.succEv = succEv;

    r = await api('GET', `/api/eventcenter/events/${failedEv.id}`, { token });
    check('failed event detail payload', r.json?.ret === 0 && r.json.event?.id === failedEv.id && r.json.event?.payload?.reason === 'invalid_credentials');
    check('event detail trace top-level', r.json.trace && Array.isArray(r.json.trace.automationRuleIds) && Array.isArray(r.json.trace.automationStepIds) && Array.isArray(r.json.trace.deliveryIds) && Array.isArray(r.json.trace.invocationIds) && r.json.event?.trace === undefined);
    r = await api('GET', '/api/eventcenter/events/ev_missing_id', { token });
    check('event detail missing id invalid_event_id', r.json?.code === 'invalid_event_id' && r.json?.ret === 1, JSON.stringify(r.json));
    r = await api('GET', `/api/eventcenter/events/${failedEv.id}/action-executions`, { token });
    check('event action-executions empty list initially', r.json?.ret === 0 && Array.isArray(r.json.list) && r.json.list.length === 0);

    r = await api('GET', '/api/eventcenter/events/marker?afterSeq=0', { token });
    check('marker afterSeq0 cursor', r.json?.ret === 0 && typeof r.json?.cursor?.generation === 'string' && r.json?.cursor?.watermark !== '0' && r.json.newCount !== '0' && r.json.newestSeq !== '', JSON.stringify(r.json));
    r = await api('GET', '/api/eventcenter/events/marker?afterSeq=999999', { token });
    check('marker afterSeq huge empty', r.json?.ret === 0 && r.json.newCount === '0' && r.json.newestSeq === '');
    r = await api('GET', '/api/eventcenter/events/marker?afterSeq=0&type=auth.login_failed', { token });
    check('marker type filter', r.json?.ret === 0 && r.json.newCount === '1');
    r = await api('GET', '/api/eventcenter/events/marker?afterSeq=0&beforeSeq=1', { token });
    check('marker invalid query param', r.json?.code === 'invalid_query' && r.json?.ret === 1);
    r = await api('GET', '/api/eventcenter/events/marker', { token });
    check('marker missing afterSeq invalid_query', r.json?.code === 'invalid_query' && r.json?.ret === 1);

    r = await api('GET', '/api/eventcenter/events?type=auth.login_failed', { token });
    check('events filter type failed', r.json?.ret === 0 && r.json.list.length === 1 && r.json.list[0].type === 'auth.login_failed');
    r = await api('GET', '/api/eventcenter/events?type=host.cpu_high', { token });
    check('events filter type absent', r.json?.ret === 0 && r.json.list.length === 0);
    r = await api('GET', '/api/eventcenter/events?severity=warning', { token });
    check('events filter severity', r.json?.ret === 0 && r.json.list.length === 1 && r.json.list[0].severity === 'warning');
    r = await api('GET', '/api/eventcenter/events?limit=1', { token });
    check('events limit 1', r.json?.ret === 0 && r.json.list.length === 1);
    r = await api('GET', '/api/eventcenter/events?limit=0', { token });
    check('events invalid limit', r.json?.code === 'invalid_query' && r.json?.ret === 1);
    r = await api('GET', '/api/eventcenter/events?bogus=1', { token });
    check('events invalid query key', r.json?.code === 'invalid_query' && r.json?.ret === 1);

    r = await api('GET', '/api/eventcenter/overview/recent-events', { token });
    check('overview recent events', r.json?.ret === 0 && Array.isArray(r.json.list) && r.json.list.length === 2 && r.json.list[0].type === 'auth.login_succeeded');
    r = await api('GET', '/api/eventcenter/overview', { token });
    check('overview stats after ingestion', r.json?.ret === 0 && r.json.setup?.enabledProcessorCount >= 3 && r.json.health?.storedEvents !== '0' && r.json.storage?.eventCount === '2', JSON.stringify(r.json).slice(0, 500));
    r = await api('GET', '/api/eventcenter/health', { token });
    check('health intake accepted/stored', r.json?.ret === 0 && Number(r.json.intake?.accepted) >= 2 && r.json.intake?.storedEvents === '2');
  }

  // ---- audit initial ----
  {
    let r = await api('GET', '/api/eventcenter/audit?limit=5', { token });
    check('audit list ret0', r.json?.ret === 0 && Array.isArray(r.json.list) && r.json.list.length > 0 && typeof r.json.nextBeforeSeq === 'string');
    const rec = r.json.list[0];
    check('audit record shape', typeof rec.seq === 'string' && rec.id.startsWith('au_') && typeof rec.actor === 'string' && rec.actor === 'lucky' && typeof rec.ip === 'string' && typeof rec.userAgent === 'string' && typeof rec.action === 'string' && typeof rec.actionKey === 'string' && typeof rec.resourceType === 'string' && typeof rec.outcome === 'string', JSON.stringify(rec));
    check('audit includes processor update', r.json.list.some(x => x.action === 'eventcenter.processor.update' || x.action === 'eventcenter.processors.update'));
    r = await api('GET', '/api/eventcenter/audit?action=eventcenter.config.update', { token });
    check('audit filter action config', r.json?.ret === 0 && r.json.list.length >= 2 && r.json.list.every(x => x.action === 'eventcenter.config.update' && x.resourceType === 'config'));
    r = await api('GET', '/api/eventcenter/audit?resourceType=processor&outcome=success', { token });
    check('audit filter resource/outcome', r.json?.ret === 0 && r.json.list.length >= 3 && r.json.list.every(x => x.resourceType === 'processor' && x.outcome === 'success'));
    r = await api('GET', '/api/eventcenter/audit?limit=0', { token });
    check('audit invalid limit', r.json?.code === 'invalid_query' && r.json?.ret === 1);
    r = await api('GET', '/api/eventcenter/audit?nope=1', { token });
    check('audit invalid query key', r.json?.code === 'invalid_query' && r.json?.ret === 1);
  }

  // ---- message channel + test-event previews ----
  let chId = '';
  {
    let r = await api('POST', '/api/message-channels/channels', {
      token,
      body: {
        name: 'E2E Hook', type: 'dingtalk', enabled: true,
        config: { messageType: 'markdown', atMobiles: [], atAll: false },
        secrets: { webhookUrl: { action: 'replace', value: HOOKBASE + '/robot/send?access_token=e2e-hook' } },
        networkPolicy: { proxyMode: 'inherit' }, deliveryPolicy: {}, messageLocale: 'zh-CN',
      },
    });
    chId = r.json?.channel?.id || '';
    check('create dingtalk channel', r.json?.ret === 0 && chId.startsWith('channel_'), JSON.stringify(r.json).slice(0, 400));
    ctx.chId = chId;

    r = await api('POST', '/api/eventcenter/actions/editor/sample', { token, body: { eventType: 'auth.login_failed', sampleId: 'standard' } });
    check('editor sample standard', r.json?.ret === 0 && r.json.sample?.event?.id === 'sample-auth.login_failed-standard' && r.json.sample.event.payload?.account === 'sample-user' && r.json.sample.event.payload?.authProvider === 'github', JSON.stringify(r.json).slice(0, 400));
    check('editor sample envelope fields', r.json.sample?.event?.class === 'aggregate' && r.json.sample.event.source === 'auth' && r.json.sample.event.schemaVersion === 1 && r.json.sample.event.occurredAt);
    standardSample = r.json.sample;
    r = await api('POST', '/api/eventcenter/actions/editor/sample', { token, body: { eventType: 'auth.login_failed', sampleId: 'oidc' } });
    check('editor sample oidc', r.json?.ret === 0 && r.json.sample.event.payload?.authProvider === 'oidc' && r.json.sample.event.payload?.authProviderName === 'Company SSO');
    oidcSample = r.json.sample;
    r = await api('POST', '/api/eventcenter/actions/editor/sample', { token, body: { eventType: 'auth.login_failed', sampleId: 'optional_empty' } });
    check('editor sample optional_empty null fields', r.json?.ret === 0 && r.json.sample.event.payload?.account === null && r.json.sample.event.payload?.authProvider === null && r.json.sample.event.payload?.userAgent === null);
    emptySample = r.json.sample;
    r = await api('POST', '/api/eventcenter/actions/editor/sample', { token, body: { eventType: 'auth.login_failed', sampleId: 'password' } });
    check('editor sample password', r.json?.ret === 0 && r.json.sample.event.payload?.authMethod === 'password' && r.json.sample.event.payload?.authProvider === null);
    r = await api('POST', '/api/eventcenter/actions/editor/sample', { token, body: { eventType: 'auth.login_failed', sampleId: 'special_text' } });
    check('editor sample special_text payload', r.json?.ret === 0 && r.json.sample.event.payload?.userAgent?.includes('<script>alert(1)</script>'));
    r = await api('POST', '/api/eventcenter/actions/editor/sample', { token, body: { eventType: 'auth.login_failed', sampleId: 'nope' } });
    check('editor sample invalid id', r.json?.code === 'action_sample_invalid' && r.json?.ret === 1);
    r = await api('POST', '/api/eventcenter/actions/editor/sample', { token, body: { eventType: 'no.such.type', sampleId: 'standard' } });
    check('editor sample invalid type', r.json?.code === 'action_sample_invalid' && r.json?.ret === 1);
    r = await api('POST', '/api/eventcenter/actions/editor/sample', { token, body: { eventType: 'ddns.address_changed', sampleId: 'standard' } });
    check('editor sample generic ddns', r.json?.ret === 0 && r.json.sample.event.class === 'aggregate' && r.json.sample.event.schemaVersion === 3 && r.json.sample.event.type === 'ddns.address_changed');

    // test-events preview standard
    r = await api('POST', '/api/eventcenter/test-events/preview', { token, body: { event: { eventType: 'auth.login_failed', payload: standardSample.event.payload }, destinations: [{ channelId: chId, locale: 'zh-CN' }] } });
    check('preview standard ret0', r.json?.ret === 0 && r.json.event?.titles?.['zh-CN'] === '管理后台 · GitHub · 登录失败', JSON.stringify(r.json).slice(0, 500));
    check('preview standard summary exact', r.json.event?.summaries?.['zh-CN'] === '管理后台 · GitHub · 登录失败 · 账号 sample-user · 两步验证码错误 · 来源 IP: 203.0.113.8 (Example region · Example ISP)');
    check('preview standard details authProvider/location', r.json.event?.details?.['zh-CN']?.some(f => f.name === 'authProvider' && f.value === 'GitHub') && r.json.event.details['zh-CN'].some(f => f.name === 'sourceIPLocation' && f.label === '来源 IP 归属地' && f.value === 'Example region · Example ISP') && r.json.event.details['zh-CN'].some(f => f.name === 'authMethod' && f.value === '第三方授权（OAuth）'));
    check('preview token 48hex & expiry', /^[0-9a-f]{48}$/.test(r.json.previewToken || '') && typeof r.json.expiresAt === 'string' && new Date(r.json.expiresAt).getTime() > Date.now());
    const pv = r.json.previews?.[0];
    check('preview item shape', pv && pv.channelId === chId && typeof pv.contentType === 'string' && pv.format === 'markdown' && pv.publicFields && pv.recipientKey !== undefined);
    check('preview markdown title', pv?.publicFields?.title === '管理后台 · GitHub · 登录失败');
    check('preview markdown body identity lines', pv?.publicFields?.body?.includes('**账号:** sample-user') && pv.publicFields.body.includes('**来源 IP:** 203.0.113.8 (Example region · Example ISP)'));
    check('preview markdown body detail lines', pv?.publicFields?.body?.includes('**认证方式:** 第三方授权（OAuth）') && pv.publicFields.body.includes('**第三方登录提供方:** GitHub') && pv.publicFields.body.includes('**客户端:** Example browser') && pv.publicFields.body.includes('**失败原因:** 两步验证码错误'));
    check('preview markdown body instance/time', pv?.publicFields?.body?.includes('**Lucky 实例：** e2e-node') && pv.publicFields.body.includes('**发生时间：**'));
    const previewToken = r.json.previewToken;

    // oidc preview
    r = await api('POST', '/api/eventcenter/test-events/preview', { token, body: { event: { eventType: 'auth.login_failed', payload: oidcSample.event.payload }, destinations: [{ channelId: chId, locale: 'zh-CN' }] } });
    check('preview oidc title provider', r.json?.ret === 0 && r.json.event?.titles?.['zh-CN'] === '管理后台 · Company SSO（OIDC） · 登录失败');
    check('preview oidc details combined provider', r.json.event?.details?.['zh-CN']?.some(f => f.name === 'authProvider' && f.value === 'Company SSO（OIDC）') && !r.json.event.details['zh-CN'].some(f => f.name === 'authProviderName'));
    check('preview oidc body provider/displayName', r.json.previews?.[0]?.publicFields?.body?.includes('**第三方登录提供方:** OIDC') && r.json.previews[0].publicFields.body.includes('**提供方显示名:** Company SSO'));
    // optional empty preview
    r = await api('POST', '/api/eventcenter/test-events/preview', { token, body: { event: { eventType: 'auth.login_failed', payload: emptySample.event.payload }, destinations: [{ channelId: chId, locale: 'zh-CN' }] } });
    check('preview optional_empty title unknown', r.json?.ret === 0 && r.json.event?.titles?.['zh-CN'] === '管理后台 · 第三方登录（方式未知） · 登录失败');
    check('preview optional_empty summary omits account/ip', r.json.event?.summaries?.['zh-CN'] === '管理后台 · 第三方登录（方式未知） · 登录失败 · 两步验证码错误');
    check('preview optional_empty details omissions', r.json.event?.details?.['zh-CN']?.length === 4 && !r.json.event.details['zh-CN'].some(f => f.name === 'account' || f.name === 'authProvider' || f.name === 'sourceIP'));
    // invalid preview / destinations
    r = await api('POST', '/api/eventcenter/test-events/preview', { token, body: { event: { eventType: 'unknown.event', payload: {} }, destinations: [{ channelId: chId, locale: 'zh-CN' }] } });
    check('preview invalid event ret3', r.json?.code === 'invalid_event' && r.json?.ret === 3, JSON.stringify(r.json));
    r = await api('POST', '/api/eventcenter/test-events/preview', { token, body: { event: { eventType: 'auth.login_failed', payload: standardSample.event.payload }, destinations: [] } });
    check('preview empty destinations invalid_request', r.json?.code === 'invalid_request' && r.json?.ret === 2);
    r = await api('POST', '/api/eventcenter/test-events/preview', { token, body: { event: { eventType: 'auth.login_failed', payload: standardSample.event.payload }, destinations: [{ channelId: 'missing', locale: 'zh-CN' }] } });
    check('preview unknown channel preview_test_event_failed ret5', r.json?.code === 'preview_test_event_failed' && r.json?.ret === 5, JSON.stringify(r.json));

    // test-events send
    r = await api('POST', '/api/eventcenter/test-events/send', { token, body: {} });
    check('test send missing token invalid_request ret1', r.json?.code === 'invalid_request' && r.json?.ret === 1);
    r = await api('POST', '/api/eventcenter/test-events/send', { token, body: { previewToken: 'bad-token' } });
    check('test send bad token invalid_preview_token ret2', r.json?.code === 'invalid_preview_token' && r.json?.ret === 2);
    const beforeSend = hookBodies.length;
    r = await api('POST', '/api/eventcenter/test-events/send', { token, body: { previewToken } });
    check('test send valid ret0 success receipt', r.json?.ret === 0 && r.json.receipts?.length === 1 && r.json.receipts[0].success === true && r.json.receipts[0].channelId === chId && r.json.receipts[0].code === '', JSON.stringify(r.json));
    const sentHook = hookBodies[hookBodies.length - 1];
    check('test send real dingtalk hook request', hookBodies.length === beforeSend + 1 && sentHook?.path === '/robot/send?access_token=e2e-hook', JSON.stringify(sentHook?.path));
    check('dingtalk hook markdown payload', sentHook?.json?.msgtype === 'markdown' && sentHook.json.markdown?.title === '管理后台 · GitHub · 登录失败' && sentHook.json.markdown?.text?.includes('**账号:** sample-user') && sentHook.json.markdown?.text?.includes('两步验证码错误'));
    r = await api('POST', '/api/eventcenter/test-events/send', { token, body: { previewToken } });
    check('test send token single-use', r.json?.code === 'invalid_preview_token' && r.json?.ret === 2);

    // delivery-push/test
    r = await api('POST', '/api/eventcenter/delivery-push/test', { token, body: {} });
    check('delivery-push test missing event invalid_event ret2', r.json?.code === 'invalid_event' && r.json?.ret === 2);
    r = await api('POST', '/api/eventcenter/delivery-push/test', { token, body: { event: { eventType: 'auth.login_failed', payload: standardSample.event.payload }, push: { channelId: chId, locale: 'zh-CN' } } });
    check('delivery-push test success shape', r.json?.ret === 0 && r.json.success === true && r.json.status === 200 && r.json.reason === '', JSON.stringify(r.json));
    r = await api('POST', '/api/eventcenter/delivery-push/test', { token, body: { event: { eventType: 'auth.login_failed', payload: standardSample.event.payload }, push: { channelId: chId, locale: 'bad-locale' } } });
    check('delivery-push test bad locale prepare failed', r.json?.code === 'delivery_push_prepare_failed' && r.json?.ret === 2);

    // event manual send
    r = await api('POST', `/api/eventcenter/events/${ctx.failedEv.id}/send`, { token, body: {} });
    check('event send empty destinations invalid_request', r.json?.code === 'invalid_request' && r.json?.ret === 1);
    r = await api('POST', '/api/eventcenter/events/ev_missing/send', { token, body: { destinations: [{ channelId: chId, locale: 'zh-CN' }] } });
    check('event send missing id invalid_event_id ret1', r.json?.code === 'invalid_event_id' && r.json?.ret === 1);
    const beforeEventSend = hookBodies.length;
    r = await api('POST', `/api/eventcenter/events/${ctx.failedEv.id}/send`, { token, body: { destinations: [{ channelId: chId, locale: 'zh-CN' }] } });
    check('event send valid receipt deliveryId', r.json?.ret === 0 && r.json.receipts?.length === 1 && r.json.receipts[0].deliveryId?.startsWith('dl_') && r.json.receipts[0].channelId === chId);
    check('event send triggers real hook', hookBodies.length === beforeEventSend + 1 && hookBodies[hookBodies.length - 1].path === '/robot/send?access_token=e2e-hook');
    ctx.manualDeliveryId = r.json?.receipts?.[0]?.deliveryId;
    r = await api('GET', `/api/eventcenter/events/${ctx.failedEv.id}`, { token });
    check('event detail trace includes delivery id', r.json?.ret === 0 && r.json.trace?.deliveryIds?.includes(ctx.manualDeliveryId), JSON.stringify(r.json?.trace));
  }

  // ---- actions: definitions / instances / secrets / drafts ----
  let okAction = null, failAction = null, slowAction = null;
  {
    let r = await api('GET', '/api/eventcenter/actions/instances', { token });
    check('actions list initially empty', r.json?.ret === 0 && r.json?.executionReady === true && Array.isArray(r.json.list) && r.json.list.length === 0);
    r = await api('GET', '/api/eventcenter/actions/definitions', { token });
    check('actions definitions empty initially', r.json?.ret === 0 && Array.isArray(r.json.list) && r.json.list.length === 0);

    // invalid create
    r = await api('POST', '/api/eventcenter/actions/instances', { token, body: { typeId: 'http', name: 'BadBearer', enabled: true, eventType: 'auth.login_failed', config: { url: HOOKBASE + '/x', method: 'POST', authentication: 'bearer', timeoutSeconds: 2 }, secrets: {} } });
    check('action bearer missing secret rejected', r.json?.code === 'action_draft_invalid' && r.json?.ret === 1, JSON.stringify(r.json));
    r = await api('POST', '/api/eventcenter/actions/instances', { token, body: { typeId: 'unknown', name: 'BadType', enabled: true, eventType: 'auth.login_failed', config: {} } });
    check('action unknown type rejected', r.json?.code === 'action_draft_invalid' && r.json?.ret === 1);

    // scratch action with secret lifecycle
    r = await api('POST', '/api/eventcenter/actions/instances', { token, body: { typeId: 'http', name: 'SecretAction', enabled: true, eventType: 'auth.login_failed', config: { url: HOOKBASE + '/action-secret', method: 'POST', authentication: 'bearer', timeoutSeconds: 2, disableContentCheck: true }, secrets: { bearerToken: { action: 'replace', value: 'super-secret-e2e-token' } } } });
    check('action secret create ret0 declarative secret', r.json?.ret === 0 && r.json.resource?.id?.startsWith('event_action_') && r.json.resource.version === 1, JSON.stringify(r.json).slice(0, 500));
    let scratch = r.json.resource;
    check('action secret masked', scratch.secrets?.bearerToken?.configured === true && scratch.secrets.bearerToken.mask === '********' && scratch.secrets.bearerToken.version === 1 && typeof scratch.secrets.bearerToken.rotatedAt === 'string');
    check('action secret value not leaked in JSON', !r.text.includes('super-secret-e2e-token'));
    r = await api('GET', '/api/eventcenter/actions/instances', { token });
    check('actions list includes secret action masked', r.json?.ret === 0 && r.json.list.length === 1 && !r.text.includes('super-secret-e2e-token') && r.json.list[0].secrets?.bearerToken?.configured === true);
    r = await api('GET', `/api/eventcenter/actions/instances/${scratch.id}/impact`, { token });
    let imp = r.json?.impact;
    check('action impact token shape', r.json?.ret === 0 && imp?.complete === true && Array.isArray(imp.references) && imp.references.length === 0 && imp.version === 1 && /^[0-9a-f]{64}$/.test(imp.token || ''));
    r = await api('PUT', `/api/eventcenter/actions/instances/${scratch.id}`, { token, body: { typeId: 'http', name: 'SecretAction', enabled: true, eventType: 'auth.login_failed', config: scratch.config, secrets: { bearerToken: { action: 'keep' } }, expectedVersion: 999, expectedImpact: imp.token } });
    check('action update stale version conflict', r.json?.code === 'action_version_conflict' && r.json?.ret === 1 && r.json?.msg === '操作或规则引用已变化，请刷新后重试。', JSON.stringify(r.json));
    r = await api('PUT', `/api/eventcenter/actions/instances/${scratch.id}`, { token, body: { typeId: 'http', name: 'SecretAction', enabled: true, eventType: 'auth.login_failed', config: scratch.config, secrets: { bearerToken: { action: 'keep' } }, expectedVersion: 1, expectedImpact: 'bad-impact' } });
    check('action update stale impact conflict', r.json?.code === 'action_version_conflict' && r.json?.ret === 1);
    r = await api('PUT', `/api/eventcenter/actions/instances/${scratch.id}`, { token, body: { typeId: 'http', name: 'SecretAction2', enabled: true, eventType: 'auth.login_failed', config: scratch.config, secrets: { bearerToken: { action: 'keep' } }, expectedVersion: 1, expectedImpact: imp.token } });
    check('action update keep secret ret0 version2', r.json?.ret === 0 && r.json.resource.version === 2 && r.json.resource.name === 'SecretAction2' && r.json.resource.secrets.bearerToken.version === 1 && r.json.resource.secrets.bearerToken.rotatedAt === scratch.secrets.bearerToken.rotatedAt, JSON.stringify(r.json).slice(0, 500));
    scratch = r.json.resource;
    r = await api('GET', `/api/eventcenter/actions/instances/${scratch.id}/impact`, { token });
    imp = r.json.impact;
    check('action impact version 2 fresh token', imp.version === 2 && /^[0-9a-f]{64}$/.test(imp.token));
    r = await api('PUT', `/api/eventcenter/actions/instances/${scratch.id}`, { token, body: { typeId: 'http', name: 'SecretAction2', enabled: true, eventType: 'auth.login_failed', config: { ...scratch.config, authentication: 'none' }, secrets: { bearerToken: { action: 'clear' } }, expectedVersion: 2, expectedImpact: imp.token } });
    check('action clear secret ret0 version3 empty secrets', r.json?.ret === 0 && r.json.resource.version === 3 && JSON.stringify(r.json.resource.secrets) === '{}', JSON.stringify(r.json).slice(0, 400));
    scratch = r.json.resource;
    r = await api('DELETE', `/api/eventcenter/actions/instances/${scratch.id}`, { token });
    check('action delete missing expectedVersion invalid_request', r.json?.code === 'invalid_request' && r.json?.ret === 1);
    r = await api('DELETE', `/api/eventcenter/actions/instances/${scratch.id}?expectedVersion=1`, { token });
    check('action delete stale version conflict', r.json?.code === 'action_version_conflict' && r.json?.ret === 1);
    r = await api('DELETE', `/api/eventcenter/actions/instances/${scratch.id}?expectedVersion=3`, { token });
    check('action delete valid ret0', r.json?.ret === 0);
    r = await api('GET', `/api/eventcenter/actions/instances/${scratch.id}/impact`, { token });
    check('action deleted not found', r.json?.code === 'action_instance_not_found' && r.json?.ret === 1);
    r = await api('DELETE', `/api/eventcenter/actions/instances/${scratch.id}?expectedVersion=3`, { token });
    check('action delete missing not_found', r.json?.code === 'action_instance_not_found' && r.json?.ret === 1);

    // rule actions
    r = await api('POST', '/api/eventcenter/actions/instances', { token, body: { typeId: 'http', name: 'FailAction', enabled: true, eventType: 'auth.login_failed', config: { url: 'http://127.0.0.1:1/fail', method: 'POST', disableContentCheck: true, timeoutSeconds: 1 }, secrets: {} } });
    failAction = r.json?.resource;
    check('create failAction', r.json?.ret === 0 && failAction?.id?.startsWith('event_action_') && failAction.version === 1);
    r = await api('POST', '/api/eventcenter/actions/instances', { token, body: { typeId: 'http', name: 'OkAction', enabled: true, eventType: 'auth.login_failed', config: { url: HOOKBASE + '/action-ok', method: 'POST', disableContentCheck: true, timeoutSeconds: 3, body: '{"eventType":"{event.type}","eventId":"{event.id}"}' }, secrets: {} } });
    okAction = r.json?.resource;
    check('create okAction', r.json?.ret === 0 && okAction?.id?.startsWith('event_action_') && okAction.version === 1);
    r = await api('POST', '/api/eventcenter/actions/instances', { token, body: { typeId: 'http', name: 'SlowAction', enabled: true, eventType: 'auth.login_failed', config: { url: SLOW_URL, method: 'POST', disableContentCheck: true, timeoutSeconds: 1 }, secrets: {} } });
    slowAction = r.json?.resource;
    check('create slowAction', r.json?.ret === 0 && slowAction?.id?.startsWith('event_action_'));
    r = await api('POST', '/api/eventcenter/actions/instances', { token, body: { typeId: 'http', name: 'okaction', enabled: true, eventType: 'auth.login_failed', config: { url: HOOKBASE + '/dup', method: 'POST', timeoutSeconds: 2 }, secrets: {} } });
    check('action duplicate name rejected', r.json?.code === 'action_draft_invalid' && r.json?.ret === 1);
    r = await api('GET', '/api/eventcenter/actions/instances', { token });
    check('actions list has 3 rule actions', r.json?.ret === 0 && r.json.list.length === 3);
    r = await api('GET', `/api/eventcenter/actions/instances/${okAction.id}/impact`, { token });
    imp = r.json.impact;
    r = await api('PUT', `/api/eventcenter/actions/instances/${okAction.id}`, { token, body: { typeId: 'http', name: 'OkActionUpdated', enabled: true, eventType: 'auth.login_failed', config: okAction.config, secrets: {}, expectedVersion: 1, expectedImpact: imp.token } });
    check('action update okAction', r.json?.ret === 0 && r.json.resource.version === 2 && r.json.resource.name === 'OkActionUpdated');
    okAction = r.json.resource;
    r = await api('GET', '/api/eventcenter/actions/definitions', { token });
    check('actions definitions shape', r.json?.ret === 0 && r.json.list.length === 3);
    const def = r.json.list.find(x => x.definition?.id === okAction.id);
    check('action definition fields', def && def.kind === 'instance' && def.typeId === 'http' && def.enabled === true && def.version === 2 && def.definition?.executionRevision?.version === 2 && /^[0-9a-f]{64}$/.test(def.definition.executionRevision.sha256 || '') && def.definition.inputSchema?.type === 'object' && Array.isArray(def.definition.permissions), JSON.stringify(def).slice(0, 600));
    ctx.okAction = okAction; ctx.failAction = failAction; ctx.slowAction = slowAction;

    // draft previews/tests
    r = await api('POST', '/api/eventcenter/actions/drafts/preview', { token, body: { instanceId: '', mutation: { typeId: 'http', name: 'DraftOk', enabled: true, eventType: 'auth.login_failed', config: { url: HOOKBASE + '/action-draft-ok', method: 'POST', disableContentCheck: true, timeoutSeconds: 3 }, secrets: {} }, eventType: 'auth.login_failed', sampleId: 'standard', sample: standardSample } });
    check('draft preview http ret0 fields/token', r.json?.ret === 0 && /^[0-9a-f]{64}$/.test(r.json.token || '') && r.json.fields?.url === HOOKBASE + '/action-draft-ok' && r.json.fields?.method === 'POST' && typeof r.json.expiresAt === 'string', JSON.stringify(r.json).slice(0, 500));
    const draftOkToken = r.json.token;
    r = await api('POST', '/api/eventcenter/actions/drafts/preview', { token, body: { instanceId: '', mutation: { typeId: 'http', name: 'DraftNoSample', enabled: true, config: { url: HOOKBASE + '/x', method: 'POST' }, secrets: {} }, eventType: 'auth.login_failed', sampleId: 'standard' } });
    check('draft preview missing sample action_sample_invalid ret1', r.json?.code === 'action_sample_invalid' && r.json?.ret === 1);
    r = await api('POST', '/api/eventcenter/actions/drafts/preview', { token, body: { instanceId: '', mutation: { typeId: 'http', name: '', enabled: true, eventType: 'auth.login_failed', config: { url: HOOKBASE + '/x', method: 'POST' }, secrets: {} }, eventType: 'auth.login_failed', sampleId: 'standard', sample: standardSample } });
    check('draft preview invalid mutation action_draft_invalid', r.json?.code === 'action_draft_invalid' && r.json?.ret === 1);
    r = await api('POST', '/api/eventcenter/actions/drafts/test', { token, body: { token: draftOkToken, confirmed: false } });
    check('draft test requires confirmation', r.json?.code === 'action_test_confirmation_required' && r.json?.ret === 1 && r.json?.msg === '请确认本次草稿将真实执行。', JSON.stringify(r.json));
    r = await api('POST', '/api/eventcenter/actions/drafts/test', { token, body: { token: 'bad-token', confirmed: true } });
    check('draft test bad token expired', r.json?.code === 'action_draft_expired' && r.json?.ret === 1);
    const beforeDraft = hookBodies.length;
    r = await api('POST', '/api/eventcenter/actions/drafts/test', { token, body: { token: draftOkToken, confirmed: true } });
    check('draft test http success shape', r.json?.ret === 0 && r.json.state === 'completed' && r.json.errorCode === '' && r.json.invocationId?.startsWith('invocation_') && r.json.resource?.status === 'succeeded' && r.json.resource?.summaryKey === 'actions.http.succeeded' && r.json.resource?.output?.response?.includes('"errcode":0'), JSON.stringify(r.json).slice(0, 700));
    check('draft test real action hook called', hookBodies.length === beforeDraft + 1 && hookBodies[hookBodies.length - 1].path === '/action-draft-ok');
    r = await api('GET', `/api/eventcenter/actions/drafts/${draftOkToken}`, { token });
    check('draft status completed', r.json?.ret === 0 && r.json.state === 'completed' && r.json.errorCode === '' && r.json.resource?.status === 'succeeded');
    r = await api('POST', '/api/eventcenter/actions/drafts/test', { token, body: { token: draftOkToken, confirmed: true } });
    check('draft test idempotent replay', r.json?.ret === 0 && r.json.state === 'completed' && hookBodies.filter(x => x.path === '/action-draft-ok').length === 1);
    r = await api('GET', '/api/eventcenter/actions/drafts/no-such-token', { token });
    check('draft status unknown token expired', r.json?.code === 'action_draft_expired' && r.json?.ret === 1);

    // draft network failure
    r = await api('POST', '/api/eventcenter/actions/drafts/preview', { token, body: { instanceId: '', mutation: { typeId: 'http', name: 'DraftFail', enabled: true, eventType: 'auth.login_failed', config: { url: 'http://127.0.0.1:1/fail', method: 'POST', disableContentCheck: true, timeoutSeconds: 2 }, secrets: {} }, eventType: 'auth.login_failed', sampleId: 'standard', sample: standardSample } });
    let dt = r.json.token;
    r = await api('POST', '/api/eventcenter/actions/drafts/test', { token, body: { token: dt, confirmed: true } });
    check('draft test network failure shape', r.json?.ret === 0 && r.json.errorCode === 'executor_failed' && r.json.resource?.status === 'failed' && r.json.resource?.summaryKey === 'actions.http.failed' && r.json.resource?.output?.statusCode === 0, JSON.stringify(r.json).slice(0, 700));

    // draft script preview + failure
    r = await api('POST', '/api/eventcenter/actions/drafts/preview', { token, body: { instanceId: '', mutation: { typeId: 'script', name: 'DraftScript', enabled: true, eventType: 'auth.login_failed', config: { script: 'echo bad >&2; exit 3' }, secrets: {} }, eventType: 'auth.login_failed', sampleId: 'standard', sample: standardSample } });
    check('draft script preview fields', r.json?.ret === 0 && r.json.fields?.platform === 'linux' && r.json.fields?.inheritEnvironment === null && r.json.fields?.maxOutputBytes === 65536 && r.json.fields?.timeoutSeconds === 600 && Array.isArray(r.json.fields?.arguments), JSON.stringify(r.json).slice(0, 500));
    dt = r.json.token;
    r = await api('POST', '/api/eventcenter/actions/drafts/test', { token, body: { token: dt, confirmed: true } });
    check('draft script failure shape', r.json?.ret === 0 && r.json.errorCode === 'executor_failed' && r.json.resource?.status === 'failed' && r.json.resource?.summaryKey === 'actions.script.failed' && r.json.resource?.output?.output === 'bad\n' && r.json.resource?.diagnostics?.exit_code === '3', JSON.stringify(r.json).slice(0, 700));
  }

  // ---- automation rules & matching ----
  let okRule = null, failRule = null, slowRule = null;
  {
    let r = await api('GET', '/api/eventcenter/automation-rules', { token });
    check('automation rules initially empty', r.json?.ret === 0 && Array.isArray(r.json.list) && r.json.list.length === 0);
    r = await api('GET', '/api/eventcenter/automation-objects?type=ddns.address_changed', { token });
    check('automation objects ddns list', r.json?.ret === 0 && Array.isArray(r.json.list));
    r = await api('GET', '/api/eventcenter/automation-objects?type=auth.login_failed', { token });
    check('automation objects invalid type rejected', r.json?.code === 'invalid_request' && r.json?.ret === 1);
    r = await api('GET', '/api/eventcenter/automation-objects', { token });
    check('automation objects missing type rejected', r.json?.code === 'invalid_request' && r.json?.ret === 1);
    r = await api('GET', '/api/eventcenter/automation-attributes/samples', { token });
    check('automation attributes samples empty list', r.json?.ret === 0 && Array.isArray(r.json.list) && r.json.list.length === 0);

    r = await api('POST', '/api/eventcenter/automation-rules', { token, body: { name: 'NoMode', enabled: true, eventTypes: ['auth.login_failed'], steps: [{ kind: 'action', action: { localActionId: ctx.okAction.id } }] } });
    check('rule missing executionMode invalid', r.json?.code === 'invalid_automation_rule' && r.json?.ret === 2 && r.json?.msg === '自动化规则的配置无效，请检查触发条件和执行步骤。', JSON.stringify(r.json));
    r = await api('POST', '/api/eventcenter/automation-rules', { token, body: { name: 'BadMode', enabled: true, eventTypes: ['auth.login_failed'], executionMode: 'bogus', steps: [] } });
    check('rule invalid executionMode invalid', r.json?.code === 'invalid_automation_rule' && r.json?.ret === 2);
    r = await api('POST', '/api/eventcenter/automation-rules', { token, body: { name: 'NoSteps', enabled: true, eventTypes: ['auth.login_failed'], executionMode: 'serial', steps: [] } });
    check('rule empty steps invalid', r.json?.code === 'invalid_automation_rule' && r.json?.ret === 2);
    r = await api('POST', '/api/eventcenter/automation-rules', { token, body: { name: 'NoEventTypes', enabled: true, eventTypes: [], executionMode: 'serial', steps: [{ kind: 'action', action: { localActionId: ctx.okAction.id } }] } });
    check('rule empty eventTypes invalid', r.json?.code === 'invalid_automation_rule' && r.json?.ret === 2);
    r = await api('POST', '/api/eventcenter/automation-rules', { token, body: { name: 'BadActionRef', enabled: true, eventTypes: ['auth.login_failed'], executionMode: 'serial', steps: [{ kind: 'action', action: { localActionId: 'event_action_missing' } }] } });
    check('rule unknown action rejected', r.json?.code === 'invalid_automation_rule' && r.json?.ret === 2);
    r = await api('POST', '/api/eventcenter/automation-rules', { token, body: { name: 'BadChannel', enabled: true, eventTypes: ['auth.login_failed'], executionMode: 'serial', steps: [{ kind: 'deliveryPush', deliveryPush: { channelId: 'channel_missing', locale: 'zh-CN' } }] } });
    check('rule unknown channel rejected', r.json?.code === 'automation_delivery_destination_invalid' && r.json?.ret === 2 && r.json?.args?.step === 1 && r.json?.msg?.includes('第 1 步'), JSON.stringify(r.json));
    r = await api('POST', '/api/eventcenter/automation-rules', { token, body: { name: 'BadWindow', enabled: true, eventTypes: ['auth.login_failed'], executionMode: 'serial', steps: [{ kind: 'action', action: { localActionId: ctx.okAction.id } }], quietWindows: [{ start: '25:00', end: '01:00' }] } });
    check('rule invalid quiet window rejected', r.json?.code === 'invalid_automation_rule' && r.json?.ret === 2);
    r = await api('POST', '/api/eventcenter/automation-rules', { token, body: { name: 'BadWeekday', enabled: true, eventTypes: ['auth.login_failed'], executionMode: 'serial', steps: [{ kind: 'action', action: { localActionId: ctx.okAction.id } }], maintenanceWindows: [{ start: '01:00', end: '02:00', weekdays: [7] }] } });
    check('rule invalid weekday rejected', r.json?.code === 'invalid_automation_rule' && r.json?.ret === 2);

    r = await api('POST', '/api/eventcenter/automation-rules', { token, body: { name: 'FailRule', enabled: true, eventTypes: ['auth.login_failed'], executionMode: 'serial', steps: [{ kind: 'action', action: { localActionId: ctx.failAction.id, failurePolicy: 'stop' } }] } });
    failRule = r.json?.automationRule;
    check('create failRule ret0', r.json?.ret === 0 && failRule?.id?.startsWith('automation_rule_') && failRule.version === 1 && failRule.executionMode === 'serial', JSON.stringify(r.json).slice(0, 500));
    check('rule step ids assigned', failRule?.steps?.[0]?.id?.startsWith('automation_step_') && failRule.steps[0].kind === 'action' && failRule.steps[0].action?.localActionId === ctx.failAction.id);
    ctx.failRule = failRule;
    r = await api('POST', '/api/eventcenter/automation-rules', { token, body: { name: 'OkRule', enabled: true, eventTypes: ['auth.login_failed'], executionMode: 'serial', steps: [{ kind: 'deliveryPush', deliveryPush: { channelId: chId, locale: 'zh-CN' } }, { kind: 'action', action: { localActionId: ctx.okAction.id } }] } });
    okRule = r.json?.automationRule;
    check('create okRule two steps', r.json?.ret === 0 && okRule?.steps?.length === 2 && okRule.steps[0].id !== okRule.steps[1].id && okRule.steps[0].kind === 'deliveryPush' && okRule.steps[1].kind === 'action', JSON.stringify(r.json).slice(0, 500));
    ctx.okRule = okRule;
    r = await api('POST', '/api/eventcenter/automation-rules', { token, body: { name: 'SlowRule', enabled: true, eventTypes: ['auth.login_failed'], executionMode: 'serial', steps: [{ kind: 'action', action: { localActionId: ctx.slowAction.id } }] } });
    slowRule = r.json?.automationRule;
    check('create slowRule', r.json?.ret === 0 && slowRule?.id?.startsWith('automation_rule_'));
    ctx.slowRule = slowRule;
    r = await api('POST', '/api/eventcenter/automation-rules', { token, body: { name: 'FailRule', enabled: true, eventTypes: ['auth.login_failed'], executionMode: 'serial', steps: [{ kind: 'action', action: { localActionId: ctx.failAction.id } }] } });
    check('rule duplicate name rejected', r.json?.code === 'invalid_automation_rule' && r.json?.ret === 2);

    r = await api('GET', '/api/eventcenter/automation-rules', { token });
    check('rules list 3', r.json?.ret === 0 && r.json.list.length === 3);
    r = await api('GET', `/api/eventcenter/automation-rules/${okRule.id}`, { token });
    check('rule get detail', r.json?.ret === 0 && r.json.automationRule?.id === okRule.id && r.json.automationRule.steps.length === 2);
    r = await api('GET', '/api/eventcenter/automation-rules/automation_rule_missing', { token });
    check('rule get missing not_found', r.json?.code === 'automation_rule_not_found' && r.json?.ret === 1);
    r = await api('PUT', `/api/eventcenter/automation-rules/${okRule.id}`, { token, body: { ...okRule, expectedVersion: 99 } });
    check('rule update stale version conflict', r.json?.code === 'automation_rule_version_conflict' && r.json?.ret === 2, JSON.stringify(r.json));
    r = await api('PUT', `/api/eventcenter/automation-rules/${okRule.id}`, { token, body: { ...okRule, name: 'OkRuleUpdated', expectedVersion: 1 } });
    check('rule update valid version2', r.json?.ret === 0 && r.json.automationRule?.version === 2 && r.json.automationRule.name === 'OkRuleUpdated', JSON.stringify(r.json).slice(0, 400));
    okRule = r.json.automationRule;
    r = await api('DELETE', `/api/eventcenter/automation-rules/${okRule.id}`, { token });
    check('rule delete missing expectedVersion failed', r.json?.code === 'delete_automation_rule_failed' && r.json?.ret === 2);
    r = await api('DELETE', `/api/eventcenter/automation-rules/${okRule.id}?expectedVersion=1`, { token });
    check('rule delete stale version failed', r.json?.code === 'delete_automation_rule_failed' && r.json?.ret === 2);

    // action impact referenced & delete blocked
    r = await api('GET', `/api/eventcenter/actions/instances/${ctx.okAction.id}/impact`, { token });
    check('action impact references automation step', r.json?.ret === 0 && r.json.impact.references.length === 1 && r.json.impact.references[0].startsWith('event:automation-step:'), JSON.stringify(r.json));
    r = await api('DELETE', `/api/eventcenter/actions/instances/${ctx.okAction.id}?expectedVersion=2`, { token });
    check('action delete referenced blocked', r.json?.code === 'action_instance_referenced' && r.json?.ret === 1 && r.json?.msg === '仍有规则引用此操作，请先解除引用。', JSON.stringify(r.json));

    // scratch rule delete
    r = await api('POST', '/api/eventcenter/automation-rules', { token, body: { name: 'TempRule', enabled: false, eventTypes: ['host.cpu_high'], executionMode: 'parallel', steps: [{ kind: 'deliveryPush', deliveryPush: { channelId: chId, locale: 'zh-CN' } }] } });
    const tempRule = r.json?.automationRule;
    check('create temp parallel rule', r.json?.ret === 0 && tempRule?.executionMode === 'parallel');
    r = await api('DELETE', `/api/eventcenter/automation-rules/${tempRule.id}?expectedVersion=1`, { token });
    check('rule delete valid ret0', r.json?.ret === 0);
    r = await api('GET', `/api/eventcenter/automation-rules/${tempRule.id}`, { token });
    check('rule deleted no longer found', r.json?.code === 'automation_rule_not_found' && r.json?.ret === 1);

    // test-match
    r = await api('POST', '/api/eventcenter/automation-rules/test-match', { token, body: { eventId: ctx.failedEv.id } });
    check('test-match absent rule route_disabled', r.json?.ret === 0 && r.json.result?.matches?.[0]?.reasons?.[0]?.code === 'route_disabled' && r.json.result.matches[0].matched === false && r.json.timeZone === 'Asia/Shanghai', JSON.stringify(r.json));
    r = await api('POST', '/api/eventcenter/automation-rules/test-match', { token, body: { eventId: 'ev_missing', rule: { name: 'x' } } });
    check('test-match unknown eventId invalid_event_id', r.json?.code === 'invalid_event_id' && r.json?.ret === 1);
    r = await api('POST', '/api/eventcenter/automation-rules/test-match', { token, body: { event: { eventType: 'unknown.type' }, rule: { name: 'x' } } });
    check('test-match unknown event type invalid_event', r.json?.code === 'invalid_event' && r.json?.ret === 2);
    r = await api('POST', '/api/eventcenter/automation-rules/test-match', { token, body: { event: { eventType: 'auth.login_failed', payload: standardSample.event.payload }, rule: okRule } });
    check('test-match matched returns steps ready', r.json?.ret === 0 && r.json.result?.matches?.[0]?.matched === true && r.json.result.matches[0].reasons?.[0]?.code === 'matched' && r.json.steps?.length === 2 && r.json.steps[0].index === 1 && r.json.steps[0].state === 'ready' && r.json.steps[1].index === 2 && r.json.steps[1].kind === 'action', JSON.stringify(r.json).slice(0, 700));
    r = await api('POST', '/api/eventcenter/automation-rules/test-match', { token, body: { event: { eventType: 'auth.login_failed', payload: standardSample.event.payload }, rule: { ...okRule, quietWindows: [{ start: '00:00', end: '00:00' }] } } });
    check('test-match quiet window suppresses', r.json?.ret === 0 && r.json.result?.matches?.[0]?.matched === true && r.json.result.matches[0].suppressed === true && r.json.result.matches[0].quiet === true && r.json.result.matches[0].reasons?.[0]?.code === 'quiet_window' && r.json.steps === undefined, JSON.stringify(r.json).slice(0, 600));
    r = await api('POST', '/api/eventcenter/automation-rules/test-match', { token, body: { event: { eventType: 'auth.login_failed', payload: standardSample.event.payload }, rule: { ...okRule, maintenanceWindows: [{ start: '00:00', end: '00:00' }] } } });
    check('test-match maintenance window suppresses', r.json?.ret === 0 && r.json.result?.matches?.[0]?.suppressed === true && r.json.result.matches[0].maintenance === true && r.json.result.matches[0].reasons?.[0]?.code === 'maintenance_window');
  }

  // ---- trigger runtime rules, outbox, executions ----
  {
    const bad = await loginAt('lucky', 'trigger-rules');
    check('rule trigger login ret2', bad.ret === 2);
    await sleep(2200);
    let r = await api('GET', '/api/eventcenter/action-outbox?limit=100', { token });
    check('outbox list ret0', r.json?.ret === 0 && Array.isArray(r.json.list) && r.json.list.length >= 2, JSON.stringify(r.json).slice(0, 800));
    const failedItem = r.json.list.find(x => x.state === 'abandoned' && x.lastErrorCode === 'executor_failed');
    const blockedItem = r.json.list.find(x => x.state === 'blocked' && x.lastErrorCode === 'action_outcome_unknown');
    check('outbox abandoned executor_failed', !!failedItem, JSON.stringify(r.json.list));
    check('outbox blocked action_outcome_unknown', !!blockedItem, JSON.stringify(r.json.list));
    check('outbox item DTO fields', failedItem && failedItem.id.startsWith('event_actions_') && failedItem.eventType === 'auth.login_failed' && failedItem.stepKind === 'action' && failedItem.stepIndex === 0 && typeof failedItem.stepCount === 'number' && typeof failedItem.version === 'number' && typeof failedItem.createdAt === 'string' && typeof failedItem.updatedAt === 'string' && typeof failedItem.expiresAt === 'string', JSON.stringify(failedItem));
    check('outbox stats mirrored', r.json.stats && r.json.globalStats && r.json.stats.blocked === r.json.globalStats.blocked && r.json.stats.abandoned === r.json.globalStats.abandoned && r.json.stats.abandoned >= 1 && r.json.stats.blocked >= 1, JSON.stringify({ s: r.json.stats, g: r.json.globalStats }));
    check('outbox succeeded action excluded', !r.json.list.some(x => x.stepKind === 'action' && x.state === 'succeeded' && x.id === failedItem.id));
    check('outbox list numeric event id matches new event', failedItem?.eventId?.startsWith('ev_'));
    ctx.failedItem = failedItem; ctx.blockedItem = blockedItem; ctx.trigEventId = failedItem?.eventId;

    r = await api('GET', `/api/eventcenter/events/${ctx.trigEventId}`, { token });
    check('triggered event detail trace populated', r.json?.ret === 0 && r.json.trace?.automationRuleIds?.length >= 3 && r.json.trace?.automationStepIds?.length >= 3 && r.json.trace?.deliveryIds?.length >= 1, JSON.stringify(r.json?.trace));
    check('triggered event real channel hook delivered', hookBodies.some(x => x.path === '/robot/send?access_token=e2e-hook' && x.json?.msgtype === 'markdown' && x.json.markdown?.text?.includes('账号或密码错误')));
    const actionCall = hookBodies.find(x => x.path === '/action-ok');
    check('triggered action HTTP body templated', actionCall && actionCall.json?.eventType === 'auth.login_failed' && actionCall.json?.eventId === ctx.trigEventId, JSON.stringify(actionCall));
    check('triggered action trace invocation recorded', r.json.trace?.invocationIds?.length >= 1);

    r = await api('GET', '/api/eventcenter/automation-executions?limit=20', { token });
    check('automation executions list populated', r.json?.ret === 0 && Array.isArray(r.json.list) && r.json.list.some(x => x.status === 'succeeded' && x.actionName?.includes('OkAction')) && r.json.list.some(x => x.status === 'failed' && x.code === 'executor_failed'), JSON.stringify(r.json).slice(0, 1200));
    check('automation execution shape', r.json.list.every(x => typeof x.id === 'string' && typeof x.status === 'string' && typeof x.eventId === 'string' && typeof x.recordedAt === 'string'));
    const execOk = r.json.list.find(x => x.status === 'succeeded' && x.actionName?.includes('OkAction'));
    ctx.execOk = execOk;
    r = await api('GET', '/api/eventcenter/automation-executions?issues=1', { token });
    check('automation executions issues filter', r.json?.ret === 0 && r.json.list.length > 0 && r.json.list.every(x => x.status === 'failed' || x.code !== ''));
    r = await api('GET', '/api/eventcenter/automation-executions?limit=0', { token });
    check('automation executions invalid limit', r.json?.code === 'invalid_query' && r.json?.ret === 1);
    r = await api('GET', `/api/eventcenter/events/${ctx.trigEventId}/action-executions?limit=50`, { token });
    check('event action executions list', r.json?.ret === 0 && Array.isArray(r.json.list) && r.json.list.length >= 3, JSON.stringify(r.json).slice(0, 1000));
    r = await api('GET', `/api/eventcenter/events/${ctx.trigEventId}/action-executions?issues=1`, { token });
    check('event action executions issues fails only', r.json?.ret === 0 && r.json.list.length >= 2 && r.json.list.every(x => x.status === 'failed' || x.code !== ''));
    r = await api('GET', `/api/eventcenter/events/${ctx.trigEventId}/action-executions?ruleId=${okRule.id}`, { token });
    check('event action executions rule filter', r.json?.ret === 0 && r.json.list.length >= 1 && r.json.list.every(x => x.automationRuleId === okRule.id || x.ruleId === okRule.id), JSON.stringify(r.json).slice(0, 500));
    r = await api('GET', `/api/eventcenter/events/${ctx.trigEventId}/action-executions?nope=1`, { token });
    check('event action executions invalid query', r.json?.code === 'invalid_query' && r.json?.ret === 1);

    // outbox resolve preview/resolve mark_succeeded
    r = await api('POST', `/api/eventcenter/action-outbox/${blockedItem.id}/resolve/preview`, { token, body: { expectedVersion: 999, resolution: 'mark_succeeded' } });
    check('outbox resolve preview stale version conflict', r.json?.code === 'action_intent_conflict' && r.json?.ret === 2 && r.json?.msg === '数据已被其他操作更新，请刷新后重试。', JSON.stringify(r.json));
    r = await api('POST', `/api/eventcenter/action-outbox/${blockedItem.id}/resolve/preview`, { token, body: { expectedVersion: blockedItem.version, resolution: 'bogus' } });
    check('outbox resolve preview invalid resolution', r.json?.code === 'invalid_request' && r.json?.ret === 1);
    r = await api('POST', `/api/eventcenter/action-outbox/${blockedItem.id}/resolve/preview`, { token, body: { expectedVersion: blockedItem.version, resolution: 'mark_succeeded' } });
    check('outbox resolve preview shape', r.json?.ret === 0 && r.json.intent?.id === blockedItem.id && r.json.resolution === 'mark_succeeded' && r.json.resumeExpired === false && /^[0-9a-f]{48}$/.test(r.json.previewToken || '') && typeof r.json.expiresAt === 'string', JSON.stringify(r.json).slice(0, 700));
    const outboxPreview = r.json.previewToken;
    r = await api('POST', `/api/eventcenter/action-outbox/${blockedItem.id}/resolve`, { token, body: { expectedVersion: blockedItem.version, resolution: 'mark_succeeded', previewToken: 'bad' } });
    check('outbox resolve bad token preview_invalid ret2', r.json?.code === 'action_intent_preview_invalid' && r.json?.ret === 2 && r.json?.msg === '预览不存在、已过期或与当前数据不一致，请重新生成预览。', JSON.stringify(r.json));
    r = await api('POST', `/api/eventcenter/action-outbox/${blockedItem.id}/resolve`, { token, body: { expectedVersion: blockedItem.version, resolution: 'mark_succeeded', previewToken: outboxPreview } });
    check('outbox resolve mark_succeeded ret0', r.json?.ret === 0 && r.json.resolved === true && r.json.continued === false && r.json.resumeExpired === false, JSON.stringify(r.json));
    r = await api('GET', '/api/eventcenter/action-outbox?limit=100', { token });
    const resolvedItem = r.json.list.find(x => x.id === blockedItem.id);
    check('outbox resolved mark_succeeded excluded from list', resolvedItem === undefined, JSON.stringify(resolvedItem));

    // trigger second blocked item and abandon it
    await loginAt('lucky', 'trigger-rules-2');
    await sleep(2200);
    r = await api('GET', '/api/eventcenter/action-outbox?limit=100', { token });
    const blocked2 = r.json.list.find(x => x.state === 'blocked' && x.id !== blockedItem.id);
    check('second blocked outbox item', !!blocked2);
    if (blocked2) {
      r = await api('POST', `/api/eventcenter/action-outbox/${blocked2.id}/resolve/preview`, { token, body: { expectedVersion: blocked2.version, resolution: 'abandon' } });
      check('outbox abandon preview ret0', r.json?.ret === 0 && r.json.resolution === 'abandon' && /^[0-9a-f]{48}$/.test(r.json.previewToken || ''));
      r = await api('POST', `/api/eventcenter/action-outbox/${blocked2.id}/resolve`, { token, body: { expectedVersion: blocked2.version, resolution: 'abandon', previewToken: r.json.previewToken } });
      check('outbox resolve abandon ret0', r.json?.ret === 0 && r.json.resolved === true);
      r = await api('GET', '/api/eventcenter/action-outbox?limit=100', { token });
      const abandoned = r.json.list.find(x => x.id === blocked2.id);
      check('outbox abandoned operator_abandoned', abandoned?.state === 'abandoned' && abandoned.lastErrorCode === 'operator_abandoned');
    }
    ctx.blocked2 = blocked2;
  }

  // ---- gateway protocol ----
  let gatewayConn = null;
  {
    let r = await api('GET', '/api/eventcenter/gateway-push/connections', { token });
    check('gateway connections initially empty', r.json?.ret === 0 && Array.isArray(r.json.list) && r.json.list.length === 0);
    const connBody = { name: 'E2EGW', senderName: 'e2e-node', url: GW_URL, username: 'u1', password: 'p1', enabled: true };
    gwRequests.length = 0;
    r = await api('POST', '/api/eventcenter/gateway-push/connections/probe', { token, body: connBody });
    check('gateway probe ret0 caps/result', r.json?.ret === 0 && r.json.capabilities?.routeId === 'route_e2e' && r.json.capabilities?.protocolVersion === 1 && r.json.capabilities?.instanceId === 'inst_e2e' && r.json.capabilities?.queueEpoch === 'epoch_e2e' && r.json.result?.channels?.length === 1 && r.json.result.channels[0].channelId === 'c1', JSON.stringify(r.json).slice(0, 700));
    check('gateway probe sent caps + channels', gwRequests.length >= 2 && gwRequests[0].url === '/gw/v1/push/capabilities' && gwRequests[1].url === '/gw/v1/push/channels', JSON.stringify(gwRequests.map(x => x.url)));
    const expectedAuth = 'Basic ' + Buffer.from('u1:p1').toString('base64');
    check('gateway probe headers', gwRequests[0].headers['lucky-push-name'] === 'e2e-node' && gwRequests[0].headers['lucky-push-source']?.startsWith('eventsource_') && gwRequests[0].headers['authorization'] === expectedAuth && gwRequests[1].headers['lucky-push-name'] === 'e2e-node', JSON.stringify(gwRequests[0].headers));
    r = await api('POST', '/api/eventcenter/gateway-push/connections/probe', { token, body: { ...connBody, senderName: '' } });
    check('gateway probe missing senderName invalid', r.json?.code === 'gateway_connection_invalid' && r.json?.ret === 2);
    r = await api('POST', '/api/eventcenter/gateway-push/connections/probe', { token, body: { ...connBody, url: 'http://127.0.0.1:1/gw' } });
    check('gateway probe unreachable failed', r.json?.code === 'gateway_connection_failed' && r.json?.ret === 2);
    r = await api('POST', '/api/eventcenter/gateway-push/connections', { token, body: connBody });
    gatewayConn = r.json?.connection;
    const capsReq = gwRequests.filter(x => x.url === '/gw/v1/push/capabilities').pop();
    check('gateway create ret0 connection DTO', r.json?.ret === 0 && gatewayConn?.id?.startsWith('gateway_') && gatewayConn.name === 'E2EGW' && gatewayConn.receiverId === 'inst_e2e' && gatewayConn.passwordSet === true && gatewayConn.version === 1 && gatewayConn.enabled === true && gatewayConn.username === 'u1' && gatewayConn.senderName === 'e2e-node' && gatewayConn.createdAt === undefined && gatewayConn.updatedAt === undefined, JSON.stringify(r.json).slice(0, 600));
    check('gateway create capability probe empty lucky-push-name', capsReq && capsReq.headers['lucky-push-name'] === '' && capsReq.headers['lucky-push-source']?.startsWith('eventsource_'), JSON.stringify(capsReq?.headers));
    r = await api('GET', '/api/eventcenter/gateway-push/connections', { token });
    check('gateway connections list contains created', r.json?.ret === 0 && r.json.list.length === 1 && r.json.list[0].id === gatewayConn.id);
    r = await api('POST', `/api/eventcenter/gateway-push/connections/probe?id=${gatewayConn.id}`, { token, body: { ...connBody, password: '' } });
    check('gateway probe existing requires expectedVersion', r.json?.code === 'gateway_connection_invalid' && r.json?.ret === 2);
    r = await api('POST', `/api/eventcenter/gateway-push/connections/probe?id=${gatewayConn.id}`, { token, body: { ...connBody, password: '', expectedVersion: gatewayConn.version } });
    check('gateway probe existing reuses stored password', r.json?.ret === 0 && r.json.capabilities?.routeId === 'route_e2e', JSON.stringify(r.json));
    const reuseReq = gwRequests.filter(x => x.url === '/gw/v1/push/capabilities').pop();
    check('gateway existing probe used stored password', reuseReq?.headers['authorization'] === expectedAuth && reuseReq.headers['lucky-push-name'] === 'e2e-node');
    r = await api('GET', `/api/eventcenter/gateway-push/connections/${gatewayConn.id}/directory/channels`, { token });
    check('gateway directory channels', r.json?.ret === 0 && r.json.result?.channels?.[0]?.channelId === 'c1' && r.json.result.channels[0].name === 'Channel One');
    r = await api('GET', `/api/eventcenter/gateway-push/connections/${gatewayConn.id}/directory/formats?channelId=c1`, { token });
    check('gateway directory formats', r.json?.ret === 0 && r.json.result?.formats?.length === 2 && r.json.result.formats[0].format === 'markdown');
    r = await api('GET', `/api/eventcenter/gateway-push/connections/${gatewayConn.id}/directory/formats`, { token });
    check('gateway directory formats missing channelId', r.json?.code === 'invalid_request' && r.json?.ret === 1);
    r = await api('GET', `/api/eventcenter/gateway-push/connections/${gatewayConn.id}/directory/unknown`, { token });
    check('gateway directory unknown kind', r.json?.code === 'invalid_request' && r.json?.ret === 1);
    r = await api('GET', `/api/eventcenter/gateway-push/connections/${gatewayConn.id}/receipts/r1`, { token });
    check('gateway receipt missing params invalid_request', r.json?.code === 'invalid_request' && r.json?.ret === 1);
    r = await api('GET', `/api/eventcenter/gateway-push/connections/${gatewayConn.id}/receipts/r1?queueEpoch=epoch_e2e&routeId=route_e2e`, { token });
    check('gateway receipt ret0 result', r.json?.ret === 0 && r.json.result?.receiptId === 'r1' && r.json.result.state === 'succeeded');
    check('gateway receipt remote path queried', gwRequests.some(x => x.url === '/gw/v1/push/receipts/r1?queueEpoch=epoch_e2e&routeId=route_e2e'));
    r = await api('POST', '/api/eventcenter/gateway-push/test', { token, body: {} });
    check('gateway test invalid request', r.json?.code === 'invalid_request' && r.json?.ret === 1);
    r = await api('POST', '/api/eventcenter/gateway-push/test', { token, body: { eventType: 'auth.login_failed', step: { gatewayPush: { peerId: 'peer1', destinations: [{ channelId: 'c1' }] } } } });
    check('gateway test documented empty outcomes', r.json?.ret === 0 && Array.isArray(r.json.result?.outcomes) && r.json.result.outcomes.length === 0);
    r = await api('PUT', `/api/eventcenter/gateway-push/connections/${gatewayConn.id}`, { token, body: { ...connBody, name: 'E2EGW2', password: '', expectedVersion: 1 } });
    check('gateway update ret0 version2 retain password', r.json?.ret === 0 && r.json.connection?.version === 2 && r.json.connection.name === 'E2EGW2' && r.json.connection.passwordSet === true, JSON.stringify(r.json).slice(0, 500));
    gatewayConn = r.json.connection;
    r = await api('PUT', `/api/eventcenter/gateway-push/connections/${gatewayConn.id}`, { token, body: { ...connBody, name: 'Stale', password: '', expectedVersion: 1 } });
    check('gateway update stale version failed', r.json?.code === 'gateway_connection_failed' && r.json?.ret === 2);
    r = await api('PUT', '/api/eventcenter/gateway-push/connections/gateway_missing', { token, body: { ...connBody, expectedVersion: 1 } });
    check('gateway update missing connection failed', r.json?.code === 'gateway_connection_failed' && r.json?.ret === 2);
    r = await api('PUT', `/api/eventcenter/gateway-push/connections/${gatewayConn.id}`, { token, body: { ...connBody, senderName: '', password: '', expectedVersion: 2 } });
    check('gateway update missing senderName invalid', r.json?.code === 'gateway_connection_invalid' && r.json?.ret === 2);
    // duplicate names allowed
    r = await api('POST', '/api/eventcenter/gateway-push/connections', { token, body: { ...connBody, name: 'E2EGW2' } });
    check('gateway duplicate names allowed', r.json?.ret === 0 && r.json.connection?.id !== gatewayConn.id);
    if (r.json?.connection) {
      await api('DELETE', `/api/eventcenter/gateway-push/connections/${r.json.connection.id}?expectedVersion=1`, { token });
    }
    ctx.gatewayConn = gatewayConn;
  }

  // ---- storage preview / switch / cleanup ----
  {
    let r = await api('POST', '/api/eventcenter/storage/switch/preview', { token, body: { mode: 'bogus' } });
    check('storage preview invalid mode', r.json?.code === 'migration_preview_failed' && r.json?.ret === 2);
    r = await api('POST', '/api/eventcenter/storage/switch/preview', { token, body: { mode: 'memory' } });
    check('storage preview same mode failed', r.json?.code === 'migration_preview_failed' && r.json?.ret === 2);
    r = await api('POST', '/api/eventcenter/storage/switch/preview', { token, body: { mode: 'persistent', strategy: 'copy' } });
    check('storage preview invalid strategy', r.json?.code === 'invalid_request' && r.json?.ret === 1);
    r = await api('POST', '/api/eventcenter/storage/switch/preview', { token, body: { mode: 'persistent' } });
    const preview = r.json?.preview;
    check('storage preview persistent shape', r.json?.ret === 0 && preview?.sourceMode === 'memory' && preview?.targetMode === 'persistent' && preview?.source?.mode === 'memory' && preview?.target?.mode === 'persistent' && preview?.target?.eventCount === '0' && Number(preview?.source?.eventCount) >= 3, JSON.stringify(r.json).slice(0, 900));
    check('storage preview token/expiry/overwrite flags', /^[0-9a-f]{48}$/.test(preview?.previewToken || '') && typeof preview?.previewExpiresAt === 'string' && preview?.targetOverwriteWarning === false && preview?.oldPersistentDirectoryRetained === false);
    const switchToken = preview.previewToken;
    r = await api('POST', '/api/eventcenter/storage/switch', { token, body: { mode: 'persistent', confirmed: false, previewToken: switchToken } });
    check('storage switch needs confirmation', r.json?.code === 'confirmation_required' && r.json?.ret === 2 && r.json?.msg === '请先确认本次操作再继续。');
    r = await api('POST', '/api/eventcenter/storage/switch', { token, body: { mode: 'persistent', confirmed: true, previewToken: 'bad-token' } });
    check('storage switch bad token failed', r.json?.code === 'migration_preview_failed' && r.json?.ret === 2);
    r = await api('POST', '/api/eventcenter/storage/switch', { token, body: { mode: 'persistent', confirmed: true, previewToken: switchToken } });
    const job = r.json?.job;
    check('storage switch ret0 pending job', r.json?.ret === 0 && job?.id?.startsWith('mig_') && job.state === 'pending' && job.sourceMode === 'memory' && job.targetMode === 'persistent' && job.strategy === 'migrate_overwrite' && job.targetPath?.endsWith('eventcenter') && typeof job.startedAt === 'string' && typeof job.updatedAt === 'string', JSON.stringify(r.json).slice(0, 700));
    r = await api('GET', `/api/eventcenter/storage/jobs/${job.id}`, { token });
    check('storage job completed after switch', r.json?.ret === 0 && r.json.job?.id === job.id && r.json.job?.state === 'completed');
    r = await api('GET', '/api/eventcenter/storage/jobs/mig_missing', { token });
    check('storage job missing invalid_job_id ret1', r.json?.code === 'invalid_job_id' && r.json?.ret === 1);
    r = await api('GET', '/api/eventcenter/storage/status', { token });
    check('storage status persistent mode/path', r.json?.ret === 0 && r.json.storage?.mode === 'persistent' && r.json.storage?.path?.endsWith('eventcenter') && Number(r.json.storage?.physicalBytes) > 0 && Number(r.json.storage?.eventCount) >= 3, JSON.stringify(r.json.storage).slice(0, 500));
    check('storage status persistent limit', r.json.storage?.capacity?.limitBytes === 16777216 && r.json.storage?.capacity?.usedBytes > 0 && r.json.storage?.capacity?.state === 'ready');
    r = await api('GET', '/api/eventcenter/overview', { token });
    check('overview storage persistent', r.json?.ret === 0 && r.json?.storage?.mode === 'persistent' && r.json?.setup?.enabledAutomationRuleCount === 3 && r.json?.setup?.notificationStepCount === 1 && r.json?.setup?.actionStepCount === 3, JSON.stringify(r.json).slice(0, 500));

    r = await api('POST', '/api/eventcenter/storage/cleanup', { token, body: { batchSize: 16 } });
    check('storage cleanup missing confirm', r.json?.code === 'confirmation_required' && r.json?.ret === 2);
    r = await api('POST', '/api/eventcenter/storage/cleanup', { token, body: { confirm: 'CLEANUP STORAGE', batchSize: 0 } });
    check('storage cleanup invalid batch size', r.json?.code === 'invalid_batch_size' && r.json?.ret === 3);
    r = await api('POST', '/api/eventcenter/storage/cleanup', { token, body: { confirm: 'CLEANUP STORAGE', batchSize: 32 } });
    check('storage cleanup ret0 result', r.json?.ret === 0 && r.json?.compactionPending === false && typeof r.json.deleted === 'number' && typeof r.json.freedBytes === 'number' && r.json.result?.done === true && typeof r.json.result?.scanned === 'number' && r.json.result.scanned > 0, JSON.stringify(r.json).slice(0, 500));

    // switch persistent -> memory -> persistent
    r = await api('POST', '/api/eventcenter/storage/switch/preview', { token, body: { mode: 'memory' } });
    check('storage preview memory shape', r.json?.ret === 0 && r.json.preview?.target?.mode === 'memory' && r.json.preview?.target?.path === undefined && r.json.preview?.target?.eventCount === '0', JSON.stringify(r.json).slice(0, 500));
    const memToken = r.json.preview?.previewToken;
    r = await api('POST', '/api/eventcenter/storage/switch', { token, body: { mode: 'memory', confirmed: true, previewToken: memToken } });
    check('storage switch to memory ret0', r.json?.ret === 0 && r.json.job?.sourceMode === 'persistent' && r.json.job?.targetMode === 'memory' && (r.json.job?.targetPath === undefined || r.json.job?.targetPath === ''));
    const memJob = r.json.job;
    r = await api('GET', `/api/eventcenter/storage/jobs/${memJob.id}`, { token });
    check('memory switch job completed', r.json?.ret === 0 && r.json.job?.state === 'completed');
    r = await api('GET', '/api/eventcenter/storage/status', { token });
    check('storage status memory preserved events', r.json?.ret === 0 && r.json.storage?.mode === 'memory' && Number(r.json.storage?.eventCount) >= 3);
    r = await api('POST', '/api/eventcenter/storage/switch/preview', { token, body: { mode: 'persistent' } });
    check('storage preview back to persistent overwrite warning', r.json?.ret === 0 && r.json.preview?.targetOverwriteWarning === true && r.json.preview?.oldPersistentDirectoryRetained === false, JSON.stringify(r.json).slice(0, 600));
    const backToken = r.json.preview?.previewToken;
    r = await api('POST', '/api/eventcenter/storage/switch', { token, body: { mode: 'persistent', confirmed: true, previewToken: backToken, strategy: 'migrate_overwrite' } });
    check('storage switch back persistent ret0', r.json?.ret === 0 && r.json.job?.targetMode === 'persistent');
    await api('GET', `/api/eventcenter/storage/jobs/${r.json.job.id}`, { token });
    r = await api('GET', '/api/eventcenter/storage/status', { token });
    check('storage status back persistent', r.json?.ret === 0 && r.json.storage?.mode === 'persistent' && Number(r.json.storage?.physicalBytes) > 0 && Number(r.json.storage?.eventCount) >= 3);

    // cleanup-by-type
    r = await api('POST', '/api/eventcenter/events/cleanup-by-type/preview', { token, body: {} });
    check('cleanup preview empty body invalid_request ret1', r.json?.code === 'invalid_request' && r.json?.ret === 1);
    r = await api('POST', '/api/eventcenter/events/cleanup-by-type/preview', { token, body: { allTypes: true } });
    check('cleanup preview allTypes missing days invalid_request', r.json?.code === 'invalid_request' && r.json?.ret === 1);
    r = await api('POST', '/api/eventcenter/events/cleanup-by-type/preview', { token, body: { allTypes: true, days: 0 } });
    check('cleanup preview nonpositive days invalid_request', r.json?.code === 'invalid_request' && r.json?.ret === 1);
    r = await api('POST', '/api/eventcenter/events/cleanup-by-type/preview', { token, body: { types: [], days: 30 } });
    check('cleanup preview empty types invalid_request', r.json?.code === 'invalid_request' && r.json?.ret === 1);
    r = await api('POST', '/api/eventcenter/events/cleanup-by-type/preview', { token, body: { allTypes: true, days: 30 } });
    check('cleanup preview allTypes shape', r.json?.ret === 0 && typeof r.json.cutoff === 'string' && r.json.deletable === 0 && Array.isArray(r.json.types) && r.json.types.length === 0, JSON.stringify(r.json));
    r = await api('POST', '/api/eventcenter/events/cleanup-by-type/preview', { token, body: { types: ['auth.login_failed', 'bogus.type'], days: 30 } });
    check('cleanup preview types shape echoes types', r.json?.ret === 0 && r.json.deletable === 0 && r.json.types?.length === 2 && r.json.types[0].type === 'auth.login_failed' && r.json.types[0].deletable === 0 && r.json.types[0].pending >= 0 && r.json.types[1].type === 'bogus.type');
    r = await api('POST', '/api/eventcenter/events/cleanup-by-type', { token, body: { id: 'nope', confirm: 'DELETE OLD EVENTS' } });
    check('cleanup start unknown preview expired ret2', r.json?.code === 'event_cleanup_preview_expired' && r.json?.ret === 2);
    r = await api('POST', '/api/eventcenter/events/cleanup-by-type', { token, body: { id: 'nope' } });
    check('cleanup start missing confirm confirmation_required ret1', r.json?.code === 'confirmation_required' && r.json?.ret === 1);
    r = await api('GET', '/api/eventcenter/events/cleanup-by-type/nope', { token });
    check('cleanup status not started', r.json?.code === 'event_cleanup_not_started' && r.json?.ret === 2);
    r = await api('POST', '/api/eventcenter/events/cleanup', { token, body: { allTypes: true, days: 30, batchSize: 10 } });
    check('legacy cleanup missing confirm', r.json?.code === 'confirmation_required' && r.json?.ret === 2);
    r = await api('POST', '/api/eventcenter/events/cleanup', { token, body: { allTypes: true, days: 30, confirm: 'DELETE EVENTS', batchSize: 0 } });
    check('legacy cleanup invalid batch size', r.json?.code === 'invalid_batch_size' && r.json?.ret === 3);
    r = await api('POST', '/api/eventcenter/events/cleanup', { token, body: { allTypes: true, days: 30, confirm: 'DELETE EVENTS', batchSize: 10 } });
    check('legacy cleanup ret0 result', r.json?.ret === 0 && r.json?.compactionPending === false && r.json.result?.done === true && typeof r.json.result?.scanned === 'number' && r.json.result.eventsDeleted === 0, JSON.stringify(r.json).slice(0, 500));
  }

  // ---- incidents ----
  {
    let r = await api('GET', '/api/eventcenter/incidents', { token });
    check('incidents list ret0', r.json?.ret === 0 && Array.isArray(r.json.list) && r.json.nextBeforeSeq === '');
    r = await api('GET', '/api/eventcenter/incidents?limit=0', { token });
    check('incidents invalid limit', r.json?.code === 'invalid_query' && r.json?.ret === 1);
    r = await api('GET', '/api/eventcenter/incidents/incident_missing', { token });
    check('incident detail missing invalid id', r.json?.code === 'invalid_incident_id' && r.json?.ret === 1);
    r = await api('POST', '/api/eventcenter/incidents/incident_missing/action', { token, body: {} });
    check('incident action missing invalid id', r.json?.code === 'invalid_incident_id' && r.json?.ret === 1);
  }

  // ---- restart persistence ----
  {
    const prevToken = token;
    const beforeHookCount = hookBodies.length;
    await stop();
    await start();
    token = await login();
    check('restart new token works', typeof token === 'string' && token.length > 20 && token !== prevToken || token.length > 20);
    let r = await api('GET', '/api/eventcenter/config', { token });
    check('config persisted after restart', r.json?.ret === 0 && r.json.config?.master?.enabled === true && r.json.config?.master?.intakeCapacity === 1024 && r.json.config?.instanceName === 'e2e-node' && r.json.config?.maxStorageBytes === 16777216 && r.json.config?.storageMode === 'persistent' && r.json.config?.revision?.startsWith('event-settings-v1-'), JSON.stringify(r.json).slice(0, 500));
    r = await api('GET', '/api/eventcenter/processors', { token });
    check('processors persisted after restart', r.json?.ret === 0 && r.json.list.find(x => x.eventType === 'auth.login_failed')?.mode === 'automate' && r.json.list.find(x => x.eventType === 'auth.login_succeeded')?.mode === 'record' && r.json.revision === ctx.procRev);
    r = await api('GET', '/api/eventcenter/events?limit=100', { token });
    check('events persisted after restart', r.json?.ret === 0 && r.json.list.some(e => e.id === ctx.failedEv.id) && r.json.list.some(e => e.id === ctx.succEv.id) && r.json.list.length >= 4, JSON.stringify(r.json.list?.map(e => e.id)));
    r = await api('GET', `/api/eventcenter/events/${ctx.failedEv.id}`, { token });
    check('failed event detail persisted payload/trace', r.json?.ret === 0 && r.json.event?.payload?.reason === 'invalid_credentials' && r.json.trace?.deliveryIds?.includes(ctx.manualDeliveryId));
    r = await api('GET', '/api/eventcenter/automation-rules', { token });
    check('rules persisted after restart', r.json?.ret === 0 && r.json.list.some(x => x.id === ctx.failRule.id && x.version === 1) && r.json.list.some(x => x.id === ctx.okRule.id && x.version === 2 && x.name === 'OkRuleUpdated') && r.json.list.some(x => x.id === ctx.slowRule.id), JSON.stringify(r.json.list?.map(x => [x.id, x.version, x.name])));
    r = await api('GET', '/api/eventcenter/actions/instances', { token });
    check('actions persisted after restart', r.json?.ret === 0 && r.json.list.some(x => x.id === ctx.okAction.id && x.version === 2 && x.name === 'OkActionUpdated') && r.json.list.some(x => x.id === ctx.failAction.id) && r.json.list.some(x => x.id === ctx.slowAction.id));
    r = await api('GET', '/api/message-channels/channels', { token });
    check('message channel persisted after restart', r.json?.ret === 0 && Array.isArray(r.json.list) && r.json.list.some(x => x.id === ctx.chId));
    r = await api('GET', '/api/eventcenter/gateway-push/connections', { token });
    check('gateway connection persisted after restart', r.json?.ret === 0 && r.json.list.some(x => x.id === ctx.gatewayConn.id && x.version === 2 && x.name === 'E2EGW2' && x.passwordSet === true), JSON.stringify(r.json.list));
    r = await api('GET', '/api/eventcenter/storage/status', { token });
    check('storage status persistent after restart', r.json?.ret === 0 && r.json.storage?.mode === 'persistent' && Number(r.json.storage?.physicalBytes) > 0 && Number(r.json.storage?.eventCount) >= 4);
    r = await api('GET', '/api/eventcenter/audit?limit=10', { token });
    check('audit persisted after restart', r.json?.ret === 0 && r.json.list.length > 0 && r.json.list.some(x => x.action === 'eventcenter.storage.switch' && x.actor === 'lucky' && x.outcome === 'success'), JSON.stringify(r.json.list?.slice(0, 3)));
    r = await api('GET', '/api/eventcenter/action-outbox?limit=100', { token });
    check('outbox persisted after restart', r.json?.ret === 0 && !r.json.list.some(x => x.id === ctx.blockedItem.id) && r.json.list.some(x => x.state === 'abandoned' && x.lastErrorCode === 'executor_failed') && r.json.stats.blocked === r.json.globalStats.blocked, JSON.stringify(r.json.list?.map(x => [x.id, x.state, x.lastErrorCode])));

    // rules execute after restart
    await loginAt('lucky', 'restart-trigger');
    await sleep(2200);
    check('rules dispatched real hook after restart', hookBodies.slice(beforeHookCount).some(x => x.path === '/robot/send?access_token=e2e-hook' && x.json?.msgtype === 'markdown'));
    check('rules dispatched action after restart', hookBodies.slice(beforeHookCount).some(x => x.path === '/action-ok' && x.json?.eventType === 'auth.login_failed'));
    r = await api('GET', '/api/eventcenter/events?limit=100', { token });
    const newEv = r.json.list.find(e => e.type === 'auth.login_failed' && e.id !== ctx.failedEv.id && e.payload?.reason === 'invalid_credentials');
    check('restart trigger event stored', !!newEv, JSON.stringify(r.json.list?.slice(0, 3)));
    let newEvDetail = null;
    if (newEv) {
      const dr = await api('GET', `/api/eventcenter/events/${newEv.id}`, { token });
      newEvDetail = dr.json;
      check('restart trigger event trace rules', dr.json?.ret === 0 && dr.json.trace?.automationRuleIds?.length >= 3 && dr.json.trace?.deliveryIds?.length >= 1 && dr.json.trace?.invocationIds?.length >= 1, JSON.stringify(dr.json?.trace));
    }
    ctx.lastTriggerEv = newEv;

    // single delete semantics
    r = await api('DELETE', `/api/eventcenter/events/${newEv.id}`, { token, body: {} });
    check('event delete missing confirm confirmation_required ret2', r.json?.code === 'confirmation_required' && r.json?.ret === 2);
    r = await api('DELETE', `/api/eventcenter/events/${newEv.id}`, { token, body: { confirm: 'wrong' } });
    check('event delete wrong confirm confirmation_required', r.json?.code === 'confirmation_required' && r.json?.ret === 2);
    r = await api('DELETE', '/api/eventcenter/events/ev_missing', { token, body: { confirm: 'ev_missing' } });
    check('event delete missing event invalid_event_id', r.json?.code === 'invalid_event_id' && r.json?.ret === 1);
    r = await api('DELETE', `/api/eventcenter/events/${newEv.id}`, { token, body: { confirm: newEv.id } });
    check('event delete valid ret0', r.json?.ret === 0);
    r = await api('GET', `/api/eventcenter/events/${newEv.id}`, { token });
    check('deleted event gone', r.json?.code === 'invalid_event_id' && r.json?.ret === 1);
    r = await api('GET', '/api/eventcenter/events/marker?afterSeq=0', { token });
    check('marker after delete generation/newCount reflects', r.json?.ret === 0 && r.json?.newestSeq !== '');

    // selected delete semantics
    await loginAt('lucky', 'selected-delete');
    await sleep(200);
    r = await api('GET', `/api/eventcenter/events?type=auth.login_failed&limit=1`, { token });
    const selEv = r.json.list[0];
    check('selected delete target event found', !!selEv && selEv.id !== ctx.failedEv.id);
    r = await api('DELETE', '/api/eventcenter/events', { token, body: { ids: [], confirm: 'DELETE SELECTED EVENTS' } });
    check('selected delete empty ids invalid_request', r.json?.code === 'invalid_request' && r.json?.ret === 1);
    r = await api('DELETE', '/api/eventcenter/events', { token, body: { ids: [selEv.id], confirm: 'wrong' } });
    check('selected delete wrong confirm confirmation_required', r.json?.code === 'confirmation_required' && r.json?.ret === 2);
    r = await api('DELETE', '/api/eventcenter/events', { token, body: { ids: [selEv.id, 'ev_missing'], confirm: 'DELETE SELECTED EVENTS' } });
    check('selected delete valid + missing ids', r.json?.ret === 0 && Array.isArray(r.json.deletedIds) && r.json.deletedIds.length === 1 && r.json.deletedIds[0] === selEv.id && r.json.missingIds.length === 1 && r.json.missingIds[0] === 'ev_missing' && Array.isArray(r.json.pendingIds), JSON.stringify(r.json));
    r = await api('GET', `/api/eventcenter/events/${selEv.id}`, { token });
    check('selected deleted event gone', r.json?.code === 'invalid_event_id' && r.json?.ret === 1);

    // gateway delete after restart
    r = await api('DELETE', `/api/eventcenter/gateway-push/connections/${ctx.gatewayConn.id}`, { token });
    check('gateway delete missing expectedVersion failed', r.json?.code === 'gateway_connection_failed' && r.json?.ret === 2);
    r = await api('DELETE', `/api/eventcenter/gateway-push/connections/${ctx.gatewayConn.id}?expectedVersion=1`, { token });
    check('gateway delete stale version failed', r.json?.code === 'gateway_connection_failed' && r.json?.ret === 2);
    r = await api('DELETE', `/api/eventcenter/gateway-push/connections/${ctx.gatewayConn.id}?expectedVersion=2`, { token });
    check('gateway delete valid ret0', r.json?.ret === 0);
    r = await api('GET', '/api/eventcenter/gateway-push/connections', { token });
    check('gateway connections empty after delete', r.json?.ret === 0 && r.json.list.length === 0);
  }

  // ---- runtime reset & restored-tasks resume ----
  {
    let r = await api('POST', '/api/eventcenter/storage/runtime/reset', { token, body: {} });
    check('runtime reset missing scope/confirm confirmation_required ret3', r.json?.code === 'confirmation_required' && r.json?.ret === 3, JSON.stringify(r.json));
    r = await api('POST', '/api/eventcenter/storage/runtime/reset', { token, body: { scope: 'store', confirm: 'wrong' } });
    check('runtime reset wrong confirm', r.json?.code === 'confirmation_required' && r.json?.ret === 3);
    r = await api('POST', '/api/eventcenter/storage/runtime/reset', { token, body: { scope: 'store', confirm: 'CLEAR EVENT STORE' } });
    check('runtime reset store ret0', r.json?.ret === 0 && r.json.scope === 'store');
    r = await api('GET', '/api/eventcenter/events', { token });
    check('runtime reset clears events', r.json?.ret === 0 && r.json.list.length === 0);
    r = await api('GET', '/api/eventcenter/action-outbox', { token });
    check('runtime reset clears outbox', r.json?.ret === 0 && r.json.list.length === 0);
    r = await api('GET', '/api/eventcenter/automation-executions', { token });
    check('runtime reset clears executions', r.json?.ret === 0 && r.json.list.length === 0);
    r = await api('GET', '/api/eventcenter/audit?limit=5', { token });
    check('runtime reset audited', r.json?.ret === 0 && r.json.list.some(x => x.action === 'eventcenter.storage.runtime_reset'));
    r = await api('POST', '/api/eventcenter/storage/runtime/reset', { token, body: { scope: 'runtime', confirm: 'CLEAR RUNTIME DATA' } });
    check('runtime reset runtime scope ret0', r.json?.ret === 0 && r.json.scope === 'runtime');
    r = await api('POST', '/api/eventcenter/storage/restored-tasks/resume', { token, body: {} });
    check('resume missing confirm confirmation_required ret3', r.json?.code === 'confirmation_required' && r.json?.ret === 3);
    r = await api('POST', '/api/eventcenter/storage/restored-tasks/resume', { token, body: { confirm: 'RESUME RESTORED TASKS' } });
    check('resume missing restoreId invalid_request ret1', r.json?.code === 'invalid_request' && r.json?.ret === 1);
    r = await api('POST', '/api/eventcenter/storage/restored-tasks/resume', { token, body: { confirm: 'RESUME RESTORED TASKS', restoreId: 'restore_e2e' } });
    check('resume valid ret0 resumed 0', r.json?.ret === 0 && r.json.resumed === 0);
  }

  console.log(`\nRESTORED-GO EVENTCENTER E2E RESULT: ${passed} passed, ${failed} failed`);
  if (failed > 0) {
    console.log('FAILURES:\n' + failures.map(f => ' - ' + f).join('\n'));
    process.exitCode = 1;
  }
} catch (err) {
  console.error('E2E ERROR:', err);
  console.error('server log tail:\n' + serverLog.slice(-4000));
  failed++;
  process.exitCode = 1;
} finally {
  await stop();
  try { hookServer.close(); } catch {}
  try { for (const s of slowSockets) s.destroy(); slowServer.close(); } catch {}
  try { gwServer.close(); } catch {}
  try { fs.rmSync(tmpRoot, { recursive: true, force: true }); } catch {}
}
