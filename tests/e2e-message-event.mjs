// T8 acceptance E2E: message channels + EventCenter (Rust lucky-rs).
// Covers official API surfaces, real HTTP delivery, event ingestion/automation,
// validation errors, pagination, hot reload and restart persistence.
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';

const ROOT = path.resolve(import.meta.dirname, '..');
const BIN = process.env.LUCKY_BIN || path.join(ROOT, 'target/release/lucky-rs');
const PORT = Number(process.env.E2E_PORT || 19481);
const BASE = `http://127.0.0.1:${PORT}`;
const PASSWORD = 'e2e-message-event-pass';
const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'lucky-t8-e2e-'));
const dataDir = path.join(tmpRoot, 'data');
let proc = null, serverLog = '', token = '';
let passed = 0, failed = 0;
const failures = [];
const sleep = (ms) => new Promise(r => setTimeout(r, ms));
function check(name, cond, extra = '') {
  if (cond) { passed++; console.log(`  ok  ${name}`); }
  else { failed++; failures.push(`${name}${extra ? ': ' + extra : ''}`); console.log(`FAIL  ${name}${extra ? ': ' + extra : ''}`); }
}

// ---- local mock receivers ----
let hooks = [];
let hookFail = false;
const hookServer = http.createServer((req, res) => {
  let body = '';
  req.on('data', c => body += c);
  req.on('end', () => {
    let json = null; try { json = JSON.parse(body); } catch {}
    hooks.push({ path: req.url, method: req.method, headers: req.headers, body, json });
    if (hookFail) {
      res.writeHead(500, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ errcode: 500, errmsg: 'mock failure' }));
      return;
    }
    if (req.url.startsWith('/fail')) {
      res.writeHead(500, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ errcode: 500, errmsg: 'mock failure' }));
      return;
    }
    if (req.url.startsWith('/robot/send')) {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ errcode: 0, errmsg: 'ok' }));
      return;
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true, errcode: 0 }));
  });
});
await new Promise(r => hookServer.listen(0, '127.0.0.1', r));
const HOOK_PORT = hookServer.address().port;
const HOOK_URL = `http://127.0.0.1:${HOOK_PORT}/robot/send?access_token=e2e-token`;
const HOOK_FAIL_URL = `http://127.0.0.1:${HOOK_PORT}/fail?access_token=e2e-token`;

const slowSockets = new Set();
const slowServer = http.createServer((_req, _res) => {});
slowServer.on('connection', s => { slowSockets.add(s); s.on('close', () => slowSockets.delete(s)); });
await new Promise(r => slowServer.listen(0, '127.0.0.1', r));
const SLOW_URL = `http://127.0.0.1:${slowServer.address().port}/slow`;

const gwRequests = [];
const gwServer = http.createServer((req, res) => {
  let body = '';
  req.on('data', c => body += c);
  req.on('end', () => {
    gwRequests.push({ method: req.method, url: req.url, headers: req.headers, body });
    res.writeHead(200, { 'Content-Type': 'application/json' });
    if (req.url === '/gw/v1/push/capabilities') {
      res.end(JSON.stringify({ protocolVersion: 1, instanceId: 'inst_e2e', routeId: 'route_e2e', queueEpoch: 'epoch_e2e' }));
    } else if (req.url === '/gw/v1/push/channels') {
      res.end(JSON.stringify({ channels: [{ channelId: 'c1', name: 'Channel One' }] }));
    } else if (req.url.startsWith('/gw/v1/push/channels/c1/formats')) {
      res.end(JSON.stringify({ formats: [{ format: 'markdown' }, { format: 'text' }] }));
    } else if (req.url.startsWith('/gw/v1/push/receipts/')) {
      res.end(JSON.stringify({ receiptId: 'r1', state: 'succeeded' }));
    } else {
      res.end(JSON.stringify({ ok: true }));
    }
  });
});
await new Promise(r => gwServer.listen(0, '127.0.0.1', r));
const GW_URL = `http://127.0.0.1:${gwServer.address().port}/gw`;

// ---- server helpers ----
function startServer() {
  proc = spawn(BIN, [], {
    cwd: ROOT,
    env: {
      ...process.env,
      LUCKY_LISTEN: `127.0.0.1:${PORT}`,
      LUCKY_TLS: '0',
      LUCKY_DATA_DIR: dataDir,
      LUCKY_WEB_DIR: path.join(ROOT, 'web'),
      LUCKY_ADMIN_PASSWORD: PASSWORD,
      RUST_LOG: 'warn',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  proc.stdout.on('data', d => serverLog += d.toString());
  proc.stderr.on('data', d => serverLog += d.toString());
}
async function stopServer() {
  if (!proc) return;
  const p = proc; proc = null;
  const timer = setTimeout(() => { try { p.kill('SIGKILL'); } catch {} }, 1500);
  try { p.kill('SIGTERM'); } catch {}
  await new Promise(r => { if (p.exitCode !== null || p.signalCode) return r(); p.once('exit', r); setTimeout(r, 1200); });
  clearTimeout(timer);
}
async function waitPort(timeout = 30000) {
  const start = Date.now();
  while (Date.now() - start < timeout) {
    try {
      const r = await fetch(BASE + '/api/info');
      if (r.status) return true;
    } catch {}
    await sleep(100);
  }
  return false;
}
async function api(method, p, { body, headers = {}, token: tk = token, rawBody } = {}) {
  const h = { ...headers };
  if (tk) h['Lucky-Admin-Token'] = tk;
  let b;
  if (rawBody !== undefined) { h['Content-Type'] = h['Content-Type'] || 'application/json'; b = rawBody; }
  else if (body !== undefined) { h['Content-Type'] = h['Content-Type'] || 'application/json'; b = JSON.stringify(body); }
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
  const r = await fetch(BASE + '/api/login', {
    method: 'POST', headers: { 'Content-Type': 'application/json', 'Lucky-Login-Session': sess },
    body: JSON.stringify({ challengeId: c.challengeId, cipherText: ct }),
  });
  return await r.json();
}
async function login() {
  const j = await loginAt('lucky', PASSWORD);
  if (j.ret !== 0) throw new Error('login failed: ' + JSON.stringify(j));
  return j.token;
}
const nativePreviewInput = (extra = {}) => ({
  channelType: 'dingtalk', eventType: 'auth.login_succeeded', profileId: 'markdown', locale: 'zh-CN',
  planDraft: { id: '', name: 'E2E Draft', version: 0, channelType: 'dingtalk', schemaVersion: 2, deliveryLocale: 'zh-CN', preferredFormats: { default: 'markdown', events: {} }, variants: [] },
  previewMode: 'delivery', sampleId: 'standard', sourcePreset: 'local', instanceName: 'LuckyE2E',
  ...extra,
});
const idemHex = () => crypto.randomBytes(16).toString('hex');

let dingChannel = null, smtpChannel = null, telegramChannel = null, importedChannel = null;
let persistPlan = null, standardSample = null, oidcSample = null, emptySample = null, trialDeliveryId = null;
let okAction = null, failAction = null, slowAction = null;
let okRule = null, failRule = null, slowRule = null, failedEv = null, succEv = null, manualDeliveryId = null;
let blockedItem = null, execOk = null, gatewayConn = null;

try {
  startServer();
  check('server starts and listens', await waitPort(), serverLog.slice(-1000));
  check('unauth message channels rejected', (await api('GET', '/api/message-channels/channels', { token: '' })).json?.ret === -1);
  check('unauth eventcenter rejected', (await api('GET', '/api/eventcenter/config', { token: '' })).json?.ret === -1);
  token = await login();
  check('login returns token', typeof token === 'string' && token.length > 20);

  // ---- message channel static endpoints / parity shapes ----
  {
    let r = await api('GET', '/api/message-channels/channels');
    check('channels initially empty', r.json?.ret === 0 && Array.isArray(r.json.list) && r.json.list.length === 0);
    r = await api('GET', '/api/message-channels/types');
    check('channel types 12', r.json?.ret === 0 && r.json.list.length === 12);
    const ding = r.json.list.find(x => x.type === 'dingtalk');
    check('dingtalk type schema', ding && ding.configSchema?.some(f => f.name === 'webhookUrl' && f.type === 'secret') && ding.defaults?.attemptTimeout > 0);
    r = await api('GET', '/api/message-channels/native-templates/catalog');
    check('catalog 73 events + commandReplies', r.json?.ret === 0 && r.json.events.length >= 70 && Array.isArray(r.json.commandReplies) && r.json.functions?.includes('label') && r.json.limits?.executionSteps > 0);
    r = await api('GET', '/api/message-channels/native-templates/effective?channelType=dingtalk&eventType=auth.login_succeeded&profileId=markdown&locale=zh-CN');
    check('native effective default template', r.json?.ret === 0 && r.json.custom === false && r.json.template?.engine === 'go-template-v1' && r.json.template.version === 11 && r.json.template.fields?.body);
    r = await api('POST', '/api/message-channels/native-templates/preview', { body: nativePreviewInput() });
    check('native preview renders default template', r.json?.ret === 0 && r.json.custom === false && r.json.styleOnly === true && r.json.rendered?.body?.includes('LuckyE2E') && r.json.sample?.payload?.account === 'sample-user');
    r = await api('POST', '/api/message-channels/native-templates/preview', { body: nativePreviewInput({ previewMode: 'plan' }) });
    check('native preview rejects invalid previewMode', r.json?.ret === 1 && r.json?.code === 'invalid_request');
    r = await api('POST', '/api/message-channels/native-templates/preview', { body: nativePreviewInput({ testTarget: { channelInstanceId: 'x' } }) });
    check('shared preview rejects testTarget', r.json?.ret === 1 && r.json?.code === 'invalid_request');
    r = await api('POST', '/api/message-channels/native-templates/diagnostics', { body: { channelType: 'dingtalk', eventType: 'auth.login_succeeded', profileId: 'markdown', locale: 'zh-CN', fields: { title: '{{.display.title}}', body: '{{if}}' } } });
    check('native diagnostics reports syntax issue', r.json?.ret === 0 && r.json.truncated === false && r.json.issues?.some(i => i.field === 'body' && i.code === 'syntax'));
    r = await api('POST', '/api/message-channels/native-templates/diagnostics', { body: { channelType: 'dingtalk', eventType: 'auth.login_succeeded', profileId: 'markdown', locale: 'zh-CN', fields: { title: 'ok' }, extra: true } });
    check('native diagnostics strict input', r.json?.ret === 1 && r.json?.code === 'invalid_request');
    r = await api('POST', '/api/message-channels/native-templates/preview', { body: nativePreviewInput({ planDraft: { ...nativePreviewInput().planDraft, variants: [{ eventType: 'auth.login_succeeded', profileId: 'markdown', locale: 'zh-CN', engine: 'go-template-v1', fields: { title: 'Custom {{.display.title}}', body: 'Custom body {{.account}}' } }] } }) });
    check('native preview custom variant override', r.json?.ret === 0 && r.json.custom === true && r.json.styleOnly === false && r.json.rendered?.body === 'Custom body sample-user');
    r = await api('GET', '/api/message-channels/native-templates/command-reply');
    check('command-reply unavailable default', r.json?.ret === 1 && r.json?.code === 'command_reply_unavailable');
    r = await api('GET', '/api/message-channels/queue/waiting');
    check('queue waiting page shape', r.json?.ret === 0 && r.json.page && Array.isArray(r.json.page.rows) && r.json.page.rows.length === 0 && Array.isArray(r.json.page.channels));
    r = await api('GET', '/api/message-channels/message-plans');
    check('message plans initially empty', r.json?.ret === 0 && Array.isArray(r.json.list) && r.json.list.length === 0);
  }

  // ---- queue storage / settings / network defaults ----
  {
    let r = await api('GET', '/api/message-channels/queue-storage');
    check('queue-storage memory defaults', r.json?.ret === 0 && r.json.mode === 'memory' && r.json.capacity?.limitBytes === 4194304 && r.json.capacity?.state === 'ready' && r.json.settings?.maxPending === 1000 && r.json.protectedCapacity?.Count === 8 && r.json.writable === true);
    r = await api('PUT', '/api/message-channels/queue-storage', { body: { includeQueueInBackup: true } });
    check('queue-storage partial backup update', r.json?.ret === 0 && r.json.includeQueueInBackup === true && r.json.mode === 'memory');
    r = await api('PUT', '/api/message-channels/queue-storage', { body: { mode: 'persistent', includeQueueInBackup: true } });
    check('queue-storage persistent switch', r.json?.ret === 0 && r.json.mode === 'persistent' && r.json.writable === true);
    check('queue storage dir created', fs.existsSync(path.join(dataDir, 'messagechannels-gateway-queue')));
    r = await api('PUT', '/api/message-channels/queue-storage', { body: {} });
    check('queue-storage empty body invalid', r.json?.ret === 1 && r.json?.code === 'invalid_request');
    r = await api('PUT', '/api/message-channels/queue-settings', { body: {} });
    check('queue-settings missing keys invalid', r.json?.ret === 1 && r.json?.code === 'invalid_request');
    const cur = (await api('GET', '/api/message-channels/queue-storage')).json;
    r = await api('PUT', '/api/message-channels/queue-settings', { body: { ...cur.settings, maxPending: 0 } });
    check('queue-settings low maxPending invalid', r.json?.ret === 1 && r.json?.code === 'invalid_request');
    r = await api('PUT', '/api/message-channels/queue-settings', { body: { ...cur.settings, maxPending: 1200, maxPrincipalPending: 300, completedSeconds: 172800 } });
    check('queue-settings updates values', r.json?.ret === 0 && r.json.settings.maxPending === 1200 && r.json.settings.completedSeconds === 172800);
    r = await api('GET', '/api/message-channels/queue-storage');
    check('queue settings persisted in storage shape', r.json?.settings?.maxPending === 1200 && r.json.capacity?.limitBytes === 4194304);
    r = await api('POST', '/api/message-channels/queue-storage/cleanup', { body: {} });
    check('queue cleanup requires confirmation', r.json?.ret === 1 && r.json?.code === 'queue_cleanup_confirmation_required');
    r = await api('POST', '/api/message-channels/queue-storage/cleanup', { body: { confirmed: true } });
    check('queue cleanup confirmed ret0', r.json?.ret === 0 && r.json.deleted === 0 && typeof r.json.freedBytes === 'number');

    r = await api('GET', '/api/message-channels/network-defaults');
    const rev = r.json?.settings?.revision;
    check('network-defaults direct default', r.json?.ret === 0 && rev?.startsWith('delivery-network-v1-') && r.json.settings.networkPolicy?.transportNetwork === 'tcp' && r.json.settings.networkPolicy?.proxyMode === 'direct' && r.json.settings.proxySecret?.secretConfigured === false && r.json.settings.inheritedChannelCount === 0);
    r = await api('PUT', '/api/message-channels/network-defaults', { body: { expectedRevision: rev, networkPolicy: { transportNetwork: 'tcp4', proxyMode: 'direct' } } });
    const rev2 = r.json?.settings?.revision;
    check('network-defaults tcp4 revision changes', r.json?.ret === 0 && rev2?.startsWith('delivery-network-v1-') && rev2 !== rev && r.json.settings.networkPolicy.transportNetwork === 'tcp4');
    r = await api('PUT', '/api/message-channels/network-defaults', { body: { expectedRevision: rev, networkPolicy: { transportNetwork: 'tcp', proxyMode: 'direct' } } });
    check('network-defaults stale conflict', r.json?.ret === 1 && r.json?.code === 'network_defaults_revision_conflict');
    r = await api('PUT', '/api/message-channels/network-defaults', { body: { expectedRevision: rev2, networkPolicy: { transportNetwork: 'nope', proxyMode: 'direct' } } });
    check('network-defaults invalid policy rejected', r.json?.ret === 1 && r.json?.code === 'network_defaults_invalid');
    r = await api('PUT', '/api/message-channels/network-defaults', { body: { expectedRevision: rev2, networkPolicy: { transportNetwork: 'tcp', proxyMode: 'custom', proxyType: 'http', proxyAddr: 'http://127.0.0.1:8888' }, proxySecret: { action: 'replace', value: 'proxy-pass' } } });
    check('network-defaults custom proxy secret', r.json?.ret === 0 && r.json.settings.networkPolicy.proxyMode === 'custom' && r.json.settings.proxySecret.secretConfigured === true);
    const rev3 = r.json.settings.revision;
    r = await api('PUT', '/api/message-channels/network-defaults', { body: { expectedRevision: rev3, networkPolicy: { transportNetwork: 'tcp', proxyMode: 'direct' }, proxySecret: { action: 'clear' } } });
    check('network-defaults restore direct clears secret', r.json?.ret === 0 && r.json.settings.networkPolicy.proxyMode === 'direct' && r.json.settings.proxySecret.secretConfigured === false);
  }

  // ---- channel CRUD, validation, hot reload, real delivery ----
  {
    let r = await api('POST', '/api/message-channels/channels', { body: { name: 'Bad', type: 'dingtalk', enabled: true, config: { webhookUrl: HOOK_URL, messageType: 'markdown' }, secrets: {} } });
    check('channel rejects secret in config', r.json?.ret === 1 && r.json?.code === 'invalid_channel' && r.json?.args?.detail?.includes('must be supplied through protected channel secrets'));
    r = await api('POST', '/api/message-channels/channels', { body: { name: 'Bad', type: 'dingtalk', enabled: true, config: { messageType: 'markdown' }, secrets: {} } });
    check('channel requires protected secret', r.json?.ret === 1 && r.json?.code === 'invalid_channel' && r.json?.args?.detail === 'webhookUrl is required');
    r = await api('POST', '/api/message-channels/channels', { body: { name: 'Bad', type: 'dingtalk', enabled: true, config: { messageType: 'markdown' }, secrets: { webhookUrl: { action: 'replace', value: 'http://127.0.0.1/x' } } } });
    check('dingtalk webhook requires access_token', r.json?.ret === 1 && r.json?.code === 'invalid_channel' && r.json?.args?.detail?.includes('access_token'));
    r = await api('POST', '/api/message-channels/channels', { body: { name: 'Bad', type: 'nope', enabled: true, config: {}, secrets: {} } });
    check('unknown channel type rejected', r.json?.ret === 1 && r.json?.code === 'invalid_channel');
    r = await api('POST', '/api/message-channels/channels', { body: { name: 'Bad', type: 'dingtalk', enabled: true, config: { messageType: 'markdown' }, secrets: { webhookUrl: { action: 'replace', value: HOOK_URL } }, networkPolicy: { proxyMode: 'bogus' } } });
    check('invalid network policy rejected', r.json?.ret === 1 && r.json?.code === 'invalid_channel');
    r = await api('POST', '/api/message-channels/channels', { body: { name: 'Bad', type: 'dingtalk', enabled: true, config: { messageType: 'markdown' }, secrets: { webhookUrl: { action: 'replace', value: HOOK_URL } }, networkPolicy: { proxyMode: 'custom', proxyType: 'http', proxyAddr: 'not-a-url' } } });
    check('invalid custom proxy address rejected', r.json?.ret === 1 && r.json?.code === 'invalid_channel');

    r = await api('POST', '/api/message-channels/channels', { body: { name: 'Ding One', type: 'dingtalk', enabled: true, config: { messageType: 'markdown', atMobiles: ['13800000000'], atAll: false }, secrets: { webhookUrl: { action: 'replace', value: HOOK_URL }, signingSecret: { action: 'replace', value: 'sign-secret' } }, networkPolicy: { proxyMode: 'inherit' }, deliveryPolicy: {}, messageLocale: 'zh-CN' } });
    dingChannel = r.json?.channel;
    check('create dingtalk channel shape', r.json?.ret === 0 && /^channel_[0-9a-f]{16}$/.test(dingChannel?.id) && dingChannel.version === 1 && dingChannel.recipientRevision === 0 && dingChannel.secrets?.webhookUrl?.secretConfigured === true && dingChannel.secrets.webhookUrl.mask === '********' && dingChannel.secrets.webhookUrl.version === 1 && dingChannel.secrets.signingSecret?.version === 1 && dingChannel.config.webhookUrl === undefined && dingChannel.resolvedNetwork?.inherited === true && dingChannel.deliveryPolicy?.attemptTimeout === 30000000000);
    r = await api('POST', '/api/message-channels/channels', { body: { name: 'Ding One', type: 'dingtalk', enabled: false, config: { messageType: 'markdown', atMobiles: [], atAll: false }, secrets: { webhookUrl: { action: 'replace', value: HOOK_URL } }, networkPolicy: { proxyMode: 'inherit' }, deliveryPolicy: {}, messageLocale: 'zh-CN' } });
    const dupChannel = r.json?.channel;
    check('duplicate name auto-renames', r.json?.ret === 0 && dupChannel?.name === 'Ding One 2');
    r = await api('GET', `/api/message-channels/channels/${dingChannel.id}/credentials?version=${dingChannel.version}`);
    check('credentials reveal secrets at current version', r.json?.ret === 0 && r.json.credentials?.webhookUrl === HOOK_URL && r.json.credentials?.signingSecret === 'sign-secret');
    r = await api('GET', `/api/message-channels/channels/${dingChannel.id}/credentials?version=999`);
    check('credentials stale version conflict', r.json?.ret === 1 && r.json?.code === 'channel_version_conflict');
    r = await api('GET', '/api/message-channels/channels/channel_nope/credentials');
    check('credentials missing invalid_request', r.json?.ret === 1 && r.json?.code === 'invalid_request');
    r = await api('GET', `/api/message-channels/channels/${dingChannel.id}`);
    check('get single channel shape', r.json?.ret === 0 && r.json.channel?.id === dingChannel.id);

    r = await api('PUT', `/api/message-channels/channels/${dingChannel.id}`, { body: { id: dingChannel.id, name: 'Ding One Updated', type: 'dingtalk', enabled: true, config: dingChannel.config, secrets: { webhookUrl: { action: 'keep' }, signingSecret: { action: 'replace', value: 'sign-secret-2' } }, networkPolicy: dingChannel.networkPolicy, deliveryPolicy: dingChannel.deliveryPolicy, messageLocale: 'zh-CN', version: dingChannel.version } });
    dingChannel = r.json?.channel;
    check('channel update bumps version and rotates secret', r.json?.ret === 0 && dingChannel.version === 2 && dingChannel.name === 'Ding One Updated' && dingChannel.secrets.webhookUrl.version === 1 && dingChannel.secrets.signingSecret.version === 2);
    r = await api('PUT', `/api/message-channels/channels/${dingChannel.id}`, { body: { id: dingChannel.id, name: 'Stale', type: 'dingtalk', enabled: true, config: dingChannel.config, secrets: { webhookUrl: { action: 'keep' } }, networkPolicy: dingChannel.networkPolicy, deliveryPolicy: dingChannel.deliveryPolicy, messageLocale: 'zh-CN', version: 1 } });
    check('channel update stale conflict', r.json?.ret === 1 && r.json?.code === 'channel_version_conflict' && r.json?.messageKey === 'eventcenter.deliveryChannels.errors.channel_version_conflict');
    r = await api('GET', `/api/message-channels/channels/${dingChannel.id}/credentials?version=${dingChannel.version}`);
    check('rotated secret visible in credentials', r.json?.credentials?.signingSecret === 'sign-secret-2' && r.json?.credentials?.webhookUrl === HOOK_URL);

    // real channel test + hot reload
    hooks = [];
    r = await api('POST', `/api/message-channels/channels/${dingChannel.id}/test`);
    await sleep(50);
    check('channel test real webhook succeeds', r.json?.ret === 0 && r.json.result?.success === true && typeof r.json.result.duration === 'number' && r.json.result.networkDiagnostics?.target === `http://127.0.0.1:${HOOK_PORT}/[redacted]` && r.json.result.networkDiagnostics?.proxy === 'direct' && r.json.result.networkDiagnostics?.tlsVerification === 'enabled');
    check('channel test dingtalk signed payload', hooks.length === 1 && hooks[0].path.includes('/robot/send') && hooks[0].path.includes('timestamp=') && hooks[0].path.includes('sign=') && hooks[0].json?.msgtype === 'markdown' && hooks[0].json?.markdown?.text && hooks[0].json?.at?.atMobiles?.[0] === '13800000000' && hooks[0].json?.at?.isAtAll === false);
    check('channel test message title/body', hooks[0]?.json?.markdown?.title === 'Lucky 通道测试' && hooks[0]?.json?.markdown?.text?.includes('这是一条来自 Lucky 的测试消息。'));
    r = await api('POST', '/api/message-channels/types/dingtalk/test', { body: { type: 'dingtalk', config: { messageType: 'markdown', atMobiles: [], atAll: false }, secrets: { webhookUrl: { action: 'replace', value: HOOK_URL } }, networkPolicy: { proxyMode: 'inherit' }, deliveryPolicy: {}, messageLocale: 'zh-CN' } });
    await sleep(50);
    check('type test dingtalk real webhook', r.json?.ret === 0 && r.json?.result?.success === true && hooks.length === 2);
    r = await api('POST', '/api/message-channels/channels/channel_nope/test');
    check('channel test missing error', r.json?.ret === 1 && r.json?.code === 'channel_test_failed');

    // hot reload: update webhook URL then test
    const newPath = `/robot/send?access_token=hotreload`;
    const hotUrl = `http://127.0.0.1:${HOOK_PORT}${newPath}`;
    r = await api('PUT', `/api/message-channels/channels/${dingChannel.id}`, { body: { id: dingChannel.id, name: dingChannel.name, type: 'dingtalk', enabled: true, config: dingChannel.config, secrets: { webhookUrl: { action: 'replace', value: hotUrl }, signingSecret: { action: 'keep' } }, networkPolicy: dingChannel.networkPolicy, deliveryPolicy: dingChannel.deliveryPolicy, messageLocale: 'zh-CN', version: dingChannel.version } });
    dingChannel = r.json?.channel;
    check('hot reload secret update bumps version', r.json?.ret === 0 && dingChannel.secrets.webhookUrl.version === 2);
    hooks = [];
    r = await api('POST', `/api/message-channels/channels/${dingChannel.id}/test`);
    await sleep(50);
    check('hot reload new webhook target used', r.json?.result?.success === true && hooks.length === 1 && hooks[0].path.includes('access_token=hotreload'));
    r = await api('PUT', `/api/message-channels/channels/${dingChannel.id}`, { body: { id: dingChannel.id, name: dingChannel.name, type: 'dingtalk', enabled: true, config: dingChannel.config, secrets: { webhookUrl: { action: 'replace', value: HOOK_URL }, signingSecret: { action: 'keep' } }, networkPolicy: dingChannel.networkPolicy, deliveryPolicy: dingChannel.deliveryPolicy, messageLocale: 'zh-CN', version: dingChannel.version } });
    dingChannel = r.json?.channel;

    // native preview testTarget + messaging native trial/test
    r = await api('POST', '/api/messaging/native-templates/preview', { body: { ...nativePreviewInput(), testTarget: { channelInstanceId: dingChannel.id, recipientKey: '' } } });
    check('messaging preview returns renderToken', r.json?.ret === 0 && typeof r.json?.renderToken === 'string' && r.json.renderToken.length === 32 && r.json.target?.channelInstanceId === dingChannel.id);
    const rtok = r.json.renderToken;
    hooks = [];
    r = await api('POST', '/api/messaging/native-templates/test', { body: { renderToken: rtok, idempotencyKey: idemHex() } });
    await sleep(60);
    check('messaging native test dispatches', r.json?.ret === 0 && r.json?.accepted === true && hooks.length === 1);

    // trial success + idempotency + error path
    hooks = [];
    const idem1 = idemHex();
    r = await api('POST', '/api/message-channels/native-templates/trial', { headers: { 'Idempotency-Key': idem1 }, body: { channelId: dingChannel.id, receiptOnly: false, input: { ...nativePreviewInput(), instanceName: 'LuckyTrial' } } });
    await sleep(60);
    trialDeliveryId = r.json?.receipt?.deliveryId;
    check('native trial accepted ret0', r.json?.ret === 0 && r.json?.accepted === true && r.json?.errorKind === '' && trialDeliveryId?.startsWith('delivery_'));
    check('native trial delivered rendered event', hooks.length === 1 && hooks[0].json?.markdown?.title === '管理后台 · GitHub · 登录成功' && hooks[0].json?.markdown?.text?.includes('LuckyTrial') && hooks[0].json?.markdown?.text?.includes('登录成功'));
    r = await api('POST', '/api/message-channels/native-templates/trial', { headers: { 'Idempotency-Key': idem1 }, body: { channelId: dingChannel.id, receiptOnly: false, input: { ...nativePreviewInput(), instanceName: 'LuckyTrial' } } });
    await sleep(40);
    check('native trial idempotent replay no resend', r.json?.ret === 0 && r.json?.accepted === true && r.json?.receipt?.deliveryId === trialDeliveryId && hooks.length === 1);
    r = await api('POST', '/api/message-channels/native-templates/trial', { headers: { 'Idempotency-Key': idem1 }, body: { channelId: dingChannel.id, receiptOnly: true, input: { ...nativePreviewInput(), instanceName: 'LuckyTrial' } } });
    check('native trial receiptOnly existing', r.json?.ret === 0 && r.json.accepted === true && r.json.receipt?.deliveryId?.startsWith('delivery_'));
    r = await api('POST', '/api/message-channels/native-templates/trial', { headers: { 'Idempotency-Key': idemHex() }, body: { channelId: dingChannel.id, receiptOnly: true, input: nativePreviewInput() } });
    check('native trial receiptOnly missing', r.json?.ret === 1 && r.json?.code === 'trial_receipt_unavailable');
    r = await api('POST', '/api/message-channels/native-templates/trial', { headers: { 'Idempotency-Key': 'bad' }, body: { channelId: dingChannel.id, receiptOnly: false, input: nativePreviewInput() } });
    check('native trial invalid idempotency key', r.json?.ret === 1 && r.json?.code === 'invalid_request');
    // failure path
    r = await api('PUT', `/api/message-channels/channels/${dingChannel.id}`, { body: { id: dingChannel.id, name: dingChannel.name, type: 'dingtalk', enabled: true, config: dingChannel.config, secrets: { webhookUrl: { action: 'replace', value: HOOK_FAIL_URL }, signingSecret: { action: 'keep' } }, networkPolicy: dingChannel.networkPolicy, deliveryPolicy: dingChannel.deliveryPolicy, messageLocale: 'zh-CN', version: dingChannel.version } });
    dingChannel = r.json?.channel;
    const idemFail = idemHex();
    r = await api('POST', '/api/message-channels/native-templates/trial', { headers: { 'Idempotency-Key': idemFail }, body: { channelId: dingChannel.id, receiptOnly: false, input: nativePreviewInput() } });
    check('native trial failure recorded', r.json?.ret === 1 && r.json?.code === 'delivery_failed' && r.json?.errorKind === 'http_status' && r.json?.receipt?.state === 'failed');
    r = await api('POST', '/api/message-channels/native-templates/trial', { headers: { 'Idempotency-Key': idemFail }, body: { channelId: dingChannel.id, receiptOnly: true, input: nativePreviewInput() } });
    const failReplay = r.json;
    r = await api('POST', '/api/message-channels/native-templates/trial', { headers: { 'Idempotency-Key': idemFail }, body: { channelId: dingChannel.id, receiptOnly: false, input: nativePreviewInput() } });
    check('native trial failed receipt replay held', failReplay?.ret === 0 && failReplay?.accepted === false && failReplay?.errorKind === 'http_status' && failReplay?.receipt?.state === 'failed' && r.json?.ret === 0 && r.json?.accepted === false && r.json?.receipt?.deliveryId === failReplay?.receipt?.deliveryId);
    // restore good URL
    r = await api('PUT', `/api/message-channels/channels/${dingChannel.id}`, { body: { id: dingChannel.id, name: dingChannel.name, type: 'dingtalk', enabled: true, config: dingChannel.config, secrets: { webhookUrl: { action: 'replace', value: HOOK_URL }, signingSecret: { action: 'keep' } }, networkPolicy: dingChannel.networkPolicy, deliveryPolicy: dingChannel.deliveryPolicy, messageLocale: 'zh-CN', version: dingChannel.version } });
    dingChannel = r.json?.channel;
    check('restore good webhook secret version 5', r.json?.ret === 0 && dingChannel.secrets.webhookUrl.version === 5);
  }

  // ---- event templates / SMTP recipients / templates / telegram bindings & command replies ----
  {
    let r = await api('GET', `/api/message-channels/channels/${dingChannel.id}/event-templates`);
    check('event templates initial revision 0', r.json?.ret === 0 && r.json.templates?.revision === 0 && Array.isArray(r.json.templates.variants) && r.json.templates.variants.length === 0);
    const variants = [{ eventType: 'auth.login_succeeded', profileId: 'markdown', locale: 'zh-CN', engine: 'go-template-v1', fields: { title: 'T {{.display.title}}', body: 'B {{.account}}' } }];
    r = await api('PUT', `/api/message-channels/channels/${dingChannel.id}/event-templates`, { body: { expectedRevision: 0, variants } });
    check('event templates PUT revision 1', r.json?.ret === 0 && r.json.templates?.revision === 1 && r.json.templates.variants?.[0]?.fields?.body === 'B {{.account}}');
    r = await api('PUT', `/api/message-channels/channels/${dingChannel.id}/event-templates`, { body: { expectedRevision: 0, variants } });
    check('event templates stale conflict', r.json?.ret === 1 && r.json?.code === 'channel_template_changed');
    r = await api('PUT', `/api/message-channels/channels/${dingChannel.id}/event-templates`, { body: { expectedRevision: 1, variants: [] } });
    check('event templates clear revision 2', r.json?.ret === 0 && r.json.templates?.revision === 2 && r.json.templates.variants.length === 0);

    r = await api('POST', '/api/message-channels/channels', { body: { name: 'Email E2E', type: 'smtp', enabled: false, config: { host: '127.0.0.1', port: 2525, tlsMode: 'none', username: '', from: 'sender@example.com' }, secrets: {}, networkPolicy: { proxyMode: 'inherit' }, deliveryPolicy: {}, messageLocale: 'zh-CN' } });
    smtpChannel = r.json?.channel;
    check('create smtp channel defaults', r.json?.ret === 0 && smtpChannel?.type === 'smtp' && smtpChannel.deliveryPolicy?.maxConcurrency === 1 && smtpChannel.deliveryPolicy?.minimumInterval === 1000000000 && Object.keys(smtpChannel.secrets || {}).length === 0);
    r = await api('GET', `/api/message-channels/channels/${smtpChannel.id}/recipients`);
    check('recipients empty list null', r.json?.ret === 0 && r.json?.list === null && r.json?.recipientRevision === 0);
    r = await api('POST', `/api/message-channels/channels/${smtpChannel.id}/recipients`, { body: { version: smtpChannel.version, recipient: { name: 'Rec A', email: { to: 'a@b.c' } } } });
    smtpChannel = r.json?.channel;
    const recA = smtpChannel?.recipients?.[0];
    check('recipient add shape', r.json?.ret === 0 && smtpChannel.recipientRevision === 1 && smtpChannel.version === 2 && recA?.key?.length === 32 && recA.name === 'Rec A' && recA.email?.to === 'a@b.c' && recA.locale === 'zh-CN');
    r = await api('POST', `/api/message-channels/channels/${smtpChannel.id}/recipients`, { body: { version: smtpChannel.version, recipient: { name: 'Rec Bad', email: { to: 'bad@b.c', cc: '' } } } });
    check('recipient rejects empty cc', r.json?.ret === 1 && r.json?.code === 'invalid_recipient');
    r = await api('POST', `/api/message-channels/channels/${smtpChannel.id}/recipients`, { body: { version: smtpChannel.version, recipient: { name: 'Rec A', email: { to: 'dup@b.c' } } } });
    check('recipient duplicate name rejected', r.json?.ret === 1 && r.json?.code === 'invalid_recipient');
    r = await api('POST', `/api/message-channels/channels/${smtpChannel.id}/recipients`, { body: { version: 1, recipient: { name: 'Stale', email: { to: 'stale@b.c' } } } });
    check('recipient add stale version conflict', r.json?.ret === 1 && r.json?.code === 'channel_version_conflict');
    r = await api('PUT', `/api/message-channels/channels/${smtpChannel.id}/recipients/${recA.key}`, { body: { name: 'Stale Rec', email: { to: 'a@b.c' }, expectedRevision: 0 } });
    check('recipient update stale revision conflict', r.json?.ret === 1 && r.json?.code === 'recipient_catalog_changed');
    r = await api('PUT', `/api/message-channels/channels/${smtpChannel.id}/recipients/${recA.key}`, { body: { name: 'Rec A Renamed', email: { to: 'a@b.c' }, expectedRevision: 1 } });
    smtpChannel = r.json?.channel;
    check('recipient update success', r.json?.ret === 0 && smtpChannel.recipientRevision === 2 && smtpChannel.recipients[0].name === 'Rec A Renamed' && smtpChannel.recipients[0].key === recA.key);
    r = await api('GET', `/api/message-channels/channels/${smtpChannel.id}/recipients/${recA.key}/references`);
    check('recipient references empty', r.json?.ret === 0 && Array.isArray(r.json?.references) && r.json.references.length === 0);

    r = await api('GET', `/api/message-channels/channels/${smtpChannel.id}/recipient-templates`);
    check('recipient-templates GET shape', r.json?.ret === 0 && r.json.channel?.channelType === 'smtp' && r.json.channel?.defaultProfile === 'email' && r.json.channel?.profiles?.[0]?.id === 'email' && r.json.deliveryProfileId === 'email' && Array.isArray(r.json.commonVariables) && r.json.events?.length >= 70);
    r = await api('GET', `/api/message-channels/channels/${smtpChannel.id}/recipient-templates/default?eventType=auth.login_succeeded&profileId=email&locale=zh-CN`);
    check('recipient-templates default email template', r.json?.ret === 0 && r.json.template?.engine === 'go-template-v1' && r.json.template.version === 11 && r.json.template.fields?.subject && r.json.template.fields?.text && r.json.template.fields?.html?.includes('doctype'));
    r = await api('GET', `/api/message-channels/channels/${smtpChannel.id}/recipient-templates/default?profileId=email&locale=zh-CN`);
    check('recipient-templates default missing event invalid', r.json?.ret === 1 && r.json?.code === 'recipient_template_invalid');
    r = await api('POST', `/api/message-channels/channels/${smtpChannel.id}/recipient-templates/preview`, { body: { eventType: 'auth.login_succeeded', profileId: 'email', locale: 'zh-CN', fields: { subject: 'Hi {{.display.title}}' }, instanceName: 'LuckyE2E', sampleId: 'standard' } });
    check('recipient-templates preview requires all fields', r.json?.ret === 1 && r.json?.code === 'recipient_template_invalid' && r.json?.args?.detail === 'native variant must contain all fields');
    r = await api('POST', `/api/message-channels/channels/${smtpChannel.id}/recipient-templates/preview`, { body: { eventType: 'auth.login_succeeded', profileId: 'email', locale: 'zh-CN', fields: { subject: 'Hi {{.display.title}}', text: 'Text {{.account}} {{.message.source.instanceName}}', html: '<b>{{.display.title}}</b>' }, sourcePreset: 'local', instanceName: 'LuckyMail', sampleId: 'standard' } });
    check('recipient-templates preview renders fields', r.json?.ret === 0 && r.json.fields?.subject?.startsWith('Hi 管理后台') && r.json.fields?.text === 'Text sample-user LuckyMail' && r.json.fields?.html?.includes('<b>'));
    r = await api('POST', `/api/message-channels/channels/${smtpChannel.id}/recipient-templates/import`, { body: { format: 'lucky.messaging.template', version: 1, channelType: 'dingtalk', variants: [] } });
    check('recipient-templates import channel mismatch', r.json?.ret === 1 && r.json?.code === 'recipient_template_import_channel_mismatch');
    r = await api('POST', `/api/message-channels/channels/${smtpChannel.id}/recipient-templates/import`, { body: { hello: 'world' } });
    check('recipient-templates import invalid', r.json?.ret === 1 && r.json?.code === 'recipient_template_import_invalid');
    r = await api('POST', `/api/message-channels/channels/${smtpChannel.id}/recipient-templates/import`, { body: { format: 'lucky.messaging.template', version: 1, channelType: 'smtp', variants: [{ eventType: 'auth.login_succeeded', profileId: 'email', locale: 'zh-CN', engine: 'go-template-v1', fields: { subject: 'S {{.display.title}}', text: 'T {{.account}}', html: '<p>{{.display.title}}</p>' } }] } });
    check('recipient-templates import valid items', r.json?.ret === 0 && r.json.items?.length === 1 && r.json.items[0].status === 'new');
    r = await api('DELETE', `/api/message-channels/channels/${smtpChannel.id}/recipients/${recA.key}?expectedRevision=2`);
    smtpChannel = r.json?.channel;
    check('recipient delete success', r.json?.ret === 0 && smtpChannel.recipientRevision === 3 && smtpChannel.version === 4 && (!smtpChannel.recipients || smtpChannel.recipients.length === 0));

    r = await api('POST', '/api/message-channels/channels', { body: { name: 'Tg E2E', type: 'telegram', enabled: false, config: { parseMode: 'HTML', disableLinkPreview: true, apiBase: 'https://api.telegram.org' }, secrets: { botToken: { action: 'replace', value: '123456:TESTTOKEN' } }, networkPolicy: { proxyMode: 'inherit' }, deliveryPolicy: {}, messageLocale: 'zh-CN' } });
    telegramChannel = r.json?.channel;
    check('create telegram channel', r.json?.ret === 0 && telegramChannel?.type === 'telegram' && telegramChannel.deliveryPolicy?.minimumInterval === 0);
    r = await api('POST', `/api/message-channels/channels/${telegramChannel.id}/recipient-binding`, { body: { version: telegramChannel.version, scope: 'direct', name: 'Telegram Target' } });
    const binding = r.json?.binding;
    check('recipient binding create pending', r.json?.ret === 0 && binding?.id?.startsWith('binding_') && binding.status === 'pending' && /^[0-9]{6}$/.test(binding.code));
    r = await api('GET', `/api/message-channels/channels/${telegramChannel.id}/recipient-binding/${binding.id}`);
    check('recipient binding GET', r.json?.ret === 0 && r.json.binding?.id === binding.id && r.json.binding.status === 'pending');
    r = await api('POST', `/api/message-channels/channels/${telegramChannel.id}/recipient-binding/${binding.id}/verify`, { body: { verifyCode: binding.code === '000000' ? '111111' : '000000' } });
    check('recipient binding wrong code rejected', r.json?.ret === 1 && r.json?.code === 'recipient_binding_verify_failed');
    r = await api('POST', `/api/message-channels/channels/${telegramChannel.id}/recipient-binding/${binding.id}/verify`, { body: { verifyCode: binding.code } });
    check('recipient binding verify success', r.json?.ret === 0 && r.json.binding?.status === 'completed');
    r = await api('POST', `/api/message-channels/channels/${dingChannel.id}/recipient-binding`, { body: { version: dingChannel.version, scope: 'direct', name: 'No Connector' } });
    check('recipient binding unsupported channel', r.json?.ret === 1 && r.json?.code === 'recipient_binding_unavailable');

    r = await api('GET', `/api/message-channels/channels/${telegramChannel.id}/command-replies`);
    check('command replies GET telegram', r.json?.ret === 0 && Array.isArray(r.json.commands) && r.json.commands.length > 10 && r.json.settings?.revision === 0 && r.json.settings.locale === 'zh-CN');
    r = await api('PUT', `/api/message-channels/channels/${telegramChannel.id}/command-replies`, { body: { expectedRevision: 0, overrides: { 'lucky.module.cron.list': '{{.message.source.instanceName}}' } } });
    check('command replies PUT revision 1', r.json?.ret === 0 && r.json.settings?.revision === 1 && r.json.settings.overrides?.['lucky.module.cron.list'] === '{{.message.source.instanceName}}');
    r = await api('PUT', `/api/message-channels/channels/${telegramChannel.id}/command-replies`, { body: { expectedRevision: 0, overrides: {} } });
    check('command replies stale conflict', r.json?.ret === 1 && r.json?.code === 'channel_command_replies_changed');
    r = await api('GET', `/api/message-channels/channels/${dingChannel.id}/command-replies`);
    check('command replies unsupported channel', r.json?.ret === 1 && r.json?.code === 'command_reply_unavailable');
    r = await api('GET', '/api/message-channels/native-templates/command-reply?channelType=telegram&action=lucky.module.cron.list&locale=zh-CN&scenario=standard');
    check('native command-reply GET shape', r.json?.ret === 0 && r.json.sample?.message?.source && r.json.sample?.result && typeof r.json.source === 'string' && Array.isArray(r.json.variables));
    r = await api('POST', '/api/message-channels/native-templates/command-reply/preview', { body: { action: 'lucky.module.cron.list', channelType: 'telegram', locale: 'zh-CN', source: '{{.message.source.instanceName}}', sample: { message: { source: { instanceName: 'LuckyProbe' } }, result: {} } } });
    check('native command-reply preview renders', r.json?.ret === 0 && r.json?.text === 'LuckyProbe');
    r = await api('GET', '/api/message-channels/native-templates/command-reply?channelType=dingtalk&action=lucky.module.cron.list&locale=zh-CN&scenario=standard');
    check('native command-reply unsupported channel', r.json?.ret === 1 && r.json?.code === 'command_reply_unavailable');
  }

  // ---- message plans ----
  {
    const body = { id: '', name: 'E2E Plan', version: 0, channelType: 'dingtalk', schemaVersion: 2, deliveryLocale: 'zh-CN', preferredFormats: { default: 'markdown', events: {} }, variants: [], commandReplies: {} };
    let r = await api('POST', '/api/message-channels/message-plans', { body: { ...body, impactVersion: '', expectedVersion: 0 } });
    let plan = r.json?.plan;
    check('message plan create shape', r.json?.ret === 0 && /^plan_[0-9a-f]{16}$/.test(plan?.id) && plan.version === 1 && plan.preferredFormats?.default === 'markdown' && Array.isArray(plan.variants));
    r = await api('POST', '/api/message-channels/message-plans', { body: { ...body, impactVersion: '', expectedVersion: 0 } });
    check('message plan duplicate name invalid', r.json?.ret === 1 && r.json?.code === 'native_template_invalid');
    r = await api('GET', '/api/message-channels/message-plans');
    check('message plans list summary', r.json?.ret === 0 && r.json.list.some(p => p.id === plan.id && p.eventCount === 0 && Array.isArray(p.references) && Array.isArray(p.channels)));
    r = await api('GET', `/api/message-channels/message-plans/${plan.id}`);
    check('message plan get shape', r.json?.ret === 0 && r.json.plan?.id === plan.id && r.json.configurationError === '');
    r = await api('GET', '/api/message-channels/message-plans/plan_nope');
    check('message plan missing unavailable', r.json?.ret === 1 && r.json?.code === 'message_plan_unavailable');
    r = await api('POST', `/api/message-channels/message-plans/${plan.id}/impact`, { body: { plan: { ...plan, commandReplies: {} }, expectedVersion: plan.version } });
    const impactVersion = r.json?.impact?.version;
    check('message plan impact shape', r.json?.ret === 0 && /^[0-9a-f]{64}$/.test(impactVersion || '') && r.json.impact.planVersion === 1 && Array.isArray(r.json.impact.changedVariants) && r.json.impact.formatChanged === false && r.json.impact.localeChanged === false);
    r = await api('PUT', `/api/message-channels/message-plans/${plan.id}`, { body: { name: 'E2E Plan Updated', channelType: 'dingtalk', schemaVersion: 2, deliveryLocale: 'zh-CN', preferredFormats: plan.preferredFormats, variants: [{ eventType: 'auth.login_succeeded', profileId: 'markdown', locale: 'zh-CN', engine: 'go-template-v1', fields: { title: 'Plan {{.display.title}}', body: 'Plan body' } }], commandReplies: {}, impactVersion, expectedVersion: plan.version } });
    plan = r.json?.plan;
    check('message plan update version 2', r.json?.ret === 0 && plan.version === 2 && plan.name === 'E2E Plan Updated' && plan.variants.length === 1);
    r = await api('PUT', `/api/message-channels/message-plans/${plan.id}`, { body: { name: 'Stale Plan', channelType: 'dingtalk', schemaVersion: 2, deliveryLocale: 'zh-CN', preferredFormats: plan.preferredFormats, variants: plan.variants, commandReplies: {}, impactVersion, expectedVersion: 1 } });
    check('message plan stale version conflict', r.json?.ret === 1 && r.json?.code === 'message_plan_conflict');
    r = await api('POST', '/api/message-channels/message-plans', { body: { name: 'Persist Plan', channelType: 'dingtalk', schemaVersion: 2, deliveryLocale: 'zh-CN', preferredFormats: { default: 'markdown' }, variants: [], commandReplies: {}, expectedVersion: 0 } });
    persistPlan = r.json?.plan;
    check('persist plan create', r.json?.ret === 0 && persistPlan?.id?.startsWith('plan_'));
    r = await api('DELETE', `/api/message-channels/message-plans/${plan.id}`, { body: { expectedVersion: 2 } });
    check('message plan delete success', r.json?.ret === 0 && Object.keys(r.json).length === 1);
    r = await api('DELETE', `/api/message-channels/message-plans/${plan.id}`, { body: { expectedVersion: 2 } });
    check('message plan delete missing conflict', r.json?.ret === 1 && r.json?.code === 'message_plan_conflict');
  }

  // ---- order / bulk / export / import / delete ----
  {
    let r = await api('GET', '/api/message-channels/channels');
    const list = r.json?.list || [];
    check('channels list 4', list.length === 4 && list.some(c => c.id === dingChannel.id) && list.some(c => c.id === smtpChannel.id) && list.some(c => c.id === telegramChannel.id));
    const ids = list.map(c => c.id);
    r = await api('PUT', '/api/message-channels/channels/order', { body: { ids: [ids[2], ids[0], ids[3], ids[1]] } });
    check('channels order full reorder', r.json?.ret === 0 && r.json.list?.[0]?.id === ids[2] && r.json.list?.[1]?.id === ids[0]);
    r = await api('PUT', '/api/message-channels/channels/order', { body: { ids: [ids[0]] } });
    check('channels order subset invalid', r.json?.ret === 1 && r.json?.code === 'invalid_channel_order');
    const tgBefore = telegramChannel;
    r = await api('PUT', '/api/message-channels/channels/bulk', { body: { ids: [telegramChannel.id], expectedVersions: { [telegramChannel.id]: telegramChannel.version }, enabled: true, networkPolicy: { transportNetwork: 'tcp', proxyMode: 'direct' } } });
    telegramChannel = r.json?.list?.[0];
    check('channels bulk update enables and sets network', r.json?.ret === 0 && telegramChannel?.enabled === true && telegramChannel?.version === tgBefore.version + 1 && telegramChannel?.networkPolicy?.proxyMode === 'direct');
    r = await api('PUT', '/api/message-channels/channels/bulk', { body: { ids: [telegramChannel.id], expectedVersions: { [telegramChannel.id]: 1 }, enabled: false } });
    check('channels bulk stale version conflict', r.json?.ret === 1 && r.json?.code === 'channel_version_conflict');
    r = await api('PUT', '/api/message-channels/channels/bulk', { body: { ids: ['channel_missing'], enabled: true } });
    check('channels bulk unknown channel invalid', r.json?.ret === 1 && r.json?.code === 'invalid_bulk_update');

    r = await api('GET', '/api/message-channels/channels/export');
    const doc = r.json?.document;
    check('channels export document shape', r.json?.ret === 0 && doc?.format === 'lucky.messaging.channels' && doc.version === 1 && typeof doc.exportedAt === 'string' && doc.channels?.length === 4 && doc.channels.some(c => c.id === dingChannel.id && c.requiredSetup?.includes('webhookUrl') && c.secrets === undefined));
    const exportedDing = doc.channels.find(c => c.id === dingChannel.id);
    const importDoc = { format: 'lucky.messaging.channels', version: 1, exportedAt: new Date().toISOString(), channels: [{ ...exportedDing, name: 'Imported Ding', enabled: true }] };
    r = await api('POST', '/api/message-channels/channels/import/preview', { body: { document: importDoc, conflictStrategy: 'skip' } });
    check('import preview skip existing', r.json?.ret === 0 && r.json.valid === true && r.json.skipCount === 1 && r.json.createCount === 0 && r.json.items?.[0]?.action === 'skip' && r.json.items[0].reason === 'channel_id_exists' && r.json.items[0].setupRequired?.includes('webhookUrl') && r.json.items[0].enabledAfterImport === false);
    r = await api('POST', '/api/message-channels/channels/import/preview', { body: { document: importDoc, conflictStrategy: 'rename' } });
    const prevRename = r.json;
    check('import preview rename existing', r.json?.ret === 0 && r.json.createCount === 1 && r.json.items?.[0]?.action === 'create' && r.json.items?.[0]?.targetId === dingChannel.id + '-2' && r.json.items?.[0]?.targetName === 'Imported Ding (2)');
    r = await api('POST', '/api/message-channels/channels/import', { body: { document: importDoc, conflictStrategy: 'rename', confirmed: true, previewHash: 'deadbeef' } });
    check('import execute stale preview hash rejected', r.json?.ret === 1 && r.json?.code === 'channel_import_preview_stale');
    r = await api('POST', '/api/message-channels/channels/import', { body: { document: importDoc, conflictStrategy: 'rename', confirmed: false, previewHash: prevRename?.previewHash } });
    check('import execute requires confirmation', r.json?.ret === 1 && r.json?.code === 'channel_import_confirmation_required');
    r = await api('POST', '/api/message-channels/channels/import', { body: { document: importDoc, conflictStrategy: 'rename', confirmed: true, previewHash: prevRename?.previewHash } });
    importedChannel = r.json?.list?.find(c => c.id === dingChannel.id + '-2');
    check('import execute rename creates channel', r.json?.ret === 0 && r.json.created === 1 && r.json.list?.length === 5 && importedChannel?.name === 'Imported Ding (2)' && importedChannel.enabled === false && importedChannel.setupRequired?.includes('webhookUrl'));
    const newDoc = { format: 'lucky.messaging.channels', version: 1, exportedAt: new Date().toISOString(), channels: [{ name: 'Imported Plain', type: 'telegram', enabled: true, config: { parseMode: 'HTML', disableLinkPreview: true, apiBase: 'https://api.telegram.org' }, networkPolicy: { proxyMode: 'inherit' }, deliveryPolicy: {}, messageLocale: 'zh-CN' }] };
    r = await api('POST', '/api/message-channels/channels/import/preview', { body: { document: newDoc, conflictStrategy: 'overwrite' } });
    const prevNew = r.json;
    check('import preview new channel requires setup', r.json?.ret === 0 && r.json.createCount === 1 && r.json.items?.[0]?.action === 'create' && r.json.items[0].setupRequired?.includes('botToken') && r.json.items[0].enabledAfterImport === false);
    r = await api('POST', '/api/message-channels/channels/import', { body: { document: newDoc, conflictStrategy: 'overwrite', confirmed: true, previewHash: prevNew?.previewHash } });
    check('import execute new channel', r.json?.ret === 0 && r.json.created === 1 && r.json.list?.length === 6 && r.json.list.some(c => c.name === 'Imported Plain' && c.enabled === false));
    const owDoc = { format: 'lucky.messaging.channels', version: 1, exportedAt: new Date().toISOString(), channels: [{ ...exportedDing, name: 'Overwritten Ding', enabled: true }] };
    r = await api('POST', '/api/message-channels/channels/import/preview', { body: { document: owDoc, conflictStrategy: 'overwrite' } });
    const prevOw = r.json;
    check('import preview overwrite existing', r.json?.ret === 0 && r.json.updateCount === 1 && r.json.items?.[0]?.action === 'update' && r.json.items[0].targetId === dingChannel.id);
    r = await api('POST', '/api/message-channels/channels/import', { body: { document: owDoc, conflictStrategy: 'overwrite', confirmed: true, previewHash: prevOw?.previewHash } });
    const overwritten = r.json?.list?.find(c => c.id === dingChannel.id);
    check('import overwrite preserves protected secret', r.json?.ret === 0 && r.json.updated === 1 && overwritten?.name === 'Overwritten Ding' && overwritten?.secrets?.webhookUrl?.secretConfigured === true);
    dingChannel = overwritten;
    r = await api('DELETE', `/api/message-channels/channels/${importedChannel.id}?disposition=cancel&expectedVersion=${importedChannel.version}`);
    check('channel delete success', r.json?.ret === 0 && Object.keys(r.json).length === 1);
    r = await api('DELETE', `/api/message-channels/channels/${importedChannel.id}?disposition=cancel&expectedVersion=${importedChannel.version}`);
    check('channel delete missing conflict', r.json?.ret === 1 && r.json?.code === 'channel_version_conflict' && r.json?.messageKey === 'eventcenter.deliveryChannels.errors.channel_delete_conflict');
  }

  // ---- messaging misc + delivery lookup ----
  {
    let r = await api('GET', '/api/messaging/health');
    check('messaging health shape', r.json?.ret === 0 && r.json.ok === true && Array.isArray(r.json.channels) && r.json.channels.length >= 5 && Array.isArray(r.json.connectors));
    r = await api('GET', '/api/messaging/capabilities');
    check('messaging capabilities shape', r.json?.ret === 0 && r.json.capabilities?.channels === true && r.json.capabilities?.deliveryPush === true);
    r = await api('GET', '/api/messaging/conversations');
    check('messaging conversations empty', r.json?.ret === 0 && Array.isArray(r.json.list) && r.json.list.length === 0);
    r = await api('GET', '/api/messaging/deliveries/delivery_missing');
    check('messaging delivery missing unavailable', r.json?.ret === 1 && r.json?.code === 'delivery_unavailable');
  }

  // ---- EventCenter static catalogs / initial state ----
  {
    let r = await api('GET', '/api/eventcenter/event-specs');
    check('event-specs 44', r.json?.ret === 0 && r.json.list?.length === 44);
    const authSpec = r.json.list.find(x => x.type === 'auth.login_failed');
    const hostSpec = r.json.list.find(x => x.type === 'host.cpu_high');
    const ddnsSpec = r.json.list.find(x => x.type === 'ddns.address_changed');
    check('event-spec auth fields', authSpec && authSpec.source === 'auth' && authSpec.defaultSeverity === 'warning' && authSpec.variables?.length > 0);
    check('event-spec host example', hostSpec && hostSpec.source === 'host' && hostSpec.examplePayloads?.default);
    check('event-spec ddns automationObjectKind', ddnsSpec && ddnsSpec.automationObjectKind === 'ddnsTask');
    r = await api('GET', '/api/eventcenter/detector-specs');
    check('detector-specs 11', r.json?.ret === 0 && r.json.list?.length === 11 && r.json.list.some(x => x.id === 'host.cpu' && x.eventTypes?.includes('host.cpu_high')));
    r = await api('GET', '/api/eventcenter/actions/types');
    check('action types 2', r.json?.ret === 0 && r.json.list?.length === 2 && r.json.list.some(x => x.id === 'http') && r.json.list.some(x => x.id === 'script') && r.json.list.every(x => x.inputSchema?.type === 'object' && Array.isArray(x.permissions)));
    r = await api('GET', '/api/eventcenter/actions/editor/catalog');
    check('editor catalog 73 events', r.json?.ret === 0 && r.json.events?.length === 73 && r.json.commonVariables?.length > 0 && r.json.platform === 'linux' && r.json.timeZone === 'Asia/Shanghai');
    r = await api('GET', '/api/eventcenter/module-actions/definitions');
    check('module action definitions 16', r.json?.ret === 0 && r.json.list?.length === 16 && r.json.list.every(x => x.definition?.id?.startsWith('lucky.module.')));
    r = await api('GET', '/api/eventcenter/module-actions/module-targets');
    check('module targets keys', r.json?.ret === 0 && Array.isArray(r.json.availableModules) && Array.isArray(r.json.groups) && Array.isArray(r.json.list) && Array.isArray(r.json.unavailableModules));

    r = await api('GET', '/api/eventcenter/config');
    check('event config default shape', r.json?.ret === 0 && r.json.config?.master?.enabled === false && r.json.config?.master?.intakeCapacity === 256 && r.json.config?.storageMode === 'memory' && r.json.config?.maxIntakeCapacity === 4096 && r.json.config?.revision?.startsWith('event-settings-v1-'));
    check('event config retention defaults', r.json.config?.retention?.events?.maxCount === 10000 && r.json.config.retention.events.maxAge === 2592000000000000 && r.json.config.retention.incidents.maxCount === 2000 && r.json.config.retention.maxEventLogicalBytes === 67108864);
    r = await api('GET', '/api/eventcenter/overview');
    check('overview initial disabled state', r.json?.ret === 0 && r.json.enabled === false && r.json.running === false && r.json.setup?.enabledProcessorCount === 1 && r.json.setup?.enabledAutomationRuleCount === 0 && r.json.setup?.notificationStepCount === 0 && r.json.setup?.actionStepCount === 0);
    check('overview capabilities disabled actions', r.json?.capabilities?.automationActions?.state === 'disabled' && r.json?.capabilities?.automationActions?.reasonCode === 'module_disabled' && r.json?.capabilities?.notificationDelivery?.state === 'ready');
    r = await api('GET', '/api/eventcenter/health');
    check('health initial not running', r.json?.ret === 0 && r.json.running === false && r.json.ingressObservationDrops === '0' && r.json.intake?.activeWorkers === '0' && typeof r.json.intake?.accepted === 'string');
    r = await api('GET', '/api/eventcenter/storage/status');
    check('storage status memory default', r.json?.ret === 0 && r.json.storage?.mode === 'memory' && r.json.storage?.path === undefined && r.json.storage?.capacity?.limitBytes === 4194304 && r.json.storage?.capacity?.usedBytes === 482 && r.json.storage?.eventCount === '0');
    check('runtime storage shape', r.json.runtimeStorage?.state === 'ready' && r.json.runtimeStorage?.encrypted === false && r.json.runtimeStorage?.canReset === false);
    r = await api('GET', '/api/eventcenter/processors');
    check('processors 44 default modes', r.json?.ret === 0 && r.json.list?.length === 44 && r.json.revision?.startsWith('processors-v2-') && r.json.list.find(x => x.eventType === 'auth.login_failed')?.mode === 'disabled' && r.json.list.find(x => x.eventType === 'ingress.safe_entry_probe')?.mode === 'record');
    r = await api('GET', '/api/eventcenter/events');
    check('events initially empty with cursor', r.json?.ret === 0 && r.json.list?.length === 0 && r.json.cursor?.generation?.startsWith('ev_') === false && typeof r.json.cursor?.watermark === 'string' && r.json.cursor.watermark === '0' && r.json.nextBeforeSeq === '');
    r = await api('GET', '/api/eventcenter/automation-rules');
    check('automation rules initial empty', r.json?.ret === 0 && Array.isArray(r.json.list) && r.json.list.length === 0 && r.json.timeZone === 'Asia/Shanghai');
    r = await api('GET', '/api/eventcenter/automation-objects');
    check('automation objects missing type invalid_request', r.json?.ret === 1 && r.json?.code === 'invalid_request' && r.json?.messageKey === 'eventcenter.errors.invalid_request');
    r = await api('GET', '/api/eventcenter/action-outbox');
    check('action outbox initial empty stats', r.json?.ret === 0 && r.json.list?.length === 0 && r.json.globalStats?.blocked === 0 && r.json.stats?.abandoned === 0 && r.json.ruleIssues === null && r.json.intent === null);
    r = await api('GET', '/api/eventcenter/incidents');
    check('incidents initial empty', r.json?.ret === 0 && Array.isArray(r.json.list) && r.json.list.length === 0 && r.json.nextBeforeSeq === '');
    r = await api('GET', '/api/eventcenter/onboarding');
    check('onboarding initial unacked', r.json?.ret === 0 && r.json.onboarding?.quickStartVersion === 1 && r.json.onboarding?.quickStartAcknowledgedVersion === 0);
    r = await api('GET', '/api/eventcenter/audit');
    check('audit initial empty', r.json?.ret === 0 && Array.isArray(r.json.list) && r.json.list.length === 0);
    r = await api('GET', '/api/eventcenter/host-detectors');
    check('host detectors memory stats', r.json?.ret === 0 && r.json.memory?.total > 0 && r.json.memory?.used > 0 && r.json.panelSchedules === undefined);
    r = await api('GET', '/api/eventcenter/host-detectors?panel=1');
    check('host detectors panel schedules', r.json?.ret === 0 && Array.isArray(r.json.panelSchedules));
  }

  // ---- onboarding / config updates / processors ----
  let configSnapshot = null;
  {
    let r = await api('PUT', '/api/eventcenter/onboarding/quick-start', { body: { version: 1 } });
    check('onboarding quick start ack', r.json?.ret === 0 && r.json.onboarding?.quickStartAcknowledgedVersion === 1);
    r = await api('PUT', '/api/eventcenter/onboarding/quick-start', { body: { version: 99 } });
    check('onboarding invalid version rejected', r.json?.code === 'invalid_request' && r.json?.ret === 1);

    configSnapshot = (await api('GET', '/api/eventcenter/config')).json.config;
    const cfgBody = (mut) => {
      const b = { expectedRevision: configSnapshot.revision, master: { ...configSnapshot.master }, retention: JSON.parse(JSON.stringify(configSnapshot.retention)), includeDataInBackup: configSnapshot.includeDataInBackup, instanceName: configSnapshot.instanceName, maxStorageBytes: configSnapshot.maxStorageBytes, maxMemoryBytes: configSnapshot.maxMemoryBytes };
      mut(b); return b;
    };
    r = await api('PUT', '/api/eventcenter/config', { body: cfgBody(b => { b.expectedRevision = 'stale-revision'; }) });
    check('config stale revision invalid_config ret5', r.json?.code === 'invalid_config' && r.json?.ret === 5);
    r = await api('PUT', '/api/eventcenter/config', { body: cfgBody(b => { b.master.intakeCapacity = 0; }) });
    check('config intake 0 rejected', r.json?.code === 'invalid_config' && r.json?.ret === 5);
    r = await api('PUT', '/api/eventcenter/config', { body: cfgBody(b => { b.master.intakeCapacity = 4097; }) });
    check('config intake > max rejected', r.json?.code === 'invalid_config' && r.json?.ret === 5);
    r = await api('PUT', '/api/eventcenter/config', { body: cfgBody(b => { b.master.shutdownTimeout = 0; }) });
    check('config shutdown timeout 0 rejected', r.json?.code === 'invalid_config' && r.json?.ret === 5);
    r = await api('PUT', '/api/eventcenter/config', { body: cfgBody(b => { b.master.shutdownTimeout = 601e9; }) });
    check('config shutdown timeout > 600s rejected', r.json?.code === 'invalid_config' && r.json?.ret === 5);
    r = await api('PUT', '/api/eventcenter/config', { body: cfgBody(b => { b.maxStorageBytes = 1024; }) });
    check('config tiny storage capacity_failed', r.json?.code === 'storage_capacity_failed' && r.json?.ret === 5 && r.json?.msg === '操作失败，请检查配置后重试。');
    r = await api('PUT', '/api/eventcenter/config', { body: cfgBody(b => { b.retention.events.maxCount = -1; }) });
    check('config negative retention rejected', r.json?.code === 'invalid_config' && r.json?.ret === 5);
    const oldRev = configSnapshot.revision;
    r = await api('PUT', '/api/eventcenter/config', { body: cfgBody(b => { b.master = { enabled: true, intakeCapacity: 1024, shutdownTimeout: 5_000_000_000 }; b.includeDataInBackup = true; b.instanceName = 'e2e-node'; b.maxStorageBytes = 16777216; b.maxMemoryBytes = 8388608; }) });
    check('config enable valid ret0', r.json?.ret === 0 && r.json.config?.master?.enabled === true && r.json.config?.instanceName === 'e2e-node' && r.json.config?.master?.intakeCapacity === 1024 && r.json.config?.master?.shutdownTimeout === 5_000_000_000 && r.json.config?.maxStorageBytes === 16777216 && r.json.config?.maxMemoryBytes === 8388608);
    check('config revision changes', r.json?.config?.revision !== oldRev && r.json.config.revision?.startsWith('event-settings-v1-'));
    configSnapshot = r.json.config;
    r = await api('PUT', '/api/eventcenter/config', { body: cfgBody(b => { b.retention.events.maxCount = 0; }) });
    check('config maxCount 0 accepted and omitted', r.json?.ret === 0 && r.json.config && !('maxCount' in r.json.config.retention.events));
    configSnapshot = r.json.config;
    r = await api('PUT', '/api/eventcenter/config', { body: { ...cfgBody(b => { b.retention.events.maxCount = 10000; b.extraUnknown = 'ignored'; }), expectedRevision: configSnapshot.revision } });
    check('config ignores unknown field', r.json?.ret === 0 && r.json.config?.retention?.events?.maxCount === 10000);
    configSnapshot = r.json.config;
    r = await api('GET', '/api/eventcenter/overview');
    check('overview enabled after config', r.json?.enabled === true && r.json?.running === true && r.json?.capabilities?.automationActions?.state === 'ready');
    r = await api('GET', '/api/eventcenter/health');
    check('health running active worker', r.json?.running === true && r.json?.intake?.activeWorkers === '1');

    r = await api('GET', '/api/eventcenter/processors');
    let rev = r.json.revision;
    r = await api('PUT', '/api/eventcenter/processors/auth.login_failed', { body: { expectedRevision: 'stale', mode: 'record' } });
    check('processor stale revision rejected', r.json?.code === 'invalid_processor' && r.json?.ret === 3);
    r = await api('PUT', '/api/eventcenter/processors/auth.login_failed', { body: { expectedRevision: rev, mode: 'bogus' } });
    check('processor invalid mode rejected', r.json?.code === 'invalid_processor' && r.json?.ret === 3);
    r = await api('PUT', '/api/eventcenter/processors/unknown.event', { body: { expectedRevision: rev, mode: 'record' } });
    check('processor unknown event rejected', r.json?.code === 'invalid_processor' && r.json?.ret === 3);
    r = await api('PUT', '/api/eventcenter/processors/auth.login_failed', { body: { expectedRevision: rev, mode: 'record' } });
    check('processor record ret0 revision changes', r.json?.ret === 0 && r.json.revision !== rev && r.json.revision?.startsWith('processors-v2-'));
    rev = r.json.revision;
    r = await api('PUT', '/api/eventcenter/processors/auth.login_failed', { body: { expectedRevision: rev, mode: 'automate' } });
    check('processor automate ret0 revision changes', r.json?.ret === 0 && r.json.revision !== rev);
    rev = r.json.revision;
    r = await api('PUT', '/api/eventcenter/processors/auth.login_succeeded', { body: { expectedRevision: rev, mode: 'record' } });
    check('processor login_succeeded record ret0', r.json?.ret === 0);
    rev = r.json.revision;
    r = await api('PUT', '/api/eventcenter/processors', { body: { expectedRevision: rev, eventTypes: ['host.cpu_high'], mode: 'record', confirmed: false } });
    check('bulk processor requires confirmation', r.json?.code === 'confirmation_required' && r.json?.ret === 2);
    r = await api('PUT', '/api/eventcenter/processors', { body: { expectedRevision: 'stale', eventTypes: ['host.cpu_high'], mode: 'record', confirmed: true } });
    check('bulk processor stale revision ret5', r.json?.code === 'invalid_processor' && r.json?.ret === 5);
    r = await api('PUT', '/api/eventcenter/processors', { body: { expectedRevision: rev, eventTypes: ['host.cpu_high'], mode: 'record', confirmed: true } });
    check('bulk processor update ret0', r.json?.ret === 0 && r.json.revision !== rev);
    rev = r.json.revision;
    r = await api('GET', '/api/eventcenter/processors');
    check('processors persisted modes', r.json.list.find(x => x.eventType === 'auth.login_failed')?.mode === 'automate' && r.json.list.find(x => x.eventType === 'auth.login_succeeded')?.mode === 'record' && r.json.list.find(x => x.eventType === 'host.cpu_high')?.mode === 'record' && r.json.revision === rev);
  }

  // ---- real login ingestion & event API ----
  {
    const bad = await loginAt('lucky', 'wrong-after-enable');
    check('wrong login ret2 triggers failed event', bad.ret === 2);
    const good = await loginAt('lucky', PASSWORD);
    check('correct login ret0 triggers succeeded event', good.ret === 0);
    await sleep(150);
    let r = await api('GET', '/api/eventcenter/events?limit=50');
    check('events list ret0', r.json?.ret === 0 && Array.isArray(r.json.list));
    failedEv = r.json.list.find(e => e.type === 'auth.login_failed');
    succEv = r.json.list.find(e => e.type === 'auth.login_succeeded');
    check('both login events stored', !!failedEv && !!succEv);
    check('failed event envelope', failedEv && failedEv.id.startsWith('ev_') && failedEv.class === 'aggregate' && failedEv.severity === 'warning' && failedEv.source === 'auth' && failedEv.subjectKey === '127.0.0.1:password' && failedEv.payload?.reason === 'invalid_credentials' && failedEv.payload?.sourceIP === '127.0.0.1' && failedEv.payload?.authMethod === 'password' && !failedEv.payload?.account);
    check('failed event localized titles/summaries', failedEv?.titles?.['zh-CN'] === '管理后台 · 密码 · 登录失败' && failedEv?.titles?.['en-US'] === 'Admin console · Password · Sign-in failed' && failedEv?.summaries?.['zh-TW']?.includes('登入失敗') && failedEv?.summaries?.['zh-CN']?.includes('账号或密码错误'));
    check('failed event details labels', failedEv?.details?.['zh-CN']?.some(f => f.name === 'authMethod' && f.label === '认证方式' && f.value === '密码') && failedEv.details['zh-CN'].some(f => f.name === 'reason' && f.value === '账号或密码错误') && failedEv.details['zh-CN'].some(f => f.name === 'sourceIP'));
    check('succeeded event envelope', succEv && succEv.class === 'occurrence' && succEv.subjectKey === '127.0.0.1:password:[redacted]' && /^[0-9a-f]{32}$/.test(succEv.loginGroupKey || ''));
    check('succeeded event title/summary', succEv?.titles?.['zh-CN'] === '管理后台 · 密码 · 登录成功' && succEv?.summaries?.['zh-CN'] === '管理后台 · 密码 · 登录成功 · 账号 lucky · 来源 IP: 127.0.0.1');
    check('succeeded details include account', succEv?.details?.['zh-CN']?.some(f => f.name === 'account' && f.value === 'lucky') && !succEv.details['zh-CN'].some(f => f.name === 'reason'));
    check('events cursor watermark advanced', typeof failedEv?.seq === 'string' && r.json.cursor?.generation && r.json.cursor.watermark !== '0' && r.json.cursor.watermark === succEv?.seq);

    r = await api('GET', `/api/eventcenter/events/${failedEv.id}`);
    check('event detail shape and trace', r.json?.ret === 0 && r.json.event?.id === failedEv.id && r.json.event?.payload?.reason === 'invalid_credentials' && r.json.trace && Array.isArray(r.json.trace.automationRuleIds) && Array.isArray(r.json.trace.deliveryIds) && r.json.event?.trace === undefined);
    r = await api('GET', '/api/eventcenter/events/ev_missing_id');
    check('event detail missing invalid_event_id', r.json?.code === 'invalid_event_id' && r.json?.ret === 1);
    r = await api('GET', `/api/eventcenter/events/${failedEv.id}/action-executions`);
    check('event action executions initially empty', r.json?.ret === 0 && Array.isArray(r.json.list) && r.json.list.length === 0);
    r = await api('GET', '/api/eventcenter/events/marker?afterSeq=0');
    check('events marker afterSeq0', r.json?.ret === 0 && r.json.cursor?.watermark !== '0' && r.json.newCount !== '0' && r.json.newestSeq !== '');
    r = await api('GET', '/api/eventcenter/events/marker?afterSeq=999999');
    check('events marker huge afterSeq empty', r.json?.ret === 0 && r.json.newCount === '0' && r.json.newestSeq === '');
    r = await api('GET', '/api/eventcenter/events/marker?afterSeq=0&type=auth.login_failed');
    check('events marker type filter', r.json?.ret === 0 && r.json.newCount === '1');
    r = await api('GET', '/api/eventcenter/events/marker?afterSeq=0&beforeSeq=1');
    check('events marker invalid extra key', r.json?.code === 'invalid_query' && r.json?.ret === 1);
    r = await api('GET', '/api/eventcenter/events/marker');
    check('events marker missing afterSeq invalid', r.json?.code === 'invalid_query' && r.json?.ret === 1);
    r = await api('GET', '/api/eventcenter/events?type=auth.login_failed');
    check('events filter by type', r.json?.ret === 0 && r.json.list.length === 1 && r.json.list[0].type === 'auth.login_failed');
    r = await api('GET', '/api/eventcenter/events?type=host.cpu_high');
    check('events filter absent type empty', r.json?.ret === 0 && r.json.list.length === 0);
    r = await api('GET', '/api/eventcenter/events?severity=warning');
    check('events filter severity', r.json?.ret === 0 && r.json.list.length === 1 && r.json.list[0].severity === 'warning');
    r = await api('GET', '/api/eventcenter/events?limit=1');
    check('events limit 1 and pagination nextBeforeSeq', r.json?.ret === 0 && r.json.list.length === 1 && r.json.nextBeforeSeq !== '');
    const nextBefore = r.json.nextBeforeSeq;
    r = await api('GET', `/api/eventcenter/events?limit=1&beforeSeq=${nextBefore}`);
    check('events beforeSeq pages older event', r.json?.ret === 0 && r.json.list.length === 1 && r.json.list[0].id !== succEv.id);
    r = await api('GET', '/api/eventcenter/events?limit=0');
    check('events invalid limit', r.json?.code === 'invalid_query' && r.json?.ret === 1);
    r = await api('GET', '/api/eventcenter/events?bogus=1');
    check('events invalid query key', r.json?.code === 'invalid_query' && r.json?.ret === 1);
    r = await api('GET', '/api/eventcenter/overview/recent-events');
    check('overview recent events newest first', r.json?.ret === 0 && r.json.list.length === 2 && r.json.list[0].type === 'auth.login_succeeded' && r.json.list[0].payload === undefined);
    r = await api('GET', '/api/eventcenter/overview');
    check('overview reflects stored events', r.json?.health?.storedEvents !== '0' && r.json?.storage?.eventCount === '2' && r.json?.setup?.enabledProcessorCount >= 3);
    r = await api('GET', '/api/eventcenter/health');
    check('health intake accepted/stored', Number(r.json?.intake?.accepted) >= 2 && r.json.intake?.storedEvents === '2');
    r = await api('GET', '/api/eventcenter/audit?limit=5');
    check('audit list populated', r.json?.ret === 0 && r.json.list.length > 0 && r.json.list[0].id?.startsWith('au_') && typeof r.json.nextBeforeSeq === 'string');
    const auditRec = r.json.list[0];
    check('audit record shape', typeof auditRec.seq === 'string' && auditRec.actor === 'lucky' && typeof auditRec.ip === 'string' && typeof auditRec.userAgent === 'string' && auditRec.actionKey === auditRec.action && typeof auditRec.resourceType === 'string' && auditRec.outcome === 'success');
    r = await api('GET', '/api/eventcenter/audit?action=eventcenter.processor.update');
    check('audit filter action', r.json?.ret === 0 && r.json.list.length >= 2 && r.json.list.every(x => x.action === 'eventcenter.processor.update' && x.resourceType === 'processor'));
    r = await api('GET', '/api/eventcenter/audit?resourceType=processor&outcome=success');
    check('audit filter resource and outcome', r.json?.ret === 0 && r.json.list.length >= 3 && r.json.list.every(x => x.resourceType === 'processor' && x.outcome === 'success'));
    r = await api('GET', '/api/eventcenter/audit?limit=0');
    check('audit invalid limit', r.json?.code === 'invalid_query' && r.json?.ret === 1);
    r = await api('GET', '/api/eventcenter/audit?nope=1');
    check('audit invalid query key', r.json?.code === 'invalid_query' && r.json?.ret === 1);
    r = await api('GET', `/api/eventcenter/audit?limit=2&beforeSeq=${auditRec.seq}`);
    check('audit pagination beforeSeq older records', r.json?.ret === 0 && r.json.list.length >= 1 && r.json.list.every(x => Number(x.seq) < Number(auditRec.seq)));
  }

  // ---- editor samples / test-event preview/send / delivery push ----
  {
    let r = await api('POST', '/api/eventcenter/actions/editor/sample', { body: { eventType: 'auth.login_failed', sampleId: 'standard' } });
    standardSample = r.json?.sample;
    check('editor sample standard', r.json?.ret === 0 && standardSample?.event?.id === 'sample-auth.login_failed-standard' && standardSample.event.payload?.account === 'sample-user' && standardSample.event.payload?.authProvider === 'github' && standardSample.event.class === 'aggregate' && standardSample.event.schemaVersion === 1);
    r = await api('POST', '/api/eventcenter/actions/editor/sample', { body: { eventType: 'auth.login_failed', sampleId: 'oidc' } });
    oidcSample = r.json?.sample;
    check('editor sample oidc', r.json?.ret === 0 && oidcSample?.event?.payload?.authProvider === 'oidc' && oidcSample.event.payload?.authProviderName === 'Company SSO');
    r = await api('POST', '/api/eventcenter/actions/editor/sample', { body: { eventType: 'auth.login_failed', sampleId: 'optional_empty' } });
    emptySample = r.json?.sample;
    check('editor sample optional_empty null fields', r.json?.ret === 0 && emptySample?.event?.payload?.account === null && emptySample.event.payload?.authProvider === null);
    r = await api('POST', '/api/eventcenter/actions/editor/sample', { body: { eventType: 'auth.login_failed', sampleId: 'password' } });
    check('editor sample password', r.json?.ret === 0 && r.json.sample?.event?.payload?.authMethod === 'password' && r.json.sample.event.payload?.authProvider === null);
    r = await api('POST', '/api/eventcenter/actions/editor/sample', { body: { eventType: 'auth.login_failed', sampleId: 'special_text' } });
    check('editor sample special_text', r.json?.ret === 0 && r.json.sample?.event?.payload?.userAgent?.includes('<script>alert(1)</script>'));
    r = await api('POST', '/api/eventcenter/actions/editor/sample', { body: { eventType: 'auth.login_failed', sampleId: 'nope' } });
    check('editor sample invalid id', r.json?.code === 'action_sample_invalid' && r.json?.ret === 1);
    r = await api('POST', '/api/eventcenter/actions/editor/sample', { body: { eventType: 'no.such.type', sampleId: 'standard' } });
    check('editor sample invalid type', r.json?.code === 'action_sample_invalid' && r.json?.ret === 1);
    r = await api('POST', '/api/eventcenter/actions/editor/sample', { body: { eventType: 'ddns.address_changed', sampleId: 'standard' } });
    check('editor sample generic ddns', r.json?.ret === 0 && r.json.sample?.event?.class === 'aggregate' && r.json.sample.event.type === 'ddns.address_changed');

    r = await api('POST', '/api/eventcenter/test-events/preview', { body: { event: { eventType: 'auth.login_failed', payload: standardSample.event.payload }, destinations: [{ channelId: dingChannel.id, locale: 'zh-CN' }] } });
    check('test-event preview ret0 localized title', r.json?.ret === 0 && r.json.event?.titles?.['zh-CN'] === '管理后台 · GitHub · 登录失败');
    check('test-event preview summary exact', r.json?.event?.summaries?.['zh-CN'] === '管理后台 · GitHub · 登录失败 · 账号 sample-user · 两步验证码错误 · 来源 IP: 203.0.113.8 (Example region · Example ISP)');
    check('test-event preview details labels', r.json?.event?.details?.['zh-CN']?.some(f => f.name === 'authProvider' && f.value === 'GitHub') && r.json.event.details['zh-CN'].some(f => f.name === 'sourceIPLocation' && f.label === '来源 IP 归属地') && r.json.event.details['zh-CN'].some(f => f.name === 'authMethod' && f.value === '第三方授权（OAuth）'));
    const pv = r.json.previews?.[0];
    check('test-event preview token/item shape', /^[0-9a-f]{48}$/.test(r.json.previewToken || '') && pv?.channelId === dingChannel.id && pv.format === 'markdown' && typeof pv.contentType === 'string' && pv.publicFields?.title === '管理后台 · GitHub · 登录失败');
    check('preview markdown body detail lines', pv?.publicFields?.body?.includes('**账号:** sample-user') && pv.publicFields.body.includes('**来源 IP:** 203.0.113.8 (Example region · Example ISP)') && pv.publicFields.body.includes('**认证方式:** 第三方授权（OAuth）') && pv.publicFields.body.includes('**第三方登录提供方:** GitHub') && pv.publicFields.body.includes('**客户端:** Example browser') && pv.publicFields.body.includes('**失败原因:** 两步验证码错误'));
    check('preview markdown body instance/time', pv?.publicFields?.body?.includes('**Lucky 实例：** e2e-node') && pv.publicFields.body.includes('**发生时间：**'));
    const previewToken = r.json.previewToken;
    r = await api('POST', '/api/eventcenter/test-events/preview', { body: { event: { eventType: 'auth.login_failed', payload: oidcSample.event.payload }, destinations: [{ channelId: dingChannel.id, locale: 'zh-CN' }] } });
    check('test-event preview oidc provider title', r.json?.ret === 0 && r.json.event?.titles?.['zh-CN'] === '管理后台 · Company SSO（OIDC） · 登录失败');
    check('test-event preview oidc combined provider detail', r.json?.event?.details?.['zh-CN']?.some(f => f.name === 'authProvider' && f.value === 'Company SSO（OIDC）') && !r.json.event.details['zh-CN'].some(f => f.name === 'authProviderName'));
    r = await api('POST', '/api/eventcenter/test-events/preview', { body: { event: { eventType: 'auth.login_failed', payload: emptySample.event.payload }, destinations: [{ channelId: dingChannel.id, locale: 'zh-CN' }] } });
    check('test-event preview optional_empty unknown provider', r.json?.ret === 0 && r.json.event?.titles?.['zh-CN'] === '管理后台 · 第三方登录（方式未知） · 登录失败' && r.json.event?.summaries?.['zh-CN'] === '管理后台 · 第三方登录（方式未知） · 登录失败 · 两步验证码错误');
    check('test-event preview optional_empty omissions', r.json?.event?.details?.['zh-CN']?.length === 4 && !r.json.event.details['zh-CN'].some(f => f.name === 'account' || f.name === 'authProvider' || f.name === 'sourceIP'));
    r = await api('POST', '/api/eventcenter/test-events/preview', { body: { event: { eventType: 'unknown.event', payload: {} }, destinations: [{ channelId: dingChannel.id, locale: 'zh-CN' }] } });
    check('test-event preview unknown event ret3', r.json?.code === 'invalid_event' && r.json?.ret === 3);
    r = await api('POST', '/api/eventcenter/test-events/preview', { body: { event: { eventType: 'auth.login_failed', payload: standardSample.event.payload }, destinations: [] } });
    check('test-event preview empty destinations invalid', r.json?.code === 'invalid_request' && r.json?.ret === 2);
    r = await api('POST', '/api/eventcenter/test-events/preview', { body: { event: { eventType: 'auth.login_failed', payload: standardSample.event.payload }, destinations: [{ channelId: 'missing', locale: 'zh-CN' }] } });
    check('test-event preview unknown channel failed', r.json?.code === 'preview_test_event_failed' && r.json?.ret === 5);

    r = await api('POST', '/api/eventcenter/test-events/send', { body: {} });
    check('test-event send missing token invalid', r.json?.code === 'invalid_request' && r.json?.ret === 1);
    r = await api('POST', '/api/eventcenter/test-events/send', { body: { previewToken: 'bad-token' } });
    check('test-event send bad token invalid_preview_token', r.json?.code === 'invalid_preview_token' && r.json?.ret === 2);
    hooks = [];
    r = await api('POST', '/api/eventcenter/test-events/send', { body: { previewToken } });
    check('test-event send success receipt', r.json?.ret === 0 && r.json.receipts?.length === 1 && r.json.receipts[0].success === true && r.json.receipts[0].channelId === dingChannel.id && r.json.receipts[0].code === '');
    check('test-event send real dingtalk hook', hooks.length === 1 && hooks[0].path.includes('access_token=e2e-token') && hooks[0].json?.markdown?.title === '管理后台 · GitHub · 登录失败' && hooks[0].json?.markdown?.text?.includes('**账号:** sample-user') && hooks[0].json?.markdown?.text?.includes('两步验证码错误'));
    r = await api('POST', '/api/eventcenter/test-events/send', { body: { previewToken } });
    check('test-event send token single use', r.json?.code === 'invalid_preview_token' && r.json?.ret === 2);
    r = await api('POST', '/api/eventcenter/delivery-push/test', { body: {} });
    check('delivery push test missing event invalid', r.json?.code === 'invalid_event' && r.json?.ret === 2);
    r = await api('POST', '/api/eventcenter/delivery-push/test', { body: { event: { eventType: 'auth.login_failed', payload: standardSample.event.payload }, push: { channelId: dingChannel.id, locale: 'zh-CN' } } });
    check('delivery push test success shape', r.json?.ret === 0 && r.json.success === true && r.json.status === 200 && r.json.reason === '');
    r = await api('POST', '/api/eventcenter/delivery-push/test', { body: { event: { eventType: 'auth.login_failed', payload: standardSample.event.payload }, push: { channelId: dingChannel.id, locale: 'bad-locale' } } });
    check('delivery push test bad locale failed', r.json?.code === 'delivery_push_prepare_failed' && r.json?.ret === 2);
    r = await api('POST', `/api/eventcenter/events/${failedEv.id}/send`, { body: {} });
    check('manual event send empty destinations invalid', r.json?.code === 'invalid_request' && r.json?.ret === 1);
    r = await api('POST', '/api/eventcenter/events/ev_missing/send', { body: { destinations: [{ channelId: dingChannel.id, locale: 'zh-CN' }] } });
    check('manual event send missing event invalid_event_id', r.json?.code === 'invalid_event_id' && r.json?.ret === 1);
    hooks = [];
    r = await api('POST', `/api/eventcenter/events/${failedEv.id}/send`, { body: { destinations: [{ channelId: dingChannel.id, locale: 'zh-CN' }] } });
    manualDeliveryId = r.json?.receipts?.[0]?.deliveryId;
    check('manual event send real delivery receipt', r.json?.ret === 0 && r.json.receipts?.length === 1 && manualDeliveryId?.startsWith('dl_') && hooks.length === 1);
    r = await api('GET', `/api/eventcenter/events/${failedEv.id}`);
    check('event detail trace includes manual delivery', r.json?.trace?.deliveryIds?.includes(manualDeliveryId));
    r = await api('GET', `/api/messaging/deliveries/${trialDeliveryId}`);
    check('messaging delivery lookup trial delivery', trialDeliveryId && r.json?.ret === 0 && r.json.delivery?.id === trialDeliveryId && r.json.delivery?.state === 'succeeded' && r.json.delivery?.channelId === dingChannel.id);
  }

  // ---- actions: definitions / instances / drafts / runtime ----
  {
    let r = await api('GET', '/api/eventcenter/actions/instances');
    check('actions instances initially empty', r.json?.ret === 0 && r.json?.executionReady === true && r.json.list?.length === 0);
    r = await api('GET', '/api/eventcenter/actions/definitions');
    check('actions definitions initially empty', r.json?.ret === 0 && r.json.list?.length === 0);
    r = await api('POST', '/api/eventcenter/actions/instances', { body: { typeId: 'http', name: 'BadBearer', enabled: true, eventType: 'auth.login_failed', config: { url: `${HOOK_URL.replace('/robot/send?access_token=e2e-token', '')}/x`, method: 'POST', authentication: 'bearer', timeoutSeconds: 2 }, secrets: {} } });
    check('action bearer missing secret rejected', r.json?.code === 'action_draft_invalid' && r.json?.ret === 1);
    r = await api('POST', '/api/eventcenter/actions/instances', { body: { typeId: 'unknown', name: 'BadType', enabled: true, eventType: 'auth.login_failed', config: {} } });
    check('action unknown type rejected', r.json?.code === 'action_draft_invalid' && r.json?.ret === 1);
    const base = `http://127.0.0.1:${HOOK_PORT}`;
    r = await api('POST', '/api/eventcenter/actions/instances', { body: { typeId: 'http', name: 'SecretAction', enabled: true, eventType: 'auth.login_failed', config: { url: `${base}/action-secret`, method: 'POST', authentication: 'bearer', timeoutSeconds: 2, disableContentCheck: true }, secrets: { bearerToken: { action: 'replace', value: 'super-secret-e2e-token' } } } });
    let scratch = r.json?.resource;
    check('action secret create returns masked resource', r.json?.ret === 0 && scratch?.id?.startsWith('event_action_') && scratch.version === 1 && scratch.secrets?.bearerToken?.configured === true && scratch.secrets.bearerToken.mask === '********' && scratch.secrets.bearerToken.version === 1 && !r.text.includes('super-secret-e2e-token'));
    r = await api('GET', '/api/eventcenter/actions/instances');
    check('action list includes masked secret', r.json?.ret === 0 && r.json.list.length === 1 && r.json.list[0].secrets?.bearerToken?.configured === true && !r.text.includes('super-secret-e2e-token'));
    r = await api('GET', `/api/eventcenter/actions/instances/${scratch.id}/impact`);
    let imp = r.json?.impact;
    check('action impact token shape', r.json?.ret === 0 && imp?.complete === true && Array.isArray(imp.references) && imp.references.length === 0 && imp.version === 1 && /^[0-9a-f]{64}$/.test(imp.token || ''));
    r = await api('PUT', `/api/eventcenter/actions/instances/${scratch.id}`, { body: { typeId: 'http', name: 'SecretAction', enabled: true, eventType: 'auth.login_failed', config: scratch.config, secrets: { bearerToken: { action: 'keep' } }, expectedVersion: 999, expectedImpact: imp.token } });
    check('action update stale version conflict', r.json?.code === 'action_version_conflict' && r.json?.ret === 1 && r.json?.msg === '操作或规则引用已变化，请刷新后重试。');
    r = await api('PUT', `/api/eventcenter/actions/instances/${scratch.id}`, { body: { typeId: 'http', name: 'SecretAction', enabled: true, eventType: 'auth.login_failed', config: scratch.config, secrets: { bearerToken: { action: 'keep' } }, expectedVersion: 1, expectedImpact: 'bad-impact' } });
    check('action update stale impact conflict', r.json?.code === 'action_version_conflict' && r.json?.ret === 1);
    r = await api('PUT', `/api/eventcenter/actions/instances/${scratch.id}`, { body: { typeId: 'http', name: 'SecretAction2', enabled: true, eventType: 'auth.login_failed', config: scratch.config, secrets: { bearerToken: { action: 'keep' } }, expectedVersion: 1, expectedImpact: imp.token } });
    check('action update keep secret version 2', r.json?.ret === 0 && r.json.resource?.version === 2 && r.json.resource.name === 'SecretAction2' && r.json.resource.secrets.bearerToken.version === 1 && r.json.resource.secrets.bearerToken.rotatedAt === scratch.secrets.bearerToken.rotatedAt);
    scratch = r.json.resource;
    r = await api('GET', `/api/eventcenter/actions/instances/${scratch.id}/impact`);
    imp = r.json.impact;
    r = await api('PUT', `/api/eventcenter/actions/instances/${scratch.id}`, { body: { typeId: 'http', name: 'SecretAction2', enabled: true, eventType: 'auth.login_failed', config: { ...scratch.config, authentication: 'none' }, secrets: { bearerToken: { action: 'clear' } }, expectedVersion: 2, expectedImpact: imp.token } });
    check('action clear secret version 3 empty secrets', r.json?.ret === 0 && r.json.resource?.version === 3 && JSON.stringify(r.json.resource.secrets) === '{}');
    scratch = r.json.resource;
    r = await api('DELETE', `/api/eventcenter/actions/instances/${scratch.id}`);
    check('action delete missing expectedVersion invalid', r.json?.code === 'invalid_request' && r.json?.ret === 1);
    r = await api('DELETE', `/api/eventcenter/actions/instances/${scratch.id}?expectedVersion=1`);
    check('action delete stale version conflict', r.json?.code === 'action_version_conflict' && r.json?.ret === 1);
    r = await api('DELETE', `/api/eventcenter/actions/instances/${scratch.id}?expectedVersion=3`);
    check('action delete valid ret0', r.json?.ret === 0);
    r = await api('DELETE', `/api/eventcenter/actions/instances/${scratch.id}?expectedVersion=3`);
    check('action delete missing not found', r.json?.code === 'action_instance_not_found' && r.json?.ret === 1);

    r = await api('POST', '/api/eventcenter/actions/instances', { body: { typeId: 'http', name: 'FailAction', enabled: true, eventType: 'auth.login_failed', config: { url: 'http://127.0.0.1:1/fail', method: 'POST', disableContentCheck: true, timeoutSeconds: 1 }, secrets: {} } });
    failAction = r.json?.resource;
    check('create failAction', r.json?.ret === 0 && failAction?.id?.startsWith('event_action_') && failAction.version === 1);
    r = await api('POST', '/api/eventcenter/actions/instances', { body: { typeId: 'http', name: 'OkAction', enabled: true, eventType: 'auth.login_failed', config: { url: `${base}/action-ok`, method: 'POST', disableContentCheck: true, timeoutSeconds: 3, body: '{"eventType":"{event.type}","eventId":"{event.id}"}' }, secrets: {} } });
    okAction = r.json?.resource;
    check('create okAction', r.json?.ret === 0 && okAction?.id?.startsWith('event_action_'));
    r = await api('POST', '/api/eventcenter/actions/instances', { body: { typeId: 'http', name: 'SlowAction', enabled: true, eventType: 'auth.login_failed', config: { url: SLOW_URL, method: 'POST', disableContentCheck: true, timeoutSeconds: 1 }, secrets: {} } });
    slowAction = r.json?.resource;
    check('create slowAction', r.json?.ret === 0 && slowAction?.id?.startsWith('event_action_'));
    r = await api('POST', '/api/eventcenter/actions/instances', { body: { typeId: 'http', name: 'okaction', enabled: true, eventType: 'auth.login_failed', config: { url: `${base}/dup`, method: 'POST', timeoutSeconds: 2, disableContentCheck: true }, secrets: {} } });
    check('action duplicate name rejected', r.json?.code === 'action_draft_invalid' && r.json?.ret === 1);
    r = await api('GET', '/api/eventcenter/actions/instances');
    check('actions list has 3 rule actions', r.json?.ret === 0 && r.json.list.length === 3);
    r = await api('GET', `/api/eventcenter/actions/instances/${okAction.id}/impact`);
    imp = r.json.impact;
    r = await api('PUT', `/api/eventcenter/actions/instances/${okAction.id}`, { body: { typeId: 'http', name: 'OkActionUpdated', enabled: true, eventType: 'auth.login_failed', config: okAction.config, secrets: {}, expectedVersion: 1, expectedImpact: imp.token } });
    check('action update okAction version 2', r.json?.ret === 0 && r.json.resource?.version === 2 && r.json.resource.name === 'OkActionUpdated');
    okAction = r.json.resource;
    r = await api('GET', '/api/eventcenter/actions/definitions');
    const def = r.json?.list?.find(x => x.definition?.id === okAction.id);
    check('action definitions shape', r.json?.ret === 0 && r.json.list.length === 3 && def?.kind === 'instance' && def.typeId === 'http' && def.enabled === true && def.version === 2 && def.definition?.executionRevision?.version === 2 && /^[0-9a-f]{64}$/.test(def.definition.executionRevision.sha256 || '') && def.definition.inputSchema?.type === 'object' && Array.isArray(def.definition.permissions));

    // draft previews/tests
    r = await api('POST', '/api/eventcenter/actions/drafts/preview', { body: { instanceId: '', mutation: { typeId: 'http', name: 'DraftOk', enabled: true, eventType: 'auth.login_failed', config: { url: `${base}/action-draft-ok`, method: 'POST', disableContentCheck: true, timeoutSeconds: 3 }, secrets: {} }, eventType: 'auth.login_failed', sampleId: 'standard', sample: standardSample } });
    check('draft preview http returns fields/token', r.json?.ret === 0 && /^[0-9a-f]{64}$/.test(r.json.token || '') && r.json.fields?.url === `${base}/action-draft-ok` && r.json.fields?.method === 'POST' && typeof r.json.expiresAt === 'string');
    const draftOkToken = r.json.token;
    r = await api('POST', '/api/eventcenter/actions/drafts/preview', { body: { instanceId: '', mutation: { typeId: 'http', name: 'DraftNoSample', enabled: true, config: { url: `${base}/x`, method: 'POST', disableContentCheck: true }, secrets: {} }, eventType: 'auth.login_failed', sampleId: 'standard' } });
    check('draft preview missing sample invalid', r.json?.code === 'action_sample_invalid' && r.json?.ret === 1);
    r = await api('POST', '/api/eventcenter/actions/drafts/preview', { body: { instanceId: '', mutation: { typeId: 'http', name: '', enabled: true, eventType: 'auth.login_failed', config: { url: `${base}/x`, method: 'POST', disableContentCheck: true }, secrets: {} }, eventType: 'auth.login_failed', sampleId: 'standard', sample: standardSample } });
    check('draft preview invalid mutation rejected', r.json?.code === 'action_draft_invalid' && r.json?.ret === 1);
    r = await api('POST', '/api/eventcenter/actions/drafts/test', { body: { token: draftOkToken, confirmed: false } });
    check('draft test requires confirmation', r.json?.code === 'action_test_confirmation_required' && r.json?.ret === 1 && r.json?.msg === '请确认本次草稿将真实执行。');
    r = await api('POST', '/api/eventcenter/actions/drafts/test', { body: { token: 'bad-token', confirmed: true } });
    check('draft test bad token expired', r.json?.code === 'action_draft_expired' && r.json?.ret === 1);
    const beforeDraft = hooks.length;
    r = await api('POST', '/api/eventcenter/actions/drafts/test', { body: { token: draftOkToken, confirmed: true } });
    check('draft test http success shape', r.json?.ret === 0 && r.json.state === 'completed' && r.json.errorCode === '' && r.json.invocationId?.startsWith('invocation_') && r.json.resource?.status === 'succeeded' && r.json.resource?.summaryKey === 'actions.http.succeeded' && r.json.resource?.output?.response?.includes('"errcode":0'));
    check('draft test real action hook called', hooks.length === beforeDraft + 1 && hooks[hooks.length - 1].path === '/action-draft-ok');
    r = await api('GET', `/api/eventcenter/actions/drafts/${draftOkToken}`);
    check('draft status completed', r.json?.ret === 0 && r.json.state === 'completed' && r.json.resource?.status === 'succeeded');
    r = await api('POST', '/api/eventcenter/actions/drafts/test', { body: { token: draftOkToken, confirmed: true } });
    check('draft test idempotent replay', r.json?.ret === 0 && hooks.filter(x => x.path === '/action-draft-ok').length === 1);
    r = await api('GET', '/api/eventcenter/actions/drafts/no-such-token');
    check('draft status unknown token expired', r.json?.code === 'action_draft_expired' && r.json?.ret === 1);
    r = await api('POST', '/api/eventcenter/actions/drafts/preview', { body: { instanceId: '', mutation: { typeId: 'http', name: 'DraftFail', enabled: true, eventType: 'auth.login_failed', config: { url: 'http://127.0.0.1:1/fail', method: 'POST', disableContentCheck: true, timeoutSeconds: 2 }, secrets: {} }, eventType: 'auth.login_failed', sampleId: 'standard', sample: standardSample } });
    let dt = r.json.token;
    r = await api('POST', '/api/eventcenter/actions/drafts/test', { body: { token: dt, confirmed: true } });
    check('draft test network failure shape', r.json?.ret === 0 && r.json.errorCode === 'executor_failed' && r.json.resource?.status === 'failed' && r.json.resource?.summaryKey === 'actions.http.failed' && r.json.resource?.output?.statusCode === 0);
    r = await api('POST', '/api/eventcenter/actions/drafts/preview', { body: { instanceId: '', mutation: { typeId: 'script', name: 'DraftScript', enabled: true, eventType: 'auth.login_failed', config: { script: 'echo bad >&2; exit 3' }, secrets: {} }, eventType: 'auth.login_failed', sampleId: 'standard', sample: standardSample } });
    check('draft script preview default fields', r.json?.ret === 0 && r.json.fields?.platform === 'linux' && r.json.fields?.inheritEnvironment === null && r.json.fields?.maxOutputBytes === 65536 && r.json.fields?.timeoutSeconds === 600 && Array.isArray(r.json.fields?.arguments));
    dt = r.json.token;
    r = await api('POST', '/api/eventcenter/actions/drafts/test', { body: { token: dt, confirmed: true } });
    check('draft script failure shape', r.json?.ret === 0 && r.json.errorCode === 'executor_failed' && r.json.resource?.status === 'failed' && r.json.resource?.summaryKey === 'actions.script.failed' && r.json.resource?.output?.output === 'bad\n' && r.json.resource?.diagnostics?.exit_code === '3');
  }

  // ---- automation rules CRUD / matching / validation ----
  {
    let r = await api('GET', '/api/eventcenter/automation-objects?type=ddns.address_changed');
    check('automation objects ddns list', r.json?.ret === 0 && Array.isArray(r.json.list));
    r = await api('GET', '/api/eventcenter/automation-objects?type=auth.login_failed');
    check('automation objects non-object type rejected', r.json?.code === 'invalid_request' && r.json?.ret === 1);
    r = await api('GET', '/api/eventcenter/automation-attributes/samples');
    check('automation attribute samples empty list', r.json?.ret === 0 && Array.isArray(r.json.list) && r.json.list.length === 0);
    r = await api('POST', '/api/eventcenter/automation-rules', { body: { name: 'NoMode', enabled: true, eventTypes: ['auth.login_failed'], steps: [{ kind: 'action', action: { localActionId: okAction.id } }] } });
    check('rule missing executionMode invalid', r.json?.code === 'invalid_automation_rule' && r.json?.ret === 2 && r.json?.msg === '自动化规则的配置无效，请检查触发条件和执行步骤。');
    r = await api('POST', '/api/eventcenter/automation-rules', { body: { name: 'BadMode', enabled: true, eventTypes: ['auth.login_failed'], executionMode: 'bogus', steps: [] } });
    check('rule invalid executionMode invalid', r.json?.code === 'invalid_automation_rule' && r.json?.ret === 2);
    r = await api('POST', '/api/eventcenter/automation-rules', { body: { name: 'NoSteps', enabled: true, eventTypes: ['auth.login_failed'], executionMode: 'serial', steps: [] } });
    check('rule empty steps invalid', r.json?.code === 'invalid_automation_rule' && r.json?.ret === 2);
    r = await api('POST', '/api/eventcenter/automation-rules', { body: { name: 'NoEventTypes', enabled: true, eventTypes: [], executionMode: 'serial', steps: [{ kind: 'action', action: { localActionId: okAction.id } }] } });
    check('rule empty eventTypes invalid', r.json?.code === 'invalid_automation_rule' && r.json?.ret === 2);
    r = await api('POST', '/api/eventcenter/automation-rules', { body: { name: 'BadActionRef', enabled: true, eventTypes: ['auth.login_failed'], executionMode: 'serial', steps: [{ kind: 'action', action: { localActionId: 'event_action_missing' } }] } });
    check('rule unknown action rejected', r.json?.code === 'invalid_automation_rule' && r.json?.ret === 2);
    r = await api('POST', '/api/eventcenter/automation-rules', { body: { name: 'BadChannel', enabled: true, eventTypes: ['auth.login_failed'], executionMode: 'serial', steps: [{ kind: 'deliveryPush', deliveryPush: { channelId: 'channel_missing', locale: 'zh-CN' } }] } });
    check('rule unknown channel rejected exact error', r.json?.code === 'automation_delivery_destination_invalid' && r.json?.ret === 2 && r.json?.args?.step === 1 && r.json?.msg?.includes('第 1 步') && r.json.messageKey === 'eventcenter.errors.automation_delivery_destination_invalid');
    r = await api('POST', '/api/eventcenter/automation-rules', { body: { name: 'BadWindow', enabled: true, eventTypes: ['auth.login_failed'], executionMode: 'serial', steps: [{ kind: 'action', action: { localActionId: okAction.id } }], quietWindows: [{ start: '25:00', end: '01:00' }] } });
    check('rule invalid quiet window rejected', r.json?.code === 'invalid_automation_rule' && r.json?.ret === 2);
    r = await api('POST', '/api/eventcenter/automation-rules', { body: { name: 'BadWeekday', enabled: true, eventTypes: ['auth.login_failed'], executionMode: 'serial', steps: [{ kind: 'action', action: { localActionId: okAction.id } }], maintenanceWindows: [{ start: '01:00', end: '02:00', weekdays: [7] }] } });
    check('rule invalid maintenance weekday rejected', r.json?.code === 'invalid_automation_rule' && r.json?.ret === 2);

    r = await api('POST', '/api/eventcenter/automation-rules', { body: { name: 'FailRule', enabled: true, eventTypes: ['auth.login_failed'], executionMode: 'serial', steps: [{ kind: 'action', action: { localActionId: failAction.id, failurePolicy: 'stop' } }] } });
    failRule = r.json?.automationRule;
    check('create failRule ret0 step ids', r.json?.ret === 0 && failRule?.id?.startsWith('automation_rule_') && failRule.version === 1 && failRule.executionMode === 'serial' && failRule.steps?.[0]?.id?.startsWith('automation_step_') && failRule.steps[0].action?.localActionId === failAction.id);
    r = await api('POST', '/api/eventcenter/automation-rules', { body: { name: 'OkRule', enabled: true, eventTypes: ['auth.login_failed'], executionMode: 'serial', steps: [{ kind: 'deliveryPush', deliveryPush: { channelId: dingChannel.id, locale: 'zh-CN' } }, { kind: 'action', action: { localActionId: okAction.id } }] } });
    okRule = r.json?.automationRule;
    check('create okRule two steps', r.json?.ret === 0 && okRule?.steps?.length === 2 && okRule.steps[0].id !== okRule.steps[1].id && okRule.steps[0].kind === 'deliveryPush' && okRule.steps[1].kind === 'action');
    r = await api('POST', '/api/eventcenter/automation-rules', { body: { name: 'SlowRule', enabled: true, eventTypes: ['auth.login_failed'], executionMode: 'serial', steps: [{ kind: 'action', action: { localActionId: slowAction.id } }] } });
    slowRule = r.json?.automationRule;
    check('create slowRule', r.json?.ret === 0 && slowRule?.id?.startsWith('automation_rule_'));
    r = await api('POST', '/api/eventcenter/automation-rules', { body: { name: 'FailRule', enabled: true, eventTypes: ['auth.login_failed'], executionMode: 'serial', steps: [{ kind: 'action', action: { localActionId: failAction.id } }] } });
    check('rule duplicate name rejected', r.json?.code === 'invalid_automation_rule' && r.json?.ret === 2);
    r = await api('GET', '/api/eventcenter/automation-rules');
    check('rules list 3', r.json?.ret === 0 && r.json.list.length === 3);
    r = await api('GET', `/api/eventcenter/automation-rules/${okRule.id}`);
    check('rule get detail', r.json?.ret === 0 && r.json.automationRule?.id === okRule.id && r.json.automationRule.steps.length === 2);
    r = await api('GET', '/api/eventcenter/automation-rules/automation_rule_missing');
    check('rule get missing not found', r.json?.code === 'automation_rule_not_found' && r.json?.ret === 1);
    r = await api('PUT', `/api/eventcenter/automation-rules/${okRule.id}`, { body: { ...okRule, expectedVersion: 99 } });
    check('rule update stale conflict', r.json?.code === 'automation_rule_version_conflict' && r.json?.ret === 2);
    r = await api('PUT', `/api/eventcenter/automation-rules/${okRule.id}`, { body: { ...okRule, name: 'OkRuleUpdated', expectedVersion: 1 } });
    okRule = r.json?.automationRule;
    check('rule update version 2', r.json?.ret === 0 && okRule?.version === 2 && okRule.name === 'OkRuleUpdated');
    r = await api('DELETE', `/api/eventcenter/automation-rules/${okRule.id}`);
    check('rule delete missing version failed', r.json?.code === 'delete_automation_rule_failed' && r.json?.ret === 2);
    r = await api('DELETE', `/api/eventcenter/automation-rules/${okRule.id}?expectedVersion=1`);
    check('rule delete stale version failed', r.json?.code === 'delete_automation_rule_failed' && r.json?.ret === 2);
    r = await api('GET', `/api/eventcenter/actions/instances/${okAction.id}/impact`);
    check('action impact referenced by rule step', r.json?.ret === 0 && r.json.impact.references.length === 1 && r.json.impact.references[0].startsWith('event:automation-step:'));
    r = await api('DELETE', `/api/eventcenter/actions/instances/${okAction.id}?expectedVersion=2`);
    check('action delete referenced blocked', r.json?.code === 'action_instance_referenced' && r.json?.ret === 1 && r.json?.msg === '仍有规则引用此操作，请先解除引用。');
    r = await api('POST', '/api/eventcenter/automation-rules', { body: { name: 'TempRule', enabled: false, eventTypes: ['host.cpu_high'], executionMode: 'parallel', steps: [{ kind: 'deliveryPush', deliveryPush: { channelId: dingChannel.id, locale: 'zh-CN' } }] } });
    const tempRule = r.json?.automationRule;
    check('create temp parallel rule', r.json?.ret === 0 && tempRule?.executionMode === 'parallel');
    r = await api('DELETE', `/api/eventcenter/automation-rules/${tempRule.id}?expectedVersion=1`);
    check('rule delete valid ret0', r.json?.ret === 0);
    r = await api('GET', `/api/eventcenter/automation-rules/${tempRule.id}`);
    check('deleted rule no longer found', r.json?.code === 'automation_rule_not_found' && r.json?.ret === 1);

    r = await api('POST', '/api/eventcenter/automation-rules/test-match', { body: { eventId: failedEv.id } });
    check('test-match absent rule route_disabled', r.json?.ret === 0 && r.json.result?.matches?.[0]?.reasons?.[0]?.code === 'route_disabled' && r.json.result.matches[0].matched === false && r.json.timeZone === 'Asia/Shanghai');
    r = await api('POST', '/api/eventcenter/automation-rules/test-match', { body: { eventId: 'ev_missing', rule: { name: 'x' } } });
    check('test-match unknown eventId invalid_event_id', r.json?.code === 'invalid_event_id' && r.json?.ret === 1);
    r = await api('POST', '/api/eventcenter/automation-rules/test-match', { body: { event: { eventType: 'unknown.type' }, rule: { name: 'x' } } });
    check('test-match unknown event type invalid_event', r.json?.code === 'invalid_event' && r.json?.ret === 2);
    r = await api('POST', '/api/eventcenter/automation-rules/test-match', { body: { event: { eventType: 'auth.login_failed', payload: standardSample.event.payload }, rule: okRule } });
    check('test-match matched returns ready steps', r.json?.ret === 0 && r.json.result?.matches?.[0]?.matched === true && r.json.result.matches[0].reasons?.[0]?.code === 'matched' && r.json.steps?.length === 2 && r.json.steps[0].index === 1 && r.json.steps[0].state === 'ready' && r.json.steps[1].index === 2 && r.json.steps[1].kind === 'action');
    r = await api('POST', '/api/eventcenter/automation-rules/test-match', { body: { event: { eventType: 'auth.login_failed', payload: standardSample.event.payload }, rule: { ...okRule, quietWindows: [{ start: '00:00', end: '00:00' }] } } });
    check('test-match quiet window suppresses', r.json?.ret === 0 && r.json.result?.matches?.[0]?.matched === true && r.json.result.matches[0].suppressed === true && r.json.result.matches[0].quiet === true && r.json.result.matches[0].reasons?.[0]?.code === 'quiet_window' && r.json.steps === undefined);
    r = await api('POST', '/api/eventcenter/automation-rules/test-match', { body: { event: { eventType: 'auth.login_failed', payload: standardSample.event.payload }, rule: { ...okRule, maintenanceWindows: [{ start: '00:00', end: '00:00' }] } } });
    check('test-match maintenance window suppresses', r.json?.ret === 0 && r.json.result?.matches?.[0]?.suppressed === true && r.json.result.matches[0].maintenance === true && r.json.result.matches[0].reasons?.[0]?.code === 'maintenance_window');
  }

  // ---- runtime automation trigger, outbox, executions, logs pagination ----
  {
    const bad = await loginAt('lucky', 'trigger-rules');
    check('rule trigger login ret2', bad.ret === 2);
    await sleep(2300);
    let r = await api('GET', '/api/eventcenter/action-outbox?limit=100');
    check('outbox list ret0 has items', r.json?.ret === 0 && Array.isArray(r.json.list) && r.json.list.length >= 2);
    const failedItem = r.json.list.find(x => x.state === 'abandoned' && x.lastErrorCode === 'executor_failed');
    blockedItem = r.json.list.find(x => x.state === 'blocked' && x.lastErrorCode === 'action_outcome_unknown');
    check('outbox abandoned executor_failed', !!failedItem);
    check('outbox blocked action_outcome_unknown', !!blockedItem);
    check('outbox item DTO fields', failedItem && failedItem.id.startsWith('event_actions_') && failedItem.eventType === 'auth.login_failed' && failedItem.stepKind === 'action' && failedItem.stepIndex === 0 && typeof failedItem.stepCount === 'number' && typeof failedItem.version === 'number' && typeof failedItem.createdAt === 'string' && typeof failedItem.expiresAt === 'string');
    check('outbox stats mirrored', r.json.stats && r.json.globalStats && r.json.stats.blocked === r.json.globalStats.blocked && r.json.stats.abandoned === r.json.globalStats.abandoned && r.json.stats.abandoned >= 1 && r.json.stats.blocked >= 1);
    const trigEventId = failedItem?.eventId;
    r = await api('GET', `/api/eventcenter/events/${trigEventId}`);
    check('triggered event trace populated', r.json?.ret === 0 && r.json.trace?.automationRuleIds?.length >= 3 && r.json.trace?.automationStepIds?.length >= 3 && r.json.trace?.deliveryIds?.length >= 1);
    check('triggered event real hook delivered', hooks.some(x => x.path.includes('/robot/send') && x.json?.msgtype === 'markdown' && x.json.markdown?.text?.includes('账号或密码错误')));
    const actionCall = hooks.find(x => x.path === '/action-ok');
    check('triggered action HTTP body templated', actionCall && actionCall.json?.eventType === 'auth.login_failed' && actionCall.json?.eventId === trigEventId);
    check('triggered action trace invocation recorded', r.json.trace?.invocationIds?.length >= 1);

    r = await api('GET', '/api/eventcenter/automation-executions?limit=50');
    check('automation executions populated', r.json?.ret === 0 && Array.isArray(r.json.list) && r.json.list.some(x => x.status === 'succeeded' && x.actionName?.includes('OkAction')) && r.json.list.some(x => x.status === 'failed' && x.code === 'executor_failed'));
    check('automation execution shape', r.json.list.every(x => typeof x.id === 'string' && typeof x.status === 'string' && typeof x.eventId === 'string' && typeof x.recordedAt === 'string'));
    execOk = r.json.list.find(x => x.status === 'succeeded' && x.actionName?.includes('OkAction'));
    r = await api('GET', '/api/eventcenter/automation-executions?issues=1');
    check('automation executions issues filter', r.json?.ret === 0 && r.json.list.length > 0 && r.json.list.every(x => x.status === 'failed' || x.code !== ''));
    r = await api('GET', '/api/eventcenter/automation-executions?limit=0');
    check('automation executions invalid limit', r.json?.code === 'invalid_query' && r.json?.ret === 1);
    r = await api('GET', '/api/eventcenter/automation-executions?limit=1');
    const execFirstSeq = r.json?.list?.[0]?.seq;
    check('automation executions page with nextBefore', r.json?.ret === 0 && r.json.list.length === 1 && r.json.nextBeforeSeq !== '' && execFirstSeq !== undefined);
    const execBefore = r.json.nextBeforeSeq;
    r = await api('GET', `/api/eventcenter/automation-executions?limit=1&beforeSeq=${execBefore}`);
    check('automation executions beforeSeq pagination', r.json?.ret === 0 && r.json.list.length === 1 && r.json.list[0].seq !== execFirstSeq && Number(r.json.list[0].seq) < Number(execFirstSeq));
    r = await api('GET', `/api/eventcenter/events/${trigEventId}/action-executions?limit=50`);
    check('event action executions list', r.json?.ret === 0 && r.json.list.length >= 3);
    r = await api('GET', `/api/eventcenter/events/${trigEventId}/action-executions?issues=1`);
    check('event action executions issues fail only', r.json?.ret === 0 && r.json.list.length >= 2 && r.json.list.every(x => x.status === 'failed' || x.code !== ''));
    r = await api('GET', `/api/eventcenter/events/${trigEventId}/action-executions?ruleId=${okRule.id}`);
    check('event action executions rule filter', r.json?.ret === 0 && r.json.list.length >= 1 && r.json.list.every(x => x.automationRuleId === okRule.id || x.ruleId === okRule.id));
    r = await api('GET', `/api/eventcenter/events/${trigEventId}/action-executions?nope=1`);
    check('event action executions invalid query', r.json?.code === 'invalid_query' && r.json?.ret === 1);
    r = await api('GET', '/api/eventcenter/action-outbox?limit=1');
    check('outbox pagination page size and nextBefore', r.json?.ret === 0 && r.json.list.length === 1 && r.json.nextBefore !== '');

    r = await api('POST', `/api/eventcenter/action-outbox/${blockedItem.id}/resolve/preview`, { body: { expectedVersion: 999, resolution: 'mark_succeeded' } });
    check('outbox resolve preview stale version conflict', r.json?.code === 'action_intent_conflict' && r.json?.ret === 2 && r.json?.msg === '数据已被其他操作更新，请刷新后重试。');
    r = await api('POST', `/api/eventcenter/action-outbox/${blockedItem.id}/resolve/preview`, { body: { expectedVersion: blockedItem.version, resolution: 'bogus' } });
    check('outbox resolve preview invalid resolution', r.json?.code === 'invalid_request' && r.json?.ret === 1);
    r = await api('POST', `/api/eventcenter/action-outbox/${blockedItem.id}/resolve/preview`, { body: { expectedVersion: blockedItem.version, resolution: 'mark_succeeded' } });
    check('outbox resolve preview shape', r.json?.ret === 0 && r.json.intent?.id === blockedItem.id && r.json.resolution === 'mark_succeeded' && r.json.resumeExpired === false && /^[0-9a-f]{48}$/.test(r.json.previewToken || '') && typeof r.json.expiresAt === 'string');
    const outboxPreview = r.json.previewToken;
    r = await api('POST', `/api/eventcenter/action-outbox/${blockedItem.id}/resolve`, { body: { expectedVersion: blockedItem.version, resolution: 'mark_succeeded', previewToken: 'bad' } });
    check('outbox resolve bad token preview invalid', r.json?.code === 'action_intent_preview_invalid' && r.json?.ret === 2 && r.json?.msg === '预览不存在、已过期或与当前数据不一致，请重新生成预览。');
    r = await api('POST', `/api/eventcenter/action-outbox/${blockedItem.id}/resolve`, { body: { expectedVersion: blockedItem.version, resolution: 'mark_succeeded', previewToken: outboxPreview } });
    check('outbox resolve mark_succeeded ret0', r.json?.ret === 0 && r.json.resolved === true && r.json.continued === false && r.json.resumeExpired === false);
    r = await api('GET', '/api/eventcenter/action-outbox?limit=100');
    check('outbox resolved item excluded from list', !r.json.list.some(x => x.id === blockedItem.id));
  }

  // ---- gateway protocol ----
  {
    let r = await api('GET', '/api/eventcenter/gateway-push/connections');
    check('gateway connections initial empty', r.json?.ret === 0 && Array.isArray(r.json.list) && r.json.list.length === 0);
    const connBody = { name: 'E2EGW', senderName: 'e2e-node', url: GW_URL, username: 'u1', password: 'p1', enabled: true };
    gwRequests.length = 0;
    r = await api('POST', '/api/eventcenter/gateway-push/connections/probe', { body: connBody });
    check('gateway probe ret0 caps/result', r.json?.ret === 0 && r.json.capabilities?.routeId === 'route_e2e' && r.json.capabilities?.protocolVersion === 1 && r.json.capabilities?.instanceId === 'inst_e2e' && r.json.capabilities?.queueEpoch === 'epoch_e2e' && r.json.result?.channels?.length === 1 && r.json.result.channels[0].channelId === 'c1');
    check('gateway probe sent caps and channels', gwRequests.length >= 2 && gwRequests[0].url === '/gw/v1/push/capabilities' && gwRequests[1].url === '/gw/v1/push/channels');
    const expectedAuth = 'Basic ' + Buffer.from('u1:p1').toString('base64');
    check('gateway probe headers', gwRequests[0].headers['lucky-push-name'] === 'e2e-node' && gwRequests[0].headers['lucky-push-source']?.startsWith('eventsource_') && gwRequests[0].headers['authorization'] === expectedAuth && gwRequests[1].headers['lucky-push-name'] === 'e2e-node');
    r = await api('POST', '/api/eventcenter/gateway-push/connections/probe', { body: { ...connBody, senderName: '' } });
    check('gateway probe missing senderName invalid', r.json?.code === 'gateway_connection_invalid' && r.json?.ret === 2);
    r = await api('POST', '/api/eventcenter/gateway-push/connections/probe', { body: { ...connBody, url: 'http://127.0.0.1:1/gw' } });
    check('gateway probe unreachable failed', r.json?.code === 'gateway_connection_failed' && r.json?.ret === 2);
    gwRequests.length = 0;
    r = await api('POST', '/api/eventcenter/gateway-push/connections', { body: connBody });
    gatewayConn = r.json?.connection;
    check('gateway create ret0 connection DTO', r.json?.ret === 0 && gatewayConn?.id?.startsWith('gateway_') && gatewayConn.name === 'E2EGW' && gatewayConn.receiverId === 'inst_e2e' && gatewayConn.passwordSet === true && gatewayConn.version === 1 && gatewayConn.enabled === true && gatewayConn.username === 'u1' && gatewayConn.senderName === 'e2e-node' && gatewayConn.createdAt === undefined && gatewayConn.updatedAt === undefined);
    r = await api('GET', '/api/eventcenter/gateway-push/connections');
    check('gateway list contains created', r.json?.ret === 0 && r.json.list.length === 1 && r.json.list[0].id === gatewayConn.id);
    r = await api('POST', `/api/eventcenter/gateway-push/connections/probe?id=${gatewayConn.id}`, { body: { ...connBody, password: '' } });
    check('gateway probe existing requires expectedVersion', r.json?.code === 'gateway_connection_invalid' && r.json?.ret === 2);
    r = await api('POST', `/api/eventcenter/gateway-push/connections/probe?id=${gatewayConn.id}`, { body: { ...connBody, password: '', expectedVersion: gatewayConn.version } });
    check('gateway probe existing reuses stored password', r.json?.ret === 0 && r.json.capabilities?.routeId === 'route_e2e');
    r = await api('GET', `/api/eventcenter/gateway-push/connections/${gatewayConn.id}/directory/channels`);
    check('gateway directory channels', r.json?.ret === 0 && r.json.result?.channels?.[0]?.channelId === 'c1' && r.json.result.channels[0].name === 'Channel One');
    r = await api('GET', `/api/eventcenter/gateway-push/connections/${gatewayConn.id}/directory/formats?channelId=c1`);
    check('gateway directory formats', r.json?.ret === 0 && r.json.result?.formats?.length === 2 && r.json.result.formats[0].format === 'markdown');
    r = await api('GET', `/api/eventcenter/gateway-push/connections/${gatewayConn.id}/directory/formats`);
    check('gateway directory formats missing channelId', r.json?.code === 'invalid_request' && r.json?.ret === 1);
    r = await api('GET', `/api/eventcenter/gateway-push/connections/${gatewayConn.id}/directory/unknown`);
    check('gateway directory unknown kind invalid', r.json?.code === 'invalid_request' && r.json?.ret === 1);
    r = await api('GET', `/api/eventcenter/gateway-push/connections/${gatewayConn.id}/receipts/r1`);
    check('gateway receipt missing params invalid', r.json?.code === 'invalid_request' && r.json?.ret === 1);
    r = await api('GET', `/api/eventcenter/gateway-push/connections/${gatewayConn.id}/receipts/r1?queueEpoch=epoch_e2e&routeId=route_e2e`);
    check('gateway receipt ret0 result', r.json?.ret === 0 && r.json.result?.receiptId === 'r1' && r.json.result.state === 'succeeded');
    r = await api('POST', '/api/eventcenter/gateway-push/test', { body: {} });
    check('gateway test invalid request', r.json?.code === 'invalid_request' && r.json?.ret === 1);
    r = await api('POST', '/api/eventcenter/gateway-push/test', { body: { eventType: 'auth.login_failed', step: { gatewayPush: { peerId: 'peer1', destinations: [{ channelId: 'c1' }] } } } });
    check('gateway test documented empty outcomes', r.json?.ret === 0 && Array.isArray(r.json.result?.outcomes) && r.json.result.outcomes.length === 0);
    r = await api('PUT', `/api/eventcenter/gateway-push/connections/${gatewayConn.id}`, { body: { ...connBody, name: 'E2EGW2', password: '', expectedVersion: 1 } });
    gatewayConn = r.json?.connection;
    check('gateway update version 2 retain password', r.json?.ret === 0 && gatewayConn?.version === 2 && gatewayConn.name === 'E2EGW2' && gatewayConn.passwordSet === true);
    r = await api('PUT', `/api/eventcenter/gateway-push/connections/${gatewayConn.id}`, { body: { ...connBody, name: 'Stale', password: '', expectedVersion: 1 } });
    check('gateway update stale version failed', r.json?.code === 'gateway_connection_failed' && r.json?.ret === 2);
    r = await api('PUT', '/api/eventcenter/gateway-push/connections/gateway_missing', { body: { ...connBody, expectedVersion: 1 } });
    check('gateway update missing connection failed', r.json?.code === 'gateway_connection_failed' && r.json?.ret === 2);
    r = await api('PUT', `/api/eventcenter/gateway-push/connections/${gatewayConn.id}`, { body: { ...connBody, senderName: '', password: '', expectedVersion: 2 } });
    check('gateway update missing senderName invalid', r.json?.code === 'gateway_connection_invalid' && r.json?.ret === 2);
  }

  // ---- storage preview / switch / cleanup / runtime reset / incidents ----
  {
    let r = await api('POST', '/api/eventcenter/storage/switch/preview', { body: { mode: 'bogus' } });
    check('storage preview invalid mode', r.json?.code === 'migration_preview_failed' && r.json?.ret === 2);
    r = await api('POST', '/api/eventcenter/storage/switch/preview', { body: { mode: 'memory' } });
    check('storage preview same mode failed', r.json?.code === 'migration_preview_failed' && r.json?.ret === 2);
    r = await api('POST', '/api/eventcenter/storage/switch/preview', { body: { mode: 'persistent', strategy: 'copy' } });
    check('storage preview invalid strategy', r.json?.code === 'invalid_request' && r.json?.ret === 1);
    r = await api('POST', '/api/eventcenter/storage/switch/preview', { body: { mode: 'persistent' } });
    const preview = r.json?.preview;
    check('storage preview persistent shape', r.json?.ret === 0 && preview?.sourceMode === 'memory' && preview?.targetMode === 'persistent' && preview?.source?.mode === 'memory' && preview?.target?.mode === 'persistent' && preview?.target?.eventCount === '0' && Number(preview?.source?.eventCount) >= 2);
    check('storage preview token and flags', /^[0-9a-f]{48}$/.test(preview?.previewToken || '') && typeof preview?.previewExpiresAt === 'string' && preview?.targetOverwriteWarning === false && preview?.oldPersistentDirectoryRetained === false);
    const switchToken = preview.previewToken;
    r = await api('POST', '/api/eventcenter/storage/switch', { body: { mode: 'persistent', confirmed: false, previewToken: switchToken } });
    check('storage switch requires confirmation', r.json?.code === 'confirmation_required' && r.json?.ret === 2 && r.json?.msg === '请先确认本次操作再继续。');
    r = await api('POST', '/api/eventcenter/storage/switch', { body: { mode: 'persistent', confirmed: true, previewToken: 'bad-token' } });
    check('storage switch bad token failed', r.json?.code === 'migration_preview_failed' && r.json?.ret === 2);
    r = await api('POST', '/api/eventcenter/storage/switch', { body: { mode: 'persistent', confirmed: true, previewToken: switchToken } });
    const job = r.json?.job;
    check('storage switch returns pending job', r.json?.ret === 0 && job?.id?.startsWith('mig_') && job.state === 'pending' && job.sourceMode === 'memory' && job.targetMode === 'persistent' && job.strategy === 'migrate_overwrite' && job.targetPath?.endsWith('eventcenter') && typeof job.startedAt === 'string');
    r = await api('GET', `/api/eventcenter/storage/jobs/${job.id}`);
    check('storage job completed after switch', r.json?.ret === 0 && r.json.job?.id === job.id && r.json.job?.state === 'completed');
    r = await api('GET', '/api/eventcenter/storage/jobs/mig_missing');
    check('storage job missing invalid_job_id', r.json?.code === 'invalid_job_id' && r.json?.ret === 1);
    r = await api('GET', '/api/eventcenter/storage/status');
    check('storage status persistent path and bytes', r.json?.ret === 0 && r.json.storage?.mode === 'persistent' && r.json.storage?.path?.endsWith('eventcenter') && Number(r.json.storage?.physicalBytes) > 0 && Number(r.json.storage?.eventCount) >= 3);
    check('storage status persistent limit', r.json.storage?.capacity?.limitBytes === 16777216 && r.json.storage?.capacity?.usedBytes > 0 && r.json.storage?.capacity?.state === 'ready');
    r = await api('GET', '/api/eventcenter/overview');
    check('overview storage persistent + rules counts', r.json?.ret === 0 && r.json?.storage?.mode === 'persistent' && r.json?.setup?.enabledAutomationRuleCount === 3 && r.json?.setup?.notificationStepCount === 1 && r.json?.setup?.actionStepCount === 3);
    r = await api('POST', '/api/eventcenter/storage/cleanup', { body: { batchSize: 16 } });
    check('storage cleanup missing confirm', r.json?.code === 'confirmation_required' && r.json?.ret === 2);
    r = await api('POST', '/api/eventcenter/storage/cleanup', { body: { confirm: 'CLEANUP STORAGE', batchSize: 0 } });
    check('storage cleanup invalid batch size', r.json?.code === 'invalid_batch_size' && r.json?.ret === 3);
    r = await api('POST', '/api/eventcenter/storage/cleanup', { body: { confirm: 'CLEANUP STORAGE', batchSize: 32 } });
    check('storage cleanup ret0 result', r.json?.ret === 0 && r.json?.compactionPending === false && typeof r.json.deleted === 'number' && typeof r.json.freedBytes === 'number' && r.json.result?.done === true && r.json.result.scanned > 0);
    r = await api('POST', '/api/eventcenter/storage/switch/preview', { body: { mode: 'memory' } });
    check('storage preview memory shape', r.json?.ret === 0 && r.json.preview?.target?.mode === 'memory' && r.json.preview?.target?.path === undefined && r.json.preview?.target?.eventCount === '0');
    const memToken = r.json.preview.previewToken;
    r = await api('POST', '/api/eventcenter/storage/switch', { body: { mode: 'memory', confirmed: true, previewToken: memToken } });
    check('storage switch to memory ret0', r.json?.ret === 0 && r.json.job?.sourceMode === 'persistent' && r.json.job?.targetMode === 'memory' && (r.json.job?.targetPath === undefined || r.json.job?.targetPath === ''));
    r = await api('GET', `/api/eventcenter/storage/jobs/${r.json.job.id}`);
    check('memory switch job completed', r.json?.ret === 0 && r.json.job?.state === 'completed');
    r = await api('GET', '/api/eventcenter/storage/status');
    check('storage memory preserved events', r.json?.ret === 0 && r.json.storage?.mode === 'memory' && Number(r.json.storage?.eventCount) >= 3);
    r = await api('POST', '/api/eventcenter/storage/switch/preview', { body: { mode: 'persistent' } });
    check('storage preview overwrite warning', r.json?.ret === 0 && r.json.preview?.targetOverwriteWarning === true);
    const backToken = r.json.preview.previewToken;
    r = await api('POST', '/api/eventcenter/storage/switch', { body: { mode: 'persistent', confirmed: true, previewToken: backToken, strategy: 'migrate_overwrite' } });
    check('storage switch back persistent ret0', r.json?.ret === 0 && r.json.job?.targetMode === 'persistent');
    await api('GET', `/api/eventcenter/storage/jobs/${r.json.job.id}`);
    r = await api('GET', '/api/eventcenter/storage/status');
    check('storage status back persistent', r.json?.ret === 0 && r.json.storage?.mode === 'persistent' && Number(r.json.storage?.physicalBytes) > 0 && Number(r.json.storage?.eventCount) >= 3);

    // cleanup-by-type + legacy cleanup
    r = await api('POST', '/api/eventcenter/events/cleanup-by-type/preview', { body: {} });
    check('cleanup preview empty body invalid', r.json?.code === 'invalid_request' && r.json?.ret === 1);
    r = await api('POST', '/api/eventcenter/events/cleanup-by-type/preview', { body: { allTypes: true, days: 0 } });
    check('cleanup preview nonpositive days invalid', r.json?.code === 'invalid_request' && r.json?.ret === 1);
    r = await api('POST', '/api/eventcenter/events/cleanup-by-type/preview', { body: { types: [], days: 30 } });
    check('cleanup preview empty types invalid', r.json?.code === 'invalid_request' && r.json?.ret === 1);
    r = await api('POST', '/api/eventcenter/events/cleanup-by-type/preview', { body: { allTypes: true, days: 30 } });
    check('cleanup preview allTypes shape', r.json?.ret === 0 && typeof r.json.cutoff === 'string' && r.json.deletable === 0 && Array.isArray(r.json.types) && r.json.types.length === 0);
    r = await api('POST', '/api/eventcenter/events/cleanup-by-type/preview', { body: { types: ['auth.login_failed', 'bogus.type'], days: 30 } });
    check('cleanup preview types echo', r.json?.ret === 0 && r.json.deletable === 0 && r.json.types?.length === 2 && r.json.types[0].type === 'auth.login_failed' && r.json.types[0].deletable === 0 && r.json.types[1].type === 'bogus.type');
    r = await api('POST', '/api/eventcenter/events/cleanup-by-type', { body: { id: 'nope', confirm: 'DELETE OLD EVENTS' } });
    check('cleanup start unknown preview expired', r.json?.code === 'event_cleanup_preview_expired' && r.json?.ret === 2);
    r = await api('POST', '/api/eventcenter/events/cleanup-by-type', { body: { id: 'nope' } });
    check('cleanup start missing confirm', r.json?.code === 'confirmation_required' && r.json?.ret === 1);
    r = await api('GET', '/api/eventcenter/events/cleanup-by-type/nope');
    check('cleanup status not started', r.json?.code === 'event_cleanup_not_started' && r.json?.ret === 2);
    r = await api('POST', '/api/eventcenter/events/cleanup', { body: { allTypes: true, days: 30, batchSize: 10 } });
    check('legacy cleanup missing confirm', r.json?.code === 'confirmation_required' && r.json?.ret === 2);
    r = await api('POST', '/api/eventcenter/events/cleanup', { body: { allTypes: true, days: 30, confirm: 'DELETE EVENTS', batchSize: 0 } });
    check('legacy cleanup invalid batch size', r.json?.code === 'invalid_batch_size' && r.json?.ret === 3);
    r = await api('POST', '/api/eventcenter/events/cleanup', { body: { allTypes: true, days: 30, confirm: 'DELETE EVENTS', batchSize: 10 } });
    check('legacy cleanup ret0 result', r.json?.ret === 0 && r.json?.compactionPending === false && r.json.result?.done === true && r.json.result.eventsDeleted === 0);

    r = await api('GET', '/api/eventcenter/incidents?limit=0');
    check('incidents invalid limit', r.json?.code === 'invalid_query' && r.json?.ret === 1);
    r = await api('GET', '/api/eventcenter/incidents/incident_missing');
    check('incident detail missing invalid_incident_id', r.json?.code === 'invalid_incident_id' && r.json?.ret === 1);
    r = await api('POST', '/api/eventcenter/incidents/incident_missing/action', { body: {} });
    check('incident action missing invalid_incident_id', r.json?.code === 'invalid_incident_id' && r.json?.ret === 1);
  }

  // ---- restart persistence + post-restart runtime ----
  {
    const latestConfigRev = (await api('GET', '/api/eventcenter/config')).json?.config?.revision;
    await stopServer();
    startServer();
    check('restart server listens', await waitPort(), serverLog.slice(-1000));
    token = await login();
    check('restart login works', typeof token === 'string' && token.length > 20);

    let r = await api('GET', '/api/eventcenter/config');
    check('config persisted after restart', r.json?.ret === 0 && r.json.config?.master?.enabled === true && r.json.config?.master?.intakeCapacity === 1024 && r.json.config?.instanceName === 'e2e-node' && r.json.config?.maxStorageBytes === 16777216 && r.json.config?.storageMode === 'persistent' && r.json.config?.revision?.startsWith('event-settings-v1-'));
    check('config revision persists across restart', r.json?.config?.revision === latestConfigRev);
    r = await api('GET', '/api/eventcenter/processors');
    check('processors persisted after restart', r.json?.ret === 0 && r.json.list.find(x => x.eventType === 'auth.login_failed')?.mode === 'automate' && r.json.list.find(x => x.eventType === 'auth.login_succeeded')?.mode === 'record' && r.json.list.find(x => x.eventType === 'host.cpu_high')?.mode === 'record');
    r = await api('GET', '/api/eventcenter/events?limit=100');
    check('events persisted after restart', r.json?.ret === 0 && r.json.list.some(e => e.id === failedEv.id) && r.json.list.some(e => e.id === succEv.id) && r.json.list.length >= 4);
    r = await api('GET', `/api/eventcenter/events/${failedEv.id}`);
    check('event detail/trace persisted after restart', r.json?.ret === 0 && r.json.event?.payload?.reason === 'invalid_credentials' && r.json.trace?.deliveryIds?.includes(manualDeliveryId));
    r = await api('GET', '/api/eventcenter/automation-rules');
    check('rules persisted after restart', r.json?.ret === 0 && r.json.list.some(x => x.id === failRule.id && x.version === 1) && r.json.list.some(x => x.id === okRule.id && x.version === 2 && x.name === 'OkRuleUpdated') && r.json.list.some(x => x.id === slowRule.id));
    r = await api('GET', '/api/eventcenter/actions/instances');
    check('actions persisted after restart', r.json?.ret === 0 && r.json.list.some(x => x.id === okAction.id && x.version === 2 && x.name === 'OkActionUpdated') && r.json.list.some(x => x.id === failAction.id));
    r = await api('GET', '/api/eventcenter/gateway-push/connections');
    check('gateway connection persisted after restart', r.json?.ret === 0 && r.json.list.some(x => x.id === gatewayConn.id && x.version === 2 && x.name === 'E2EGW2' && x.passwordSet === true));
    r = await api('GET', '/api/eventcenter/storage/status');
    check('storage persistent after restart', r.json?.ret === 0 && r.json.storage?.mode === 'persistent' && Number(r.json.storage?.physicalBytes) > 0 && Number(r.json.storage?.eventCount) >= 4);
    r = await api('GET', '/api/eventcenter/audit?limit=10');
    check('audit persisted after restart', r.json?.ret === 0 && r.json.list.length > 0 && r.json.list.some(x => x.action === 'eventcenter.storage.switch' && x.actor === 'lucky' && x.outcome === 'success'));
    r = await api('GET', '/api/eventcenter/action-outbox?limit=100');
    check('outbox persisted after restart', r.json?.ret === 0 && !r.json.list.some(x => x.id === blockedItem.id) && r.json.list.some(x => x.state === 'abandoned' && x.lastErrorCode === 'executor_failed') && r.json.stats.blocked === r.json.globalStats.blocked);

    // message channels persistence
    r = await api('GET', '/api/message-channels/channels');
    const persistedDing = r.json?.list?.find(c => c.id === dingChannel.id);
    check('message channels persisted after restart', r.json?.ret === 0 && r.json.list.length === 5 && persistedDing?.name === 'Overwritten Ding' && persistedDing?.secrets?.webhookUrl?.secretConfigured === true && r.json.list.some(c => c.id === telegramChannel.id) && r.json.list.some(c => c.id === smtpChannel.id));
    r = await api('GET', `/api/message-channels/channels/${dingChannel.id}/credentials?version=${persistedDing.version}`);
    check('channel protected secret persisted', r.json?.ret === 0 && r.json.credentials?.webhookUrl === HOOK_URL && r.json.credentials?.signingSecret === 'sign-secret-2');
    r = await api('GET', '/api/message-channels/message-plans');
    check('message plans persisted after restart', r.json?.ret === 0 && r.json.list.some(p => p.id === persistPlan.id && p.name === 'Persist Plan'));
    r = await api('GET', '/api/message-channels/queue-storage');
    check('queue storage settings/mode persisted', r.json?.ret === 0 && r.json.mode === 'persistent' && r.json.includeQueueInBackup === true && r.json.settings?.maxPending === 1200 && r.json.settings?.completedSeconds === 172800);
    r = await api('GET', '/api/message-channels/network-defaults');
    check('network defaults persisted direct', r.json?.ret === 0 && r.json.settings?.networkPolicy?.proxyMode === 'direct' && r.json.settings?.proxySecret?.secretConfigured === false);
    r = await api('POST', '/api/message-channels/native-templates/trial', { headers: { 'Idempotency-Key': idemHex() }, body: { channelId: dingChannel.id, receiptOnly: true, input: nativePreviewInput() } });
    check('trial receipt only missing after restart (key new)', r.json?.ret === 1 && r.json?.code === 'trial_receipt_unavailable');
    hooks = [];
    r = await api('POST', `/api/message-channels/channels/${dingChannel.id}/test`);
    await sleep(50);
    check('channel test works after restart', r.json?.result?.success === true && hooks.length === 1);

    // rules execute after restart
    const bad = await loginAt('lucky', 'restart-trigger');
    check('post-restart login failure ret2', bad.ret === 2);
    await sleep(2300);
    check('rules dispatched real hook after restart', hooks.some(x => x.path.includes('/robot/send') && x.json?.msgtype === 'markdown' && x.json.markdown?.text?.includes('账号或密码错误')));
    check('rules dispatched action after restart', hooks.some(x => x.path === '/action-ok' && x.json?.eventType === 'auth.login_failed'));
    r = await api('GET', '/api/eventcenter/events?limit=100');
    const newEv = r.json.list.find(e => e.type === 'auth.login_failed' && e.id !== failedEv.id && e.payload?.reason === 'invalid_credentials');
    check('post-restart trigger event stored', !!newEv);
    r = await api('GET', `/api/eventcenter/events/${newEv.id}`);
    check('post-restart event trace rules', r.json?.ret === 0 && r.json.trace?.automationRuleIds?.length >= 3 && r.json.trace?.deliveryIds?.length >= 1 && r.json.trace?.invocationIds?.length >= 1);

    // deletion semantics
    r = await api('DELETE', `/api/eventcenter/events/${newEv.id}`, { body: {} });
    check('event delete missing confirm confirmation_required', r.json?.code === 'confirmation_required' && r.json?.ret === 2);
    r = await api('DELETE', `/api/eventcenter/events/${newEv.id}`, { body: { confirm: 'wrong' } });
    check('event delete wrong confirm confirmation_required', r.json?.code === 'confirmation_required' && r.json?.ret === 2);
    r = await api('DELETE', '/api/eventcenter/events/ev_missing', { body: { confirm: 'ev_missing' } });
    check('event delete missing invalid_event_id', r.json?.code === 'invalid_event_id' && r.json?.ret === 1);
    r = await api('DELETE', `/api/eventcenter/events/${newEv.id}`, { body: { confirm: newEv.id } });
    check('event delete valid ret0', r.json?.ret === 0);
    r = await api('GET', `/api/eventcenter/events/${newEv.id}`);
    check('deleted event gone', r.json?.code === 'invalid_event_id' && r.json?.ret === 1);
    r = await api('GET', '/api/eventcenter/events?type=auth.login_failed&limit=1');
    const selEv = r.json.list[0];
    r = await api('DELETE', '/api/eventcenter/events', { body: { ids: [], confirm: 'DELETE SELECTED EVENTS' } });
    check('selected delete empty ids invalid_request', r.json?.code === 'invalid_request' && r.json?.ret === 1);
    r = await api('DELETE', '/api/eventcenter/events', { body: { ids: [selEv.id], confirm: 'wrong' } });
    check('selected delete wrong confirm confirmation_required', r.json?.code === 'confirmation_required' && r.json?.ret === 2);
    r = await api('DELETE', '/api/eventcenter/events', { body: { ids: [selEv.id, 'ev_missing'], confirm: 'DELETE SELECTED EVENTS' } });
    check('selected delete valid plus missing ids', r.json?.ret === 0 && r.json.deletedIds?.length === 1 && r.json.deletedIds[0] === selEv.id && r.json.missingIds?.length === 1 && r.json.missingIds[0] === 'ev_missing' && Array.isArray(r.json.pendingIds));
    r = await api('GET', `/api/eventcenter/events/${selEv.id}`);
    check('selected deleted event gone', r.json?.code === 'invalid_event_id' && r.json?.ret === 1);

    r = await api('DELETE', `/api/eventcenter/gateway-push/connections/${gatewayConn.id}`);
    check('gateway delete missing expectedVersion failed', r.json?.code === 'gateway_connection_failed' && r.json?.ret === 2);
    r = await api('DELETE', `/api/eventcenter/gateway-push/connections/${gatewayConn.id}?expectedVersion=1`);
    check('gateway delete stale version failed', r.json?.code === 'gateway_connection_failed' && r.json?.ret === 2);
    r = await api('DELETE', `/api/eventcenter/gateway-push/connections/${gatewayConn.id}?expectedVersion=2`);
    check('gateway delete valid ret0', r.json?.ret === 0);
    r = await api('GET', '/api/eventcenter/gateway-push/connections');
    check('gateway connections empty after delete', r.json?.ret === 0 && r.json.list.length === 0);

    // runtime reset / restore resume
    r = await api('POST', '/api/eventcenter/storage/runtime/reset', { body: {} });
    check('runtime reset missing scope/confirm', r.json?.code === 'confirmation_required' && r.json?.ret === 3);
    r = await api('POST', '/api/eventcenter/storage/runtime/reset', { body: { scope: 'store', confirm: 'wrong' } });
    check('runtime reset wrong confirm', r.json?.code === 'confirmation_required' && r.json?.ret === 3);
    r = await api('POST', '/api/eventcenter/storage/runtime/reset', { body: { scope: 'store', confirm: 'CLEAR EVENT STORE' } });
    check('runtime reset store ret0', r.json?.ret === 0 && r.json.scope === 'store');
    r = await api('GET', '/api/eventcenter/events');
    check('runtime reset clears events', r.json?.ret === 0 && r.json.list.length === 0);
    r = await api('GET', '/api/eventcenter/action-outbox');
    check('runtime reset clears outbox', r.json?.ret === 0 && r.json.list.length === 0);
    r = await api('GET', '/api/eventcenter/automation-executions');
    check('runtime reset clears executions', r.json?.ret === 0 && r.json.list.length === 0);
    r = await api('GET', '/api/eventcenter/audit?limit=5');
    check('runtime reset audited', r.json?.ret === 0 && r.json.list.some(x => x.action === 'eventcenter.storage.runtime_reset'));
    r = await api('POST', '/api/eventcenter/storage/runtime/reset', { body: { scope: 'runtime', confirm: 'CLEAR RUNTIME DATA' } });
    check('runtime reset runtime scope ret0', r.json?.ret === 0 && r.json.scope === 'runtime');
    r = await api('POST', '/api/eventcenter/storage/restored-tasks/resume', { body: {} });
    check('resume missing confirm confirmation_required', r.json?.code === 'confirmation_required' && r.json?.ret === 3);
    r = await api('POST', '/api/eventcenter/storage/restored-tasks/resume', { body: { confirm: 'RESUME RESTORED TASKS' } });
    check('resume missing restoreId invalid_request', r.json?.code === 'invalid_request' && r.json?.ret === 1);
    r = await api('POST', '/api/eventcenter/storage/restored-tasks/resume', { body: { confirm: 'RESUME RESTORED TASKS', restoreId: 'restore_e2e' } });
    check('resume valid ret0 resumed 0', r.json?.ret === 0 && r.json.resumed === 0);
    check('restart hooks captured runtime dispatches', hooks.some(x => x.path === '/action-ok') && hooks.some(x => x.path.includes('/robot/send') && x.json?.msgtype === 'markdown'));
  }

  console.log(`\nT8 MESSAGE+EVENT E2E RESULT: ${passed} passed, ${failed} failed`);
  if (passed < 150) { console.log(`FAIL  assertion count below 150 (${passed})`); failed++; }
  if (failed > 0) {
    console.log('FAILURES:\n' + failures.map(f => ' - ' + f).join('\n'));
    process.exitCode = 1;
  }
} catch (err) {
  console.error('E2E ERROR:', err);
  console.error('server log tail:\n' + serverLog.slice(-5000));
  failed++;
  process.exitCode = 1;
} finally {
  await stopServer();
  try { hookServer.close(); } catch {}
  try { for (const s of slowSockets) s.destroy(); slowServer.close(); } catch {}
  try { gwServer.close(); } catch {}
  try { fs.rmSync(tmpRoot, { recursive: true, force: true }); } catch {}
}
