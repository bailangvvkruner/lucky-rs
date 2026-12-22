// Dedicated restored-go G10 messagechannels E2E.
// Covers auth, channel types/catalog, CRUD/order/bulk/export/import, templates,
// message plans, queue settings/storage/cleanup/waiting, network defaults,
// recipients/bindings/command replies, real webhook dispatch/trial, and restart persistence.
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';

const ROOT = path.resolve(import.meta.dirname, '..');
const BIN = process.env.RESTORED_GO_BIN || path.join(ROOT, 'bin/lucky-restored');
const WEB = process.env.RESTORED_GO_WEB || '/workspace/lucky-official/site';
const HTTP_PORT = Number(process.env.E2E_PORT || 19051);
const HTTPS_PORT = HTTP_PORT + 1;
const PASSWORD = 'e2e-pass-123';
const BASE = `http://127.0.0.1:${HTTP_PORT}`;
const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'restored-go-messagechannels-'));
const dataDir = path.join(tmpRoot, 'data');
let proc = null, serverLog = '', passed = 0, failed = 0;
const failures = [];
function check(name, cond, extra = '') {
  if (cond) { passed++; console.log(`  ok  ${name}`); }
  else { failed++; failures.push(`${name}${extra ? ': ' + extra : ''}`); console.log(`FAIL  ${name}${extra ? ': ' + extra : ''}`); }
}
const sleep = ms => new Promise(r => setTimeout(r, ms));

// Local webhook receiver
let hookBodies = [];
let hookFail = false;
const hookServer = http.createServer((req, res) => {
  let body = '';
  req.on('data', c => body += c);
  req.on('end', () => {
    let json = null; try { json = JSON.parse(body); } catch {}
    hookBodies.push({ path: req.url, headers: req.headers, body, json });
    if (hookFail) {
      res.writeHead(500, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ errcode: 500, errmsg: 'mock failure' }));
      return;
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ errcode: 0, errmsg: 'ok' }));
  });
});
await new Promise(r => hookServer.listen(0, '127.0.0.1', r));
const HOOK_PORT = hookServer.address().port;
const HOOK_URL = `http://127.0.0.1:${HOOK_PORT}/robot/send?access_token=e2e-token`;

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
  const text = await r.text();
  let json = null; try { json = JSON.parse(text); } catch {}
  return { status: r.status, text, json };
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

const nativePreviewInput = (extra = {}) => ({
  channelType: 'dingtalk', eventType: 'auth.login_succeeded', profileId: 'markdown', locale: 'zh-CN',
  planDraft: { id: '', name: 'E2E Draft', version: 0, channelType: 'dingtalk', schemaVersion: 2, deliveryLocale: 'zh-CN', preferredFormats: { default: 'markdown', events: {} }, variants: [] },
  previewMode: 'delivery', sampleId: 'standard', sourcePreset: 'local', instanceName: 'LuckyE2E',
  ...extra,
});

let token = '';
let dingChannel = null, smtpChannel = null, telegramChannel = null, importedChannel = null;
let createdAtStart = 0;

try {
  await start();
  token = await login();

  // ---- auth ----
  {
    const r = await api('GET', '/api/message-channels/channels');
    check('unauth channels ret -1', r.json?.ret === -1 && r.json?.msg === 'login invalid', JSON.stringify(r.json));
    const r2 = await api('GET', '/api/message-channels/channels', { token });
    check('auth channels empty list', r2.json?.ret === 0 && Array.isArray(r2.json?.list) && r2.json.list.length === 0, JSON.stringify(r2.json));
  }

  // ---- types / catalog / native templates ----
  {
    let r = await api('GET', '/api/message-channels/types', { token });
    check('types list 12', r.json?.ret === 0 && Array.isArray(r.json?.list) && r.json.list.length === 12, JSON.stringify(r.json).slice(0, 200));
    const ding = r.json?.list?.find(x => x.type === 'dingtalk');
    check('dingtalk type schema/defaults', ding && ding.configSchema?.some(f => f.name === 'webhookUrl' && f.type === 'secret') && ding.defaults?.attemptTimeout > 0);
    r = await api('GET', '/api/message-channels/native-templates/catalog', { token });
    check('catalog shape', r.json?.ret === 0 && Array.isArray(r.json?.events) && r.json.events.length >= 70 && Array.isArray(r.json?.commandReplies) && r.json.functions?.includes('label') && r.json.limits?.executionSteps > 0);
    r = await api('GET', '/api/message-channels/native-templates/effective?channelType=dingtalk&eventType=auth.login_succeeded&profileId=markdown&locale=zh-CN', { token });
    check('native effective', r.json?.ret === 0 && r.json?.custom === false && r.json?.template?.engine === 'go-template-v1' && r.json.template.version === 11 && r.json.template.fields?.body && r.json.template.fields?.title);
    r = await api('POST', '/api/message-channels/native-templates/preview', { token, body: nativePreviewInput() });
    check('native preview shape', r.json?.ret === 0 && r.json.custom === false && r.json.styleOnly === true && r.json.context?.display?.title && r.json.rendered?.body?.includes('LuckyE2E') && r.json.sample?.payload?.account === 'sample-user' && r.json.fields?.title, JSON.stringify(r.json).slice(0, 300));
    r = await api('POST', '/api/message-channels/native-templates/preview', { token, body: nativePreviewInput({ previewMode: 'plan' }) });
    check('native preview invalid previewMode', r.json?.ret === 1 && r.json?.code === 'invalid_request', JSON.stringify(r.json));
    r = await api('POST', '/api/message-channels/native-templates/preview', { token, body: nativePreviewInput({ testTarget: { channelInstanceId: 'x' } }) });
    check('shared preview rejects testTarget', r.json?.ret === 1 && r.json?.code === 'invalid_request', JSON.stringify(r.json));
    r = await api('POST', '/api/message-channels/native-templates/diagnostics', { token, body: { channelType: 'dingtalk', eventType: 'auth.login_succeeded', profileId: 'markdown', locale: 'zh-CN', fields: { title: '{{.display.title}}', body: '{{if}}' } } });
    check('native diagnostics syntax issue', r.json?.ret === 0 && r.json.truncated === false && Array.isArray(r.json.issues) && r.json.issues.some(i => i.field === 'body' && i.code === 'syntax'), JSON.stringify(r.json));
    r = await api('POST', '/api/message-channels/native-templates/diagnostics', { token, body: { channelType: 'dingtalk', eventType: 'auth.login_succeeded', profileId: 'markdown', locale: 'zh-CN', fields: { title: 'ok' }, extra: true } });
    check('native diagnostics strict input', r.json?.ret === 1 && r.json?.code === 'invalid_request', JSON.stringify(r.json));
    r = await api('POST', '/api/message-channels/native-templates/preview', { token, body: nativePreviewInput({ planDraft: { ...nativePreviewInput().planDraft, variants: [{ eventType: 'auth.login_succeeded', profileId: 'markdown', locale: 'zh-CN', engine: 'go-template-v1', fields: { title: 'Custom {{.display.title}}', body: 'Custom body {{.account}}' } }] } }) });
    check('native preview custom variant', r.json?.ret === 0 && r.json.custom === true && r.json.styleOnly === false && r.json.rendered?.body === 'Custom body sample-user' && r.json.rendered?.title?.startsWith('Custom '), JSON.stringify(r.json).slice(0, 300));
  }

  // ---- queue storage default shape ----
  {
    let r = await api('GET', '/api/message-channels/queue-storage', { token });
    const j = r.json;
    check('queue-storage default memory shape', j?.ret === 0 && j.mode === 'memory' && j.includeQueueInBackup === false && j.capacity?.limitBytes === 4194304 && j.capacity?.state === 'ready' && j.settings?.maxPending === 1000 && j.settings?.defaultExpirySeconds === 900 && j.status?.deliveryCount === 0 && j.writable === true && j.protectedCapacity?.Count > 0, JSON.stringify(j).slice(0, 400));
    r = await api('GET', '/api/message-channels/queue-storage', { token });
    const r2 = await api('PUT', '/api/message-channels/queue-storage', { token, body: { includeQueueInBackup: true } });
    check('queue-storage PUT partial backup', r2.json?.ret === 0 && r2.json.mode === 'memory' && r2.json.includeQueueInBackup === true, JSON.stringify(r2.json));
    r = await api('PUT', '/api/message-channels/queue-storage', { token, body: { mode: 'persistent', includeQueueInBackup: true } });
    check('queue-storage PUT persistent', r.json?.ret === 0 && r.json.mode === 'persistent' && r.json.includeQueueInBackup === true && r.json.writable === true, JSON.stringify(r.json));
    r = await api('GET', '/api/message-channels/queue-storage', { token });
    check('queue-storage persistent limit/path', r.json?.mode === 'persistent' && r.json.capacity?.limitBytes === 4194304 && typeof r.json.status?.path === 'string' && r.json.status.path.includes('messagechannels-gateway-queue'), JSON.stringify(r.json).slice(0, 400));
    check('queue storage dir exists', fs.existsSync(path.join(dataDir, 'messagechannels-gateway-queue')));
    r = await api('PUT', '/api/message-channels/queue-storage', { token, body: {} });
    check('queue-storage PUT empty invalid', r.json?.ret === 1 && r.json?.code === 'invalid_request', JSON.stringify(r.json));
    r = await api('PUT', '/api/message-channels/queue-settings', { token, body: {} });
    check('queue-settings missing invalid', r.json?.ret === 1 && r.json?.code === 'invalid_request', JSON.stringify(r.json));
    const cur = (await api('GET', '/api/message-channels/queue-storage', { token })).json;
    r = await api('PUT', '/api/message-channels/queue-settings', { token, body: cur.settings });
    check('queue-settings valid no-op', r.json?.ret === 0 && r.json.settings?.maxPending === 1000, JSON.stringify(r.json));
    r = await api('PUT', '/api/message-channels/queue-settings', { token, body: { ...cur.settings, maxPending: 0 } });
    check('queue-settings low maxPending invalid', r.json?.ret === 1 && r.json?.code === 'invalid_request', JSON.stringify(r.json));
    r = await api('PUT', '/api/message-channels/queue-settings', { token, body: { ...cur.settings, maxPending: 1200, maxPrincipalPending: 300, completedSeconds: 172800 } });
    check('queue-settings update values', r.json?.ret === 0 && r.json.settings.maxPending === 1200 && r.json.settings.completedSeconds === 172800, JSON.stringify(r.json));
  }

  // ---- network defaults ----
  {
    let r = await api('GET', '/api/message-channels/network-defaults', { token });
    const rev = r.json?.settings?.revision;
    check('network-defaults GET shape', r.json?.ret === 0 && typeof rev === 'string' && rev.startsWith('delivery-network-v1-') && r.json.settings.networkPolicy?.transportNetwork === 'tcp' && r.json.settings.networkPolicy?.proxyMode === 'direct' && r.json.settings.proxySecret?.secretConfigured === false && r.json.settings.inheritedChannelCount === 0, JSON.stringify(r.json));
    r = await api('PUT', '/api/message-channels/network-defaults', { token, body: { expectedRevision: rev, networkPolicy: { transportNetwork: 'tcp4', proxyMode: 'direct' } } });
    const rev2 = r.json?.settings?.revision;
    check('network-defaults PUT tcp4', r.json?.ret === 0 && rev2?.startsWith('delivery-network-v1-') && rev2 !== rev && r.json.settings.networkPolicy.transportNetwork === 'tcp4', JSON.stringify(r.json));
    r = await api('PUT', '/api/message-channels/network-defaults', { token, body: { expectedRevision: rev, networkPolicy: { transportNetwork: 'tcp', proxyMode: 'direct' } } });
    check('network-defaults stale conflict', r.json?.ret === 1 && r.json?.code === 'network_defaults_revision_conflict', JSON.stringify(r.json));
    r = await api('PUT', '/api/message-channels/network-defaults', { token, body: { expectedRevision: rev2, networkPolicy: { transportNetwork: 'nope', proxyMode: 'direct' } } });
    check('network-defaults invalid policy', r.json?.ret === 1 && r.json?.code === 'network_defaults_invalid', JSON.stringify(r.json));
    r = await api('PUT', '/api/message-channels/network-defaults', { token, body: { expectedRevision: rev2, networkPolicy: { transportNetwork: 'tcp', proxyMode: 'custom', proxyType: 'http', proxyAddr: 'http://127.0.0.1:8888' }, proxySecret: { action: 'replace', value: 'proxy-pass' } } });
    check('network-defaults custom proxy + secret', r.json?.ret === 0 && r.json.settings.networkPolicy.proxyMode === 'custom' && r.json.settings.proxySecret.secretConfigured === true, JSON.stringify(r.json));
    const rev3 = r.json.settings.revision;
    r = await api('PUT', '/api/message-channels/network-defaults', { token, body: { expectedRevision: rev3, networkPolicy: { transportNetwork: 'tcp', proxyMode: 'direct' }, proxySecret: { action: 'clear' } } });
    check('network-defaults restore direct', r.json?.ret === 0 && r.json.settings.networkPolicy.proxyMode === 'direct' && r.json.settings.proxySecret.secretConfigured === false, JSON.stringify(r.json));
  }

  // ---- channel validation + create ----
  {
    let r = await api('POST', '/api/message-channels/channels', { token, body: { name: 'Bad', type: 'dingtalk', enabled: true, config: { webhookUrl: HOOK_URL, messageType: 'markdown' }, secrets: {} } });
    check('channel rejects secret in config', r.json?.ret === 1 && r.json?.code === 'invalid_channel' && r.json?.args?.detail?.includes('must be supplied through protected channel secrets'), JSON.stringify(r.json));
    r = await api('POST', '/api/message-channels/channels', { token, body: { name: 'Bad', type: 'dingtalk', enabled: true, config: { messageType: 'markdown' }, secrets: {} } });
    check('channel requires secret webhookUrl', r.json?.ret === 1 && r.json?.code === 'invalid_channel' && r.json?.args?.detail === 'webhookUrl is required', JSON.stringify(r.json));
    r = await api('POST', '/api/message-channels/channels', { token, body: { name: 'Bad', type: 'dingtalk', enabled: true, config: { messageType: 'markdown' }, secrets: { webhookUrl: { action: 'replace', value: 'http://127.0.0.1/x' } } } });
    check('dingtalk webhook requires access_token', r.json?.ret === 1 && r.json?.code === 'invalid_channel' && r.json?.args?.detail?.includes('access_token'), JSON.stringify(r.json));
    r = await api('POST', '/api/message-channels/channels', { token, body: { name: 'Bad', type: 'nope', enabled: true, config: {}, secrets: {} } });
    check('unknown channel type', r.json?.ret === 1 && r.json?.code === 'invalid_channel', JSON.stringify(r.json));

    r = await api('POST', '/api/message-channels/channels', { token, body: { name: 'Ding One', type: 'dingtalk', enabled: true, config: { messageType: 'markdown', atMobiles: ['13800000000'], atAll: false }, secrets: { webhookUrl: { action: 'replace', value: HOOK_URL }, signingSecret: { action: 'replace', value: 'sign-secret' } }, networkPolicy: { proxyMode: 'inherit' }, deliveryPolicy: {}, messageLocale: 'zh-CN' } });
    dingChannel = r.json?.channel;
    check('channel create dingtalk shape', r.json?.ret === 0 && /^channel_[0-9a-f]{16}$/.test(dingChannel?.id) && dingChannel.version === 1 && dingChannel.recipientRevision === 0 && dingChannel.secrets?.webhookUrl?.secretConfigured === true && dingChannel.secrets.webhookUrl.mask === '********' && dingChannel.secrets.webhookUrl.version === 1 && dingChannel.secrets.signingSecret?.secretConfigured === true && dingChannel.config.webhookUrl === undefined && dingChannel.resolvedNetwork?.inherited === true && dingChannel.resolvedNetwork?.transportNetwork === 'tcp' && dingChannel.deliveryPolicy?.attemptTimeout === 30000000000 && dingChannel.messageLocale === 'zh-CN', JSON.stringify(r.json).slice(0, 500));
    r = await api('POST', '/api/message-channels/channels', { token, body: { name: 'Ding One', type: 'dingtalk', enabled: false, config: { messageType: 'markdown', atMobiles: [], atAll: false }, secrets: { webhookUrl: { action: 'replace', value: HOOK_URL } }, networkPolicy: { proxyMode: 'inherit' }, deliveryPolicy: {}, messageLocale: 'zh-CN' } });
    const dup = r.json?.channel;
    check('duplicate name auto-renames on create', r.json?.ret === 0 && dup?.name === 'Ding One 2', JSON.stringify(r.json).slice(0, 250));
    // keep dup channel for order/export/import tests
    var dupChannel = dup;

    r = await api('GET', `/api/message-channels/channels/${dingChannel.id}/credentials?version=${dingChannel.version}`, { token });
    check('credentials reveal secrets', r.json?.ret === 0 && r.json.credentials?.webhookUrl === HOOK_URL && r.json.credentials?.signingSecret === 'sign-secret', JSON.stringify(r.json));
    r = await api('GET', `/api/message-channels/channels/${dingChannel.id}/credentials?version=999`, { token });
    check('credentials stale version conflict', r.json?.ret === 1 && r.json?.code === 'channel_version_conflict', JSON.stringify(r.json));
    r = await api('GET', '/api/message-channels/channels/channel_nope/credentials', { token });
    check('credentials missing invalid_request', r.json?.ret === 1 && r.json?.code === 'invalid_request', JSON.stringify(r.json));

    // update: replace secret and keep secret
    r = await api('PUT', `/api/message-channels/channels/${dingChannel.id}`, { token, body: { id: dingChannel.id, name: 'Ding One Updated', type: 'dingtalk', enabled: true, config: dingChannel.config, secrets: { webhookUrl: { action: 'keep' }, signingSecret: { action: 'replace', value: 'sign-secret-2' } }, networkPolicy: dingChannel.networkPolicy, deliveryPolicy: dingChannel.deliveryPolicy, messageLocale: 'zh-CN', version: dingChannel.version } });
    dingChannel = r.json?.channel;
    check('channel update version++ and secret rotation', r.json?.ret === 0 && dingChannel.version === 2 && dingChannel.name === 'Ding One Updated' && dingChannel.secrets.webhookUrl.version === 1 && dingChannel.secrets.signingSecret.version === 2 && dingChannel.resolvedNetwork?.inherited === true, JSON.stringify(r.json).slice(0, 400));
    r = await api('GET', `/api/message-channels/channels/${dingChannel.id}/credentials?version=${dingChannel.version}`, { token });
    check('rotated secret credential', r.json?.credentials?.signingSecret === 'sign-secret-2' && r.json?.credentials?.webhookUrl === HOOK_URL, JSON.stringify(r.json));
    r = await api('PUT', `/api/message-channels/channels/${dingChannel.id}`, { token, body: { id: dingChannel.id, name: 'Stale', type: 'dingtalk', enabled: true, config: dingChannel.config, secrets: { webhookUrl: { action: 'keep' } }, networkPolicy: dingChannel.networkPolicy, deliveryPolicy: dingChannel.deliveryPolicy, messageLocale: 'zh-CN', version: 1 } });
    check('channel update stale version conflict', r.json?.ret === 1 && r.json?.code === 'channel_version_conflict' && r.json?.messageKey === 'eventcenter.deliveryChannels.errors.channel_version_conflict', JSON.stringify(r.json));
  }

  // ---- real webhook channel test + trial + idempotency ----
  {
    hookBodies = [];
    let r = await api('POST', `/api/message-channels/channels/${dingChannel.id}/test`, { token });
    await sleep(50);
    check('channel test real webhook success', r.json?.ret === 0 && r.json?.result?.success === true && typeof r.json.result.duration === 'number' && r.json.result.networkDiagnostics?.target === `http://127.0.0.1:${HOOK_PORT}/[redacted]` && r.json.result.networkDiagnostics?.proxy === 'direct' && r.json.result.networkDiagnostics?.tlsVerification === 'enabled', JSON.stringify(r.json));
    check('channel test captured dingtalk POST', hookBodies.length === 1 && hookBodies[0].path.includes('/robot/send') && hookBodies[0].path.includes('access_token=e2e-token') && hookBodies[0].path.includes('timestamp=') && hookBodies[0].path.includes('sign=') && hookBodies[0].json?.msgtype === 'markdown' && hookBodies[0].json?.markdown?.text && hookBodies[0].json?.at?.atMobiles?.[0] === '13800000000' && hookBodies[0].json?.at?.isAtAll === false, JSON.stringify(hookBodies[0]).slice(0, 400));

    r = await api('POST', '/api/message-channels/types/dingtalk/test', { token, body: { type: 'dingtalk', config: { messageType: 'markdown', atMobiles: [], atAll: false }, secrets: { webhookUrl: { action: 'replace', value: HOOK_URL } }, networkPolicy: { proxyMode: 'inherit' }, deliveryPolicy: {}, messageLocale: 'zh-CN' } });
    await sleep(50);
    check('type test dingtalk real webhook', r.json?.ret === 0 && r.json?.result?.success === true && hookBodies.length === 2, JSON.stringify(r.json));
    r = await api('POST', '/api/message-channels/channels/channel_nope/test', { token });
    check('channel test missing error', r.json?.ret === 1 && r.json?.code === 'channel_test_failed', JSON.stringify(r.json));

    // trial success + idempotency
    hookBodies = [];
    const idem1 = crypto.randomBytes(16).toString('hex');
    r = await api('POST', '/api/message-channels/native-templates/trial', { token, headers: { 'Idempotency-Key': idem1 }, body: { channelId: dingChannel.id, receiptOnly: false, input: { ...nativePreviewInput(), instanceName: 'LuckyTrial' } } });
    await sleep(50);
    check('native trial accepted', r.json?.ret === 0 && r.json?.accepted === true && r.json?.errorKind === '', JSON.stringify(r.json));
    check('native trial dispatched rendered event webhook', hookBodies.length === 1 && hookBodies[0].json?.markdown?.text?.includes('LuckyTrial') && hookBodies[0].json?.markdown?.text?.includes('登录成功') && typeof hookBodies[0].json?.markdown?.title === 'string', JSON.stringify(hookBodies[0]).slice(0, 500));
    r = await api('POST', '/api/message-channels/native-templates/trial', { token, headers: { 'Idempotency-Key': idem1 }, body: { channelId: dingChannel.id, receiptOnly: false, input: { ...nativePreviewInput(), instanceName: 'LuckyTrial' } } });
    await sleep(50);
    check('native trial idempotent no duplicate', r.json?.ret === 0 && r.json?.accepted === true && hookBodies.length === 1, JSON.stringify(r.json));
    r = await api('POST', '/api/message-channels/native-templates/trial', { token, headers: { 'Idempotency-Key': idem1 }, body: { channelId: dingChannel.id, receiptOnly: true, input: { ...nativePreviewInput(), instanceName: 'LuckyTrial' } } });
    check('native trial receiptOnly existing', r.json?.ret === 0 && r.json?.accepted === true && r.json?.receipt?.deliveryId?.startsWith('delivery_'), JSON.stringify(r.json));
    r = await api('POST', '/api/message-channels/native-templates/trial', { token, headers: { 'Idempotency-Key': crypto.randomBytes(16).toString('hex') }, body: { channelId: dingChannel.id, receiptOnly: true, input: nativePreviewInput() } });
    check('native trial receiptOnly missing', r.json?.ret === 1 && r.json?.code === 'trial_receipt_unavailable', JSON.stringify(r.json));
    r = await api('POST', '/api/message-channels/native-templates/trial', { token, headers: { 'Idempotency-Key': 'bad' }, body: { channelId: dingChannel.id, receiptOnly: false, input: nativePreviewInput() } });
    check('native trial invalid idempotency key', r.json?.ret === 1 && r.json?.code === 'invalid_request', JSON.stringify(r.json));

    // failure path recorded in delivery
    const prevDingConfig = dingChannel;
    r = await api('PUT', `/api/message-channels/channels/${dingChannel.id}`, { token, body: { id: dingChannel.id, name: dingChannel.name, type: 'dingtalk', enabled: true, config: dingChannel.config, secrets: { webhookUrl: { action: 'replace', value: `http://127.0.0.1:${HOOK_PORT}/fail?access_token=x` }, signingSecret: { action: 'keep' } }, networkPolicy: dingChannel.networkPolicy, deliveryPolicy: dingChannel.deliveryPolicy, messageLocale: 'zh-CN', version: dingChannel.version } });
    dingChannel = r.json?.channel;
    hookFail = true;
    const idemFail = crypto.randomBytes(16).toString('hex');
    r = await api('POST', '/api/message-channels/native-templates/trial', { token, headers: { 'Idempotency-Key': idemFail }, body: { channelId: dingChannel.id, receiptOnly: false, input: nativePreviewInput() } });
    hookFail = false;
    check('native trial provider failure recorded', r.json?.ret === 1 && r.json?.code === 'delivery_failed' && r.json?.errorKind === 'http_status' && r.json?.receipt?.state === 'failed', JSON.stringify(r.json));
    // restore good URL
    r = await api('PUT', `/api/message-channels/channels/${dingChannel.id}`, { token, body: { id: dingChannel.id, name: dingChannel.name, type: 'dingtalk', enabled: true, config: dingChannel.config, secrets: { webhookUrl: { action: 'replace', value: HOOK_URL }, signingSecret: { action: 'keep' } }, networkPolicy: dingChannel.networkPolicy, deliveryPolicy: dingChannel.deliveryPolicy, messageLocale: 'zh-CN', version: dingChannel.version } });
    dingChannel = r.json?.channel;
    check('restore good webhook secret', r.json?.ret === 0 && dingChannel.secrets.webhookUrl.version === 3, JSON.stringify(r.json).slice(0, 250));

    // messaging preview with testTarget + native test
    r = await api('POST', '/api/messaging/native-templates/preview', { token, body: { ...nativePreviewInput(), testTarget: { channelInstanceId: dingChannel.id, recipientKey: '' } } });
    check('messaging preview testTarget renderToken', r.json?.ret === 0 && typeof r.json?.renderToken === 'string' && r.json.renderToken.length === 32 && r.json.target?.channelInstanceId === dingChannel.id, JSON.stringify(r.json).slice(0, 300));
    const rtok = r.json?.renderToken;
    hookBodies = [];
    r = await api('POST', '/api/messaging/native-templates/test', { token, body: { renderToken: rtok, idempotencyKey: crypto.randomBytes(16).toString('hex') } });
    await sleep(50);
    check('messaging native test dispatch', r.json?.ret === 0 && r.json?.accepted === true && hookBodies.length === 1, JSON.stringify(r.json).slice(0, 300));
  }

  // ---- event templates ----
  {
    let r = await api('GET', `/api/message-channels/channels/${dingChannel.id}/event-templates`, { token });
    check('event-templates initial', r.json?.ret === 0 && r.json?.templates?.revision === 0 && Array.isArray(r.json.templates.variants) && r.json.templates.variants.length === 0, JSON.stringify(r.json));
    const variants = [{ eventType: 'auth.login_succeeded', profileId: 'markdown', locale: 'zh-CN', engine: 'go-template-v1', fields: { title: 'T {{.display.title}}', body: 'B {{.account}}' } }];
    r = await api('PUT', `/api/message-channels/channels/${dingChannel.id}/event-templates`, { token, body: { expectedRevision: 0, variants } });
    check('event-templates PUT revision 1', r.json?.ret === 0 && r.json?.templates?.revision === 1 && r.json.templates.variants?.[0]?.fields?.body === 'B {{.account}}', JSON.stringify(r.json));
    r = await api('PUT', `/api/message-channels/channels/${dingChannel.id}/event-templates`, { token, body: { expectedRevision: 0, variants } });
    check('event-templates stale conflict', r.json?.ret === 1 && r.json?.code === 'channel_template_changed', JSON.stringify(r.json));
    r = await api('PUT', `/api/message-channels/channels/${dingChannel.id}/event-templates`, { token, body: { expectedRevision: 1, variants: [] } });
    check('event-templates clear revision 2', r.json?.ret === 0 && r.json?.templates?.revision === 2 && r.json.templates.variants.length === 0, JSON.stringify(r.json));
  }

  // ---- SMTP channel, recipients, recipient templates, command replies, bindings ----
  {
    let r = await api('POST', '/api/message-channels/channels', { token, body: { name: 'Email E2E', type: 'smtp', enabled: false, config: { host: '127.0.0.1', port: 2525, tlsMode: 'none', username: '', from: 'sender@example.com' }, secrets: {}, networkPolicy: { proxyMode: 'inherit' }, deliveryPolicy: {}, messageLocale: 'zh-CN' } });
    smtpChannel = r.json?.channel;
    check('smtp channel create shape', r.json?.ret === 0 && smtpChannel?.type === 'smtp' && smtpChannel.deliveryPolicy?.maxConcurrency === 1 && smtpChannel.deliveryPolicy?.minimumInterval === 1000000000 && Object.keys(smtpChannel.secrets || {}).length === 0, JSON.stringify(r.json).slice(0, 400));
    r = await api('GET', `/api/message-channels/channels/${smtpChannel.id}/recipients`, { token });
    check('recipients empty list null', r.json?.ret === 0 && r.json?.list === null && r.json?.recipientRevision === 0, JSON.stringify(r.json));
    r = await api('POST', `/api/message-channels/channels/${smtpChannel.id}/recipients`, { token, body: { version: smtpChannel.version, recipient: { name: 'Rec A', email: { to: 'a@b.c' } } } });
    smtpChannel = r.json?.channel;
    const recA = smtpChannel?.recipients?.[0];
    check('recipient add shape', r.json?.ret === 0 && smtpChannel.recipientRevision === 1 && smtpChannel.version === 2 && recA?.key?.length === 32 && recA.name === 'Rec A' && recA.email?.to === 'a@b.c' && recA.locale === 'zh-CN', JSON.stringify(r.json).slice(0, 400));
    r = await api('POST', `/api/message-channels/channels/${smtpChannel.id}/recipients`, { token, body: { version: smtpChannel.version, recipient: { name: 'Rec Bad', email: { to: 'bad@b.c', cc: '' } } } });
    check('recipient rejects empty cc', r.json?.ret === 1 && r.json?.code === 'invalid_recipient', JSON.stringify(r.json));
    r = await api('POST', `/api/message-channels/channels/${smtpChannel.id}/recipients`, { token, body: { version: smtpChannel.version, recipient: { name: 'Rec A', email: { to: 'dup@b.c' } } } });
    check('recipient duplicate name rejected', r.json?.ret === 1 && r.json?.code === 'invalid_recipient', JSON.stringify(r.json));
    r = await api('PUT', `/api/message-channels/channels/${smtpChannel.id}/recipients/${recA.key}`, { token, body: { name: 'Stale Rec', email: { to: 'a@b.c' }, expectedRevision: 0 } });
    check('recipient update stale conflict', r.json?.ret === 1 && r.json?.code === 'recipient_catalog_changed', JSON.stringify(r.json));
    r = await api('PUT', `/api/message-channels/channels/${smtpChannel.id}/recipients/${recA.key}`, { token, body: { name: 'Rec A Renamed', email: { to: 'a@b.c' }, expectedRevision: 1 } });
    smtpChannel = r.json?.channel;
    check('recipient update success', r.json?.ret === 0 && smtpChannel.recipientRevision === 2 && smtpChannel.recipients[0].name === 'Rec A Renamed' && smtpChannel.recipients[0].key === recA.key, JSON.stringify(r.json).slice(0, 400));
    r = await api('GET', `/api/message-channels/channels/${smtpChannel.id}/recipients/${recA.key}/references`, { token });
    check('recipient references empty', r.json?.ret === 0 && Array.isArray(r.json?.references) && r.json.references.length === 0, JSON.stringify(r.json));

    // recipient templates
    r = await api('GET', `/api/message-channels/channels/${smtpChannel.id}/recipient-templates`, { token });
    check('recipient-templates GET shape', r.json?.ret === 0 && r.json.channel?.channelType === 'smtp' && r.json.channel?.defaultProfile === 'email' && r.json.channel?.profiles?.[0]?.id === 'email' && r.json.deliveryProfileId === 'email' && Array.isArray(r.json.commonVariables) && Array.isArray(r.json.events) && r.json.events.length >= 70, JSON.stringify(r.json).slice(0, 350));
    r = await api('GET', `/api/message-channels/channels/${smtpChannel.id}/recipient-templates/default?eventType=auth.login_succeeded&profileId=email&locale=zh-CN`, { token });
    check('recipient-templates default email template', r.json?.ret === 0 && r.json.template?.engine === 'go-template-v1' && r.json.template.version === 11 && r.json.template.fields?.subject && r.json.template.fields?.text && r.json.template.fields?.html?.includes('doctype'), JSON.stringify(r.json).slice(0, 300));
    r = await api('GET', `/api/message-channels/channels/${smtpChannel.id}/recipient-templates/default?profileId=email&locale=zh-CN`, { token });
    check('recipient-templates default missing event invalid', r.json?.ret === 1 && r.json?.code === 'recipient_template_invalid', JSON.stringify(r.json));
    r = await api('POST', `/api/message-channels/channels/${smtpChannel.id}/recipient-templates/preview`, { token, body: { eventType: 'auth.login_succeeded', profileId: 'email', locale: 'zh-CN', fields: { subject: 'Hi {{.display.title}}' }, instanceName: 'LuckyE2E', sampleId: 'standard' } });
    check('recipient-templates preview missing fields error', r.json?.ret === 1 && r.json?.code === 'recipient_template_invalid' && r.json?.args?.detail === 'native variant must contain all fields', JSON.stringify(r.json));
    r = await api('POST', `/api/message-channels/channels/${smtpChannel.id}/recipient-templates/preview`, { token, body: { eventType: 'auth.login_succeeded', profileId: 'email', locale: 'zh-CN', fields: { subject: 'Hi {{.display.title}}', text: 'Text {{.account}} {{.message.source.instanceName}}', html: '<b>{{.display.title}}</b>' }, sourcePreset: 'local', instanceName: 'LuckyMail', sampleId: 'standard' } });
    check('recipient-templates preview renders fields', r.json?.ret === 0 && r.json.fields?.subject?.startsWith('Hi 管理后台') && r.json.fields?.text === 'Text sample-user LuckyMail' && r.json.fields?.html?.includes('<b>'), JSON.stringify(r.json));
    r = await api('POST', `/api/message-channels/channels/${smtpChannel.id}/recipient-templates/import`, { token, body: { format: 'lucky.messaging.template', version: 1, channelType: 'dingtalk', variants: [] } });
    check('recipient-templates import mismatch', r.json?.ret === 1 && r.json?.code === 'recipient_template_import_channel_mismatch', JSON.stringify(r.json));
    r = await api('POST', `/api/message-channels/channels/${smtpChannel.id}/recipient-templates/import`, { token, body: { hello: 'world' } });
    check('recipient-templates import invalid', r.json?.ret === 1 && r.json?.code === 'recipient_template_import_invalid', JSON.stringify(r.json));
    r = await api('POST', `/api/message-channels/channels/${smtpChannel.id}/recipient-templates/import`, { token, body: { format: 'lucky.messaging.template', version: 1, channelType: 'smtp', variants: [{ eventType: 'auth.login_succeeded', profileId: 'email', locale: 'zh-CN', engine: 'go-template-v1', fields: { subject: 'S {{.display.title}}', text: 'T {{.account}}', html: '<p>{{.display.title}}</p>' } }] } });
    check('recipient-templates import valid items', r.json?.ret === 0 && r.json.items?.length === 1 && r.json.items[0].status === 'new', JSON.stringify(r.json));

    // delete recipient
    r = await api('DELETE', `/api/message-channels/channels/${smtpChannel.id}/recipients/${recA.key}?expectedRevision=2`, { token });
    smtpChannel = r.json?.channel;
    check('recipient delete success', r.json?.ret === 0 && smtpChannel.recipientRevision === 3 && smtpChannel.version === 4 && (!smtpChannel.recipients || smtpChannel.recipients.length === 0), JSON.stringify(r.json).slice(0, 300));

    // telegram channel for command replies, connectors and bindings
    r = await api('POST', '/api/message-channels/channels', { token, body: { name: 'Tg E2E', type: 'telegram', enabled: false, config: { parseMode: 'HTML', disableLinkPreview: true, apiBase: 'https://api.telegram.org' }, secrets: { botToken: { action: 'replace', value: '123456:TESTTOKEN' } }, networkPolicy: { proxyMode: 'inherit' }, deliveryPolicy: {}, messageLocale: 'zh-CN' } });
    telegramChannel = r.json?.channel;
    check('telegram connector channel create', r.json?.ret === 0 && telegramChannel?.type === 'telegram' && telegramChannel.config?.apiBase === 'https://api.telegram.org' && telegramChannel.deliveryPolicy?.minimumInterval === 0, JSON.stringify(r.json).slice(0, 400));
    r = await api('POST', `/api/message-channels/channels/${telegramChannel.id}/recipient-binding`, { token, body: { version: telegramChannel.version, scope: 'direct', name: 'Telegram Target' } });
    const binding = r.json?.binding;
    check('recipient-binding create pending', r.json?.ret === 0 && binding?.id?.startsWith('binding_') && binding.status === 'pending' && /^[0-9]{6}$/.test(binding.code), JSON.stringify(r.json));
    r = await api('GET', `/api/message-channels/channels/${telegramChannel.id}/recipient-binding/${binding.id}`, { token });
    check('recipient-binding GET', r.json?.ret === 0 && r.json.binding?.id === binding.id && r.json.binding.status === 'pending', JSON.stringify(r.json));
    r = await api('POST', `/api/message-channels/channels/${telegramChannel.id}/recipient-binding/${binding.id}/verify`, { token, body: { verifyCode: '000000' === binding.code ? '111111' : '000000' } });
    check('recipient-binding wrong code rejected', r.json?.ret === 1 && r.json?.code === 'recipient_binding_verify_failed', JSON.stringify(r.json));
    r = await api('POST', `/api/message-channels/channels/${telegramChannel.id}/recipient-binding/${binding.id}/verify`, { token, body: { verifyCode: binding.code } });
    check('recipient-binding verify success', r.json?.ret === 0 && r.json.binding?.status === 'completed', JSON.stringify(r.json));
    r = await api('POST', `/api/message-channels/channels/${dingChannel.id}/recipient-binding`, { token, body: { version: dingChannel.version, scope: 'direct', name: 'No Connector' } });
    check('recipient-binding unsupported channel', r.json?.ret === 1 && r.json?.code === 'recipient_binding_unavailable', JSON.stringify(r.json));

    r = await api('GET', `/api/message-channels/channels/${telegramChannel.id}/command-replies`, { token });
    check('command-replies GET telegram', r.json?.ret === 0 && Array.isArray(r.json.commands) && r.json.commands.length > 10 && r.json.settings?.revision === 0 && r.json.settings.locale === 'zh-CN', JSON.stringify(r.json).slice(0, 300));
    r = await api('PUT', `/api/message-channels/channels/${telegramChannel.id}/command-replies`, { token, body: { expectedRevision: 0, overrides: { 'lucky.module.cron.list': '{{.message.source.instanceName}}' } } });
    check('command-replies PUT override revision 1', r.json?.ret === 0 && r.json.settings?.revision === 1 && r.json.settings.overrides?.['lucky.module.cron.list'] === '{{.message.source.instanceName}}', JSON.stringify(r.json).slice(0, 300));
    r = await api('PUT', `/api/message-channels/channels/${telegramChannel.id}/command-replies`, { token, body: { expectedRevision: 0, overrides: {} } });
    check('command-replies PUT stale conflict', r.json?.ret === 1 && r.json?.code === 'channel_command_replies_changed', JSON.stringify(r.json));
    r = await api('GET', `/api/message-channels/channels/${dingChannel.id}/command-replies`, { token });
    check('command-replies unsupported channel', r.json?.ret === 1 && r.json?.code === 'command_reply_unavailable', JSON.stringify(r.json));
    r = await api('GET', '/api/message-channels/native-templates/command-reply?channelType=telegram&action=lucky.module.cron.list&locale=zh-CN&scenario=standard', { token });
    check('native command-reply GET shape', r.json?.ret === 0 && r.json.sample?.message?.source && r.json.sample?.result && typeof r.json.source === 'string' && Array.isArray(r.json.variables), JSON.stringify(r.json).slice(0, 300));
    r = await api('POST', '/api/message-channels/native-templates/command-reply/preview', { token, body: { action: 'lucky.module.cron.list', channelType: 'telegram', locale: 'zh-CN', source: '{{.message.source.instanceName}}', sample: { message: { source: { instanceName: 'LuckyProbe' } }, result: {} } } });
    check('native command-reply preview render', r.json?.ret === 0 && r.json?.text === 'LuckyProbe', JSON.stringify(r.json));
    r = await api('GET', '/api/message-channels/native-templates/command-reply?channelType=dingtalk&action=lucky.module.cron.list&locale=zh-CN&scenario=standard', { token });
    check('native command-reply unsupported', r.json?.ret === 1 && r.json?.code === 'command_reply_unavailable', JSON.stringify(r.json));
  }

  // ---- message plans ----
  let persistPlan = null;
  {
    const body = { id: '', name: 'E2E Plan', version: 0, channelType: 'dingtalk', schemaVersion: 2, deliveryLocale: 'zh-CN', preferredFormats: { default: 'markdown', events: {} }, variants: [], commandReplies: {} };
    let r = await api('POST', '/api/message-channels/message-plans', { token, body: { ...body, impactVersion: '', expectedVersion: 0 } });
    let plan = r.json?.plan;
    check('plan create shape', r.json?.ret === 0 && /^plan_[0-9a-f]{16}$/.test(plan?.id) && plan.version === 1 && plan.preferredFormats?.default === 'markdown' && plan.preferredFormats?.events === undefined && Array.isArray(plan.variants), JSON.stringify(r.json));
    r = await api('POST', '/api/message-channels/message-plans', { token, body: { ...body, impactVersion: '', expectedVersion: 0 } });
    check('plan duplicate name invalid', r.json?.ret === 1 && r.json?.code === 'native_template_invalid', JSON.stringify(r.json));
    r = await api('GET', '/api/message-channels/message-plans', { token });
    check('plan list summary', r.json?.ret === 0 && Array.isArray(r.json.list) && r.json.list.some(p => p.id === plan.id && p.eventCount === 0 && Array.isArray(p.references) && Array.isArray(p.channels)), JSON.stringify(r.json).slice(0, 300));
    r = await api('GET', `/api/message-channels/message-plans/${plan.id}`, { token });
    check('plan get shape', r.json?.ret === 0 && r.json.configurationError === '' && r.json.plan?.id === plan.id, JSON.stringify(r.json));
    r = await api('GET', '/api/message-channels/message-plans/plan_nope', { token });
    check('plan get missing unavailable', r.json?.ret === 1 && r.json?.code === 'message_plan_unavailable', JSON.stringify(r.json));
    r = await api('POST', `/api/message-channels/message-plans/${plan.id}/impact`, { token, body: { plan: { ...plan, commandReplies: {} }, expectedVersion: plan.version } });
    const impactVersion = r.json?.impact?.version;
    check('plan impact shape', r.json?.ret === 0 && /^[0-9a-f]{64}$/.test(impactVersion || '') && r.json.impact.planVersion === 1 && Array.isArray(r.json.impact.changedVariants) && r.json.impact.formatChanged === false && r.json.impact.localeChanged === false, JSON.stringify(r.json));
    r = await api('PUT', `/api/message-channels/message-plans/${plan.id}`, { token, body: { name: 'E2E Plan Updated', channelType: 'dingtalk', schemaVersion: 2, deliveryLocale: 'zh-CN', preferredFormats: plan.preferredFormats, variants: [{ eventType: 'auth.login_succeeded', profileId: 'markdown', locale: 'zh-CN', engine: 'go-template-v1', fields: { title: 'Plan {{.display.title}}', body: 'Plan body' } }], commandReplies: {}, impactVersion, expectedVersion: plan.version } });
    plan = r.json?.plan;
    check('plan update version 2', r.json?.ret === 0 && plan.version === 2 && plan.name === 'E2E Plan Updated' && plan.variants.length === 1, JSON.stringify(r.json).slice(0, 300));
    r = await api('PUT', `/api/message-channels/message-plans/${plan.id}`, { token, body: { name: 'Stale Plan', channelType: 'dingtalk', schemaVersion: 2, deliveryLocale: 'zh-CN', preferredFormats: plan.preferredFormats, variants: plan.variants, commandReplies: {}, impactVersion, expectedVersion: 1 } });
    check('plan update stale conflict', r.json?.ret === 1 && r.json?.code === 'message_plan_conflict', JSON.stringify(r.json));
    // create second plan for persistence, keep first for delete
    r = await api('POST', '/api/message-channels/message-plans', { token, body: { name: 'Persist Plan', channelType: 'dingtalk', schemaVersion: 2, deliveryLocale: 'zh-CN', preferredFormats: { default: 'markdown' }, variants: [], commandReplies: {}, expectedVersion: 0 } });
    persistPlan = r.json?.plan;
    check('persist plan create', r.json?.ret === 0 && persistPlan?.id?.startsWith('plan_'), JSON.stringify(r.json));
    r = await api('DELETE', `/api/message-channels/message-plans/${plan.id}`, { token, body: { expectedVersion: 2 } });
    check('plan delete success', r.json?.ret === 0 && Object.keys(r.json).length === 1, JSON.stringify(r.json));
    r = await api('DELETE', `/api/message-channels/message-plans/${plan.id}`, { token, body: { expectedVersion: 2 } });
    check('plan delete missing conflict', r.json?.ret === 1 && r.json?.code === 'message_plan_conflict', JSON.stringify(r.json));
  }

  // ---- order / bulk / export / import / delete ----
  {
    let r = await api('GET', '/api/message-channels/channels', { token });
    const list = r.json?.list || [];
    check('channels list 4', list.length === 4 && list.some(c => c.id === dingChannel.id) && list.some(c => c.id === smtpChannel.id) && list.some(c => c.id === telegramChannel.id), JSON.stringify(list.map(c => c.name)));
    const ids = list.map(c => c.id);
    r = await api('PUT', '/api/message-channels/channels/order', { token, body: { ids: [ids[2], ids[0], ids[3], ids[1]] } });
    check('channels order full reorder', r.json?.ret === 0 && Array.isArray(r.json.list) && r.json.list.length === 4 && r.json.list[0].id === ids[2] && r.json.list[1].id === ids[0], JSON.stringify(r.json).slice(0, 200));
    r = await api('PUT', '/api/message-channels/channels/order', { token, body: { ids: [ids[0]] } });
    check('channels order subset invalid', r.json?.ret === 1 && r.json?.code === 'invalid_channel_order', JSON.stringify(r.json));

    const tgBefore = telegramChannel;
    r = await api('PUT', '/api/message-channels/channels/bulk', { token, body: { ids: [telegramChannel.id], expectedVersions: { [telegramChannel.id]: telegramChannel.version }, enabled: true, networkPolicy: { transportNetwork: 'tcp', proxyMode: 'direct' } } });
    telegramChannel = r.json?.list?.[0];
    check('channels bulk update', r.json?.ret === 0 && telegramChannel?.enabled === true && telegramChannel?.version === tgBefore.version + 1 && telegramChannel?.networkPolicy?.proxyMode === 'direct' && telegramChannel?.resolvedNetwork?.inherited === false, JSON.stringify(r.json).slice(0, 350));
    r = await api('PUT', '/api/message-channels/channels/bulk', { token, body: { ids: [telegramChannel.id], expectedVersions: { [telegramChannel.id]: 1 }, enabled: false } });
    check('channels bulk stale version conflict', r.json?.ret === 1 && r.json?.code === 'channel_version_conflict', JSON.stringify(r.json));

    r = await api('GET', '/api/message-channels/channels/export', { token });
    const doc = r.json?.document;
    check('channels export shape', r.json?.ret === 0 && doc?.format === 'lucky.messaging.channels' && doc.version === 1 && typeof doc.exportedAt === 'string' && Array.isArray(doc.channels) && doc.channels.length === 4 && doc.channels.some(c => c.id === dingChannel.id && c.requiredSetup?.includes('webhookUrl') && c.config && c.secrets === undefined), JSON.stringify(r.json).slice(0, 350));

    // conflict strategy skip on existing id/name
    const importDoc = { format: 'lucky.messaging.channels', version: 1, exportedAt: new Date().toISOString(), channels: [{ ...doc.channels.find(c => c.id === dingChannel.id), name: 'Imported Ding', enabled: true }] };
    r = await api('POST', '/api/message-channels/channels/import/preview', { token, body: { document: importDoc, conflictStrategy: 'skip' } });
    check('import preview skip existing', r.json?.ret === 0 && r.json.valid === true && r.json.skipCount === 1 && r.json.createCount === 0 && r.json.items?.[0]?.action === 'skip' && r.json.items[0].reason === 'channel_id_exists' && r.json.items[0].setupRequired?.includes('webhookUrl') && r.json.items[0].enabledAfterImport === false && typeof r.json.previewHash === 'string', JSON.stringify(r.json));
    r = await api('POST', '/api/message-channels/channels/import/preview', { token, body: { document: importDoc, conflictStrategy: 'rename' } });
    const prevRename = r.json;
    check('import preview rename existing', r.json?.ret === 0 && r.json.createCount === 1 && r.json.items?.[0]?.action === 'create' && r.json.items?.[0]?.targetId === dingChannel.id + '-2' && r.json.items?.[0]?.targetName === 'Imported Ding (2)', JSON.stringify(r.json));
    r = await api('POST', '/api/message-channels/channels/import', { token, body: { document: importDoc, conflictStrategy: 'rename', confirmed: true, previewHash: 'deadbeef' } });
    check('import execute stale preview hash', r.json?.ret === 1 && r.json?.code === 'channel_import_preview_stale', JSON.stringify(r.json));
    r = await api('POST', '/api/message-channels/channels/import', { token, body: { document: importDoc, conflictStrategy: 'rename', confirmed: false, previewHash: prevRename?.previewHash } });
    check('import execute requires confirmation', r.json?.ret === 1 && r.json?.code === 'channel_import_confirmation_required', JSON.stringify(r.json));
    r = await api('POST', '/api/message-channels/channels/import', { token, body: { document: importDoc, conflictStrategy: 'rename', confirmed: true, previewHash: prevRename?.previewHash } });
    check('import execute rename creates channel', r.json?.ret === 0 && r.json.created === 1 && r.json.updated === 0 && r.json.skipped === 0 && Array.isArray(r.json.list) && r.json.list.length === 5, JSON.stringify(r.json).slice(0, 400));
    importedChannel = r.json?.list?.find(c => c.id === dingChannel.id + '-2');
    check('imported channel requires setup and disabled', importedChannel?.name === 'Imported Ding (2)' && importedChannel.enabled === false && importedChannel.setupRequired?.includes('webhookUrl'), JSON.stringify(importedChannel).slice(0, 350));

    // new channel import overwrite + rename
    const newDoc = { format: 'lucky.messaging.channels', version: 1, exportedAt: new Date().toISOString(), channels: [{ name: 'Imported Plain', type: 'telegram', enabled: true, config: { parseMode: 'HTML', disableLinkPreview: true, apiBase: 'https://api.telegram.org' }, networkPolicy: { proxyMode: 'inherit' }, deliveryPolicy: {}, messageLocale: 'zh-CN' }] };
    r = await api('POST', '/api/message-channels/channels/import/preview', { token, body: { document: newDoc, conflictStrategy: 'overwrite' } });
    const prevNew = r.json;
    check('import preview new channel setup required', r.json?.ret === 0 && r.json.createCount === 1 && r.json.items?.[0]?.action === 'create' && r.json.items[0].eligible === true && r.json.items[0].setupRequired?.includes('botToken') && r.json.items[0].enabledAfterImport === false, JSON.stringify(r.json));
    r = await api('POST', '/api/message-channels/channels/import', { token, body: { document: newDoc, conflictStrategy: 'overwrite', confirmed: true, previewHash: prevNew?.previewHash } });
    check('import execute new channel', r.json?.ret === 0 && r.json.created === 1 && r.json.list?.length === 6 && r.json.list.some(c => c.name === 'Imported Plain' && c.enabled === false), JSON.stringify(r.json).slice(0, 400));

    // overwrite existing channel preserve secrets and enabled behavior
    const owDoc = { format: 'lucky.messaging.channels', version: 1, exportedAt: new Date().toISOString(), channels: [{ ...doc.channels.find(c => c.id === dingChannel.id), name: 'Overwritten Ding', enabled: true }] };
    r = await api('POST', '/api/message-channels/channels/import/preview', { token, body: { document: owDoc, conflictStrategy: 'overwrite' } });
    const prevOw = r.json;
    check('import preview overwrite existing', r.json?.ret === 0 && r.json.updateCount === 1 && r.json.items?.[0]?.action === 'update' && r.json.items[0].targetId === dingChannel.id, JSON.stringify(r.json));
    r = await api('POST', '/api/message-channels/channels/import', { token, body: { document: owDoc, conflictStrategy: 'overwrite', confirmed: true, previewHash: prevOw?.previewHash } });
    const overwritten = r.json?.list?.find(c => c.id === dingChannel.id);
    check('import execute overwrite preserves secret', r.json?.ret === 0 && r.json.updated === 1 && overwritten?.name === 'Overwritten Ding' && overwritten?.enabled === true && overwritten?.secrets?.webhookUrl?.secretConfigured === true, JSON.stringify(r.json).slice(0, 400));
    dingChannel = overwritten;

    // delete imported temp channel and test deletion
    r = await api('DELETE', `/api/message-channels/channels/${importedChannel.id}?disposition=cancel&expectedVersion=${importedChannel.version}`, { token });
    check('channel delete success', r.json?.ret === 0 && Object.keys(r.json).length === 1, JSON.stringify(r.json));
    r = await api('DELETE', `/api/message-channels/channels/${importedChannel.id}?disposition=cancel&expectedVersion=${importedChannel.version}`, { token });
    check('channel delete missing conflict', r.json?.ret === 1 && r.json?.code === 'channel_version_conflict' && r.json?.messageKey === 'eventcenter.deliveryChannels.errors.channel_delete_conflict', JSON.stringify(r.json));
    r = await api('PUT', '/api/message-channels/channels/channel_nope', { token, body: { id: 'channel_nope', name: 'x', type: 'dingtalk', version: 1 } });
    check('channel update missing version conflict', r.json?.ret === 1 && r.json?.code === 'channel_version_conflict', JSON.stringify(r.json));
  }

  // ---- queue waiting / cancellations / cleanup ----
  {
    let r = await api('GET', '/api/message-channels/queue/waiting', { token });
    check('queue waiting empty page shape', r.json?.ret === 0 && r.json.page && Array.isArray(r.json.page.rows) && r.json.page.rows.length === 0 && Array.isArray(r.json.page.sources) && Array.isArray(r.json.page.channels), JSON.stringify(r.json));
    r = await api('GET', '/api/message-channels/queue/waiting?state=bogus', { token });
    check('queue waiting invalid state', r.json?.ret === 1 && r.json?.code === 'invalid_request', JSON.stringify(r.json));
    r = await api('GET', '/api/message-channels/queue/waiting?state=queued&channel=x&source=y', { token });
    check('queue waiting filters accepted', r.json?.ret === 0 && r.json.page.rows.length === 0, JSON.stringify(r.json));
    r = await api('GET', '/api/message-channels/queue/waiting?before=abc', { token });
    check('queue waiting invalid before', r.json?.ret === 1 && r.json?.code === 'invalid_request', JSON.stringify(r.json));
    r = await api('POST', '/api/message-channels/queue/waiting/cancellations/preview', { token, body: { scope: 'all' } });
    check('cancel preview all zero shape', r.json?.ret === 0 && r.json.operation?.scope === 'all' && r.json.operation.planned === 0 && r.json.operation.phase === 'preview' && r.json.operation.remaining === 0 && r.json.operation.validUntil === '0001-01-01T00:00:00Z', JSON.stringify(r.json));
    r = await api('POST', '/api/message-channels/queue/waiting/cancellations/preview', { token, body: { scope: 'selected', ids: [] } });
    check('cancel preview selected empty invalid', r.json?.ret === 1 && r.json?.code === 'invalid_request', JSON.stringify(r.json));
    r = await api('POST', '/api/message-channels/queue/waiting/cancellations/preview', { token, body: { scope: 'bogus' } });
    check('cancel preview bad scope invalid', r.json?.ret === 1 && r.json?.code === 'invalid_request', JSON.stringify(r.json));
    r = await api('POST', '/api/message-channels/queue/waiting/cancellations/nope', { token, body: {} });
    check('cancel execute missing preview expired', r.json?.ret === 1 && r.json?.code === 'queue_preview_expired' && r.json?.msg === undefined, JSON.stringify(r.json));
    r = await api('GET', '/api/message-channels/queue/waiting/cancellations/nope', { token });
    check('cancel get missing preview expired', r.json?.ret === 1 && r.json?.code === 'queue_preview_expired', JSON.stringify(r.json));
    r = await api('POST', '/api/message-channels/queue-storage/cleanup', { token, body: { confirmed: false } });
    check('queue cleanup requires confirmation', r.json?.ret === 1 && r.json?.code === 'queue_cleanup_confirmation_required', JSON.stringify(r.json));
    r = await api('GET', '/api/message-channels/queue-storage', { token });
    const deliveryCount = r.json?.status?.deliveryCount;
    check('queue storage records deliveries', deliveryCount >= 5 && r.json?.status?.attemptCount >= 5 && r.json?.status?.terminalDeliveryCount >= 5 && r.json?.retainedReceipts >= 2, JSON.stringify(r.json?.status).slice(0, 400));
    r = await api('POST', '/api/message-channels/queue-storage/cleanup', { token, body: { confirmed: true } });
    check('queue cleanup confirmed shape', r.json?.ret === 0 && r.json.cleanup?.done === true && r.json.cleanup.scanned === deliveryCount && r.json.cleanup.deliveriesDeleted === deliveryCount && r.json.deleted === deliveryCount && r.json.freedBytes > 0 && r.json.compactionPending === false && typeof r.json.cleanup.attemptsDeleted === 'number' && typeof r.json.cleanup.eventsDeleted === 'number', JSON.stringify(r.json));
    r = await api('GET', '/api/message-channels/queue-storage', { token });
    check('queue storage empty after cleanup', r.json?.status?.deliveryCount === 0 && r.json?.status?.terminalDeliveryCount === 0 && r.json?.retainedReceipts === 0, JSON.stringify(r.json?.status).slice(0, 300));
  }

  // ---- messaging aliases ----
  {
    let r = await api('GET', '/api/messaging/capabilities', { token });
    check('messaging capabilities', r.json?.ret === 0 && r.json?.capabilities?.channels === true && r.json.capabilities.nativeTemplates === true, JSON.stringify(r.json));
    r = await api('GET', '/api/messaging/health', { token });
    check('messaging health', r.json?.ret === 0 && Array.isArray(r.json.channels) && r.json.channels.length >= 4, JSON.stringify(r.json).slice(0, 250));
    r = await api('GET', '/api/messaging/channel-types', { token });
    check('messaging channel-types', r.json?.ret === 0 && r.json.list?.length === 12, JSON.stringify(r.json).slice(0, 200));
    r = await api('GET', '/api/messaging/conversations', { token });
    check('messaging conversations', r.json?.ret === 0 && Array.isArray(r.json.list), JSON.stringify(r.json));
    r = await api('GET', '/api/messaging/deliveries/delivery_nope', { token });
    check('messaging delivery missing', r.json?.ret === 1 && r.json?.code === 'delivery_unavailable', JSON.stringify(r.json));
  }

  // ---- restart persistence ----
  {
    await stop();
    await start();
    token = await login();
    let r = await api('GET', '/api/message-channels/channels', { token });
    const chans = r.json?.list || [];
    check('persist channels across restart', r.json?.ret === 0 && chans.length === 5 && chans.some(c => c.id === dingChannel.id && c.name === 'Overwritten Ding' && c.secrets?.webhookUrl?.secretConfigured === true), JSON.stringify(chans.map(c => c.name)));
    r = await api('GET', `/api/message-channels/channels/${dingChannel.id}/credentials?version=${dingChannel.version}`, { token });
    check('persist secrets across restart', r.json?.ret === 0 && r.json.credentials?.webhookUrl === HOOK_URL && r.json.credentials?.signingSecret === 'sign-secret-2', JSON.stringify(r.json));
    r = await api('GET', `/api/message-channels/channels/${dingChannel.id}/event-templates`, { token });
    check('persist event templates across restart', r.json?.ret === 0 && r.json.templates?.revision === 2, JSON.stringify(r.json));
    r = await api('GET', '/api/message-channels/queue-storage', { token });
    check('persist queue storage/settings across restart', r.json?.mode === 'persistent' && r.json.includeQueueInBackup === true && r.json.settings?.maxPending === 1200 && r.json.settings?.completedSeconds === 172800 && r.json.status?.deliveryCount === 0, JSON.stringify(r.json).slice(0, 350));
    r = await api('GET', '/api/message-channels/network-defaults', { token });
    check('persist network defaults across restart', r.json?.ret === 0 && r.json.settings?.networkPolicy?.transportNetwork === 'tcp' && r.json.settings.networkPolicy.proxyMode === 'direct' && r.json.settings.proxySecret?.secretConfigured === false && r.json.settings.inheritedChannelCount >= 4, JSON.stringify(r.json));
    r = await api('GET', `/api/message-channels/message-plans/${persistPlan.id}`, { token });
    check('persist message plan across restart', r.json?.ret === 0 && r.json.plan?.id === persistPlan.id && r.json.plan?.name === 'Persist Plan', JSON.stringify(r.json));
    r = await api('GET', `/api/message-channels/channels/${telegramChannel.id}/command-replies`, { token });
    check('persist command replies across restart', r.json?.ret === 0 && r.json.settings?.revision === 1 && r.json.settings.overrides?.['lucky.module.cron.list'] === '{{.message.source.instanceName}}', JSON.stringify(r.json).slice(0, 300));
    r = await api('GET', `/api/message-channels/channels/${smtpChannel.id}/recipients`, { token });
    check('persist recipient revision across restart', r.json?.ret === 0 && r.json.recipientRevision === 3 && r.json.list === null, JSON.stringify(r.json));
    r = await api('GET', '/api/message-channels/channels/export', { token });
    check('persist exported document after restart', r.json?.ret === 0 && r.json.document?.channels?.length === 5, JSON.stringify(r.json?.document?.channels?.length));
    // post-restart real webhook still works
    hookBodies = [];
    r = await api('POST', `/api/message-channels/channels/${dingChannel.id}/test`, { token });
    await sleep(50);
    check('post-restart webhook channel test', r.json?.ret === 0 && r.json.result?.success === true && hookBodies.length === 1, JSON.stringify(r.json));
    r = await api('GET', '/api/message-channels/channels/channel_nope', { token });
    check('missing channel GET invalid_request', r.json?.ret === 1 && r.json?.code === 'invalid_request', JSON.stringify(r.json));
  }

  console.log(`\nmessagechannels e2e: ${passed} passed, ${failed} failed`);
  if (failed) { console.log('Failures:\n' + failures.join('\n')); process.exitCode = 1; }
} catch (err) {
  console.error('e2e crashed:', err);
  console.error('server log tail:', serverLog.slice(-2000));
  process.exitCode = 2;
} finally {
  await stop();
  hookServer.close();
  try { fs.rmSync(tmpRoot, { recursive: true, force: true }); } catch {}
}
