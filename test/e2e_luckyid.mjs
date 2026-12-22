// Dedicated restored-go G20 LuckyID E2E (management API + validation + LKCF persistence + restart).
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';

const ROOT = path.resolve(import.meta.dirname, '..');
const BIN = process.env.RESTORED_GO_BIN || path.join(ROOT, 'bin/lucky-restored');
const WEB = process.env.RESTORED_GO_WEB || '/workspace/lucky-official/site';
const HTTP_PORT = Number(process.env.E2E_PORT || 19041);
const HTTPS_PORT = HTTP_PORT + 1;
const PASSWORD = 'e2e-pass-123';
const BASE = `http://127.0.0.1:${HTTP_PORT}`;
const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'restored-go-luckyid-'));
const dataDir = path.join(tmpRoot, 'data');
fs.mkdirSync(dataDir, { recursive: true });
let proc = null, serverLog = '', passed = 0, failed = 0;
const failures = [];
function check(name, cond, extra = '') {
  if (cond) { passed++; console.log(`  ok  ${name}`); }
  else { failed++; failures.push(`${name}${extra ? ': ' + extra : ''}`); console.log(`FAIL  ${name}${extra ? ': ' + extra : ''}`); }
}
const sleep = ms => new Promise(r => setTimeout(r, ms));
function clone(v) { return JSON.parse(JSON.stringify(v)); }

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
  else if (body !== undefined) { h['Content-Type'] = h['Content-Type'] || 'application/json'; b = JSON.stringify(body); }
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

function readLuckyIDFile() {
  const p = path.join(dataDir, 'lucky_luckyid.lkcf');
  const buf = fs.readFileSync(p);
  if (buf.subarray(0, 4).toString() !== 'LKCF') throw new Error('not LKCF');
  if (buf[4] !== 2 || buf[5] !== 1) throw new Error('unexpected LKCF v2 header');
  const payloadLen = buf.readUInt32BE(8);
  const payload = buf.subarray(24, 24 + payloadLen);
  const key = payload.subarray(0, 32), nonce = payload.subarray(32, 44), ct = payload.subarray(44);
  const d = crypto.createDecipheriv('aes-256-gcm', key, nonce);
  d.setAuthTag(ct.subarray(ct.length - 16));
  let body = Buffer.concat([d.update(ct.subarray(0, ct.length - 16)), d.final()]);
  if (buf[6] & 1) body = zlib.zstdDecompressSync(body);
  return { buf, doc: JSON.parse(body.toString('utf8')) };
}
function validateBcryptBase64(stored) {
  if (typeof stored !== 'string' || !stored) return false;
  const raw = Buffer.from(stored, 'base64').toString('utf8');
  return /^\$2[aby]\$\d\d\$/.test(raw);
}
const isURLToken43 = s => typeof s === 'string' && /^[A-Za-z0-9_-]{43}$/.test(s);

const baseLP = { enabled: false, windowMinutes: 10, threshold: 15, banMinutes: 15, rateIPv6Prefix: 64, banIPv6Prefix: 128, authorizeRequests: 128, maxPending: 32, whitelist: '' };
const baseCfg = { issuer: 'https://id.example.com', webRuleKey: 'rule-e2e', webSubRuleKey: 'subrule-e2e', sessionMinutes: 480, accessTokenMinutes: 15, loginProtection: clone(baseLP) };
const baseApp = {
  name: 'E2E App', iconUrl: 'https://app.example.com/icon.png', enabled: true,
  redirectUris: ['https://app.example.com/cb'], postLogoutRedirectUris: ['https://app.example.com/logout'],
  users: [{ source: 'securitygroups', key: 'u1' }], scopes: ['openid', 'profile', 'email'],
  tokenEndpointAuthMethod: 'client_secret_basic', requirePKCE: true, requireReauthentication: true,
  onlyUserLoginChannels: false, accessTokenMinutes: 30, channelPolicies: { local: 'none', github: 'source' },
};
const stateOf = async token => (await api('GET', '/api/luckyid/state', { token })).json;

let token = '';
let mainAppId = '', mainClientId = '', mainSecret = '', mainHashBeforeReset = '', mainHashAfterReset = '';
let minimalAppId = '';

try {
  // Static defaults must never contain real secrets from the decrypted oracle fixture.
  {
    const tmplPath = path.join(ROOT, 'data/luckyid_config.json');
    const raw = fs.readFileSync(tmplPath, 'utf8');
    const tmpl = JSON.parse(raw);
    check('embedded defaults exist and contain no secret keys', tmpl.subjectKey === '' && tmpl.signingKey === '' && tmpl.securityConfig?.twoFAKey === '' && tmpl.securityConfig?.twoFASecret === '', raw.slice(0, 200));
    check('embedded defaults avoid oracle signing key material', !raw.includes('MIIEowIBAAKCAQEAtt6D') && !raw.includes('vlKCuyrp3eHjG8Ls'), 'secret material found in embedded defaults');
  }

  await start();
  token = await login();

  // ---- auth ----
  {
    const r = await api('GET', '/api/luckyid/state');
    check('unauth state ret -1 login invalid', r.status === 200 && r.json?.ret === -1 && r.json?.msg === 'login invalid', r.text);
    const r2 = await api('GET', '/api/luckyid', { token });
    check('root /api/luckyid remains clean 404', r2.status === 404 && r2.text.includes('Are you ok'), `${r2.status} ${r2.text}`);
    const r3 = await api('GET', '/api/luckyid/config', { token });
    check('GET /config remains 404', r3.status === 404, `${r3.status} ${r3.text}`);
  }

  // ---- initial state + initial LKCF persistence ----
  {
    const st = await stateOf(token);
    check('initial state ret0 running true', st?.ret === 0 && st?.running === true, JSON.stringify(st));
    check('initial applications/users arrays empty', Array.isArray(st.applications) && st.applications.length === 0 && Array.isArray(st.users) && st.users.length === 0, JSON.stringify(st));
    check('initial config defaults', st.config?.issuer === '' && st.config?.webRuleKey === '' && st.config?.webSubRuleKey === '' && st.config?.sessionMinutes === 480 && st.config?.accessTokenMinutes === 15, JSON.stringify(st.config));
    check('initial login protection defaults', st.config?.loginProtection?.enabled === false && st.config.loginProtection.windowMinutes === 10 && st.config.loginProtection.threshold === 15 && st.config.loginProtection.banMinutes === 15 && st.config.loginProtection.rateIPv6Prefix === 64 && st.config.loginProtection.banIPv6Prefix === 128 && st.config.loginProtection.authorizeRequests === 128 && st.config.loginProtection.maxPending === 32 && st.config.loginProtection.whitelist === '', JSON.stringify(st.config?.loginProtection));
    check('initial entryError empty', st.entryError === '', JSON.stringify(st.entryError));
    check('policyChannels matches oracle channel catalog', Array.isArray(st.policyChannels) && st.policyChannels.length === 7 && st.policyChannels.map(x => `${x.source}:${x.provider}`).join(',') === 'thirdPartyAuthManager:github,thirdPartyAuthManager:google,thirdPartyAuthManager:qq,thirdPartyAuthManager:weibo,thirdPartyAuthManager:oidc,nativepasskey:nativePasskeyBridge,securitygroups:local', JSON.stringify(st.policyChannels));
    check('sources exposes availability booleans', st.sources && typeof st.sources.nativepasskey === 'boolean' && typeof st.sources.securitygroups === 'boolean' && typeof st.sources.thirdPartyAuthManager === 'boolean', JSON.stringify(st.sources));

    const { buf, doc } = readLuckyIDFile();
    check('fresh LKCF document schema', doc.version === 1 && Array.isArray(doc.applications) && doc.applications.length === 0 && doc.securityConfig && doc.config.sessionMinutes === 480 && doc.config.accessTokenMinutes === 15, JSON.stringify(Object.keys(doc)));
    check('fresh LKCF generated subjectKey (32 bytes base64)', typeof doc.subjectKey === 'string' && Buffer.from(doc.subjectKey, 'base64').length === 32, String(doc.subjectKey));
    check('fresh LKCF generated RSA signingKey', typeof doc.signingKey === 'string' && Buffer.from(doc.signingKey, 'base64').length > 1000 && Buffer.from(doc.signingKey, 'base64')[0] === 0x30 && !doc.signingKey.startsWith('MIIEowIBAAKCAQEAtt6D'), String(doc.signingKey).slice(0, 30));
    check('fresh LKCF is valid LKCF v2 envelope', buf.length > 24 + 32 + 12 + 16 + 256 && buf[6] === 0 || buf[6] === 1, `len=${buf.length} flags=${buf[4]},${buf[5]},${buf[6]}`);
  }

  // ---- config validation + defaults + access preservation ----
  {
    let r = await api('PUT', '/api/luckyid/config', { token, rawBody: '{}' });
    check('config empty object -> InvalidSessionDuration', r.json?.ret === -2 && r.json?.msg === 'LuckyIDInvalidSessionDuration', r.text);
    r = await api('PUT', '/api/luckyid/config', { token, rawBody: '' });
    check('config empty body -> InvalidConfiguration', r.json?.ret === -2 && r.json?.msg === 'LuckyIDInvalidConfiguration', r.text);
    r = await api('PUT', '/api/luckyid/config', { token, rawBody: '{bad' });
    check('config malformed JSON -> InvalidConfiguration', r.json?.ret === -2 && r.json?.msg === 'LuckyIDInvalidConfiguration', r.text);

    for (const [label, over, msg] of [
      ['session too low', { sessionMinutes: 4 }, 'LuckyIDInvalidSessionDuration'],
      ['session too high', { sessionMinutes: 1441 }, 'LuckyIDInvalidSessionDuration'],
      ['access zero', { accessTokenMinutes: 0 }, 'LuckyIDInvalidAccessTokenDuration'],
      ['access too high', { accessTokenMinutes: 1441 }, 'LuckyIDInvalidAccessTokenDuration'],
      ['login protection threshold low', { loginProtection: { ...baseLP, threshold: 9 } }, 'LuckyIDInvalidLoginProtection'],
      ['login protection window high', { loginProtection: { ...baseLP, windowMinutes: 1441 } }, 'LuckyIDInvalidLoginProtection'],
      ['login protection ban high', { loginProtection: { ...baseLP, banMinutes: 10081 } }, 'LuckyIDInvalidLoginProtection'],
      ['login protection prefix high', { loginProtection: { ...baseLP, rateIPv6Prefix: 129 } }, 'LuckyIDInvalidLoginProtection'],
      ['login protection whitelist bad', { loginProtection: { ...baseLP, whitelist: 'bad' } }, 'LuckyIDInvalidLoginProtection'],
      ['login protection whitelist comma invalid', { loginProtection: { ...baseLP, whitelist: '1.2.3.4,5.6.7.8' } }, 'LuckyIDInvalidLoginProtection'],
      ['issuer http invalid', { issuer: 'http://id.example.com' }, 'LuckyIDInvalidIssuer'],
      ['issuer path invalid', { issuer: 'https://id.example.com/path' }, 'LuckyIDInvalidIssuer'],
      ['issuer query invalid', { issuer: 'https://id.example.com?x=1' }, 'LuckyIDInvalidIssuer'],
      ['issuer userinfo invalid', { issuer: 'https://user@id.example.com' }, 'LuckyIDInvalidIssuer'],
      ['webRuleKey required', { webRuleKey: '' }, 'LuckyIDEntryRequired'],
      ['webSubRuleKey required', { webSubRuleKey: '' }, 'LuckyIDEntryRequired'],
    ]) {
      r = await api('PUT', '/api/luckyid/config', { token, body: { ...baseCfg, ...over } });
      check(`config rejects ${label}`, r.json?.ret === -2 && r.json?.msg === msg, r.text);
    }
    // Validation order: login protection before issuer before entry.
    r = await api('PUT', '/api/luckyid/config', { token, body: { ...baseCfg, issuer: 'http://bad', loginProtection: { ...baseLP, threshold: 9 } } });
    check('config validation order LP before issuer', r.json?.msg === 'LuckyIDInvalidLoginProtection', r.text);
    r = await api('PUT', '/api/luckyid/config', { token, body: { ...baseCfg, issuer: 'http://bad', webRuleKey: '', webSubRuleKey: '' } });
    check('config validation order issuer before entry', r.json?.msg === 'LuckyIDInvalidIssuer', r.text);

    // Valid save with trailing slash normalization, LP zeros -> defaults, access 7.
    r = await api('PUT', '/api/luckyid/config', { token, body: { ...baseCfg, issuer: 'https://id.example.com/', accessTokenMinutes: 7, loginProtection: {} } });
    check('config valid save ret0', r.json?.ret === 0, r.text);
    let st = await stateOf(token);
    check('config issuer trailing slash normalized', st.config.issuer === 'https://id.example.com', JSON.stringify(st.config));
    check('config access 7 saved', st.config.accessTokenMinutes === 7, JSON.stringify(st.config));
    check('config login protection zeros normalized to defaults', st.config.loginProtection.enabled === false && st.config.loginProtection.windowMinutes === 10 && st.config.loginProtection.threshold === 15 && st.config.loginProtection.rateIPv6Prefix === 64 && st.config.loginProtection.banIPv6Prefix === 128, JSON.stringify(st.config.loginProtection));
    check('state entryError reflects missing web entry', st.entryError === 'LuckyIDEntryUnavailable', JSON.stringify(st.entryError));

    // accessTokenMinutes omitted/null preserves previous value; explicit 0 still errors.
    const withoutAccess = clone(baseCfg); delete withoutAccess.accessTokenMinutes;
    r = await api('PUT', '/api/luckyid/config', { token, body: { ...withoutAccess, accessTokenMinutes: undefined } });
    check('config omitted access accepted', r.json?.ret === 0, r.text);
    st = await stateOf(token);
    check('config omitted access preserves previous 7', st.config.accessTokenMinutes === 7, JSON.stringify(st.config));
    r = await api('PUT', '/api/luckyid/config', { token, body: { ...withoutAccess, accessTokenMinutes: null } });
    check('config null access accepted', r.json?.ret === 0, r.text);
    st = await stateOf(token);
    check('config null access preserves previous 7', st.config.accessTokenMinutes === 7, JSON.stringify(st.config));
    r = await api('PUT', '/api/luckyid/config', { token, body: { ...baseCfg, accessTokenMinutes: 0 } });
    check('config explicit access 0 rejects without clobbering', r.json?.msg === 'LuckyIDInvalidAccessTokenDuration' && (await stateOf(token)).config.accessTokenMinutes === 7, r.text);

    // Final active config with full login protection and whitelist.
    const finalCfg = { ...baseCfg, accessTokenMinutes: 15, loginProtection: { enabled: true, windowMinutes: 20, threshold: 25, banMinutes: 30, rateIPv6Prefix: 48, banIPv6Prefix: 96, authorizeRequests: 200, maxPending: 16, whitelist: '127.0.0.1\n10.0.0.0/8\n::1\n2001:db8::/32' } };
    r = await api('PUT', '/api/luckyid/config', { token, body: finalCfg });
    check('config final full save ret0', r.json?.ret === 0, r.text);
    st = await stateOf(token);
    check('state reflects final config values', st.config.sessionMinutes === 480 && st.config.accessTokenMinutes === 15 && st.config.loginProtection.enabled === true && st.config.loginProtection.windowMinutes === 20 && st.config.loginProtection.threshold === 25 && st.config.loginProtection.banMinutes === 30 && st.config.loginProtection.rateIPv6Prefix === 48 && st.config.loginProtection.banIPv6Prefix === 96 && st.config.loginProtection.authorizeRequests === 200 && st.config.loginProtection.maxPending === 16 && st.config.loginProtection.whitelist.includes('10.0.0.0/8'), JSON.stringify(st.config));
    const persisted = readLuckyIDFile().doc;
    check('LKCF persisted final config', persisted.config.sessionMinutes === 480 && persisted.config.accessTokenMinutes === 15 && persisted.config.loginProtection.enabled === true && persisted.config.loginProtection.threshold === 25 && persisted.config.whitelist === undefined && persisted.config.loginProtection.whitelist.includes('2001:db8::/32'), JSON.stringify(persisted.config));
  }

  // ---- entries surface ----
  {
    let r = await api('GET', '/api/luckyid/entries', { token });
    check('entries GET shape available/empty arrays', r.json?.ret === 0 && r.json?.available === true && Array.isArray(r.json.entries) && r.json.entries.length === 0 && Array.isArray(r.json.rules) && r.json.rules.length === 0, r.text);
    r = await api('POST', '/api/luckyid/entries', { token, body: {} });
    check('entries POST {} -> EntryInvalid', r.json?.ret === -2 && r.json?.msg === 'LuckyIDEntryInvalid', r.text);
    r = await api('POST', '/api/luckyid/entries', { token, body: { ruleKey: 'nope', domain: 'bad domain' } });
    check('entries POST bad domain -> EntryInvalid', r.json?.msg === 'LuckyIDEntryInvalid', r.text);
    r = await api('POST', '/api/luckyid/entries', { token, body: { ruleKey: 'nope', domain: 'x.example.com' } });
    check('entries POST missing web rule -> WebServiceRuleNotFound', r.json?.ret === -2 && r.json?.msg === 'WebServiceRuleNotFound [nope]', r.text);
    r = await api('POST', '/api/luckyid/entries', { token, body: { ruleKey: '', domain: 'x.example.com' } });
    check('entries POST empty ruleKey formatting', r.json?.msg === 'WebServiceRuleNotFound []', r.text);
  }

  // ---- application validation ----
  {
    for (const [label, over, msg] of [
      ['empty body', null, 'LuckyIDInvalidApplication'],
      ['blank name', { name: '   ' }, 'LuckyIDInvalidApplicationName'],
      ['too long name', { name: 'A'.repeat(129) }, 'LuckyIDInvalidApplicationName'],
      ['empty redirectUris', { redirectUris: [] }, 'LuckyIDInvalidRedirect'],
      ['http redirect', { redirectUris: ['http://app.example.com/cb'] }, 'LuckyIDInvalidRedirect'],
      ['localhost http redirect', { redirectUris: ['http://localhost:3000/cb'] }, 'LuckyIDInvalidRedirect'],
      ['relative redirect', { redirectUris: ['/cb'] }, 'LuckyIDInvalidRedirect'],
      ['duplicate redirect', { redirectUris: ['https://a.example.com/cb', 'https://a.example.com/cb'] }, 'LuckyIDInvalidRedirect'],
      ['fragment redirect', { redirectUris: ['https://a.example.com/cb#x'] }, 'LuckyIDInvalidRedirect'],
      ['userinfo redirect', { redirectUris: ['https://u:p@a.example.com/cb'] }, 'LuckyIDInvalidRedirect'],
      ['http postLogout', { postLogoutRedirectUris: ['http://app.example.com/logout'] }, 'LuckyIDInvalidRedirect'],
      ['http icon', { iconUrl: 'http://app.example.com/i.png' }, 'LuckyIDInvalidIcon'],
      ['bad icon', { iconUrl: 'notaurl' }, 'LuckyIDInvalidIcon'],
      ['empty auth method', { tokenEndpointAuthMethod: '' }, 'LuckyIDInvalidClientAuthMethod'],
      ['bogus auth method', { tokenEndpointAuthMethod: 'bogus' }, 'LuckyIDInvalidClientAuthMethod'],
      ['too many users', { users: Array.from({ length: 257 }, (_, i) => ({ source: 'securitygroups', key: `u${i}` })) }, 'LuckyIDTooManyUsers'],
      ['invalid user source', { users: [{ source: 'bogus', key: 'x' }] }, 'LuckyIDInvalidIdentity'],
      ['invalid user key', { users: [{ source: 'securitygroups', key: '' }] }, 'LuckyIDInvalidIdentity'],
      ['duplicate user', { users: [{ source: 'securitygroups', key: 'u1' }, { source: 'securitygroups', key: 'u1' }] }, 'LuckyIDInvalidIdentity'],
      ['empty scopes', { scopes: [] }, 'LuckyIDInvalidScope'],
      ['scopes without openid', { scopes: ['profile', 'email'] }, 'LuckyIDInvalidScope'],
      ['duplicate scope', { scopes: ['openid', 'profile', 'profile'] }, 'LuckyIDInvalidScope'],
      ['unknown scope', { scopes: ['openid', 'bogus'] }, 'LuckyIDInvalidScope'],
      ['bad channel policy value', { channelPolicies: { github: 'bogus' } }, 'LuckyIDInvalidChannelPolicy'],
      ['bad channel policy key', { channelPolicies: { bogus: 'none' } }, 'LuckyIDInvalidChannelPolicy'],
      ['local source policy invalid', { channelPolicies: { local: 'source' } }, 'LuckyIDInvalidChannelPolicy'],
      ['empty channel policy value', { channelPolicies: { github: '' } }, 'LuckyIDInvalidChannelPolicy'],
      ['access too high', { accessTokenMinutes: 1441 }, 'LuckyIDInvalidAccessTokenDuration'],
      ['access negative', { accessTokenMinutes: -1 }, 'LuckyIDInvalidAccessTokenDuration'],
      ['access too high before name/redirect', { name: '', redirectUris: ['http://x'], accessTokenMinutes: 1441 }, 'LuckyIDInvalidAccessTokenDuration'],
    ]) {
      const r = over === null
        ? await api('POST', '/api/luckyid/applications', { token, rawBody: '' })
        : await api('POST', '/api/luckyid/applications', { token, body: { ...baseApp, ...over } });
      check(`app rejects ${label}`, r.json?.ret === -2 && r.json?.msg === msg, r.text);
    }
    let r = await api('POST', '/api/luckyid/applications', { token, rawBody: '{bad' });
    check('app malformed JSON -> InvalidApplication', r.json?.ret === -2 && r.json?.msg === 'LuckyIDInvalidApplication', r.text);
    r = await api('POST', '/api/luckyid/applications', { token, body: {} });
    check('app empty object -> InvalidApplicationName', r.json?.ret === -2 && r.json?.msg === 'LuckyIDInvalidApplicationName', r.text);
    // Validation ordering probes.
    r = await api('POST', '/api/luckyid/applications', { token, body: { ...baseApp, tokenEndpointAuthMethod: 'bad', iconUrl: 'bad' } });
    check('app validation order icon before auth', r.json?.msg === 'LuckyIDInvalidIcon', r.text);
    r = await api('POST', '/api/luckyid/applications', { token, body: { ...baseApp, users: [{ source: 'bad', key: 'x' }], channelPolicies: { bad: 'none' } } });
    check('app validation order channel policy before users', r.json?.msg === 'LuckyIDInvalidChannelPolicy', r.text);
    r = await api('POST', '/api/luckyid/applications', { token, body: { ...baseApp, scopes: ['bad'], users: [{ source: 'bad', key: 'x' }] } });
    check('app validation order users before scopes', r.json?.msg === 'LuckyIDInvalidIdentity', r.text);
    r = await api('POST', '/api/luckyid/applications', { token, body: { ...baseApp, name: 'A'.repeat(128), channelPolicies: { local: 'skip' } } });
    check('app accepts 128-char name and legacy local skip', r.json?.ret === 0, r.text);
    if (r.json?.application?.id) await api('DELETE', `/api/luckyid/applications/${r.json.application.id}`, { token });
  }

  // ---- application CRUD + secret/web-callback ----
  {
    let r = await api('POST', '/api/luckyid/applications', { token, body: baseApp });
    const app = r.json?.application || {};
    mainAppId = app.id || '';
    mainClientId = app.clientId || '';
    mainSecret = r.json?.clientSecret || '';
    check('create app ret0 with secret', r.json?.ret === 0 && isURLToken43(mainAppId) && mainAppId === mainClientId && isURLToken43(mainSecret), r.text.slice(0, 400));
    check('create app echoes fields', app.name === 'E2E App' && app.iconUrl === 'https://app.example.com/icon.png' && app.enabled === true && app.accessTokenMinutes === 30 && app.requirePKCE === true && app.requireReauthentication === true && app.onlyUserLoginChannels === false && app.tokenEndpointAuthMethod === 'client_secret_basic', JSON.stringify(app));
    check('create app channel policies/users/scopes echoed', app.channelPolicies?.local === 'none' && app.channelPolicies?.github === 'source' && app.users?.length === 1 && app.scopes?.join(',') === 'openid,profile,email', JSON.stringify(app));
    check('create app response hides secretHash', !('secretHash' in app) && !r.text.includes('secretHash'), r.text.slice(0, 300));

    let doc = readLuckyIDFile().doc;
    let stored = doc.applications.find(a => a.id === mainAppId);
    mainHashBeforeReset = stored?.secretHash || '';
    check('created app persisted with bcrypt secretHash', !!stored && validateBcryptBase64(mainHashBeforeReset), String(mainHashBeforeReset).slice(0, 30));
    check('LKCF does not store plaintext clientSecret', !JSON.stringify(doc).includes(mainSecret), 'plaintext secret found');

    // Minimal app: omitted slices come back null on create, normalized to [] in state.
    r = await api('POST', '/api/luckyid/applications', { token, body: { name: 'Minimal App', redirectUris: ['https://min.example.com/cb'], scopes: ['openid'], tokenEndpointAuthMethod: 'client_secret_post' } });
    const minApp = r.json?.application || {};
    minimalAppId = minApp.id || '';
    check('create minimal app ret0 defaults', r.json?.ret === 0 && !!minimalAppId && minApp.enabled === false && minApp.users === null && minApp.postLogoutRedirectUris === null && minApp.channelPolicies === undefined && !('accessTokenMinutes' in minApp) && !('configurationError' in minApp), r.text);
    let st = await stateOf(token);
    check('state returns both applications without secretHash', st.applications.length === 2 && st.applications.every(a => !('secretHash' in a)) && st.applications[0].id === mainAppId && st.applications[1].id === minimalAppId, JSON.stringify(st.applications.map(a => a.id)));
    const stateMin = st.applications.find(a => a.id === minimalAppId);
    check('state normalizes nil app arrays to []', Array.isArray(stateMin.users) && stateMin.users.length === 0 && Array.isArray(stateMin.postLogoutRedirectUris) && stateMin.postLogoutRedirectUris.length === 0 && Array.isArray(stateMin.scopes), JSON.stringify(stateMin));
    check('state app flags valid configuration', !('configurationError' in st.applications.find(a => a.id === mainAppId)), JSON.stringify(st.applications[0]));

    // Update app; path id wins, clientId/secret preserved, omitted postLogout returns null but state [].
    const updateBody = {
      id: 'spoof-id', clientId: 'spoof-client', secretHash: 'spoof-hash', name: 'E2E App Updated', enabled: false,
      redirectUris: ['https://app.example.com/cb'], users: [], scopes: ['openid', 'profile'],
      tokenEndpointAuthMethod: 'client_secret_basic', requirePKCE: false, requireReauthentication: false, onlyUserLoginChannels: true,
    };
    r = await api('PUT', `/api/luckyid/applications/${mainAppId}`, { token, body: updateBody });
    const up = r.json?.application || {};
    check('update app ret0 preserves identity', r.json?.ret === 0 && up.id === mainAppId && up.clientId === mainClientId && up.name === 'E2E App Updated' && up.enabled === false && up.scopes?.join(',') === 'openid,profile' && up.postLogoutRedirectUris === null && !('iconUrl' in up) && !('secretHash' in up), r.text);
    st = await stateOf(token);
    check('state reflects updated app with normalized arrays', st.applications.find(a => a.id === mainAppId)?.postLogoutRedirectUris?.length === 0 && st.applications.find(a => a.id === mainAppId)?.onlyUserLoginChannels === true, JSON.stringify(st.applications[0]));
    stored = readLuckyIDFile().doc.applications.find(a => a.id === mainAppId);
    check('update app preserves persisted secretHash', stored?.secretHash === mainHashBeforeReset, 'secret hash changed on update');
    r = await api('PUT', '/api/luckyid/applications/nope', { token, body: { name: '' } });
    check('update nonexistent app -> NotFound before body validation', r.json?.ret === -2 && r.json?.msg === 'LuckyIDApplicationNotFound', r.text);

    // Reset secret.
    r = await api('POST', `/api/luckyid/applications/${mainAppId}/secret`, { token });
    const newSecret = r.json?.clientSecret || '';
    check('reset secret ret0 returns new secret', r.json?.ret === 0 && isURLToken43(newSecret) && newSecret !== mainSecret, r.text);
    doc = readLuckyIDFile().doc;
    stored = doc.applications.find(a => a.id === mainAppId);
    mainHashAfterReset = stored?.secretHash || '';
    check('reset secret updates persisted bcrypt hash', validateBcryptBase64(mainHashAfterReset) && mainHashAfterReset !== mainHashBeforeReset, String(mainHashAfterReset).slice(0, 30));
    r = await api('POST', '/api/luckyid/applications/nope/secret', { token });
    check('reset secret nonexistent -> NotFound', r.json?.ret === -2 && r.json?.msg === 'LuckyIDApplicationNotFound', r.text);

    // Web callback validation.
    r = await api('POST', `/api/luckyid/applications/${mainAppId}/web-callback`, { token, body: {} });
    check('web-callback empty body -> EntryInvalid', r.json?.ret === -2 && r.json?.msg === 'LuckyIDEntryInvalid', r.text);
    r = await api('POST', '/api/luckyid/applications/nope/web-callback', { token, body: { ruleKey: 'x', redirectUri: 'https://x.example.com/cb', clientSecret: 'y' } });
    check('web-callback nonexistent app -> NotFound', r.json?.ret === -2 && r.json?.msg === 'LuckyIDApplicationNotFound', r.text);
    r = await api('POST', `/api/luckyid/applications/${mainAppId}/web-callback`, { token, body: { ruleKey: 'x', redirectUri: 'https://app.example.com/cb', clientSecret: 'wrong' } });
    check('web-callback wrong secret -> InvalidApplication', r.json?.ret === -2 && r.json?.msg === 'LuckyIDInvalidApplication', r.text);
    r = await api('POST', `/api/luckyid/applications/${mainAppId}/web-callback`, { token, body: { ruleKey: 'x', redirectUri: 'https://evil.example.com/cb', clientSecret: newSecret } });
    check('web-callback unregistered redirect -> InvalidApplication', r.json?.ret === -2 && r.json?.msg === 'LuckyIDInvalidApplication', r.text);
    r = await api('POST', `/api/luckyid/applications/${mainAppId}/web-callback`, { token, body: { ruleKey: 'x', redirectUri: 'http://app.example.com/cb', clientSecret: newSecret } });
    check('web-callback http redirect -> InvalidApplication', r.json?.ret === -2 && r.json?.msg === 'LuckyIDInvalidApplication', r.text);
    r = await api('POST', `/api/luckyid/applications/${mainAppId}/web-callback`, { token, body: { ruleKey: ' missing-rule ', redirectUri: 'https://app.example.com/cb', clientSecret: newSecret } });
    check('web-callback valid shape missing rule -> WebServiceRuleNotFound', r.json?.ret === -2 && r.json?.msg === 'WebServiceRuleNotFound [missing-rule]', r.text);
    // Old secret must no longer verify against the persisted hash.
    r = await api('POST', `/api/luckyid/applications/${mainAppId}/web-callback`, { token, body: { ruleKey: 'missing-rule', redirectUri: 'https://app.example.com/cb', clientSecret: mainSecret } });
    check('web-callback old secret rejected after reset', r.json?.ret === -2 && r.json?.msg === 'LuckyIDInvalidApplication', r.text);

    // Delete app.
    r = await api('DELETE', `/api/luckyid/applications/${minimalAppId}`, { token });
    check('delete app ret0', r.json?.ret === 0, r.text);
    r = await api('DELETE', `/api/luckyid/applications/${minimalAppId}`, { token });
    check('delete app twice -> NotFound', r.json?.ret === -2 && r.json?.msg === 'LuckyIDApplicationNotFound', r.text);
    r = await api('DELETE', '/api/luckyid/applications/nope', { token });
    check('delete nonexistent app -> NotFound', r.json?.ret === -2 && r.json?.msg === 'LuckyIDApplicationNotFound', r.text);
    st = await stateOf(token);
    check('state contains only remaining app after delete', st.applications.length === 1 && st.applications[0].id === mainAppId, JSON.stringify(st.applications.map(a => a.id)));
    doc = readLuckyIDFile().doc;
    check('LKCF persisted deletion', doc.applications.length === 1 && doc.applications[0].id === mainAppId && doc.applications[0].name === 'E2E App Updated', JSON.stringify(doc.applications.map(a => a.name)));

    // Logs for config + app operations.
    r = await api('GET', '/api/luckyid/logs', { token });
    const contents = (r.json?.logs || []).map(l => l.LogContent);
    check('logs endpoint shape and startup/config/app messages', r.json?.ret === 0 && Array.isArray(r.json.logs) && r.json.logs.every(l => typeof l.LogContent === 'string' && typeof l.LogTime === 'string' && l.ShowTime === false && l.Level === 'info') && contents.includes('LuckyID 已启动') && contents.includes('LuckyID 服务配置已保存') && contents.includes('已创建应用：E2E App') && contents.includes('已更新应用：E2E App Updated') && contents.includes('已重置客户端密钥：E2E App Updated') && contents.includes('已删除应用：Minimal App'), JSON.stringify(contents.slice(-12)));
  }

  // ---- passkey profiles / login bans / sessions ----
  {
    let r = await api('GET', '/api/luckyid/passkey-profiles', { token });
    check('passkey-profiles shape', r.json?.ret === 0 && r.json?.available === true && Array.isArray(r.json.profiles) && r.json.profiles.length === 0, r.text);
    r = await api('GET', '/api/luckyid/login-bans', { token });
    const ps = r.json?.protectionStatus || {};
    check('login-bans empty shape/status', r.json?.ret === 0 && Array.isArray(r.json.bans) && r.json.bans.length === 0 && ps.bans === 0 && ps.capacity === 4096 && ps.degraded === false && ps.tracked === 0 && ps.verificationCapacity === 8 && ps.verifying === 0, r.text);
    r = await api('DELETE', '/api/luckyid/login-bans?network=bad', { token });
    check('delete login-ban network ret0', r.json?.ret === 0, r.text);
    r = await api('DELETE', '/api/luckyid/login-bans', { token });
    check('delete all login-bans ret0', r.json?.ret === 0, r.text);
    r = await api('GET', '/api/luckyid/sessions', { token });
    check('sessions GET empty shape', r.json?.ret === 0 && Array.isArray(r.json.sessions) && r.json.sessions.length === 0, r.text);
    r = await api('DELETE', '/api/luckyid/sessions', { token });
    check('sessions DELETE all ret0', r.status === 200 && r.json?.ret === 0, r.text);
    r = await api('DELETE', '/api/luckyid/sessions/nope', { token });
    check('sessions DELETE invalid id -> 400 ret1', r.status === 400 && r.json?.ret === 1 && r.json?.msg === 'invalid session ID', `${r.status} ${r.text}`);
    r = await api('DELETE', `/api/luckyid/sessions/${'g'.repeat(64)}`, { token });
    check('sessions DELETE non-hex 64 -> 400', r.status === 400 && r.json?.ret === 1, `${r.status} ${r.text}`);
    r = await api('DELETE', `/api/luckyid/sessions/${'a'.repeat(64)}`, { token });
    check('sessions DELETE valid 64 hex ret0', r.status === 200 && r.json?.ret === 0, `${r.status} ${r.text}`);
  }

  // ---- restart persistence ----
  {
    const before = readLuckyIDFile().doc;
    const beforeState = await stateOf(token);
    await stop();
    await start();
    token = await login();
    const after = readLuckyIDFile().doc;
    check('restart preserves subjectKey/signingKey', after.subjectKey === before.subjectKey && after.signingKey === before.signingKey && after.subjectKey.length > 0, 'keys changed across restart');
    check('restart preserves config and applications in LKCF', JSON.stringify(after.config) === JSON.stringify(before.config) && after.applications.length === 1 && after.applications[0].id === mainAppId && after.applications[0].secretHash === mainHashAfterReset, JSON.stringify(after.config));
    const afterState = await stateOf(token);
    check('restart state matches persisted config/apps', JSON.stringify(afterState.config) === JSON.stringify(beforeState.config) && afterState.applications.length === 1 && afterState.applications[0].name === 'E2E App Updated' && afterState.entryError === 'LuckyIDEntryUnavailable', JSON.stringify(afterState.config));
    const logs = (await api('GET', '/api/luckyid/logs', { token })).json?.logs || [];
    check('restart starts fresh log buffer with startup log', logs.length === 1 && logs[0].LogContent === 'LuckyID 已启动', JSON.stringify(logs));
  }
} catch (err) {
  failed++;
  failures.push('uncaught: ' + (err?.stack || err));
  console.log('FAIL  uncaught:', err?.stack || err);
} finally {
  await stop();
  try { fs.rmSync(tmpRoot, { recursive: true, force: true }); } catch {}
}

console.log(`\nLuckyID E2E: ${passed} passed, ${failed} failed`);
if (failed) {
  console.log('Failures:');
  for (const f of failures) console.log(' - ' + f);
  process.exit(1);
}
process.exit(0);
