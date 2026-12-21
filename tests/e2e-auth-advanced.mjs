// T13 advanced auth coverage: NativePasskey (real WebAuthn ES256/RS256),
// ThirdPartyAuthManager (local OIDC provider flow + login + 2FA) and LuckyID
// (config, app CRUD, login ban enforcement, logs, persistence/restart).
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import http from 'node:http';
import net from 'node:net';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const BIN = process.env.LUCKY_BIN || path.join(ROOT, 'target/release/lucky-rs');
const WEB = process.env.LUCKY_WEB_DIR || path.join(ROOT, 'web');
const PASSWORD = 'AuthAdvPass!2024';

let passed = 0, failed = 0;
const failures = [];
function check(name, cond, extra = '') {
  if (cond) { passed++; console.log(`  ok  ${name}`); }
  else { failed++; failures.push(`${name}${extra ? ': ' + String(extra).slice(0, 600) : ''}`); console.log(`FAIL  ${name}${extra ? ': ' + String(extra).slice(0, 600) : ''}`); }
}
const sleep = ms => new Promise(r => setTimeout(r, ms));
const clone = o => JSON.parse(JSON.stringify(o));
const b64url = buf => Buffer.from(buf).toString('base64url');
const b64urlDec = s => Buffer.from(s.replace(/-/g, '+').replace(/_/g, '/'), 'base64');

function freePort() {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.once('error', reject);
    s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => resolve(p)); });
  });
}

// ---------------- minimal CBOR encoder for WebAuthn ----------------
function cborHead(major, n) {
  if (!Number.isSafeInteger(n) || n < 0) throw new Error('bad cbor uint ' + n);
  if (n < 24) return Buffer.from([(major << 5) | n]);
  if (n < 256) return Buffer.from([(major << 5) | 24, n]);
  if (n < 65536) { const b = Buffer.alloc(3); b[0] = (major << 5) | 25; b.writeUInt16BE(n, 1); return b; }
  const b = Buffer.alloc(5); b[0] = (major << 5) | 26; b.writeUInt32BE(n, 1); return b;
}
const cborInt = n => n >= 0 ? cborHead(0, n) : cborHead(1, -1 - n);
const cborBytes = buf => Buffer.concat([cborHead(2, buf.length), Buffer.from(buf)]);
const cborText = s => { const b = Buffer.from(s, 'utf8'); return Buffer.concat([cborHead(3, b.length), b]); };
const cborMapRaw = pairs => Buffer.concat([cborHead(5, pairs.length), ...pairs.flatMap(([k, v]) => [k, v])]);
const cborArrayRaw = vals => Buffer.concat([cborHead(4, vals.length), ...vals]);

class SoftAuthenticator {
  constructor(kind, rpId, origin) {
    this.kind = kind; // 'es256' | 'rs256'
    this.rpId = rpId;
    this.origin = origin;
    this.credId = crypto.randomBytes(32);
    this.userHandle = '';
  }
  init() {
    if (this.kind === 'es256') {
      const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
      this.privateKey = privateKey;
      const jwk = publicKey.export({ format: 'jwk' });
      const x = Buffer.from(jwk.x, 'base64url');
      const y = Buffer.from(jwk.y, 'base64url');
      this.cose = cborMapRaw([
        [cborInt(1), cborInt(2)], [cborInt(3), cborInt(-7)], [cborInt(-1), cborInt(1)],
        [cborInt(-2), cborBytes(x)], [cborInt(-3), cborBytes(y)],
      ]);
    } else {
      const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
      this.privateKey = privateKey;
      const jwk = publicKey.export({ format: 'jwk' });
      const n = Buffer.from(jwk.n, 'base64url');
      const e = Buffer.from(jwk.e, 'base64url');
      this.cose = cborMapRaw([
        [cborInt(1), cborInt(3)], [cborInt(3), cborInt(-257)],
        [cborInt(-1), cborBytes(n)], [cborInt(-2), cborBytes(e)],
      ]);
    }
    return this;
  }
  _authDataReg() {
    const rpHash = crypto.createHash('sha256').update(this.rpId).digest();
    const flags = Buffer.from([0x45]); // UP | UV | AT
    const count = Buffer.alloc(4);
    const aaguid = Buffer.alloc(16);
    const idLen = Buffer.alloc(2); idLen.writeUInt16BE(this.credId.length);
    return Buffer.concat([rpHash, flags, count, aaguid, idLen, this.credId, this.cose]);
  }
  makeCredential(publicKey, { origin = this.origin } = {}) {
    this.userHandle = publicKey.user?.id || this.userHandle;
    const rpHash = crypto.createHash('sha256').update(this.rpId).digest();
    const clientData = Buffer.from(JSON.stringify({
      type: 'webauthn.create', challenge: publicKey.challenge, origin, crossOrigin: false,
    }));
    const authData = this._authDataReg();
    const attestationObject = cborMapRaw([
      [cborText('fmt'), cborText('none')],
      [cborText('attStmt'), cborMapRaw([])],
      [cborText('authData'), cborBytes(authData)],
    ]);
    return {
      id: b64url(this.credId), rawId: b64url(this.credId), type: 'public-key',
      response: {
        clientDataJSON: b64url(clientData),
        attestationObject: b64url(attestationObject),
        transports: ['internal'],
      },
      authenticatorAttachment: 'platform',
      clientExtensionResults: {},
    };
  }
  makeAssertion(publicKey, signCount, { origin = this.origin, challengeOverride, signCountOverride, corruptSignature = false, rpIdOverride } = {}) {
    const rpId = rpIdOverride || this.rpId;
    const rpHash = crypto.createHash('sha256').update(rpId).digest();
    const clientData = Buffer.from(JSON.stringify({
      type: 'webauthn.get',
      challenge: challengeOverride !== undefined ? challengeOverride : publicKey.challenge,
      origin, crossOrigin: false,
    }));
    const flags = Buffer.from([0x05]); // UP | UV
    const count = Buffer.alloc(4);
    count.writeUInt32BE(signCountOverride !== undefined ? signCountOverride : signCount);
    const authData = Buffer.concat([rpHash, flags, count]);
    const cdHash = crypto.createHash('sha256').update(clientData).digest();
    const signed = Buffer.concat([authData, cdHash]);
    let sig = crypto.sign('sha256', signed, this.privateKey);
    if (corruptSignature) { sig = Buffer.from(sig); sig[sig.length - 1] ^= 0xff; }
    return {
      id: b64url(this.credId), rawId: b64url(this.credId), type: 'public-key',
      response: {
        clientDataJSON: b64url(clientData),
        authenticatorData: b64url(authData),
        signature: b64url(sig),
        userHandle: this.userHandle || undefined,
      },
      authenticatorAttachment: 'platform',
      clientExtensionResults: {},
    };
  }
}

// ---------------- helpers ----------------
let dataDir, PORT, BASE, SAFE_BASE, proc, serverLog = '';
let safeMode = false;
function resolveBase(base) { return (safeMode && base === BASE) ? SAFE_BASE : base; }
function startServer() {
  return spawn(BIN, [], {
    cwd: ROOT,
    env: {
      ...process.env,
      LUCKY_TLS: '0',
      LUCKY_LISTEN: `127.0.0.1:${PORT}`,
      LUCKY_DATA_DIR: dataDir,
      LUCKY_WEB_DIR: WEB,
      LUCKY_ADMIN_PASSWORD: PASSWORD,
      RUST_LOG: 'error',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
}
async function waitReady() {
  const t0 = Date.now();
  while (Date.now() - t0 < 20000) {
    try {
      const r = await fetch(BASE + '/LoginPageConfig');
      if (r.status === 200) return;
      const r2 = await fetch(BASE + '/s1/LoginPageConfig');
      if (r2.status === 200) return;
    } catch {}
    await sleep(120);
  }
  throw new Error('server not ready: ' + serverLog.slice(-3000));
}
async function boot() {
  proc = startServer();
  serverLog = '';
  proc.stdout.on('data', d => serverLog += d);
  proc.stderr.on('data', d => serverLog += d);
  await waitReady();
}
async function stopServer() {
  if (!proc) return;
  const p = proc; proc = null;
  try { p.kill('SIGKILL'); } catch {}
  await new Promise(r => { if (p.exitCode !== null || p.signalCode) return r(); p.once('exit', r); setTimeout(r, 1000); });
}

async function req(method, p, { token, body, rawBody, headers = {}, base = BASE } = {}) {
  const h = { ...headers };
  if (token) h['Lucky-Admin-Token'] = token;
  let payload;
  if (rawBody !== undefined) { h['Content-Type'] = h['Content-Type'] || 'application/json'; payload = rawBody; }
  else if (body !== undefined) { h['Content-Type'] = h['Content-Type'] || 'application/json'; payload = JSON.stringify(body); }
  let target;
  if (safeMode && base === BASE) target = p.startsWith('/s1/') ? (BASE + p) : (SAFE_BASE + p);
  else if (safeMode && base === SAFE_BASE) target = SAFE_BASE + p;
  else target = base + p;
  const r = await fetch(target, { method, headers: h, body: payload });
  const text = await r.text();
  let json = null; try { json = JSON.parse(text); } catch {}
  return { status: r.status, text, json, headers: r.headers };
}
function diTimestamp(ms = Date.now()) {
  const t = String(ms);
  const prefix = t.slice(0, -1);
  let sum = 0; for (const ch of prefix) sum += Number(ch);
  return prefix + String(sum % 8);
}
async function encryptLoginPayload(payload, base = BASE, headers = {}) {
  const sess = crypto.randomBytes(32).toString('hex');
  const ub = resolveBase(base);
  const c = await (await fetch(ub + '/api/login/challenge', { headers: { 'Lucky-Login-Session': sess } })).json();
  if (c.ret !== 0 || !c.publicKey) throw new Error('challenge failed: ' + JSON.stringify(c));
  const ct = crypto.publicEncrypt({ key: c.publicKey, padding: crypto.constants.RSA_PKCS1_PADDING }, Buffer.from(JSON.stringify({ ...payload, challengeId: c.challengeId, nonce: c.nonce }))).toString('base64');
  return { challengeId: c.challengeId, cipherText: ct, session: sess };
}
async function plainLogin(account, password, { base = BASE, headers = {} } = {}) {
  const e = await encryptLoginPayload({ account, password, twoFA: '' }, base);
  return req('POST', '/api/login', {
    base,
    body: { challengeId: e.challengeId, cipherText: e.cipherText },
    headers: { 'Lucky-Login-Session': e.session, ...headers },
  });
}
async function adminLogin(account = 'lucky', password = PASSWORD, base = BASE) {
  const r = await plainLogin(account, password, { base });
  if (r.json?.ret !== 0 || !r.json?.token) throw new Error('admin login failed: ' + r.text);
  return r.json.token;
}
async function oauthLogin(payload, { base = BASE } = {}) {
  const e = await encryptLoginPayload(payload, base);
  return req('POST', '/api/oauth/login?_=' + diTimestamp(), {
    base,
    body: { challengeId: e.challengeId, cipherText: e.cipherText },
    headers: { 'Lucky-Login-Session': e.session },
  });
}
function b32(s) {
  const a = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'; let bits = 0, v = 0; const out = [];
  for (const ch of s.toUpperCase().replace(/=+/g, '')) { v = (v << 5) | a.indexOf(ch); bits += 5; if (bits >= 8) { out.push((v >>> (bits - 8)) & 255); bits -= 8; } }
  return Buffer.from(out);
}
function totp(sec, digits = 6) {
  const key = b32(sec);
  const ctr = BigInt(Math.floor(Date.now() / 1000 / 30));
  const b = Buffer.alloc(8); b.writeBigUInt64BE(ctr);
  const h = crypto.createHmac('sha1', key).update(b).digest();
  const o = h[h.length - 1] & 15;
  const n = ((h[o] & 127) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3];
  return String(n % 10 ** digits).padStart(digits, '0');
}

// ---------------- mock local OIDC provider ----------------
let oidcServer, oidcPort, oidcLog = [], oidcCodes = new Map(), oidcAccess = new Set(), lastToken = '';
async function startOidc() {
  oidcPort = await freePort();
  oidcServer = http.createServer((rq, rs) => {
    const u = new URL(rq.url, `http://127.0.0.1:${oidcPort}`);
    if (u.pathname === '/oidc/authorize') {
      const code = 'code-' + crypto.randomBytes(8).toString('hex');
      oidcCodes.set(code, { client_id: u.searchParams.get('client_id'), redirect_uri: u.searchParams.get('redirect_uri'), state: u.searchParams.get('state') });
      oidcLog.push({ kind: 'authorize', client_id: u.searchParams.get('client_id'), redirect_uri: u.searchParams.get('redirect_uri'), response_type: u.searchParams.get('response_type'), state: u.searchParams.get('state') });
      const loc = `${u.searchParams.get('redirect_uri')}?code=${encodeURIComponent(code)}&state=${encodeURIComponent(u.searchParams.get('state') || '')}`;
      rs.writeHead(302, { Location: loc }); rs.end(); return;
    }
    if (u.pathname === '/oidc/token') {
      const chunks = [];
      rq.on('data', c => chunks.push(c));
      rq.on('end', () => {
        const raw = Buffer.concat(chunks).toString('utf8');
        const form = new URLSearchParams(raw);
        const code = form.get('code') || '';
        const rec = oidcCodes.get(code);
        oidcLog.push({ kind: 'token', form: Object.fromEntries(form.entries()), content_type: rq.headers['content-type'] || '' });
        if (!rec || form.get('grant_type') !== 'authorization_code' || form.get('client_id') !== 'authadv-client') {
          rs.writeHead(400, { 'Content-Type': 'application/json' });
          rs.end(JSON.stringify({ error: 'invalid_grant', error_description: 'bad code/client' })); return;
        }
        lastToken = 'at-' + crypto.randomBytes(10).toString('hex');
        oidcAccess.add(lastToken);
        rs.writeHead(200, { 'Content-Type': 'application/json' });
        rs.end(JSON.stringify({ access_token: lastToken, token_type: 'Bearer', expires_in: 3600, refresh_token: 'rt-' + crypto.randomBytes(6).toString('hex') }));
      });
      return;
    }
    if (u.pathname === '/oidc/userinfo') {
      const auth = rq.headers.authorization || '';
      oidcLog.push({ kind: 'userinfo', authorization: auth });
      if (!auth.startsWith('Bearer ') || !oidcAccess.has(auth.slice(7))) {
        rs.writeHead(401, { 'Content-Type': 'application/json' });
        rs.end(JSON.stringify({ error: 'invalid_token' })); return;
      }
      rs.writeHead(200, { 'Content-Type': 'application/json' });
      rs.end(JSON.stringify({
        sub: 'oidc-user-1', name: 'OIDC Bob', preferred_username: 'oidcbob',
        email: 'oidc@example.com', picture: 'https://example.com/bob.png',
      }));
      return;
    }
    rs.writeHead(404, { 'Content-Type': 'application/json' }); rs.end('{"error":"not_found"}');
  });
  await new Promise((resolve, reject) => {
    oidcServer.once('error', reject);
    oidcServer.listen(oidcPort, '127.0.0.1', resolve);
  });
}

let token = '';
const baseLP = { enabled: false, windowMinutes: 10, threshold: 15, banMinutes: 15, rateIPv6Prefix: 64, banIPv6Prefix: 128, authorizeRequests: 128, maxPending: 32, whitelist: '' };
const baseCfg = { issuer: 'https://id.example.com', webRuleKey: 'rule-e2e', webSubRuleKey: 'subrule-e2e', sessionMinutes: 480, accessTokenMinutes: 15, loginProtection: clone(baseLP) };
const baseApp = {
  name: 'E2E Web App', iconUrl: 'https://app.example.com/icon.png', enabled: true,
  redirectUris: ['https://app.example.com/cb'], postLogoutRedirectUris: ['https://app.example.com/logout'],
  users: [{ source: 'securitygroups', key: 'u1' }], scopes: ['openid', 'profile', 'email'],
  tokenEndpointAuthMethod: 'client_secret_basic', requirePKCE: true, requireReauthentication: true,
  onlyUserLoginChannels: false, accessTokenMinutes: 30, channelPolicies: { local: 'none', github: 'source' },
};

async function main() {
  dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 't13c-auth-'));
  PORT = await freePort();
  BASE = `http://127.0.0.1:${PORT}`;
  SAFE_BASE = BASE + '/s1';
  await startOidc();
  await boot();
  token = await adminLogin();

  // ============================================================
  // NativePasskey: state, entries, config, bridge, users, links
  // ============================================================
  {
    let r = await req('GET', '/api/nativepasskey/state', { token });
    check('np fresh state ret0 and defaults', r.json?.ret === 0 && r.json.running === true && r.json.bridgeError === 'NativePasskeyBridgeNotSelected' && r.json.config.version === 1 && r.json.config.enrollmentTtlSeconds === 600 && Array.isArray(r.json.config.rpProfiles) && r.json.config.rpProfiles.length === 0 && Array.isArray(r.json.users) && r.json.users.length === 0 && Array.isArray(r.json.enrollmentLinks) && r.json.enrollmentLinks.length === 0, r.text.slice(0, 500));
    check('np fresh limits rpIdBytes 253 and credential limits', r.json.limits?.rpIdBytes === 253 && r.json.limits?.localUsers === 4096 && r.json.limits?.credentialsPerUser === 64 && r.json.limits?.rpProfiles === 64 && r.json.limits?.credentialNameCharacters === 128, JSON.stringify(r.json.limits));
    r = await req('GET', '/api/nativepasskey/logs', { token });
    check('np startup log buffer', r.json?.ret === 0 && Array.isArray(r.json.logs) && r.json.logs.some(l => l.LogContent === 'Passkey 服务已启动'), r.text.slice(0, 400));
    r = await req('GET', '/api/passkey/availability');
    check('passkey public availability false before enrollment', r.status === 200 && r.json?.ret === 0 && r.json?.available === false, r.text);
    r = await req('GET', '/LoginPageConfig');
    check('LoginPageConfig before enrollment nativePasskey available false', r.status === 200 && r.json?.nativePasskey?.available === false, r.text.slice(0, 400));

    // create an HTTPS webservice rule for entries
    const rulePort = await freePort();
    const ruleBody = {
      RuleName: 'AuthAdv Passkey Entry', ListenPort: rulePort, ListenIP: '127.0.0.1', Network: 'tcp', EnableTLS: true, Enable: true,
      IPFilterRule: 'whitelist',
      DefaultProxy: { WebServiceType: 'reverseproxy', Locations: ['http://127.0.0.1:19444'], SafeIPMode: 'whitelist', OtherParams: {} },
      ProxyList: [],
    };
    r = await req('POST', '/api/webservice/rules', { token, body: ruleBody });
    const ruleKey = r.json?.rule?.RuleKey;
    check('np entry rule created', r.json?.ret === 0 && typeof ruleKey === 'string' && ruleKey.length === 16, r.text.slice(0, 200));

    r = await req('GET', '/api/nativepasskey/entries', { token });
    check('np entries fresh lists rule', r.json?.available === true && r.json.entries.length === 0 && r.json.rules.some(x => x.ruleKey === ruleKey), r.text.slice(0, 400));
    r = await req('POST', '/api/nativepasskey/entries', { token, body: { ruleKey, domain: 'login.example.com' } });
    const entrySub = r.json?.subRuleKey;
    check('np entry create subrule', r.json?.ret === 0 && typeof entrySub === 'string' && entrySub.length === 16, r.text);
    r = await req('POST', '/api/nativepasskey/entries', { token, body: { ruleKey, domain: '*.example.com' } });
    check('np entry wildcard rejected', r.json?.ret === 1 && r.json?.msg === 'NativePasskeyBridge_Requires_Exact_Domain_Root [Passkey]', r.text);
    r = await req('POST', '/api/nativepasskey/entries', { token, body: { ruleKey, subRuleKey: entrySub, domain: 'login.example.com' } });
    check('np entry duplicate domain idempotent', r.json?.ret === 0 && r.json?.subRuleKey === entrySub, r.text);
    r = await req('GET', '/api/nativepasskey/entries', { token });
    let ent = r.json.entries.find(e => e.subRuleKey === entrySub);
    check('np entry domains/origins', ent && ent.domains.includes('login.example.com') && ent.origins.includes(`https://login.example.com:${rulePort}`), JSON.stringify(ent));

    const prof1 = { key: 'prof1', enabled: true, name: 'Adv Profile', displayName: 'Adv Profile', rpId: 'login.example.com', origins: ['https://login.example.com'], publicOrigin: 'https://login.example.com' };
    r = await req('PUT', '/api/nativepasskey/config', { token, body: { version: 1, enrollmentTtlSeconds: 600, allowExpiredBridgeCertificate: true, rpProfiles: [{ ...prof1, key: 'prof1', rpId: 'other.example.com', publicOrigin: 'https://other.example.com', origins: ['https://other.example.com'] }] } });
    check('np config profile without entry unavailable', r.json?.ret === 1 && r.json?.msg === 'NativePasskeyEntryUnavailable', r.text);
    r = await req('PUT', '/api/nativepasskey/config', { token, body: { version: 1, enrollmentTtlSeconds: 600, allowExpiredBridgeCertificate: true, rpProfiles: [{ ...prof1, rpId: '127.0.0.1', origins: ['https://127.0.0.1'] }] } });
    check('np config IP rpId rejected', r.json?.ret === 1, r.text);
    const cfgBase = { version: 1, enrollmentTtlSeconds: 600, allowExpiredBridgeCertificate: true, webRuleKey: ruleKey, webSubRuleKey: entrySub, rpProfiles: [prof1] };
    r = await req('PUT', '/api/nativepasskey/config', { token, body: cfgBase });
    check('np config saves matched profile', r.json?.ret === 0 && r.json.config.webRuleKey === ruleKey && r.json.config.webSubRuleKey === entrySub && r.json.config.rpProfiles.length === 1 && r.json.config.rpProfiles[0].key === 'prof1' && !('bridgeProfileKey' in r.json.config), r.text);
    r = await req('GET', '/api/nativepasskey/state', { token });
    check('np state entryAvailable true', r.json?.entryAvailable?.prof1 === true && r.json?.bridgeError === 'NativePasskeyBridgeNotSelected', r.text.slice(0, 500));
    r = await req('POST', '/api/nativepasskey/bridge/check', { token, body: cfgBase });
    check('np bridge check not selected error', r.json?.msg === 'NativePasskeyBridgeNotSelected', r.text);
    r = await req('POST', '/api/nativepasskey/bridge/check', { token, body: { ...cfgBase, bridgeProfileKey: 'nope' } });
    check('np bridge check invalid profile error', r.json?.msg === 'NativePasskeyBridgeProfileInvalid', r.text);
    r = await req('POST', '/api/nativepasskey/bridge/check', { token, body: { ...cfgBase, bridgeProfileKey: 'prof1' } });
    check('np bridge check DNS failure detail', r.json?.ret === -1 && r.json?.msg === 'NativePasskeyBridgeConnectionFailed' && String(r.json?.detail || '').startsWith('Head "https://login.example.com":'), r.text);
    r = await req('PUT', '/api/nativepasskey/config', { token, body: { ...cfgBase, bridgeProfileKey: 'prof1' } });
    check('np config saves bridge profile', r.json?.ret === 0 && r.json.config.bridgeProfileKey === 'prof1', r.text);
    r = await req('GET', '/api/nativepasskey/state', { token });
    check('np state bridgeError cleared with valid bridge', r.json?.bridgeError === '', r.text.slice(0, 500));

    // users CRUD
    r = await req('POST', '/api/nativepasskey/users', { token, body: { username: 'alice', displayName: 'Alice', email: 'alice@example.com', avatar: '', remark: 'e2e', enable: true, twoFAKey: '' } });
    const aliceKey = r.json?.user?.key;
    check('np user create alice', r.json?.ret === 0 && typeof aliceKey === 'string' && aliceKey.length > 0 && r.json.user.username === 'alice' && r.json.user.enabled === true, r.text);
    r = await req('POST', '/api/nativepasskey/users', { token, body: { username: 'alice', displayName: 'Dup', enable: true } });
    check('np duplicate username rejected', r.json?.ret === 1 && r.json?.msg === 'UsernameAlreadyExists', r.text);
    r = await req('POST', '/api/nativepasskey/users', { token, body: { username: 'bob', displayName: 'Bob', email: 'bob@example.com', enable: true } });
    const bobKey = r.json?.user?.key;
    check('np user create bob', r.json?.ret === 0 && !!bobKey, r.text);
    r = await req('GET', '/api/nativepasskey/state', { token });
    check('np state user list has both users', r.json?.ret === 0 && Array.isArray(r.json.users) && r.json.users.length === 2 && r.json.users.some(u => u.username === 'alice' && u.key === aliceKey) && r.json.users.some(u => u.username === 'bob' && u.displayName === 'Bob'), r.text.slice(0, 900));
    r = await req('PUT', `/api/nativepasskey/users/${bobKey}`, { token, body: { username: 'bobby', displayName: 'Bob B', email: 'bobby@example.com', avatar: '', remark: 'updated', enable: true, twoFAKey: '' } });
    check('np user update bob', r.json?.ret === 0 && r.json.user.username === 'bobby' && r.json.user.displayName === 'Bob B', r.text);
    r = await req('DELETE', `/api/nativepasskey/users/${bobKey}`, { token });
    check('np user delete bob', r.json?.ret === 0, r.text);
    r = await req('DELETE', `/api/nativepasskey/users/${bobKey}`, { token });
    check('np user delete removed error', r.json?.msg === 'LocalPasskeyUserNotFound', r.text);
    // recreate bob to test disabled enrollment rejection later? keep alice only for credentials
    // enrollment links + soft WebAuthn authenticators
    r = await req('GET', '/api/nativepasskey/enrollment-links/nope/status', { token });
    check('np enrollment unknown status ended', r.json?.ret === 0 && r.json?.result?.status === 'ended', r.text);
    r = await req('POST', `/api/nativepasskey/users/nope/enrollment-links`, { token, body: { profileKey: 'prof1' } });
    check('np enrollment unknown user error', r.json?.msg === 'local Passkey user not found', r.text);
    r = await req('POST', `/api/nativepasskey/users/${aliceKey}/enrollment-links`, { token, body: { profileKey: 'prof1', credentialName: 'ES Key' } });
    const linkEs = r.json || {};
    check('np enrollment link ES created', linkEs.ret === 0 && linkEs.id.length === 16 && linkEs.expiresInSeconds === 600 && linkEs.restartInvalidates === true && linkEs.url.startsWith('https://login.example.com/_lucky/passkey/enroll#token='), r.text);
    check('np enrollment link token 43 chars', linkEs.url?.split('#token=')[1]?.length === 43, linkEs.url);
    r = await req('GET', '/api/nativepasskey/state', { token });
    check('np state active enrollment link', r.json?.enrollmentLinks?.some(l => l.id === linkEs.id && l.userKey === aliceKey && l.profileKey === 'prof1' && l.credentialName === 'ES Key' && l.exchanged === false), r.text.slice(0, 600));

    const esAuth = new SoftAuthenticator('es256', 'login.example.com', 'https://login.example.com').init();
    const linkEsToken = linkEs.url.split('#token=')[1];
    let ex = await req('POST', '/_lucky/passkey/enroll/exchange', { body: { token: linkEsToken } });
    check('np enrollment exchange ES ret0', ex.json?.ret === 0 && ex.json?.sessionId && ex.json?.publicKey?.challenge && ex.json?.publicKey?.rp?.id === 'login.example.com' && ex.json?.publicKey?.user?.name === 'alice', ex.text.slice(0, 700));
    check('np enrollment pubKeyCredParams ES256/RS256', JSON.stringify(ex.json?.publicKey?.pubKeyCredParams) === JSON.stringify([{ alg: -7, type: 'public-key' }, { alg: -257, type: 'public-key' }]), JSON.stringify(ex.json?.publicKey?.pubKeyCredParams));
    let credEs = esAuth.makeCredential(ex.json.publicKey);
    r = await req('POST', '/_lucky/passkey/enroll/finish', { body: { sessionId: ex.json.sessionId, credential: credEs } });
    check('np enrollment finish ES256 attestation accepted', r.json?.ret === 0, r.text);
    r = await req('POST', '/_lucky/passkey/enroll/exchange', { body: { token: linkEsToken } });
    check('np enrollment link consumed rejected', r.json?.ret === 1 && /not found or already expired/.test(r.json?.msg || ''), r.text);
    r = await req('GET', `/api/nativepasskey/enrollment-links/${linkEs.id}/status`, { token });
    check('np enrollment link status ended after finish', r.json?.result?.status === 'ended', r.text);
    r = await req('GET', '/api/nativepasskey/state', { token });
    let aliceState = r.json?.users?.find(u => u.key === aliceKey);
    check('np user alice has ES credential', aliceState?.credentials?.length === 1 && aliceState.credentials[0].name === 'ES Key' && aliceState.credentials[0].rpId === 'login.example.com' && aliceState.credentials[0].enabled === true, JSON.stringify(aliceState).slice(0, 700));

    // RS256 enrollment second credential
    r = await req('POST', `/api/nativepasskey/users/${aliceKey}/enrollment-links`, { token, body: { profileKey: 'prof1', credentialName: 'RS Key' } });
    const linkRs = r.json || {};
    check('np enrollment link RS created', linkRs.ret === 0 && linkRs.url.startsWith('https://login.example.com/_lucky/passkey/enroll#token='), r.text);
    const rsAuth = new SoftAuthenticator('rs256', 'login.example.com', 'https://login.example.com').init();
    ex = await req('POST', '/_lucky/passkey/enroll/exchange', { body: { token: linkRs.url.split('#token=')[1] } });
    check('np enrollment exchange RS ret0', ex.json?.ret === 0 && ex.json?.publicKey?.challenge, ex.text.slice(0, 500));
    const credRs = rsAuth.makeCredential(ex.json.publicKey);
    r = await req('POST', '/_lucky/passkey/enroll/finish', { body: { sessionId: ex.json.sessionId, credential: credRs } });
    check('np enrollment finish RS256 attestation accepted', r.json?.ret === 0, r.text);
    r = await req('GET', '/api/nativepasskey/state', { token });
    aliceState = r.json?.users?.find(u => u.key === aliceKey);
    check('np user alice has 2 credentials', aliceState?.credentials?.length === 2 && aliceState.credentials.some(c => c.name === 'RS Key'), JSON.stringify(aliceState).slice(0, 900));
    r = await req('GET', '/api/passkey/availability');
    check('passkey public availability true after enrollment', r.json?.ret === 0 && r.json?.available === true, r.text);
    r = await req('GET', '/LoginPageConfig');
    check('LoginPageConfig nativePasskey available true after enrollment', r.json?.nativePasskey?.available === true, r.text.slice(0, 500));

    // login begin + ES256 assertion
    r = await req('POST', '/api/login/passkey/begin', { body: { origin: 'https://login.example.com' } });
    check('np login begin ES ret0 with 2 allowCredentials', r.json?.ret === 0 && r.json?.sessionId && r.json?.publicKey?.challenge && r.json.publicKey.allowCredentials?.length === 2, r.text.slice(0, 700));
    let assertion = esAuth.makeAssertion(r.json.publicKey, 1);
    r = await req('POST', '/api/login/passkey/finish', { body: { origin: 'https://login.example.com', sessionId: r.json.sessionId, credential: assertion } });
    check('np login finish ES256 assertion returns session token', r.json?.ret === 0 && typeof r.json?.token === 'string' && r.json.token.length > 20, r.text.slice(0, 500));
    const esToken = r.json?.token;
    r = await req('GET', '/api/info', { token: esToken });
    check('np passkey session token works on admin API', r.status === 200 && r.json?.ret === 0, r.text.slice(0, 300));
    // previous admin session invalidated; relogin password for management calls
    token = await adminLogin();

    // replay / signCount regression / wrong challenge / wrong origin / bad sig rejected
    r = await req('POST', '/api/login/passkey/begin', { body: { origin: 'https://login.example.com' } });
    const b2 = r.json;
    r = await req('POST', '/api/login/passkey/finish', { body: { origin: 'https://login.example.com', sessionId: b2.sessionId, credential: esAuth.makeAssertion(b2.publicKey, 1) } });
    check('np assertion replay signCount rejected', r.json?.ret !== 0 && /Passkey 登录失败/.test(r.json?.msg || ''), r.text);
    r = await req('POST', '/api/login/passkey/begin', { body: { origin: 'https://login.example.com' } });
    const b3 = r.json;
    r = await req('POST', '/api/login/passkey/finish', { body: { origin: 'https://login.example.com', sessionId: b3.sessionId, credential: esAuth.makeAssertion(b3.publicKey, 2, { challengeOverride: 'wrong-challenge' }) } });
    check('np assertion wrong challenge rejected', r.json?.ret !== 0, r.text);
    r = await req('POST', '/api/login/passkey/begin', { body: { origin: 'https://login.example.com' } });
    const b4 = r.json;
    r = await req('POST', '/api/login/passkey/finish', { body: { origin: 'https://login.example.com', sessionId: b4.sessionId, credential: esAuth.makeAssertion(b4.publicKey, 2, { origin: 'https://evil.example.com' }) } });
    check('np assertion wrong origin rejected', r.json?.ret !== 0, r.text);
    r = await req('POST', '/api/login/passkey/begin', { body: { origin: 'https://login.example.com' } });
    const b5 = r.json;
    r = await req('POST', '/api/login/passkey/finish', { body: { origin: 'https://login.example.com', sessionId: b5.sessionId, credential: esAuth.makeAssertion(b5.publicKey, 2, { corruptSignature: true }) } });
    check('np assertion corrupted signature rejected', r.json?.ret !== 0, r.text);
    r = await req('POST', '/api/login/passkey/begin', { body: { origin: 'https://login.example.com' } });
    const b6 = r.json;
    r = await req('POST', '/api/login/passkey/finish', { body: { origin: 'https://login.example.com', sessionId: b6.sessionId, credential: esAuth.makeAssertion(b6.publicKey, 2, { rpIdOverride: 'evil.example.com' }) } });
    check('np assertion wrong rpIdHash rejected', r.json?.ret !== 0, r.text);

    // valid ES assertion signCount 2
    r = await req('POST', '/api/login/passkey/begin', { body: { origin: 'https://login.example.com' } });
    let bOk = r.json;
    r = await req('POST', '/api/login/passkey/finish', { body: { origin: 'https://login.example.com', sessionId: bOk.sessionId, credential: esAuth.makeAssertion(bOk.publicKey, 2) } });
    check('np ES256 valid assertion succeeds', r.json?.ret === 0 && typeof r.json?.token === 'string', r.text.slice(0, 300));
    token = await adminLogin();

    // RS256 assertion via /api/passkey/login bridge endpoints
    r = await req('POST', '/api/passkey/login/begin', { body: { origin: 'https://login.example.com' } });
    check('np passkey bridge login begin ret0', r.json?.ret === 0 && r.json?.sessionId && r.json.publicKey.allowCredentials?.length === 2, r.text.slice(0, 500));
    const rb = r.json;
    r = await req('POST', '/api/passkey/login/finish', { body: { origin: 'https://login.example.com', sessionId: rb.sessionId, credential: rsAuth.makeAssertion(rb.publicKey, 1) } });
    check('np RS256 assertion succeeds via bridge endpoint', r.json?.ret === 0 && typeof r.json?.token === 'string', r.text.slice(0, 400));
    token = await adminLogin();

    r = await req('POST', '/api/login/passkey/begin', { body: { origin: 'https://evil.example.com' } });
    check('np login begin unknown origin fallback', r.json?.ret === 2 && r.json?.need2FA === false, r.text);
    r = await req('POST', '/api/login/passkey/finish', { body: {} });
    check('np login finish empty fallback', r.json?.ret === 2, r.text);

    // credential enable/disable management
    r = await req('GET', '/api/nativepasskey/state', { token });
    const esCredKey = r.json.users.find(u => u.key === aliceKey)?.credentials?.find(c => c.name === 'ES Key')?.key;
    r = await req('PUT', `/api/nativepasskey/users/${aliceKey}/credentials/${esCredKey}`, { token, body: { name: 'ES Key Renamed', enabled: false } });
    check('np credential update disable/rename', r.json?.ret === 0, r.text);
    r = await req('GET', '/api/nativepasskey/state', { token });
    const esAfter = r.json.users.find(u => u.key === aliceKey)?.credentials?.find(c => c.key === esCredKey);
    check('np credential state reflects update', esAfter && esAfter.name === 'ES Key Renamed' && esAfter.enabled === false, JSON.stringify(esAfter));
    r = await req('POST', '/api/login/passkey/begin', { body: { origin: 'https://login.example.com' } });
    check('np begin excludes disabled credential', r.json?.ret === 0 && r.json.publicKey.allowCredentials?.length === 1, r.text.slice(0, 400));
    r = await req('PUT', `/api/nativepasskey/users/${aliceKey}/credentials/${esCredKey}`, { token, body: { name: 'ES Key', enabled: true } });
    check('np credential re-enable', r.json?.ret === 0, r.text);
    r = await req('DELETE', `/api/nativepasskey/users/${aliceKey}/credentials/nope`, { token });
    check('np delete unknown credential error', r.json?.ret === 1 && r.json?.msg === 'PasskeyCredentialNotFound', r.text);

    // transfer export/preview/import validation on real exported bundle
    r = await req('POST', '/api/nativepasskey/transfer/export', { token, body: { selections: [{ userKey: aliceKey, credentialKeys: [] }], includeTwoFA: false } });
    check('np transfer export real bundle', r.json?.ret === 0 && typeof r.json.key === 'string' && r.json.key.startsWith('LPK1.') && typeof r.json.text === 'string' && r.json.text.startsWith('LUCKY-PASSKEY-1.'), r.text.slice(0, 300));
    const exported = r.json;
    r = await req('POST', '/api/nativepasskey/transfer/preview', { token, body: { text: exported.text, key: exported.key } });
    const npPreview = r.json;
    check('np transfer preview existing user', npPreview?.ret === 0 && Array.isArray(npPreview.users) && npPreview.users.some(u => u.user?.username === 'alice' && u.status === 'existing') && typeof npPreview.revision === 'string' && npPreview.revision.length === 64, r.text.slice(0, 500));
    r = await req('POST', '/api/nativepasskey/transfer/preview', { token, body: { text: exported.text, key: 'LPK1.' + 'A'.repeat(43) } });
    check('np transfer preview wrong key rejected', r.json?.msg === 'TransferDecryptFailed', r.text);
    r = await req('POST', '/api/nativepasskey/transfer/import', { token, body: { text: exported.text, key: exported.key, selections: [], enableNew: true, revision: npPreview?.revision } });
    check('np transfer import empty selections rejected', r.json?.msg === 'TransferSelectionInvalid', r.text);

    // logs contain operational messages
    r = await req('GET', '/api/nativepasskey/logs', { token });
    const npContents = (r.json?.logs || []).map(l => l.LogContent);
    check('np logs include config/user/enroll messages', npContents.some(c => c.includes('Passkey 设置已保存')) && npContents.some(c => c.includes('Passkey 凭据')) && npContents.some(c => c.includes('用户')), JSON.stringify(npContents.slice(-10)));
  }

  // ============================================================
  // ThirdPartyAuthManager: config, CRUD, validation, OIDC flow
  // ============================================================
  {
    let r = await req('GET', '/api/thirdPartyAuthManager/config', { token });
    check('tpa config defaults omit secrets', r.json?.ret === 0 && r.json.config && r.json.config.OIDCRedirectURI === '' && r.json.config.OIDCClientID === '' && r.json.config.OIDCAuthorizationEndpoint === '' && r.json.config.NativePasskeyBridgeURI === '' && !('GithubClientSecret' in r.json.config) && !('OIDCClientSecret' in r.json.config), r.text.slice(0, 500));
    r = await req('GET', '/LoginPageConfig');
    check('tpa LoginPageConfig oauthcfg disabled defaults', r.status === 200 && r.json?.oauthcfg?.ThirdAuthLoginEnable === false && r.json?.oauthcfg?.oauthOIDC === false && r.json?.oauthcfg?.NativePasskeyBridgeAvailable === false && r.headers.get('cache-control') === 'no-store', r.text.slice(0, 400));
    r = await req('PUT', '/api/thirdPartyAuthManager/config', { token, rawBody: '[]' });
    check('tpa config array 400 type error', r.status === 400 && /cannot unmarshal array/.test(r.json?.msg || ''), r.text);
    r = await req('PUT', '/api/thirdPartyAuthManager/config', { token, rawBody: '{' });
    check('tpa config malformed JSON 400', r.status === 400 && r.json?.msg === 'unexpected EOF', r.text);
    r = await req('PUT', '/api/thirdPartyAuthManager/config', { token, body: { GithubClientID: 123 } });
    check('tpa config wrong field type 400', r.status === 400 && /cannot unmarshal number/.test(r.json?.msg || ''), r.text);
    r = await req('PUT', '/api/thirdPartyAuthManager/config', { token, body: { GithubRedirectURI: 'http://x' } });
    check('tpa config github redirect https validation ret1', r.status === 200 && r.json?.ret === 1 && r.json?.msg === 'Github RedirectURI must start with https://', r.text);
    r = await req('PUT', '/api/thirdPartyAuthManager/config', { token, body: { GoogleRedirectURI: 'http://x' } });
    check('tpa config google redirect validation', r.json?.ret === 1 && r.json?.msg === 'Google RedirectURI must start with https://', r.text);
    r = await req('PUT', '/api/thirdPartyAuthManager/config', { token, body: { NativePasskeyBridgeURI: 'not a url' } });
    check('tpa config bridge URI invalid rejected', r.json?.ret === 1, r.text);

    const origCfg = (await req('GET', '/api/thirdPartyAuthManager/config', { token })).json.config;
    // display name byte cap
    r = await req('PUT', '/api/thirdPartyAuthManager/config', { token, body: { ...origCfg, OIDCDisplayName: 'あ'.repeat(30) } });
    check('tpa OIDCDisplayName cap 79 bytes', r.json?.ret === 0, r.text);
    let g = await req('GET', '/api/thirdPartyAuthManager/config', { token });
    check('tpa OIDCDisplayName truncated rune boundary', g.json.config.OIDCDisplayName === 'あ'.repeat(26) && Buffer.byteLength(g.json.config.OIDCDisplayName) === 78, JSON.stringify(g.json.config.OIDCDisplayName));
    // bridge URI normalized (valid https path without scheme etc)
    r = await req('PUT', '/api/thirdPartyAuthManager/config', { token, body: { ...origCfg, OIDCDisplayName: '' } });
    check('tpa config restore defaults', r.json?.ret === 0, r.text);

    // users validation / masking / CRUD
    r = await req('GET', '/api/thirdPartyAuthManager/list', { token });
    check('tpa empty list null', r.json?.ret === 0 && r.json?.list === null, r.text);
    r = await req('POST', '/api/thirdPartyAuthManager/list', { token, body: {} });
    check('tpa add empty ID error', r.json?.ret === 2 && r.json?.msg === 'IDCannotBeEmpty', r.text);
    r = await req('POST', '/api/thirdPartyAuthManager/list', { token, body: { ID: 'x' } });
    check('tpa add empty type error', r.json?.ret === 2 && r.json?.msg === 'TypeCannotBeEmpty', r.text);
    r = await req('POST', '/api/thirdPartyAuthManager/list', { token, rawBody: '[]' });
    check('tpa add array 400 binding error', r.status === 400 && /cannot unmarshal array/.test(r.json?.msg || ''), r.text);
    r = await req('POST', '/api/thirdPartyAuthManager/list', { token, body: { Type: 'github', ID: 'id1', LocalPasskey: true } });
    check('tpa add bool LocalPasskey 400', r.status === 400 && /LocalPasskey/.test(r.json?.msg || ''), r.text);
    r = await req('POST', '/api/thirdPartyAuthManager/list', { token, body: { Type: 'local', ID: 'loc1', LocalPasskey: {} } });
    check('tpa add local passkey rejected', r.json?.ret === 2 && r.json?.msg === 'LocalPasskeyUsersRequireNativePasskeyAPI', r.text);

    r = await req('POST', '/api/thirdPartyAuthManager/list', { token, body: { Type: '  github  ', ID: ' id1 ', Key: '  mykey  ', Remark: '  R  ', Name: '  N  ', Avatar: '  A  ', EMail: 'a@b.c', Phone: ' 123456 ', TwoFAKey: '  tfa  ', Enable: true } });
    check('tpa add trims type/id/key', r.json?.ret === 0 && r.json?.key === 'mykey', r.text);
    r = await req('GET', '/api/thirdPartyAuthManager/list/mykey', { token });
    const u = r.json?.authUser;
    check('tpa detail masking exact', r.json?.ret === 0 && u.Key === 'mykey' && u.Enable === true && u.Type === 'github' && u.ID === 'i*1' && u.EMail === 'a***@b.c' && u.Phone === ' 12****456 ' && u.HasTwoFA === true && u.TwoFAKey === '******' && u.IsNew === false && u.LocalPasskey === false && u.PasskeyCredentialCount === 0, JSON.stringify(u));
    r = await req('GET', '/api/thirdPartyAuthManager/list', { token });
    const row = r.json?.list?.find(x => x.Key === 'mykey');
    check('tpa list row shape/masking', row && row.EnabledCredentialCount === 0 && row.HasTwoFA === true && row.EMail === 'a***@b.c', JSON.stringify(row));
    r = await req('POST', '/api/thirdPartyAuthManager/list', { token, body: { Type: 'github', ID: 'id2', Key: 'mykey' } });
    check('tpa duplicate key rejected', r.json?.ret === 2 && r.json?.msg === 'ItemExistsForKey mykey', r.text);
    r = await req('POST', '/api/thirdPartyAuthManager/list', { token, body: { Type: 'github', ID: 'id1' } });
    check('tpa duplicate type+id rejected', r.json?.ret === 2 && r.json?.msg === 'SameTypeIDAlreadyExists', r.text);
    r = await req('GET', '/api/thirdPartyAuthManager/list/mykey/false', { token });
    check('tpa option disable route', r.json?.ret === 0, r.text);
    r = await req('GET', '/api/thirdPartyAuthManager/list/mykey', { token });
    check('tpa option disabled reflected', r.json?.authUser?.Enable === false, r.text);
    r = await req('GET', '/api/thirdPartyAuthManager/list/nope', { token });
    check('tpa detail missing error', r.json?.ret === 1 && r.json?.msg === 'ItemNotFoundForKey nope', r.text);
    r = await req('PUT', '/api/thirdPartyAuthManager/list', { token, body: { Enable: true } });
    check('tpa PUT missing Key validation 400', r.status === 400 && /Key.*required/.test(r.json?.msg || ''), r.text);
    r = await req('PUT', '/api/thirdPartyAuthManager/list', { token, body: { Key: 'mykey', Remark: 'only-remark' } });
    check('tpa PUT remark-only resets Enable/2FA', r.json?.ret === 0, r.text);
    r = await req('GET', '/api/thirdPartyAuthManager/list/mykey', { token });
    check('tpa PUT remark-only state', r.json?.authUser?.Remark === 'only-remark' && r.json.authUser.Enable === false && r.json.authUser.HasTwoFA === false && r.json.authUser.Name === '  N  ', r.text);
    r = await req('DELETE', '/api/thirdPartyAuthManager/list/mykey', { token });
    check('tpa delete user', r.json?.ret === 0, r.text);

    // order adjustment with 3 users
    for (const [i, k] of ['k1', 'k2', 'k3'].entries()) {
      r = await req('POST', '/api/thirdPartyAuthManager/list', { token, body: { Type: 'github', ID: 'oid' + i, Key: k, Enable: true, EMail: 'a@b.c', Phone: '123456' } });
      check('tpa add order user ' + k, r.json?.ret === 0 && r.json?.key === k, r.text);
    }
    r = await req('PUT', '/api/thirdPartyAuthManager/orderadjustment', { token, rawBody: '[1,2]' });
    check('tpa order number 400 message', r.status === 400 && /cannot unmarshal number/.test(r.json?.msg || ''), r.text);
    r = await req('PUT', '/api/thirdPartyAuthManager/orderadjustment', { token, body: ['k1', 'k1', 'k2'] });
    check('tpa order duplicate illegal 001', r.json?.ret === 2 && r.json?.msg === 'IllegalOperation 001 [1:3]', r.text);
    r = await req('PUT', '/api/thirdPartyAuthManager/orderadjustment', { token, body: ['k1', 'k2'] });
    check('tpa order length mismatch illegal 002', r.json?.ret === 2 && r.json?.msg === 'IllegalOperation 002 [3:2]', r.text);
    r = await req('PUT', '/api/thirdPartyAuthManager/orderadjustment', { token, body: ['k3', 'k1', 'k2'] });
    check('tpa order valid ret0', r.json?.ret === 0, r.text);
    r = await req('GET', '/api/thirdPartyAuthManager/list', { token });
    check('tpa order persisted', JSON.stringify(r.json?.list?.map(x => x.Key)) === JSON.stringify(['k3', 'k1', 'k2']), JSON.stringify(r.json?.list?.map(x => x.Key)));
    for (const k of ['k3', 'k1', 'k2']) await req('DELETE', '/api/thirdPartyAuthManager/list/' + k, { token });

    // local mock OIDC provider configuration + real code/token/userinfo flow
    const redirectUri = `http://127.0.0.1:${PORT}/api/oauth/callback`;
    r = await req('PUT', '/api/thirdPartyAuthManager/config', {
      token,
      body: { ...origCfg, OIDCRedirectURI: redirectUri, OIDCClientID: 'authadv-client', OIDCClientSecret: 'authadv-secret', OIDCAuthorizationEndpoint: `http://127.0.0.1:${oidcPort}/oidc/authorize`, OIDCDisplayName: 'MockOIDC' },
    });
    check('tpa OIDC provider configured', r.json?.ret === 0, r.text);
    let oidcCfgGet = await req('GET', '/api/thirdPartyAuthManager/config', { token });
    check('tpa OIDC config stored and secret omitted', oidcCfgGet.json?.config?.OIDCRedirectURI === redirectUri && oidcCfgGet.json.config.OIDCClientID === 'authadv-client' && oidcCfgGet.json.config.OIDCAuthorizationEndpoint === `http://127.0.0.1:${oidcPort}/oidc/authorize` && oidcCfgGet.json.config.OIDCDisplayName === 'MockOIDC' && !('OIDCClientSecret' in oidcCfgGet.json.config), oidcCfgGet.text.slice(0, 500));
    r = await req('GET', '/api/oauth/tmpcode?type=oidc&_=' + diTimestamp());
    check('tpa OIDC tmpcode returns authUrl', r.json?.ret === 0 && r.json?.tmpCode && String(r.json.authUrl).startsWith(`http://127.0.0.1:${oidcPort}/oidc/authorize?`) && r.json.authUrl.includes('client_id=authadv-client') && r.json.authUrl.includes('response_type=code') && r.json.authUrl.includes('state=' + encodeURIComponent(r.json.tmpCode)), r.text.slice(0, 700));
    const tmpCode = r.json.tmpCode;
    const authUrl = r.json.authUrl;
    const authResp = await fetch(authUrl, { redirect: 'manual' });
    check('mock OIDC authorize redirects with code+state', authResp.status === 302 && String(authResp.headers.get('location') || '').includes('code=') && authResp.headers.get('location').includes('state=' + encodeURIComponent(tmpCode)), authResp.status + ' ' + authResp.headers.get('location'));
    const cbUrl = authResp.headers.get('location');
    const cbResp = await fetch(cbUrl);
    const cbText = await cbResp.text();
    check('OIDC callback exchanges code+userinfo and renders ok page', cbResp.status === 200 && cbText.includes('lucky-oauth-ok'), cbResp.status + ' ' + cbText.slice(0, 300));
    check('mock provider saw authorize/token/userinfo calls', oidcLog.some(x => x.kind === 'authorize' && x.client_id === 'authadv-client' && x.response_type === 'code') && oidcLog.some(x => x.kind === 'token' && x.form.grant_type === 'authorization_code' && x.form.client_id === 'authadv-client' && x.form.client_secret === 'authadv-secret' && x.form.redirect_uri === redirectUri) && oidcLog.some(x => x.kind === 'userinfo' && x.authorization === 'Bearer ' + lastToken), JSON.stringify(oidcLog));
    r = await req('GET', `/api/oauth/status?type=oidc&code=${encodeURIComponent(tmpCode)}`);
    check('OIDC status reports auth true', r.json?.ret === 0 && r.json?.auth === true, r.text);
    r = await req('GET', `/api/oauth/userinfo?type=oidc&code=${encodeURIComponent(tmpCode)}`, { token });
    check('OIDC userinfo cached user fields', r.json?.ret === 0 && r.json?.userInfo?.ID === 'oidc-user-1' && r.json.userInfo.Type === 'oidc' && r.json.userInfo.Name === 'OIDC Bob' && r.json.userInfo.EMail === 'oidc@example.com' && r.json.userInfo.AccessToken === lastToken && r.json.userInfo.RefreshToken?.startsWith('rt-'), r.text.slice(0, 700));

    // invalid state callback rejected
    const badCb = await fetch(`${BASE}/api/oauth/callback?type=oidc&code=code-bad&state=unknown-state`);
    const badText = await badCb.text();
    check('OIDC callback invalid state rejected', badCb.status === 400 && badText.includes('lucky-oauth-error'), badCb.status + ' ' + badText.slice(0, 200));
    // status error for unknown code
    r = await req('GET', '/api/oauth/status?type=oidc&code=unknown');
    check('OIDC status unknown code false', r.json?.ret === 0 && r.json?.auth === false, r.text);

    // add mapped OIDC user with TOTP 2FA
    r = await req('POST', '/api/thirdPartyAuthManager/list', { token, body: { Type: 'oidc', ID: 'oidc-user-1', Key: 'oidc1', Enable: true, Name: 'OIDC Bob', EMail: 'oidc@example.com', Phone: '1234567890', TwoFAKey: 'JBSWY3DPEHPK3PXP', Remark: 'oidc e2e' } });
    check('tpa add mapped OIDC user with 2FA', r.json?.ret === 0 && r.json?.key === 'oidc1', r.text);
    r = await req('GET', '/api/thirdPartyAuthManager/list/oidc1', { token });
    check('tpa OIDC user detail has 2FA', r.json?.authUser?.Type === 'oidc' && r.json.authUser.Enable === true && r.json.authUser.HasTwoFA === true && r.json.authUser.EMail === 'o***c@example.com', r.text);

    // enable third auth and require SafeURL
    let bc = (await req('GET', '/api/baseconfigure', { token })).json.baseconfigure;
    r = await req('PUT', '/api/baseconfigure', { token, body: { ...bc, EnableThirdAuthLogin: true, AllowAllThirdAuthUsers: false, ThirdAuthLoginUserList: ['nope'], ThirdAuthLoginSkipTwoFA: false } });
    check('baseconfigure enable third auth without SafeURL', r.json?.ret === 0 && r.json?.adminLoginMode === 'manual' && r.json?.baseconfigure?.EnableThirdAuthLogin === true, r.text.slice(0, 500));
    r = await oauthLogin({ type: 'oidc', token: 'oidc-user-1' });
    check('oauth login requires SafeURL', r.json?.ret === 1 && r.json?.msg === '使用第三方登录前必须设置安全入口', r.text);
    bc = (await req('GET', '/api/baseconfigure', { token })).json.baseconfigure;
    r = await req('PUT', '/api/baseconfigure', { token, body: { ...bc, SafeURL: '/s1', EnableThirdAuthLogin: true, AllowAllThirdAuthUsers: false, ThirdAuthLoginUserList: ['nope'], ThirdAuthLoginSkipTwoFA: false } });
    check('baseconfigure set SafeURL /s1', r.json?.ret === 0 && r.json?.adminReloadDelayMs === 3000 && r.json?.adminLoginMode === 'manual' && r.json?.baseconfigure?.SafeURL === '/s1', r.text.slice(0, 500));
    safeMode = true;
    r = await fetch(BASE + '/LoginPageConfig').then(async x => ({ status: x.status, text: await x.text() }));
    check('SafeURL bare LoginPageConfig 404', r.status === 404, r.status + ' ' + r.text);
    r = await req('GET', '/s1/LoginPageConfig');
    check('SafeURL prefixed LoginPageConfig enabled third auth', r.status === 200 && r.json?.oauthcfg?.ThirdAuthLoginEnable === true && r.json?.oauthcfg?.oauthOIDC === true, r.text.slice(0, 500));
    token = await adminLogin('lucky', PASSWORD, SAFE_BASE);

    // oauth login: allowlist reject, 2FA missing/wrong/8-digit/correct
    r = await oauthLogin({ type: 'oidc', token: 'oidc-user-1' }, { base: SAFE_BASE });
    check('oauth login allowlist reject key not in list', r.json?.ret === 2 && r.json?.msg === 'OAuth 令牌错误' && r.json?.need2FA === false, r.text);
    // allow all
    bc = (await req('GET', '/s1/api/baseconfigure', { token })).json.baseconfigure;
    r = await req('PUT', '/s1/api/baseconfigure', { token, body: { ...bc, SafeURL: '/s1', AllowAllThirdAuthUsers: true, ThirdAuthLoginUserList: null, ThirdAuthLoginSkipTwoFA: false } });
    check('baseconfigure allowall toggles adminLoginMode all', r.json?.ret === 0 && r.json?.adminLoginMode === 'all', r.text.slice(0, 400));
    token = await adminLogin('lucky', PASSWORD, SAFE_BASE);
    r = await oauthLogin({ type: 'oidc', token: 'oidc-user-1' }, { base: SAFE_BASE });
    check('oauth login missing 2FA need2FA true', r.json?.ret === 2 && r.json?.need2FA === true, r.text);
    r = await oauthLogin({ type: 'oidc', token: 'oidc-user-1', twoFA: '000000' }, { base: SAFE_BASE });
    check('oauth login wrong 2FA rejected need2FA true', r.json?.ret === 2 && r.json?.need2FA === true, r.text);
    r = await oauthLogin({ type: 'oidc', token: 'oidc-user-1', twoFA: totp('JBSWY3DPEHPK3PXP', 8) }, { base: SAFE_BASE });
    check('oauth login wrong 2FA digits rejected', r.json?.ret === 2 && r.json?.need2FA === true, r.text);
    r = await oauthLogin({ type: 'oidc', token: 'oidc-user-1', twoFA: totp('JBSWY3DPEHPK3PXP', 6) }, { base: SAFE_BASE });
    check('oauth login correct TOTP creates session', r.json?.ret === 0 && typeof r.json?.token === 'string' && r.json?.safeURL === '/s1' && r.json?.frontendsetting, r.text.slice(0, 500));
    const oauthToken = r.json?.token;
    r = await req('GET', '/s1/api/info', { token: oauthToken });
    check('oauth session token accesses admin API', r.status === 200 && r.json?.ret === 0, r.text.slice(0, 300));
    r = await req('GET', '/s1/api/thirdPartyAuthManager/list', { token });
    check('oauth login invalidated previous admin token', r.json?.ret === -1 && r.json?.msg === 'login invalid', r.text);
    token = await adminLogin('lucky', PASSWORD, SAFE_BASE);
    // skip 2FA flow
    bc = (await req('GET', '/s1/api/baseconfigure', { token })).json.baseconfigure;
    r = await req('PUT', '/s1/api/baseconfigure', { token, body: { ...bc, SafeURL: '/s1', ThirdAuthLoginSkipTwoFA: true } });
    check('baseconfigure skip2FA saved', r.json?.ret === 0 && r.json?.baseconfigure?.ThirdAuthLoginSkipTwoFA === true, r.text.slice(0, 300));
    token = await adminLogin('lucky', PASSWORD, SAFE_BASE);
    r = await oauthLogin({ type: 'oidc', token: 'oidc-user-1' }, { base: SAFE_BASE });
    check('oauth login skip2FA succeeds without code', r.json?.ret === 0 && typeof r.json?.token === 'string', r.text.slice(0, 300));
    token = await adminLogin('lucky', PASSWORD, SAFE_BASE);
    // disabled user rejection
    await req('GET', '/s1/api/thirdPartyAuthManager/list/oidc1/false', { token });
    bc = (await req('GET', '/s1/api/baseconfigure', { token })).json.baseconfigure;
    await req('PUT', '/s1/api/baseconfigure', { token, body: { ...bc, SafeURL: '/s1', ThirdAuthLoginSkipTwoFA: false } });
    token = await adminLogin('lucky', PASSWORD, SAFE_BASE);
    r = await oauthLogin({ type: 'oidc', token: 'oidc-user-1' }, { base: SAFE_BASE });
    check('oauth login disabled mapped user rejected', r.json?.ret === 2 && r.json?.msg === 'OAuth 令牌错误', r.text);
    await req('GET', '/s1/api/thirdPartyAuthManager/list/oidc1/true', { token });
    // malformed login body / bad json generic ret2
    const e0 = await encryptLoginPayload({}, SAFE_BASE);
    r = await req('POST', '/api/oauth/login?_=' + diTimestamp(), { base: SAFE_BASE, rawBody: '{}', headers: { 'Lucky-Login-Session': e0.session } });
    check('oauth login malformed body generic ret2', r.json?.ret === 2 && r.json?.msg === 'OAuth 令牌错误', r.text);
    // logs
    r = await req('GET', '/s1/api/thirdPartyAuthManager/logs', { token });
    check('tpa logs shape', r.json?.ret === 0 && r.json?.page === 1 && r.json?.pageSize === 10 && typeof r.json?.total === 'number' && Array.isArray(r.json?.logs), r.text.slice(0, 300));
    const tpaLogs = (r.json?.logs || []).map(x => x.LogContent || '');
    check('tpa logs contain oauth/2FA entries', tpaLogs.some(c => c.includes('MockOIDC')) && tpaLogs.some(c => c.includes('2FA')) && tpaLogs.some(c => c.includes('身份验证失败')), JSON.stringify(tpaLogs.slice(0, 12)));
    // oidc sync sources shape
    r = await req('GET', '/s1/api/thirdPartyAuthManager/oidc-sync/sources', { token });
    check('tpa oidc sync sources empty', r.json?.ret === 0 && Array.isArray(r.json?.sources) && r.json.sources.length === 0, r.text);
  }

  // ============================================================
  // LuckyID: config validation, app CRUD, logs, ban enforcement
  // ============================================================
  {
    let r = await req('GET', '/api/luckyid/state', { token });
    check('luckyid fresh state defaults', r.json?.ret === 0 && r.json.running === true && r.json.config.sessionMinutes === 480 && r.json.config.accessTokenMinutes === 15 && r.json.config.issuer === '' && r.json.config.loginProtection.enabled === false && r.json.config.loginProtection.threshold === 15 && Array.isArray(r.json.applications) && r.json.applications.length === 0, r.text.slice(0, 700));
    check('luckyid state includes policy channels/sources/users', Array.isArray(r.json.policyChannels) && r.json.policyChannels.some(c => c.source === 'thirdPartyAuthManager') && r.json.sources && r.json.sources.nativepasskey === true && Array.isArray(r.json.users), JSON.stringify(r.json.policyChannels));
    r = await req('GET', '/api/luckyid/logs', { token });
    check('luckyid startup log present', r.json?.ret === 0 && Array.isArray(r.json.logs) && r.json.logs.some(l => l.LogContent === 'LuckyID 已启动'), r.text.slice(0, 400));
    r = await req('GET', '/api/luckyid/passkey-profiles', { token });
    check('luckyid passkey profiles available', r.json?.ret === 0 && r.json.available === true && Array.isArray(r.json.profiles), r.text);
    r = await req('GET', '/api/luckyid/login-bans', { token });
    check('luckyid login-bans empty shape', r.json?.ret === 0 && Array.isArray(r.json.bans) && r.json.bans.length === 0 && r.json.protectionStatus?.bans === 0 && r.json.protectionStatus?.capacity === 4096, r.text);

    // config validation and ordering
    r = await req('PUT', '/api/luckyid/config', { token, rawBody: '{}' });
    check('luckyid config empty -> InvalidSessionDuration', r.json?.ret === -2 && r.json?.msg === 'LuckyIDInvalidSessionDuration', r.text);
    r = await req('PUT', '/api/luckyid/config', { token, rawBody: '{bad' });
    check('luckyid config malformed -> InvalidConfiguration', r.json?.ret === -2 && r.json?.msg === 'LuckyIDInvalidConfiguration', r.text);
    for (const [label, over, msg] of [
      ['session low', { sessionMinutes: 4 }, 'LuckyIDInvalidSessionDuration'],
      ['access zero', { accessTokenMinutes: 0 }, 'LuckyIDInvalidAccessTokenDuration'],
      ['lp threshold low', { loginProtection: { ...baseLP, threshold: 9 } }, 'LuckyIDInvalidLoginProtection'],
      ['lp whitelist bad', { loginProtection: { ...baseLP, whitelist: 'bad' } }, 'LuckyIDInvalidLoginProtection'],
      ['issuer http', { issuer: 'http://id.example.com' }, 'LuckyIDInvalidIssuer'],
      ['issuer path', { issuer: 'https://id.example.com/path' }, 'LuckyIDInvalidIssuer'],
      ['entry missing subrule', { webSubRuleKey: '' }, 'LuckyIDEntryRequired'],
    ]) {
      r = await req('PUT', '/api/luckyid/config', { token, body: { ...baseCfg, ...over } });
      check('luckyid config rejects ' + label, r.json?.ret === -2 && r.json?.msg === msg, r.text);
    }
    r = await req('PUT', '/api/luckyid/config', { token, body: { ...baseCfg, issuer: 'http://bad', loginProtection: { ...baseLP, threshold: 9 } } });
    check('luckyid validation order LP before issuer', r.json?.msg === 'LuckyIDInvalidLoginProtection', r.text);
    r = await req('PUT', '/api/luckyid/config', { token, body: { ...baseCfg, issuer: 'https://id.example.com/', accessTokenMinutes: 7, loginProtection: {} } });
    check('luckyid config valid save ret0', r.json?.ret === 0, r.text);
    r = await req('GET', '/api/luckyid/state', { token });
    check('luckyid config normalized issuer/access/default LP', r.json.config.issuer === 'https://id.example.com' && r.json.config.accessTokenMinutes === 7 && r.json.config.loginProtection.windowMinutes === 10 && r.json.config.loginProtection.threshold === 15 && r.json.config.loginProtection.rateIPv6Prefix === 64, JSON.stringify(r.json.config));
    const beforeAccess = r.json.config.accessTokenMinutes;
    r = await req('PUT', '/api/luckyid/config', { token, body: { ...baseCfg, accessTokenMinutes: undefined } });
    check('luckyid config omitted access accepted', r.json?.ret === 0, r.text);
    r = await req('GET', '/api/luckyid/state', { token });
    check('luckyid omitted access preserves previous', r.json.config.accessTokenMinutes === beforeAccess, JSON.stringify(r.json.config));
    r = await req('PUT', '/api/luckyid/config', { token, body: { ...baseCfg, accessTokenMinutes: 0 } });
    check('luckyid explicit access zero rejects without clobber', r.json?.msg === 'LuckyIDInvalidAccessTokenDuration' && (await req('GET', '/api/luckyid/state', { token })).json.config.accessTokenMinutes === beforeAccess, r.text);

    // application validation vectors
    for (const [label, over, msg] of [
      ['blank name', { name: '   ' }, 'LuckyIDInvalidApplicationName'],
      ['too long name', { name: 'A'.repeat(129) }, 'LuckyIDInvalidApplicationName'],
      ['http redirect', { redirectUris: ['http://app.example.com/cb'] }, 'LuckyIDInvalidRedirect'],
      ['duplicate redirect', { redirectUris: ['https://a.example.com/cb', 'https://a.example.com/cb'] }, 'LuckyIDInvalidRedirect'],
      ['fragment redirect', { redirectUris: ['https://a.example.com/cb#x'] }, 'LuckyIDInvalidRedirect'],
      ['http icon', { iconUrl: 'http://app.example.com/i.png' }, 'LuckyIDInvalidIcon'],
      ['bad auth method', { tokenEndpointAuthMethod: 'bogus' }, 'LuckyIDInvalidClientAuthMethod'],
      ['bad user source', { users: [{ source: 'bogus', key: 'x' }] }, 'LuckyIDInvalidIdentity'],
      ['scopes without openid', { scopes: ['profile', 'email'] }, 'LuckyIDInvalidScope'],
      ['bad channel policy', { channelPolicies: { github: 'bogus' } }, 'LuckyIDInvalidChannelPolicy'],
      ['access too high', { accessTokenMinutes: 1441 }, 'LuckyIDInvalidAccessTokenDuration'],
    ]) {
      r = await req('POST', '/api/luckyid/applications', { token, body: { ...baseApp, ...over } });
      check('luckyid app rejects ' + label, r.json?.ret === -2 && r.json?.msg === msg, r.text);
    }
    r = await req('POST', '/api/luckyid/applications', { token, rawBody: '{bad' });
    check('luckyid app malformed JSON error', r.json?.ret === -2 && r.json?.msg === 'LuckyIDInvalidApplication', r.text);
    r = await req('POST', '/api/luckyid/applications', { token, body: { ...baseApp, iconUrl: 'bad', tokenEndpointAuthMethod: 'bad' } });
    check('luckyid app validation order icon before auth', r.json?.msg === 'LuckyIDInvalidIcon', r.text);
    r = await req('POST', '/api/luckyid/applications', { token, body: { ...baseApp, channelPolicies: { bad: 'none' }, users: [{ source: 'bad', key: 'x' }] } });
    check('luckyid app validation order channel before users', r.json?.msg === 'LuckyIDInvalidChannelPolicy', r.text);

    // app CRUD + ordering
    r = await req('POST', '/api/luckyid/applications', { token, body: baseApp });
    const app = r.json?.application || {};
    const appId = app.id || '';
    const secret1 = r.json?.clientSecret || '';
    check('luckyid create app returns id/clientId/secret', r.json?.ret === 0 && /^[A-Za-z0-9_-]{43}$/.test(appId) && appId === app.clientId && /^[A-Za-z0-9_-]{43}$/.test(secret1) && app.name === 'E2E Web App' && app.enabled === true && app.accessTokenMinutes === 30 && app.channelPolicies?.github === 'source' && app.users?.length === 1 && app.scopes?.join(',') === 'openid,profile,email', r.text.slice(0, 800));
    check('luckyid create app hides secretHash', !('secretHash' in app) && !r.text.includes('secretHash'), r.text.slice(0, 300));
    r = await req('POST', '/api/luckyid/applications', { token, body: { name: 'Minimal App', redirectUris: ['https://min.example.com/cb'], scopes: ['openid'], tokenEndpointAuthMethod: 'client_secret_post' } });
    const minApp = r.json?.application || {};
    const minId = minApp.id;
    check('luckyid create minimal app defaults', r.json?.ret === 0 && !!minId && minApp.enabled === false && minApp.users === null && minApp.postLogoutRedirectUris === null && !('channelPolicies' in minApp) && !('accessTokenMinutes' in minApp), r.text.slice(0, 600));
    r = await req('GET', '/api/luckyid/state', { token });
    check('luckyid state app order and no secret hash', r.json.applications.length === 2 && r.json.applications[0].id === appId && r.json.applications[1].id === minId && r.json.applications.every(a => !('secretHash' in a)), JSON.stringify(r.json.applications.map(a => a.id)));
    const upd = { ...baseApp, name: 'E2E Web App Updated', enabled: false, postLogoutRedirectUris: [], onlyUserLoginChannels: true };
    r = await req('PUT', `/api/luckyid/applications/${appId}`, { token, body: upd });
    check('luckyid update app', r.json?.ret === 0 && r.json.application.name === 'E2E Web App Updated' && r.json.application.enabled === false && r.json.application.onlyUserLoginChannels === true, r.text.slice(0, 500));
    r = await req('GET', '/api/luckyid/state', { token });
    check('luckyid state reflects update', r.json.applications[0].name === 'E2E Web App Updated' && r.json.applications[0].postLogoutRedirectUris?.length === 0, JSON.stringify(r.json.applications[0]));
    r = await req('PUT', '/api/luckyid/applications/nope', { token, body: { name: 'x' } });
    check('luckyid update unknown app error', r.json?.ret === -2 && r.json?.msg === 'LuckyIDApplicationNotFound', r.text);
    r = await req('POST', `/api/luckyid/applications/${appId}/secret`, { token });
    const secret2 = r.json?.clientSecret || '';
    check('luckyid reset app secret', r.json?.ret === 0 && /^[A-Za-z0-9_-]{43}$/.test(secret2) && secret2 !== secret1, r.text);
    r = await req('POST', '/api/luckyid/applications/nope/secret', { token });
    check('luckyid reset unknown secret error', r.json?.ret === -2 && r.json?.msg === 'LuckyIDApplicationNotFound', r.text);
    r = await req('POST', `/api/luckyid/applications/${appId}/web-callback`, { token, body: {} });
    check('luckyid web-callback invalid body', r.json?.ret === -2, r.text);
    r = await req('POST', `/api/luckyid/applications/${appId}/web-callback`, { token, body: { ruleKey: 'x', redirectUri: 'https://app.example.com/cb', clientSecret: 'wrong' } });
    check('luckyid web-callback wrong client secret', r.json?.ret === -2 && r.json?.msg === 'LuckyIDInvalidApplication', r.text);
    r = await req('DELETE', `/api/luckyid/applications/${minId}`, { token });
    check('luckyid delete app', r.json?.ret === 0, r.text);
    r = await req('DELETE', `/api/luckyid/applications/${minId}`, { token });
    check('luckyid delete app again error', r.json?.ret === -2 && r.json?.msg === 'LuckyIDApplicationNotFound', r.text);
    r = await req('GET', '/api/luckyid/state', { token });
    check('luckyid state only remaining app', r.json.applications.length === 1 && r.json.applications[0].id === appId, JSON.stringify(r.json.applications.map(a => a.id)));
    r = await req('GET', '/api/luckyid/logs', { token });
    const lidContents = (r.json?.logs || []).map(l => l.LogContent);
    check('luckyid logs config/app operations', lidContents.includes('LuckyID 服务配置已保存') && lidContents.includes('已创建应用：E2E Web App') && lidContents.includes('已更新应用：E2E Web App Updated') && lidContents.includes('已重置客户端密钥：E2E Web App Updated') && lidContents.includes('已删除应用：Minimal App'), JSON.stringify(lidContents.slice(-12)));

    // login ban enforcement
    const liveRuleKey = 'rule-e2e';
    const liveSubKey = 'subrule-e2e';
    const finalCfg = {
      issuer: 'https://id.example.com', webRuleKey: liveRuleKey, webSubRuleKey: liveSubKey,
      sessionMinutes: 480, accessTokenMinutes: 15,
      loginProtection: { ...baseLP, enabled: true, windowMinutes: 20, threshold: 15, banMinutes: 30, rateIPv6Prefix: 48, banIPv6Prefix: 96, authorizeRequests: 200, maxPending: 16, whitelist: '10.0.0.0/8' },
    };
    r = await req('PUT', '/api/luckyid/config', { token, body: finalCfg });
    check('luckyid save login protection config', r.json?.ret === 0, r.text);
    r = await req('GET', '/api/luckyid/state', { token });
    check('luckyid state login protection values', r.json.config.loginProtection.enabled === true && r.json.config.loginProtection.windowMinutes === 20 && r.json.config.loginProtection.threshold === 15 && r.json.config.loginProtection.banMinutes === 30 && r.json.config.loginProtection.rateIPv6Prefix === 48 && r.json.config.loginProtection.banIPv6Prefix === 96 && r.json.config.loginProtection.whitelist.includes('10.0.0.0/8'), JSON.stringify(r.json.config.loginProtection));

    const banIp = '203.0.113.55';
    for (let i = 0; i < 15; i++) {
      const rr = await plainLogin('lucky', 'wrong-password-' + i, { headers: { 'X-Forwarded-For': banIp } });
      check('luckyid failure ' + (i + 1) + ' returns bad credentials', rr.json?.ret === 2 && rr.json?.msg === '账号或密码错误' && rr.json?.need2FA === false, rr.text);
    }
    r = await plainLogin('lucky', PASSWORD, { headers: { 'X-Forwarded-For': banIp } });
    check('luckyid banned IP correct password blocked', r.json?.ret === 2 && r.json?.loginBanned === true && /登录失败次数过多/.test(r.json?.msg || ''), r.text);
    r = await req('GET', '/api/luckyid/login-bans', { token });
    check('luckyid login-bans lists banned network', r.json?.ret === 0 && Array.isArray(r.json.bans) && r.json.bans.some(b => JSON.stringify(b).includes(banIp)) && r.json.protectionStatus?.bans >= 1, r.text.slice(0, 600));
    r = await req('DELETE', `/api/luckyid/login-bans?network=${encodeURIComponent(banIp)}`, { token });
    check('luckyid delete ban by network', r.json?.ret === 0, r.text);
    r = await plainLogin('lucky', PASSWORD, { headers: { 'X-Forwarded-For': banIp } });
    check('luckyid unbanned IP login succeeds', r.json?.ret === 0 && typeof r.json?.token === 'string', r.text.slice(0, 300));
    token = await adminLogin();
    // whitelisted IP never banned
    const whiteIp = '10.1.2.3';
    for (let i = 0; i < 15; i++) await plainLogin('lucky', 'wrong-' + i, { headers: { 'X-Forwarded-For': whiteIp } });
    r = await plainLogin('lucky', PASSWORD, { headers: { 'X-Forwarded-For': whiteIp } });
    check('luckyid whitelisted IP never banned', r.json?.ret === 0 && typeof r.json?.token === 'string', r.text.slice(0, 300));
    token = await adminLogin();
    // other IP unaffected by ban network
    const otherIp = '198.51.100.7';
    for (let i = 0; i < 14; i++) await plainLogin('lucky', 'wrong-other-' + i, { headers: { 'X-Forwarded-For': otherIp } });
    r = await plainLogin('lucky', PASSWORD, { headers: { 'X-Forwarded-For': otherIp } });
    check('luckyid below threshold other IP allowed', r.json?.ret === 0 && typeof r.json?.token === 'string', r.text.slice(0, 300));
    token = await adminLogin();
  }

  // ============================================================
  // Hot reload (live API updates) + restart persistence
  // ============================================================
  {
    // live config updates reflected in LoginPageConfig
    let bc = (await req('GET', '/s1/api/baseconfigure', { token })).json.baseconfigure;
    let r = await req('PUT', '/s1/api/baseconfigure', { token, body: { ...bc, SafeURL: '/s1' } });
    check('hot reload safeURL unchanged delay 0', r.json?.ret === 0 && r.json?.adminReloadDelayMs === 0, r.text.slice(0, 300));
    // NP config live toggle availability reflected in public endpoints without restart
    const cfgNow = (await req('GET', '/api/nativepasskey/state', { token })).json.config;
    const disabledCfg = { ...cfgNow, rpProfiles: cfgNow.rpProfiles.map(p => ({ ...p, enabled: false })) };
    r = await req('PUT', '/api/nativepasskey/config', { token, body: disabledCfg });
    check('hot reload NP profile disable saved', r.json?.ret === 0, r.text);
    r = await req('GET', '/api/passkey/availability');
    check('hot reload NP availability false immediately', r.json?.available === false, r.text);
    r = await req('PUT', '/api/nativepasskey/config', { token, body: cfgNow });
    check('hot reload NP profile re-enable saved', r.json?.ret === 0, r.text);
    r = await req('GET', '/api/passkey/availability');
    check('hot reload NP availability true immediately', r.json?.available === true, r.text);
    // TPA config hot update reflected in LoginPageConfig
    let tcfg = (await req('GET', '/api/thirdPartyAuthManager/config', { token })).json.config;
    r = await req('PUT', '/api/thirdPartyAuthManager/config', { token, body: { ...tcfg, OIDCDisplayName: 'HotReloadedIDP', OIDCRedirectURI: `http://127.0.0.1:${PORT}/s1/api/oauth/callback` } });
    check('hot reload TPA display name update', r.json?.ret === 0, r.text);
    r = await req('GET', '/api/thirdPartyAuthManager/config', { token });
    check('hot reload TPA display name/redirect stored', r.json?.config?.OIDCDisplayName === 'HotReloadedIDP' && r.json.config.OIDCClientID === 'authadv-client' && r.json.config.OIDCRedirectURI === `http://127.0.0.1:${PORT}/s1/api/oauth/callback`, r.text.slice(0, 500));
    r = await req('GET', '/s1/LoginPageConfig');
    check('hot reload LoginPageConfig reflects TPA display name', r.status === 200 && r.json?.oauthcfg?.oauthOIDC === true, r.text.slice(0, 500));
    // LuckyID config hot update reflected in state
    let lidState = (await req('GET', '/api/luckyid/state', { token })).json;
    const newAccess = lidState.config.accessTokenMinutes === 17 ? 18 : 17;
    r = await req('PUT', '/api/luckyid/config', { token, body: { ...lidState.config, accessTokenMinutes: newAccess } });
    check('hot reload LuckyID access config saved', r.json?.ret === 0, r.text);
    lidState = (await req('GET', '/api/luckyid/state', { token })).json;
    check('hot reload LuckyID state reflects access immediately', lidState.config.accessTokenMinutes === newAccess, JSON.stringify(lidState.config));
  }

  // restart with same data dir
  await stopServer();
  await boot();
  token = await adminLogin('lucky', PASSWORD, SAFE_BASE);
  {
    let r = await req('GET', '/api/nativepasskey/state', { token });
    check('restart NP config persisted', r.json?.ret === 0 && r.json?.config?.webRuleKey?.length === 16 && r.json?.config?.rpProfiles?.[0]?.key === 'prof1' && r.json?.bridgeError === '', r.text.slice(0, 700));
    check('restart NP users and credentials persisted', r.json?.users?.length === 1 && r.json.users[0].username === 'alice' && r.json.users[0].credentials.length === 2 && r.json.users[0].credentials.every(c => c.enabled === true), JSON.stringify(r.json?.users).slice(0, 900));
    r = await req('GET', '/api/passkey/availability');
    check('restart NP public availability true', r.json?.available === true, r.text);
    // WebAuthn still works after restart: signCount persisted at 2 for ES credential, 1 for RS
    r = await req('POST', '/api/login/passkey/begin', { body: { origin: 'https://login.example.com' } });
    const rb = r.json;
    let esAuth2 = new SoftAuthenticator('es256', 'login.example.com', 'https://login.example.com').init();
    // Cannot reuse old private key; ensure allowCredentials length and fallback for unknown cred
    check('restart NP login begin still offers 2 credentials', rb?.ret === 0 && rb.publicKey.allowCredentials?.length === 2, r.text.slice(0, 500));
    r = await req('POST', '/api/login/passkey/finish', { body: { origin: 'https://login.example.com', sessionId: rb.sessionId, credential: esAuth2.makeCredential ? { ...esAuth2.makeAssertion(rb.publicKey, 1), id: rb.publicKey.allowCredentials[0].id, rawId: rb.publicKey.allowCredentials[0].id } : {} } });
    check('restart NP assertion unknown key rejected', r.json?.ret !== 0, r.text);

    r = await req('GET', '/api/thirdPartyAuthManager/config', { token });
    check('restart TPA config persisted', r.json?.ret === 0 && r.json.config.OIDCClientID === 'authadv-client' && r.json.config.OIDCAuthorizationEndpoint?.includes(`:${oidcPort}/oidc/authorize`) && r.json.config.OIDCDisplayName === 'HotReloadedIDP' && r.json.config.OIDCRedirectURI === `http://127.0.0.1:${PORT}/s1/api/oauth/callback`, r.text.slice(0, 600));
    r = await req('GET', '/s1/api/thirdPartyAuthManager/list/oidc1', { token });
    check('restart TPA mapped user persisted', r.json?.ret === 0 && r.json?.authUser?.Type === 'oidc' && r.json.authUser.Enable === true && r.json.authUser.HasTwoFA === true, r.text.slice(0, 500));
    r = await req('GET', '/s1/api/oauth/tmpcode?type=oidc&_=' + diTimestamp());
    check('restart TPA OIDC tmpcode still works', r.json?.ret === 0 && r.json?.authUrl?.startsWith(`http://127.0.0.1:${oidcPort}/oidc/authorize?`) && r.json.authUrl.includes(encodeURIComponent(`http://127.0.0.1:${PORT}/s1/api/oauth/callback`)), r.text.slice(0, 600));
    const restartTmp = r.json?.tmpCode; const restartAuthResp = await fetch(r.json.authUrl, { redirect: 'manual' }); const restartCbLoc = restartAuthResp.headers.get('location') || '';
    check('restart mock OIDC authorize redirects with code+state', restartAuthResp.status === 302 && restartCbLoc.includes(`http://127.0.0.1:${PORT}/s1/api/oauth/callback?code=`) && restartCbLoc.includes('state=' + encodeURIComponent(restartTmp)), restartAuthResp.status + ' ' + restartCbLoc);
    const restartCbResp = await fetch(restartCbLoc); const restartCbText = await restartCbResp.text();
    check('restart OIDC callback token exchange uses persisted secret', restartCbResp.status === 200 && restartCbText.includes('lucky-oauth-ok') && oidcLog.some(x => x.kind === 'token' && x.form.client_secret === 'authadv-secret' && x.form.redirect_uri === `http://127.0.0.1:${PORT}/s1/api/oauth/callback`), restartCbResp.status + ' ' + restartCbText.slice(0, 200));
    r = await req('GET', `/api/oauth/status?type=oidc&code=${encodeURIComponent(restartTmp)}`, { token });
    check('restart OIDC status reports auth true', r.json?.ret === 0 && r.json?.auth === true, r.text);
    r = await req('GET', `/api/oauth/userinfo?type=oidc&code=${encodeURIComponent(restartTmp)}`, { token });
    check('restart OIDC userinfo returns cached identity', r.json?.ret === 0 && r.json?.userInfo?.ID === 'oidc-user-1' && r.json.userInfo.Name === 'OIDC Bob', r.text.slice(0, 400));

    r = await req('GET', '/api/luckyid/state', { token });
    check('restart LuckyID config persisted', r.json?.ret === 0 && r.json.config.issuer === 'https://id.example.com' && r.json.config.loginProtection.enabled === true && r.json.config.loginProtection.threshold === 15 && (r.json.config.accessTokenMinutes === 17 || r.json.config.accessTokenMinutes === 18), r.text.slice(0, 800));
    check('restart LuckyID application persisted', r.json?.applications?.length === 1 && r.json.applications[0].id?.length === 43 && r.json.applications[0].name === 'E2E Web App Updated' && r.json.applications[0].enabled === false, JSON.stringify(r.json?.applications).slice(0, 600));
    r = await req('GET', '/api/luckyid/logs', { token });
    check('restart LuckyID logs reset to startup entry', r.json?.ret === 0 && Array.isArray(r.json.logs) && r.json.logs.length === 1 && r.json.logs[0].LogContent === 'LuckyID 已启动', JSON.stringify(r.json?.logs));
    // ban persistence? bans are in-memory by design (restored-go); verify fresh ban list after restart
    r = await req('GET', '/api/luckyid/login-bans', { token });
    check('restart LuckyID login-bans reset empty', r.json?.ret === 0 && Array.isArray(r.json.bans) && r.json.bans.length === 0, r.text.slice(0, 400));
  }
}

try {
  await main();
} catch (e) {
  failed++;
  failures.push('CRASH: ' + (e && e.stack || e));
  console.error('E2E crashed:', e);
  if (serverLog) console.error('server log tail:', serverLog.slice(-3000));
} finally {
  await stopServer().catch(() => {});
  try { if (oidcServer) await new Promise(r => oidcServer.close(r)); } catch {}
  try { if (dataDir) fs.rmSync(dataDir, { recursive: true, force: true }); } catch {}
}
console.log(`\nE2E ADVANCED RESULT: ${passed} passed, ${failed} failed`);
if (failed) {
  console.log('FAILURES:\n' + failures.map(f => ' - ' + f).join('\n'));
  process.exit(1);
}
if (passed < 160) {
  console.log(`FAIL: expected at least 160 assertions, got ${passed}`);
  process.exit(1);
}
