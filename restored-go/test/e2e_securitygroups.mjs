// Dedicated restored-go G17 Security Groups E2E (groups, local users, mounts,
// OAuth bindings, grants, identity catalog/bindings, LKCF persistence).
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';

const ROOT = path.resolve(import.meta.dirname, '..');
const BIN = process.env.RESTORED_GO_BIN || path.join(ROOT, 'bin/lucky-restored');
const WEB = process.env.RESTORED_GO_WEB || '/workspace/lucky-official/site';
const HTTP_PORT = Number(process.env.E2E_PORT || 19031);
const HTTPS_PORT = 19032;
const PASSWORD = 'e2e-sg-pass-123';
const BASE = `http://127.0.0.1:${HTTP_PORT}`;
const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'restored-go-securitygroups-'));
const dataDir = path.join(tmpRoot, 'data');
fs.mkdirSync(dataDir, { recursive: true });

let proc = null, serverLog = '', passed = 0, failed = 0;
const failures = [];
function check(name, cond, extra = '') {
  if (cond) { passed++; console.log(`  ok  ${name}`); }
  else { failed++; failures.push(`${name}${extra ? ': ' + extra : ''}`); console.log(`FAIL  ${name}${extra ? ': ' + extra : ''}`); }
}
const sleep = ms => new Promise(r => setTimeout(r, ms));
const NP_A = 'NPKEY00000000001';
const NP_B = 'NPKEY00000000002';
const NP_DISABLED = 'NPKEY00000000003';

function encodeLkcf(obj) {
  const plain = Buffer.from(JSON.stringify(obj));
  const key = crypto.randomBytes(32), nonce = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', key, nonce);
  const sealed = Buffer.concat([c.update(plain), c.final(), c.getAuthTag()]);
  const payload = Buffer.concat([key, nonce, sealed]);
  const hdr = Buffer.alloc(24);
  hdr.write('LKCF', 0, 'latin1'); hdr[4] = 2; hdr[5] = 1; hdr[6] = 0;
  hdr.writeUInt32BE(payload.length, 8); hdr.writeUInt32BE(plain.length, 12);
  let crc = 0;
  for (const b of hdr.subarray(0, 16)) {
    crc ^= b << 8;
    for (let i = 0; i < 8; i++) crc = (crc & 0x8000) ? ((crc << 1) ^ 0x1021) & 0xffff : (crc << 1) & 0xffff;
  }
  hdr.writeUInt16BE(crc, 16);
  const crc32 = zlib.crc32 ? zlib.crc32(payload) >>> 0 : (() => {
    let x = 0xffffffff;
    for (const b of payload) { x ^= b; for (let i = 0; i < 8; i++) x = (x & 1) ? (0xedb88320 ^ (x >>> 1)) : (x >>> 1); }
    return (x ^ 0xffffffff) >>> 0;
  })();
  hdr.writeUInt32BE(crc32, 18);
  const content = Buffer.concat([hdr, payload]);
  const backup = Buffer.alloc(256);
  content.copy(backup, 0, 0, Math.min(256, content.length));
  return Buffer.concat([content, backup]);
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

const nativeKey = (username, subject, name, enabled, twoFAKey, idx) => ({
  Key: idx, Enable: enabled, Remark: '', CreateTime: 1, UpdateTime: 1, TwoFAKey: twoFAKey,
  LocalPasskey: { version: 1, username, userHandle: subject, credentials: [], source: { kind: 'local' }, revision: 1 },
  Type: 'local', ID: idx, Name: name, Avatar: '', EMail: '', Phone: '', RefreshToken: '', AccessToken: '',
});
fs.writeFileSync(path.join(dataDir, 'lucky_nativepasskey.lkcf'), encodeLkcf({
  securityConfig: {}, config: {},
  users: [
    nativeKey('pk-alice', 'subject-alpha-123', 'Alice Passkey', true, '', NP_A),
    nativeKey('pk-bob', 'subject-beta-456', 'Bob Passkey', true, 'OTPSECRET', NP_B),
    nativeKey('pk-disabled', 'subject-disabled-789', 'Disabled Passkey', false, '', NP_DISABLED),
  ],
}));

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
function httpsLoginPage() {
  return new Promise((resolve, reject) => {
    const req = https.get({ host: '127.0.0.1', port: HTTPS_PORT, path: '/LoginPageConfig', rejectUnauthorized: false, timeout: 3000 }, res => {
      res.resume();
      resolve(res.statusCode);
    });
    req.on('timeout', () => { req.destroy(new Error('https timeout')); });
    req.on('error', reject);
  });
}
const isKey16 = s => typeof s === 'string' && /^[A-Za-z0-9]{16}$/.test(s);
const sortedKeys = obj => Object.keys(obj).sort().join(',');

let token = '';

try {
  await start();
  token = await login();

  // ---- auth, routing, HTTPS ----
  {
    let r = await api('GET', '/api/security-groups');
    check('unauth groups ret -1', r.json?.ret === -1 && r.json?.msg === 'login invalid', JSON.stringify(r.json));
    for (const p of ['/api/security-groups/lite', '/api/security-groups/users', '/api/security-groups/oauth-users', '/api/security-groups/grants', '/api/security-groups/identity-catalog']) {
      const rr = await api('GET', p);
      check('unauth ' + p + ' login invalid', rr.status === 200 && rr.json?.ret === -1 && rr.json?.msg === 'login invalid', JSON.stringify(rr.json));
    }
    r = await api('GET', '/api/security-groups/not-a-route', { token });
    check('unknown security-groups route 404', r.status === 404 && r.text.trim() === 'Are you ok？', r.status + ' ' + r.text);
    r = await api('POST', '/api/security-groups/lite', { token, body: {} });
    check('unsupported method under module 404', r.status === 404 && r.text.trim() === 'Are you ok？', r.status + ' ' + r.text);
    let tlsStatus = 0;
    try { tlsStatus = await httpsLoginPage(); } catch (e) { console.log('https check error', e?.message || e); }
    check('dedicated HTTPS port 19032 serves web', tlsStatus === 200, 'status=' + tlsStatus);
  }

  // ---- initial shapes ----
  {
    let r = await api('GET', '/api/security-groups', { token });
    check('empty groups list exact shape', r.json?.ret === 0 && Array.isArray(r.json?.list) && r.json.list.length === 0 &&
      r.json?.supportsBrowserPersistence === true && JSON.stringify(r.json?.webAuthIPBypassScopes) === JSON.stringify(['disabled', 'sameSubRule', 'securityGroup']), JSON.stringify(r.json));
    r = await api('GET', '/api/security-groups/lite', { token });
    check('empty lite list', r.json?.ret === 0 && Array.isArray(r.json?.list) && r.json.list.length === 0, JSON.stringify(r.json));
    for (const p of ['/api/security-groups/users', '/api/security-groups/oauth-users', '/api/security-groups/grants']) {
      const rr = await api('GET', p, { token });
      check('empty ' + p.split('/').pop() + ' list', rr.json?.ret === 0 && Array.isArray(rr.json?.list) && rr.json.list.length === 0, JSON.stringify(rr.json));
    }
    r = await api('GET', '/api/security-groups/identity-catalog', { token });
    check('identity catalog initial shape', r.json?.ret === 0 && r.json?.limitsEnforced === false && Array.isArray(r.json?.sources) && r.json.sources.length === 2 &&
      r.json.sources[0].Source === 'thirdPartyAuthManager' && r.json.sources[0].State === 'available' && Array.isArray(r.json.sources[0].Users) && r.json.sources[0].Users.length === 0 &&
      r.json.sources[1].Source === 'nativepasskey' && r.json.sources[1].State === 'available' && r.json.sources[1].Users.length === 3, JSON.stringify(r.json));
    const npA = r.json.sources[1].Users.find(u => u.UserKey === NP_A);
    check('nativepasskey catalog user shape', npA && npA.Source === 'nativepasskey' && npA.Provider === 'local' && npA.Subject === 'subject-alpha-123' &&
      npA.Name === 'Alice Passkey' && npA.Username === 'pk-alice' && npA.Enable === true && npA.HasTwoFA === false &&
      !('OwnerKey' in npA) && !('DirectKeys' in npA), JSON.stringify(npA));
    const npB = r.json.sources[1].Users.find(u => u.UserKey === NP_B);
    check('nativepasskey HasTwoFA from TwoFAKey', npB?.HasTwoFA === true && npB?.Enable === true, JSON.stringify(npB));
    const npD = r.json.sources[1].Users.find(u => u.UserKey === NP_DISABLED);
    check('nativepasskey disabled user listed', npD?.Enable === false, JSON.stringify(npD));
  }

  // ---- security groups CRUD / validation ----
  let gFullKey = '', gLegacyKey = 'glegacy', gLiteKey = 'gttl1', gTTLMaxKey = '', gDupNameKey = '';
  {
    let r = await api('POST', '/api/security-groups', { token, body: {} });
    check('create group with empty body-like request', r.json?.ret === 0 && Object.keys(r.json).length === 1, JSON.stringify(r.json));
    r = await api('GET', '/api/security-groups', { token });
    const g0 = r.json?.list?.[0];
    check('auto group key/name/defaults', r.json?.list?.length === 1 && isKey16(g0?.Key) && g0?.Name === g0?.Key && g0?.Enable === false &&
      g0?.SessionTTLMinutes === 720 && g0?.AllowWebAuthPersistentCookie === false && g0?.WebAuthIPBypassScope === 'disabled' &&
      g0?.AllowWebAuthIPBypass === false && g0?.Description === '', JSON.stringify(g0));

    gFullKey = 'full-custom-key';
    r = await api('POST', '/api/security-groups', { token, body: { Key: gFullKey, Name: '  Ops Team  ', Enable: true, SessionTTLMinutes: 0, Description: '  desc  ', WebAuthIPBypassScope: ' sameSubRule ', AllowWebAuthPersistentCookie: true } });
    check('create full group', r.json?.ret === 0, JSON.stringify(r.json));
    r = await api('GET', '/api/security-groups', { token });
    let g = r.json.list.find(x => x.Key === gFullKey);
    check('group field normalization', g?.Name === 'Ops Team' && g?.Enable === true && g?.SessionTTLMinutes === 720 && g?.Description === 'desc' &&
      g?.WebAuthIPBypassScope === 'sameSubRule' && g?.AllowWebAuthIPBypass === false && g?.AllowWebAuthPersistentCookie === true, JSON.stringify(g));

    r = await api('POST', '/api/security-groups', { token, body: { Key: gLiteKey, Name: 'TTL One', Enable: false, SessionTTLMinutes: 1, WebAuthIPBypassScope: 'disabled' } });
    check('create TTL=1 enabled group', r.json?.ret === 0);
    r = await api('POST', '/api/security-groups', { token, body: { Name: 'TTL Max', SessionTTLMinutes: 100000 } });
    check('create TTL max group', r.json?.ret === 0);
    r = await api('GET', '/api/security-groups', { token });
    gTTLMaxKey = r.json.list.find(x => x.Name === 'TTL Max')?.Key || '';
    check('TTL clamped 43200', r.json.list.find(x => x.Name === 'TTL Max')?.SessionTTLMinutes === 43200 && r.json.list.find(x => x.Key === gLiteKey)?.SessionTTLMinutes === 1);

    r = await api('POST', '/api/security-groups', { token, body: { Name: '  Ops Team  ', Enable: false } });
    check('duplicate group name allowed', r.json?.ret === 0);
    r = await api('GET', '/api/security-groups', { token });
    gDupNameKey = r.json.list[r.json.list.length - 1]?.Key || '';
    check('duplicate name stored trimmed', r.json.list.find(x => x.Key === gDupNameKey)?.Name === 'Ops Team');

    r = await api('POST', '/api/security-groups', { token, body: { Key: gLegacyKey, Name: 'Legacy Scope', Enable: true, AllowWebAuthIPBypass: true } });
    check('create legacy bypass group', r.json?.ret === 0);
    r = await api('GET', '/api/security-groups', { token });
    g = r.json.list.find(x => x.Key === gLegacyKey);
    check('legacy bypass derives securityGroup scope', g?.WebAuthIPBypassScope === 'securityGroup' && g?.AllowWebAuthIPBypass === true, JSON.stringify(g));

    r = await api('POST', '/api/security-groups', { token, body: { Name: 'conflict1', WebAuthIPBypassScope: 'securityGroup', AllowWebAuthIPBypass: false } });
    check('scope/legacy conflict securityGroup+false', r.json?.ret === 1 && r.json?.msg === 'WebAuthIPBypassScope conflicts with AllowWebAuthIPBypass; refresh or update the client and retry', JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups', { token, body: { Name: 'conflict2', WebAuthIPBypassScope: 'disabled', AllowWebAuthIPBypass: true } });
    check('scope/legacy conflict disabled+true', r.json?.ret === 1 && r.json?.msg === 'WebAuthIPBypassScope conflicts with AllowWebAuthIPBypass; refresh or update the client and retry', JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups', { token, body: { Key: gLiteKey, Name: 'dup' } });
    check('duplicate explicit group key error', r.json?.ret === 1 && r.json?.msg === 'security group already exists: gttl1', JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups', { token, rawBody: '{"SessionTTLMinutes":"bad"}' });
    check('group wrong field type 400', r.status === 400 && r.json?.ret === 1 && String(r.json?.msg).includes('SessionTTLMinutes') && String(r.json?.msg).includes('of type int'), JSON.stringify(r.json));
    r = await api('PUT', '/api/security-groups/NOPE', { token, body: { Name: 'x' } });
    check('PUT missing group error', r.json?.ret === 1 && r.json?.msg === 'security group not found: NOPE', JSON.stringify(r.json));

    // PUT semantics: persistent cookie preserved when omitted, other fields replaced.
    r = await api('PUT', '/api/security-groups/' + gFullKey, { token, body: { Name: 'Updated Name', Enable: true, WebAuthIPBypassScope: 'securityGroup', Description: '  d2  ' } });
    check('update group scope only', r.json?.ret === 0, JSON.stringify(r.json));
    r = await api('GET', '/api/security-groups', { token });
    g = r.json.list.find(x => x.Key === gFullKey);
    check('PUT preserves omitted persistent cookie', g?.Name === 'Updated Name' && g?.Description === 'd2' && g?.AllowWebAuthPersistentCookie === true &&
      g?.WebAuthIPBypassScope === 'securityGroup' && g?.AllowWebAuthIPBypass === true && g?.SessionTTLMinutes === 720, JSON.stringify(g));
    r = await api('PUT', '/api/security-groups/' + gFullKey, { token, body: { Name: '', Enable: false, WebAuthIPBypassScope: 'disabled', AllowWebAuthPersistentCookie: false } });
    check('PUT explicit persistent false + empty name', r.json?.ret === 0);
    r = await api('GET', '/api/security-groups', { token });
    g = r.json.list.find(x => x.Key === gFullKey);
    check('PUT empty name falls back to key', g?.Name === gFullKey && g?.AllowWebAuthPersistentCookie === false && g?.AllowWebAuthIPBypass === false && g?.WebAuthIPBypassScope === 'disabled', JSON.stringify(g));
    r = await api('PUT', '/api/security-groups/' + gFullKey, { token, body: { Name: 'Bad Scope', Enable: true, WebAuthIPBypassScope: 'bogus' } });
    check('PUT invalid scope accepted normalized', r.json?.ret === 0);
    r = await api('GET', '/api/security-groups', { token });
    g = r.json.list.find(x => x.Key === gFullKey);
    check('invalid scope stored disabled', g?.WebAuthIPBypassScope === 'disabled' && g?.AllowWebAuthIPBypass === false, JSON.stringify(g));

    // final state for group used by users/bindings
    r = await api('PUT', '/api/security-groups/' + gFullKey, { token, body: { Name: 'Ops Team Final', Enable: true, SessionTTLMinutes: 60, Description: 'prod', WebAuthIPBypassScope: 'sameSubRule', AllowWebAuthPersistentCookie: true } });
    check('final group update', r.json?.ret === 0);

    r = await api('GET', '/api/security-groups/lite', { token });
    const liteList = r.json?.list || [];
    const liteFull = liteList.find(x => x.Key === gFullKey), liteLegacy = liteList.find(x => x.Key === gLegacyKey);
    check('lite lists enabled groups only', r.json?.ret === 0 && liteList.length === 2 && !!liteFull && !!liteLegacy &&
      !liteList.some(x => x.Key === gLiteKey || x.Key === gTTLMaxKey || x.Key === gDupNameKey), JSON.stringify(r.json));
    check('lite preserves creation order and exact fields', liteList[0]?.Key === gFullKey && liteList[1]?.Key === gLegacyKey &&
      sortedKeys(liteFull) === 'Enable,Key,Name' && liteFull?.Name === 'Ops Team Final' && liteLegacy?.Name === 'Legacy Scope', JSON.stringify(liteList));
    r = await api('DELETE', '/api/security-groups/NOPE', { token });
    check('DELETE missing group error', r.json?.ret === 1 && r.json?.msg === 'security group not found: NOPE', JSON.stringify(r.json));
  }

  // ---- local users CRUD, validation, mounts ----
  let owner1Key = 'owner1', owner2Key = 'owner2', pwhashKey = '', spacedKey = '', grantNormKey = '';
  {
    let r = await api('POST', '/api/security-groups/users', { token, body: {} });
    check('user missing username', r.json?.ret === 1 && r.json?.msg === 'local username is required', JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/users', { token, body: { Username: '   ' } });
    check('user blank username', r.json?.ret === 1 && r.json?.msg === 'local username is required');

    r = await api('POST', '/api/security-groups/users', { token, body: {
      Key: owner1Key, Username: '  owner1  ', Name: '  Owner One  ', Password: 'p', Email: '  Owner1@Example.com  ',
      Enable: true, AllowAdminLogin: true, Description: '  owner desc  ',
      GrantSecurityGroups: [' glegacy ', '', 'glegacy', ' full-custom-key '],
      Limits: { UploadBytesPerSecond: 100, DownloadBytesPerSecond: 200, MaxConnections: 3 },
      TwoFASecret: 'OWNER2FA',
      MountList: [{ Key: 'm-local', Type: 'local', Param: '/tmp/e2e-owner1', DisplayName: 'OwnerData', Enable: true, Writable: true }],
    } });
    check('create full local user', r.json?.ret === 0 && r.json?.key === owner1Key && Object.keys(r.json).length === 2, JSON.stringify(r.json));
    r = await api('GET', '/api/security-groups/users', { token });
    let u = r.json.list.find(x => x.Key === owner1Key);
    check('local user view shape/defaults', u && u.Name === 'Owner One' && u.Username === 'owner1' && u.Email === 'Owner1@Example.com' &&
      u.Enable === true && u.AllowAdminLogin === true && u.Description === '  owner desc  ' &&
      JSON.stringify(u.GrantSecurityGroups) === JSON.stringify([gLegacyKey, gFullKey]) && u.TwoFASecret === '******' &&
      u.HasPassword === true && u.HasSMBCredential === true && u.HasTwoFA === true && u.Bindings === null &&
      u.Limits?.UploadBytesPerSecond === 100 && u.Limits?.DownloadBytesPerSecond === 200 && u.Limits?.MaxConnections === 3 &&
      u.MountList?.length === 1 && u.MountList[0]?.Key === 'm-local' && u.MountList[0]?.Type === 'local' &&
      u.MountList[0]?.Param === '/tmp/e2e-owner1' && u.MountList[0]?.DisplayName === 'OwnerData' &&
      u.MountList[0]?.Enable === true && u.MountList[0]?.Writable === true, JSON.stringify(u));

    r = await api('POST', '/api/security-groups/users', { token, body: { Username: 'owner1' } });
    check('duplicate username error', r.json?.ret === 1 && r.json?.msg === 'local username already exists: owner1', JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/users', { token, body: { Key: owner1Key, Username: 'othername' } });
    check('duplicate explicit user key error', r.json?.ret === 1 && r.json?.msg === 'local user already exists: owner1', JSON.stringify(r.json));

    r = await api('POST', '/api/security-groups/users', { token, body: { Username: 'badmail', Email: 'not-an-email' } });
    check('email format error', r.json?.ret === 1 && r.json?.msg === 'EMailFormatError', JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/users', { token, body: { Username: 'dupemail', Email: 'OWNER1@example.COM' } });
    check('email duplicate case-insensitive', r.json?.ret === 1 && r.json?.msg === 'EMailAlreadyExists', JSON.stringify(r.json));

    r = await api('POST', '/api/security-groups/users', { token, body: { Username: 'neglim', Limits: { UploadBytesPerSecond: -1, DownloadBytesPerSecond: 0, MaxConnections: 0 } } });
    check('negative limits invalid', r.json?.ret === 1 && r.json?.msg === 'UserLimitsInvalid', JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/users', { token, body: { Username: 'biglim', Limits: { UploadBytesPerSecond: 0, DownloadBytesPerSecond: 0, MaxConnections: 1000000000000000000 } } });
    check('huge limits invalid', r.json?.ret === 1 && r.json?.msg === 'UserLimitsInvalid', JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/users', { token, rawBody: '{"Username":"fraclim","Limits":{"UploadBytesPerSecond":1.5}}' });
    check('fractional local limit 400 error', r.status === 400 && r.json?.ret === 1 && String(r.json?.msg).includes('LocalUser.Limits.UploadBytesPerSecond') && String(r.json?.msg).includes('of type int64'), JSON.stringify(r.json));

    r = await api('POST', '/api/security-groups/users', { token, body: { Username: 'pwhash', PasswordHash: 'hashval' } });
    pwhashKey = r.json?.key || '';
    check('password hash only user key', r.json?.ret === 0 && isKey16(pwhashKey), JSON.stringify(r.json));
    r = await api('GET', '/api/security-groups/users', { token });
    u = r.json.list.find(x => x.Key === pwhashKey);
    check('password hash only flags', u?.HasPassword === true && u?.HasSMBCredential === false && u?.HasTwoFA === false, JSON.stringify(u));

    r = await api('POST', '/api/security-groups/users', { token, body: { Username: 'grantnorm', GrantSecurityGroups: [' b ', 'a', '', 'a', ' c '] } });
    grantNormKey = r.json?.key || '';
    r = await api('GET', '/api/security-groups/users', { token });
    check('grant list normalized dedupe/order', JSON.stringify(r.json.list.find(x => x.Key === grantNormKey)?.GrantSecurityGroups) === JSON.stringify(['b', 'a', 'c']));

    r = await api('POST', '/api/security-groups/users', { token, body: { Username: 'bindbody', Bindings: [{ Source: 'nativepasskey', Provider: 'local', UserKey: 'X' }] } });
    check('POST non-empty Bindings rejected', r.json?.ret === 1 && r.json?.msg === 'IdentityBindingRequiresDedicatedAPI', JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/users', { token, body: { Username: 'bindempty', Bindings: [] } });
    check('POST empty Bindings accepted', r.json?.ret === 0, JSON.stringify(r.json));

    r = await api('POST', '/api/security-groups/users', { token, body: { Username: 'spaced-user', Name: '   ', Description: '  keep  ', Email: '  Space@Example.com  ' } });
    spacedKey = r.json?.key || '';
    r = await api('GET', '/api/security-groups/users', { token });
    u = r.json.list.find(x => x.Key === spacedKey);
    check('user name fallback/email trim/description raw', isKey16(spacedKey) && u?.Name === 'spaced-user' && u?.Username === 'spaced-user' &&
      u?.Email === 'Space@Example.com' && u?.Description === '  keep  ', JSON.stringify(u));

    r = await api('POST', '/api/security-groups/users', { token, body: { Key: owner2Key, Username: 'owner2', Name: 'Owner Two', Password: 'p2', Enable: true,
      GrantSecurityGroups: [gFullKey], MountList: [{ Key: 'm2', Type: 'local', Param: '/tmp/e2e-owner2', DisplayName: 'Owner2Data', Enable: true, Writable: false }] } });
    check('create owner2', r.json?.ret === 0 && r.json?.key === owner2Key, JSON.stringify(r.json));

    r = await api('PUT', '/api/security-groups/users/NOPE', { token, body: { Username: 'x' } });
    check('PUT missing user error', r.json?.ret === 1 && r.json?.msg === 'local user not found: NOPE', JSON.stringify(r.json));
    r = await api('PUT', '/api/security-groups/users/' + owner1Key, { token, body: { Username: '' } });
    check('PUT empty username error', r.json?.ret === 1 && r.json?.msg === 'local username is required', JSON.stringify(r.json));
    r = await api('PUT', '/api/security-groups/users/' + owner1Key, { token, body: { Username: 'owner2' } });
    check('PUT duplicate username error', r.json?.ret === 1 && r.json?.msg === 'local username already exists: owner2', JSON.stringify(r.json));
    r = await api('PUT', '/api/security-groups/users/' + owner1Key, { token, body: { Username: 'owner1', Email: 'bad' } });
    check('PUT email format error', r.json?.ret === 1 && r.json?.msg === 'EMailFormatError', JSON.stringify(r.json));
    r = await api('PUT', '/api/security-groups/users/' + owner1Key, { token, body: { Username: 'owner1', Email: 'SPACE@example.com' } });
    check('PUT duplicate email error', r.json?.ret === 1 && r.json?.msg === 'EMailAlreadyExists', JSON.stringify(r.json));

    // Partial update preserves Email, Limits, MountList, Password; mask preserves TwoFA.
    r = await api('PUT', '/api/security-groups/users/' + owner1Key, { token, body: {
      Key: 'ignored-key', Username: 'owner1', Name: '', Enable: true, AllowAdminLogin: false,
      Description: 'updated desc', GrantSecurityGroups: [gFullKey], TwoFASecret: '******',
    } });
    check('PUT user partial update', r.json?.ret === 0, JSON.stringify(r.json));
    r = await api('GET', '/api/security-groups/users', { token });
    u = r.json.list.find(x => x.Key === owner1Key);
    check('PUT preserves omitted email/limits/mounts/password and mask twofa', u?.Key === owner1Key && u?.Name === 'owner1' &&
      u?.Email === 'Owner1@Example.com' && u?.Limits?.UploadBytesPerSecond === 100 && u?.MountList?.length === 1 &&
      u?.HasPassword === true && u?.HasSMBCredential === true && u?.HasTwoFA === true && u?.Description === 'updated desc' &&
      JSON.stringify(u?.GrantSecurityGroups) === JSON.stringify([gFullKey]), JSON.stringify(u));

    // Explicit clears and Bindings ignored on PUT.
    r = await api('PUT', '/api/security-groups/users/' + owner1Key, { token, body: {
      Username: 'owner1', Email: '', TwoFASecret: '', Password: '', Enable: true,
      Bindings: [{ Source: 'nativepasskey', Provider: 'local', UserKey: 'ignored' }],
    } });
    check('PUT user explicit clears and ignored bindings', r.json?.ret === 0, JSON.stringify(r.json));
    r = await api('GET', '/api/security-groups/users', { token });
    u = r.json.list.find(x => x.Key === owner1Key);
    check('explicit clear email/twofa preserves password/bindings untouched', u?.Email === '' && u?.HasTwoFA === false &&
      u?.HasPassword === true && u?.HasSMBCredential === true && u?.Bindings === null && u?.Limits?.UploadBytesPerSecond === 100 &&
      u?.MountList?.length === 1, JSON.stringify(u));

    // Restore owner1 fields needed for binding experiments/persistence.
    r = await api('PUT', '/api/security-groups/users/' + owner1Key, { token, body: {
      Username: 'owner1', Name: 'Owner One', Email: 'Owner1@Example.com', Enable: true, AllowAdminLogin: true,
      Description: 'Owner One Desc', GrantSecurityGroups: [gLegacyKey, gFullKey], TwoFASecret: 'OWNER2FA',
    } });
    check('restore owner1 fields', r.json?.ret === 0);
    r = await api('GET', '/api/security-groups/users', { token });
    u = r.json.list.find(x => x.Key === owner1Key);
    check('owner1 restored with masked twofa', u?.Name === 'Owner One' && u?.Email === 'Owner1@Example.com' &&
      u?.HasTwoFA === true && u?.HasPassword === true && u?.MountList?.length === 1, JSON.stringify(u));

    // Mounts validation and atomic replacement.
    r = await api('PUT', '/api/security-groups/users/NOPE/mounts', { token, body: { MountList: [] } });
    check('mounts missing user', r.json?.ret === 1 && r.json?.msg === 'local user not found: NOPE', JSON.stringify(r.json));
    r = await api('PUT', '/api/security-groups/users/' + owner2Key + '/mounts', { token, body: {} });
    check('mounts missing MountList', r.json?.ret === 1 && r.json?.msg === 'UserMountListRequired', JSON.stringify(r.json));
    r = await api('PUT', '/api/security-groups/users/' + owner2Key + '/mounts', { token, body: { MountList: null } });
    check('mounts null MountList required', r.json?.ret === 1 && r.json?.msg === 'UserMountListRequired', JSON.stringify(r.json));
    const badMounts = [
      [[{ Type: 'remote', Param: '/tmp/a', DisplayName: 'A' }], 'UserMountInvalidType'],
      [[{ Type: '', Param: '/tmp/a', DisplayName: 'A' }], 'UserMountInvalidType'],
      [[{ Type: 'local', Param: '', DisplayName: 'A' }], 'UserMountInvalidSource'],
      [[{ Type: 'local', Param: 'relative/path', DisplayName: 'A' }], 'UserMountInvalidSource'],
      [[{ Type: 'local', Param: 'C:\\foo\\bar', DisplayName: 'A' }], 'UserMountInvalidSource'],
      [[{ Type: 'local', Param: '/tmp/a', DisplayName: 'a/b' }], 'UserMountInvalidName'],
      [[{ Type: 'local', Param: '/tmp/a', DisplayName: '..' }], 'UserMountInvalidName'],
      [[{ Type: 'store', Param: 'bucket', DisplayName: '' }], 'UserMountInvalidName'],
      [[{ Type: 'local', Param: '/tmp/a', DisplayName: 'dup' }], null],
    ];
    let mountErrorsOk = true;
    for (const [ml, want] of badMounts.slice(0, -1)) {
      const rr = await api('PUT', '/api/security-groups/users/' + owner2Key + '/mounts', { token, body: { MountList: ml } });
      if (!(rr.json?.ret === 1 && rr.json?.msg === want)) { mountErrorsOk = false; check('mount validation ' + want, false, JSON.stringify(rr.json)); }
    }
    check('mount validation errors', mountErrorsOk);
    r = await api('PUT', '/api/security-groups/users/' + owner2Key + '/mounts', { token, body: { MountList: [
      { Type: 'local', Param: '/tmp/a', DisplayName: 'dup', Enable: true, Writable: false },
      { Type: 'local', Param: '/tmp/b', DisplayName: 'dup', Enable: true, Writable: false },
    ] } });
    check('duplicate mount display name conflict', r.json?.ret === 1 && r.json?.msg === 'UserMountConflict', JSON.stringify(r.json));
    r = await api('PUT', '/api/security-groups/users/' + owner2Key + '/mounts', { token, body: { MountList: [
      { Key: 'same', Type: 'local', Param: '/tmp/a', DisplayName: 'n1', Enable: true, Writable: false },
      { Key: 'same', Type: 'local', Param: '/tmp/b', DisplayName: 'n2', Enable: true, Writable: false },
    ] } });
    check('duplicate mount key conflict', r.json?.ret === 1 && r.json?.msg === 'UserMountConflict', JSON.stringify(r.json));
    r = await api('GET', '/api/security-groups/users', { token });
    check('failed mounts leave previous mounts intact', r.json.list.find(x => x.Key === owner2Key)?.MountList?.length === 1, JSON.stringify(r.json.list.find(x => x.Key === owner2Key)?.MountList));

    r = await api('PUT', '/api/security-groups/users/' + owner2Key + '/mounts', { token, body: { MountList: [
      { Type: 'local', Param: '/tmp/e2e-mount/', Enable: true, Writable: true },
      { Key: 'storeM', Type: 'store', Param: 'bucket/path', DisplayName: 'Store Data', Enable: false, Writable: false },
      { Type: 'rclone', Param: 'remote:path', DisplayName: 'Rclone Data', Enable: true, Writable: true },
    ] } });
    check('replace owner2 mounts success', r.json?.ret === 0, JSON.stringify(r.json));
    r = await api('GET', '/api/security-groups/users', { token });
    const ml = r.json.list.find(x => x.Key === owner2Key)?.MountList || [];
    check('mount defaults/derived name/custom key persisted', ml.length === 3 && isKey16(ml[0]?.Key) && ml[0]?.Type === 'local' &&
      ml[0]?.Param === '/tmp/e2e-mount/' && ml[0]?.DisplayName === 'e2e-mount' && ml[0]?.Enable === true && ml[0]?.Writable === true &&
      ml[1]?.Key === 'storeM' && ml[1]?.DisplayName === 'Store Data' && ml[1]?.Enable === false && isKey16(ml[2]?.Key) &&
      ml[2]?.Type === 'rclone' && ml[2]?.DisplayName === 'Rclone Data', JSON.stringify(ml));

    // Mount clear via empty list + delete user duplicate behavior.
    r = await api('POST', '/api/security-groups/users', { token, body: { Username: 'clearuser', MountList: [{ Type: 'local', Param: '/tmp/x', DisplayName: 'X' }] } });
    const clearKey = r.json?.key || '';
    r = await api('PUT', '/api/security-groups/users/' + clearKey + '/mounts', { token, body: { MountList: [] } });
    check('mount empty list clears', r.json?.ret === 0);
    r = await api('GET', '/api/security-groups/users', { token });
    const clearU = r.json.list.find(x => x.Key === clearKey);
    check('cleared mounts view is empty array', Array.isArray(clearU?.MountList) && clearU.MountList.length === 0, JSON.stringify(clearU?.MountList));

    r = await api('DELETE', '/api/security-groups/users/NOPE', { token });
    check('DELETE missing user error', r.json?.ret === 1 && r.json?.msg === 'local user not found: NOPE', JSON.stringify(r.json));
    r = await api('DELETE', '/api/security-groups/users/' + pwhashKey, { token });
    check('DELETE user success', r.json?.ret === 0, JSON.stringify(r.json));
    r = await api('DELETE', '/api/security-groups/users/' + pwhashKey, { token });
    check('DELETE user second time missing', r.json?.ret === 1 && r.json?.msg === 'local user not found: ' + pwhashKey, JSON.stringify(r.json));
    await api('DELETE', '/api/security-groups/users/' + clearKey, { token });
  }

  // ---- OAuth users CRUD ----
  let oauth1Key = 'oauth1', oauth2Key = 'oauth2', oauth3Key = 'oauth3', legacyAKey = 'legacyA', legacyOtherKey = 'legacyOther';
  {
    let r = await api('POST', '/api/security-groups/oauth-users', { token, body: {} });
    check('oauth missing userkey error', r.json?.ret === 1 && r.json?.msg === 'third auth user key is required', JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/oauth-users', { token, body: { Provider: 'github' } });
    check('oauth provider with missing userkey', r.json?.ret === 1 && r.json?.msg === 'third auth user key is required');
    r = await api('POST', '/api/security-groups/oauth-users', { token, body: { ThirdAuthUserKey: 'u1' } });
    check('oauth missing provider error', r.json?.ret === 1 && r.json?.msg === 'oauth provider is required', JSON.stringify(r.json));

    r = await api('POST', '/api/security-groups/oauth-users', { token, body: { Key: oauth1Key, Provider: ' github ', ThirdAuthUserKey: ' u1 ', Enable: true, SkipTwoFA: true,
      Description: '  desc  ', GrantSecurityGroups: [' full-custom-key ', '', 'full-custom-key', 'glegacy'], MatchID: 'm', MatchEmail: 'e', MatchName: 'n' } });
    check('create oauth user', r.json?.ret === 0 && Object.keys(r.json).length === 1, JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/oauth-users', { token, body: { Provider: 'github', ThirdAuthUserKey: 'u1' } });
    check('duplicate oauth binding error', r.json?.ret === 1 && r.json?.msg === 'oauth binding already exists: github/u1', JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/oauth-users', { token, body: { Key: oauth1Key, Provider: 'p', ThirdAuthUserKey: 'other' } });
    check('duplicate oauth explicit key error', r.json?.ret === 1 && r.json?.msg === 'oauth user already exists: oauth1', JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/oauth-users', { token, body: { Key: oauth2Key, Provider: 'GitHub', ThirdAuthUserKey: 'u1' } });
    check('oauth provider case-sensitive separate binding', r.json?.ret === 0, JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/oauth-users', { token, body: { Key: oauth3Key, Provider: 'github', ThirdAuthUserKey: 'U1' } });
    check('oauth userkey case-sensitive separate binding', r.json?.ret === 0, JSON.stringify(r.json));

    r = await api('POST', '/api/security-groups/oauth-users', { token, body: { Key: legacyOtherKey, Provider: 'other', ThirdAuthUserKey: NP_A, Enable: true, GrantSecurityGroups: [gLegacyKey] } });
    check('create nonmatching legacy oauth user', r.json?.ret === 0);
    r = await api('GET', '/api/security-groups/oauth-users', { token });
    let o = r.json.list.find(x => x.Key === oauth1Key);
    check('oauth list shape/normalization', o?.Provider === 'github' && o?.ThirdAuthUserKey === 'u1' && o?.Enable === true && o?.SkipTwoFA === true &&
      o?.Description === '  desc  ' && JSON.stringify(o?.GrantSecurityGroups) === JSON.stringify([gFullKey, gLegacyKey]) &&
      o?.MatchID === '' && o?.MatchEmail === '' && o?.MatchName === '', JSON.stringify(o));

    r = await api('PUT', '/api/security-groups/oauth-users/NOPE', { token, body: { Provider: 'github', ThirdAuthUserKey: 'u1' } });
    check('PUT missing oauth error', r.json?.ret === 1 && r.json?.msg === 'oauth user not found: NOPE', JSON.stringify(r.json));
    r = await api('PUT', '/api/security-groups/oauth-users/' + oauth1Key, { token, body: { Provider: 'github' } });
    check('PUT oauth missing userkey', r.json?.ret === 1 && r.json?.msg === 'third auth user key is required', JSON.stringify(r.json));
    r = await api('PUT', '/api/security-groups/oauth-users/' + oauth1Key, { token, body: { ThirdAuthUserKey: 'u1' } });
    check('PUT oauth missing provider', r.json?.ret === 1 && r.json?.msg === 'oauth provider is required', JSON.stringify(r.json));
    r = await api('PUT', '/api/security-groups/oauth-users/' + oauth1Key, { token, body: { Provider: 'GitHub', ThirdAuthUserKey: 'u1' } });
    check('PUT oauth duplicate pair error', r.json?.ret === 1 && r.json?.msg === 'oauth binding already exists: GitHub/u1', JSON.stringify(r.json));
    r = await api('PUT', '/api/security-groups/oauth-users/' + oauth1Key, { token, body: { Key: 'ignored', Provider: 'google', ThirdAuthUserKey: 'u2',
      Enable: true, SkipTwoFA: true, Description: 'new', GrantSecurityGroups: [' full-custom-key ', '', 'x'] } });
    check('PUT oauth update success', r.json?.ret === 0, JSON.stringify(r.json));
    r = await api('GET', '/api/security-groups/oauth-users', { token });
    o = r.json.list.find(x => x.Key === oauth1Key);
    check('PUT oauth key ignored and fields replaced', o?.Key === oauth1Key && o?.Provider === 'google' && o?.ThirdAuthUserKey === 'u2' &&
      JSON.stringify(o?.GrantSecurityGroups) === JSON.stringify([gFullKey, 'x']) && o?.Description === 'new' && o?.SkipTwoFA === true, JSON.stringify(o));

    r = await api('DELETE', '/api/security-groups/oauth-users/' + oauth2Key, { token });
    check('DELETE oauth success', r.json?.ret === 0, JSON.stringify(r.json));
    r = await api('DELETE', '/api/security-groups/oauth-users/' + oauth2Key, { token });
    check('DELETE oauth missing error', r.json?.ret === 1 && r.json?.msg === 'oauth user not found: ' + oauth2Key, JSON.stringify(r.json));
    await api('DELETE', '/api/security-groups/oauth-users/' + oauth3Key, { token });
  }

  // ---- grants ----
  {
    let r = await api('GET', '/api/security-groups/grants', { token });
    check('grants empty list', r.json?.ret === 0 && Array.isArray(r.json?.list) && r.json.list.length === 0, JSON.stringify(r.json));
    r = await api('GET', '/api/security-groups/grants?groupKey=' + gFullKey, { token });
    check('grants query still empty list', r.json?.ret === 0 && Array.isArray(r.json?.list) && r.json.list.length === 0, JSON.stringify(r.json));
    r = await api('DELETE', '/api/security-groups/grants/NOPE', { token });
    check('grant missing delete error', r.json?.ret === 1 && r.json?.msg === 'grant not found', JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/grants/delete', { token, body: { grantKeys: [] } });
    check('grant batch delete empty', r.json?.ret === 0 && r.json?.deleted === 0, JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/grants/delete', { token, body: { keys: ['x'] } });
    check('grant batch delete ignores keys field', r.json?.ret === 0 && r.json?.deleted === 0, JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/grants/delete', { token, rawBody: '{"grantKeys":"x"}' });
    check('grant batch wrong type 400', r.status === 400 && r.json?.ret === 1 && String(r.json?.msg).includes('grantKeys') && String(r.json?.msg).includes('[]string'), JSON.stringify(r.json));
  }

  // ---- group deletion cascades grants ----
  {
    let r = await api('POST', '/api/security-groups', { token, body: { Key: 'tmpgroup', Name: 'Temp Group', Enable: true } });
    check('create temp group', r.json?.ret === 0);
    r = await api('POST', '/api/security-groups/users', { token, body: { Username: 'tmpuser', GrantSecurityGroups: ['tmpgroup', gFullKey] } });
    const tmpUserKey = r.json?.key || '';
    r = await api('POST', '/api/security-groups/oauth-users', { token, body: { Key: 'tmpoauth', Provider: 'p', ThirdAuthUserKey: 'u', GrantSecurityGroups: ['tmpgroup'] } });
    check('create temp grant user/oauth', r.json?.ret === 0 && !!tmpUserKey);
    r = await api('GET', '/api/security-groups/users', { token });
    const before = r.json.list.find(x => x.Key === tmpUserKey)?.GrantSecurityGroups;
    check('temp user has both grants', JSON.stringify(before) === JSON.stringify(['tmpgroup', gFullKey]), JSON.stringify(before));
    r = await api('DELETE', '/api/security-groups/tmpgroup', { token });
    check('delete temp group with cascade', r.json?.ret === 0, JSON.stringify(r.json));
    r = await api('GET', '/api/security-groups/users', { token });
    check('group delete removes local user grant', JSON.stringify(r.json.list.find(x => x.Key === tmpUserKey)?.GrantSecurityGroups) === JSON.stringify([gFullKey]), JSON.stringify(r.json.list.find(x => x.Key === tmpUserKey)?.GrantSecurityGroups));
    r = await api('GET', '/api/security-groups/oauth-users', { token });
    check('group delete clears oauth grant', r.json.list.find(x => x.Key === 'tmpoauth')?.GrantSecurityGroups === null, JSON.stringify(r.json.list.find(x => x.Key === 'tmpoauth')?.GrantSecurityGroups));
    await api('DELETE', '/api/security-groups/users/' + tmpUserKey, { token });
    await api('DELETE', '/api/security-groups/oauth-users/tmpoauth', { token });
  }

  // ---- identity catalog + bindings preview/apply ----
  let npABindingKey = '', npBBindingKey = '';
  {
    let r = await api('POST', '/api/security-groups/oauth-users', { token, body: { Key: legacyAKey, Provider: 'local', ThirdAuthUserKey: NP_A, Enable: true, SkipTwoFA: true, GrantSecurityGroups: [gLegacyKey, gFullKey] } });
    check('create legacy direct oauth for NP_A', r.json?.ret === 0);
    r = await api('GET', '/api/security-groups/identity-catalog', { token });
    let catA = r.json.sources[1].Users.find(u => u.UserKey === NP_A);
    check('catalog DirectKeys reflects legacy oauth', JSON.stringify(catA?.DirectKeys) === JSON.stringify([legacyAKey]) && !('OwnerKey' in catA), JSON.stringify(catA));

    const baseA = { Source: 'nativepasskey', Provider: 'local', UserKey: NP_A, ExpectedSubject: 'subject-alpha-123', TargetUserKey: owner1Key, OwnerUserKey: owner1Key, Operation: 'bind', SkipTwoFA: false, TwoFAPolicy: 'source' };
    r = await api('POST', '/api/security-groups/identity-bindings/preview', { token, body: { ...baseA, Source: '' } });
    check('manifest source empty unavailable', r.json?.ret === 1 && r.json?.msg === 'IdentitySourceUnavailable', JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/identity-bindings/preview', { token, body: { ...baseA, Source: 'bogus' } });
    check('manifest source bogus unavailable', r.json?.ret === 1 && r.json?.msg === 'IdentitySourceUnavailable', JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/identity-bindings/preview', { token, body: { ...baseA, Provider: '' } });
    check('identity empty provider unavailable', r.json?.ret === 1 && r.json?.msg === 'IdentityUnavailable', JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/identity-bindings/preview', { token, body: { ...baseA, UserKey: '' } });
    check('identity empty userkey unavailable', r.json?.ret === 1 && r.json?.msg === 'IdentityUnavailable', JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/identity-bindings/preview', { token, body: { ...baseA, UserKey: 'NOPE' } });
    check('identity not found unavailable', r.json?.ret === 1 && r.json?.msg === 'IdentityUnavailable', JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/identity-bindings/preview', { token, body: { ...baseA, UserKey: NP_DISABLED, ExpectedSubject: 'subject-disabled-789' } });
    check('disabled identity unavailable', r.json?.ret === 1 && r.json?.msg === 'IdentityUnavailable', JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/identity-bindings/preview', { token, body: { ...baseA, ExpectedSubject: 'wrong' } });
    check('expected subject mismatch unavailable', r.json?.ret === 1 && r.json?.msg === 'IdentityUnavailable', JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/identity-bindings/preview', { token, body: { ...baseA, Operation: 'bogus' } });
    check('bad operation invalid', r.json?.ret === 1 && r.json?.msg === 'IdentityOperationInvalid', JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/identity-bindings/preview', { token, body: { ...baseA, Operation: '' } });
    check('empty operation invalid', r.json?.ret === 1 && r.json?.msg === 'IdentityOperationInvalid', JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/identity-bindings/preview', { token, body: { ...baseA, UserKey: NP_B, ExpectedSubject: 'subject-beta-456', TargetUserKey: 'NOPE' } });
    check('target not found', r.json?.ret === 1 && r.json?.msg === 'IdentityTargetNotFound', JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/identity-bindings/preview', { token, body: { ...baseA, TwoFAPolicy: 'bogus' } });
    check('bad twofa policy invalid', r.json?.ret === 1 && r.json?.msg === 'IdentityTwoFAPolicyInvalid', JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/identity-bindings/preview', { token, body: { ...baseA, TwoFAPolicy: 'local' } });
    check('bind direct exists after policy check', r.json?.ret === 1 && r.json?.msg === 'IdentityDirectBindingExists', JSON.stringify(r.json));

    // migrate direct binding with full preview semantics
    const migrateA = { ...baseA, Operation: 'migrate' };
    r = await api('POST', '/api/security-groups/identity-bindings/preview', { token, body: migrateA });
    const pv = r.json?.preview;
    check('migrate preview shape', r.json?.ret === 0 && typeof pv?.PreviewToken === 'string' && /^[0-9a-f]{64}$/.test(pv.PreviewToken) &&
      JSON.stringify(pv.DirectKeys) === JSON.stringify([legacyAKey]) && JSON.stringify(pv.PreviousGroups) === JSON.stringify([gLegacyKey, gFullKey]) &&
      JSON.stringify(pv.TargetGroups) === JSON.stringify([gLegacyKey, gFullKey]) && Array.isArray(pv.TargetMounts) && pv.TargetMounts.length === 1 &&
      pv.TargetMounts[0]?.Param === '/tmp/e2e-owner1' && pv.OwnerUserKey === '' && pv.TargetUserKey === owner1Key &&
      pv.SourceHasTwoFA === false && pv.PreviousSkipTwoFA === true, JSON.stringify(r.json));

    r = await api('POST', '/api/security-groups/identity-bindings/apply', { token, body: migrateA });
    check('apply without token expired', r.json?.ret === 1 && r.json?.msg === 'IdentityPreviewExpired', JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/identity-bindings/apply', { token, body: { ...migrateA, PreviewToken: 'wrong' } });
    check('apply wrong token expired', r.json?.ret === 1 && r.json?.msg === 'IdentityPreviewExpired', JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/identity-bindings/apply', { token, body: { ...migrateA, TargetUserKey: owner2Key, PreviewToken: pv?.PreviewToken } });
    check('apply modified payload expired', r.json?.ret === 1 && r.json?.msg === 'IdentityPreviewExpired', JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/identity-bindings/apply', { token, body: { ...migrateA, PreviewToken: pv?.PreviewToken } });
    check('apply migrate success', r.json?.ret === 0 && Object.keys(r.json).length === 1, JSON.stringify(r.json));

    r = await api('GET', '/api/security-groups/users', { token });
    let u1 = r.json.list.find(x => x.Key === owner1Key);
    check('migrate added binding to target', u1?.Bindings?.length === 1 && u1.Bindings[0].Source === 'nativepasskey' &&
      u1.Bindings[0].Provider === 'local' && u1.Bindings[0].UserKey === NP_A && isKey16(u1.Bindings[0].Key) &&
      u1.Bindings[0].Subject === 'subject-alpha-123' && u1.Bindings[0].SkipTwoFA === false && u1.Bindings[0].TwoFAPolicy === 'source', JSON.stringify(u1?.Bindings));
    npABindingKey = u1?.Bindings?.[0]?.Key || '';
    r = await api('GET', '/api/security-groups/oauth-users', { token });
    check('migrate removes matching legacy oauth only', !r.json.list.some(x => x.Key === legacyAKey) && r.json.list.some(x => x.Key === legacyOtherKey), JSON.stringify(r.json.list.map(x => x.Key)));
    r = await api('GET', '/api/security-groups/identity-catalog', { token });
    const catA2 = r.json.sources[1].Users.find(u => u.UserKey === NP_A);
    check('catalog shows OwnerKey after migrate', catA2?.OwnerKey === owner1Key && !('DirectKeys' in catA2), JSON.stringify(catA2));
    r = await api('POST', '/api/security-groups/identity-bindings/apply', { token, body: { ...migrateA, PreviewToken: pv?.PreviewToken } });
    check('apply migrate again AlreadyBound', r.json?.ret === 1 && r.json?.msg === 'IdentityAlreadyBound', JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/identity-bindings/preview', { token, body: baseA });
    check('bind already bound', r.json?.ret === 1 && r.json?.msg === 'IdentityAlreadyBound', JSON.stringify(r.json));

    // NP_B flow: bind -> update -> transfer -> unbind
    const baseB = { Source: 'nativepasskey', Provider: 'local', UserKey: NP_B, ExpectedSubject: 'subject-beta-456', TargetUserKey: owner2Key, OwnerUserKey: owner2Key, Operation: 'bind', SkipTwoFA: true, TwoFAPolicy: 'source' };
    r = await api('POST', '/api/security-groups/identity-bindings/preview', { token, body: { ...baseB, TwoFAPolicy: 'local' } });
    check('policy local without target 2FA invalid', r.json?.ret === 1 && r.json?.msg === 'IdentityLocalTwoFARequired', JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/identity-bindings/preview', { token, body: baseB });
    const pvB = r.json?.preview;
    check('bind preview NP_B shape', r.json?.ret === 0 && pvB?.SourceHasTwoFA === true && JSON.stringify(pvB?.PreviousGroups) === JSON.stringify([]) &&
      JSON.stringify(pvB?.TargetGroups) === JSON.stringify([gFullKey]) && pvB?.TargetMounts?.length === 3 &&
      pvB?.OwnerUserKey === '' && pvB?.TargetUserKey === owner2Key, JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/identity-bindings/apply', { token, body: { ...baseB, PreviewToken: pvB?.PreviewToken } });
    check('apply bind NP_B success', r.json?.ret === 0, JSON.stringify(r.json));
    r = await api('GET', '/api/security-groups/users', { token });
    let u2 = r.json.list.find(x => x.Key === owner2Key);
    npBBindingKey = u2?.Bindings?.[0]?.Key || '';
    check('bind NP_B stored skipTwoFA', u2?.Bindings?.length === 1 && u2.Bindings[0].UserKey === NP_B && isKey16(npBBindingKey) &&
      u2.Bindings[0].SkipTwoFA === true && u2.Bindings[0].TwoFAPolicy === 'source', JSON.stringify(u2?.Bindings));

    r = await api('POST', '/api/security-groups/identity-bindings/preview', { token, body: { ...baseB, Operation: 'update', TwoFAPolicy: 'bogus' } });
    check('update bad policy invalid', r.json?.ret === 1 && r.json?.msg === 'IdentityTwoFAPolicyInvalid', JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/identity-bindings/preview', { token, body: { ...baseB, Operation: 'update', TwoFAPolicy: 'local' } });
    check('update local policy without 2FA invalid', r.json?.ret === 1 && r.json?.msg === 'IdentityLocalTwoFARequired', JSON.stringify(r.json));
    const updateB = { ...baseB, Operation: 'update', SkipTwoFA: false, TwoFAPolicy: 'source' };
    r = await api('POST', '/api/security-groups/identity-bindings/preview', { token, body: updateB });
    const pvUpd = r.json?.preview;
    check('update preview shape', r.json?.ret === 0 && JSON.stringify(pvUpd?.PreviousGroups) === JSON.stringify([gFullKey]) &&
      JSON.stringify(pvUpd?.TargetGroups) === JSON.stringify([gFullKey]) && pvUpd?.OwnerUserKey === owner2Key &&
      pvUpd?.TargetUserKey === owner2Key && pvUpd?.PreviousSkipTwoFA === true, JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/identity-bindings/apply', { token, body: { ...updateB, PreviewToken: pvUpd?.PreviewToken } });
    check('apply update success', r.json?.ret === 0, JSON.stringify(r.json));
    r = await api('GET', '/api/security-groups/users', { token });
    u2 = r.json.list.find(x => x.Key === owner2Key);
    check('update keeps binding key and changes policy/skip', u2?.Bindings?.[0]?.Key === npBBindingKey && u2.Bindings[0].SkipTwoFA === false &&
      u2.Bindings[0].TwoFAPolicy === 'source', JSON.stringify(u2?.Bindings));

    const transferB = { ...baseB, Operation: 'transfer', TargetUserKey: owner1Key, OwnerUserKey: owner2Key, SkipTwoFA: false, TwoFAPolicy: 'source' };
    r = await api('POST', '/api/security-groups/identity-bindings/preview', { token, body: transferB });
    const pvTr = r.json?.preview;
    check('transfer preview shape', r.json?.ret === 0 && JSON.stringify(pvTr?.PreviousGroups) === JSON.stringify([gFullKey]) &&
      JSON.stringify(pvTr?.TargetGroups) === JSON.stringify([gLegacyKey, gFullKey]) && pvTr?.TargetMounts?.[0]?.Param === '/tmp/e2e-owner1' &&
      pvTr?.OwnerUserKey === owner2Key && pvTr?.TargetUserKey === owner1Key, JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/identity-bindings/apply', { token, body: { ...transferB, PreviewToken: pvTr?.PreviewToken } });
    check('apply transfer success', r.json?.ret === 0, JSON.stringify(r.json));
    r = await api('GET', '/api/security-groups/users', { token });
    u1 = r.json.list.find(x => x.Key === owner1Key); u2 = r.json.list.find(x => x.Key === owner2Key);
    const npBAfterTransfer = u1?.Bindings?.find(b => b.UserKey === NP_B);
    check('transfer moves binding and changes key', u2?.Bindings === null && u1?.Bindings?.length === 2 && !!npBAfterTransfer &&
      npBAfterTransfer.Key !== npBBindingKey && isKey16(npBAfterTransfer.Key) && npBAfterTransfer.Subject === 'subject-beta-456', JSON.stringify({ u1: u1?.Bindings, u2: u2?.Bindings }));

    r = await api('POST', '/api/security-groups/identity-bindings/preview', { token, body: { ...baseB, Operation: 'unbind', TargetUserKey: owner1Key, OwnerUserKey: 'NOPE' } });
    check('unbind owner mismatch conflict', r.json?.ret === 1 && r.json?.msg === 'IdentityOwnershipConflict', JSON.stringify(r.json));
    const unbindB = { ...baseB, Operation: 'unbind', TargetUserKey: owner1Key, OwnerUserKey: owner1Key };
    r = await api('POST', '/api/security-groups/identity-bindings/preview', { token, body: unbindB });
    const pvUn = r.json?.preview;
    check('unbind preview shape', r.json?.ret === 0 && JSON.stringify(pvUn?.PreviousGroups) === JSON.stringify([gLegacyKey, gFullKey]) &&
      JSON.stringify(pvUn?.TargetGroups) === JSON.stringify([]) && JSON.stringify(pvUn?.TargetMounts) === JSON.stringify([]) &&
      pvUn?.OwnerUserKey === owner1Key && pvUn?.TargetUserKey === owner1Key, JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/identity-bindings/apply', { token, body: { ...unbindB, PreviewToken: pvUn?.PreviewToken } });
    check('apply unbind success', r.json?.ret === 0, JSON.stringify(r.json));
    r = await api('GET', '/api/security-groups/users', { token });
    u1 = r.json.list.find(x => x.Key === owner1Key);
    check('unbind leaves only NP_A binding', u1?.Bindings?.length === 1 && u1.Bindings[0].UserKey === NP_A && u1.Bindings[0].Key === npABindingKey, JSON.stringify(u1?.Bindings));
    r = await api('GET', '/api/security-groups/identity-catalog', { token });
    const catB = r.json.sources[1].Users.find(u => u.UserKey === NP_B);
    check('catalog NP_B unowned after unbind', !('OwnerKey' in catB) && !('DirectKeys' in catB), JSON.stringify(catB));

    r = await api('POST', '/api/security-groups/identity-bindings/preview', { token, body: unbindB });
    check('unbind unbound ownership conflict', r.json?.ret === 1 && r.json?.msg === 'IdentityOwnershipConflict', JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/identity-bindings/preview', { token, body: { ...baseB, Operation: 'update' } });
    check('update unbound ownership conflict', r.json?.ret === 1 && r.json?.msg === 'IdentityOwnershipConflict', JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/identity-bindings/preview', { token, body: { ...baseB, Operation: 'transfer', TargetUserKey: owner1Key, OwnerUserKey: owner2Key } });
    check('transfer unbound ownership conflict', r.json?.ret === 1 && r.json?.msg === 'IdentityOwnershipConflict', JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/identity-bindings/preview', { token, body: { ...baseB, Operation: 'migrate', TargetUserKey: owner1Key, OwnerUserKey: owner1Key } });
    check('migrate no direct binding not found', r.json?.ret === 1 && r.json?.msg === 'IdentityDirectBindingNotFound', JSON.stringify(r.json));
  }

  // ---- LKCF persistence across restart ----
  {
    await stop();
    const lkcfPath = path.join(dataDir, 'lucky_securitygroups.lkcf');
    check('securitygroups LKCF v2 written (no plaintext JSON)', fs.existsSync(lkcfPath) && !fs.existsSync(path.join(dataDir, 'lucky_securitygroups.json')) &&
      fs.readFileSync(lkcfPath).subarray(0, 4).toString() === 'LKCF' && fs.readFileSync(lkcfPath)[4] === 2 &&
      !fs.readFileSync(lkcfPath).includes(Buffer.from('owner1')), 'size=' + (fs.existsSync(lkcfPath) ? fs.statSync(lkcfPath).size : 0));
    const cfg = decryptLkcf(fs.readFileSync(lkcfPath));
    const persU1 = cfg.LocalUsers?.find(u => u.Key === owner1Key);
    check('LKCF ConfVer/Security/collections', cfg.ConfVer === 2 && cfg.Security?.twoFAEnable === false && typeof cfg.Security?.twoFAKey === 'string' &&
      typeof cfg.Security?.serverAuthInfo === 'string' && Array.isArray(cfg.SecurityGroups) && Array.isArray(cfg.LocalUsers) && Array.isArray(cfg.OAuthUsers), JSON.stringify({ ConfVer: cfg.ConfVer, Security: cfg.Security }));
    check('LKCF stores bcrypt + SMB NTHash', /^\$2a\$10\$/.test(persU1?.PasswordHash || '') && persU1?.SMBNTHash === '2468c466f4666005a06b2792513d98e8', JSON.stringify({ h: persU1?.PasswordHash, n: persU1?.SMBNTHash }));
    check('LKCF stores binding and mount/limits', persU1?.Bindings?.length === 1 && persU1.Bindings[0].Key === npABindingKey &&
      persU1?.Limits?.MaxConnections === 3 && persU1?.MountList?.length === 1 && persU1?.TwoFASecret === 'OWNER2FA', JSON.stringify({ b: persU1?.Bindings, l: persU1?.Limits, m: persU1?.MountList }));
    check('LKCF stores groups and oauth without migrated legacy', cfg.SecurityGroups.some(g => g.Key === gFullKey && g.Name === 'Ops Team Final') &&
      cfg.OAuthUsers.some(o => o.Key === oauth1Key) && cfg.OAuthUsers.some(o => o.Key === legacyOtherKey) && !cfg.OAuthUsers.some(o => o.Key === legacyAKey));

    await start();
    token = await login();
    let r = await api('GET', '/api/security-groups', { token });
    const gPersist = r.json?.list?.find(x => x.Key === gFullKey);
    check('groups persisted after restart', r.json?.ret === 0 && r.json.list.length === 6 && gPersist?.Name === 'Ops Team Final' &&
      gPersist?.SessionTTLMinutes === 60 && gPersist?.WebAuthIPBypassScope === 'sameSubRule' && gPersist?.AllowWebAuthPersistentCookie === true, JSON.stringify(gPersist));
    r = await api('GET', '/api/security-groups/lite', { token });
    check('lite persisted after restart', r.json?.list?.length === 2 && r.json.list.some(x => x.Key === gFullKey) && r.json.list.some(x => x.Key === gLegacyKey), JSON.stringify(r.json));
    r = await api('GET', '/api/security-groups/users', { token });
    const u1 = r.json.list.find(x => x.Key === owner1Key);
    const u2 = r.json.list.find(x => x.Key === owner2Key);
    const spaced = r.json.list.find(x => x.Key === spacedKey);
    check('users persisted after restart', r.json?.ret === 0 && r.json.list.length === 5 && u1?.HasPassword === true && u1?.HasSMBCredential === true &&
      u1?.HasTwoFA === true && u1?.Email === 'Owner1@Example.com' && u1?.Name === 'Owner One' && u1?.Limits?.UploadBytesPerSecond === 100 &&
      u1?.MountList?.length === 1 && u1?.Bindings?.length === 1 && u1.Bindings[0].Key === npABindingKey, JSON.stringify({ u1, u2 }));
    check('user mounts/description persisted', u2?.MountList?.length === 3 && u2?.MountList?.[0]?.DisplayName === 'e2e-mount' &&
      u2?.Bindings === null && spaced?.Description === '  keep  ' && spaced?.Email === 'Space@Example.com', JSON.stringify({ u2, spaced }));
    r = await api('GET', '/api/security-groups/oauth-users', { token });
    check('oauth users persisted after restart', r.json?.ret === 0 && r.json.list.some(x => x.Key === oauth1Key && x.Provider === 'google') &&
      r.json.list.some(x => x.Key === legacyOtherKey) && !r.json.list.some(x => x.Key === legacyAKey), JSON.stringify(r.json.list.map(x => x.Key)));
    r = await api('GET', '/api/security-groups/grants', { token });
    check('grants still empty after restart', r.json?.ret === 0 && Array.isArray(r.json?.list) && r.json.list.length === 0, JSON.stringify(r.json));
    r = await api('GET', '/api/security-groups/identity-catalog', { token });
    const catA = r.json?.sources?.[1]?.Users?.find(u => u.UserKey === NP_A);
    const catB = r.json?.sources?.[1]?.Users?.find(u => u.UserKey === NP_B);
    check('identity catalog persisted binding owner', catA?.OwnerKey === owner1Key && !('DirectKeys' in catA) &&
      !('OwnerKey' in catB) && r.json.sources[1].Users.length === 3, JSON.stringify({ catA, catB }));
    r = await api('GET', '/api/security-groups/identity-bindings/apply', { token });
    check('GET on apply route 404', r.status === 404 && r.text.trim() === 'Are you ok？', r.status + ' ' + r.text);
  }
} catch (e) {
  failed++;
  failures.push('EXCEPTION: ' + (e?.stack || e));
  console.log('EXCEPTION', e?.stack || e);
} finally {
  await stop();
}
console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { console.log('Failures:\n' + failures.join('\n')); process.exit(1); }
process.exit(0);
