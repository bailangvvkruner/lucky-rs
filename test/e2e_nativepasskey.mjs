// Dedicated restored-go G18 nativepasskey E2E: config/profile validation,
// reverse-proxy entry integration, bridge checks, local users, enrollment
// links, encrypted transfer export/preview/import with credentials, logs,
// public login fallback and persistence across restart.
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';

const ROOT = path.resolve(import.meta.dirname, '..');
const BIN = process.env.RESTORED_GO_BIN || path.join(ROOT, 'bin/lucky-restored');
const WEB = process.env.RESTORED_GO_WEB || '/workspace/lucky-official/site';
const HTTP_PORT = Number(process.env.E2E_PORT || 19091);
const HTTPS_PORT = HTTP_PORT + 1;
const PASSWORD = 'e2e-np-pass-123';
const BASE = `http://127.0.0.1:${HTTP_PORT}`;
const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'restored-go-nativepasskey-'));
const dataDir = path.join(tmpRoot, 'data');
fs.mkdirSync(dataDir, { recursive: true });

let proc = null, serverLog = '', passed = 0, failed = 0;
const failures = [];
function check(name, cond, extra = '') {
  if (cond) { passed++; console.log(`  ok  ${name}`); }
  else { failed++; failures.push(`${name}${extra ? ': ' + extra : ''}`); console.log(`FAIL  ${name}${extra ? ': ' + extra : ''}`); }
}
const sleep = ms => new Promise(r => setTimeout(r, ms));

function freePort() {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.once('error', reject);
    s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => resolve(p)); });
  });
}

async function start() {
  proc = spawn(BIN, ['-port', String(HTTP_PORT), '-https-port', String(HTTPS_PORT), '-cd', dataDir, '-web', WEB], {
    cwd: ROOT, env: { ...process.env, LUCKY_ADMIN_PASSWORD: PASSWORD }, stdio: ['ignore', 'pipe', 'pipe'],
  });
  proc.stdout.on('data', d => serverLog += d);
  proc.stderr.on('data', d => serverLog += d);
  const startAt = Date.now();
  while (Date.now() - startAt < 15000) {
    try {
      const r = await fetch(BASE + '/LoginPageConfig');
      if (r.status === 200) return;
    } catch {}
    await sleep(100);
  }
  throw new Error('server did not start: ' + serverLog);
}
async function stop() {
  if (!proc) return;
  const p = proc; proc = null;
  try { p.kill('SIGKILL'); } catch {}
  await new Promise(r => { if (p.exitCode !== null || p.signalCode) return r(); p.once('exit', r); setTimeout(r, 1000); });
}

async function req(method, p, { token, body, rawBody, headers = {}, base = BASE } = {}) {
  const h = { ...headers };
  if (token) h['Lucky-Admin-Token'] = token;
  let b;
  if (rawBody !== undefined) { h['Content-Type'] = h['Content-Type'] || 'application/json'; b = rawBody; }
  else if (body !== undefined) { if (!h['Content-Type']) h['Content-Type'] = 'application/json'; b = JSON.stringify(body); }
  const r = await fetch(base + p, { method, headers: h, body: b });
  const text = await r.text();
  let json = null; try { json = JSON.parse(text); } catch {}
  return { status: r.status, text, json, headers: r.headers };
}
async function adminLogin() {
  for (let i = 0; i < 6; i++) {
    const sess = crypto.randomBytes(32).toString('hex');
    const c = await (await fetch(BASE + '/api/login/challenge', { headers: { 'Lucky-Login-Session': sess } })).json();
    if (c.ret !== 0 || !c.publicKey) { await sleep(1000); continue; }
    const payload = JSON.stringify({ account: 'lucky', password: PASSWORD, challengeId: c.challengeId, nonce: c.nonce, twoFA: '' });
    const ct = crypto.publicEncrypt({ key: c.publicKey, padding: crypto.constants.RSA_PKCS1_PADDING }, Buffer.from(payload)).toString('base64');
    const lj = await (await fetch(BASE + '/api/login', {
      method: 'POST', headers: { 'Content-Type': 'application/json', 'Lucky-Login-Session': sess },
      body: JSON.stringify({ challengeId: c.challengeId, cipherText: ct }),
    })).json();
    if (lj.ret === 0) return lj.token;
    await sleep(1000);
  }
  throw new Error('admin login failed');
}

const wcBase = {
  publicKey: 'pQECAyYgASFYIDK96hQBX+1p+Fz+B7EUtqbtk5BtUFPmB3F/+XzBn4lqIlggJQJxb4KuTQMyA1JX03GhYFk70ChiKNwjmxePNy9RwFU=',
  attestationType: 'none', attestationFormat: 'none', transport: ['internal'],
  flags: { userPresent: true, userVerified: true, backupEligible: false, backupState: false },
  authenticator: {}, attestation: {},
};
function sealTransfer(obj, key = null) {
  key = key || crypto.randomBytes(32);
  const nonce = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', key, nonce);
  c.setAAD(Buffer.from('LUCKY-PASSKEY-1.'));
  const ct = Buffer.concat([c.update(JSON.stringify(obj)), c.final(), c.getAuthTag()]);
  return { key: 'LPK1.' + key.toString('base64url'), text: 'LUCKY-PASSKEY-1.' + Buffer.concat([nonce, ct]).toString('base64url') };
}
function openTransfer(text, key) {
  const k = Buffer.from(key.slice(5), 'base64url');
  const raw = Buffer.from(text.slice('LUCKY-PASSKEY-1.'.length), 'base64url');
  const nonce = raw.subarray(0, 12), ct = raw.subarray(12);
  const d = crypto.createDecipheriv('aes-256-gcm', k, nonce);
  d.setAAD(Buffer.from('LUCKY-PASSKEY-1.'));
  d.setAuthTag(ct.subarray(ct.length - 16));
  return JSON.parse(Buffer.concat([d.update(ct.subarray(0, ct.length - 16)), d.final()]).toString());
}
const mkBundle = () => {
  const rawId1 = crypto.randomBytes(18), rawId2 = crypto.randomBytes(18);
  const mkCred = (k, rid, extra = {}) => ({
    key: k, name: 'Cred ' + k, enabled: true, rpProfileKey: 'rp1', rpId: 'example.org',
    credentialId: rid.toString('base64url'), credential: { ...wcBase, id: rid.toString('base64') },
    createdAt: 1700000000, source: { kind: 'local' }, revision: 1, ...extra,
  });
  return {
    version: 1, createdAt: 1700000100,
    users: [
      {
        key: 'u1', username: 'userx', displayName: 'User X', email: 'x@example.com', avatar: '', remark: 'rx',
        enabled: true, userHandle: Buffer.from('handle-one-123456').toString('base64url'), requiresTwoFA: false,
        credentials: [mkCred('c1', rawId1), mkCred('c2', rawId2, { name: 'Cred Two', enabled: false })],
      },
      {
        key: 'u2', username: 'usery', displayName: 'User Y', email: 'y@example.com', avatar: '', remark: '',
        enabled: true, userHandle: Buffer.from('handle-two-654321').toString('base64url'), requiresTwoFA: false, credentials: [],
      },
    ],
    profiles: [{ key: 'rp1', enabled: true, name: 'ProfA', displayName: 'Prof A', rpId: 'example.org', origins: ['https://example.org', 'https://*.example.org'], publicOrigin: 'https://example.org' }],
  };
};

try {
  await start();
  let token = await adminLogin();
  const api = (m, p, opt = {}) => req(m, p, { ...opt, token });

  // ---------------- fresh state / config ----------------
  let r = await api('GET', '/api/nativepasskey/state');
  check('state fresh ret 0', r.status === 200 && r.json?.ret === 0, r.text.slice(0, 120));
  check('state fresh running true', r.json.running === true);
  check('state fresh bridgeError NotSelected', r.json.bridgeError === 'NativePasskeyBridgeNotSelected');
  check('state fresh entryAvailable {}', JSON.stringify(r.json.entryAvailable) === '{}');
  check('state fresh users []', Array.isArray(r.json.users) && r.json.users.length === 0);
  check('state fresh enrollmentLinks []', Array.isArray(r.json.enrollmentLinks) && r.json.enrollmentLinks.length === 0);
  check('state fresh importedRPProfiles []', Array.isArray(r.json.importedRPProfiles) && r.json.importedRPProfiles.length === 0);
  check('state fresh config defaults', r.json.config.version === 1 && r.json.config.allowExpiredBridgeCertificate === true && r.json.config.enrollmentTtlSeconds === 600 && Array.isArray(r.json.config.rpProfiles) && r.json.config.rpProfiles.length === 0);
  check('state fresh limits values', r.json.limits.rpProfiles === 64 && r.json.limits.originsPerProfile === 64 && r.json.limits.localUsers === 4096 && r.json.limits.credentialsPerUser === 64 && r.json.limits.profileNameCharacters === 253 && r.json.limits.displayNameCharacters === 256 && r.json.limits.rpIdBytes === 253 && r.json.limits.originBytes === 2048 && r.json.limits.usernameCharacters === 128 && r.json.limits.emailBytes === 320 && r.json.limits.avatarBytes === 262144 && r.json.limits.remarkCharacters === 2048 && r.json.limits.twoFAKeyBytes === 512 && r.json.limits.credentialNameCharacters === 128);

  r = await api('GET', '/api/nativepasskey/config');
  check('config GET fresh', r.json.ret === 0 && r.json.running === true && r.json.configError === '' && r.json.config.version === 1 && r.json.config.enrollmentTtlSeconds === 600 && r.json.config.rpProfiles.length === 0);

  r = await api('PUT', '/api/nativepasskey/config', { body: { version: 2, enrollmentTtlSeconds: 600, allowExpiredBridgeCertificate: true, rpProfiles: [] } });
  check('config invalid version rejected', r.json.ret === 1 && r.json.msg === 'unsupported native Passkey configuration version 2');
  r = await api('PUT', '/api/nativepasskey/config', { body: { version: 1, enrollmentTtlSeconds: 59, allowExpiredBridgeCertificate: true, rpProfiles: [] } });
  check('config ttl 59 rejected', r.json.msg === 'enrollment link lifetime must be between 60 seconds and 24 hours');
  r = await api('PUT', '/api/nativepasskey/config', { body: { version: 1, enrollmentTtlSeconds: 86401, allowExpiredBridgeCertificate: true, rpProfiles: [] } });
  check('config ttl 86401 rejected', r.json.msg === 'enrollment link lifetime must be between 60 seconds and 24 hours');
  r = await api('PUT', '/api/nativepasskey/config', { rawBody: '[]' });
  check('config array body unmarshal error', r.json.ret === 1 && r.json.msg.includes('cannot unmarshal array'));
  r = await api('PUT', '/api/nativepasskey/config', { rawBody: '{' });
  check('config malformed json error', r.json.ret === 1 && r.json.msg === 'unexpected EOF');
  r = await api('PUT', '/api/nativepasskey/config', { rawBody: '' });
  check('config empty body EOF', r.json.ret === 1 && r.json.msg === 'EOF');

  // profile policy errors (no entry required yet)
  const baseProfile = { key: 'profBad', enabled: true, name: 'ProfBad', displayName: 'Prof Bad', rpId: 'example.com', origins: ['https://example.com'], publicOrigin: 'https://example.com' };
  r = await api('PUT', '/api/nativepasskey/config', { body: { version: 1, enrollmentTtlSeconds: 600, allowExpiredBridgeCertificate: true, rpProfiles: [{ ...baseProfile, rpId: '127.0.0.1', origins: ['https://127.0.0.1'], publicOrigin: 'https://127.0.0.1' }] } });
  check('profile invalid rpId rejected', r.json.ret === 1 && r.json.msg === 'RP profile "ProfBad": passkey: RP ID must be a domain name', r.text);
  r = await api('PUT', '/api/nativepasskey/config', { body: { version: 1, enrollmentTtlSeconds: 600, allowExpiredBridgeCertificate: true, rpProfiles: [{ ...baseProfile, rpId: 'com', origins: ['https://com'], publicOrigin: 'https://com' }] } });
  check('profile public suffix rejected', r.json.ret === 1 && r.json.msg === 'RP profile "ProfBad": passkey: RP ID must not be a public suffix', r.text);
  r = await api('PUT', '/api/nativepasskey/config', { body: { version: 1, enrollmentTtlSeconds: 600, allowExpiredBridgeCertificate: true, rpProfiles: [{ ...baseProfile, origins: [] }] } });
  check('profile public origin must match an allowed origin rule', r.json.ret === 1 && r.json.msg === 'RP profile "ProfBad" public origin must match an allowed origin rule', r.text);
  r = await api('PUT', '/api/nativepasskey/config', { body: { version: 1, enrollmentTtlSeconds: 600, allowExpiredBridgeCertificate: true, rpProfiles: [{ ...baseProfile, displayName: '' }] } });
  check('profile requires display name', r.json.ret === 1 && r.json.msg.includes('relying-party display name is required'), r.text);
  r = await api('PUT', '/api/nativepasskey/config', { body: { version: 1, enrollmentTtlSeconds: 600, allowExpiredBridgeCertificate: true, rpProfiles: [{ ...baseProfile, publicOrigin: 'https://other.example.com', origins: ['https://example.com'] }] } });
  check('profile publicOrigin must match origin', r.json.ret === 1 && r.json.msg.includes('public origin'), r.text);
  r = await api('PUT', '/api/nativepasskey/config', { body: { version: 1, enrollmentTtlSeconds: 600, allowExpiredBridgeCertificate: true, rpProfiles: [{ ...baseProfile, origins: ['http://example.com'], publicOrigin: 'https://example.com' }] } });
  check('profile origin must use https', r.json.ret === 1 && r.json.msg.includes('must use HTTPS'), r.text);
  r = await api('PUT', '/api/nativepasskey/config', { body: { version: 1, enrollmentTtlSeconds: 600, allowExpiredBridgeCertificate: true, rpProfiles: [baseProfile] } });
  check('profile without entry unavailable', r.json.ret === 1 && r.json.msg === 'NativePasskeyEntryUnavailable', r.text);
  r = await api('PUT', '/api/nativepasskey/config', { body: { version: 1, enrollmentTtlSeconds: 600, allowExpiredBridgeCertificate: true, bridgeProfileKey: 'nope', rpProfiles: [] } });
  check('bridge profile missing invalid', r.json.msg === 'NativePasskeyBridgeProfileInvalid');

  // ---------------- reverse-proxy entry integration ----------------
  const hiPort = await freePort();
  const ruleBody = {
    RuleName: 'Passkey Entry HTTPS', ListenPort: hiPort, ListenIP: '127.0.0.1', Network: 'tcp', EnableTLS: true, Enable: true,
    IPFilterRule: 'whitelist',
    DefaultProxy: { WebServiceType: 'reverseproxy', Locations: ['http://127.0.0.1:19444'], SafeIPMode: 'whitelist', OtherParams: {} },
    ProxyList: [],
  };
  r = await api('POST', '/api/webservice/rules', { body: ruleBody });
  const hiRuleKey = r.json?.rule?.RuleKey;
  check('https rule created for entries', r.json?.ret === 0 && typeof hiRuleKey === 'string' && hiRuleKey.length === 16, r.text.slice(0, 200));

  r = await api('GET', '/api/nativepasskey/entries');
  check('entries GET fresh with rules list', r.json.available === true && Array.isArray(r.json.entries) && r.json.entries.length === 0 && r.json.rules.length === 1 && r.json.rules[0].ruleKey === hiRuleKey && r.json.rules[0].listenPort === hiPort && r.json.rules[0].enabled === true);
  check('entries rules listener running', r.json.rules[0].running === true && r.json.rules[0].error === '', JSON.stringify(r.json.rules[0]));

  r = await api('POST', '/api/nativepasskey/entries', { body: { ruleKey: hiRuleKey, domain: 'a.example.com' } });
  const entrySub1 = r.json?.subRuleKey;
  check('entries POST creates passkey subrule', r.json.ret === 0 && typeof entrySub1 === 'string' && entrySub1.length === 16, r.text);
  r = await api('GET', '/api/nativepasskey/entries');
  let ent = r.json.entries.find(e => e.subRuleKey === entrySub1);
  check('entries list created entry', !!ent && ent.ruleKey === hiRuleKey && ent.ruleName === 'Passkey Entry HTTPS' && ent.name === 'Passkey' && ent.enabled === true && JSON.stringify(ent.domains) === JSON.stringify(['a.example.com']) && JSON.stringify(ent.origins) === JSON.stringify([`https://a.example.com:${hiPort}`]), JSON.stringify(ent));

  r = await api('POST', '/api/nativepasskey/entries', { body: { ruleKey: hiRuleKey, subRuleKey: entrySub1, domain: 'b.example.com' } });
  check('entries POST appends domain to subrule', r.json.ret === 0 && r.json.subRuleKey === entrySub1);
  r = await api('POST', '/api/nativepasskey/entries', { body: { ruleKey: hiRuleKey, subRuleKey: entrySub1, domain: 'B.EXAMPLE.COM' } });
  check('entries POST uppercase duplicate is idempotent', r.json.ret === 0 && r.json.subRuleKey === entrySub1);
  r = await api('POST', '/api/nativepasskey/entries', { body: { ruleKey: hiRuleKey, subRuleKey: entrySub1, domain: 'http://C.Example.COM:8080' } });
  check('entries POST normalizes URL domain', r.json.ret === 0);
  r = await api('GET', '/api/nativepasskey/entries');
  ent = r.json.entries.find(e => e.subRuleKey === entrySub1);
  check('entries domains normalized + deduped', JSON.stringify(ent.domains) === JSON.stringify(['a.example.com', 'b.example.com', 'c.example.com']), JSON.stringify(ent.domains));
  check('entries origins append non-443 port', ent.origins.includes(`https://c.example.com:${hiPort}`));

  r = await api('POST', '/api/nativepasskey/entries', { body: { ruleKey: hiRuleKey, subRuleKey: entrySub1, domain: '*.example.com' } });
  check('entries POST wildcard rejected', r.json.msg === 'NativePasskeyBridge_Requires_Exact_Domain_Root [Passkey]');
  r = await api('POST', '/api/nativepasskey/entries', { body: { ruleKey: hiRuleKey, subRuleKey: entrySub1, domain: '1.2.3.4' } });
  check('entries POST IP rejected', r.json.msg === 'NativePasskeyBridge_Requires_Exact_Domain_Root [Passkey]');
  r = await api('POST', '/api/nativepasskey/entries', { body: { ruleKey: hiRuleKey, subRuleKey: entrySub1, domain: '' } });
  check('entries POST empty domain invalid', r.json.msg === 'NativePasskeyEntryInvalid');
  r = await api('POST', '/api/nativepasskey/entries', { body: { ruleKey: 'nope', subRuleKey: entrySub1, domain: 'x.example.com' } });
  check('entries POST missing rule error', r.json.msg === 'WebServiceRuleNotFound [nope]');
  r = await api('POST', '/api/nativepasskey/entries', { body: { ruleKey: hiRuleKey, subRuleKey: 'nope', domain: 'x.example.com' } });
  check('entries POST missing subrule error', r.json.msg === 'WebServiceSubRuleNotFound [nope]');
  r = await api('POST', '/api/nativepasskey/entries', { body: { ruleKey: '', subRuleKey: entrySub1, domain: 'x.example.com' } });
  check('entries POST empty rule key error', r.json.msg === 'WebServiceRuleNotFound []');

  // second passkey subrule + domain conflict
  r = await api('POST', '/api/nativepasskey/entries', { body: { ruleKey: hiRuleKey, domain: 'd.example.com' } });
  const entrySub2 = r.json?.subRuleKey;
  check('entries POST creates second subrule', r.json.ret === 0 && entrySub2 !== entrySub1 && entrySub2.length === 16);
  r = await api('POST', '/api/nativepasskey/entries', { body: { ruleKey: hiRuleKey, subRuleKey: entrySub1, domain: 'd.example.com' } });
  check('entries POST domain conflict other subrule', r.json.msg === 'domain is already used by another Web service');

  // reverseproxy subrule cannot be used as passkey entry
  r = await api('GET', '/api/webservice/rule/' + hiRuleKey);
  const rawRule = r.json.rule;
  rawRule.ProxyList.push({ Key: 'RPXYZ12345678901', Remark: 'RP Sub', Enable: true, WebServiceType: 'reverseproxy', Domains: ['rp.example.com'], Locations: ['http://127.0.0.1:19444'], SafeIPMode: 'whitelist', OtherParams: {} });
  r = await api('PUT', '/api/webservice/rule/' + hiRuleKey, { body: rawRule });
  check('reverseproxy subrule added to https rule', r.json?.ret === 0, r.text.slice(0, 200));
  r = await api('POST', '/api/nativepasskey/entries', { body: { ruleKey: hiRuleKey, subRuleKey: 'RPXYZ12345678901', domain: 'rp2.example.com' } });
  check('entries POST non-passkey subrule type changed', r.json.msg === 'managed identity entry type changed');
  r = await api('POST', '/api/nativepasskey/entries', { body: { ruleKey: hiRuleKey, subRuleKey: entrySub1, domain: 'rp.example.com' } });
  check('entries POST domain conflict reverseproxy subrule', r.json.msg === 'domain is already used by another Web service');

  // HTTP rule rejected for passkey entries
  const httpPort = await freePort();
  r = await api('POST', '/api/webservice/rules', { body: { ...ruleBody, RuleName: 'Plain HTTP Rule', ListenPort: httpPort, EnableTLS: false } });
  const httpRuleKey = r.json?.rule?.RuleKey;
  check('plain HTTP rule created', r.json?.ret === 0 && !!httpRuleKey);
  r = await api('POST', '/api/nativepasskey/entries', { body: { ruleKey: httpRuleKey, domain: 'h.example.com' } });
  check('entries POST rejects HTTP rule', r.json.msg === 'NativePasskeyEntryInvalid');
  r = await api('DELETE', '/api/webservice/rule/' + httpRuleKey);
  check('plain HTTP rule deleted', r.json?.ret === 0);
  r = await api('GET', '/api/nativepasskey/entries');
  check('entries rules list only HTTPS rules', r.json.rules.length === 1 && r.json.rules[0].ruleKey === hiRuleKey);

  // PUT domains validation / update / conflict
  const curDomains = ['a.example.com', 'b.example.com', 'c.example.com'];
  r = await api('PUT', '/api/nativepasskey/entries/domains', { body: { ruleKey: hiRuleKey, subRuleKey: entrySub1, domains: ['A.EXAMPLE.COM', 'b.example.com'], expectedDomains: curDomains } });
  check('entries PUT domains normalize+dedupe update', r.json.ret === 0, r.text);
  r = await api('GET', '/api/nativepasskey/entries');
  ent = r.json.entries.find(e => e.subRuleKey === entrySub1);
  check('entries PUT domains stored normalized', JSON.stringify(ent.domains) === JSON.stringify(['a.example.com', 'b.example.com']), JSON.stringify(ent.domains));

  r = await api('PUT', '/api/nativepasskey/entries/domains', { body: { ruleKey: hiRuleKey, subRuleKey: entrySub1, domains: ['q.example.com'], expectedDomains: curDomains } });
  check('entries PUT stale expected domains rejected', r.json.msg === 'NativePasskeyEntryDomainsChanged');
  r = await api('PUT', '/api/nativepasskey/entries/domains', { body: { ruleKey: hiRuleKey, subRuleKey: entrySub1, domains: ['http://z.example.com'], expectedDomains: ['a.example.com', 'b.example.com'] } });
  check('entries PUT domain scheme rejected', r.json.msg === 'NativePasskeyEntryInvalid');
  r = await api('PUT', '/api/nativepasskey/entries/domains', { body: { ruleKey: hiRuleKey, subRuleKey: entrySub1, domains: ['bad domain'], expectedDomains: ['a.example.com', 'b.example.com'] } });
  check('entries PUT domain space rejected', r.json.msg === 'NativePasskeyEntryInvalid');
  r = await api('PUT', '/api/nativepasskey/entries/domains', { body: { ruleKey: hiRuleKey, subRuleKey: entrySub1, domains: [], expectedDomains: ['a.example.com', 'b.example.com'] } });
  check('entries PUT empty domains rejected', r.json.msg === 'NativePasskeyEntryInvalid');
  r = await api('PUT', '/api/nativepasskey/entries/domains', { body: { ruleKey: hiRuleKey, subRuleKey: entrySub1, domains: ['d.example.com'], expectedDomains: ['a.example.com', 'b.example.com'] } });
  check('entries PUT conflict with second subrule', r.json.msg === 'domain is already used by another Web service');
  r = await api('PUT', '/api/nativepasskey/entries/domains', { body: { ruleKey: hiRuleKey, subRuleKey: entrySub1, domains: ['port.example.com:443'], expectedDomains: ['a.example.com', 'b.example.com'] } });
  check('entries PUT strips port and updates', r.json.ret === 0, r.text);
  r = await api('GET', '/api/nativepasskey/entries');
  ent = r.json.entries.find(e => e.subRuleKey === entrySub1);
  check('entries PUT port stripped stored', JSON.stringify(ent.domains) === JSON.stringify(['port.example.com']), JSON.stringify(ent.domains));
  r = await api('PUT', '/api/nativepasskey/entries/domains', { body: { ruleKey: hiRuleKey, subRuleKey: entrySub1, domains: Array.from({ length: 257 }, (_, i) => `x${i}.example.com`), expectedDomains: ['port.example.com'] } });
  check('entries PUT domain limit 257 rejected', r.json.msg === 'NativePasskeyEntryDomainLimit');
  r = await api('PUT', '/api/nativepasskey/entries/domains', { body: { ruleKey: 'w', subRuleKey: 's', domains: ['https://a.example.com'], expectedDomains: [] } });
  check('entries PUT validates domain before missing rule', r.json.msg === 'NativePasskeyEntryInvalid');
  r = await api('PUT', '/api/nativepasskey/entries/domains', { body: { ruleKey: 'w', subRuleKey: 's', domains: ['a.example.com'], expectedDomains: [] } });
  check('entries PUT missing rule error', r.json.msg === 'WebServiceRuleNotFound [w]');
  r = await api('PUT', '/api/nativepasskey/entries/domains', { body: { ruleKey: hiRuleKey, subRuleKey: 's', domains: ['a.example.com'], expectedDomains: [] } });
  check('entries PUT missing subrule error', r.json.msg === 'WebServiceSubRuleNotFound [s]');

  // ---------------- 443 entry + config validation + bridge ----------------
  const rule443 = {
    RuleName: 'Passkey 443', ListenPort: 443, ListenIP: '', Network: 'tcp', EnableTLS: true, Enable: true,
    IPFilterRule: 'whitelist',
    DefaultProxy: { WebServiceType: 'reverseproxy', Locations: ['http://127.0.0.1:19444'], SafeIPMode: 'whitelist', OtherParams: {} },
    ProxyList: [{ Key: '', Remark: 'Passkey Sub 443', Enable: true, Domains: ['q.example.com'], WebServiceType: 'nativePasskeyBridge', Locations: [], SafeIPMode: 'whitelist', OtherParams: {} }],
  };
  r = await api('POST', '/api/webservice/rules', { body: rule443 });
  const r443Key = r.json?.rule?.RuleKey;
  const r443Sub = r.json?.rule?.ProxyList?.[0]?.Key;
  check('443 passkey rule created', r.json?.ret === 0 && r443Key?.length === 16 && r443Sub?.length === 16, r.text.slice(0, 200));
  r = await api('GET', '/api/nativepasskey/entries');
  const ent443 = r.json.entries.find(e => e.subRuleKey === r443Sub);
  check('443 entry origins omit port', !!ent443 && JSON.stringify(ent443.origins) === JSON.stringify(['https://q.example.com']) && ent443.domains[0] === 'q.example.com', JSON.stringify(ent443));
  const rule443Info = r.json.rules.find(x => x.ruleKey === r443Key);
  check('443 rule listed in entries rules', !!rule443Info && rule443Info.listenPort === 443 && rule443Info.enabled === true && (rule443Info.running ? rule443Info.error === '' : rule443Info.error.includes('监听启动失败')), JSON.stringify(rule443Info));

  const prof1 = { key: 'prof1', enabled: true, name: 'Prof1', displayName: 'Prof 1', rpId: 'q.example.com', origins: ['https://q.example.com'], publicOrigin: 'https://q.example.com' };
  const cfgBase = { version: 1, enrollmentTtlSeconds: 600, allowExpiredBridgeCertificate: true, webRuleKey: r443Key, webSubRuleKey: r443Sub };
  const highProf = { ...prof1, key: 'profHigh', name: 'ProfHigh', rpId: 'port.example.com', origins: ['https://port.example.com:' + hiPort], publicOrigin: 'https://port.example.com:' + hiPort };
  r = await api('PUT', '/api/nativepasskey/config', { body: { version: 1, enrollmentTtlSeconds: 600, allowExpiredBridgeCertificate: true, webRuleKey: hiRuleKey, webSubRuleKey: entrySub1, rpProfiles: [highProf] } });
  check('config profile on non-443 rule unavailable', r.json.ret === 1 && r.json.msg === 'NativePasskeyEntryUnavailable', r.text);
  r = await api('PUT', '/api/nativepasskey/config', { body: { ...cfgBase, rpProfiles: [{ ...prof1, rpId: 'other.example.com', origins: ['https://other.example.com'], publicOrigin: 'https://other.example.com' }] } });
  check('config profile without matching entry domain unavailable', r.json.ret === 1 && r.json.msg === 'NativePasskeyEntryUnavailable');

  r = await api('PUT', '/api/nativepasskey/config', { body: { ...cfgBase, rpProfiles: [prof1] } });
  check('config saves matched profile without bridge', r.json.ret === 0 && r.json.config.webRuleKey === r443Key && r.json.config.webSubRuleKey === r443Sub && r.json.config.rpProfiles.length === 1 && r.json.config.rpProfiles[0].key === 'prof1', r.text);
  check('config response omits bridgeProfileKey when empty', !('bridgeProfileKey' in r.json.config));
  r = await api('GET', '/api/nativepasskey/state');
  check('state entryAvailable prof1 true', r.json.entryAvailable.prof1 === true);
  check('state bridgeError NotSelected before bridge', r.json.bridgeError === 'NativePasskeyBridgeNotSelected');

  r = await api('PUT', '/api/nativepasskey/config', { body: { ...cfgBase, bridgeProfileKey: 'prof1', rpProfiles: [prof1] } });
  check('config saves bridge profile', r.json.ret === 0 && r.json.config.bridgeProfileKey === 'prof1');
  r = await api('GET', '/api/nativepasskey/state');
  check('state bridgeError empty when bridge valid', r.json.bridgeError === '');

  r = await api('POST', '/api/nativepasskey/bridge/check', { body: { ...cfgBase, bridgeProfileKey: 'prof1', rpProfiles: [prof1] } });
  check('bridge/check missing bridge rejected', (await api('POST', '/api/nativepasskey/bridge/check', { body: { ...cfgBase, rpProfiles: [prof1] } })).json.msg === 'NativePasskeyBridgeNotSelected');
  r = await api('POST', '/api/nativepasskey/bridge/check', { body: { ...cfgBase, bridgeProfileKey: 'prof1', rpProfiles: [{ ...prof1, enabled: false }] } });
  check('bridge/check disabled bridge rejected', r.json.msg === 'NativePasskeyBridgeDisabled');
  r = await api('POST', '/api/nativepasskey/bridge/check', { body: { ...cfgBase, bridgeProfileKey: 'nope', rpProfiles: [prof1] } });
  check('bridge/check invalid bridge profile', r.json.msg === 'NativePasskeyBridgeProfileInvalid');
  r = await api('POST', '/api/nativepasskey/bridge/check', { body: { ...cfgBase, bridgeProfileKey: 'prof1', rpProfiles: [prof1] } });
  check('bridge/check DNS failure returns detail ret -1', r.status === 200 && r.json.ret === -1 && r.json.msg === 'NativePasskeyBridgeConnectionFailed' && r.json.detail.startsWith('Head "https://q.example.com":'), r.text);

  r = await api('PUT', '/api/nativepasskey/config', { body: { ...cfgBase, bridgeProfileKey: 'prof1', rpProfiles: [{ ...prof1, enabled: false }] } });
  check('config allows disabled bridge profile with entry', r.json.ret === 0);
  r = await api('GET', '/api/nativepasskey/state');
  check('state bridgeError Disabled for disabled bridge', r.json.bridgeError === 'NativePasskeyBridgeDisabled');
  r = await api('PUT', '/api/nativepasskey/config', { body: { ...cfgBase, bridgeProfileKey: 'prof1', rpProfiles: [prof1] } });
  check('config restores enabled bridge profile', r.json.ret === 0);

  r = await api('PUT', '/api/nativepasskey/config', { body: { ...cfgBase, bridgeProfileKey: 'prof1', rpProfiles: [prof1], webRuleKey: r443Key, webSubRuleKey: '' } });
  check('config one-sided web rule keys invalid', r.json.msg === 'NativePasskeyEntryInvalid');

  // ---------------- users CRUD + validation + limit ----------------
  r = await api('POST', '/api/nativepasskey/users', { body: { username: '' } });
  check('user create empty username error', r.json.msg === 'UsernameCannotBeEmpty');
  r = await api('POST', '/api/nativepasskey/users', { body: { username: 'x'.repeat(129) } });
  check('user create long username error', r.json.msg === 'UsernameIsTooLong');
  r = await api('POST', '/api/nativepasskey/users', { body: { username: 'u', email: 'bad' } });
  check('user create invalid email error', r.json.msg === 'EMailFormatError');
  r = await api('POST', '/api/nativepasskey/users', { body: { username: 'u', email: 'a'.repeat(315) + '@b.com' } });
  check('user create long email error', r.json.msg === 'EMailIsTooLong');
  r = await api('POST', '/api/nativepasskey/users', { body: { username: 'u', displayName: 'd'.repeat(257) } });
  check('user create long displayName error', r.json.msg === 'DisplayNameIsTooLong');
  r = await api('POST', '/api/nativepasskey/users', { body: { username: 'u', remark: 'r'.repeat(2049) } });
  check('user create long remark error', r.json.msg === 'RemarkIsTooLong');
  r = await api('POST', '/api/nativepasskey/users', { body: { username: 'u', avatar: 'a'.repeat(262145) } });
  check('user create large avatar error', r.json.msg === 'AvatarIsTooLarge');
  r = await api('POST', '/api/nativepasskey/users', { body: { username: 'u', twoFAKey: 'not-base32!' } });
  check('user create invalid twoFAKey error', r.json.msg === 'TwoFAKeyFormatError');
  r = await api('POST', '/api/nativepasskey/users', { body: { username: 'u', twoFAKey: 'A'.repeat(513) } });
  check('user create long twoFAKey error', r.json.msg === 'TwoFAKeyIsTooLong');

  r = await api('POST', '/api/nativepasskey/users', { body: { username: 'alice', displayName: 'Alice', email: 'alice@example.com', avatar: '', remark: 'R', enable: true, twoFAKey: 'JBSWY3DPEHPK3PXP' } });
  const aliceKey = r.json?.user?.key;
  check('user create alice', r.json.ret === 0 && aliceKey?.length === 16 && r.json.user.enabled === true && r.json.user.username === 'alice' && r.json.user.displayName === 'Alice' && r.json.user.email === 'alice@example.com' && r.json.user.remark === 'R' && r.json.user.hasTwoFA === true && Array.isArray(r.json.user.credentials) && r.json.user.credentials.length === 0, r.text);
  r = await api('POST', '/api/nativepasskey/users', { body: { username: 'ALICE' } });
  check('user create duplicate username case-insensitive', r.json.msg === 'UsernameAlreadyExists');
  r = await api('POST', '/api/nativepasskey/users', { body: { username: 'alice2', email: 'ALICE@example.com' } });
  check('user create duplicate email case-insensitive', r.json.msg === 'EMailAlreadyExists');
  r = await api('POST', '/api/nativepasskey/users', { body: { username: 'bob' } });
  const bobKey = r.json?.user?.key;
  check('user create bob defaults disabled', r.json.ret === 0 && r.json.user.enabled === false && r.json.user.username === 'bob' && r.json.user.displayName === '' && r.json.user.email === '');
  r = await api('PUT', `/api/nativepasskey/users/${bobKey}`, { body: { username: 'bobby', displayName: 'Bob', email: 'bobby@example.com', avatar: '', remark: '', enable: true, twoFAKey: '' } });
  check('user update full replace', r.json.ret === 0 && r.json.user.key === bobKey && r.json.user.enabled === true && r.json.user.username === 'bobby' && r.json.user.displayName === 'Bob' && r.json.user.email === 'bobby@example.com');
  r = await api('PUT', '/api/nativepasskey/users/nope', { body: { username: 'x' } });
  check('user update missing error', r.json.msg === 'LocalPasskeyUserNotFound');
  r = await api('DELETE', '/api/nativepasskey/users/nope');
  check('user delete missing error', r.json.msg === 'LocalPasskeyUserNotFound');
  r = await api('DELETE', `/api/nativepasskey/users/${bobKey}`);
  check('user delete bob', r.json.ret === 0);
  r = await api('DELETE', `/api/nativepasskey/users/${bobKey}`);
  check('user delete bob again error', r.json.msg === 'LocalPasskeyUserNotFound');

  // ---------------- enrollment links ----------------
  r = await api('GET', '/api/nativepasskey/enrollment-links/nope/status');
  check('enrollment status unknown ended', r.json.ret === 0 && r.json.result.status === 'ended');
  r = await api('DELETE', '/api/nativepasskey/enrollment-links/nope');
  check('enrollment delete unknown error', r.json.msg === 'enrollment link was not found or already expired');
  r = await api('POST', '/api/nativepasskey/users/nope/enrollment-links', { body: { profileKey: 'prof1' } });
  check('enrollment create unknown user error', r.json.msg === 'local Passkey user not found');

  r = await api('POST', `/api/nativepasskey/users/${aliceKey}/enrollment-links`, { body: { profileKey: 'prof1', credentialName: 'New Key' } });
  const link1 = r.json;
  check('enrollment link create response shape', r.json.ret === 0 && typeof r.json.id === 'string' && r.json.id.length === 16 && r.json.expiresInSeconds === 600 && r.json.restartInvalidates === true && typeof r.json.expiresAt === 'number' && r.json.url.startsWith('https://q.example.com/_lucky/passkey/enroll#token='), r.text);
  check('enrollment link token length', link1.url.split('#token=')[1]?.length === 43);
  r = await api('GET', '/api/nativepasskey/state');
  check('state includes active enrollment link', r.json.enrollmentLinks.length === 1 && r.json.enrollmentLinks[0].id === link1.id && r.json.enrollmentLinks[0].userKey === aliceKey && r.json.enrollmentLinks[0].profileKey === 'prof1' && r.json.enrollmentLinks[0].credentialName === 'New Key' && r.json.enrollmentLinks[0].exchanged === false);
  r = await api('GET', `/api/nativepasskey/enrollment-links/${link1.id}/status`);
  check('enrollment link status waiting', r.json.ret === 0 && r.json.result.status === 'waiting');
  r = await api('POST', `/api/nativepasskey/users/${aliceKey}/enrollment-links`, { body: {} });
  check('enrollment link missing profile unavailable', r.json.msg === 'RP profile is unavailable');
  r = await api('POST', `/api/nativepasskey/users/${aliceKey}/enrollment-links`, { body: { profileKey: 'nope' } });
  check('enrollment link unknown profile unavailable', r.json.msg === 'RP profile is unavailable');
  r = await api('POST', `/api/nativepasskey/users/${aliceKey}/enrollment-links`, { body: { profileKey: 'prof1', credentialName: 'x'.repeat(129) } });
  check('enrollment link long credential name error', r.json.msg === 'credential name must not exceed 128 characters');
  r = await api('POST', `/api/nativepasskey/users/${aliceKey}/enrollment-links`, { body: { profileKey: 'prof1' } });
  const link2 = r.json;
  check('enrollment link default credential name Passkey', r.json.ret === 0 && typeof r.json.id === 'string' && r.json.id.length === 16);
  r = await api('GET', '/api/nativepasskey/state');
  check('enrollment default name in state', r.json.enrollmentLinks.find(x => x.id === link2.id)?.credentialName === 'Passkey');
  r = await api('DELETE', `/api/nativepasskey/enrollment-links/${link1.id}`);
  check('enrollment delete link1', r.json.ret === 0);
  r = await api('GET', `/api/nativepasskey/enrollment-links/${link1.id}/status`);
  check('enrollment deleted link status ended', r.json.result.status === 'ended');
  r = await api('DELETE', `/api/nativepasskey/enrollment-links/${link1.id}`);
  check('enrollment delete deleted error', r.json.msg === 'enrollment link was not found or already expired');
  r = await api('DELETE', `/api/nativepasskey/enrollment-links/${link2.id}`);
  check('enrollment delete link2', r.json.ret === 0);

  // disable user enrollment error, then restore
  r = await api('PUT', `/api/nativepasskey/users/${aliceKey}`, { body: { username: 'alice', displayName: 'Alice', email: 'alice@example.com', avatar: '', remark: 'R', enable: false, twoFAKey: '' } });
  check('user disable alice', r.json.ret === 0 && r.json.user.enabled === false);
  r = await api('POST', `/api/nativepasskey/users/${aliceKey}/enrollment-links`, { body: { profileKey: 'prof1' } });
  check('enrollment disabled user error', r.json.msg === 'local Passkey user is disabled');
  r = await api('PUT', `/api/nativepasskey/users/${aliceKey}`, { body: { username: 'alice', displayName: 'Alice', email: 'alice@example.com', avatar: '', remark: 'R', enable: true, twoFAKey: '' } });
  check('user re-enable alice', r.json.ret === 0 && r.json.user.enabled === true);

  // ---------------- encrypted transfer + credentials ----------------
  r = await api('POST', '/api/nativepasskey/transfer/export', { body: { selections: [], includeTwoFA: false } });
  check('transfer export empty selections error', r.json.msg === 'TransferSelectionInvalid');
  r = await api('POST', '/api/nativepasskey/transfer/export', { body: { selections: [{ userKey: 'nope', credentialKeys: [] }], includeTwoFA: false } });
  check('transfer export unknown user error', r.json.msg === 'TransferSelectionInvalid');
  r = await api('POST', '/api/nativepasskey/transfer/export', { body: { selections: [{ userKey: aliceKey, credentialKeys: [] }], includeTwoFA: false } });
  check('transfer export alice', r.json.ret === 0 && Object.keys(r.json).sort().join(',') === 'key,ret,text' && r.json.key.startsWith('LPK1.') && r.json.text.startsWith('LUCKY-PASSKEY-1.'), r.text.slice(0, 200));
  const aliceExport = r.json;
  const exported = openTransfer(aliceExport.text, aliceExport.key);
  check('transfer export bundle decrypts', exported.version === 1 && exported.users.length === 1 && exported.users[0].username === 'alice' && exported.users[0].twoFAKey === undefined, JSON.stringify(exported).slice(0, 200));
  r = await api('POST', '/api/nativepasskey/transfer/preview', { body: { text: aliceExport.text, key: aliceExport.key } });
  check('transfer preview exported bundle works', r.json.ret === 0 && Array.isArray(r.json.users) && r.json.users.length === 1 && r.json.users[0].status === 'existing' && typeof r.json.revision === 'string' && r.json.revision.length === 64, r.text.slice(0, 200));

  r = await api('POST', '/api/nativepasskey/transfer/preview', { body: { text: '', key: '' } });
  check('transfer preview bad text decrypt failed', r.json.msg === 'TransferDecryptFailed');
  r = await api('POST', '/api/nativepasskey/transfer/preview', { body: { text: aliceExport.text, key: 'LPK1.' + 'A'.repeat(43) } });
  check('transfer preview bad key decrypt failed', r.json.msg === 'TransferDecryptFailed');
  const v2 = sealTransfer({ version: 2, createdAt: 1, users: [], profiles: [] });
  r = await api('POST', '/api/nativepasskey/transfer/preview', { body: v2 });
  check('transfer preview version unsupported', r.json.msg === 'TransferVersionUnsupported');
  const emptyUsers = sealTransfer({ version: 1, createdAt: 1, users: [], profiles: [] });
  r = await api('POST', '/api/nativepasskey/transfer/preview', { body: emptyUsers });
  check('transfer preview invalid data empty users', r.json.msg === 'TransferDataInvalid');

  const bundle = mkBundle();
  const sealed = sealTransfer(bundle);
  r = await api('POST', '/api/nativepasskey/transfer/preview', { body: sealed });
  const pv = r.json;
  check('transfer preview synthetic bundle', pv.ret === 0 && pv.profiles.length === 1 && pv.profiles[0].rpId === 'example.org' && pv.profiles[0].status === 'new' && pv.users.length === 2 && pv.users.every(u => u.status === 'new') && pv.users[0].credentialStatus.c1 === 'new' && pv.users[0].credentialStatus.c2 === 'new', r.text.slice(0, 400));
  check('transfer preview user shape', pv.users[0].user.username === 'userx' && pv.users[0].usernameConflict === false && pv.users[0].emailConflict === false && pv.users[0].missingTwoFA === false && pv.users[0].user.credentials.length === 2);

  r = await api('POST', '/api/nativepasskey/transfer/import', { body: { ...sealed, selections: [], enableNew: true, revision: pv.revision } });
  check('transfer import empty selections error', r.json.msg === 'TransferSelectionInvalid');
  r = await api('POST', '/api/nativepasskey/transfer/import', { body: { ...sealed, selections: [{ userKey: 'u1', credentialKeys: ['c1', 'c2'] }], enableNew: true, revision: 'bad' } });
  check('transfer import stale revision error', r.json.msg === 'TransferTargetChanged');
  r = await api('POST', '/api/nativepasskey/transfer/import', { body: { ...sealed, selections: [{ userKey: 'u1', credentialKeys: ['c1', 'c2'] }, { userKey: 'u2', credentialKeys: [] }], enableNew: true, revision: pv.revision } });
  check('transfer import synthetic bundle', r.json.ret === 0 && r.json.result.addedProfiles === 1 && r.json.result.retainedProfiles === 0 && r.json.result.newUsers === 2 && r.json.result.addedCredentials === 2 && r.json.result.skippedCredentials === 0 && r.json.result.disabledUsers === 0, r.text);

  r = await api('GET', '/api/nativepasskey/state');
  const userx = r.json.users.find(u => u.username === 'userx');
  const usery = r.json.users.find(u => u.username === 'usery');
  check('imported userx present enabled', !!userx && userx.enabled === true && userx.email === 'x@example.com' && userx.remark === 'rx');
  check('imported usery present', !!usery && usery.enabled === true);
  check('imported credentials shape', userx.credentials.length === 2 && userx.credentials[0].name === 'Cred c1' && userx.credentials[0].enabled === true && userx.credentials[0].rpId === 'example.org' && userx.credentials[0].revision === 1 && typeof userx.credentials[0].key === 'string' && typeof userx.credentials[0].idHint === 'string' && userx.credentials[1].name === 'Cred Two' && userx.credentials[1].enabled === false, JSON.stringify(userx.credentials));
  check('imported profile added to config', r.json.config.rpProfiles.some(p => p.rpId === 'example.org'));

  // duplicate preview/import
  r = await api('POST', '/api/nativepasskey/transfer/preview', { body: sealed });
  check('transfer preview after import sees existing/duplicate', r.json.users.find(u => u.user.username === 'userx')?.status === 'existing' && r.json.users.find(u => u.user.username === 'userx')?.credentialStatus?.c1 === 'duplicate', r.text.slice(0, 300));
  const ck1 = userx.credentials[0].key, ck2 = userx.credentials[1].key;

  // credential update/delete
  r = await api('PUT', `/api/nativepasskey/users/${userx.key}/credentials/${ck1}`, { body: { name: 'Renamed Key', enabled: false } });
  check('credential update returns ret 0 only', r.json.ret === 0 && Object.keys(r.json).length === 1, r.text);
  r = await api('GET', '/api/nativepasskey/state');
  let ux2 = r.json.users.find(u => u.username === 'userx');
  check('credential update persisted name/enabled/revision', ux2.credentials.find(c => c.key === ck1).name === 'Renamed Key' && ux2.credentials.find(c => c.key === ck1).enabled === false && ux2.credentials.find(c => c.key === ck1).revision === 2);
  r = await api('PUT', `/api/nativepasskey/users/${userx.key}/credentials/${ck1}`, { body: {} });
  check('credential update empty body default name disabled', r.json.ret === 0);
  r = await api('GET', '/api/nativepasskey/state');
  ux2 = r.json.users.find(u => u.username === 'userx');
  check('credential update empty body renames to Passkey', ux2.credentials.find(c => c.key === ck1).name === 'Passkey' && ux2.credentials.find(c => c.key === ck1).enabled === false);
  r = await api('PUT', `/api/nativepasskey/users/${userx.key}/credentials/${ck1}`, { body: { name: 'x'.repeat(129), enabled: true } });
  check('credential update overlong name rejected', r.json.msg === 'PasskeyCredentialIsTooLarge');
  r = await api('PUT', `/api/nativepasskey/users/${userx.key}/credentials/nope`, { body: { name: 'N', enabled: true } });
  check('credential update unknown credential error', r.json.msg === 'PasskeyCredentialNotFound');
  r = await api('PUT', `/api/nativepasskey/users/nope/credentials/${ck1}`, { body: { name: 'N', enabled: true } });
  check('credential update unknown user error', r.json.msg === 'LocalPasskeyUserNotFound');
  r = await api('DELETE', `/api/nativepasskey/users/${userx.key}/credentials/${ck2}`);
  check('credential delete returns ret 0 only', r.json.ret === 0 && Object.keys(r.json).length === 1);
  r = await api('DELETE', `/api/nativepasskey/users/${userx.key}/credentials/${ck2}`);
  check('credential delete missing error', r.json.msg === 'PasskeyCredentialNotFound');
  r = await api('DELETE', `/api/nativepasskey/users/nope/credentials/${ck1}`);
  check('credential delete unknown user error', r.json.msg === 'LocalPasskeyUserNotFound');

  // ---------------- logs ----------------
  r = await api('GET', '/api/nativepasskey/logs?page=1&pageSize=5');
  check('logs shape and pagination', r.json.ret === 0 && r.json.page === 1 && r.json.pageSize === 5 && r.json.totalExact === true && typeof r.json.total === 'number' && r.json.total > 5 && r.json.hasMore === true && r.json.loadedCount === 5 && Array.isArray(r.json.logs) && r.json.logs.length === 5, r.text.slice(0, 300));
  check('logs entry shape', typeof r.json.logs[0].LogContent === 'string' && typeof r.json.logs[0].LogTime === 'string' && /^\d{4}\/\d{2}\/\d{2} \d{2}:\d{2}:\d{2}$/.test(r.json.logs[0].LogTime), JSON.stringify(r.json.logs[0]));
  r = await api('GET', '/api/nativepasskey/logs?page=999&pageSize=50');
  check('logs beyond range returns null logs', r.json.ret === 0 && r.json.hasMore === false && r.json.loadedCount === r.json.total && r.json.logs === null && r.json.totalExact === true);
  r = await api('GET', '/api/nativepasskey/logs?page=1&pageSize=50');
  const logTexts = r.json.logs.map(x => x.LogContent);
  check('logs include startup message', logTexts.some(x => x === 'Passkey 服务已启动'));
  check('logs include config save', logTexts.some(x => x === 'Passkey 设置已保存'));
  check('logs include user add/update/delete', logTexts.some(x => x === '已添加 Passkey 用户：用户=alice') && logTexts.some(x => x === '已更新 Passkey 用户：用户=bobby') && logTexts.some(x => x === '已删除 Passkey 用户：用户=bobby'));
  check('logs include enrollment create/revoke', logTexts.includes('已创建凭据录入链接：用户=alice，凭据备注=New Key') && logTexts.includes('已创建凭据录入链接：用户=alice，凭据备注=Passkey') && logTexts.includes('已撤销凭据录入链接：用户=alice，凭据备注=New Key'));
  check('logs include credential update/delete', logTexts.includes('已更新 Passkey 凭据（已停用）：用户=userx，凭据备注=Renamed Key') && logTexts.includes('已更新 Passkey 凭据（已停用）：用户=userx') && logTexts.some(x => x === '已删除 Passkey 凭据：用户=userx，凭据备注=Cred Two'), JSON.stringify(logTexts.slice(-20)));
  check('logs include import/export', logTexts.includes('已导入 Passkey 用户数据') && logTexts.includes('已导出加密 Passkey 用户数据'));

  // ---------------- public login fallback / misc ----------------
  r = await api('GET', '/api/login/passkey/begin');
  check('passkey login GET 404', r.status === 404 && r.text.startsWith('Are you ok？'));
  r = await req('POST', '/api/login/passkey/begin', { body: {} });
  check('passkey login begin fallback', r.json.ret === 2 && r.json.need2FA === false && r.json.msg === 'Passkey 登录失败，请重试或改用其他登录方式。');
  r = await req('POST', '/api/login/passkey/finish', { body: {} });
  check('passkey login finish fallback', r.json.ret === 2 && r.json.need2FA === false && r.json.msg === 'Passkey 登录失败，请重试或改用其他登录方式。');
  r = await api('GET', '/api/nativepasskey/users');
  check('unknown nativepasskey route 404', r.status === 404 && r.text.startsWith('Are you ok？'));

  // ---------------- persistence across restart ----------------
  const stateBefore = (await api('GET', '/api/nativepasskey/state')).json;
  await stop();
  await start();
  token = await adminLogin();
  r = await api('GET', '/api/nativepasskey/state');
  check('state persists users after restart', r.json.users.length === stateBefore.users.length && r.json.users.some(u => u.username === 'alice' && u.enabled === true) && r.json.users.some(u => u.username === 'userx' && u.credentials.length === 1 && u.credentials[0].name === 'Passkey'), r.text.slice(0, 400));
  check('state persists config profiles after restart', r.json.config.bridgeProfileKey === 'prof1' && r.json.config.webRuleKey === r443Key && r.json.config.webSubRuleKey === r443Sub && r.json.config.rpProfiles.some(p => p.key === 'prof1') && r.json.config.rpProfiles.some(p => p.rpId === 'example.org'));
  check('entryAvailable persists after restart', r.json.entryAvailable.prof1 === true);
  check('enrollment links cleared by restart', Array.isArray(r.json.enrollmentLinks) && r.json.enrollmentLinks.length === 0);
  r = await api('GET', '/api/nativepasskey/entries');
  check('entries persist after restart', r.json.entries.some(e => e.subRuleKey === entrySub1 && e.domains.includes('port.example.com')) && r.json.entries.some(e => e.subRuleKey === entrySub2 && e.domains.includes('d.example.com')) && r.json.rules.some(x => x.ruleKey === r443Key), r.text.slice(0, 300));
  r = await api('GET', '/api/nativepasskey/logs?page=1&pageSize=50');
  check('logs survive restart', r.json.ret === 0 && r.json.total > 0 && r.json.logs.some(x => x.LogContent === 'Passkey 服务已启动'));

} catch (err) {
  failed++;
  failures.push('exception: ' + (err && err.stack || err));
  console.log('FAIL  exception', err && err.stack || err);
} finally {
  await stop();
}
console.log(`RESTORED-GO NATIVEPASSKEY E2E RESULT: ${passed} passed, ${failed} failed`);
if (failures.length) { console.log('FAILURES:'); for (const f of failures) console.log(' - ' + f); }
process.exit(failed ? 1 : 0);
