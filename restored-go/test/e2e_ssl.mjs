// Dedicated restored-go G2 SSL core module E2E (certificate store/settings/API surface).
import { spawn, execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const ROOT = path.resolve(import.meta.dirname, '..');
const BIN = process.env.RESTORED_GO_BIN || path.join(ROOT, 'bin/lucky-restored');
const WEB = process.env.RESTORED_GO_WEB || '/workspace/lucky-official/site';
const HTTP_PORT = Number(process.env.E2E_PORT || 18901);
const HTTPS_PORT = HTTP_PORT + 1;
const PASSWORD = 'e2e-pass-123';
const BASE = `http://127.0.0.1:${HTTP_PORT}`;
const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'restored-go-ssl-'));
const dataDir = path.join(tmpRoot, 'data');
const mapDir = path.join(tmpRoot, 'mapped');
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
async function api(method, p, { token, body } = {}) {
  const h = {};
  if (token) h['Lucky-Admin-Token'] = token;
  let b;
  if (body !== undefined) { h['Content-Type'] = 'application/json'; b = JSON.stringify(body); }
  const r = await fetch(BASE + p, { method, headers: h, body: b });
  const text = await r.text();
  let json = null; try { json = JSON.parse(text); } catch {}
  return { status: r.status, text, json, headers: r.headers };
}
async function rawGet(p, token) {
  return fetch(BASE + p, { headers: token ? { 'Lucky-Admin-Token': token } : {} });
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

function genCert(name, cn, sans) {
  const key = path.join(tmpRoot, name + '.key.pem');
  const cert = path.join(tmpRoot, name + '.cert.pem');
  const args = ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', key, '-out', cert, '-days', '30', '-subj', `/CN=${cn}`];
  if (sans?.length) args.push('-addext', `subjectAltName=${sans.join(',')}`);
  execFileSync('openssl', args, { stdio: 'ignore' });
  return {
    certPem: fs.readFileSync(cert), keyPem: fs.readFileSync(key), certPath: cert, keyPath: key,
    certB64: fs.readFileSync(cert).toString('base64'), keyB64: fs.readFileSync(key).toString('base64'),
  };
}
function utcTime(d) {
  const p = n => String(n).padStart(2, '0');
  return `${d.getUTCFullYear()}-${p(d.getUTCMonth() + 1)}-${p(d.getUTCDate())} ${p(d.getUTCHours())}:${p(d.getUTCMinutes())}:${p(d.getUTCSeconds())}`;
}

const c1 = genCert('c1', 'probe.example.com', ['DNS:probe.example.com', 'DNS:www.probe.example.com']);
const c2 = genCert('c2', 'second.example.com', ['DNS:second.example.com', 'IP:192.0.2.10']);
const x1 = new crypto.X509Certificate(c1.certPem);
const expectedDomains1 = ['probe.example.com', 'www.probe.example.com'];
const expectedDomains2 = ['second.example.com', '192.0.2.10'];

let token, key1, key2, pathKey, initialRevision;
try {
  await start();
  token = await login();

  // 1. auth + baseline shapes
  let r = await api('GET', '/api/ssl');
  check('ssl requires auth', r.json?.ret === -1, r.text);
  r = await api('GET', '/api/ssl', { token });
  check('empty ssl list shape', r.status === 200 && r.json?.ret === 0 && r.json?.list === null, r.text);
  r = await api('GET', '/api/ssl/setting', { token });
  const set0 = r.json || {};
  initialRevision = set0.syncClientRevision;
  check('setting baseline shape', r.json?.ret === 0 && set0.defaultCertificateKey === '' &&
    set0.autoSelectIPCertificate === true && Array.isArray(set0.certificateOptions) && set0.certificateOptions.length === 0 &&
    set0.syncClientList === null && /^[0-9a-f]{64}$/.test(initialRevision || '') && set0.syncClientEnableSupported === true &&
    /^-----BEGIN EC PRIVATE KEY-----/.test(set0.globalPrivateKey || '') &&
    set0.defaultACMEEMail === 'nyrwqcbo@acme.lucky666.cn' &&
    set0.acmeRecursiveNameservers === 'doh@doh.pub\ndefault\ndoh@223.5.5.5\ndoh@1.1.1.1' &&
    set0.defaultACMERecursiveNameservers === set0.acmeRecursiveNameservers &&
    set0.certificateCheckTime?.Hour === 5 && set0.certificateCheckTime?.Minute === 6 && set0.certificateCheckTime?.Second === 6 &&
    set0.renewalThresholdDays === 30 && set0.shortlivedRenewalThresholdHours === 24 && set0.shortlivedCheckTimesPerDay === 4,
    JSON.stringify(set0).slice(0, 380));
  r = await api('GET', '/api/ssl/syncclients', { token });
  check('syncclients shape', r.json?.ret === 0 && r.json?.list === null && r.json?.syncClientRevision === initialRevision, r.text);
  r = await api('GET', '/api/ssl/credential-sources', { token });
  check('credential-sources shape', r.json?.ret === 0 && Array.isArray(r.json?.data) && r.json.data.length === 0, r.text);
  r = await api('GET', '/api/ssl/platform/capabilities', { token });
  check('platform capabilities shape', r.json?.ret === 0 && r.json?.supported === false &&
    r.json?.capabilities?.supported === false && r.json?.capabilities?.canList === false && r.json?.capabilities?.canReloadServices === false, r.text);
  r = await api('GET', '/api/ssl/platform/certificates', { token });
  check('platform certificates shape', r.json?.ret === 0 && r.json?.supported === false && r.json?.certificates === null &&
    r.json?.capabilities?.supported === false, r.text);
  r = await api('GET', '/api/ssl/ip-source/capabilities', { token });
  check('ip-source capabilities shape', r.json?.ret === 0 && r.json?.data?.supported === true && r.json?.data?.maxAddresses === 1, r.text);
  r = await api('POST', '/api/ssl/ip-source/preview', { token, body: { family: 4, type: 'url' } });
  check('ip-source preview returns ret 0', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/ssl/logs?page=1&pageSize=10', { token });
  check('empty logs shape', r.json?.ret === 0 && r.json?.logs === null && r.json?.page === 1 && r.json?.pageSize === 10 && r.json?.total === 0, r.text);
  r = await api('GET', '/api/ssl/lastlogs?key=nope', { token });
  check('lastlogs empty shape', r.json?.ret === 0 && r.json?.lastLogs === null, r.text);
  r = await api('GET', '/api/ssl/client-auth/directory', { token });
  check('client-auth directory shape', r.json?.ret === 0 && typeof r.json?.directory?.revision === 'number' && Array.isArray(r.json?.directory?.cas) && Array.isArray(r.json?.directory?.denied), r.text);
  r = await api('GET', '/api/ssl/nope', { token });
  check('GET unknown key -> ItemNotFoundForKey ret2', r.status === 200 && r.json?.ret === 2 && r.json?.msg === 'ItemNotFoundForKey nope', r.text);

  // 2. certificate validation + creation
  const baseBody = {
    Key: '', MappingToPath: false, MappingPath: '', MappingChangeScript: '', Enable: true, Remark: 'Probe cert',
    CertBase64: c1.certB64, KeyBase64: c1.keyB64, IssuerCertificate: '', AddFrom: 'file', ExtParams: {},
    AllSyncClient: false, SyncClientList: [],
  };
  r = await api('POST', '/api/ssl', { token, body: { ...baseBody, CertBase64: 'not-base64!!!' } });
  check('invalid CertBase64 rejected', r.json?.ret === 1 && /DecodeError/.test(r.json?.msg || ''), r.text);
  r = await api('POST', '/api/ssl', { token, body: { ...baseBody, KeyBase64: c2.keyB64 } });
  check('mismatched cert/key rejected', r.json?.ret === 1 && r.json?.msg === 'CertificateAndKeyMismatch', r.text);
  r = await api('POST', '/api/ssl', { token, body: { ...baseBody, CertBase64: '', KeyBase64: '' } });
  check('empty file certificate rejected', r.json?.ret === 1 && r.json?.msg === 'CertBase64CannotBeEmpty', r.text);
  r = await api('POST', '/api/ssl', { token, body: { ...baseBody, AddFrom: 'bogus' } });
  check('unsupported AddFrom rejected', r.json?.ret === 1 && /UnsupportedAddFrom/.test(r.json?.msg || ''), r.text);

  r = await api('POST', '/api/ssl', { token, body: { ...baseBody, MappingToPath: true, MappingPath: mapDir } });
  key1 = r.json?.key;
  check('POST manual certificate shape', r.status === 200 && r.json?.ret === 0 && typeof key1 === 'string' && key1.length === 16, r.text);
  check('mapping path wrote crt/key files', fs.existsSync(path.join(mapDir, 'probe.example.com.crt')) &&
    fs.existsSync(path.join(mapDir, 'probe.example.com.key')) &&
    fs.readFileSync(path.join(mapDir, 'probe.example.com.crt')).equals(c1.certPem) &&
    fs.readFileSync(path.join(mapDir, 'probe.example.com.key')).equals(c1.keyPem), fs.existsSync(mapDir) ? fs.readdirSync(mapDir).join(',') : 'missing');
  r = await api('GET', '/api/ssl', { token });
  let item = r.json?.list?.[0];
  const t0 = new Date(x1.validFrom), t1 = new Date(x1.validTo);
  check('list item shape + computed CertsInfo', r.json?.list?.length === 1 && item?.Key === key1 && item?.Remark === 'Probe cert' &&
    item?.Enable === true && item?.AddFrom === 'file' && item?.ACMEErrMsg === '' && item?.ACMEing === false &&
    item?.ACMECancelingProcess === false && item?.SyncInfo === null && item?.MappingToPath === true &&
    Array.isArray(item?.ExtParams) === false && item?.UpdateTime?.length === 19 && item?.AddTime?.length === 19,
    JSON.stringify(item).slice(0, 420));
  const ci = item?.CertsInfo || {};
  check('CertsInfo domains/SAN', JSON.stringify(ci.Domains) === JSON.stringify(expectedDomains1) &&
    JSON.stringify(ci.SANs) === JSON.stringify(expectedDomains1) && ci.SAN === expectedDomains1.join(','), JSON.stringify(ci));
  check('CertsInfo fingerprints/serial', ci.MD5 === crypto.createHash('md5').update(x1.raw).digest('hex') &&
    ci.SHA1 === crypto.createHash('sha1').update(x1.raw).digest('hex') &&
    ci.SHA256 === crypto.createHash('sha256').update(x1.raw).digest('hex') &&
    ci.SerialNumber === x1.serialNumber.replace(/:/g, '').replace(/^0+/, '').toLowerCase() ||
    ci.SerialNumber === BigInt('0x' + x1.serialNumber.replace(/:/g, '')).toString(16),
    JSON.stringify({ ms: ci.SerialNumber, nx: x1.serialNumber }));
  check('CertsInfo validity times', ci.NotBeforeTime === utcTime(t0) && ci.NotAfterTime === utcTime(t1),
    `${ci.NotBeforeTime}/${utcTime(t0)} ~ ${ci.NotAfterTime}/${utcTime(t1)}`);
  check('list omits private material', !('CertBase64' in (item || {})) && !('KeyBase64' in (item || {})), JSON.stringify(item));

  r = await api('GET', '/api/ssl/' + key1, { token });
  const infoKeys = Object.keys(r.json?.info || {}).sort();
  check('GET cert info shape', r.json?.ret === 0 && r.json?.info?.Key === key1 && r.json?.info?.CertBase64 === c1.certB64 &&
    r.json?.info?.KeyBase64 === c1.keyB64 && r.json?.info?.Remark === 'Probe cert' && r.json?.info?.Enable === true &&
    r.json?.info?.AddFrom === 'file' && typeof r.json?.info?.AddTime === 'string' && typeof r.json?.info?.UpdateTime === 'string' &&
    'AcmeErrorMsg' in r.json.info && 'ExtParams' in r.json.info && 'SyncClientList' in r.json.info &&
    'MappingToPath' in r.json.info && 'AllSyncClient' in r.json.info, infoKeys.join(','));
  check('GET cert info exposes official key set', ['Key','Enable','AddFrom','ExtParams','Remark','CertBase64','KeyBase64','IssuerCertificate','MappingToPath','MappingPath','MappingChangeScript','AddTime','UpdateTime','AcmeErrorMsg','SyncClientList','AllSyncClient'].every(k => infoKeys.includes(k)), infoKeys.join(','));

  r = await api('GET', '/api/ssl/setting', { token });
  const opts = r.json?.certificateOptions || [];
  check('setting certificateOptions shape', opts.length === 1 && opts[0].key === key1 && opts[0].remark === 'Probe cert' &&
    JSON.stringify(opts[0].domains) === JSON.stringify(expectedDomains1) && opts[0].available === true, JSON.stringify(opts));
  check('syncClientRevision changes with certificate state', r.json?.syncClientRevision !== initialRevision &&
    /^[0-9a-f]{64}$/.test(r.json?.syncClientRevision || ''));

  // 3. toggle / update / download / flush / acmecancel / ip-check
  r = await api('PUT', `/api/ssl/${key1}?enable=false`, { token });
  check('toggle disable', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/ssl', { token });
  check('list reflects disabled', r.json?.list?.[0]?.Enable === false);
  r = await api('PUT', `/api/ssl/${key1}?enable=true`, { token });
  check('toggle enable', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/ssl', { token });
  check('list reflects enabled', r.json?.list?.[0]?.Enable === true);

  r = await api('PUT', '/api/ssl', { token, body: { ...baseBody, Key: key1, Remark: 'Probe updated', Enable: false, MappingToPath: false } });
  check('PUT update response shape', r.json?.ret === 0 && 'deployment' in (r.json || {}) && r.json.deployment === null, r.text);
  r = await api('GET', '/api/ssl/' + key1, { token });
  check('update changed remark/enable and kept cert', r.json?.info?.Remark === 'Probe updated' && r.json?.info?.Enable === false &&
    r.json?.info?.CertBase64 === c1.certB64 && r.json?.info?.KeyBase64 === c1.keyB64, JSON.stringify(r.json?.info).slice(0, 260));
  r = await api('PUT', '/api/ssl', { token, body: { ...baseBody, Key: 'missing', Remark: 'x' } });
  check('PUT unknown key -> ret2', r.json?.ret === 2 && r.json?.msg === 'ItemNotFoundForKey missing', r.text);
  r = await api('POST', `/api/ssl/${key1}/ip-check`, { token });
  check('ip-check non-dynamic -> DynamicIPUnavailable', r.json?.ret === 1 && r.json?.msg === 'DynamicIPUnavailable', r.text);
  r = await api('DELETE', `/api/ssl/${key1}/acmecancel`, { token });
  check('acmecancel ret0', r.json?.ret === 0, r.text);
  r = await api('PUT', `/api/ssl/flush?key=${key1}`, { token });
  check('flush file cert -> UnsupportedRefreshType file', r.json?.ret === 1 && r.json?.msg === 'UnsupportedRefreshType file', r.text);
  r = await api('GET', `/api/ssl/logs?key=${key1}&page=1&pageSize=10`, { token });
  check('file cert logs remain null/total 0', r.json?.ret === 0 && r.json?.logs === null && r.json?.total === 0, r.text);

  let dr = await rawGet(`/api/ssl/download?key=${key1}`, token);
  const zipBuf = Buffer.from(await dr.arrayBuffer());
  check('download returns zip with crt/pem/key entries', dr.status === 200 &&
    (dr.headers.get('content-type') || '').includes('application/zip') &&
    zipBuf.includes(Buffer.from('probe.example.com.crt')) &&
    zipBuf.includes(Buffer.from('probe.example.com.pem')) &&
    zipBuf.includes(Buffer.from('probe.example.com.key')) &&
    zipBuf.includes(Buffer.from('PK\u0003\u0004')), `${dr.status} ${dr.headers.get('content-type')} ${zipBuf.length}`);
  dr = await rawGet('/api/ssl/download?key=missing', token);
  r = await api('GET', '/api/ssl/download?key=missing', { token });
  check('download unknown key -> ret1 no found', r.json?.ret === 1 && r.json?.msg === 'no found:', r.text);

  // 4. path source + flush refresh + invalid path
  r = await api('POST', '/api/ssl', { token, body: {
    ...baseBody, Remark: 'Path cert', AddFrom: 'path', CertBase64: '', KeyBase64: '',
    ExtParams: { certPath: c1.certPath, keyPath: c1.keyPath },
  }});
  pathKey = r.json?.key;
  check('POST path source certificate', r.json?.ret === 0 && typeof pathKey === 'string' && pathKey.length === 16, r.text);
  r = await api('GET', '/api/ssl/' + pathKey, { token });
  check('path source info loaded', r.json?.info?.CertBase64 === c1.certB64 && r.json?.info?.KeyBase64 === c1.keyB64, JSON.stringify(r.json?.info).slice(0,260));
  // overwrite path files with c2 then flush refresh -> c2 fingerprint
  fs.copyFileSync(c2.certPath, c1.certPath); fs.copyFileSync(c2.keyPath, c1.keyPath);
  r = await api('PUT', `/api/ssl/flush?key=${pathKey}`, { token });
  check('flush path certificate refresh ret0', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/ssl', { token });
  const pitem = r.json?.list?.find(x => x.Key === pathKey);
  check('path refresh updated CertsInfo domains', pitem?.CertsInfo?.SHA256 === crypto.createHash('sha256').update(new crypto.X509Certificate(c2.certPem).raw).digest('hex') &&
    JSON.stringify(pitem?.CertsInfo?.Domains) === JSON.stringify(expectedDomains2), JSON.stringify(pitem?.CertsInfo));
  fs.writeFileSync(c1.certPath, 'no a pem');
  r = await api('PUT', `/api/ssl/flush?key=${pathKey}`, { token });
  check('flush invalid path cert -> ret1 and error stored', r.json?.ret === 1 && /PEM|CertBase64/.test(r.json?.msg || ''), r.text);
  r = await api('GET', '/api/ssl/' + pathKey, { token });
  check('path refresh error stored in AcmeErrorMsg', typeof r.json?.info?.AcmeErrorMsg === 'string' && r.json.info.AcmeErrorMsg.length > 0, r.text);

  // restore path files, recreate c1 for remaining tests via new cert below
  // 5. second manual cert + download + order adjustment
  fs.copyFileSync(c2.certPath, c1.certPath); fs.copyFileSync(c2.keyPath, c1.keyPath);
  r = await api('POST', '/api/ssl', { token, body: { ...baseBody, Remark: 'Second cert', CertBase64: c2.certB64, KeyBase64: c2.keyB64 } });
  key2 = r.json?.key;
  check('POST second manual certificate', r.json?.ret === 0 && typeof key2 === 'string' && key2 !== key1, r.text);
  r = await api('GET', '/api/ssl', { token });
  const beforeOrder = (r.json?.list || []).map(x => x.Key);
  r = await api('PUT', '/api/ssl/sslorderadjustment', { token, body: { Keys: [key2, key1] } });
  check('sslorderadjustment ret0', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/ssl', { token });
  const afterOrder = (r.json?.list || []).map(x => x.Key);
  check('sslorderadjustment reordered list', beforeOrder.indexOf(key1) < beforeOrder.indexOf(key2) &&
    afterOrder.indexOf(key2) < afterOrder.indexOf(key1), `${beforeOrder.join(',')} -> ${afterOrder.join(',')}`);

  // 6. settings update/validation/persistence
  r = await api('PUT', '/api/ssl/setting', { token, body: { SyncClientRevision: 'stale', DefaultACMEEMail: 'x@example.com' } });
  check('setting stale revision rejected', r.json?.ret === 1 && r.json?.msg === 'SyncClientRevisionConflict', r.text);
  r = await api('PUT', '/api/ssl/setting', { token, body: { CertificateCheckTime: { Hour: 24, Minute: 0, Second: 0 } } });
  check('invalid check time rejected', r.json?.ret === 1 && r.json?.msg === 'InvalidCertificateCheckTime', r.text);
  r = await api('GET', '/api/ssl/setting', { token });
  const freshRev = r.json?.syncClientRevision;
  r = await api('PUT', '/api/ssl/setting', { token, body: {
    SyncClientRevision: freshRev,
    GlobalPrivateKey: set0.globalPrivateKey,
    DefaultACMEEMail: 'ssl-admin@example.com',
    ACMERecursiveNameservers: 'default',
    DefaultCertificateKey: key1,
    AutoSelectIPCertificate: false,
    CertificateCheckTime: { Hour: '7', Minute: '8', Second: '9' },
    RenewalThresholdDays: 45,
    ShortlivedRenewalThresholdHours: 48,
    ShortlivedCheckTimesPerDay: 6,
  }});
  check('PUT setting ret0', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/ssl/setting', { token });
  const set1 = r.json || {};
  check('setting updated values persisted in memory', set1.defaultCertificateKey === key1 && set1.autoSelectIPCertificate === false &&
    set1.defaultACMEEMail === 'ssl-admin@example.com' && set1.acmeRecursiveNameservers === 'default' &&
    set1.certificateCheckTime?.Hour === 7 && set1.certificateCheckTime?.Minute === 8 && set1.certificateCheckTime?.Second === 9 &&
    set1.renewalThresholdDays === 45 && set1.shortlivedRenewalThresholdHours === 48 && set1.shortlivedCheckTimesPerDay === 6,
    JSON.stringify(set1).slice(0, 500));

  // 7. persistence across restart
  check('lucky_ssl.lkcf written', fs.existsSync(path.join(dataDir, 'lucky_ssl.lkcf')));
  await stop();
  await start();
  token = await login();
  r = await api('GET', '/api/ssl', { token });
  const persistedKeys = (r.json?.list || []).map(x => x.Key);
  check('certificates persisted across restart', persistedKeys.includes(key1) && persistedKeys.includes(pathKey) && persistedKeys.includes(key2) &&
    persistedKeys.indexOf(key2) < persistedKeys.indexOf(key1), persistedKeys.join(','));
  r = await api('GET', '/api/ssl/setting', { token });
  check('settings persisted across restart', r.json?.defaultCertificateKey === key1 && r.json?.autoSelectIPCertificate === false &&
    r.json?.defaultACMEEMail === 'ssl-admin@example.com' && r.json?.acmeRecursiveNameservers === 'default' &&
    r.json?.certificateCheckTime?.Hour === 7 && r.json?.renewalThresholdDays === 45 &&
    r.json?.shortlivedCheckTimesPerDay === 6, JSON.stringify(r.json).slice(0, 420));
  const persistedRev = r.json?.syncClientRevision;
  check('revision persisted/stable across restart', typeof persistedRev === 'string' && /^[0-9a-f]{64}$/.test(persistedRev));

  // 8. delete + default key cleanup + empty list
  for (const k of [key1, pathKey, key2]) {
    r = await api('DELETE', `/api/ssl?key=${k}`, { token });
    check(`DELETE ${k} ret0`, r.json?.ret === 0, r.text);
  }
  r = await api('DELETE', '/api/ssl?key=missing', { token });
  check('DELETE unknown key -> ret2', r.json?.ret === 2 && r.json?.msg === 'ItemNotFoundForKey missing', r.text);
  r = await api('GET', '/api/ssl', { token });
  check('empty list after deleting all certs', r.json?.ret === 0 && r.json?.list === null, r.text);
  r = await api('GET', '/api/ssl/setting', { token });
  check('deleting default cert clears defaultCertificateKey', r.json?.defaultCertificateKey === '' && r.json?.certificateOptions?.length === 0);

  // 9. official frontend route reachable
  r = await fetch(BASE + '/');
  check('official frontend served', r.status === 200 && (await r.text()).includes('<div id="app">'));
} catch (e) {
  failed++; failures.push('FATAL ' + (e?.stack || e));
  console.error('FATAL', e);
} finally {
  await stop();
  try { fs.rmSync(tmpRoot, { recursive: true, force: true }); } catch {}
}
console.log(`\nRESTORED-GO SSL E2E RESULT: ${passed} passed, ${failed} failed`);
if (failed > 0) { console.log('Failures:\n' + failures.join('\n')); process.exit(1); }
process.exit(0);
