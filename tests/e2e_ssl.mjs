// Dedicated T2 SSL / ACME end-to-end tests for lucky-rs.
// Covers restored-go SSL scenarios, official API shapes, real TLS/SNI/hot reload,
// a realistic local ACME HTTP-01 CA (JWS verified, CSR signed by OpenSSL),
// restart persistence/LKCF, auth/RSA challenge login and validation failures.
import { spawn, execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const BIN = process.env.LUCKY_BIN || path.join(ROOT, 'target/release/lucky-rs');
const WEB = path.join(ROOT, 'web');
const HTTP_PORT = Number(process.env.LUCKY_E2E_SSL_HTTP_PORT || 19301);
const HTTPS_PORT = Number(process.env.LUCKY_E2E_SSL_HTTPS_PORT || 19302);
const BASE = `http://127.0.0.1:${HTTP_PORT}`;
const PASSWORD = 'e2e-ssl-pass-123';
const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'lucky-rs-ssl-e2e-'));
const dataDir = path.join(tmpRoot, 'data');
const mapDir = path.join(tmpRoot, 'mapped');
const certDir = path.join(tmpRoot, 'certs');

let proc = null;
let serverLog = '';
let passed = 0;
let failed = 0;
const failures = [];
function check(name, cond, extra = '') {
  if (cond) {
    passed++;
    console.log(`  ok  ${name}`);
  } else {
    failed++;
    failures.push(`${name}${extra ? ': ' + extra : ''}`);
    console.log(`FAIL  ${name}${extra ? ': ' + extra : ''}`);
  }
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function poll(fn, timeout = 10000, interval = 100) {
  const end = Date.now() + timeout;
  let last;
  while (Date.now() < end) {
    try {
      last = await fn();
      if (last) return last;
    } catch {}
    await sleep(interval);
  }
  return last;
}

function startServer() {
  const waitMs = 45000;
  proc = spawn(BIN, [], {
    cwd: ROOT,
    env: {
      ...process.env,
      LUCKY_LISTEN: `127.0.0.1:${HTTP_PORT}`,
      LUCKY_TLS: '0',
      LUCKY_DATA_DIR: dataDir,
      LUCKY_WEB_DIR: WEB,
      LUCKY_ADMIN_PASSWORD: PASSWORD,
      RUST_LOG: 'warn',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  proc.stdout.on('data', (d) => (serverLog += d.toString()));
  proc.stderr.on('data', (d) => (serverLog += d.toString()));
  return waitMs;
}
async function waitServer(timeout) {
  const end = Date.now() + timeout;
  while (Date.now() < end) {
    try {
      const r = await fetch(BASE + '/LoginPageConfig');
      if (r.ok) return true;
    } catch {}
    await sleep(100);
  }
  return false;
}
async function stopServer() {
  if (!proc) return;
  const p = proc;
  proc = null;
  const exited = new Promise((resolve) => {
    if (p.exitCode !== null || p.signalCode) return resolve();
    p.once('exit', resolve);
    setTimeout(resolve, 1500);
  });
  try {
    p.kill('SIGKILL');
  } catch {}
  await exited;
}

async function api(method, p, { token, body, headers = {}, raw = false } = {}) {
  const h = { ...headers };
  if (token) h['Lucky-Admin-Token'] = token;
  let payload;
  if (body !== undefined) {
    h['Content-Type'] = 'application/json';
    payload = JSON.stringify(body);
  }
  const r = await fetch(BASE + p, { method, headers: h, body: payload });
  const buf = Buffer.from(await r.arrayBuffer());
  if (raw) return { status: r.status, headers: r.headers, buf };
  const text = buf.toString('utf8');
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {}
  return { status: r.status, text, json, headers: r.headers };
}
async function login() {
  const session = crypto.randomBytes(32).toString('hex');
  const cr = await fetch(BASE + '/api/login/challenge', { headers: { 'Lucky-Login-Session': session } });
  const c = await cr.json();
  if (!c.publicKey) throw new Error('challenge failed: ' + JSON.stringify(c));
  const payload = JSON.stringify({
    account: 'lucky',
    password: PASSWORD,
    challengeId: c.challengeId,
    nonce: c.nonce,
    twoFA: '',
  });
  const cipher = crypto
    .publicEncrypt({ key: c.publicKey, padding: crypto.constants.RSA_PKCS1_PADDING }, Buffer.from(payload))
    .toString('base64');
  const lr = await fetch(BASE + '/api/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'Lucky-Login-Session': session },
    body: JSON.stringify({ challengeId: c.challengeId, cipherText: cipher }),
  });
  const lj = await lr.json();
  if (lj.ret !== 0 || !lj.token) throw new Error('login failed: ' + JSON.stringify(lj));
  return lj.token;
}

function genCert(name, cn, sans) {
  fs.mkdirSync(certDir, { recursive: true });
  const key = path.join(certDir, name + '.key.pem');
  const cert = path.join(certDir, name + '.cert.pem');
  const args = ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', key, '-out', cert, '-days', '45', '-subj', `/CN=${cn}`];
  if (sans?.length) args.push('-addext', `subjectAltName=${sans.join(',')}`);
  execFileSync('openssl', args, { stdio: 'ignore' });
  return {
    certPem: fs.readFileSync(cert),
    keyPem: fs.readFileSync(key),
    certPath: cert,
    keyPath: key,
    certB64: fs.readFileSync(cert).toString('base64'),
    keyB64: fs.readFileSync(key).toString('base64'),
  };
}

function peerCert(servername) {
  return new Promise((resolve, reject) => {
    const rq = https.get(
      {
        host: '127.0.0.1',
        port: HTTPS_PORT,
        path: '/',
        servername,
        rejectUnauthorized: false,
        agent: false,
      },
      (res) => {
        const cert = res.socket.getPeerCertificate();
        let body = '';
        res.on('data', (d) => (body += d));
        res.on('end', () => {
          resolve({
            status: res.statusCode,
            body,
            cn: cert?.subject?.CN,
            issuerCn: cert?.issuer?.CN,
            serial: cert?.serialNumber,
            raw: cert?.raw ? Buffer.from(cert.raw) : null,
          });
        });
      },
    );
    rq.setTimeout(5000, () => rq.destroy(new Error('tls timeout')));
    rq.on('error', reject);
  });
}

// ---------------- Local ACME HTTP-01 mock CA ----------------
const mockAcme = {
  server: null,
  base: '',
  nonces: new Set(),
  accounts: new Map(), // kid -> { jwk, thumb }
  accountCalls: 0,
  orderCalls: 0,
  challengeTriggers: [],
  certs: new Map(),
  nextAccount: 1,
  nextOrder: 1,
  nextAuthz: 1,
  nextChallenge: 1,
  nextCert: 1,
  orders: new Map(),
  authzs: new Map(),
  challenges: new Map(),
  slowDomains: new Set(['slow.test']),
  slowDelayMs: 8000,
  errors: [],
  ca: {},
};
const b64url = (buf) => Buffer.from(buf).toString('base64url');
const newAcmeNonce = () => {
  const n = crypto.randomBytes(16).toString('base64url');
  mockAcme.nonces.add(n);
  return n;
};
function acmeJson(res, status, body, extraHeaders = {}) {
  const nonce = newAcmeNonce();
  res.writeHead(status, {
    'content-type': 'application/json',
    'replay-nonce': nonce,
    ...extraHeaders,
  });
  res.end(body === undefined ? '' : JSON.stringify(body));
}
function parseAcmeJws(req, raw, urlPath) {
  let jws;
  try {
    jws = JSON.parse(raw);
  } catch {
    throw new Error('invalid jws json');
  }
  const prot = JSON.parse(Buffer.from(jws.protected, 'base64url').toString());
  const payloadRaw = jws.payload ? Buffer.from(jws.payload, 'base64url').toString() : '';
  const payload = payloadRaw ? JSON.parse(payloadRaw) : null;
  const fullUrl = mockAcme.base + urlPath;
  if (prot.url !== fullUrl) throw new Error(`jws url mismatch ${prot.url} != ${fullUrl}`);
  if (!mockAcme.nonces.has(prot.nonce)) throw new Error('unknown nonce');
  mockAcme.nonces.delete(prot.nonce);
  if (prot.alg !== 'ES256') throw new Error('unsupported acme alg ' + prot.alg);
  let jwk = prot.jwk;
  let kid = prot.kid;
  if (!jwk) {
    const acc = mockAcme.accounts.get(kid);
    if (!acc) throw new Error('unknown account kid ' + kid);
    jwk = acc.jwk;
  }
  const pub = crypto.createPublicKey({ key: jwk, format: 'jwk' });
  const sig = Buffer.from(jws.signature, 'base64url');
  const ok = crypto.verify(
    'sha256',
    Buffer.from(`${jws.protected}.${jws.payload}`),
    { key: pub, dsaEncoding: 'ieee-p1363' },
    sig,
  );
  if (!ok) throw new Error('invalid jws signature');
  const thumb = b64url(
    crypto
      .createHash('sha256')
      .update(JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y }))
      .digest(),
  );
  return { prot, payload, kid, jwk, thumb };
}
function acmeOrderJson(order) {
  return {
    status: order.status,
    expires: new Date(Date.now() + 3600_000).toISOString(),
    identifiers: order.identifiers,
    authorizations: order.authorizations,
    finalize: order.finalize,
    ...(order.certificate ? { certificate: order.certificate } : {}),
  };
}
function acmeAuthzJson(authz) {
  return {
    status: authz.status,
    expires: new Date(Date.now() + 3600_000).toISOString(),
    identifier: authz.identifier,
    challenges: authz.challengeIds.map((id) => {
      const ch = mockAcme.challenges.get(id);
      return {
        type: ch.type,
        url: ch.url,
        token: ch.token,
        status: ch.status,
        ...(ch.error ? { error: ch.error } : {}),
      };
    }),
  };
}
function httpGetChallenge(port, urlPath, host) {
  return new Promise((resolve) => {
    const req = http.request({ host: '127.0.0.1', port, path: urlPath, method: 'GET', headers: { Host: host } }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode, body: Buffer.concat(chunks).toString() }));
    });
    req.on('error', (e) => resolve({ status: 0, body: String(e) }));
    req.setTimeout(4000, () => req.destroy(new Error('timeout')));
    req.end();
  });
}
function verifyChallenge(authz, challenge) {
  const delay = mockAcme.slowDomains.has(authz.identifier.value) ? mockAcme.slowDelayMs : 120;
  mockAcme.challengeTriggers.push({ domain: authz.identifier.value, token: challenge.token, at: Date.now() });
  setTimeout(async () => {
    const acc = [...mockAcme.accounts.values()].find((a) => a.thumb === challenge.thumb);
    const expected = `${challenge.token}.${challenge.thumb}`;
    const got = await httpGetChallenge(HTTP_PORT, `/.well-known/acme-challenge/${challenge.token}`, authz.identifier.value);
    if (got.status === 200 && got.body.trim() === expected) {
      challenge.status = 'valid';
      authz.status = 'valid';
    } else {
      challenge.status = 'invalid';
      challenge.error = {
        type: 'urn:ietf:params:acme:error:unauthorized',
        detail: `HTTP-01 challenge failed: status=${got.status} body=${got.body.slice(0, 80)} expected=${expected.slice(0, 24)}...`,
      };
      authz.status = 'invalid';
    }
    void acc;
  }, delay);
}
async function issueMockCertificate(order, csrDer) {
  const csrPath = path.join(tmpRoot, `acme-${order.id}.csr.der`);
  const leafPath = path.join(tmpRoot, `acme-${order.id}.leaf.pem`);
  const extPath = path.join(tmpRoot, `acme-${order.id}.ext.cnf`);
  fs.writeFileSync(csrPath, csrDer);
  execFileSync('openssl', ['req', '-inform', 'DER', '-in', csrPath, '-verify', '-noout'], { stdio: 'pipe' });
  const sans = order.identifiers
    .map((id) => (/^[0-9a-fA-F:.]+$/.test(id.value) ? `IP:${id.value}` : `DNS:${id.value}`))
    .join(',');
  fs.writeFileSync(
    extPath,
    `basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=${sans}\n`,
  );
  const serialByte0 = 0x40 | Math.floor(Math.random() * 0x3f);
  const serial = Buffer.concat([Buffer.from([serialByte0]), crypto.randomBytes(15)]).toString('hex');
  execFileSync(
    'openssl',
    [
      'x509',
      '-req',
      '-inform',
      'DER',
      '-in',
      csrPath,
      '-CA',
      mockAcme.ca.certPath,
      '-CAkey',
      mockAcme.ca.keyPath,
      '-set_serial',
      `0x${serial}`,
      '-days',
      '60',
      '-sha256',
      '-extfile',
      extPath,
      '-out',
      leafPath,
    ],
    { stdio: 'pipe' },
  );
  const leafPem = fs.readFileSync(leafPath);
  const caPem = fs.readFileSync(mockAcme.ca.certPath);
  return Buffer.concat([leafPem, caPem]);
}
async function startMockAcme() {
  fs.mkdirSync(certDir, { recursive: true });
  const caKey = path.join(certDir, 'mock-ca.key');
  const caCert = path.join(certDir, 'mock-ca.crt');
  execFileSync(
    'openssl',
    [
      'req',
      '-x509',
      '-newkey',
      'rsa:2048',
      '-nodes',
      '-keyout',
      caKey,
      '-out',
      caCert,
      '-days',
      '3650',
      '-subj',
      '/CN=Mock ACME Root CA',
      '-addext',
      'basicConstraints=critical,CA:TRUE',
      '-addext',
      'keyUsage=critical,keyCertSign,cRLSign',
    ],
    { stdio: 'ignore' },
  );
  mockAcme.ca = { keyPath: caKey, certPath: caCert };
  mockAcme.server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', async () => {
      const raw = Buffer.concat(chunks).toString();
      const url = new URL(req.url, mockAcme.base);
      try {
        if (req.method === 'GET' && url.pathname === '/directory') {
          acmeJson(res, 200, {
            newNonce: mockAcme.base + '/new-nonce',
            newAccount: mockAcme.base + '/new-account',
            newOrder: mockAcme.base + '/new-order',
            revokeCert: mockAcme.base + '/revoke-cert',
            keyChange: mockAcme.base + '/key-change',
            meta: { termsOfService: mockAcme.base + '/tos' },
          });
          return;
        }
        if ((req.method === 'HEAD' || req.method === 'GET') && url.pathname === '/new-nonce') {
          res.writeHead(200, { 'replay-nonce': newAcmeNonce() });
          res.end();
          return;
        }
        if (req.method !== 'POST') {
          acmeJson(res, 404, { type: 'urn:ietf:params:acme:error:malformed', detail: 'not found' });
          return;
        }
        const jws = parseAcmeJws(req, raw, req.url);
        if (url.pathname === '/new-account') {
          mockAcme.accountCalls++;
          let kid = jws.kid;
          if (!kid) {
            kid = `${mockAcme.base}/acct/${mockAcme.nextAccount++}`;
            mockAcme.accounts.set(kid, { jwk: jws.jwk, thumb: jws.thumb, contact: jws.payload?.contact || [] });
          }
          acmeJson(
            res,
            201,
            { status: 'valid', contact: jws.payload?.contact || [], orders: `${kid}/orders` },
            { location: kid },
          );
          return;
        }
        if (url.pathname === '/new-order') {
          mockAcme.orderCalls++;
          const id = mockAcme.nextOrder++;
          const domains = (jws.payload?.identifiers || []).map((x) => x.value);
          const ids = [];
          const authzUrls = [];
          for (const d of domains) {
            const aid = mockAcme.nextAuthz++;
            const cid = mockAcme.nextChallenge++;
            const token = crypto.randomBytes(24).toString('base64url');
            const authzUrl = `${mockAcme.base}/authz/${aid}`;
            const chUrl = `${mockAcme.base}/challenge/${cid}`;
            const ch = { id: cid, type: 'http-01', url: chUrl, token, status: 'pending', thumb: jws.thumb, authzId: aid };
            mockAcme.challenges.set(cid, ch);
            mockAcme.authzs.set(aid, {
              id: aid,
              url: authzUrl,
              status: 'pending',
              identifier: { type: 'dns', value: d },
              challengeIds: [cid],
            });
            ids.push(aid);
            authzUrls.push(authzUrl);
          }
          const order = {
            id,
            status: 'pending',
            identifiers: jws.payload?.identifiers || [],
            authorizations: authzUrls,
            authzIds: ids,
            finalize: `${mockAcme.base}/finalize/${id}`,
            certificate: null,
          };
          mockAcme.orders.set(id, order);
          acmeJson(res, 201, acmeOrderJson(order), { location: `${mockAcme.base}/order/${id}` });
          return;
        }
        if (url.pathname.startsWith('/order/')) {
          const id = Number(url.pathname.slice('/order/'.length));
          const order = mockAcme.orders.get(id);
          if (!order) return acmeJson(res, 404, { type: 'urn:ietf:params:acme:error:malformed', detail: 'no order' });
          acmeJson(res, 200, acmeOrderJson(order));
          return;
        }
        if (url.pathname.startsWith('/authz/')) {
          const id = Number(url.pathname.slice('/authz/'.length));
          const authz = mockAcme.authzs.get(id);
          if (!authz) return acmeJson(res, 404, { type: 'urn:ietf:params:acme:error:malformed', detail: 'no authz' });
          acmeJson(res, 200, acmeAuthzJson(authz));
          return;
        }
        if (url.pathname.startsWith('/challenge/')) {
          const id = Number(url.pathname.slice('/challenge/'.length));
          const ch = mockAcme.challenges.get(id);
          if (!ch) return acmeJson(res, 404, { type: 'urn:ietf:params:acme:error:malformed', detail: 'no challenge' });
          const authz = mockAcme.authzs.get(ch.authzId);
          if (ch.status === 'pending') {
            ch.status = 'processing';
            verifyChallenge(authz, ch);
          }
          acmeJson(res, 200, {
            type: ch.type,
            url: ch.url,
            token: ch.token,
            status: ch.status,
            ...(ch.error ? { error: ch.error } : {}),
          });
          return;
        }
        if (url.pathname.startsWith('/finalize/')) {
          const id = Number(url.pathname.slice('/finalize/'.length));
          const order = mockAcme.orders.get(id);
          if (!order) return acmeJson(res, 404, { type: 'urn:ietf:params:acme:error:malformed', detail: 'no order' });
          const authzs = order.authzIds.map((aid) => mockAcme.authzs.get(aid));
          if (authzs.some((a) => !a || a.status !== 'valid')) {
            return acmeJson(res, 400, { type: 'urn:ietf:params:acme:error:orderNotReady', detail: 'authorization not valid' });
          }
          const csrDer = Buffer.from(jws.payload?.csr || '', 'base64url');
          try {
            const chain = await issueMockCertificate(order, csrDer);
            const cid = mockAcme.nextCert++;
            mockAcme.certs.set(cid, chain);
            order.status = 'valid';
            order.certificate = `${mockAcme.base}/cert/${cid}`;
            acmeJson(res, 200, acmeOrderJson(order));
          } catch (e) {
            mockAcme.errors.push('issuance: ' + (e?.message || e));
            order.status = 'invalid';
            acmeJson(res, 400, { type: 'urn:ietf:params:acme:error:badCSR', detail: String(e?.message || e) });
          }
          return;
        }
        if (url.pathname.startsWith('/cert/')) {
          const id = Number(url.pathname.slice('/cert/'.length));
          const chain = mockAcme.certs.get(id);
          if (!chain) return acmeJson(res, 404, { type: 'urn:ietf:params:acme:error:malformed', detail: 'no cert' });
          const nonce = newAcmeNonce();
          res.writeHead(200, { 'content-type': 'application/pem-certificate-chain', 'replay-nonce': nonce });
          res.end(chain);
          return;
        }
        acmeJson(res, 404, { type: 'urn:ietf:params:acme:error:malformed', detail: 'unknown endpoint ' + url.pathname });
      } catch (e) {
        mockAcme.errors.push(String(e?.message || e));
        acmeJson(res, 400, { type: 'urn:ietf:params:acme:error:malformed', detail: String(e?.message || e) });
      }
    });
  });
  await new Promise((resolve) => mockAcme.server.listen(0, '127.0.0.1', resolve));
  mockAcme.base = `http://127.0.0.1:${mockAcme.server.address().port}`;
}

function zipContainsName(buf, name) {
  return buf.includes(Buffer.from(name));
}

const c1 = genCert('c1', 'one.test', ['DNS:one.test', 'DNS:www.one.test']);
const c2 = genCert('c2', 'two.test', ['DNS:two.test', 'IP:192.0.2.20']);
const x1 = new crypto.X509Certificate(c1.certPem);
const x2 = new crypto.X509Certificate(c2.certPem);
const expectedDomains1 = ['one.test', 'www.one.test'];
const expectedDomains2 = ['two.test', '192.0.2.20'];

let token;
const keys = {};
const baseBody = {
  Key: '',
  MappingToPath: false,
  MappingPath: '',
  MappingChangeScript: '',
  Enable: true,
  Remark: 'Probe cert',
  CertBase64: c1.certB64,
  KeyBase64: c1.keyB64,
  IssuerCertificate: '',
  AddFrom: 'file',
  ExtParams: {},
  AllSyncClient: false,
  SyncClientList: [],
};

try {
  await startMockAcme();
  let wait = startServer();
  check('ssl e2e server starts', await waitServer(wait), serverLog.slice(-500));

  // ---------------- 1. auth / RSA challenge / baseline shapes ----------------
  check('challenge without Lucky-Login-Session rejected', (await api('GET', '/api/login/challenge')).json?.ret === 1);
  check('challenge with malformed session rejected', (await api('GET', '/api/login/challenge', { headers: { 'Lucky-Login-Session': 'abc' } })).json?.ret === 1);
  {
    const session = crypto.randomBytes(32).toString('hex');
    const cr = await fetch(BASE + '/api/login/challenge', { headers: { 'Lucky-Login-Session': session } });
    const c = await cr.json();
    check('challenge valid session returns RSA public key', cr.status === 200 && c.ret === 0 && /BEGIN PUBLIC KEY/.test(c.publicKey || ''));
    const wrong = JSON.stringify({ account: 'lucky', password: 'wrong-password', challengeId: c.challengeId, nonce: c.nonce, twoFA: '' });
    const ct = crypto.publicEncrypt({ key: c.publicKey, padding: crypto.constants.RSA_PKCS1_PADDING }, Buffer.from(wrong)).toString('base64');
    const bad = await fetch(BASE + '/api/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Lucky-Login-Session': session },
      body: JSON.stringify({ challengeId: c.challengeId, cipherText: ct }),
    });
    check('login rejects wrong password', (await bad.json()).ret !== 0);
    const noSess = await fetch(BASE + '/api/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ challengeId: c.challengeId, cipherText: ct }),
    });
    check('login requires Lucky-Login-Session', (await noSess.json()).ret !== 0);
  }
  token = await login();
  check('RSA challenge login returns token', typeof token === 'string' && token.length >= 16);

  let r = await api('GET', '/api/ssl');
  check('GET /api/ssl requires admin token', r.json?.ret === -1, r.text);
  r = await api('GET', '/api/ssl', { token });
  check('empty SSL list shape', r.status === 200 && r.json?.ret === 0 && r.json?.list === null, r.text);
  r = await api('GET', '/api/ssl/setting', { token });
  const set0 = r.json || {};
  const initialRevision = set0.syncClientRevision;
  check('settings baseline ret/shape', r.json?.ret === 0 && set0.defaultCertificateKey === '' && set0.autoSelectIPCertificate === true);
  check('settings baseline certificateOptions empty', Array.isArray(set0.certificateOptions) && set0.certificateOptions.length === 0);
  check('settings baseline sync clients null/supported', set0.syncClientList === null && set0.syncClientEnableSupported === true);
  check('settings baseline revision is fresh SHA256', initialRevision === '09e4859d8770d86d7c298e3fbcaf290176d7cf3765440b46af2982367971067e', initialRevision);
  check('settings baseline global private key EC PEM', /^-----BEGIN EC PRIVATE KEY-----/.test(set0.globalPrivateKey || ''));
  check('settings baseline ACME defaults', set0.defaultACMEEMail === 'nyrwqcbo@acme.lucky666.cn' &&
    set0.acmeRecursiveNameservers === 'doh@doh.pub\ndefault\ndoh@223.5.5.5\ndoh@1.1.1.1' &&
    set0.defaultACMERecursiveNameservers === set0.acmeRecursiveNameservers);
  check('settings baseline certificate check time', set0.certificateCheckTime?.Hour === 5 && set0.certificateCheckTime?.Minute === 6 && set0.certificateCheckTime?.Second === 6);
  check('settings baseline renewal thresholds', set0.renewalThresholdDays === 30 && set0.shortlivedRenewalThresholdHours === 24 && set0.shortlivedCheckTimesPerDay === 4);
  r = await api('GET', '/api/ssl/syncclients', { token });
  check('syncclients empty shape', r.json?.ret === 0 && r.json?.list === null && r.json?.syncClientRevision === initialRevision, r.text);
  r = await api('GET', '/api/ssl/credential-sources', { token });
  check('credential-sources empty array', r.json?.ret === 0 && Array.isArray(r.json?.data) && r.json.data.length === 0, r.text);
  r = await api('GET', '/api/ssl/platform/capabilities', { token });
  check('platform capabilities unsupported shape', r.json?.ret === 0 && r.json?.supported === false &&
    r.json?.capabilities?.supported === false && r.json?.capabilities?.canList === false && r.json?.capabilities?.canReloadServices === false, r.text);
  r = await api('GET', '/api/ssl/platform/certificates', { token });
  check('platform certificates unsupported shape', r.json?.ret === 0 && r.json?.supported === false && r.json?.certificates === null &&
    r.json?.capabilities?.supported === false, r.text);
  r = await api('GET', '/api/ssl/ip-source/capabilities', { token });
  check('ip-source capabilities shape', r.json?.ret === 0 && r.json?.data?.supported === true && r.json?.data?.maxAddresses === 1, r.text);
  r = await api('POST', '/api/ssl/ip-source/preview', { token, body: { family: 4, type: 'url' } });
  check('ip-source preview ret0 shape', r.json?.ret === 0 && Array.isArray(r.json?.addresses) && r.json?.preview === '', r.text);
  r = await api('GET', '/api/ssl/logs?page=1&pageSize=10', { token });
  check('empty logs shape', r.json?.ret === 0 && r.json?.logs === null && r.json?.page === 1 && r.json?.pageSize === 10 && r.json?.total === 0, r.text);
  r = await api('GET', '/api/ssl/lastlogs?key=nope', { token });
  check('lastlogs empty shape', r.json?.ret === 0 && r.json?.lastLogs === null, r.text);
  r = await api('GET', '/api/ssl/client-auth', { token });
  check('client-auth root ret2', r.json?.ret === 2 && r.json?.msg === 'ItemNotFoundForKey client-auth', r.text);
  r = await api('GET', '/api/ssl/client-auth/directory', { token });
  check('client-auth directory shape', r.json?.ret === 0 && r.json?.directory?.default?.mode === 'off' &&
    Array.isArray(r.json?.directory?.domains) && Array.isArray(r.json?.directory?.cas) && Array.isArray(r.json?.directory?.devices), r.text);
  r = await api('GET', '/api/ssl/nope', { token });
  check('GET unknown cert key ret2', r.status === 200 && r.json?.ret === 2 && r.json?.msg === 'ItemNotFoundForKey nope', r.text);

  // ---------------- 2. validation failures ----------------
  r = await api('POST', '/api/ssl', { token, body: { ...baseBody, CertBase64: 'not-base64!!!' } });
  check('invalid CertBase64 rejected', r.json?.ret === 1 && /DecodeError/.test(r.json?.msg || ''), r.text);
  r = await api('POST', '/api/ssl', { token, body: { ...baseBody, KeyBase64: c2.keyB64 } });
  check('mismatched cert/key rejected', r.json?.ret === 1 && r.json?.msg === 'CertificateAndKeyMismatch', r.text);
  r = await api('POST', '/api/ssl', { token, body: { ...baseBody, CertBase64: '', KeyBase64: '' } });
  check('empty file certificate rejected', r.json?.ret === 1 && r.json?.msg === 'CertBase64CannotBeEmpty', r.text);
  r = await api('POST', '/api/ssl', { token, body: { ...baseBody, AddFrom: 'bogus' } });
  check('unsupported AddFrom rejected', r.json?.ret === 1 && /UnsupportedAddFrom/.test(r.json?.msg || ''), r.text);
  r = await api('PUT', '/api/ssl', { token, body: { ...baseBody, Key: 'missing', Remark: 'x' } });
  check('PUT unknown cert key ret2', r.json?.ret === 2 && r.json?.msg === 'ItemNotFoundForKey missing', r.text);

  // ---------------- 3. file certificate CRUD / mapping / CertsInfo / download ----------------
  r = await api('POST', '/api/ssl', { token, body: { ...baseBody, MappingToPath: true, MappingPath: mapDir } });
  keys.file1 = r.json?.key;
  check('POST file certificate returns 16-char key', r.status === 200 && r.json?.ret === 0 && /^[A-Za-z0-9]{16}$/.test(keys.file1 || ''), r.text);
  check('mapping path wrote crt/key', fs.existsSync(path.join(mapDir, 'one.test.crt')) &&
    fs.existsSync(path.join(mapDir, 'one.test.key')) &&
    fs.readFileSync(path.join(mapDir, 'one.test.crt')).equals(c1.certPem) &&
    fs.readFileSync(path.join(mapDir, 'one.test.key')).equals(c1.keyPem));
  r = await api('GET', '/api/ssl', { token });
  let item = r.json?.list?.[0];
  const ci = item?.CertsInfo || {};
  check('list item core fields', r.json?.list?.length === 1 && item?.Key === keys.file1 && item?.Remark === 'Probe cert' &&
    item?.Enable === true && item?.AddFrom === 'file' && item?.ACMEErrMsg === '' && item?.ACMEing === false &&
    item?.ACMECancelingProcess === false && item?.SyncInfo === null && item?.MappingToPath === true, JSON.stringify(item).slice(0, 420));
  check('list item timestamps', typeof item?.AddTime === 'string' && item.AddTime.length === 19 &&
    typeof item?.UpdateTime === 'string' && item.UpdateTime.length === 19);
  check('CertsInfo domains and SANs', JSON.stringify(ci.Domains) === JSON.stringify(expectedDomains1) &&
    JSON.stringify(ci.SANs) === JSON.stringify(expectedDomains1) && ci.SAN === expectedDomains1.join(','), JSON.stringify(ci));
  check('CertsInfo MD5/SHA1/SHA256', ci.MD5 === crypto.createHash('md5').update(x1.raw).digest('hex') &&
    ci.SHA1 === crypto.createHash('sha1').update(x1.raw).digest('hex') &&
    ci.SHA256 === crypto.createHash('sha256').update(x1.raw).digest('hex'), JSON.stringify(ci));
  check('CertsInfo serial number', ci.SerialNumber === BigInt('0x' + x1.serialNumber.replace(/:/g, '')).toString(16), JSON.stringify({ got: ci.SerialNumber, want: x1.serialNumber }));
  const fmt = (d) => d.toISOString().replace('T', ' ').slice(0, 19);
  check('CertsInfo validity UTC times', ci.NotBeforeTime === fmt(new Date(x1.validFrom)) && ci.NotAfterTime === fmt(new Date(x1.validTo)), `${ci.NotBeforeTime}/${ci.NotAfterTime}`);
  check('list omits private material', !('CertBase64' in item) && !('KeyBase64' in item));
  r = await api('GET', '/api/ssl/' + keys.file1, { token });
  const infoKeys = Object.keys(r.json?.info || {});
  check('GET certificate info material', r.json?.ret === 0 && r.json?.info?.Key === keys.file1 &&
    r.json?.info?.CertBase64 === c1.certB64 && r.json?.info?.KeyBase64 === c1.keyB64 && r.json?.info?.Remark === 'Probe cert', r.text.slice(0, 300));
  check('GET certificate info official key set', ['Key', 'Enable', 'AddFrom', 'ExtParams', 'Remark', 'CertBase64', 'KeyBase64',
    'IssuerCertificate', 'MappingToPath', 'MappingPath', 'MappingChangeScript', 'AddTime', 'UpdateTime', 'AcmeErrorMsg',
    'SyncClientList', 'AllSyncClient'].every((k) => infoKeys.includes(k)), infoKeys.join(','));
  r = await api('GET', '/api/ssl/setting', { token });
  check('certificateOptions reflects created cert', r.json?.certificateOptions?.length === 1 &&
    r.json.certificateOptions[0].key === keys.file1 && r.json.certificateOptions[0].remark === 'Probe cert' &&
    JSON.stringify(r.json.certificateOptions[0].domains) === JSON.stringify(expectedDomains1) &&
    r.json.certificateOptions[0].available === true, JSON.stringify(r.json?.certificateOptions));
  check('syncClientRevision changes after cert create', r.json?.syncClientRevision !== initialRevision && /^[0-9a-f]{64}$/.test(r.json?.syncClientRevision || ''));

  r = await api('PUT', `/api/ssl/${keys.file1}?enable=false`, { token });
  check('toggle certificate disable ret0', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/ssl', { token });
  check('list reflects disabled certificate', r.json?.list?.[0]?.Enable === false);
  r = await api('PUT', `/api/ssl/${keys.file1}?enable=true`, { token });
  check('toggle certificate enable ret0', r.json?.ret === 0, r.text);
  r = await api('PUT', '/api/ssl', { token, body: { ...baseBody, Key: keys.file1, Remark: 'Probe updated', Enable: false, MappingToPath: false } });
  check('PUT update certificate response shape', r.json?.ret === 0 && 'deployment' in (r.json || {}) && r.json.deployment === null, r.text);
  r = await api('GET', '/api/ssl/' + keys.file1, { token });
  check('update changed remark/enable and kept material', r.json?.info?.Remark === 'Probe updated' && r.json?.info?.Enable === false &&
    r.json?.info?.CertBase64 === c1.certB64 && r.json?.info?.KeyBase64 === c1.keyB64, r.text.slice(0, 300));
  r = await api('GET', '/api/ssl/download?key=' + keys.file1, { token, raw: true });
  check('download returns application/zip', r.status === 200 && (r.headers.get('content-type') || '').includes('application/zip') &&
    (r.headers.get('content-disposition') || '').includes('one.test.zip'), `${r.status} ${r.headers.get('content-type')} ${r.headers.get('content-disposition')}`);
  check('zip contains crt/pem/key entries and content', r.buf.subarray(0, 4).equals(Buffer.from([0x50, 0x4b, 0x03, 0x04])) &&
    zipContainsName(r.buf, 'one.test.crt') && zipContainsName(r.buf, 'one.test.pem') && zipContainsName(r.buf, 'one.test.key') &&
    r.buf.includes(c1.certPem) && r.buf.includes(c1.keyPem), `len=${r.buf.length}`);
  r = await api('GET', '/api/ssl/download?key=missing', { token });
  check('download unknown key returns ret2 JSON', r.json?.ret === 2 && r.json?.msg === 'ItemNotFoundForKey missing', r.text);
  r = await api('POST', `/api/ssl/${keys.file1}/ip-check`, { token });
  check('ip-check non-dynamic -> DynamicIPUnavailable', r.json?.ret === 1 && r.json?.msg === 'DynamicIPUnavailable', r.text);
  r = await api('DELETE', `/api/ssl/${keys.file1}/acmecancel`, { token });
  check('acmecancel existing file cert ret0', r.json?.ret === 0, r.text);
  r = await api('PUT', `/api/ssl/flush?key=${keys.file1}`, { token });
  check('flush file cert -> UnsupportedRefreshType', r.json?.ret === 1 && r.json?.msg === 'UnsupportedRefreshType file', r.text);
  r = await api('GET', `/api/ssl/logs?key=${keys.file1}&page=1&pageSize=10`, { token });
  check('file cert logs remain empty', r.json?.ret === 0 && r.json?.logs === null && r.json?.total === 0, r.text);
  r = await api('GET', '/api/ssl/missing/platform-deployment', { token });
  check('GET platform-deployment missing/404', r.status === 404, `${r.status} ${r.text}`);

  // ---------------- 4. second file cert + TLS/SNI/hot reload ----------------
  r = await api('POST', '/api/ssl', { token, body: { ...baseBody, Remark: 'Second cert', CertBase64: c2.certB64, KeyBase64: c2.keyB64 } });
  keys.file2 = r.json?.key;
  check('POST second file certificate', r.json?.ret === 0 && typeof keys.file2 === 'string' && keys.file2 !== keys.file1, r.text);
  r = await api('PUT', `/api/ssl/${keys.file1}?enable=true`, { token });
  r = await api('PUT', `/api/ssl/${keys.file2}?enable=true`, { token });
  const rule = {
    RuleKey: 'sslruletls', RuleName: 'ssl tls rule', Network: 'tcp4', ListenIP: '127.0.0.1', ListenPort: HTTPS_PORT,
    EnableTLS: true, TLSMinVersion: 3, Enable: true, IPFilterRule: 'disable',
    DefaultProxy: { Key: 'sslruletls', GroupKey: '', WebServiceType: 'reverseproxy', Enable: true, Locations: ['/'], Domains: ['*'], OtherParams: {} },
    ProxyList: [{ Key: 'sslsubtxt', GroupKey: '', WebServiceType: 'textoutput', Enable: true, Locations: ['/'], Domains: ['*'],
      CustomOutputText: 'tls-ok', OtherParams: { CustomOutputContentType: 'text/plain', CustomOutputStatusCode: 200 } }],
  };
  r = await api('POST', '/api/webservice/rules', { token, body: rule });
  check('create TLS listener rule', r.json?.ret === 0, r.text);
  let peer = await poll(async () => { try { return await peerCert('one.test'); } catch { return null; } }, 6000, 120);
  check('TLS listener serves configured text rule', peer?.status === 200 && peer?.body === 'tls-ok', JSON.stringify(peer)?.slice(0, 200));
  peer = await peerCert('one.test');
  check('TLS SNI selects one.test certificate', peer.cn === 'one.test' && peer.raw?.equals(x1.raw), JSON.stringify(peer).slice(0, 200));
  peer = await peerCert('www.one.test');
  check('TLS SNI exact match www.one.test', peer.cn === 'one.test', JSON.stringify(peer).slice(0, 200));
  peer = await peerCert('two.test');
  check('TLS SNI selects two.test certificate', peer.cn === 'two.test' && peer.raw?.equals(x2.raw), JSON.stringify(peer).slice(0, 200));
  peer = await peerCert('unknown.test');
  check('TLS unknown SNI falls back to first enabled cert', peer.status === 200 && peer.cn === 'one.test', JSON.stringify(peer).slice(0, 200));
  r = await api('GET', '/api/ssl/setting', { token });
  r = await api('PUT', '/api/ssl/setting', { token, body: { SyncClientRevision: r.json.syncClientRevision, DefaultCertificateKey: keys.file1 } });
  check('setting defaultCertificateKey update ret0', r.json?.ret === 0, r.text);
  await sleep(300);
  peer = await peerCert('two.test');
  check('defaultCertificateKey overrides SNI', peer.cn === 'one.test', JSON.stringify(peer).slice(0, 200));
  r = await api('GET', '/api/ssl/setting', { token });
  r = await api('PUT', '/api/ssl/setting', { token, body: { SyncClientRevision: r.json.syncClientRevision, DefaultCertificateKey: '' } });
  await sleep(300);
  peer = await peerCert('two.test');
  check('clearing defaultCertificateKey restores SNI', peer.cn === 'two.test', JSON.stringify(peer).slice(0, 200));
  r = await api('PUT', `/api/ssl/${keys.file2}?enable=false`, { token });
  await sleep(300);
  peer = await peerCert('two.test');
  check('disabled cert is excluded from TLS SNI', peer.cn === 'one.test', JSON.stringify(peer).slice(0, 200));
  // hot reload newly enabled cert
  r = await api('PUT', `/api/ssl/${keys.file2}?enable=true`, { token });
  await sleep(300);
  peer = await peerCert('two.test');
  check('hot reload picks re-enabled cert without restart', peer.cn === 'two.test', JSON.stringify(peer).slice(0, 200));

  // ---------------- 5. path source / flush refresh / order adjustment ----------------
  const pathCert = genCert('path1', 'path.test', ['DNS:path.test']);
  r = await api('POST', '/api/ssl', { token, body: {
    ...baseBody, Remark: 'Path cert', AddFrom: 'path', CertBase64: '', KeyBase64: '',
    ExtParams: { certPath: pathCert.certPath, keyPath: pathCert.keyPath },
  } });
  keys.path = r.json?.key;
  check('POST path source certificate', r.json?.ret === 0 && /^[A-Za-z0-9]{16}$/.test(keys.path || ''), r.text);
  r = await api('GET', '/api/ssl/' + keys.path, { token });
  check('path source loads cert/key material', r.json?.info?.CertBase64 === pathCert.certB64 && r.json?.info?.KeyBase64 === pathCert.keyB64, r.text.slice(0, 300));
  fs.copyFileSync(c2.certPath, pathCert.certPath);
  fs.copyFileSync(c2.keyPath, pathCert.keyPath);
  r = await api('PUT', `/api/ssl/flush?key=${keys.path}`, { token });
  check('flush path certificate refresh ret0', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/ssl', { token });
  let pitem = r.json?.list?.find((x) => x.Key === keys.path);
  check('path refresh updates CertsInfo/SHA256/domains', pitem?.CertsInfo?.SHA256 === crypto.createHash('sha256').update(x2.raw).digest('hex') &&
    JSON.stringify(pitem?.CertsInfo?.Domains) === JSON.stringify(expectedDomains2), JSON.stringify(pitem?.CertsInfo));
  fs.writeFileSync(pathCert.certPath, 'no a pem');
  r = await api('PUT', `/api/ssl/flush?key=${keys.path}`, { token });
  check('flush invalid path cert returns ret1', r.json?.ret === 1 && /PEM|CertBase64/.test(r.json?.msg || ''), r.text);
  r = await api('GET', '/api/ssl/' + keys.path, { token });
  check('path refresh error stored in AcmeErrorMsg', typeof r.json?.info?.AcmeErrorMsg === 'string' && r.json.info.AcmeErrorMsg.length > 0, r.text.slice(0, 300));
  // restore valid path
  fs.copyFileSync(c1.certPath, pathCert.certPath);
  fs.copyFileSync(c1.keyPath, pathCert.keyPath);
  r = await api('PUT', `/api/ssl/flush?key=${keys.path}`, { token });
  check('flush restored path clears error', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/ssl', { token });
  check('order adjustment setup has three certs', r.json?.list?.length === 3, r.text.slice(0, 200));
  const beforeOrder = (r.json?.list || []).map((x) => x.Key);
  r = await api('PUT', '/api/ssl/sslorderadjustment', { token, body: { Keys: [keys.path, keys.file2, keys.file1] } });
  check('sslorderadjustment ret0', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/ssl', { token });
  const afterOrder = (r.json?.list || []).map((x) => x.Key);
  check('sslorderadjustment reorders certificate list', afterOrder[0] === keys.path && afterOrder[1] === keys.file2 && afterOrder[2] === keys.file1,
    `${beforeOrder.join(',')} -> ${afterOrder.join(',')}`);

  // ---------------- 6. ACME validation failures ----------------
  const acmeBase = {
    ...baseBody, Key: '', Remark: 'ACME cert', CertBase64: '', KeyBase64: '', AddFrom: 'acme', ExtParams: {},
  };
  r = await api('POST', '/api/ssl', { token, body: { ...acmeBase, ExtParams: {} } });
  check('ACME missing DNSServer rejected ret2', r.json?.ret === 2 && r.json?.msg === 'miss param acmeDNSServer', r.text);
  r = await api('POST', '/api/ssl', { token, body: { ...acmeBase, ExtParams: { acmeDNSServer: 'http' } } });
  check('ACME missing KeyType rejected ret2', r.json?.ret === 2 && r.json?.msg === 'miss param acmeKeyType', r.text);
  r = await api('POST', '/api/ssl', { token, body: { ...acmeBase, ExtParams: { acmeDNSServer: 'http', acmeKeyType: '2048' } } });
  check('ACME missing domains rejected ret2', r.json?.ret === 2 && r.json?.msg === 'miss param acmeDomains', r.text);
  r = await api('POST', '/api/ssl', { token, body: { ...acmeBase, ExtParams: { acmeDNSServer: 'http', acmeKeyType: '2048', acmeDomains: ['  '] } } });
  check('ACME blank domains rejected ret2', r.json?.ret === 2 && r.json?.msg === 'DomainListCannotBeEmpty', r.text);
  r = await api('POST', '/api/ssl', { token, body: { ...acmeBase, ExtParams: { acmeDNSServer: 'cloudflare', acmeKeyType: '2048', acmeDomains: ['a.test'] } } });
  check('ACME DNS provider missing ID rejected', r.json?.ret === 2 && r.json?.msg === 'miss param acmeDNSID', r.text);
  r = await api('POST', '/api/ssl', { token, body: { ...acmeBase, ExtParams: { acmeDNSServer: 'cloudflare', acmeDNSID: 'id1234', acmeKeyType: '2048', acmeDomains: ['a.test'] } } });
  check('ACME DNS provider missing Secret rejected', r.json?.ret === 2 && r.json?.msg === 'miss param acmeDNSSecret', r.text);
  r = await api('POST', '/api/ssl', { token, body: { ...acmeBase, ExtParams: { acmeDNSServer: 'http', acmeKeyType: '2048', acmeDomains: ['1.2.3.4'], acmeIdentifierMode: 'dynamicIP' } } });
  check('ACME dynamicIP invalid source rejected', r.json?.ret === 2 && r.json?.msg === 'IPSourceInvalidConfig', r.text);
  r = await api('POST', '/api/ssl', { token, body: { ...acmeBase, ExtParams: { acmeDNSServer: 'http', acmeKeyType: '2048', acmeDomains: ['a.test'], acmeEmail: 'x@y.com', acmeCADirURL: 'http://127.0.0.1:1/directory', acmeIdentifierMode: 'manual' } } });
  // Missing CADirURL directory will fail asynchronously; this cert is only used to check ExtParams default.
  keys.acmeFail = r.json?.key;
  check('ACME async cert creation accepted', r.json?.ret === 0 && /^[A-Za-z0-9]{16}$/.test(keys.acmeFail || ''), r.text);
  await poll(async () => {
    const q = await api('GET', '/api/ssl/' + keys.acmeFail, { token });
    return q.json?.info?.AcmeErrorMsg ? q : null;
  }, 5000);
  r = await api('GET', '/api/ssl/' + keys.acmeFail, { token });
  check('ACME ExtParams default propagation timeout added', r.json?.info?.ExtParams?.acmePropagationTimeout === 180, r.text.slice(0, 300));
  check('ACME async failure stored in AcmeErrorMsg', typeof r.json?.info?.AcmeErrorMsg === 'string' && r.json.info.AcmeErrorMsg.length > 0, r.text.slice(0, 300));
  await api('DELETE', '/api/ssl?key=' + keys.acmeFail, { token });

  // ---------------- 7. real local ACME HTTP-01 issuance (RSA 2048) ----------------
  const mock_dir = mockAcme.base + '/directory';
  r = await api('POST', '/api/ssl', { token, body: {
    ...acmeBase, Remark: 'ACME RSA cert', ExtParams: {
      acmeDNSServer: 'http', acmeCADirURL: mock_dir, acmeDomains: ['acme.test', 'www.acme.test'],
      acmeEmail: 'acme-admin@example.com', acmeKeyType: '2048',
    },
  } });
  keys.acmeRsa = r.json?.key;
  check('POST ACME RSA certificate accepted', r.json?.ret === 0 && /^[A-Za-z0-9]{16}$/.test(keys.acmeRsa || ''), r.text);
  let acmeInfo = await poll(async () => {
    const q = await api('GET', '/api/ssl/' + keys.acmeRsa, { token });
    if (q.json?.ret === 0 && q.json?.info?.CertBase64 && q.json?.info?.CertBase64.length > 100) return q.json.info;
    if (q.json?.info?.AcmeErrorMsg) return { error: q.json.info.AcmeErrorMsg };
    return null;
  }, 20000, 150);
  check('ACME RSA HTTP-01 issuance completed', acmeInfo && !acmeInfo.error && acmeInfo.CertBase64?.length > 100,
    JSON.stringify(acmeInfo)?.slice(0, 400) + ' mockErrors=' + mockAcme.errors.join('|'));
  r = await api('GET', '/api/ssl', { token });
  const acmeListItem = r.json?.list?.find((x) => x.Key === keys.acmeRsa);
  check('ACME issued cert has CertsInfo domains', JSON.stringify(acmeListItem?.CertsInfo?.Domains) === JSON.stringify(['acme.test', 'www.acme.test']),
    JSON.stringify(acmeListItem?.CertsInfo));
  check('ACME issued cert public material stored and error cleared', acmeListItem?.ACMEErrMsg === '' && acmeListItem?.ACMEing === false &&
    acmeListItem?.CertsInfo?.SHA256?.length === 64, JSON.stringify(acmeListItem)?.slice(0, 300));
  check('ACME account stored on disk', fs.existsSync(path.join(dataDir, 'acme_accounts.json')) &&
    Object.keys(JSON.parse(fs.readFileSync(path.join(dataDir, 'acme_accounts.json'), 'utf8'))).includes(mock_dir));
  check('ACME JWS/HTTP-01 validated by mock CA', mockAcme.errors.length === 0 && mockAcme.accountCalls === 1 && mockAcme.orderCalls >= 1 &&
    mockAcme.challengeTriggers.some((x) => x.domain === 'acme.test'), JSON.stringify({ errors: mockAcme.errors, acc: mockAcme.accountCalls, ord: mockAcme.orderCalls }));
  r = await api('GET', '/api/ssl/' + keys.acmeRsa, { token });
  const issuedPem = Buffer.from(r.json.info.CertBase64, 'base64');
  const issuedX509 = new crypto.X509Certificate(issuedPem);
  check('ACME leaf cert signed by mock CA and has SAN', issuedX509.issuer.includes('Mock ACME Root CA') &&
    issuedX509.subjectAltName?.includes('acme.test') && issuedX509.subjectAltName?.includes('www.acme.test'),
    `${issuedX509.issuer} / ${issuedX509.subjectAltName}`);
  check('ACME issuer chain stored', Buffer.from(r.json.info.IssuerCertificate || '', 'base64').toString().includes('BEGIN CERTIFICATE'));
  r = await api('GET', '/api/ssl/logs?key=' + keys.acmeRsa + '&page=1&pageSize=10', { token });
  check('ACME logs page shape', r.json?.ret === 0 && Array.isArray(r.json?.logs) && r.json.logs.length >= 2 && r.json.total >= 2 &&
    r.json.logs.every((e) => typeof e.LogContent === 'string' && /^\d{4}\/\d{2}\/\d{2} \d{2}:\d{2}:\d{2}$/.test(e.LogTime) &&
      e.ShowTime === true && typeof e.Level === 'string'), JSON.stringify(r.json).slice(0, 400));
  check('ACME logs include CADirURL and issuance content', r.json.logs.some((e) => e.LogContent.includes('CADirURL:' + mock_dir)) &&
    r.json.logs.some((e) => e.LogContent.includes('ACME 证书申请成功')), r.json.logs.map((e) => e.LogContent).join(' | '));
  r = await api('GET', '/api/ssl/lastlogs?key=' + keys.acmeRsa, { token });
  check('ACME lastlogs chronological tail', r.json?.ret === 0 && Array.isArray(r.json?.lastLogs) && r.json.lastLogs.length >= 2 &&
    r.json.lastLogs.some((e) => e.LogContent.includes('CADirURL:')), r.text.slice(0, 300));
  r = await api('GET', '/api/ssl/download?key=' + keys.acmeRsa, { token, raw: true });
  check('ACME cert download zip contains leaf and key', r.status === 200 && zipContainsName(r.buf, 'acme.test.crt') &&
    zipContainsName(r.buf, 'acme.test.pem') && zipContainsName(r.buf, 'acme.test.key') &&
    r.buf.includes(issuedPem) && r.buf.includes(Buffer.from(acmeInfo.KeyBase64 || '', 'base64')), `len=${r.buf.length}`);
  const rsaSerialBefore = issuedX509.serialNumber;
  await sleep(300);
  peer = await peerCert('acme.test');
  check('hot reload serves ACME issued certificate', peer.cn === 'acme.test' && peer.issuerCn === 'Mock ACME Root CA', JSON.stringify(peer).slice(0, 240));
  peer = await peerCert('www.acme.test');
  check('hot reload serves ACME SAN domain', peer.cn === 'acme.test', JSON.stringify(peer).slice(0, 200));

  // ---------------- 8. renewal via flush + ACME account reuse ----------------
  const ordersBeforeRenew = mockAcme.orderCalls;
  r = await api('PUT', `/api/ssl/flush?key=${keys.acmeRsa}`, { token });
  check('ACME flush starts renewal ret0', r.json?.ret === 0, r.text);
  const renewed = await poll(async () => {
    const q = await api('GET', '/api/ssl/' + keys.acmeRsa, { token });
    if (q.json?.info?.CertBase64) {
      const x = new crypto.X509Certificate(Buffer.from(q.json.info.CertBase64, 'base64'));
      if (x.serialNumber !== rsaSerialBefore) return { info: q.json.info, x };
    }
    return null;
  }, 20000, 150);
  check('ACME renewal issued new certificate serial', !!renewed && renewed.x.serialNumber !== rsaSerialBefore,
    renewed ? `${rsaSerialBefore} -> ${renewed.x.serialNumber}` : 'timeout');
  check('ACME renewal reused account', mockAcme.accountCalls === 1 && mockAcme.orderCalls > ordersBeforeRenew,
    JSON.stringify({ acc: mockAcme.accountCalls, orders: mockAcme.orderCalls }));
  await sleep(300);
  peer = await peerCert('acme.test');
  check('TLS serves renewed certificate after hot reload', peer.serial === renewed?.x.serialNumber, `${peer.serial} / ${renewed?.x.serialNumber}`);

  // ---------------- 9. EC ACME certificate ----------------
  r = await api('POST', '/api/ssl', { token, body: {
    ...acmeBase, Remark: 'ACME EC cert', ExtParams: {
      acmeDNSServer: 'http', acmeCADirURL: mock_dir, acmeDomains: ['ec.test'],
      acmeEmail: 'ec@example.com', acmeKeyType: 'ec256',
    },
  } });
  keys.acmeEc = r.json?.key;
  check('POST ACME EC certificate accepted', r.json?.ret === 0 && /^[A-Za-z0-9]{16}$/.test(keys.acmeEc || ''), r.text);
  const ecInfo = await poll(async () => {
    const q = await api('GET', '/api/ssl/' + keys.acmeEc, { token });
    if (q.json?.info?.CertBase64) return q.json.info;
    if (q.json?.info?.AcmeErrorMsg) return { error: q.json.info.AcmeErrorMsg };
    return null;
  }, 20000, 150);
  check('ACME EC account/issuance completed', ecInfo && !ecInfo.error && ecInfo.CertBase64?.length > 100,
    JSON.stringify(ecInfo)?.slice(0, 300) + ' mockErrors=' + mockAcme.errors.join('|'));
  await sleep(250);
  peer = await peerCert('ec.test');
  check('hot reload serves ACME EC certificate', peer.cn === 'ec.test', JSON.stringify(peer).slice(0, 200));

  // ---------------- 10. ACME cancel ----------------
  r = await api('POST', '/api/ssl', { token, body: {
    ...acmeBase, Remark: 'ACME slow cert', ExtParams: {
      acmeDNSServer: 'http', acmeCADirURL: mock_dir, acmeDomains: ['slow.test'],
      acmeEmail: 'slow@example.com', acmeKeyType: '2048',
    },
  } });
  keys.acmeSlow = r.json?.key;
  check('POST slow ACME certificate accepted', r.json?.ret === 0 && /^[A-Za-z0-9]{16}$/.test(keys.acmeSlow || ''), r.text);
  const triggered = await poll(() => mockAcme.challengeTriggers.some((x) => x.domain === 'slow.test'), 8000, 100);
  check('slow ACME reaches HTTP-01 challenge', !!triggered, JSON.stringify(mockAcme.challengeTriggers));
  r = await api('DELETE', `/api/ssl/${keys.acmeSlow}/acmecancel`, { token });
  check('DELETE acmecancel returns ret0', r.json?.ret === 0, r.text);
  const canceled = await poll(async () => {
    const q = await api('GET', '/api/ssl', { token });
    const li = q.json?.list?.find((x) => x.Key === keys.acmeSlow);
    return li && li.ACMEing === false && li.ACMECancelingProcess === false ? li : null;
  }, 5000, 100);
  check('ACME cancel clears ACMEing flags', !!canceled && canceled.ACMEing === false && canceled.ACMECancelingProcess === false, JSON.stringify(canceled));
  r = await api('GET', '/api/ssl/' + keys.acmeSlow, { token });
  check('ACME cancel leaves certificate empty', r.json?.info?.CertBase64 === '' && r.json?.info?.KeyBase64 === '', JSON.stringify(r.json?.info)?.slice(0, 260));
  r = await api('PUT', `/api/ssl/${keys.acmeSlow}/acmecancel`, { token });
  check('PUT acmecancel alias ret0', r.json?.ret === 0, r.text);

  // ---------------- 11. settings validation/update + default cert persisted ----------------
  r = await api('GET', '/api/ssl/setting', { token });
  const freshRevision = r.json?.syncClientRevision;
  r = await api('PUT', '/api/ssl/setting', { token, body: { SyncClientRevision: 'stale', DefaultACMEEMail: 'x@example.com' } });
  check('setting stale revision rejected ret1', r.json?.ret === 1 && r.json?.msg === 'SyncClientRevisionConflict', r.text);
  r = await api('PUT', '/api/ssl/setting', { token, body: { CertificateCheckTime: { Hour: 24, Minute: 0, Second: 0 } } });
  check('setting invalid check time rejected ret1', r.json?.ret === 1 && r.json?.msg === 'InvalidCertificateCheckTime', r.text);
  r = await api('PUT', '/api/ssl/setting', { token, body: {
    SyncClientRevision: freshRevision,
    GlobalPrivateKey: set0.globalPrivateKey,
    DefaultACMEEMail: 'ssl-admin@example.com',
    ACMERecursiveNameservers: 'default',
    DefaultCertificateKey: keys.acmeRsa,
    AutoSelectIPCertificate: false,
    CertificateCheckTime: { Hour: '7', Minute: '8', Second: '9' },
    RenewalThresholdDays: 45,
    ShortlivedRenewalThresholdHours: 48,
    ShortlivedCheckTimesPerDay: 6,
  } });
  check('PUT setting valid values ret0', r.json?.ret === 0, r.text);
  r = await api('GET', '/api/ssl/setting', { token });
  const set1 = r.json || {};
  check('setting updated in memory', set1.defaultCertificateKey === keys.acmeRsa && set1.autoSelectIPCertificate === false &&
    set1.defaultACMEEMail === 'ssl-admin@example.com' && set1.acmeRecursiveNameservers === 'default' &&
    set1.certificateCheckTime?.Hour === 7 && set1.certificateCheckTime?.Minute === 8 && set1.certificateCheckTime?.Second === 9 &&
    set1.renewalThresholdDays === 45 && set1.shortlivedRenewalThresholdHours === 48 && set1.shortlivedCheckTimesPerDay === 6,
    JSON.stringify(set1).slice(0, 500));
  await sleep(300);
  peer = await peerCert('two.test');
  check('setting default cert hot reloads TLS selection', peer.cn === 'acme.test', JSON.stringify(peer).slice(0, 200));
  const revisionBeforeRestart = set1.syncClientRevision;

  // ---------------- 12. platform deployment config/status + client-auth edge cases ----------------
  r = await api('POST', `/api/ssl/${keys.file1}/platform-deploy`, { token });
  check('platform deploy disabled returns PlatformCertificateDeploymentDisabled', r.json?.ret === 1 && r.json?.msg === 'PlatformCertificateDeploymentDisabled', r.text);
  r = await api('PUT', `/api/ssl/${keys.file1}/platform-deployment`, { token, body: { enable: false, autoCreate: false, binding: { id: '', platformId: '', domain: '', directory: '', certificatePath: '', privateKeyPath: '' }, lastResultId: '' } });
  check('platform deployment PUT returns default deployment shape', r.json?.ret === 0 &&
    r.json?.deployment?.enable === false && r.json?.deployment?.autoCreate === false &&
    typeof r.json?.deployment?.binding?.platformId === 'string' && r.json?.deployment?.lastResultId === '', r.text);
  r = await api('GET', `/api/ssl/${keys.file1}/platform-deploy/rid1`, { token });
  check('platform deploy status expired shape', r.json?.ret === 0 && r.json?.request?.id === 'rid1' &&
    r.json?.request?.state === 'expired' && r.json?.request?.error === 'PlatformCertificateDeploymentRequestExpired', r.text);
  r = await api('GET', `/api/ssl/missing/platform-deploy/rid1`, { token });
  check('platform deploy status unknown key still expired', r.json?.ret === 0 && r.json?.request?.state === 'expired', r.text);
  r = await api('POST', '/api/ssl/missing/platform-deploy', { token });
  check('platform deploy missing cert ret1', r.json?.ret === 1 && r.json?.msg === 'ItemNotFoundForKey missing', r.text);
  r = await api('PUT', '/api/ssl/missing/platform-deployment', { token, body: {} });
  check('platform deployment missing cert API shape', r.json?.ret === 1, r.text);
  r = await api('GET', `/api/ssl/${keys.file1}/platform-deployment`, { token });
  check('GET platform deployment returns 404', r.status === 404, `${r.status} ${r.text}`);

  // ---------------- 13. restart persistence / LKCF / account persistence / TLS hot reload ----------------
  const lkcfPath = path.join(dataDir, 'lucky_ssl.lkcf');
  check('lucky_ssl.lkcf exists', fs.existsSync(lkcfPath), dataDir);
  const lkcfBytes = fs.existsSync(lkcfPath) ? fs.readFileSync(lkcfPath) : Buffer.alloc(0);
  check('lucky_ssl.lkcf has LKCF v2 header', lkcfBytes.length > 300 && lkcfBytes.subarray(0, 4).toString() === 'LKCF' &&
    lkcfBytes[4] === 2 && lkcfBytes[5] === 1, lkcfBytes.subarray(0, 8).toString('hex'));
  const persistKeysBefore = (await api('GET', '/api/ssl', { token })).json?.list?.map((x) => x.Key) || [];
  await stopServer();
  wait = startServer();
  check('server restarts after persistence test', await waitServer(wait), serverLog.slice(-500));
  token = await login();
  r = await api('GET', '/api/ssl', { token });
  const persistKeysAfter = (r.json?.list || []).map((x) => x.Key);
  check('certificates and order persisted across restart', persistKeysBefore.length === persistKeysAfter.length &&
    persistKeysBefore.every((k, idx) => persistKeysAfter[idx] === k), `${persistKeysBefore.join(',')} -> ${persistKeysAfter.join(',')}`);
  const persistedAcme = r.json?.list?.find((x) => x.Key === keys.acmeRsa);
  check('ACME certificate CertsInfo persisted across restart', persistedAcme?.CertsInfo?.SHA256?.length === 64 &&
    JSON.stringify(persistedAcme?.CertsInfo?.Domains) === JSON.stringify(['acme.test', 'www.acme.test']),
    JSON.stringify(persistedAcme?.CertsInfo));
  r = await api('GET', '/api/ssl/setting', { token });
  check('settings persisted across restart', r.json?.defaultCertificateKey === keys.acmeRsa &&
    r.json?.autoSelectIPCertificate === false && r.json?.defaultACMEEMail === 'ssl-admin@example.com' &&
    r.json?.acmeRecursiveNameservers === 'default' && r.json?.certificateCheckTime?.Hour === 7 &&
    r.json?.certificateCheckTime?.Minute === 8 && r.json?.certificateCheckTime?.Second === 9 &&
    r.json?.renewalThresholdDays === 45 && r.json?.shortlivedRenewalThresholdHours === 48 &&
    r.json?.shortlivedCheckTimesPerDay === 6, JSON.stringify(r.json).slice(0, 500));
  check('syncClientRevision stable across restart', r.json?.syncClientRevision === revisionBeforeRestart, `${r.json?.syncClientRevision} / ${revisionBeforeRestart}`);
  peer = await peerCert('two.test');
  check('TLS listener + persisted default cert available after restart', peer.cn === 'acme.test', JSON.stringify(peer).slice(0, 200));
  // account reuse across restart
  const ordersBeforeRestartRenew = mockAcme.orderCalls;
  const restartSerialBefore = persistedAcme?.CertsInfo?.SerialNumber;
  r = await api('PUT', `/api/ssl/flush?key=${keys.acmeRsa}`, { token });
  check('ACME flush after restart ret0', r.json?.ret === 0, r.text);
  const renewed2 = await poll(async () => {
    const q = await api('GET', '/api/ssl/' + keys.acmeRsa, { token });
    if (q.json?.info?.CertBase64) {
      const x = new crypto.X509Certificate(Buffer.from(q.json.info.CertBase64, 'base64'));
      if (BigInt('0x' + x.serialNumber).toString(16).replace(/^0+/, '') !== restartSerialBefore) return x;
    }
    return null;
  }, 20000, 150);
  check('ACME renewal after restart completes', !!renewed2 && mockAcme.orderCalls > ordersBeforeRestartRenew,
    JSON.stringify({ orders: mockAcme.orderCalls, serial: renewed2?.serialNumber }));
  check('ACME account persisted/reused after restart', mockAcme.accountCalls === 1, `accountCalls=${mockAcme.accountCalls}`);

  // ---------------- 14. delete / cleanup / error semantics ----------------
  r = await api('DELETE', `/api/ssl?key=missing`, { token });
  check('DELETE unknown cert key ret2', r.json?.ret === 2 && r.json?.msg === 'ItemNotFoundForKey missing', r.text);
  r = await api('PUT', '/api/ssl/flush?key=missing', { token });
  check('flush unknown cert key ret2', r.json?.ret === 2 && r.json?.msg === 'ItemNotFoundForKey missing', r.text);
  r = await api('DELETE', '/api/ssl/missing/acmecancel', { token });
  check('acmecancel unknown cert key ret2', r.json?.ret === 2 && r.json?.msg === 'ItemNotFoundForKey missing', r.text);
  r = await api('POST', '/api/ssl/missing/ip-check', { token });
  check('ip-check unknown cert key ret2', r.json?.ret === 2 && r.json?.msg === 'ItemNotFoundForKey missing', r.text);
  const allKeys = persistKeysAfter;
  for (const k of allKeys) {
    r = await api('DELETE', `/api/ssl?key=${k}`, { token });
    check(`DELETE certificate ${k} ret0`, r.json?.ret === 0, r.text);
  }
  r = await api('GET', '/api/ssl', { token });
  check('empty list after deleting all certificates', r.json?.ret === 0 && r.json?.list === null, r.text);
  r = await api('GET', '/api/ssl/setting', { token });
  check('deleting default certificate clears defaultCertificateKey', r.json?.defaultCertificateKey === '' && r.json?.certificateOptions?.length === 0, r.text.slice(0, 300));
  r = await api('GET', '/api/ssl/logs?key=missing&page=1&pageSize=10', { token });
  check('logs for missing cert returns empty page', r.json?.ret === 0 && r.json?.logs === null && r.json?.total === 0, r.text);

  // ---------------- 15. generated self-signed helper + official frontend ----------------
  r = await api('POST', '/api/ssl/generate', { token, body: { domains: ['gen.test', 'www.gen.test'] } });
  check('ssl/generate returns self-signed cert/key', r.json?.ret === 0 && /BEGIN CERTIFICATE/.test(r.json?.certPem || '') &&
    /PRIVATE KEY/.test(r.json?.keyPem || ''), r.text.slice(0, 300));
  {
    const genX = new crypto.X509Certificate(r.json.certPem);
    check('ssl/generate certificate valid for requested domains', genX.subjectAltName?.includes('gen.test') &&
      genX.subjectAltName?.includes('www.gen.test'), genX.subjectAltName || '');
  }
  r = await fetch(BASE + '/');
  check('official frontend served at root', r.status === 200 && (await r.text()).includes('<div id="app">'));
  r = await api('GET', '/api/ssl/client-auth/record/x/y', { token });
  check('client-auth record not found ret1', r.json?.ret === 1 && r.json?.msg === 'client certificate not found', r.text);
  r = await api('GET', '/api/ssl/client-auth/unknown', { token });
  check('client-auth unknown subpath 404', r.status === 404, `${r.status} ${r.text}`);
  r = await api('POST', '/api/ssl/client-auth/change', { token, body: {} });
  check('client-auth change POST ret1', r.json?.ret === 1 && r.json?.msg === 'unknown client certificate operation', r.text);
  r = await api('GET', '/api/ssl/client-auth/directory', { token });
  check('client-auth directory remains stable at end', r.json?.ret === 0 && r.json?.directory?.default?.mode === 'off' &&
    r.json?.directory?.revision === 0 && Array.isArray(r.json?.directory?.denied), r.text);
} catch (e) {
  failed++;
  failures.push('FATAL ' + (e?.stack || e));
  console.error('FATAL', e);
  console.error('SERVER LOG tail:', serverLog.slice(-3000));
} finally {
  await stopServer();
  try {
    if (mockAcme.server) await new Promise((resolve) => mockAcme.server.close(resolve));
  } catch {}
  try {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  } catch {}
}
console.log(`\nSSL E2E RESULT: ${passed} passed, ${failed} failed`);
if (failed > 0) {
  console.log('Failures:\n' + failures.join('\n'));
  process.exit(1);
}
process.exit(0);
