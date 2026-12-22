// E2E for the restored-go raw HTTP/1.1 reverse-proxy fast engine (zero-copy path).
// Run: node test/e2e_reverseproxy_raw.mjs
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
const ADMIN_PASSWORD = 'raw-pass-123';
const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'restored-go-rp-raw-'));
const dataDir = path.join(tmpRoot, 'data');
let passed = 0, failed = 0;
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
function waitPort(port, timeout = 5000) {
  const start = Date.now();
  return new Promise(resolve => {
    const attempt = () => {
      const sock = net.connect({ host: '127.0.0.1', port });
      let done = false;
      const finish = ok => {
        if (done) return; done = true; try { sock.destroy(); } catch {}
        if (ok) return resolve(true);
        if (Date.now() - start > timeout) return resolve(false);
        setTimeout(attempt, 50);
      };
      sock.once('connect', () => finish(true));
      sock.once('error', () => finish(false));
      sock.setTimeout(300, () => finish(false));
    };
    attempt();
  });
}

// ---- upstream backend ----
const bigBody = Buffer.alloc(300001);
for (let i = 0; i < bigBody.length; i++) bigBody[i] = (i * 37 + 11) & 0xff;
const echoServer = http.createServer((req, res) => {
  const chunks = [];
  req.on('data', c => chunks.push(c));
  req.on('end', () => {
    const body = Buffer.concat(chunks);
    res.sendDate = false;
    if (req.url.includes('/chunked')) {
      res.writeHead(200, { 'Content-Type': 'text/plain', 'X-Upstream': 'chunked' });
      res.write('chunk-one-');
      setTimeout(() => {
        res.write('chunk-two-');
        setTimeout(() => { res.end('chunk-three'); }, 5);
      }, 5);
      return;
    }
    if (req.url.includes('/big')) {
      res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Content-Length': String(bigBody.length) });
      res.end(bigBody);
      return;
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({
      method: req.method,
      url: req.url,
      headers: req.headers,
      bodyLen: body.length,
      bodySha: crypto.createHash('sha256').update(body).digest('hex'),
      body: body.length <= 4096 ? body.toString('utf8') : '',
    }));
  });
});
echoServer.on('upgrade', (req, socket) => {
  socket.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n');
  socket.on('data', d => socket.write(Buffer.concat([Buffer.from('echo:'), d])));
  socket.on('error', () => {});
});
await new Promise(r => echoServer.listen(0, '127.0.0.1', r));
const upPort = echoServer.address().port;

// ---- lucky-restored ----
const adminPort = await freePort();
const adminHttpsPort = await freePort();
const proxyPort = await freePort();
const badProxyPort = await freePort();
const logProxyPort = await freePort();
let serverProc = null, serverLog = '';
const BASE = `http://127.0.0.1:${adminPort}`;
function startServer() {
  return new Promise((resolve, reject) => {
    const env = { ...process.env, LUCKY_ADMIN_PASSWORD: ADMIN_PASSWORD };
    serverProc = spawn(BIN, ['-port', String(adminPort), '-https-port', String(adminHttpsPort), '-listen', '127.0.0.1', '-cd', dataDir, '-web', WEB], {
      cwd: ROOT, env, stdio: ['ignore', 'pipe', 'pipe'],
    });
    serverProc.stdout.on('data', d => { serverLog += d.toString(); });
    serverProc.stderr.on('data', d => { serverLog += d.toString(); });
    (async () => {
      const start = Date.now();
      while (Date.now() - start < 15000) {
        try { const r = await fetch(BASE + '/LoginPageConfig'); if (r.ok) return resolve(); } catch {}
        await sleep(100);
      }
      reject(new Error('server did not start: ' + serverLog));
    })();
  });
}
async function stopAll() {
  try { echoServer.close(); } catch {}
  if (serverProc) { try { serverProc.kill('SIGKILL'); } catch {} }
}
async function req(method, p, { token, headers = {}, body } = {}) {
  const h = { ...headers };
  if (token) h['Lucky-Admin-Token'] = token;
  let b;
  if (body !== undefined) { h['Content-Type'] = 'application/json'; b = JSON.stringify(body); }
  const r = await fetch(BASE + p, { method, headers: h, body: b });
  const text = await r.text();
  let json = null; try { json = JSON.parse(text); } catch {}
  return { status: r.status, text, json, headers: r.headers };
}
async function login() {
  const sess = crypto.randomBytes(32).toString('hex');
  const ch = await (await req('GET', '/api/login/challenge', { headers: { 'Lucky-Login-Session': sess } })).json;
  const payload = JSON.stringify({ account: 'lucky', password: ADMIN_PASSWORD, challengeId: ch.challengeId, nonce: ch.nonce, twoFA: '' });
  const cipherText = crypto.publicEncrypt({ key: ch.publicKey, padding: crypto.constants.RSA_PKCS1_PADDING }, Buffer.from(payload)).toString('base64');
  const r = await req('POST', '/api/login', { headers: { 'Lucky-Login-Session': sess }, body: { challengeId: ch.challengeId, cipherText } });
  return r.json?.token;
}
function proxyRequest({ port, method = 'GET', path: reqPath = '/', headers = {}, body = null, agent = undefined }) {
  return new Promise(resolve => {
    const h = { Host: 'client.test', ...headers };
    if (body !== null && h['Content-Length'] === undefined && h['Transfer-Encoding'] === undefined) h['Content-Length'] = Buffer.byteLength(body);
    const r = http.request({ host: '127.0.0.1', port, path: reqPath, method, headers: h, agent }, res => {
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end', () => {
        const buf = Buffer.concat(chunks);
        let json = null; try { json = JSON.parse(buf.toString('utf8')); } catch {}
        resolve({ status: res.statusCode, headers: res.headers, buf, text: buf.toString('utf8'), json, reusedSocket: r.reusedSocket });
      });
    });
    r.on('error', e => resolve({ status: 0, error: e, headers: {}, buf: Buffer.alloc(0), text: '', json: null }));
    if (body !== null) r.write(body);
    r.end();
  });
}
function rawExchange(port, first, after) {
  return new Promise(resolve => {
    const sock = net.connect({ host: '127.0.0.1', port });
    let buf = Buffer.alloc(0);
    let stage = 0;
    const timer = setTimeout(() => { try { sock.destroy(); } catch {} resolve({ ok: false, text: buf.toString('utf8'), error: 'timeout' }); }, 5000);
    sock.on('connect', () => sock.write(first));
    sock.on('data', chunk => {
      buf = Buffer.concat([buf, chunk]);
      if (stage === 0 && buf.includes(Buffer.from('\r\n\r\n'))) {
        const text = buf.toString('utf8');
        if (text.startsWith('HTTP/1.1 100 Continue')) {
          stage = 1;
          sock.write(after);
        } else if (text.startsWith('HTTP/1.1 101')) {
          stage = 2;
          sock.write(after);
        }
      } else if (stage === 2 && buf.toString('utf8').includes('echo:')) {
        clearTimeout(timer);
        sock.destroy();
        resolve({ ok: true, text: buf.toString('utf8') });
      } else if (stage === 1 && buf.toString('utf8').includes('\r\n\r\n') && buf.toString('utf8').includes('hello')) {
        clearTimeout(timer);
        sock.destroy();
        resolve({ ok: true, text: buf.toString('utf8') });
      }
    });
    sock.on('error', e => { clearTimeout(timer); resolve({ ok: false, text: buf.toString('utf8'), error: e.message }); });
  });
}

try {
  await startServer();
  const token = await login();
  check('login', typeof token === 'string' && token.length > 20);
  const ruleBody = {
    RuleName: 'Raw Rule',
    ListenPort: proxyPort,
    ListenIP: '',
    Network: 'tcp',
    EnableTLS: false,
    Enable: true,
    DisableStatistics: true,
    IPFilterRule: 'globalblacklist',
    SafeIPMode: 'blacklist',
    DefaultProxy: {
      Key: '', WebServiceType: 'reverseproxy',
      Locations: [`http://127.0.0.1:${upPort}/base?t=1`],
      EnableAccessLog: false,
      EnableBasicAuth: false,
      UseTargetHost: true,
      AddProtoToHeader: true,
      ProtoHeaderKey: 'X-My-Proto',
      AddRemoteIPToHeader: true,
      AddRemoteIPHeaderKey: 'X-My-IP',
      EnableCrossDomain: true,
      CustomCrossDomain: '',
      CustomCrossMethods: 'GET, POST, PUT',
      LocationInsecureSkipVerify: true,
      BackendRequestHeaders: [
        { Action: 'set', Name: 'X-Custom', Value: 'raw-hello' },
        { Action: 'delete', Name: 'X-Drop' },
      ],
      SafeIPMode: 'blacklist',
      OtherParams: {},
    },
    ProxyList: [],
  };
  let r = await req('POST', '/api/webservice/rules', { token, body: ruleBody });
  check('create raw rule', r.json?.ret === 0 && r.json.rule?.RuleKey?.length === 16, r.text.slice(0, 200));
  const ruleKey = r.json.rule.RuleKey;
  check('raw listener ready', await waitPort(proxyPort));

  // Basic GET + path/query rewrite + headers + CORS + raw engine marker (no auto Date header).
  let p = await proxyRequest({ port: proxyPort, path: '/echo?x=2', headers: { Origin: 'https://cors.test', 'X-Drop': 'bye' } });
  check('raw GET status/body', p.status === 200 && p.json?.method === 'GET', p.text.slice(0, 240));
  check('raw path/query rewrite', p.json?.url === '/base/echo?t=1&x=2', p.json?.url);
  check('raw target host / custom headers', p.json?.headers?.host === `127.0.0.1:${upPort}` && p.json?.headers?.['x-custom'] === 'raw-hello' && !('x-drop' in (p.json?.headers || {})), JSON.stringify(p.json?.headers || {}));
  check('raw proto/ip/bridge headers', p.json?.headers?.['x-my-proto'] === 'http' && p.json?.headers?.['x-my-ip'] === '127.0.0.1' && typeof p.json?.headers?.['lucky-webauth-internal-bridge'] === 'string' && p.json.headers['lucky-webauth-internal-bridge'].length > 5);
  check('raw CORS overwrite', p.headers['access-control-allow-origin'] === 'https://cors.test' && p.headers['access-control-allow-methods'] === 'GET, POST, PUT' && p.headers['access-control-allow-headers'] === '*', JSON.stringify(p.headers));
  check('raw engine active (no injected Date header)', !('date' in p.headers), JSON.stringify(p.headers));

  // Keep-alive reuse on one client socket.
  const agent = new http.Agent({ keepAlive: true, maxSockets: 1 });
  const ka1 = await proxyRequest({ port: proxyPort, path: '/echo?n=1', agent });
  const ka2 = await proxyRequest({ port: proxyPort, path: '/echo?n=2', agent });
  const ka3 = await proxyRequest({ port: proxyPort, path: '/echo?n=3', agent });
  check('keepalive same socket reuse', ka1.status === 200 && ka2.status === 200 && ka3.status === 200 && ka2.reusedSocket === true && ka3.reusedSocket === true);

  // Small POST body.
  const smallBody = Buffer.from('{"hello":"raw-world"}');
  p = await proxyRequest({ port: proxyPort, method: 'POST', path: '/echo', headers: { 'Content-Type': 'application/json' }, body: smallBody, agent });
  check('raw POST small body', p.status === 200 && p.json?.method === 'POST' && p.json?.body === smallBody.toString() && p.json?.bodyLen === smallBody.length, p.text.slice(0, 200));

  // Root path + query join.
  p = await proxyRequest({ port: proxyPort, path: '/', agent });
  check('raw root path join', p.json?.url === '/base/?t=1', p.json?.url);

  // Large POST body (client->backend splice path).
  const largeUpload = Buffer.alloc(300003);
  for (let i = 0; i < largeUpload.length; i++) largeUpload[i] = (i * 13 + 7) & 0xff;
  const uploadSha = crypto.createHash('sha256').update(largeUpload).digest('hex');
  p = await proxyRequest({ port: proxyPort, method: 'POST', path: '/echo', headers: { 'Content-Type': 'application/octet-stream' }, body: largeUpload, agent });
  check('raw POST large body', p.status === 200 && p.json?.bodyLen === largeUpload.length && p.json?.bodySha === uploadSha, p.json ? `${p.json.bodyLen}/${p.json.bodySha}` : p.text.slice(0, 120));

  // Chunked request body relay.
  const chunkedResult = await new Promise(resolve => {
    const rq = http.request({ host: '127.0.0.1', port: proxyPort, path: '/echo', method: 'POST', headers: { Host: 'client.test', 'Transfer-Encoding': 'chunked', 'Content-Type': 'text/plain' }, agent }, res => {
      const cs = []; res.on('data', c => cs.push(c)); res.on('end', () => { let j = null; try { j = JSON.parse(Buffer.concat(cs).toString()); } catch {} resolve({ status: res.statusCode, json: j }); });
    });
    rq.on('error', e => resolve({ status: 0, err: e.message }));
    rq.write('chunkA-');
    setTimeout(() => { rq.write('chunkB-'); setTimeout(() => { rq.write('chunkC'); rq.end(); }, 5); }, 5);
  });
  check('raw POST chunked request', chunkedResult.status === 200 && chunkedResult.json?.body === 'chunkA-chunkB-chunkC', JSON.stringify(chunkedResult));

  // Large Content-Length response uses kernel splice.
  p = await proxyRequest({ port: proxyPort, path: '/big', agent });
  check('raw large response exact via splice', p.status === 200 && p.buf.length === bigBody.length && p.buf.equals(bigBody) && p.headers['content-length'] === String(bigBody.length), `${p.buf.length}/${p.headers['content-length']}`);

  // Chunked response relay.
  p = await proxyRequest({ port: proxyPort, path: '/chunked', agent });
  check('raw chunked response relay', p.status === 200 && p.text === 'chunk-one-chunk-two-chunk-three' && p.headers['x-upstream'] === 'chunked', `${p.status} ${p.text} ${JSON.stringify(p.headers)}`);
  agent.destroy();

  // Expect: 100-continue local handling.
  const ex = await rawExchange(proxyPort,
    `POST /echo HTTP/1.1\r\nHost: client.test\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\n`,
    'hello');
  check('raw Expect 100-continue', ex.ok && ex.text.startsWith('HTTP/1.1 100 Continue') && ex.text.includes('hello'), ex.text.slice(0, 160) + ' ' + (ex.error || ''));

  // WebSocket / Upgrade tunnel.
  const ws = await rawExchange(proxyPort,
    `GET /upgrade HTTP/1.1\r\nHost: client.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n`,
    'ping');
  check('raw Upgrade tunnel', ws.ok && ws.text.startsWith('HTTP/1.1 101') && ws.text.includes('echo:ping'), ws.text.slice(0, 160) + ' ' + (ws.error || ''));

  // Backend failure -> raw 502 error response.
  const badRule = { ...ruleBody, RuleName: 'Raw Bad', ListenPort: badProxyPort, DefaultProxy: { ...ruleBody.DefaultProxy, Locations: ['http://127.0.0.1:1'] } };
  r = await req('POST', '/api/webservice/rules', { token, body: badRule });
  check('create raw bad rule', r.json?.ret === 0);
  await waitPort(badProxyPort);
  p = await proxyRequest({ port: badProxyPort, path: '/fail' });
  check('raw backend 502 error page', p.status === 502 && p.text.includes('502') && p.headers['cache-control'] === 'no-store', `${p.status} ${p.text.slice(0, 120)}`);

  // Raw engine statistics + access-log ring (1000-entry cap, in-place reuse).
  const logRule = {
    ...ruleBody,
    RuleName: 'Raw Log Rule',
    ListenPort: logProxyPort,
    DisableStatistics: false,
    DefaultProxy: { ...ruleBody.DefaultProxy, Locations: [`http://127.0.0.1:${upPort}/base?t=1`], EnableAccessLog: true },
  };
  r = await req('POST', '/api/webservice/rules', { token, body: logRule });
  check('create raw log rule', r.json?.ret === 0 && r.json.rule?.RuleKey?.length === 16, r.text.slice(0, 200));
  const logRuleKey = r.json.rule.RuleKey;
  await waitPort(logProxyPort);
  const logAgent = new http.Agent({ keepAlive: true, maxSockets: 1 });
  let logOK = true;
  for (let i = 0; i < 1005; i++) {
    const q = await proxyRequest({ port: logProxyPort, path: `/echo?n=${i}`, agent: logAgent });
    if (q.status !== 200) { logOK = false; break; }
  }
  logAgent.destroy();
  check('raw log rule 1005 requests', logOK);
  r = await req('GET', `/api/webservice/${logRuleKey}/${logRuleKey}/logs?page=1&pageSize=10`, { token });
  check('raw access log cap and newest first', r.json?.ret === 0 && r.json.total === 1000 && r.json.logs?.length === 10 && r.json.logs[0]?.URL === '/echo?n=1004' && r.json.logs[0]?.Path === '/echo' && r.json.logs[0]?.Method === 'GET' && r.json.logs[0]?.StatusCode === 200 && typeof r.json.logs[0]?.LogTime === 'string', r.text.slice(0, 400));
  r = await req('GET', `/api/webservice/${logRuleKey}/${logRuleKey}/lastlogs`, { token });
  check('raw lastlogs newest first', r.json?.ret === 0 && Array.isArray(r.json.lastLogs) && r.json.lastLogs.length === 10 && r.json.lastLogs[0]?.URL === '/echo?n=1004', r.text.slice(0, 300));
  r = await req('GET', '/api/webservice/rules', { token });
  const rawStats = r.json?.statistics?.[logRuleKey];
  check('raw stats counters updated', rawStats?.TrafficOut > 0 && rawStats?.TrafficIn > 0 && rawStats?.DefaultProxy?.TrafficOut > 0 && rawStats?.DefaultProxy?.TrafficIn > 0, JSON.stringify(rawStats || {}).slice(0, 300));

  // Concurrent raw requests.
  const results = await Promise.all(Array.from({ length: 12 }, (_, i) => proxyRequest({ port: proxyPort, path: `/echo?i=${i}` })));
  check('raw concurrent requests', results.every(x => x.status === 200 && x.json?.url === `/base/echo?t=1&i=${results.indexOf(x)}` ));
} catch (e) {
  failed++;
  failures.push(String(e));
  console.error('ERROR', e);
} finally {
  await stopAll();
}
console.log(`\nRESTORED-GO REVERSEPROXY RAW E2E RESULT: ${passed} passed, ${failed} failed`);
if (failed) { console.error('FAILURES:\n' + failures.join('\n')); process.exit(1); }
process.exit(0);
