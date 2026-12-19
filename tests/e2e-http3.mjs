import { spawn, spawnSync } from 'node:child_process';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(__dirname, '..');
const BIN = process.env.LUCKY_BIN || path.join(root, 'target/release/lucky-rs');
const H3_CLIENT = process.env.H3_CLIENT || path.join(root, 'target/release/examples/h3_client');
const PORT = Number(process.env.E2E_H3_PORT || 18691);
const BASE = `http://127.0.0.1:${PORT}`;
const OPEN_TOKEN = 'e2eDummyOpenToken0123456789abcde';
const sleep = (ms) => new Promise(r => setTimeout(r, ms));
let passed = 0, failed = 0;
const failures = [];
function check(name, cond, extra = '') {
  if (cond) { passed++; console.log(`  ok  ${name}`); }
  else { failed++; failures.push(`${name}${extra ? ': ' + extra : ''}`); console.log(`FAIL  ${name}${extra ? ': ' + extra : ''}`); }
}
async function req(method, p, { body, token, openToken } = {}) {
  const h = {};
  if (token) h['Lucky-Admin-Token'] = token;
  if (openToken) h['openToken'] = openToken;
  let payload = body;
  if (body !== undefined && typeof body !== 'string' && !(body instanceof Buffer)) {
    payload = JSON.stringify(body);
    h['Content-Type'] = 'application/json';
  }
  const res = await fetch(BASE + p, { method, headers: h, body: payload });
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch {}
  return { status: res.status, text, json };
}
async function waitHttp(timeout = 15000) {
  const start = Date.now();
  while (Date.now() - start < timeout) {
    try { const r = await fetch(BASE + '/lucky/version'); if (r.ok) return true; } catch {}
    await sleep(80);
  }
  return false;
}
function runH3(port, url, { sni = 'localhost', method = 'GET', body, header, timeout = 8000 } = {}) {
  return new Promise((resolve) => {
    const env = { ...process.env };
    if (header) env.H3_HEADER = header;
    const args = [`127.0.0.1:${port}`, sni, url, method];
    if (body !== undefined) args.push(body);
    const p = spawn(H3_CLIENT, args, { env });
    let out = '', err = '', done = false;
    const timer = setTimeout(() => { if (!done) { done = true; p.kill('SIGKILL'); resolve({ code: null, timedOut: true, status: 0, body: '' }); } }, timeout);
    p.stdout.on('data', d => out += d.toString());
    p.stderr.on('data', d => err += d.toString());
    p.on('exit', (code) => {
      if (done) return; done = true; clearTimeout(timer);
      const idx = out.indexOf('\n');
      const status = idx >= 0 ? parseInt(out.slice(0, idx), 10) : 0;
      const respBody = idx >= 0 ? out.slice(idx + 1) : out;
      resolve({ code, timedOut: false, status, body: respBody, err });
    });
  });
}
function httpsGet(port, host, p) {
  return new Promise((resolve, reject) => {
    const r = https.request({ host: '127.0.0.1', port, path: p, method: 'GET', headers: { Host: host }, servername: host, rejectUnauthorized: false }, res => {
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode, body: Buffer.concat(chunks).toString('utf8') }));
    });
    r.on('error', reject);
    r.end();
  });
}

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'lucky-e2e-h3-'));
const dataDir = path.join(tmpRoot, 'data');
const docRoot = path.join(tmpRoot, 'docs');
const qlogDir = path.join(tmpRoot, 'qlog');
fs.mkdirSync(docRoot, { recursive: true });
const staticBody = 'b'.repeat(8192);
fs.writeFileSync(path.join(docRoot, 'static8k.bin'), staticBody);

let upstreamCalls = [];
const upstreamPort = 18721;
const upstream = http.createServer((request, response) => {
  const chunks = [];
  request.on('data', c => chunks.push(c));
  request.on('end', () => {
    const body = Buffer.concat(chunks).toString();
    upstreamCalls.push({ method: request.method, url: request.url, body });
    response.writeHead(200, { 'content-type': 'application/json', 'x-upstream': 'yes' });
    response.end(JSON.stringify({ method: request.method, url: request.url, body }));
  });
});
await new Promise(r => upstream.listen(upstreamPort, '127.0.0.1', r));

let serverProc;
let serverLog = '';
function startServer(extraEnv = {}) {
  serverLog = '';
  serverProc = spawn(BIN, [], {
    cwd: root,
    env: {
      ...process.env,
      LUCKY_LISTEN: `127.0.0.1:${PORT}`,
      LUCKY_TLS: '0',
      LUCKY_DATA_DIR: dataDir,
      LUCKY_WEB_DIR: path.join(root, 'web'),
      LUCKY_HTTP3_QLOG_DIR: qlogDir,
      LUCKY_HTTP3_CC: 'bbr',
      RUST_LOG: 'info',
      ...extraEnv,
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  serverProc.stdout.on('data', d => serverLog += d.toString());
  serverProc.stderr.on('data', d => serverLog += d.toString());
}
async function stopServer() {
  if (!serverProc) return;
  const p = serverProc; serverProc = null;
  p.kill('SIGTERM');
  await new Promise(r => { const t = setTimeout(() => { try { p.kill('SIGKILL'); } catch {} r(); }, 3000); p.on('exit', () => { clearTimeout(t); r(); }); });
}

try {
  startServer();
  check('lucky-rs admin server ready', await waitHttp());
  let r = await req('POST', '/lucky/api/login', { body: { account: 'lucky', password: 'lucky' } });
  // Fresh e2e config has no password override; default admin password from base config may differ.
  // Use openToken for all API calls instead of a session token.
  const ruleText = {
    RuleKey: 'h3text', RuleName: 'h3 text', Network: 'tcp4', ListenIP: '127.0.0.1', ListenPort: 18711,
    EnableTLS: true, Http3: true, Enable: true, IPFilterRule: 'disable',
    DefaultProxy: { Key: 'h3text', GroupKey: '', WebServiceType: 'textoutput', Enable: true, Locations: ['/'], Domains: ['*'], OtherParams: {} },
    ProxyList: [{ Key: 'subh3text', GroupKey: '', WebServiceType: 'textoutput', Enable: true, Locations: ['/'], Domains: ['*'], CustomOutputText: 'h3-ok', OtherParams: { CustomOutputContentType: 'text/plain', CustomOutputStatusCode: 200 } }],
  };
  const ruleProxy = {
    RuleKey: 'h3proxy', RuleName: 'h3 proxy', Network: 'tcp4', ListenIP: '127.0.0.1', ListenPort: 18712,
    EnableTLS: true, Http3: true, Enable: true, IPFilterRule: 'disable',
    DefaultProxy: { Key: 'h3proxy', GroupKey: '', WebServiceType: 'reverseproxy', Enable: true, Locations: ['/'], Domains: ['*'], OtherParams: {} },
    ProxyList: [{ Key: 'subh3proxy', GroupKey: '', WebServiceType: 'reverseproxy', Enable: true, Locations: [`http://127.0.0.1:${upstreamPort}`], Domains: ['*'], OtherParams: {} }],
  };
  const ruleFile = {
    RuleKey: 'h3file', RuleName: 'h3 file', Network: 'tcp4', ListenIP: '127.0.0.1', ListenPort: 18713,
    EnableTLS: true, Http3: true, Enable: true, IPFilterRule: 'disable',
    DefaultProxy: { Key: 'h3file', GroupKey: '', WebServiceType: 'fileServer', Enable: true, Locations: ['/'], Domains: ['*'], OtherParams: {} },
    ProxyList: [{ Key: 'subh3file', GroupKey: '', WebServiceType: 'fileServer', Enable: true, Locations: ['/'], Domains: ['*'], FileServerMountList: [{ Type: 'local', Param: docRoot, DisplayName: 'docs', Writable: true, IsLocalDir: true }], OtherParams: {} }],
  };
  for (const rl of [ruleText, ruleProxy, ruleFile]) {
    r = await req('POST', '/lucky/api/webservice/rules', { openToken: OPEN_TOKEN, body: rl });
    check(`create h3 rule ${rl.RuleKey}`, r.json?.ret === 0, r.text.slice(0, 200));
  }
  await sleep(400);
  check(
    'HTTP/3 listener logs advanced transport features',
    serverLog.includes('http3 listener ready on 127.0.0.1:18711 (cc=bbr, 0rtt=on, retry=true, gso=true, mtud=on, ack_freq=on, datagram=true)'),
    serverLog.slice(-600),
  );

  // 1. HTTP/3 text output + HTTP/1.1 TLS fallback on the same port
  let h3 = await runH3(18711, 'https://localhost/');
  check('HTTP/3 text rule returns 200/h3-ok', h3.status === 200 && h3.body === 'h3-ok', JSON.stringify(h3));
  await sleep(150);
  const qlogPath = path.join(qlogDir, 'lucky-http3-18711.sqlog');
  for (let i = 0; i < 20 && (!fs.existsSync(qlogPath) || fs.statSync(qlogPath).size === 0); i++) await sleep(50);
  check('HTTP/3 qlog capture writes events', fs.existsSync(qlogPath) && fs.statSync(qlogPath).size > 0, fs.existsSync(qlogPath) ? `size=${fs.statSync(qlogPath).size}` : 'missing');
  try {
    const h1 = await httpsGet(18711, 'localhost', '/');
    check('HTTP/1.1 TLS on same port still serves', h1.status === 200 && h1.body === 'h3-ok', JSON.stringify(h1));
  } catch (e) { check('HTTP/1.1 TLS on same port still serves', false, e.message); }

  // 2. HTTP/3 reverse proxy GET + POST body forwarding
  upstreamCalls = [];
  h3 = await runH3(18712, 'https://localhost/echo/path?q=1');
  check('HTTP/3 proxy GET forwards path/query', h3.status === 200 && h3.body.includes('"url":"/echo/path?q=1"') && h3.body.includes('"method":"GET"'), h3.body.slice(0, 200));
  h3 = await runH3(18712, 'https://localhost/echo/post?x=2', { method: 'POST', body: 'h3-post-body' });
  check('HTTP/3 proxy POST forwards body', h3.status === 200 && h3.body.includes('"body":"h3-post-body"') && h3.body.includes('"method":"POST"'), h3.body.slice(0, 200));
  check('HTTP/3 proxy upstream saw both requests', upstreamCalls.length === 2, JSON.stringify(upstreamCalls));

  // 3. HTTP/3 file server + HEAD
  h3 = await runH3(18713, 'https://localhost/static8k.bin');
  check('HTTP/3 file server serves 8K file', h3.status === 200 && h3.body.length === 8192 && h3.body === staticBody, `status=${h3.status} len=${h3.body.length}`);
  h3 = await runH3(18713, 'https://localhost/static8k.bin', { method: 'HEAD' });
  check('HTTP/3 file server HEAD returns empty body', h3.status === 200 && h3.body.length === 0, `status=${h3.status} len=${h3.body.length}`);
  h3 = await runH3(18713, 'https://localhost/static8k.bin', { header: 'Range: bytes=0-9' });
  check('HTTP/3 file server range request', h3.status === 206 && h3.body === 'b'.repeat(10), `status=${h3.status} len=${h3.body.length}`);

  // 4. HTTP/3 basic auth runs through the shared handler
  const ruleAuth = {
    RuleKey: 'h3auth', RuleName: 'h3 auth', Network: 'tcp4', ListenIP: '127.0.0.1', ListenPort: 18714,
    EnableTLS: true, Http3: true, Enable: true, IPFilterRule: 'disable',
    DefaultProxy: { Key: 'h3auth', GroupKey: '', WebServiceType: 'textoutput', Enable: true, Locations: ['/'], Domains: ['*'], OtherParams: {} },
    ProxyList: [{ Key: 'subh3auth', GroupKey: '', WebServiceType: 'textoutput', Enable: true, Locations: ['/'], Domains: ['*'], CustomOutputText: 'secret-ok', EnableBasicAuth: true, BasicAuthUserList: 'alice:secret', OtherParams: { CustomOutputContentType: 'text/plain', CustomOutputStatusCode: 200 } }],
  };
  r = await req('POST', '/lucky/api/webservice/rules', { openToken: OPEN_TOKEN, body: ruleAuth });
  check('create h3 auth rule', r.json?.ret === 0, r.text.slice(0, 200));
  await sleep(300);
  h3 = await runH3(18714, 'https://localhost/');
  check('HTTP/3 basic auth rejects missing credentials with 401', h3.status === 401, JSON.stringify({ status: h3.status, body: h3.body.slice(0, 100) }));
  h3 = await runH3(18714, 'https://localhost/', { header: 'Authorization: Basic YWxpY2U6c2VjcmV0' });
  check('HTTP/3 basic auth accepts valid credentials', h3.status === 200 && h3.body === 'secret-ok', JSON.stringify(h3));

  // 5. HTTP/3 hot reload: enable/disable Http3 on a live rule without restarting
  const ruleToggle = {
    RuleKey: 'h3toggle', RuleName: 'h3 toggle', Network: 'tcp4', ListenIP: '127.0.0.1', ListenPort: 18715,
    EnableTLS: true, Http3: false, Enable: true, IPFilterRule: 'disable',
    DefaultProxy: { Key: 'h3toggle', GroupKey: '', WebServiceType: 'textoutput', Enable: true, Locations: ['/'], Domains: ['*'], OtherParams: {} },
    ProxyList: [{ Key: 'subh3toggle', GroupKey: '', WebServiceType: 'textoutput', Enable: true, Locations: ['/'], Domains: ['*'], CustomOutputText: 'toggle-ok', OtherParams: { CustomOutputContentType: 'text/plain', CustomOutputStatusCode: 200 } }],
  };
  r = await req('POST', '/lucky/api/webservice/rules', { openToken: OPEN_TOKEN, body: ruleToggle });
  check('create TLS rule with Http3 disabled', r.json?.ret === 0, r.text.slice(0, 200));
  await sleep(250);
  let h1 = await httpsGet(18715, 'localhost', '/');
  check('HTTP/1.1 TLS works before enabling Http3', h1.status === 200 && h1.body === 'toggle-ok', JSON.stringify(h1));
  h3 = await runH3(18715, 'https://localhost/', { timeout: 1200 });
  check('HTTP/3 unavailable while Http3 is disabled', h3.timedOut || h3.code !== 0 || h3.status !== 200, JSON.stringify({ timedOut: h3.timedOut, code: h3.code, status: h3.status }));

  r = await req('PUT', '/lucky/api/webservice/rule/h3toggle', { openToken: OPEN_TOKEN, body: { ...ruleToggle, Http3: true } });
  check('hot update enables Http3', r.json?.ret === 0, r.text.slice(0, 200));
  await sleep(400);
  h3 = await runH3(18715, 'https://localhost/');
  check('HTTP/3 becomes available after hot reload', h3.status === 200 && h3.body === 'toggle-ok', JSON.stringify(h3));
  h1 = await httpsGet(18715, 'localhost', '/');
  check('HTTP/1.1 TLS still works after enabling Http3', h1.status === 200 && h1.body === 'toggle-ok', JSON.stringify(h1));

  r = await req('PUT', '/lucky/api/webservice/rule/h3toggle', { openToken: OPEN_TOKEN, body: { ...ruleToggle, Http3: false } });
  check('hot update disables Http3', r.json?.ret === 0, r.text.slice(0, 200));
  await sleep(300);
  h3 = await runH3(18715, 'https://localhost/', { timeout: 1200 });
  check('HTTP/3 unavailable after disabling via hot reload', h3.timedOut || h3.code !== 0 || h3.status !== 200, JSON.stringify({ timedOut: h3.timedOut, code: h3.code, status: h3.status }));

  // 6. Delete rule closes HTTP/3 endpoint
  r = await req('DELETE', '/lucky/api/webservice/rule/h3text', { openToken: OPEN_TOKEN });
  check('delete HTTP/3 rule', r.json?.ret === 0, r.text.slice(0, 200));
  await sleep(250);
  h3 = await runH3(18711, 'https://localhost/', { timeout: 1200 });
  check('HTTP/3 endpoint closes after rule delete', h3.timedOut || h3.code !== 0 || h3.status !== 200, JSON.stringify({ timedOut: h3.timedOut, code: h3.code, status: h3.status }));

  // 7. Transport tuning env overrides: congestion control, retry, GSO, datagram
  await stopServer();
  startServer({
    LUCKY_HTTP3_CC: 'cubic',
    LUCKY_HTTP3_RETRY: '0',
    LUCKY_HTTP3_GSO: '0',
    LUCKY_HTTP3_DATAGRAM: '0',
    LUCKY_HTTP3_IDLE_SECS: '20',
    LUCKY_HTTP3_KEEPALIVE_SECS: '3',
  });
  check('restarted server ready for HTTP/3 env overrides', await waitHttp());
  await sleep(300);
  check(
    'HTTP/3 env overrides reflected in transport setup',
    serverLog.includes('http3 listener ready on 127.0.0.1:18712 (cc=cubic, 0rtt=on, retry=false, gso=false, mtud=on, ack_freq=on, datagram=false)'),
    serverLog.slice(-600),
  );
  h3 = await runH3(18712, 'https://localhost/echo/after-restart');
  check('HTTP/3 still serves with cubic/no-retry/no-gso/no-datagram', h3.status === 200 && h3.body.includes('"url":"/echo/after-restart"'), h3.body.slice(0, 160));
} catch (e) {
  check('http3 e2e harness completed', false, e.stack || String(e));
} finally {
  await stopServer();
  upstream.close();
  try { fs.rmSync(tmpRoot, { recursive: true, force: true }); } catch {}
}

console.log(`\nHTTP/3 E2E RESULT: ${passed} passed, ${failed} failed`);
if (failed) { console.error(failures.join('\n')); process.exit(1); }
