// Verifies the locally running official Lucky 3.10.0 Go binary used as the
// parity oracle. Run: node scripts/check-official-oracle.mjs
// Env: OFFICIAL_ORIGIN (default http://127.0.0.1:16651),
//      OFFICIAL_ACCOUNT / OFFICIAL_PASSWORD (default 666 / 666),
//      OFFICIAL_HTTPS_PORT (default 16652).
import crypto from 'node:crypto';
import https from 'node:https';

const ORIGIN = process.env.OFFICIAL_ORIGIN || 'http://127.0.0.1:16651';
const ACCOUNT = process.env.OFFICIAL_ACCOUNT || '666';
const PASSWORD = process.env.OFFICIAL_PASSWORD || '666';
const HTTPS_PORT = Number(process.env.OFFICIAL_HTTPS_PORT || 16652);

let passed = 0, failed = 0;
const failures = [];
function check(name, cond, extra = '') {
  if (cond) { passed++; console.log(`  ok  ${name}`); }
  else { failed++; failures.push(`${name}${extra ? ': ' + extra : ''}`); console.log(`FAIL  ${name}${extra ? ': ' + extra : ''}`); }
}
async function json(method, path, { headers = {}, body } = {}) {
  const r = await fetch(ORIGIN + path, {
    method,
    headers: { 'Content-Type': 'application/json', ...headers },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await r.text();
  let data = null;
  try { data = JSON.parse(text); } catch {}
  return { status: r.status, json: data, text, contentType: r.headers.get('content-type') || '' };
}
function encryptLogin(ch, password) {
  const payload = JSON.stringify({
    account: ACCOUNT, password,
    challengeId: ch.challengeId, nonce: ch.nonce, twoFA: '',
  });
  return crypto.publicEncrypt({ key: ch.publicKey, padding: crypto.constants.RSA_PKCS1_PADDING }, Buffer.from(payload)).toString('base64');
}

async function main() {
  // 1. Frontend bootstrap
  const idx = await fetch(ORIGIN + '/');
  const html = await idx.text();
  const mainJs = (html.match(/\/static\/js\/lucky_main-[^"' ]+\.js/) || [])[0];
  check('official index served', idx.status === 200 && html.includes('<div id="app">'));
  check('official main bundle referenced', !!mainJs, html.slice(0, 120));
  if (mainJs) {
    const r = await fetch(ORIGIN + mainJs);
    const buf = await r.arrayBuffer();
    check('official main bundle served', r.status === 200 && buf.byteLength > 100000, `bytes=${buf.byteLength}`);
  }

  // 2. Challenge/login contract
  const noHeader = await fetch(ORIGIN + '/api/login/challenge');
  check('login challenge rejects missing session header', noHeader.status === 400, `status=${noHeader.status}`);
  const sess = crypto.randomBytes(32).toString('hex');
  const chR = await json('GET', '/api/login/challenge', { headers: { 'Lucky-Login-Session': sess } });
  const ch = chR.json || {};
  check('login challenge returns RSA challenge', chR.status === 200 && typeof ch.publicKey === 'string' && !!ch.challengeId && !!ch.nonce);

  const badSess = crypto.randomBytes(32).toString('hex');
  const chBad = (await json('GET', '/api/login/challenge', { headers: { 'Lucky-Login-Session': badSess } })).json;
  const bad = await json('POST', '/api/login', {
    headers: { 'Lucky-Login-Session': badSess },
    body: { challengeId: chBad.challengeId, cipherText: encryptLogin(chBad, 'wrong-password') },
  });
  check('wrong password rejected', bad.status === 200 && bad.json?.ret !== 0, bad.text.slice(0, 120));

  const goodSess = crypto.randomBytes(32).toString('hex');
  const chGood = (await json('GET', '/api/login/challenge', { headers: { 'Lucky-Login-Session': goodSess } })).json;
  const login = await json('POST', '/api/login', {
    headers: { 'Lucky-Login-Session': goodSess },
    body: { challengeId: chGood.challengeId, cipherText: encryptLogin(chGood, PASSWORD) },
  });
  check('admin login succeeds', login.status === 200 && login.json?.ret === 0 && typeof login.json?.token === 'string' && login.json.token.length > 100, login.text.slice(0, 160));
  const token = login.json?.token;
  const auth = token ? { 'Lucky-Admin-Token': token } : {};

  // 3. Authenticated module surfaces
  const info = await json('GET', '/api/info', { headers: auth });
  check('info endpoint', info.status === 200 && info.json?.ret === 0 && !!info.json?.info?.Version, JSON.stringify(info.json?.info || {}).slice(0, 120));
  const mods = await json('GET', '/api/modules/list', { headers: auth });
  check('modules list', mods.status === 200 && Array.isArray(mods.json?.Modules) && mods.json.Modules.length >= 20 &&
    ['reverseproxy', 'ddns', 'ssl', 'stun', 'ftpserver', 'webdav', 'logscenter', 'eventcenter', 'nativepasskey', 'luckyid'].every(m => mods.json.Modules.includes(m)),
    `count=${mods.json?.Modules?.length}`);
  for (const [path, keys] of [
    ['/api/baseconfigure', ['baseconfigure']],
    ['/api/status/module-overview', ['modules']],
    ['/api/logscenter/stats', ['stats']],
    ['/api/ipdb/items', ['list']],
    ['/api/webterminal/sessions', ['list']],
  ]) {
    const r = await json('GET', path, { headers: auth });
    const ok = r.status === 200 && (r.json?.ret === undefined || r.json.ret === 0) && keys.every(k => r.json && k in r.json);
    check(`GET ${path}`, ok, r.text.slice(0, 120));
  }

  // 4. HTTPS admin listener
  await new Promise((resolve) => {
    const req = https.get({ host: '127.0.0.1', port: HTTPS_PORT, path: '/', rejectUnauthorized: false }, (res) => {
      let n = 0; res.on('data', c => { n += c.length; });
      res.on('end', () => { check(`HTTPS admin listener :${HTTPS_PORT}`, res.statusCode === 200 && n > 1000, `status=${res.statusCode} bytes=${n}`); resolve(); });
    });
    req.on('error', (e) => { check(`HTTPS admin listener :${HTTPS_PORT}`, false, e.message); resolve(); });
    req.setTimeout(8000, () => { req.destroy(new Error('timeout')); });
  });
}

try {
  await main();
} catch (e) {
  failed++;
  failures.push('oracle unreachable: ' + e.message);
  console.log('FAIL  oracle unreachable:', e.message);
}
console.log(`\nOFFICIAL ORACLE CHECK: ${passed} passed, ${failed} failed`);
if (failed) { for (const f of failures) console.log(' - ' + f); process.exit(1); }
process.exit(0);
