// Dedicated restored-go G24 luckypanel / lightpanel / appearance E2E.
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';

const ROOT = path.resolve(import.meta.dirname, '..');
const BIN = process.env.LUCKY_BIN || path.join(ROOT, 'target/release/lucky-rs');
const WEB = process.env.LUCKY_WEB_DIR || path.join(ROOT, 'web');
const HTTP_PORT = Number(process.env.E2E_MISC_PORT || 19411);
const HTTPS_PORT = Number(process.env.E2E_MISC_HTTPS_PORT || 19412);
const PASSWORD = 'e2e-lp-pass-123';
const BASE = `http://127.0.0.1:${HTTP_PORT}`;
const LP = '/api/lightpanel/v1';
const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'restored-go-lp-'));
const dataDir = path.join(tmpRoot, 'data');
const fixtureDir = path.join(tmpRoot, 'lpfixture');
const badJsonDir = path.join(tmpRoot, 'lpbadjson');
fs.mkdirSync(fixtureDir, { recursive: true });
fs.mkdirSync(badJsonDir, { recursive: true });
const fixtureTemplate = {
  version: '1.0',
  settings: {
    title: 'LocalT', subtitle: 'LocalSub', logo: '', favicon: '',
    backgroundImages: [], custom: { k: 'v' }, configSchema: { num: { type: 'number', default: 3 } },
  },
  groups: [], sites: [],
};
fs.writeFileSync(path.join(fixtureDir, 'LuckyLightPanel.json'), JSON.stringify(fixtureTemplate));
fs.writeFileSync(path.join(badJsonDir, 'LuckyLightPanel.json'), '{not-json');

let proc = null, serverLog = '', passed = 0, failed = 0;
const failures = [];
function check(name, cond, extra = '') {
  if (cond) { passed++; console.log(`  ok  ${name}`); }
  else { failed++; failures.push(`${name}${extra ? ': ' + extra : ''}`); console.log(`FAIL  ${name}${extra ? ': ' + extra : ''}`); }
}
const sleep = ms => new Promise(r => setTimeout(r, ms));
function crc32(buf) {
  let c = 0xffffffff;
  for (const b of buf) {
    c ^= b;
    for (let k = 0; k < 8; k++) c = (c >>> 1) ^ ((c & 1) ? 0xedb88320 : 0);
  }
  return (c ^ 0xffffffff) >>> 0;
}
function pngChunk(type, data) {
  const len = Buffer.alloc(4); len.writeUInt32BE(data.length);
  const t = Buffer.from(type);
  const cr = Buffer.alloc(4); cr.writeUInt32BE(crc32(Buffer.concat([t, data])));
  return Buffer.concat([len, t, data, cr]);
}
function makePng(w = 2, h = 3, r = 200, g = 50, b = 50) {
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(w, 0); ihdr.writeUInt32BE(h, 4);
  ihdr[8] = 8; ihdr[9] = 2;
  const rows = [];
  for (let y = 0; y < h; y++) {
    const row = Buffer.alloc(1 + w * 3);
    for (let x = 0; x < w; x++) { row[1 + x * 3] = r; row[2 + x * 3] = g; row[3 + x * 3] = b; }
    rows.push(row);
  }
  const idat = zlib.deflateSync(Buffer.concat(rows));
  return Buffer.concat([
    Buffer.from('89504e470d0a1a0a', 'hex'),
    pngChunk('IHDR', ihdr), pngChunk('IDAT', idat), pngChunk('IEND', Buffer.alloc(0)),
  ]);
}
const sha256 = buf => crypto.createHash('sha256').update(buf).digest('hex');

async function start() {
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
  proc.stdout.on('data', d => serverLog += d);
  proc.stderr.on('data', d => serverLog += d);
  const startAt = Date.now();
  while (Date.now() - startAt < 15000) {
    try { const r = await fetch(BASE + '/lucky/version'); if (r.ok) return; } catch {}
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
async function api(method, p, { token, body, rawBody, headers = {} } = {}) {
  const h = { ...headers };
  if (token) h['Lucky-Admin-Token'] = token;
  let b;
  if (rawBody !== undefined) { if (!h['Content-Type']) h['Content-Type'] = 'application/json'; b = rawBody; }
  else if (body !== undefined) { if (!h['Content-Type']) h['Content-Type'] = 'application/json'; b = JSON.stringify(body); }
  const r = await fetch(BASE + p, { method, headers: h, body: b });
  const buf = Buffer.from(await r.arrayBuffer());
  const text = buf.toString('utf8');
  let json = null; try { json = JSON.parse(text); } catch {}
  return { status: r.status, ct: r.headers.get('content-type') || '', headers: r.headers, text, json, buf };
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
const isLPID = v => typeof v === 'string' && /^lp_[0-9a-f]{32}$/.test(v);

// Local fixture HTTP server for configtemplate, references and panel image links.
let fixtureHits = 0;
const refOK = { ok: true };
const fixtureServer = http.createServer((req, res) => {
  fixtureHits++;
  const u = new URL(req.url, 'http://127.0.0.1');
  if (u.pathname === '/LuckyLightPanel.json' || u.pathname === '/default/LuckyLightPanel.json') {
    res.setHeader('Content-Type', 'application/json');
    res.end(JSON.stringify({ ...fixtureTemplate, settings: { ...fixtureTemplate.settings, title: 'SrvTitle' } }));
    return;
  }
  if (u.pathname === '/ref-ok' || u.pathname === '/favicon.png') {
    if (u.pathname === '/favicon.png') {
      res.setHeader('Content-Type', 'image/png');
      res.end(makePng(2, 2, 10, 200, 30));
      return;
    }
    res.setHeader('Content-Type', 'application/json');
    res.end(JSON.stringify(refOK));
    return;
  }
  res.statusCode = 404;
  res.end('missing');
});
await new Promise(r => fixtureServer.listen(0, '127.0.0.1', r));
const FIX_PORT = fixtureServer.address().port;
const FIX_BASE = `http://127.0.0.1:${FIX_PORT}`;

let token = '';
let navIntent = '';
let settingsRevision = '';
let monitorID = '', monitorRevision = '';
let bgID1 = '', bgBuf1 = null;
let panelPersistID = '';
let pngRed = null, pngGreen = null, pngPersist = null, pngBuf1 = null;

try {
  await start();
  token = await login();

  // ------------------------------------------------------------------ public + auth
  {
    let r = await api('GET', '/frontendcontroll');
    check('public /frontendcontroll defaults', r.status === 200 && r.json?.ret === 0 && r.json?.FrontendAccent === 'blue' &&
      r.json?.FrontendTheme === '' && r.json?.FrontendLanguage === '' && r.json?.FrontendDirectoryPins === undefined &&
      r.json?.DirectoryPinsSupported === true && r.json?.FrontendAccentPalette === null && r.json?.PageTitlePrefix === '' &&
      r.json?.LoginAppearance?.config?.Version === 1 && r.json?.LoginAppearance?.config?.Layout?.Width === 420 &&
      r.json?.LoginAppearance?.config?.Card?.Radius === 20 && r.json?.LoginAppearance?.config?.CustomCSS?.Enabled === false &&
      r.json?.LoginAppearance?.config?.CustomCSS?.Source === '' && r.json?.LoginAppearance?.css === '',
      r.text.slice(0, 400));
    r = await api('GET', '/api/about-content', { token });
    check('about-content default 14246 bytes', r.status === 200 && r.buf.length === 14246 &&
      r.json?.version === 1 && Array.isArray(r.json?.cards) && r.json?.display?.maxPromotionItems === 5, `len=${r.buf.length}`);

    for (const [m, p, body] of [
      ['GET', `${LP}/panels`, undefined],
      ['GET', `${LP}/settings`, undefined],
      ['POST', '/api/webservice/luckypanel/navigation-intent', { parent: 'r' }],
      ['POST', '/api/webservice/lightpanel/configtemplate', { type: 'local', path: fixtureDir }],
      ['PUT', '/api/frontend-preferences', {}],
      ['GET', '/api/frontend-preferences/directory-pins', undefined],
      ['POST', '/api/loginappearance/preview', {}],
      ['GET', '/api/backgrounds', undefined],
      ['GET', '/api/about-content', undefined],
      ['GET', `/api/backgrounds/${'0'.repeat(64)}.png`, undefined],
    ]) {
      r = await api(m, p, { body });
      check(`unauth ${m} ${p} login invalid`, r.status === 200 && r.json?.ret === -1 && r.json?.msg === 'login invalid', r.text.slice(0, 160));
    }
    for (const [m, p, body] of [
      ['GET', '/api/webservice/lightpanel/configtemplate', undefined],
      ['PUT', '/api/webservice/lightpanel/configtemplate', { type: 'local' }],
      ['GET', '/api/webservice/luckypanel/navigation-intent', undefined],
      ['PUT', '/api/webservice/luckypanel/navigation-intent', {}],
      ['GET', '/api/frontend-preferences', undefined],
      ['PUT', '/api/frontend-preferences/directory-pins', {}],
      ['POST', '/api/frontend-preferences/directory-pins', {}],
      ['DELETE', '/api/frontend-preferences/directory-pins', undefined],
      ['PUT', '/api/loginappearance/preview', {}],
      ['GET', '/api/loginappearance/preview', undefined],
      ['POST', '/api/about-content', {}],
      ['PUT', '/api/backgrounds', undefined],
      ['DELETE', '/api/backgrounds', undefined],
    ]) {
      r = await api(m, p, { body });
      check(`wrong method unauth ${m} ${p} plain 404`, r.status === 404 && r.text.trim() === 'Are you ok？', `${r.status} ${r.text.slice(0, 80)}`);
    }
  }

  // ------------------------------------------------------------------ baseconfigure defaults
  {
    const r = await api('GET', '/api/baseconfigure', { token });
    check('baseconfigure GET defaults + login appearance', r.status === 200 && r.json?.ret === 0 &&
      r.json?.baseconfigure?.AdminAccount === 'lucky' && r.json?.baseconfigure?.AdminPassword === '********' &&
      r.json?.baseconfigure?.LoginAppearance?.Version === 1 &&
      r.json?.baseconfigure?.LoginAppearance?.Layout?.Horizontal === 'center' &&
      r.json?.baseconfigure?.FrontendAccent === '', r.text.slice(0, 300));
  }

  // ------------------------------------------------------------------ about-content
  {
    const customAbout = { version: 7, display: { maxPromotionItems: 2, promotionSelection: 'ordered' }, cards: [{ id: 'c1', title: 'Hello', html: '<b>Hi</b>' }] };
    let r = await api('PUT', '/api/about-content', { token, body: customAbout });
    check('about-content PUT success', r.status === 200 && r.json?.ret === 0 && r.json?.msg === '成功', r.text);
    r = await api('GET', '/api/about-content', { token });
    check('about-content GET custom persisted', r.status === 200 && r.json?.version === 7 &&
      r.json?.display?.maxPromotionItems === 2 && r.json?.cards?.[0]?.title === 'Hello', r.text.slice(0, 200));
    r = await api('POST', '/api/about-content', { token, body: customAbout });
    check('about-content POST 404 plain', r.status === 404 && r.text.trim() === 'Are you ok？', `${r.status} ${r.text}`);
  }

  // ------------------------------------------------------------------ directory pins
  {
    let r = await api('GET', '/api/frontend-preferences/directory-pins', { token });
    check('directory pins fresh', r.status === 200 && r.json?.ret === 0 && r.json?.configured === false && Array.isArray(r.json?.entryIds) && r.json.entryIds.length === 0, r.text);
    r = await api('PATCH', '/api/frontend-preferences/directory-pins', { token, body: {} });
    check('directory pins empty body 400 Invalid request', r.status === 400 && r.json?.ret === 1 && r.json?.msg === 'Invalid request', r.text);
    r = await api('PATCH', '/api/frontend-preferences/directory-pins', { token, rawBody: 'null', headers: { 'Content-Type': 'application/json' } });
    check('directory pins null 400', r.status === 400 && r.json?.msg === 'Invalid request', r.text);
    r = await api('PATCH', '/api/frontend-preferences/directory-pins', { token, body: { entryId: 'abc' } });
    check('directory pins missing pinned 400', r.status === 400 && r.json?.msg === 'Invalid request', r.text);
    r = await api('PATCH', '/api/frontend-preferences/directory-pins', { token, body: { entryId: 'abc', pinned: 'true' } });
    check('directory pins wrong pinned type 400', r.status === 400 && r.json?.msg === 'Invalid request', r.text);
    r = await api('PATCH', '/api/frontend-preferences/directory-pins', { token, body: { importEntryIds: [] } });
    check('directory pins import empty 400 无效请求', r.status === 400 && r.json?.ret === 1 && r.json?.msg === '无效请求', r.text);
    r = await api('PATCH', '/api/frontend-preferences/directory-pins', { token, body: { importEntryIds: ['x', 'y'] } });
    check('directory pins import two', r.status === 200 && r.json?.configured === true && r.json?.entryIds?.join(',') === 'x,y' && r.json?.ret === 0, r.text);
    r = await api('PATCH', '/api/frontend-preferences/directory-pins', { token, body: { importEntryIds: ['z'] } });
    check('directory pins import after configured 409', r.status === 409 && r.json?.ret === 1 && r.json?.code === 'directory_pins_already_configured' &&
      r.json?.configured === true && r.json?.entryIds?.join(',') === 'x,y', r.text);
    r = await api('PATCH', '/api/frontend-preferences/directory-pins', { token, body: { entryId: 'a', pinned: true } });
    check('directory pins prepend', r.status === 200 && r.json?.entryIds?.join(',') === 'a,x,y', r.text);
    r = await api('PATCH', '/api/frontend-preferences/directory-pins', { token, body: { entryId: 'x', pinned: false } });
    check('directory pins remove', r.status === 200 && r.json?.entryIds?.join(',') === 'a,y', r.text);
    r = await api('PATCH', '/api/frontend-preferences/directory-pins', { token, body: { entryId: 'a', pinned: true } });
    check('directory pins dedupe prepend', r.status === 200 && r.json?.entryIds?.join(',') === 'a,y', r.text);
  }

  // ------------------------------------------------------------------ frontend preferences
  {
    let r = await api('PUT', '/api/frontend-preferences', { token, body: {} });
    check('frontend prefs PUT {} default shape', r.status === 200 && r.json?.ret === 0 && r.json?.preferences?.FrontendAccent === 'blue' &&
      r.json?.preferences?.FrontendAccentPalette === null && r.json?.preferences?.LoginAppearance?.config?.Version === 1 &&
      r.json?.preferences?.LoginAppearance?.css === '' && r.json?.preferences?.PageTitlePrefix === '' &&
      r.json?.preferences?.Background === null && r.json?.preferences?.BackgroundBlur === 0,
      r.text.slice(0, 300));
    r = await api('PUT', '/api/frontend-preferences', { token, body: { theme: 'dark:blue:soft', language: ' en_US ', accent: 'FOREST' } });
    check('frontend prefs valid theme/lang/accent', r.status === 200 && r.json?.ret === 0 &&
      r.json?.preferences?.FrontendTheme === 'dark:blue:soft' &&
      r.json?.preferences?.FrontendLanguage === 'en_US' &&
      r.json?.preferences?.FrontendAccent === 'forest', r.text.slice(0, 300));
    r = await api('PUT', '/api/frontend-preferences', { token, body: { accent: 'bad' } });
    check('frontend prefs invalid accent ret2', r.json?.ret === 2 && r.json?.msg === 'FrontendAccentInvalid', r.text);
    for (const t of ['tech-blue:blue', 'light:forest-green', 'dark:dark', 'auto', 'DARK', 'light:blue:', ':blue', 'light::soft']) {
      r = await api('PUT', '/api/frontend-preferences', { token, body: { theme: t } });
      check(`frontend prefs invalid theme ${t}`, r.json?.ret === 2 && r.json?.msg === 'Invalid frontend theme', r.text);
    }
    r = await api('PUT', '/api/frontend-preferences', { token, body: { language: 'fr_FR' } });
    check('frontend prefs invalid language ret3', r.json?.ret === 3 && r.json?.msg === 'Invalid frontend language', r.text);
    r = await api('PUT', '/api/frontend-preferences', { token, body: { accent: 1 } });
    check('frontend prefs invalid payload 400', r.status === 400 && r.json?.ret === 1 && r.json?.msg === 'Invalid frontend preferences payload', r.text);
    for (const t of ['light', 'dark', 'pure-black', 'tech-blue', 'forest-green', 'manly-pink', 'turquoise-mint', 'dusk-orange', 'frost-lavender', 'graphite-cyan', 'light:blue', 'dark:forest', 'pure-black:blue', 'light:blue:soft']) {
      r = await api('PUT', '/api/frontend-preferences', { token, body: { theme: t } });
      check(`frontend prefs accepts theme ${t}`, r.json?.ret === 0 && r.json?.preferences?.FrontendTheme === t, r.text.slice(0, 160));
    }
    r = await api('GET', '/frontendcontroll');
    check('frontendcontroll reflects preferences', r.json?.FrontendTheme === 'light:blue:soft' && r.json?.FrontendLanguage === 'en_US' && r.json?.FrontendAccent === 'forest', r.text.slice(0, 300));
    r = await api('PUT', '/api/frontend-preferences', { token, body: { theme: 'dark:blue:soft', language: 'en_US', accent: 'forest' } });
    check('frontend prefs restore', r.json?.ret === 0);
  }

  // ------------------------------------------------------------------ login appearance preview
  {
    let r = await api('POST', '/api/loginappearance/preview', { token, body: {} });
    check('preview {} empty css', r.status === 200 && r.json?.ret === 0 && r.json?.css === '', r.text);
    r = await api('POST', '/api/loginappearance/preview', { token, rawBody: 'null', headers: { 'Content-Type': 'application/json' } });
    check('preview null empty css', r.status === 200 && r.json?.ret === 0 && r.json?.css === '', r.text);
    r = await api('POST', '/api/loginappearance/preview', { token });
    check('preview missing body 400', r.status === 400 && r.json?.ret === 1 && r.json?.msg === 'LoginAppearanceInvalid', r.text);
    r = await api('POST', '/api/loginappearance/preview', { token, body: { Version: 1, Layout: { Width: 319 } } });
    check('preview width range diagnostic', r.json?.ret === 1 && r.json?.msg === 'LoginAppearanceInvalid' &&
      r.json?.diagnostic?.field === 'Layout.Width' && r.json?.diagnostic?.line === 1 && r.json?.diagnostic?.column === 1 && r.json?.diagnostic?.code === 'range', r.text);
    r = await api('POST', '/api/loginappearance/preview', { token, body: { Version: 2 } });
    check('preview version 2 diagnostic', r.json?.diagnostic?.field === 'Version' && r.json?.diagnostic?.code === 'version', r.text);
    r = await api('POST', '/api/loginappearance/preview', { token, body: { Version: null } });
    check('preview version null accepted', r.json?.ret === 0 && r.json?.css === '', r.text);
    r = await api('POST', '/api/loginappearance/preview', { token, body: { Layout: { Horizontal: 'top' } } });
    check('preview layout enum diagnostic', r.json?.diagnostic?.field === 'Layout' && r.json?.diagnostic?.code === 'enum', r.text);
    r = await api('POST', '/api/loginappearance/preview', { token, body: { Layout: { OffsetX: 101 } } });
    check('preview offsetx range diagnostic', r.json?.diagnostic?.field === 'Layout.OffsetX' && r.json?.diagnostic?.code === 'range', r.text);
    r = await api('POST', '/api/loginappearance/preview', { token, body: { Card: { Style: 'bad' } } });
    check('preview card enum diagnostic', r.json?.diagnostic?.field === 'Card' && r.json?.diagnostic?.code === 'enum', r.text);
    r = await api('POST', '/api/loginappearance/preview', { token, body: { Background: { Mask: 81 } } });
    check('preview mask range diagnostic', r.json?.diagnostic?.field === 'Background.Mask' && r.json?.diagnostic?.code === 'range', r.text);
    r = await api('POST', '/api/loginappearance/preview', { token, body: { Background: { BackgroundImage: 'not-a-url' } } });
    check('preview background image url diagnostic', r.json?.diagnostic?.field === 'Background.BackgroundImage' && r.json?.diagnostic?.code === 'url', r.text);
    r = await api('POST', '/api/loginappearance/preview', { token, body: { Background: { Background: { Source: 'bad', Mode: 'bad', Fit: 'bad' } } } });
    check('preview nested background fields unvalidated', r.json?.ret === 0 && r.json?.css === '', r.text);
    r = await api('POST', '/api/loginappearance/preview', { token, body: { CustomCSS: { Enabled: true, Source: '[data-login-part="foo"]{color:red}' } } });
    check('preview CSS selector diagnostic', r.json?.diagnostic?.field === 'CustomCSS.Source' && r.json?.diagnostic?.line === 1 &&
      r.json?.diagnostic?.column === 25 && r.json?.diagnostic?.code === 'selector', r.text);
    r = await api('POST', '/api/loginappearance/preview', { token, body: { CustomCSS: { Enabled: true, Source: '[data-login-part="card"]{font-size:1px}' } } });
    check('preview CSS property diagnostic', r.json?.diagnostic?.field === 'CustomCSS.Source' && r.json?.diagnostic?.code === 'property', r.text);
    r = await api('POST', '/api/loginappearance/preview', { token, body: { CustomCSS: { Enabled: true, Source: '[data-login-part="card"]{color:var(--other)}' } } });
    check('preview CSS var diagnostic', r.json?.diagnostic?.field === 'CustomCSS.Source' && r.json?.diagnostic?.code === 'value', r.text);
    r = await api('POST', '/api/loginappearance/preview', { token, body: { CustomCSS: { Enabled: true, Source: '/* c */ [data-login-part="card"]:hover,[data-login-part="logo"]{color:red;border-radius:12px}@media (max-width: 768px){[data-login-part="root"]{color:blue}}' } } });
    check('preview CSS canonical output', r.json?.ret === 0 &&
      r.json?.css === '.login-appearance-scope#lucky-login-appearance [data-login-part="card"]:hover,.login-appearance-scope#lucky-login-appearance [data-login-part="logo"]{color:red;border-radius:12px;}@media (max-width:768px){.login-appearance-scope#lucky-login-appearance[data-login-part="root"]{color:blue;}}', r.text);
    r = await api('POST', '/api/loginappearance/preview', { token, body: { CustomCSS: { Enabled: false, Source: '[data-login-part="foo"]{color:red}' } } });
    check('preview CSS disabled ignores source', r.json?.ret === 0 && r.json?.css === '', r.text);
    r = await api('POST', '/api/loginappearance/preview', { token, body: { CustomCSS: { Enabled: true, Source: 'a'.repeat(32769) } } });
    check('preview CSS length diagnostic', r.json?.diagnostic?.field === 'CustomCSS.Source' && r.json?.diagnostic?.column === 1 && r.json?.diagnostic?.code === 'length', r.text.slice(0, 200));
  }

  // ------------------------------------------------------------------ baseconfigure palette + login CSS save
  {
    let r = await api('GET', '/api/baseconfigure', { token });
    const bc = r.json.baseconfigure;
    const rev0 = r.json.snapshotRevision;
    const badWidth = JSON.parse(JSON.stringify(bc));
    badWidth.LoginAppearance.Layout.Width = 999;
    r = await api('PUT', '/api/baseconfigure', { token, body: badWidth });
    check('baseconfigure invalid LoginAppearance', r.json?.ret === 1 && r.json?.msg === 'LoginAppearanceInvalid' && r.json?.diagnostic?.field === 'Layout.Width' && r.json?.diagnostic?.code === 'range', r.text.slice(0, 300));
    r = await api('GET', '/api/baseconfigure', { token });
    check('baseconfigure invalid did not bump revision', r.json?.snapshotRevision === rev0);
    const badPalette = JSON.parse(JSON.stringify(bc));
    badPalette.FrontendAccentPalette = { forest: { Name: 'X', Color: 'bad', BackgroundMode: 'custom' } };
    r = await api('PUT', '/api/baseconfigure', { token, body: badPalette });
    check('baseconfigure invalid palette', r.json?.ret === 1 && r.json?.msg === 'FrontendAccentPaletteInvalid', r.text);
    const badAccent = JSON.parse(JSON.stringify(bc));
    badAccent.FrontendAccent = 'bad';
    r = await api('PUT', '/api/baseconfigure', { token, body: badAccent });
    check('baseconfigure invalid accent', r.json?.ret === 1 && r.json?.msg === 'FrontendAccentInvalid', r.text);
    const good = JSON.parse(JSON.stringify(bc));
    good.LoginAppearance.CustomCSS = { Enabled: true, Source: '[data-login-part="card"]{color:red;border-radius:12px;}' };
    good.LoginAppearance.Background.Background.ImageIDs = ['bg1'];
    good.FrontendAccent = 'forest';
    good.FrontendAccentPalette = { forest: { Name: 'Mine', Color: '#112233', BackgroundMode: 'custom', LightBackground: '#ffffff', DarkBackground: '#000000' } };
    good.PageTitlePrefix = 'LP ';
    r = await api('PUT', '/api/baseconfigure', { token, body: good });
    check('baseconfigure valid appearance save', r.json?.ret === 0 && r.json?.snapshotRevision === rev0 + 1, r.text.slice(0, 400));
    r = await api('GET', '/api/baseconfigure', { token });
    check('baseconfigure retains CustomCSS.Source and palette', r.json?.baseconfigure?.LoginAppearance?.CustomCSS?.Enabled === true &&
      r.json?.baseconfigure?.LoginAppearance?.CustomCSS?.Source === '[data-login-part="card"]{color:red;border-radius:12px;}' &&
      r.json?.baseconfigure?.FrontendAccentPalette?.forest?.Color === '#112233' &&
      r.json?.baseconfigure?.PageTitlePrefix === 'LP ', r.text.slice(0, 500));
    r = await api('GET', '/frontendcontroll');
    check('frontendcontroll compiled CSS + sanitized source + palette', r.json?.LoginAppearance?.config?.CustomCSS?.Enabled === true &&
      r.json?.LoginAppearance?.config?.CustomCSS?.Source === '' &&
      r.json?.LoginAppearance?.css === '.login-appearance-scope#lucky-login-appearance [data-login-part="card"]{color:red;border-radius:12px;}' &&
      r.json?.FrontendAccent === 'forest' && r.json?.FrontendAccentPalette?.forest?.Name === 'Mine' &&
      r.json?.PageTitlePrefix === 'LP ', r.text.slice(0, 500));
  }

  // ------------------------------------------------------------------ configtemplate
  {
    let hits0 = fixtureHits;
    let r = await api('POST', '/api/webservice/lightpanel/configtemplate', { token, body: { type: 'local', path: fixtureDir } });
    check('configtemplate local dir', r.json?.ret === 0 && r.json?.template?.settings?.title === 'LocalT', r.text.slice(0, 300));
    r = await api('POST', '/api/webservice/lightpanel/configtemplate', { token, body: { type: 'local', path: fixtureDir + '/' } });
    check('configtemplate local trailing slash', r.json?.ret === 0 && r.json?.template?.settings?.title === 'LocalT');
    r = await api('POST', '/api/webservice/lightpanel/configtemplate', { token, body: { type: 'local', path: path.join(fixtureDir, 'LuckyLightPanel.json') } });
    check('configtemplate local file error', r.json?.ret === 2 && /not a directory/.test(r.json?.msg || ''), r.text.slice(0, 300));
    r = await api('POST', '/api/webservice/lightpanel/configtemplate', { token, body: { type: 'local', path: path.join(tmpRoot, 'missing') } });
    check('configtemplate local missing error', r.json?.ret === 2 && /no such file or directory/.test(r.json?.msg || ''), r.text.slice(0, 300));
    r = await api('POST', '/api/webservice/lightpanel/configtemplate', { token, body: { type: 'local', path: badJsonDir } });
    check('configtemplate local invalid JSON ret3', r.json?.ret === 3 && r.json?.msg === 'invalid JSON format', r.text);
    r = await api('POST', '/api/webservice/lightpanel/configtemplate', { token, body: { type: 'local' } });
    check('configtemplate local missing path', r.json?.ret === 2 && r.json?.msg === 'local path not configured', r.text);
    r = await api('POST', '/api/webservice/lightpanel/configtemplate', { token, body: { type: 'rclone', rcloneKey: '', rcloneRoot: '' } });
    check('configtemplate rclone unavailable', r.json?.ret === 2 && r.json?.msg === 'rclone module not available', r.text);
    r = await api('POST', '/api/webservice/lightpanel/configtemplate', { token, body: { type: 'store', storeKey: '', storeRoot: '' } });
    check('configtemplate store no key', r.json?.ret === 2 && r.json?.msg === 'store key not configured', r.text);
    r = await api('POST', '/api/webservice/lightpanel/configtemplate', { token, body: { type: 'store', storeKey: 'x', storeRoot: '' } });
    check('configtemplate store missing key item', r.json?.ret === 2 && r.json?.msg === "doesn't match key [x] item", r.text);
    const hitsBeforeHttp = fixtureHits;
    r = await api('POST', '/api/webservice/lightpanel/configtemplate', { token, body: { type: 'http', path: FIX_BASE } });
    check('configtemplate http base', r.json?.ret === 0 && r.json?.template?.settings?.title === 'SrvTitle' && fixtureHits === hitsBeforeHttp + 1, r.text.slice(0, 300));
    r = await api('POST', '/api/webservice/lightpanel/configtemplate', { token, body: { type: 'http', path: FIX_BASE + '/default/' } });
    check('configtemplate http subpath trailing slash', r.json?.ret === 0 && r.json?.template?.settings?.title === 'SrvTitle');
    r = await api('POST', '/api/webservice/lightpanel/configtemplate', { token, body: { type: 'http', path: FIX_BASE + '/missing' } });
    check('configtemplate http 404 ret2', r.json?.ret === 2 && r.json?.msg === 'http request failed with status: 404', r.text);
    r = await api('POST', '/api/webservice/lightpanel/configtemplate', { token, body: { type: 'http', path: 'not-a-url' } });
    check('configtemplate unsupported protocol', r.json?.ret === 2 && /unsupported protocol scheme/.test(r.json?.msg || ''), r.text);
    r = await api('POST', '/api/webservice/lightpanel/configtemplate', { token, body: { type: 'http', path: 'http://127.0.0.1:1' } });
    check('configtemplate connection refused', r.json?.ret === 2 && /dial tcp/.test(r.json?.msg || ''), r.text.slice(0, 300));
    r = await api('POST', '/api/webservice/lightpanel/configtemplate', { token, body: {} });
    check('configtemplate default 404 ret2', r.json?.ret === 2 && r.json?.msg === 'http request failed with status: 404', r.text);
  }

  // ------------------------------------------------------------------ navigation intent + candidates
  {
    let r = await api('POST', '/api/webservice/luckypanel/navigation-intent', { token, body: { parent: 'rule1' } });
    check('navigation-intent parent -> lp id', r.status === 200 && r.json?.ret === 0 && isLPID(r.json?.intent), r.text);
    navIntent = r.json.intent;
    r = await api('POST', '/api/webservice/luckypanel/navigation-intent', { token, body: { parent: 'rule1', sub: 'sub1', defaultRule: true, extra: 1 } });
    check('navigation-intent sub/defaultRule/extra accepted', r.json?.ret === 0 && isLPID(r.json?.intent), r.text);
    const badBodies = [
      ['raw empty', ''], ['raw null', 'null'], ['raw {}', '{}'], ['raw bad json', 'not json'],
      ['parent empty', JSON.stringify({ parent: '' })], ['parent num', JSON.stringify({ parent: 123 })],
      ['sub num', JSON.stringify({ parent: 'r', sub: 123 })], ['defaultRule string', JSON.stringify({ parent: 'r', defaultRule: 'true' })],
    ];
    for (const [label, raw] of badBodies) {
      r = await api('POST', '/api/webservice/luckypanel/navigation-intent', { token, rawBody: raw, headers: { 'Content-Type': 'application/json' } });
      check(`navigation-intent invalid ${label} 400 empty`, r.status === 400 && r.buf.length === 0, `${r.status} ${r.text.slice(0, 80)}`);
    }
    r = await api('GET', `${LP}/candidates?kind=webNavigation&intent=${navIntent}`, { token });
    check('global candidates webNavigation with valid intent', r.status === 200 && Array.isArray(r.json?.data) && r.json.data.length === 0 && isLPID(r.json?.requestId), r.text);
    r = await api('GET', `${LP}/candidates?kind=webNavigation`, { token });
    check('global candidates webNavigation no intent', r.status === 200 && Array.isArray(r.json?.data) && r.json.data.length === 0, r.text);
    r = await api('GET', `${LP}/candidates?kind=webNavigation&intent=lp_${'0'.repeat(32)}`, { token });
    check('global candidates unknown intent 404', r.status === 404 && r.json?.error?.code === 'resourceNotFound' && isLPID(r.json?.requestId), r.text);
    r = await api('GET', `${LP}/candidates?kind=user&intent=${navIntent}`, { token });
    check('global candidates user with intent 404', r.status === 404 && r.json?.error?.code === 'resourceNotFound', r.text);
    r = await api('GET', `${LP}/candidates?kind=mount`, { token });
    check('global candidates mount empty', r.status === 200 && r.json?.data?.length === 0);
    r = await api('GET', `${LP}/candidates?kind=resource`, { token });
    check('global candidates resource 400', r.status === 400 && r.json?.error?.code === 'invalidRequest', r.text);
    r = await api('GET', `${LP}/candidates`, { token });
    check('global candidates missing kind 400', r.status === 400 && r.json?.error?.code === 'invalidRequest', r.text);
  }

  // ------------------------------------------------------------------ lightpanel settings/references/listener
  {
    let r = await api('GET', `${LP}/settings`, { token });
    const d = r.json?.data;
    check('settings fresh shape', r.status === 200 && isLPID(d?.revision) && isLPID(r.json?.requestId) &&
      d?.capabilities?.cron === true && d?.capabilities?.docker === false && d?.capabilities?.wol === true &&
      d?.network?.prefixes?.length === 6 && d?.network?.trustedProxies?.length === 0 &&
      d?.listener?.address === '' && d?.listening?.address === '' &&
      d?.retention?.maxBytes === 268435456 && d?.retention?.rawDays === 7 && d?.retention?.hourlyDays === 90 &&
      d?.retention?.dailyDays === 365 && d?.retention?.processDays === 5 &&
      Array.isArray(d?.references) && d.references.length === 0 && Array.isArray(d?.referenceStatus) && d.referenceStatus.length === 0 &&
      d?.historyStatus?.cleaning === false && d?.historyStatus?.releasedBytes === 0 && typeof d?.usedBytes === 'number' && d.usedBytes >= 429,
      r.text.slice(0, 600));
    settingsRevision = d.revision;
    for (const [label, args] of [
      ['empty', { rawBody: '', headers: { 'Content-Type': 'application/json' } }],
      ['null', { rawBody: 'null', headers: { 'Content-Type': 'application/json' } }],
      ['missing rev', { body: { retention: d.retention, network: d.network, references: [] } }],
      ['stale rev', { body: { expectedRevision: 'lp_' + '0'.repeat(32), retention: d.retention, network: d.network, references: [] } }],
    ]) {
      r = await api('PUT', `${LP}/settings`, { token, ...args });
      check(`settings PUT ${label} 409 revisionConflict`, r.status === 409 && r.json?.error?.code === 'revisionConflict', r.text);
    }
    r = await api('PUT', `${LP}/settings`, { token, body: { expectedRevision: settingsRevision, retention: { ...d.retention, maxBytes: 8388607 }, network: d.network, references: [] } });
    check('settings retention maxBytes too small 400', r.status === 400 && r.json?.error?.code === 'invalidRequest', r.text);
    r = await api('PUT', `${LP}/settings`, { token, body: { expectedRevision: settingsRevision, retention: { ...d.retention, rawDays: 0 }, network: d.network, references: [] } });
    check('settings retention rawDays 0 400', r.status === 400 && r.json?.error?.code === 'invalidRequest', r.text);
    r = await api('PUT', `${LP}/settings`, { token, body: { expectedRevision: settingsRevision, retention: d.retention, network: { prefixes: ['bad'], trustedProxies: [] }, references: [] } });
    check('settings prefix bad 400', r.status === 400 && r.json?.error?.code === 'invalidRequest', r.text);
    r = await api('PUT', `${LP}/settings`, { token, body: { expectedRevision: settingsRevision, retention: d.retention, network: { prefixes: ['10.0.0.0/8'], trustedProxies: ['127.0.0.1'] }, references: [] } });
    check('settings trusted proxy without CIDR 400', r.status === 400 && r.json?.error?.code === 'invalidRequest', r.text);
    r = await api('PUT', `${LP}/settings`, { token, body: { expectedRevision: settingsRevision, retention: d.retention, network: d.network, references: [{ label: 'A', url: FIX_BASE + '/ref-ok' }, { label: 'B', url: 'http://127.0.0.1:1/x' }, { label: 'C', url: 'http://example.com' }] } });
    check('settings references >2 400', r.status === 400 && r.json?.error?.code === 'invalidRequest', r.text);
    r = await api('PUT', `${LP}/settings`, { token, body: { expectedRevision: settingsRevision, retention: d.retention, network: d.network, references: [{ label: 'A', url: FIX_BASE + '/ref-ok' }, { label: 'B', url: FIX_BASE + '/ref-ok' }] } });
    check('settings duplicate reference url 400', r.status === 400 && r.json?.error?.code === 'invalidRequest', r.text);
    r = await api('PUT', `${LP}/settings`, { token, body: { expectedRevision: settingsRevision, retention: d.retention, network: { prefixes: ['10.0.0.0/8'], trustedProxies: ['127.0.0.0/8'] }, listener: { address: 'bad:addr', tls: false }, references: [] } });
    check('settings bad listener 400', r.status === 400 && r.json?.error?.code === 'invalidRequest', r.text);
    r = await api('PUT', `${LP}/settings`, { token, body: {
      expectedRevision: settingsRevision,
      network: { prefixes: ['10.0.0.0/8'], trustedProxies: ['127.0.0.0/8'] },
      retention: { maxBytes: 134217728, rawDays: 1, hourlyDays: 90, dailyDays: 365, processDays: 5 },
      references: [{ label: 'A', url: FIX_BASE + '/ref-ok' }, { label: 'B', url: 'http://127.0.0.1:1/x' }],
    } });
    check('settings valid PUT', r.status === 200 && isLPID(r.json?.data?.revision) && r.json.data.revision !== settingsRevision &&
      r.json?.data?.network?.prefixes?.join(',') === '10.0.0.0/8' &&
      r.json?.data?.network?.trustedProxies?.join(',') === '127.0.0.0/8' &&
      r.json?.data?.retention?.maxBytes === 134217728 && r.json?.data?.retention?.rawDays === 1 &&
      r.json?.data?.references?.length === 2 &&
      r.json?.data?.referenceStatus?.length === 2 && r.json.data.referenceStatus.every(x => x.reachable === false) &&
      typeof r.json?.data?.usedBytes === 'number', r.text.slice(0, 700));
    settingsRevision = r.json?.data?.revision || settingsRevision;
    r = await api('POST', `${LP}/network/references/check`, { token, body: {} });
    check('references check results + persisted status shape', r.status === 200 && Array.isArray(r.json?.data) && r.json.data.length === 2 &&
      r.json.data[0].reachable === true && typeof r.json.data[0].checkedAt === 'number' && r.json.data[0].lastSuccess === r.json.data[0].checkedAt &&
      r.json.data[1].reachable === false && r.json.data[1].lastFailure === r.json.data[1].checkedAt, r.text);
    r = await api('GET', `${LP}/settings`, { token });
    check('references status persisted without revision bump', r.json?.data?.revision === settingsRevision &&
      r.json?.data?.referenceStatus?.[0]?.reachable === true && r.json?.data?.referenceStatus?.[1]?.reachable === false, r.text.slice(0, 600));
    r = await api('GET', `${LP}/listener`, { token });
    check('GET listener 405 Method Not Allowed', r.status === 405 && r.text === 'Method Not Allowed\n', `${r.status} ${JSON.stringify(r.text)}`);
    r = await api('PUT', `${LP}/listener`, { token, body: {} });
    check('PUT listener empty 409', r.status === 409 && r.json?.error?.code === 'revisionConflict', r.text);
    r = await api('PUT', `${LP}/listener`, { token, body: { expectedRevision: settingsRevision, listener: { address: '127.0.0.1:0', tls: false } } });
    check('PUT listener port 0 400', r.status === 400 && r.json?.error?.code === 'invalidRequest', r.text);
    r = await api('PUT', `${LP}/listener`, { token, body: { expectedRevision: settingsRevision, listener: { address: '', tls: false } } });
    check('PUT listener valid keeps settings', r.status === 200 && r.json?.data?.revision !== settingsRevision &&
      r.json?.data?.network?.prefixes?.join(',') === '10.0.0.0/8' && r.json?.data?.references?.length === 2 &&
      r.json?.data?.listener?.address === '', r.text.slice(0, 600));
    settingsRevision = r.json?.data?.revision || settingsRevision;
  }

  // ------------------------------------------------------------------ monitor library
  {
    let r = await api('GET', `${LP}/monitor-library/types`, { token });
    check('monitor types shape', r.status === 200 && Array.isArray(r.json?.data) && r.json.data.length === 14 &&
      r.json.data[0].kind === 'serverReachability' && r.json.data[1].kind === 'http' && r.json.data[13].kind === 'logCount' &&
      r.json.data[0].title === '服务器可达性' && isLPID(r.json?.requestId), r.text.slice(0, 300));
    r = await api('GET', `${LP}/monitor-library/definitions`, { token });
    check('monitor definitions empty', r.status === 200 && Array.isArray(r.json?.data) && r.json.data.length === 0 && isLPID(r.json?.requestId), r.text);
    for (const [label, body] of [
      ['empty', {}],
      ['bad kind', { title: 'X', kind: 'bad', enabled: false, periodSeconds: 60, timeoutSeconds: 5 }],
      ['empty title', { title: '', kind: 'http', enabled: true, periodSeconds: 60, timeoutSeconds: 5, target: FIX_BASE + '/ref-ok', expectedStatus: 200 }],
      ['period 0', { title: 'X', kind: 'http', enabled: true, periodSeconds: 0, timeoutSeconds: 5, target: FIX_BASE + '/ref-ok', expectedStatus: 200 }],
      ['bad http target', { title: 'X', kind: 'http', enabled: true, periodSeconds: 60, timeoutSeconds: 5, target: 'not-url', expectedStatus: 200 }],
      ['missing expectedStatus', { title: 'X', kind: 'http', enabled: true, periodSeconds: 60, timeoutSeconds: 5, target: FIX_BASE + '/ref-ok' }],
    ]) {
      r = await api('POST', `${LP}/monitor-library/definitions`, { token, body });
      check(`monitor create invalid ${label} 400`, r.status === 400 && r.json?.error?.code === 'invalidRequest', r.text);
    }
    const httpMonitor = { title: 'M1', kind: 'http', enabled: true, periodSeconds: 60, timeoutSeconds: 5, target: FIX_BASE + '/ref-ok', port: 80, expect: 'ok', expectedStatus: 200 };
    r = await api('POST', `${LP}/monitor-library/definitions`, { token, body: httpMonitor });
    const m = r.json?.data?.monitor;
    check('monitor create http', r.status === 201 && isLPID(m?.id) && isLPID(m?.revision) &&
      m?.title === 'M1' && m?.kind === 'http' && m?.enabled === true && m?.periodSeconds === 60 && m?.timeoutSeconds === 5 &&
      m?.target === FIX_BASE + '/ref-ok' && m?.port === 80 && m?.expect === 'ok' && m?.expectedStatus === 200 &&
      m?.credentialsConfigured === false && m?.collectProcesses === false &&
      m?.latest?.time === 0 && m?.latest?.state === 'unknown' && m?.latest?.reason === 'awaitingObservation' && isLPID(r.json?.requestId),
      r.text.slice(0, 500));
    monitorID = m.id; monitorRevision = m.revision;
    r = await api('GET', `${LP}/monitor-library/definitions`, { token });
    check('monitor list after create', r.status === 200 && r.json?.data?.length === 1 && r.json.data[0].id === monitorID && r.json.data[0].revision === monitorRevision, r.text.slice(0, 400));
    r = await api('PUT', `${LP}/monitor-library/definitions/${monitorID}`, { token, body: { ...httpMonitor, expectedRevision: 'lp_' + '0'.repeat(32) } });
    check('monitor update stale 409', r.status === 409 && r.json?.error?.code === 'revisionConflict', r.text);
    r = await api('PUT', `${LP}/monitor-library/definitions/${monitorID}`, { token, body: { ...httpMonitor, title: 'M1b', expectedStatus: 204, expectedRevision: monitorRevision } });
    check('monitor update valid', r.status === 200 && r.json?.data?.monitor?.id === monitorID &&
      r.json.data.monitor.title === 'M1b' && r.json.data.monitor.expectedStatus === 204 &&
      isLPID(r.json?.data?.monitor?.revision) && r.json.data.monitor.revision !== monitorRevision, r.text.slice(0, 400));
    const oldRev = monitorRevision; monitorRevision = r.json?.data?.monitor?.revision || monitorRevision;
    r = await api('PUT', `${LP}/monitor-library/definitions/${monitorID}`, { token, body: { ...httpMonitor, expectedRevision: oldRev } });
    check('monitor update old revision 409', r.status === 409 && r.json?.error?.code === 'revisionConflict', r.text);
    r = await api('GET', `${LP}/monitor-library/definitions/${monitorID}/history?tier=window&from=${Date.now() - 86400000}`, { token });
    check('monitor history array', r.status === 200 && Array.isArray(r.json?.data) && r.json.data.length > 0 &&
      typeof r.json.data[0].time === 'number' && r.json.data[0].windowMs === 3600000 && r.json.data[0].state === 'unknown', r.text.slice(0, 300));
    r = await api('GET', `${LP}/monitor-library/definitions/missing/history`, { token });
    check('monitor missing history 404', r.status === 404 && r.json?.error?.code === 'resourceNotFound', r.text);
    r = await api('DELETE', `${LP}/monitor-library/definitions/${monitorID}?expectedRevision=bad`, { token });
    check('monitor delete bad rev 409', r.status === 409 && r.json?.error?.code === 'revisionConflict', r.text);
    r = await api('DELETE', `${LP}/monitor-library/definitions/${monitorID}?expectedRevision=${encodeURIComponent(monitorRevision)}`, { token });
    check('monitor delete valid 204', r.status === 204 && r.buf.length === 0, `${r.status} len=${r.buf.length}`);
    r = await api('DELETE', `${LP}/monitor-library/definitions/missing?expectedRevision=x`, { token });
    check('monitor delete missing 404', r.status === 404 && r.json?.error?.code === 'resourceNotFound', r.text);
    r = await api('POST', `${LP}/monitor-library/definitions`, { token, body: { title: 'DNS1', kind: 'dns', enabled: false, periodSeconds: 60, timeoutSeconds: 5, dnsName: 'example.com' } });
    check('monitor create dns', r.status === 201 && r.json?.data?.monitor?.kind === 'dns' && r.json.data.monitor.dnsName === 'example.com' && r.json.data.monitor.enabled === false, r.text.slice(0, 400));
    r = await api('POST', `${LP}/monitor-library/definitions`, { token, body: { title: 'TCP1', kind: 'tcp', enabled: false, periodSeconds: 60, timeoutSeconds: 5, target: '127.0.0.1', port: 80 } });
    check('monitor create tcp', r.status === 201 && r.json?.data?.monitor?.port === 80 && r.json.data.monitor.target === '127.0.0.1', r.text.slice(0, 400));
  }

  // ------------------------------------------------------------------ panels lifecycle
  {
    let r = await api('GET', `${LP}/panels`, { token });
    check('panels fresh empty', r.status === 200 && Array.isArray(r.json?.data) && r.json.data.length === 0 && isLPID(r.json?.requestId), r.text);
    r = await api('POST', `${LP}/panels`, { token, body: {} });
    check('panel create empty 400', r.status === 400 && r.json?.error?.code === 'invalidRequest', r.text);
    r = await api('POST', `${LP}/panels`, { token, body: { title: 'P', extra: 1 } });
    check('panel create unknown field 400', r.status === 400 && r.json?.error?.code === 'invalidRequest', r.text);
    r = await api('POST', `${LP}/panels`, { token, body: { title: 'Panel One' } });
    const p = r.json?.data;
    check('panel create shape', r.status === 201 && isLPID(p?.panelId) && isLPID(p?.draftRevision) && p?.publishedRevision === '' &&
      p?.draft?.autoIcons === true && p?.draft?.title === 'Panel One' &&
      p?.draft?.features?.join(',') === 'navigation' && Array.isArray(p?.draft?.anonymousFeatures) && p.draft.anonymousFeatures.length === 0 &&
      p?.draft?.audienceRefs === null && p?.draft?.groupPriority === null &&
      p?.draft?.frontend?.package === 'default' && typeof p?.draft?.frontend?.appearance === 'object' &&
      typeof p?.draft?.userFrontends === 'object' && p?.draft?.layouts?.length === 2 &&
      p?.draft?.layouts?.[0]?.title === '匿名访客' && p?.draft?.layouts?.[0]?.target?.kind === 'anonymous' &&
      p?.draft?.layouts?.[1]?.title === '登录默认' && p?.draft?.layouts?.[1]?.target?.kind === 'signedInDefault' &&
      p?.draft?.layouts?.[0]?.files?.published?.mode === '' && p?.draft?.layouts?.[0]?.files?.published?.entries === null &&
      p?.draft?.layouts?.[0]?.files?.workspace?.entries === null && p?.draft?.layouts?.[0]?.files?.actions === null &&
      typeof p?.draft?.monitors === 'object' && typeof p?.draft?.services === 'object' &&
      isLPID(r.json?.requestId), r.text.slice(0, 700));
    const pid = p.panelId;
    let rev = p.draftRevision;
    r = await api('GET', `${LP}/panels`, { token });
    check('panel list summary', r.status === 200 && r.json?.data?.length === 1 && r.json.data[0].panelId === pid &&
      r.json.data[0].title === 'Panel One' && r.json.data[0].draftRevision === rev && r.json.data[0].publishedRevision === '', r.text);
    r = await api('GET', `${LP}/panels/${pid}`, { token });
    check('panel get matches', r.status === 200 && r.json?.data?.panelId === pid && r.json.data.draftRevision === rev && r.json.data.draft.title === 'Panel One', r.text.slice(0, 400));
    for (const [label, args] of [
      ['empty', { rawBody: '', headers: { 'Content-Type': 'application/json' } }],
      ['null', { rawBody: 'null', headers: { 'Content-Type': 'application/json' } }],
      ['missing rev', { body: { draft: p.draft } }],
      ['stale rev', { body: { expectedRevision: 'lp_' + '0'.repeat(32), draft: p.draft } }],
    ]) {
      r = await api('PUT', `${LP}/panels/${pid}`, { token, ...args });
      check(`panel PUT ${label} 409`, r.status === 409 && r.json?.error?.code === 'revisionConflict', r.text);
    }
    r = await api('PUT', `${LP}/panels/${pid}`, { token, body: { expectedRevision: rev, draft: { title: '' } } });
    check('panel PUT empty title 400', r.status === 400 && r.json?.error?.code === 'invalidRequest', r.text);
    r = await api('PUT', `${LP}/panels/${pid}`, { token, body: { expectedRevision: rev, draft: { ...p.draft, extra: 1 } } });
    check('panel PUT extra draft key 400', r.status === 400 && r.json?.error?.code === 'invalidRequest', r.text);
    const draft2 = JSON.parse(JSON.stringify(p.draft));
    draft2.autoIcons = false; draft2.title = 'Renamed'; draft2.features = ['navigation', 'monitoring'];
    r = await api('PUT', `${LP}/panels/${pid}`, { token, body: { expectedRevision: rev, draft: draft2 } });
    check('panel PUT valid changes', r.status === 200 && isLPID(r.json?.data?.draftRevision) && r.json.data.draftRevision !== rev &&
      r.json.data.draft.title === 'Renamed' && r.json.data.draft.autoIcons === false && r.json.data.publishedRevision === '', r.text.slice(0, 400));
    rev = r.json.data.draftRevision;
    const draft3 = JSON.parse(JSON.stringify(draft2)); delete draft3.autoIcons; draft3.title = 'Renamed2';
    r = await api('PUT', `${LP}/panels/${pid}`, { token, body: { expectedRevision: rev, draft: draft3 } });
    check('panel PUT omit autoIcons accepted', r.status === 200 && r.json?.data?.draft?.title === 'Renamed2' && !('autoIcons' in r.json.data.draft), r.text.slice(0, 400));
    rev = r.json.data.draftRevision;
    const storedDraft = r.json.data.draft;
    r = await api('POST', `${LP}/panels/${pid}/release`, { token, body: {} });
    check('panel release empty 409', r.status === 409 && r.json?.error?.code === 'revisionConflict', r.text);
    r = await api('POST', `${LP}/panels/${pid}/release`, { token, body: { expectedRevision: rev } });
    check('panel release valid', r.status === 200 && r.json?.data?.publishedRevision === rev && r.json.data.draftRevision === rev, r.text.slice(0, 400));
    r = await api('POST', `${LP}/panels/${pid}/release`, { token, body: { expectedRevision: rev, expectedPublishedRevision: '' } });
    check('panel release wrong published revision 409', r.status === 409 && r.json?.error?.code === 'revisionConflict', r.text);
    r = await api('POST', `${LP}/panels/${pid}/release`, { token, body: { expectedRevision: rev, expectedPublishedRevision: rev } });
    check('panel release idempotent matching published', r.status === 200 && r.json?.data?.publishedRevision === rev, r.text.slice(0, 300));

    // candidates
    r = await api('GET', `${LP}/panels/${pid}/candidates`, { token });
    check('panel candidates missing kind 400', r.status === 400 && r.json?.error?.code === 'invalidRequest', r.text);
    for (const k of ['webNavigation', 'user', 'group', 'mount']) {
      r = await api('GET', `${LP}/panels/${pid}/candidates?kind=${k}`, { token });
      check(`panel candidates ${k} empty`, r.status === 200 && Array.isArray(r.json?.data) && r.json.data.length === 0 && isLPID(r.json?.requestId), r.text);
    }
    r = await api('GET', `${LP}/panels/${pid}/candidates?kind=webNavigation&intent=${navIntent}`, { token });
    check('panel candidates webNavigation with intent', r.status === 200 && r.json?.data?.length === 0, r.text);
    r = await api('GET', `${LP}/panels/${pid}/candidates?kind=user&intent=${navIntent}`, { token });
    check('panel candidates user with intent 404', r.status === 404 && r.json?.error?.code === 'resourceNotFound', r.text);
    r = await api('GET', `${LP}/panels/${pid}/candidates?kind=webNavigation&intent=lp_${'0'.repeat(32)}`, { token });
    check('panel candidates unknown intent 404', r.status === 404 && r.json?.error?.code === 'resourceNotFound', r.text);
    r = await api('GET', `${LP}/panels/${pid}/candidates?kind=resource`, { token });
    check('panel candidates resource 400', r.status === 400 && r.json?.error?.code === 'invalidRequest', r.text);

    // frontends
    r = await api('GET', `${LP}/panels/${pid}/frontends`, { token });
    const fe = r.json?.data;
    check('panel frontends default manifest', r.status === 200 && Array.isArray(fe) && fe.length === 1 && fe[0].id === 'default' &&
      fe[0].manifest?.name === 'LuckyPanel 默认主题' && fe[0].manifest?.version === '1.0.0' &&
      fe[0].manifest?.apiVersion === 'v1' && fe[0].manifest?.features?.includes('navigation') &&
      fe[0].manifest?.configSchema?.backgroundStyle?.default === 'gardenMist', r.text.slice(0, 400));
    r = await api('POST', `${LP}/panels/${pid}/frontends?kind=theme`, { token, rawBody: 'notzip', headers: { 'Content-Type': 'application/octet-stream' } });
    check('panel frontend upload bad zip 400', r.status === 400 && r.json?.error?.code === 'invalidRequest', r.text);
    r = await api('POST', `${LP}/panels/${pid}/frontends?kind=theme`, { token, rawBody: '', headers: { 'Content-Type': 'application/octet-stream' } });
    check('panel frontend upload empty 400', r.status === 400 && r.json?.error?.code === 'invalidRequest', r.text);
    r = await api('GET', `${LP}/panels/${pid}/frontends/default/download`, { token });
    const defaultZip = r.buf;
    check('panel frontend default download zip', r.status === 200 && r.ct === 'application/zip' && defaultZip.length > 1000 && defaultZip[0] === 0x50 && defaultZip[1] === 0x4b, `len=${defaultZip.length} ct=${r.ct}`);
    r = await api('GET', `${LP}/panels/${pid}/frontends/default/download?kind=theme`, { token });
    const exportedThemeZip = r.buf;
    check('panel frontend theme export download zip', r.status === 200 && r.ct === 'application/zip' && exportedThemeZip.length > 100 && exportedThemeZip.length < defaultZip.length && exportedThemeZip[0] === 0x50 && exportedThemeZip[1] === 0x4b, `len=${exportedThemeZip.length} ct=${r.ct}`);
    r = await api('GET', `${LP}/panels/${pid}/frontends/theme/download`, { token });
    check('panel frontend download unknown 404', r.status === 404 && r.json?.error?.code === 'resourceNotFound', r.text);
    r = await api('POST', `${LP}/panels/${pid}/frontends?kind=theme`, { token, rawBody: defaultZip, headers: { 'Content-Type': 'application/zip' } });
    check('panel frontend upload app zip rejected 400', r.status === 400 && r.json?.error?.code === 'invalidRequest', r.text);
    r = await api('POST', `${LP}/panels/${pid}/frontends?kind=theme`, { token, rawBody: exportedThemeZip, headers: { 'Content-Type': 'application/zip' } });
    const customFeID = r.json?.data?.id;
    check('panel frontend upload valid theme zip', r.status === 201 && isLPID(customFeID) && r.json?.data?.manifest?.name === 'LuckyPanel 默认主题' && r.json?.data?.manifest?.themeApiVersion === 'v1' && r.json?.data?.manifest?.configSchema?.backgroundStyle?.default === 'gardenMist', r.text.slice(0, 400));
    r = await api('GET', `${LP}/panels/${pid}/frontends/${customFeID}/download`, { token });
    check('panel frontend custom download', r.status === 200 && r.ct === 'application/zip' && r.buf.length === exportedThemeZip.length, `len=${r.buf.length}`);
    r = await api('GET', `${LP}/panels/${pid}/frontends`, { token });
    check('panel frontends lists custom entry', r.status === 200 && Array.isArray(r.json?.data) && r.json.data.length === 2 && r.json.data.some(x => x.id === customFeID && x.manifest?.name === 'LuckyPanel 默认主题'), r.text.slice(0, 400));

    // bindings / mounts / metric-fields
    r = await api('GET', `${LP}/panels/${pid}/bindings`, { token });
    check('panel bindings empty', r.status === 200 && Array.isArray(r.json?.data) && r.json.data.length === 0, r.text);
    for (const [label, body] of [
      ['empty', {}],
      ['root', { title: 'T', path: '/', writable: false }],
      ['tmp', { title: 'T', path: '/tmp', writable: false }],
      ['title empty', { title: '', path: '/workspace', writable: false }],
    ]) {
      r = await api('POST', `${LP}/panels/${pid}/mounts`, { token, body });
      check(`panel mount invalid ${label} 400`, r.status === 400 && r.json?.error?.code === 'invalidRequest', r.text);
    }
    r = await api('POST', `${LP}/panels/${pid}/mounts`, { token, body: { title: 'Work', path: '/workspace', writable: true } });
    const binding = r.json?.data;
    check('panel mount valid', r.status === 201 && isLPID(binding?.bindingRef) && binding.title === 'Work' && binding.kind === 'mount' && binding.writable === true, r.text);
    const bindingRef = binding.bindingRef;
    r = await api('GET', `${LP}/panels/${pid}/bindings`, { token });
    check('panel bindings includes mount', r.status === 200 && r.json?.data?.length === 1 && r.json.data[0].bindingRef === bindingRef, r.text);
    r = await api('GET', `${LP}/panels/${pid}/bindings/${bindingRef}/metric-fields`, { token });
    check('panel metric fields known binding', r.status === 200 && Array.isArray(r.json?.data), r.text);
    r = await api('GET', `${LP}/panels/${pid}/bindings/missing/metric-fields`, { token });
    check('panel metric fields missing 404', r.status === 404 && r.json?.error?.code === 'resourceNotFound', r.text);
    r = await api('POST', `${LP}/panels/${pid}/bindings`, { token, body: { candidateRef: 'bad' } });
    check('panel bindings unknown candidateRef 404', r.status === 404 && r.json?.error?.code === 'resourceNotFound', r.text);

    // images
    pngRed = makePng(2, 3, 200, 50, 50);
    pngGreen = makePng(1, 1, 10, 200, 30);
    r = await api('GET', `${LP}/panels/${pid}/images`, { token });
    check('panel images empty', r.status === 200 && Array.isArray(r.json?.data) && r.json.data.length === 0, r.text);
    {
      const fd = new FormData();
      fd.append('file', new Blob([pngRed], { type: 'image/png' }), 'red.png');
      const fr = await fetch(`${BASE}${LP}/panels/${pid}/images/uploads`, { method: 'POST', headers: { 'Lucky-Admin-Token': token }, body: fd });
      const t = await fr.text();
      check('panel image upload multipart rejected 400', fr.status === 400 && t.includes('invalidRequest'), `${fr.status} ${t.slice(0, 160)}`);
    }
    r = await api('POST', `${LP}/panels/${pid}/images/uploads?name=myicon.png`, { token, rawBody: pngRed, headers: { 'Content-Type': 'image/png' } });
    const img1 = r.json?.data;
    check('panel image upload raw named', r.status === 201 && isLPID(img1?.ref) && img1.name === 'myicon.png' && img1.kind === 'local' && isLPID(r.json?.requestId), r.text);
    r = await api('POST', `${LP}/panels/${pid}/images/uploads`, { token, rawBody: pngGreen, headers: { 'Content-Type': 'image/png' } });
    const img2 = r.json?.data;
    check('panel image upload raw default name', r.status === 201 && isLPID(img2?.ref) && img2.name === '图片' && img2.kind === 'local', r.text);
    r = await api('POST', `${LP}/panels/${pid}/images/uploads`, { token, rawBody: Buffer.from('hello'), headers: { 'Content-Type': 'text/plain' } });
    check('panel image upload text 400', r.status === 400 && r.json?.error?.code === 'invalidRequest', r.text);
    r = await api('GET', `${LP}/panels/${pid}/images`, { token });
    check('panel images list', r.status === 200 && r.json?.data?.length === 2 &&
      r.json.data[0].ref === img1.ref && r.json.data[0].name === 'myicon.png' &&
      r.json.data[1].ref === img2.ref && r.json.data[1].name === '图片', r.text);
    r = await api('GET', `${LP}/panels/${pid}/images/${img1.ref}/content`, { token });
    check('panel image content bytes', r.status === 200 && r.ct === 'image/png' && r.buf.equals(pngRed), `status=${r.status} ct=${r.ct} len=${r.buf.length}`);
    r = await api('GET', `${LP}/panels/${pid}/images/myicon.png/content`, { token });
    check('panel image content by name 404', r.status === 404 && r.json?.error?.code === 'resourceNotFound', r.text);
    r = await api('POST', `${LP}/panels/${pid}/images/${img1.ref}/localize`, { token, body: {} });
    check('panel image localize local', r.status === 200 && r.json?.data?.ref === img1.ref && r.json.data.kind === 'local', r.text);
    r = await api('POST', `${LP}/panels/${pid}/images/links`, { token, body: { url: 'not-a-url' } });
    check('panel image link invalid url 400', r.status === 400 && r.json?.error?.code === 'invalidRequest', r.text);
    r = await api('POST', `${LP}/panels/${pid}/images/links`, { token, body: {} });
    check('panel image link empty 400', r.status === 400 && r.json?.error?.code === 'invalidRequest', r.text);
    r = await api('POST', `${LP}/panels/${pid}/images/links`, { token, body: { url: FIX_BASE + '/favicon.png', saveLocally: true, discover: false, allowLAN: false } });
    check('panel image link localhost disallowed 503', r.status === 503 && r.json?.error?.code === 'sourceUnavailable', r.text);
    r = await api('POST', `${LP}/panels/${pid}/images/links`, { token, body: { url: FIX_BASE + '/favicon.png', saveLocally: true, discover: true, allowLAN: true } });
    check('panel image link discover+save 400', r.status === 400 && r.json?.error?.code === 'invalidRequest', r.text);
    r = await api('POST', `${LP}/panels/${pid}/images/links`, { token, body: { url: FIX_BASE + '/favicon.png', saveLocally: false, discover: false, allowLAN: true } });
    check('panel image link fetch succeed', r.status === 201 && isLPID(r.json?.data?.ref) && r.json.data.kind === 'link', r.text);

    // previews / templates / navigation import
    r = await api('POST', `${LP}/panels/${pid}/previews`, { token, body: {} });
    check('panel preview 503 sourceUnavailable', r.status === 503 && r.json?.error?.code === 'sourceUnavailable', r.text);
    r = await api('GET', `${LP}/panels/${pid}/previews`, { token });
    check('panel preview GET 404 plain', r.status === 404, r.text);
    r = await api('GET', `${LP}/panels/${pid}/templates`, { token });
    check('panel templates unknown 404 plain', r.status === 404 && r.text.length > 0, `${r.status} ${JSON.stringify(r.text)}`);
    r = await api('POST', `${LP}/panels/nope/previews`, { token, body: {} });
    check('panel preview unknown panel 404', r.status === 404 && r.json?.error?.code === 'resourceNotFound', r.text);
    r = await api('POST', `${LP}/panels/${pid}/navigation/import`, { token, body: { expectedRevision: 'lp_' + '0'.repeat(32), candidateRefs: [] } });
    check('nav import stale rev 409', r.status === 409 && r.json?.error?.code === 'revisionConflict', r.text);
    r = await api('POST', `${LP}/panels/${pid}/navigation/import`, { token, body: { expectedRevision: rev, layoutRef: '', groupRef: '', newGroup: '', candidateRefs: [], choices: {} } });
    check('nav import empty candidates 400', r.status === 400 && r.json?.error?.code === 'invalidRequest', r.text);
    r = await api('POST', `${LP}/panels/${pid}/navigation/import`, { token, body: { expectedRevision: rev, layoutRef: '', groupRef: '', newGroup: '', candidateRefs: [navIntent], choices: {} } });
    check('nav import unknown candidate 404', r.status === 404 && r.json?.error?.code === 'resourceNotFound', r.text);
    r = await api('POST', `${LP}/panels/${pid}/navigation/import`, { token, body: { expectedRevision: rev, layoutRef: storedDraft.layouts[0].id, groupRef: '', newGroup: 'NewG', candidateRefs: [navIntent], choices: {} } });
    check('nav import newGroup inconsistent 400', r.status === 400 && r.json?.error?.code === 'invalidRequest', r.text);

    // delete panel
    r = await api('DELETE', `${LP}/panels/${pid}`, { token });
    check('panel delete missing rev 409', r.status === 409 && r.json?.error?.code === 'revisionConflict', r.text);
    r = await api('DELETE', `${LP}/panels/${pid}?expectedRevision=bad`, { token });
    check('panel delete bad rev 409', r.status === 409 && r.json?.error?.code === 'revisionConflict', r.text);
    r = await api('DELETE', `${LP}/panels/${pid}?expectedRevision=${encodeURIComponent(rev)}`, { token });
    check('panel delete valid 204', r.status === 204 && r.buf.length === 0, `${r.status} len=${r.buf.length}`);
    r = await api('GET', `${LP}/panels/${pid}`, { token });
    check('panel get after delete 404', r.status === 404 && r.json?.error?.code === 'resourceNotFound', r.text);
    r = await api('DELETE', `${LP}/panels/missing?expectedRevision=x`, { token });
    check('panel delete missing 404', r.status === 404 && r.json?.error?.code === 'resourceNotFound', r.text);
  }

  // ------------------------------------------------------------------ backgrounds
  {
    pngBuf1 = makePng(2, 3, 200, 50, 50);
    let r = await api('GET', '/api/backgrounds', { token });
    check('backgrounds fresh empty', r.status === 200 && Array.isArray(r.json?.assets) && r.json.assets.length === 0 && r.json?.ret === 0, r.text);
    {
      const fd = new FormData();
      fd.append('other', new Blob([pngBuf1], { type: 'image/png' }), 'red.png');
      const fr = await fetch(BASE + '/api/backgrounds', { method: 'POST', headers: { 'Lucky-Admin-Token': token }, body: fd });
      const t = await fr.text(); let j = null; try { j = JSON.parse(t); } catch {}
      check('backgrounds wrong field invalid', j?.ret === 1 && j?.msg === 'BackgroundInvalidFile', `${fr.status} ${t}`);
    }
    {
      const fd = new FormData();
      fd.append('file', new Blob([]), 'empty.png');
      const fr = await fetch(BASE + '/api/backgrounds', { method: 'POST', headers: { 'Lucky-Admin-Token': token }, body: fd });
      const t = await fr.text(); let j = null; try { j = JSON.parse(t); } catch {}
      check('backgrounds empty file too large msg', j?.ret === 1 && j?.msg === 'BackgroundFileTooLarge', `${fr.status} ${t}`);
    }
    {
      const fd = new FormData();
      fd.append('file', new Blob([Buffer.from('not-a-png')], { type: 'image/png' }), 'bad.png');
      const fr = await fetch(BASE + '/api/backgrounds', { method: 'POST', headers: { 'Lucky-Admin-Token': token }, body: fd });
      const t = await fr.text(); let j = null; try { j = JSON.parse(t); } catch {}
      check('backgrounds corrupt png invalid', j?.ret === 1 && j?.msg === 'BackgroundInvalidFile', `${fr.status} ${t}`);
    }
    bgID1 = sha256(pngBuf1) + '.png';
    {
      const fd = new FormData();
      fd.append('file', new Blob([pngBuf1], { type: 'image/png' }), 'red.png');
      const fr = await fetch(BASE + '/api/backgrounds', { method: 'POST', headers: { 'Lucky-Admin-Token': token }, body: fd });
      const j = await fr.json();
      check('backgrounds upload valid png', fr.status === 200 && j?.ret === 0 && j?.asset?.id === bgID1 &&
        j.asset.name === 'red.png' && j.asset.size === pngBuf1.length && j.asset.width === 2 && j.asset.height === 3, JSON.stringify(j));
    }
    {
      const fd = new FormData();
      fd.append('file', new Blob([pngBuf1], { type: 'image/png' }), 'other-name.png');
      const fr = await fetch(BASE + '/api/backgrounds', { method: 'POST', headers: { 'Lucky-Admin-Token': token }, body: fd });
      const j = await fr.json();
      check('backgrounds dedupe returns original asset', j?.ret === 0 && j?.asset?.id === bgID1 && j.asset.name === 'red.png', JSON.stringify(j));
    }
    pngGreen = makePng(1, 1, 5, 100, 200);
    let bgID2 = sha256(pngGreen) + '.png';
    {
      const fd = new FormData();
      fd.append('file', new Blob([pngGreen], { type: 'image/png' }), 'green.png');
      const fr = await fetch(BASE + '/api/backgrounds', { method: 'POST', headers: { 'Lucky-Admin-Token': token }, body: fd });
      const j = await fr.json();
      check('backgrounds second upload', j?.ret === 0 && j?.asset?.id === bgID2 && j.asset.name === 'green.png', JSON.stringify(j));
    }
    r = await api('GET', '/api/backgrounds', { token });
    check('backgrounds list two', r.json?.assets?.length === 2 && r.json.assets[0].id === bgID1 && r.json.assets[1].id === bgID2, r.text.slice(0, 400));
    r = await api('GET', `/api/backgrounds/${bgID1}`, { token });
    check('backgrounds content bytes headers', r.status === 200 && r.ct === 'image/png' && r.headers.get('cache-control') === 'no-store' && r.buf.equals(pngBuf1), `status=${r.status} ct=${r.ct} cc=${r.headers.get('cache-control')} len=${r.buf.length}`);
    r = await api('GET', `/api/backgrounds/${bgID1}?thumbnail=1`, { token });
    check('backgrounds thumbnail jpeg', r.status === 200 && r.ct === 'image/jpeg' && r.buf.length > 100 && r.buf[0] === 0xff && r.buf[1] === 0xd8, `ct=${r.ct} len=${r.buf.length}`);
    r = await api('GET', `/api/backgrounds/${bgID1}?thumb=1`, { token });
    check('backgrounds thumb=1 ignored', r.status === 200 && r.ct === 'image/png' && r.buf.equals(pngBuf1));
    r = await api('GET', '/api/backgrounds/missing.png', { token });
    check('backgrounds content missing 404 empty', r.status === 404 && r.buf.length === 0, `${r.status} len=${r.buf.length}`);
    r = await api('DELETE', '/api/backgrounds/missing.png', { token });
    check('backgrounds delete missing msg', r.status === 200 && r.json?.ret === 1 && r.json?.msg === 'BackgroundInvalidFile', r.text);
    r = await api('DELETE', `/api/backgrounds/${bgID2}`, { token });
    check('backgrounds delete valid response', r.status === 200 && r.json?.ret === 0 && r.json?.assets?.length === 1 &&
      r.json.assets[0].id === bgID1 && Array.isArray(r.json?.availableImageIDs) && r.json.availableImageIDs.length === 1 &&
      r.json.availableImageIDs[0] === bgID1, r.text.slice(0, 400));
    r = await api('GET', `/api/backgrounds/${bgID2}`, { token });
    check('backgrounds deleted content 404', r.status === 404 && r.buf.length === 0, `${r.status}`);
  }

  // ------------------------------------------------------------------ create persistent panel state for restart
  {
    let r = await api('POST', `${LP}/panels`, { token, body: { title: 'Persist Panel' } });
    panelPersistID = r.json?.data?.panelId;
    let rev = r.json?.data?.draftRevision;
    const draft = JSON.parse(JSON.stringify(r.json.data.draft));
    draft.title = 'Persist Panel 2';
    r = await api('PUT', `${LP}/panels/${panelPersistID}`, { token, body: { expectedRevision: rev, draft } });
    rev = r.json?.data?.draftRevision;
    pngPersist = makePng(3, 2, 20, 30, 200);
    r = await api('POST', `${LP}/panels/${panelPersistID}/images/uploads?name=persist.png`, { token, rawBody: pngPersist, headers: { 'Content-Type': 'image/png' } });
    const imgRef = r.json?.data?.ref;
    r = await api('POST', `${LP}/panels/${panelPersistID}/mounts`, { token, body: { title: 'PersistMount', path: '/workspace', writable: false } });
    const bindRef = r.json?.data?.bindingRef;
    check('persistent panel prepared', isLPID(panelPersistID) && isLPID(imgRef) && isLPID(bindRef) && isLPID(rev), r.text);
    globalThis.__persistImgRef = imgRef;
  }

  // ------------------------------------------------------------------ webservice extras, statistics, discovery, webservice logs/cgi/webauth
  {
    // auth gates
    let r = await api('GET', '/api/webservice/statistics/capabilities');
    check('extras auth required statistics', r.status === 200 && r.json?.ret === -1 && r.json?.msg === 'login invalid', r.text);
    r = await api('GET', `${LP}/settings`);
    check('extras auth required lightpanel', r.status === 200 && r.json?.ret === -1 && r.json?.msg === 'login invalid', r.text);
    r = await api('GET', '/api/webservice/message-callback-channels', { token });
    check('message callback channels empty list', r.status === 200 && r.json?.ret === 0 && Array.isArray(r.json?.list) && r.json.list.length === 0, r.text);

    // tipinfo / tipread
    r = await api('GET', '/api/webservice/tipinfo', { token });
    check('tipinfo default needShow', r.status === 200 && r.json?.ret === 0 && r.json?.needShow === true && r.json?.version === 2, r.text);
    r = await api('PUT', '/api/webservice/tipread', { token, body: {} });
    check('tipread empty version ret0', r.status === 200 && r.json?.ret === 0, r.text);
    r = await api('GET', '/api/webservice/tipinfo', { token });
    check('tipinfo needShow false after empty tipread', r.json?.needShow === false, r.text);
    r = await api('PUT', '/api/webservice/tipread', { token, body: { version: 2 } });
    check('tipread version 2', r.status === 200 && r.json?.ret === 0, r.text);
    r = await api('GET', '/api/webservice/tipinfo', { token });
    check('tipinfo needShow false after version 2', r.json?.needShow === false && r.json?.version === 2, r.text);

    // official removed/unsupported routes
    for (const [m, p] of [
      ['GET', '/api/webservice/human-verification'],
      ['PUT', '/api/webservice/human-verification'],
      ['PUT', '/api/webservice/openapi/webseivce/update'],
      ['PUT', '/api/webservice/openapi/webservice/update'],
    ]) {
      r = await api(m, p, { token, body: m === 'PUT' ? {} : undefined });
      check(`removed route ${m} ${p} plain 404`, r.status === 404 && r.text.trim() === 'Are you ok？', `${r.status} ${r.text.slice(0, 80)}`);
    }

    // logs / lastlogs / missing rule routes
    r = await api('GET', '/api/webservice/logs?page=1&pageSize=5', { token });
    check('webservice logs page shape', r.status === 200 && r.json?.ret === 0 && Array.isArray(r.json?.logs) &&
      typeof r.json?.page === 'number' && r.json?.pageSize === 5, r.text.slice(0, 240));
    r = await api('GET', '/api/webservice/lastlogs', { token });
    check('webservice lastlogs shape', r.status === 200 && r.json?.ret === 0 && (r.json?.lastLogs === null || Array.isArray(r.json?.lastLogs)), r.text.slice(0, 240));
    for (const p of [
      '/api/webservice/foo/bar/logs',
      '/api/webservice/foo/bar/lastlogs',
      '/api/webservice/foo/bar/corazalogs',
      '/api/webservice/foo/httpserver/logs',
      '/api/webservice/foo/accessdetail',
      '/api/webservice/foo/bar/accessdetail',
    ]) {
      r = await api('GET', p, { token });
      check(`missing rule access route ${p} ret12`, r.status === 200 && r.json?.ret === 12 && r.json?.msg === 'ItemNotFoundForKey foo', r.text);
    }
    r = await api('GET', '/api/webservice/rule/foo/bar/baz', { token });
    check('rule option missing ret1', r.status === 200 && r.json?.ret === 1 && r.json?.msg === 'ItemNotFoundForKey foo', r.text);
    r = await api('PUT', '/api/webservice/foo/bar/backend-pool', { token, body: { BackendPoolConfig: { Nodes: [] } } });
    check('backend-pool missing subrule ret2', r.status === 200 && r.json?.ret === 2 && r.json?.msg === 'SubRuleNotFound', r.text);
    r = await api('PUT', '/api/webservice/foo/bar/backend-pool', { token, body: {} });
    check('backend-pool invalid body ret1', r.status === 200 && r.json?.ret === 1 && r.json?.msg === 'InvalidBackendPoolUpdate', r.text);
    r = await api('GET', '/api/webservice/foo/bar/backend-errors', { token });
    check('backend-errors missing rule ret12', r.status === 200 && r.json?.ret === 12 && /ItemNotFoundForKey/.test(r.json?.msg || ''), r.text);

    // settings / frontend state / auth pages / error responses / UA filter
    r = await api('GET', '/api/webservice/settings', { token });
    check('webservice settings shape', r.status === 200 && r.json?.ret === 0 && r.json?.settings?.Statistics?.Enable === false &&
      typeof r.json?.statisticsMemoryPolicy?.effectiveTotalBytes === 'number', r.text.slice(0, 400));
    r = await api('PUT', '/api/webservice/settings', { token, body: null });
    check('webservice settings invalid body ret1', r.status === 200 && r.json?.ret === 1, r.text.slice(0, 200));
    r = await api('GET', '/api/webservice/frontend-state', { token });
    check('frontend-state defaults', r.status === 200 && r.json?.ret === 0 && r.json?.viewMode === 'list' &&
      r.json?.listTabLayout === 'top' && r.json?.domainPrivacyMask === false && r.json?.targetPrivacyMask === false, r.text);
    r = await api('PUT', '/api/webservice/frontend-state', { token, body: { viewMode: 'grid' } });
    check('frontend-state invalid viewMode ret2', r.status === 200 && r.json?.ret === 2, r.text);
    r = await api('PUT', '/api/webservice/frontend-state', { token, body: { listTabLayout: 'grid' } });
    check('frontend-state invalid listTabLayout ret2', r.status === 200 && r.json?.ret === 2, r.text);
    r = await api('PUT', '/api/webservice/frontend-state', { token, body: { viewMode: 'list', listTabLayout: 'side', domainPrivacyMask: true, targetPrivacyMask: true } });
    check('frontend-state update persists', r.status === 200 && r.json?.ret === 0 && r.json?.listTabLayout === 'side' &&
      r.json?.domainPrivacyMask === true && r.json?.targetPrivacyMask === true, r.text);
    r = await api('GET', '/api/webservice/auth-pages', { token });
    check('auth-pages settings shape', r.status === 200 && r.json?.ret === 0 && r.json?.settings && typeof r.json.settings === 'object' &&
      Array.isArray(r.json?.settings?.Builtins), r.text.slice(0, 300));
    r = await api('PUT', '/api/webservice/auth-pages', { token, body: null });
    check('auth-pages invalid body ret1', r.status === 200 && r.json?.ret === 1, r.text.slice(0, 200));
    r = await api('GET', '/api/webservice/error-responses', { token });
    check('error-responses settings shape', r.status === 200 && r.json?.ret === 0 && r.json?.settings && typeof r.json.settings === 'object', r.text.slice(0, 300));
    r = await api('PUT', '/api/webservice/error-responses', { token, body: null });
    check('error-responses invalid body ret1', r.status === 200 && r.json?.ret === 1, r.text.slice(0, 200));
    r = await api('GET', '/api/webservice/user-agent-filter', { token });
    check('ua filter default shape', r.status === 200 && r.json?.ret === 0 && r.json?.filter?.SafeUserAgentMode === 'blacklist' &&
      Array.isArray(r.json?.filter?.UserAgentfilter) && Array.isArray(r.json?.filter?.UserAgentRegex), r.text);
    r = await api('PUT', '/api/webservice/user-agent-filter', { token, body: { filter: { SafeUserAgentMode: 'bad' } } });
    check('ua filter invalid mode ret2', r.status === 200 && r.json?.ret === 2 && r.json?.errorCode === 'UserAgentFilterInvalidMode', r.text);
    r = await api('PUT', '/api/webservice/user-agent-filter', { token, body: { filter: { SafeUserAgentMode: 'blacklist', UserAgentRegex: ['('] } } });
    check('ua filter invalid regex ret2', r.status === 200 && r.json?.ret === 2 && r.json?.errorCode === 'UserAgentRegexInvalid', r.text);
    r = await api('PUT', '/api/webservice/user-agent-filter', { token, body: { filter: { SafeUserAgentMode: 'blacklist', UserAgentfilter: ['BadBot'], UserAgentRegex: [] } } });
    check('ua filter valid update', r.status === 200 && r.json?.ret === 0 && r.json?.filter?.UserAgentfilter?.includes('BadBot'), r.text);
    r = await api('POST', '/api/webservice/user-agent-filter/check', { token, body: { userAgent: 'BadBot/1.0' } });
    check('ua filter legacy check blocked', r.status === 200 && r.json?.ret === 0 && r.json?.matched === true && r.json?.blocked === true, r.text);
    r = await api('POST', '/api/webservice/user-agent-filter/check', { token, body: { userAgent: 'Mozilla/5.0' } });
    check('ua filter legacy check allowed', r.status === 200 && r.json?.ret === 0 && r.json?.matched === false && r.json?.allowed === true, r.text);

    // custom config check
    r = await api('POST', '/api/webservice/custom-configuration/check', { token, body: {} });
    check('custom config missing field 400', r.status === 400 && r.json?.ret === 1, r.text);
    r = await api('POST', '/api/webservice/custom-configuration/check', { token, body: { configuration: 'location / { add_header X-Test 1; }' } });
    check('custom config valid nginx directive', r.status === 200 && r.json?.ret === 0, r.text);
    r = await api('POST', '/api/webservice/custom-configuration/check', { token, body: { configuration: 'bad_directive x;' } });
    check('custom config invalid directive ret2', r.status === 200 && r.json?.ret === 2 && /Nginx Conf error/.test(r.json?.msg || ''), r.text);

    // CGI CRUD
    r = await api('GET', '/api/webservice/cgi/list', { token });
    check('cgi list initially null', r.status === 200 && r.json?.ret === 0 && r.json?.list === null, r.text);
    r = await api('GET', '/api/webservice/cgi/selectlist', { token });
    check('cgi selectlist initially null', r.status === 200 && r.json?.ret === 0 && r.json?.list === null, r.text);
    r = await api('POST', '/api/webservice/cgi', { token, body: { Name: '' } });
    check('cgi create empty name ret2', r.status === 200 && r.json?.ret === 2 && r.json?.msg === 'CGIInstanceNameCannotBeEmpty', r.text);
    r = await api('POST', '/api/webservice/cgi', { token, body: { Name: 'E2E PHP', Remark: 'test', Enable: true, Address: '127.0.0.1:9000' } });
    check('cgi create valid', r.status === 200 && r.json?.ret === 0, r.text);
    r = await api('GET', '/api/webservice/cgi/list', { token });
    const cgi = r.json?.list?.[0];
    check('cgi list shape', r.status === 200 && Array.isArray(r.json?.list) && r.json.list.length === 1 &&
      typeof cgi?.Key === 'string' && cgi.Key.length > 0 && cgi.Name === 'E2E PHP' && cgi.Enable === true && cgi.ActiveConns === 0 && cgi.LastError === '', r.text.slice(0, 400));
    const cgiKey = cgi?.Key || '';
    r = await api('GET', '/api/webservice/cgi/selectlist', { token });
    check('cgi selectlist entry', r.status === 200 && r.json?.ret === 0 && r.json?.list?.[0]?.Key === cgiKey && r.json.list[0].Name === 'E2E PHP', r.text);
    r = await api('GET', `/api/webservice/cgi/${cgiKey}`, { token });
    check('cgi get shape', r.status === 200 && r.json?.ret === 0 && r.json?.instance?.Key === cgiKey && r.json.instance.Name === 'E2E PHP', r.text.slice(0, 300));
    r = await api('PUT', `/api/webservice/cgi/${cgiKey}`, { token, body: { Remark: 'updated', Enable: false } });
    check('cgi update valid', r.status === 200 && r.json?.ret === 0, r.text);
    r = await api('GET', `/api/webservice/cgi/${cgiKey}`, { token });
    check('cgi updated fields persisted', r.json?.instance?.Remark === 'updated' && r.json?.instance?.Enable === false, r.text.slice(0, 300));
    r = await api('PUT', `/api/webservice/cgi/${cgiKey}/probe`, { token });
    check('cgi sub action existing ret0', r.status === 200 && r.json?.ret === 0, r.text);
    r = await api('PUT', '/api/webservice/cgi/missing/probe', { token });
    check('cgi sub action missing ret2', r.status === 200 && r.json?.ret === 2 && r.json?.msg === 'CGIInstanceNotFound', r.text);
    r = await api('DELETE', `/api/webservice/cgi/${cgiKey}`, { token });
    check('cgi delete valid', r.status === 200 && r.json?.ret === 0, r.text);
    r = await api('GET', `/api/webservice/cgi/${cgiKey}`, { token });
    check('cgi get after delete ret2', r.json?.ret === 2 && r.json?.msg === 'CGIInstanceNotFound', r.text);
    r = await api('DELETE', '/api/webservice/cgi/missing', { token });
    check('cgi delete missing ret2', r.json?.ret === 2 && r.json?.msg === 'CGIInstanceNotFound', r.text);

    // webauth sessions
    r = await api('GET', '/api/webservice/webauth/sessions?page=1&pageSize=10', { token });
    check('webauth sessions empty', r.status === 200 && r.json?.ret === 0 && Array.isArray(r.json?.list) &&
      r.json?.page === 1 && r.json?.pageSize === 10 && r.json?.total === 0, r.text);
    r = await api('POST', '/api/webservice/webauth/sessions/delete', { token, body: {} });
    check('webauth delete empty ids ret2', r.status === 200 && r.json?.ret === 2 && r.json?.msg === "sessionIds can't empty", r.text);
    r = await api('DELETE', '/api/webservice/webauth/sessions/missing', { token });
    check('webauth delete unknown id ret0', r.status === 200 && r.json?.ret === 0, r.text);
    r = await api('POST', '/api/webservice/webauth/sessions/clear-subrule', { token, body: { subRuleKey: 'missing' } });
    check('webauth clear subrule ret0', r.status === 200 && r.json?.ret === 0 && r.json?.deleted === 0, r.text);
    r = await api('POST', '/api/webservice/webauth/sessions/clear', { token, body: {} });
    check('webauth clear ret0', r.status === 200 && r.json?.ret === 0, r.text);

    // discovery
    r = await api('GET', '/api/webservice/discovery/platform-services', { token });
    check('discovery platform services shape', r.status === 200 && r.json?.ret === 0 && r.json?.supported === false && r.json?.services === null, r.text);
    r = await api('GET', '/api/webservice/discovery/active', { token });
    check('discovery active initially false', r.status === 200 && r.json?.ret === 0 && r.json?.active === false && r.json?.runtimePlatform === 'linux', r.text);
    r = await api('GET', '/api/webservice/discovery/latest', { token });
    check('discovery latest expired', r.status === 200 && r.json?.ret === 1 && r.json?.msg === 'DiscoveryCachedResultExpired', r.text);
    r = await api('POST', '/api/webservice/discovery/start', { token, body: {} });
    check('discovery start invalid request', r.status === 200 && r.json?.ret === 1 && r.json?.msg === 'DiscoveryInvalidRequest', r.text);
    r = await api('POST', '/api/webservice/discovery/start', { token, body: { targets: '127.0.0.1', ports: '80' } });
    check('discovery start running', r.status === 200 && r.json?.ret === 0 && typeof r.json?.jobId === 'string' && r.json.jobId.length > 0 &&
      r.json?.status === 'running' && r.json?.reused === false, r.text);
    const discJob = r.json?.jobId || '';
    r = await api('POST', '/api/webservice/discovery/start', { token, body: { targets: '127.0.0.1', ports: '443' } });
    check('discovery start reuses running', r.status === 200 && r.json?.ret === 0 && r.json?.reused === true && r.json?.jobId === discJob, r.text);
    r = await api('GET', `/api/webservice/discovery/status/${discJob}`, { token });
    check('discovery status running', r.status === 200 && r.json?.ret === 0 && r.json?.jobId === discJob && r.json?.status === 'running', r.text);
    r = await api('GET', '/api/webservice/discovery/active', { token });
    check('discovery active true while running', r.json?.active === true, r.text);
    r = await api('POST', '/api/webservice/discovery/cancel', { token, body: {} });
    check('discovery cancel running ret0', r.status === 200 && r.json?.ret === 0, r.text);
    r = await api('GET', `/api/webservice/discovery/status/${discJob}`, { token });
    check('discovery status canceled', r.json?.status === 'canceled', r.text);
    r = await api('GET', '/api/webservice/discovery/active', { token });
    check('discovery active false after cancel', r.json?.active === false, r.text);
    r = await api('POST', '/api/webservice/discovery/skip-host', { token, body: {} });
    check('discovery skip-host inactive ret1', r.status === 200 && r.json?.ret === 1 && r.json?.msg === 'DiscoveryHostNotActive', r.text);
    r = await api('POST', '/api/webservice/discovery/cancel', { token, body: {} });
    check('discovery cancel inactive ret1', r.status === 200 && r.json?.ret === 1 && r.json?.msg === 'DiscoveryJobNotRunning', r.text);

    // statistics capabilities + disabled semantics
    r = await api('GET', '/api/webservice/statistics/capabilities', { token });
    check('statistics capabilities contract', r.status === 200 && r.json?.ret === 0 &&
      r.json?.capabilities?.contractVersion === 'webstats-contract-v1' &&
      Array.isArray(r.json?.capabilities?.granularities) && r.json.capabilities.granularities.includes('day') &&
      Array.isArray(r.json?.capabilities?.metrics) && r.json?.meta?.enabled === false, r.text.slice(0, 300));
    r = await api('GET', '/api/webservice/statistics/daily', { token });
    check('statistics daily 7 missing days', r.status === 200 && r.json?.ret === 0 && Array.isArray(r.json?.days) &&
      r.json.days.length === 7 && r.json.days.every(d => d.missing === true && d.incomplete === true) &&
      r.json?.timeZone === 'Asia/Shanghai' && r.json?.settings?.Enable === false && r.json?.meta?.enabled === false &&
      typeof r.json?.start === 'number' && r.json?.end === r.json.start + 7 * 86400, r.text.slice(0, 300));
    r = await api('GET', '/api/webservice/statistics/daily/insights?date=2026-01-02', { token });
    check('statistics daily insights shape', r.status === 200 && r.json?.ret === 0 && r.json?.date === '2026-01-02' &&
      r.json?.insights?.wafTotals?.hits === 0 && r.json?.insights?.missing === true, r.text.slice(0, 300));
    r = await api('GET', '/api/webservice/statistics/daily/subnet-details', { token });
    check('statistics subnet details missing query 400', r.status === 400 && r.json?.ret === -1 && r.json?.msg === 'invalid subnet detail query', r.text);
    r = await api('GET', '/api/webservice/statistics/daily/subnet-details?date=2026-01-02&address=192.168.1.1', { token });
    check('statistics subnet details query rejected', r.status === 400 && r.json?.ret === -1 && r.json?.msg === 'invalid subnet detail query', r.text);
    r = await api('GET', '/api/webservice/statistics/diagnosis', { token });
    check('statistics diagnosis invalid query 400', r.status === 400 && r.json?.ret === 1 && r.json?.code === 'invalidDiagnosisQuery', r.text);
    r = await api('GET', '/api/webservice/statistics/history', { token });
    check('statistics history empty', r.status === 200 && r.json?.ret === 0 && Array.isArray(r.json?.points), r.text);
    r = await api('GET', '/api/webservice/statistics/realtime', { token });
    check('statistics realtime shape', r.status === 200 && r.json?.ret === 0 && r.json?.connections === 0 && Array.isArray(r.json?.lastMinute), r.text.slice(0, 300));
    r = await api('GET', '/api/webservice/statistics/sites', { token });
    check('statistics sites empty', r.status === 200 && r.json?.ret === 0 && Array.isArray(r.json?.items) && r.json?.hasMore === false, r.text);
    r = await api('GET', '/api/webservice/statistics/rankings', { token });
    check('statistics rankings empty', r.status === 200 && r.json?.ret === 0 && Array.isArray(r.json?.items), r.text);
    r = await api('GET', '/api/webservice/statistics/ip-profile?ip=1.2.3.4', { token });
    check('statistics ip-profile shape', r.status === 200 && r.json?.ret === 0 && r.json?.ip === '1.2.3.4' &&
      r.json?.accessStatus?.code === 'storeClosed' && r.json?.wafStatus?.code === 'storeClosed' && r.json?.geoStatus?.code === 'storeClosed', r.text);
    r = await api('GET', '/api/webservice/statistics/events', { token });
    check('statistics events empty', r.status === 200 && r.json?.ret === 0 && Array.isArray(r.json?.list) && r.json?.total === 0, r.text);
    r = await api('GET', '/api/webservice/statistics/events/123', { token });
    check('statistics event detail valid id', r.status === 200 && r.json?.ret === 0 && r.json?.found === false && r.json?.detail?.requestId === '123', r.text.slice(0, 300));
    r = await api('GET', '/api/webservice/statistics/events/abc', { token });
    check('statistics event detail invalid id', r.status === 200 && r.json?.ret === 1 && r.json?.msg === 'invalid request ID', r.text);
    r = await api('GET', '/api/webservice/statistics/geo/aggregate', { token });
    check('statistics geo aggregate shape', r.status === 200 && r.json?.ret === 0 && Array.isArray(r.json?.page?.items) && r.json?.page?.total === 0, r.text);
    r = await api('GET', '/api/webservice/statistics/geo/rebuild/status', { token });
    check('statistics geo rebuild status unavailable', r.status === 200 && r.json?.ret === 1 && r.json?.msg === 'statistics service unavailable' && r.json?.status?.state === 'idle', r.text);
    r = await api('POST', '/api/webservice/statistics/geo/rebuild', { token, body: {} });
    check('statistics geo rebuild unavailable', r.status === 200 && r.json?.ret === 1 && r.json?.msg === 'statistics service unavailable', r.text);
    r = await api('POST', '/api/webservice/statistics/geo/rebuild/cancel', { token, body: {} });
    check('statistics geo rebuild cancel unavailable', r.status === 200 && r.json?.ret === 1, r.text);
    r = await api('GET', '/api/webservice/statistics/connections/summary', { token });
    check('statistics connections summary shape', r.status === 200 && r.json?.ret === 0 && typeof r.json?.summary?.timestamp === 'number', r.text);
    r = await api('GET', '/api/webservice/statistics/connections/realtime', { token });
    check('statistics connections realtime shape', r.status === 200 && r.json?.ret === 0 && Array.isArray(r.json?.snapshot?.items), r.text.slice(0, 250));
    r = await api('GET', '/api/webservice/statistics/connections/history', { token });
    check('statistics connections history shape', r.status === 200 && r.json?.ret === 0 && Array.isArray(r.json?.points), r.text);
    r = await api('GET', '/api/webservice/statistics/import/status', { token });
    check('statistics import status idle', r.status === 200 && r.json?.ret === 0 && r.json?.status?.state === 'idle' && r.json?.status?.canCancel === false, r.text);
    r = await api('POST', '/api/webservice/statistics/import/cancel', { token, body: {} });
    check('statistics import cancel idle', r.status === 200 && r.json?.ret === 0 && r.json?.status?.state === 'idle', r.text);
    r = await api('POST', '/api/webservice/statistics/import/start', { token, body: {} });
    check('statistics import start disabled ret2', r.status === 200 && r.json?.ret === 2 && r.json?.msg === 'statistics service unavailable', r.text);
    r = await api('GET', '/api/webservice/statistics/ip-info-refresh', { token });
    check('statistics ip-info-refresh unavailable', r.status === 200 && r.json?.ret === 1 && r.json?.status?.state === 'idle', r.text);
    r = await api('POST', '/api/webservice/statistics/ip-info-refresh', { token, body: {} });
    check('statistics ip-info-refresh POST unavailable', r.status === 200 && r.json?.ret === 1, r.text);
    r = await api('POST', '/api/webservice/statistics/ip-info-refresh/cancel', { token, body: {} });
    check('statistics ip-info-refresh cancel unavailable', r.status === 200 && r.json?.ret === 1, r.text);
    r = await api('GET', '/api/webservice/statistics/recent-ips?limit=5&offset=2', { token });
    check('statistics recent-ips shape', r.status === 200 && r.json?.ret === 0 && Array.isArray(r.json?.items) &&
      r.json?.limit === 5 && r.json?.offset === 2 && r.json?.total === 0 && r.json?.hasMore === false, r.text.slice(0, 300));
    r = await api('GET', '/api/webservice/statistics/recent-ips/visits', { token });
    check('statistics recent-ips visits missing ip', r.status === 200 && r.json?.ret === 1 && r.json?.msg === "ip can't empty", r.text);
    r = await api('GET', '/api/webservice/statistics/recent-ips/visits?ip=1.2.3.4', { token });
    check('statistics recent-ips visits shape', r.status === 200 && r.json?.ret === 0 && r.json?.found === false && r.json?.ip === '1.2.3.4' && Array.isArray(r.json?.visits), r.text.slice(0, 300));
    r = await api('GET', '/api/webservice/statistics/scopes/summary', { token });
    check('statistics scopes summary empty', r.status === 200 && r.json?.ret === 0 && Array.isArray(r.json?.rules) && Array.isArray(r.json?.subrules), r.text);
    r = await api('GET', '/api/webservice/statistics/waf/events', { token });
    check('statistics waf events empty', r.status === 200 && r.json?.ret === 0 && Array.isArray(r.json?.list) && r.json?.total === 0, r.text);
    r = await api('GET', '/api/webservice/statistics/waf/events/123/export', { token });
    check('statistics waf event export unavailable', r.status === 200 && r.json?.ret === 1 && r.json?.msg === 'statistics service is unavailable', r.text);
    r = await api('GET', '/api/webservice/statistics/waf/events/abc/export', { token });
    check('statistics waf event export invalid id', r.status === 200 && r.json?.ret === 1 && r.json?.msg === 'invalid request ID', r.text);
    r = await api('PUT', '/api/webservice/statistics/waf/events/123/disposition', { token, body: {} });
    check('statistics waf event disposition unavailable', r.status === 200 && r.json?.ret === 1 && r.json?.msg === 'statistics service is unavailable', r.text);
    r = await api('PUT', '/api/webservice/statistics/waf/events/abc/disposition', { token, body: {} });
    check('statistics waf event disposition invalid id', r.status === 200 && r.json?.ret === 1 && r.json?.msg === 'invalid request ID', r.text);
    r = await api('GET', '/api/webservice/statistics/waf/live', { token });
    check('statistics waf live shape', r.status === 200 && r.json?.ret === 0 && r.json?.activity?.reset === true &&
      Array.isArray(r.json?.activity?.upsert) && r.json?.storeGeneration === 0, r.text.slice(0, 300));
    r = await api('GET', '/api/webservice/statistics/waf/summary', { token });
    check('statistics waf summary shape', r.status === 200 && r.json?.ret === 0 && r.json?.summary && typeof r.json.summary === 'object', r.text);
    r = await api('GET', '/api/webservice/statistics/waf/transactions', { token });
    check('statistics waf transactions invalid query', r.status === 400 && r.json?.ret === 1 && r.json?.code === 'invalidTransactionQuery', r.text);
    r = await api('GET', '/api/webservice/statistics/waf/transactions?page=1&pageSize=10', { token });
    check('statistics waf transactions unsupported filter', r.status === 400 && r.json?.ret === 1 && r.json?.code === 'unsupportedTransactionFilter', r.text);
    r = await api('GET', '/api/webservice/statistics/waf/transactions/1/evidence', { token });
    check('statistics waf evidence invalid query', r.status === 400 && r.json?.code === 'invalidTransactionQuery', r.text);
    r = await api('GET', '/api/webservice/statistics/waf/transactions/1/evidence?page=1', { token });
    check('statistics waf evidence unsupported filter', r.status === 400 && r.json?.code === 'unsupportedTransactionFilter', r.text);
    r = await api('POST', '/api/webservice/statistics/clock/confirm', { token, body: {} });
    check('statistics clock confirm invalid body', r.status === 200 && r.json?.ret === -1 && r.json?.msg === 'invalid time confirmation', r.text);
    r = await api('POST', '/api/webservice/statistics/clock/confirm', { token, body: { confirmed: true } });
    check('statistics clock confirm still invalid', r.status === 200 && r.json?.ret === -1 && r.json?.msg === 'invalid time confirmation', r.text);
    r = await api('GET', '/api/webservice/statistics/summary', { token });
    check('statistics summary disabled shape', r.status === 200 && r.json?.ret === 0 && r.json?.summary?.timestamp === 0 && typeof r.json?.waf === 'object', r.text.slice(0, 250));
    r = await api('GET', '/api/webservice/statistics/meta', { token });
    check('statistics meta disabled shape', r.status === 200 && r.json?.ret === 0 && r.json?.meta?.enabled === false && r.json?.meta?.clockUncertain === false, r.text.slice(0, 250));
    r = await api('GET', '/api/webservice/statistics/export', { token });
    check('statistics export disabled ret1', r.status === 200 && r.json?.ret === 1 && r.json?.msg === 'statistics service unavailable', r.text);
    r = await api('POST', '/api/webservice/statistics/import', { token, body: {} });
    check('statistics import disabled ret2', r.status === 200 && r.json?.ret === 2 && r.json?.msg === 'statistics service unavailable', r.text);
    r = await api('GET', '/api/webservice/statistics/storage/usage', { token });
    check('statistics storage usage disabled ret-1', r.status === 200 && r.json?.ret === -1 && r.json?.msg === 'statistics service unavailable', r.text);
    r = await api('GET', '/api/webservice/statistics/storage/thresholds', { token });
    check('statistics storage thresholds invalid cap', r.status === 200 && r.json?.ret === 1 && r.json?.msg === 'invalid statistics storage capacity', r.text);
    r = await api('GET', '/api/webservice/statistics/storage/thresholds?maxStorageBytes=1048576', { token });
    check('statistics storage thresholds official param valid', r.status === 200 && r.json?.ret === 0 && r.json?.thresholds?.limitBytes === 1048576, r.text);
    r = await api('GET', '/api/webservice/statistics/storage/thresholds?limitBytes=1048576', { token });
    check('statistics storage thresholds valid while statistics disabled', r.status === 200 && r.json?.ret === 0 && r.json?.thresholds?.limitBytes === 1048576, r.text);
    for (const p of [
      '/api/webservice/statistics/ip-access-logs',
      '/api/webservice/statistics/log-search',
      '/api/webservice/statistics/waf/logs',
    ]) {
      r = await api('GET', p, { token });
      check(`statistics log query disabled 400 ${p}`, r.status === 400 && r.json?.ret === 1 && r.json?.code === 'invalidAccessLogQuery', r.text);
    }
    r = await api('GET', '/api/webservice/statistics/daily/samples', { token });
    check('statistics daily samples disabled 400', r.status === 400 && r.json?.ret === -1 && r.json?.msg === 'invalid day or address', r.text);
    r = await api('DELETE', '/api/webservice/statistics/daily/samples', { token });
    check('statistics daily samples delete disabled ret-1', r.status === 200 && r.json?.ret === -1 && r.json?.msg === 'statistics service unavailable', r.text);
    r = await api('POST', '/api/webservice/statistics/clear', { token, body: {} });
    check('statistics clear ret0', r.status === 200 && r.json?.ret === 0, r.text);
  }

  // ------------------------------------------------------------------ restart + persistence
  await stop();
  await start();
  token = await login();
  {
    let r = await api('GET', '/frontendcontroll');
    check('restart persisted prefs/login CSS/palette', r.json?.FrontendTheme === 'dark:blue:soft' && r.json?.FrontendLanguage === 'en_US' &&
      r.json?.FrontendAccent === 'forest' && r.json?.FrontendAccentPalette?.forest?.Color === '#112233' &&
      r.json?.PageTitlePrefix === 'LP ' &&
      r.json?.LoginAppearance?.config?.CustomCSS?.Enabled === true && r.json?.LoginAppearance?.config?.CustomCSS?.Source === '' &&
      r.json?.LoginAppearance?.css === '.login-appearance-scope#lucky-login-appearance [data-login-part="card"]{color:red;border-radius:12px;}',
      r.text.slice(0, 700));
    r = await api('GET', '/api/baseconfigure', { token });
    check('restart persisted baseconfigure CSS source', r.json?.baseconfigure?.LoginAppearance?.CustomCSS?.Source === '[data-login-part="card"]{color:red;border-radius:12px;}' &&
      r.json?.baseconfigure?.FrontendAccentPalette?.forest?.Name === 'Mine' &&
      r.json?.baseconfigure?.LoginAppearance?.Background?.Background?.ImageIDs?.[0] === 'bg1', r.text.slice(0, 500));
    r = await api('GET', '/api/frontend-preferences/directory-pins', { token });
    check('restart persisted directory pins', r.json?.configured === true && r.json?.entryIds?.join(',') === 'a,y', r.text);
    r = await api('GET', '/api/about-content', { token });
    check('restart persisted about-content', r.json?.version === 7 && r.json?.cards?.[0]?.title === 'Hello', r.text.slice(0, 200));
    r = await api('GET', '/api/backgrounds', { token });
    check('restart persisted backgrounds', r.json?.assets?.length === 1 && r.json.assets[0].id === bgID1 && r.json.assets[0].name === 'red.png', r.text.slice(0, 300));
    r = await api('GET', `/api/backgrounds/${bgID1}`, { token });
    check('restart background content bytes', r.status === 200 && r.buf.equals(pngBuf1), `len=${r.buf.length}`);
    r = await api('GET', `${LP}/settings`, { token });
    check('restart persisted settings/references/status', r.json?.data?.revision === settingsRevision &&
      r.json?.data?.network?.prefixes?.join(',') === '10.0.0.0/8' &&
      r.json?.data?.network?.trustedProxies?.join(',') === '127.0.0.0/8' &&
      r.json?.data?.retention?.maxBytes === 134217728 && r.json?.data?.retention?.rawDays === 1 &&
      r.json?.data?.references?.length === 2 && r.json?.data?.referenceStatus?.[0]?.reachable === true &&
      r.json?.data?.referenceStatus?.[1]?.reachable === false, r.text.slice(0, 600));
    r = await api('GET', `${LP}/monitor-library/definitions`, { token });
    check('restart persisted monitors', r.json?.data?.length === 2 &&
      r.json.data.some(m => m.kind === 'dns' && m.dnsName === 'example.com') &&
      r.json.data.some(m => m.kind === 'tcp' && m.port === 80), r.text.slice(0, 500));
    r = await api('GET', `${LP}/panels`, { token });
    check('restart persisted panels list', r.json?.data?.length === 1 && r.json.data[0].panelId === panelPersistID && r.json.data[0].title === 'Persist Panel 2', r.text.slice(0, 400));
    r = await api('GET', `${LP}/panels/${panelPersistID}`, { token });
    check('restart persisted panel draft', r.status === 200 && r.json?.data?.draft?.title === 'Persist Panel 2', r.text.slice(0, 400));
    r = await api('GET', `${LP}/panels/${panelPersistID}/images`, { token });
    const imgRef = r.json?.data?.[0]?.ref;
    check('restart persisted panel image list', r.status === 200 && r.json?.data?.length === 1 && imgRef === globalThis.__persistImgRef && r.json.data[0].name === 'persist.png', r.text);
    r = await api('GET', `${LP}/panels/${panelPersistID}/images/${imgRef}/content`, { token });
    check('restart persisted panel image content', r.status === 200 && r.ct === 'image/png' && r.buf.equals(pngPersist), `status=${r.status} len=${r.buf.length}`);
    r = await api('GET', `${LP}/panels/${panelPersistID}/bindings`, { token });
    check('restart persisted panel bindings', r.status === 200 && r.json?.data?.length === 1 && r.json.data[0].title === 'PersistMount' && r.json.data[0].kind === 'mount', r.text);
    r = await api('GET', `${LP}/candidates?kind=webNavigation&intent=${navIntent}`, { token });
    check('restart persisted navigation intent', r.status === 200 && Array.isArray(r.json?.data), r.text);
    r = await api('GET', '/api/webservice/tipinfo', { token });
    check('restart persisted tipread version', r.status === 200 && r.json?.ret === 0 && r.json?.needShow === false && r.json?.version === 2, r.text);
    r = await api('GET', '/api/webservice/frontend-state', { token });
    check('restart persisted frontend-state', r.json?.ret === 0 && r.json?.listTabLayout === 'side' &&
      r.json?.domainPrivacyMask === true && r.json?.targetPrivacyMask === true, r.text);
  }
  await stop();
} catch (e) {
  failed++;
  failures.push('fatal: ' + (e.stack || e.message));
  console.error('FATAL', e);
  try { await stop(); } catch {}
}
try { fixtureServer.close(); } catch {}
try { fs.rmSync(tmpRoot, { recursive: true, force: true }); } catch {}
console.log(`\nE2E MISC RESULT: ${passed} passed, ${failed} failed`);
if (failed) { for (const f of failures) console.log(' - ' + f); process.exit(1); }
process.exit(0);
