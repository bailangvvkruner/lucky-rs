// Browser UI end-to-end tests driven through the Chrome DevTools Protocol.
// Requires a running headless Chromium with --remote-debugging-port (see scripts/ui-e2e.sh).
// Env: LUCKY_UI_URL (default http://127.0.0.1:16602/lucky/), LUCKY_UI_ACCOUNT, LUCKY_UI_PASSWORD,
//      CDP_PORT (default 9222), UI_SHOTS (optional screenshot output directory).
import fs from 'node:fs';
import path from 'node:path';

const CDP_PORT = Number(process.env.CDP_PORT || 9222);
const BASE_URL = process.env.LUCKY_UI_URL || 'http://127.0.0.1:16602/lucky/';
const ACCOUNT = process.env.LUCKY_UI_ACCOUNT || 'lucky';
const PASSWORD = process.env.LUCKY_UI_PASSWORD || 'lucky-rs-2026';
const SHOTS = process.env.UI_SHOTS || '';
if (SHOTS) fs.mkdirSync(SHOTS, { recursive: true });
const sleep = (ms) => new Promise(r => setTimeout(r, ms));

let passed = 0, failed = 0;
const failures = [];
function check(name, cond, extra = '') {
  if (cond) { passed++; console.log(`  ok  ${name}`); }
  else { failed++; failures.push(`${name}${extra ? ': ' + extra : ''}`); console.log(`FAIL  ${name}${extra ? ': ' + extra : ''}`); }
}

async function connectCdp() {
  let tabs;
  for (let i = 0; i < 60; i++) {
    try {
      const r = await fetch(`http://127.0.0.1:${CDP_PORT}/json/list`);
      tabs = await r.json();
      if (Array.isArray(tabs) && tabs.some(t => t.type === 'page')) break;
    } catch {}
    await sleep(250);
  }
  if (!tabs) throw new Error(`CDP not reachable on port ${CDP_PORT}`);
  let page = tabs.find(t => t.type === 'page');
  if (!page) {
    const r = await fetch(`http://127.0.0.1:${CDP_PORT}/json/new?about:blank`, { method: 'PUT' });
    page = await r.json();
  }
  const ws = new WebSocket(page.webSocketDebuggerUrl);
  await new Promise((res, rej) => { ws.onopen = res; ws.onerror = () => rej(new Error('CDP websocket error')); });
  let id = 1;
  const pending = new Map();
  const consoleErrors = [];
  ws.onmessage = (ev) => {
    let m;
    try { m = JSON.parse(ev.data); } catch { return; }
    if (m.id) {
      const p = pending.get(m.id);
      if (p) {
        pending.delete(m.id);
        if (m.error) p.reject(new Error(JSON.stringify(m.error)));
        else p.resolve(m.result);
      }
      return;
    }
    if (m.method === 'Runtime.exceptionThrown') consoleErrors.push('EXC: ' + (m.params.exceptionDetails?.exception?.description || m.params.exceptionDetails?.text || ''));
    if (m.method === 'Runtime.consoleAPICalled' && m.params.type === 'error') consoleErrors.push('CONSOLE: ' + m.params.args.map(a => a.value ?? a.description ?? '').join(' '));
    if (m.method === 'Log.entryAdded' && m.params.entry.level === 'error') consoleErrors.push('LOG: ' + m.params.entry.text);
    if (m.method === 'Page.javascriptDialogOpening') send('Page.handleJavaScriptDialog', { accept: true }).catch(() => {});
  };
  const send = (method, params = {}) => new Promise((resolve, reject) => {
    const n = id++;
    pending.set(n, { resolve, reject });
    ws.send(JSON.stringify({ id: n, method, params }));
  });
  await send('Page.enable');
  await send('Runtime.enable');
  await send('Log.enable');
  await send('Network.enable');
  await send('Emulation.setDeviceMetricsOverride', { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false });
  const evalJs = async (expression) => {
    const r = await send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true, userGesture: true });
    if (r.exceptionDetails) throw new Error('eval failed: ' + (r.exceptionDetails.exception?.description || r.exceptionDetails.text || ''));
    return r.result?.value;
  };
  const waitFor = async (expr, label, timeout = 10000) => {
    const start = Date.now();
    while (Date.now() - start < timeout) {
      try { if (await evalJs(expr)) return true; } catch {}
      await sleep(150);
    }
    throw new Error(`waitFor timeout: ${label}`);
  };
  const navigateUrl = async (url) => {
    await send('Page.navigate', { url });
    await sleep(600);
  };
  const navigateHash = async (hash, wait = 700) => {
    await evalJs(`location.hash = ${JSON.stringify(hash)}; true`);
    await sleep(wait);
  };
  const nativeSet = async (selector, value) => {
    const r = await evalJs(`(() => {
      const el = document.querySelector(${JSON.stringify(selector)});
      if (!el) return 'missing selector: ' + ${JSON.stringify(selector)};
      const proto = el instanceof HTMLTextAreaElement ? HTMLTextAreaElement.prototype : el instanceof HTMLSelectElement ? HTMLSelectElement.prototype : HTMLInputElement.prototype;
      const setter = Object.getOwnPropertyDescriptor(proto, 'value')?.set;
      setter ? setter.call(el, ${JSON.stringify(value)}) : (el.value = ${JSON.stringify(value)});
      el.dispatchEvent(new Event('input', { bubbles: true }));
      el.dispatchEvent(new Event('change', { bubbles: true }));
      return 'ok';
    })()`);
    if (r !== 'ok') throw new Error(r);
  };
  const clickText = async (text, scope = null) => {
    const r = await evalJs(`(() => {
      const root = ${scope ? `document.querySelector(${JSON.stringify(scope)})` : 'document'};
      if (!root) return 'missing scope';
      const els = [...root.querySelectorAll('button, a')];
      const el = els.find(x => x.textContent.trim() === ${JSON.stringify(text)}) || els.find(x => x.textContent.includes(${JSON.stringify(text)}));
      if (!el) return 'missing button: ' + ${JSON.stringify(text)};
      el.click();
      return 'ok';
    })()`);
    if (r !== 'ok') throw new Error(r);
  };
  const pressEscape = async () => {
    await send('Input.dispatchKeyEvent', { type: 'rawKeyDown', key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27, nativeVirtualKeyCode: 27 });
    await send('Input.dispatchKeyEvent', { type: 'keyUp', key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27, nativeVirtualKeyCode: 27 });
  };
  const screenshot = async (name) => {
    if (!SHOTS) return;
    const r = await send('Page.captureScreenshot', { format: 'png' });
    fs.writeFileSync(path.join(SHOTS, name), Buffer.from(r.data, 'base64'));
  };
  return { ws, send, evalJs, waitFor, navigateUrl, navigateHash, nativeSet, clickText, pressEscape, screenshot, consoleErrors };
}

async function main() {
  const c = await connectCdp();
  const { send, evalJs, waitFor, navigateUrl, navigateHash, nativeSet, clickText, pressEscape, screenshot, consoleErrors } = c;

  // login
  await navigateUrl(BASE_URL);
  await sleep(800);
  await evalJs(`localStorage.removeItem('lucky_rs_token'); location.reload(); true`);
  await sleep(800);
  await waitFor(`!!document.querySelector('#wasm-account')`, 'login form');
  await nativeSet('#wasm-account', ACCOUNT);
  await nativeSet('#wasm-password', PASSWORD);
  await evalJs(`document.querySelector('button[type=submit]').click(); true`);
  await waitFor(`!!document.querySelector('.content')`, 'logged-in console');
  await sleep(400);
  check('WASM console login', await evalJs(`!!localStorage.getItem('lucky_rs_token')`));
  await screenshot('01-overview.png');

  // app shell geometry
  const shell = await evalJs(`(() => {
    const sb = document.querySelector('.sidebar')?.getBoundingClientRect();
    const main = document.querySelector('.main');
    const layout = document.querySelector('.layout');
    const topbar = document.querySelector('.topbar');
    return {
      sidebar: sb ? { x: sb.x, width: sb.width, height: sb.height } : null,
      viewport: { w: innerWidth, h: innerHeight },
      mainOverflow: main ? getComputedStyle(main).overflowY : '',
      layoutGrid: layout ? getComputedStyle(layout).gridTemplateColumns : '',
      topbarPosition: topbar ? getComputedStyle(topbar).position : '',
      navGroups: document.querySelectorAll('.nav-group').length,
      navItems: document.querySelectorAll('.nav-item').length,
      activeItems: document.querySelectorAll('.nav-item.active').length,
      sessionChip: !!document.querySelector('.session-chip'),
    };
  })()`);
  check('fixed left sidebar 240px full height', shell.sidebar && shell.sidebar.x === 0 && shell.sidebar.width === 240 && Math.abs(shell.sidebar.height - shell.viewport.h) < 2, JSON.stringify(shell));
  check('main is independent scroll container', shell.mainOverflow === 'auto' && shell.layoutGrid.startsWith('240px'), JSON.stringify(shell));
  check('topbar sticky + grouped nav', shell.topbarPosition === 'sticky' && shell.navGroups >= 3 && shell.navItems === 8 && shell.activeItems === 1);
  check('logged-in session chip visible', shell.sessionChip);

  // all pages render with center list/filter where applicable
  const routes = [
    ['#/', '概览', false],
    ['#/ddns', '动态域名', true],
    ['#/webservice', 'Web 服务', true],
    ['#/stun', 'STUN 穿透', true],
    ['#/ssl', 'SSL/TLS 证书', true],
    ['#/cron', '计划任务', true],
    ['#/webterminal', 'Web 终端', true],
    ['#/docker', 'Docker 管理', true],
  ];
  for (const [hash, title, hasFilter] of routes) {
    await navigateHash(hash, 900);
    const info = await evalJs(`(() => ({
      h1: document.querySelector('.topbar h1')?.textContent || '',
      hasPage: !!document.querySelector('.page'),
      hasFilter: !!document.querySelector('.list-filter .search-input'),
      active: document.querySelector('.nav-item.active')?.textContent.trim() || '',
    }))()`);
    check(`route ${hash} renders ${title}`, info.hasPage && info.h1.includes(title.split(' ')[0]), JSON.stringify(info));
    if (hasFilter) check(`route ${hash} has center search/filter bar`, info.hasFilter, JSON.stringify(info));
  }
  await screenshot('02-webservice.png');

  // DDNS drawer: full provider catalog + credential label mapping
  await navigateHash('#/ddns', 800);
  await clickText('新建任务');
  await waitFor(`!!document.querySelector('.modal.drawer')`, 'ddns drawer');
  const prov = await evalJs(`(() => {
    const selects = [...document.querySelectorAll('.modal select')];
    const psel = selects.find(s => [...s.options].some(o => o.value === 'alidns'));
    const typeSel = selects.find(s => [...s.options].some(o => o.value === 'IPv4&IPv6'));
    if (!psel) return { found: false };
    psel.value = 'alidns';
    psel.dispatchEvent(new Event('change', { bubbles: true }));
    return {
      found: true,
      optionCount: psel.options.length,
      hasCallback: [...psel.options].some(o => o.value === 'callback'),
      hasVercel: [...psel.options].some(o => o.value === 'vercel'),
      hasTaskTypeBoth: !!typeSel,
    };
  })()`);
  await sleep(300);
  const cred = await evalJs(`(() => {
    const labels = [...document.querySelectorAll('.modal .field > span')].map(e => e.textContent.trim());
    return { labels, passwordInputs: document.querySelectorAll('.modal input[type=password]').length };
  })()`);
  check('ddns provider catalog loaded in drawer', prov.found && prov.optionCount >= 20 && prov.hasCallback && prov.hasVercel && prov.hasTaskTypeBoth, JSON.stringify(prov));
  check('ddns provider credentials switch labels', cred.labels.includes('AccessKey ID') && cred.labels.includes('AccessKey Secret') && cred.passwordInputs >= 1, JSON.stringify(cred));
  await pressEscape();
  await waitFor(`!document.querySelector('.modal')`, 'ddns drawer closed');
  check('ddns drawer closes cleanly', true);

  // right drawer: open, geometry, Escape close, backdrop close (STUN uses the default 560px drawer)
  await navigateHash('#/stun', 800);
  await waitFor(`!!document.querySelector('.list-filter')`, 'stun filter bar');
  await clickText('新建 STUN 规则');
  await waitFor(`!!document.querySelector('.modal.drawer')`, 'stun drawer');
  await sleep(250);
  const drawer = await evalJs(`(() => {
    const m = document.querySelector('.modal.drawer');
    const r = m.getBoundingClientRect();
    const bd = document.querySelector('.modal-backdrop');
    return {
      left: r.left, right: r.right, width: r.width, height: r.height,
      viewportW: innerWidth, viewportH: innerHeight,
      hasDrawerClass: m.classList.contains('drawer'),
      hasWideClass: m.classList.contains('modal-wide'),
      backdropJustify: bd ? getComputedStyle(bd).justifyContent : '',
      mainVisible: !!document.querySelector('.main'),
      title: m.querySelector('.modal-head h3')?.textContent || '',
      fields: m.querySelectorAll('.field').length,
    };
  })()`);
  check('create/edit opens right drawer', drawer.hasDrawerClass && !drawer.hasWideClass && Math.abs(drawer.right - drawer.viewportW) < 2 && Math.abs(drawer.height - drawer.viewportH) < 2 && drawer.width >= 540 && drawer.width <= 600 && drawer.left > drawer.viewportW / 2 && drawer.backdropJustify === 'flex-end', JSON.stringify(drawer));
  check('drawer keeps center content in DOM', drawer.mainVisible && drawer.fields >= 3 && drawer.title.includes('STUN'), JSON.stringify(drawer));
  await screenshot('03-stun-drawer.png');
  await pressEscape();
  await waitFor(`!document.querySelector('.modal')`, 'drawer closed by Escape');
  check('Escape closes right drawer', true);
  await clickText('新建 STUN 规则');
  await waitFor(`!!document.querySelector('.modal.drawer')`, 'stun drawer reopened');
  await evalJs(`document.querySelector('.modal-backdrop').click(); true`);
  await waitFor(`!document.querySelector('.modal')`, 'drawer closed by backdrop');
  check('backdrop click closes right drawer', true);

  // wide drawer for webservice rule editor
  await navigateHash('#/webservice', 900);
  await clickText('新建规则');
  await waitFor(`!!document.querySelector('.modal.drawer.modal-wide')`, 'webservice wide drawer');
  await sleep(250);
  const wide = await evalJs(`(() => { const r = document.querySelector('.modal').getBoundingClientRect(); return { width: r.width, right: r.right, vw: innerWidth }; })()`);
  check('webservice editor uses wide right drawer', wide.width >= 700 && wide.width > drawer.width && Math.abs(wide.right - wide.vw) < 2, JSON.stringify(wide));
  await screenshot('04-webservice-drawer.png');
  // rule drawer tabs + option surface
  {
    const tabs = await evalJs(`[...document.querySelectorAll('.modal .tab-btn')].map(x => x.textContent.trim())`);
    check('webservice rule drawer tabs', tabs.includes('基础') && tabs.includes('性能与限流') && tabs.includes('全局认证 / 展示') && tabs.includes('JSON'), JSON.stringify(tabs));
    await clickText('性能与限流', '.modal');
    await sleep(150);
    const perf = await evalJs(`[...document.querySelectorAll('.modal .field > span')].map(x => x.textContent)`);
    check('webservice perf tab exposes limits + thresholds', perf.some(x => x.includes('最大请求头大小')) && perf.some(x => x.includes('连续 404')) && perf.some(x => x.includes('规则发送限速')) && perf.some(x => x.includes('单 IP 最大并发连接数')), JSON.stringify(perf.slice(0, 12)));
    await clickText('全局认证 / 展示', '.modal');
    await sleep(150);
    const authLabels = await evalJs(`[...document.querySelectorAll('.modal .field > span')].map(x => x.textContent)`);
    check('webservice auth tab exposes global auth + frontend display', authLabels.some(x => x.includes('全局 Basic Auth')) && authLabels.some(x => x.includes('域名端口变量映射')), JSON.stringify(authLabels));
    await clickText('JSON', '.modal');
    await sleep(150);
    const jsonVal = await evalJs(`document.querySelector('.modal textarea')?.value || ''`);
    check('webservice JSON tab serializes rule document', jsonVal.includes('"ListenPort"') && jsonVal.includes('"ProxyList"'), jsonVal.slice(0, 80));
    await clickText('基础', '.modal');
    await sleep(150);
  }
  await clickText('×', '.modal-head');
  await waitFor(`!document.querySelector('.modal')`, 'wide drawer closed');
  check('drawer close button works', true);

  // subrule editor full option surface (create fixture via API, open in UI, save backend pool)
  {
    const created = await evalJs(`(async () => {
      const tok = localStorage.getItem('lucky_rs_token');
      await fetch('/lucky/api/webservice/rule/uie2e_rule', { method: 'DELETE', headers: { 'Lucky-Admin-Token': tok } });
      const rule = {
        RuleKey: 'uie2e_rule', RuleName: 'UI E2E Rule', Network: 'tcp4', ListenIP: '127.0.0.1', ListenPort: 18888,
        EnableTLS: false, Enable: true,
        DefaultProxy: { Key: 'uie2e_rule', WebServiceType: 'textoutput', Domains: ['default.local'], CustomOutputText: 'default' },
        ProxyList: [{ Key: 'uie2e_sub', Remark: '初始子规则', WebServiceType: 'reverseproxy', Enable: true, Domains: ['ui.local'], Locations: ['http://127.0.0.1:18671'] }]
      };
      const r = await fetch('/lucky/api/webservice/rules', { method: 'POST', headers: { 'Lucky-Admin-Token': tok, 'Content-Type': 'application/json' }, body: JSON.stringify(rule) });
      return { status: r.status, body: await r.text() };
    })()`);
    check('ui e2e fixture rule created', created.status === 200 && created.body.includes('"ret":0'), JSON.stringify(created).slice(0, 160));
    await evalJs(`location.hash = '#/webservice'; location.reload(); true`);
    await sleep(900);
    await waitFor(`!!document.querySelector('.content')`, 'webservice console after fixture reload', 8000);
    await waitFor(`!!document.querySelector('.rule-card')`, 'webservice rule cards', 8000);
    await evalJs(`(() => { const cards = [...document.querySelectorAll('.rule-card')]; const card = cards.find(c => c.innerText.includes('uie2e_rule')); if (!card) return false; const btn = [...card.querySelectorAll('button')].find(b => b.textContent.includes('添加子规则')); btn?.click(); return !!btn; })()`);
    await waitFor(`!!document.querySelector('.modal.drawer.modal-wide')`, 'subrule drawer');
    await sleep(200);
    const subTabs = await evalJs(`[...document.querySelectorAll('.modal .tab-btn')].map(x => x.textContent.trim())`);
    check('subrule drawer exposes full tabs', subTabs.includes('基础与路由') && subTabs.includes('反向代理 / Nginx') && subTabs.includes('客户端 IP / 访问控制') && subTabs.includes('认证 / 安全 / WebAuth') && subTabs.includes('性能 / 日志 / 超时') && subTabs.includes('后端池') && subTabs.includes('JSON'), JSON.stringify(subTabs));
    await clickText('反向代理 / Nginx', '.modal');
    await sleep(150);
    const nginxInfo = await evalJs(`({ hasArea: !!document.querySelector('.modal textarea.code-editor'), hasCheck: [...document.querySelectorAll('.modal button')].some(b => b.textContent.includes('校验 Nginx')), hasHeaders: [...document.querySelectorAll('.modal .editor-title')].some(x => x.textContent.includes('BackendRequestHeaders')) })`);
    check('subrule nginx editor + syntax check + headers editor', nginxInfo.hasArea && nginxInfo.hasCheck && nginxInfo.hasHeaders, JSON.stringify(nginxInfo));
    await clickText('客户端 IP / 访问控制', '.modal');
    await sleep(150);
    const cip = await evalJs(`(() => { const s = [...document.querySelectorAll('.modal select')].find(s => [...s.options].some(o => o.value === 'global')); return { hasMode: !!s, options: s ? [...s.options].map(o => o.value) : [] }; })()`);
    check('subrule client IP mode selector', cip.hasMode && cip.options.includes('custom') && cip.options.includes('direct'), JSON.stringify(cip));
    await clickText('认证 / 安全 / WebAuth', '.modal');
    await sleep(150);
    const authLabels2 = await evalJs(`[...document.querySelectorAll('.modal .field > span')].map(x => x.textContent)`);
    check('subrule auth tab exposes basic auth + webauth + oauth', authLabels2.some(x => x.includes('Basic Auth 用户')) && authLabels2.some(x => x.includes('WebAuth 认证路径')) && authLabels2.some(x => x.includes('OAuth 类型')), JSON.stringify(authLabels2.slice(0, 10)));
    await clickText('性能 / 日志 / 超时', '.modal');
    await sleep(150);
    const perf2 = await evalJs(`[...document.querySelectorAll('.modal .field > span')].map(x => x.textContent)`);
    check('subrule performance tab exposes timeouts + log settings', perf2.some(x => x.includes('上游请求总超时')) && perf2.some(x => x.includes('TCP 建连超时')) && perf2.some(x => x.includes('访问日志缓存条数')), JSON.stringify(perf2.slice(0, 12)));
    await clickText('后端池', '.modal');
    await sleep(150);
    await clickText('启用后端池', '.modal');
    await sleep(200);
    const poolInfo = await evalJs(`({ nodes: document.querySelectorAll('.modal .pool-node-card').length, hasPolicy: [...document.querySelectorAll('.modal select')].some(s => [...s.options].some(o => o.value === 'least_requests')), hasRetry: [...document.querySelectorAll('.modal .section-title')].some(x => x.textContent.includes('重试 Retry')) })`);
    check('subrule backend pool editor initializes nodes + policy + retry', poolInfo.nodes >= 1 && poolInfo.hasPolicy && poolInfo.hasRetry, JSON.stringify(poolInfo));
    await clickText('JSON', '.modal');
    await sleep(150);
    const subJson = await evalJs(`document.querySelector('.modal textarea')?.value || ''`);
    check('subrule JSON tab includes backend pool', subJson.includes('"BackendPool"') && subJson.includes('"weighted_round_robin"'), subJson.slice(0, 100));
    await clickText('基础与路由', '.modal');
    await sleep(150);
    // save subrule and verify persisted via API
    await evalJs(`(() => {
      const field = [...document.querySelectorAll('.modal .field')].find(f => f.querySelector('span')?.textContent.includes('备注名称'));
      const el = field?.querySelector('input');
      if (!el) return false;
      const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set;
      setter.call(el, 'UI 保存子规则');
      el.dispatchEvent(new Event('input', { bubbles: true }));
      el.dispatchEvent(new Event('change', { bubbles: true }));
      return true;
    })()`);
    await clickText('添加子规则', '.modal');
    await waitFor(`!document.querySelector('.modal')`, 'subrule drawer closed after save', 8000);
    const saved = await evalJs(`(async () => { const tok = localStorage.getItem('lucky_rs_token'); const r = await fetch('/lucky/api/webservice/rule/uie2e_rule', { headers: { 'Lucky-Admin-Token': tok } }); const j = await r.json(); return (j.rule?.ProxyList || []).find(s => s.Remark === 'UI 保存子规则') || {}; })()`);
    check('subrule UI save persists remark + backend pool', saved.Remark === 'UI 保存子规则' && saved.OtherParams?.BackendPool?.schemaVersion === 1 && saved.OtherParams?.BackendPool?.Nodes?.length === 1, JSON.stringify({ r: saved.Remark, p: saved.OtherParams?.BackendPool?.Policy }));
    const cleaned = await evalJs(`(async () => { const tok = localStorage.getItem('lucky_rs_token'); const r = await fetch('/lucky/api/webservice/rule/uie2e_rule', { method: 'DELETE', headers: { 'Lucky-Admin-Token': tok } }); return r.status; })()`);
    check('ui e2e fixture rule cleaned up', cleaned === 200);
  }

  // center search + status filters on Docker page
  await navigateHash('#/docker', 1200);
  await waitFor(`document.querySelectorAll('.table tbody tr').length > 0`, 'docker containers table', 12000);
  await evalJs(`document.querySelector('.tab-btn').click(); true`);
  await sleep(500);
  const rowsBefore = await evalJs(`document.querySelectorAll('.table tbody tr').length`);
  const firstText = await evalJs(`document.querySelector('.table tbody tr')?.innerText || ''`);
  check('docker center list loaded', rowsBefore > 0 && firstText.length > 0, `rows=${rowsBefore}`);
  await nativeSet('.search-input', 'pi-web');
  await sleep(400);
  const filtered = await evalJs(`(() => {
    const rows = [...document.querySelectorAll('.table tbody tr')];
    return { count: rows.length, allMatch: rows.length > 0 && rows.every(r => /pi-web/i.test(r.innerText)), countText: document.querySelector('.filter-count')?.textContent || '', clearVisible: !!document.querySelector('.search-clear') };
  })()`);
  check('center search filters list and updates count', filtered.count > 0 && filtered.count <= rowsBefore && filtered.allMatch && filtered.clearVisible && (filtered.countText.includes('/') || filtered.countText.includes('共')), JSON.stringify(filtered));
  await screenshot('05-docker-filtered.png');
  await evalJs(`document.querySelector('.search-clear').click(); true`);
  await sleep(350);
  const rowsAfterClear = await evalJs(`document.querySelectorAll('.table tbody tr').length`);
  check('search clear restores full list', rowsAfterClear === rowsBefore, `${rowsAfterClear} vs ${rowsBefore}`);
  await clickText('运行中', null);
  await sleep(350);
  const pills = await evalJs(`({ active: document.querySelector('.filter-pill.active')?.textContent || '', rows: document.querySelectorAll('.table tbody tr').length })`);
  check('status filter pill active', pills.active === '运行中', JSON.stringify(pills));
  await clickText('全部', null);
  await sleep(250);

  // every filter input is usable (set/clear on a page) and global console clean
  await navigateHash('#/cron', 700);
  await nativeSet('.search-input', 'no-such-job-xyz');
  await sleep(250);
  const emptyFilter = await evalJs(`({ empty: !!document.querySelector('.empty'), count: document.querySelector('.filter-count')?.textContent || '' })`);
  check('empty filter result state shown', emptyFilter.empty && emptyFilter.count.includes('0'), JSON.stringify(emptyFilter));
  await evalJs(`document.querySelector('.search-clear')?.click(); true`);
  await sleep(200);

  check('no browser console/runtime errors', consoleErrors.length === 0, consoleErrors.slice(0, 3).join(' | '));

  console.log(`\nUI E2E RESULT: ${passed} passed, ${failed} failed`);
  c.ws.close();
  process.exit(failed ? 1 : 0);
}

main().catch(e => { console.error('UI E2E crashed:', e); process.exit(1); });
