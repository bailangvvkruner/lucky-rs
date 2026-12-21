// Shared CDP + server helpers for the official Vue console UI harnesses.
// Used by scripts/parity-ui-smoke.mjs (T0.4) and tests/ui-official-e2e.mjs (T16).
import fs from 'node:fs';
import net from 'node:net';
import https from 'node:https';
import path from 'node:path';

export const sleep = (ms) => new Promise(r => setTimeout(r, ms));

export function argVal(argv, flag, def) {
  const i = argv.indexOf(flag);
  return i >= 0 && argv[i + 1] ? argv[i + 1] : def;
}

export function freePort() {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.unref();
    s.on('error', reject);
    s.listen(0, '127.0.0.1', () => {
      const p = s.address().port;
      s.close(() => resolve(p));
    });
  });
}

function httpsGet(url, timeoutMs = 4000) {
  return new Promise((resolve, reject) => {
    const req = https.get(url, { rejectUnauthorized: false }, (res) => {
      res.resume();
      resolve({ status: res.statusCode || 0, headers: res.headers });
    });
    const timer = setTimeout(() => req.destroy(new Error('https timeout')), timeoutMs);
    req.on('error', (e) => { clearTimeout(timer); reject(e); });
    req.on('close', () => clearTimeout(timer));
  });
}

export async function waitUrl(url, timeoutMs = 20000) {
  const start = Date.now();
  const isHttps = url.startsWith('https://');
  while (Date.now() - start < timeoutMs) {
    try {
      if (isHttps) {
        const r = await httpsGet(url, 4000);
        if (r.status > 0 && r.status < 500) return true;
      } else {
        const r = await fetch(url);
        if (r.status < 500) return true;
      }
    } catch {}
    await sleep(120);
  }
  return false;
}

export async function stopServer(proc, timeoutMs = 2500) {
  if (!proc || proc.exitCode !== null) return;
  await new Promise((resolve) => {
    const timer = setTimeout(() => { try { proc.kill('SIGKILL'); } catch {} }, timeoutMs);
    proc.once('exit', () => { clearTimeout(timer); resolve(); });
    try { proc.kill('SIGTERM'); } catch { clearTimeout(timer); resolve(); }
  });
}

export async function connectCdp(options = {}) {
  const cdpPort = options.cdpPort ?? 9222;
  const newTab = options.newTab === true;
  let tabs;
  let page = null;
  for (let i = 0; i < 60; i++) {
    try {
      const r = await fetch(`http://127.0.0.1:${cdpPort}/json/list`);
      tabs = await r.json();
      if (newTab) break;
      if (Array.isArray(tabs) && tabs.some(t => t.type === 'page')) break;
    } catch {}
    await sleep(250);
  }
  if (!newTab) {
    if (!tabs) throw new Error(`CDP not reachable on port ${cdpPort}`);
    page = tabs.find(t => t.type === 'page');
  }
  let browserWs = null;
  if (options.ignoreCertificateErrors) {
    try {
      const ver = await fetch(`http://127.0.0.1:${cdpPort}/json/version`).then(r => r.json());
      if (ver?.webSocketDebuggerUrl) {
        const bws = new WebSocket(ver.webSocketDebuggerUrl);
        browserWs = bws;
        await new Promise((resolve) => {
          const timer = setTimeout(resolve, 1200);
          bws.onopen = () => {
            const onMessage = (ev) => {
              try {
                const m = JSON.parse(ev.data);
                if (m.id === 1) { clearTimeout(timer); resolve(); }
              } catch {}
            };
            bws.onmessage = onMessage;
            bws.send(JSON.stringify({ id: 1, method: 'Security.setIgnoreCertificateErrors', params: { ignore: true } }));
          };
          bws.onerror = () => { clearTimeout(timer); resolve(); };
        });
      }
    } catch {}
  }
  if (!page) {
    for (let i = 0; i < 30; i++) {
      try {
        const r = await fetch(`http://127.0.0.1:${cdpPort}/json/new?about:blank`, { method: 'PUT' });
        page = await r.json();
        if (page?.webSocketDebuggerUrl) break;
      } catch {}
      await sleep(200);
    }
  }
  if (!page) throw new Error(`CDP could not open a page on port ${cdpPort}`);
  const ws = new WebSocket(page.webSocketDebuggerUrl);
  await new Promise((res, rej) => { ws.onopen = res; ws.onerror = () => rej(new Error('CDP websocket error')); });
  let id = 1;
  const pending = new Map();
  const consoleErrors = [];
  const consoleErrorDetails = [];
  const apiResponses = [];
  const allResponses = [];
  const failedRequests = [];
  const requests = [];
  const requestMap = new Map();
  const webSockets = [];
  const webSocketFrames = [];
  const wsById = new Map();

  const wsSend = (method, params = {}) => new Promise((resolve, reject) => {
    const n = id++;
    pending.set(n, { resolve, reject });
    ws.send(JSON.stringify({ id: n, method, params }));
  });
  const now = () => Date.now();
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
    if (m.method === 'Runtime.exceptionThrown') {
      const d = m.params.exceptionDetails;
      const text = d?.exception?.description || d?.text || 'unknown';
      consoleErrors.push('EXC: ' + text);
      consoleErrorDetails.push({ kind: 'EXC', text, url: d?.url || '', line: d?.lineNumber, column: d?.columnNumber, ts: now() });
    }
    if (m.method === 'Runtime.consoleAPICalled' && m.params.type === 'error') {
      const text = m.params.args.map(a => a.value ?? a.description ?? '').join(' ');
      consoleErrors.push('CONSOLE: ' + text);
      consoleErrorDetails.push({ kind: 'CONSOLE', text, url: '', ts: now() });
    }
    if (m.method === 'Log.entryAdded' && m.params.entry.level === 'error') {
      const e = m.params.entry;
      const text = e.text + (e.url ? ' @ ' + e.url : '');
      consoleErrors.push('LOG: ' + text);
      consoleErrorDetails.push({ kind: 'LOG', text: e.text, url: e.url || '', source: e.source, ts: now() });
    }
    if (m.method === 'Network.requestWillBeSent') {
      const r = m.params.request;
      const info = { requestId: m.params.requestId, url: r.url, method: r.method, postData: r.postData, resourceType: m.params.type, ts: now() };
      requestMap.set(m.params.requestId, info);
      requests.push(info);
    }
    if (m.method === 'Network.responseReceived') {
      const r = m.params.response;
      const info = requestMap.get(m.params.requestId) || {};
      let u;
      try { u = new URL(r.url); } catch { u = null; }
      if (u) {
        const entry = {
          url: r.url,
          path: u.pathname,
          search: u.search,
          status: r.status,
          method: info.method || '',
          resourceType: m.params.type || info.resourceType || '',
          requestId: m.params.requestId,
          postData: info.postData,
          mimeType: r.mimeType,
          ts: now(),
        };
        allResponses.push(entry);
        if (u.pathname.includes('/api/')) apiResponses.push(entry);
      }
    }
    if (m.method === 'Network.loadingFailed') {
      const info = requestMap.get(m.params.requestId);
      failedRequests.push({
        requestId: m.params.requestId,
        errorText: m.params.errorText,
        canceled: !!m.params.canceled,
        blockedReason: m.params.blockedReason,
        url: info?.url || '',
        ts: now(),
      });
    }
    if (m.method === 'Network.webSocketCreated') {
      const entry = { requestId: m.params.requestId, url: m.params.url, ts: now(), frames: 0 };
      webSockets.push(entry);
      wsById.set(m.params.requestId, entry);
    }
    if (m.method === 'Network.webSocketFrameReceived') {
      const entry = wsById.get(m.params.requestId);
      if (entry) entry.frames++;
      webSocketFrames.push({
        requestId: m.params.requestId,
        url: entry?.url || '',
        ts: now(),
        opcode: m.params.response?.opcode,
        payloadLength: (m.params.response?.payloadData || '').length,
      });
    }
    if (m.method === 'Page.javascriptDialogOpening') {
      wsSend('Page.handleJavaScriptDialog', { accept: true }).catch(() => {});
    }
  };
  await wsSend('Page.enable');
  await wsSend('Runtime.enable');
  await wsSend('Log.enable');
  await wsSend('Network.enable');
  const viewport = options.viewport || { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false };
  await wsSend('Emulation.setDeviceMetricsOverride', viewport);
  if (options.focusEmulation) {
    await wsSend('Emulation.setFocusEmulationEnabled', { enabled: true }).catch(() => {});
    await wsSend('Page.bringToFront').catch(() => {});
  }
  if (options.ignoreCertificateErrors) {
    await wsSend('Security.setIgnoreCertificateErrors', { ignore: true }).catch(() => {});
  }
  if (options.blockPatterns?.length) {
    await wsSend('Network.setBlockedURLs', { urls: options.blockPatterns }).catch(() => {});
  }

  const evalJs = async (expression) => {
    const r = await wsSend('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true, userGesture: true });
    if (r.exceptionDetails) throw new Error('eval failed: ' + (r.exceptionDetails.exception?.description || r.exceptionDetails.text || ''));
    return r.result?.value;
  };
  const waitFor = async (expr, label, timeout = 12000) => {
    const start = Date.now();
    while (Date.now() - start < timeout) {
      try { if (await evalJs(expr)) return true; } catch {}
      await sleep(150);
    }
    throw new Error(`waitFor timeout: ${label} hash=${await evalJs('location.hash').catch(() => '')}`);
  };
  const nativeSetExpr = async (selectorExpr, value) => {
    const r = await evalJs(`(() => {
      const el = ${selectorExpr};
      if (!el) return 'missing';
      const proto = el instanceof HTMLTextAreaElement ? HTMLTextAreaElement.prototype : el instanceof HTMLSelectElement ? HTMLSelectElement.prototype : HTMLInputElement.prototype;
      const setter = Object.getOwnPropertyDescriptor(proto, 'value')?.set;
      setter ? setter.call(el, ${JSON.stringify(value)}) : (el.value = ${JSON.stringify(value)});
      el.dispatchEvent(new Event('input', { bubbles: true }));
      el.dispatchEvent(new Event('change', { bubbles: true }));
      return 'ok';
    })()`);
    if (r !== 'ok') throw new Error(r);
  };
  const nativeSet = (selector, value) => nativeSetExpr(`document.querySelector(${JSON.stringify(selector)})`, value);
  const nativeSetByAria = (aria, value, scope = 'body') => nativeSetExpr(`(() => {
    const root = document.querySelector(${JSON.stringify(scope)}) || document;
    const nodes = [...root.querySelectorAll('[aria-label]')].filter(e => e.getAttribute('aria-label') === ${JSON.stringify(aria)});
    for (const n of nodes) {
      if (/^(INPUT|TEXTAREA|SELECT)$/.test(n.tagName)) return n;
      const inner = n.querySelector('input,textarea,select');
      if (inner) return inner;
    }
    return null;
  })()`, value);
  const nativeSetByPlaceholder = (placeholder, value, scope = '.q-dialog') => nativeSetExpr(`(() => {
    const roots = [...document.querySelectorAll(${JSON.stringify(scope)})].filter(e => { const r = e.getBoundingClientRect(); return r.width > 0 && r.height > 0; });
    const root = roots[roots.length - 1] || document;
    return [...root.querySelectorAll('input,textarea')].find(e => e.placeholder === ${JSON.stringify(placeholder)}) || null;
  })()`, value);
  const clickVisibleText = async (text, opts = {}) => {
    const exact = opts.exact !== false;
    const scopeSel = opts.scope || null;
    const sel = opts.sel || 'button,a,[role=tab],[role=button],.q-item';
    const r = await evalJs(`(() => {
      const isVis = e => {
        const r = e.getBoundingClientRect();
        const cs = getComputedStyle(e);
        return r.width > 0 && r.height > 0 && cs.visibility !== 'hidden' && cs.display !== 'none';
      };
      let root = document;
      if (${JSON.stringify(scopeSel)}) {
        const rs = [...document.querySelectorAll(${JSON.stringify(scopeSel)})].filter(isVis);
        if (!rs.length) return 'missing scope ' + ${JSON.stringify(scopeSel)};
        rs.sort((a, b) => (b.getBoundingClientRect().width * b.getBoundingClientRect().height) - (a.getBoundingClientRect().width * a.getBoundingClientRect().height));
        root = rs[0];
      }
      const norm = x => (x || '').replace(/\\s+/g, ' ').trim();
      const els = [...root.querySelectorAll(${JSON.stringify(sel)})].filter(isVis);
      const t = ${JSON.stringify(text)};
      const el = els.find(x => norm(x.innerText) === t) || els.find(x => norm(x.textContent) === t) ||
        (${exact} ? null : els.find(x => norm(x.innerText).includes(t)))
        || (${exact} ? null : els.find(x => norm(x.textContent).includes(t)));
      if (!el) return 'missing text: ' + t + ' have=' + els.map(x => norm(x.innerText)).filter(Boolean).slice(0, 50).join('|');
      el.click();
      return 'ok';
    })()`);
    if (r !== 'ok') throw new Error(r);
  };
  const pressEscape = async () => {
    await wsSend('Input.dispatchKeyEvent', { type: 'rawKeyDown', key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27, nativeVirtualKeyCode: 27 });
    await wsSend('Input.dispatchKeyEvent', { type: 'keyUp', key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27, nativeVirtualKeyCode: 27 });
  };
  const waitLoadingIdle = async (maxTries = 12) => {
    for (let i = 0; i < maxTries; i++) {
      let loading = false;
      try { loading = await evalJs(`!!document.querySelector('.q-loading, .q-inner-loading, [aria-busy="true"]')`); } catch {}
      if (!loading) break;
      await sleep(150);
    }
  };
  const screenshotDir = options.screenshotDir || '';
  if (screenshotDir) fs.mkdirSync(screenshotDir, { recursive: true });
  const screenshot = async (name) => {
    if (!screenshotDir) return null;
    const format = options.screenshotFormat || 'png';
    const params = { format };
    if (format === 'jpeg') params.quality = options.screenshotQuality ?? 65;
    const r = await wsSend('Page.captureScreenshot', params);
    const target = path.join(screenshotDir, name);
    fs.writeFileSync(target, Buffer.from(r.data, 'base64'));
    return target;
  };
  const closeTab = async () => {
    try { await fetch(`http://127.0.0.1:${cdpPort}/json/close/${page.id}`); } catch {}
    try { browserWs?.close(); } catch {}
  };
  return {
    page, ws, wsSend, evalJs, waitFor, nativeSet, nativeSetExpr, nativeSetByAria,
    nativeSetByPlaceholder, clickVisibleText, pressEscape, waitLoadingIdle, screenshot,
    closeTab, consoleErrors, consoleErrorDetails, apiResponses, allResponses,
    failedRequests, requests, webSockets, webSocketFrames,
  };
}

export function loadTokenFromPage(evalJs) {
  return evalJs(`(() => { try { const v = localStorage.getItem('app_lucky_lucky'); if (!v) return ''; return JSON.parse(v).token || ''; } catch { return ''; } })()`);
}

export async function loginOfficial(c, { pageUrl, account = 'lucky', password = 'parity-ui-pass-123', navigate = true, resetState = true } = {}) {
  const { evalJs, waitFor, nativeSet, sleep: s = sleep } = c;
  if (navigate) {
    await c.wsSend('Page.navigate', { url: pageUrl });
    await s(600);
  }
  if (resetState) {
    await evalJs(`(() => { try { localStorage.clear(); sessionStorage.clear(); } catch {} return true; })()`);
    await c.wsSend('Page.navigate', { url: pageUrl });
    await s(1100);
  } else {
    await c.wsSend('Page.navigate', { url: pageUrl });
    await s(800);
  }
  await waitFor(`!!document.querySelector('input[placeholder="用户名"]') || !!document.querySelector('input[type="password"]')`, 'official login form', 12000);
  await s(800);
  await nativeSet('input[placeholder="用户名"]', account);
  await nativeSet('input[placeholder="密码"]', password);
  await evalJs(`(() => { const b = [...document.querySelectorAll('button')].find(b => b.innerText.trim() === '登录'); if (!b) return 'missing'; b.click(); return 'ok'; })()`);
  let loggedIn = false;
  try {
    await waitFor(`location.hash.startsWith('#/') && location.hash !== '#/login' && !location.hash.startsWith('#/login') && !document.querySelector('input[placeholder="用户名"]')`, 'logged-in route', 15000);
    loggedIn = true;
  } catch {}
  return loggedIn;
}
