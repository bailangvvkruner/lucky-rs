// Docker panel browser E2E against the official Vue console served by lucky-rs.
// Uses a disposable alpine container only; requires /var/run/docker.sock and CDP :9222.
// Covers: container edit dialog -> "确认修改并重建" flow, file manager, logs and processes.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { sleep, freePort, waitUrl, stopServer, connectCdp, loginOfficial } from '../scripts/parity-ui-helpers.mjs';

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const BIN = process.env.LUCKY_BIN || path.join(REPO, 'target/release/lucky-rs');
const SOCK = process.env.DOCKER_SOCKET || '/var/run/docker.sock';
const CDP_PORT = Number(process.env.CDP_PORT || 9222);
const PASSWORD = process.env.LUCKY_UI_PASSWORD || 'docker-ui-pass-123';
let passed = 0, failed = 0;
const failures = [];
function check(name, cond, extra = '') {
  if (cond) { passed++; console.log(`  ok  ${name}`); }
  else { failed++; failures.push(`${name}${extra ? ': ' + extra : ''}`); console.log(`FAIL  ${name}${extra ? ': ' + extra : ''}`); }
}
function dreq(method, p, body, timeout = 60000) {
  return new Promise((resolve, reject) => {
    const payload = body !== undefined ? Buffer.from(JSON.stringify(body)) : undefined;
    const r = http.request({ socketPath: SOCK, path: p, method, timeout, headers: { ...(payload ? { 'Content-Type': 'application/json', 'Content-Length': payload.length } : {}) } }, res => {
      const chunks = [];
      res.on('data', d => chunks.push(d));
      res.on('end', () => resolve({ status: res.statusCode, buf: Buffer.concat(chunks) }));
    });
    r.on('error', reject);
    r.on('timeout', () => r.destroy(new Error('docker timeout')));
    if (payload) r.write(payload);
    r.end();
  });
}
const dj = (r) => { try { return JSON.parse(r.buf.toString()); } catch { return { raw: r.buf.toString() }; } };
function dreqRaw(method, p, buf, contentType = 'application/json', timeout = 180000) {
  return new Promise((resolve, reject) => {
    const r = http.request({ socketPath: SOCK, path: p, method, timeout, headers: { 'Content-Type': contentType, 'Content-Length': buf ? buf.length : 0 } }, res => {
      const chunks = [];
      res.on('data', d => chunks.push(d));
      res.on('end', () => resolve({ status: res.statusCode, buf: Buffer.concat(chunks) }));
    });
    r.on('error', reject);
    r.on('timeout', () => r.destroy(new Error('docker timeout')));
    if (buf) r.write(buf);
    r.end();
  });
}
function tarCtx(files) {
  const parts = [];
  for (const [name, data] of Object.entries(files)) {
    const b = Buffer.from(data);
    const h = Buffer.alloc(512);
    h.write(name, 0);
    h.write('0000644\0', 100); h.write('0000000\0', 108); h.write('0000000\0', 116);
    h.write(b.length.toString(8).padStart(11, '0') + '\0', 124);
    h.write(Math.floor(Date.now() / 1000).toString(8).padStart(11, '0') + '\0', 136);
    h.fill(' ', 148, 156); h[156] = 48; h.write('ustar\0', 257); h.write('00', 263);
    let sum = 0; for (const x of h) sum += x;
    h.write(sum.toString(8).padStart(6, '0') + '\0 ', 148);
    parts.push(h, b, Buffer.alloc((512 - (b.length % 512)) % 512));
  }
  parts.push(Buffer.alloc(1024));
  return Buffer.concat(parts);
}
if (!fs.existsSync(SOCK)) {
  console.log('DOCKER UI E2E SKIP: Docker socket unavailable at ' + SOCK);
  process.exit(0);
}
const HTTP = await freePort(), HTTPS = await freePort();
const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'lucky-docker-ui-e2e-'));
const testName = 'lucky-rs-ui-e2e-' + Date.now();
const volName = 'lucky-ui-vol-' + Date.now();
const composeProject = 'lucky-ui-proj-' + Date.now();
const composeDir = '/tmp/' + composeProject;
const volLit = JSON.stringify(volName), composeProjLit = JSON.stringify(composeProject), composeDirLit = JSON.stringify(composeDir);
const nameLit = JSON.stringify(testName);
const upgradeName = 'lucky-ui-upgrade-' + Date.now();
const upgradeTag = 'luckyit/ui-upgrade-' + Date.now() + ':1';
const upgradeNameLit = JSON.stringify(upgradeName);
let log = '', testId = null, c = null;
const srv = spawn(BIN, [], {
  cwd: REPO,
  env: { ...process.env, LUCKY_LISTEN: `127.0.0.1:${HTTP}`, LUCKY_HTTPS_LISTEN: `127.0.0.1:${HTTPS}`, LUCKY_TLS: '0', LUCKY_DATA_DIR: dataDir, LUCKY_WEB_DIR: path.join(REPO, 'web'), LUCKY_ADMIN_PASSWORD: PASSWORD, RUST_LOG: 'warn' },
  stdio: ['ignore', 'pipe', 'pipe'],
});
srv.stdout.on('data', d => log += d);
srv.stderr.on('data', d => log += d);
let boundPorts = new Set();
// The official console requests stats/list polling; allow bounded waits for API calls.
async function waitApi(apiResponses, pred, timeoutMs = 15000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const hit = apiResponses.find(pred);
    if (hit) return hit;
    await sleep(150);
  }
  return null;
}
try {
  const create = dj(await dreq('POST', '/containers/create?name=' + encodeURIComponent(testName), {
    Image: 'alpine:3.20',
    Cmd: ['sh', '-c', 'echo lucky-docker-ui-log; sleep 600'],
    Env: ['FOO=bar'],
    HostConfig: { NetworkMode: 'bridge', RestartPolicy: { Name: 'no', MaximumRetryCount: 0 } },
  }));
  if (!create.Id) throw new Error('failed to create temp container: ' + JSON.stringify(create));
  testId = create.Id;
  const st = await dreq('POST', `/containers/${testId}/start`);
  if (st.status >= 300) throw new Error('failed to start temp container: ' + st.buf);
  await sleep(500);
  const origin = `http://127.0.0.1:${HTTP}`;
  await waitUrl(origin + '/LoginPageConfig', 20000);
  c = await connectCdp({ cdpPort: CDP_PORT, newTab: true, viewport: { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false }, screenshotFormat: 'jpeg', screenshotQuality: 70, ignoreCertificateErrors: true, blockPatterns: ['https://*'] });
  const { evalJs, wsSend, apiResponses, consoleErrors, closeTab } = c;
  const pageUrl = origin + '/lucky/official/';
  check('official console login', await loginOfficial(c, { pageUrl, password: PASSWORD }));
  await sleep(400);
  await wsSend('Page.navigate', { url: pageUrl + '#/docker' });
  await sleep(3500);
  // Search for the disposable container.
  await evalJs(`(()=>{const i=document.querySelector('input[placeholder*="搜索"], input[placeholder*="search" i], input[type="search"]'); if(!i)return false; const setter=Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set; setter.call(i, ${nameLit}); i.dispatchEvent(new Event('input',{bubbles:true})); return true;})()`);
  await sleep(900);
  check('docker page lists temp container', await evalJs(`(()=>!![...document.querySelectorAll('.dk-identity__title-text')].find(e=>e.textContent.trim()===${nameLit}))()`));
  // Open row quick panel -> 更多操作 -> 编辑.
  await evalJs(`(()=>{const title=[...document.querySelectorAll('.dk-identity__title-text')].find(e=>e.textContent.trim()===${nameLit}); const row=title?.closest('.ct-row'); const b=[...row.querySelectorAll('button')].find(b=>b.innerHTML.includes('more_horiz')); if(b)b.click(); return !!b;})()`);
  await sleep(600);
  await evalJs(`(()=>{const b=[...document.querySelectorAll('button')].filter(b=>b.offsetParent!==null).find(b=>(b.innerText||'').includes('更多操作')); if(b)b.click(); return !!b;})()`);
  await sleep(500);
  check('edit menu item clickable', await evalJs(`(()=>{const b=[...document.querySelectorAll('.q-item')].find(b=>(b.innerText||'').trim().endsWith('编辑')&&!b.innerText.includes('Compose')); if(!b)return false; b.click(); return true;})()`));
  await sleep(1400);
  check('edit dialog opens with container title', await evalJs(`(document.body.innerText||'').includes('编辑 - '+${nameLit})`));
  check('edit dialog loads existing env FOO=bar', await evalJs(`(()=>{const el=[...document.querySelectorAll('input')].find(i=>i.value==='bar'); return el?el.value:'';})()`) === 'bar');
  const changed = await evalJs(`(()=>{const el=[...document.querySelectorAll('input')].find(i=>i.value==='bar'); if(!el)return 'not found'; const setter=Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set; el.focus(); setter.call(el,'baz'); el.dispatchEvent(new Event('input',{bubbles:true})); el.dispatchEvent(new Event('change',{bubbles:true})); return el.value;})()`);
  check('edit env input changes to baz', changed === 'baz', changed);
  await sleep(300);
  const click1 = await evalJs(`(()=>{const bs=[...document.querySelectorAll('button')].filter(b=>b.offsetParent!==null); const b=bs.find(b=>(b.innerText||'').trim().includes('确认修改并重建')); if(!b)return false; b.click(); return true;})()`);
  check('confirm edit and recreate button opens confirmation', click1);
  await sleep(700);
  check('confirmation mentions rebuild', await evalJs(`/重建|确认修改/.test(document.body.innerText||'')`));
  const click2 = await evalJs(`(()=>{const bs=[...document.querySelectorAll('button')].filter(b=>b.offsetParent!==null); const matches=bs.filter(b=>(b.innerText||'').trim().includes('确认修改并重建')); const b=matches[matches.length-1]; if(!b)return false; b.click(); return true;})()`);
  check('final confirmation button clickable', click2);
  const editResp = await waitApi(apiResponses, r => (r.method || '').toUpperCase() === 'POST' && r.path.endsWith('/edit'), 20000);
  check('browser submitted POST /api/docker/containers/{id}/edit 200', !!editResp && editResp.status === 200, JSON.stringify(editResp || null).slice(0, 260));
  await sleep(1300);
  const list = dj(await dreq('GET', '/containers/json?all=1'));
  const found = (Array.isArray(list) ? list : []).filter(cc => (cc.Names || []).some(n => n === '/' + testName));
  check('exactly one container remains with preserved name', found.length === 1, JSON.stringify(found.map(cc => ({ Id: cc.Id, Names: cc.Names }))));
  if (found.length === 1) {
    const newId = found[0].Id;
    check('container id changed after edit+recreate', newId !== testId, `old=${testId.slice(0, 12)} new=${newId.slice(0, 12)}`);
    const insp = dj(await dreq('GET', `/containers/${newId}/json`));
    const envs = insp.Config?.Env || [];
    check('new container env FOO=baz updated through UI', envs.includes('FOO=baz') && !envs.includes('FOO=bar'), JSON.stringify(envs).slice(0, 260));
    check('new container is running', insp.State?.Running === true);
    const oldStatus = (await dreq('GET', `/containers/${testId}/json`)).status;
    check('old container removed', oldStatus === 404, 'status=' + oldStatus);
    testId = newId;
  }
  // Re-open container panel and verify logs / processes dialogs.
  await evalJs(`(()=>{const i=document.querySelector('input[placeholder*="搜索"], input[placeholder*="search" i], input[type="search"]'); if(i){const setter=Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set; setter.call(i, ${nameLit}); i.dispatchEvent(new Event('input',{bubbles:true}));} return true;})()`);
  await sleep(700);
  await evalJs(`(()=>{const title=[...document.querySelectorAll('.dk-identity__title-text')].find(e=>e.textContent.trim()===${nameLit}); if(title)title.click(); return !!title;})()`);
  await sleep(900);
  await evalJs(`(()=>{const bs=[...document.querySelectorAll('button')].filter(b=>b.offsetParent!==null); const b=bs.find(b=>(b.innerText||'').includes('查看日志')); if(b)b.click(); return !!b;})()`);
  const logResp = await waitApi(apiResponses, r => r.path.endsWith('/logs') && r.status === 200, 12000);
  await sleep(700);
  check('container logs dialog shows real log line', logResp && (await evalJs(`(document.body.innerText||'').includes('lucky-docker-ui-log')`)), JSON.stringify(logResp || null).slice(0, 200));
  await evalJs(`(()=>{const bs=[...document.querySelectorAll('button')].filter(b=>b.offsetParent!==null); const b=bs.find(b=>b.getAttribute('aria-label')?.toLowerCase().includes('close')||b.innerHTML.includes('>close<')||b.innerText.trim()==='close'); if(b)b.click(); return !!b;})()`);
  await sleep(600);
  await evalJs(`document.dispatchEvent(new KeyboardEvent('keydown',{key:'Escape',bubbles:true})); true`);
  await sleep(400);
  const hasPanel = await evalJs(`document.body.innerText.includes('查看统计')&&document.body.innerText.includes('更多操作')`);
  if (!hasPanel) {
    await evalJs(`(()=>{const t=[...document.querySelectorAll('.dk-identity__title-text')].find(e=>e.textContent.trim()===${nameLit}); if(t)t.click(); return !!t;})()`);
    await sleep(700);
  }
  await evalJs(`(()=>{const bs=[...document.querySelectorAll('button')].filter(b=>b.offsetParent!==null); const b=bs.find(b=>(b.innerText||'').includes('更多操作')); if(b)b.click(); return !!b;})()`);
  await sleep(600);
  await evalJs(`(()=>{const b=[...document.querySelectorAll('.q-menu .q-item')].find(b=>{const t=b.innerText||''; return t.includes('查看进程')||t.includes('进程');}); if(b)b.click(); return !!b;})()`);
  const procResp = await waitApi(apiResponses, r => r.path.endsWith('/processes') && r.status === 200, 12000);
  await sleep(700);
  check('container processes dialog shows process table', procResp && (await evalJs(`/PID\s+USER|sleep 600/.test(document.body.innerText||'')`)), JSON.stringify(procResp || null).slice(0, 200));
  // ---- Volume create + backup manager (alpine:latest required for backup) ----
  for (let i = 0; i < 4; i++) {
    await wsSend('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27 });
    await wsSend('Input.dispatchKeyEvent', { type: 'keyUp', key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27 });
    await sleep(200);
  }
  const volChip = await evalJs(`(()=>{const bs=[...document.querySelectorAll('button,.q-btn,.q-tab')].filter(b=>{const r=b.getBoundingClientRect();return r.width>0&&r.height>0;}); const b=bs.find(b=>{const t=(b.innerText||'').trim(); return /^卷\\s*\\d+/.test(t)||t==='卷';}); if(!b)return false; b.click(); return true;})()`);
  check('volumes tab opens', volChip);
  await sleep(1400);
  check('volumes tab renders list and create button', await evalJs(`(document.body.innerText||'').includes('卷总数')&&(document.body.innerText||'').includes('创建卷')`));
  await evalJs(`(()=>{const bs=[...document.querySelectorAll('button')].filter(b=>{const r=b.getBoundingClientRect();return r.width>0&&r.height>0;}); const b=bs.find(b=>(b.innerText||'').trim().includes('创建卷')); if(b)b.click(); return !!b;})()`);
  await sleep(700);
  const setVolName = await evalJs(`(()=>{const d=[...document.querySelectorAll('.q-dialog')].find(e=>{const r=e.getBoundingClientRect();return r.width>0&&r.height>0;}); if(!d)return 'no dialog'; const el=d.querySelector('input'); if(!el)return 'no input'; const setter=Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set; el.focus(); setter.call(el,${volLit}); el.dispatchEvent(new Event('input',{bubbles:true})); el.dispatchEvent(new Event('change',{bubbles:true})); return el.value;})()`);
  check('volume create dialog accepts name', setVolName === volName, String(setVolName));
  await sleep(250);
  const clickVolCreate = await evalJs(`(()=>{const d=[...document.querySelectorAll('.q-dialog')].find(e=>{const r=e.getBoundingClientRect();return r.width>0&&r.height>0;}); if(!d)return false; const b=[...d.querySelectorAll('button')].find(b=>(b.innerText||'').includes('创建')); if(!b)return false; b.click(); return true;})()`);
  check('volume create submit clickable', clickVolCreate);
  const volCreateResp = await waitApi(apiResponses, r => (r.method || '').toUpperCase() === 'POST' && r.path === '/lucky/api/docker/volumes' && r.status === 200, 10000);
  check('volume create request 200', !!volCreateResp, JSON.stringify(volCreateResp || null).slice(0, 200));
  await sleep(1000);
  check('new volume visible in volumes list', await evalJs(`(document.body.innerText||'').includes(${volLit})`));
  const alpineLatest = (await dreq('GET', '/images/alpine:latest/json')).status === 200;
  if (alpineLatest) {
    await evalJs(`(()=>{const t=[...document.querySelectorAll('.dk-identity__title-text')].find(e=>e.textContent.trim()===${volLit}); const row=t?.closest('.dk-row'); if(!row)return false; const b=[...row.querySelectorAll('button')].find(b=>b.innerHTML.includes('more_horiz')); if(b)b.click(); return !!b;})()`);
    await sleep(700);
    const menuHit = await evalJs(`(()=>{const root=[...document.querySelectorAll('.rl-action-menu')].find(e=>{const r=e.getBoundingClientRect();return r.width>0&&r.height>0;}); if(!root)return false; const b=[...root.querySelectorAll('button')].find(e=>(e.innerText||'').includes('备份管理')); if(b)b.click(); return !!b;})()`);
    await sleep(800);
    const backupDialogOpen = await evalJs(`([...document.querySelectorAll('.q-dialog')].some(e=>{const r=e.getBoundingClientRect();return r.width>0&&r.height>0&&(e.innerText||'').includes('备份管理');}))`);
    check('volume backup management menu opens dialog', menuHit && backupDialogOpen);
    await evalJs(`(()=>{const ds=[...document.querySelectorAll('.q-dialog')].filter(e=>{const r=e.getBoundingClientRect();return r.width>0&&r.height>0;}); for(const d of ds){const b=[...d.querySelectorAll('button')].find(b=>(b.innerText||'').includes('创建备份')); if(b){b.click(); return true;}} return false;})()`);
    await sleep(700);
    await evalJs(`(()=>{const ds=[...document.querySelectorAll('.q-dialog')].filter(e=>{const r=e.getBoundingClientRect();return r.width>0&&r.height>0;}); for(const d of ds){const bs=[...d.querySelectorAll('button')]; const b=bs.find(b=>(b.innerText||'').trim()==='确认'); if(b){b.click(); return true;}} return false;})()`);
    const volBackupResp = await waitApi(apiResponses, r => (r.method || '').toUpperCase() === 'POST' && r.path.includes('/docker/volumes/') && r.path.endsWith('/backup') && r.status === 200, 15000);
    check('volume backup request 200 from panel', !!volBackupResp, JSON.stringify(volBackupResp || null).slice(0, 200));
    await sleep(1500);
    await evalJs(`(()=>{const d=[...document.querySelectorAll('.q-dialog')].find(e=>{const r=e.getBoundingClientRect();return r.width>0&&r.height>0&&(e.innerText||'').includes('备份管理');}); if(!d)return false; const b=[...d.querySelectorAll('button')].find(b=>(b.innerText||'').includes('刷新')); if(b)b.click(); return !!b;})()`);
    await sleep(1200);
    check('volume backup listed in backup manager', await evalJs(`(()=>{const d=[...document.querySelectorAll('.q-dialog')].find(e=>{const r=e.getBoundingClientRect();return r.width>0&&r.height>0&&(e.innerText||'').includes('备份管理');}); return !!d && /\\.tar\\.gz|backup-20/.test(d.innerText||'');})()`));
  } else {
    console.log('  skip  volume backup manager UI (alpine:latest not present locally)');
  }
  for (let i = 0; i < 4; i++) {
    await wsSend('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27 });
    await wsSend('Input.dispatchKeyEvent', { type: 'keyUp', key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27 });
    await sleep(250);
  }
  // ---- Compose create dialog -> deploy ----
  const composeChip = await evalJs(`(()=>{const bs=[...document.querySelectorAll('button,.q-btn,.q-tab')].filter(b=>{const r=b.getBoundingClientRect();return r.width>0&&r.height>0;}); const b=bs.find(b=>{const t=(b.innerText||'').trim(); return /^Compose\\s*\\d+/.test(t)||t==='Compose';}); if(!b)return false; b.click(); return true;})()`);
  check('compose tab opens', composeChip);
  await sleep(1400);
  const openCompose = await evalJs(`(()=>{const bs=[...document.querySelectorAll('button')].filter(b=>{const r=b.getBoundingClientRect();return r.width>0&&r.height>0;}); const b=bs.find(b=>(b.innerText||'').trim().includes('创建 Compose')); if(!b)return false; b.click(); return true;})()`);
  check('create compose dialog opens', openCompose);
  await sleep(900);
  const setField = async (id, val) => evalJs(`(()=>{const el=document.getElementById(${JSON.stringify(id)}); if(!el)return 'missing'; const setter=Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set; el.focus(); setter.call(el,${JSON.stringify(val)}); el.dispatchEvent(new Event('input',{bubbles:true})); el.dispatchEvent(new Event('change',{bubbles:true})); return el.value;})()`);
  check('compose working dir field filled', (await setField('compose-create-path', composeDir)) === composeDir);
  check('compose project name field filled', (await setField('compose-create-name', composeProject)) === composeProject);
  await sleep(900);
  const yaml = `services:\n  app:\n    image: alpine:3.20\n    container_name: ${composeProject}-app\n    command: ["sh", "-c", "echo ui-compose-ok; sleep 300"]\n    environment:\n      - UI=yes\n`;
  const cmRect = await evalJs(`(()=>{const d=[...document.querySelectorAll('.q-dialog')].find(e=>{const r=e.getBoundingClientRect();return r.width>0&&r.height>0;}); const cm=d?.querySelector('.compose-create-editor .cm-content'); if(!cm)return null; const r=cm.getBoundingClientRect(); return {x:r.x+r.width/2,y:r.y+r.height/2};})()`);
  if (cmRect) {
    await wsSend('Input.dispatchMouseEvent', { type: 'mousePressed', x: cmRect.x, y: cmRect.y, button: 'left', clickCount: 1 });
    await wsSend('Input.dispatchMouseEvent', { type: 'mouseReleased', x: cmRect.x, y: cmRect.y, button: 'left', clickCount: 1 });
    await sleep(250);
    await wsSend('Input.dispatchKeyEvent', { type: 'keyDown', modifiers: 2, key: 'a', code: 'KeyA', windowsVirtualKeyCode: 65, nativeVirtualKeyCode: 65 });
    await wsSend('Input.dispatchKeyEvent', { type: 'keyUp', modifiers: 2, key: 'a', code: 'KeyA', windowsVirtualKeyCode: 65, nativeVirtualKeyCode: 65 });
    await wsSend('Input.insertText', { text: yaml });
    await sleep(400);
  }
  check('compose YAML entered in CodeMirror editor', await evalJs(`(()=>{const d=[...document.querySelectorAll('.q-dialog')].find(e=>{const r=e.getBoundingClientRect();return r.width>0&&r.height>0;}); return (d?.querySelector('.cm-content')?.innerText||'').includes(${composeProjLit}+'-app');})()`));
  const deployClick = await evalJs(`(()=>{const d=[...document.querySelectorAll('.q-dialog')].find(e=>{const r=e.getBoundingClientRect();return r.width>0&&r.height>0;}); if(!d)return false; const bs=[...d.querySelectorAll('button')].filter(b=>{const r=b.getBoundingClientRect();return r.width>0&&r.height>0;}); const b=bs.find(b=>(b.innerText||'').trim()==='部署'); if(b)b.click(); return !!b;})()`);
  check('compose deploy button clickable', deployClick);
  const upResp = await waitApi(apiResponses, r => (r.method || '').toUpperCase() === 'POST' && r.path.endsWith('/docker/compose/up-async') && r.status === 200, 30000);
  check('compose up-async request 200 from panel', !!upResp, JSON.stringify(upResp || null).slice(0, 220));
  let composeFound = [];
  for (let i = 0; i < 40; i++) {
    await sleep(350);
    const cl = dj(await dreq('GET', '/containers/json?all=1'));
    composeFound = (Array.isArray(cl) ? cl : []).filter(cc => (cc.Names || []).includes('/' + composeProject + '-app'));
    if (composeFound.length === 1 && composeFound[0].State === 'running') break;
  }
  check('compose panel deployed running container', composeFound.length === 1 && composeFound[0].State === 'running', JSON.stringify(composeFound.map(cc => ({ n: cc.Names, s: cc.State }))));
  await sleep(1200);
  check('compose project appears in projects UI', await evalJs(`(document.body.innerText||'').includes(${composeProjLit})`));

  // ---- image upgrade ("换底层镜像") driven from the container action menu ----
  const dfV1 = 'FROM alpine:3.20\nENV UI_UPGRADE=v1\nCMD ["sleep","900"]\n';
  const dfV2 = 'FROM alpine:3.20\nENV UI_UPGRADE=v2\nCMD ["sleep","900"]\n';
  const buildRes = dj(await dreqRaw('POST', '/build?t=' + encodeURIComponent(upgradeTag) + '&dockerfile=Dockerfile&nocache=1', tarCtx({ Dockerfile: dfV1 }), 'application/x-tar'));
  check('upgrade fixture image built', buildRes.status === 200 || buildRes.raw?.includes?.('Successfully') === true, JSON.stringify(buildRes).slice(0, 200));
  let upCreate = dj(await dreq('POST', '/containers/create?name=' + encodeURIComponent(upgradeName), {
    Image: upgradeTag,
    Env: ['UI_UPGRADE_KEEP=yes'],
    Cmd: ['sleep', '900'],
  }));
  check('upgrade fixture container created', !!upCreate.Id, JSON.stringify(upCreate).slice(0, 200));
  if (upCreate.Id) await dreq('POST', `/containers/${upCreate.Id}/start`);
  const imgV1 = dj(await dreq('GET', `/images/${encodeURIComponent(upgradeTag)}/json`)).Id || '';
  await dreqRaw('POST', '/build?t=' + encodeURIComponent(upgradeTag) + '&dockerfile=Dockerfile&nocache=1', tarCtx({ Dockerfile: dfV2 }), 'application/x-tar');
  const imgV2 = dj(await dreq('GET', `/images/${encodeURIComponent(upgradeTag)}/json`)).Id || '';
  check('upgrade fixture tag repointed to a new image', !!imgV1 && !!imgV2 && imgV1 !== imgV2, `${imgV1.slice(0, 19)} -> ${imgV2.slice(0, 19)}`);

  // back to the docker page and locate the fixture container
  await wsSend('Page.navigate', { url: pageUrl + '#/docker#containers' });
  await sleep(3000);
  await evalJs(`(()=>{const i=document.querySelector('input[placeholder*="搜索"], input[placeholder*="search" i], input[type="search"]'); if(!i)return false; const setter=Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set; i.focus(); setter.call(i, ${upgradeNameLit}); i.dispatchEvent(new Event('input',{bubbles:true})); return true;})()`);
  await sleep(900);
  check('upgrade fixture container listed in panel', await evalJs(`(()=>!![...document.querySelectorAll('.dk-identity__title-text')].find(e=>e.textContent.trim()===${upgradeNameLit}))()`));
  await evalJs(`(()=>{const title=[...document.querySelectorAll('.dk-identity__title-text')].find(e=>e.textContent.trim()===${upgradeNameLit}); const row=title?.closest('.ct-row')||title?.closest('.dk-row'); if(!row)return false; const b=[...row.querySelectorAll('button')].find(b=>b.innerHTML.includes('more_horiz')); if(b)b.click(); return !!b;})()`);
  await sleep(600);
  await evalJs(`(()=>{const b=[...document.querySelectorAll('button')].filter(b=>b.offsetParent!==null).find(b=>(b.innerText||'').includes('更多操作')); if(b)b.click(); return !!b;})()`);
  await sleep(500);
  const upgradeMenuClick = await evalJs(`(()=>{const b=[...document.querySelectorAll('.q-menu .q-item, .q-menu button')].find(b=>(b.innerText||'').trim().includes('检查更新')); if(!b)return false; b.click(); return true;})()`);
  check('container action menu exposes 检查更新', upgradeMenuClick);
  let checkDialogSeen = false, upgradeDialogSeen = false;
  for (let i = 0; i < 40; i++) {
    await sleep(400);
    const txt = await evalJs(`document.body.innerText||''`);
    if (/检查更新[:：]/.test(txt) || /检测完成|镜像升级/.test(txt)) checkDialogSeen = true;
    if (/镜像升级/.test(txt) && /升级容器/.test(txt)) { upgradeDialogSeen = true; break; }
  }
  check('upgrade check dialog streams progress in the panel', checkDialogSeen);
  check('panel switches to image upgrade view with container selection', upgradeDialogSeen, (await evalJs(`(document.body.innerText||'').slice(0,600)`)));
  const clickUpgradeBtn = await evalJs(`(()=>{const bs=[...document.querySelectorAll('button')].filter(b=>{const r=b.getBoundingClientRect();return r.width>0&&r.height>0;}); const b=bs.find(b=>(b.innerText||'').trim().startsWith('升级容器')); if(!b)return false; b.click(); return true;})()`);
  check('upgrade containers button clickable', clickUpgradeBtn);
  await sleep(1500);
  check('plan dialog asks to confirm the update plan', await evalJs(`(document.body.innerText||'').includes('确认容器更新计划')`));
  const planConfirm = await evalJs(`(()=>{const bs=[...document.querySelectorAll('button')].filter(b=>{const r=b.getBoundingClientRect();return r.width>0&&r.height>0;}); const b=bs.find(b=>(b.innerText||'').trim()==='按此计划更新'); if(!b)return false; b.click(); return true;})()`);
  check('plan confirm button clickable', planConfirm);
  const execResp = await waitApi(apiResponses, r => (r.method || '').toUpperCase() === 'POST' && r.path.endsWith('/docker/images/upgrade-containers-async') && r.status === 200, 30000);
  check('panel submitted upgrade-containers-async 200', !!execResp, JSON.stringify(execResp || null).slice(0, 220));
  let upgradedOk = false, upInsp = null;
  for (let i = 0; i < 90; i++) {
    await sleep(500);
    upInsp = dj(await dreq('GET', `/containers/${encodeURIComponent(upgradeName)}/json`));
    if (upInsp?.Image === imgV2 && upInsp?.State?.Running === true) { upgradedOk = true; break; }
  }
  check('panel upgraded the container to the rebuilt image', upgradedOk, `${upInsp?.Image?.slice(0, 19)} vs ${imgV2.slice(0, 19)}`);
  check('upgrade kept container env', (upInsp?.Config?.Env || []).includes('UI_UPGRADE_KEEP=yes'), JSON.stringify(upInsp?.Config?.Env || []).slice(0, 200));
  await sleep(1500);
  check('upgrade result/completion visible in panel', await evalJs(`/升级完成|更新完成|结果|已升级|旧镜像/.test(document.body.innerText||'')`));

  check('no browser console errors during Docker panel flow', consoleErrors.length === 0, consoleErrors.slice(0, 3).join(' | '));
} catch (e) {
  failed++;
  failures.push('FATAL ' + (e?.stack || e));
  console.error('FATAL', e);
  console.log('server log:', log.slice(-1200));
} finally {
  try { if (c?.closeTab) await c.closeTab(); } catch {}
  try {
    const all = dj(await dreq('GET', '/containers/json?all=1'));
    if (Array.isArray(all)) {
      for (const cc of all) {
        if ((cc.Names || []).some(n => n === '/' + testName || n === '/' + testName + '-r')) {
          try { await dreq('DELETE', `/containers/${cc.Id}?force=1`); } catch {}
        }
      }
    }
  } catch {}
  try { await dreq('DELETE', '/containers/' + encodeURIComponent(upgradeName) + '?force=1'); } catch {}
  try { await dreq('DELETE', '/images/' + encodeURIComponent(upgradeTag) + '?force=1'); } catch {}
  try { await dreq('DELETE', '/volumes/' + encodeURIComponent(volName) + '?force=1'); } catch {}
  try {
    const all = dj(await dreq('GET', '/containers/json?all=1'));
    if (Array.isArray(all)) for (const cc of all) {
      if ((cc.Names || []).some(n => n === '/' + composeProject + '-app' || n.startsWith('/' + composeProject))) {
        try { await dreq('DELETE', '/containers/' + cc.Id + '?force=1'); } catch {}
      }
    }
    const nets = dj(await dreq('GET', '/networks'));
    if (Array.isArray(nets)) for (const nn of nets) {
      if ((nn.Name || '').startsWith(composeProject)) { try { await dreq('DELETE', '/networks/' + nn.Id); } catch {} }
    }
  } catch {}
  try { fs.rmSync(composeDir, { recursive: true, force: true }); } catch {}
  await stopServer(srv);
  try { fs.rmSync(dataDir, { recursive: true, force: true }); } catch {}
}
console.log(`\nDOCKER UI E2E RESULT: ${passed} passed, ${failed} failed`);
if (failed) { console.error(failures.join('\n')); process.exit(1); }
process.exit(0);
