// Rust Docker management E2E: real Docker Engine socket, disposable containers only.
// Covers modules/config, list/inspect, edit+recreate idempotency, rename, groups,
// sort preferences, stats, logs, processes, container file manager, images, networks,
// volumes, compose projects/backup status, tasks and cleanup.
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(__dirname, '..');
const BIN = process.env.LUCKY_BIN || path.join(root, 'target/release/lucky-rs');
const PORT = Number(process.env.E2E_DOCKER_PORT || 19491);
const BASE = `http://127.0.0.1:${PORT}`;
const SOCK = process.env.DOCKER_SOCKET || '/var/run/docker.sock';
const ADMIN_PASSWORD = 'e2e-docker-pass-123';
const sleep = (ms) => new Promise(r => setTimeout(r, ms));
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
function tarFile(name, data) {
  const h = Buffer.alloc(512);
  h.write(name, 0);
  h.write('0000644\0', 100); h.write('0000000\0', 108); h.write('0000000\0', 116);
  h.write(data.length.toString(8).padStart(11, '0') + '\0', 124);
  h.write(Math.floor(Date.now() / 1000).toString(8).padStart(11, '0') + '\0', 136);
  h.fill(' ', 148, 156); h[156] = 48; h.write('ustar\0', 257); h.write('00', 263);
  let sum = 0; for (const b of h) sum += b;
  h.write(sum.toString(8).padStart(6, '0') + '\0 ', 148);
  const pad = Buffer.alloc((512 - (data.length % 512)) % 512);
  return Buffer.concat([h, data, pad]);
}
function tarBuild(files) { return Buffer.concat([...files.map(f => tarFile(f.name, f.data)), Buffer.alloc(1024)]); }
async function pollTask(api, id, maxMs = 60000) {
  const end = Date.now() + maxMs; let task = null;
  while (Date.now() < end) {
    await sleep(250);
    const r = await api('GET', '/api/docker/tasks/' + encodeURIComponent(id));
    task = r.json?.task;
    if (task && ['success', 'failed', 'cancelled'].includes(task.status)) return task;
  }
  return task;
}

let serverProc = null, serverLog = '';
const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'lucky-e2e-docker-'));
const dataDir = path.join(tmpRoot, 'data');
fs.mkdirSync(dataDir, { recursive: true });
async function stopServer() {
  if (!serverProc) return;
  const p = serverProc; serverProc = null;
  const t = setTimeout(() => { try { p.kill('SIGKILL'); } catch {} }, 2000);
  p.kill('SIGTERM');
  await new Promise(r => { p.once('exit', r); });
  clearTimeout(t);
}
async function waitHttp() {
  for (let i = 0; i < 150; i++) {
    try { const r = await fetch(BASE + '/LoginPageConfig'); if (r.ok) return true; } catch {}
    await sleep(100);
  }
  return false;
}
async function login() {
  const sess = crypto.randomBytes(32).toString('hex');
  const ch = await (await fetch(BASE + '/api/login/challenge', { headers: { 'Lucky-Login-Session': sess } })).json();
  const payload = JSON.stringify({ account: 'lucky', password: ADMIN_PASSWORD, challengeId: ch.challengeId, nonce: ch.nonce, twoFA: '' });
  const cipher = crypto.publicEncrypt({ key: ch.publicKey, padding: crypto.constants.RSA_PKCS1_PADDING }, Buffer.from(payload)).toString('base64');
  const lr = await (await fetch(BASE + '/api/login', { method: 'POST', headers: { 'Content-Type': 'application/json', 'Lucky-Login-Session': sess }, body: JSON.stringify({ challengeId: ch.challengeId, cipherText: cipher }) })).json();
  return lr.token;
}
async function apiReq(method, p, { token, body, headers = {}, raw = false } = {}) {
  const h = { ...headers };
  if (token) h['Lucky-Admin-Token'] = token;
  let payload = body;
  if (body !== undefined && typeof body !== 'string' && !(body instanceof Buffer) && !(body instanceof FormData)) {
    payload = JSON.stringify(body);
    h['Content-Type'] = 'application/json';
  }
  const res = await fetch(p.startsWith('http') ? p : BASE + p, { method, headers: h, body: payload });
  const buf = Buffer.from(await res.arrayBuffer());
  if (raw) return { status: res.status, buf, text: buf.toString('utf8'), headers: res.headers };
  const text = buf.toString('utf8');
  let json = null;
  try { json = JSON.parse(text); } catch {}
  return { status: res.status, text, json, headers: res.headers };
}

let testId = null, editedId = null;
let createdVolume = null, createdNetwork = null, createdGroup = null;
let composeProject = null, composeImportProject = null, composeImportDir = null;
let composeWorkingDir = null;
const composeContainerIds = new Set();
let upgradeTag = null, upgradeContainer = null, upgradeVolume = null, upgradeNetwork = null, zipTag = null;
let daemonAvailable = false;
try {
  const ping = await dreq('GET', '/_ping');
  daemonAvailable = ping.status === 200;
} catch {}
if (!daemonAvailable) {
  console.log('DOCKER E2E SKIP: Docker daemon socket unavailable at ' + SOCK);
  process.exit(0);
}

try {
  serverProc = spawn(BIN, [], {
    cwd: root,
    env: {
      ...process.env,
      LUCKY_LISTEN: `127.0.0.1:${PORT}`,
      LUCKY_HTTPS_LISTEN: `127.0.0.1:${PORT + 1}`,
      LUCKY_TLS: '0',
      LUCKY_DATA_DIR: dataDir,
      LUCKY_WEB_DIR: path.join(root, 'web'),
      LUCKY_ADMIN_PASSWORD: ADMIN_PASSWORD,
      RUST_LOG: 'warn',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  serverProc.stdout.on('data', d => serverLog += d.toString());
  serverProc.stderr.on('data', d => serverLog += d.toString());
  check('server ready', await waitHttp(), serverLog.slice(-400));
  const token = await login();
  check('admin login', typeof token === 'string' && token.length > 10);
  const api = (method, p, body, extra = {}) => apiReq(method, p, { token, body, ...extra });

  let r = await api('GET', '/api/modules/list');
  check('modules list includes docker (25 modules)', r.json?.ret === 0 && r.json.Modules?.includes('docker') && r.json.detailedModules?.some(m => m.key === 'docker') && r.json.detailedModules?.length === 25, r.text.slice(0, 220));

  r = await api('GET', '/api/docker/config');
  check('docker config runtime reachable', r.json?.ret === 0 && r.json.config?.runtime?.engine_available === true, r.text.slice(0, 260));
  r = await api('POST', '/api/docker/config', { container_view_mode: 'all' });
  check('docker config partial update ret0', r.json?.ret === 0, r.text.slice(0, 200));

  r = await api('GET', '/api/docker/summary');
  check('docker summary shape', r.json?.ret === 0 && typeof r.json.containers === 'number' && typeof r.json.running === 'number' && r.json.summary?.containers?.total >= 0, r.text.slice(0, 260));

  const testName = 'lucky-rs-e2e-docker-' + Date.now();
  const create = dj(await dreq('POST', '/containers/create?name=' + encodeURIComponent(testName), {
    Image: 'alpine:3.20',
    Cmd: ['sh', '-c', 'echo lucky-docker-log-line; sleep 600'],
    Env: ['FOO=bar'],
    Labels: { 'lucky-rs-e2e': 'docker' },
    HostConfig: { NetworkMode: 'bridge', RestartPolicy: { Name: 'no', MaximumRetryCount: 0 } },
  }));
  testId = create.Id;
  if (!testId) throw new Error('failed to create temp container: ' + JSON.stringify(create));
  const st = await dreq('POST', `/containers/${testId}/start`);
  check('temp container started', st.status < 300, `status=${st.status}`);
  await sleep(700);

  r = await api('GET', '/api/docker/containers?all=true&includeNetworkMode=true');
  const listed = (r.json?.containers || []).find(c => c.Id === testId);
  check('container list enriched', r.json?.ret === 0 && !!listed && listed.name === testName && listed.network_mode === 'bridge', JSON.stringify(listed || r.json).slice(0, 260));
  r = await api('GET', `/api/docker/containers/${testId}`);
  check('container get data.container', r.json?.ret === 0 && r.json.data?.container?.Id === testId, r.text.slice(0, 220));

  r = await api('GET', `/api/docker/containers/${testId}/logs?tail=100&timestamps=true`);
  check('container logs decoded', r.json?.ret === 0 && typeof r.json.logs === 'string' && r.json.logs.includes('lucky-docker-log-line'), r.text.slice(0, 300));
  r = await api('GET', `/api/docker/containers/${testId}/processes`);
  check('container processes shape', r.json?.ret === 0 && Array.isArray(r.json.processes?.Titles) && Array.isArray(r.json.processes?.Processes) && r.json.processes.Processes.length >= 1, r.text.slice(0, 300));
  r = await api('GET', `/api/docker/containers/${testId}/stats`);
  check('container stats normalized', r.json?.ret === 0 && r.json.data?.metrics_schema_version === 1 && r.json.data?.metrics?.cpu_percent?.state === 'ok', r.text.slice(0, 320));
  r = await api('GET', `/api/docker/containers/${testId}/stats-cached`);
  check('container stats-cached shape', r.json?.ret === 0 && !!r.json.data, r.text.slice(0, 220));
  r = await api('GET', '/api/docker/containers/stats-cached');
  check('all containers stats-cached map', r.json?.ret === 0 && r.json.data && typeof r.json.data === 'object', r.text.slice(0, 220));

  // ---- container edit + recreate (official panel flow) ----
  const insp = dj(await dreq('GET', `/containers/${testId}/json`));
  const newConfig = JSON.parse(JSON.stringify(insp.Config));
  newConfig.Env = ['FOO=baz', 'EDITED=1'];
  newConfig.Hostname = 'e2e-edited';
  delete newConfig.Image;
  const newHost = JSON.parse(JSON.stringify(insp.HostConfig));
  newHost.RestartPolicy = { Name: 'always', MaximumRetryCount: 0 };
  newHost.PortBindings = { ...(newHost.PortBindings || {}), '9/tcp': [{ HostIp: '0.0.0.0', HostPort: '' }] };
  const reqKey = 'e2e-docker-edit-' + Date.now();
  const editBody = { name: testName, config: newConfig, hostConfig: newHost, acknowledge_compose_drift: false, auto_start: true, remove_old: true, request_key: reqKey };
  r = await api('POST', `/api/docker/containers/${testId}/edit`, editBody);
  editedId = r.json?.container_id || null;
  check('edit recreate success', r.json?.ret === 0 && r.json?.status === 'success' && !!editedId && editedId !== testId && r.json?.cleanup?.status === 'completed', r.text.slice(0, 500));
  const oldGet = await dreq('GET', `/containers/${testId}/json`);
  check('old container removed after edit', oldGet.status === 404, `status=${oldGet.status}`);
  const newInsp = dj(await dreq('GET', `/containers/${editedId}/json`));
  check('edited container preserves name and applies changes', newInsp.Name === '/' + testName && newInsp.Config?.Env?.includes('FOO=baz') && newInsp.Config?.Hostname === 'e2e-edited' && newInsp.HostConfig?.RestartPolicy?.Name === 'always' && newInsp.State?.Running === true, JSON.stringify(newInsp.Config?.Env || []).slice(0, 260));
  r = await api('POST', `/api/docker/containers/${editedId}/edit`, editBody);
  check('edit request_key idempotent retry', r.json?.ret === 0 && r.json?.status === 'success' && r.json?.container_id === editedId, r.text.slice(0, 300));

  const renamed = testName + '-r';
  r = await api('POST', `/api/docker/containers/${editedId}/rename`, { name: renamed });
  check('container rename', r.json?.ret === 0, r.text.slice(0, 200));
  const renInsp = dj(await dreq('GET', `/containers/${editedId}/json`));
  check('rename persisted', renInsp.Name === '/' + renamed, String(renInsp.Name));

  // ---- groups / sort / view preferences ----
  const groupName = 'e2e-group-' + Date.now();
  r = await api('POST', '/api/docker/container-groups', { name: groupName });
  createdGroup = r.json?.group?.key || r.json?.key || null;
  check('container group create', r.json?.ret === 0 && !!createdGroup, r.text.slice(0, 260));
  r = await api('GET', '/api/docker/container-groups');
  check('container group list includes new group', r.json?.ret === 0 && (r.json.groups || []).some(g => g.key === createdGroup && g.name === groupName), r.text.slice(0, 300));
  r = await api('PUT', '/api/docker/containers/group', { containerName: renamed, groupKey: createdGroup });
  check('container assign group', r.json?.ret === 0, r.text.slice(0, 220));
  r = await api('POST', '/api/docker/sort-config', { mode: 'custom', container_custom_sort: [editedId] });
  check('sort config accepted', r.status === 200 && (r.json?.ret === 0 || r.json?.ret === 1), r.text.slice(0, 220));

  // ---- container file manager ----
  const files = (suffix) => `/api/docker/containers/${editedId}/files${suffix}`;
  r = await api('POST', files('/mkdir'), { path: '/tmp/e2e-fm' });
  check('files mkdir', r.json?.ret === 0, r.text.slice(0, 180));
  r = await api('POST', files('/write'), { path: '/tmp/e2e-fm/hello.txt', content: 'hello-rs\nline2\n' });
  check('files write', r.json?.ret === 0, r.text.slice(0, 180));
  r = await api('GET', files('/read?path=/tmp/e2e-fm/hello.txt'));
  check('files read', r.json?.ret === 0 && r.json.content === 'hello-rs\nline2\n', r.text.slice(0, 180));
  const fd = new FormData();
  fd.append('path', '/tmp/e2e-fm');
  fd.append('file', new Blob(['upload-body-42']), 'uploaded.txt');
  r = await api('POST', files('/upload'), fd);
  check('files multipart upload', r.json?.ret === 0 && r.json.path === '/tmp/e2e-fm/uploaded.txt', r.text.slice(0, 220));
  r = await api('GET', files('/download.withoutcompression?path=/tmp/e2e-fm/uploaded.txt'), undefined, { raw: true });
  check('files download blob', r.status === 200 && r.text === 'upload-body-42' && String(r.headers.get('content-disposition') || '').includes('uploaded.txt'), `status=${r.status} body=${r.text}`);
  r = await api('GET', files('/list?path=/tmp/e2e-fm'));
  check('files list entries', r.json?.ret === 0 && r.json.entries?.some(e => e.name === 'hello.txt' && e.isDir === false) && r.json.entries?.some(e => e.name === 'uploaded.txt'), r.text.slice(0, 260));
  r = await api('POST', files('/rename'), { old_path: '/tmp/e2e-fm/hello.txt', new_path: '/tmp/e2e-fm/renamed.txt' });
  check('files rename', r.json?.ret === 0, r.text.slice(0, 180));
  r = await api('POST', files('/chmod'), { path: '/tmp/e2e-fm/renamed.txt', permissions: '755' });
  check('files chmod', r.json?.ret === 0, r.text.slice(0, 180));
  r = await api('POST', files('/copy'), { src_path: '/tmp/e2e-fm/renamed.txt', dst_path: '/tmp/e2e-fm/copied.txt' });
  check('files copy', r.json?.ret === 0, r.text.slice(0, 180));
  r = await api('POST', files('/touch'), { path: '/tmp/e2e-fm/empty.txt' });
  check('files touch', r.json?.ret === 0, r.text.slice(0, 180));
  r = await api('POST', files('/search'), { path: '/tmp/e2e-fm', keyword: 'copi', max_depth: 2, max_result: 50, file_type: 'all' });
  check('files search', r.json?.ret === 0 && r.json.entries?.some(e => e.name === 'copied.txt'), r.text.slice(0, 240));
  r = await api('POST', files('/compress'), { paths: ['/tmp/e2e-fm/copied.txt'], output_path: '/tmp/e2e-fm', output_name: 'bundle.tar.gz' });
  check('files compress', r.json?.ret === 0 && r.json.output_path === '/tmp/e2e-fm/bundle.tar.gz', r.text.slice(0, 220));
  r = await api('GET', files('/preview-archive?path=/tmp/e2e-fm/bundle.tar.gz'));
  check('files preview archive', r.json?.ret === 0 && String(r.json.content || '').includes('copied.txt'), r.text.slice(0, 220));
  r = await api('POST', files('/decompress'), { file_path: '/tmp/e2e-fm/bundle.tar.gz', output_path: '/tmp/e2e-fm/extract' });
  check('files decompress', r.json?.ret === 0, r.text.slice(0, 220));
  r = await api('DELETE', files(''), { path: '/tmp/e2e-fm/copied.txt', recursive: false });
  check('files delete file', r.json?.ret === 0 && r.json.deleted === true, r.text.slice(0, 180));
  r = await api('DELETE', files(''), { path: '/tmp/e2e-fm', recursive: true });
  check('files delete directory', r.json?.ret === 0 && r.json.deleted === true, r.text.slice(0, 180));

  // ---- images / networks / volumes / compose / tasks ----
  r = await api('GET', '/api/docker/images?all=false');
  check('images list', r.json?.ret === 0 && Array.isArray(r.json.images) && r.json.images.length >= 1, r.text.slice(0, 220));
  r = await api('GET', '/api/docker/images/alpine:3.20');
  check('image get shape', r.json?.ret === 0 && r.json?.available === true && !!r.json.image?.Id, r.text.slice(0, 220));

  const netName = 'lucky-e2e-net-' + Date.now();
  r = await api('POST', '/api/docker/networks', { name: netName, driver: 'bridge', checkDuplicate: true });
  createdNetwork = r.json?.id || r.json?.Id || r.json?.Id || null;
  check('network create', r.json?.ret === 0 && !!createdNetwork, r.text.slice(0, 240));
  r = await api('GET', '/api/docker/networks');
  check('network list includes temp', r.json?.ret === 0 && (r.json.networks || []).some(n => (n.Name || '') === netName || n.Id === createdNetwork || n.id === createdNetwork), r.text.slice(0, 260));

  const volName = 'lucky-e2e-vol-' + Date.now();
  r = await api('POST', '/api/docker/volumes', { name: volName, driver: 'local' });
  createdVolume = volName;
  check('volume create', r.json?.ret === 0, r.text.slice(0, 220));
  r = await api('GET', '/api/docker/volumes');
  check('volume list includes temp', r.json?.ret === 0 && (r.json.volumes || []).some(v => (v.Name || '') === volName), r.text.slice(0, 260));

  // ---- volume import / export / backup / restore ----
  const volImportGz = zlib.gzipSync(tarBuild([{ name: 'hello.txt', data: Buffer.from('hello-volume-123\n') }, { name: 'sub/data.txt', data: Buffer.from('sub-data-456\n') }]));
  const fdImp = new FormData();
  fdImp.append('file', new Blob([volImportGz]), 'sample.tar.gz');
  fdImp.append('volume_name', volName);
  fdImp.append('driver', 'local');
  let rawRes = await fetch(BASE + '/api/docker/volumes/import', { method: 'POST', headers: { 'Lucky-Admin-Token': token }, body: fdImp });
  let impJson = await rawRes.json();
  check('volume import tar.gz', impJson.ret === 0 && impJson.imported === true, JSON.stringify(impJson).slice(0, 220));

  rawRes = await fetch(BASE + '/api/docker/volumes/export?name=' + encodeURIComponent(volName), { headers: { 'Lucky-Admin-Token': token } });
  const exportedGz = Buffer.from(await rawRes.arrayBuffer());
  let exportedTar = ''; try { exportedTar = zlib.gunzipSync(exportedGz).toString('latin1'); } catch {}
  check('volume export gzip contains files', rawRes.status === 200 && exportedGz[0] === 0x1f && exportedGz[1] === 0x8b && exportedTar.includes('hello.txt') && exportedTar.includes('hello-volume-123'), 'len=' + exportedGz.length);

  r = await api('POST', '/api/docker/volumes/' + encodeURIComponent(volName) + '/backup', {});
  check('volume backup queued', r.json?.ret === 0 && r.json?.status === 'queued' && !!r.json?.job_id, r.text.slice(0, 220));
  let vBackups = [];
  for (let i = 0; i < 40; i++) {
    await sleep(250);
    r = await api('GET', '/api/docker/volumes/' + encodeURIComponent(volName) + '/backups');
    vBackups = r.json?.backups || [];
    if (vBackups.length > 0) break;
  }
  check('volume backup list has entry', vBackups.length > 0 && vBackups[0].size > 0, JSON.stringify(vBackups).slice(0, 220));
  const vBackupName = vBackups[0]?.name || '';
  rawRes = await fetch(BASE + '/api/docker/volumes/' + encodeURIComponent(volName) + '/backups/download.tar.gz?backup=' + encodeURIComponent(vBackupName), { headers: { 'Lucky-Admin-Token': token } });
  const vBackupGz = Buffer.from(await rawRes.arrayBuffer());
  check('volume backup download gzip', rawRes.status === 200 && vBackupGz[0] === 0x1f && vBackupGz[1] === 0x8b && vBackupGz.length > 20, 'status=' + rawRes.status + ' len=' + vBackupGz.length);
  const fdVbk = new FormData();
  fdVbk.append('file', new Blob([vBackupGz]), 'uploaded-backup.tar.gz');
  rawRes = await fetch(BASE + '/api/docker/volumes/' + encodeURIComponent(volName) + '/backups/upload', { method: 'POST', headers: { 'Lucky-Admin-Token': token }, body: fdVbk });
  let vbkUp = await rawRes.json();
  check('volume backup upload', vbkUp.ret === 0 && vbkUp.backup?.name === 'uploaded-backup.tar.gz', JSON.stringify(vbkUp).slice(0, 220));
  r = await api('POST', '/api/docker/volumes/' + encodeURIComponent(volName) + '/backups/restore', { backup: vBackupName });
  check('volume backup restore', r.json?.ret === 0 && r.json?.restored === true, r.text.slice(0, 220));
  r = await api('DELETE', '/api/docker/volumes/' + encodeURIComponent(volName) + '/backups', { backup: 'uploaded-backup.tar.gz' });
  check('volume backup delete', r.json?.ret === 0 && r.json?.deleted === true, r.text.slice(0, 220));

  // ---- compose deploy / config / rebuild / backup / restore ----
  composeProject = 'lucky-e2e-compose-' + Date.now();
  composeWorkingDir = path.join(tmpRoot, composeProject);
  const composeYaml = `services:\n  web:\n    image: alpine:3.20\n    container_name: ${composeProject}-web\n    command: ["sh", "-c", "echo compose-up-ok; sleep 300"]\n    environment:\n      - FOO=bar\n    labels:\n      test: lucky-compose\n`;
  r = await api('POST', '/api/docker/compose/preflight', { project_name: composeProject, project_path: composeWorkingDir, compose_content: composeYaml, build: true });
  check('compose preflight validated', r.json?.ret === 0 && r.json?.schema_version === 1 && r.json?.check?.state === 'validated' && /^v2:[a-f0-9]{64}$/.test(r.json?.check?.input_revision || ''), r.text.slice(0, 260));
  const rev1 = r.json?.check?.input_revision;
  r = await api('POST', '/api/docker/compose/up-async', { project_name: composeProject, working_dir: composeWorkingDir, compose_content: composeYaml, config_file_name: 'docker-compose.yml', expected_input_revision: rev1, build: true });
  check('compose up-async returns task', r.json?.ret === 0 && !!r.json?.task_id, r.text.slice(0, 220));
  let task = r.json?.task_id ? await pollTask(api, r.json.task_id) : null;
  check('compose up task success', task?.status === 'success', JSON.stringify(task || {}).slice(0, 300));
  r = await dreq('GET', '/containers/json?all=1');
  let clist = Array.isArray(dj(r)) ? dj(r) : [];
  let cfound = clist.filter(c => (c.Names || []).includes('/' + composeProject + '-web'));
  if (cfound[0]) composeContainerIds.add(cfound[0].Id);
  check('compose container created', cfound.length === 1 && cfound[0].State === 'running', JSON.stringify(cfound.map(c => ({ n: c.Names, s: c.State }))));
  let cinspect = cfound[0] ? dj(await dreq('GET', '/containers/' + cfound[0].Id + '/json')) : null;
  check('compose env and labels applied', (cinspect?.Config?.Env || []).includes('FOO=bar') && cinspect?.Config?.Labels?.test === 'lucky-compose', JSON.stringify({ env: cinspect?.Config?.Env, labels: cinspect?.Config?.Labels }).slice(0, 260));
  r = await api('GET', '/api/docker/compose/projects');
  let proj = (r.json?.projects || []).find(p => p.name === composeProject);
  check('compose projects lists new project', !!proj && proj.status === 'running' && proj.containers === 1, JSON.stringify(proj || {}).slice(0, 260));
  r = await api('POST', '/api/docker/compose/config', { project_path: composeWorkingDir, filename: 'docker-compose.yml' });
  const cfgRev = r.json?.revision;
  check('compose config read from store', r.json?.ret === 0 && String(r.json?.content || '').includes(composeProject + '-web') && /^[a-f0-9]{64}$/.test(cfgRev || ''), r.text.slice(0, 260));
  const updatedYaml = composeYaml.replace('FOO=bar', 'FOO=updated');
  r = await api('POST', '/api/docker/compose/update-config', { project_path: composeWorkingDir, content: updatedYaml, filename: 'docker-compose.yml', expected_revision: cfgRev });
  check('compose update-config saves', r.json?.ret === 0 && /^[a-f0-9]{64}$/.test(r.json?.revision || ''), r.text.slice(0, 240));
  r = await api('POST', '/api/docker/compose/update-config', { project_path: composeWorkingDir, content: updatedYaml, filename: 'docker-compose.yml', expected_revision: cfgRev });
  check('compose update-config conflict detected', r.json?.ret === 1 && r.json?.code === 'compose_config_conflict', r.text.slice(0, 220));
  r = await api('POST', '/api/docker/compose/preflight', { project_name: composeProject, project_path: composeWorkingDir, files: [composeWorkingDir + '/docker-compose.yml'], force_recreate: true, build: true });
  check('compose rebuild preflight validated', r.json?.ret === 0 && r.json?.check?.state === 'validated', r.text.slice(0, 240));
  const oldContainerId = cfound[0]?.Id;
  r = await api('POST', '/api/docker/compose/up-async', { project_name: composeProject, project_path: composeWorkingDir, files: [composeWorkingDir + '/docker-compose.yml'], force_recreate: true, build: true, expected_input_revision: r.json?.check?.input_revision });
  check('compose rebuild up-async accepted', r.json?.ret === 0 && !!r.json?.task_id, r.text.slice(0, 240));
  task = r.json?.task_id ? await pollTask(api, r.json.task_id) : null;
  check('compose rebuild task success', task?.status === 'success', JSON.stringify(task || {}).slice(0, 300));
  r = await dreq('GET', '/containers/json?all=1'); clist = Array.isArray(dj(r)) ? dj(r) : [];
  cfound = clist.filter(c => (c.Names || []).includes('/' + composeProject + '-web'));
  if (cfound[0]) composeContainerIds.add(cfound[0].Id);
  const rebuiltEnv = cfound[0] ? (dj(await dreq('GET', '/containers/' + cfound[0].Id + '/json'))?.Config?.Env || []) : [];
  check('compose rebuild replaced container with updated env', cfound.length === 1 && cfound[0].Id !== oldContainerId && rebuiltEnv.includes('FOO=updated'), JSON.stringify({ id: cfound[0]?.Id?.slice(0, 12), env: rebuiltEnv }).slice(0, 260));
  r = await api('POST', '/api/docker/compose/backup', { project_name: composeProject, project_path: composeWorkingDir });
  check('compose backup created', r.json?.ret === 0 && !!r.json?.backup?.name, r.text.slice(0, 240));
  r = await api('GET', '/api/docker/compose/' + encodeURIComponent(composeProject) + '/backups');
  const cBackupName = r.json?.backups?.[0]?.name || '';
  check('compose backups list', Array.isArray(r.json?.backups) && r.json.backups.length > 0, r.text.slice(0, 240));
  rawRes = await fetch(BASE + '/api/docker/compose/' + encodeURIComponent(composeProject) + '/backups/download.tar.gz?backup=' + encodeURIComponent(cBackupName), { headers: { 'Lucky-Admin-Token': token } });
  const cBackupGz = Buffer.from(await rawRes.arrayBuffer());
  check('compose backup download gzip', rawRes.status === 200 && cBackupGz[0] === 0x1f && cBackupGz[1] === 0x8b && cBackupGz.length > 20, 'status=' + rawRes.status + ' len=' + cBackupGz.length);
  const fdCbk = new FormData();
  fdCbk.append('file', new Blob([cBackupGz]), 'uploaded-compose.tar.gz');
  rawRes = await fetch(BASE + '/api/docker/compose/' + encodeURIComponent(composeProject) + '/backups/upload', { method: 'POST', headers: { 'Lucky-Admin-Token': token }, body: fdCbk });
  let cbkUp = await rawRes.json();
  check('compose backup upload', cbkUp.ret === 0 && (cbkUp.backup?.name === 'uploaded-compose.tar.gz' || cbkUp.name === 'uploaded-compose.tar.gz'), JSON.stringify(cbkUp).slice(0, 220));
  r = await api('POST', '/api/docker/compose/' + encodeURIComponent(composeProject) + '/backups/restore', { backup: cBackupName });
  check('compose backup restore', r.json?.ret === 0 && r.json?.restored === true, r.text.slice(0, 220));
  composeImportProject = 'lucky-e2e-composeimp-' + Date.now();
  composeImportDir = path.join(tmpRoot, composeImportProject);
  const fdCr = new FormData();
  fdCr.append('file', new Blob([cBackupGz]), 'import.tar.gz');
  fdCr.append('target_path', composeImportDir);
  fdCr.append('project_name', composeImportProject);
  fdCr.append('auto_start', 'false');
  fdCr.append('config_file_name', 'docker-compose.yml');
  rawRes = await fetch(BASE + '/api/docker/compose/restore', { method: 'POST', headers: { 'Lucky-Admin-Token': token }, body: fdCr });
  let crRestore = await rawRes.json();
  check('compose restore import', crRestore.ret === 0 && crRestore.restored === true && !!crRestore.task_id, JSON.stringify(crRestore).slice(0, 240));
  r = await api('POST', '/api/docker/compose/down-async', { project_name: composeProject, project_path: composeWorkingDir });
  check('compose down accepted', r.json?.ret === 0 && !!r.json?.task_id, r.text.slice(0, 220));
  task = r.json?.task_id ? await pollTask(api, r.json.task_id) : null;
  check('compose down task success', task?.status === 'success', JSON.stringify(task || {}).slice(0, 260));
  r = await dreq('GET', '/containers/json?all=1'); clist = Array.isArray(dj(r)) ? dj(r) : [];
  check('compose down removed container', clist.filter(c => (c.Names || []).includes('/' + composeProject + '-web')).length === 0, JSON.stringify(clist.filter(c => (c.Names || []).includes('/' + composeProject + '-web')).map(c => c.Names)));

  r = await api('GET', '/api/docker/compose/projects');
  check('compose projects list', r.json?.ret === 0 && Array.isArray(r.json.projects), r.text.slice(0, 220));
  r = await api('GET', '/api/docker/compose/backup/status');
  check('compose backup status', r.json?.ret === 0, r.text.slice(0, 220));
  r = await api('GET', '/api/docker/volumes/backup/status');
  check('volume backup status', r.json?.ret === 0, r.text.slice(0, 220));
  r = await api('GET', '/api/docker/tasks');
  check('tasks list shape', r.json?.ret === 0 && Array.isArray(r.json.tasks), r.text.slice(0, 220));
  r = await api('GET', '/api/docker/self-container');
  check('self-container shape', r.json?.ret === 0 && typeof r.json.running_in_container === 'boolean', r.text.slice(0, 220));
  r = await api('GET', '/api/docker/nodes');
  check('nodes target list shape', r.json?.ret === 0 && Array.isArray(r.json.peers) && r.json.capabilities?.workspace_target_binding === true, r.text.slice(0, 240));

  // ---- image upgrade ("换底层镜像") and advanced image operations ----
  upgradeTag = 'luckyit/e2e-upgrade-' + Date.now() + ':1';
  upgradeContainer = 'lucky-e2e-upgrade-' + Date.now();
  upgradeVolume = 'lucky-e2e-upgrade-vol-' + Date.now();
  upgradeNetwork = 'lucky-e2e-upgrade-net-' + Date.now();
  zipTag = 'luckyit/e2e-zipbuild-' + Date.now() + ':1';
  const dockerfileV1 = 'FROM alpine:3.20\nENV E2E_UPGRADE_TAG=v1\nCMD ["sleep","1000"]\n';
  const dockerfileV2 = 'FROM alpine:3.20\nENV E2E_UPGRADE_TAG=v2\nCMD ["sleep","1000"]\n';

  r = await api('POST', '/api/docker/images/build', { tag: upgradeTag, files: { Dockerfile: dockerfileV1 }, nocache: true });
  const builtV1 = r.json?.image_id || '';
  check('image build from inline context', r.json?.ret === 0 && builtV1.startsWith('sha256:'), r.text.slice(0, 260));

  await dreq('POST', '/volumes/create', { Name: upgradeVolume });
  await dreq('POST', '/networks/create', { Name: upgradeNetwork, Driver: 'bridge', CheckDuplicate: true });
  const upCreate = dj(await dreq('POST', `/containers/create?name=${upgradeContainer}`, {
    Image: upgradeTag,
    Env: ['E2E_UPGRADE_MARKER=keep-me'],
    Cmd: ['sleep', '1000'],
    HostConfig: { Binds: [`${upgradeVolume}:/data`], RestartPolicy: { Name: 'no' } },
    NetworkingConfig: { EndpointsConfig: { [upgradeNetwork]: {} } },
  }));
  check('upgrade fixture container created', !!upCreate.Id, JSON.stringify(upCreate).slice(0, 200));
  await dreq('POST', `/containers/${upCreate.Id}/start`);

  r = await api('GET', '/api/docker/images/containers?image_ref=' + encodeURIComponent(upgradeTag));
  check('images/containers lists image users', r.json?.ret === 0 && (r.json.containers || []).some(c => c.Id === upCreate.Id), r.text.slice(0, 260));

  r = await api('POST', '/api/docker/images/build', { tag: upgradeTag, files: { Dockerfile: dockerfileV2 }, nocache: true });
  const builtV2 = r.json?.image_id || '';
  check('image rebuild repoints the tag', r.json?.ret === 0 && builtV2.startsWith('sha256:') && builtV2 !== builtV1, `${builtV1} -> ${builtV2}`);

  r = await api('POST', '/api/docker/images/upgrade-check-metadata', { image_ref: upgradeTag, image_id: builtV2 });
  check('upgrade-check-metadata detects container drift', r.json?.ret === 0 && r.json.data?.has_update === true && r.json.data?.check_method === 'digest' && r.json.data?.image_id === builtV2, r.text.slice(0, 400));
  r = await api('GET', '/api/docker/images/upgrade-status');
  check('upgrade-status keyed by image id', r.json?.ret === 0 && !!r.json.data?.[builtV2] && Array.isArray(r.json.data?.[builtV2]?.image_refs), r.text.slice(0, 300));
  r = await api('POST', '/api/docker/images/upgrade-check', { image_ref: upgradeTag });
  check('upgrade-check returns check data', r.json?.ret === 0 && typeof r.json.has_update === 'boolean' && typeof r.json.check_method === 'string', r.text.slice(0, 260));

  r = await api('POST', '/api/docker/images/upgrade-plan', { image_ref: upgradeTag, upgrade_standalone: true });
  const upgradePlan = r.json?.plan;
  check('upgrade plan schema', r.json?.ret === 0 && r.json.schema_version === 1 && !!upgradePlan?.revision && upgradePlan?.request?.plan_revision === upgradePlan.revision, r.text.slice(0, 400));
  check('upgrade plan row for standalone container', (upgradePlan?.rows || []).some(x => x.container_id === upCreate.Id && x.action === 'upgrade' && x.target_image_id === builtV2), JSON.stringify(upgradePlan?.rows || []).slice(0, 400));

  r = await api('POST', '/api/docker/images/upgrade-containers-async', upgradePlan?.request || {});
  const upgradeTaskId = r.json?.task_id;
  check('upgrade-containers-async returns task id', r.json?.ret === 0 && !!upgradeTaskId, r.text.slice(0, 260));
  const upgradeTask = upgradeTaskId ? await pollTask(api, upgradeTaskId, 120000) : null;
  check('upgrade task success', upgradeTask?.status === 'success' && upgradeTask?.result?.summary?.upgraded === 1, JSON.stringify(upgradeTask || {}).slice(0, 400));
  check('upgrade result row upgraded', (upgradeTask?.result?.results || []).some(x => x.container_id === upCreate.Id && x.status === 'upgraded'), JSON.stringify(upgradeTask?.result?.results || []).slice(0, 400));
  const upInsp = dj(await dreq('GET', `/containers/${encodeURIComponent(upgradeContainer)}/json`));
  check('container runs rebuilt image after upgrade', upInsp?.Image === builtV2, `${upInsp?.Image} vs ${builtV2}`);
  check('upgrade preserves binds/env/network/state',
    (upInsp?.HostConfig?.Binds || []).some(b => b.startsWith(upgradeVolume + ':'))
      && (upInsp?.Config?.Env || []).includes('E2E_UPGRADE_MARKER=keep-me')
      && Object.keys(upInsp?.NetworkSettings?.Networks || {}).includes(upgradeNetwork)
      && upInsp?.State?.Running === true,
    JSON.stringify({ binds: upInsp?.HostConfig?.Binds, env: upInsp?.Config?.Env, nets: Object.keys(upInsp?.NetworkSettings?.Networks || {}), running: upInsp?.State?.Running }).slice(0, 400));

  r = await api('POST', '/api/docker/images/upgrade-dismiss', { image_id: builtV2, image_ref: upgradeTag });
  check('upgrade-dismiss accepted', r.json?.ret === 0 && r.json.dismissed === 1, r.text.slice(0, 200));
  r = await api('POST', '/api/docker/images/remove-saved-digest', { image_id: builtV2 });
  check('remove-saved-digest removes entry', r.json?.ret === 0 && (r.json.removed || []).includes(builtV2), r.text.slice(0, 220));

  r = await api('GET', '/api/docker/images/' + encodeURIComponent(upgradeTag) + '/filesystem?path=/');
  check('image filesystem lists root entries', r.json?.ret === 0 && Array.isArray(r.json.entries) && r.json.entries.length > 10, r.text.slice(0, 260));
  r = await api('GET', '/api/docker/images/' + encodeURIComponent(upgradeTag) + '/filesystem?path=/etc');
  check('image filesystem lists /etc/passwd', r.json?.ret === 0 && (r.json.entries || []).some(e => e.name === 'passwd'), r.text.slice(0, 260));
  const saveRes = await fetch(BASE + '/api/docker/images/' + encodeURIComponent(upgradeTag) + '/filesystem?download=1', { headers: { 'Lucky-Admin-Token': token } });
  const savedTar = Buffer.from(await saveRes.arrayBuffer());
  check('image save streams docker archive', saveRes.status === 200 && savedTar.length > 1024 && savedTar.includes(Buffer.from('manifest.json')), 'len=' + savedTar.length);

  let loadResJson = null;
  try {
    const loadRes = await fetch(BASE + '/api/docker/images/load', { method: 'POST', headers: { 'Lucky-Admin-Token': token, 'Content-Type': 'application/x-tar' }, body: savedTar });
    loadResJson = await loadRes.json();
  } catch (e) { loadResJson = { ret: 1, msg: String(e) }; }
  check('image load accepts docker archive', loadResJson?.ret === 0, JSON.stringify(loadResJson).slice(0, 260));

  const rootfsTar = tarBuild([{ name: 'hello.txt', data: Buffer.from('hello-from-import\n') }]);
  let importJson = null;
  try {
    const impRes = await fetch(BASE + '/api/docker/images/import', { method: 'POST', headers: { 'Lucky-Admin-Token': token, 'Content-Type': 'application/x-tar' }, body: rootfsTar });
    importJson = await impRes.json();
  } catch (e) { importJson = { ret: 1, msg: String(e) }; }
  check('image import accepts rootfs tar', importJson?.ret === 0, JSON.stringify(importJson).slice(0, 260));

  r = await api('POST', '/api/docker/images/push', { image: upgradeTag, tag: '1' });
  check('image push reports honest registry error', r.json?.ret === 1 && typeof r.json.msg === 'string' && r.json.msg.length > 0, r.text.slice(0, 240));

  const zipBuf = (() => {
    const data = Buffer.from(dockerfileV1);
    const comp = zlib.deflateRawSync(data);
    const crc = zlib.crc32 ? zlib.crc32(data) : 0;
    const nameBuf = Buffer.from('Dockerfile');
    const lh = Buffer.alloc(30); lh.writeUInt32LE(0x04034b50, 0); lh.writeUInt16LE(20, 4); lh.writeUInt16LE(0x0800, 6); lh.writeUInt16LE(8, 8);
    lh.writeUInt32LE(crc >>> 0, 14); lh.writeUInt32LE(comp.length, 18); lh.writeUInt32LE(data.length, 22); lh.writeUInt16LE(nameBuf.length, 26);
    const ch = Buffer.alloc(46); ch.writeUInt32LE(0x02014b50, 0); ch.writeUInt16LE(20, 4); ch.writeUInt16LE(20, 6); ch.writeUInt16LE(0x0800, 8);
    ch.writeUInt16LE(8, 10); ch.writeUInt32LE(crc >>> 0, 16); ch.writeUInt32LE(comp.length, 20); ch.writeUInt32LE(data.length, 24); ch.writeUInt16LE(nameBuf.length, 28);
    const local = Buffer.concat([lh, nameBuf, comp]);
    const central = Buffer.concat([ch, nameBuf]);
    const eocd = Buffer.alloc(22); eocd.writeUInt32LE(0x06054b50, 0); eocd.writeUInt16LE(1, 8); eocd.writeUInt16LE(1, 10);
    eocd.writeUInt32LE(central.length, 12); eocd.writeUInt32LE(local.length, 16);
    return Buffer.concat([local, central, eocd]);
  })();
  let zipJson = null;
  try {
    const zr = await fetch(BASE + '/api/docker/images/build-from-zip?tag=' + encodeURIComponent(zipTag), { method: 'POST', headers: { 'Lucky-Admin-Token': token, 'Content-Type': 'application/octet-stream' }, body: zipBuf });
    zipJson = await zr.json();
  } catch (e) { zipJson = { ret: 1, msg: String(e) }; }
  check('build-from-zip builds an image', zipJson?.ret === 0, JSON.stringify(zipJson).slice(0, 300));

  // websocket upgrade check streams progress + complete
  try {
    const tkRes = await fetch(BASE + '/api/temp-access-tickets', { method: 'POST', headers: { 'Lucky-Admin-Token': token, 'Content-Type': 'application/json' }, body: JSON.stringify({ path: '/api/docker/images/upgrade-check-ws', method: 'GET' }) });
    const tkJson = await tkRes.json();
    const ticket = tkJson.ticket || tkJson.data?.ticket;
    const wsEvents = await new Promise((resolve) => {
      if (!ticket) return resolve({ ok: false, reason: 'no ticket' });
      const ws = new WebSocket(`ws://127.0.0.1:${PORT}/api/docker/images/upgrade-check-ws?image_ref=${encodeURIComponent(upgradeTag)}&Lucky-Temp-Access-Ticket=${ticket}`);
      const events = [];
      const timer = setTimeout(() => { try { ws.close(); } catch {} resolve({ ok: false, reason: 'timeout', events }); }, 20000);
      ws.onmessage = (e) => { try { const j = JSON.parse(e.data); events.push(j); if (j.type === 'complete' || j.type === 'error') { clearTimeout(timer); try { ws.close(); } catch {} resolve({ ok: j.type === 'complete' && typeof j.data?.has_update === 'boolean', events }); } } catch {} };
      ws.onerror = () => { clearTimeout(timer); resolve({ ok: false, reason: 'ws error', events }); };
    });
    check('upgrade-check-ws streams progress then complete', wsEvents.ok === true && wsEvents.events.some(e => e.type === 'progress'), JSON.stringify(wsEvents).slice(0, 320));
  } catch (e) {
    check('upgrade-check-ws streams progress then complete', false, String(e));
  }

  // cleanup this section immediately
  try { await dreq('DELETE', `/containers/${encodeURIComponent(upgradeContainer)}?force=1&v=1`); } catch {}
  try { await dreq('DELETE', `/volumes/${encodeURIComponent(upgradeVolume)}?force=1`); } catch {}
  try { await dreq('DELETE', `/networks/${encodeURIComponent(upgradeNetwork)}`); } catch {}
  try { await dreq('DELETE', `/images/${encodeURIComponent(upgradeTag)}?force=1`); } catch {}
  try { await dreq('DELETE', `/images/${encodeURIComponent(zipTag)}?force=1`); } catch {}
} catch (e) {
  failed++; failures.push('FATAL ' + (e?.stack || e)); console.error('FATAL', e);
} finally {
  try {
    const all = dj(await dreq('GET', '/containers/json?all=1'));
    if (Array.isArray(all)) for (const c of all) {
      const names = c.Names || [];
      if ((composeProject && names.some(n => n.startsWith('/' + composeProject))) || (composeImportProject && names.some(n => n.startsWith('/' + composeImportProject))) || composeContainerIds.has(c.Id)) {
        try { await dreq('DELETE', '/containers/' + c.Id + '?force=1'); } catch {}
      }
    }
    const nets = dj(await dreq('GET', '/networks'));
    if (Array.isArray(nets)) for (const n of nets) {
      if ((composeProject && (n.Name || '').startsWith(composeProject)) || (composeImportProject && (n.Name || '').startsWith(composeImportProject))) {
        try { await dreq('DELETE', '/networks/' + n.Id); } catch {}
      }
    }
  } catch {}
  try { if (composeWorkingDir) fs.rmSync(composeWorkingDir, { recursive: true, force: true }); } catch {}
  try { if (composeImportDir) fs.rmSync(composeImportDir, { recursive: true, force: true }); } catch {}
  try { if (upgradeContainer) await dreq('DELETE', `/containers/${encodeURIComponent(upgradeContainer)}?force=1&v=1`); } catch {}
  try { if (upgradeVolume) await dreq('DELETE', `/volumes/${encodeURIComponent(upgradeVolume)}?force=1`); } catch {}
  try { if (upgradeNetwork) await dreq('DELETE', `/networks/${encodeURIComponent(upgradeNetwork)}`); } catch {}
  try { if (upgradeTag) await dreq('DELETE', `/images/${encodeURIComponent(upgradeTag)}?force=1`); } catch {}
  try { if (zipTag) await dreq('DELETE', `/images/${encodeURIComponent(zipTag)}?force=1`); } catch {}
  try { if (createdVolume) await dreq('DELETE', `/volumes/${encodeURIComponent(createdVolume)}?force=1`); } catch {}
  try { if (createdNetwork) await dreq('DELETE', `/networks/${encodeURIComponent(createdNetwork)}`); } catch {}
  try { if (editedId && editedId !== testId) await dreq('DELETE', `/containers/${editedId}?force=1`); } catch {}
  try { if (testId) await dreq('DELETE', `/containers/${testId}?force=1`); } catch {}
  await stopServer();
  try { fs.rmSync(tmpRoot, { recursive: true, force: true }); } catch {}
}
console.log(`\nDOCKER E2E RESULT: ${passed} passed, ${failed} failed`);
if (failed) { console.error(failures.join('\n')); process.exit(1); }
process.exit(0);
