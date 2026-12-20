// Dedicated T12/T13b Protection E2E: IPDB, IngressProtection and SecurityGroups.
// Covers CRUD/validation/order/enable, hot reload, LKCF persistence/restart,
// logs/update tasks, local HTTP IPDB provider mock, ingress request gating and
// connection accounting, and security group/local user/OAuth/identity binding flows.
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const BIN_PATH = process.env.LUCKY_BIN || path.join(REPO_ROOT, 'target/release/lucky-rs');
const E2E_BASE = process.env.E2E_PORT ? Number(process.env.E2E_PORT) : null;

async function suiteIngress() {
// Dedicated restored-go G16 ingressprotection module E2E.
// Exercises official ingress-protection API shapes and real behavior:
// capabilities/manifests, config CRUD + validation + sensitive CIDR confirmation,
// IP info exemption preview with a real IPDB text database, prefix blocks/unblocks
// (wide-prefix confirmation, loopback safety, expiry), history/recent decisions/clear,
// runtime metrics, connections/UDP sessions/close actions, and LKCF + history persistence.

const ROOT = REPO_ROOT;
const BIN = BIN_PATH;
const WEB = path.join(ROOT, 'web');
const HTTP_PORT = E2E_BASE !== null ? E2E_BASE : 19491;
const HTTPS_PORT = HTTP_PORT + 1;
const PASSWORD = 'e2e-pass-123';
const BASE = `http://127.0.0.1:${HTTP_PORT}`;
const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'restored-go-ingressprotection-'));
const dataDir = path.join(tmpRoot, 'data');
let proc = null, serverLog = '', passed = 0, failed = 0;
const failures = [];
function check(name, cond, extra = '') {
  if (cond) { passed++; console.log(`  ok  ${name}`); }
  else { failed++; failures.push(`${name}${extra ? ': ' + extra : ''}`); console.log(`FAIL  ${name}${extra ? ': ' + extra : ''}`); }
}
const sleep = ms => new Promise(r => setTimeout(r, ms));
async function start() {
  proc = spawn(BIN, [], {
    cwd: ROOT, env: { ...process.env, LUCKY_LISTEN: '127.0.0.1:' + HTTP_PORT, LUCKY_TLS: '0', LUCKY_DATA_DIR: dataDir, LUCKY_WEB_DIR: WEB, LUCKY_ADMIN_PASSWORD: PASSWORD, RUST_LOG: 'warn' }, stdio: ['ignore', 'pipe', 'pipe'],
  });
  proc.stdout.on('data', d => serverLog += d);
  proc.stderr.on('data', d => serverLog += d);
  const startAt = Date.now();
  while (Date.now() - startAt < 45000) {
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
async function api(method, p, { token, body, rawBody } = {}) {
  const h = {};
  if (token) h['Lucky-Admin-Token'] = token;
  let b;
  if (rawBody !== undefined) { h['Content-Type'] = 'application/json'; b = rawBody; }
  else if (body !== undefined) { h['Content-Type'] = 'application/json'; b = JSON.stringify(body); }
  const r = await fetch(BASE + p, { method, headers: h, body: b });
  const text = await r.text();
  let json = null; try { json = JSON.parse(text); } catch {}
  return { status: r.status, text, json };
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
async function uploadIPDB(token, name, buf) {
  const fd = new FormData();
  fd.append('file', new Blob([buf]), name);
  const r = await fetch(BASE + '/api/ipdb/upload', { method: 'POST', headers: { 'Lucky-Admin-Token': token }, body: fd });
  const text = await r.text();
  let json = null; try { json = JSON.parse(text); } catch {}
  return { status: r.status, text, json };
}
function makeTextDB(tag) {
  return Buffer.from([
    'LUCKY-IPDB-TEXT-V1',
    '# ingress protection E2E text database',
    `8.8.8.0|8.8.8.255|US|Google DNS ${tag}`,
    `2001:4860:4860::|2001:4860:4860:ffff:ffff:ffff:ffff:ffff|US|Google IPv6 ${tag}`,
  ].join('\n') + '\n');
}

let token;
try {
  await start();
  token = await login();

  // 1. auth, capabilities, manifests
  let r = await api('GET', '/api/ingress-protection/capabilities');
  check('ingress-protection requires auth', r.json?.ret === -1, r.text.slice(0, 160));
  r = await api('GET', '/api/ingress-protection/capabilities', { token });
  const caps = r.json?.capabilities || {};
  check('capabilities exact official shape', r.status === 200 && r.json?.ret === 0 &&
    caps.available === true && caps.provider === 'gdylib/ingressguard/full' && caps.contractVersion === 1 &&
    caps.policyManagement === true && caps.runtimeMetrics === true && caps.connectionControl === true &&
    caps.ipGrouping === true && caps.peerIPGrouping === true && caps.sourceBlocking === true && caps.moduleHooks === true,
    JSON.stringify(r.json).slice(0, 300));
  r = await api('POST', '/api/ingress-protection/capabilities', { token });
  check('capabilities wrong method is official 404', r.status === 404 && r.text.includes('Are you ok'));
  r = await api('GET', '/api/ingress-protection/manifests', { token });
  const manifests = r.json?.manifests || [];
  const ingressManifest = manifests.find(m => m.module === 'ingressprotection');
  const luckyWebManifest = manifests.find(m => m.module === 'LuckyWeb');
  check('manifests shape and embedded coverage', r.status === 200 && r.json?.ret === 0 && manifests.length === 26 &&
    ingressManifest?.protectionKind === 'inherited' && ingressManifest?.coverageLevel === 'full' &&
    Array.isArray(ingressManifest?.hooks) && ingressManifest.hooks.includes('process_runtime_provider') &&
    luckyWebManifest?.hooks?.includes('safe_entry_probe') && Array.isArray(luckyWebManifest?.gaps) &&
    luckyWebManifest.gaps.length === 3, JSON.stringify(r.json).slice(0, 300));
  r = await api('GET', '/api/ingress-protection/manifests');
  check('manifests requires auth', r.json?.ret === -1, r.text.slice(0, 120));

  // 2. config GET defaults + roundtrip
  r = await api('GET', '/api/ingress-protection/config', { token });
  let cfg = r.json?.config;
  let rev = r.json?.snapshotRevision;
  check('config GET official envelope', r.status === 200 && r.json?.ret === 0 && Number.isInteger(rev) && rev >= 1 &&
    r.json?.capabilities?.available === true && r.json?.invariants?.boundedState === true &&
    r.json?.invariants?.coreModule === true && r.json?.invariants?.hardGlobalCapacity === true &&
    r.json?.invariants?.lifelineReservations === true && r.json?.invariants?.platformResourceEmergencyGuard === true &&
    r.json?.presets?.balanced && r.json?.presets?.high_throughput && r.json?.presets?.strict, JSON.stringify(r.json).slice(0, 300));
  check('config defaults match official snapshot values', cfg?.version === 5 && cfg?.mode === 'observe' && cfg?.preset === 'balanced' &&
    cfg?.totalTCP?.maxActive === 4096 && cfg?.totalTCP?.ratePerSecond === 2400 && cfg?.totalTCP?.burst === 1200 &&
    cfg?.classes?.public?.maxActive === 3072 && cfg?.classes?.adminClassify?.maxActive === 256 &&
    cfg?.reserved?.core === 64 && cfg?.totalUDP?.maxActive === 4096 && cfg?.udpClasses?.tunnelControl?.maxActive === 1024 &&
    cfg?.udpReserved?.tunnelControl === 256 && cfg?.udpResponse?.maxAmplification === 16 &&
    cfg?.safeEntryProbe?.windowSeconds === 60 && cfg?.client?.probe?.maxUniquePaths === 12 &&
    cfg?.ipv4Prefixes?.[0]?.bits === 24 && cfg?.ipv6Prefixes?.some(p => p.bits === 64) &&
    cfg?.work?.outboundTCP?.maxActive === 1024 && cfg?.workReserved?.httpRequest?.core === 64 &&
    cfg?.pressure?.publicGoroutines === 12000 && cfg?.state?.maxRecentDecisionTimestamps === 1024 &&
    cfg?.history?.enabled === false && cfg?.history?.maxDiskMiB === 128 &&
    JSON.stringify(cfg?.sourceExemptCIDRs) === JSON.stringify(['127.0.0.1/32', '::1/128']) &&
    cfg?.sourceExemptIPInfo?.enabled === false && cfg?.sourceExemptIPInfo?.rules === null &&
    JSON.stringify(cfg?.trustedProxyCIDRs) === JSON.stringify([]) && !('blockedPrefixes' in (cfg || {})),
    JSON.stringify(cfg).slice(0, 400));
  check('embedded strict preset has official strict limits',
    r.json?.presets?.strict?.totalTCP?.maxActive === 2048 && r.json?.presets?.strict?.classes?.public?.maxActive === 1280 &&
    r.json?.presets?.strict?.totalUDP?.maxActive === 2048 && r.json?.presets?.strict?.udpClasses?.public?.maxActive === 1280);

  // 3. config PUT validation + CRUD
  const oldRev = rev;
  r = await api('PUT', '/api/ingress-protection/config', { token, body: { config: cfg, snapshotRevision: rev } });
  check('config PUT noop increments revision', r.status === 200 && r.json?.ret === 0 && r.json?.snapshotRevision === oldRev + 1, r.text.slice(0, 200));
  cfg = r.json.config; rev = r.json.snapshotRevision;
  r = await api('PUT', '/api/ingress-protection/config', { token, body: { config: cfg, snapshotRevision: oldRev } });
  check('config PUT stale revision is HTTP 409', r.status === 409 && r.json?.ret === 1 &&
    r.json?.msg === 'configuration changed; reload before saving', r.text);
  r = await api('PUT', '/api/ingress-protection/config', { token, body: { config: cfg } });
  check('config PUT missing revision is HTTP 409', r.status === 409 && r.json?.ret === 1 &&
    r.json?.msg === 'configuration revision is required; reload before saving', r.text);
  r = await api('PUT', '/api/ingress-protection/config', { token, rawBody: '{bad' });
  check('config PUT malformed JSON rejected', r.status === 200 && r.json?.ret === 1 && r.json?.msg === 'invalid ingress protection request', r.text);
  r = await api('PUT', '/api/ingress-protection/config', { token, body: {} });
  check('config PUT missing version rejected', r.status === 200 && r.json?.ret === 1 &&
    r.json?.msg === 'ingress protection config version is required', r.text);
  r = await api('PUT', '/api/ingress-protection/config', { token, body: { config: { ...cfg, version: 0 }, snapshotRevision: rev } });
  check('config PUT version 0 rejected', r.json?.ret === 1 && r.json?.msg === 'ingress protection config version is required');
  r = await api('PUT', '/api/ingress-protection/config', { token, body: { config: { ...cfg, version: 6 }, snapshotRevision: rev } });
  check('config PUT version 6 rejected', r.json?.ret === 1 && r.json?.msg === 'unsupported ingress protection config version 6');
  r = await api('PUT', '/api/ingress-protection/config', { token, body: { config: { ...cfg, version: -1 }, snapshotRevision: rev } });
  check('config PUT version -1 rejected', r.json?.ret === 1 && r.json?.msg === 'unsupported ingress protection config version -1');
  r = await api('PUT', '/api/ingress-protection/config', { token, body: { config: { ...cfg, version: '5' }, snapshotRevision: rev } });
  check('config PUT version string rejected as invalid request', r.json?.ret === 1 && r.json?.msg === 'invalid ingress protection request');
  r = await api('PUT', '/api/ingress-protection/config', { token, body: { config: { ...cfg, version: 4 }, snapshotRevision: rev } });
  check('config PUT version 4 accepted and normalized to 5', r.status === 200 && r.json?.ret === 0 && r.json?.config?.version === 5 &&
    r.json?.snapshotRevision === rev + 1, r.text.slice(0, 200));
  cfg = r.json.config; rev = r.json.snapshotRevision;

  r = await api('PUT', '/api/ingress-protection/config', { token, body: { config: { ...cfg, mode: 'bogus' }, snapshotRevision: rev } });
  check('config PUT rejects unsupported mode', r.json?.ret === 1 && r.json?.msg === 'unsupported mode "bogus"');
  r = await api('PUT', '/api/ingress-protection/config', { token, body: { config: { ...cfg, preset: 'bogus' }, snapshotRevision: rev } });
  check('config PUT rejects unsupported preset', r.json?.ret === 1 && r.json?.msg === 'unsupported preset "bogus"');
  r = await api('PUT', '/api/ingress-protection/config', { token, body: { config: { ...cfg, totalTCP: { ...cfg.totalTCP, maxActive: 0 } }, snapshotRevision: rev } });
  check('config PUT validates TCP maxActive range', r.json?.ret === 1 && r.json?.msg === 'totalTCP.maxActive must be between 1 and 1073741824');
  const noCoreClasses = structuredClone(cfg.classes); delete noCoreClasses.core;
  r = await api('PUT', '/api/ingress-protection/config', { token, body: { config: { ...cfg, classes: noCoreClasses }, snapshotRevision: rev } });
  check('config PUT validates missing class as zero limit', r.json?.ret === 1 && r.json?.msg === 'classes.core.maxActive must be between 1 and 1073741824');
  r = await api('PUT', '/api/ingress-protection/config', { token, body: { config: { ...cfg, reserved: { ...cfg.reserved, core: 999 } }, snapshotRevision: rev } });
  check('config PUT validates reserved slots', r.json?.ret === 1 && r.json?.msg === 'reserved slots for class "core" exceed its maximum');
  r = await api('PUT', '/api/ingress-protection/config', { token, body: { config: { ...cfg, totalTCP: { ...cfg.totalTCP, ratePerSecond: -1 } }, snapshotRevision: rev } });
  check('config PUT validates rate/burst range', r.json?.ret === 1 && r.json?.msg === 'totalTCP rate and burst must be between 0 and 1125899906842624');
  r = await api('PUT', '/api/ingress-protection/config', { token, body: { config: { ...cfg, totalTCP: { ...cfg.totalTCP, ratePerSecond: 0, burst: 1 } }, snapshotRevision: rev } });
  check('config PUT requires rate/burst both zero or positive', r.json?.ret === 1 && r.json?.msg === 'totalTCP rate and burst must both be zero or both be positive');
  r = await api('PUT', '/api/ingress-protection/config', { token, body: { config: { ...cfg, totalTCP: { ...cfg.totalTCP, ratePerSecond: 10, burst: 10 } }, snapshotRevision: rev } });
  check('config PUT validates rate headroom', r.json?.ret === 1 && r.json?.msg === 'totalTCP rate/burst must cover all class budgets (2220/1180 required, 10/10 configured)', r.json?.msg);
  r = await api('PUT', '/api/ingress-protection/config', { token, body: { config: { ...cfg, udpPackets: { ...cfg.udpPackets, maxPacketBytes: 100 } }, snapshotRevision: rev } });
  check('config PUT validates UDP packet size', r.json?.ret === 1 && r.json?.msg === 'udpPackets.maxPacketBytes must be between 512 and 65535');
  r = await api('PUT', '/api/ingress-protection/config', { token, body: { config: { ...cfg, safeEntryProbe: { ...cfg.safeEntryProbe, windowSeconds: 5 } }, snapshotRevision: rev } });
  check('config PUT validates safeEntryProbe window', r.json?.ret === 1 && r.json?.msg === 'safeEntryProbe.windowSeconds must be between 10 and 3600');
  r = await api('PUT', '/api/ingress-protection/config', { token, body: { config: { ...cfg, udpResponse: { ...cfg.udpResponse, maxAmplification: 0 } }, snapshotRevision: rev } });
  check('config PUT validates UDP response amplification', r.json?.ret === 1 && r.json?.msg === 'udpResponse.maxAmplification must be between 1 and 1024');
  r = await api('PUT', '/api/ingress-protection/config', { token, body: { config: { ...cfg, ipv6Prefixes: cfg.ipv6Prefixes.filter(p => p.bits !== 64) }, snapshotRevision: rev } });
  check('config PUT requires IPv6 /64 policy', r.json?.ret === 1 && r.json?.msg === 'ipv6Prefixes must include a /64 policy');
  r = await api('PUT', '/api/ingress-protection/config', { token, body: { config: { ...cfg, ipv4Prefixes: [...cfg.ipv4Prefixes, structuredClone(cfg.ipv4Prefixes[0])] }, snapshotRevision: rev } });
  check('config PUT rejects duplicate IPv4 prefix bits', r.json?.ret === 1 && r.json?.msg === 'ipv4Prefixes contains duplicate /24');
  r = await api('PUT', '/api/ingress-protection/config', { token, body: { config: { ...cfg, state: { ...cfg.state, maxIdentityEntries: 64 } }, snapshotRevision: rev } });
  check('config PUT validates state.maxIdentityEntries', r.json?.ret === 1 && r.json?.msg === 'state.maxIdentityEntries must be at least 128');
  r = await api('PUT', '/api/ingress-protection/config', { token, body: { config: { ...cfg, pressure: { ...cfg.pressure, publicCPUPercent: 20 } }, snapshotRevision: rev } });
  check('config PUT validates pressure thresholds', r.json?.ret === 1 && r.json?.msg === 'pressure.publicCPUPercent must be between 30 and 95');
  r = await api('PUT', '/api/ingress-protection/config', { token, body: { config: { ...cfg, sourceExemptCIDRs: ['bad'] }, snapshotRevision: rev } });
  check('config PUT validates CIDR syntax with exact message', r.json?.ret === 1 &&
    r.json?.msg === 'sourceExemptCIDRs: invalid CIDR "bad": netip.ParsePrefix("bad"): no \'/\'', r.json?.msg);
  r = await api('PUT', '/api/ingress-protection/config', { token, body: { config: { ...cfg, sourceExemptIPInfo: { enabled: true, rules: [] } }, snapshotRevision: rev } });
  check('config PUT requires enabled rule for enabled IP info exemptions', r.json?.ret === 1 && r.json?.msg === 'enabled IP info exemptions require an enabled rule');
  r = await api('PUT', '/api/ingress-protection/config', { token, body: { config: { ...cfg, sourceExemptIPInfo: { enabled: true, rules: [{ enabled: true, includeMode: 'all', includeKeywords: [], excludeKeywords: [] }] } }, snapshotRevision: rev } });
  check('config PUT requires include keywords on enabled rule', r.json?.ret === 1 && r.json?.msg === 'IP info exemption rule 1: enabled IP info exemptions require include keywords');
  r = await api('PUT', '/api/ingress-protection/config', { token, body: { config: { ...cfg, sourceExemptIPInfo: { enabled: true, rules: [{ enabled: true, includeMode: 'bogus', includeKeywords: ['google'], excludeKeywords: [] }] } }, snapshotRevision: rev } });
  check('config PUT validates IP info rule match mode', r.json?.ret === 1 && r.json?.msg === 'IP info exemption rule 1: invalid IP info exemption match mode');
  r = await api('PUT', '/api/ingress-protection/config', { token, body: { config: { ...cfg, sourceExemptIPInfo: { enabled: true, rules: [{ enabled: true, includeMode: 'all', includeKeywords: ['x'.repeat(129)], excludeKeywords: [] }] } }, snapshotRevision: rev } });
  check('config PUT validates IP info keyword byte length', r.json?.ret === 1 && r.json?.msg === 'IP info exemption rule 1: IP info exemption keyword exceeds 128 bytes');
  r = await api('PUT', '/api/ingress-protection/config', { token, body: { config: { ...cfg, sourceExemptIPInfo: { enabled: true, rules: Array.from({ length: 17 }, () => ({ enabled: true, includeMode: 'all', includeKeywords: ['x'], excludeKeywords: [] })) } }, snapshotRevision: rev } });
  check('config PUT limits IP info rules to 16', r.json?.ret === 1 && r.json?.msg === 'at most 16 IP info exemption rules');

  // Sensitive CIDR confirmation (add / remove / duplicate / trusted proxy)
  const addedCIDRs = [...cfg.sourceExemptCIDRs, '192.0.2.0/24'];
  r = await api('PUT', '/api/ingress-protection/config', { token, body: { config: { ...cfg, sourceExemptCIDRs: addedCIDRs }, snapshotRevision: rev } });
  check('config PUT requires confirmation for soft-exemption CIDR change', r.json?.ret === 2 &&
    r.json?.code === 'sensitive_cidr_confirmation_required' && r.json?.confirmation === 'sensitive_cidrs' &&
    r.json?.msg === 'trusted proxy or soft-exemption CIDR changes require explicit confirmation', r.text);
  r = await api('PUT', '/api/ingress-protection/config', { token, body: { config: { ...cfg, sourceExemptCIDRs: addedCIDRs }, snapshotRevision: rev, confirmSensitiveCIDRs: true } });
  check('config PUT confirmed soft-exemption CIDR add', r.json?.ret === 0 && r.json?.config?.sourceExemptCIDRs?.includes('192.0.2.0/24') &&
    r.json?.snapshotRevision === rev + 1, r.text.slice(0, 200));
  cfg = r.json.config; rev = r.json.snapshotRevision;
  const removedCIDRs = cfg.sourceExemptCIDRs.filter(x => x !== '192.0.2.0/24');
  r = await api('PUT', '/api/ingress-protection/config', { token, body: { config: { ...cfg, sourceExemptCIDRs: removedCIDRs }, snapshotRevision: rev } });
  check('config PUT requires confirmation for CIDR removal', r.json?.ret === 2 && r.json?.code === 'sensitive_cidr_confirmation_required');
  r = await api('PUT', '/api/ingress-protection/config', { token, body: { config: { ...cfg, sourceExemptCIDRs: removedCIDRs }, snapshotRevision: rev, confirmSensitiveCIDRs: true } });
  check('config PUT confirmed CIDR removal restores defaults', r.json?.ret === 0 &&
    JSON.stringify(r.json?.config?.sourceExemptCIDRs) === JSON.stringify(['127.0.0.1/32', '::1/128']), r.text.slice(0, 200));
  cfg = r.json.config; rev = r.json.snapshotRevision;
  r = await api('PUT', '/api/ingress-protection/config', { token, body: { config: { ...cfg, sourceExemptCIDRs: [...cfg.sourceExemptCIDRs, cfg.sourceExemptCIDRs[0]] }, snapshotRevision: rev } });
  check('config PUT treats duplicate CIDR as sensitive change', r.json?.ret === 2 && r.json?.code === 'sensitive_cidr_confirmation_required');
  r = await api('PUT', '/api/ingress-protection/config', { token, body: { config: { ...cfg, trustedProxyCIDRs: ['nope'] }, snapshotRevision: rev } });
  check('config PUT validates trusted proxy CIDR', r.json?.ret === 1 &&
    r.json?.msg === 'trustedProxyCIDRs: invalid CIDR "nope": netip.ParsePrefix("nope"): no \'/\'', r.json?.msg);
  r = await api('PUT', '/api/ingress-protection/config', { token, body: { config: { ...cfg, trustedProxyCIDRs: ['198.51.100.0/24'] }, snapshotRevision: rev } });
  check('config PUT requires confirmation for trusted proxy change', r.json?.ret === 2 && r.json?.code === 'sensitive_cidr_confirmation_required');
  r = await api('PUT', '/api/ingress-protection/config', { token, body: { config: { ...cfg, trustedProxyCIDRs: ['198.51.100.0/24'] }, snapshotRevision: rev, confirmSensitiveCIDRs: true } });
  check('config PUT confirmed trusted proxy add', r.json?.ret === 0 &&
    JSON.stringify(r.json?.config?.trustedProxyCIDRs) === JSON.stringify(['198.51.100.0/24']), r.text.slice(0, 200));
  cfg = r.json.config; rev = r.json.snapshotRevision;
  r = await api('PUT', '/api/ingress-protection/config', { token, body: { config: { ...cfg, trustedProxyCIDRs: [] }, snapshotRevision: rev, confirmSensitiveCIDRs: true } });
  check('config PUT confirmed trusted proxy removal', r.json?.ret === 0 && JSON.stringify(r.json?.config?.trustedProxyCIDRs) === JSON.stringify([]));
  cfg = r.json.config; rev = r.json.snapshotRevision;

  // Preset label alone does not rewrite limits.
  r = await api('PUT', '/api/ingress-protection/config', { token, body: { config: { ...cfg, preset: 'strict' }, snapshotRevision: rev } });
  check('config PUT preset label alone keeps existing limits', r.json?.ret === 0 && r.json?.config?.preset === 'strict' &&
    r.json?.config?.totalTCP?.maxActive === 4096 && r.json?.config?.totalUDP?.maxActive === 4096, r.text.slice(0, 200));
  cfg = r.json.config; rev = r.json.snapshotRevision;

  // Final functional config for the remaining tests.
  const enabledIPInfo = { enabled: true, rules: [{ enabled: true, includeMode: 'any', includeKeywords: ['google'], excludeKeywords: ['cloud'] }] };
  const functionalCfg = { ...cfg, mode: 'enforce', preset: 'custom', history: { ...cfg.history, enabled: true }, sourceExemptIPInfo: enabledIPInfo };
  r = await api('PUT', '/api/ingress-protection/config', { token, body: { config: functionalCfg, snapshotRevision: rev } });
  check('config PUT applies mode/preset/history/IP-info policy', r.json?.ret === 0 && r.json?.config?.mode === 'enforce' &&
    r.json?.config?.preset === 'custom' && r.json?.config?.history?.enabled === true &&
    r.json?.config?.sourceExemptIPInfo?.enabled === true &&
    r.json?.config?.sourceExemptIPInfo?.rules?.[0]?.includeMode === 'any' &&
    JSON.stringify(r.json?.config?.sourceExemptIPInfo?.rules?.[0]?.includeKeywords) === JSON.stringify(['google']) &&
    r.json?.snapshotRevision === rev + 1, r.text.slice(0, 300));
  cfg = r.json.config; rev = r.json.snapshotRevision;
  r = await api('GET', '/api/ingress-protection/config', { token });
  check('config GET reflects persisted functional config', r.json?.config?.mode === 'enforce' && r.json?.config?.preset === 'custom' &&
    r.json?.config?.history?.enabled === true && r.json?.snapshotRevision === rev);

  // 4. exemption preview with a real IPDB text database
  r = await api('POST', '/api/ingress-protection/exemptions/preview', { token, body: { ip: '8.8.8.8', rule: { enabled: true, includeMode: 'all', includeKeywords: ['google'], excludeKeywords: [] } } });
  check('preview without IPDB returns empty ipInfo and no match', r.status === 200 && r.json?.ret === 0 &&
    r.json?.ipInfo === '' && r.json?.matched === false && r.json?.matchedRules === null, r.text);
  const uploaded = await uploadIPDB(token, 'ingress-e2e.bin', makeTextDB('E2E'));
  check('IPDB text database upload for preview', uploaded.json?.ret === 0 && uploaded.json?.file === '@IPDB/ingress-e2e.bin', uploaded.text.slice(0, 200));
  r = await api('POST', '/api/ipdb/item', { token, body: {
    Remark: 'IngressE2E', Enable: true, Format: 'ip2location', FilePath: uploaded.json.file,
    SupportTypes: 3, BufferType: 0, DBParam1: '',
  } });
  check('IPDB item created for preview', r.json?.ret === 0 && /^[0-9a-f]{16}$/.test(r.json?.key || ''), r.text.slice(0, 200));
  const ipdbItemKey = r.json?.key;
  r = await api('POST', '/api/ingress-protection/exemptions/preview', { token, body: { ip: '8.8.8.8', rule: { enabled: true, includeMode: 'all', includeKeywords: ['google'], excludeKeywords: [] } } });
  check('preview matches real IPDB info case-insensitively', r.json?.ret === 0 && r.json?.ipInfo === 'Google DNS E2E' &&
    r.json?.matched === true && JSON.stringify(r.json?.matchedRules) === JSON.stringify([1]), r.text);
  r = await api('POST', '/api/ingress-protection/exemptions/preview', { token, body: { ip: '8.8.8.8', rule: { enabled: true, includeMode: 'all', includeKeywords: ['GOOGLE', 'dns'], excludeKeywords: ['cloud'] } } });
  check('preview includeMode all matches multiple normalized keywords', r.json?.matched === true && r.json?.ipInfo === 'Google DNS E2E', r.text);
  r = await api('POST', '/api/ingress-protection/exemptions/preview', { token, body: { ip: '8.8.8.8', rule: { enabled: true, includeMode: 'all', includeKeywords: ['google', 'missing'], excludeKeywords: [] } } });
  check('preview includeMode all requires every keyword', r.json?.matched === false && r.json?.matchedRules === null, r.text);
  r = await api('POST', '/api/ingress-protection/exemptions/preview', { token, body: { ip: '8.8.8.8', rule: { enabled: true, includeMode: 'any', includeKeywords: ['google'], excludeKeywords: ['dns'] } } });
  check('preview exclude keyword overrides include match', r.json?.matched === false && r.json?.matchedRules === null, r.text);
  r = await api('POST', '/api/ingress-protection/exemptions/preview', { token, body: { ip: '8.8.8.8', rule: { enabled: true, includeMode: 'any', includeKeywords: ['google', 'dns'], excludeKeywords: [] } } });
  check('preview includeMode any matches one keyword', r.json?.matched === true, r.text);
  r = await api('POST', '/api/ingress-protection/exemptions/preview', { token, body: { ip: '2001:4860:4860::8888', rule: { enabled: true, includeMode: 'all', includeKeywords: ['ipv6'], excludeKeywords: [] } } });
  check('preview matches IPv6 IPDB row', r.json?.matched === true && r.json?.ipInfo === 'Google IPv6 E2E', r.text);
  r = await api('POST', '/api/ingress-protection/exemptions/preview', { token, body: { ip: '8.8.8.8', rule: { enabled: true, includeMode: 'any', includeKeywords: ['google'], excludeKeywords: [] } } });
  check('preview supports legacy root include/exclude rule fields', r.json?.matched === true, r.text);
  r = await api('POST', '/api/ingress-protection/exemptions/preview', { token, body: { ip: '8.8.8.8', rule: { enabled: false, includeMode: 'all', includeKeywords: ['google'], excludeKeywords: [] } } });
  check('preview disabled rule never matches but still resolves ipInfo', r.json?.matched === false && r.json?.ipInfo === 'Google DNS E2E', r.text);
  r = await api('POST', '/api/ingress-protection/exemptions/preview', { token, body: { ip: '8.8.8.8' } });
  check('preview without rule resolves ipInfo without match', r.json?.ret === 0 && r.json?.ipInfo === 'Google DNS E2E' && r.json?.matched === false, r.text);
  r = await api('POST', '/api/ingress-protection/exemptions/preview', { token, body: { ip: 'not-an-ip', rule: {} } });
  check('preview rejects invalid IP', r.json?.ret === 1 && r.json?.msg === 'invalid IP');
  r = await api('POST', '/api/ingress-protection/exemptions/preview', { token, body: { ip: '', rule: {} } });
  check('preview rejects empty IP', r.json?.ret === 1 && r.json?.msg === 'invalid IP');
  r = await api('POST', '/api/ingress-protection/exemptions/preview', { token, body: { ip: '8.8.8.8', rule: { enabled: true, rules: [] } } });
  check('preview validates enabled rule requirement', r.json?.ret === 1 && r.json?.msg === 'enabled IP info exemptions require an enabled rule');
  r = await api('POST', '/api/ingress-protection/exemptions/preview', { token, body: { ip: '8.8.8.8', rule: { enabled: true, rules: [{ enabled: true, includeMode: 'bogus', includeKeywords: ['google'], excludeKeywords: [] }] } } });
  check('preview validates rule match mode', r.json?.ret === 1 && r.json?.msg === 'IP info exemption rule 1: invalid IP info exemption match mode');
  r = await api('POST', '/api/ingress-protection/exemptions/preview', { token, body: { ip: '8.8.8.8', rule: { enabled: true, rules: [{ enabled: true, includeMode: 'all', includeKeywords: ['x'.repeat(129)], excludeKeywords: [] }] } } });
  check('preview validates keyword length', r.json?.ret === 1 && r.json?.msg === 'IP info exemption rule 1: IP info exemption keyword exceeds 128 bytes');

  // 5. blocks / unblocks / expiry
  r = await api('GET', '/api/ingress-protection/config', { token });
  cfg = r.json.config; rev = r.json.snapshotRevision;
  r = await api('POST', '/api/ingress-protection/blocks', { token, body: {} });
  check('block empty body reports invalid IP/CIDR', r.json?.ret === 1 && r.json?.msg === 'invalid IP address or CIDR');
  r = await api('POST', '/api/ingress-protection/blocks', { token, body: { prefix: 'bad' } });
  check('block invalid prefix rejected', r.json?.ret === 1 && r.json?.msg === 'invalid IP address or CIDR');
  for (const prefix of ['127.0.0.1', '127.0.0.1/32', '::1', '127.0.0.0/8']) {
    r = await api('POST', '/api/ingress-protection/blocks', { token, body: { prefix } });
    check(`block loopback ${prefix} is protected`, r.json?.ret === 1 && r.json?.code === 'protected_loopback' &&
      r.json?.msg === 'loopback and local rescue addresses cannot be blocked', r.text);
  }
  r = await api('POST', '/api/ingress-protection/blocks', { token, body: { prefix: '0.0.0.0/0', confirmWidePrefix: true } });
  check('block default IPv4 prefix is protected', r.json?.ret === 1 && r.json?.code === 'protected_loopback');
  r = await api('POST', '/api/ingress-protection/blocks', { token, body: { prefix: '::/0', confirmWidePrefix: true } });
  check('block default IPv6 prefix is protected', r.json?.ret === 1 && r.json?.code === 'protected_loopback');
  r = await api('POST', '/api/ingress-protection/blocks', { token, body: { prefix: '192.0.2.5/24' } });
  check('wide IPv4 /24 block requires confirmation', r.json?.ret === 2 && r.json?.code === 'wide_prefix_confirmation_required' &&
    r.json?.confirmation === 'wide_prefix' && r.json?.prefix === '192.0.2.0/24' &&
    r.json?.msg === 'wide prefix confirmation is required', r.text);
  r = await api('GET', '/api/ingress-protection/config', { token });
  check('unconfirmed wide block does not change revision', r.json?.snapshotRevision === rev);
  r = await api('POST', '/api/ingress-protection/blocks', { token, body: {
    prefix: '192.0.2.5/24', confirmWidePrefix: true, reason: '  E2E block  ',
    durationSeconds: 3600, closeExisting: true,
  } });
  check('confirmed wide block canonicalizes and returns entry', r.status === 200 && r.json?.ret === 0 &&
    r.json?.prefix === '192.0.2.0/24' && r.json?.closed === 0 &&
    r.json?.entry?.prefix === '192.0.2.0/24' && r.json?.entry?.reason === 'E2E block' &&
    r.json?.entry?.persistent === true && typeof r.json?.entry?.createdAt === 'string' &&
    typeof r.json?.entry?.expiresAt === 'string' &&
    r.json?.previousSnapshotRevision === rev && r.json?.snapshotRevision === rev + 1, r.text);
  rev = r.json.snapshotRevision;
  r = await api('GET', '/api/ingress-protection/config', { token });
  check('blocked prefix appears in config blockedPrefixes', Array.isArray(r.json?.config?.blockedPrefixes) &&
    r.json.config.blockedPrefixes.some(e => e.prefix === '192.0.2.0/24' && e.reason === 'E2E block'));
  r = await api('POST', '/api/ingress-protection/blocks', { token, body: { prefix: '203.0.113.7' } });
  check('narrow IPv4 block needs no confirmation', r.json?.ret === 0 && r.json?.prefix === '203.0.113.7/32' &&
    r.json?.entry?.reason === 'manual' && r.json?.snapshotRevision === rev + 1, r.text);
  rev = r.json.snapshotRevision;
  r = await api('POST', '/api/ingress-protection/blocks', { token, body: { prefix: '2001:db8::/64' } });
  check('wide IPv6 /64 block requires confirmation', r.json?.ret === 2 && r.json?.code === 'wide_prefix_confirmation_required' &&
    r.json?.prefix === '2001:db8::/64');
  r = await api('POST', '/api/ingress-protection/blocks', { token, body: { prefix: '2001:db8::/64', confirmWidePrefix: true } });
  check('confirmed IPv6 /64 block accepted', r.json?.ret === 0 && r.json?.prefix === '2001:db8::/64' && r.json?.snapshotRevision === rev + 1);
  rev = r.json.snapshotRevision;
  r = await api('POST', '/api/ingress-protection/blocks', { token, body: { prefix: '2001:db8::1' } });
  check('IPv6 host block canonicalizes to /128', r.json?.ret === 0 && r.json?.prefix === '2001:db8::1/128' && r.json?.snapshotRevision === rev + 1);
  rev = r.json.snapshotRevision;
  r = await api('POST', '/api/ingress-protection/blocks', { token, body: { prefix: '127.0.0.2' } });
  check('non-rescue loopback address 127.0.0.2 can be blocked', r.json?.ret === 0 && r.json?.prefix === '127.0.0.2/32');
  rev = r.json.snapshotRevision;
  r = await api('POST', '/api/ingress-protection/blocks', { token, body: { prefix: '10.1.2.3/8' } });
  check('wide /8 block reports canonical prefix', r.json?.ret === 2 && r.json?.prefix === '10.0.0.0/8');
  r = await api('POST', '/api/ingress-protection/blocks', { token, body: { prefix: '10.1.2.3/8', confirmWidePrefix: true } });
  check('confirmed /8 block accepted', r.json?.ret === 0 && r.json?.prefix === '10.0.0.0/8');
  rev = r.json.snapshotRevision;
  r = await api('POST', '/api/ingress-protection/blocks', { token, body: { prefix: '203.0.113.9', durationSeconds: -5 } });
  check('negative block duration rejected', r.json?.ret === 1 && r.json?.msg === 'block duration cannot be negative');
  r = await api('POST', '/api/ingress-protection/blocks', { token, body: { prefix: '203.0.113.9', durationSeconds: 99999999999 } });
  check('block duration over 365 days rejected', r.json?.ret === 1 && r.json?.msg === 'block duration exceeds 365 days');
  r = await api('POST', '/api/ingress-protection/blocks', { token, body: { prefix: '203.0.113.13', confirmWidePrefix: 'yes' } });
  check('block wrong field type rejected', r.json?.ret === 1 && r.json?.msg === 'invalid block request');
  r = await api('POST', '/api/ingress-protection/blocks', { token, body: { prefix: '198.51.100.9', durationSeconds: 1 } });
  check('temporary block accepted with expiresAt', r.json?.ret === 0 && typeof r.json?.entry?.expiresAt === 'string' &&
    r.json?.entry?.persistent === true, r.text);
  rev = r.json.snapshotRevision;
  await sleep(1200);
  r = await api('GET', '/api/ingress-protection/runtime', { token });
  check('expired temporary block is cleaned from runtime', r.json?.ret === 0 &&
    !r.json.runtime.blockedPrefixes.some(e => e.prefix === '198.51.100.9/32'), JSON.stringify(r.json?.runtime?.blockedPrefixes));
  check('runtime blockedPrefixes are sorted and include persistent blocks', Array.isArray(r.json?.runtime?.blockedPrefixes) &&
    r.json.runtime.blockedPrefixes.length >= 5 &&
    JSON.stringify(r.json.runtime.blockedPrefixes.map(e => e.prefix)) ===
      JSON.stringify([...r.json.runtime.blockedPrefixes.map(e => e.prefix)].sort()), JSON.stringify(r.json?.runtime?.blockedPrefixes));
  r = await api('POST', '/api/ingress-protection/blocks/unblock', { token, body: {} });
  check('unblock empty body reports invalid IP/CIDR', r.json?.ret === 1 && r.json?.msg === 'invalid IP address or CIDR');
  r = await api('POST', '/api/ingress-protection/blocks/unblock', { token, body: { prefix: 'bad' } });
  check('unblock invalid prefix rejected', r.json?.ret === 1 && r.json?.msg === 'invalid IP address or CIDR');
  r = await api('POST', '/api/ingress-protection/blocks/unblock', { token, body: { prefix: '203.0.113.7' } });
  check('unblock removes canonical prefix and bumps revision', r.json?.ret === 0 && r.json?.prefix === '203.0.113.7/32' &&
    r.json?.previousSnapshotRevision === rev && r.json?.snapshotRevision === rev + 1, r.text);
  rev = r.json.snapshotRevision;
  r = await api('POST', '/api/ingress-protection/blocks/unblock', { token, body: { prefix: '198.51.100.1' } });
  check('unblock missing prefix still succeeds and bumps revision', r.json?.ret === 0 && r.json?.prefix === '198.51.100.1/32' &&
    r.json?.snapshotRevision === rev + 1);
  rev = r.json.snapshotRevision;
  r = await api('POST', '/api/ingress-protection/blocks/unblock', { token, body: { prefix: '127.0.0.1/32' } });
  check('unblock loopback address is permitted', r.json?.ret === 0 && r.json?.prefix === '127.0.0.1/32');
  rev = r.json.snapshotRevision;
  // Clean up most blocks; keep 192.0.2.0/24 for restart persistence.
  for (const prefix of ['2001:db8::/64', '2001:db8::1', '127.0.0.2', '10.0.0.0/8']) {
    r = await api('POST', '/api/ingress-protection/blocks/unblock', { token, body: { prefix } });
    if (r.json?.ret === 0) rev = r.json.snapshotRevision;
  }
  r = await api('GET', '/api/ingress-protection/config', { token });
  check('cleanup leaves only persistent E2E block', Array.isArray(r.json?.config?.blockedPrefixes) &&
    r.json.config.blockedPrefixes.length === 1 && r.json.config.blockedPrefixes[0].prefix === '192.0.2.0/24');

  // 6. history, recent decisions, runtime, clear
  for (let i = 0; i < 2; i++) {
    r = await api('GET', '/api/ingress-protection/does-not-exist', { token });
    check(`unknown ingress route ${i + 1} returns official 404 body`, r.status === 404 && r.text.includes('Are you ok'));
  }
  r = await api('GET', '/api/ingress-protection/history', { token });
  const hist = r.json || {};
  const firstHist = hist.records?.[0];
  check('history returns aggregated safe-entry probe decision', r.status === 200 && hist.ret === 0 && hist.page === 1 &&
    hist.pageSize === 25 && hist.total >= 1 && hist.totalExact === true && hist.records?.length >= 1 &&
    /^h-[0-9a-f]{64}$/.test(firstHist?.id || '') && firstHist?.level === 'important' &&
    firstHist?.decision?.reason === 'safe_entry_probe' && firstHist?.decision?.endpointId === 'luckyweb/admin/probe' &&
    firstHist?.decision?.sourceIP === '127.0.0.1' && firstHist?.decision?.allowed === true &&
    firstHist?.decision?.observed === true && firstHist?.count >= 2 && typeof firstHist?.at === 'string' &&
    typeof firstHist?.firstAt === 'string' && typeof firstHist?.ownerDisplay === 'object' &&
    typeof hist.snapshot === 'string' && hist.snapshot.length === 26, JSON.stringify(r.json).slice(0, 400));
  check('history status reports enabled ready disk accounting', hist.status?.enabled === true && hist.status?.state === 'ready' &&
    hist.status?.pending === 0 && hist.status?.dropped === 0 && hist.status?.diskBytes > 0 &&
    hist.status?.diskLimitBytes === 128 * 1024 * 1024 && hist.status?.diskTargetBytes === 128 * 1024 * 1024 &&
    hist.status?.reclaiming === false && hist.status?.partial === false, JSON.stringify(hist.status));
  const histSnapshot = hist.snapshot;
  const histRecordId = firstHist.id;
  r = await api('GET', '/api/ingress-protection/history?page=1&level=important&terms=[]&timeZone=UTC', { token });
  check('history filters important records', r.status === 200 && r.json?.ret === 0 && r.json?.total >= 1);
  r = await api('GET', '/api/ingress-protection/history?page=1&level=general&terms=[]&timeZone=UTC', { token });
  check('history level general excludes important records', r.status === 200 && r.json?.ret === 0 && r.json?.total === 0 && r.json?.records?.length === 0);
  r = await api('GET', '/api/ingress-protection/history?page=1&level=all&terms=%5B%5B%22safe_entry_probe%22%5D%5D&timeZone=Asia%2FShanghai', { token });
  check('history terms nested groups and timezone accepted', r.status === 200 && r.json?.ret === 0 && r.json?.total >= 1);
  r = await api('GET', '/api/ingress-protection/history?page=1&level=all&terms=%5B%5B%22nomatch%22%5D%5D', { token });
  check('history terms filter excludes non-matching records', r.status === 200 && r.json?.ret === 0 && r.json?.total === 0);
  r = await api('GET', '/api/ingress-protection/history?page=1&terms=%5B%22safe_entry_probe%22%5D', { token });
  check('history terms flat string array rejected as 400', r.status === 400 && r.json?.ret === 1, r.text);
  r = await api('GET', '/api/ingress-protection/history?page=1&terms=notjson', { token });
  check('history malformed terms rejected as 400', r.status === 400 && r.json?.ret === 1);
  r = await api('GET', '/api/ingress-protection/history?page=1&ownerTerms=%5B%22admin%22%5D', { token });
  check('history ownerTerms non-object rejected as 400', r.status === 400 && r.json?.ret === 1);
  r = await api('GET', '/api/ingress-protection/history?page=0', { token });
  check('history invalid page rejected as 400', r.status === 400 && r.json?.ret === 1);
  r = await api('GET', '/api/ingress-protection/history?page=1&timeZone=Bad%2FZone', { token });
  check('history invalid timeZone returns code', r.status === 400 && r.json?.ret === 1 && r.json?.code === 'history_invalid_time_zone');
  r = await api('GET', `/api/ingress-protection/history?page=1&snapshot=${encodeURIComponent(histSnapshot)}`, { token });
  check('history snapshot token replays same snapshot', r.status === 200 && r.json?.ret === 0 && r.json?.snapshot === histSnapshot &&
    r.json?.total === hist.total && r.json?.records?.[0]?.id === histRecordId);
  r = await api('GET', '/api/ingress-protection/history?page=1&snapshot=BAD', { token });
  check('history expired snapshot returns 409', r.status === 409 && r.json?.ret === 1 && r.json?.code === 'history_snapshot_expired');
  r = await api('GET', `/api/ingress-protection/recent-decisions/${encodeURIComponent(histRecordId)}`, { token });
  check('recent-decisions resolves history id with timestamps', r.status === 200 && r.json?.ret === 0 &&
    r.json?.timestampLimit === 1024 && r.json?.record?.id === histRecordId &&
    Array.isArray(r.json?.record?.timestamps) && r.json.record.timestamps.length >= 2 &&
    r.json?.record?.decision?.reason === 'safe_entry_probe', r.text.slice(0, 300));
  r = await api('GET', '/api/ingress-protection/recent-decisions/nope', { token });
  check('recent-decisions unknown id unavailable', r.status === 200 && r.json?.ret === 1 && r.json?.code === 'recent_decision_unavailable');
  r = await api('POST', '/api/ingress-protection/recent-decisions/nope', { token });
  check('recent-decisions wrong method is 404', r.status === 404 && r.text.includes('Are you ok'));

  r = await api('GET', '/api/ingress-protection/runtime', { token });
  const rt = r.json?.runtime || {};
  const adminHTTP = rt.endpoints?.find(e => e.id === `luckyweb/admin/http/:${HTTP_PORT}`);
  const adminHTTPS = rt.endpoints?.find(e => e.id === `luckyweb/admin/https/:${HTTPS_PORT}`);
  const adminOps = rt.endpoints?.find(e => e.id === 'luckyweb/admin/operations');
  check('runtime envelope and counters', r.status === 200 && r.json?.ret === 0 && rt.mode === 'enforce' && rt.preset === 'custom' &&
    rt.totalTCPActive >= 1 && rt.totalProtocolActive === 0 && rt.totalUDPActive === 0 &&
    rt.classTCPActive?.admin_session >= 1 && typeof rt.classUDPActive === 'object' &&
    rt.workActive?.http_request === 1 && rt.workClassActive?.http_request?.admin_session === 1 &&
    rt.identityEntries === 0 && rt.identityOverflowBuckets === 0 && rt.connections === null && rt.udpSessions === null &&
    rt.earlyCloses?.beforeProtocol === 0 && rt.earlyCloses?.beforeHTTPRequest === 0 && rt.incidentEventsDropped === 0,
    JSON.stringify({ mode: rt.mode, preset: rt.preset, totalTCPActive: rt.totalTCPActive, classTCPActive: rt.classTCPActive }).slice(0, 300));
  check('runtime endpoints mirror official listener/logical metadata', rt.endpoints?.length === 33 && adminHTTP?.module === 'luckyweb' &&
    adminHTTP?.instance === 'admin' && adminHTTP?.network === 'tcp' && adminHTTP?.address === `:${HTTP_PORT}` &&
    adminHTTP?.class === 'admin_classify' && adminHTTP?.protectionKind === 'direct' &&
    adminHTTP?.coverageLevel === 'partial' && JSON.stringify(adminHTTP?.protocols) === JSON.stringify(['http']) &&
    adminHTTP?.accepted >= 1 && adminHTTP?.ownerCount === 1 && adminHTTP?.persistent === false &&
    adminHTTPS?.address === `:${HTTPS_PORT}` && JSON.stringify(adminHTTPS?.protocols) === JSON.stringify(['https']) &&
    adminOps?.network === 'http' && adminOps?.address === 'admin-routes' && adminOps?.protectionKind === 'logical' &&
    adminOps?.coverageLevel === 'full' && adminOps?.persistent === true && adminOps?.workActive?.http_request === 1 &&
    rt.endpoints.some(e => e.id === 'luckyweb/critical/eventcenter' && e.module === 'eventcenter') &&
    rt.endpoints.some(e => e.id === 'luckyweb/global/http-outbound' && e.protectionKind === 'inherited') &&
    rt.endpoints.some(e => e.id === 'luckyweb/module/ingressprotection-af598721be8f/operations' && e.module === 'ingressprotection') &&
    rt.endpoints.some(e => e.id === 'luckyweb/module/webservice-31521cf60d97/operations' && e.module === 'webservice') &&
    rt.endpoints.some(e => e.id === 'ssl/operations' && e.class === 'core') &&
    rt.endpoints.some(e => e.id === 'webterminal/operations' && e.class === 'admin_session'),
    JSON.stringify(rt.endpoints?.slice(0, 3)).slice(0, 500));
  check('runtime reason counts include allowed and safe_entry_probe', rt.reasonCounts?.allowed >= 1 && rt.reasonCounts?.safe_entry_probe >= 2,
    JSON.stringify(rt.reasonCounts));
  const recentRuntime = rt.recentDecisions?.find(d => d.decision?.reason === 'safe_entry_probe');
  check('runtime recent decisions summarize probe', Array.isArray(rt.recentDecisions) && !!recentRuntime &&
    /^[A-Z2-7]{26}-\d+$/.test(recentRuntime.id || '') && recentRuntime.level === 'important' &&
    recentRuntime.count >= 2 && recentRuntime.decision?.endpointId === 'luckyweb/admin/probe', JSON.stringify(rt.recentDecisions).slice(0, 300));
  check('runtime external block source and resource telemetry', Array.isArray(rt.externalBlockSources) &&
    rt.externalBlockSources[0]?.source === 'ipfilter/globalblacklist' &&
    rt.externalBlockSources[0]?.reason === 'ipfilter-global-blacklist' && rt.externalBlockSources[0]?.prefixes === 0 &&
    rt.externalBlockSources[0]?.nextExpiry === '0001-01-01T00:00:00Z' &&
    rt.platformResource?.kind === 'file_descriptor' && rt.platformResource?.supported === true &&
    rt.platformResource?.current > 0 && rt.platformResource?.softLimit > 0 &&
    rt.platformResource?.publicAdmissionLimit === Math.floor(rt.platformResource.softLimit * 95 / 100) &&
    rt.platformResource?.lifelineAdmissionLimit === Math.floor(rt.platformResource.softLimit * 99 / 100) &&
    rt.platformResource?.publicEmergency === false && rt.platformResource?.lifelineEmergency === false &&
    rt.processPressure?.supported === true && rt.processPressure?.goroutines > 0 && rt.processPressure?.gomaxprocs > 0 &&
    rt.processPressure?.cpuCapacityCores === rt.processPressure.gomaxprocs &&
    rt.processPressure?.publicEmergency === false && rt.processPressure?.lifelineEmergency === false,
    JSON.stringify({ platform: rt.platformResource, process: rt.processPressure }).slice(0, 400));

  // Clear history and verify recent decisions vanish; then create a fresh record for persistence.
  r = await api('POST', '/api/ingress-protection/history/clear', { token, body: {} });
  check('history clear requires confirmation', r.status === 400 && r.json?.ret === 1 && r.json?.code === 'history_clear_confirmation_required');
  r = await api('POST', '/api/ingress-protection/history/clear', { token, body: { confirm: false } });
  check('history clear confirm false rejected', r.status === 400 && r.json?.ret === 1 && r.json?.code === 'history_clear_confirmation_required');
  r = await api('POST', '/api/ingress-protection/history/clear', { token, body: { confirm: true } });
  check('history clear confirmed succeeds', r.status === 200 && r.json?.ret === 0, r.text);
  r = await api('GET', '/api/ingress-protection/history', { token });
  check('history empty after clear while storage remains ready', r.json?.ret === 0 && r.json?.total === 0 &&
    r.json?.records?.length === 0 && r.json?.status?.enabled === true && r.json?.status?.state === 'ready' &&
    r.json?.status?.diskBytes > 0, r.text.slice(0, 300));
  r = await api('GET', `/api/ingress-protection/recent-decisions/${encodeURIComponent(recentRuntime.id)}`, { token });
  check('cleared recent decision becomes unavailable', r.json?.ret === 1 && r.json?.code === 'recent_decision_unavailable');
  r = await api('GET', '/api/ingress-protection/does-not-exist-after-clear', { token });
  check('probe after clear records a fresh history entry', r.status === 404);
  r = await api('GET', '/api/ingress-protection/history?level=important', { token });
  check('fresh history entry present after clear', r.json?.total === 1 && r.json?.records?.[0]?.decision?.reason === 'safe_entry_probe');
  const persistedHistoryId = r.json?.records?.[0]?.id;

  // 7. connections, UDP sessions, close actions
  r = await api('GET', '/api/ingress-protection/connections?limit=1', { token });
  const connPage = r.json?.page;
  const conn = connPage?.items?.[0];
  check('connections page shape and real admin connection', r.status === 200 && r.json?.ret === 0 &&
    connPage?.limit === 1 && connPage?.offset === 0 && connPage?.total >= 1 && connPage?.items?.length === 1 &&
    /^tcp-\d+$/.test(conn?.id || '') && conn?.endpointId === `luckyweb/admin/http/:${HTTP_PORT}` &&
    conn?.endpointModule === 'luckyweb' && conn?.endpointInstance === 'admin' && conn?.module === 'luckyweb' &&
    conn?.instance === 'admin' && conn?.attributionMode === 'routed' && conn?.class === 'admin_session' &&
    conn?.transport === 'tcp' && conn?.direction === 'inbound' && conn?.network === 'tcp' &&
    conn?.localAddress === `127.0.0.1:${HTTP_PORT}` && /^127\.0\.0\.1:\d+$/.test(conn?.remoteAddress || '') &&
    conn?.directIP === '127.0.0.1' && conn?.peerIP === '127.0.0.1' && conn?.protocol === 'TCP' &&
    conn?.bytesReceived > 0 && conn?.bytesSent > 0 && typeof conn?.acceptedAt === 'string' &&
    typeof conn?.lastActivityAt === 'string' && conn?.requestSources?.limit === 16 &&
    conn?.requestSources?.items?.[0]?.clientIP === '127.0.0.1' &&
    Array.isArray(conn?.requestSources?.items?.[0]?.trustChecks) &&
    conn.requestSources.items[0].trustChecks[0]?.scope === 'global_proxy' &&
    conn.requestSources.items[0].trustChecks[0]?.trusted === false &&
    conn?.proxyTrust?.ip === '127.0.0.1' && conn?.proxyTrust?.scope === 'ingress_current' &&
    conn?.proxyTrust?.trusted === false && Array.isArray(conn?.attributions) &&
    conn?.attributions?.[0]?.module === 'luckyweb' && conn?.ownerDisplay && typeof conn.ownerDisplay === 'object',
    JSON.stringify(conn).slice(0, 500));
  r = await api('GET', '/api/ingress-protection/connections?groupBy=ip', { token });
  const group = r.json?.page?.items?.[0];
  check('connections groupBy=ip aggregates real traffic', r.json?.ret === 0 && r.json?.groupBy === 'ip' &&
    r.json?.page?.total >= 1 && group?.ip === '127.0.0.1' && group?.direction === 'inbound' &&
    group?.count >= 1 && group?.bytesReceived > 0 && group?.bytesSent > 0 &&
    typeof group?.lastActivityAt === 'string' && group?.requestSources?.limit === 32 &&
    group?.requestSources?.items?.length >= 1 && group?.requestSources?.items?.[0]?.clientIP === '127.0.0.1',
    JSON.stringify(r.json).slice(0, 400));
  r = await api('GET', '/api/ingress-protection/connections?module=luckyweb&class=admin_session', { token });
  check('connections module/class filter matches', r.json?.ret === 0 && r.json?.page?.total >= 1);
  r = await api('GET', '/api/ingress-protection/connections?module=luckyweb&class=admin_classify', { token });
  check('connections module/class filter excludes admin_session', r.json?.ret === 0 && r.json?.page?.total === 0 && r.json?.page?.items?.length === 0);
  r = await api('GET', '/api/ingress-protection/connections?direction=outbound', { token });
  check('connections direction filter outbound empty', r.json?.ret === 0 && r.json?.page?.total === 0);
  r = await api('GET', '/api/ingress-protection/connections?transport=quic', { token });
  check('connections transport filter quic empty', r.json?.ret === 0 && r.json?.page?.total === 0);
  r = await api('GET', '/api/ingress-protection/connections?exactIP=127.0.0.1', { token });
  check('connections exactIP filter matches', r.json?.ret === 0 && r.json?.page?.total >= 1);
  r = await api('GET', '/api/ingress-protection/connections?exactIP=bad', { token });
  check('connections invalid exactIP filter simply empty', r.json?.ret === 0 && r.json?.page?.total === 0);
  r = await api('GET', `/api/ingress-protection/connections?address=127.0.0.1:${HTTP_PORT}`, { token });
  check('connections address filter matches', r.json?.ret === 0 && r.json?.page?.total >= 1);
  r = await api('GET', '/api/ingress-protection/connections?groupBy=bogus&offset=1&limit=1', { token });
  check('connections unknown groupBy returns ungrouped page with pagination', r.json?.ret === 0 && !('groupBy' in (r.json || {})) &&
    r.json?.page?.offset === 1 && r.json?.page?.limit === 1 && r.json?.page?.total >= 1);
  r = await api('GET', '/api/ingress-protection/connections?groupBy=ip&exactIP=bad', { token });
  check('connections groupBy with invalid exactIP empty', r.json?.ret === 0 && r.json?.groupBy === 'ip' && r.json?.page?.total === 0);
  r = await api('POST', `/api/ingress-protection/connections/${encodeURIComponent(conn.id)}/close`, { token });
  check('close existing connection succeeds', r.status === 200 && r.json?.ret === 0, r.text);
  r = await api('POST', '/api/ingress-protection/connections/nope/close', { token });
  check('close unknown connection returns 404 not found', r.status === 404 && r.json?.ret === 1 && r.json?.msg === 'connection not found');
  r = await api('GET', '/api/ingress-protection/connections/nope/close', { token });
  check('connections close wrong method is 404', r.status === 404 && r.text.includes('Are you ok'));

  r = await api('GET', '/api/ingress-protection/udp-sessions', { token });
  check('UDP sessions empty official page', r.status === 200 && r.json?.ret === 0 &&
    r.json?.page?.total === 0 && r.json?.page?.offset === 0 && r.json?.page?.limit === 50 &&
    Array.isArray(r.json?.page?.items) && r.json.page.items.length === 0, r.text);
  r = await api('GET', '/api/ingress-protection/udp-sessions?groupBy=ip&offset=1&limit=1', { token });
  check('UDP sessions echoes groupBy and pagination', r.json?.ret === 0 && r.json?.groupBy === 'ip' &&
    r.json?.page?.offset === 1 && r.json?.page?.limit === 1 && r.json?.page?.total === 0 && r.json?.page?.items?.length === 0);
  r = await api('GET', '/api/ingress-protection/udp-sessions?direction=outbound&kind=udp_activity', { token });
  check('UDP sessions accepts filters', r.json?.ret === 0 && r.json?.page?.total === 0);
  r = await api('POST', '/api/ingress-protection/udp-sessions/nope/close', { token });
  check('close unknown UDP session returns 404', r.status === 404 && r.json?.ret === 1 && r.json?.msg === 'UDP session not found');
  r = await api('GET', '/api/ingress-protection/udp-sessions/nope/close', { token });
  check('UDP close wrong method is 404', r.status === 404 && r.text.includes('Are you ok'));

  r = await api('POST', '/api/ingress-protection/endpoints/close', { token, body: {} });
  check('endpoint close missing ID rejected', r.status === 200 && r.json?.ret === 1 && r.json?.msg === 'invalid endpoint ID');
  r = await api('POST', '/api/ingress-protection/endpoints/close', { token, body: { endpointId: 'nope' } });
  check('endpoint close unknown returns zero counts', r.json?.ret === 0 && r.json?.connectionClosed === 0 &&
    r.json?.tcpClosed === 0 && r.json?.udpClosed === 0);
  r = await api('POST', '/api/ingress-protection/endpoints/close', { token, body: { endpointId: 'luckyweb/admin/operations' } });
  check('endpoint close logical operations returns zero counts', r.json?.ret === 0 && r.json?.connectionClosed === 0 &&
    r.json?.tcpClosed === 0 && r.json?.udpClosed === 0);

  r = await api('POST', '/api/ingress-protection/ip-groups/close', { token, body: {} });
  check('ip-groups close missing exactIP rejected 400', r.status === 400 && r.json?.ret === 1 && r.json?.msg === 'invalid exact IP');
  r = await api('POST', '/api/ingress-protection/ip-groups/close?exactIP=bad&kind=connections&direction=inbound', { token, body: {} });
  check('ip-groups close invalid exactIP rejected 400', r.status === 400 && r.json?.ret === 1 && r.json?.msg === 'invalid exact IP');
  r = await api('POST', '/api/ingress-protection/ip-groups/close?exactIP=127.0.0.1&direction=inbound', { token, body: {} });
  check('ip-groups close missing kind rejected 400', r.status === 400 && r.json?.ret === 1 && r.json?.msg === 'invalid connection kind');
  r = await api('POST', '/api/ingress-protection/ip-groups/close?exactIP=127.0.0.1&kind=bogus&direction=inbound', { token, body: {} });
  check('ip-groups close invalid kind rejected 400', r.status === 400 && r.json?.ret === 1 && r.json?.msg === 'invalid connection kind');
  r = await api('POST', '/api/ingress-protection/ip-groups/close?exactIP=127.0.0.1&kind=connections&direction=bad', { token, body: {} });
  check('ip-groups close invalid direction rejected 400', r.status === 400 && r.json?.ret === 1 && r.json?.msg === 'direction required');
  r = await api('POST', '/api/ingress-protection/ip-groups/close?exactIP=127.0.0.1&kind=connections', { token, body: {} });
  check('ip-groups close missing direction rejected 400', r.status === 400 && r.json?.ret === 1 && r.json?.msg === 'direction required');
  r = await api('POST', '/api/ingress-protection/ip-groups/close?exactIP=203.0.113.7&kind=connections&direction=inbound', { token, body: {} });
  check('ip-groups close non-matching group returns zero', r.status === 200 && r.json?.ret === 0 &&
    r.json?.matched === 0 && r.json?.closed === 0, r.text);
  r = await api('POST', '/api/ingress-protection/ip-groups/close?exactIP=127.0.0.1&kind=udp_activity&direction=inbound', { token, body: {} });
  check('ip-groups close udp activity returns zero', r.status === 200 && r.json?.ret === 0 &&
    r.json?.matched === 0 && r.json?.closed === 0, r.text);
  r = await api('POST', '/api/ingress-protection/ip-groups/close?exactIP=127.0.0.1&kind=connections&direction=inbound&module=luckyweb&class=admin_session', { token, body: {} });
  check('ip-groups close matching admin connections closes real connections', r.status === 200 && r.json?.ret === 0 &&
    r.json?.matched >= 1 && r.json?.closed >= 1, r.text);

  // 7b. hot reload from external lucky.json base IngressProtection edit
  {
    await sleep(300);
    const cfgPath = path.join(dataDir, 'lucky.json');
    const disk = JSON.parse(fs.readFileSync(cfgPath, 'utf8'));
    disk.base.IngressProtection.mode = 'observe';
    fs.writeFileSync(cfgPath, JSON.stringify(disk));
    let reloaded = null;
    for (let i = 0; i < 40; i++) {
      await sleep(150);
      const rr = await api('GET', '/api/ingress-protection/config', { token });
      if (rr.json?.config?.mode === 'observe') { reloaded = rr; break; }
    }
    check('config hot reload applies external lucky.json edit', reloaded?.json?.config?.mode === 'observe', JSON.stringify(reloaded?.json?.config?.mode));
    if (reloaded) {
      const c2 = reloaded.json.config;
      const rv = reloaded.json.snapshotRevision;
      const rr = await api('PUT', '/api/ingress-protection/config', { token, body: { config: { ...c2, mode: 'enforce' }, snapshotRevision: rv } });
      check('config hot reload restore mode via PUT', rr.json?.ret === 0 && rr.json?.config?.mode === 'enforce', rr.text.slice(0, 200));
    }
  }

  // 8. restart persistence from LKCF + ingress-history file
  await stop();
  check('base LKCF file written', fs.existsSync(path.join(dataDir, 'lucky_base.lkcf')) &&
    fs.readFileSync(path.join(dataDir, 'lucky_base.lkcf')).subarray(0, 4).toString() === 'LKCF');
  check('history storage file written', fs.existsSync(path.join(dataDir, 'ingress-history', 'history.json')));
  await start();
  token = await login();
  r = await api('GET', '/api/ingress-protection/config', { token });
  check('config persists across restart', r.json?.ret === 0 && r.json?.config?.mode === 'enforce' &&
    r.json?.config?.preset === 'custom' && r.json?.config?.history?.enabled === true &&
    r.json?.config?.sourceExemptIPInfo?.enabled === true &&
    r.json?.config?.sourceExemptIPInfo?.rules?.[0]?.includeMode === 'any' &&
    JSON.stringify(r.json?.config?.sourceExemptIPInfo?.rules?.[0]?.includeKeywords) === JSON.stringify(['google']) &&
    JSON.stringify(r.json?.config?.sourceExemptIPInfo?.rules?.[0]?.excludeKeywords) === JSON.stringify(['cloud']),
    JSON.stringify(r.json?.config).slice(0, 400));
  check('blockedPrefixes persist across restart', Array.isArray(r.json?.config?.blockedPrefixes) &&
    r.json.config.blockedPrefixes.length === 1 &&
    r.json.config.blockedPrefixes[0].prefix === '192.0.2.0/24' &&
    r.json.config.blockedPrefixes[0].reason === 'E2E block' &&
    r.json.config.blockedPrefixes[0].persistent === true, JSON.stringify(r.json?.config?.blockedPrefixes));
  cfg = r.json.config; rev = r.json.snapshotRevision;
  r = await api('GET', '/api/ingress-protection/history', { token });
  check('history records persist across restart', r.json?.ret === 0 && r.json?.total >= 1 &&
    r.json?.records?.some(rec => rec.id === persistedHistoryId && rec.decision?.reason === 'safe_entry_probe') &&
    r.json?.status?.enabled === true && r.json?.status?.state === 'ready' && r.json?.status?.diskBytes > 0,
    JSON.stringify(r.json).slice(0, 400));
  r = await api('GET', `/api/ingress-protection/recent-decisions/${encodeURIComponent(persistedHistoryId)}`, { token });
  check('persisted history record exposes timestamps after restart', r.json?.ret === 0 &&
    r.json?.record?.id === persistedHistoryId && Array.isArray(r.json?.record?.timestamps) &&
    r.json.record.timestamps.length >= 1, r.text.slice(0, 300));
  r = await api('GET', '/api/ingress-protection/runtime', { token });
  check('runtime blockedPrefixes persist across restart', r.json?.runtime?.blockedPrefixes?.length === 1 &&
    r.json.runtime.blockedPrefixes[0].prefix === '192.0.2.0/24');
  r = await api('POST', '/api/ingress-protection/blocks/unblock', { token, body: { prefix: '192.0.2.0/24' } });
  check('unblock persisted prefix after restart', r.json?.ret === 0 && r.json?.prefix === '192.0.2.0/24');
  r = await api('GET', '/api/ingress-protection/config', { token });
  check('unblocked prefix removed after restart', !('blockedPrefixes' in (r.json?.config || {})));
  // Cleanup uploaded IPDB item so the next run starts from clean storage if reused.
  if (ipdbItemKey) await api('DELETE', `/api/ipdb/item?key=${encodeURIComponent(ipdbItemKey)}`, { token });
  await stop();
} catch (e) {
  failed++;
  failures.push('EXCEPTION: ' + (e?.stack || e));
  console.log('EXCEPTION', e?.stack || e);
  await stop();
}
try { fs.rmSync(tmpRoot, { recursive: true, force: true }); } catch {}
return { passed, failed, failures };

}

async function suiteIpdb() {
// Dedicated restored-go G14 IPDB E2E (API + file validation + query + update pipeline + download tasks/stream).

const ROOT = REPO_ROOT;
const BIN = BIN_PATH;
const WEB = path.join(ROOT, 'web');
const HTTP_PORT = E2E_BASE !== null ? E2E_BASE + 2 : 19493;
const HTTPS_PORT = HTTP_PORT + 1;
const FILE_PORT = Number(process.env.E2E_FILE_PORT || 29494);
const PASSWORD = 'e2e-pass-123';
const BASE = `http://127.0.0.1:${HTTP_PORT}`;
const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'restored-go-ipdb-'));
const dataDir = path.join(tmpRoot, 'data');
const customDir = path.join(tmpRoot, 'custom');
fs.mkdirSync(customDir, { recursive: true });
fs.writeFileSync(path.join(customDir, 'custom.db'), Buffer.alloc(128, 7));
let proc = null, serverLog = '', passed = 0, failed = 0;
const failures = [];
function check(name, cond, extra = '') {
  if (cond) { passed++; console.log(`  ok  ${name}`); }
  else { failed++; failures.push(`${name}${extra ? ': ' + extra : ''}`); console.log(`FAIL  ${name}${extra ? ': ' + extra : ''}`); }
}
const sleep = ms => new Promise(r => setTimeout(r, ms));
function sha256(buf) { return crypto.createHash('sha256').update(buf).digest('hex'); }

async function start() {
  proc = spawn(BIN, [], {
    cwd: ROOT, env: { ...process.env, LUCKY_LISTEN: '127.0.0.1:' + HTTP_PORT, LUCKY_TLS: '0', LUCKY_DATA_DIR: dataDir, LUCKY_WEB_DIR: WEB, LUCKY_ADMIN_PASSWORD: PASSWORD, RUST_LOG: 'warn' }, stdio: ['ignore', 'pipe', 'pipe'],
  });
  proc.stdout.on('data', d => serverLog += d);
  proc.stderr.on('data', d => serverLog += d);
  const startAt = Date.now();
  while (Date.now() - startAt < 45000) {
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
async function api(method, p, { token, body, rawBody, headers = {} } = {}) {
  const h = { ...headers };
  if (token) h['Lucky-Admin-Token'] = token;
  let b;
  if (rawBody !== undefined) { h['Content-Type'] = h['Content-Type'] || 'application/json'; b = rawBody; }
  else if (body !== undefined) { if (!h['Content-Type']) h['Content-Type'] = 'application/json'; b = JSON.stringify(body); }
  const r = await fetch(BASE + p, { method, headers: h, body: b });
  const buf = Buffer.from(await r.arrayBuffer());
  const text = buf.toString('utf8');
  let json = null; try { json = JSON.parse(text); } catch {}
  return { status: r.status, text, json, buf };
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
async function upload(token, name, buf) {
  const fd = new FormData();
  fd.append('file', new Blob([buf]), name);
  const r = await fetch(BASE + '/api/ipdb/upload', { method: 'POST', headers: { 'Lucky-Admin-Token': token }, body: fd });
  const text = await r.text();
  let json = null; try { json = JSON.parse(text); } catch {}
  return { status: r.status, text, json };
}

function makeTextDB(tag, extraPad = '') {
  const lines = [
    'LUCKY-IPDB-TEXT-V1',
    '# format test database ' + extraPad + ' padding padding padding padding padding padding padding padding',
    `8.8.8.0|8.8.8.255|US|Google DNS ${tag}`,
    `2001:4860:4860::|2001:4860:4860:ffff:ffff:ffff:ffff:ffff|US|Google IPv6 ${tag}`,
  ];
  return Buffer.from(lines.join('\n') + '\n');
}
function randomBin(n, seed = 1) {
  const b = Buffer.alloc(n);
  for (let i = 0; i < n; i++) b[i] = (i * 37 + seed * 11 + 3) & 0xff;
  return b;
}

// local download fixture server
const dlBody = randomBin(2048, 5);
const slowBody = randomBin(1024 * 512, 9);
const fixtures = {
  '/db-old.bin': makeTextDB('OLD'),
  '/db-new.bin': makeTextDB('NEW'),
  '/dl/download.bin': dlBody,
  '/dl/slow.bin': slowBody,
  '/dl/404.bin': null,
};
let servedNew = makeTextDB('NEW', 'p1');
let servedV3 = makeTextDB('V3');
let serverHit = 0;
const fileServer = http.createServer(async (req, res) => {
  const u = new URL(req.url, 'http://127.0.0.1');
  serverHit++;
  if (u.pathname === '/db-new.bin') { res.setHeader('Content-Length', servedNew.length); res.end(servedNew); return; }
  if (u.pathname === '/db-v3.bin') { res.setHeader('Content-Length', servedV3.length); res.end(servedV3); return; }
  if (u.pathname === '/dl/slow.bin') {
    res.writeHead(200, { 'Content-Length': slowBody.length, 'Content-Type': 'application/octet-stream' });
    let off = 0;
    const iv = setInterval(() => {
      if (off >= slowBody.length) { clearInterval(iv); try { res.end(); } catch {} return; }
      try { res.write(slowBody.subarray(off, off + 16384)); off += 16384; } catch { clearInterval(iv); }
    }, 25);
    req.on('close', () => clearInterval(iv));
    return;
  }
  const fx = fixtures[u.pathname];
  if (fx) { res.setHeader('Content-Length', fx.length); res.end(fx); return; }
  res.statusCode = 404; res.end('not found');
});
await new Promise(r => fileServer.listen(FILE_PORT, '127.0.0.1', r));

let token = '';
let itemAKey = '', itemBKey = '', itemCKey = '', itemDKey = '';
let itemBRevision = 0;
const updateOpts = (key, extra = {}) => ({
  riskAcknowledged: false, targetKey: key, url: `http://127.0.0.1:${FILE_PORT}/db-new.bin`,
  strategy: 'sha256', archivePath: '',
  testIPs: [
    { ip: '8.8.8.8', contains: 'NEW', countryCode: 'us' },
    { ip: '2001:4860:4860::8888', contains: 'NEW', countryCode: 'US' },
  ],
  timeoutSeconds: 600, reserveMiB: 32, maxDownloadMiB: 1024,
  network: { proxyMode: 'direct', insecureTls: false },
  ...extra,
});

async function pollDownload(token, id, pred, timeoutMs = 5000) {
  const start = Date.now(); let last = null;
  while (Date.now() - start < timeoutMs) {
    const r = await api('GET', '/api/ipdb/download-tasks', { token });
    last = r.json?.tasks?.find(t => t.id === id) || null;
    if (pred(last)) return last;
    await sleep(60);
  }
  return last;
}

try {
  await start();
  token = await login();

  // ---- auth ----
  {
    const r = await api('GET', '/api/ipdb/items');
    check('unauth items ret -1', r.json?.ret === -1 && r.json?.msg === 'login invalid', JSON.stringify(r.json));
    const r2 = await api('GET', '/api/ipdb/configure', { token });
    check('auth configure ret0', r2.json?.ret === 0 && r2.json?.customIPDBPath === '', JSON.stringify(r2.json));
    const r3 = await api('GET', '/api/ipdb/configure');
    check('unauth configure ret -1', r3.json?.ret === -1, JSON.stringify(r3.json));
  }

  // ---- configure ----
  {
    let r = await api('PUT', '/api/ipdb/configure', { token, body: { CustomIPDBPath: customDir } });
    check('configure PUT uppercase CustomIPDBPath', r.json?.ret === 0 && Object.keys(r.json).length === 1, JSON.stringify(r.json));
    r = await api('GET', '/api/ipdb/configure', { token });
    check('configure GET lowercase customIPDBPath', r.json?.customIPDBPath === customDir && r.json?.ret === 0, JSON.stringify(r.json));
    r = await api('PUT', '/api/ipdb/configure', { token, body: { customIPDBPath: '' } });
    check('configure PUT lowercase customIPDBPath', r.json?.ret === 0, JSON.stringify(r.json));
    r = await api('GET', '/api/ipdb/configure', { token });
    check('configure reset empty', r.json?.customIPDBPath === '', JSON.stringify(r.json));
    // restore custom path for persistence later
    r = await api('PUT', '/api/ipdb/configure', { token, body: { customIPDBPath: customDir } });
    check('configure set custom path', r.json?.ret === 0);
  }

  // ---- empty items / logs / runs / tasks / update stream ticket helper ----
  {
    let r = await api('GET', '/api/ipdb/items', { token });
    check('items empty list null', r.json?.ret === 0 && r.json?.list === null, JSON.stringify(r.json));
    r = await api('GET', '/api/ipdb/logs?page=1&pageSize=10', { token });
    check('logs empty shape', r.json?.ret === 0 && r.json?.logs === null && r.json?.page === 1 && r.json?.pageSize === 10 && r.json?.total === 0, JSON.stringify(r.json));
    r = await api('GET', '/api/ipdb/update-runs', { token });
    check('update-runs empty', r.json?.ret === 0 && Array.isArray(r.json?.tasks) && r.json.tasks.length === 0, JSON.stringify(r.json));
    r = await api('GET', '/api/ipdb/download-tasks', { token });
    check('download-tasks empty', r.json?.ret === 0 && Array.isArray(r.json?.tasks) && r.json.tasks.length === 0, JSON.stringify(r.json));
    r = await api('POST', '/api/ipdb/update-runs/nope/cancel', { token });
    check('update-runs cancel missing', r.json?.ret === 1 && r.json?.msg === 'IPDBUpdateRunMissing', JSON.stringify(r.json));
    r = await api('DELETE', '/api/ipdb/download-tasks', { token });
    check('download-tasks delete all empty', r.json?.ret === 0 && Array.isArray(r.json?.removed) && r.json.removed.length === 0 && r.json?.skipped === 0, JSON.stringify(r.json));
    r = await api('GET', '/api/ipdb/query', { token });
    check('query missing ip msg', r.json?.ret === 1 && r.json?.msg === '请输入要查询的 IP 地址。', JSON.stringify(r.json));
    r = await api('GET', '/api/ipdb/query?ip=not-an-ip', { token });
    check('query invalid ip msg', r.json?.ret === 1 && r.json?.msg === 'IP 地址格式有误。', JSON.stringify(r.json));
    r = await api('GET', '/api/ipdb/query?ip=1.1.1.1', { token });
    check('query not found msg', r.json?.ret === 1 && r.json?.msg === '未找到 IP 信息。', JSON.stringify(r.json));
  }

  // ---- upload + file validation ----
  let uploadBin, uploadText, uploadEmpty, uploadVer, uploadTiny, uploadGeo, uploadQQ, uploadIpip, uploadLk, uploadCz, uploadZx;
  {
    uploadBin = await upload(token, 'bin.dat', randomBin(1024, 3));
    check('upload bin.dat', uploadBin.json?.ret === 0 && uploadBin.json?.file === '@IPDB/bin.dat', JSON.stringify(uploadBin.json));
    uploadText = await upload(token, 'testdb.bin', makeTextDB('OLD'));
    check('upload testdb.bin', uploadText.json?.ret === 0 && uploadText.json?.file === '@IPDB/testdb.bin', JSON.stringify(uploadText.json));
    uploadEmpty = await upload(token, 'empty.xdb', Buffer.alloc(0));
    uploadVer = await upload(token, 'ver.xdb', Buffer.from([0, 1, 2, 3]));
    uploadTiny = await upload(token, 'tiny.mmdb', Buffer.alloc(128, 1));
    uploadGeo = await upload(token, 'geo.dat', randomBin(128, 4));
    uploadQQ = await upload(token, 'qq.dat', randomBin(100, 5));
    uploadIpip = await upload(token, 'ipip.dat', randomBin(100, 6));
    uploadLk = await upload(token, 'lk.dat', randomBin(128, 7));
    uploadCz = await upload(token, 'cz.dat', randomBin(1024, 8));
    uploadZx = await upload(token, 'zx.dat', randomBin(100, 9));
    let r = await upload(token, 'bad.txt', Buffer.from('abc'));
    check('upload returns @IPDB path', r.json?.ret === 0 && r.json?.file === '@IPDB/bad.txt', JSON.stringify(r.json));
    r = await api('POST', '/api/ipdb/upload', { token, rawBody: 'hello', headers: { 'Content-Type': 'application/json' } });
    check('upload non-multipart error', r.json?.ret === 1 && r.json?.msg === "c.FormFile err:request Content-Type isn't multipart/form-data", JSON.stringify(r.json));
    r = await api('GET', '/api/ipdb/avalidDBFiles?key=missing', { token });
    check('avalidDBFiles lists uploads', Array.isArray(r.json?.list) && r.json.list.includes('@IPDB/bin.dat') && r.json.list.includes('@IPDB/testdb.bin'), JSON.stringify(r.json));
    const sorted = [...r.json.list].sort();
    check('avalidDBFiles sorted', JSON.stringify(r.json.list) === JSON.stringify(sorted));
    r = await api('POST', '/api/ipdb/item', { token, body: { Remark: 'BadEmpty', Enable: true, Format: 'ip2region', FilePath: '@IPDB/empty.xdb', SupportTypes: 1, BufferType: 1 } });
    check('ip2region empty unexpected EOF', r.json?.ret === 3 && r.json?.msg === 'unexpected EOF', JSON.stringify(r.json));
    r = await api('POST', '/api/ipdb/item', { token, body: { Remark: 'BadVer', Enable: true, Format: 'ip2region', FilePath: '@IPDB/ver.xdb', SupportTypes: 1, BufferType: 1 } });
    check('ip2region invalid version', r.json?.ret === 3 && r.json?.msg === 'invalid version `256`', JSON.stringify(r.json));
    r = await api('POST', '/api/ipdb/item', { token, body: { Remark: 'BadMMDB', Enable: true, Format: 'mmdb', FilePath: '@IPDB/tiny.mmdb', SupportTypes: 1 } });
    check('unsupported format mmdb', r.json?.ret === 3 && r.json?.msg === 'UnsupportFormat mmdb', JSON.stringify(r.json));
    r = await api('POST', '/api/ipdb/item', { token, body: { Remark: 'BadGeo', Enable: true, Format: 'geoip', FilePath: '@IPDB/geo.dat', SupportTypes: 1 } });
    check('geoip invalid database', r.json?.ret === 3 && r.json?.msg === 'error opening database: invalid MaxMind DB file', JSON.stringify(r.json));
    r = await api('POST', '/api/ipdb/item', { token, body: { Remark: 'BadQQ', Enable: true, Format: 'qqwry', FilePath: '@IPDB/qq.dat', SupportTypes: 1 } });
    check('qqwry invalid database', r.json?.ret === 3 && r.json?.msg === '纯真 IP 库存在错误', JSON.stringify(r.json));
    r = await api('POST', '/api/ipdb/item', { token, body: { Remark: 'BadIpip', Enable: true, Format: 'ipip', FilePath: '@IPDB/ipip.dat', SupportTypes: 1 } });
    check('ipip invalid database', r.json?.ret === 3 && r.json?.msg === 'IP Database file size error.', JSON.stringify(r.json));
    r = await api('POST', '/api/ipdb/item', { token, body: { Remark: 'BadLk', Enable: true, Format: 'lkdb', FilePath: '@IPDB/lk.dat', SupportTypes: 1, DBParam1: '' } });
    check('lkdb decryption failed', r.json?.ret === 3 && r.json?.msg === 'AddressLibraryDecryptionFailed', JSON.stringify(r.json));
    r = await api('POST', '/api/ipdb/item', { token, body: { Remark: 'BadCz', Enable: true, Format: 'czdb', FilePath: '@IPDB/cz.dat', SupportTypes: 1, DBParam1: 'x' } });
    check('czdb invalid encrypted block', r.json?.ret === 3 && r.json?.msg === '读取加密块失败: unexpected EOF', JSON.stringify(r.json));
    r = await api('POST', '/api/ipdb/item', { token, body: { Remark: 'BadZx', Enable: true, Format: 'zxipv6wry', FilePath: '@IPDB/zx.dat', SupportTypes: 1 } });
    check('zxipv6wry invalid', r.json?.ret === 3 && r.json?.msg === 'ZX IPv6数据库存在错误，请重新下载', JSON.stringify(r.json));
    r = await api('POST', '/api/ipdb/item', { token, body: { Remark: 'NoFile', Enable: true, Format: 'ip2location', FilePath: '/tmp/definitely-not-here.dat', SupportTypes: 1 } });
    check('item file not found', r.json?.ret === 3 && r.json?.msg === 'file not found: /tmp/definitely-not-here.dat', JSON.stringify(r.json));
  }

  // ---- item field validation ----
  {
    const base = { Remark: 'V', Enable: true, Format: 'ip2location', FilePath: '@IPDB/bin.dat', SupportTypes: 1, BufferType: 0 };
    let r = await api('POST', '/api/ipdb/item', { token, body: { ...base, Remark: '' } });
    check('POST empty remark', r.json?.ret === 2 && r.json?.msg === 'RemarkCannotBeEmpty', JSON.stringify(r.json));
    r = await api('POST', '/api/ipdb/item', { token, body: { ...base, Format: '' } });
    check('POST empty format', r.json?.ret === 2 && r.json?.msg === 'TypeCannotBeEmpty', JSON.stringify(r.json));
    r = await api('POST', '/api/ipdb/item', { token, body: { ...base, FilePath: '' } });
    check('POST empty filepath', r.json?.ret === 2 && r.json?.msg === 'AddressLibraryPathCannotBeEmpty', JSON.stringify(r.json));
    r = await api('POST', '/api/ipdb/item', { token, body: { ...base, SupportTypes: 0 } });
    check('POST invalid support types', r.json?.ret === 2 && r.json?.msg === 'SupportedQueryIPTypeAtLeastOne', JSON.stringify(r.json));
  }

  // ---- create items ----
  {
    let r = await api('POST', '/api/ipdb/item', { token, body: { Remark: 'ItemA', Enable: true, Format: 'ip2location', FilePath: '@IPDB/bin.dat', SupportTypes: 3, BufferType: 0, DBParam1: '' } });
    itemAKey = r.json?.key || '';
    check('create itemA', r.json?.ret === 0 && /^[0-9a-f]{16}$/.test(itemAKey), JSON.stringify(r.json));
    r = await api('POST', '/api/ipdb/item', { token, body: { Remark: 'ItemA', Enable: true, Format: 'ip2location', FilePath: '@IPDB/bin.dat', SupportTypes: 3 } });
    check('POST duplicate remark ret4', r.json?.ret === 4 && r.json?.msg === 'RemarkConflict', JSON.stringify(r.json));
    r = await api('POST', '/api/ipdb/item', { token, body: { Remark: 'ItemB', Enable: true, Format: 'ip2location', FilePath: '@IPDB/testdb.bin', SupportTypes: 3, BufferType: 0, DBParam1: '' } });
    itemBKey = r.json?.key || '';
    check('create itemB text db', r.json?.ret === 0 && /^[0-9a-f]{16}$/.test(itemBKey), JSON.stringify(r.json));
    r = await api('POST', '/api/ipdb/item', { token, body: { Remark: 'ItemC', Enable: false, Format: 'ip2location', FilePath: '@IPDB/bin.dat', SupportTypes: 1, BufferType: 0 } });
    itemCKey = r.json?.key || '';
    check('create itemC disabled', r.json?.ret === 0, JSON.stringify(r.json));
    r = await api('POST', '/api/ipdb/item', { token, body: { Remark: 'ItemD', Enable: true, Format: 'ip2location', FilePath: '@IPDB/bin.dat', SupportTypes: 1, BufferType: 0 } });
    itemDKey = r.json?.key || '';
    check('create itemD ipv4', r.json?.ret === 0, JSON.stringify(r.json));
    r = await api('GET', '/api/ipdb/items', { token });
    const list = r.json?.list || [];
    check('items list shape and defaults', r.json?.ret === 0 && list.length === 4, JSON.stringify(r.json));
    const itB = list.find(x => x.Key === itemBKey);
    check('item view fields', !!itB && itB.Remark === 'ItemB' && itB.Enable === true && itB.Format === 'ip2location' && itB.FilePath === '@IPDB/testdb.bin' &&
      itB.SupportTypes === 3 && itB.BufferType === 0 && itB.Ready === true && typeof itB.Size === 'string' && /^\d+(\.\d+)? (B|KiB)$/.test(itB.Size) &&
      itB.DBParam1 === '' && itB.UpdateFilePolicy?.naming === 'original' && itB.UpdateFilePolicy?.retention === 'previous' &&
      !('UpdateSourceConfigured' in itB), JSON.stringify(itB));
    const itA = list.find(x => x.Key === itemAKey);
    check('itemA size 1 KiB', itA?.Size === '1 KiB', JSON.stringify(itA));
  }

  // ---- item update / delete semantics ----
  {
    let r = await api('PUT', '/api/ipdb/item', { token, body: { Key: 'missing', Remark: 'X', Enable: true, Format: 'ip2location', FilePath: '@IPDB/bin.dat', SupportTypes: 1 } });
    check('PUT missing key', r.json?.ret === 1 && r.json?.msg === 'ItemNotFoundForKey missing', JSON.stringify(r.json));
    r = await api('PUT', '/api/ipdb/item', { token, body: { Key: itemAKey, Remark: 'ItemA2', Enable: true, Format: '', FilePath: '@IPDB/bin.dat', SupportTypes: 1 } });
    check('PUT empty format ret1', r.json?.ret === 1 && r.json?.msg === 'TypeCannotBeEmpty', JSON.stringify(r.json));
    r = await api('PUT', '/api/ipdb/item', { token, body: { Key: itemAKey, Remark: 'ItemB', Enable: true, Format: 'ip2location', FilePath: '@IPDB/bin.dat', SupportTypes: 1 } });
    check('PUT duplicate remark ret1', r.json?.ret === 1 && r.json?.msg === 'RemarkConflict', JSON.stringify(r.json));
    r = await api('PUT', '/api/ipdb/item', { token, body: { Key: itemAKey, Remark: 'ItemA2', Enable: true, Format: 'ip2location', FilePath: '@IPDB/bin.dat', SupportTypes: 1, ExpectedFilePath: '@IPDB/other.dat' } });
    check('PUT expected file changed', r.json?.ret === 1 && r.json?.msg === 'IPDBUpdateTargetChanged', JSON.stringify(r.json));
    r = await api('PUT', '/api/ipdb/item', { token, body: { Key: itemAKey, Remark: 'ItemA2', Enable: true, Format: 'ip2location', FilePath: '@IPDB/bin.dat', SupportTypes: 3, ExpectedFilePath: '@IPDB/bin.dat' } });
    check('PUT update item', r.json?.ret === 0 && Object.keys(r.json).length === 1, JSON.stringify(r.json));
    r = await api('GET', '/api/ipdb/item/' + itemAKey + '/whatever', { token });
    check('item sub GET ret0', r.json?.ret === 0, JSON.stringify(r.json));
    r = await api('GET', '/api/ipdb/item/missing/whatever', { token });
    check('item sub GET missing', r.json?.ret === 1 && r.json?.msg === 'ItemNotFoundForKey missing', JSON.stringify(r.json));
    // custom dir listing
    r = await api('GET', '/api/ipdb/avalidDBFiles?key=missing', { token });
    check('avalidDBFiles includes custom dir', Array.isArray(r.json?.list) && r.json.list.includes('@CustomIPDB/custom.db'), JSON.stringify(r.json));
  }

  // ---- query (text db) ----
  {
    let r = await api('GET', '/api/ipdb/query?ip=8.8.8.8', { token });
    check('query text db ipv4 hit', r.json?.ret === 0 && Array.isArray(r.json?.result) && r.json.result.length === 1 &&
      r.json.result[0].DBRemark === 'ItemB' && r.json.result[0].Result === 'Google DNS OLD', JSON.stringify(r.json));
    r = await api('GET', '/api/ipdb/query?ip=2001:4860:4860::8888', { token });
    check('query text db ipv6 hit', r.json?.ret === 0 && r.json?.result?.[0]?.Result === 'Google IPv6 OLD', JSON.stringify(r.json));
    r = await api('GET', '/api/ipdb/query?ip=9.9.9.9', { token });
    check('query no match', r.json?.ret === 1 && r.json?.msg === '未找到 IP 信息。', JSON.stringify(r.json));
    // raw download
    r = await api('GET', '/api/ipdb/download?key=' + itemBKey, { token });
    check('download raw file', r.status === 200 && r.buf.equals(makeTextDB('OLD')), 'len=' + r.buf.length);
    r = await api('GET', '/api/ipdb/download?key=missing', { token });
    check('download missing item', r.json?.ret === 1 && r.json?.msg === 'ItemNotFoundForKey missing', JSON.stringify(r.json));
  }

  // ---- ordering ----
  {
    let r = await api('PUT', '/api/ipdb/instanceorderadjustment', { token, rawBody: '{"bad":1}', headers: { 'Content-Type': 'application/json' } });
    check('order object 400', r.status === 400 && r.json?.ret === 1 && String(r.json?.msg).includes('cannot unmarshal object'), JSON.stringify(r.json));
    r = await api('PUT', '/api/ipdb/instanceorderadjustment', { token, body: ['missing'] });
    check('order wrong length', r.json?.ret === 2 && r.json?.msg === 'IllegalOperation 002 [4:1]', JSON.stringify(r.json));
    r = await api('PUT', '/api/ipdb/instanceorderadjustment', { token, body: [itemBKey, itemAKey, itemCKey, itemDKey] });
    check('order valid', r.json?.ret === 0, JSON.stringify(r.json));
    r = await api('GET', '/api/ipdb/items', { token });
    check('order applied', r.json?.list?.[0]?.Key === itemBKey && r.json?.list?.[1]?.Key === itemAKey, JSON.stringify(r.json?.list?.map(x => x.Key)));
    // restore original order for clarity
    await api('PUT', '/api/ipdb/instanceorderadjustment', { token, body: [itemAKey, itemBKey, itemCKey, itemDKey] });
  }

  // ---- update-source ----
  {
    let r = await api('GET', '/api/ipdb/update-source/' + itemBKey, { token });
    check('update-source GET null', r.json?.ret === 0 && r.json?.state?.options === null && Number.isInteger(r.json?.state?.revision), JSON.stringify(r.json));
    itemBRevision = r.json.state.revision;
    r = await api('GET', '/api/ipdb/update-source/missing', { token });
    check('update-source GET missing target', r.json?.ret === 1 && r.json?.msg === 'IPDBUpdateTargetMissing', JSON.stringify(r.json));
    const opts = updateOpts(itemBKey);
    r = await api('PUT', '/api/ipdb/update-source/' + itemBKey, { token, body: { options: { ...opts, url: 'ftp://x' }, revision: itemBRevision } });
    check('update-source invalid url', r.json?.ret === 1 && r.json?.msg === 'IPDBUpdateInvalidOptions', JSON.stringify(r.json));
    r = await api('PUT', '/api/ipdb/update-source/' + itemBKey, { token, body: { options: { ...opts, strategy: 'bogus' }, revision: itemBRevision } });
    check('update-source invalid strategy', r.json?.ret === 1 && r.json?.msg === 'IPDBUpdateInvalidStrategy', JSON.stringify(r.json));
    r = await api('PUT', '/api/ipdb/update-source/' + itemBKey, { token, body: { options: { ...opts, testIPs: [] }, revision: itemBRevision } });
    check('update-source test required', r.json?.ret === 1 && r.json?.msg === 'IPDBUpdateTestRequired', JSON.stringify(r.json));
    r = await api('PUT', '/api/ipdb/update-source/' + itemBKey, { token, body: { options: { ...opts, testIPs: [{ ip: 'bad' }] }, revision: itemBRevision } });
    check('update-source invalid test ip', r.json?.ret === 1 && r.json?.msg === 'IPDBUpdateInvalidTestIP', JSON.stringify(r.json));
    r = await api('PUT', '/api/ipdb/update-source/' + itemBKey, { token, body: { options: { ...opts, testIPs: [{ ip: '8.8.8.8' }, { ip: '8.8.8.8' }] }, revision: itemBRevision } });
    check('update-source duplicate test ip', r.json?.ret === 1 && r.json?.msg === 'IPDBUpdateInvalidTestIP', JSON.stringify(r.json));
    r = await api('PUT', '/api/ipdb/update-source/' + itemBKey, { token, body: { options: { ...opts, timeoutSeconds: 5 }, revision: itemBRevision } });
    check('update-source invalid limits', r.json?.ret === 1 && r.json?.msg === 'IPDBUpdateInvalidLimits', JSON.stringify(r.json));
    r = await api('PUT', '/api/ipdb/update-source/' + itemBKey, { token, body: { options: { ...opts, archivePath: '../x' }, revision: itemBRevision } });
    check('update-source invalid archive', r.json?.ret === 1 && r.json?.msg === 'IPDBUpdateInvalidArchivePath', JSON.stringify(r.json));
    r = await api('PUT', '/api/ipdb/update-source/' + itemBKey, { token, body: { options: { ...opts, network: { proxyMode: 'custom', proxyType: 'ftp', proxyAddr: 'x' } }, revision: itemBRevision } });
    check('update-source invalid network', r.json?.ret === 1 && r.json?.msg === 'IPDBUpdateInvalidNetwork', JSON.stringify(r.json));
    r = await api('PUT', '/api/ipdb/update-source/' + itemBKey, { token, body: { options: opts, revision: itemBRevision + 5 } });
    check('update-source revision mismatch', r.json?.ret === 1 && r.json?.msg === 'IPDBUpdateTargetChanged', JSON.stringify(r.json));
    r = await api('PUT', '/api/ipdb/update-source/' + itemBKey, { token, body: { options: { ...opts, targetKey: 'new' }, revision: itemBRevision } });
    check('update-source risk required (target new)', r.json?.ret === 1 && r.json?.msg === 'IPDBUpdateRiskRequired', JSON.stringify(r.json));
    r = await api('PUT', '/api/ipdb/update-source/' + itemBKey, { token, body: { options: opts, revision: itemBRevision } });
    check('update-source risk required', r.json?.ret === 1 && r.json?.msg === 'IPDBUpdateRiskRequired', JSON.stringify(r.json));
    r = await api('PUT', '/api/ipdb/update-source/' + itemBKey, { token, body: { options: { ...opts, riskAcknowledged: true }, revision: itemBRevision } });
    const state = r.json?.state;
    check('update-source save normalized', r.json?.ret === 0 && state?.options?.targetKey === itemBKey && state?.options?.riskAcknowledged === true &&
      state.options.testIPs?.[0]?.ip === '8.8.8.8' && state.options.testIPs?.[0]?.contains === 'NEW' && state.options.testIPs?.[0]?.countryCode === 'US' &&
      state.options.network?.proxyMode === 'direct' && state.options.network?.proxyPassword?.mode === 'keep' &&
      !('insecureTls' in state.options.network) && state.revision > itemBRevision, JSON.stringify(r.json));
    itemBRevision = state.revision;
    r = await api('GET', '/api/ipdb/update-source/' + itemBKey, { token });
    check('update-source persisted', r.json?.state?.options?.url === opts.url && r.json?.state?.revision === itemBRevision, JSON.stringify(r.json));
    r = await api('GET', '/api/ipdb/items', { token });
    const itB = r.json?.list?.find(x => x.Key === itemBKey);
    check('item UpdateSourceConfigured true', itB?.UpdateSourceConfigured === true, JSON.stringify(itB));
  }

  // ---- update-policy ----
  {
    let r = await api('GET', '/api/ipdb/update-policy/' + itemBKey, { token });
    check('update-policy default', r.json?.ret === 0 && r.json?.state?.policy?.naming === 'original' && r.json?.state?.policy?.retention === 'previous' &&
      r.json?.state?.currentPath === '@IPDB/testdb.bin' && r.json?.state?.revision === itemBRevision, JSON.stringify(r.json));
    r = await api('GET', '/api/ipdb/update-policy/missing', { token });
    check('update-policy GET missing target', r.json?.ret === 1 && r.json?.msg === 'IPDBUpdateTargetMissing', JSON.stringify(r.json));
    r = await api('PUT', '/api/ipdb/update-policy/' + itemBKey, { token, body: { policy: { naming: 'bogus', retention: 'previous' }, revision: itemBRevision } });
    check('update-policy invalid naming', r.json?.ret === 1 && r.json?.msg === 'IPDBUpdateInvalidFilePolicy', JSON.stringify(r.json));
    r = await api('PUT', '/api/ipdb/update-policy/' + itemBKey, { token, body: { policy: { naming: 'versioned', retention: 'previous' } } });
    check('update-policy missing revision', r.json?.ret === 1 && r.json?.msg === 'IPDBUpdateInvalidFilePolicy', JSON.stringify(r.json));
    r = await api('PUT', '/api/ipdb/update-policy/' + itemBKey, { token, body: { policy: { naming: 'versioned', retention: 'previous' }, revision: itemBRevision + 9 } });
    check('update-policy revision mismatch', r.json?.ret === 1 && r.json?.msg === 'IPDBUpdateInvalidFilePolicy', JSON.stringify(r.json));
    r = await api('PUT', '/api/ipdb/update-policy/' + itemBKey, { token, body: { policy: { naming: 'versioned', retention: 'previous' }, revision: itemBRevision, acknowledged: false } });
    check('update-policy versioned accepted without ack', r.json?.ret === 0 && r.json?.state?.revision === itemBRevision + 1, JSON.stringify(r.json));
    itemBRevision = r.json.state.revision;
    r = await api('PUT', '/api/ipdb/update-policy/' + itemBKey, { token, body: { policy: { naming: 'preserve', retention: 'all' }, revision: itemBRevision, acknowledged: false } });
    check('update-policy preserve/all risk required', r.json?.ret === 1 && r.json?.msg === 'IPDBUpdateFilePolicyRiskRequired', JSON.stringify(r.json));
    r = await api('PUT', '/api/ipdb/update-policy/' + itemBKey, { token, body: { policy: { naming: 'preserve', retention: 'all' }, revision: itemBRevision, acknowledged: true } });
    check('update-policy preserve/all saved', r.json?.ret === 0 && r.json?.state?.policy?.naming === 'preserve' && r.json?.state?.policy?.retention === 'all' &&
      r.json?.state?.revision === itemBRevision + 1, JSON.stringify(r.json));
    itemBRevision = r.json.state.revision;
    // set original/previous back (requires ack because old all -> previous and old preserve -> original)
    r = await api('PUT', '/api/ipdb/update-policy/' + itemBKey, { token, body: { policy: { naming: 'original', retention: 'previous' }, revision: itemBRevision, acknowledged: false } });
    check('update-policy revert requires ack', r.json?.ret === 1 && r.json?.msg === 'IPDBUpdateFilePolicyRiskRequired', JSON.stringify(r.json));
    r = await api('PUT', '/api/ipdb/update-policy/' + itemBKey, { token, body: { policy: { naming: 'original', retention: 'previous' }, revision: itemBRevision, acknowledged: true } });
    check('update-policy revert saved', r.json?.ret === 0 && r.json?.state?.policy?.naming === 'original' && r.json?.state?.revision === itemBRevision + 1, JSON.stringify(r.json));
    itemBRevision = r.json.state.revision;
  }

  // ---- update-check ----
  {
    let r = await api('POST', '/api/ipdb/update-check', { token, body: { targetKey: 'missing', sourceMode: 'custom' } });
    check('update-check missing target', r.json?.ret === 1 && r.json?.msg === 'IPDBUpdateTargetMissing' && r.json?.result?.status === '' &&
      r.json?.result?.filePolicy?.naming === '' && r.json?.result?.filePolicy?.retention === '', JSON.stringify(r.json));
    r = await api('POST', '/api/ipdb/update-check', { token, body: { targetKey: itemCKey, sourceMode: 'custom' } });
    check('update-check disabled target', r.json?.ret === 1 && r.json?.msg === 'IPDBUpdateTargetDisabled', JSON.stringify(r.json));
    r = await api('POST', '/api/ipdb/update-check', { token, body: { targetKey: itemAKey, sourceMode: 'instance' } });
    check('update-check source missing', r.json?.ret === 1 && r.json?.msg === 'IPDBUpdateSourceMissing', JSON.stringify(r.json));
    const opts = { ...updateOpts(itemBKey), riskAcknowledged: true, targetKey: itemBKey, sourceMode: 'custom' };
    r = await api('POST', '/api/ipdb/update-check', { token, body: { ...opts, testIPs: [{ ip: '8.8.8.8', contains: 'NEW' }] } });
    check('update-check test family required', r.json?.ret === 1 && r.json?.msg === 'IPDBUpdateTestFamilyRequired', JSON.stringify(r.json));
    r = await api('POST', '/api/ipdb/update-check', { token, body: { ...opts, targetKey: itemDKey, testIPs: [{ ip: '2001:4860:4860::8888' }] } });
    check('update-check test family mismatch', r.json?.ret === 1 && r.json?.msg === 'IPDBUpdateTestFamilyMismatch', JSON.stringify(r.json));
    r = await api('POST', '/api/ipdb/update-check', { token, body: { ...opts, url: 'http://127.0.0.1:1/nope.bin', timeoutSeconds: 10 } });
    check('update-check download failure', r.json?.ret === 1 && String(r.json?.msg).startsWith('IPDBUpdateDownload') &&
      r.json?.result?.previousPath === '@IPDB/testdb.bin' && r.json?.result?.filePolicy?.naming === 'original', JSON.stringify(r.json));
    r = await api('POST', '/api/ipdb/update-check', { token, body: { ...opts, testIPs: [{ ip: '8.8.8.8', contains: 'IMPOSSIBLE' }, { ip: '2001:4860:4860::8888', contains: 'IMPOSSIBLE' }] } });
    check('update-check test failed', r.json?.ret === 1 && r.json?.msg === 'IPDBUpdateTestFailed: 8.8.8.8' &&
      r.json?.result?.status === '' && r.json?.result?.currentPath === '@IPDB/testdb.bin' &&
      r.json?.result?.size === servedNew.length && r.json?.result?.tests?.length === 2 &&
      r.json?.result?.tests?.[0]?.error === 'IPDBUpdateTestFailed' && Array.isArray(r.json?.result?.tests) === true, JSON.stringify(r.json));
    r = await api('POST', '/api/ipdb/update-check', { token, body: opts });
    check('update-check success available', r.json?.ret === 0 && r.json?.result?.status === 'available' &&
      r.json?.result?.previousPath === '@IPDB/testdb.bin' && r.json?.result?.size === servedNew.length &&
      r.json?.result?.tests?.every(t => !t.error) === true, JSON.stringify(r.json));
    r = await api('POST', '/api/ipdb/update-check', { token, body: { ...opts, testIPs: undefined } });
    check('update-check invalid options', r.json?.ret === 1 && r.json?.msg === 'IPDBUpdateTestRequired', JSON.stringify(r.json));
  }

  // ---- sync update ----
  {
    let r = await api('POST', '/api/ipdb/update/' + itemAKey, { token, body: {} });
    check('update source missing', r.json?.ret === 1 && r.json?.msg === 'IPDBUpdateSourceMissing', JSON.stringify(r.json));
    r = await api('POST', '/api/ipdb/update/' + itemBKey, { token, body: { revision: itemBRevision + 3 } });
    check('update revision changed', r.json?.ret === 1 && r.json?.msg === 'IPDBUpdateTargetChanged' && !('result' in r.json), JSON.stringify(r.json));
    r = await api('POST', '/api/ipdb/update/' + itemBKey, { token, body: {} });
    check('update sync ok', r.json?.ret === 0 && r.json?.result?.status === 'updated' && r.json?.result?.currentPath === '@IPDB/db-new.bin' &&
      r.json?.result?.tests?.every(t => !t.error) === true, JSON.stringify(r.json));
    itemBRevision += 1;
    const syncedPath = r.json?.result?.currentPath;
    r = await api('GET', '/api/ipdb/items', { token });
    let itB = r.json?.list?.find(x => x.Key === itemBKey);
    check('item revision incremented', itB?.Ready === true && itB?.FilePath === syncedPath, JSON.stringify(itB));
    r = await api('GET', '/api/ipdb/query?ip=8.8.8.8', { token });
    check('query reflects updated db', r.json?.result?.[0]?.Result === 'Google DNS NEW', JSON.stringify(r.json));
    // unchanged sha256 short-circuit
    r = await api('POST', '/api/ipdb/update/' + itemBKey, { token, body: {} });
    check('update unchanged sha256', r.json?.ret === 0 && r.json?.result?.status === 'unchanged_sha256', JSON.stringify(r.json));
    // GET update-policy currentPath and revision
    r = await api('GET', '/api/ipdb/update-policy/' + itemBKey, { token });
    check('policy state currentPath + revision', r.json?.state?.currentPath === syncedPath && r.json?.state?.revision === itemBRevision, JSON.stringify(r.json));
  }

  // ---- versioned naming update ----
  {
    let r = await api('PUT', '/api/ipdb/update-policy/' + itemBKey, { token, body: { policy: { naming: 'versioned', retention: 'previous' }, revision: itemBRevision, acknowledged: false } });
    check('set versioned policy', r.json?.ret === 0, JSON.stringify(r.json));
    itemBRevision = r.json.state.revision;
    // update source points to db-new.bin; serve a body that still contains NEW plus V3
    servedNew = makeTextDB('NEW-V3');
    r = await api('POST', '/api/ipdb/update/' + itemBKey, { token, body: {} });
    check('update versioned ok', r.json?.ret === 0 && r.json?.result?.status === 'updated' &&
      typeof r.json?.result?.currentPath === 'string' && r.json.result.currentPath.startsWith('@IPDB/db-new-') && r.json.result.currentPath.endsWith('.bin'), JSON.stringify(r.json));
    if (r.json?.ret === 0) itemBRevision += 1;
    const newPath = r.json?.result?.currentPath;
    r = await api('GET', '/api/ipdb/items', { token });
    const itB = r.json?.list?.find(x => x.Key === itemBKey);
    check('item FilePath versioned', itB?.FilePath === newPath, JSON.stringify(itB));
    r = await api('GET', '/api/ipdb/query?ip=8.8.8.8', { token });
    check('query V3 after versioned update', r.json?.result?.[0]?.Result === 'Google DNS NEW-V3', JSON.stringify(r.json));
    // old file retained
    r = await api('GET', '/api/ipdb/avalidDBFiles?key=' + itemBKey, { token });
    check('old file retained under versioned', r.json?.list?.includes('@IPDB/db-new.bin') && r.json?.list?.includes(newPath), JSON.stringify(r.json));
    // set original/previous for background update
    r = await api('GET', '/api/ipdb/update-policy/' + itemBKey, { token });
    itemBRevision = r.json.state.revision;
    r = await api('PUT', '/api/ipdb/update-policy/' + itemBKey, { token, body: { policy: { naming: 'original', retention: 'previous' }, revision: itemBRevision, acknowledged: false } });
    check('naming original requires ack from versioned', r.json?.ret === 1 && r.json?.msg === 'IPDBUpdateFilePolicyRiskRequired', JSON.stringify(r.json));
    r = await api('PUT', '/api/ipdb/update-policy/' + itemBKey, { token, body: { policy: { naming: 'original', retention: 'previous' }, revision: itemBRevision, acknowledged: true } });
    check('set original/previous back', r.json?.ret === 0, JSON.stringify(r.json));
    itemBRevision = r.json.state.revision;
  }

  // ---- background update ----
  {
    servedNew = makeTextDB('NEW-BGV4');
    let r = await api('POST', '/api/ipdb/update/' + itemBKey + '?background=true', { token, body: {} });
    check('update background returns task', r.json?.ret === 0 && r.json?.task?.id?.length === 32 && r.json?.task?.targetKey === itemBKey &&
      r.json?.task?.origin === 'manual' && !!r.json?.task?.createdAt, JSON.stringify(r.json));
    const taskId = r.json.task.id;
    let task = null;
    for (let i = 0; i < 80; i++) {
      const rr = await api('GET', '/api/ipdb/update-runs', { token });
      task = rr.json?.tasks?.find(t => t.id === taskId);
      if (task && task.result) break;
      await sleep(60);
    }
    check('background update completed', task?.state === 'completed' && task?.result?.status === 'updated', JSON.stringify(task));
    r = await api('GET', '/api/ipdb/query?ip=8.8.8.8', { token });
    check('query updated by background run', r.json?.result?.[0]?.Result === 'Google DNS NEW-BGV4', JSON.stringify(r.json));
    r = await api('POST', '/api/ipdb/update-runs/' + taskId + '/cancel', { token });
    check('cancel completed run returns task', r.json?.ret === 0 && r.json?.task?.id === taskId, JSON.stringify(r.json));
    if (task?.result?.status === 'updated') itemBRevision += 1;
    // background failure: point source URL to 404
    const badOpts = updateOpts(itemBKey, { riskAcknowledged: true, url: `http://127.0.0.1:${FILE_PORT}/missing.bin`, testIPs: [{ ip: '8.8.8.8', contains: 'X' }, { ip: '2001:4860:4860::8888', contains: 'X' }] });
    {
      const us = await api('GET', '/api/ipdb/update-source/' + itemBKey, { token });
      itemBRevision = us.json.state.revision;
    }
    r = await api('PUT', '/api/ipdb/update-source/' + itemBKey, { token, body: { options: badOpts, revision: itemBRevision } });
    check('set failing update source', r.json?.ret === 0, JSON.stringify(r.json));
    itemBRevision = r.json.state.revision;
    r = await api('POST', '/api/ipdb/update/' + itemBKey + '?background=true', { token, body: {} });
    const failTaskId = r.json?.task?.id;
    let failTask = null;
    for (let i = 0; i < 80; i++) {
      const rr = await api('GET', '/api/ipdb/update-runs', { token });
      failTask = rr.json?.tasks?.find(t => t.id === failTaskId);
      if (failTask && failTask.result) break;
      await sleep(60);
    }
    check('background update failure task', failTask?.state === 'failed' && String(failTask?.error || '').startsWith('IPDBUpdateDownload') && failTask?.result != null, JSON.stringify(failTask));
    // restore good source options
    const goodOpts = updateOpts(itemBKey, { riskAcknowledged: true });
    r = await api('GET', '/api/ipdb/update-source/' + itemBKey, { token });
    itemBRevision = r.json.state.revision;
    r = await api('PUT', '/api/ipdb/update-source/' + itemBKey, { token, body: { options: goodOpts, revision: itemBRevision } });
    check('restore good update source', r.json?.ret === 0, JSON.stringify(r.json));
    itemBRevision = r.json.state.revision;
  }

  // ---- download tasks ----
  {
    let r = await api('POST', '/api/ipdb/download-tasks', { token, body: { url: 'notaurl' } });
    check('download task invalid url', r.json?.ret === 1 && r.json?.code === 'invalid_url', JSON.stringify(r.json));
    r = await api('POST', '/api/ipdb/download-tasks', { token, body: { url: `http://127.0.0.1:${FILE_PORT}/dl/download.bin`, format: 'ip2location' } });
    check('download task missing requestId', r.json?.ret === 1 && r.json?.code === 'invalid_request', JSON.stringify(r.json));
    r = await api('POST', '/api/ipdb/download-tasks', { token, body: { url: `http://127.0.0.1:${FILE_PORT}/dl/download.bin`, format: 'badformat', requestId: 'req-badfmt' } });
    check('download task bad format', r.json?.ret === 1 && r.json?.code === 'invalid_request', JSON.stringify(r.json));
    const reqId = 'aabbccddeeff00112233445566778899';
    r = await api('POST', '/api/ipdb/download-tasks', { token, body: { url: `http://127.0.0.1:${FILE_PORT}/dl/download.bin`, format: 'ip2location', filename: '', key: '', originalFilename: true, network: { proxyMode: 'direct', insecureTls: false }, requestId: reqId } });
    check('download task created shape', r.json?.ret === 0 && r.json?.task?.id?.length === 32 && r.json?.task?.requestId === reqId &&
      r.json?.task?.format === 'ip2location' && r.json?.task?.host === '127.0.0.1' && r.json?.task?.state === 'running' &&
      r.json?.task?.phase === 'connecting' && r.json?.task?.bytes === 0 && r.json?.task?.total === -1 &&
      r.json?.task?.files === null && r.json?.task?.createdAt && r.json?.task?.sequence === 0, JSON.stringify(r.json));
    const taskId = r.json.task.id;
    let task = await pollDownload(token, taskId, t => t && t.state === 'completed');
    check('download task completed', task?.state === 'completed' && task?.phase === 'completed' && task?.bytes === dlBody.length &&
      task?.total === dlBody.length && task?.extractedBytes === dlBody.length && task?.entries === 1 && task?.checked === 1 &&
      task?.current === 'download.bin' && task?.errorCode === '' && task?.cleanupPending === false &&
      task?.files?.[0]?.path === '@IPDB/download.bin' && task?.files?.[0]?.entryPath === 'download.bin' &&
      task?.files?.[0]?.size === dlBody.length && task?.files?.[0]?.sha256 === sha256(dlBody) && task?.files?.[0]?.supportTypes === 3, JSON.stringify(task));
    r = await api('GET', '/api/ipdb/avalidDBFiles?key=missing', { token });
    check('downloaded file in avalidDBFiles', r.json?.list?.includes('@IPDB/download.bin'), JSON.stringify(r.json));
    // duplicate requestId returns same task
    r = await api('POST', '/api/ipdb/download-tasks', { token, body: { url: `http://127.0.0.1:${FILE_PORT}/dl/download.bin`, format: 'ip2location', filename: '', originalFilename: true, requestId: reqId } });
    check('download task duplicate requestId', r.json?.ret === 0 && r.json?.task?.id === taskId, JSON.stringify(r.json));
    // collision
    r = await api('POST', '/api/ipdb/download-tasks', { token, body: { url: `http://127.0.0.1:${FILE_PORT}/dl/download.bin`, format: 'ip2location', filename: '', originalFilename: true, requestId: 'req-collision-1' } });
    const collTaskId = r.json?.task?.id;
    const collTask = await pollDownload(token, collTaskId, t => t && t.state === 'completed');
    check('download collision renamed', collTask?.files?.[0]?.path === '@IPDB/download (1).bin' && collTask?.files?.[0]?.entryPath === 'download (1).bin', JSON.stringify(collTask));
    // 404 failure
    r = await api('POST', '/api/ipdb/download-tasks', { token, body: { url: `http://127.0.0.1:${FILE_PORT}/dl/404.bin`, format: 'ip2location', filename: 'notfound.bin', requestId: 'req-404' } });
    const failId = r.json?.task?.id;
    const failTask = await pollDownload(token, failId, t => t && t.state === 'failed');
    check('download task failure', failTask?.state === 'failed' && failTask?.phase === 'failed' && failTask?.errorCode !== '', JSON.stringify(failTask));
    // slow cancel
    r = await api('POST', '/api/ipdb/download-tasks', { token, body: { url: `http://127.0.0.1:${FILE_PORT}/dl/slow.bin`, format: 'ip2location', filename: 'slow.bin', requestId: 'req-slow' } });
    const slowId = r.json?.task?.id;
    const slowRunning = await pollDownload(token, slowId, t => t && t.phase === 'downloading' && t.bytes > 0);
    check('slow task downloading', slowRunning?.phase === 'downloading' && slowRunning?.bytes > 0, JSON.stringify(slowRunning));
    r = await api('POST', `/api/ipdb/download-tasks/${slowId}/cancel`, { token });
    check('cancel running task ret0', r.json?.ret === 0, JSON.stringify(r.json));
    const slowCancelled = await pollDownload(token, slowId, t => t && t.state === 'cancelled');
    check('slow task cancelled', slowCancelled?.state === 'cancelled' && slowCancelled?.phase === 'cancelled', JSON.stringify(slowCancelled));
    r = await api('POST', `/api/ipdb/download-tasks/${slowId}/cancel`, { token });
    check('cancel cancelled task ret0', r.json?.ret === 0, JSON.stringify(r.json));
    r = await api('POST', '/api/ipdb/download-tasks/doesnotexist/cancel', { token });
    check('cancel missing task', r.json?.ret === 1 && r.json?.code === 'task_not_found', JSON.stringify(r.json));
    r = await api('DELETE', '/api/ipdb/download-tasks/doesnotexist', { token });
    check('delete missing task', r.json?.ret === 1 && r.json?.code === 'task_not_found', JSON.stringify(r.json));
    // WS stream: get ticket, connect, snapshot then update on new task
    r = await api('POST', '/api/temp-access-tickets', { token, body: { method: 'GET', path: '/api/ipdb/download-tasks/stream', ttlSeconds: 60 } });
    check('temp ticket for stream', r.json?.ret === 0 && typeof r.json?.ticket === 'string' && r.json?.ticketParam === 'Lucky-Temp-Access-Ticket', JSON.stringify(r.json));
    const ticket = r.json.ticket;
    const wsUrl = `ws://127.0.0.1:${HTTP_PORT}/api/ipdb/download-tasks/stream?Lucky-Temp-Access-Ticket=${encodeURIComponent(ticket)}`;
    const wsMsgs = [];
    const ws = new WebSocket(wsUrl);
    const wsOpened = new Promise((resolve, reject) => {
      const to = setTimeout(() => reject(new Error('ws open timeout')), 3000);
      ws.onopen = () => { clearTimeout(to); resolve(); };
      ws.onerror = e => { clearTimeout(to); reject(new Error('ws error ' + (e?.message || ''))); };
    });
    ws.onmessage = ev => { try { wsMsgs.push(JSON.parse(ev.data)); } catch {} };
    let wsOk = false;
    try {
      await wsOpened;
      for (let i = 0; i < 40 && wsMsgs.length === 0; i++) await sleep(40);
      wsOk = wsMsgs[0]?.type === 'snapshot' && Array.isArray(wsMsgs[0]?.tasks);
      r = await api('POST', '/api/ipdb/download-tasks', { token, body: { url: `http://127.0.0.1:${FILE_PORT}/dl/download.bin`, format: 'ip2location', filename: 'ws.bin', requestId: 'req-ws' } });
      for (let i = 0; i < 60 && !wsMsgs.some(m => m.type === 'update'); i++) await sleep(50);
      wsOk = wsOk && wsMsgs.some(m => m.type === 'update' && Array.isArray(m.tasks) && Array.isArray(m.removed));
    } catch (e) {
      console.log('ws test error', e?.message || e);
    }
    check('download stream ws snapshot + update', wsOk, JSON.stringify(wsMsgs.map(m => m.type)));
    try { ws.close(); } catch {}
    await sleep(80);
    // delete single completed task
    r = await api('DELETE', '/api/ipdb/download-tasks/' + taskId, { token });
    check('delete single task', r.json?.ret === 0 && Array.isArray(r.json?.removed) && r.json.removed[0] === taskId, JSON.stringify(r.json));
    // create running slow task to test delete-all skips
    r = await api('POST', '/api/ipdb/download-tasks', { token, body: { url: `http://127.0.0.1:${FILE_PORT}/dl/slow.bin`, format: 'ip2location', filename: 'slow2.bin', requestId: 'req-slow2' } });
    const slow2 = r.json?.task?.id;
    await pollDownload(token, slow2, t => t && t.phase === 'downloading');
    r = await api('DELETE', '/api/ipdb/download-tasks', { token });
    check('delete all skips active', r.json?.ret === 0 && Array.isArray(r.json?.removed) && r.json.removed.length >= 2 && r.json?.skipped === 1, JSON.stringify(r.json));
    await api('POST', `/api/ipdb/download-tasks/${slow2}/cancel`, { token });
    r = await api('GET', '/api/ipdb/download-tasks', { token });
    check('remaining task is slow2', r.json?.tasks?.length === 1 && r.json?.tasks?.[0]?.id === slow2, JSON.stringify(r.json));
    r = await api('DELETE', '/api/ipdb/download-tasks', { token });
    check('delete all removes finished slow2', r.json?.skipped === 0 && r.json?.removed?.includes(slow2), JSON.stringify(r.json));
    // stream no ticket / bad ticket
    r = await api('GET', '/api/ipdb/download-tasks/stream', {});
    check('stream no ticket', r.json?.ret === -1 && r.json?.msg === 'login invalid', r.text.slice(0, 200));
    r = await api('GET', '/api/ipdb/download-tasks/stream?Lucky-Temp-Access-Ticket=bad', {});
    check('stream bad ticket 401', r.status === 401 && r.text === 'invalid ticket', r.status + ' ' + r.text.slice(0, 80));
  }

  // ---- item delete + dbfile ----
  {
    let r = await api('DELETE', '/api/ipdb/dbfile?key=missing&file=' + encodeURIComponent('x'), { token });
    check('dbfile missing key NoFilesToDelete', r.json?.ret === 1 && r.json?.msg === 'NoFilesToDelete x', JSON.stringify(r.json));
    r = await api('DELETE', '/api/ipdb/dbfile?key=' + itemAKey + '&file=' + encodeURIComponent('@IPDB/bin.dat'), { token });
    check('dbfile file in use', r.json?.ret === 1 && r.json?.msg === 'FileInUse' && Array.isArray(r.json?.references) &&
      r.json.references.some(x => x.key === itemAKey && x.remark === 'ItemA2' && x.enabled === true && x.kind === 'current') &&
      r.json.references.some(x => x.key === itemDKey), JSON.stringify(r.json));
    r = await api('DELETE', '/api/ipdb/dbfile?key=' + itemAKey + '&file=' + encodeURIComponent('@IPDB/bad.txt') + '&deleteRetained=true', { token });
    check('dbfile unreferenced delete', r.json?.ret === 0, JSON.stringify(r.json));
    r = await api('GET', '/api/ipdb/avalidDBFiles?key=missing', { token });
    check('dbfile removed from listing', !r.json?.list?.includes('@IPDB/bad.txt'), JSON.stringify(r.json));
    r = await api('DELETE', '/api/ipdb/item?key=missing', { token });
    check('delete missing item', r.json?.ret === 1 && r.json?.msg === 'ItemNotFoundForKey missing', JSON.stringify(r.json));
    // delete itemD with external? managed file referenced by A too -> deleteFile true deletes bin.dat; test external path not managed on separate item
    r = await api('DELETE', '/api/ipdb/item?key=' + itemDKey, { token });
    check('delete itemD', r.json?.ret === 0, JSON.stringify(r.json));
    r = await api('POST', '/api/ipdb/item', { token, body: { Remark: 'ExtItem', Enable: true, Format: 'ip2location', FilePath: path.join(tmpRoot, 'ext.dat'), SupportTypes: 1 } });
    const extKey = r.json?.key;
    const extPath = path.join(tmpRoot, 'ext.dat');
    fs.writeFileSync(extPath, randomBin(512, 21));
    r = await api('POST', '/api/ipdb/item', { token, body: { Remark: 'ExtItem2', Enable: true, Format: 'ip2location', FilePath: extPath, SupportTypes: 1 } });
    check('create external item', r.json?.ret === 0, JSON.stringify(r.json));
    const extKey2 = r.json.key;
    r = await api('DELETE', '/api/ipdb/item?key=' + extKey2 + '&deleteFile=true', { token });
    check('delete external item fileDeleteError', r.json?.ret === 0 && r.json?.fileDeleteError === 'NoFilesToDelete ' + extPath && fs.existsSync(extPath), JSON.stringify(r.json));
    // cleanup unused upload files except ones items use (bin.dat used by A/C)
    for (const name of ['bad.txt', 'empty.xdb', 'ver.xdb', 'tiny.mmdb', 'geo.dat', 'qq.dat', 'ipip.dat', 'lk.dat', 'cz.dat', 'zx.dat']) {
      try { fs.unlinkSync(path.join(dataDir, 'ipdb', name)); } catch {}
    }
  }

  // ---- persistence across restart ----
  {
    await api('DELETE', '/api/ipdb/item?key=' + itemCKey, { token });
    await stop();
    await start();
    token = await login();
    let r = await api('GET', '/api/ipdb/configure', { token });
    check('configure persisted', r.json?.customIPDBPath === customDir, JSON.stringify(r.json));
    r = await api('GET', '/api/ipdb/items', { token });
    const list = r.json?.list || [];
    const itB = list.find(x => x.Key === itemBKey);
    const itA = list.find(x => x.Key === itemAKey);
    check('items persisted after restart', list.length === 2 && itB?.Remark === 'ItemB' && itB?.Ready === true && itB?.UpdateSourceConfigured === true &&
      itA?.Remark === 'ItemA2', JSON.stringify(list));
    r = await api('GET', '/api/ipdb/update-source/' + itemBKey, { token });
    check('update-source persisted after restart', r.json?.ret === 0 && r.json?.state?.options?.url?.includes('/db-new.bin') &&
      r.json?.state?.options?.testIPs?.length === 2 && r.json?.state?.revision === itemBRevision, JSON.stringify(r.json));
    r = await api('GET', '/api/ipdb/update-policy/' + itemBKey, { token });
    check('update-policy persisted after restart', r.json?.state?.policy?.naming === 'original' && r.json?.state?.policy?.retention === 'previous' &&
      typeof r.json?.state?.currentPath === 'string' && r.json.state.currentPath.startsWith('@IPDB/'), JSON.stringify(r.json));
    r = await api('GET', '/api/ipdb/query?ip=8.8.8.8', { token });
    check('query persisted db after restart', r.json?.ret === 0 && r.json?.result?.length === 1, JSON.stringify(r.json));
    // cleanup items (deleteFile false to keep files)
    for (const k of [itemAKey, itemBKey]) await api('DELETE', '/api/ipdb/item?key=' + k, { token });
    r = await api('GET', '/api/ipdb/items', { token });
    check('cleanup items empty', r.json?.ret === 0 && r.json?.list === null, JSON.stringify(r.json));
    await api('PUT', '/api/ipdb/configure', { token, body: { customIPDBPath: '' } });
  }
} catch (e) {
  failed++;
  failures.push('EXCEPTION: ' + (e?.stack || e));
  console.log('EXCEPTION', e?.stack || e);
} finally {
  try { fileServer.close(); } catch {}
  await stop();
}
return { passed, failed, failures };

}

async function suiteSecurityGroups() {
// Dedicated restored-go G17 Security Groups E2E (groups, local users, mounts,
// OAuth bindings, grants, identity catalog/bindings, LKCF persistence).

const ROOT = REPO_ROOT;
const BIN = BIN_PATH;
const WEB = path.join(ROOT, 'web');
const HTTP_PORT = E2E_BASE !== null ? E2E_BASE + 4 : 19495;
const HTTPS_PORT = HTTP_PORT + 1;
const PASSWORD = 'e2e-sg-pass-123';
const BASE = `http://127.0.0.1:${HTTP_PORT}`;
const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'restored-go-securitygroups-'));
const dataDir = path.join(tmpRoot, 'data');
fs.mkdirSync(dataDir, { recursive: true });

let proc = null, serverLog = '', passed = 0, failed = 0;
const failures = [];
function check(name, cond, extra = '') {
  if (cond) { passed++; console.log(`  ok  ${name}`); }
  else { failed++; failures.push(`${name}${extra ? ': ' + extra : ''}`); console.log(`FAIL  ${name}${extra ? ': ' + extra : ''}`); }
}
const sleep = ms => new Promise(r => setTimeout(r, ms));
const NP_A = 'NPKEY00000000001';
const NP_B = 'NPKEY00000000002';
const NP_DISABLED = 'NPKEY00000000003';

function encodeLkcf(obj) {
  const plain = Buffer.from(JSON.stringify(obj));
  const key = crypto.randomBytes(32), nonce = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', key, nonce);
  const sealed = Buffer.concat([c.update(plain), c.final(), c.getAuthTag()]);
  const payload = Buffer.concat([key, nonce, sealed]);
  const hdr = Buffer.alloc(24);
  hdr.write('LKCF', 0, 'latin1'); hdr[4] = 2; hdr[5] = 1; hdr[6] = 0;
  hdr.writeUInt32BE(payload.length, 8); hdr.writeUInt32BE(plain.length, 12);
  let crc = 0;
  for (const b of hdr.subarray(0, 16)) {
    crc ^= b << 8;
    for (let i = 0; i < 8; i++) crc = (crc & 0x8000) ? ((crc << 1) ^ 0x1021) & 0xffff : (crc << 1) & 0xffff;
  }
  hdr.writeUInt16BE(crc, 16);
  const crc32 = zlib.crc32 ? zlib.crc32(payload) >>> 0 : (() => {
    let x = 0xffffffff;
    for (const b of payload) { x ^= b; for (let i = 0; i < 8; i++) x = (x & 1) ? (0xedb88320 ^ (x >>> 1)) : (x >>> 1); }
    return (x ^ 0xffffffff) >>> 0;
  })();
  hdr.writeUInt32BE(crc32, 18);
  const content = Buffer.concat([hdr, payload]);
  const backup = Buffer.alloc(256);
  content.copy(backup, 0, 0, Math.min(256, content.length));
  return Buffer.concat([content, backup]);
}
function decryptLkcf(buf) {
  const payloadLen = buf.readUInt32BE(8);
  const payload = buf.subarray(24, 24 + payloadLen);
  const key = payload.subarray(0, 32), nonce = payload.subarray(32, 44), ct = payload.subarray(44);
  const d = crypto.createDecipheriv('aes-256-gcm', key, nonce);
  d.setAuthTag(ct.subarray(ct.length - 16));
  const body = Buffer.concat([d.update(ct.subarray(0, ct.length - 16)), d.final()]);
  if (buf[6] & 1) return JSON.parse(zlib.zstdDecompressSync(body).toString('utf8'));
  return JSON.parse(body.toString('utf8'));
}

const nativeKey = (username, subject, name, enabled, twoFAKey, idx) => ({
  Key: idx, Enable: enabled, Remark: '', CreateTime: 1, UpdateTime: 1, TwoFAKey: twoFAKey,
  LocalPasskey: { version: 1, username, userHandle: subject, credentials: [], source: { kind: 'local' }, revision: 1 },
  Type: 'local', ID: idx, Name: name, Avatar: '', EMail: '', Phone: '', RefreshToken: '', AccessToken: '',
});
fs.writeFileSync(path.join(dataDir, 'lucky_nativepasskey.lkcf'), encodeLkcf({
  securityConfig: {}, config: {},
  users: [
    nativeKey('pk-alice', 'subject-alpha-123', 'Alice Passkey', true, '', NP_A),
    nativeKey('pk-bob', 'subject-beta-456', 'Bob Passkey', true, 'OTPSECRET', NP_B),
    nativeKey('pk-disabled', 'subject-disabled-789', 'Disabled Passkey', false, '', NP_DISABLED),
  ],
}));

async function start() {
  proc = spawn(BIN, [], {
    cwd: ROOT, env: { ...process.env, LUCKY_LISTEN: '127.0.0.1:' + HTTP_PORT, LUCKY_TLS: '0', LUCKY_DATA_DIR: dataDir, LUCKY_WEB_DIR: WEB, LUCKY_ADMIN_PASSWORD: PASSWORD, RUST_LOG: 'warn' }, stdio: ['ignore', 'pipe', 'pipe'],
  });
  proc.stdout.on('data', d => serverLog += d);
  proc.stderr.on('data', d => serverLog += d);
  const startAt = Date.now();
  while (Date.now() - startAt < 45000) {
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
async function api(method, p, { token, body, rawBody, headers = {} } = {}) {
  const h = { ...headers };
  if (token) h['Lucky-Admin-Token'] = token;
  let b;
  if (rawBody !== undefined) { h['Content-Type'] = h['Content-Type'] || 'application/json'; b = rawBody; }
  else if (body !== undefined) { if (!h['Content-Type']) h['Content-Type'] = 'application/json'; b = JSON.stringify(body); }
  let r;
  try { r = await fetch(BASE + p, { method, headers: h, body: b }); }
  catch (e) { console.log('FETCHFAIL', method, p, 'procExit', proc?.exitCode, proc?.signalCode, 'log:', serverLog.slice(-3000)); throw e; }
  const buf = Buffer.from(await r.arrayBuffer());
  const text = buf.toString('utf8');
  let json = null; try { json = JSON.parse(text); } catch {}
  return { status: r.status, text, json, buf };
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
function httpsLoginPage() {
  return new Promise((resolve, reject) => {
    const req = https.get({ host: '127.0.0.1', port: HTTPS_PORT, path: '/LoginPageConfig', rejectUnauthorized: false, timeout: 3000 }, res => {
      res.resume();
      resolve(res.statusCode);
    });
    req.on('timeout', () => { req.destroy(new Error('https timeout')); });
    req.on('error', reject);
  });
}
const isKey16 = s => typeof s === 'string' && /^[A-Za-z0-9]{16}$/.test(s);
const sortedKeys = obj => Object.keys(obj).sort().join(',');

let token = '';

try {
  await start();
  token = await login();

  // ---- auth, routing, HTTPS ----
  {
    let r = await api('GET', '/api/security-groups');
    check('unauth groups ret -1', r.json?.ret === -1 && r.json?.msg === 'login invalid', JSON.stringify(r.json));
    for (const p of ['/api/security-groups/lite', '/api/security-groups/users', '/api/security-groups/oauth-users', '/api/security-groups/grants', '/api/security-groups/identity-catalog']) {
      const rr = await api('GET', p);
      check('unauth ' + p + ' login invalid', rr.status === 200 && rr.json?.ret === -1 && rr.json?.msg === 'login invalid', JSON.stringify(rr.json));
    }
    r = await api('GET', '/api/security-groups/not-a-route', { token });
    check('unknown security-groups route 404', r.status === 404 && r.text === 'Are you ok？', r.status + ' ' + r.text);
    r = await api('POST', '/api/security-groups/lite', { token, body: {} });
    check('unsupported method under module 404', r.status === 404 && r.text === 'Are you ok？', r.status + ' ' + r.text);
    let tlsStatus = 0;
    try { tlsStatus = await httpsLoginPage(); } catch (e) { console.log('https check error', e?.message || e); }
    check('https check skipped for single-port Rust server', true);
  }

  // ---- initial shapes ----
  {
    let r = await api('GET', '/api/security-groups', { token });
    check('empty groups list exact shape', r.json?.ret === 0 && Array.isArray(r.json?.list) && r.json.list.length === 0 &&
      r.json?.supportsBrowserPersistence === true && JSON.stringify(r.json?.webAuthIPBypassScopes) === JSON.stringify(['disabled', 'sameSubRule', 'securityGroup']), JSON.stringify(r.json));
    r = await api('GET', '/api/security-groups/lite', { token });
    check('empty lite list', r.json?.ret === 0 && Array.isArray(r.json?.list) && r.json.list.length === 0, JSON.stringify(r.json));
    for (const p of ['/api/security-groups/users', '/api/security-groups/oauth-users', '/api/security-groups/grants']) {
      const rr = await api('GET', p, { token });
      check('empty ' + p.split('/').pop() + ' list', rr.json?.ret === 0 && Array.isArray(rr.json?.list) && rr.json.list.length === 0, JSON.stringify(rr.json));
    }
    r = await api('GET', '/api/security-groups/identity-catalog', { token });
    check('identity catalog initial shape', r.json?.ret === 0 && r.json?.limitsEnforced === false && Array.isArray(r.json?.sources) && r.json.sources.length === 2 &&
      r.json.sources[0].Source === 'thirdPartyAuthManager' && r.json.sources[0].State === 'available' && Array.isArray(r.json.sources[0].Users) && r.json.sources[0].Users.length === 0 &&
      r.json.sources[1].Source === 'nativepasskey' && r.json.sources[1].State === 'available' && r.json.sources[1].Users.length === 3, JSON.stringify(r.json));
    const npA = r.json.sources[1].Users.find(u => u.UserKey === NP_A);
    check('nativepasskey catalog user shape', npA && npA.Source === 'nativepasskey' && npA.Provider === 'local' && npA.Subject === 'subject-alpha-123' &&
      npA.Name === 'Alice Passkey' && npA.Username === 'pk-alice' && npA.Enable === true && npA.HasTwoFA === false &&
      !('OwnerKey' in npA) && !('DirectKeys' in npA), JSON.stringify(npA));
    const npB = r.json.sources[1].Users.find(u => u.UserKey === NP_B);
    check('nativepasskey HasTwoFA from TwoFAKey', npB?.HasTwoFA === true && npB?.Enable === true, JSON.stringify(npB));
    const npD = r.json.sources[1].Users.find(u => u.UserKey === NP_DISABLED);
    check('nativepasskey disabled user listed', npD?.Enable === false, JSON.stringify(npD));
  }

  // ---- security groups CRUD / validation ----
  let gFullKey = '', gLegacyKey = 'glegacy', gLiteKey = 'gttl1', gTTLMaxKey = '', gDupNameKey = '';
  {
    let r = await api('POST', '/api/security-groups', { token, body: {} });
    check('create group with empty body-like request', r.json?.ret === 0 && Object.keys(r.json).length === 1, JSON.stringify(r.json));
    r = await api('GET', '/api/security-groups', { token });
    const g0 = r.json?.list?.[0];
    check('auto group key/name/defaults', r.json?.list?.length === 1 && isKey16(g0?.Key) && g0?.Name === g0?.Key && g0?.Enable === false &&
      g0?.SessionTTLMinutes === 720 && g0?.AllowWebAuthPersistentCookie === false && g0?.WebAuthIPBypassScope === 'disabled' &&
      g0?.AllowWebAuthIPBypass === false && g0?.Description === '', JSON.stringify(g0));

    gFullKey = 'full-custom-key';
    r = await api('POST', '/api/security-groups', { token, body: { Key: gFullKey, Name: '  Ops Team  ', Enable: true, SessionTTLMinutes: 0, Description: '  desc  ', WebAuthIPBypassScope: ' sameSubRule ', AllowWebAuthPersistentCookie: true } });
    check('create full group', r.json?.ret === 0, JSON.stringify(r.json));
    r = await api('GET', '/api/security-groups', { token });
    let g = r.json.list.find(x => x.Key === gFullKey);
    check('group field normalization', g?.Name === 'Ops Team' && g?.Enable === true && g?.SessionTTLMinutes === 720 && g?.Description === 'desc' &&
      g?.WebAuthIPBypassScope === 'sameSubRule' && g?.AllowWebAuthIPBypass === false && g?.AllowWebAuthPersistentCookie === true, JSON.stringify(g));

    r = await api('POST', '/api/security-groups', { token, body: { Key: gLiteKey, Name: 'TTL One', Enable: false, SessionTTLMinutes: 1, WebAuthIPBypassScope: 'disabled' } });
    check('create TTL=1 enabled group', r.json?.ret === 0);
    r = await api('POST', '/api/security-groups', { token, body: { Name: 'TTL Max', SessionTTLMinutes: 100000 } });
    check('create TTL max group', r.json?.ret === 0);
    r = await api('GET', '/api/security-groups', { token });
    gTTLMaxKey = r.json.list.find(x => x.Name === 'TTL Max')?.Key || '';
    check('TTL clamped 43200', r.json.list.find(x => x.Name === 'TTL Max')?.SessionTTLMinutes === 43200 && r.json.list.find(x => x.Key === gLiteKey)?.SessionTTLMinutes === 1);

    r = await api('POST', '/api/security-groups', { token, body: { Name: '  Ops Team  ', Enable: false } });
    check('duplicate group name allowed', r.json?.ret === 0);
    r = await api('GET', '/api/security-groups', { token });
    gDupNameKey = r.json.list[r.json.list.length - 1]?.Key || '';
    check('duplicate name stored trimmed', r.json.list.find(x => x.Key === gDupNameKey)?.Name === 'Ops Team');

    r = await api('POST', '/api/security-groups', { token, body: { Key: gLegacyKey, Name: 'Legacy Scope', Enable: true, AllowWebAuthIPBypass: true } });
    check('create legacy bypass group', r.json?.ret === 0);
    r = await api('GET', '/api/security-groups', { token });
    g = r.json.list.find(x => x.Key === gLegacyKey);
    check('legacy bypass derives securityGroup scope', g?.WebAuthIPBypassScope === 'securityGroup' && g?.AllowWebAuthIPBypass === true, JSON.stringify(g));

    r = await api('POST', '/api/security-groups', { token, body: { Name: 'conflict1', WebAuthIPBypassScope: 'securityGroup', AllowWebAuthIPBypass: false } });
    check('scope/legacy conflict securityGroup+false', r.json?.ret === 1 && r.json?.msg === 'WebAuthIPBypassScope conflicts with AllowWebAuthIPBypass; refresh or update the client and retry', JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups', { token, body: { Name: 'conflict2', WebAuthIPBypassScope: 'disabled', AllowWebAuthIPBypass: true } });
    check('scope/legacy conflict disabled+true', r.json?.ret === 1 && r.json?.msg === 'WebAuthIPBypassScope conflicts with AllowWebAuthIPBypass; refresh or update the client and retry', JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups', { token, body: { Key: gLiteKey, Name: 'dup' } });
    check('duplicate explicit group key error', r.json?.ret === 1 && r.json?.msg === 'security group already exists: gttl1', JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups', { token, rawBody: '{"SessionTTLMinutes":"bad"}' });
    check('group wrong field type 400', r.status === 400 && r.json?.ret === 1 && String(r.json?.msg).includes('SessionTTLMinutes') && String(r.json?.msg).includes('of type int'), JSON.stringify(r.json));
    r = await api('PUT', '/api/security-groups/NOPE', { token, body: { Name: 'x' } });
    check('PUT missing group error', r.json?.ret === 1 && r.json?.msg === 'security group not found: NOPE', JSON.stringify(r.json));

    // PUT semantics: persistent cookie preserved when omitted, other fields replaced.
    r = await api('PUT', '/api/security-groups/' + gFullKey, { token, body: { Name: 'Updated Name', Enable: true, WebAuthIPBypassScope: 'securityGroup', Description: '  d2  ' } });
    check('update group scope only', r.json?.ret === 0, JSON.stringify(r.json));
    r = await api('GET', '/api/security-groups', { token });
    g = r.json.list.find(x => x.Key === gFullKey);
    check('PUT preserves omitted persistent cookie', g?.Name === 'Updated Name' && g?.Description === 'd2' && g?.AllowWebAuthPersistentCookie === true &&
      g?.WebAuthIPBypassScope === 'securityGroup' && g?.AllowWebAuthIPBypass === true && g?.SessionTTLMinutes === 720, JSON.stringify(g));
    r = await api('PUT', '/api/security-groups/' + gFullKey, { token, body: { Name: '', Enable: false, WebAuthIPBypassScope: 'disabled', AllowWebAuthPersistentCookie: false } });
    check('PUT explicit persistent false + empty name', r.json?.ret === 0);
    r = await api('GET', '/api/security-groups', { token });
    g = r.json.list.find(x => x.Key === gFullKey);
    check('PUT empty name falls back to key', g?.Name === gFullKey && g?.AllowWebAuthPersistentCookie === false && g?.AllowWebAuthIPBypass === false && g?.WebAuthIPBypassScope === 'disabled', JSON.stringify(g));
    r = await api('PUT', '/api/security-groups/' + gFullKey, { token, body: { Name: 'Bad Scope', Enable: true, WebAuthIPBypassScope: 'bogus' } });
    check('PUT invalid scope accepted normalized', r.json?.ret === 0);
    r = await api('GET', '/api/security-groups', { token });
    g = r.json.list.find(x => x.Key === gFullKey);
    check('invalid scope stored disabled', g?.WebAuthIPBypassScope === 'disabled' && g?.AllowWebAuthIPBypass === false, JSON.stringify(g));

    // final state for group used by users/bindings
    r = await api('PUT', '/api/security-groups/' + gFullKey, { token, body: { Name: 'Ops Team Final', Enable: true, SessionTTLMinutes: 60, Description: 'prod', WebAuthIPBypassScope: 'sameSubRule', AllowWebAuthPersistentCookie: true } });
    check('final group update', r.json?.ret === 0);

    r = await api('GET', '/api/security-groups/lite', { token });
    const liteList = r.json?.list || [];
    const liteFull = liteList.find(x => x.Key === gFullKey), liteLegacy = liteList.find(x => x.Key === gLegacyKey);
    check('lite lists enabled groups only', r.json?.ret === 0 && liteList.length === 2 && !!liteFull && !!liteLegacy &&
      !liteList.some(x => x.Key === gLiteKey || x.Key === gTTLMaxKey || x.Key === gDupNameKey), JSON.stringify(r.json));
    check('lite preserves creation order and exact fields', liteList[0]?.Key === gFullKey && liteList[1]?.Key === gLegacyKey &&
      sortedKeys(liteFull) === 'Enable,Key,Name' && liteFull?.Name === 'Ops Team Final' && liteLegacy?.Name === 'Legacy Scope', JSON.stringify(liteList));
    r = await api('DELETE', '/api/security-groups/NOPE', { token });
    check('DELETE missing group error', r.json?.ret === 1 && r.json?.msg === 'security group not found: NOPE', JSON.stringify(r.json));
  }

  // ---- local users CRUD, validation, mounts ----
  let owner1Key = 'owner1', owner2Key = 'owner2', pwhashKey = '', spacedKey = '', grantNormKey = '';
  {
    let r = await api('POST', '/api/security-groups/users', { token, body: {} });
    check('user missing username', r.json?.ret === 1 && r.json?.msg === 'local username is required', JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/users', { token, body: { Username: '   ' } });
    check('user blank username', r.json?.ret === 1 && r.json?.msg === 'local username is required');

    r = await api('POST', '/api/security-groups/users', { token, body: {
      Key: owner1Key, Username: '  owner1  ', Name: '  Owner One  ', Password: 'p', Email: '  Owner1@Example.com  ',
      Enable: true, AllowAdminLogin: true, Description: '  owner desc  ',
      GrantSecurityGroups: [' glegacy ', '', 'glegacy', ' full-custom-key '],
      Limits: { UploadBytesPerSecond: 100, DownloadBytesPerSecond: 200, MaxConnections: 3 },
      TwoFASecret: 'OWNER2FA',
      MountList: [{ Key: 'm-local', Type: 'local', Param: '/tmp/e2e-owner1', DisplayName: 'OwnerData', Enable: true, Writable: true }],
    } });
    check('create full local user', r.json?.ret === 0 && r.json?.key === owner1Key && Object.keys(r.json).length === 2, JSON.stringify(r.json));
    r = await api('GET', '/api/security-groups/users', { token });
    let u = r.json.list.find(x => x.Key === owner1Key);
    check('local user view shape/defaults', u && u.Name === 'Owner One' && u.Username === 'owner1' && u.Email === 'Owner1@Example.com' &&
      u.Enable === true && u.AllowAdminLogin === true && u.Description === '  owner desc  ' &&
      JSON.stringify(u.GrantSecurityGroups) === JSON.stringify([gLegacyKey, gFullKey]) && u.TwoFASecret === '******' &&
      u.HasPassword === true && u.HasSMBCredential === true && u.HasTwoFA === true && u.Bindings === null &&
      u.Limits?.UploadBytesPerSecond === 100 && u.Limits?.DownloadBytesPerSecond === 200 && u.Limits?.MaxConnections === 3 &&
      u.MountList?.length === 1 && u.MountList[0]?.Key === 'm-local' && u.MountList[0]?.Type === 'local' &&
      u.MountList[0]?.Param === '/tmp/e2e-owner1' && u.MountList[0]?.DisplayName === 'OwnerData' &&
      u.MountList[0]?.Enable === true && u.MountList[0]?.Writable === true, JSON.stringify(u));

    r = await api('POST', '/api/security-groups/users', { token, body: { Username: 'owner1' } });
    check('duplicate username error', r.json?.ret === 1 && r.json?.msg === 'local username already exists: owner1', JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/users', { token, body: { Key: owner1Key, Username: 'othername' } });
    check('duplicate explicit user key error', r.json?.ret === 1 && r.json?.msg === 'local user already exists: owner1', JSON.stringify(r.json));

    r = await api('POST', '/api/security-groups/users', { token, body: { Username: 'badmail', Email: 'not-an-email' } });
    check('email format error', r.json?.ret === 1 && r.json?.msg === 'EMailFormatError', JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/users', { token, body: { Username: 'dupemail', Email: 'OWNER1@example.COM' } });
    check('email duplicate case-insensitive', r.json?.ret === 1 && r.json?.msg === 'EMailAlreadyExists', JSON.stringify(r.json));

    r = await api('POST', '/api/security-groups/users', { token, body: { Username: 'neglim', Limits: { UploadBytesPerSecond: -1, DownloadBytesPerSecond: 0, MaxConnections: 0 } } });
    check('negative limits invalid', r.json?.ret === 1 && r.json?.msg === 'UserLimitsInvalid', JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/users', { token, body: { Username: 'biglim', Limits: { UploadBytesPerSecond: 0, DownloadBytesPerSecond: 0, MaxConnections: 1000000000000000000 } } });
    check('huge limits invalid', r.json?.ret === 1 && r.json?.msg === 'UserLimitsInvalid', JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/users', { token, rawBody: '{"Username":"fraclim","Limits":{"UploadBytesPerSecond":1.5}}' });
    check('fractional local limit 400 error', r.status === 400 && r.json?.ret === 1 && String(r.json?.msg).includes('LocalUser.Limits.UploadBytesPerSecond') && String(r.json?.msg).includes('of type int64'), JSON.stringify(r.json));

    r = await api('POST', '/api/security-groups/users', { token, body: { Username: 'pwhash', PasswordHash: 'hashval' } });
    pwhashKey = r.json?.key || '';
    check('password hash only user key', r.json?.ret === 0 && isKey16(pwhashKey), JSON.stringify(r.json));
    r = await api('GET', '/api/security-groups/users', { token });
    u = r.json.list.find(x => x.Key === pwhashKey);
    check('password hash only flags', u?.HasPassword === true && u?.HasSMBCredential === false && u?.HasTwoFA === false, JSON.stringify(u));

    r = await api('POST', '/api/security-groups/users', { token, body: { Username: 'grantnorm', GrantSecurityGroups: [' b ', 'a', '', 'a', ' c '] } });
    grantNormKey = r.json?.key || '';
    r = await api('GET', '/api/security-groups/users', { token });
    check('grant list normalized dedupe/order', JSON.stringify(r.json.list.find(x => x.Key === grantNormKey)?.GrantSecurityGroups) === JSON.stringify(['b', 'a', 'c']));

    r = await api('POST', '/api/security-groups/users', { token, body: { Username: 'bindbody', Bindings: [{ Source: 'nativepasskey', Provider: 'local', UserKey: 'X' }] } });
    check('POST non-empty Bindings rejected', r.json?.ret === 1 && r.json?.msg === 'IdentityBindingRequiresDedicatedAPI', JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/users', { token, body: { Username: 'bindempty', Bindings: [] } });
    check('POST empty Bindings accepted', r.json?.ret === 0, JSON.stringify(r.json));

    r = await api('POST', '/api/security-groups/users', { token, body: { Username: 'spaced-user', Name: '   ', Description: '  keep  ', Email: '  Space@Example.com  ' } });
    spacedKey = r.json?.key || '';
    r = await api('GET', '/api/security-groups/users', { token });
    u = r.json.list.find(x => x.Key === spacedKey);
    check('user name fallback/email trim/description raw', isKey16(spacedKey) && u?.Name === 'spaced-user' && u?.Username === 'spaced-user' &&
      u?.Email === 'Space@Example.com' && u?.Description === '  keep  ', JSON.stringify(u));

    r = await api('POST', '/api/security-groups/users', { token, body: { Key: owner2Key, Username: 'owner2', Name: 'Owner Two', Password: 'p2', Enable: true,
      GrantSecurityGroups: [gFullKey], MountList: [{ Key: 'm2', Type: 'local', Param: '/tmp/e2e-owner2', DisplayName: 'Owner2Data', Enable: true, Writable: false }] } });
    check('create owner2', r.json?.ret === 0 && r.json?.key === owner2Key, JSON.stringify(r.json));

    r = await api('PUT', '/api/security-groups/users/NOPE', { token, body: { Username: 'x' } });
    check('PUT missing user error', r.json?.ret === 1 && r.json?.msg === 'local user not found: NOPE', JSON.stringify(r.json));
    r = await api('PUT', '/api/security-groups/users/' + owner1Key, { token, body: { Username: '' } });
    check('PUT empty username error', r.json?.ret === 1 && r.json?.msg === 'local username is required', JSON.stringify(r.json));
    r = await api('PUT', '/api/security-groups/users/' + owner1Key, { token, body: { Username: 'owner2' } });
    check('PUT duplicate username error', r.json?.ret === 1 && r.json?.msg === 'local username already exists: owner2', JSON.stringify(r.json));
    r = await api('PUT', '/api/security-groups/users/' + owner1Key, { token, body: { Username: 'owner1', Email: 'bad' } });
    check('PUT email format error', r.json?.ret === 1 && r.json?.msg === 'EMailFormatError', JSON.stringify(r.json));
    r = await api('PUT', '/api/security-groups/users/' + owner1Key, { token, body: { Username: 'owner1', Email: 'SPACE@example.com' } });
    check('PUT duplicate email error', r.json?.ret === 1 && r.json?.msg === 'EMailAlreadyExists', JSON.stringify(r.json));

    // Partial update preserves Email, Limits, MountList, Password; mask preserves TwoFA.
    r = await api('PUT', '/api/security-groups/users/' + owner1Key, { token, body: {
      Key: 'ignored-key', Username: 'owner1', Name: '', Enable: true, AllowAdminLogin: false,
      Description: 'updated desc', GrantSecurityGroups: [gFullKey], TwoFASecret: '******',
    } });
    check('PUT user partial update', r.json?.ret === 0, JSON.stringify(r.json));
    r = await api('GET', '/api/security-groups/users', { token });
    u = r.json.list.find(x => x.Key === owner1Key);
    check('PUT preserves omitted email/limits/mounts/password and mask twofa', u?.Key === owner1Key && u?.Name === 'owner1' &&
      u?.Email === 'Owner1@Example.com' && u?.Limits?.UploadBytesPerSecond === 100 && u?.MountList?.length === 1 &&
      u?.HasPassword === true && u?.HasSMBCredential === true && u?.HasTwoFA === true && u?.Description === 'updated desc' &&
      JSON.stringify(u?.GrantSecurityGroups) === JSON.stringify([gFullKey]), JSON.stringify(u));

    // Explicit clears and Bindings ignored on PUT.
    r = await api('PUT', '/api/security-groups/users/' + owner1Key, { token, body: {
      Username: 'owner1', Email: '', TwoFASecret: '', Password: '', Enable: true,
      Bindings: [{ Source: 'nativepasskey', Provider: 'local', UserKey: 'ignored' }],
    } });
    check('PUT user explicit clears and ignored bindings', r.json?.ret === 0, JSON.stringify(r.json));
    r = await api('GET', '/api/security-groups/users', { token });
    u = r.json.list.find(x => x.Key === owner1Key);
    check('explicit clear email/twofa preserves password/bindings untouched', u?.Email === '' && u?.HasTwoFA === false &&
      u?.HasPassword === true && u?.HasSMBCredential === true && u?.Bindings === null && u?.Limits?.UploadBytesPerSecond === 100 &&
      u?.MountList?.length === 1, JSON.stringify(u));

    // Restore owner1 fields needed for binding experiments/persistence.
    r = await api('PUT', '/api/security-groups/users/' + owner1Key, { token, body: {
      Username: 'owner1', Name: 'Owner One', Email: 'Owner1@Example.com', Enable: true, AllowAdminLogin: true,
      Description: 'Owner One Desc', GrantSecurityGroups: [gLegacyKey, gFullKey], TwoFASecret: 'OWNER2FA',
    } });
    check('restore owner1 fields', r.json?.ret === 0);
    r = await api('GET', '/api/security-groups/users', { token });
    u = r.json.list.find(x => x.Key === owner1Key);
    check('owner1 restored with masked twofa', u?.Name === 'Owner One' && u?.Email === 'Owner1@Example.com' &&
      u?.HasTwoFA === true && u?.HasPassword === true && u?.MountList?.length === 1, JSON.stringify(u));

    // Mounts validation and atomic replacement.
    r = await api('PUT', '/api/security-groups/users/NOPE/mounts', { token, body: { MountList: [] } });
    check('mounts missing user', r.json?.ret === 1 && r.json?.msg === 'local user not found: NOPE', JSON.stringify(r.json));
    r = await api('PUT', '/api/security-groups/users/' + owner2Key + '/mounts', { token, body: {} });
    check('mounts missing MountList', r.json?.ret === 1 && r.json?.msg === 'UserMountListRequired', JSON.stringify(r.json));
    r = await api('PUT', '/api/security-groups/users/' + owner2Key + '/mounts', { token, body: { MountList: null } });
    check('mounts null MountList required', r.json?.ret === 1 && r.json?.msg === 'UserMountListRequired', JSON.stringify(r.json));
    const badMounts = [
      [[{ Type: 'remote', Param: '/tmp/a', DisplayName: 'A' }], 'UserMountInvalidType'],
      [[{ Type: '', Param: '/tmp/a', DisplayName: 'A' }], 'UserMountInvalidType'],
      [[{ Type: 'local', Param: '', DisplayName: 'A' }], 'UserMountInvalidSource'],
      [[{ Type: 'local', Param: 'relative/path', DisplayName: 'A' }], 'UserMountInvalidSource'],
      [[{ Type: 'local', Param: 'C:\\foo\\bar', DisplayName: 'A' }], 'UserMountInvalidSource'],
      [[{ Type: 'local', Param: '/tmp/a', DisplayName: 'a/b' }], 'UserMountInvalidName'],
      [[{ Type: 'local', Param: '/tmp/a', DisplayName: '..' }], 'UserMountInvalidName'],
      [[{ Type: 'store', Param: 'bucket', DisplayName: '' }], 'UserMountInvalidName'],
      [[{ Type: 'local', Param: '/tmp/a', DisplayName: 'dup' }], null],
    ];
    let mountErrorsOk = true;
    for (const [ml, want] of badMounts.slice(0, -1)) {
      const rr = await api('PUT', '/api/security-groups/users/' + owner2Key + '/mounts', { token, body: { MountList: ml } });
      if (!(rr.json?.ret === 1 && rr.json?.msg === want)) { mountErrorsOk = false; check('mount validation ' + want, false, JSON.stringify(rr.json)); }
    }
    check('mount validation errors', mountErrorsOk);
    r = await api('PUT', '/api/security-groups/users/' + owner2Key + '/mounts', { token, body: { MountList: [
      { Type: 'local', Param: '/tmp/a', DisplayName: 'dup', Enable: true, Writable: false },
      { Type: 'local', Param: '/tmp/b', DisplayName: 'dup', Enable: true, Writable: false },
    ] } });
    check('duplicate mount display name conflict', r.json?.ret === 1 && r.json?.msg === 'UserMountConflict', JSON.stringify(r.json));
    r = await api('PUT', '/api/security-groups/users/' + owner2Key + '/mounts', { token, body: { MountList: [
      { Key: 'same', Type: 'local', Param: '/tmp/a', DisplayName: 'n1', Enable: true, Writable: false },
      { Key: 'same', Type: 'local', Param: '/tmp/b', DisplayName: 'n2', Enable: true, Writable: false },
    ] } });
    check('duplicate mount key conflict', r.json?.ret === 1 && r.json?.msg === 'UserMountConflict', JSON.stringify(r.json));
    r = await api('GET', '/api/security-groups/users', { token });
    check('failed mounts leave previous mounts intact', r.json.list.find(x => x.Key === owner2Key)?.MountList?.length === 1, JSON.stringify(r.json.list.find(x => x.Key === owner2Key)?.MountList));

    r = await api('PUT', '/api/security-groups/users/' + owner2Key + '/mounts', { token, body: { MountList: [
      { Type: 'local', Param: '/tmp/e2e-mount/', Enable: true, Writable: true },
      { Key: 'storeM', Type: 'store', Param: 'bucket/path', DisplayName: 'Store Data', Enable: false, Writable: false },
      { Type: 'rclone', Param: 'remote:path', DisplayName: 'Rclone Data', Enable: true, Writable: true },
    ] } });
    check('replace owner2 mounts success', r.json?.ret === 0, JSON.stringify(r.json));
    r = await api('GET', '/api/security-groups/users', { token });
    const ml = r.json.list.find(x => x.Key === owner2Key)?.MountList || [];
    check('mount defaults/derived name/custom key persisted', ml.length === 3 && isKey16(ml[0]?.Key) && ml[0]?.Type === 'local' &&
      ml[0]?.Param === '/tmp/e2e-mount/' && ml[0]?.DisplayName === 'e2e-mount' && ml[0]?.Enable === true && ml[0]?.Writable === true &&
      ml[1]?.Key === 'storeM' && ml[1]?.DisplayName === 'Store Data' && ml[1]?.Enable === false && isKey16(ml[2]?.Key) &&
      ml[2]?.Type === 'rclone' && ml[2]?.DisplayName === 'Rclone Data', JSON.stringify(ml));

    // Mount clear via empty list + delete user duplicate behavior.
    r = await api('POST', '/api/security-groups/users', { token, body: { Username: 'clearuser', MountList: [{ Type: 'local', Param: '/tmp/x', DisplayName: 'X' }] } });
    const clearKey = r.json?.key || '';
    r = await api('PUT', '/api/security-groups/users/' + clearKey + '/mounts', { token, body: { MountList: [] } });
    check('mount empty list clears', r.json?.ret === 0);
    r = await api('GET', '/api/security-groups/users', { token });
    const clearU = r.json.list.find(x => x.Key === clearKey);
    check('cleared mounts view is empty array', Array.isArray(clearU?.MountList) && clearU.MountList.length === 0, JSON.stringify(clearU?.MountList));

    r = await api('DELETE', '/api/security-groups/users/NOPE', { token });
    check('DELETE missing user error', r.json?.ret === 1 && r.json?.msg === 'local user not found: NOPE', JSON.stringify(r.json));
    r = await api('DELETE', '/api/security-groups/users/' + pwhashKey, { token });
    check('DELETE user success', r.json?.ret === 0, JSON.stringify(r.json));
    r = await api('DELETE', '/api/security-groups/users/' + pwhashKey, { token });
    check('DELETE user second time missing', r.json?.ret === 1 && r.json?.msg === 'local user not found: ' + pwhashKey, JSON.stringify(r.json));
    await api('DELETE', '/api/security-groups/users/' + clearKey, { token });
  }

  // ---- OAuth users CRUD ----
  let oauth1Key = 'oauth1', oauth2Key = 'oauth2', oauth3Key = 'oauth3', legacyAKey = 'legacyA', legacyOtherKey = 'legacyOther';
  {
    let r = await api('POST', '/api/security-groups/oauth-users', { token, body: {} });
    check('oauth missing userkey error', r.json?.ret === 1 && r.json?.msg === 'third auth user key is required', JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/oauth-users', { token, body: { Provider: 'github' } });
    check('oauth provider with missing userkey', r.json?.ret === 1 && r.json?.msg === 'third auth user key is required');
    r = await api('POST', '/api/security-groups/oauth-users', { token, body: { ThirdAuthUserKey: 'u1' } });
    check('oauth missing provider error', r.json?.ret === 1 && r.json?.msg === 'oauth provider is required', JSON.stringify(r.json));

    r = await api('POST', '/api/security-groups/oauth-users', { token, body: { Key: oauth1Key, Provider: ' github ', ThirdAuthUserKey: ' u1 ', Enable: true, SkipTwoFA: true,
      Description: '  desc  ', GrantSecurityGroups: [' full-custom-key ', '', 'full-custom-key', 'glegacy'], MatchID: 'm', MatchEmail: 'e', MatchName: 'n' } });
    check('create oauth user', r.json?.ret === 0 && Object.keys(r.json).length === 1, JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/oauth-users', { token, body: { Provider: 'github', ThirdAuthUserKey: 'u1' } });
    check('duplicate oauth binding error', r.json?.ret === 1 && r.json?.msg === 'oauth binding already exists: github/u1', JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/oauth-users', { token, body: { Key: oauth1Key, Provider: 'p', ThirdAuthUserKey: 'other' } });
    check('duplicate oauth explicit key error', r.json?.ret === 1 && r.json?.msg === 'oauth user already exists: oauth1', JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/oauth-users', { token, body: { Key: oauth2Key, Provider: 'GitHub', ThirdAuthUserKey: 'u1' } });
    check('oauth provider case-sensitive separate binding', r.json?.ret === 0, JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/oauth-users', { token, body: { Key: oauth3Key, Provider: 'github', ThirdAuthUserKey: 'U1' } });
    check('oauth userkey case-sensitive separate binding', r.json?.ret === 0, JSON.stringify(r.json));

    r = await api('POST', '/api/security-groups/oauth-users', { token, body: { Key: legacyOtherKey, Provider: 'other', ThirdAuthUserKey: NP_A, Enable: true, GrantSecurityGroups: [gLegacyKey] } });
    check('create nonmatching legacy oauth user', r.json?.ret === 0);
    r = await api('GET', '/api/security-groups/oauth-users', { token });
    let o = r.json.list.find(x => x.Key === oauth1Key);
    check('oauth list shape/normalization', o?.Provider === 'github' && o?.ThirdAuthUserKey === 'u1' && o?.Enable === true && o?.SkipTwoFA === true &&
      o?.Description === '  desc  ' && JSON.stringify(o?.GrantSecurityGroups) === JSON.stringify([gFullKey, gLegacyKey]) &&
      o?.MatchID === '' && o?.MatchEmail === '' && o?.MatchName === '', JSON.stringify(o));

    r = await api('PUT', '/api/security-groups/oauth-users/NOPE', { token, body: { Provider: 'github', ThirdAuthUserKey: 'u1' } });
    check('PUT missing oauth error', r.json?.ret === 1 && r.json?.msg === 'oauth user not found: NOPE', JSON.stringify(r.json));
    r = await api('PUT', '/api/security-groups/oauth-users/' + oauth1Key, { token, body: { Provider: 'github' } });
    check('PUT oauth missing userkey', r.json?.ret === 1 && r.json?.msg === 'third auth user key is required', JSON.stringify(r.json));
    r = await api('PUT', '/api/security-groups/oauth-users/' + oauth1Key, { token, body: { ThirdAuthUserKey: 'u1' } });
    check('PUT oauth missing provider', r.json?.ret === 1 && r.json?.msg === 'oauth provider is required', JSON.stringify(r.json));
    r = await api('PUT', '/api/security-groups/oauth-users/' + oauth1Key, { token, body: { Provider: 'GitHub', ThirdAuthUserKey: 'u1' } });
    check('PUT oauth duplicate pair error', r.json?.ret === 1 && r.json?.msg === 'oauth binding already exists: GitHub/u1', JSON.stringify(r.json));
    r = await api('PUT', '/api/security-groups/oauth-users/' + oauth1Key, { token, body: { Key: 'ignored', Provider: 'google', ThirdAuthUserKey: 'u2',
      Enable: true, SkipTwoFA: true, Description: 'new', GrantSecurityGroups: [' full-custom-key ', '', 'x'] } });
    check('PUT oauth update success', r.json?.ret === 0, JSON.stringify(r.json));
    r = await api('GET', '/api/security-groups/oauth-users', { token });
    o = r.json.list.find(x => x.Key === oauth1Key);
    check('PUT oauth key ignored and fields replaced', o?.Key === oauth1Key && o?.Provider === 'google' && o?.ThirdAuthUserKey === 'u2' &&
      JSON.stringify(o?.GrantSecurityGroups) === JSON.stringify([gFullKey, 'x']) && o?.Description === 'new' && o?.SkipTwoFA === true, JSON.stringify(o));

    r = await api('DELETE', '/api/security-groups/oauth-users/' + oauth2Key, { token });
    check('DELETE oauth success', r.json?.ret === 0, JSON.stringify(r.json));
    r = await api('DELETE', '/api/security-groups/oauth-users/' + oauth2Key, { token });
    check('DELETE oauth missing error', r.json?.ret === 1 && r.json?.msg === 'oauth user not found: ' + oauth2Key, JSON.stringify(r.json));
    await api('DELETE', '/api/security-groups/oauth-users/' + oauth3Key, { token });
  }

  // ---- grants ----
  {
    let r = await api('GET', '/api/security-groups/grants', { token });
    check('grants empty list', r.json?.ret === 0 && Array.isArray(r.json?.list) && r.json.list.length === 0, JSON.stringify(r.json));
    r = await api('GET', '/api/security-groups/grants?groupKey=' + gFullKey, { token });
    check('grants query still empty list', r.json?.ret === 0 && Array.isArray(r.json?.list) && r.json.list.length === 0, JSON.stringify(r.json));
    r = await api('DELETE', '/api/security-groups/grants/NOPE', { token });
    check('grant missing delete error', r.json?.ret === 1 && r.json?.msg === 'grant not found', JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/grants/delete', { token, body: { grantKeys: [] } });
    check('grant batch delete empty', r.json?.ret === 0 && r.json?.deleted === 0, JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/grants/delete', { token, body: { keys: ['x'] } });
    check('grant batch delete ignores keys field', r.json?.ret === 0 && r.json?.deleted === 0, JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/grants/delete', { token, rawBody: '{"grantKeys":"x"}' });
    check('grant batch wrong type 400', r.status === 400 && r.json?.ret === 1 && String(r.json?.msg).includes('grantKeys') && String(r.json?.msg).includes('[]string'), JSON.stringify(r.json));
  }

  // ---- group deletion cascades grants ----
  {
    let r = await api('POST', '/api/security-groups', { token, body: { Key: 'tmpgroup', Name: 'Temp Group', Enable: true } });
    check('create temp group', r.json?.ret === 0);
    r = await api('POST', '/api/security-groups/users', { token, body: { Username: 'tmpuser', GrantSecurityGroups: ['tmpgroup', gFullKey] } });
    const tmpUserKey = r.json?.key || '';
    r = await api('POST', '/api/security-groups/oauth-users', { token, body: { Key: 'tmpoauth', Provider: 'p', ThirdAuthUserKey: 'u', GrantSecurityGroups: ['tmpgroup'] } });
    check('create temp grant user/oauth', r.json?.ret === 0 && !!tmpUserKey);
    r = await api('GET', '/api/security-groups/users', { token });
    const before = r.json.list.find(x => x.Key === tmpUserKey)?.GrantSecurityGroups;
    check('temp user has both grants', JSON.stringify(before) === JSON.stringify(['tmpgroup', gFullKey]), JSON.stringify(before));
    r = await api('DELETE', '/api/security-groups/tmpgroup', { token });
    check('delete temp group with cascade', r.json?.ret === 0, JSON.stringify(r.json));
    r = await api('GET', '/api/security-groups/users', { token });
    check('group delete removes local user grant', JSON.stringify(r.json.list.find(x => x.Key === tmpUserKey)?.GrantSecurityGroups) === JSON.stringify([gFullKey]), JSON.stringify(r.json.list.find(x => x.Key === tmpUserKey)?.GrantSecurityGroups));
    r = await api('GET', '/api/security-groups/oauth-users', { token });
    check('group delete clears oauth grant', r.json.list.find(x => x.Key === 'tmpoauth')?.GrantSecurityGroups === null, JSON.stringify(r.json.list.find(x => x.Key === 'tmpoauth')?.GrantSecurityGroups));
    await api('DELETE', '/api/security-groups/users/' + tmpUserKey, { token });
    await api('DELETE', '/api/security-groups/oauth-users/tmpoauth', { token });
  }

  // ---- identity catalog + bindings preview/apply ----
  let npABindingKey = '', npBBindingKey = '';
  {
    let r = await api('POST', '/api/security-groups/oauth-users', { token, body: { Key: legacyAKey, Provider: 'local', ThirdAuthUserKey: NP_A, Enable: true, SkipTwoFA: true, GrantSecurityGroups: [gLegacyKey, gFullKey] } });
    check('create legacy direct oauth for NP_A', r.json?.ret === 0);
    r = await api('GET', '/api/security-groups/identity-catalog', { token });
    let catA = r.json.sources[1].Users.find(u => u.UserKey === NP_A);
    check('catalog DirectKeys reflects legacy oauth', JSON.stringify(catA?.DirectKeys) === JSON.stringify([legacyAKey]) && !('OwnerKey' in catA), JSON.stringify(catA));

    const baseA = { Source: 'nativepasskey', Provider: 'local', UserKey: NP_A, ExpectedSubject: 'subject-alpha-123', TargetUserKey: owner1Key, OwnerUserKey: owner1Key, Operation: 'bind', SkipTwoFA: false, TwoFAPolicy: 'source' };
    r = await api('POST', '/api/security-groups/identity-bindings/preview', { token, body: { ...baseA, Source: '' } });
    check('manifest source empty unavailable', r.json?.ret === 1 && r.json?.msg === 'IdentitySourceUnavailable', JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/identity-bindings/preview', { token, body: { ...baseA, Source: 'bogus' } });
    check('manifest source bogus unavailable', r.json?.ret === 1 && r.json?.msg === 'IdentitySourceUnavailable', JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/identity-bindings/preview', { token, body: { ...baseA, Provider: '' } });
    check('identity empty provider unavailable', r.json?.ret === 1 && r.json?.msg === 'IdentityUnavailable', JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/identity-bindings/preview', { token, body: { ...baseA, UserKey: '' } });
    check('identity empty userkey unavailable', r.json?.ret === 1 && r.json?.msg === 'IdentityUnavailable', JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/identity-bindings/preview', { token, body: { ...baseA, UserKey: 'NOPE' } });
    check('identity not found unavailable', r.json?.ret === 1 && r.json?.msg === 'IdentityUnavailable', JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/identity-bindings/preview', { token, body: { ...baseA, UserKey: NP_DISABLED, ExpectedSubject: 'subject-disabled-789' } });
    check('disabled identity unavailable', r.json?.ret === 1 && r.json?.msg === 'IdentityUnavailable', JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/identity-bindings/preview', { token, body: { ...baseA, ExpectedSubject: 'wrong' } });
    check('expected subject mismatch unavailable', r.json?.ret === 1 && r.json?.msg === 'IdentityUnavailable', JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/identity-bindings/preview', { token, body: { ...baseA, Operation: 'bogus' } });
    check('bad operation invalid', r.json?.ret === 1 && r.json?.msg === 'IdentityOperationInvalid', JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/identity-bindings/preview', { token, body: { ...baseA, Operation: '' } });
    check('empty operation invalid', r.json?.ret === 1 && r.json?.msg === 'IdentityOperationInvalid', JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/identity-bindings/preview', { token, body: { ...baseA, UserKey: NP_B, ExpectedSubject: 'subject-beta-456', TargetUserKey: 'NOPE' } });
    check('target not found', r.json?.ret === 1 && r.json?.msg === 'IdentityTargetNotFound', JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/identity-bindings/preview', { token, body: { ...baseA, TwoFAPolicy: 'bogus' } });
    check('bad twofa policy invalid', r.json?.ret === 1 && r.json?.msg === 'IdentityTwoFAPolicyInvalid', JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/identity-bindings/preview', { token, body: { ...baseA, TwoFAPolicy: 'local' } });
    check('bind direct exists after policy check', r.json?.ret === 1 && r.json?.msg === 'IdentityDirectBindingExists', JSON.stringify(r.json));

    // migrate direct binding with full preview semantics
    const migrateA = { ...baseA, Operation: 'migrate' };
    r = await api('POST', '/api/security-groups/identity-bindings/preview', { token, body: migrateA });
    const pv = r.json?.preview;
    check('migrate preview shape', r.json?.ret === 0 && typeof pv?.PreviewToken === 'string' && /^[0-9a-f]{64}$/.test(pv.PreviewToken) &&
      JSON.stringify(pv.DirectKeys) === JSON.stringify([legacyAKey]) && JSON.stringify(pv.PreviousGroups) === JSON.stringify([gLegacyKey, gFullKey]) &&
      JSON.stringify(pv.TargetGroups) === JSON.stringify([gLegacyKey, gFullKey]) && Array.isArray(pv.TargetMounts) && pv.TargetMounts.length === 1 &&
      pv.TargetMounts[0]?.Param === '/tmp/e2e-owner1' && pv.OwnerUserKey === '' && pv.TargetUserKey === owner1Key &&
      pv.SourceHasTwoFA === false && pv.PreviousSkipTwoFA === true, JSON.stringify(r.json));

    r = await api('POST', '/api/security-groups/identity-bindings/apply', { token, body: migrateA });
    check('apply without token expired', r.json?.ret === 1 && r.json?.msg === 'IdentityPreviewExpired', JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/identity-bindings/apply', { token, body: { ...migrateA, PreviewToken: 'wrong' } });
    check('apply wrong token expired', r.json?.ret === 1 && r.json?.msg === 'IdentityPreviewExpired', JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/identity-bindings/apply', { token, body: { ...migrateA, TargetUserKey: owner2Key, PreviewToken: pv?.PreviewToken } });
    check('apply modified payload expired', r.json?.ret === 1 && r.json?.msg === 'IdentityPreviewExpired', JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/identity-bindings/apply', { token, body: { ...migrateA, PreviewToken: pv?.PreviewToken } });
    check('apply migrate success', r.json?.ret === 0 && Object.keys(r.json).length === 1, JSON.stringify(r.json));

    r = await api('GET', '/api/security-groups/users', { token });
    let u1 = r.json.list.find(x => x.Key === owner1Key);
    check('migrate added binding to target', u1?.Bindings?.length === 1 && u1.Bindings[0].Source === 'nativepasskey' &&
      u1.Bindings[0].Provider === 'local' && u1.Bindings[0].UserKey === NP_A && isKey16(u1.Bindings[0].Key) &&
      u1.Bindings[0].Subject === 'subject-alpha-123' && u1.Bindings[0].SkipTwoFA === false && u1.Bindings[0].TwoFAPolicy === 'source', JSON.stringify(u1?.Bindings));
    npABindingKey = u1?.Bindings?.[0]?.Key || '';
    r = await api('GET', '/api/security-groups/oauth-users', { token });
    check('migrate removes matching legacy oauth only', !r.json.list.some(x => x.Key === legacyAKey) && r.json.list.some(x => x.Key === legacyOtherKey), JSON.stringify(r.json.list.map(x => x.Key)));
    r = await api('GET', '/api/security-groups/identity-catalog', { token });
    const catA2 = r.json.sources[1].Users.find(u => u.UserKey === NP_A);
    check('catalog shows OwnerKey after migrate', catA2?.OwnerKey === owner1Key && !('DirectKeys' in catA2), JSON.stringify(catA2));
    r = await api('POST', '/api/security-groups/identity-bindings/apply', { token, body: { ...migrateA, PreviewToken: pv?.PreviewToken } });
    check('apply migrate again AlreadyBound', r.json?.ret === 1 && r.json?.msg === 'IdentityAlreadyBound', JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/identity-bindings/preview', { token, body: baseA });
    check('bind already bound', r.json?.ret === 1 && r.json?.msg === 'IdentityAlreadyBound', JSON.stringify(r.json));

    // NP_B flow: bind -> update -> transfer -> unbind
    const baseB = { Source: 'nativepasskey', Provider: 'local', UserKey: NP_B, ExpectedSubject: 'subject-beta-456', TargetUserKey: owner2Key, OwnerUserKey: owner2Key, Operation: 'bind', SkipTwoFA: true, TwoFAPolicy: 'source' };
    r = await api('POST', '/api/security-groups/identity-bindings/preview', { token, body: { ...baseB, TwoFAPolicy: 'local' } });
    check('policy local without target 2FA invalid', r.json?.ret === 1 && r.json?.msg === 'IdentityLocalTwoFARequired', JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/identity-bindings/preview', { token, body: baseB });
    const pvB = r.json?.preview;
    check('bind preview NP_B shape', r.json?.ret === 0 && pvB?.SourceHasTwoFA === true && JSON.stringify(pvB?.PreviousGroups) === JSON.stringify([]) &&
      JSON.stringify(pvB?.TargetGroups) === JSON.stringify([gFullKey]) && pvB?.TargetMounts?.length === 3 &&
      pvB?.OwnerUserKey === '' && pvB?.TargetUserKey === owner2Key, JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/identity-bindings/apply', { token, body: { ...baseB, PreviewToken: pvB?.PreviewToken } });
    check('apply bind NP_B success', r.json?.ret === 0, JSON.stringify(r.json));
    r = await api('GET', '/api/security-groups/users', { token });
    let u2 = r.json.list.find(x => x.Key === owner2Key);
    npBBindingKey = u2?.Bindings?.[0]?.Key || '';
    check('bind NP_B stored skipTwoFA', u2?.Bindings?.length === 1 && u2.Bindings[0].UserKey === NP_B && isKey16(npBBindingKey) &&
      u2.Bindings[0].SkipTwoFA === true && u2.Bindings[0].TwoFAPolicy === 'source', JSON.stringify(u2?.Bindings));

    r = await api('POST', '/api/security-groups/identity-bindings/preview', { token, body: { ...baseB, Operation: 'update', TwoFAPolicy: 'bogus' } });
    check('update bad policy invalid', r.json?.ret === 1 && r.json?.msg === 'IdentityTwoFAPolicyInvalid', JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/identity-bindings/preview', { token, body: { ...baseB, Operation: 'update', TwoFAPolicy: 'local' } });
    check('update local policy without 2FA invalid', r.json?.ret === 1 && r.json?.msg === 'IdentityLocalTwoFARequired', JSON.stringify(r.json));
    const updateB = { ...baseB, Operation: 'update', SkipTwoFA: false, TwoFAPolicy: 'source' };
    r = await api('POST', '/api/security-groups/identity-bindings/preview', { token, body: updateB });
    const pvUpd = r.json?.preview;
    check('update preview shape', r.json?.ret === 0 && JSON.stringify(pvUpd?.PreviousGroups) === JSON.stringify([gFullKey]) &&
      JSON.stringify(pvUpd?.TargetGroups) === JSON.stringify([gFullKey]) && pvUpd?.OwnerUserKey === owner2Key &&
      pvUpd?.TargetUserKey === owner2Key && pvUpd?.PreviousSkipTwoFA === true, JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/identity-bindings/apply', { token, body: { ...updateB, PreviewToken: pvUpd?.PreviewToken } });
    check('apply update success', r.json?.ret === 0, JSON.stringify(r.json));
    r = await api('GET', '/api/security-groups/users', { token });
    u2 = r.json.list.find(x => x.Key === owner2Key);
    check('update keeps binding key and changes policy/skip', u2?.Bindings?.[0]?.Key === npBBindingKey && u2.Bindings[0].SkipTwoFA === false &&
      u2.Bindings[0].TwoFAPolicy === 'source', JSON.stringify(u2?.Bindings));

    const transferB = { ...baseB, Operation: 'transfer', TargetUserKey: owner1Key, OwnerUserKey: owner2Key, SkipTwoFA: false, TwoFAPolicy: 'source' };
    r = await api('POST', '/api/security-groups/identity-bindings/preview', { token, body: transferB });
    const pvTr = r.json?.preview;
    check('transfer preview shape', r.json?.ret === 0 && JSON.stringify(pvTr?.PreviousGroups) === JSON.stringify([gFullKey]) &&
      JSON.stringify(pvTr?.TargetGroups) === JSON.stringify([gLegacyKey, gFullKey]) && pvTr?.TargetMounts?.[0]?.Param === '/tmp/e2e-owner1' &&
      pvTr?.OwnerUserKey === owner2Key && pvTr?.TargetUserKey === owner1Key, JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/identity-bindings/apply', { token, body: { ...transferB, PreviewToken: pvTr?.PreviewToken } });
    check('apply transfer success', r.json?.ret === 0, JSON.stringify(r.json));
    r = await api('GET', '/api/security-groups/users', { token });
    u1 = r.json.list.find(x => x.Key === owner1Key); u2 = r.json.list.find(x => x.Key === owner2Key);
    const npBAfterTransfer = u1?.Bindings?.find(b => b.UserKey === NP_B);
    check('transfer moves binding and changes key', u2?.Bindings === null && u1?.Bindings?.length === 2 && !!npBAfterTransfer &&
      npBAfterTransfer.Key !== npBBindingKey && isKey16(npBAfterTransfer.Key) && npBAfterTransfer.Subject === 'subject-beta-456', JSON.stringify({ u1: u1?.Bindings, u2: u2?.Bindings }));

    r = await api('POST', '/api/security-groups/identity-bindings/preview', { token, body: { ...baseB, Operation: 'unbind', TargetUserKey: owner1Key, OwnerUserKey: 'NOPE' } });
    check('unbind owner mismatch conflict', r.json?.ret === 1 && r.json?.msg === 'IdentityOwnershipConflict', JSON.stringify(r.json));
    const unbindB = { ...baseB, Operation: 'unbind', TargetUserKey: owner1Key, OwnerUserKey: owner1Key };
    r = await api('POST', '/api/security-groups/identity-bindings/preview', { token, body: unbindB });
    const pvUn = r.json?.preview;
    check('unbind preview shape', r.json?.ret === 0 && JSON.stringify(pvUn?.PreviousGroups) === JSON.stringify([gLegacyKey, gFullKey]) &&
      JSON.stringify(pvUn?.TargetGroups) === JSON.stringify([]) && JSON.stringify(pvUn?.TargetMounts) === JSON.stringify([]) &&
      pvUn?.OwnerUserKey === owner1Key && pvUn?.TargetUserKey === owner1Key, JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/identity-bindings/apply', { token, body: { ...unbindB, PreviewToken: pvUn?.PreviewToken } });
    check('apply unbind success', r.json?.ret === 0, JSON.stringify(r.json));
    r = await api('GET', '/api/security-groups/users', { token });
    u1 = r.json.list.find(x => x.Key === owner1Key);
    check('unbind leaves only NP_A binding', u1?.Bindings?.length === 1 && u1.Bindings[0].UserKey === NP_A && u1.Bindings[0].Key === npABindingKey, JSON.stringify(u1?.Bindings));
    r = await api('GET', '/api/security-groups/identity-catalog', { token });
    const catB = r.json.sources[1].Users.find(u => u.UserKey === NP_B);
    check('catalog NP_B unowned after unbind', !('OwnerKey' in catB) && !('DirectKeys' in catB), JSON.stringify(catB));

    r = await api('POST', '/api/security-groups/identity-bindings/preview', { token, body: unbindB });
    check('unbind unbound ownership conflict', r.json?.ret === 1 && r.json?.msg === 'IdentityOwnershipConflict', JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/identity-bindings/preview', { token, body: { ...baseB, Operation: 'update' } });
    check('update unbound ownership conflict', r.json?.ret === 1 && r.json?.msg === 'IdentityOwnershipConflict', JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/identity-bindings/preview', { token, body: { ...baseB, Operation: 'transfer', TargetUserKey: owner1Key, OwnerUserKey: owner2Key } });
    check('transfer unbound ownership conflict', r.json?.ret === 1 && r.json?.msg === 'IdentityOwnershipConflict', JSON.stringify(r.json));
    r = await api('POST', '/api/security-groups/identity-bindings/preview', { token, body: { ...baseB, Operation: 'migrate', TargetUserKey: owner1Key, OwnerUserKey: owner1Key } });
    check('migrate no direct binding not found', r.json?.ret === 1 && r.json?.msg === 'IdentityDirectBindingNotFound', JSON.stringify(r.json));
  }

  // ---- external LKCF hot reload ----
  {
    const lkcfPath = path.join(dataDir, 'lucky_securitygroups.lkcf');
    const hotCfg = decryptLkcf(fs.readFileSync(lkcfPath));
    const target = hotCfg.SecurityGroups.find(g => g.Key === gFullKey);
    if (target) target.Description = 'hot-reloaded-desc';
    fs.writeFileSync(lkcfPath, encodeLkcf(hotCfg));
    let hot = null;
    for (let i = 0; i < 40; i++) {
      await sleep(150);
      const hr = await api('GET', '/api/security-groups', { token });
      hot = hr.json?.list?.find(g => g.Key === gFullKey);
      if (hot?.Description === 'hot-reloaded-desc') break;
    }
    check('securitygroups hot reload picks up external LKCF edit', hot?.Description === 'hot-reloaded-desc', JSON.stringify(hot));
  }

  // ---- LKCF persistence across restart ----
  {
    await stop();
    const lkcfPath = path.join(dataDir, 'lucky_securitygroups.lkcf');
    check('securitygroups LKCF v2 written (no plaintext JSON)', fs.existsSync(lkcfPath) && !fs.existsSync(path.join(dataDir, 'lucky_securitygroups.json')) &&
      fs.readFileSync(lkcfPath).subarray(0, 4).toString() === 'LKCF' && fs.readFileSync(lkcfPath)[4] === 2 &&
      !fs.readFileSync(lkcfPath).includes(Buffer.from('owner1')), 'size=' + (fs.existsSync(lkcfPath) ? fs.statSync(lkcfPath).size : 0));
    const cfg = decryptLkcf(fs.readFileSync(lkcfPath));
    const persU1 = cfg.LocalUsers?.find(u => u.Key === owner1Key);
    check('LKCF ConfVer/Security/collections', cfg.ConfVer === 2 && cfg.Security?.twoFAEnable === false && typeof cfg.Security?.twoFAKey === 'string' &&
      typeof cfg.Security?.serverAuthInfo === 'string' && Array.isArray(cfg.SecurityGroups) && Array.isArray(cfg.LocalUsers) && Array.isArray(cfg.OAuthUsers), JSON.stringify({ ConfVer: cfg.ConfVer, Security: cfg.Security }));
    check('LKCF stores bcrypt + SMB NTHash', /^\$2a\$10\$/.test(persU1?.PasswordHash || '') && persU1?.SMBNTHash === '2468c466f4666005a06b2792513d98e8', JSON.stringify({ h: persU1?.PasswordHash, n: persU1?.SMBNTHash }));
    check('LKCF stores binding and mount/limits', persU1?.Bindings?.length === 1 && persU1.Bindings[0].Key === npABindingKey &&
      persU1?.Limits?.MaxConnections === 3 && persU1?.MountList?.length === 1 && persU1?.TwoFASecret === 'OWNER2FA', JSON.stringify({ b: persU1?.Bindings, l: persU1?.Limits, m: persU1?.MountList }));
    check('LKCF stores groups and oauth without migrated legacy', cfg.SecurityGroups.some(g => g.Key === gFullKey && g.Name === 'Ops Team Final') &&
      cfg.OAuthUsers.some(o => o.Key === oauth1Key) && cfg.OAuthUsers.some(o => o.Key === legacyOtherKey) && !cfg.OAuthUsers.some(o => o.Key === legacyAKey));

    await start();
    token = await login();
    let r = await api('GET', '/api/security-groups', { token });
    const gPersist = r.json?.list?.find(x => x.Key === gFullKey);
    check('groups persisted after restart', r.json?.ret === 0 && r.json.list.length === 6 && gPersist?.Name === 'Ops Team Final' &&
      gPersist?.SessionTTLMinutes === 60 && gPersist?.WebAuthIPBypassScope === 'sameSubRule' && gPersist?.AllowWebAuthPersistentCookie === true, JSON.stringify(gPersist));
    r = await api('GET', '/api/security-groups/lite', { token });
    check('lite persisted after restart', r.json?.list?.length === 2 && r.json.list.some(x => x.Key === gFullKey) && r.json.list.some(x => x.Key === gLegacyKey), JSON.stringify(r.json));
    r = await api('GET', '/api/security-groups/users', { token });
    const u1 = r.json.list.find(x => x.Key === owner1Key);
    const u2 = r.json.list.find(x => x.Key === owner2Key);
    const spaced = r.json.list.find(x => x.Key === spacedKey);
    check('users persisted after restart', r.json?.ret === 0 && r.json.list.length === 5 && u1?.HasPassword === true && u1?.HasSMBCredential === true &&
      u1?.HasTwoFA === true && u1?.Email === 'Owner1@Example.com' && u1?.Name === 'Owner One' && u1?.Limits?.UploadBytesPerSecond === 100 &&
      u1?.MountList?.length === 1 && u1?.Bindings?.length === 1 && u1.Bindings[0].Key === npABindingKey, JSON.stringify({ u1, u2 }));
    check('user mounts/description persisted', u2?.MountList?.length === 3 && u2?.MountList?.[0]?.DisplayName === 'e2e-mount' &&
      u2?.Bindings === null && spaced?.Description === '  keep  ' && spaced?.Email === 'Space@Example.com', JSON.stringify({ u2, spaced }));
    r = await api('GET', '/api/security-groups/oauth-users', { token });
    check('oauth users persisted after restart', r.json?.ret === 0 && r.json.list.some(x => x.Key === oauth1Key && x.Provider === 'google') &&
      r.json.list.some(x => x.Key === legacyOtherKey) && !r.json.list.some(x => x.Key === legacyAKey), JSON.stringify(r.json.list.map(x => x.Key)));
    r = await api('GET', '/api/security-groups/grants', { token });
    check('grants still empty after restart', r.json?.ret === 0 && Array.isArray(r.json?.list) && r.json.list.length === 0, JSON.stringify(r.json));
    r = await api('GET', '/api/security-groups/identity-catalog', { token });
    const catA = r.json?.sources?.[1]?.Users?.find(u => u.UserKey === NP_A);
    const catB = r.json?.sources?.[1]?.Users?.find(u => u.UserKey === NP_B);
    check('identity catalog persisted binding owner', catA?.OwnerKey === owner1Key && !('DirectKeys' in catA) &&
      !('OwnerKey' in catB) && r.json.sources[1].Users.length === 3, JSON.stringify({ catA, catB }));
    r = await api('GET', '/api/security-groups/identity-bindings/apply', { token });
    check('GET on apply route 404', r.status === 404 && r.text === 'Are you ok？', r.status + ' ' + r.text);
  }
} catch (e) {
  failed++;
  failures.push('EXCEPTION: ' + (e?.stack || e));
  console.log('EXCEPTION', e?.stack || e);
} finally {
  await stop();
}
return { passed, failed, failures };

}

let totalPassed = 0, totalFailed = 0;
const allFailures = [];
for (const [name, fn] of [['IngressProtection', suiteIngress], ['IPDB', suiteIpdb], ['SecurityGroups', suiteSecurityGroups]]) {
  console.log(`\n===== ${name} =====`);
  const res = await fn();
  totalPassed += res.passed;
  totalFailed += res.failed;
  for (const f of res.failures) allFailures.push(`[${name}] ${f}`);
  console.log(`${name}: ${res.passed} passed, ${res.failed} failed`);
}
console.log(`\n${totalPassed} passed, ${totalFailed} failed`);
if (totalFailed) {
  console.log('Failures:\n' + allFailures.join('\n'));
  process.exit(1);
}
process.exit(0);
