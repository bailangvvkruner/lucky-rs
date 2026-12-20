// Dedicated restored-go G16 ingressprotection module E2E.
// Exercises official ingress-protection API shapes and real behavior:
// capabilities/manifests, config CRUD + validation + sensitive CIDR confirmation,
// IP info exemption preview with a real IPDB text database, prefix blocks/unblocks
// (wide-prefix confirmation, loopback safety, expiry), history/recent decisions/clear,
// runtime metrics, connections/UDP sessions/close actions, and LKCF + history persistence.
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const ROOT = path.resolve(import.meta.dirname, '..');
const BIN = process.env.RESTORED_GO_BIN || path.join(ROOT, 'bin/lucky-restored');
const WEB = process.env.RESTORED_GO_WEB || '/workspace/lucky-official/site';
const HTTP_PORT = 19121;
const HTTPS_PORT = 19122;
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
  proc = spawn(BIN, ['-port', String(HTTP_PORT), '-https-port', String(HTTPS_PORT), '-cd', dataDir, '-web', WEB], {
    cwd: ROOT, env: { ...process.env, LUCKY_ADMIN_PASSWORD: PASSWORD }, stdio: ['ignore', 'pipe', 'pipe'],
  });
  proc.stdout.on('data', d => serverLog += d);
  proc.stderr.on('data', d => serverLog += d);
  const startAt = Date.now();
  while (Date.now() - startAt < 15000) {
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
  check('runtime endpoints mirror official listener/logical metadata', rt.endpoints?.length === 31 && adminHTTP?.module === 'luckyweb' &&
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
console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { console.log('Failures:\n' + failures.join('\n')); process.exit(1); }
process.exit(0);
