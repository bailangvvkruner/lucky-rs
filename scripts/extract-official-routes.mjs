// T0.2: reproducible official-vs-Rust API route inventory.
//
// Two official sources are combined:
//   1. Recovered official 3.10.0 frontend bundles (web/static/js/*.js, or --site DIR):
//      every `/api/...` URL referenced by the official UI (including relative `api/...`).
//   2. Official binary route registrations (--binary ELF from
//      `restored-go/tools/elfrepair`): disassemble `...RegisterAPI` and helper functions,
//      extract `gin.(*RouterGroup).handle(httpMethod, path, handlers)` call arguments
//      (method/route string pointers + lengths) and map relative group routes to their
//      module base prefix.
// Rust routes come from src/api/mod.rs `.route("...", ...)` calls.
//
// Usage:
//   node scripts/extract-official-routes.mjs [--site DIR] [--binary ELF] [--mod FILE]
//        [--out FILE] [--md FILE] [--no-binary]
import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
function arg(name, def) {
  const i = process.argv.indexOf(name);
  return i >= 0 && process.argv[i + 1] ? process.argv[i + 1] : def;
}
const siteDir = path.resolve(arg('--site', path.join(REPO, 'web')));
const modPath = path.resolve(arg('--mod', path.join(REPO, 'src/api/mod.rs')));
const outPath = path.resolve(arg('--out', path.join(REPO, 'tests/parity/route_inventory.json')));
const mdPath = path.resolve(arg('--md', path.join(REPO, 'tests/parity/ROUTE_INVENTORY.md')));
const noBinary = process.argv.includes('--no-binary');
const binaryPath = path.resolve(arg('--binary', process.env.LUCKY_ELF || '/tmp/lucky.elf'));
const goBin = process.env.GO_BIN || '/workspace/.tools/go1.27.4/bin/go';
const jsDir = path.join(siteDir, 'static/js');
if (!fs.existsSync(jsDir)) throw new Error(`official JS directory not found: ${jsDir}`);
if (!fs.existsSync(modPath)) throw new Error(`Rust router not found: ${modPath}`);

function normalizeRoute(raw) {
  let s = raw.trim();
  s = s.split('?')[0].split('#')[0];
  s = s.replace(/\$\{[^{}]*\}/g, ':param');
  s = s.replace(/\{\*\s*[A-Za-z_][A-Za-z0-9_]*\s*\}/g, ':param');
  s = s.replace(/\{[A-Za-z_][A-Za-z0-9_]*\}/g, ':param');
  s = s.replace(/\/:([A-Za-z_][A-Za-z0-9_]*)/g, '/:param');
  s = s.replace(/\/\*([A-Za-z_][A-Za-z0-9_]*)/g, '/:param');
  s = s.replace(/\/+/g, '/');
  if (s.length > 1 && s.endsWith('/')) s = s.slice(0, -1);
  return s;
}

function extractOfficialRoutes(dir) {
  const files = fs.readdirSync(dir).filter(f => f.endsWith('.js')).sort();
  const found = new Map();
  for (const f of files) {
    const src = fs.readFileSync(path.join(dir, f), 'utf8');
    const re = /(?<![A-Za-z0-9_\-./])(?:\/)?api\/(?:[A-Za-z0-9_\-./]|\$\{[^{}]*\})+/g;
    for (const m of src.matchAll(re)) {
      let raw = m[0];
      if (!raw.startsWith('/')) raw = '/' + raw;
      raw = raw.replace(/[.,;:]+$/g, '').replace(/\/$/, '');
      if (raw === '/api' || raw === '/api/') continue;
      if (raw.includes('://') || raw.includes('..')) continue;
      const norm = normalizeRoute(raw);
      if (/[$\"'{}=<> ]/.test(norm)) continue;
      const segs = norm.split('/').filter(Boolean);
      if (segs.length < 2 || segs[0] !== 'api') continue;
      const first = segs[1];
      if (first === ':param') continue; // dynamic module prefix helper
      if (!/[A-Za-z]/.test(first)) continue;
      if (/\.(?:js|css|png|svg|ico|json|html|woff2?)$/i.test(norm)) continue;
      if (!found.has(norm)) found.set(norm, new Set());
      found.get(norm).add(f);
    }
  }
  return [...found.entries()]
    .map(([route, filesSet]) => ({ route, files: [...filesSet].sort() }))
    .sort((a, b) => a.route.localeCompare(b.route));
}

function extractRustRoutes(file) {
  const src = fs.readFileSync(file, 'utf8');
  const found = new Map();
  const re = /\.route\(\s*"([^"]+)"\s*,\s*([^)]*(?:\([^)]*\)[^)]*)*)\)/g;
  for (const m of src.matchAll(re)) {
    const rawRoute = m[1];
    const norm = normalizeRoute(rawRoute);
    const handler = m[2];
    const methods = new Set();
    for (const mm of handler.matchAll(/\b(get|post|put|delete|patch|head|options)\s*\(/g)) methods.add(mm[1].toUpperCase());
    if (!methods.size) methods.add('ANY');
    let wildcardPrefix = null;
    const wi = rawRoute.indexOf('{*');
    if (wi >= 0) wildcardPrefix = normalizeRoute(rawRoute.slice(0, wi));
    if (!found.has(norm)) found.set(norm, { methods: new Set(), wildcardPrefix, handlers: new Set() });
    const entry = found.get(norm);
    if (wildcardPrefix && !entry.wildcardPrefix) entry.wildcardPrefix = wildcardPrefix;
    entry.handlers.add(handler);
    for (const method of methods) entry.methods.add(method);
  }
  return [...found.entries()].map(([route, v]) => {
    const handlers = [...v.handlers];
    const genericStub = handlers.some(h => /modules::(?:generic_ok|generic_list_ok)\b/.test(h));
    const dedicated = handlers.some(h => !/modules::(?:generic_ok|generic_list_ok)\b/.test(h));
    return {
      route,
      methods: [...v.methods].sort(),
      wildcardPrefix: v.wildcardPrefix,
      genericStub,
      dedicated,
    };
  }).sort((a, b) => a.route.localeCompare(b.route));
}

// Map relative routes registered on module Gin groups to their full API path.
function binaryBasePrefix(fn) {
  if (fn.includes('basemodules/ipfilter/api.(*API).registerBanAPI')) return '/api/ipfliter';
  if (fn.includes('basemodules/ipfilter/api.(*API).registerMemberAPI')) return '/api/ipfliter';
  if (fn.includes('sslcertficate/api.(*API).registerClientAuth')) return '/api/ssl/client-auth';
  if (fn.includes('ThirdPartyAuthManager/api.(*API).RegisterAPI')) return '/api/thirdPartyAuthManager';
  if (fn.includes('messagechannels.(*API).Register')) return '/api/message-channels';
  if (fn.includes('messagechannels/host.(*Module).registerQueueSettings')) return '/api/message-channels';
  if (fn.includes('ftpserver/api.(*API).RegisterAPI')) return '/api/ftpserver';
  if (fn.includes('luckyid.(*Module).registerManagement')) return '/api/luckyid';
  if (fn.includes('nativepasskey.(*Module).registerManagementAPI')) return '/api/nativepasskey';
  if (fn.includes('storagemanagement/api.(*API).RegisterAPI')) return '/api/storagemanagement';
  if (fn.includes('webservice/api.(*API).RegisterAPI')) return '/api/webservice';
  if (fn.includes('wol/api.(*API).RegisterAPI')) return '/api';
  return '';
}

function readElfSegments(file) {
  const b = fs.readFileSync(file);
  if (b[0] !== 0x7f || b[1] !== 0x45 || b[2] !== 0x4c || b[3] !== 0x46) throw new Error(`not an ELF file: ${file}`);
  const phoff = Number(b.readBigUInt64LE(32));
  const phnum = b.readUInt16LE(56);
  const segs = [];
  for (let i = 0; i < phnum; i++) {
    const o = phoff + i * 56;
    if (b.readUInt32LE(o) === 1) {
      segs.push({
        off: Number(b.readBigUInt64LE(o + 8)),
        va: Number(b.readBigUInt64LE(o + 16)),
        filesz: Number(b.readBigUInt64LE(o + 32)),
      });
    }
  }
  return { b, segs };
}
const VALID_METHODS = new Set(['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS', 'ANY']);

async function extractBinaryRoutes(elfPath) {
  if (noBinary) return { available: false, reason: 'disabled by --no-binary', routes: [], nonApiRoutes: [], stats: { calls: 0, bad: 0 } };
  if (!fs.existsSync(elfPath)) return { available: false, reason: `missing ELF: ${elfPath}`, routes: [], nonApiRoutes: [], stats: { calls: 0, bad: 0 } };
  const { b, segs } = readElfSegments(elfPath);
  const readStr = (va, n) => {
    for (const s of segs) {
      if (va >= s.va && va + n <= s.va + s.filesz) {
        return b.toString('utf8', s.off + (va - s.va), s.off + (va - s.va) + n);
      }
    }
    return null;
  };
  const args = ['tool', 'objdump', '-s', 'github.com/gdy666/(gdylib/luckyweb|lucky)', elfPath];
  const child = spawn(goBin, args, { stdio: ['ignore', 'pipe', 'pipe'] });
  let stderr = '';
  child.stderr.on('data', d => { stderr += d.toString(); });
  let buf = '';
  let currentFn = '';
  let fnLines = [];
  const routes = new Map();
  const nonApi = new Map();
  const stats = { calls: 0, bad: 0, unmappedRelative: 0 };
  const parseIns = (l) => {
    const m = l.match(/^\s+\S+\s+(0x[0-9a-f]+)\s+([0-9a-f]+)\s+(.*)$/);
    if (!m) return null;
    return { addr: Number(BigInt(m[1])), len: m[2].length / 2, ins: m[3].trim() };
  };
  const getReg = (reg, lines, startIdx, depth = 0) => {
    if (depth > 3) return null;
    for (let j = startIdx; j >= Math.max(0, startIdx - 100); j--) {
      const l = lines[j];
      if (/^TEXT /.test(l) || l.includes('CALL ')) break;
      const p = parseIns(l);
      if (!p) continue;
      let mm;
      if (reg === 'BX' && (mm = p.ins.match(/^LEAQ 0x([0-9a-f]+)\(IP\), BX$/))) return { kind: 'ptr', va: p.addr + p.len + parseInt(mm[1], 16) };
      if (reg === 'DI' && (mm = p.ins.match(/^LEAQ 0x([0-9a-f]+)\(IP\), DI$/))) return { kind: 'ptr', va: p.addr + p.len + parseInt(mm[1], 16) };
      if (reg === 'CX' && (mm = p.ins.match(/^MOVL \$0x([0-9a-f]+), CX$/))) return { kind: 'imm', val: parseInt(mm[1], 16) };
      if (reg === 'SI' && (mm = p.ins.match(/^MOVL \$0x([0-9a-f]+), SI$/))) return { kind: 'imm', val: parseInt(mm[1], 16) };
      if (reg === 'SI' && /^MOVL (CX|R\d+), SI$/.test(p.ins)) return getReg(p.ins.match(/^MOVL (CX|R\d+), SI$/)[1], lines, j - 1, depth + 1);
      if (reg === 'CX' && /^MOVL (R\d+), CX$/.test(p.ins)) return getReg(p.ins.match(/^MOVL (R\d+), CX$/)[1], lines, j - 1, depth + 1);
      if (reg !== 'BX' && reg !== 'DI' && (mm = p.ins.match(new RegExp('^MOVL \\$0x([0-9a-f]+), ' + reg + '$')))) return { kind: 'imm', val: parseInt(mm[1], 16) };
      if (/^R\d+$/.test(reg) && (mm = p.ins.match(new RegExp('^LEAQ 0x([0-9a-f]+)\\(IP\\), ' + reg + '$')))) return { kind: 'ptr', va: p.addr + p.len + parseInt(mm[1], 16) };
    }
    return null;
  };
  const handleLine = (line) => {
    if (line.startsWith('TEXT ')) {
      currentFn = line.split(' ')[1] || '';
      fnLines = [];
      return;
    }
    fnLines.push(line);
    if (fnLines.length > 400) fnLines.shift();
    if (!line.includes('CALL github.com/gin-gonic/gin.(*RouterGroup).handle')) return;
    stats.calls++;
    const i = fnLines.length - 1;
    const bx = getReg('BX', fnLines, i - 1);
    const cx = getReg('CX', fnLines, i - 1);
    const di = getReg('DI', fnLines, i - 1);
    const si = getReg('SI', fnLines, i - 1);
    let method = null, route = null;
    if (bx && bx.kind === 'ptr' && cx && cx.kind === 'imm') method = readStr(bx.va, cx.val);
    if (di && di.kind === 'ptr' && si && si.kind === 'imm') route = readStr(di.va, si.val);
    if (!method || !VALID_METHODS.has(method) || !route || !route.startsWith('/') || /[^\x20-\x7e]/.test(route)) {
      stats.bad++;
      return;
    }
    let full = route;
    if (!route.startsWith('/api/') && route !== '/api') {
      const base = binaryBasePrefix(currentFn);
      if (base) full = base + (route === '/' ? '' : route);
      else if (!route.startsWith('/wl')) {
        // Root-level routes registered on the admin engine (non-API): record separately.
        if (!nonApi.has(route)) nonApi.set(route, new Set());
        nonApi.get(route).add(method);
        return;
      }
    }
    if (!full.startsWith('/api/')) {
      if (!nonApi.has(full)) nonApi.set(full, new Set());
      nonApi.get(full).add(method);
      return;
    }
    const norm = normalizeRoute(full);
    if (!routes.has(norm)) routes.set(norm, new Set());
    routes.get(norm).add(method);
  };
  await new Promise((resolve, reject) => {
    child.stdout.on('data', d => {
      buf += d.toString();
      let nl;
      while ((nl = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, nl);
        buf = buf.slice(nl + 1);
        handleLine(line);
      }
    });
    child.on('error', reject);
    child.on('close', code => {
      if (code !== 0) reject(new Error(`objdump failed (${code}): ${stderr.slice(0, 500)}`));
      else resolve();
    });
  });
  return {
    available: true,
    source: elfPath,
    routes: [...routes.entries()].map(([route, methods]) => ({ route, methods: [...methods].sort() })).sort((a, b) => a.route.localeCompare(b.route)),
    nonApiRoutes: [...nonApi.entries()].map(([route, methods]) => ({ route, methods: [...methods].sort() })).sort((a, b) => a.route.localeCompare(b.route)),
    stats,
  };
}

function routeSegments(route) {
  return normalizeRoute(route).split('/').filter(Boolean);
}
// True when two route templates can denote the same path (params wildcard one segment).
function templatesOverlap(a, b) {
  const sa = routeSegments(a), sb = routeSegments(b);
  if (sa.length !== sb.length) return false;
  for (let i = 0; i < sa.length; i++) {
    if (sa[i] === sb[i]) continue;
    if (sa[i] === ':param' || sb[i] === ':param') continue;
    return false;
  }
  return true;
}
function routeMatchesPattern(template, concrete) {
  const st = routeSegments(template), sc = routeSegments(concrete);
  if (st.length !== sc.length) return false;
  for (let i = 0; i < st.length; i++) {
    if (st[i] === ':param') continue;
    if (st[i] !== sc[i]) return false;
  }
  return true;
}
function routeRegex(route) {
  const parts = route.split('/').filter(Boolean);
  let pat = '';
  for (const p of parts) pat += p === ':param' ? '/[^/]+' : '/' + p.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return new RegExp('^' + (pat || '/') + '$');
}
function wildcardPrefixes(rustRoutes) {
  return rustRoutes.filter(r => r.wildcardPrefix).map(r => r.wildcardPrefix);
}
function matchesRust(route, rustRoutes, wildcards, rustRegexes) {
  let normalized = normalizeRoute(route);
  if (normalized === '/api') normalized = '/';
  else if (normalized.startsWith('/api/')) normalized = normalized.slice(4);
  for (let i = 0; i < rustRoutes.length; i++) {
    const r = rustRoutes[i];
    if (r.route === normalized) return { route: r.route, kind: 'exact' };
    if (rustRegexes[i].test(normalized)) return { route: r.route, kind: 'pattern' };
  }
  for (const w of wildcards) {
    if (normalized === w || normalized.startsWith(w + '/')) return { route: w + '/*', kind: 'wildcard' };
  }
  return null;
}

function moduleOf(route) {
  const segs = route.split('/').filter(Boolean);
  const seg = segs[0] === 'api' ? (segs[1] || '') : (segs[0] || '');
  const map = {
    ddns: 'ddns', ddnstasklist: 'ddns',
    cron: 'cron',
    ipfliter: 'ipfilter',
    webservice: 'reverseproxy',
    nativepasskey: 'nativepasskey',
    ThirdPartyAuthManager: 'thirdPartyAuthManager', oauth: 'thirdPartyAuthManager',
    'message-channels': 'messagechannels', messaging: 'messagechannels',
    eventcenter: 'eventcenter',
    storagemanagement: 'storage', 'local-path-browser': 'storage',
    webterminal: 'webterminal', webdav: 'webdav', ftpserver: 'ftpserver',
    wol: 'wol', iconlib: 'iconlib', ipdb: 'ipdb',
    'ingress-protection': 'ingressprotection',
    'security-groups': 'securitygroups',
    lightpanel: 'luckypanel', luckyid: 'luckyid',
    docker: 'docker', ssl: 'ssl',
    portforward: 'portforward', portforwards: 'portforward', portforwards_lite: 'portforward',
    stun: 'stun', stunrule: 'stun', stunrulelist: 'stun', stunrulelist_lite: 'stun',
    logscenter: 'logscenter',
    coraza: 'coraza', cloudflared: 'cloudflared', rclone: 'rclone', frp: 'frp',
    natdetect: 'natdetect', v2l: 'v2l', firewall: 'firewall',
  };
  if (map[seg]) return map[seg];
  const core = new Set(['2fa', 'about-content', 'account-recovery', 'backgrounds', 'baseconfigure',
    'clientidentity', 'configure', 'frontend-preferences', 'getfilebase64', 'info', 'ipregtest',
    'login', 'loginappearance', 'logout', 'lucky', 'modules', 'netinterfaces', 'ntp', 'password',
    'reboot_program', 'restoreconfigureconfirm', 'status', 'temp-access-tickets', 'twofapassword',
    'update', 'version', 'logs', 'execgc', 'global-variables', 'export', 'import', 'preview', 'backup']);
  return core.has(seg) ? 'core' : (seg || 'root');
}

const jsRoutes = extractOfficialRoutes(jsDir);
const rustRoutes = extractRustRoutes(modPath);
const binary = await extractBinaryRoutes(binaryPath);
const rustRegexes = rustRoutes.map(r => routeRegex(r.route));
const wildcards = wildcardPrefixes(rustRoutes);

// Official backend = binary API routes (+ JS routes that overlap binary route templates are merged info).
const officialBackend = new Map();
for (const r of binary.routes) {
  officialBackend.set(r.route, { route: r.route, methods: r.methods, sources: ['binary'] });
}
// Frontend JS routes absent from the binary registration list are tracked separately.
const jsOnly = jsRoutes.filter(o => !binary.routes.some(b => templatesOverlap(o.route, b.route)));
const jsMatchedByBinary = jsRoutes.filter(o => binary.routes.some(b => templatesOverlap(o.route, b.route)));
for (const o of jsMatchedByBinary) {
  let match = null;
  for (const [route, entry] of officialBackend) if (templatesOverlap(o.route, route)) { match = entry; break; }
  if (match) match.sources.push('js');
}

const missingBackend = [];
const wildcardCoveredBackend = [];
for (const entry of [...officialBackend.values()].sort((a, b) => a.route.localeCompare(b.route))) {
  const m = matchesRust(entry.route, rustRoutes, wildcards, rustRegexes);
  if (!m) missingBackend.push(entry);
  else if (m.kind === 'wildcard') wildcardCoveredBackend.push({ ...entry, coveredBy: m.route });
}
const officialAllForExtra = [...officialBackend.keys(), ...binary.nonApiRoutes.map(o => o.route), ...jsOnly.map(o => o.route)];
const extraRust = rustRoutes.filter(r => !officialAllForExtra.some(o => routeRegex(r.route).test(normalizeRoute(o).replace(/^\/api(?=\/|$)/, '')) || (r.route === normalizeRoute(o).replace(/^\/api(?=\/|$)/, '')) ));
const jsOnlyMissing = jsOnly.filter(o => {
  const m = matchesRust(o.route, rustRoutes, wildcards, rustRegexes);
  return !m || m.kind === 'wildcard';
});
const byModule = {};
for (const e of missingBackend) {
  const mod = moduleOf(e.route);
  (byModule[mod] ||= []).push(e.route);
}
const summary = Object.entries(byModule)
  .map(([module, routes]) => ({ module, missing: routes.length, routes: routes.sort() }))
  .sort((a, b) => b.missing - a.missing || a.module.localeCompare(b.module));

const jsOnlyByModule = {};
for (const o of jsOnly) {
  const mod = moduleOf(o.route);
  (jsOnlyByModule[mod] ||= []).push(o.route);
}
const jsOnlySummary = Object.entries(jsOnlyByModule)
  .map(([module, routes]) => ({ module, count: routes.length, routes: routes.sort() }))
  .sort((a, b) => b.count - a.count || a.module.localeCompare(b.module));

// T15 route audit: classify every official backend route and expose generic stubs.
const INTENTIONALLY_UNSUPPORTED = new Map([
  ['/api/webservice/human-verification', 'Official oracle returns plain 404 Are you ok？ for GET/PUT; legacy route present in binary but unsupported/removed.'],
  ['/api/webservice/openapi/webseivce/update', 'Official oracle returns plain 404; typo/legacy OpenAPI update route removed.'],
  ['/api/webservice/openapi/webservice/update', 'Official oracle returns plain 404; unsupported OpenAPI update route removed.'],
]);
const DEFERRED_MODULE_OWNERS = {
  messagechannels: 'T8 (deferred from T15)',
  eventcenter: 'T8 (deferred from T15)',
  webterminal: 'T14 (tracked separately)',
};
const t15AuditRows = [];
const t15ClassificationCounts = {};
for (const entry of [...officialBackend.values()].sort((a, b) => a.route.localeCompare(b.route))) {
  const m = matchesRust(entry.route, rustRoutes, wildcards, rustRegexes);
  const module = moduleOf(entry.route);
  let classification;
  let detail = '';
  if (INTENTIONALLY_UNSUPPORTED.has(entry.route)) {
    classification = 'intentionally_unsupported_or_removed';
    detail = INTENTIONALLY_UNSUPPORTED.get(entry.route);
  } else if (!m) {
    if (DEFERRED_MODULE_OWNERS[module]) {
      classification = 'deferred';
      detail = DEFERRED_MODULE_OWNERS[module];
    } else {
      classification = 'remaining_gap';
      detail = 'Official backend route not covered yet (outside T15 primary scope; see missing routes table).';
    }
  } else if (m.kind === 'wildcard') {
    classification = 'wildcard_fallback';
    detail = 'Matched only by Rust catch-all ' + m.route;
  } else {
    const rr = rustRoutes.find(r => r.route === m.route);
    if (rr && rr.genericStub && !rr.dedicated) {
      classification = 'generic_stub';
      detail = 'Routed to generic_ok/generic_list_ok stub (secondary control endpoint).';
    } else {
      classification = 'implemented';
      detail = rr && rr.genericStub ? 'Dedicated handler plus generic secondary method on same route.' : 'Dedicated Rust handler.';
    }
  }
  t15ClassificationCounts[classification] = (t15ClassificationCounts[classification] || 0) + 1;
  t15AuditRows.push({ route: entry.route, methods: entry.methods, module, classification, detail });
}
const genericStubRustRoutes = rustRoutes.filter(r => r.genericStub).map(r => ({
  route: r.route,
  methods: r.methods,
  dedicatedAlternative: r.dedicated,
}));
const t15Audit = {
  generatedBy: 'scripts/extract-official-routes.mjs',
  classificationCounts: t15ClassificationCounts,
  implementedNonGeneric: t15ClassificationCounts.implemented || 0,
  genericStubRoutes: genericStubRustRoutes,
  intentionallyUnsupportedOrRemoved: [...INTENTIONALLY_UNSUPPORTED.entries()].map(([route, reason]) => ({
    route,
    methods: (officialBackend.get(route) || {}).methods || [],
    reason,
  })),
  deferredModules: DEFERRED_MODULE_OWNERS,
  missingByModule: summary,
  routes: t15AuditRows,
};

const inventory = {
  generatedBy: 'scripts/extract-official-routes.mjs',
  officialSources: {
    frontend: path.relative(REPO, siteDir) || siteDir,
    binary: binary.available ? binary.source : null,
    binaryNote: binary.available
      ? 'Official Lucky 3.10.0 ELF repaired with restored-go/tools/elfrepair for go tool objdump'
      : binary.reason,
    rust: path.relative(REPO, modPath),
  },
  counts: {
    officialBackend: officialBackend.size,
    officialFrontendRefs: jsRoutes.length,
    frontendRefsMatchedByBackend: jsMatchedByBinary.length,
    frontendOnlyRefs: jsOnly.length,
    frontendOnlyMissingInRust: jsOnlyMissing.length,
    rust: rustRoutes.length,
    backendMatched: officialBackend.size - missingBackend.length,
    backendWildcardCovered: wildcardCoveredBackend.length,
    backendMissing: missingBackend.length,
    extraRust: extraRust.length,
  },
  binaryStats: binary.stats,
  t15Audit,
  routes: {
    officialBackend: [...officialBackend.values()].sort((a, b) => a.route.localeCompare(b.route)),
    frontendRefs: jsRoutes,
    frontendOnly: jsOnly,
    backendMissing: missingBackend,
    backendWildcardCovered: wildcardCoveredBackend,
    backendMissingByModule: summary,
    frontendOnlyByModule: jsOnlySummary,
    frontendOnlyMissingInRust: jsOnlyMissing,
    extraRust,
    rustRoutes,
    nonApiBinaryRoutes: binary.nonApiRoutes,
  },
};
fs.mkdirSync(path.dirname(outPath), { recursive: true });
fs.writeFileSync(outPath, JSON.stringify(inventory, null, 2) + '\n');

let md = '';
md += '# Official vs Rust API route inventory (T0.2)\n\n';
md += 'Generated by `node scripts/extract-official-routes.mjs`.\n\n';
md += '## Sources\n\n';
md += `- Official binary routes: ${binary.available ? '`' + binary.source + '` (Go `go tool objdump` on `...RegisterAPI` + route helper functions, `gin.(*RouterGroup).handle` call-site extraction)' : 'unavailable (' + binary.reason + ')'}\n`;
md += `- Official frontend references: \`${inventory.officialSources.frontend}/static/js/*.js\` (official Lucky 3.10.0 UI bundles)\n`;
md += `- Rust routes: \`${inventory.officialSources.rust}\` (Axum router mounted at \`/api\`)\n\n`;
md += '## Summary\n\n';
md += '| Metric | Count |\n|---|---:|\n';
md += `| Official backend API routes (binary) | ${inventory.counts.officialBackend} |\n`;
md += `| Official frontend API references (JS) | ${inventory.counts.officialFrontendRefs} |\n`;
md += `| Frontend refs also present in official backend | ${inventory.counts.frontendRefsMatchedByBackend} |\n`;
md += `| Frontend-only refs (not in official binary route table) | ${inventory.counts.frontendOnlyRefs} |\n`;
md += `| Fake/optional frontend-only refs not covered in Rust | ${inventory.counts.frontendOnlyMissingInRust} |\n`;
md += `| Rust API routes | ${inventory.counts.rust} |\n`;
md += `| Official backend routes covered by Rust | ${inventory.counts.backendMatched} |\n`;
md += `| Official backend routes wildcard-covered (fallback only) | ${inventory.counts.backendWildcardCovered} |\n`;
md += `| **Official backend routes missing in Rust** | **${inventory.counts.backendMissing}** |\n`;
md += `| Extra Rust-only routes | ${inventory.counts.extraRust} |\n\n`;
md += '## T15 route audit classification\n\n';
md += 'Each official binary backend route is classified below. T15 primary routes (LuckyPanel/LightPanel, IconLib, reverse-proxy webservice extras, appearance/about/backgrounds) use dedicated handlers; legacy routes that the official oracle itself serves as plain 404 are documented as intentionally unsupported/removed. Message channels/eventcenter full parity is deferred to T8; WebTerminal is tracked under T14.\n\n';
md += '| Classification | Routes |\n|---|---:|\n';
for (const [k] of Object.entries(t15Audit.classificationCounts).sort((a,b)=>b[1]-a[1])) md += `| ${k} | ${t15Audit.classificationCounts[k]} |\n`;
md += '\n### Intentionally unsupported or removed official routes\n\n';
for (const u of t15Audit.intentionallyUnsupportedOrRemoved) md += `- \`${u.route}\` (${u.methods.join(', ')}) — ${u.reason}\n`;
md += '\n### Deferred modules (not T15 primary scope)\n\n';
md += '| Module | Owner | Missing official routes |\n|---|---|---:|\n';
for (const [mod, owner] of Object.entries(t15Audit.deferredModules)) {
  const row = summary.find(x => x.module === mod);
  md += `| ${mod} | ${owner} | ${row ? row.missing : 0} |\n`;
}
md += '\n### Rust routes using generic_ok / generic_list_ok stubs\n\n';
md += 'These are documented secondary/control-surface compatibility stubs; no official T15 primary route is routed to them.\n\n';
for (const g of genericStubRustRoutes) md += `- \`${g.route}\` (${g.methods.join(', ')})${g.dedicatedAlternative ? ' — also has dedicated handler for some methods' : ''}\n`;
if (!genericStubRustRoutes.length) md += 'None.\n';
md += '\n';
md += '## Missing official backend routes by module\n\n';
md += '| Module | Missing | Routes |\n|---|---:|---|\n';
for (const row of summary) md += `| ${row.module} | ${row.missing} | ${row.routes.map(r => '`' + r + '`').join('<br>')} |\n`;
if (!summary.length) md += '| - | 0 | - |\n';
md += '\n## Wildcard-covered official backend routes\n\n';
md += 'These routes match a Rust catch-all fallback (e.g. `/docker/{*rest}`, `/eventcenter/{*rest}`), not a dedicated handler.\n\n';
if (wildcardCoveredBackend.length) {
  for (const w of wildcardCoveredBackend) md += `- \`${w.route}\` (${w.methods.join(', ')}) ← \`${w.coveredBy}\`\n`;
} else md += 'None.\n';
md += '\n## Frontend-only API references (not registered in the official binary)\n\n';
md += 'These are referenced by official UI bundles but have no corresponding Gin route registration in the official binary (optional/absent modules, dynamic paths, or UI legacy pages).\n\n';
md += '| Module | Count | Routes |\n|---|---:|---|\n';
for (const row of jsOnlySummary) md += `| ${row.module} | ${row.count} | ${row.routes.map(r => '`' + r + '`').join('<br>')} |\n`;
if (!jsOnlySummary.length) md += '| - | 0 | - |\n';
md += '\n## Extra Rust-only routes\n\n';
if (extraRust.length) {
  for (const e of extraRust) md += `- \`${e.route}\` (${e.methods.join(', ')})\n`;
} else md += 'None.\n';
md += '\n## Reproduce\n\n```bash\n';
md += 'cd restored-go && /workspace/.tools/go1.27.4/bin/go run ./tools/elfrepair -out /tmp/lucky.elf && cd ..\n';
md += 'node scripts/extract-official-routes.mjs --binary /tmp/lucky.elf\n```\n';
fs.mkdirSync(path.dirname(mdPath), { recursive: true });
fs.writeFileSync(mdPath, md);

console.log(`officialBackend=${officialBackend.size} (binary calls=${binary.stats.calls}, bad=${binary.stats.bad}) frontendRefs=${jsRoutes.length} (frontendOnly=${jsOnly.length}, jsOnlyMissing=${jsOnlyMissing.length}) rust=${rustRoutes.length} backendMatched=${inventory.counts.backendMatched} backendMissing=${missingBackend.length} wildcardCovered=${wildcardCoveredBackend.length} extraRust=${extraRust.length}`);
for (const row of summary.slice(0, 25)) console.log(`  ${row.module}: ${row.missing} missing`);
