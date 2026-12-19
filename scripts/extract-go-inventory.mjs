// Extracts the Go source-file path and symbol inventory embedded in the
// locally unpacked official Lucky 3.10.0 binary. This produces reference data
// for reconstructing Go source; it does NOT extract source text.
// Usage: node scripts/extract-go-inventory.mjs [binary] [out.json]
import fs from 'node:fs';

const binPath = process.argv[2] || process.env.LUCKY_GO_BINARY || '/workspace/lucky-official/lucky.fixed';
const outPath = process.argv[3] || '';
const raw = fs.readFileSync(binPath);
const text = raw.toString('latin1');

// Recover source file paths visible in the Go pclntab/string tables.
const pathRe = /\b(?:[A-Za-z0-9_.-]+\/)*[A-Za-z0-9_.-]+\.go\b/g;
const sourcePaths = new Set();
for (const m of text.matchAll(pathRe)) {
  const p = m[0];
  if (p.endsWith('.go') && /github\.com\/gdy666|gdy666\/lucky|gdy666\/gdylib|luckyweb|gdylib|luckythird/.test(p)) {
    sourcePaths.add(p.startsWith('/') ? p : '/' + p);
  }
}

// Recover function/method/type names in github.com/gdy666/lucky.
const symRe = /github\.com\/gdy666\/lucky\/[A-Za-z0-9_./()*\[\]\-]+/g;
const symbols = new Set();
for (const m of text.matchAll(symRe)) {
  const v = m[0];
  if (v.length > 10) symbols.add(v);
}

const modules = {};
const packages = {};
for (const s of symbols) {
  const rest = s.slice('github.com/gdy666/lucky/'.length);
  const seg = rest.split('/');
  const mod = seg[0] || '(root)';
  modules[mod] = (modules[mod] || 0) + 1;
  // package path = full symbol minus trailing .func / .(*Type).Method tail
  const pkg = rest.replace(/\.[^/.]+$/, '').replace(/\.\([^)]*\)\.[^.]*$/, '');
  packages[pkg] = (packages[pkg] || 0) + 1;
}
const moduleSummary = Object.entries(modules).sort((a, b) => b[1] - a[1]);
const sourceFilesByTop = {};
for (const p of sourcePaths) {
  const clean = p.replace(/^\/+/, '');
  const parts = clean.split('/');
  const key = parts.slice(0, 3).join('/');
  sourceFilesByTop[key] = (sourceFilesByTop[key] || 0) + 1;
}

const inventory = {
  binary: binPath,
  binaryBytes: raw.length,
  sourcePathCount: sourcePaths.size,
  symbolCount: symbols.size,
  sourcePaths: [...sourcePaths].sort(),
  moduleSymbolCounts: Object.fromEntries(moduleSummary),
  sourcePathsByTop: sourceFilesByTop,
};
console.log(JSON.stringify({
  binary: binPath,
  binaryBytes: raw.length,
  sourcePathCount: inventory.sourcePathCount,
  symbolCount: inventory.symbolCount,
  moduleSymbolCounts: inventory.moduleSymbolCounts,
}, null, 2));
if (outPath) {
  fs.writeFileSync(outPath, JSON.stringify(inventory, null, 2));
  console.log('wrote', outPath);
}
