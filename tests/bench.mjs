#!/usr/bin/env node
// Lightweight keep-alive HTTP benchmark for the Rust admin/API server and proxies.
// Usage: node tests/bench.mjs [url] [concurrency] [seconds]
// Default: http://127.0.0.1:16601/lucky/manifest.webmanifest
import http from 'node:http';
import { performance } from 'node:perf_hooks';

const target = process.argv[2] || 'http://127.0.0.1:16601/lucky/manifest.webmanifest';
const concurrency = Number(process.argv[3] || 64);
const durationSec = Number(process.argv[4] || 5);
const url = new URL(target);
const agent = new http.Agent({ keepAlive: true, maxSockets: concurrency, maxFreeSockets: concurrency });

let done = false;
let total = 0, errors = 0;
const latencies = [];
const started = performance.now();
const deadline = started + durationSec * 1000;

function oneRequest() {
  return new Promise((resolve) => {
    const t0 = performance.now();
    const req = http.request(url, { agent, method: 'GET' }, (res) => {
      res.resume();
      res.on('end', () => {
        const dt = performance.now() - t0;
        if (res.statusCode >= 200 && res.statusCode < 400) { total++; latencies.push(dt); }
        else errors++;
        resolve();
      });
    });
    req.on('error', () => { errors++; resolve(); });
    req.end();
  });
}

async function worker() {
  while (!done && performance.now() < deadline) await oneRequest();
}

(async () => {
  const workers = Array.from({ length: concurrency }, () => worker());
  setTimeout(() => { done = true; }, durationSec * 1000);
  await Promise.all(workers);
  const elapsed = (performance.now() - started) / 1000;
  latencies.sort((a, b) => a - b);
  const pct = (p) => latencies.length ? latencies[Math.min(latencies.length - 1, Math.floor(latencies.length * p))] : 0;
  console.log(JSON.stringify({
    target, concurrency, seconds: elapsed,
    requests: total, errors,
    rps: Math.round(total / elapsed),
    latency_ms: { avg: latencies.length ? +(latencies.reduce((a, b) => a + b, 0) / latencies.length).toFixed(3) : 0, p50: +pct(0.5).toFixed(3), p95: +pct(0.95).toFixed(3), p99: +pct(0.99).toFixed(3), max: +pct(1).toFixed(3) },
    status: total > 0 ? 'ok' : 'no-requests'
  }, null, 2));
  agent.destroy();
})();
