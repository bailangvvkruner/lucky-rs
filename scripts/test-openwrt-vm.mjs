#!/usr/bin/env node
// System-level smoke test for lucky-rs on OpenWrt x86_64.
//
// Boots an OpenWrt x86_64 combined image in QEMU, installs lucky-rs + web assets
// + scripts/openwrt/lucky.init inside the guest, starts it through procd and
// verifies the admin API and the official UI from the running OpenWrt system.
//
// Uses KVM automatically when /dev/kvm is available (with
// kernel-irqchip=split, needed on nested-KVM hosts); otherwise falls back to
// TCG. The OpenWrt image can be supplied with OPENWRT_IMAGE (local .img/.img.gz)
// or downloaded from OPENWRT_IMAGE_URL into the cache directory.
//
// Usage:
//   node scripts/test-openwrt-vm.mjs
//   OPENWRT_IMAGE=/path/openwrt.img.gz node scripts/test-openwrt-vm.mjs
//   OPENWRT_VM_ACCEL=tcg node scripts/test-openwrt-vm.mjs

import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const DEFAULT_IMAGE_URL =
  'https://downloads.openwrt.org/releases/24.10.4/targets/x86/64/openwrt-24.10.4-x86-64-generic-squashfs-combined.img.gz';
const LUCKY_BIN = path.resolve(process.env.LUCKY_BIN || path.join(ROOT, 'dist', 'lucky-rs-linux-x86_64-musl'));
const WEB_DIR = path.resolve(process.env.LUCKY_WEB_DIR || path.join(ROOT, 'web'));
const INIT_SCRIPT = path.resolve(process.env.LUCKY_INIT || path.join(ROOT, 'scripts', 'openwrt', 'lucky.init'));
const CACHE_DIR = path.resolve(process.env.OPENWRT_VM_CACHE || path.join(ROOT, '.cache', 'openwrt-vm'));
const QEMU_BIN = process.env.QEMU_SYSTEM_X86_64 || 'qemu-system-x86_64';
const ACCEL_PREF = (process.env.OPENWRT_VM_ACCEL || 'auto').toLowerCase();
const KVM_IRQCHIP = process.env.QEMU_KVM_IRQCHIP || 'split';
const GUEST_PORT = Number(process.env.OPENWRT_VM_GUEST_PORT || 16601);
const KEEP_WORKDIR = process.env.OPENWRT_VM_KEEP === '1';

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const stripAnsi = (s) => s.replace(/\x1b\[[0-9;?]*[ -/]*[@-~]/g, '');
const tail = (s, n = 80) => s.split(/\r?\n/).slice(-n).join('\n');

function assertInputs() {
  if (!fs.existsSync(LUCKY_BIN)) throw new Error(`lucky-rs binary not found: ${LUCKY_BIN}`);
  fs.accessSync(LUCKY_BIN, fs.constants.R_OK | fs.constants.X_OK);
  if (!fs.existsSync(WEB_DIR)) throw new Error(`web directory not found: ${WEB_DIR}`);
  if (!fs.existsSync(INIT_SCRIPT)) throw new Error(`OpenWrt init script not found: ${INIT_SCRIPT}`);
  const probe = spawnSync(QEMU_BIN, ['--version'], { encoding: 'utf8' });
  if (probe.error || probe.status !== 0) {
    throw new Error(`${QEMU_BIN} is required (install qemu-system-x86, or run scripts/docker-vm-test.sh)`);
  }
  const mkfs = spawnSync('mke2fs', ['-V'], { encoding: 'utf8' });
  if (mkfs.error || mkfs.status !== 0) {
    throw new Error('mke2fs is required to build the guest share disk (install e2fsprogs)');
  }
  const gz = spawnSync('gzip', ['--version'], { encoding: 'utf8' });
  if (gz.error || gz.status !== 0) {
    throw new Error('gzip is required to unpack OpenWrt .img.gz images');
  }
}

function isGzip(file) {
  const fd = fs.openSync(file, 'r');
  try {
    const b = Buffer.alloc(2);
    fs.readSync(fd, b, 0, 2, 0);
    return b[0] === 0x1f && b[1] === 0x8b;
  } finally {
    fs.closeSync(fd);
  }
}

async function ensureImage() {
  if (process.env.OPENWRT_IMAGE) {
    const p = path.resolve(process.env.OPENWRT_IMAGE);
    if (!fs.existsSync(p)) throw new Error(`OPENWRT_IMAGE not found: ${p}`);
    return p;
  }
  const url = process.env.OPENWRT_IMAGE_URL || DEFAULT_IMAGE_URL;
  await fsp.mkdir(CACHE_DIR, { recursive: true });
  const name = path.basename(new URL(url).pathname) || 'openwrt.img.gz';
  const dest = path.join(CACHE_DIR, name);
  if (fs.existsSync(dest) && fs.statSync(dest).size > 1024 * 1024) return dest;
  console.error(`[vm] downloading OpenWrt image: ${url}`);
  const res = await fetch(url);
  if (!res.ok) throw new Error(`failed to download OpenWrt image (${res.status} ${res.statusText}): ${url}`);
  const tmp = `${dest}.part`;
  await pipeline(Readable.fromWeb(res.body), fs.createWriteStream(tmp));
  await fsp.rename(tmp, dest);
  console.error(`[vm] cached image at ${dest} (${(fs.statSync(dest).size / 1024 / 1024).toFixed(1)} MiB)`);
  return dest;
}

async function materializeImage(src, work) {
  const out = path.join(work, 'openwrt.img');
  if (!isGzip(src)) {
    await fsp.copyFile(src, out);
    return out;
  }
  // Official OpenWrt combined .img.gz files carry trailing bytes after the
  // gzip member (gzip ignores them with "trailing garbage ignored", exit 2).
  // Node's zlib gunzip rejects that, so use gzip -dc and accept that exact exit.
  await new Promise((resolve, reject) => {
    const fd = fs.openSync(out, 'w');
    const proc = spawn('gzip', ['-dc', src], { stdio: ['ignore', fd, 'pipe'] });
    let stderr = '';
    proc.stderr.on('data', (d) => { stderr += d.toString(); });
    proc.on('error', (e) => { try { fs.closeSync(fd); } catch {} reject(e); });
    proc.on('close', (code) => {
      try { fs.closeSync(fd); } catch {}
      if (code === 0 || (code === 2 && /trailing garbage ignored/i.test(stderr))) {
        resolve();
      } else {
        reject(new Error(`gzip -dc failed (exit ${code}): ${stderr.trim()}`));
      }
    });
  });
  return out;
}

function pickFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const { port } = srv.address();
      srv.close(() => resolve(port));
    });
  });
}

function kvmUsable() {
  try {
    fs.accessSync('/dev/kvm', fs.constants.R_OK | fs.constants.W_OK);
    return true;
  } catch {
    return false;
  }
}

async function buildShareDisk(work) {
  const shareDir = path.join(work, 'share');
  await fsp.mkdir(shareDir, { recursive: true });
  await fsp.copyFile(LUCKY_BIN, path.join(shareDir, 'lucky-rs'));
  await fsp.chmod(path.join(shareDir, 'lucky-rs'), 0o755);
  await fsp.cp(WEB_DIR, path.join(shareDir, 'web'), { recursive: true });
  await fsp.copyFile(INIT_SCRIPT, path.join(shareDir, 'lucky.init'));
  await fsp.chmod(path.join(shareDir, 'lucky.init'), 0o755);

  const setup = `#!/bin/sh
set -x
mkdir -p /etc/lucky-web /etc/lucky
cp /mnt/lucky-rs /usr/bin/lucky-rs
chmod 755 /usr/bin/lucky-rs
cp -a /mnt/web/. /etc/lucky-web/
if [ -x /etc/init.d/lucky ]; then
    /etc/init.d/lucky stop 2>/dev/null || true
    /etc/init.d/lucky disable 2>/dev/null || true
fi
cp /mnt/lucky.init /etc/init.d/lucky
chmod 755 /etc/init.d/lucky
/etc/init.d/lucky enable 2>/dev/null || true
i=0
while [ "$i" -lt 40 ]; do
    [ -e /sys/class/net/br-lan ] && break
    sleep 1
    i=$((i + 1))
done
ip addr add 10.0.2.15/24 dev br-lan 2>/dev/null || true
ip link set br-lan up 2>/dev/null || true
/etc/init.d/lucky restart || /etc/init.d/lucky start
echo __LUCKY_VM_SETUP_DONE__
`;
  await fsp.writeFile(path.join(shareDir, 'setup.sh'), setup, { mode: 0o755 });

  const shareImg = path.join(work, 'share.img');
  const mk = spawnSync('mke2fs', ['-q', '-t', 'ext4', '-b', '4096', '-d', shareDir, shareImg, '32768'], {
    encoding: 'utf8',
  });
  if (mk.status !== 0) {
    throw new Error(`mke2fs failed: ${mk.stderr || mk.stdout || `status ${mk.status}`}`);
  }
  return shareImg;
}

function buildQemuArgs({ accel, image, shareImg, port }) {
  const args = [
    '-machine',
    accel === 'kvm' ? `q35,accel=kvm,kernel-irqchip=${KVM_IRQCHIP}` : 'q35,accel=tcg',
    '-cpu',
    process.env.OPENWRT_VM_CPU || (accel === 'kvm' ? 'host' : 'qemu64'),
    '-m', '1024',
    '-smp', '2',
    '-drive', `file=${image},if=virtio,format=raw,index=0,media=disk`,
    '-drive', `file=${shareImg},if=virtio,format=raw,index=1,media=disk`,
    '-netdev', `user,id=net0,hostfwd=tcp:127.0.0.1:${port}-10.0.2.15:${GUEST_PORT}`,
    '-device', 'virtio-net-pci,netdev=net0',
    '-display', 'none',
    '-serial', 'stdio',
    '-monitor', 'none',
    '-no-reboot',
  ];
  return args;
}

async function waitForHttp(url, timeoutMs) {
  const deadline = Date.now() + timeoutMs;
  let lastError = null;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(url, { signal: AbortSignal.timeout(2500) });
      if (res.ok) return { status: res.status, text: await res.text() };
    } catch (e) {
      lastError = e;
    }
    await sleep(500);
  }
  throw new Error(`timed out waiting for ${url}${lastError ? ` (${lastError.message})` : ''}`);
}

async function runTest({ image, port, accel }) {
  const work = await fsp.mkdtemp(path.join(os.tmpdir(), 'lucky-openwrt-vm-'));
  let qemu = null;
  let serial = '';
  let logStream = null;
  let serialLogPath = path.join(work, 'serial.log');

  try {
    const rootfs = await materializeImage(image, work);
    const shareImg = await buildShareDisk(work);
    const qemuArgs = buildQemuArgs({ accel, image: rootfs, shareImg, port });
    console.error(`[vm] starting OpenWrt VM (accel=${accel}, image=${path.basename(image)}, port=${port})`);
    console.error(`[vm] ${QEMU_BIN} ${qemuArgs.join(' ')}`);

    logStream = fs.createWriteStream(serialLogPath);
    qemu = spawn(QEMU_BIN, qemuArgs, { stdio: ['pipe', 'pipe', 'pipe'] });
    let spawnError = null;
    qemu.on('error', (e) => { spawnError = e; });
    qemu.stdin.on('error', () => {});
    qemu.stdout.on('data', (d) => { const s = d.toString(); serial += s; logStream.write(s); });
    qemu.stderr.on('data', (d) => { const s = d.toString(); serial += s; logStream.write(s); });

    const bootStart = Date.now();
    const checkAlive = () => {
      if (spawnError) throw spawnError;
      if (qemu.exitCode !== null) {
        throw new Error(`QEMU exited early with code ${qemu.exitCode}\n${tail(stripAnsi(serial))}`);
      }
    };
    const waitSerial = async (re, timeoutMs, label) => {
      const deadline = Date.now() + timeoutMs;
      while (Date.now() < deadline) {
        checkAlive();
        if (re.test(stripAnsi(serial))) return;
        await sleep(100);
      }
      checkAlive();
      throw new Error(`timed out waiting for ${label}\n${tail(stripAnsi(serial))}`);
    };

    await waitSerial(
      /Please press Enter to activate this console|login:|root@[^#]*#/,
      180000,
      'OpenWrt boot console',
    );
    if (/Please press Enter to activate this console/.test(stripAnsi(serial))) {
      qemu.stdin.write('\n');
    } else if (/login:/.test(stripAnsi(serial)) && !/root@[^#]*#/.test(stripAnsi(serial))) {
      qemu.stdin.write('root\n');
    }
    await waitSerial(/root@[^#]*#/, 60000, 'root shell prompt');
    const bootMs = Date.now() - bootStart;

    qemu.stdin.write('mkdir -p /mnt; mount /dev/vdb /mnt; sh /mnt/setup.sh\n');
    await waitSerial(/(^|\r?\n)__LUCKY_VM_SETUP_DONE__\r?\n/, 90000, 'guest lucky-rs setup');
    console.error('[vm] guest installed lucky-rs and started /etc/init.d/lucky');

    const base = `http://127.0.0.1:${port}`;
    const loginPage = await waitForHttp(`${base}/LoginPageConfig`, 90000);
    let loginJson;
    try {
      loginJson = JSON.parse(loginPage.text);
    } catch {
      throw new Error(`/LoginPageConfig returned non-JSON: ${loginPage.text.slice(0, 200)}`);
    }
    if (loginJson.ret !== 0) {
      throw new Error(`/LoginPageConfig returned ret=${loginJson.ret}: ${loginPage.text.slice(0, 200)}`);
    }

    const ui = await waitForHttp(`${base}/`, 15000);
    if (!/<html|<!doctype html/i.test(ui.text) || !/lucky_main-/.test(ui.text)) {
      throw new Error(`official UI was not served from /etc/lucky-web (len=${ui.text.length})`);
    }
    console.error(`[vm] /LoginPageConfig -> 200 ret=0; official UI served (${ui.text.length} bytes)`);

    // Confirm procd is actually supervising the lucky-rs process in the guest.
    qemu.stdin.write('pid=$(ps | awk \'/lucky-rs/ && !/awk/ {print $1; exit}\'); echo "LUCKY_PID:$pid"; echo __LUCKY_VM_PROBE_DONE__\n');
    await waitSerial(/(^|\r?\n)__LUCKY_VM_PROBE_DONE__\r?\n/, 15000, 'guest process probe');
    const pidMatch = stripAnsi(serial).match(/(?:^|\r?\n)LUCKY_PID:(\d+)/);
    if (!pidMatch) throw new Error('lucky-rs process was not found in the guest');

    console.error(
      `[vm] PASS: OpenWrt ${accel === 'kvm' ? 'KVM' : 'TCG'} boot ${(bootMs / 1000).toFixed(1)}s, ` +
      `lucky-rs pid ${pidMatch[1]}, HTTP API + official UI OK`,
    );
    return { bootMs, accel, pid: pidMatch[1] };
  } catch (err) {
    if (qemu) {
      try { qemu.kill('SIGTERM'); } catch {}
      await new Promise((resolve) => {
        if (qemu.exitCode !== null) return resolve();
        qemu.once('exit', resolve);
        setTimeout(() => { try { qemu.kill('SIGKILL'); } catch {} resolve(); }, 3000);
      });
    }
    let serialTail = '';
    try { serialTail = tail(stripAnsi(serial)); } catch {}
    console.error('[vm] FAILED:', err.message);
    if (serialTail) console.error(`[vm] serial tail:\n${serialTail}`);
    if (KEEP_WORKDIR) console.error(`[vm] workdir kept: ${work} (serial log: ${serialLogPath})`);
    throw err;
  } finally {
    if (logStream) logStream.end();
    if (qemu) {
      try { qemu.kill('SIGTERM'); } catch {}
      await new Promise((resolve) => {
        if (qemu.exitCode !== null) return resolve();
        qemu.once('exit', resolve);
        setTimeout(() => { try { qemu.kill('SIGKILL'); } catch {} resolve(); }, 2000);
      });
    }
    if (!KEEP_WORKDIR) await fsp.rm(work, { recursive: true, force: true });
  }
}

async function main() {
  assertInputs();
  let accel = ACCEL_PREF;
  if (accel === 'auto') accel = kvmUsable() ? 'kvm' : 'tcg';
  if (accel === 'kvm' && !kvmUsable()) {
    throw new Error('/dev/kvm is not readable/writable by this user; pass OPENWRT_VM_ACCEL=tcg or expose /dev/kvm');
  }
  if (!['kvm', 'tcg'].includes(accel)) {
    throw new Error(`invalid OPENWRT_VM_ACCEL=${ACCEL_PREF} (expected auto, kvm or tcg)`);
  }
  const image = await ensureImage();
  const port = await pickFreePort();
  await runTest({ image, port, accel });
}

main().catch((err) => {
  console.error(`[vm] ERROR: ${err.message}`);
  process.exit(1);
});
