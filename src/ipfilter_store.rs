//! Minimal goleveldb-wire-compatible LevelDB reader/writer for IPFilter.
//!
//! Port of restored-go/ipfilter_store.go. Reads official `.ldb` tables
//! (including Snappy-compressed blocks) and `.log` journals, and writes a
//! manifest + write-ahead journal layout that the official binary and
//! restored-go can open. Keys/values are exposed as an in-memory map; the
//! store is intentionally tiny because IPFilter databases are small.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

type KvMap = BTreeMap<String, Vec<u8>>;

fn ldb_varint(b: &[u8]) -> (u64, usize) {
    let mut x: u64 = 0;
    let mut s: u32 = 0;
    for (i, &c) in b.iter().enumerate() {
        if c < 0x80 {
            return (x | ((c as u64) << s), i + 1);
        }
        x |= ((c & 0x7f) as u64) << s;
        s += 7;
        if s >= 64 {
            break;
        }
    }
    (0, 0)
}

fn ldb_append_varint(dst: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        dst.push(((v as u8) & 0x7f) | 0x80);
        v >>= 7;
    }
    dst.push(v as u8);
}

fn ldb_append_len_prefixed(dst: &mut Vec<u8>, s: &[u8]) {
    ldb_append_varint(dst, s.len() as u64);
    dst.extend_from_slice(s);
}

fn ldb_parse_block(data: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
    if data.len() < 4 {
        return Vec::new();
    }
    let n = u32::from_le_bytes([
        data[data.len() - 4],
        data[data.len() - 3],
        data[data.len() - 2],
        data[data.len() - 1],
    ]) as usize;
    if n == 0 || n.saturating_mul(4).saturating_add(4) > data.len() {
        return Vec::new();
    }
    let body = &data[..data.len() - 4 - n * 4];
    let mut out = Vec::new();
    let mut prev: Vec<u8> = Vec::new();
    let mut pos = 0usize;
    while pos < body.len() {
        let (shared, k1) = ldb_varint(&body[pos..]);
        if k1 == 0 {
            break;
        }
        let (non_shared, k2) = ldb_varint(&body[pos + k1..]);
        if k2 == 0 {
            break;
        }
        let (val_len, k3) = ldb_varint(&body[pos + k1 + k2..]);
        if k3 == 0 {
            break;
        }
        let p = pos + k1 + k2 + k3;
        let ns = non_shared as usize;
        let vl = val_len as usize;
        if p.saturating_add(ns).saturating_add(vl) > body.len() {
            break;
        }
        let mut key = Vec::with_capacity(shared as usize + ns);
        if (shared as usize) <= prev.len() {
            key.extend_from_slice(&prev[..shared as usize]);
        }
        key.extend_from_slice(&body[p..p + ns]);
        let val = body[p + ns..p + ns + vl].to_vec();
        out.push((key.clone(), val));
        prev = key;
        pos = p + ns + vl;
    }
    out
}

fn snappy_decode(input: &[u8]) -> Result<Vec<u8>, String> {
    if input.is_empty() {
        return Ok(Vec::new());
    }
    let (expected, mut pos) = ldb_varint(input);
    if pos == 0 {
        return Err("snappy: bad length".into());
    }
    let expected = expected as usize;
    let mut out: Vec<u8> = Vec::with_capacity(expected.min(64 << 20));
    while pos < input.len() {
        let tag = input[pos];
        pos += 1;
        match tag & 0x03 {
            0 => {
                let mut len = (tag >> 2) as usize;
                if len < 60 {
                    len += 1;
                } else {
                    let extra = len - 59;
                    if extra > 4 || pos + extra > input.len() {
                        return Err("snappy: bad literal length".into());
                    }
                    let mut v = 0usize;
                    for i in 0..extra {
                        v |= (input[pos + i] as usize) << (8 * i);
                    }
                    pos += extra;
                    len = v + 1;
                }
                if pos + len > input.len() {
                    return Err("snappy: literal overrun".into());
                }
                out.extend_from_slice(&input[pos..pos + len]);
                pos += len;
            }
            1 => {
                if pos >= input.len() {
                    return Err("snappy: copy1 overrun".into());
                }
                let len = 4 + ((tag >> 2) & 0x07) as usize;
                let offset = (((tag >> 5) as usize) << 8) | input[pos] as usize;
                pos += 1;
                snappy_copy(&mut out, offset, len)?;
            }
            2 => {
                if pos + 2 > input.len() {
                    return Err("snappy: copy2 overrun".into());
                }
                let len = 1 + (tag >> 2) as usize;
                let offset = input[pos] as usize | ((input[pos + 1] as usize) << 8);
                pos += 2;
                snappy_copy(&mut out, offset, len)?;
            }
            _ => {
                if pos + 4 > input.len() {
                    return Err("snappy: copy4 overrun".into());
                }
                let len = 1 + (tag >> 2) as usize;
                let offset = input[pos] as usize
                    | ((input[pos + 1] as usize) << 8)
                    | ((input[pos + 2] as usize) << 16)
                    | ((input[pos + 3] as usize) << 24);
                pos += 4;
                snappy_copy(&mut out, offset, len)?;
            }
        }
    }
    if out.len() != expected {
        return Err(format!("snappy: length mismatch {} != {}", out.len(), expected));
    }
    Ok(out)
}

fn snappy_copy(out: &mut Vec<u8>, offset: usize, len: usize) -> Result<(), String> {
    if offset == 0 || offset > out.len() {
        return Err("snappy: bad offset".into());
    }
    for _ in 0..len {
        let b = out[out.len() - offset];
        out.push(b);
    }
    Ok(())
}

fn ldb_read_table<F: FnMut(&[u8], &[u8], u64, bool)>(path: &Path, emit: &mut F) {
    let b = match fs::read(path) {
        Ok(v) => v,
        Err(_) => return,
    };
    if b.len() < 48 {
        return;
    }
    let footer = &b[b.len() - 48..];
    let (_, n1) = ldb_varint(footer);
    if n1 == 0 {
        return;
    }
    let (_, n2) = ldb_varint(&footer[n1..]);
    if n2 == 0 {
        return;
    }
    let (idx_off, n3) = ldb_varint(&footer[n1 + n2..]);
    if n3 == 0 {
        return;
    }
    let (idx_size, n4) = ldb_varint(&footer[n1 + n2 + n3..]);
    if n4 == 0 {
        return;
    }
    let read_block = |off: u64, size: u64| -> Vec<(Vec<u8>, Vec<u8>)> {
        let off = off as usize;
        let size = size as usize;
        if off.saturating_add(size).saturating_add(5) > b.len() {
            return Vec::new();
        }
        let raw = &b[off..off + size];
        let typ = b[off + size];
        let decoded: Vec<u8>;
        let raw = if typ == 1 {
            match snappy_decode(raw) {
                Ok(v) => {
                    decoded = v;
                    &decoded[..]
                }
                Err(_) => return Vec::new(),
            }
        } else if typ == 0 {
            raw
        } else {
            return Vec::new();
        };
        ldb_parse_block(raw)
    };
    for e in read_block(idx_off, idx_size) {
        let (o, k) = ldb_varint(&e.1);
        if k == 0 {
            continue;
        }
        let (s, k2) = ldb_varint(&e.1[k..]);
        if k2 == 0 {
            continue;
        }
        for x in read_block(o, s) {
            let ik = &x.0;
            if ik.len() < 8 {
                continue;
            }
            let tag = u64::from_le_bytes(ik[ik.len() - 8..].try_into().unwrap());
            let typ = tag & 0xff;
            let seq = tag >> 8;
            emit(&ik[..ik.len() - 8], &x.1, seq, typ == 0);
        }
    }
}

fn ldb_read_log<F: FnMut(&[u8], &[u8], u64, bool)>(path: &Path, emit: &mut F) {
    let b = match fs::read(path) {
        Ok(v) => v,
        Err(_) => return,
    };
    const BLOCK_SIZE: usize = 32768;
    let mut pos = 0usize;
    let mut buf: Vec<u8> = Vec::new();
    while pos < b.len() {
        let block_off = pos % BLOCK_SIZE;
        if BLOCK_SIZE - block_off < 7 {
            pos += BLOCK_SIZE - block_off;
            continue;
        }
        if pos + 7 > b.len() {
            break;
        }
        let l = u16::from_le_bytes([b[pos + 4], b[pos + 5]]) as usize;
        let typ = b[pos + 6];
        let st = pos + 7;
        let en = st + l;
        if en > b.len() {
            break;
        }
        let rec = &b[st..en];
        pos = en;
        match typ {
            0 => continue,
            1 => {
                buf.clear();
                buf.extend_from_slice(rec);
            }
            2 => {
                buf.clear();
                buf.extend_from_slice(rec);
                continue;
            }
            3 => {
                buf.extend_from_slice(rec);
                continue;
            }
            4 => {
                buf.extend_from_slice(rec);
            }
            _ => continue,
        }
        let data = buf.clone();
        if data.len() < 12 {
            continue;
        }
        let seq = u64::from_le_bytes(data[0..8].try_into().unwrap());
        let cnt = u32::from_le_bytes(data[8..12].try_into().unwrap());
        let mut off = 12usize;
        for i in 0..cnt {
            if off >= data.len() {
                break;
            }
            let vt = data[off];
            off += 1;
            let (kl, k) = ldb_varint(&data[off..]);
            if k == 0 {
                break;
            }
            off += k;
            let kl = kl as usize;
            if off.saturating_add(kl) > data.len() {
                break;
            }
            let key = data[off..off + kl].to_vec();
            off += kl;
            let mut val: Vec<u8> = Vec::new();
            if vt == 1 {
                let (vl, k2) = ldb_varint(&data[off..]);
                if k2 == 0 {
                    break;
                }
                off += k2;
                let vl = vl as usize;
                if off.saturating_add(vl) > data.len() {
                    break;
                }
                val = data[off..off + vl].to_vec();
                off += vl;
            }
            emit(&key, &val, seq + i as u64, vt == 0);
        }
    }
}

pub fn read_leveldb_dir(dir: &Path) -> (KvMap, u64) {
    if !dir.exists() {
        return (BTreeMap::new(), 0);
    }
    let mut latest: BTreeMap<String, (Vec<u8>, u64, bool)> = BTreeMap::new();
    let mut max_seq: u64 = 0;
    let mut emit = |k: &[u8], v: &[u8], seq: u64, deleted: bool| {
        if seq > max_seq {
            max_seq = seq;
        }
        let ks = String::from_utf8_lossy(k).to_string();
        let replace = match latest.get(&ks) {
            Some((_, old_seq, _)) => seq >= *old_seq,
            None => true,
        };
        if replace {
            latest.insert(ks, (v.to_vec(), seq, deleted));
        }
    };
    let mut ldbs: Vec<PathBuf> = Vec::new();
    let mut logs: Vec<PathBuf> = Vec::new();
    if let Ok(rd) = fs::read_dir(dir) {
        for e in rd.flatten() {
            let p = e.path();
            match p.extension().and_then(|x| x.to_str()) {
                Some("ldb") => ldbs.push(p),
                Some("log") => logs.push(p),
                _ => {}
            }
        }
    }
    ldbs.sort();
    logs.sort();
    for f in &ldbs {
        ldb_read_table(f, &mut emit);
    }
    for f in &logs {
        ldb_read_log(f, &mut emit);
    }
    let mut out = BTreeMap::new();
    for (k, (v, _, deleted)) in latest {
        if !deleted {
            out.insert(k, v);
        }
    }
    (out, max_seq)
}

fn ldb_masked_crc(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xffff_ffff;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0x82f6_3b78;
            } else {
                crc >>= 1;
            }
        }
    }
    let c = !crc;
    ((c >> 15) | (c << 17)).wrapping_add(0xa282_ead8)
}

fn ldb_encode_log(payload: &[u8]) -> Vec<u8> {
    const BLOCK_SIZE: usize = 32768;
    if payload.is_empty() {
        return Vec::new();
    }
    let mut out: Vec<u8> = Vec::new();
    let mut pos = 0usize;
    let mut first = true;
    while pos < payload.len() {
        let block_off = out.len() % BLOCK_SIZE;
        let mut avail = BLOCK_SIZE - block_off;
        if avail < 7 {
            out.extend(std::iter::repeat(0u8).take(avail));
            avail = BLOCK_SIZE;
        }
        let max_chunk = avail - 7;
        let remaining = payload.len() - pos;
        let chunk = remaining.min(max_chunk);
        let typ = if first && chunk == remaining {
            1u8
        } else if first {
            2u8
        } else if chunk == remaining {
            4u8
        } else {
            3u8
        };
        let mut crc_input = Vec::with_capacity(1 + chunk);
        crc_input.push(typ);
        crc_input.extend_from_slice(&payload[pos..pos + chunk]);
        let crc = ldb_masked_crc(&crc_input);
        let mut rec = vec![0u8; 7 + chunk];
        rec[0..4].copy_from_slice(&crc.to_le_bytes());
        rec[4..6].copy_from_slice(&(chunk as u16).to_le_bytes());
        rec[6] = typ;
        rec[7..].copy_from_slice(&payload[pos..pos + chunk]);
        out.extend_from_slice(&rec);
        pos += chunk;
        first = false;
    }
    out
}

fn ldb_build_batch(kv: &KvMap, start_seq: u64) -> (Vec<u8>, u64) {
    let mut payload = vec![0u8; 12];
    payload[0..8].copy_from_slice(&start_seq.to_le_bytes());
    payload[8..12].copy_from_slice(&(kv.len() as u32).to_le_bytes());
    for (k, v) in kv {
        payload.push(1);
        ldb_append_len_prefixed(&mut payload, k.as_bytes());
        ldb_append_len_prefixed(&mut payload, v);
    }
    let mut last = start_seq.wrapping_sub(1);
    if !kv.is_empty() {
        last = start_seq + kv.len() as u64 - 1;
    }
    (payload, last)
}

fn write_0600(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    fs::write(path, bytes)?;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    Ok(())
}

pub fn write_leveldb_dir(dir: &Path, kv: &KvMap, prev_max_seq: u64) -> Result<u64, String> {
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    if let Ok(rd) = fs::read_dir(dir) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if name == "LOCK" {
                continue;
            }
            let ext = Path::new(&name).extension().and_then(|x| x.to_str()).unwrap_or("");
            let remove = ext == "ldb"
                || ext == "log"
                || ext == "sst"
                || name.starts_with("MANIFEST")
                || name == "CURRENT"
                || name == "CURRENT.bak"
                || name == "LOG"
                || name == "LOG.old";
            if remove {
                let _ = fs::remove_file(e.path());
            }
        }
    }
    let mut start_seq = prev_max_seq.saturating_add(1);
    if kv.is_empty() {
        start_seq = prev_max_seq;
    }
    let (payload, mut last_seq) = ldb_build_batch(kv, start_seq);
    if kv.is_empty() {
        last_seq = prev_max_seq;
    }
    let log_num: u64 = 2;
    let manifest_num: u64 = 1;
    write_0600(&dir.join("000002.log"), &ldb_encode_log(&payload)).map_err(|e| e.to_string())?;
    let mut edit: Vec<u8> = Vec::new();
    ldb_append_varint(&mut edit, 1);
    ldb_append_len_prefixed(&mut edit, b"leveldb.BytewiseComparator");
    ldb_append_varint(&mut edit, 2);
    ldb_append_varint(&mut edit, log_num);
    ldb_append_varint(&mut edit, 3);
    ldb_append_varint(&mut edit, 3);
    ldb_append_varint(&mut edit, 4);
    ldb_append_varint(&mut edit, prev_max_seq);
    ldb_append_varint(&mut edit, 9);
    ldb_append_varint(&mut edit, 0);
    write_0600(&dir.join(format!("MANIFEST-{manifest_num:06}")), &ldb_encode_log(&edit))
        .map_err(|e| e.to_string())?;
    write_0600(&dir.join("CURRENT"), format!("MANIFEST-{manifest_num:06}\n").as_bytes())
        .map_err(|e| e.to_string())?;
    Ok(last_seq)
}
