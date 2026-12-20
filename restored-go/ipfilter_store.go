package main

import (
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"os"
	"path/filepath"
	"sort"

	"github.com/klauspost/compress/snappy"
)

// Minimal LevelDB reader/writer used by the ipfilter persistence layer.
// The reader understands the official goleveldb .ldb tables and .log journals.
// The writer produces a LevelDB-compatible manifest + write-ahead journal so
// the official Lucky binary can open data written by the restored server.

type ldbKV struct {
	val     []byte
	seq     uint64
	deleted bool
}

func ldbVarint(b []byte) (uint64, int) {
	var x uint64
	var s uint
	for i, c := range b {
		if c < 0x80 {
			return x | uint64(c)<<s, i + 1
		}
		x |= uint64(c&0x7f) << s
		s += 7
		if s >= 64 {
			break
		}
	}
	return 0, 0
}

func ldbAppendVarint(dst []byte, v uint64) []byte {
	for v >= 0x80 {
		dst = append(dst, byte(v)|0x80)
		v >>= 7
	}
	return append(dst, byte(v))
}

func ldbAppendLenPrefixed(dst []byte, s []byte) []byte {
	dst = ldbAppendVarint(dst, uint64(len(s)))
	return append(dst, s...)
}

func ldbParseBlock(data []byte) [][2][]byte {
	if len(data) < 4 {
		return nil
	}
	n := int(binary.LittleEndian.Uint32(data[len(data)-4:]))
	if n <= 0 || n*4+4 > len(data) {
		return nil
	}
	body := data[:len(data)-4-n*4]
	var out [][2][]byte
	var prev []byte
	pos := 0
	for pos < len(body) {
		shared, k1 := ldbVarint(body[pos:])
		if k1 == 0 {
			break
		}
		nonShared, k2 := ldbVarint(body[pos+k1:])
		if k2 == 0 {
			break
		}
		valLen, k3 := ldbVarint(body[pos+k1+k2:])
		if k3 == 0 {
			break
		}
		p := pos + k1 + k2 + k3
		if p+int(nonShared)+int(valLen) > len(body) {
			break
		}
		key := make([]byte, 0, int(shared)+int(nonShared))
		if int(shared) <= len(prev) {
			key = append(key, prev[:shared]...)
		}
		key = append(key, body[p:p+int(nonShared)]...)
		val := append([]byte(nil), body[p+int(nonShared):p+int(nonShared)+int(valLen)]...)
		out = append(out, [2][]byte{key, val})
		prev = key
		pos = p + int(nonShared) + int(valLen)
	}
	return out
}

func ldbReadTable(fn string, emit func(userKey []byte, val []byte, seq uint64, deleted bool)) {
	b, err := os.ReadFile(fn)
	if err != nil || len(b) < 48 {
		return
	}
	footer := b[len(b)-48:]
	// Footer: metaindex handle (offset,size), index handle (offset,size), padding, magic.
	_, n1 := ldbVarint(footer)
	if n1 == 0 {
		return
	}
	_, n2 := ldbVarint(footer[n1:])
	if n2 == 0 {
		return
	}
	idxOff, n3 := ldbVarint(footer[n1+n2:])
	if n3 == 0 {
		return
	}
	idxSize, n4 := ldbVarint(footer[n1+n2+n3:])
	if n4 == 0 {
		return
	}
	readBlock := func(off, size uint64) [][2][]byte {
		if off+size+5 > uint64(len(b)) {
			return nil
		}
		raw := b[off : off+size]
		typ := b[off+size]
		if typ == 1 {
			dec, err := snappy.Decode(nil, raw)
			if err != nil {
				return nil
			}
			raw = dec
		} else if typ != 0 {
			return nil
		}
		return ldbParseBlock(raw)
	}
	for _, e := range readBlock(idxOff, idxSize) {
		o, k := ldbVarint(e[1])
		if k == 0 {
			continue
		}
		s, k2 := ldbVarint(e[1][k:])
		if k2 == 0 {
			continue
		}
		for _, x := range readBlock(o, s) {
			ik := x[0]
			if len(ik) < 8 {
				continue
			}
			tag := binary.LittleEndian.Uint64(ik[len(ik)-8:])
			typ := tag & 0xff
			emit(ik[:len(ik)-8], x[1], tag>>8, typ == 0)
		}
	}
}

func ldbReadLog(fn string, emit func(userKey []byte, val []byte, seq uint64, deleted bool)) {
	b, err := os.ReadFile(fn)
	if err != nil {
		return
	}
	const blockSize = 32768
	pos := 0
	var buf []byte
	for pos < len(b) {
		blockOff := pos % blockSize
		if blockSize-blockOff < 7 {
			pos += blockSize - blockOff
			continue
		}
		if pos+7 > len(b) {
			break
		}
		l := int(binary.LittleEndian.Uint16(b[pos+4 : pos+6]))
		typ := b[pos+6]
		st := pos + 7
		en := st + l
		if en > len(b) {
			break
		}
		rec := b[st:en]
		pos = en
		if typ == 0 {
			continue
		}
		if typ == 1 {
			buf = append(buf[:0], rec...)
		} else if typ == 2 {
			buf = append(buf[:0], rec...)
			continue
		} else if typ == 3 {
			buf = append(buf, rec...)
			continue
		} else if typ == 4 {
			buf = append(buf, rec...)
		} else {
			continue
		}
		data := append([]byte(nil), buf...)
		if len(data) < 12 {
			continue
		}
		seq := binary.LittleEndian.Uint64(data[0:8])
		cnt := binary.LittleEndian.Uint32(data[8:12])
		off := 12
		for i := uint32(0); i < cnt; i++ {
			if off >= len(data) {
				break
			}
			vt := data[off]
			off++
			kl, k := ldbVarint(data[off:])
			if k == 0 {
				break
			}
			off += k
			if off+int(kl) > len(data) {
				break
			}
			key := data[off : off+int(kl)]
			off += int(kl)
			var val []byte
			if vt == 1 {
				vl, k2 := ldbVarint(data[off:])
				if k2 == 0 {
					break
				}
				off += k2
				if off+int(vl) > len(data) {
					break
				}
				val = append([]byte(nil), data[off:off+int(vl)]...)
				off += int(vl)
			}
			emit(key, val, seq+uint64(i), vt == 0)
		}
	}
}

func readLevelDBDir(dir string) (map[string][]byte, uint64, error) {
	if _, err := os.Stat(dir); err != nil {
		if os.IsNotExist(err) {
			return map[string][]byte{}, 0, nil
		}
		return nil, 0, err
	}
	latest := map[string]ldbKV{}
	var maxSeq uint64
	emit := func(k, v []byte, seq uint64, deleted bool) {
		if seq > maxSeq {
			maxSeq = seq
		}
		ks := string(k)
		old, ok := latest[ks]
		if !ok || seq >= old.seq {
			cp := append([]byte(nil), v...)
			latest[ks] = ldbKV{val: cp, seq: seq, deleted: deleted}
		}
	}
	ldbs, _ := filepath.Glob(filepath.Join(dir, "*.ldb"))
	sort.Strings(ldbs)
	for _, f := range ldbs {
		ldbReadTable(f, emit)
	}
	logs, _ := filepath.Glob(filepath.Join(dir, "*.log"))
	sort.Strings(logs)
	for _, f := range logs {
		ldbReadLog(f, emit)
	}
	out := make(map[string][]byte, len(latest))
	for k, v := range latest {
		if !v.deleted {
			out[k] = v.val
		}
	}
	return out, maxSeq, nil
}

func ldbMaskedCRC(data []byte) uint32 {
	c := crc32.Checksum(data, crc32.MakeTable(crc32.Castagnoli))
	return ((c >> 15) | (c << 17)) + 0xa282ead8
}

func ldbEncodeLog(payload []byte) []byte {
	const blockSize = 32768
	if len(payload) == 0 {
		return nil
	}
	var out []byte
	pos := 0
	first := true
	for pos < len(payload) {
		blockOff := len(out) % blockSize
		avail := blockSize - blockOff
		if avail < 7 {
			out = append(out, make([]byte, avail)...)
			blockOff = 0
			avail = blockSize
		}
		maxChunk := avail - 7
		remaining := len(payload) - pos
		chunk := remaining
		if chunk > maxChunk {
			chunk = maxChunk
		}
		typ := byte(3)
		if first && chunk == remaining {
			typ = 1
		} else if first {
			typ = 2
		} else if chunk == remaining {
			typ = 4
		}
		rec := make([]byte, 7+chunk)
		copy(rec[7:], payload[pos:pos+chunk])
		crc := ldbMaskedCRC(append([]byte{typ}, payload[pos:pos+chunk]...))
		binary.LittleEndian.PutUint32(rec[0:4], crc)
		binary.LittleEndian.PutUint16(rec[4:6], uint16(chunk))
		rec[6] = typ
		out = append(out, rec...)
		pos += chunk
		first = false
	}
	return out
}

func ldbBuildBatch(kv map[string][]byte, startSeq uint64) ([]byte, uint64) {
	keys := make([]string, 0, len(kv))
	for k := range kv {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var payload []byte
	payload = append(payload, make([]byte, 12)...)
	binary.LittleEndian.PutUint64(payload[0:8], startSeq)
	binary.LittleEndian.PutUint32(payload[8:12], uint32(len(keys)))
	for _, k := range keys {
		v := kv[k]
		payload = append(payload, 1)
		payload = ldbAppendLenPrefixed(payload, []byte(k))
		payload = ldbAppendLenPrefixed(payload, v)
	}
	last := startSeq - 1
	if len(keys) > 0 {
		last = startSeq + uint64(len(keys)) - 1
	}
	return payload, last
}

func writeLevelDBDir(dir string, kv map[string][]byte, prevMaxSeq uint64) (uint64, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return prevMaxSeq, err
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		name := e.Name()
		if name == "LOCK" {
			continue
		}
		if filepath.Ext(name) == ".ldb" || filepath.Ext(name) == ".log" || filepath.Ext(name) == ".sst" ||
			len(name) >= 8 && name[:8] == "MANIFEST" || name == "CURRENT" || name == "CURRENT.bak" || name == "LOG" || name == "LOG.old" {
			_ = os.Remove(filepath.Join(dir, name))
		}
	}
	startSeq := prevMaxSeq + 1
	if len(kv) == 0 {
		startSeq = prevMaxSeq
	}
	payload, lastSeq := ldbBuildBatch(kv, startSeq)
	if len(kv) == 0 {
		lastSeq = prevMaxSeq
	}
	logNum := uint64(2)
	manifestNum := uint64(1)
	if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("%06d.log", logNum)), ldbEncodeLog(payload), 0o600); err != nil {
		return prevMaxSeq, err
	}
	var edit []byte
	edit = ldbAppendVarint(edit, 1) // comparator
	edit = ldbAppendLenPrefixed(edit, []byte("leveldb.BytewiseComparator"))
	edit = ldbAppendVarint(edit, 2) // log number
	edit = ldbAppendVarint(edit, logNum)
	edit = ldbAppendVarint(edit, 3) // next file number
	edit = ldbAppendVarint(edit, 3)
	edit = ldbAppendVarint(edit, 4) // last sequence (before journal batch)
	edit = ldbAppendVarint(edit, prevMaxSeq)
	edit = ldbAppendVarint(edit, 9) // prev log number
	edit = ldbAppendVarint(edit, 0)
	if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("MANIFEST-%06d", manifestNum)), ldbEncodeLog(edit), 0o600); err != nil {
		return prevMaxSeq, err
	}
	if err := os.WriteFile(filepath.Join(dir, "CURRENT"), []byte(fmt.Sprintf("MANIFEST-%06d\n", manifestNum)), 0o600); err != nil {
		return prevMaxSeq, err
	}
	return lastSeq, nil
}
