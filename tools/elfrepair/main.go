// elfrepair rebuilds a minimal ELF section table (.text, .rodata,
// .gopclntab, .symtab, .strtab, .shstrtab) around the memory-dump ELF image of
// the official Lucky 3.10.0 binary. The result can be inspected by
// `go tool objdump -s <regex> <out>`.
//
// Usage:
//   go run ./tools/elfrepair -in /workspace/lucky-official/lucky.fixed -out /tmp/lucky.elf
package main

import (
	"debug/gosym"
	"encoding/binary"
	"flag"
	"fmt"
	"os"
	"strings"
)

const (
	textStart = uint64(0x401000)
	textOff   = 4096
	textSize  = 32268049
	roStart   = uint64(0x22c7000)
	roOff     = 32272384
	roSize    = 9638265
	pclnOff   = 41910656
	pclnSize  = 22871536
)

func align(n, a int) int { return (n + a - 1) &^ (a - 1) }

type section struct {
	name    uint32
	typ     uint32
	flags   uint64
	addr    uint64
	off     uint64
	size    uint64
	link    uint32
	info    uint32
	align   uint64
	entsize uint64
}

func main() {
	inPath := flag.String("in", "/workspace/lucky-official/lucky.fixed", "input memory dump")
	outPath := flag.String("out", "/tmp/lucky.elf", "output ELF with synthetic sections")
	flag.Parse()
	data, err := os.ReadFile(*inPath)
	if err != nil { panic(err) }
	if len(data) < pclnOff+pclnSize {
		panic("input is shorter than expected Lucky 3.10.0 layout")
	}
	// Parse pclntab for symbols and line info.
	lt := gosym.NewLineTable(data[pclnOff:pclnOff+pclnSize], textStart)
	tab, err := gosym.NewTable(nil, lt)
	if err != nil { panic(err) }

	// Build .strtab + .symtab for all functions.
	var strtab []byte
	strtab = append(strtab, 0)
	addStr := func(s string) uint32 {
		off := uint32(len(strtab))
		strtab = append(strtab, s...)
		strtab = append(strtab, 0)
		return off
	}
	type sym struct {
		name  uint32
		info  uint8
		other uint8
		shndx uint16
		value uint64
		size  uint64
	}
	syms := make([]sym, 0, len(tab.Funcs)+1)
	// First symbol must be null.
	syms = append(syms, sym{})
	for i := range tab.Funcs {
		f := &tab.Funcs[i]
		sz := uint64(0)
		if f.End > f.Entry { sz = uint64(f.End - f.Entry) }
		syms = append(syms, sym{
			name: addStr(f.Name), info: (1 << 4) | 2, /* global func */
			shndx: 1, value: uint64(f.Entry), size: sz,
		})
	}
	symtab := make([]byte, 0, len(syms)*24)
	for _, s := range syms {
		var b [24]byte
		binary.LittleEndian.PutUint32(b[0:4], s.name)
		b[4] = s.info
		b[5] = s.other
		binary.LittleEndian.PutUint16(b[6:8], s.shndx)
		binary.LittleEndian.PutUint64(b[8:16], s.value)
		binary.LittleEndian.PutUint64(b[16:24], s.size)
		symtab = append(symtab, b[:]...)
	}

	shstr := []byte("\x00.text\x00.rodata\x00.gopclntab\x00.symtab\x00.strtab\x00.shstrtab\x00")
	secName := func(name string) uint32 { return uint32(strings.Index(string(shstr), name)) }

	out := append([]byte(nil), data...)
	// Append strtab (aligned 1), symtab (aligned 8), shstrtab.
	strOff := align(len(out), 1)
	out = append(out, make([]byte, strOff-len(out))...)
	out = append(out, strtab...)
	symOff := align(len(out), 8)
	out = append(out, make([]byte, symOff-len(out))...)
	out = append(out, symtab...)
	shstrOff := len(out)
	out = append(out, shstr...)
	shoff := align(len(out), 8)
	out = append(out, make([]byte, shoff-len(out))...)
	// sections: 0 null, 1 .text, 2 .rodata, 3 .gopclntab, 4 .symtab, 5 .strtab, 6 .shstrtab
	secs := []section{
		{},
		{name: secName(".text"), typ: 1, flags: 6, addr: textStart, off: textOff, size: textSize, align: 16},
		{name: secName(".rodata"), typ: 1, flags: 2, addr: roStart, off: roOff, size: roSize, align: 16},
		{name: secName(".gopclntab"), typ: 1, flags: 2, addr: roStart + 0, off: pclnOff, size: pclnSize, align: 8},
		{name: secName(".symtab"), typ: 2, flags: 0, addr: 0, off: uint64(symOff), size: uint64(len(symtab)), link: 5, info: 1, align: 8, entsize: 24},
		{name: secName(".strtab"), typ: 3, flags: 0, addr: 0, off: uint64(strOff), size: uint64(len(strtab)), align: 1},
		{name: secName(".shstrtab"), typ: 3, flags: 0, addr: 0, off: uint64(shstrOff), size: uint64(len(shstr)), align: 1},
	}
	shnum := len(secs)
	for i, s := range secs {
		var b [64]byte
		binary.LittleEndian.PutUint32(b[0:4], s.name)
		binary.LittleEndian.PutUint32(b[4:8], s.typ)
		binary.LittleEndian.PutUint64(b[8:16], s.flags)
		binary.LittleEndian.PutUint64(b[16:24], s.addr)
		binary.LittleEndian.PutUint64(b[24:32], s.off)
		binary.LittleEndian.PutUint64(b[32:40], s.size)
		binary.LittleEndian.PutUint32(b[40:44], s.link)
		binary.LittleEndian.PutUint32(b[44:48], s.info)
		binary.LittleEndian.PutUint64(b[48:56], s.align)
		binary.LittleEndian.PutUint64(b[56:64], s.entsize)
		_ = i
		out = append(out, b[:]...)
	}
	// Patch ELF header: e_shoff, e_shentsize, e_shnum, e_shstrndx.
	binary.LittleEndian.PutUint64(out[0x28:0x30], uint64(shoff))
	binary.LittleEndian.PutUint16(out[0x3a:0x3c], 64)
	binary.LittleEndian.PutUint16(out[0x3c:0x3e], uint16(shnum))
	binary.LittleEndian.PutUint16(out[0x3e:0x40], uint16(shnum-1))
	if err := os.WriteFile(*outPath, out, 0644); err != nil { panic(err) }
	fmt.Printf("wrote %s: funcs=%d bytes=%d symtab=%d\n", *outPath, len(tab.Funcs), len(out), len(symtab))
}
