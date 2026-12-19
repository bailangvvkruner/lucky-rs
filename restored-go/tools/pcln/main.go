// pcln inspects the Go pclntab recovered from a memory dump of the official
// Lucky 3.10.0 binary. It recovers function names, entry addresses, source
// files and line tables without needing ELF section headers.
//
// Usage:
//   go run ./tools/pcln -bin /workspace/lucky-official/lucky.fixed [-file substr] [-json]
package main

import (
	"debug/gosym"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
)

type FuncInfo struct {
	Name string `json:"name"`
	Entry uint64 `json:"entry"`
	End uint64 `json:"end"`
	File string `json:"file,omitempty"`
	Line int `json:"line,omitempty"`
}

func findPclntab(data []byte) (int, error) {
	// Go 1.20+ header: magic f1 ff ff ff, pad 0,0, minLC, ptrSize=8.
	magic := []byte{0xf1, 0xff, 0xff, 0xff, 0x00, 0x00, 0x01, 0x08}
	idx := -1
	for i := 0; i+len(magic) <= len(data); i++ {
		if data[i] == 0xf1 && data[i+1] == 0xff && data[i+2] == 0xff && data[i+3] == 0xff &&
			data[i+4] == 0 && data[i+5] == 0 && data[i+6] == 1 && data[i+7] == 8 {
			idx = i
			break
		}
	}
	if idx < 0 {
		return 0, fmt.Errorf("pclntab magic not found")
	}
	return idx, nil
}

func main() {
	bin := flag.String("bin", "/workspace/lucky-official/lucky.fixed", "memory dump / ELF image")
	fileFilter := flag.String("file", "", "only show functions whose source file contains this substring")
	jsonOut := flag.Bool("json", false, "output JSON array")
	limit := flag.Int("limit", 0, "max rows (0 = all)")
	flag.Parse()

	data, err := os.ReadFile(*bin)
	if err != nil {
		fmt.Fprintln(os.Stderr, "read:", err)
		os.Exit(1)
	}
	off, err := findPclntab(data)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	// The unpacked image is linked at 0x400000; .text starts at 0x401000.
	const textStart uint64 = 0x401000
	lt := gosym.NewLineTable(data[off:], textStart)
	tab, err := gosym.NewTable(nil, lt)
	if err != nil {
		fmt.Fprintln(os.Stderr, "gosym:", err)
		os.Exit(1)
	}
	var rows []FuncInfo
	for i := range tab.Funcs {
		f := &tab.Funcs[i]
		file, line, _ := tab.PCToLine(f.Entry)
		if *fileFilter != "" && !strings.Contains(file, *fileFilter) {
			continue
		}
		rows = append(rows, FuncInfo{Name: f.Name, Entry: uint64(f.Entry), End: uint64(f.End), File: file, Line: line})
		if *limit > 0 && len(rows) >= *limit {
			break
		}
	}
	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rows)
		return
	}
	fmt.Printf("pclntab@%d funcs=%d files=%d matched=%d\n", off, len(tab.Funcs), len(tab.Files), len(rows))
	for _, r := range rows {
		fmt.Printf("%x %x %s\t%s:%d\n", r.Entry, r.End, r.Name, r.File, r.Line)
	}
}
