// Restored Go implementation of Lucky 3.10.0.
//
// This source tree is reconstructed independently from the official binary's
// symbols, disassembly and observable API behaviour. The downloaded official
// binary in /workspace/lucky-official is only used as a reference oracle and
// is never required at runtime by this binary.
package main

import (
	"flag"
	"fmt"
	"os"
)

const (
	Version    = "3.10.0"
	BuildCommit = "restored"
)

var (
	flagVersion = flag.Bool("version", false, "print version and exit")
	flagCD      = flag.String("cd", "data", "config/data directory")
	flagPort    = flag.Int("port", 16601, "admin web listen port")
)

func main() {
	flag.Parse()
	if *flagVersion {
		fmt.Printf("Lucky restored-go %s commit %s\n", Version, BuildCommit)
		return
	}
	_ = flagCD
	_ = flagPort
	fmt.Fprintf(os.Stderr, "restored-go skeleton %s: core server not implemented yet\n", Version)
	os.Exit(2)
}
