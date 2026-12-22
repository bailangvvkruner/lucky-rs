package main

import "os"

func writeFileMode0600(path string, data []byte) error { return os.WriteFile(path, data, 0o600) }
func renameFile(oldpath, newpath string) error         { return os.Rename(oldpath, newpath) }
