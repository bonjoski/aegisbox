//go:build windows

package main

import (
	"fmt"
	"os"
	"strings"
)

// probeSocketPathSafety verifies a candidate local IPC path on Windows without following symlinks.
// Named pipes under \\.\pipe\ cannot be Lstat'd as regular files and are passed through safely.
func probeSocketPathSafety(path string) (exists bool, status string, detail string, safeToDial bool) {
	if strings.HasPrefix(path, `\\.\pipe\`) {
		return true, "ok", path, true
	}
	fi, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return false, "optional", fmt.Sprintf("%s not present (optional)", path), false
		}
		return true, "warn", fmt.Sprintf("cannot inspect %s: %v", path, err), false
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return true, "warn", fmt.Sprintf("%s is a symlink (rejected for socket safety)", path), false
	}
	return true, "ok", path, true
}
