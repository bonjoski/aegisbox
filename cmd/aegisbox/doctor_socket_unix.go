//go:build !windows

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// probeSocketPathSafety verifies a candidate Unix domain socket via Lstat without
// following symlinks on the leaf OR any non-root ancestor directory, enforcing
// current-UID ownership and strict 0600 permissions (no group/other access).
func probeSocketPathSafety(path string) (exists bool, status string, detail string, safeToDial bool) {
	cleanPath := filepath.Clean(path)
	if !filepath.IsAbs(cleanPath) {
		return true, "warn", fmt.Sprintf("%s must be an absolute path (refusing to dial)", path), false
	}

	parentDir := filepath.Dir(cleanPath)
	if err := verifySocketAncestors(parentDir); err != nil {
		if os.IsNotExist(err) {
			return false, "optional", fmt.Sprintf("%s not present (optional)", cleanPath), false
		}
		return true, "warn", fmt.Sprintf("%s failed directory safety check: %v", cleanPath, err), false
	}

	fi, err := os.Lstat(cleanPath)
	if err != nil {
		if os.IsNotExist(err) {
			return false, "optional", fmt.Sprintf("%s not present (optional)", cleanPath), false
		}
		return true, "warn", fmt.Sprintf("cannot inspect %s: %v", cleanPath, err), false
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return true, "warn", fmt.Sprintf("%s is a symlink (rejected for socket safety)", cleanPath), false
	}
	if fi.Mode()&os.ModeSocket == 0 {
		return true, "warn", fmt.Sprintf("%s exists but is not a Unix domain socket", cleanPath), false
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		if st.Uid != uint32(os.Getuid()) {
			return true, "warn", fmt.Sprintf("%s is owned by uid %d (expected %d; refusing to dial)", cleanPath, st.Uid, os.Getuid()), false
		}
	}
	if fi.Mode().Perm()&0077 != 0 {
		return true, "warn", fmt.Sprintf("%s has overly permissive mode %04o (expected 0600; refusing to dial)", cleanPath, fi.Mode().Perm()), false
	}
	return true, "ok", cleanPath, true
}

// verifySocketAncestors checks the immediate parent directory (non-symlink, directory,
// current-UID, 0700) and rejects any non-root symlink along ancestor components
// (while permitting root-owned system symlinks like macOS /var -> private/var).
func verifySocketAncestors(parentDir string) error {
	pfi, err := os.Lstat(parentDir)
	if err != nil {
		return err
	}
	if pfi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("parent directory %s is a symlink", parentDir)
	}
	if !pfi.IsDir() {
		return fmt.Errorf("parent path %s is not a directory", parentDir)
	}
	if st, ok := pfi.Sys().(*syscall.Stat_t); ok {
		if st.Uid != uint32(os.Getuid()) {
			return fmt.Errorf("parent directory %s owned by uid %d (expected %d)", parentDir, st.Uid, os.Getuid())
		}
	}
	if pfi.Mode().Perm()&0077 != 0 {
		return fmt.Errorf("parent directory %s has overly permissive mode %04o (expected 0700)", parentDir, pfi.Mode().Perm())
	}

	// Walk upward to root, rejecting any non-root-owned symlink.
	cur := filepath.Dir(parentDir)
	for cur != "/" && cur != "." {
		afi, aErr := os.Lstat(cur)
		if aErr != nil {
			return aErr
		}
		if afi.Mode()&os.ModeSymlink != 0 {
			if st, ok := afi.Sys().(*syscall.Stat_t); !ok || st.Uid != 0 {
				return fmt.Errorf("ancestor directory %s is a non-root symlink", cur)
			}
		}
		next := filepath.Dir(cur)
		if next == cur {
			break
		}
		cur = next
	}
	return nil
}
