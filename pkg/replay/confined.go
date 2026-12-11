package replay

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// isDarwinSystemRootSymlink permits macOS's immutable top-level OS symlinks (/var -> private/var,
// /tmp -> private/tmp, /etc -> private/etc) while rejecting every user-controlled symlink segment.
func isDarwinSystemRootSymlink(prefix string) bool {
	if runtime.GOOS != "darwin" {
		return false
	}
	return prefix == "/var" || prefix == "/tmp" || prefix == "/etc"
}

// openConfinedExistingDir verifies every directory component of dirPath against non-system
// symlinks (blocking intermediate symlink escapes while permitting macOS /tmp and /var) and
// returns an os.Root pinned to dirPath. Fails closed if dirPath does not exist or is a symlink.
func openConfinedExistingDir(dirPath string) (*os.Root, error) {
	cleaned := filepath.Clean(dirPath)
	vol := filepath.VolumeName(cleaned)
	rest := strings.TrimPrefix(cleaned, vol)
	rest = strings.TrimPrefix(rest, string(filepath.Separator))

	cur := vol + string(filepath.Separator)
	if rest != "" {
		for _, seg := range strings.Split(rest, string(filepath.Separator)) {
			next := filepath.Join(cur, seg)
			st, err := os.Lstat(next)
			if err != nil {
				return nil, fmt.Errorf("replay: lstat dir %q: %w", next, err)
			}
			if st.Mode()&os.ModeSymlink != 0 {
				if !isDarwinSystemRootSymlink(next) {
					return nil, fmt.Errorf("%w: symlink directory %q", ErrSymlinkRefused, next)
				}
				resolvedSt, statErr := os.Stat(next)
				if statErr != nil || !resolvedSt.IsDir() {
					return nil, fmt.Errorf("%w: invalid system symlink %q", ErrSymlinkRefused, next)
				}
			} else if !st.IsDir() {
				return nil, fmt.Errorf("%w: %q is not a directory", ErrSymlinkRefused, next)
			}
			cur = next
		}
	}

	root, err := os.OpenRoot(cur)
	if err != nil {
		return nil, fmt.Errorf("replay: open confined dir %q: %w", cur, err)
	}
	return root, nil
}

// openConfinedParentDir verifies every existing directory component of parentDir against
// non-system symlinks and creates any missing trailing subdirectories exclusively via
// os.Root.Mkdir + os.Root.OpenRoot (never os.MkdirAll across symlinks).
func openConfinedParentDir(parentDir string) (*os.Root, error) {
	cleaned := filepath.Clean(parentDir)
	vol := filepath.VolumeName(cleaned)
	rest := strings.TrimPrefix(cleaned, vol)
	rest = strings.TrimPrefix(rest, string(filepath.Separator))

	prefix := vol + string(filepath.Separator)
	var parts []string
	if rest != "" {
		parts = strings.Split(rest, string(filepath.Separator))
	}

	existingIdx := 0
	cur := prefix
	for i, seg := range parts {
		next := filepath.Join(cur, seg)
		st, err := os.Lstat(next)
		if errors.Is(err, os.ErrNotExist) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("replay: lstat dir %q: %w", next, err)
		}
		if st.Mode()&os.ModeSymlink != 0 {
			if !isDarwinSystemRootSymlink(next) {
				return nil, fmt.Errorf("%w: intermediate symlink %q", ErrSymlinkRefused, next)
			}
			resolvedSt, statErr := os.Stat(next)
			if statErr != nil || !resolvedSt.IsDir() {
				return nil, fmt.Errorf("%w: invalid system symlink %q", ErrSymlinkRefused, next)
			}
		} else if !st.IsDir() {
			return nil, fmt.Errorf("%w: %q is not a directory", ErrSymlinkRefused, next)
		}
		cur = next
		existingIdx = i + 1
	}

	root, err := os.OpenRoot(cur)
	if err != nil {
		return nil, fmt.Errorf("replay: open confined ancestor %q: %w", cur, err)
	}
	for _, seg := range parts[existingIdx:] {
		if err := root.Mkdir(seg, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
			_ = root.Close()
			return nil, fmt.Errorf("replay: create confined dir %q: %w", seg, err)
		}
		st, err := root.Lstat(seg)
		if err != nil || st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
			_ = root.Close()
			return nil, fmt.Errorf("%w: subdirectory %q", ErrSymlinkRefused, seg)
		}
		nextRoot, err := root.OpenRoot(seg)
		_ = root.Close()
		if err != nil {
			return nil, fmt.Errorf("replay: descend confined dir %q: %w", seg, err)
		}
		root = nextRoot
	}
	return root, nil
}
