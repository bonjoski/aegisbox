package ipc

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

func isAllowedSystemRootSymlink(prefix string) bool {
	if runtime.GOOS != "darwin" {
		return false
	}
	if prefix != "/var" && prefix != "/tmp" && prefix != "/etc" {
		return false
	}
	st, err := os.Stat(prefix)
	return err == nil && st.IsDir()
}

func validateConfinedBase(path string) (clean, dir, base string, err error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return "", "", "", errors.New("ipc: empty path")
	}
	absPath, err := filepath.Abs(trimmed)
	if err != nil {
		return "", "", "", fmt.Errorf("ipc: resolve path %q: %w", path, err)
	}
	clean = filepath.Clean(absPath)
	dir = filepath.Dir(clean)
	base = filepath.Base(clean)
	if base == "" || base == "." || base == ".." || base == string(filepath.Separator) {
		return "", "", "", fmt.Errorf("ipc: invalid path filename %q", path)
	}
	return clean, dir, base, nil
}

// openConfinedParentDir descends from the filesystem root (or allowed Darwin system root)
// strictly via kernel-confined os.Root.Lstat + os.Root.OpenRoot, rejecting symlinked or
// non-directory path segments while optionally creating missing directories with perm.
func openConfinedParentDir(parentDir string, perm os.FileMode, create bool) (*os.Root, error) {
	absDir, err := filepath.Abs(parentDir)
	if err != nil {
		return nil, fmt.Errorf("resolve confined directory %q: %w", parentDir, err)
	}
	cleaned := filepath.Clean(absDir)
	vol := filepath.VolumeName(cleaned)
	rest := strings.TrimPrefix(cleaned, vol)
	rest = strings.TrimPrefix(rest, string(filepath.Separator))

	prefix := vol + string(filepath.Separator)
	var parts []string
	if rest != "" {
		parts = strings.Split(rest, string(filepath.Separator))
	}

	rootPrefix := prefix
	startIdx := 0
	if len(parts) > 0 {
		candidate := filepath.Join(prefix, parts[0])
		if isAllowedSystemRootSymlink(candidate) {
			rootPrefix = candidate
			startIdx = 1
		}
	}

	root, err := os.OpenRoot(rootPrefix)
	if err != nil {
		return nil, fmt.Errorf("open confined root %q: %w", rootPrefix, err)
	}

	for _, seg := range parts[startIdx:] {
		if seg == "" || seg == "." {
			continue
		}
		st, err := root.Lstat(seg)
		if errors.Is(err, os.ErrNotExist) {
			if !create {
				_ = root.Close()
				return nil, os.ErrNotExist
			}
			if mkErr := root.Mkdir(seg, perm); mkErr != nil && !errors.Is(mkErr, os.ErrExist) {
				_ = root.Close()
				return nil, fmt.Errorf("create confined dir %q: %w", seg, mkErr)
			}
			st, err = root.Lstat(seg)
		}
		if err != nil {
			_ = root.Close()
			return nil, fmt.Errorf("lstat confined dir %q: %w", seg, err)
		}
		if st.Mode()&os.ModeSymlink != 0 {
			_ = root.Close()
			return nil, fmt.Errorf("security violation: parent directory %s contains a symbolic link (%s)", parentDir, seg)
		}
		if !st.IsDir() {
			_ = root.Close()
			return nil, fmt.Errorf("security violation: parent path %s component %s is not a directory", parentDir, seg)
		}
		nextRoot, err := root.OpenRoot(seg)
		_ = root.Close()
		if err != nil {
			return nil, fmt.Errorf("descend confined dir %q: %w", seg, err)
		}
		root = nextRoot
	}
	return root, nil
}

// RemoveConfinedFile unlinks path inside an os.OpenRoot-confined parent directory,
// refusing symbolic links and directories.
func RemoveConfinedFile(path string) error {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" || strings.HasPrefix(trimmed, `\\.\pipe\`) {
		return nil
	}
	clean, dir, base, err := validateConfinedBase(trimmed)
	if err != nil {
		return err
	}
	root, err := openConfinedParentDir(dir, 0700, false)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	defer root.Close()

	fi, err := root.Lstat(base)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("security violation: refusing to remove symbolic link %s", clean)
	}
	if fi.IsDir() {
		return fmt.Errorf("security violation: refusing to remove directory %s", clean)
	}
	return root.Remove(base)
}

func readConfinedRegularFile(path string, maxBytes int64) ([]byte, error) {
	clean, dir, base, err := validateConfinedBase(path)
	if err != nil {
		return nil, err
	}
	root, err := openConfinedParentDir(dir, 0700, false)
	if err != nil {
		return nil, err
	}
	defer root.Close()

	lfi, err := root.Lstat(base)
	if err != nil {
		return nil, err
	}
	if lfi.Mode()&os.ModeSymlink != 0 || !lfi.Mode().IsRegular() {
		return nil, fmt.Errorf("security violation: %s is not a regular non-symlink file", clean)
	}

	f, err := root.Open(base)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		if err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("security violation: %s is not a regular file", clean)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("security violation: %s exceeds %d byte limit", clean, maxBytes)
	}
	return data, nil
}
