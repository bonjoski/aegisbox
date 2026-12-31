package workspace

import (
	"os"
	"path/filepath"
	"strings"
)

func isGitRepo(dir string) bool {
	gitDir := filepath.Join(dir, ".git")
	_, err := os.Stat(gitDir)
	return err == nil
}

func copyDirectory(src, dst string) error {
	if err := os.MkdirAll(dst, 0750); err != nil {
		return err
	}
	return filepath.Walk(src, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		if rel == ".git" || strings.HasPrefix(rel, ".git"+string(filepath.Separator)) ||
			rel == "build" || strings.HasPrefix(rel, "build"+string(filepath.Separator)) ||
			rel == "dist" || strings.HasPrefix(rel, "dist"+string(filepath.Separator)) {
			if info.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}

		target := filepath.Join(dst, rel)
		if info.IsDir() {
			return os.MkdirAll(target, info.Mode())
		}

		if err = os.MkdirAll(filepath.Dir(target), 0750); err != nil {
			return err
		}

		if info.Mode()&os.ModeSymlink != 0 {
			linkTarget, rlErr := os.Readlink(path)
			if rlErr != nil {
				return nil
			}
			if rmErr := os.Remove(target); rmErr != nil && !os.IsNotExist(rmErr) {
				return nil
			}
			return os.Symlink(linkTarget, target) //nolint:gosec // G122: confined shadow/overlay walk
		}

		data, err := os.ReadFile(path) //nolint:gosec // G304: validated/confined file path
		if err != nil {
			return nil
		}
		return os.WriteFile(target, data, info.Mode()) //nolint:gosec // G703: validated/confined path
	})
}
