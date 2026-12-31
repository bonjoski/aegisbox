//go:build unix

package aivss

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

func wrapOpenError(err error) error {
	if err != nil {
		var errno syscall.Errno
		if errors.As(err, &errno) && errno == syscall.ELOOP {
			return fmt.Errorf("%w: %w", ErrSymlinkRefused, err)
		}
	}
	return err
}

func verifyDirOwnership(root *os.Root) error {
	d, err := root.Open(".")
	if err != nil {
		return fmt.Errorf("aivss: open dir for ownership check: %w", err)
	}
	defer func() { _ = d.Close() }()
	st, err := d.Stat()
	if err != nil {
		return fmt.Errorf("aivss: stat dir: %w", err)
	}
	if !st.IsDir() {
		return fmt.Errorf("%w: receipt root is not a directory", ErrSymlinkRefused)
	}
	statT, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("%w: unable to verify directory ownership", ErrInsecureFile)
	}
	if statT.Uid != uint32(os.Geteuid()) { //nolint:gosec // G115: bounded integer conversion
		return fmt.Errorf("%w: directory owned by uid %d (want %d)", ErrInsecureFile, statT.Uid, os.Geteuid())
	}
	return nil
}

func platformOpenFlags() int {
	return syscall.O_NOFOLLOW | syscall.O_NONBLOCK
}

func verifyReadableRegularFile(f *os.File) (os.FileInfo, error) {
	st, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("aivss: stat file: %w", err)
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: not a regular file", ErrSymlinkRefused)
	}
	if err := syscall.SetNonblock(int(f.Fd()), false); err != nil {
		return nil, fmt.Errorf("aivss: clear O_NONBLOCK: %w", err)
	}
	if statT, ok := st.Sys().(*syscall.Stat_t); ok {
		if statT.Uid != uint32(os.Geteuid()) { //nolint:gosec // G115: bounded integer conversion
			return nil, fmt.Errorf("%w: file owned by uid %d (want %d)", ErrInsecureFile, statT.Uid, os.Geteuid())
		}
	} else {
		return nil, fmt.Errorf("%w: unable to verify file ownership", ErrInsecureFile)
	}
	if st.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%w: file mode %04o grants group/other access (require 0600 or stricter)", ErrInsecureFile, st.Mode().Perm())
	}
	return st, nil
}

func hardenOutputFile(f *os.File) error {
	st, err := f.Stat()
	if err != nil {
		return fmt.Errorf("aivss: stat output temp file: %w", err)
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("%w: output temp file is not regular", ErrSymlinkRefused)
	}
	if err = syscall.SetNonblock(int(f.Fd()), false); err != nil {
		return fmt.Errorf("aivss: clear O_NONBLOCK on output: %w", err)
	}
	if statT, ok := st.Sys().(*syscall.Stat_t); ok {
		if statT.Uid != uint32(os.Geteuid()) { //nolint:gosec // G115: bounded integer conversion
			return fmt.Errorf("%w: output temp file owned by uid %d (want %d)", ErrInsecureFile, statT.Uid, os.Geteuid())
		}
	} else {
		return fmt.Errorf("%w: unable to verify output file ownership", ErrInsecureFile)
	}
	if err = f.Chmod(0o600); err != nil {
		return fmt.Errorf("aivss: chmod 0600 output file: %w", err)
	}
	st2, err := f.Stat()
	if err != nil || !st2.Mode().IsRegular() || st2.Mode().Perm() != 0o600 {
		return fmt.Errorf("%w: output file failed 0600 permission verification", ErrInsecureFile)
	}
	return nil
}
