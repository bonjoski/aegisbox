//go:build !unix

package aivss

import (
	"fmt"
	"os"
)

func wrapOpenError(err error) error {
	return err
}

func verifyDirOwnership(_ *os.Root) error {
	return nil
}

func platformOpenFlags() int {
	return 0
}

func verifyReadableRegularFile(f *os.File) (os.FileInfo, error) {
	st, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("aivss: stat file: %w", err)
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: not a regular file", ErrSymlinkRefused)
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
	if err := f.Chmod(0o600); err != nil {
		return fmt.Errorf("aivss: chmod 0600 output file: %w", err)
	}
	return nil
}
