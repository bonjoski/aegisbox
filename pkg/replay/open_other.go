//go:build !unix

package replay

import (
	"fmt"
	"os"
	"os/exec"
	"time"
)

func platformOpenFlags() int {
	return 0
}

func verifyRegularNonBlocking(f *os.File) error {
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return ErrSymlinkRefused
	}
	return nil
}

func hardenOpenedOutputFile(f *os.File) error {
	if err := verifyRegularNonBlocking(f); err != nil {
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		return fmt.Errorf("replay: chmod 0600 output file: %w", err)
	}
	return nil
}

func configureSubprocessKill(cmd *exec.Cmd) {
	cmd.WaitDelay = 2 * time.Second
}
