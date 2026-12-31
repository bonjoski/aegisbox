//go:build unix

package replay

import (
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"time"
)

func platformOpenFlags() int {
	return syscall.O_NOFOLLOW | syscall.O_NONBLOCK
}

func verifyRegularNonBlocking(f *os.File) error {
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return ErrSymlinkRefused
	}
	if err := syscall.SetNonblock(int(f.Fd()), false); err != nil {
		return fmt.Errorf("replay: clear O_NONBLOCK: %w", err)
	}
	return nil
}

func hardenOpenedOutputFile(f *os.File) error {
	if err := verifyRegularNonBlocking(f); err != nil {
		return err
	}
	st, err := f.Stat()
	if err != nil {
		return ErrSymlinkRefused
	}
	if statT, ok := st.Sys().(*syscall.Stat_t); ok {
		if statT.Uid != uint32(os.Geteuid()) { //nolint:gosec // G115: bounded integer conversion
			return fmt.Errorf("%w: output file owned by uid %d (want %d)", ErrSymlinkRefused, statT.Uid, os.Geteuid())
		}
	}
	if err = f.Chmod(0o600); err != nil {
		return fmt.Errorf("replay: chmod 0600 output file: %w", err)
	}
	st2, err := f.Stat()
	if err != nil || !st2.Mode().IsRegular() || st2.Mode().Perm() != 0o600 {
		return fmt.Errorf("replay: output file failed 0600 permission verification")
	}
	return nil
}

// configureSubprocessKill places the external evaluator in its own process group and sets
// WaitDelay so orphan grandchildren holding stdout/stderr pipes cannot hang the worker pool.
func configureSubprocessKill(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.WaitDelay = 2 * time.Second
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
}
