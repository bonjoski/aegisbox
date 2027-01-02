package main

import (
	"context"
	"errors"
	"os"
	"runtime"
	"testing"
	"time"
)

func TestBuildDaemonCommand_DetachesFromCallerCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cmd := buildDaemonCommand(ctx, os.Args[0], []string{"-test.run=^TestDaemonHelperProcess$"})
	if cmd.WaitDelay != 3*time.Second {
		t.Fatalf("expected WaitDelay=3s, got %v", cmd.WaitDelay)
	}
	if cmd.Cancel == nil {
		t.Fatal("expected non-nil Cancel func")
	}

	cmd.Env = append(os.Environ(), "GO_WANT_AEGISBOX_DAEMON_HELPER=1")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start helper: %v", err)
	}
	done := make(chan error, 1)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		done <- cmd.Wait()
	}()

	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		<-finished
	})

	// Cancelling the launcher context must NOT kill the detached daemon command.
	cancel()

	select {
	case err := <-done:
		t.Fatalf("detached daemon exited prematurely on caller ctx cancel: %v", err)
	case <-time.After(150 * time.Millisecond):
	}
}

func TestDaemonCancel_TerminatesAndHandlesExited(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX exec sleep test")
	}

	cmd := buildDaemonCommand(context.Background(), "sh", []string{"-c", "exec sleep 10"})
	if err := cmd.Start(); err != nil {
		t.Fatalf("start sleep helper: %v", err)
	}
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
	})

	start := time.Now()
	if err := cmd.Cancel(); err != nil {
		t.Fatalf("cmd.Cancel() on live process failed: %v", err)
	}
	_ = cmd.Wait()
	if elapsed := time.Since(start); elapsed >= 2*time.Second {
		t.Fatalf("expected cmd.Cancel to terminate live process quickly, took %v", elapsed)
	}

	// Calling cmd.Cancel on an already-exited process must return os.ErrProcessDone.
	exitedCmd := buildDaemonCommand(context.Background(), "true", nil)
	if err := exitedCmd.Run(); err != nil {
		t.Fatalf("run true: %v", err)
	}
	if err := exitedCmd.Cancel(); !errors.Is(err, os.ErrProcessDone) {
		t.Fatalf("expected os.ErrProcessDone on exited process, got %v", err)
	}
}

func TestDaemonHelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_AEGISBOX_DAEMON_HELPER") != "1" {
		return
	}
	// Real OS subprocess helper: kept alive as a safety cap until killed by t.Cleanup (~150ms).
	time.Sleep(10 * time.Second)
	os.Exit(0)
}
