package main

import (
	"context"
	"errors"
	"os"
	"os/signal"
	"runtime"
	"syscall"
	"testing"
	"time"
)

func TestWaitForNetdSignalOrError(t *testing.T) {
	t.Run("context cancellation returns nil without goroutine leak", func(t *testing.T) {
		// Warm up os/signal internal dispatcher goroutine before taking baseline.
		_, warmStop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		warmStop()

		baseline := runtime.NumGoroutine()

		for i := 0; i < 10; i++ {
			sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			serverErr := make(chan error)
			done := make(chan error, 1)
			go func() {
				done <- waitForNetdSignalOrError(sigCtx, serverErr)
			}()

			stop()

			select {
			case err := <-done:
				if err != nil {
					t.Fatalf("iteration %d: expected nil error on context cancel, got %v", i, err)
				}
			case <-time.After(2 * time.Second):
				t.Fatalf("iteration %d: timed out waiting for waitForNetdSignalOrError to return", i)
			}
		}

		deadline := time.Now().Add(500 * time.Millisecond)
		for time.Now().Before(deadline) {
			if runtime.NumGoroutine() <= baseline {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		if got := runtime.NumGoroutine(); got > baseline {
			t.Errorf("goroutine leak detected: baseline=%d, current=%d", baseline, got)
		}
	})

	t.Run("server error propagates", func(t *testing.T) {
		wantErr := errors.New("netd serve failed")
		serverErr := make(chan error, 1)
		serverErr <- wantErr

		err := waitForNetdSignalOrError(context.Background(), serverErr)
		if !errors.Is(err, wantErr) {
			t.Fatalf("got %v, want %v", err, wantErr)
		}
	})
}
