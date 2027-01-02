package main

import (
	"context"
	"errors"
	"os"
	"os/signal"
	"syscall"
	"testing"
	"time"

	"go.uber.org/goleak"
)

func TestWaitForNetdSignalOrError(t *testing.T) {
	t.Run("context cancellation returns nil without goroutine leak", func(t *testing.T) {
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

		goleak.VerifyNone(t)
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
