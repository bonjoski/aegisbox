package main

import (
	"bytes"
	"context"
	"testing"
)

func TestRunNetdLogFlagsValidation(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := runNetd(context.Background(), []string{"--version", "--log-format=text", "--log-level=debug"}, &stdout, &stderr); code != 0 {
		t.Fatalf("valid flags failed: code=%d stderr=%s", code, stderr.String())
	}

	for _, args := range [][]string{
		{"--log-format=yaml"},
		{"--log-level=trace"},
	} {
		stdout.Reset()
		stderr.Reset()
		if code := runNetd(context.Background(), args, &stdout, &stderr); code != 2 {
			t.Fatalf("runNetd(%v) = %d, want 2", args, code)
		}
	}
}
