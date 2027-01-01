package main

import (
	"bytes"
	"context"
	"testing"
)

func TestRunSpiffeAgentLogFlagsValidation(t *testing.T) {
	for _, args := range [][]string{
		{"--log-format=yaml"},
		{"--log-level=trace"},
	} {
		var stdout, stderr bytes.Buffer
		if code := runSpiffeAgent(context.Background(), args, &stdout, &stderr); code != 2 {
			t.Fatalf("runSpiffeAgent(%v) = %d, want 2", args, code)
		}
	}
}
