package main

import (
	"context"
	"testing"
)

func TestRunMCPLogFlagsValidation(t *testing.T) {
	if err := runMCP(context.Background(), []string{"--log-format=json", "--log-level=debug", "help"}); err != nil {
		t.Fatalf("valid mcp json flags failed: %v", err)
	}
	if err := runMCP(context.Background(), []string{"--log-format=text", "--log-level=warn", "help"}); err != nil {
		t.Fatalf("valid mcp text flags failed: %v", err)
	}
	for _, args := range [][]string{
		{"--log-format=yaml", "help"},
		{"--log-level=trace", "help"},
		{"--log-level"},
		{"--log-format"},
	} {
		if err := runMCP(context.Background(), args); err == nil {
			t.Fatalf("runMCP(%v) succeeded, want error", args)
		}
	}
}
