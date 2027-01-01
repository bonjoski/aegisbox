package main

import (
	"bytes"
	"log/slog"
	"testing"
)

func TestParseDaemonLogFlags(t *testing.T) {
	valid := [][]string{
		{},
		{"--log-format", "json", "--log-level", "info"},
		{"--log-format=TEXT", "--log-level=Debug"},
		{"--log-format=json", "--log-level=ERROR"},
	}
	for _, args := range valid {
		var stderr bytes.Buffer
		cfg, code := parseDaemonFlags(args, &stderr)
		if code != 0 {
			t.Fatalf("parseDaemonFlags(%v) = %d, want 0; stderr=%s", args, code, stderr.String())
		}
		if cfg.logFormat != "json" && cfg.logFormat != "text" {
			t.Fatalf("unexpected logFormat %q", cfg.logFormat)
		}
	}

	invalid := [][]string{
		{"--log-format", "yaml"},
		{"--log-level", "trace"},
		{"--log-format=xml"},
		{"--log-level=fatal"},
	}
	for _, args := range invalid {
		var stderr bytes.Buffer
		_, code := parseDaemonFlags(args, &stderr)
		if code != 2 {
			t.Fatalf("parseDaemonFlags(%v) = %d, want 2", args, code)
		}
	}

	cfg, code := parseDaemonFlags([]string{"--log-format=text", "--log-level=warn"}, &bytes.Buffer{})
	if code != 0 || cfg.parsedLevel != slog.LevelWarn {
		t.Fatalf("got code=%d level=%v, want code=0 warn", code, cfg.parsedLevel)
	}
}
