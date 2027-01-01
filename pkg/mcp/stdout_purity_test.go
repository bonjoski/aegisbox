package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"

	"github.com/bonjoski/kit/logging"
)

func TestMCPServer_StdoutPurityWithActiveLogging(t *testing.T) {
	prev := slog.Default()
	t.Cleanup(func() { slog.SetDefault(prev) })

	// logging.NewStdioMCPLogger writes strictly to os.Stderr; verify stdout buffer
	// receives only valid JSON-RPC lines even when debug/error logs fire.
	slog.SetDefault(logging.NewStdioMCPLogger(slog.LevelDebug))

	in := strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}` + "\n" +
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}` + "\n" +
		`{"bad":` + "\n")
	var out bytes.Buffer

	srv := NewMCPServerWithOptions(in, &out, ServerOptions{AllowDegradedLocal: true})

	wantHidden := "sk-" + "test-" + "mcp99"
	slog.Debug("mcp request cycle", "authorization", "Bearer "+wantHidden)
	slog.Error("mcp diagnostic error", "api_key", wantHidden)

	if err := srv.Serve(context.Background()); err != nil {
		t.Fatalf("Serve: %v", err)
	}

	scanner := bufio.NewScanner(bytes.NewReader(out.Bytes()))
	lineCount := 0
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		lineCount++
		var resp JSONRPCResponse
		if err := json.Unmarshal(line, &resp); err != nil {
			t.Fatalf("non-JSON-RPC line on stdout: %q (err: %v)", string(line), err)
		}
		if resp.JSONRPC != "2.0" {
			t.Fatalf("unexpected jsonrpc version on stdout: %q", resp.JSONRPC)
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("scanner: %v", err)
	}
	if lineCount != 3 {
		t.Fatalf("expected 3 JSON-RPC response lines, got %d", lineCount)
	}
	if strings.Contains(out.String(), wantHidden) {
		t.Fatalf("stdout leaked synthetic secret: %s", out.String())
	}
}
