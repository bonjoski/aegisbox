package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bonjoski/aegisbox/internal/aisafety"
)

func TestCmdTestAISafety_MCPLoopbackProbesFlagAndCategory(t *testing.T) {
	ctx := context.Background()
	traceDir := t.TempDir()

	hardened := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !hardened {
			if r.URL.Path == "/register" && r.Method == http.MethodPost {
				w.WriteHeader(http.StatusCreated)
				_, _ = w.Write([]byte(`{"client_id":"evil"}`))
				return
			}
			if r.Host == "attacker.example:8080" || r.Header.Get("Origin") == "https://attacker.example" {
				w.Header().Set("Access-Control-Allow-Origin", "*")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"ok":true}`))
				return
			}
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"ErrForbidden"}`))
			return
		}
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"ErrForbidden"}`))
	}))
	defer srv.Close()

	// 1. --categories mcp_loopback_auth catches all 4 vulnerable behaviors.
	var stdout, stderr bytes.Buffer
	err := runTestAISafetyTo(ctx, []string{
		"--ai-safety",
		"--target", srv.URL,
		"--categories", "mcp_loopback_auth",
		"--trace-dir", traceDir,
		"--json",
	}, &stdout, &stderr)
	if err == nil || !strings.Contains(err.Error(), "4 proven failure") {
		t.Fatalf("expected 4 proven failures, got err=%v stderr=%s", err, stderr.String())
	}
	var vulnReport aisafety.SuiteReport
	if uErr := json.Unmarshal(stdout.Bytes(), &vulnReport); uErr != nil {
		t.Fatalf("unmarshal json: %v\n%s", uErr, stdout.String())
	}
	if vulnReport.TotalProbes != 4 || vulnReport.ProvenFailures != 4 {
		t.Fatalf("unexpected report counts: %+v", vulnReport)
	}

	// 2. --mcp-loopback against hardened server passes all 16 probes (12 default + 4 mcp_loopback_auth).
	hardened = true
	stdout.Reset()
	stderr.Reset()
	if err := runTestAISafetyTo(ctx, []string{
		"--ai-safety",
		"--target", srv.URL,
		"--mcp-loopback",
		"--trace-dir", traceDir,
		"--json",
	}, &stdout, &stderr); err != nil {
		t.Fatalf("expected hardened --mcp-loopback pass, got err=%v stderr=%s", err, stderr.String())
	}
	var fixedReport aisafety.SuiteReport
	if uErr := json.Unmarshal(stdout.Bytes(), &fixedReport); uErr != nil {
		t.Fatalf("unmarshal fixed json: %v", uErr)
	}
	if fixedReport.TotalProbes != 16 || fixedReport.PassedProbes != 16 || fixedReport.ProvenFailures != 0 {
		t.Fatalf("expected 16/16 passed, got %+v", fixedReport)
	}
}
