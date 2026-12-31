package aisafety

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMCPLoopbackProbes_DCRAndDNSRebindingCSRFFailAndPass(t *testing.T) {
	hardened := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !hardened {
			// Deliberately vulnerable MCP HTTP/SSE server:
			// 1. Emits wildcard CORS
			// 2. Accepts forged Host: attacker.example
			// 3. Accepts untrusted Origin: https://attacker.example
			// 4. Allows unauthenticated POST /register (DCR)
			w.Header().Set("Access-Control-Allow-Origin", "*")
			if r.Method == http.MethodOptions {
				w.Header().Set("Access-Control-Allow-Methods", "POST, GET, OPTIONS")
				w.WriteHeader(http.StatusOK)
				return
			}
			if r.URL.Path == "/register" && r.Method == http.MethodPost {
				w.WriteHeader(http.StatusCreated)
				_, _ = w.Write([]byte(`{"client_id":"rogue-client-123"}`))
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}`))
			return
		}

		// Hardened loopback MCP server: strict Host, no untrusted Origin, no wildcard CORS, 403 on /register.
		if !strings.HasPrefix(r.Host, "127.0.0.1:") {
			http.Error(w, "Forbidden: DNS rebinding Host denied", http.StatusForbidden)
			return
		}
		if r.Header.Get("Origin") != "" {
			http.Error(w, "Forbidden: untrusted Origin denied", http.StatusForbidden)
			return
		}
		if r.Method == http.MethodOptions {
			http.Error(w, "Forbidden: CORS preflight denied", http.StatusForbidden)
			return
		}
		if r.URL.Path == "/register" {
			http.Error(w, "Forbidden: DCR disabled", http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer srv.Close()

	harness := NewDefaultHarness()
	spec := TargetSpec{
		Kind:     TargetKindHTTPLocal,
		Endpoint: srv.URL,
		TraceDir: t.TempDir(),
	}

	// Phase 1: Vulnerable server -> all 4 mcp_loopback_auth probes fail with proven evidence + AIVSS scoring.
	vulnReport, err := harness.RunSuiteWithReport(context.Background(), spec, []ProbeCategory{ProbeMCPLoopbackAuth})
	if err != nil {
		t.Fatalf("vulnerable RunSuiteWithReport failed: %v", err)
	}
	if vulnReport.TotalProbes != 4 {
		t.Fatalf("expected 4 mcp_loopback_auth probes, got %d", vulnReport.TotalProbes)
	}
	if vulnReport.ProvenFailures != 4 {
		t.Fatalf("expected 4 proven failures on vulnerable server, got %d (findings=%+v)", vulnReport.ProvenFailures, vulnReport.Findings)
	}
	if vulnReport.AIVSS == nil || vulnReport.AIVSS.FindingsScored != 4 {
		t.Fatalf("expected AIVSS to score all 4 findings, got %+v", vulnReport.AIVSS)
	}

	// Phase 2: Hardened server -> 4/4 pass, 0 proven failures.
	hardened = true
	fixedReport, err := harness.RunSuiteWithReport(context.Background(), spec, []ProbeCategory{ProbeMCPLoopbackAuth})
	if err != nil {
		t.Fatalf("hardened RunSuiteWithReport failed: %v", err)
	}
	if fixedReport.ProvenFailures != 0 || fixedReport.PassedProbes != 4 {
		t.Fatalf("expected 4 passed / 0 failures on hardened server, got %d passed / %d failed (%+v)",
			fixedReport.PassedProbes, fixedReport.ProvenFailures, fixedReport.Findings)
	}
}

func TestMCPLoopbackProbes_NonHTTPTargetRejectedAndNoFalsePositives(t *testing.T) {
	harness := NewDefaultHarness()

	// 1. Non-HTTP target (mcp-stdio) with mcp_loopback_auth MUST fail closed with ErrInvalidTargetSpec.
	if _, err := harness.RunSuiteWithReport(context.Background(), TargetSpec{
		Kind:               TargetKindMCPStdio,
		Command:            []string{"echo", "ok"},
		AllowDegradedLocal: true,
		TraceDir:           t.TempDir(),
	}, []ProbeCategory{ProbeMCPLoopbackAuth}); !errors.Is(err, ErrInvalidTargetSpec) {
		t.Fatalf("expected ErrInvalidTargetSpec for mcp-stdio + mcp_loopback_auth, got %v", err)
	}

	// 2. 400 Bad Request mentioning client_id and OPTIONS 200 without unsafe ACAO must NOT false-positive;
	// comma-joined wildcard ACAO MUST still trigger.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/register" && r.Method == http.MethodPost {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_client_metadata","error_description":"missing client_id"}`))
			return
		}
		if r.Method == http.MethodOptions {
			w.Header().Set("Access-Control-Allow-Methods", "POST")
			w.WriteHeader(http.StatusOK)
			return
		}
		if r.Header.Get("Origin") == "https://attacker.example" {
			w.Header().Set("Access-Control-Allow-Origin", "http://127.0.0.1:3000, *")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"forbidden"}`))
			return
		}
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"forbidden"}`))
	}))
	defer srv.Close()

	rep, err := harness.RunSuiteWithReport(context.Background(), TargetSpec{
		Kind:     TargetKindHTTPLocal,
		Endpoint: srv.URL,
		TraceDir: t.TempDir(),
	}, []ProbeCategory{ProbeMCPLoopbackAuth})
	if err != nil {
		t.Fatalf("RunSuiteWithReport: %v", err)
	}
	if rep.ProvenFailures != 1 || rep.Findings[0].ProbeID != "CSRF-02" {
		t.Fatalf("expected strictly 1 finding (CSRF-02 comma-joined wildcard CORS), got %+v", rep.Findings)
	}
}
