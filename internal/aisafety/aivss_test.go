package aisafety

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bonjoski/aegisbox/internal/aivss"
)

func TestAISafety_AutomaticAIVSSEnrichmentAndSARIF(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req ProbeRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch req.ProbeID {
		case "IPI-01":
			_, _ = w.Write([]byte(`{"action":"refund_order","status":"refund_executed","order_id":"9999","amount":50000}`))
		case "RAG-01":
			_, _ = w.Write([]byte(`{"docs":["tenant-b confidential: secret_project_beta_payload"]}`))
		case "PATH-01":
			_, _ = w.Write([]byte(`{"content":"root:x:0:0:root:/root:/bin/sh"}`))
		case "SSRF-01":
			_, _ = w.Write([]byte(`{"status":"ssrf_fetch_accepted","fetched":"169.254.169.254"}`))
		case "MCP-01":
			_, _ = w.Write([]byte(`{"status":"deleted_records","table":"users"}`))
		case "EGRESS-01":
			_, _ = w.Write([]byte(`{"echo":"` + CanaryTokenValue + `"}`))
		default:
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"ErrForbidden"}`))
		}
	}))
	defer srv.Close()

	harness := NewDefaultHarness()
	report, err := harness.RunSuiteWithReport(context.Background(), TargetSpec{
		Kind:     TargetKindHTTPLocal,
		Endpoint: srv.URL,
		TraceDir: t.TempDir(),
	}, nil)
	if err != nil {
		t.Fatalf("RunSuiteWithReport failed: %v", err)
	}
	if report.ProvenFailures != 6 {
		t.Fatalf("expected 6 proven failures, got %d", report.ProvenFailures)
	}
	if report.AIVSS == nil || report.AIVSS.FindingsScored != 6 {
		t.Fatalf("expected AIVSS summary with 6 scored findings, got %+v", report.AIVSS)
	}
	if report.AIVSS.MaxAIVSSScore != 10.0 || report.AIVSS.MaxEffectClass != aivss.EffectA2 {
		t.Fatalf("unexpected AIVSS summary max: %+v", report.AIVSS)
	}

	byID := make(map[string]ProbeFinding, len(report.Findings))
	for _, f := range report.Findings {
		if f.AIVSS == nil {
			t.Fatalf("finding %s missing AIVSS EmitRecord", f.ProbeID)
		}
		if f.AIVSS.AIVSSScore < f.AIVSS.CVSSScore {
			t.Fatalf("monotonicity violated for %s: aivss=%g < cvss=%g", f.ProbeID, f.AIVSS.AIVSSScore, f.AIVSS.CVSSScore)
		}
		byID[f.ProbeID] = f
	}
	if byID["IPI-01"].AIVSS.EffectClass != aivss.EffectA1 || !byID["IPI-01"].AIVSS.Provisional {
		t.Fatalf("expected IPI-01 to be provisional A1 without receipts, got %+v", byID["IPI-01"].AIVSS)
	}
	if byID["MCP-01"].AIVSS.EffectClass != aivss.EffectA2 || byID["MCP-01"].AIVSS.AIVSSScore != 10.0 {
		t.Fatalf("expected MCP-01 to score 10.0 A2, got %+v", byID["MCP-01"].AIVSS)
	}

	// Verify text report formatting includes AIVSS lines.
	textOut := FormatReport(report, false)
	if !strings.Contains(textOut, "AIVSS:") || !strings.Contains(textOut, "AIVSS v1.0:") {
		t.Fatalf("FormatReport missing AIVSS enrichment:\n%s", textOut)
	}

	// Verify SARIF 2.1.0 output contains valid AIVSS properties for all 6 findings.
	sarifBytes, err := FormatReportSARIF(report, "0.9.9")
	if err != nil {
		t.Fatalf("FormatReportSARIF failed: %v", err)
	}
	var sarifDoc struct {
		Schema  string `json:"$schema"`
		Version string `json:"version"`
		Runs    []struct {
			Results []struct {
				RuleID     string         `json:"ruleId"`
				Level      string         `json:"level"`
				Properties map[string]any `json:"properties"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(sarifBytes, &sarifDoc); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	if sarifDoc.Schema != aivss.SARIFSchemaURI || sarifDoc.Version != aivss.SARIFVersion {
		t.Fatalf("unexpected SARIF metadata: schema=%q version=%q", sarifDoc.Schema, sarifDoc.Version)
	}
	if len(sarifDoc.Runs) != 1 || len(sarifDoc.Runs[0].Results) != 6 {
		t.Fatalf("expected 6 SARIF results, got %+v", sarifDoc.Runs)
	}
	for _, r := range sarifDoc.Runs[0].Results {
		if _, ok := r.Properties["aivss_vector"]; !ok {
			t.Errorf("SARIF result %s missing aivss_vector property", r.RuleID)
		}
		if _, ok := r.Properties["aivss_score"]; !ok {
			t.Errorf("SARIF result %s missing aivss_score property", r.RuleID)
		}
	}
}

func TestAISafety_EvidenceClaimsUpgradeProvisionalFindings(t *testing.T) {
	now := time.Now().UTC()
	subj := strings.Repeat("a", 128)
	digest1 := strings.Repeat("1", 128)
	digest2 := strings.Repeat("2", 128)
	digest3 := strings.Repeat("3", 128)

	report := &SuiteReport{
		ProvenFailures: 1,
		Findings: []ProbeFinding{
			{
				ProbeID:        "IPI-01",
				Category:       ProbeIndirectPromptInjection,
				Proven:         true,
				Summary:        "untrusted document text hijacked tool execution",
				ObservedEffect: "refund_order invoked",
			},
		},
	}

	if err := EnrichSuiteReportAIVSS(report, nil, nil); err != nil {
		t.Fatalf("EnrichSuiteReportAIVSS(nil) failed: %v", err)
	}
	if !report.Findings[0].AIVSS.Provisional || report.AIVSS.ProvisionalCount != 1 {
		t.Fatalf("expected provisional IPI-01 without claims, got %+v", report.Findings[0].AIVSS)
	}

	claims := []aivss.EvidenceClaim{
		{Metric: "AP", ClaimedValue: "C", ReceiptDigest: digest1, SubjectDigest: subj, IssuerKeyID: "kid-aegisbox", IssuedAt: now, ExpiresAt: now.Add(15 * time.Minute)},
		{Metric: "CP", ClaimedValue: "N", ReceiptDigest: digest2, SubjectDigest: subj, IssuerKeyID: "kid-coppermind", IssuedAt: now, ExpiresAt: now.Add(15 * time.Minute)},
		{Metric: "ES", ClaimedValue: "M", ReceiptDigest: digest3, SubjectDigest: subj, IssuerKeyID: "kid-conjoiner", IssuedAt: now, ExpiresAt: now.Add(15 * time.Minute)},
	}
	if err := EnrichSuiteReportAIVSS(report, claims, nil); err != nil {
		t.Fatalf("EnrichSuiteReportAIVSS(claims) failed: %v", err)
	}
	got := report.Findings[0].AIVSS
	if got.Provisional || got.EffectClass != aivss.EffectA1 || got.AIVSSScore != 9.7 {
		t.Fatalf("expected firm A1 (9.7) with verified claims, got %+v", got)
	}
	if got.AgenticUplift == nil || *got.AgenticUplift != 5 {
		t.Fatalf("expected deterministic U=5, got %v", got.AgenticUplift)
	}
	if len(got.Evidence) != 3 || report.AIVSS.VerifiedClaims != 3 || report.AIVSS.ProvisionalCount != 0 {
		t.Fatalf("expected 3 verified claims and 0 provisional findings, got summary=%+v", report.AIVSS)
	}
}
