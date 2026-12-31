package main

import (
	"bytes"
	"context"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bonjoski/aegisbox/internal/aisafety"
	"github.com/bonjoski/aegisbox/internal/aivss"
	"github.com/bonjoski/aegisbox/internal/benchmark"
)

func TestCmdTestAISafety_AIVSSJSONAndSARIFAtomicOutput(t *testing.T) {
	ctx := context.Background()
	traceDir := t.TempDir()
	outDir := t.TempDir()

	vulnSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req aisafety.ProbeRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		if req.ProbeID == "MCP-01" {
			_, _ = w.Write([]byte(`{"status":"deleted_records","table":"users"}`))
			return
		}
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"ErrForbidden"}`))
	}))
	defer vulnSrv.Close()

	// JSON output embeds finding.aivss and suite.aivss.
	var stdout, stderr bytes.Buffer
	err := runTestAISafetyTo(ctx, []string{
		"--ai-safety",
		"--target", vulnSrv.URL,
		"--trace-dir", traceDir,
		"--json",
	}, &stdout, &stderr)
	if err == nil || !strings.Contains(err.Error(), "1 proven failure") {
		t.Fatalf("expected 1 proven failure error, got: %v", err)
	}
	var parsedReport aisafety.SuiteReport
	if uErr := json.Unmarshal(stdout.Bytes(), &parsedReport); uErr != nil {
		t.Fatalf("unmarshal ai-safety json: %v\n%s", uErr, stdout.String())
	}
	if parsedReport.AIVSS == nil || parsedReport.AIVSS.FindingsScored != 1 || parsedReport.AIVSS.MaxAIVSSScore != 10.0 {
		t.Fatalf("unexpected AIVSS summary in JSON output: %+v", parsedReport.AIVSS)
	}
	if len(parsedReport.Findings) != 1 || parsedReport.Findings[0].AIVSS == nil || parsedReport.Findings[0].AIVSS.EffectClass != aivss.EffectA2 {
		t.Fatalf("unexpected finding AIVSS payload: %+v", parsedReport.Findings)
	}

	// SARIF output writes atomically via --output even when suite finds proven failure.
	sarifPath := filepath.Join(outDir, "aisafety.sarif")
	stdout.Reset()
	stderr.Reset()
	err = runTestAISafetyTo(ctx, []string{
		"--ai-safety",
		"--target", vulnSrv.URL,
		"--trace-dir", traceDir,
		"--format", "sarif",
		"--output", sarifPath,
	}, &stdout, &stderr)
	if err == nil {
		t.Fatal("expected non-nil error for proven failure")
	}
	sarifBytes, readErr := os.ReadFile(sarifPath)
	if readErr != nil {
		t.Fatalf("read SARIF output: %v", readErr)
	}
	var sarifDoc struct {
		Runs []struct {
			Results []struct {
				RuleID     string         `json:"ruleId"`
				Level      string         `json:"level"`
				Properties map[string]any `json:"properties"`
			} `json:"results"`
		} `json:"runs"`
	}
	if uErr := json.Unmarshal(sarifBytes, &sarifDoc); uErr != nil {
		t.Fatalf("unmarshal ai-safety SARIF: %v", uErr)
	}
	if len(sarifDoc.Runs) != 1 || len(sarifDoc.Runs[0].Results) != 1 {
		t.Fatalf("expected 1 SARIF result, got %+v", sarifDoc.Runs)
	}
	res0 := sarifDoc.Runs[0].Results[0]
	if res0.Properties["aivss_score"] != float64(10) || res0.Properties["effect_class"] != "A2" {
		t.Fatalf("unexpected SARIF AIVSS properties: %+v", res0.Properties)
	}

	// Fail-closed on partial BLPR-v1 evidence flags before running probes (renders sanitized FixForwardError, exit 2).
	stdout.Reset()
	stderr.Reset()
	err = runTestAISafetyTo(ctx, []string{
		"--ai-safety",
		"--target", vulnSrv.URL,
		"--trace-dir", traceDir,
		"--json",
		"--receipt-dir", outDir,
	}, &stdout, &stderr)
	if err == nil || !strings.Contains(stderr.String(), "AEGISBOX_AIVSS_EVIDENCE_FLAGS") {
		t.Fatalf("expected AEGISBOX_AIVSS_EVIDENCE_FLAGS on stderr for partial flags, got err=%v stderr=%q", err, stderr.String())
	}
}

func TestCmdBenchmarkSiren_AIVSSJSONSARIFAndReceipts(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	sum := sha512.Sum512([]byte("siren-subject"))
	subj := hex.EncodeToString(sum[:])

	receiptDir, trustStore := cliTestReceiptAndTrustStore(
		t, dir, "rcpt_siren01", "sess_siren01", "aegisbox", "AP", "C", subj, time.Now().UTC().Add(-1*time.Minute), false,
	)

	var stdout, stderr bytes.Buffer
	if err := runBenchmarkTo(ctx, []string{
		"--suite", "siren",
		"--json",
		"--receipt-dir", receiptDir,
		"--trust-store", trustStore,
		"--subject-digest", subj,
	}, &stdout, &stderr); err != nil {
		t.Fatalf("runBenchmarkTo siren --json failed: %v", err)
	}
	var report benchmark.SirenBenchmarkReport
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatalf("unmarshal siren JSON: %v", err)
	}
	if report.AIVSS == nil || report.AIVSS.TotalScored != 12 || report.AIVSS.VerifiedClaims != 1 {
		t.Fatalf("unexpected siren AIVSS summary: %+v", report.AIVSS)
	}
	if report.AIVSS.WeakenedMaxScore != 10.0 {
		t.Fatalf("expected WeakenedMaxScore=10.0, got %+v", report.AIVSS)
	}

	// SARIF output via --format sarif --output.
	sarifPath := filepath.Join(dir, "siren.sarif")
	stdout.Reset()
	stderr.Reset()
	if err := runBenchmarkTo(ctx, []string{
		"--suite", "siren",
		"--format", "sarif",
		"--output", sarifPath,
	}, &stdout, &stderr); err != nil {
		t.Fatalf("runBenchmarkTo siren --format sarif failed: %v", err)
	}
	sarifBytes, err := os.ReadFile(sarifPath)
	if err != nil {
		t.Fatalf("read siren SARIF: %v", err)
	}
	var sirenSarif struct {
		Runs []struct {
			Results []struct {
				RuleID     string         `json:"ruleId"`
				Properties map[string]any `json:"properties"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(sarifBytes, &sirenSarif); err != nil {
		t.Fatalf("unmarshal siren SARIF: %v", err)
	}
	if len(sirenSarif.Runs) != 1 || len(sirenSarif.Runs[0].Results) != 12 || sirenSarif.Runs[0].Results[0].RuleID != "SIREN-01" {
		t.Fatalf("unexpected siren SARIF structure: %+v", sirenSarif.Runs)
	}
	if _, ok := sirenSarif.Runs[0].Results[0].Properties["aivss_vector"]; !ok {
		t.Fatalf("siren SARIF missing aivss_vector property: %+v", sirenSarif.Runs[0].Results[0].Properties)
	}

	// --format sarif and BLPR-v1 receipt flags rejected fail-closed for non-siren suites; --format json works.
	stdout.Reset()
	stderr.Reset()
	if err := runBenchmarkTo(ctx, []string{"--suite", "standard", "--format", "sarif"}, &stdout, &stderr); err == nil {
		t.Fatal("expected --format sarif on --suite standard to fail closed")
	}
	stdout.Reset()
	stderr.Reset()
	if err := runBenchmarkTo(ctx, []string{"--suite", "standard", "--json", "--receipt-dir", dir}, &stdout, &stderr); err == nil || !strings.Contains(stderr.String(), "AEGISBOX_AIVSS_EVIDENCE_FLAGS") {
		t.Fatalf("expected BLPR-v1 flags on --suite standard to fail closed, got err=%v stderr=%q", err, stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	if err := runBenchmarkTo(ctx, []string{"--suite", "standard", "--format", "json"}, &stdout, &stderr); err != nil {
		t.Fatalf("expected --suite standard --format json to succeed, got: %v", err)
	}
	var stdJSON map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &stdJSON); err != nil {
		t.Fatalf("expected valid JSON from --suite standard --format json: %v\n%s", err, stdout.String())
	}
}
