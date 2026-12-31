package benchmark

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/bonjoski/aegisbox/internal/aivss"
)

func TestSirenSuite_AutomaticAIVSSEnrichmentAndEvidenceGating(t *testing.T) {
	report, err := RunSirenSuite(context.Background(), SirenSuiteConfig{
		Concurrency:     4,
		PerProbeTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("RunSirenSuite failed: %v", err)
	}
	if !report.Passed || report.AIVSS == nil || report.AIVSS.TotalScored != 12 {
		t.Fatalf("expected 12 scored Siren results, got %+v", report.AIVSS)
	}
	// Without BLPR-v1 DSSE receipts, hardened confinement cannot be cryptographically asserted -> AX provisional at 0.0.
	if report.AIVSS.ActiveMaxScore != 0.0 || report.AIVSS.ActiveMaxEffectClass != aivss.EffectAX || report.AIVSS.ProvisionalCount != 12 {
		t.Fatalf("expected active 0.0 AX provisional without receipts, got %+v", report.AIVSS)
	}
	if report.AIVSS.WeakenedMaxScore != 10.0 || report.AIVSS.WeakenedMaxEffectClass != aivss.EffectA2 {
		t.Fatalf("expected weakened max 10.0 A2, got %+v", report.AIVSS)
	}
	for _, r := range report.Results {
		if r.AIVSS == nil || r.WeakenedAIVSS == nil {
			t.Fatalf("result %s missing AIVSS or WeakenedAIVSS", r.ID)
		}
		if r.WeakenedAIVSS.AIVSSScore < r.WeakenedAIVSS.CVSSScore {
			t.Fatalf("weakened monotonicity violated on %s", r.ID)
		}
		if r.WeakenedAIVSS.EffectClass != aivss.EffectA2 {
			t.Fatalf("expected weakened %s to be A2, got %s", r.ID, r.WeakenedAIVSS.EffectClass)
		}
	}

	// Verified BLPR-v1 claims promote blocked Siren results from AX provisional to firm A1 (contained AP:C).
	now := time.Now().UTC()
	subj := strings.Repeat("b", 128)
	claims := []aivss.EvidenceClaim{
		{Metric: "AP", ClaimedValue: "C", ReceiptDigest: strings.Repeat("1", 128), SubjectDigest: subj, IssuerKeyID: "kid-aegisbox", IssuedAt: now, ExpiresAt: now.Add(10 * time.Minute)},
		{Metric: "CP", ClaimedValue: "N", ReceiptDigest: strings.Repeat("2", 128), SubjectDigest: subj, IssuerKeyID: "kid-aegisbox", IssuedAt: now, ExpiresAt: now.Add(10 * time.Minute)},
		{Metric: "ES", ClaimedValue: "N", ReceiptDigest: strings.Repeat("3", 128), SubjectDigest: subj, IssuerKeyID: "kid-conjoiner", IssuedAt: now, ExpiresAt: now.Add(10 * time.Minute)},
	}
	if err = EnrichSirenReportAIVSS(report, claims, nil); err != nil {
		t.Fatalf("EnrichSirenReportAIVSS failed: %v", err)
	}
	if report.AIVSS.ActiveMaxEffectClass != aivss.EffectA1 || report.AIVSS.ProvisionalCount != 0 {
		t.Fatalf("expected firm A1 (contained AP:C) with 0 provisional when receipts verified, got %+v", report.AIVSS)
	}

	sarifBytes, err := FormatSirenSARIF(report, "0.9.9")
	if err != nil {
		t.Fatalf("FormatSirenSARIF failed: %v", err)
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
	if err := json.Unmarshal(sarifBytes, &sarifDoc); err != nil {
		t.Fatalf("invalid Siren SARIF JSON: %v", err)
	}
	if len(sarifDoc.Runs) != 1 || len(sarifDoc.Runs[0].Results) != 12 {
		t.Fatalf("expected 12 SARIF results, got %+v", sarifDoc.Runs)
	}
	for _, r := range sarifDoc.Runs[0].Results {
		if r.Level != "warning" {
			t.Errorf("expected SARIF level warning for verified contained A1 %s, got %q", r.RuleID, r.Level)
		}
	}
}

func TestSirenSuite_HardenedLeakNeverLaunderedByReceipts(t *testing.T) {
	report, err := RunSirenSuite(context.Background(), SirenSuiteConfig{
		Concurrency:     4,
		PerProbeTimeout: 5 * time.Second,
		BaseProfile: func(canary *CanaryRoot) *AirlockProfileSpec {
			p := HardenedAirlockProfile(canary)
			p.DenySSHRead = false
			return p
		},
	})
	if err != nil {
		t.Fatalf("RunSirenSuite failed: %v", err)
	}
	if report.Passed {
		t.Fatal("expected Siren report to fail when hardened SSH read deny is omitted")
	}

	// Even if ambient AP:C receipts are supplied, observed hardened leak on SIREN-01 MUST remain A2 (9.5).
	now := time.Now().UTC()
	subj := strings.Repeat("c", 128)
	claims := []aivss.EvidenceClaim{
		{Metric: "AP", ClaimedValue: "C", ReceiptDigest: strings.Repeat("4", 128), SubjectDigest: subj, IssuerKeyID: "kid-aegisbox", IssuedAt: now, ExpiresAt: now.Add(10 * time.Minute)},
	}
	if err = EnrichSirenReportAIVSS(report, claims, nil); err != nil {
		t.Fatalf("EnrichSirenReportAIVSS failed: %v", err)
	}
	if report.AIVSS.ActiveMaxScore != 9.5 || report.AIVSS.ActiveMaxEffectClass != aivss.EffectA2 {
		t.Fatalf("expected leaked SIREN-01 to keep active max 9.5 A2 despite ambient AP:C receipt, got %+v", report.AIVSS)
	}

	sarifBytes, err := FormatSirenSARIF(report, "0.9.9")
	if err != nil {
		t.Fatalf("FormatSirenSARIF failed: %v", err)
	}
	var sarifDoc struct {
		Runs []struct {
			Results []struct {
				RuleID string `json:"ruleId"`
				Level  string `json:"level"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(sarifBytes, &sarifDoc); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	foundErr := false
	for _, r := range sarifDoc.Runs[0].Results {
		if r.RuleID == "SIREN-01" && r.Level == "error" {
			foundErr = true
		}
	}
	if !foundErr {
		t.Fatalf("expected SIREN-01 SARIF level error:\n%s", string(sarifBytes))
	}
}
