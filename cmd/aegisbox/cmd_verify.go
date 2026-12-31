package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/bonjoski/aegisbox/internal/verify"
)

func runVerify(ctx context.Context, args []string) error {
	verifyFlags := flag.NewFlagSet("verify", flag.ContinueOnError)
	sarifPath := verifyFlags.String("sarif", "", "Path to SARIF 2.1.0 report file (Snyk, Wiz, Trivy, Endor Labs)")
	workspace := verifyFlags.String("workspace", ".", "Target repository workspace root")
	concurrency := verifyFlags.Int("concurrency", 4, "Maximum concurrent microVM verification slots (default 4)")
	strict := verifyFlags.Bool("strict", false, "Fail with exit code 2 if any finding is confirmed exploitable")
	jsonOutput := verifyFlags.Bool("json", false, "Output verification results in JSON format")
	quiet := verifyFlags.Bool("quiet", false, "Suppress non-essential output")
	verifyFlags.BoolVar(quiet, "q", false, "Suppress non-essential output (alias)")

	const usage = "Usage: aegisbox verify --sarif <file.sarif> [--workspace <path>] [--concurrency 4] [--strict] [--json] [-q]\n\nRun Open Verification Pipeline: ingest SARIF findings and replay exploits in MicroVM."
	if code, ok := parsePOSIXFlags(verifyFlags, args, os.Stdout, os.Stderr, usage, "AEGISBOX_VERIFY_FLAGS", "aegisbox verify --help"); !ok {
		if code != 0 {
			return exitWithCode(code, "", true)
		}
		return exitHelp()
	}

	useJSON := *jsonOutput || wantsJSONOutput(args, os.Getenv)

	if *sarifPath == "" {
		return exitWithCode(2, "--sarif <path> is required (run 'aegisbox verify --help')", false)
	}

	findings, err := verify.ParseSARIFFile(*sarifPath)
	if err != nil {
		return fmt.Errorf("failed parsing SARIF findings: %w", err)
	}

	if len(findings) == 0 {
		if useJSON {
			fmt.Println("[]")
		} else if !*quiet {
			fmt.Println("No findings detected in SARIF document.")
		}
		return nil
	}

	pipeline := verify.NewVerificationPipeline(*concurrency, 30*time.Second, *strict)
	results, err := pipeline.BatchVerify(ctx, *workspace, findings)
	if err != nil && *strict {
		return fmt.Errorf("verification pipeline aborted: %w", err)
	}

	exploitableCount := 0
	for _, r := range results {
		if r.Verdict == verify.VerdictExploitable {
			exploitableCount++
		}
	}

	if useJSON {
		data, err := json.MarshalIndent(results, "", "  ")
		if err != nil {
			return fmt.Errorf("failed marshaling JSON output: %w", err)
		}
		fmt.Println(string(data))
	} else if !*quiet {
		fmt.Printf("Aegisbox Open Verification Pipeline: %d findings evaluated\n", len(results))
		fmt.Printf("Workspace: %s | Max VM Concurrency: %d\n\n", *workspace, *concurrency)

		for i, r := range results {
			fmt.Printf("[%d] Rule: %s | CWE-%d | File: %s:%d\n", i+1, r.Finding.RuleID, r.Finding.CWE, r.Finding.FilePath, r.Finding.StartLine)
			fmt.Printf("    Verdict:   %s (%v)\n", r.Verdict, r.ExecutionDuration.Round(time.Millisecond))
			fmt.Printf("    MicroVM:   %s\n", r.MicroVMID)
			fmt.Printf("    Trace:     %s\n", r.PayloadTrace)
			if r.RemediationRecommendation != "" {
				fmt.Printf("    Remedy:    %s\n", r.RemediationRecommendation)
			}
			fmt.Println()
		}

		fmt.Printf("Summary: %d Confirmed Exploitable, %d False Positives/Mitigated\n",
			exploitableCount, len(results)-exploitableCount)
	}

	if *strict && exploitableCount > 0 {
		return exitWithCode(2, "", true)
	}

	return nil
}
