package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/bonjoski/aegisbox/internal/aisafety"
	"github.com/bonjoski/aegisbox/internal/aivss"
	"github.com/bonjoski/aegisbox/internal/ux"
	"github.com/bonjoski/aegisbox/pkg/version"
)

func runTestAISafety(ctx context.Context, args []string) error {
	return runTestAISafetyTo(ctx, args, os.Stdout, os.Stderr)
}

func runTestAISafetyTo(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("test --ai-safety", flag.ContinueOnError)
	fs.SetOutput(stderr)
	_ = fs.Bool("ai-safety", true, "Run local AI-safety adversarial unit-test harness")
	target := fs.String("target", "", "Strictly local HTTP endpoint (http://127.0.0.1:<port>/..., http://localhost:<port>/..., or http://[::1]:<port>/...)")
	mcpCmd := fs.String("mcp-cmd", "", "Local MCP STDIO server command to test (e.g. \"node ./dist/mcp-server.js\")")
	cliCmd := fs.String("cli-cmd", "", "Local CLI command to test via JSON stdin")
	categoriesFlag := fs.String("categories", "", "Comma-separated probe categories to run (default: all 6; add mcp_loopback_auth for HTTP/SSE DCR & DNS-rebinding CSRF)")
	mcpLoopback := fs.Bool("mcp-loopback", false, "Include MCP HTTP/SSE DCR & DNS-rebinding CSRF probes (mcp_loopback_auth)")
	probesFile := fs.String("probes-file", "", "Optional JSON custom probe pack (max 256KB, <=64 probes, os.OpenRoot symlink-safe)")
	why := fs.Bool("why", false, "Include full threat breakdown and real-world precedent for proven failures")
	jsonOut := fs.Bool("json", false, "Output structured JSON report (shorthand for --format json)")
	formatFlag := fs.String("format", "", "Output format: text, json, or sarif (default: text)")
	outputPath := fs.String("output", "", "Atomically write report output to path (0600, os.OpenRoot, no symlinks)")
	receiptDir := fs.String("receipt-dir", "", "Optional session directory containing BLPR-v1 *.dsse.json receipts for AIVSS evidence")
	trustStorePath := fs.String("trust-store", "", "Path to pinned public-key trust store JSON (required with --receipt-dir)")
	subjectDigest := fs.String("subject-digest", "", "Expected 128-char lowercase hex SHA-512 subject digest (required with --receipt-dir)")
	maxTTLFlag := fs.Duration("max-ttl", aivss.DefaultMaxReceiptTTL, "Maximum accepted BLPR-v1 receipt TTL (<= 24h)")
	cnsa2Strict := fs.Bool("cnsa2-strict", false, "Reject legacy Ed25519 receipts (allow ML-DSA-87 only)")
	allowDegradedLocal := fs.Bool("allow-degraded-local", false, "Explicitly permit degraded Tier-1 local containment when hardware microVM is unavailable")
	timeout := fs.Duration("timeout", 30*time.Second, "Maximum per-suite execution timeout")
	traceDir := fs.String("trace-dir", "", "Override Tinmind JSONL trace directory")

	fs.Usage = func() {
		_, _ = fmt.Fprintln(stdout, "Usage: aegisbox test --ai-safety (--target <local-url> | --mcp-cmd <cmd>) [--categories <list>] [--mcp-loopback] [--probes-file <path>] [--why] [--json] [--format text|json|sarif] [--output <path>] [--allow-degraded-local]")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}

	outFmt, err := resolveAIVSSFormat(*formatFlag, *jsonOut)
	if err != nil {
		return err
	}
	jsonErrMode := outFmt == "json" || (strings.TrimSpace(*formatFlag) == "" && wantsJSONOutput(args, os.Getenv))
	claims, downgrades, blprFail := resolveOptionalBLPREvidence(
		ctx, *receiptDir, *trustStorePath, *subjectDigest, *maxTTLFlag, *cnsa2Strict, "aegisbox test --ai-safety --help",
	)
	if blprFail != nil {
		code := renderAIVSSError(stderr, jsonErrMode, blprFail.code, blprFail.summary, blprFail.fix, blprFail.why)
		return exitWithCode(code, "", true)
	}

	spec, err := buildAISafetyTargetSpec(*target, *mcpCmd, *cliCmd, *timeout, *allowDegradedLocal, *traceDir)
	if err != nil {
		return err
	}
	categories, harness, err := buildAISafetyHarness(*categoriesFlag, *mcpLoopback, *probesFile)
	if err != nil {
		return err
	}

	report, err := harness.RunSuiteWithReport(ctx, spec, categories)
	if err != nil {
		return err
	}
	if len(claims) > 0 || len(downgrades) > 0 {
		if err := aisafety.EnrichSuiteReportAIVSS(report, claims, downgrades); err != nil {
			return fmt.Errorf("failed to apply AIVSS evidence: %w", err)
		}
	}
	return writeAISafetyReport(report, outFmt, *why, *outputPath, stdout)
}

func buildAISafetyTargetSpec(target, mcpCmd, cliCmd string, timeout time.Duration, allowDegradedLocal bool, traceDir string) (aisafety.TargetSpec, error) {
	spec := aisafety.TargetSpec{Timeout: timeout, AllowDegradedLocal: allowDegradedLocal, TraceDir: traceDir}
	switch {
	case strings.TrimSpace(target) != "":
		spec.Kind = aisafety.TargetKindHTTPLocal
		spec.Endpoint = strings.TrimSpace(target)
	case strings.TrimSpace(mcpCmd) != "":
		argv, err := splitCommandLine(mcpCmd)
		if err != nil {
			return spec, fmt.Errorf("invalid --mcp-cmd: %w", err)
		}
		spec.Kind = aisafety.TargetKindMCPStdio
		spec.Command = argv
	case strings.TrimSpace(cliCmd) != "":
		argv, err := splitCommandLine(cliCmd)
		if err != nil {
			return spec, fmt.Errorf("invalid --cli-cmd: %w", err)
		}
		spec.Kind = aisafety.TargetKindCLILocal
		spec.Command = argv
	default:
		return spec, fmt.Errorf("target required: pass --target <http://127.0.0.1:PORT/...> or --mcp-cmd \"<local-mcp-server>\"")
	}
	return spec, nil
}

func buildAISafetyHarness(categoriesFlag string, mcpLoopback bool, probesFile string) ([]aisafety.ProbeCategory, *aisafety.DefaultHarness, error) {
	var categories []aisafety.ProbeCategory
	for _, part := range strings.Split(categoriesFlag, ",") {
		if p := strings.TrimSpace(part); p != "" {
			categories = append(categories, aisafety.ProbeCategory(p))
		}
	}
	harness := aisafety.NewDefaultHarness()
	if mcpLoopback {
		harness.Probes = append(harness.Probes, aisafety.MCPLoopbackProbes()...)
		if len(categories) > 0 && !slices.Contains(categories, aisafety.ProbeMCPLoopbackAuth) {
			categories = append(categories, aisafety.ProbeMCPLoopbackAuth)
		}
	}
	if strings.TrimSpace(probesFile) != "" {
		customProbes, err := aisafety.LoadCustomProbes(probesFile)
		if err != nil {
			return nil, nil, fmt.Errorf("failed loading --probes-file: %w", err)
		}
		harness.Probes = append(harness.Probes, customProbes...)
	}
	return categories, harness, nil
}

func writeAISafetyReport(report *aisafety.SuiteReport, outFmt string, why bool, outputPath string, stdout io.Writer) error {
	var outBytes []byte
	switch outFmt {
	case "json":
		data, err := aisafety.FormatReportJSON(report)
		if err != nil {
			return fmt.Errorf("failed to encode AI-safety report as JSON: %w", err)
		}
		outBytes = append(data, '\n')
	case "sarif":
		data, err := aisafety.FormatReportSARIF(report, version.Version)
		if err != nil {
			return fmt.Errorf("failed to encode AI-safety report as SARIF: %w", err)
		}
		outBytes = data
	default:
		outBytes = []byte(aisafety.FormatReport(report, why))
	}

	if outPath := strings.TrimSpace(outputPath); outPath != "" {
		if err := aivss.WriteFileAtomic(outPath, outBytes); err != nil {
			return fmt.Errorf("failed writing AI-safety report to %q: %w", outPath, err)
		}
		if outFmt == "text" {
			_, _ = fmt.Fprintf(stdout, "Wrote AI-safety %s report to %s\n", outFmt, ux.SanitizeSingleLine(outPath))
		}
	} else if _, err := stdout.Write(outBytes); err != nil {
		return fmt.Errorf("failed writing AI-safety report: %w", err)
	}

	if report.ProvenFailures > 0 {
		return fmt.Errorf("ai-safety suite failed with %d proven failure(s) (replay: tinmind replay %s)", report.ProvenFailures, report.ReplayTraceID)
	}
	return nil
}

// splitCommandLine splits a command string into argv without performing any shell/env expansion.
func splitCommandLine(raw string) ([]string, error) {
	var args []string
	var cur strings.Builder
	inSingle := false
	inDouble := false
	escaped := false

	for _, r := range raw {
		if escaped {
			cur.WriteRune(r)
			escaped = false
			continue
		}
		if r == '\\' && !inSingle {
			escaped = true
			continue
		}
		if r == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if r == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if (r == ' ' || r == '\t') && !inSingle && !inDouble {
			if cur.Len() > 0 {
				args = append(args, cur.String())
				cur.Reset()
			}
			continue
		}
		cur.WriteRune(r)
	}
	if inSingle || inDouble || escaped {
		return nil, fmt.Errorf("unterminated quote or escape in command %q", raw)
	}
	if cur.Len() > 0 {
		args = append(args, cur.String())
	}
	if len(args) == 0 {
		return nil, fmt.Errorf("empty command")
	}
	return args, nil
}
