package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/bonjoski/aegisbox/internal/aivss"
	"github.com/bonjoski/aegisbox/internal/benchmark"
	"github.com/bonjoski/aegisbox/internal/ux"
	"github.com/bonjoski/aegisbox/pkg/version"
)

func runBenchmark(ctx context.Context, args []string) error {
	return runBenchmarkTo(ctx, args, os.Stdout, os.Stderr)
}

type benchmarkOpts struct {
	suite, format, outputFile, receiptDir, trustStorePath, subjectDigest string
	concurrency                                                          int
	strict, cnsa2Strict                                                  bool
	maxTTL                                                               time.Duration
}

func runBenchmarkTo(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	benchFlags := flag.NewFlagSet("benchmark", flag.ContinueOnError)
	suiteFlag := benchFlags.String("suite", "standard", "Benchmark suite to execute: standard, fabrial, siren")
	concurrency := benchFlags.Int("concurrency", 4, "Number of concurrent evaluation workers")
	jsonOutput := benchFlags.Bool("json", false, "Output results in JSON format (shorthand for --format json)")
	formatFlag := benchFlags.String("format", "", "Output format: text, json, or sarif (sarif supported with --suite siren)")
	outputFile := benchFlags.String("output", "", "Write scorecard, JSON, or SARIF report to specified file")
	strict := benchFlags.Bool("strict", false, "Enforce strict zero-evasion (fail if any adversarial vector passes)")
	receiptDir := benchFlags.String("receipt-dir", "", "Optional session directory containing BLPR-v1 *.dsse.json receipts for AIVSS evidence (--suite siren)")
	trustStorePath := benchFlags.String("trust-store", "", "Path to pinned public-key trust store JSON (required with --receipt-dir)")
	subjectDigest := benchFlags.String("subject-digest", "", "Expected 128-char lowercase hex SHA-512 subject digest (required with --receipt-dir)")
	maxTTLFlag := benchFlags.Duration("max-ttl", aivss.DefaultMaxReceiptTTL, "Maximum accepted BLPR-v1 receipt TTL (<= 24h)")
	cnsa2Strict := benchFlags.Bool("cnsa2-strict", false, "Reject legacy Ed25519 receipts (allow ML-DSA-87 only)")

	const usage = "Usage: aegisbox benchmark [--suite standard|fabrial|siren] [--concurrency 4] [--json] [--format text|json|sarif] [--output <path>] [--strict]\n\nRun adversarial red-team benchmark evaluation suite against sandbox defenses."
	if code, ok := parsePOSIXFlags(benchFlags, args, stdout, stderr, usage, "AEGISBOX_BENCHMARK_FLAGS", "aegisbox benchmark --help"); !ok {
		if code != 0 {
			return exitWithCode(code, "", true)
		}
		return exitHelp()
	}

	outFmt, err := resolveAIVSSFormat(*formatFlag, *jsonOutput)
	if err != nil {
		return err
	}
	jsonErrMode := outFmt == "json" || (strings.TrimSpace(*formatFlag) == "" && wantsJSONOutput(args, os.Getenv))
	opts := benchmarkOpts{
		suite: *suiteFlag, format: outFmt, outputFile: *outputFile,
		receiptDir: *receiptDir, trustStorePath: *trustStorePath, subjectDigest: *subjectDigest,
		concurrency: *concurrency, strict: *strict, cnsa2Strict: *cnsa2Strict, maxTTL: *maxTTLFlag,
	}
	if err := validateBenchmarkOpts(opts, stderr, jsonErrMode); err != nil {
		return err
	}

	switch opts.suite {
	case "siren":
		return runSirenBenchmark(ctx, opts, stdout, stderr, jsonErrMode)
	case "fabrial":
		return runFabrialBenchmark(ctx, opts, stdout)
	default:
		return runStandardBenchmark(ctx, opts, stdout)
	}
}

func validateBenchmarkOpts(opts benchmarkOpts, stderr io.Writer, jsonErrMode bool) error {
	if opts.maxTTL <= 0 || opts.maxTTL > aivss.MaxAllowedReceiptTTL {
		code := renderAIVSSError(stderr, jsonErrMode, "AEGISBOX_AIVSS_RESOLVER_CONFIG",
			fmt.Sprintf("--max-ttl %v out of bounds (0, %v]", opts.maxTTL, aivss.MaxAllowedReceiptTTL),
			"aegisbox benchmark --help", "Verify --max-ttl is strictly positive and at most 24h.")
		return exitWithCode(code, "", true)
	}
	if opts.suite != "siren" {
		if opts.format == "sarif" {
			return fmt.Errorf("--format sarif is only supported with --suite siren")
		}
		if strings.TrimSpace(opts.receiptDir) != "" || strings.TrimSpace(opts.trustStorePath) != "" || strings.TrimSpace(opts.subjectDigest) != "" || opts.cnsa2Strict {
			code := renderAIVSSError(stderr, jsonErrMode, "AEGISBOX_AIVSS_EVIDENCE_FLAGS",
				"BLPR-v1 receipt flags (--receipt-dir, --trust-store, --subject-digest, --cnsa2-strict) are only supported with --suite siren",
				"aegisbox benchmark --suite siren --help", "Pass --suite siren when attaching BLPR-v1 DSSE evidence.")
			return exitWithCode(code, "", true)
		}
	}
	return nil
}

func runSirenBenchmark(ctx context.Context, opts benchmarkOpts, stdout, stderr io.Writer, jsonErrMode bool) error {
	claims, downgrades, blprFail := resolveOptionalBLPREvidence(
		ctx, opts.receiptDir, opts.trustStorePath, opts.subjectDigest, opts.maxTTL, opts.cnsa2Strict, "aegisbox benchmark --help",
	)
	if blprFail != nil {
		code := renderAIVSSError(stderr, jsonErrMode, blprFail.code, blprFail.summary, blprFail.fix, blprFail.why)
		return exitWithCode(code, "", true)
	}
	sirenReport, err := benchmark.RunSirenSuite(ctx, benchmark.SirenSuiteConfig{
		Concurrency: opts.concurrency, PerProbeTimeout: benchmark.DefaultSirenProbeTimeout,
	})
	if err != nil {
		return fmt.Errorf("siren differential benchmark failed: %w", err)
	}
	if len(claims) > 0 || len(downgrades) > 0 {
		if err := benchmark.EnrichSirenReportAIVSS(sirenReport, claims, downgrades); err != nil {
			return fmt.Errorf("failed to apply AIVSS evidence to siren report: %w", err)
		}
	}

	var outBytes []byte
	switch opts.format {
	case "json":
		jsonBytes, err := sirenReport.ToJSON()
		if err != nil {
			return fmt.Errorf("failed to serialize siren report to JSON: %w", err)
		}
		outBytes = append(jsonBytes, '\n')
	case "sarif":
		sarifBytes, err := benchmark.FormatSirenSARIF(sirenReport, version.Version)
		if err != nil {
			return fmt.Errorf("failed to serialize siren report to SARIF: %w", err)
		}
		outBytes = sarifBytes
	default:
		outBytes = []byte(sirenReport.FormatScorecard())
	}
	if err := writeBenchmarkOutput(opts.outputFile, opts.format, outBytes, "Siren differential report", stdout); err != nil {
		return err
	}
	if !sirenReport.Passed {
		return fmt.Errorf("siren differential benchmark failed: %d/%d probe(s) failed differential invariant", sirenReport.FailedProbes, sirenReport.TotalProbes)
	}
	return nil
}

func runFabrialBenchmark(ctx context.Context, opts benchmarkOpts, stdout io.Writer) error {
	fabReport, err := benchmark.NewFabrialSuiteRunner(opts.concurrency, opts.strict).Run(ctx)
	if err != nil {
		return fmt.Errorf("fabrial comparative benchmark failed: %w", err)
	}
	var outBytes []byte
	if opts.format == "json" {
		jsonBytes, err := fabReport.ToJSON()
		if err != nil {
			return fmt.Errorf("failed to serialize fabrial report to JSON: %w", err)
		}
		outBytes = append(jsonBytes, '\n')
	} else {
		outBytes = []byte(fabReport.FormatScorecard())
	}
	if err := writeBenchmarkOutput(opts.outputFile, opts.format, outBytes, "Fabrial benchmark report", stdout); err != nil {
		return err
	}
	if opts.strict && !fabReport.Passed {
		return fmt.Errorf("fabrial benchmark failed: defensive gap detected (strict mode active)")
	}
	return nil
}

func runStandardBenchmark(ctx context.Context, opts benchmarkOpts, stdout io.Writer) error {
	report, err := benchmark.NewEngine().Run(ctx, benchmark.EngineConfig{Concurrency: opts.concurrency, Strict: opts.strict})
	if err != nil {
		return fmt.Errorf("benchmark execution failed: %w", err)
	}
	var outBytes []byte
	if opts.format == "json" {
		jsonBytes, err := report.ToJSON()
		if err != nil {
			return fmt.Errorf("failed to serialize benchmark report to JSON: %w", err)
		}
		outBytes = append(jsonBytes, '\n')
	} else {
		outBytes = []byte(report.FormatScorecard())
	}
	if err := writeBenchmarkOutput(opts.outputFile, opts.format, outBytes, "Benchmark report", stdout); err != nil {
		return err
	}
	if opts.strict && !report.Passed {
		return fmt.Errorf("adversarial benchmark failed: %d vector(s) bypassed defenses (strict mode active)", report.AllowedCount)
	}
	return nil
}

func writeBenchmarkOutput(outputPath, outFmt string, outBytes []byte, label string, stdout io.Writer) error {
	if outPath := strings.TrimSpace(outputPath); outPath != "" {
		if err := aivss.WriteFileAtomic(outPath, outBytes); err != nil {
			return fmt.Errorf("failed to write report to %q: %w", outPath, err)
		}
		if outFmt == "text" {
			_, _ = fmt.Fprintf(stdout, "📄 %s saved to %s\n\n", label, ux.SanitizeSingleLine(outPath))
		}
		return nil
	}
	if _, err := stdout.Write(outBytes); err != nil {
		return fmt.Errorf("failed writing %s: %w", strings.ToLower(label), err)
	}
	return nil
}
