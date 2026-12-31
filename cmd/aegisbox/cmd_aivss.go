package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/bonjoski/aegisbox/internal/aivss"
	"github.com/bonjoski/aegisbox/internal/ux"
	"github.com/bonjoski/aegisbox/pkg/version"
)

var cvssScoreLiteralRe = regexp.MustCompile(`^(?:10(?:\.0)?|[0-9](?:\.[0-9])?)$`)

func runAIVSS(ctx context.Context, args []string) error {
	code := executeAIVSS(ctx, args, os.Stdin, os.Stdout, os.Stderr)
	if code != 0 {
		return exitWithCode(code, "", true)
	}
	return nil
}

func executeAIVSS(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		return renderAIVSSError(stderr, wantsJSONOutput(args, os.Getenv), "AEGISBOX_AIVSS_SUBCOMMAND_REQUIRED",
			"Missing aivss subcommand (expected 'score')",
			"aegisbox aivss score --help",
			"Run `aegisbox aivss score` to score OWASP AIVSS v1.0 vectors with fail-closed BLPR-v1 receipt verification.")
	}
	switch args[0] {
	case "score":
		return executeAIVSSScore(ctx, args[1:], stdin, stdout, stderr)
	case "-h", "--help", "help":
		printAIVSSUsage(stdout)
		return 0
	default:
		asJSON := wantsJSONOutput(args, os.Getenv)
		return renderAIVSSError(stderr, asJSON, "AEGISBOX_AIVSS_UNKNOWN_SUBCOMMAND",
			fmt.Sprintf("Unknown aivss subcommand %q", args[0]),
			"aegisbox aivss --help",
			"Only `aegisbox aivss score` is supported.")
	}
}

func printAIVSSUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, `Usage:
  aegisbox aivss score [flags]

Subcommands:
  score   Evaluate an OWASP AIVSS v1.0 vector with fail-closed BLPR-v1 DSSE receipt verification

Examples:
  aegisbox aivss score --cvss "CVSS:4.0/..." --aivss "AIVSS:1.0/LC:D/CP:C/AP:L/RH:D/ES:W" --cvss-score 9.4 --json
  aegisbox aivss score --vector - --cvss-score 7.8 --receipt-dir .fabrial/receipts/sess_abc --trust-store keys.json --subject-digest <128-hex> --format sarif --strict`)
}

func executeAIVSSScore(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("aivss score", flag.ContinueOnError)
	vectorFlag := fs.String("vector", "", "Canonical two-line CVSS:4.0+AIVSS:1.0 vector string, or '-' to read from stdin")
	cvssFlag := fs.String("cvss", "", "Single-line CVSS:4.0 vector (pair with --aivss)")
	aivssFlag := fs.String("aivss", "", "Single-line AIVSS:1.0 extension vector (pair with --cvss)")
	scoreFlag := fs.String("cvss-score", "", "Unchanged FIRST CVSS v4.0 score (0.0..10.0, tenth precision)")
	receiptDir := fs.String("receipt-dir", "", "Session directory containing BLPR-v1 *.dsse.json receipts")
	trustStorePath := fs.String("trust-store", "", "Path to pinned public-key trust store JSON (required with --receipt-dir)")
	subjectDigest := fs.String("subject-digest", "", "Expected 128-char lowercase hex SHA-512 subject digest (required with --receipt-dir)")
	maxTTLFlag := fs.Duration("max-ttl", aivss.DefaultMaxReceiptTTL, "Maximum accepted BLPR-v1 receipt TTL (<= 24h)")
	cnsa2Strict := fs.Bool("cnsa2-strict", false, "Reject legacy Ed25519 receipts (allow ML-DSA-87 only)")
	formatFlag := fs.String("format", "", "Output format: text, json, or sarif (default: text)")
	asJSON := fs.Bool("json", false, "Emit JSON output (shorthand for --format json)")
	outputPath := fs.String("output", "", "Atomically write output to path (0600, os.OpenRoot, no symlinks)")
	ruleID := fs.String("rule-id", "AEGISBOX-AIVSS-001", "SARIF ruleId for emitted finding")
	uriFlag := fs.String("uri", "", "Optional relative artifact URI for SARIF location")
	lineFlag := fs.Int("start-line", 0, "Optional 1-based start line for SARIF location")
	msgFlag := fs.String("message", "", "Optional single-line message for SARIF result")
	strict := fs.Bool("strict", false, "Exit 2 if result is Provisional (EffectClass == AX or ProvisionalClass)")
	quiet := fs.Bool("quiet", false, "Suppress non-essential human text output")
	fs.BoolVar(quiet, "q", false, "Suppress non-essential human text output (alias)")

	const usage = "Usage: aegisbox aivss score (--vector <dual|-> | --cvss <vec> --aivss <vec>) --cvss-score <0.0..10.0> [flags]"
	if code, ok := parsePOSIXFlags(fs, args, stdout, stderr, usage, "AEGISBOX_AIVSS_FLAGS", "aegisbox aivss score --help"); !ok {
		return code
	}

	outFmt, fmtErr := resolveAIVSSFormat(*formatFlag, *asJSON)
	jsonErrMode := outFmt == "json" || (strings.TrimSpace(*formatFlag) == "" && wantsJSONOutput(args, os.Getenv))
	if fmtErr != nil {
		return renderAIVSSError(stderr, wantsJSONOutput(args, os.Getenv), "AEGISBOX_AIVSS_FORMAT_INVALID", fmtErr.Error(),
			"aegisbox aivss score --help", "Supported formats are text, json, and sarif.")
	}
	if *maxTTLFlag <= 0 || *maxTTLFlag > aivss.MaxAllowedReceiptTTL {
		return renderAIVSSError(stderr, jsonErrMode, "AEGISBOX_AIVSS_RESOLVER_CONFIG",
			fmt.Sprintf("--max-ttl %v out of bounds (0, %v]", *maxTTLFlag, aivss.MaxAllowedReceiptTTL),
			"aegisbox aivss score --help",
			"Verify --max-ttl is strictly positive and at most 24h.")
	}
	if fs.NArg() > 0 {
		return renderAIVSSError(stderr, jsonErrMode, "AEGISBOX_AIVSS_EXTRA_ARGS",
			fmt.Sprintf("Unexpected positional arguments: %v", fs.Args()),
			"aegisbox aivss score --help", "Pass vectors via --vector or --cvss/--aivss flags.")
	}

	vec, err := parseCLIVector(*vectorFlag, *cvssFlag, *aivssFlag, *scoreFlag, stdin)
	if err != nil {
		return renderAIVSSError(stderr, jsonErrMode, "AEGISBOX_AIVSS_VECTOR_INVALID", err.Error(),
			"aegisbox aivss score --help", "Dual vectors must be strict printable ASCII CVSS:4.0 + AIVSS:1.0 lines with a tenth-step CVSS score.")
	}

	claims, resolverDowngrades, blprFail := resolveOptionalBLPREvidence(
		ctx, *receiptDir, *trustStorePath, *subjectDigest, *maxTTLFlag, *cnsa2Strict, "aegisbox aivss score --help",
	)
	if blprFail != nil {
		return renderAIVSSError(stderr, jsonErrMode, blprFail.code, blprFail.summary, blprFail.fix, blprFail.why)
	}

	res, err := aivss.ScoreWithEvidence(vec, claims, resolverDowngrades)
	if err != nil {
		return renderAIVSSError(stderr, jsonErrMode, "AEGISBOX_AIVSS_SCORE_FAILED", err.Error(),
			"aegisbox aivss score --help", "AIVSS scoring enforces monotonicity (aivss_score >= cvss_score) and strict metric validation.")
	}

	return emitAIVSSScoreOutput(res, outFmt, *ruleID, *msgFlag, *uriFlag, *lineFlag, *outputPath, *quiet, *strict, jsonErrMode, stdout, stderr)
}

func emitAIVSSScoreOutput(res aivss.ScoreResult, outFmt, ruleID, msg, uri string, line int, outputPath string, quiet, strict, jsonErrMode bool, stdout, stderr io.Writer) int {
	var (
		outBytes []byte
		err      error
	)
	switch outFmt {
	case "json":
		outBytes, err = aivss.FormatSingleJSON(res)
	case "sarif":
		outBytes, err = aivss.FormatSARIF([]aivss.SARIFItem{
			{RuleID: ruleID, Message: msg, URI: uri, StartLine: line, Result: res},
		}, aivss.SARIFOptions{
			ToolName: "aegisbox", ToolVersion: version.Version, InformationURI: "https://github.com/bonjoski/aegisbox",
		})
	default:
		outBytes = []byte(formatAIVSSText(res))
	}
	if err != nil {
		return renderAIVSSError(stderr, jsonErrMode, "AEGISBOX_AIVSS_EMIT_FAILED", err.Error(),
			"aegisbox aivss score --help", "Failed to serialize validated AIVSS score output.")
	}

	if outPath := strings.TrimSpace(outputPath); outPath != "" {
		if err := aivss.WriteFileAtomic(outPath, outBytes); err != nil {
			return renderAIVSSError(stderr, jsonErrMode, "AEGISBOX_AIVSS_OUTPUT_ERROR", err.Error(),
				"aegisbox aivss score --help", "Atomic output writes refuse symlinks and enforce mode 0600 via os.OpenRoot.")
		}
		if !quiet && outFmt == "text" {
			_, _ = fmt.Fprintf(stdout, "Wrote AIVSS %s report to %s\n", outFmt, ux.SanitizeSingleLine(outPath))
		}
	} else if !quiet || outFmt != "text" {
		if _, err := stdout.Write(outBytes); err != nil {
			return renderAIVSSError(stderr, jsonErrMode, "AEGISBOX_AIVSS_OUTPUT_ERROR", err.Error(),
				"aegisbox aivss score --help", "Failed writing AIVSS output to stdout.")
		}
	}

	if strict && res.Provisional {
		return 2
	}
	return 0
}

func resolveAIVSSFormat(formatFlag string, asJSON bool) (string, error) {
	f := strings.ToLower(strings.TrimSpace(formatFlag))
	if f == "" {
		if asJSON {
			return "json", nil
		}
		return "text", nil
	}
	switch f {
	case "text", "json", "sarif":
		if asJSON && f != "json" {
			return "", fmt.Errorf("--json conflicts with --format %s", f)
		}
		return f, nil
	default:
		return "", fmt.Errorf("unsupported --format %q (expected text, json, or sarif)", f)
	}
}

func parseCLIVector(vectorFlag, cvssFlag, aivssFlag, scoreFlag string, stdin io.Reader) (aivss.Vector, error) {
	if !cvssScoreLiteralRe.MatchString(scoreFlag) {
		return aivss.Vector{}, fmt.Errorf("invalid or missing --cvss-score %q (expected 0.0..10.0 tenth literal)", scoreFlag)
	}
	cvssScore, err := strconv.ParseFloat(scoreFlag, 64)
	if err != nil {
		return aivss.Vector{}, fmt.Errorf("parse --cvss-score: %w", err)
	}

	hasDual := vectorFlag != ""
	hasSplit := cvssFlag != "" || aivssFlag != ""
	if hasDual && hasSplit {
		return aivss.Vector{}, fmt.Errorf("--vector cannot be combined with --cvss or --aivss")
	}

	var dual string
	switch {
	case hasDual:
		if vectorFlag == "-" {
			if stdin == nil {
				return aivss.Vector{}, fmt.Errorf("stdin unavailable for --vector -")
			}
			raw, err := io.ReadAll(io.LimitReader(stdin, 600))
			if err != nil {
				return aivss.Vector{}, fmt.Errorf("read stdin vector: %w", err)
			}
			dual = strings.TrimSuffix(string(raw), "\n")
		} else {
			dual = vectorFlag
		}
	case hasSplit:
		if cvssFlag == "" || aivssFlag == "" {
			return aivss.Vector{}, fmt.Errorf("both --cvss and --aivss are required when using split flags")
		}
		dual = cvssFlag + "\n" + aivssFlag
	default:
		return aivss.Vector{}, fmt.Errorf("provide --vector <dual|-> or both --cvss and --aivss")
	}

	vec, err := aivss.ParseDualVector(dual)
	if err != nil {
		return aivss.Vector{}, err
	}
	vec.CVSSScore = cvssScore
	if err := vec.Validate(); err != nil {
		return aivss.Vector{}, err
	}
	return vec, nil
}

func formatAIVSSText(res aivss.ScoreResult) string {
	var b strings.Builder
	b.WriteString(res.VectorString)
	b.WriteByte('\n')
	_, _ = fmt.Fprintf(&b, "CVSS v4.0:    %.1f (%s, %s)\n", res.Vector.CVSSScore, res.CVSSBand, res.CVSSNomenclature)
	if res.ProvisionalClass {
		_, _ = fmt.Fprintf(&b, "Effect Class: %s (range [%s, %s], provisional)\n", res.EffectClass, res.EffectClassMin, res.EffectClassMax)
	} else {
		_, _ = fmt.Fprintf(&b, "Effect Class: %s\n", res.EffectClass)
	}
	if res.AgenticUplift != nil {
		_, _ = fmt.Fprintf(&b, "Uplift (U):   %d\n", *res.AgenticUplift)
	} else {
		_, _ = fmt.Fprintf(&b, "Uplift (U):   [%d, %d] (provisional)\n", res.UMin, res.UMax)
	}
	if res.Provisional {
		_, _ = fmt.Fprintf(&b, "AIVSS v1.0:   %.1f (%s, range [%.1f, %.1f], rule=%s, provisional=true)\n",
			res.Score, res.AIVSSBand, res.MinScore, res.MaxScore, res.Rule)
	} else {
		_, _ = fmt.Fprintf(&b, "AIVSS v1.0:   %.1f (%s, rule=%s)\n", res.Score, res.AIVSSBand, res.Rule)
	}
	if len(res.Evidence) > 0 {
		_, _ = fmt.Fprintf(&b, "Evidence:     %d verified BLPR-v1 claim(s)\n", len(res.Evidence))
	}
	for _, d := range res.Downgrades {
		_, _ = fmt.Fprintf(&b, "Downgrade:    %s\n", ux.SanitizeSingleLine(d))
	}
	return b.String()
}

func renderAIVSSError(stderr io.Writer, asJSON bool, code, summary, fix, why string) int {
	ffe := &ux.FixForwardError{
		Tool:           "aegisbox",
		Code:           code,
		Summary:        summary,
		RemediationCmd: fix,
		WhyOneLiner:    why,
		ExitCode:       2,
	}
	_ = ffe.Render(stderr, asJSON, false)
	return 2
}

type blprResolveFailure struct {
	code    string
	summary string
	fix     string
	why     string
}

func resolveOptionalBLPREvidence(
	ctx context.Context,
	receiptDir, trustStorePath, subjectDigest string,
	maxTTL time.Duration,
	cnsa2Strict bool,
	helpCmd string,
) ([]aivss.EvidenceClaim, []string, *blprResolveFailure) {
	if maxTTL <= 0 || maxTTL > aivss.MaxAllowedReceiptTTL {
		return nil, nil, &blprResolveFailure{
			code:    "AEGISBOX_AIVSS_RESOLVER_CONFIG",
			summary: fmt.Sprintf("--max-ttl %v out of bounds (0, %v]", maxTTL, aivss.MaxAllowedReceiptTTL),
			fix:     helpCmd,
			why:     "Verify --max-ttl is strictly positive and at most 24h.",
		}
	}
	rDir := strings.TrimSpace(receiptDir)
	tsPath := strings.TrimSpace(trustStorePath)
	subj := strings.TrimSpace(subjectDigest)
	if rDir == "" && tsPath == "" && subj == "" {
		return nil, nil, nil
	}
	if rDir == "" || tsPath == "" || subj == "" {
		return nil, nil, &blprResolveFailure{
			code:    "AEGISBOX_AIVSS_EVIDENCE_FLAGS",
			summary: "--receipt-dir, --trust-store, and --subject-digest must all be provided together",
			fix:     helpCmd,
			why:     "Evidence verification binds receipts to a pinned trust store and expected SHA-512 subject digest.",
		}
	}
	ts, err := aivss.LoadTrustStore(tsPath)
	if err != nil {
		return nil, nil, &blprResolveFailure{
			code:    "AEGISBOX_AIVSS_TRUST_STORE",
			summary: err.Error(),
			fix:     helpCmd,
			why:     "Trust stores must be non-symlink 0600 JSON files <= 1 MiB with valid pinned ML-DSA-87 or Ed25519 keys.",
		}
	}
	resolver, err := aivss.NewBLPRResolver(aivss.BLPRResolverOptions{
		TrustStore:  ts,
		MaxTTL:      maxTTL,
		CNSA2Strict: cnsa2Strict,
	})
	if err != nil {
		return nil, nil, &blprResolveFailure{
			code:    "AEGISBOX_AIVSS_RESOLVER_CONFIG",
			summary: err.Error(),
			fix:     helpCmd,
			why:     "Verify --max-ttl is in (0, 24h] and the trust store contains valid pinned keys.",
		}
	}
	claims, downgrades, err := resolver.ResolveDetailed(ctx, rDir, subj, time.Now().UTC())
	if err != nil {
		return nil, nil, &blprResolveFailure{
			code:    "AEGISBOX_AIVSS_EVIDENCE_ERROR",
			summary: err.Error(),
			fix:     helpCmd,
			why:     "Receipt directories must be real non-symlink directories with <= 64 regular 0600 *.dsse.json files (<= 1 MiB each).",
		}
	}
	return claims, downgrades, nil
}
