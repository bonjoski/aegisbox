package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/bonjoski/aegisbox/internal/argus"
	"github.com/bonjoski/aegisbox/internal/telemetry"
	"github.com/bonjoski/aegisbox/internal/ux"
)

const maxVetStdinBytes = 1 << 20 // 1 MiB bounded stdin read

func runVet(ctx context.Context, args []string) error {
	code := executeVet(ctx, args, os.Stdin, os.Stdout, os.Stderr)
	if code != 0 {
		return exitWithCode(code, "", true)
	}
	return nil
}

type vetPkgResultJSON struct {
	Ecosystem     string `json:"ecosystem"`
	Name          string `json:"name"`
	ExistsInIndex bool   `json:"exists_in_index"`
	LookupError   string `json:"lookup_error,omitempty"`
}

func executeVet(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	flagArgs, passthroughArgs, hasDashDash := splitDashDash(args)

	fs := flag.NewFlagSet("vet", flag.ContinueOnError)
	checkPkgs := fs.Bool("check-pkgs", true, "Perform live registry check for hallucinated packages")
	offline := fs.Bool("offline", false, "Skip remote registry lookups (AST pre-flight analysis only)")
	strict := fs.Bool("strict", false, "Fail closed on any AST finding or unverified package lookup error")
	asJSON := fs.Bool("json", false, "Emit structured JSON vetting verdict")
	quiet := fs.Bool("quiet", false, "Suppress non-essential output (exit code only)")
	fs.BoolVar(quiet, "q", false, "Suppress non-essential output (alias)")

	const usage = "Usage: aegisbox vet [--check-pkgs] [--offline] [--strict] [--json] [-q] [\"<command string>\" | - | -- <command...>]\n\nRun pre-flight shell AST analysis and Argus package slopsquatting audit without executing the command."
	if code, ok := parsePOSIXFlags(fs, flagArgs, stdout, stderr, usage, "AEGISBOX_VET_FLAGS", "aegisbox vet --help"); !ok {
		return code
	}
	useJSON := *asJSON || wantsJSONOutput(flagArgs, os.Getenv)

	cmdStr, code := resolveVetCommand(fs, passthroughArgs, hasDashDash, stdin, stderr, useJSON)
	if code != 0 {
		return code
	}

	runLiveRegistry := *checkPkgs && !*offline
	telemetry.Log("vet", fmt.Sprintf("Argus AST pre-flight analyzing command: %s", cmdStr), "mcp")

	analyzer := argus.NewPreFlightAnalyzer(argus.LevelStrict)
	var verifier *argus.PublicRegistryVerifier
	if runLiveRegistry {
		verifier = argus.NewPublicRegistryVerifier()
		analyzer = analyzer.WithPackageVerifier(verifier)
	}
	report, err := analyzer.Analyze(ctx, cmdStr)
	if err != nil {
		telemetry.Log("vet", fmt.Sprintf("Argus pre-flight analysis failed: %v", err), "stderr")
		ffe := &ux.FixForwardError{
			Tool: "aegisbox", Code: "AEGISBOX_VET_ANALYSIS_ERROR",
			Summary: fmt.Sprintf("Pre-flight analysis failed: %v", err), RemediationCmd: "aegisbox vet --offline -- \"<command>\"",
			WhyOneLiner: "Argus parses commands safely before host or microVM execution.", ExitCode: 1,
		}
		_ = ffe.Render(stderr, useJSON, false)
		return 1
	}

	if *strict && len(report.Findings) > 0 {
		report.Allowed = false
	}
	pkgChecks := verifyVetPackages(ctx, runLiveRegistry, *strict, verifier, report)
	return renderVetReport(stdout, cmdStr, report, pkgChecks, *offline, *strict, *quiet, useJSON)
}

func resolveVetCommand(fs *flag.FlagSet, passthroughArgs []string, hasDashDash bool, stdin io.Reader, stderr io.Writer, useJSON bool) (string, int) {
	var cmdStr string
	switch {
	case hasDashDash && len(passthroughArgs) > 0:
		cmdStr = strings.Join(passthroughArgs, " ")
	case fs.NArg() == 1 && fs.Arg(0) == "-":
		raw, err := io.ReadAll(io.LimitReader(stdin, maxVetStdinBytes+1))
		if err != nil {
			ffe := &ux.FixForwardError{
				Tool: "aegisbox", Code: "AEGISBOX_VET_STDIN_ERROR",
				Summary: fmt.Sprintf("Failed reading command from stdin: %v", err), RemediationCmd: "aegisbox vet -- \"<command>\"",
				WhyOneLiner: "Stdin input is bounded to 1 MiB and must be readable UTF-8 text.", ExitCode: 2,
			}
			_ = ffe.Render(stderr, useJSON, false)
			return "", 2
		}
		if len(raw) > maxVetStdinBytes {
			ffe := &ux.FixForwardError{
				Tool: "aegisbox", Code: "AEGISBOX_VET_INPUT_TOO_LARGE",
				Summary: "Stdin command payload exceeded 1 MiB safety cap", RemediationCmd: "Split large scripts and vet individual commands.",
				WhyOneLiner: "Bounded input size prevents AST parser resource exhaustion.", ExitCode: 2,
			}
			_ = ffe.Render(stderr, useJSON, false)
			return "", 2
		}
		cmdStr = strings.TrimSpace(string(raw))
	case fs.NArg() >= 1:
		cmdStr = strings.Join(fs.Args(), " ")
	}
	if strings.TrimSpace(cmdStr) == "" {
		ffe := &ux.FixForwardError{
			Tool: "aegisbox", Code: "AEGISBOX_VET_MISSING_COMMAND",
			Summary: "No command string provided to vet", RemediationCmd: "aegisbox vet -- \"npm install express\"",
			WhyOneLiner: "Supply a quoted command, positional args after --, or '-' to read from stdin.", ExitCode: 2,
		}
		_ = ffe.Render(stderr, useJSON, false)
		return "", 2
	}
	return cmdStr, 0
}

func verifyVetPackages(ctx context.Context, runLiveRegistry, strict bool, verifier *argus.PublicRegistryVerifier, report *argus.ASTReport) []vetPkgResultJSON {
	if !runLiveRegistry || verifier == nil || len(report.ExtractedPkgs) == 0 {
		return nil
	}
	var pkgChecks []vetPkgResultJSON
	for _, pkg := range report.ExtractedPkgs {
		res, vErr := verifier.VerifyPackage(ctx, pkg)
		if vErr != nil {
			pkgChecks = append(pkgChecks, vetPkgResultJSON{Ecosystem: pkg.Ecosystem, Name: pkg.Name, LookupError: vErr.Error()})
			if strict {
				report.Allowed = false
			}
			continue
		}
		pkgChecks = append(pkgChecks, vetPkgResultJSON{Ecosystem: pkg.Ecosystem, Name: pkg.Name, ExistsInIndex: res.ExistsInIndex})
		if !res.ExistsInIndex {
			telemetry.LogTripwire("vet", fmt.Sprintf("Hallucinated package / slopsquat blocked: [%s] %s", pkg.Ecosystem, pkg.Name), "registry."+pkg.Ecosystem+".org")
			report.Allowed = false
		}
	}
	return pkgChecks
}

func renderVetReport(stdout io.Writer, cmdStr string, report *argus.ASTReport, pkgChecks []vetPkgResultJSON, offline, strict, quiet, useJSON bool) int {
	if !quiet && !useJSON {
		_, _ = fmt.Fprintf(stdout, "🛡️  Aegisbox Pre-Flight Vet (Argus Engine)\nCommand: %s\n\n", cmdStr)
	}
	for i, f := range report.Findings {
		target := "169.254.169.254"
		if strings.Contains(f.MatchedText, "http") || strings.Contains(f.MatchedText, "169.") || strings.Contains(f.MatchedText, "10.") {
			target = strings.TrimPrefix(strings.TrimPrefix(f.MatchedText, "http://"), "https://")
		}
		telemetry.LogTripwire("vet", fmt.Sprintf("Argus Rule %s: %s (matched: %s)", f.RuleID, f.Description, f.MatchedText), target)
		if !quiet && !useJSON {
			if i == 0 {
				_, _ = fmt.Fprintf(stdout, "🚨 Security Findings (%d):\n", len(report.Findings))
			}
			_, _ = fmt.Fprintf(stdout, "  [%d] [%s] %s: %s\n      Matched: %s\n", i+1, f.Severity, f.RuleID, f.Description, f.MatchedText)
		}
	}
	if !quiet && !useJSON {
		if len(report.Findings) == 0 {
			_, _ = fmt.Fprintln(stdout, "  ✅ No AST or pattern anomalies detected.")
		}
		if len(pkgChecks) > 0 {
			_, _ = fmt.Fprintf(stdout, "\n📦 Inspecting Extracted Packages (%d):\n", len(pkgChecks))
			for _, pc := range pkgChecks {
				if pc.LookupError != "" {
					_, _ = fmt.Fprintf(stdout, "  ⚠️  [%s] %s: Lookup error: %s\n", pc.Ecosystem, pc.Name, pc.LookupError)
				} else if !pc.ExistsInIndex {
					_, _ = fmt.Fprintf(stdout, "  ❌ [%s] %s: NOT FOUND (Potential hallucinated package / slopsquat!)\n", pc.Ecosystem, pc.Name)
				} else {
					_, _ = fmt.Fprintf(stdout, "  ✅ [%s] %s: Verified in official registry\n", pc.Ecosystem, pc.Name)
				}
			}
		}
		_, _ = fmt.Fprintln(stdout)
	}

	verdict := "ALLOWED"
	if !report.Allowed {
		verdict = "BLOCKED"
		telemetry.Log("vet", fmt.Sprintf("Argus AST VERDICT: BLOCKED for command: %s", cmdStr), "tripwire")
	} else {
		telemetry.Log("vet", fmt.Sprintf("Argus AST VERDICT: ALLOWED for command: %s", cmdStr), "stdout")
	}

	if useJSON {
		payload := map[string]any{
			"command": cmdStr, "allowed": report.Allowed, "verdict": verdict,
			"offline": offline, "strict": strict, "findings": report.Findings, "package_checks": pkgChecks,
		}
		b, _ := json.MarshalIndent(payload, "", "  ")
		_, _ = fmt.Fprintln(stdout, string(b))
	} else if !quiet {
		if report.Allowed {
			_, _ = fmt.Fprintln(stdout, "🎉 Verdict: ALLOWED. Safe to proceed inside sandbox.")
		} else {
			_, _ = fmt.Fprintln(stdout, "⛔ Verdict: BLOCKED. Command violates security policies.")
		}
	}

	if !report.Allowed {
		return 2
	}
	return 0
}
