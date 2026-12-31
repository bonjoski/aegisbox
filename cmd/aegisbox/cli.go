package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/bonjoski/aegisbox/internal/epvp"
	"github.com/bonjoski/aegisbox/internal/ux"
)

func runCLIWithIO(allArgs []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return runCLI(context.Background(), allArgs, stdin, stdout, stderr)
}

func runCLI(ctx context.Context, allArgs []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(allArgs) < 1 {
		printUsageTo(stdout)
		return 1
	}

	activePolicy, policyActive, preCode := startupPolicyPreflight(allArgs, stderr)
	if preCode != 0 {
		return preCode
	}

	subcommand := allArgs[0]
	rest := allArgs[1:]

	switch subcommand {
	case "doctor":
		return runDoctor(ctx, rest)
	case "vet":
		return errToExitCode(runVet(ctx, rest), stderr)
	case "exec", "run":
		return errToExitCode(runExecWithPolicyIO(ctx, rest, activePolicy, policyActive, stdout, stderr), stderr)
	case "status":
		return errToExitCode(runDaemon(ctx, append([]string{"status"}, rest...)), stderr)
	case "range":
		return errToExitCode(runRange(ctx, rest), stderr)
	case "test":
		return errToExitCode(runTest(ctx, rest), stderr)
	case "learn":
		return errToExitCode(runLearn(ctx, rest), stderr)
	case "explain":
		if err := runExplain(rest); err != nil {
			return 1
		}
		return 0
	case "diff":
		return errToExitCode(runDiff(ctx, rest), stderr)
	case "apply":
		return errToExitCode(runDiff(ctx, append([]string{"--apply"}, rest...)), stderr)
	case "gc":
		return errToExitCode(runGC(ctx, rest), stderr)
	case "benchmark":
		return errToExitCode(runBenchmark(ctx, rest), stderr)
	case "matrix":
		return errToExitCode(runMatrix(ctx, rest), stderr)
	case "monitor":
		return errToExitCode(runMonitor(ctx, rest), stderr)
	case "daemon":
		return errToExitCode(runDaemon(ctx, rest), stderr)
	case "vm":
		return errToExitCode(runVM(ctx, rest), stderr)
	case "approve":
		return errToExitCode(runApprove(ctx, rest), stderr)
	case "cockpit":
		return errToExitCode(runCockpit(ctx, rest), stderr)
	case "profile":
		return errToExitCode(runProfile(ctx, rest), stderr)
	case "policy":
		return runPolicyIO(rest, stdin, stdout, stderr)
	case "replay":
		return runReplay(ctx, rest)
	case "mcp":
		return errToExitCode(runMCP(ctx, rest), stderr)
	case "verify":
		return errToExitCode(runVerify(ctx, rest), stderr)
	case "aivss":
		return errToExitCode(runAIVSS(ctx, rest), stderr)
	case "completion":
		return errToExitCode(runCompletion(ctx, rest), stderr)
	case "version", "--version", "-v":
		return runVersionContext(ctx, rest, stdout, stderr)
	case "help", "--help", "-h":
		printUsageTo(stdout)
		return 0
	default:
		return handleUnknownRootToken(subcommand, rest, stderr)
	}
}

func errToExitCode(err error, stderr io.Writer) int {
	if err == nil {
		return 0
	}
	var ce *cliExitError
	if errors.As(err, &ce) {
		if !ce.rendered && ce.msg != "" {
			_, _ = fmt.Fprintf(stderr, "Error: %s\n", ce.msg)
		}
		return ce.code
	}
	_, _ = fmt.Fprintf(stderr, "Error: %v\n", err)
	return 1
}

func isPolicyExemptCommand(allArgs []string) bool {
	if len(allArgs) == 0 {
		return true
	}
	cmd := allArgs[0]
	var sub string
	if len(allArgs) > 1 {
		sub = allArgs[1]
	}
	switch cmd {
	case "help", "-h", "--help", "version", "--version", "-v", "doctor":
		return true
	case "policy":
		return sub == "manifest" || sub == "validate" || sub == "help" || sub == "-h" || sub == "--help"
	}
	if len(allArgs) == 2 && (sub == "-h" || sub == "--help") {
		return true
	}
	if len(allArgs) == 3 && !strings.HasPrefix(sub, "-") && (allArgs[2] == "-h" || allArgs[2] == "--help") {
		switch cmd {
		case "daemon":
			return sub == "status" || sub == "health" || sub == "logs" || sub == "stop"
		case "vm", "profile", "range", "approve":
			return true
		}
	}
	return false
}

func wantsStartupJSON(allArgs []string, stderr io.Writer) bool {
	if wantsJSONOutput(allArgs, os.Getenv) {
		return true
	}
	for _, a := range allArgs {
		if a == "--" {
			break
		}
		if a == "--json=false" || a == "-json=false" {
			return false
		}
	}
	if f, ok := stderr.(*os.File); ok {
		if fi, err := f.Stat(); err == nil && (fi.Mode()&os.ModeCharDevice) == 0 {
			return true
		}
	}
	return false
}

func renderInvalidPolicyError(allArgs []string, stderr io.Writer, pErr error) int {
	field := "$"
	var pe *epvp.PolicyError
	if errors.As(pErr, &pe) && pe.Field != "" {
		field = pe.Field
	}
	ffe := &ux.FixForwardError{
		Tool:           "aegisbox",
		Code:           "AEGISBOX_POLICY_INVALID",
		EnvVar:         epvp.PolicyEnvVar,
		Field:          field,
		Summary:        ux.SanitizeSingleLine(pErr.Error()),
		RemediationCmd: "aegisbox policy validate --stdin",
		WhyOneLiner:    "BONJOSKI_POLICY_AEGISBOX failed fail-closed PPMS v1 schema validation at startup.",
		ExitCode:       10,
	}
	_ = ffe.Render(stderr, wantsStartupJSON(allArgs, stderr), wantsWhyOutput(allArgs))
	return 10
}

func startupPolicyPreflight(allArgs []string, stderr io.Writer) (epvp.Policy, bool, int) {
	if isPolicyExemptCommand(allArgs) {
		return epvp.DefaultPolicy(), false, 0
	}
	pol, active, pErr := epvp.LoadFromEnv()
	if pErr != nil {
		return epvp.Policy{}, false, renderInvalidPolicyError(allArgs, stderr, pErr)
	}
	return pol, active, 0
}

func handleUnknownRootToken(token string, rest []string, stderr io.Writer) int {
	asJSON := wantsJSONOutput(append([]string{token}, rest...), os.Getenv)
	if strings.HasPrefix(token, "-") {
		ffe := &ux.FixForwardError{
			Tool:           "aegisbox",
			Code:           "AEGISBOX_UNKNOWN_FLAG",
			Summary:        fmt.Sprintf("Unknown global flag %q", token),
			RemediationCmd: "aegisbox --help",
			WhyOneLiner:    "Aegisbox flags are scoped to subcommands (e.g., `aegisbox doctor --json` or `aegisbox exec --allow-degraded-local -- <cmd>`).",
			ExitCode:       2,
		}
		_ = ffe.Render(stderr, asJSON, false)
		return 2
	}
	ffe := &ux.FixForwardError{
		Tool:           "aegisbox",
		Code:           "AEGISBOX_UNKNOWN_COMMAND",
		Summary:        fmt.Sprintf("Unknown command %q", token),
		RemediationCmd: "aegisbox --help",
		WhyOneLiner:    "Run `aegisbox --help` to see all supported commands.",
		ExitCode:       2,
	}
	_ = ffe.Render(stderr, asJSON, false)
	return 2
}

func printUsageTo(w io.Writer) {
	_, _ = fmt.Fprintln(w, `Aegisbox: Unbreakable AI Execution Sandbox & Adversarial Range Engine

Usage:
  aegisbox <command> [arguments]

Start Here (3-Step Isolated Workflow):
  1. doctor     Verify Hypervisor, /sbin/pfctl, Git CoW & daemon readiness (AEG-01 fail-closed)
  2. exec       Run a command inside an ephemeral shadowed CoW MicroVM (host untouched)
  3. diff       Inspect quarantined workspace delta; run 'aegisbox apply' [mutates-host] to promote

Pre-Flight, Katas & Verification:
  vet           Pre-flight AST analysis & Argus package slopsquatting audit (supports '-', '--')
  verify        Ingest SARIF findings and replay exploits inside ephemeral MicroVMs
  aivss         Score OWASP AIVSS v1.0 vectors with fail-closed BLPR-v1 DSSE evidence
  range         Run an adversarial task pinned to a target host with canary tripwires
  test          Execute adversarial range or AI-safety unit tests (--ai-safety, --probes-file)
  replay        Run deterministic policy replay corpus (.replay.jsonl) or freeze Tinmind traces
  learn         Run 2-minute offline interactive security katas (list, <kata-id>, --check)
  explain       Explain Aegisbox security concepts in UB-CLI-v2 format
  benchmark     Run adversarial red-team benchmark suite against sandbox defenses
  matrix        Run parallel multi-agent evaluation matrix across isolated shadow worktrees
  policy        Check policy schema and rules

Operations, Daemon & Host Mutations:
  apply         [mutates-host] Apply inspected CoW workspace changes back to the host repo
  approve       Headlessly approve/deny intercepted MCP tool calls (aegisbox mcp / aegisboxd)
  mcp           Start headless Model Context Protocol server for IDEs
  daemon        Manage aegisboxd service (status, health [--wait], logs, start, stop)
  vm            Inspect and terminate active microVM instances via aegisboxd
  profile       Inspect and switch active security containment profiles
  gc            Reap orphaned CoW overlays, temp worktrees, and dead daemon sockets (--dry-run)
  monitor       [interactive] Launch real-time security telemetry & MicroVM monitor
  cockpit       [interactive] Launch Aegisbox Cockpit desktop observability app
  completion    Generate shell completion script (bash, zsh, fish)
  version       Show CLI, Go runtime, and daemon version information (--json)

Examples:
  aegisbox doctor --json
  aegisbox vet -- "pip install some-pkg && python3 script.py"
  aegisbox exec -- "go build ./..."
  aegisbox diff && aegisbox diff --apply
  aegisbox gc --dry-run --json`)
}
