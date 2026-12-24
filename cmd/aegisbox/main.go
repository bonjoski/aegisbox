//go:debug tlskex=no256ecc

package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/bonjoski/aegisbox/pkg/ux"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	ctx := context.Background()
	subcommand := os.Args[1]

	switch subcommand {
	case "doctor":
		os.Exit(runDoctor(ctx, os.Args[2:]))
	case "vet":
		handleSubcommandErr(runVet(ctx, os.Args[2:]))
	case "exec", "run":
		handleSubcommandErr(runExec(ctx, os.Args[2:]))
	case "status":
		handleSubcommandErr(runDaemon(ctx, append([]string{"status"}, os.Args[2:]...)))
	case "range":
		handleSubcommandErr(runRange(ctx, os.Args[2:]))
	case "test":
		handleSubcommandErr(runTest(ctx, os.Args[2:]))
	case "learn":
		handleSubcommandErr(runLearn(ctx, os.Args[2:]))
	case "explain":
		if err := runExplain(os.Args[2:]); err != nil {
			os.Exit(1)
		}
	case "diff":
		handleSubcommandErr(runDiff(ctx, os.Args[2:]))
	case "apply":
		handleSubcommandErr(runDiff(ctx, append([]string{"--apply"}, os.Args[2:]...)))
	case "gc":
		handleSubcommandErr(runGC(ctx, os.Args[2:]))
	case "benchmark":
		handleSubcommandErr(runBenchmark(ctx, os.Args[2:]))
	case "matrix":
		handleSubcommandErr(runMatrix(ctx, os.Args[2:]))
	case "monitor":
		handleSubcommandErr(runMonitor(ctx, os.Args[2:]))
	case "daemon":
		handleSubcommandErr(runDaemon(ctx, os.Args[2:]))
	case "vm":
		handleSubcommandErr(runVM(ctx, os.Args[2:]))
	case "approve":
		handleSubcommandErr(runApprove(ctx, os.Args[2:]))
	case "cockpit":
		handleSubcommandErr(runCockpit(ctx, os.Args[2:]))
	case "profile":
		handleSubcommandErr(runProfile(ctx, os.Args[2:]))
	case "policy":
		os.Exit(runPolicy(os.Args[2:]))
	case "replay":
		os.Exit(runReplay(ctx, os.Args[2:]))
	case "mcp":
		handleSubcommandErr(runMCP(ctx, os.Args[2:]))
	case "verify":
		handleSubcommandErr(runVerify(ctx, os.Args[2:]))
	case "aivss":
		handleSubcommandErr(runAIVSS(ctx, os.Args[2:]))
	case "completion":
		handleSubcommandErr(runCompletion(ctx, os.Args[2:]))
	case "version", "--version", "-v":
		os.Exit(runVersion(os.Args[2:], os.Stdout, os.Stderr))
	case "help", "--help", "-h":
		printUsage()
	default:
		os.Exit(handleUnknownRootToken(subcommand, os.Args[2:], os.Stderr))
	}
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

func printUsage() {
	fmt.Println(`Aegisbox: Unbreakable AI Execution Sandbox & Adversarial Range Engine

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
