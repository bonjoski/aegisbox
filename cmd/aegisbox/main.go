package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/bonjoski/aegisbox/pkg/ux"
	"github.com/bonjoski/aegisbox/pkg/version"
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
		if err := runVet(ctx, os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}
	case "exec", "run":
		if err := runExec(ctx, os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}
	case "status":
		if err := runDaemon(ctx, []string{"status"}); err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}
	case "range":
		if err := runRange(ctx, os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}
	case "test":
		if err := runTest(ctx, os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}
	case "learn":
		if err := runLearn(ctx, os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}
	case "explain":
		if err := runExplain(os.Args[2:]); err != nil {
			os.Exit(1)
		}
	case "diff":
		if err := runDiff(ctx, os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}
	case "benchmark":
		if err := runBenchmark(ctx, os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}
	case "matrix":
		if err := runMatrix(ctx, os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}
	case "monitor":
		if err := runMonitor(ctx, os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}
	case "daemon":
		if err := runDaemon(ctx, os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}
	case "vm":
		if err := runVM(ctx, os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}
	case "approve":
		if err := runApprove(ctx, os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}
	case "cockpit":
		if err := runCockpit(ctx, os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}
	case "profile":
		if err := runProfile(ctx, os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}
	case "policy":
		os.Exit(runPolicy(os.Args[2:]))
	case "replay":
		os.Exit(runReplay(ctx, os.Args[2:]))
	case "mcp":
		if err := runMCP(ctx, os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}
	case "verify":
		if err := runVerify(ctx, os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}
	case "completion":
		if err := runCompletion(ctx, os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}
	case "version", "--version", "-v":
		fmt.Println(version.Full())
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

Commands:
  doctor     Run diagnostic environment checks (Hypervisor, KVM, Apple VZ, Git, Network)
  vet        Run pre-flight AST analysis and Argus package slopsquatting audit on a command
  verify     Run Open Verification Pipeline: ingest SARIF findings and replay exploits in MicroVM
  exec       Execute a command inside an ephemeral shadowed CoW workspace
  range      Run an adversarial task pinned to a target host with canary tripwires
  test       Execute adversarial range tests or local AI-safety unit tests (--ai-safety, --probes-file)
  replay     Run deterministic policy replay corpus (.replay.jsonl) or freeze Tinmind traces into fixtures
  learn      Run 2-minute offline interactive security katas (list, <kata-id>, --export-dir, --workspace, --check, --why)
  explain    Explain Aegisbox security concepts in UB-CLI-v2 format (microvm, katas, ai-safety, loopback, cow, degraded-local)
  benchmark  Run adversarial red-team benchmark evaluation suite against sandbox defenses
  matrix     Run parallel multi-agent evaluation matrix across isolated shadow worktrees
  mcp        Start headless Model Context Protocol server for IDEs (Cursor, Claude, AGY)
  diff       Inspect or apply workspace changes made during an aegisbox session
  monitor    Launch real-time security telemetry & MicroVM resource monitor
  cockpit    Launch the Aegisbox Cockpit desktop observability application
  daemon     Manage the headless aegisboxd orchestration service (status, start, stop)
  vm         Inspect and terminate active microVM instances via aegisboxd
  approve    Review and approve/deny intercepted MCP tool calls headlessly
  profile    Inspect and switch active security containment profiles (permissive, standard, microvm-hardened)
  completion Generate shell autocompletion script (bash, zsh, fish)
  version    Show aegisbox version information


Examples:
  aegisbox doctor
  aegisbox vet "pip install torch-hallucinated-package && python3 exploit.py"
  aegisbox exec --apply "go build ./..."
  aegisbox range --target 10.200.5.42:443 -- nmap -p 443 10.200.5.42
  aegisbox test range --scenario artex-machine-speed --strict
  aegisbox test --ai-safety --target http://127.0.0.1:8080/api/chat
  aegisbox learn list
  aegisbox learn kata-03-rag-injection --check
  aegisbox benchmark --concurrency=4 --strict`)
}

