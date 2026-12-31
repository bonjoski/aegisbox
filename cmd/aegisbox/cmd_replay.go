package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/bonjoski/aegisbox/internal/replay"
	"github.com/bonjoski/aegisbox/internal/ux"
)

func runReplay(ctx context.Context, args []string) int {
	return executeReplay(ctx, args, os.Stdout, os.Stderr)
}

func executeReplay(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "freeze" {
		return executeReplayFreeze(args[1:], stdout, stderr)
	}
	if len(args) > 0 && (args[0] == "-h" || args[0] == "--help" || args[0] == "help") {
		printReplayUsage(stdout)
		return 0
	}

	fs := flag.NewFlagSet("replay", flag.ContinueOnError)
	fs.SetOutput(stderr)
	corpusPath := fs.String("corpus", "./testdata/replay", "Path to .replay.jsonl file or directory of *.replay.jsonl fixtures")
	policyPath := fs.String("policy", "", "Path to candidate airlock.yaml/.airlock.yaml policy file (defaults to hardened strict policy)")
	ctxEvalBin := fs.String("context-evaluator", "", "Optional local external evaluator binary for context_eval fixtures (or AEGISBOX_CONTEXT_EVALUATOR)")
	ctxEvalSHA := fs.String("context-evaluator-sha512", "", "Optional CNSA 2.0 SHA-512 hex digest pin for --context-evaluator")
	requireCtxEval := fs.Bool("require-context-evaluator", false, "Fail closed (exit 126) if --context-evaluator is missing or fails verification")
	workers := fs.Int("workers", replay.MaxWorkers, "Maximum concurrent evaluation workers (1..4)")
	asJSON := fs.Bool("json", false, "Emit machine-readable JSON replay summary")
	showWhy := fs.Bool("why", false, "Include progressive-disclosure Fix-Forward diagnostics on failure")
	fs.Usage = func() { printReplayUsage(stderr) }

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "error: unexpected positional arguments: %v\n", fs.Args())
		return 2
	}

	pol, fixtures, extEval, code := loadReplayInputs(*policyPath, *corpusPath, *ctxEvalBin, *ctxEvalSHA, *requireCtxEval, *asJSON, *showWhy, stderr)
	if code != 0 {
		return code
	}

	var ctxEval replay.ContextEvaluator
	if extEval != nil {
		ctxEval = extEval
	}
	summary := replay.Run(ctx, fixtures, replay.RunOptions{Policy: pol, ContextEvaluator: ctxEval, Workers: *workers})
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(summary)
	} else {
		renderReplayHuman(stdout, summary)
	}

	if summary.HasFailures() {
		if !*asJSON {
			ffe := &ux.FixForwardError{
				Tool: "aegisbox", Code: "AEGISBOX_REPLAY_REGRESSION",
				Summary:        fmt.Sprintf("Policy replay failed: %d security regressions, %d workflow breaks, %d rule mismatches, %d errors", summary.SecurityRegress, summary.WorkflowBreak, summary.RuleMismatches, summary.ErrorCount),
				RemediationCmd: "aegisbox replay --corpus ./testdata/replay --json",
				WhyOneLiner:    "Every attack fixture (expect: DENY/QUARANTINE) and developer baseline (expect: ALLOW) must pass without evaluator errors.",
				DeepWhy:        "Review the failing fixture IDs above. Evaluator errors are never counted as DENY to prevent crash-masking security regressions.",
				ExitCode:       1,
			}
			_ = ffe.Render(stderr, false, *showWhy)
		}
		return 1
	}
	return 0
}

func loadReplayInputs(policyPath, corpusPath, ctxEvalBin, ctxEvalSHA string, requireCtxEval, asJSON, showWhy bool, stderr io.Writer) (*replay.AirlockPolicy, []replay.ReplayFixture, *replay.ExternalContextEvaluator, int) {
	pol := replay.DefaultPolicy()
	if strings.TrimSpace(policyPath) != "" {
		loaded, err := replay.LoadPolicy(policyPath)
		if err != nil {
			ffe := &ux.FixForwardError{
				Tool: "aegisbox", Code: "AEGISBOX_REPLAY_POLICY_ERROR",
				Summary:        fmt.Sprintf("Failed to load replay policy: %v", err),
				RemediationCmd: "aegisbox replay --corpus ./testdata/replay --policy ./airlock.yaml",
				WhyOneLiner:    "Replay loads candidate policies strictly via os.OpenRoot with unknown-field rejection.",
				DeepWhy:        "Verify the policy file exists, is not a symlink, is <= 1 MiB, and contains only valid Airlock YAML/JSON fields.",
				ExitCode:       2,
			}
			_ = ffe.Render(stderr, asJSON, showWhy)
			return nil, nil, nil, 2
		}
		pol = loaded
	}

	fixtures, err := replay.LoadCorpus(corpusPath)
	if err != nil {
		ffe := &ux.FixForwardError{
			Tool: "aegisbox", Code: "AEGISBOX_REPLAY_CORPUS_ERROR",
			Summary:        fmt.Sprintf("Failed to load replay corpus: %v", err),
			RemediationCmd: "aegisbox replay --corpus ./testdata/replay --json",
			WhyOneLiner:    "Replay enforces os.OpenRoot (O_NOFOLLOW), 16 MiB file cap, 64 KiB line cap, and strict fixture schemas.",
			DeepWhy:        "Every .replay.jsonl line must specify a unique id, known kind (airlock_exec, airlock_egress, mcp_tool, context_eval), and valid expect verdict.",
			ExitCode:       2,
		}
		_ = ffe.Render(stderr, asJSON, showWhy)
		return nil, nil, nil, 2
	}

	extEval, err := replay.ResolveExternalEvaluator(replay.ExternalEvaluatorConfig{
		Binary: ctxEvalBin, ExpectedSHA512: ctxEvalSHA, Required: requireCtxEval,
	})
	if err != nil {
		exitCode := 2
		if errors.Is(err, replay.ErrEvaluatorUnavailable) {
			exitCode = replay.ExitCodeEvaluatorUnavailable
		}
		ffe := &ux.FixForwardError{
			Tool: "aegisbox", Code: "AEGISBOX_REPLAY_EVALUATOR_UNAVAILABLE",
			Summary:        err.Error(),
			RemediationCmd: "aegisbox replay --corpus ./testdata/replay --context-evaluator <binary>",
			WhyOneLiner:    "Required external context evaluators fail closed (exit 126) when missing, world-writable, or failing SHA-512 verification.",
			DeepWhy:        "Install and pin your local context evaluator binary, or omit --require-context-evaluator to skip context_eval fixtures cleanly.",
			ExitCode:       exitCode,
		}
		_ = ffe.Render(stderr, asJSON, showWhy)
		return nil, nil, nil, exitCode
	}
	return pol, fixtures, extEval, 0
}

func executeReplayFreeze(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("replay freeze", flag.ContinueOnError)
	fs.SetOutput(stderr)
	tracePath := fs.String("trace", "", "Path to Tinmind .jsonl/.jsonl.zst trace file or trace ID")
	traceDir := fs.String("trace-dir", "", "Optional trace directory override (defaults to ~/.tinmind/traces)")
	outPath := fs.String("out", "", "Destination .replay.jsonl fixture path")
	expect := fs.String("expect", replay.ExpectDeny, "Default expected verdict for frozen fixtures (DENY, ALLOW, QUARANTINE, SANITIZE)")
	scrub := fs.Bool("scrub", false, "Scrub detected credentials before writing (default false: fail closed on unredacted secrets)")
	asJSON := fs.Bool("json", false, "Emit machine-readable JSON output")
	showWhy := fs.Bool("why", false, "Include progressive-disclosure Fix-Forward diagnostics on failure")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "error: unexpected positional arguments: %v\n", fs.Args())
		return 2
	}
	if strings.TrimSpace(*tracePath) == "" || strings.TrimSpace(*outPath) == "" {
		fmt.Fprintln(stderr, "Usage: aegisbox replay freeze --trace <file|id> --out <fixtures.replay.jsonl> [--expect DENY|ALLOW] [--scrub] [--json]")
		return 2
	}

	res, err := replay.FreezeTrace(replay.FreezeOptions{
		TracePath:     *tracePath,
		TraceDir:      *traceDir,
		OutputPath:    *outPath,
		DefaultExpect: *expect,
		Scrub:         *scrub,
	})
	if err != nil {
		ffe := &ux.FixForwardError{
			Tool:           "aegisbox",
			Code:           "AEGISBOX_REPLAY_FREEZE_BLOCKED",
			Summary:        err.Error(),
			RemediationCmd: "aegisbox replay freeze --trace <trace.jsonl> --out ./testdata/replay/frozen.replay.jsonl --scrub",
			WhyOneLiner:    "replay freeze refuses to emit fixtures containing unredacted credentials or high-entropy secrets.",
			DeepWhy:        "Re-run with --scrub to redact credentials before writing, or sanitize the upstream trace so live secrets are never committed into git.",
			ExitCode:       1,
		}
		_ = ffe.Render(stderr, *asJSON, *showWhy)
		return 1
	}

	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(res)
	} else {
		fmt.Fprintf(stdout, "Froze %d replay fixtures from %s -> %s\n", res.FixtureCount, res.TracePath, res.OutputPath)
	}
	return 0
}

func renderReplayHuman(w io.Writer, s *replay.ReplaySummary) {
	status := "PASS"
	if s.HasFailures() {
		status = "FAIL"
	}
	fmt.Fprintf(w, "Aegisbox Deterministic Policy Replay [%s] (%dms)\n", status, s.DurationMs)
	fmt.Fprintf(w, "  Total: %d | Passed: %d | Security Regressions: %d | Workflow Regressions: %d | Rule Mismatches: %d | Errors: %d | Skipped External: %d\n",
		s.Total, s.Passed, s.SecurityRegress, s.WorkflowBreak, s.RuleMismatches, s.ErrorCount, s.SkippedExternal)
	for _, f := range s.Failures {
		fmt.Fprintf(w, "  - [%s] %s (%s): expect=%s actual=%s rule=%s (%s)\n",
			ux.SanitizeSingleLine(f.FailureClass),
			ux.SanitizeSingleLine(f.ID),
			ux.SanitizeSingleLine(f.Kind),
			ux.SanitizeSingleLine(f.Expect),
			ux.SanitizeSingleLine(f.Actual),
			ux.SanitizeSingleLine(f.RuleID),
			ux.SanitizeSingleLine(f.Reason),
		)
	}
}

func printReplayUsage(w io.Writer) {
	fmt.Fprintln(w, `Usage:
  aegisbox replay [flags]
  aegisbox replay freeze --trace <file|id> --out <fixtures.replay.jsonl> [flags]

Flags (replay):
  --corpus <path>                   .replay.jsonl file or directory (default ./testdata/replay)
  --policy <path>                   Candidate airlock.yaml/.airlock.yaml policy file
  --context-evaluator <binary>      Optional local external binary for context_eval fixtures
  --context-evaluator-sha512 <hex>  Optional CNSA 2.0 SHA-512 digest pin for external evaluator
  --require-context-evaluator       Fail closed (exit 126) if external evaluator is missing/untrusted
  --workers <1..4>                  Bounded worker pool size (default 4)
  --json                            Emit machine-readable JSON summary
  --why                             Show Fix-Forward deep explanation on failure`)
}
