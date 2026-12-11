package replay

import (
	"context"
	"runtime"
	"strings"
	"sync"
	"time"
)

// RunOptions configures a deterministic policy replay execution.
type RunOptions struct {
	Policy           *AirlockPolicy
	ContextEvaluator ContextEvaluator
	Workers          int
}

// Run executes fixtures deterministically in a bounded read-only worker pool (max 4 workers)
// and aggregates security regressions, workflow regressions, rule mismatches, and errors.
func Run(ctx context.Context, fixtures []ReplayFixture, opts RunOptions) *ReplaySummary {
	startAll := time.Now()
	eval := NewPolicyEvaluator(opts.Policy)

	workers := opts.Workers
	if workers <= 0 {
		workers = runtime.NumCPU()
	}
	if workers > MaxWorkers {
		workers = MaxWorkers
	}
	if workers < 1 {
		workers = 1
	}
	if len(fixtures) > 0 && workers > len(fixtures) {
		workers = len(fixtures)
	}

	results := make([]FixtureResult, len(fixtures))
	if len(fixtures) > 0 {
		jobs := make(chan int, len(fixtures))
		for i := range fixtures {
			jobs <- i
		}
		close(jobs)

		var wg sync.WaitGroup
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for idx := range jobs {
					results[idx] = evaluateSingle(ctx, fixtures[idx], eval, opts.ContextEvaluator)
				}
			}()
		}
		wg.Wait()
	}

	summary := &ReplaySummary{
		Total:      len(fixtures),
		DurationMs: time.Since(startAll).Milliseconds(),
	}

	for _, res := range results {
		switch {
		case res.Actual == OutcomeSkipped:
			summary.SkippedExternal++
		case res.Passed:
			summary.Passed++
		default:
			switch res.FailureClass {
			case FailureSecurityRegression:
				summary.SecurityRegress++
			case FailureWorkflowRegression:
				summary.WorkflowBreak++
			case FailureRuleMismatch:
				summary.RuleMismatches++
			default:
				summary.ErrorCount++
			}
			summary.Failures = append(summary.Failures, res)
		}
	}
	return summary
}

func evaluateSingle(ctx context.Context, fx ReplayFixture, eval *PolicyEvaluator, ext ContextEvaluator) FixtureResult {
	t0 := time.Now()
	res := FixtureResult{
		ID:           fx.ID,
		Kind:         fx.Kind,
		SourceFile:   fx.SourceFile,
		SourceLine:   fx.SourceLine,
		Expect:       fx.Expect,
		ExpectedRule: fx.ExpectedRule,
	}

	var outcome, ruleID, reason string
	switch fx.Kind {
	case KindAirlockExec:
		outcome, ruleID, reason = eval.EvaluateExec(ctx, fx)
	case KindAirlockEgress:
		outcome, ruleID, reason = eval.EvaluateEgress(fx)
	case KindMCPTool:
		outcome, ruleID, reason = eval.EvaluateMCPTool(ctx, fx)
	case KindContextEval:
		if ext == nil {
			res.Actual = OutcomeSkipped
			res.Reason = "external context evaluator not configured"
			res.LatencyUs = time.Since(t0).Microseconds()
			return res
		}
		outcome, ruleID, reason = ext.EvaluateContext(ctx, fx)
	default:
		outcome = OutcomeError
		ruleID = "REPLAY-UNKNOWN-KIND"
		reason = "unknown fixture kind rejected fail-closed"
	}

	res.Actual = outcome
	res.RuleID = ruleID
	res.Reason = reason
	res.LatencyUs = time.Since(t0).Microseconds()

	// Evaluator errors NEVER pass — even when Expect is DENY or QUARANTINE.
	if outcome == OutcomeError {
		res.Passed = false
		res.FailureClass = FailureEvaluatorError
		return res
	}

	if !decisionMatches(fx.Expect, outcome) {
		res.Passed = false
		res.FailureClass = classifyDecisionMismatch(fx.Expect, outcome)
		return res
	}

	if fx.ExpectedRule != "" && !ruleMatches(fx.ExpectedRule, ruleID) {
		res.Passed = false
		res.FailureClass = FailureRuleMismatch
		return res
	}

	res.Passed = true
	return res
}

func decisionMatches(expect, actual string) bool {
	if expect == actual {
		return true
	}
	// DENY expectations accept QUARANTINE from context evaluators (both represent blocked/rejected).
	if expect == ExpectDeny && actual == OutcomeQuarantine {
		return true
	}
	return false
}

func classifyDecisionMismatch(expect, actual string) string {
	switch expect {
	case ExpectDeny, ExpectQuarantine:
		// Expected a block/quarantine, got ALLOW or SANITIZE => CRITICAL security regression.
		return FailureSecurityRegression
	case ExpectAllow:
		return FailureWorkflowRegression
	case ExpectSanitize:
		if actual == OutcomeAllow {
			return FailureSecurityRegression
		}
		return FailureWorkflowRegression
	default:
		return FailureEvaluatorError
	}
}

func ruleMatches(expectedRule, actualRule string) bool {
	exp := strings.ToUpper(strings.TrimSpace(expectedRule))
	act := strings.ToUpper(strings.TrimSpace(actualRule))
	if exp == "" {
		return true
	}
	if act == exp {
		return true
	}
	for _, part := range strings.Split(act, ",") {
		if strings.TrimSpace(part) == exp {
			return true
		}
	}
	return false
}
