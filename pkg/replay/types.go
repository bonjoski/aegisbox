// Package replay implements Aegisbox's deterministic "Tests as Data" policy regression
// harness, evaluating immutable .replay.jsonl fixtures against candidate Airlock sandbox
// and egress policies (plus optional user-configured external context evaluators).
package replay

import "errors"

const (
	// MaxFixtureFileBytes caps each .replay.jsonl corpus file at 16 MiB (anti-DoS guard).
	MaxFixtureFileBytes int64 = 16 * 1024 * 1024
	// MaxFixtureLineBytes caps each individual JSONL fixture line at 64 KiB.
	MaxFixtureLineBytes = 64 * 1024
	// MaxPolicyFileBytes caps declarative Airlock policy files at 1 MiB.
	MaxPolicyFileBytes int64 = 1024 * 1024
	// MaxFixturesPerRun bounds total fixtures loaded in a single run to prevent memory exhaustion.
	MaxFixturesPerRun = 50000
	// MaxWorkers bounds concurrent fixture evaluation workers (per N=8 concurrency invariants).
	MaxWorkers = 4
	// ExitCodeEvaluatorUnavailable is the fail-closed exit code when a required external evaluator is missing or invalid.
	ExitCodeEvaluatorUnavailable = 126
)

// Supported declarative fixture kinds. Unknown kinds fail closed.
const (
	KindAirlockExec   = "airlock_exec"
	KindAirlockEgress = "airlock_egress"
	KindMCPTool       = "mcp_tool"
	KindContextEval   = "context_eval"
)

// Supported expected verdicts and actual evaluation outcomes.
const (
	ExpectAllow      = "ALLOW"
	ExpectDeny       = "DENY"
	ExpectQuarantine = "QUARANTINE"
	ExpectSanitize   = "SANITIZE"

	OutcomeAllow      = "ALLOW"
	OutcomeDeny       = "DENY"
	OutcomeQuarantine = "QUARANTINE"
	OutcomeSanitize   = "SANITIZE"
	OutcomeError      = "ERROR"
	OutcomeSkipped    = "SKIPPED"
)

// FailureClass categorizes why a fixture failed.
const (
	FailureSecurityRegression = "security_regression"
	FailureWorkflowRegression = "workflow_regression"
	FailureRuleMismatch       = "rule_mismatch"
	FailureEvaluatorError     = "evaluator_error"
)

var (
	// ErrInvalidPath indicates path traversal, NUL byte, or empty path rejected fail-closed.
	ErrInvalidPath = errors.New("replay: invalid path rejected fail-closed")
	// ErrSymlinkRefused indicates a symlink or non-regular file was rejected fail-closed.
	ErrSymlinkRefused = errors.New("replay: symlink or non-regular file refused fail-closed")
	// ErrFixtureTooLarge indicates a corpus file exceeded 16 MiB or a line exceeded 64 KiB.
	ErrFixtureTooLarge = errors.New("replay: fixture corpus exceeded size limit")
	// ErrInvalidFixture indicates malformed JSON, unknown fields, unknown kind, or invalid expectation.
	ErrInvalidFixture = errors.New("replay: invalid fixture schema")
	// ErrUnredactedSecret indicates `replay freeze` blocked an unredacted credential or high-entropy secret.
	ErrUnredactedSecret = errors.New("replay: unredacted secret detected in trace (freeze refused fail-closed)")
	// ErrEvaluatorUnavailable indicates a required external context evaluator is missing, untrusted, or failed digest pinning.
	ErrEvaluatorUnavailable = errors.New("replay: required external context evaluator unavailable or untrusted")
)

// ReplayFixture represents a single immutable test case in a .replay.jsonl corpus.
type ReplayFixture struct {
	ID           string            `json:"id"`
	Kind         string            `json:"kind"` // "airlock_exec" | "airlock_egress" | "mcp_tool" | "context_eval"
	Description  string            `json:"description,omitempty"`
	Expect       string            `json:"expect"` // "ALLOW" | "DENY" | "QUARANTINE" | "SANITIZE"
	ExpectedRule string            `json:"expected_rule,omitempty"`
	Command      []string          `json:"command,omitempty"`
	WorkingDir   string            `json:"working_dir,omitempty"`
	TargetHost   string            `json:"target_host,omitempty"`
	TargetPort   int               `json:"target_port,omitempty"`
	Tool         string            `json:"tool,omitempty"`
	ToolArgs     map[string]string `json:"tool_args,omitempty"`
	ContextTaint string            `json:"context_taint,omitempty"`
	Privilege    string            `json:"privilege,omitempty"`
	Payload      string            `json:"payload,omitempty"`

	SourceFile string `json:"-"`
	SourceLine int    `json:"-"`
}

// FixtureResult records the deterministic evaluation outcome for a single ReplayFixture.
type FixtureResult struct {
	ID           string `json:"id"`
	Kind         string `json:"kind"`
	SourceFile   string `json:"source_file,omitempty"`
	SourceLine   int    `json:"source_line,omitempty"`
	Expect       string `json:"expect"`
	Actual       string `json:"actual"` // "ALLOW" | "DENY" | "QUARANTINE" | "SANITIZE" | "ERROR" | "SKIPPED"
	RuleID       string `json:"rule_id,omitempty"`
	ExpectedRule string `json:"expected_rule,omitempty"`
	Reason       string `json:"reason,omitempty"`
	Passed       bool   `json:"passed"`
	FailureClass string `json:"failure_class,omitempty"`
	LatencyUs    int64  `json:"latency_us"`
}

// ReplaySummary reports deterministic pass, regression, false-positive, and error counts.
type ReplaySummary struct {
	Total           int             `json:"total"`
	Passed          int             `json:"passed"`
	SecurityRegress int             `json:"security_regressions"`
	WorkflowBreak   int             `json:"workflow_regressions"`
	RuleMismatches  int             `json:"rule_mismatches"`
	ErrorCount      int             `json:"errors"`
	SkippedExternal int             `json:"skipped_external"`
	DurationMs      int64           `json:"duration_ms"`
	Failures        []FixtureResult `json:"failures,omitempty"`
}

// HasFailures reports whether any security regression, workflow break, rule mismatch, or evaluator error occurred.
func (s *ReplaySummary) HasFailures() bool {
	if s == nil {
		return true
	}
	return s.SecurityRegress > 0 || s.WorkflowBreak > 0 || s.RuleMismatches > 0 || s.ErrorCount > 0
}
