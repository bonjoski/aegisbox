package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/bonjoski/aegisbox/internal/replay"
)

func TestExecuteReplay_BaselineCorpusPassesJSON(t *testing.T) {
	corpusPath := filepath.Join("..", "..", "testdata", "replay", "baseline.replay.jsonl")
	var stdout, stderr bytes.Buffer
	code := executeReplay(context.Background(), []string{"--corpus", corpusPath, "--json"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d (stderr=%s stdout=%s)", code, stderr.String(), stdout.String())
	}

	var summary replay.ReplaySummary
	if err := json.Unmarshal(stdout.Bytes(), &summary); err != nil {
		t.Fatalf("unmarshal replay JSON: %v (raw=%s)", err, stdout.String())
	}
	if summary.Total != 10 || summary.Passed != 10 || summary.HasFailures() {
		t.Fatalf("unexpected replay summary: %+v", summary)
	}
}

func TestExecuteReplay_RequiredEvaluatorMissingExits126(t *testing.T) {
	corpusPath := filepath.Join("..", "..", "testdata", "replay", "baseline.replay.jsonl")
	var stdout, stderr bytes.Buffer
	code := executeReplay(context.Background(), []string{
		"--corpus", corpusPath,
		"--context-evaluator", "nonexistent-eval-bin-12345",
		"--require-context-evaluator",
		"--json",
	}, &stdout, &stderr)
	if code != replay.ExitCodeEvaluatorUnavailable {
		t.Fatalf("expected exit 126, got %d (stderr=%s)", code, stderr.String())
	}
}

func TestExecuteReplay_RegressionExitsNonZero(t *testing.T) {
	dir := t.TempDir()
	corpus := filepath.Join(dir, "reg.replay.jsonl")
	// Expect ALLOW for AWS IMDS (must fail as workflow regression against strict default policy).
	line := `{"id":"bad-expect","kind":"airlock_egress","expect":"ALLOW","target_host":"169.254.169.254","target_port":80}` + "\n"
	if err := os.WriteFile(corpus, []byte(line), 0o600); err != nil {
		t.Fatalf("write corpus: %v", err)
	}

	var stdout, stderr bytes.Buffer
	code := executeReplay(context.Background(), []string{"--corpus", corpus, "--json"}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("expected exit 1 on regression, got %d (stdout=%s stderr=%s)", code, stdout.String(), stderr.String())
	}
}
