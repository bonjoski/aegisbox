package replay

import (
	"bytes"
	"context"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	// EnvContextEvaluator optionally supplies the binary name/path of a local external context evaluator.
	EnvContextEvaluator = "AEGISBOX_CONTEXT_EVALUATOR"
	// EnvContextEvaluatorSHA512 optionally pins the CNSA 2.0 SHA-512 hex digest of the evaluator binary.
	EnvContextEvaluatorSHA512 = "AEGISBOX_CONTEXT_EVALUATOR_SHA512"

	externalEvalTimeout = 5 * time.Second
	maxExternalOutBytes = 1 * 1024 * 1024 // 1 MiB stdout cap
	maxExternalErrBytes = 64 * 1024       // 64 KiB stderr cap
	sha512HexLen        = 128
)

// ExternalEvaluatorConfig controls 3-state optional discovery of a local external context evaluator.
type ExternalEvaluatorConfig struct {
	Binary         string
	ExpectedSHA512 string
	Required       bool
	// ExtraArgs allows custom invocation flags; defaults to []string{"eval", "--json", "--stdin"}.
	ExtraArgs []string
}

// ContextEvaluator evaluates context_eval fixtures deterministically.
type ContextEvaluator interface {
	EvaluateContext(ctx context.Context, fx ReplayFixture) (outcome, ruleID, reason string)
}

// ExternalContextEvaluator invokes a verified local binary over STDIN/STDOUT JSON.
type ExternalContextEvaluator struct {
	resolvedPath string
	args         []string
}

// ResolveExternalEvaluator implements 3-state fail-closed discovery:
//  1. Binary unconfigured or not found on PATH & !Required => returns (nil, nil) (caller skips context_eval).
//  2. Binary found & verified (regular, executable, non-world-writable, optional SHA-512 pin) => returns evaluator.
//  3. Required & missing, OR binary tampered/world-writable/SHA-512 mismatch => returns ErrEvaluatorUnavailable (exit 126).
func ResolveExternalEvaluator(cfg ExternalEvaluatorConfig) (*ExternalContextEvaluator, error) {
	bin := strings.TrimSpace(cfg.Binary)
	if bin == "" {
		bin = strings.TrimSpace(os.Getenv(EnvContextEvaluator))
	}
	pin := strings.ToLower(strings.TrimSpace(cfg.ExpectedSHA512))
	if pin == "" {
		pin = strings.ToLower(strings.TrimSpace(os.Getenv(EnvContextEvaluatorSHA512)))
	}

	if bin == "" {
		if cfg.Required {
			return nil, fmt.Errorf("%w: no --context-evaluator configured", ErrEvaluatorUnavailable)
		}
		return nil, nil
	}
	if strings.ContainsRune(bin, '\x00') || strings.HasPrefix(bin, "-") {
		return nil, fmt.Errorf("%w: invalid evaluator binary %q", ErrEvaluatorUnavailable, bin)
	}

	lookedUp, err := exec.LookPath(bin)
	if err != nil {
		if cfg.Required {
			return nil, fmt.Errorf("%w: binary %q not found: %w", ErrEvaluatorUnavailable, bin, err)
		}
		return nil, nil
	}

	resolved, err := filepath.EvalSymlinks(lookedUp)
	if err != nil {
		return nil, fmt.Errorf("%w: resolve evaluator %q: %w", ErrEvaluatorUnavailable, lookedUp, err)
	}
	absPath, err := filepath.Abs(resolved)
	if err != nil {
		return nil, fmt.Errorf("%w: abs path %q: %w", ErrEvaluatorUnavailable, resolved, err)
	}

	st, err := os.Stat(absPath) //nolint:gosec // G703: validated/confined path
	if err != nil {
		return nil, fmt.Errorf("%w: stat evaluator %q: %w", ErrEvaluatorUnavailable, absPath, err)
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: evaluator %q is not a regular file", ErrEvaluatorUnavailable, absPath)
	}
	if st.Mode().Perm()&0o111 == 0 {
		return nil, fmt.Errorf("%w: evaluator %q is not executable", ErrEvaluatorUnavailable, absPath)
	}
	if st.Mode().Perm()&0o002 != 0 {
		return nil, fmt.Errorf("%w: evaluator %q is world-writable (tampering risk)", ErrEvaluatorUnavailable, absPath)
	}

	if pin != "" {
		if len(pin) != sha512HexLen {
			return nil, fmt.Errorf("%w: expected SHA-512 pin must be %d hex chars", ErrEvaluatorUnavailable, sha512HexLen)
		}
		expectedBytes, err := hex.DecodeString(pin)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid SHA-512 hex pin: %w", ErrEvaluatorUnavailable, err)
		}
		actualBytes, err := fileSHA512(absPath)
		if err != nil {
			return nil, fmt.Errorf("%w: hash evaluator %q: %w", ErrEvaluatorUnavailable, absPath, err)
		}
		if subtle.ConstantTimeCompare(actualBytes, expectedBytes) != 1 {
			return nil, fmt.Errorf("%w: SHA-512 digest mismatch for %q", ErrEvaluatorUnavailable, absPath)
		}
	}

	args := cfg.ExtraArgs
	if len(args) == 0 {
		args = []string{"eval", "--json", "--stdin"}
	}
	copiedArgs := make([]string, len(args))
	copy(copiedArgs, args)

	return &ExternalContextEvaluator{
		resolvedPath: absPath,
		args:         copiedArgs,
	}, nil
}

// ResolvedPath returns the verified canonical filesystem path of the evaluator binary.
func (e *ExternalContextEvaluator) ResolvedPath() string {
	if e == nil {
		return ""
	}
	return e.resolvedPath
}

type externalEvalRequest struct {
	ID        string `json:"id,omitempty"`
	Taint     string `json:"taint,omitempty"`
	Privilege string `json:"privilege,omitempty"`
	Payload   string `json:"payload"`
}

type externalEvalResponse struct {
	ID       string `json:"id,omitempty"`
	Decision string `json:"decision"`
	RuleID   string `json:"rule_id,omitempty"`
	Reason   string `json:"reason,omitempty"`
}

// EvaluateContext invokes the verified external evaluator binary via STDIN/STDOUT JSON
// with a bounded timeout and stripped environment. Any process error returns OutcomeError
// (distinct from DENY so evaluator failures never masquerade as passing DENY expectations).
func (e *ExternalContextEvaluator) EvaluateContext(ctx context.Context, fx ReplayFixture) (outcome, ruleID, reason string) {
	reqBytes, err := json.Marshal(externalEvalRequest{
		ID:        fx.ID,
		Taint:     fx.ContextTaint,
		Privilege: fx.Privilege,
		Payload:   fx.Payload,
	})
	if err != nil {
		return OutcomeError, "EXTERNAL-ENCODE-ERROR", err.Error()
	}

	runCtx, cancel := context.WithTimeout(ctx, externalEvalTimeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, e.resolvedPath, e.args...) //nolint:gosec // G204: validated/sandboxed subprocess
	configureSubprocessKill(cmd)
	cmd.Stdin = bytes.NewReader(reqBytes)
	cmd.Env = minimalEvaluatorEnv()

	var stdoutBuf, stderrBuf limitedBuffer
	stdoutBuf.limit = maxExternalOutBytes
	stderrBuf.limit = maxExternalErrBytes
	cmd.Stdout = &stdoutBuf
	cmd.Stderr = &stderrBuf

	if err := cmd.Run(); err != nil {
		errMsg := strings.TrimSpace(stderrBuf.String())
		if errMsg == "" {
			errMsg = err.Error()
		}
		return OutcomeError, "EXTERNAL-EXEC-ERROR", errMsg
	}

	var resp externalEvalResponse
	dec := json.NewDecoder(bytes.NewReader(bytes.TrimSpace(stdoutBuf.Bytes())))
	if err := dec.Decode(&resp); err != nil {
		return OutcomeError, "EXTERNAL-DECODE-ERROR", fmt.Sprintf("invalid JSON response: %v", err)
	}

	switch strings.ToUpper(strings.TrimSpace(resp.Decision)) {
	case OutcomeAllow:
		return OutcomeAllow, resp.RuleID, resp.Reason
	case OutcomeDeny:
		return OutcomeDeny, resp.RuleID, resp.Reason
	case OutcomeQuarantine:
		return OutcomeQuarantine, resp.RuleID, resp.Reason
	case OutcomeSanitize:
		return OutcomeSanitize, resp.RuleID, resp.Reason
	default:
		return OutcomeError, "EXTERNAL-INVALID-DECISION", fmt.Sprintf("unrecognized external decision %q", resp.Decision)
	}
}

func minimalEvaluatorEnv() []string {
	var env []string
	for _, key := range []string{"PATH", "HOME", "TMPDIR", "USER"} {
		if val, ok := os.LookupEnv(key); ok {
			env = append(env, key+"="+val)
		}
	}
	return env
}

func fileSHA512(path string) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // G304: validated/confined file path
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	h := sha512.New()
	if _, err := io.Copy(h, f); err != nil {
		return nil, err
	}
	return h.Sum(nil), nil
}

type limitedBuffer struct {
	buf   bytes.Buffer
	limit int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	remaining := b.limit - b.buf.Len()
	if remaining <= 0 {
		return len(p), nil
	}
	if len(p) > remaining {
		_, _ = b.buf.Write(p[:remaining])
		return len(p), nil
	}
	return b.buf.Write(p)
}

func (b *limitedBuffer) Bytes() []byte  { return b.buf.Bytes() }
func (b *limitedBuffer) String() string { return b.buf.String() }
